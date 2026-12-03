// 미검증 (Mac 빌드 필요) — written on Windows without a Swift compiler.
import Foundation
import LocalAuthentication
import Security

/// Approval keys (PROTOCOL.md §10.3, docs/design/mobile-approval-key-channel.md). A Secure
/// Enclave P-256 key per bridge, separate from the TLS key, usable only after user
/// authentication.
///
/// **Access control:** `[.privateKeyUsage, .userPresence]` with
/// `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`. The owner decided that the device passcode
/// may stand in for biometrics (design doc "소유자 결정", 2026-12-02), and `.userPresence` is
/// exactly "biometry, or the device passcode". `.biometryCurrentSet` was rejected: it forbids the
/// passcode, and once the passcode is accepted anyway, binding to the enrolled biometric set adds
/// nothing (whoever knows the passcode can enroll a new face or finger). Consequence: adding or
/// removing a fingerprint/face does **not** invalidate the key on iOS (it does on Android).
/// Removing the passcode deletes the key; [status] then reports `invalidated`.
///
/// Every key use shows the system prompt: the `LAContext` is fresh per operation and its reuse
/// duration is 0. Nothing signs bytes chosen by Dart: inputs are built here from fields.
final class ApprovalKeys {
  private static let tagPrefix = "agettalk.approve."
  /// Generic-password item per bridge holding the current key's tag. It outlives the key if iOS
  /// deletes the key (passcode removed), which is how `invalidated` is detected.
  private static let metadataService = "io.initl.agettalk.approve"

  private let queue: DispatchQueue

  init(queue: DispatchQueue) {
    self.queue = queue
  }

  enum Status {
    case absent
    case invalidated
    case ready(spki: [UInt8])
  }

  struct Created {
    let spki: [UInt8]
    let popSignature: [UInt8]
  }

  // MARK: Channel operations (completion on an arbitrary queue)

  func create(
    bridgeId: String, deviceId: String, completion: @escaping (Result<Created, SecurityError>) -> Void
  ) {
    guard KeyAliases.isUuid(bridgeId), !deviceId.isEmpty, deviceId.utf8.count <= 256 else {
      completion(.failure(SecurityError(ErrorCodes.invalidArgument)))
      return
    }
    queue.async {
      let prepared: (tag: String, spki: [UInt8])
      do {
        try Self.requirePasscode()
        prepared = try Self.newKey(bridgeId: bridgeId)
      } catch {
        completion(.failure(SecurityError(securityCode(of: error))))
        return
      }
      let input = ApprovalSigningInput.enrollmentPop(
        bridgeId: bridgeId, deviceId: deviceId, spki: prepared.spki)
      self.authorizeAndSign(
        tag: prepared.tag, spki: prepared.spki, input: input, reason: ApprovalPrompt.enrollReason
      ) { result in
        switch result {
        case .success(let signature):
          completion(.success(Created(spki: prepared.spki, popSignature: signature)))
        case .failure(let error):
          // A key whose enrollment was not completed is useless: leave no key behind.
          self.queue.async {
            try? Self.deleteAll(bridgeId: bridgeId)
            completion(.failure(error))
          }
        }
      }
    }
  }

  func sign(
    _ fields: ApprovalSigningFields, completion: @escaping (Result<[UInt8], SecurityError>) -> Void
  ) {
    let input: [UInt8]
    let deadline: Date
    do {
      // Validation, the digest check and the expiry check happen before any prompt.
      input = try ApprovalSigningInput.build(fields)
      try ApprovalSigningInput.checkNotExpired(fields, now: Date())
      guard let expiresAt = ApprovalSigningInput.expiry(fields.expiresAt) else {
        throw SecurityError(ErrorCodes.invalidArgument)
      }
      deadline = expiresAt.addingTimeInterval(ApprovalSigningInput.clockSkewAllowance)
    } catch {
      completion(.failure(SecurityError(securityCode(of: error))))
      return
    }
    let reason = ApprovalPrompt.reason(fields)
    queue.async {
      let key: (tag: String, spki: [UInt8])
      do {
        key = try Self.currentKey(bridgeId: fields.bridgeId)
      } catch {
        completion(.failure(SecurityError(securityCode(of: error))))
        return
      }
      self.authorizeAndSign(
        tag: key.tag, spki: key.spki, input: input, reason: reason, notAfter: deadline, completion)
    }
  }

  func delete(bridgeId: String) throws {
    guard KeyAliases.isUuid(bridgeId) else { throw SecurityError(ErrorCodes.invalidArgument) }
    try Self.deleteAll(bridgeId: bridgeId)
  }

  func status(bridgeId: String) throws -> Status {
    guard KeyAliases.isUuid(bridgeId) else { throw SecurityError(ErrorCodes.invalidArgument) }
    guard let tag = try Self.readTag(bridgeId: bridgeId) else { return .absent }
    guard let key = try SecureEnclaveKeys.privateKey(tag: tag, context: Self.silentContext()) else {
      return .invalidated
    }
    return .ready(spki: try SecureEnclaveKeys.spki(of: key))
  }

  // MARK: Authentication and signing

  /// Shows the system prompt, then signs [input] with the authenticated context. The signature is
  /// checked against [spki] before it is returned. With [notAfter], a prompt answered after that
  /// time signs nothing (`approval.expired`).
  private func authorizeAndSign(
    tag: String, spki: [UInt8], input: [UInt8], reason: String, notAfter: Date? = nil,
    _ completion: @escaping (Result<[UInt8], SecurityError>) -> Void
  ) {
    let context = LAContext()
    context.touchIDAuthenticationAllowableReuseDuration = 0
    guard let access = Self.userPresenceAccess() else {
      completion(.failure(SecurityError(ErrorCodes.keyFailure)))
      return
    }
    context.evaluateAccessControl(access, operation: .useKeySign, localizedReason: reason) {
      ok, error in
      guard ok else {
        context.invalidate()
        completion(.failure(SecurityError(Self.code(forAuthError: error))))
        return
      }
      self.queue.async {
        defer { context.invalidate() }
        if let notAfter, Date() > notAfter {
          completion(.failure(SecurityError(ErrorCodes.approvalExpired)))
          return
        }
        completion(Self.signNow(tag: tag, spki: spki, input: input, context: context))
      }
    }
  }

  private static func signNow(
    tag: String, spki: [UInt8], input: [UInt8], context: LAContext
  ) -> Result<[UInt8], SecurityError> {
    let key: SecKey?
    do {
      key = try SecureEnclaveKeys.privateKey(tag: tag, context: context)
    } catch {
      return .failure(SecurityError(securityCode(of: error)))
    }
    guard let key else { return .failure(SecurityError(ErrorCodes.approvalKeyInvalidated)) }
    switch SecureEnclaveKeys.sign(key, input, .ecdsaSignatureMessageX962SHA256) {
    case .success(let signature):
      guard signature.first == 0x30, signature.count <= 72,
        SecureEnclaveKeys.verify(spki: spki, input, signature: signature, .ecdsaSignatureMessageX962SHA256)
      else { return .failure(SecurityError(ErrorCodes.keyFailure)) }
      return .success(signature)
    case .failure(let failure):
      return .failure(SecurityError(code(forSignStatus: failure.status)))
    }
  }

  static func code(forAuthError error: Error?) -> String {
    guard let error = error as? LAError else { return ErrorCodes.internalError }
    switch error.code {
    case .userCancel, .appCancel, .systemCancel, .userFallback, .authenticationFailed,
      .notInteractive:
      return ErrorCodes.approvalCancelled
    case .passcodeNotSet, .biometryNotEnrolled, .biometryNotAvailable:
      return ErrorCodes.approvalNoCredential
    case .biometryLockout:
      return ErrorCodes.approvalLockedOut
    default:
      return ErrorCodes.internalError
    }
  }

  private static func code(forSignStatus status: OSStatus) -> String {
    switch status {
    case errSecUserCanceled, errSecAuthFailed:
      return ErrorCodes.approvalCancelled
    case errSecItemNotFound:
      return ErrorCodes.approvalKeyInvalidated
    default:
      return ErrorCodes.keyFailure
    }
  }

  // MARK: Keys (on `queue`)

  private static func userPresenceAccess() -> SecAccessControl? {
    SecAccessControlCreateWithFlags(
      nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, [.privateKeyUsage, .userPresence], nil)
  }

  /// A context that makes Keychain lookups fail instead of showing UI.
  private static func silentContext() -> LAContext {
    let context = LAContext()
    context.interactionNotAllowed = true
    return context
  }

  private static func requirePasscode() throws {
    var error: NSError?
    if LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) { return }
    if let error, error.domain == LAErrorDomain, error.code == LAError.passcodeNotSet.rawValue {
      throw SecurityError(ErrorCodes.approvalNoCredential)
    }
    throw SecurityError(code(forAuthError: error))
  }

  /// Deletes this bridge's previous key, then creates and records a new one.
  private static func newKey(bridgeId: String) throws -> (tag: String, spki: [UInt8]) {
    try deleteAll(bridgeId: bridgeId)
    guard let access = userPresenceAccess() else { throw SecurityError(ErrorCodes.keyFailure) }
    let tag = "\(tagPrefix)\(bridgeId).\(try Bytes.randomHex(byteCount: 16))"
    let key = try SecureEnclaveKeys.generate(tag: tag, access: access)
    do {
      let spki = try SecureEnclaveKeys.spki(of: key)
      try writeTag(tag, bridgeId: bridgeId)
      return (tag, spki)
    } catch {
      try? SecureEnclaveKeys.delete(tag: tag)
      throw error
    }
  }

  /// The recorded key, or `key.missing` / `approval.key_invalidated`.
  private static func currentKey(bridgeId: String) throws -> (tag: String, spki: [UInt8]) {
    guard let tag = try readTag(bridgeId: bridgeId) else {
      throw SecurityError(ErrorCodes.keyMissing)
    }
    guard let key = try SecureEnclaveKeys.privateKey(tag: tag, context: silentContext()) else {
      throw SecurityError(ErrorCodes.approvalKeyInvalidated)
    }
    return (tag, try SecureEnclaveKeys.spki(of: key))
  }

  /// Keys first, then the record, so an interruption leaves no usable key.
  private static func deleteAll(bridgeId: String) throws {
    let prefix = "\(tagPrefix)\(bridgeId)."
    for tag in try SecureEnclaveKeys.tags(withPrefix: prefix, context: silentContext()) {
      try SecureEnclaveKeys.delete(tag: tag)
    }
    let status = SecItemDelete(metadataQuery(bridgeId) as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else {
      throw SecurityError(ErrorCodes.keyFailure)
    }
  }

  private static func metadataQuery(_ bridgeId: String) -> [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: metadataService,
      kSecAttrAccount as String: bridgeId,
    ]
  }

  private static func readTag(bridgeId: String) throws -> String? {
    var query = metadataQuery(bridgeId)
    query[kSecReturnData as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess, let data = item as? Data,
      let tag = String(data: data, encoding: .utf8),
      KeyAliases.bridgeId(of: tag, prefix: tagPrefix) == bridgeId
    else { throw SecurityError(ErrorCodes.keyFailure) }
    return tag
  }

  private static func writeTag(_ tag: String, bridgeId: String) throws {
    var add = metadataQuery(bridgeId)
    add[kSecValueData as String] = Data(tag.utf8)
    add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    guard SecItemAdd(add as CFDictionary, nil) == errSecSuccess else {
      throw SecurityError(ErrorCodes.keyFailure)
    }
  }
}
