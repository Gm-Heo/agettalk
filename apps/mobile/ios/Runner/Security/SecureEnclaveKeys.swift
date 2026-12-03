// 미검증 (Mac 빌드 필요) — written on Windows without a Swift compiler.
import Foundation
import LocalAuthentication
import Security

/// Non-exportable P-256 keys in the Secure Enclave, found by their Keychain application tag.
///
/// There is never a software fallback: `kSecAttrTokenIDSecureEnclave` makes creation fail where
/// there is no Secure Enclave (for example the simulator), and [isSecureEnclave] checks every key
/// that is loaded. iOS has no key attestation, so nothing here can prove this to the bridge.
enum SecureEnclaveKeys {
  /// Creates a permanent key. [access] decides when the key can be used.
  static func generate(tag: String, access: SecAccessControl) throws -> SecKey {
    let privateAttributes: [String: Any] = [
      kSecAttrIsPermanent as String: true,
      kSecAttrApplicationTag as String: Data(tag.utf8),
      kSecAttrLabel as String: tag,
      kSecAttrAccessControl as String: access,
    ]
    let attributes: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeySizeInBits as String: 256,
      kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
      kSecPrivateKeyAttrs as String: privateAttributes,
    ]
    var error: Unmanaged<CFError>?
    guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
      let status = error.map { CFErrorGetCode($0.takeRetainedValue()) } ?? 0
      // errSecUnimplemented: no Secure Enclave on this device.
      throw SecurityError(
        status == Int(errSecUnimplemented) ? ErrorCodes.keyNotHardwareBacked : ErrorCodes.keyFailure)
    }
    guard isSecureEnclave(key) else {
      try? delete(tag: tag)
      throw SecurityError(ErrorCodes.keyNotHardwareBacked)
    }
    return key
  }

  /// Access control for keys that need no user authentication (the TLS identity).
  static func unattendedAccess() throws -> SecAccessControl {
    guard let access = SecAccessControlCreateWithFlags(
      nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, .privateKeyUsage, nil)
    else { throw SecurityError(ErrorCodes.keyFailure) }
    return access
  }

  /// Private key handle, or nil if there is no such key. [context] is passed to the Keychain
  /// (`kSecUseAuthenticationContext`); a context with `interactionNotAllowed` guarantees that the
  /// lookup itself never shows UI.
  static func privateKey(tag: String, context: LAContext? = nil) throws -> SecKey? {
    var query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
      kSecAttrApplicationTag as String: Data(tag.utf8),
      kSecMatchLimit as String: kSecMatchLimitOne,
      kSecReturnRef as String: true,
    ]
    if let context { query[kSecUseAuthenticationContext as String] = context }
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess, let item, CFGetTypeID(item) == SecKeyGetTypeID() else {
      throw SecurityError(ErrorCodes.keyFailure)
    }
    let key = item as! SecKey  // Type checked above.
    guard isSecureEnclave(key) else { throw SecurityError(ErrorCodes.keyNotHardwareBacked) }
    return key
  }

  /// Tags of all private keys whose tag starts with [prefix].
  static func tags(withPrefix prefix: String, context: LAContext? = nil) throws -> [String] {
    var query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
      kSecMatchLimit as String: kSecMatchLimitAll,
      kSecReturnAttributes as String: true,
    ]
    if let context { query[kSecUseAuthenticationContext as String] = context }
    var items: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &items)
    if status == errSecItemNotFound { return [] }
    guard status == errSecSuccess, let list = items as? [[String: Any]] else {
      throw SecurityError(ErrorCodes.keyFailure)
    }
    return list.compactMap { attributes in
      guard let data = attributes[kSecAttrApplicationTag as String] as? Data,
        let tag = String(data: data, encoding: .utf8), tag.hasPrefix(prefix)
      else { return nil }
      return tag
    }
  }

  /// Succeeds if the key is gone, including when it never existed.
  static func delete(tag: String) throws {
    let query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: Data(tag.utf8),
    ]
    let status = SecItemDelete(query as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else {
      throw SecurityError(ErrorCodes.keyFailure)
    }
  }

  /// The 91-byte P-256 SPKI of a private key's public half.
  static func spki(of privateKey: SecKey) throws -> [UInt8] {
    guard let publicKey = SecKeyCopyPublicKey(privateKey),
      let point = SecKeyCopyExternalRepresentation(publicKey, nil) as Data?,
      let spki = P256.spki(fromX963: Array(point))
    else { throw SecurityError(ErrorCodes.keyFailure) }
    return spki
  }

  /// What the OS reports for the key. Not remote attestation.
  static func isSecureEnclave(_ key: SecKey) -> Bool {
    guard let attributes = SecKeyCopyAttributes(key) as? [String: Any] else { return false }
    return attributes[kSecAttrTokenID as String] as? String
      == (kSecAttrTokenIDSecureEnclave as String)
  }

  /// DER ECDSA signature. The returned error code is the Security `OSStatus` so callers can map
  /// user cancellation; it is never shown or logged.
  static func sign(
    _ key: SecKey, _ input: [UInt8], _ algorithm: SecKeyAlgorithm
  ) -> Result<[UInt8], SignFailure> {
    guard SecKeyIsAlgorithmSupported(key, .sign, algorithm) else {
      return .failure(SignFailure(status: errSecUnimplemented))
    }
    var error: Unmanaged<CFError>?
    guard let signature = SecKeyCreateSignature(key, algorithm, Data(input) as CFData, &error)
    else {
      let status = error.map { CFErrorGetCode($0.takeRetainedValue()) } ?? Int(errSecInternalError)
      return .failure(SignFailure(status: OSStatus(truncatingIfNeeded: status)))
    }
    return .success(Array(signature as Data))
  }

  struct SignFailure: Error {
    let status: OSStatus
  }

  /// Verifies with the public key only; malformed input counts as invalid.
  static func verify(
    spki: [UInt8], _ input: [UInt8], signature: [UInt8], _ algorithm: SecKeyAlgorithm
  ) -> Bool {
    guard let point = P256.point(fromSpki: spki) else { return false }
    let attributes: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
      kSecAttrKeySizeInBits as String: 256,
    ]
    guard let publicKey = SecKeyCreateWithData(Data(point) as CFData, attributes as CFDictionary, nil)
    else { return false }
    return SecKeyVerifySignature(
      publicKey, algorithm, Data(input) as CFData, Data(signature) as CFData, nil)
  }
}
