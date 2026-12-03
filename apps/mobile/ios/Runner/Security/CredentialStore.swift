// 미검증 (Mac 빌드 필요) — written on Windows without a Swift compiler.
import Foundation
import Security

/// Everything needed to reconnect to one bridge. It holds no secrets: [keyAlias] is a name.
struct BridgeCredential {
  let bridgeId: String
  let pin: SpkiPin
  let keyAlias: String
  let deviceId: String
  let serviceEndpoint: String
  let certificateDer: [UInt8]
  /// Shown in the bridge list. Nil for v1 records, which were written without one.
  var displayName: String? = nil
}

/// Keychain storage (Kotlin `CredentialStore` keeps files; iOS keeps Keychain items).
///
/// - Record: a generic-password item per bridge, same line format as Android.
/// - Device certificate: a certificate item labelled with the key alias. The Keychain pairs it
///   with the Secure Enclave key of the same public key into a `SecIdentity`.
///
/// All items are `AfterFirstUnlockThisDeviceOnly`: not in backups, not migrated to another
/// device, readable for unattended reconnects. A Keychain update replaces an item atomically, so
/// there is no directory fsync step as on Android.
enum CredentialStore {
  private static let service = "io.initl.agettalk.credential"
  /// Written by older builds: no display name. Still read.
  private static let magicV1 = "agettalk-credential-v1"
  private static let magic = "agettalk-credential-v2"
  private static let maxRecordBytes = 64 * 1024

  /// Same limit as Dart `BridgeCredential.maxDisplayNameBytes` and Kotlin `MAX_NAME_BYTES`.
  static let maxNameBytes = 256

  /// 1..[maxNameBytes] UTF-8 bytes, no control characters (Dart checks the full name rules).
  static func isValidName(_ name: String) -> Bool {
    let count = name.utf8.count
    return count > 0 && count <= maxNameBytes
      // Cc only, as in Dart and Kotlin. `CharacterSet.controlCharacters` would also cover Cf.
      && !name.unicodeScalars.contains { $0.properties.generalCategory == .control }
  }

  /// Empty → nil. Bad base64 or a bad name → nil from the throwing caller (corrupt).
  private static func decodeName(_ field: String) throws -> String? {
    if field.isEmpty { return nil }
    guard let data = Data(base64Encoded: field), let name = String(data: data, encoding: .utf8),
      isValidName(name)
    else { throw SecurityError(ErrorCodes.credentialCorrupt) }
    return name
  }

  /// Null if there is no record. A damaged record is an error, never "not paired".
  static func read(_ bridgeId: String) throws -> BridgeCredential? {
    var query = try recordQuery(bridgeId)
    query[kSecReturnData as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess, let data = item as? Data else {
      throw SecurityError(ErrorCodes.credentialStorage)
    }
    return try decode(bridgeId, data)
  }

  private static func decode(_ bridgeId: String, _ data: Data) throws -> BridgeCredential {
    let corrupt = SecurityError(ErrorCodes.credentialCorrupt)
    guard data.count <= maxRecordBytes, let text = String(data: data, encoding: .utf8) else {
      throw corrupt
    }
    let lines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
    // v1: 8 lines, no name. v2: 9 lines, the name (base64 UTF-8, may be empty) is line 7.
    let v1 = lines.count == 8 && lines[0] == magicV1
    let v2 = lines.count == 9 && lines[0] == magic
    guard v1 || v2, lines[1] == bridgeId, lines[lines.count - 1].isEmpty,
      let pin = try? SpkiPin.parse(lines[2]),
      KeyAliases.bridgeId(ofDeviceAlias: lines[3]) == bridgeId,
      KeyAliases.isUuid(lines[4]),
      (try? Endpoints.service(lines[5])) != nil,
      let cert = Data(base64Encoded: lines[6]), !cert.isEmpty
    else { throw corrupt }
    let name: String? = try v2 ? decodeName(lines[7]) : nil
    return BridgeCredential(
      bridgeId: bridgeId, pin: pin, keyAlias: lines[3], deviceId: lines[4],
      serviceEndpoint: lines[5], certificateDer: Array(cert), displayName: name)
  }

  /// Replaces the record atomically, or throws and leaves the old one.
  static func write(_ c: BridgeCredential) throws {
    if let name = c.displayName, !isValidName(name) {
      throw SecurityError(ErrorCodes.invalidArgument)
    }
    let lines = [
      magic, c.bridgeId, c.pin.text, c.keyAlias, c.deviceId, c.serviceEndpoint,
      Data(c.certificateDer).base64EncodedString(),
      c.displayName.map { Data($0.utf8).base64EncodedString() } ?? "", "",
    ]
    let data = Data(lines.joined(separator: "\n").utf8)
    let query = try recordQuery(c.bridgeId)
    var status = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
    if status == errSecItemNotFound {
      var add = query
      add[kSecValueData as String] = data
      add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
      status = SecItemAdd(add as CFDictionary, nil)
    }
    guard status == errSecSuccess else { throw SecurityError(ErrorCodes.credentialStorage) }
  }

  /// Same limit as Dart `NativeBridgeCredentialStore.maxListed`.
  static let maxListed = 64

  /// Every record this app can read, sorted by bridge id. Damaged records and accounts that are
  /// not canonical bridge ids are skipped. Note: Keychain items outlive the app (they survive
  /// deletion and reinstall); see AGETTALK_IOS_NOTES.md §3.4.
  static func list() throws -> [BridgeCredential] {
    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecMatchLimit as String: kSecMatchLimitAll,
      kSecReturnAttributes as String: true,
    ]
    var items: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &items)
    if status == errSecItemNotFound { return [] }
    guard status == errSecSuccess, let list = items as? [[String: Any]] else {
      throw SecurityError(ErrorCodes.credentialStorage)
    }
    var out: [BridgeCredential] = []
    for attributes in list {
      guard let account = attributes[kSecAttrAccount as String] as? String,
        KeyAliases.isUuid(account),
        let record = try? read(account)
      else { continue }
      out.append(record)
    }
    return Array(out.sorted { $0.bridgeId < $1.bridgeId }.prefix(maxListed))
  }

  static func delete(_ bridgeId: String) throws {
    let status = SecItemDelete(try recordQuery(bridgeId) as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else {
      throw SecurityError(ErrorCodes.credentialStorage)
    }
  }

  private static func recordQuery(_ bridgeId: String) throws -> [String: Any] {
    // Only canonical lowercase UUIDs become item names.
    guard KeyAliases.isUuid(bridgeId) else { throw SecurityError(ErrorCodes.invalidArgument) }
    return [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: bridgeId,
    ]
  }

  // MARK: Device certificates

  /// Stores the issued certificate under [label] (the key alias).
  static func addCertificate(_ der: [UInt8], label: String) throws {
    guard let cert = SecCertificateCreateWithData(nil, Data(der) as CFData) else {
      throw SecurityError(ErrorCodes.certInvalid)
    }
    let add: [String: Any] = [
      kSecClass as String: kSecClassCertificate,
      kSecValueRef as String: cert,
      kSecAttrLabel as String: label,
      kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
    ]
    var status = SecItemAdd(add as CFDictionary, nil)
    if status == errSecDuplicateItem {
      // Same issuer and serial, so the same certificate: a repeated commit. Relabel it.
      _ = SecItemDelete([kSecClass as String: kSecClassCertificate, kSecValueRef as String: cert] as CFDictionary)
      status = SecItemAdd(add as CFDictionary, nil)
    }
    guard status == errSecSuccess else { throw SecurityError(ErrorCodes.credentialStorage) }
  }

  /// Deletes every stored certificate whose label matches. Works on any leftovers.
  static func deleteCertificates(where matches: (String) -> Bool) throws {
    let query: [String: Any] = [
      kSecClass as String: kSecClassCertificate,
      kSecMatchLimit as String: kSecMatchLimitAll,
      kSecReturnAttributes as String: true,
      kSecReturnRef as String: true,
    ]
    var items: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &items)
    if status == errSecItemNotFound { return }
    guard status == errSecSuccess, let list = items as? [[String: Any]] else {
      throw SecurityError(ErrorCodes.credentialStorage)
    }
    for attributes in list {
      guard let label = attributes[kSecAttrLabel as String] as? String, matches(label),
        let ref = attributes[kSecValueRef as String]
      else { continue }
      let deleted = SecItemDelete(
        [kSecClass as String: kSecClassCertificate, kSecValueRef as String: ref] as CFDictionary)
      guard deleted == errSecSuccess || deleted == errSecItemNotFound else {
        throw SecurityError(ErrorCodes.credentialStorage)
      }
    }
  }

  /// The identity whose certificate is exactly [certificateDer] and whose private key has
  /// exactly [keySpki]. Nil if the Keychain has not paired them.
  static func identity(certificateDer: [UInt8], keySpki: [UInt8]) throws -> SecIdentity? {
    let query: [String: Any] = [
      kSecClass as String: kSecClassIdentity,
      kSecMatchLimit as String: kSecMatchLimitAll,
      kSecReturnRef as String: true,
    ]
    var items: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &items)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess, let list = items as? [Any] else {
      throw SecurityError(ErrorCodes.keyFailure)
    }
    for element in list {
      let ref = element as CFTypeRef
      guard CFGetTypeID(ref) == SecIdentityGetTypeID() else { continue }
      let identity = ref as! SecIdentity  // Type checked above.
      if matches(identity, certificateDer, keySpki) { return identity }
    }
    return nil
  }

  private static func matches(_ identity: SecIdentity, _ der: [UInt8], _ spki: [UInt8]) -> Bool {
    var cert: SecCertificate?
    var key: SecKey?
    guard SecIdentityCopyCertificate(identity, &cert) == errSecSuccess, let cert,
      SecIdentityCopyPrivateKey(identity, &key) == errSecSuccess, let key,
      Array(SecCertificateCopyData(cert) as Data) == der,
      SecureEnclaveKeys.isSecureEnclave(key),
      let keySpki = try? SecureEnclaveKeys.spki(of: key)
    else { return false }
    return keySpki == spki
  }
}
