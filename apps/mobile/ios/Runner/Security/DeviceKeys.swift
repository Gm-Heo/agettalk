// 미검증 (Mac 빌드 필요) — written on Windows without a Swift compiler.
import Foundation
import Security

/// `agettalk.device.<bridgeId>.<32 hex>` (Kotlin `KeyAliases`). The alias is the Secure Enclave
/// key's Keychain application tag. Each bridge has its own keys, and each pairing attempt gets a
/// new random suffix, so a new attempt can never overwrite the key in use.
enum KeyAliases {
  private static let devicePrefix = "agettalk.device."

  /// Canonical lowercase UUID only (`8-4-4-4-12`).
  static func isUuid(_ s: String) -> Bool {
    let b = Array(s.utf8)
    guard b.count == 36 else { return false }
    for (i, c) in b.enumerated() {
      if i == 8 || i == 13 || i == 18 || i == 23 {
        if c != 0x2d { return false }
      } else if !((0x30...0x39).contains(c) || (0x61...0x66).contains(c)) {
        return false
      }
    }
    return true
  }

  static func bridgeId(ofDeviceAlias alias: String) -> String? {
    bridgeId(of: alias, prefix: devicePrefix)
  }

  static func devicePrefix(for bridgeId: String) -> String { "\(devicePrefix)\(bridgeId)." }

  /// `<prefix><uuid>.<32 lowercase hex>` → uuid.
  static func bridgeId(of alias: String, prefix: String) -> String? {
    guard alias.hasPrefix(prefix) else { return nil }
    let rest = alias.dropFirst(prefix.count)
    let parts = rest.split(separator: ".", omittingEmptySubsequences: false)
    guard parts.count == 2, isUuid(String(parts[0])), Bytes.isHexLower(parts[1], count: 32)
    else { return nil }
    return String(parts[0])
  }
}

/// TLS identity keys (Kotlin `AndroidDeviceKeys`). No user authentication per use, because
/// connections are re-established without user interaction (ADR-0005), and no operation signs
/// bytes chosen by Dart: either could forge a TLS CertificateVerify.
enum DeviceKeys {
  static func generate(alias: String) throws {
    if try SecureEnclaveKeys.privateKey(tag: alias) != nil { throw SecurityError(ErrorCodes.keyFailure) }
    let key = try SecureEnclaveKeys.generate(tag: alias, access: try SecureEnclaveKeys.unattendedAccess())
    do {
      try selfTest(key)
    } catch {
      try? SecureEnclaveKeys.delete(tag: alias)
      throw error
    }
  }

  /// Makes the kind of signature TLS 1.3 needs (a SHA-256 digest signed with
  /// `ecdsa_secp256r1_sha256`) before a one-time pairing token is spent.
  private static func selfTest(_ key: SecKey) throws {
    let spki = try SecureEnclaveKeys.spki(of: key)
    let digest = (0..<32).map { UInt8($0) }
    guard case .success(let signature) = SecureEnclaveKeys.sign(
      key, digest, .ecdsaSignatureDigestX962SHA256),
      SecureEnclaveKeys.verify(spki: spki, digest, signature: signature, .ecdsaSignatureDigestX962SHA256)
    else { throw SecurityError(ErrorCodes.keyFailure) }
  }

  /// SPKI of a Secure Enclave key, or nil if there is no such key.
  static func spki(alias: String) throws -> [UInt8]? {
    guard let key = try SecureEnclaveKeys.privateKey(tag: alias) else { return nil }
    return try SecureEnclaveKeys.spki(of: key)
  }

  static func signSha256(alias: String, _ message: [UInt8]) throws -> [UInt8] {
    guard let key = try SecureEnclaveKeys.privateKey(tag: alias) else {
      throw SecurityError(ErrorCodes.keyMissing)
    }
    switch SecureEnclaveKeys.sign(key, message, .ecdsaSignatureMessageX962SHA256) {
    case .success(let signature): return signature
    case .failure: throw SecurityError(ErrorCodes.keyFailure)
    }
  }
}

/// PKCS#10 request as accepted by Rust `verify_csr`: P-256 key, `ecdsa-with-SHA256`. Same bytes
/// as Kotlin `Pkcs10.create` (subject `CN=agettalk-device`, empty attributes).
enum Pkcs10 {
  private static let oidCommonName: [UInt8] = [0x55, 0x04, 0x03]
  private static let oidEcdsaSha256: [UInt8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]

  /// The bridge ignores and replaces the subject, so it carries no device information.
  static func create(spki: [UInt8], sign: ([UInt8]) throws -> [UInt8]) throws -> [UInt8] {
    guard P256.isSpki(spki) else { throw SecurityError(ErrorCodes.keyFailure) }
    let commonName = Der.encode(
      Der.sequence,
      Der.encode(Der.oid, oidCommonName),
      Der.encode(Der.utf8String, Array("agettalk-device".utf8)))
    let info = Der.encode(
      Der.sequence,
      Der.encode(Der.integer, [0]),
      Der.encode(Der.sequence, Der.encode(Der.set, commonName)),
      spki,
      Der.encode(Der.context0))
    let signature = try sign(info)
    guard SecureEnclaveKeys.verify(spki: spki, info, signature: signature, .ecdsaSignatureMessageX962SHA256)
    else { throw SecurityError(ErrorCodes.keyFailure) }
    return Der.encode(
      Der.sequence,
      info,
      Der.encode(Der.sequence, Der.encode(Der.oid, oidEcdsaSha256)),
      Der.encode(Der.bitString, [0], signature))
  }
}
