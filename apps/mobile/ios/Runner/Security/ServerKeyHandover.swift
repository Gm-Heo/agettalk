// 미검증 (Mac 빌드 필요) — written on Windows without a Swift compiler.
import Foundation
import Security

/// An announced next server pin and when it stops being accepted (PROTOCOL.md §1.4).
struct NextPin {
  let pin: SpkiPin
  let untilMillis: Int64
}

/// The server key handover (PROTOCOL.md §1.4, SEC-KEY-04). Same rules as Kotlin
/// `ServerKeyHandover`: the Bridge's **current** key signs
/// `LP(label) || LP(bridgeId) || LP(currentSpki) || LP(nextSpki) || LP(until)` (LP = 4-byte
/// big-endian length, then the bytes; `until` is the RFC 3339 text exactly as received).
/// **미검증 (Mac 빌드 필요).**
enum ServerKeyHandover {
  static let label = "agettalk-server-key-next-v1"
  /// The Bridge announces 90 days; anything far later is refused.
  static let maxValidMillis: Int64 = 100 * 24 * 60 * 60 * 1000
  private static let maxSpki = 1024
  private static let maxSignature = 128
  /// DER prefix of a P-256 SubjectPublicKeyInfo; the 65-byte uncompressed point follows.
  private static let p256SpkiPrefix: [UInt8] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
    0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
  ]

  static func signingInput(
    bridgeId: String, current: [UInt8], next: [UInt8], until: String
  ) -> [UInt8] {
    var out: [UInt8] = []
    for part in [Array(label.utf8), Array(bridgeId.utf8), current, next, Array(until.utf8)] {
      let n = UInt32(part.count)
      out += [UInt8(n >> 24 & 0xff), UInt8(n >> 16 & 0xff), UInt8(n >> 8 & 0xff), UInt8(n & 0xff)]
      out += part
    }
    return out
  }

  /// A P-256 public key from SPKI DER, or `invalid_argument`.
  static func p256(_ spki: [UInt8]) throws -> SecKey {
    let invalid = SecurityError(ErrorCodes.invalidArgument)
    guard spki.count == p256SpkiPrefix.count + 65, spki.count <= maxSpki,
      Array(spki.prefix(p256SpkiPrefix.count)) == p256SpkiPrefix
    else { throw invalid }
    let point = Data(spki.suffix(65))
    let attributes: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
      kSecAttrKeySizeInBits as String: 256,
    ]
    guard let key = SecKeyCreateWithData(point as CFData, attributes as CFDictionary, nil) else {
      throw invalid
    }
    return key
  }

  /// `until` as unix milliseconds: in the future and at most [maxValidMillis] away.
  static func untilMillis(_ until: String, now: Date) throws -> Int64 {
    let invalid = SecurityError(ErrorCodes.invalidArgument)
    guard !until.isEmpty, until.utf8.count <= 64 else { throw invalid }
    let plain = ISO8601DateFormatter()
    let fractional = ISO8601DateFormatter()
    fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    guard let at = plain.date(from: until) ?? fractional.date(from: until) else { throw invalid }
    let ms = Int64(at.timeIntervalSince1970 * 1000)
    let nowMs = Int64(now.timeIntervalSince1970 * 1000)
    guard ms > nowMs, ms - nowMs <= maxValidMillis else { throw invalid }
    return ms
  }

  /// Checks the announcement against [currentPin] (the pin trusted now) and returns the next pin.
  /// `pin.mismatch` for a key or signature that doesn't check out; fails closed.
  static func verify(
    bridgeId: String, currentPin: SpkiPin, currentSpki: [UInt8], nextSpki: [UInt8],
    until: String, signature: [UInt8]
  ) throws -> SpkiPin {
    guard currentPin.matches(spki: currentSpki) else {
      throw SecurityError(ErrorCodes.pinMismatch)
    }
    guard !signature.isEmpty, signature.count <= maxSignature else {
      throw SecurityError(ErrorCodes.invalidArgument)
    }
    let current = try p256(currentSpki)
    _ = try p256(nextSpki)
    let input = signingInput(bridgeId: bridgeId, current: currentSpki, next: nextSpki, until: until)
    guard
      SecKeyVerifySignature(
        current, .ecdsaSignatureMessageX962SHA256, Data(input) as CFData,
        Data(signature) as CFData, nil)
    else { throw SecurityError(ErrorCodes.pinMismatch) }
    let next = try SpkiPin.parse(SpkiPin.fingerprint(of: nextSpki))
    guard !next.sameAs(currentPin) else { throw SecurityError(ErrorCodes.invalidArgument) }
    return next
  }
}

/// The next pin beside the record, in the Keychain (its own service). **미검증 (Mac 빌드 필요).**
enum NextPinStore {
  private static let service = "io.initl.agettalk.next-pin"
  private static let magic = "agettalk-next-pin-v1"

  private static func query(_ bridgeId: String) throws -> [String: Any] {
    guard KeyAliases.isUuid(bridgeId) else { throw SecurityError(ErrorCodes.invalidArgument) }
    return [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: bridgeId,
    ]
  }

  static func read(_ bridgeId: String) throws -> NextPin? {
    var q = try query(bridgeId)
    q[kSecReturnData as String] = true
    q[kSecMatchLimit as String] = kSecMatchLimitOne
    var item: CFTypeRef?
    let status = SecItemCopyMatching(q as CFDictionary, &item)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess, let data = item as? Data else {
      throw SecurityError(ErrorCodes.credentialStorage)
    }
    let corrupt = SecurityError(ErrorCodes.credentialCorrupt)
    guard data.count <= 1024, let text = String(data: data, encoding: .utf8) else { throw corrupt }
    let lines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
    guard lines.count == 5, lines[0] == magic, lines[1] == bridgeId, lines[4].isEmpty,
      let pin = try? SpkiPin.parse(lines[2]), let until = Int64(lines[3])
    else { throw corrupt }
    return NextPin(pin: pin, untilMillis: until)
  }

  static func write(_ bridgeId: String, _ next: NextPin) throws {
    let text = [magic, bridgeId, next.pin.text, String(next.untilMillis), ""].joined(separator: "\n")
    let data = Data(text.utf8)
    let q = try query(bridgeId)
    var status = SecItemUpdate(q as CFDictionary, [kSecValueData as String: data] as CFDictionary)
    if status == errSecItemNotFound {
      var add = q
      add[kSecValueData as String] = data
      add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
      status = SecItemAdd(add as CFDictionary, nil)
    }
    guard status == errSecSuccess else { throw SecurityError(ErrorCodes.credentialStorage) }
  }

  static func delete(_ bridgeId: String) throws {
    let status = SecItemDelete(try query(bridgeId) as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else {
      throw SecurityError(ErrorCodes.credentialStorage)
    }
  }
}
