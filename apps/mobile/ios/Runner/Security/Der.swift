// 미검증 (Mac 빌드 필요) — written on Windows without a Swift compiler.
import CryptoKit
import Foundation
import Security

/// Minimal strict DER reader/writer, same rules as Kotlin `Der` and `lib/security/x509_spki.dart`.
/// Works on `[UInt8]` so every index is a plain bounds-checked array index.
enum Der {
  static let boolean: UInt8 = 0x01
  static let integer: UInt8 = 0x02
  static let bitString: UInt8 = 0x03
  static let octetString: UInt8 = 0x04
  static let oid: UInt8 = 0x06
  static let utf8String: UInt8 = 0x0c
  static let printableString: UInt8 = 0x13
  static let utcTime: UInt8 = 0x17
  static let generalizedTime: UInt8 = 0x18
  static let sequence: UInt8 = 0x30
  static let set: UInt8 = 0x31
  static let context0: UInt8 = 0xa0
  static let context1: UInt8 = 0xa1
  static let context2: UInt8 = 0xa2
  static let context3: UInt8 = 0xa3

  struct Malformed: Error {}

  struct Tlv {
    let tag: UInt8
    let start: Int
    let valueStart: Int
    let end: Int

    func value(in d: [UInt8]) -> [UInt8] { Array(d[valueStart..<end]) }

    func raw(in d: [UInt8]) -> [UInt8] { Array(d[start..<end]) }
  }

  /// Throws [Malformed] on anything malformed or out of bounds.
  static func read(_ d: [UInt8], _ start: Int, _ limit: Int) throws -> Tlv {
    guard start >= 0, limit <= d.count, start <= limit - 2 else { throw Malformed() }
    let tag = d[start]
    guard tag & 0x1f != 0x1f else { throw Malformed() }
    var p = start + 1
    let first = Int(d[p])
    p += 1
    var length = first
    if first >= 0x80 {
      let n = first & 0x7f
      // Three length bytes (16 MiB) are far beyond any certificate and cannot overflow Int.
      guard n >= 1, n <= 3, p + n <= limit else { throw Malformed() }
      length = 0
      for _ in 0..<n {
        length = (length << 8) | Int(d[p])
        p += 1
      }
      guard length >= 0x80 else { throw Malformed() }
    }
    let end = p + length
    guard end <= limit else { throw Malformed() }
    return Tlv(tag: tag, start: start, valueStart: p, end: end)
  }

  /// Reads the children of a constructed value. Trailing bytes are impossible by construction.
  static func children(_ d: [UInt8], of parent: Tlv) throws -> [Tlv] {
    var out: [Tlv] = []
    var p = parent.valueStart
    while p < parent.end {
      let child = try read(d, p, parent.end)
      out.append(child)
      p = child.end
    }
    return out
  }

  /// Raw SubjectPublicKeyInfo TLV exactly as it appears in the certificate.
  static func spkiFromCertificate(_ der: [UInt8]) throws -> [UInt8] {
    try X509.parse(der).spki
  }

  static func encode(_ tag: UInt8, _ parts: [UInt8]...) -> [UInt8] {
    let body = parts.flatMap { $0 }
    let length = body.count
    var out: [UInt8] = [tag]
    if length < 0x80 {
      out.append(UInt8(length))
    } else if length < 0x100 {
      out += [0x81, UInt8(length)]
    } else {
      // Callers only encode CSRs (well under 64 KiB).
      out += [0x82, UInt8((length >> 8) & 0xff), UInt8(length & 0xff)]
    }
    return out + body
  }
}

/// DER header of an uncompressed `id-ecPublicKey` + `prime256v1` SPKI, up to and including the
/// `0x04` point marker (91 bytes in total). PROTOCOL.md §10.3.
enum P256 {
  static let spkiPrefix: [UInt8] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
    0x42, 0x00, 0x04,
  ]
  static let spkiLength = 91

  static func isSpki(_ spki: [UInt8]) -> Bool {
    spki.count == spkiLength && Array(spki.prefix(spkiPrefix.count)) == spkiPrefix
  }

  /// SPKI for an X9.63 uncompressed point (`04 ‖ X ‖ Y`, 65 bytes), as Security returns it.
  static func spki(fromX963 point: [UInt8]) -> [UInt8]? {
    guard point.count == 65, point.first == 0x04 else { return nil }
    let spki = Array(spkiPrefix.dropLast()) + point
    return isSpki(spki) ? spki : nil
  }

  /// The 65-byte point at the end of a P-256 SPKI.
  static func point(fromSpki spki: [UInt8]) -> [UInt8]? {
    isSpki(spki) ? Array(spki.suffix(65)) : nil
  }
}

enum Bytes {
  static func sha256(_ b: [UInt8]) -> [UInt8] {
    Array(SHA256.hash(data: b))
  }

  /// Constant time for equal lengths. Lengths are public (always 32 here).
  static func constantTimeEquals(_ a: [UInt8], _ b: [UInt8]) -> Bool {
    guard a.count == b.count else { return false }
    var diff: UInt8 = 0
    for i in 0..<a.count {
      diff |= a[i] ^ b[i]
    }
    return diff == 0
  }

  static func base64UrlNoPad(_ b: [UInt8]) -> String {
    Data(b).base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }

  static func fromBase64UrlNoPad(_ s: String) -> [UInt8]? {
    var standard = s.replacingOccurrences(of: "-", with: "+")
      .replacingOccurrences(of: "_", with: "/")
    while standard.utf8.count % 4 != 0 {
      standard += "="
    }
    guard let data = Data(base64Encoded: standard) else { return nil }
    return Array(data)
  }

  static func isHexLower(_ s: Substring, count: Int) -> Bool {
    s.utf8.count == count && s.utf8.allSatisfy { (0x30...0x39).contains($0) || (0x61...0x66).contains($0) }
  }

  static func randomHex(byteCount: Int) throws -> String {
    var b = [UInt8](repeating: 0, count: byteCount)
    guard SecRandomCopyBytes(kSecRandomDefault, byteCount, &b) == errSecSuccess else {
      throw SecurityError(ErrorCodes.internalError)
    }
    return b.map { String(format: "%02x", $0) }.joined()
  }
}
