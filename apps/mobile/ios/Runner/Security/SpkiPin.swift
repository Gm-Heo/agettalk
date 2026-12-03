// 미검증 (Mac 빌드 필요) — written on Windows without a Swift compiler.
import Foundation

/// `sha256:` + base64url(no pad, canonical) of SHA-256(SPKI DER) — PROTOCOL.md §1.1.
/// Same rules as Kotlin `SpkiPin`.
struct SpkiPin {
  private static let prefix = "sha256:"

  let text: String
  private let digest: [UInt8]

  static func parse(_ text: String) throws -> SpkiPin {
    let invalid = SecurityError(ErrorCodes.invalidArgument)
    guard text.hasPrefix(prefix), text.utf8.count == prefix.utf8.count + 43 else { throw invalid }
    let b64 = String(text.dropFirst(prefix.count))
    let allowed = b64.utf8.allSatisfy { c in
      (0x41...0x5a).contains(c) || (0x61...0x7a).contains(c) || (0x30...0x39).contains(c)
        || c == 0x2d || c == 0x5f
    }
    // Decoders may ignore non-zero trailing bits; only the canonical form is valid.
    guard allowed, let digest = Bytes.fromBase64UrlNoPad(b64), digest.count == 32,
      Bytes.base64UrlNoPad(digest) == b64
    else { throw invalid }
    return SpkiPin(text: text, digest: digest)
  }

  /// Constant-time comparison of the SPKI hash with the pin.
  func matches(spki: [UInt8]) -> Bool {
    Bytes.constantTimeEquals(Bytes.sha256(spki), digest)
  }

  /// Unparseable certificates never match.
  func matches(certificateDer: [UInt8]) -> Bool {
    guard let spki = try? Der.spkiFromCertificate(certificateDer) else { return false }
    return matches(spki: spki)
  }

  func sameAs(_ other: SpkiPin) -> Bool {
    Bytes.constantTimeEquals(digest, other.digest)
  }

  static func fingerprint(of spki: [UInt8]) -> String {
    prefix + Bytes.base64UrlNoPad(Bytes.sha256(spki))
  }
}
