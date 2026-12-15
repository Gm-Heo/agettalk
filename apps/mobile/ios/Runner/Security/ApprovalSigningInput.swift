// 미검증 (Mac 빌드 필요) — written on Windows without a Swift compiler.
import Foundation

/// The challenge fields that `approvalKey.sign` binds (docs/design/mobile-approval-key-channel.md
/// §3). Dart passes fields, never bytes to sign.
struct ApprovalSigningFields {
  let bridgeId: String
  let deviceId: String
  let challengeId: String
  let requestId: String
  let kind: String
  let roomId: String
  let sessionId: String
  let generation: UInt64
  let target: String
  let profileId: String
  /// 32 B.
  let profileDigest: [UInt8]
  let cwd: String
  /// `""` when absent.
  let keyId: String
  /// OpenSSH `SHA256:...` fingerprint of the SSH key `keyId` names (L3); `""` exactly when
  /// `keyId` is.
  let keyFingerprint: String
  /// `""` when absent.
  let hostKey: String
  let text: String
  /// 32 B; must equal SHA-256(UTF-8(text)).
  let textDigest: [UInt8]
  /// 32 B.
  let nonce: [UInt8]
  let expiresAt: String
}

/// `LP(x)` = u32 big-endian byte length ‖ x (PROTOCOL.md §2.1).
struct LpWriter {
  private(set) var bytes: [UInt8] = []

  mutating func data(_ field: [UInt8]) {
    let n = UInt32(truncatingIfNeeded: field.count)
    bytes += [UInt8(n >> 24), UInt8((n >> 16) & 0xff), UInt8((n >> 8) & 0xff), UInt8(n & 0xff)]
    bytes += field
  }

  mutating func text(_ s: String) {
    data(Array(s.utf8))
  }

  /// `LP(u64be(v))` (8 bytes).
  mutating func u64(_ v: UInt64) {
    data((0..<8).map { UInt8((v >> (56 - 8 * UInt64($0))) & 0xff) })
  }
}

/// Builds the approve-v1 signing input natively from the fields (PROTOCOL.md §10.3). Same bytes
/// as Dart `approvalSigningInput` and Rust `bridge_rooms::challenge`.
enum ApprovalSigningInput {
  static let domain = "agettalk-approve-v1"
  static let enrollDomain = "agettalk-approve-enroll-v1"
  /// `db.export` (L7): the same fields as `db.query`, its own kind (an unmasked result).
  /// `ai.approve`: AI room answer (PROTOCOL.md §11.5); keyId and hostKey are always `""`.
  /// `orchKinds`: the AI talk group's approvals (PROTOCOL.md §13.2), enabled 2026-12-10 by the
  /// owner's decision together with the Rust build gates, Dart `ApproveV1Gates.enabled` and
  /// Kotlin `ApprovalSigningInput.KINDS` (vectors: `gatedVectors` of approve-v1-vectors.json).
  static let orchKinds: Set<String> = ["delegation.approve", "schedule.approve", "agent.confirm"]
  static let kinds: Set<String> = Set([
    "ssh.connect", "ssh.exec", "db.connect", "db.query", "db.export", "ai.approve",
  ]).union(orchKinds)
  /// `browser.credential` (PROTOCOL.md §13.9): known, but gated off with the Rust
  /// `browser_credentials` build gate and Dart `ApproveV1Gates`: **not** in `kinds`, so it is
  /// refused (`invalid_argument`). Its field rules below already apply.
  static let browserKinds: Set<String> = ["browser.credential"]

  /// §13.9: `site:` + `site-` + 32 lowercase hex.
  static func isBrowserCwd(_ s: String) -> Bool {
    let b = Array(s.utf8)
    guard b.count == 5 + 5 + 32, s.hasPrefix("site:site-") else { return false }
    return b[10...].allSatisfy { c in (c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x66) }
  }
  /// §13.2: an orchestration approval's `cwd` is `project:<name>`, never a path.
  static let orchCwdPrefix = "project:"
  /// `project:` + a project name of at most 128 bytes (Dart `OrchChallengeLimits.maxCwdBytes`).
  static let orchMaxCwdBytes = 8 + 128
  /// Far above any wire limit (§10.2 `input.submit` text ≤ 16 KiB); stops absurd channel input.
  static let maxFieldBytes = 64 * 1024

  /// Step 1 of the contract: types and lengths. Throws `invalid_argument`.
  static func validate(_ f: ApprovalSigningFields) throws {
    let strings = [
      f.bridgeId, f.deviceId, f.challengeId, f.requestId, f.kind, f.roomId, f.sessionId,
      f.target, f.profileId, f.cwd, f.keyId, f.keyFingerprint, f.hostKey, f.text, f.expiresAt,
    ]
    guard KeyAliases.isUuid(f.bridgeId), kinds.contains(f.kind),
      f.profileDigest.count == 32, f.textDigest.count == 32, f.nonce.count == 32,
      strings.allSatisfy({ $0.utf8.count <= maxFieldBytes }),
      // PROTOCOL.md §11.5: an AI answer never binds an SSH key or host key.
      f.kind != "ai.approve" || (f.keyId.isEmpty && f.hostKey.isEmpty),
      // PROTOCOL.md §13.2: no key, no host key, `cwd` = `project:<name>`.
      !orchKinds.contains(f.kind)
        || (f.keyId.isEmpty && f.keyFingerprint.isEmpty && f.hostKey.isEmpty
          && f.cwd.hasPrefix(orchCwdPrefix) && f.cwd.utf8.count <= orchMaxCwdBytes),
      // PROTOCOL.md §13.9: no key, no host key, `cwd` = `site:<siteId>`.
      !browserKinds.contains(f.kind)
        || (f.keyId.isEmpty && f.keyFingerprint.isEmpty && f.hostKey.isEmpty
          && isBrowserCwd(f.cwd)),
      // L3: the key's fingerprint comes exactly with its id.
      f.keyId.isEmpty == f.keyFingerprint.isEmpty,
      f.keyFingerprint.isEmpty || isOpenSshFingerprint(f.keyFingerprint)
    else { throw SecurityError(ErrorCodes.invalidArgument) }
  }

  /// `SHA256:` + 43 base64 characters (no padding), as `ssh-keygen -l` prints it.
  static func isOpenSshFingerprint(_ s: String) -> Bool {
    let b = Array(s.utf8)
    guard b.count == 50, s.hasPrefix("SHA256:") else { return false }
    return b[7...].allSatisfy { c in
      (c >= 0x41 && c <= 0x5A) || (c >= 0x61 && c <= 0x7A) || (c >= 0x30 && c <= 0x39)
        || c == 0x2B || c == 0x2F
    }
  }

  /// Step 2: `SHA-256(text) == textDigest`, in constant time. Throws `approval.digest_mismatch`.
  static func checkDigest(_ f: ApprovalSigningFields) throws {
    guard Bytes.constantTimeEquals(Bytes.sha256(Array(f.text.utf8)), f.textDigest) else {
      throw SecurityError(ErrorCodes.approvalDigestMismatch)
    }
  }

  /// How far the phone's wall clock may be behind the Bridge's before an unexpired challenge is
  /// refused here. The Bridge measures the 30 s with its monotonic clock and is the authority;
  /// this check only stops the prompt for a challenge that is clearly stale.
  static let clockSkewAllowance: TimeInterval = 30

  /// `expiresAt` (`YYYY-MM-DDTHH:MM:SS.mmmZ`, PROTOCOL.md §10.3) as a date; nil if malformed.
  static func expiry(_ s: String) -> Date? {
    guard s.utf8.count == 24, s.hasSuffix("Z") else { return nil }
    let parser = ISO8601DateFormatter()
    parser.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    return parser.date(from: s)
  }

  /// Throws `invalid_argument` if `expiresAt` is malformed and `approval.expired` if
  /// [now] is later than `expiresAt` + [clockSkewAllowance]. Called before the prompt.
  static func checkNotExpired(_ f: ApprovalSigningFields, now: Date) throws {
    guard let deadline = expiry(f.expiresAt) else {
      throw SecurityError(ErrorCodes.invalidArgument)
    }
    if now > deadline.addingTimeInterval(clockSkewAllowance) {
      throw SecurityError(ErrorCodes.approvalExpired)
    }
  }

  /// `LP("agettalk-approve-v1") ‖ LP(bridgeId) ‖ LP(deviceId) ‖ LP(challengeId) ‖
  /// LP(requestId) ‖ LP(kind) ‖ LP(roomId) ‖ LP(sessionId) ‖ LP(u64be(generation)) ‖
  /// LP(target) ‖ LP(profileId) ‖ LP(profileDigest) ‖ LP(cwd) ‖ LP(keyId|"") ‖
  /// LP(keyFingerprint|"") ‖ LP(hostKey|"") ‖ LP(SHA-256(text)) ‖ LP(nonce) ‖ LP(expiresAt)`.
  static func build(_ f: ApprovalSigningFields) throws -> [UInt8] {
    try validate(f)
    try checkDigest(f)
    var w = LpWriter()
    w.text(domain)
    w.text(f.bridgeId)
    w.text(f.deviceId)
    w.text(f.challengeId)
    w.text(f.requestId)
    w.text(f.kind)
    w.text(f.roomId)
    w.text(f.sessionId)
    w.u64(f.generation)
    w.text(f.target)
    w.text(f.profileId)
    w.data(f.profileDigest)
    w.text(f.cwd)
    w.text(f.keyId)
    w.text(f.keyFingerprint)
    w.text(f.hostKey)
    w.data(Bytes.sha256(Array(f.text.utf8)))
    w.data(f.nonce)
    w.text(f.expiresAt)
    return w.bytes
  }

  /// `LP("agettalk-approve-enroll-v1") ‖ LP(bridgeId) ‖ LP(deviceId) ‖ LP(spkiDer)`.
  static func enrollmentPop(bridgeId: String, deviceId: String, spki: [UInt8]) -> [UInt8] {
    var w = LpWriter()
    w.text(enrollDomain)
    w.text(bridgeId)
    w.text(deviceId)
    w.data(spki)
    return w.bytes
  }
}

/// The text the OS authentication prompt shows (contract §3 step 3): kind, target, host key for
/// SSH, and the start of a command with hidden characters made visible by [reveal], the same
/// rule as the Dart approval sheet (`revealHidden` in lib/ui/widgets/safe_cli_text.dart).
enum ApprovalPrompt {
  static let maxCommandCharacters = 200
  /// Added whenever any field was cut for the prompt.
  static let fullTextNote = "(전체 내용은 앱 화면에서 확인)"

  static func reason(_ f: ApprovalSigningFields) -> String {
    var truncated = false
    func shown(_ s: String, _ limit: Int) -> String {
      let r = reveal(s, limit: limit)
      if r.truncated { truncated = true }
      return r.text
    }
    let ai = f.kind == "ai.approve"
    var lines = [
      "AGETTALK \(kindLabel(f.kind)) 승인",
      "\(ai ? "프로필" : "대상"): \(shown(f.target, 120))",
    ]
    if ai && !f.cwd.isEmpty {
      // A long folder keeps its end (the folder itself), not its drive or home prefix.
      let r = revealTail(f.cwd, limit: 80)
      if r.truncated { truncated = true }
      lines.append("작업 폴더: \(r.text)")
    }
    if !f.hostKey.isEmpty { lines.append("호스트 키: \(shown(f.hostKey, 80))") }
    // L3: the user's SSH key by its public fingerprint (validated: 50 ASCII characters).
    if !f.keyFingerprint.isEmpty { lines.append("SSH 키 지문: \(f.keyFingerprint)") }
    if !f.text.isEmpty {
      lines.append("\(ai ? "감지된 질문" : "명령"): \(shown(f.text, maxCommandCharacters))")
    }
    if truncated { lines.append(fullTextNote) }
    return lines.joined(separator: "\n")
  }

  static let enrollReason = "AGETTALK 승인 키 등록"

  private static func kindLabel(_ kind: String) -> String {
    switch kind {
    case "ssh.connect": return "SSH 연결"
    case "ssh.exec": return "SSH 명령"
    case "db.connect": return "DB 연결"
    case "db.query": return "DB 쿼리"
    case "db.export": return "DB 내보내기(가리지 않은 결과)"
    case "ai.approve": return "AI CLI 응답"
    case "delegation.approve": return "위임 작업"
    case "schedule.approve": return "스케줄 등록"
    case "agent.confirm": return "에이전트 확인 요청 답"
    case "browser.credential": return "저장된 로그인 사용"
    default: return "작업"
    }
  }

  /// Characters the Bridge strips from remote text (PROTOCOL.md §10.9, Rust `keep` in
  /// bridge-daemon/src/rooms/live.rs) and Dart `isHiddenRemoteChar`: C0/C1 controls and DEL
  /// (except LF and TAB), every `Cf` format character (bidi marks, embeddings, overrides and
  /// isolates, zero-width characters, word joiner, invisible operators, BOM, soft hyphen,
  /// interlinear annotation, tag characters), U+034F and U+2028/2029. An explicit list, not
  /// `generalCategory`, so that Swift and Dart cannot disagree.
  static func isHidden(_ v: UInt32) -> Bool {
    if v == 0x0A || v == 0x09 { return false }
    if v < 0x20 || (v >= 0x7F && v <= 0x9F) { return true }
    switch v {
    case 0x00AD, 0x034F, 0x0600...0x0605, 0x061C, 0x06DD, 0x070F, 0x0890...0x0891, 0x08E2,
      0x180E, 0x200B...0x200F, 0x2028...0x202E, 0x2060...0x2064, 0x2066...0x206F, 0xFEFF,
      0xFFF9...0xFFFB, 0x110BD, 0x110CD, 0x13430...0x1343F, 0x1BCA0...0x1BCA3,
      0x1D173...0x1D17A, 0xE0000...0xE007F:
      return true
    default:
      return false
    }
  }

  /// The shared "reveal" rule: LF becomes `↵` followed by a line break; TAB and every [isHidden]
  /// character become `⟨U+XXXX⟩` (upper-case hex, at least 4 digits); everything else is kept.
  /// Nothing is deleted, so what is shown maps one to one onto the signed bytes. At most [limit]
  /// source characters (Unicode scalars) are shown, then `…`.
  static func reveal(_ s: String, limit: Int = Int.max) -> (text: String, truncated: Bool) {
    var out = ""
    var count = 0
    for scalar in s.unicodeScalars {
      if count == limit { return (out + "…", true) }
      let v = scalar.value
      if v == 0x0A {
        out += "↵\n"
      } else if v == 0x09 || isHidden(v) {
        out += "⟨U+\(hex4(v))⟩"
      } else {
        out.unicodeScalars.append(scalar)
      }
      count += 1
    }
    return (out, false)
  }

  /// [reveal] that keeps the **end**: at most [limit] source characters (Unicode scalars) counted
  /// from the end, with `…` in front when cut. Used for paths, where the last folder matters.
  static func revealTail(_ s: String, limit: Int = Int.max) -> (text: String, truncated: Bool) {
    var pieces: [String] = []
    for scalar in s.unicodeScalars.reversed() {
      if pieces.count == limit { return ("…" + pieces.reversed().joined(), true) }
      let v = scalar.value
      if v == 0x0A {
        pieces.append("↵\n")
      } else if v == 0x09 || isHidden(v) {
        pieces.append("⟨U+\(hex4(v))⟩")
      } else {
        pieces.append(String(scalar))
      }
    }
    return (pieces.reversed().joined(), false)
  }

  /// [reveal]'s text only.
  static func visible(_ s: String, limit: Int) -> String {
    reveal(s, limit: limit).text
  }

  private static func hex4(_ v: UInt32) -> String {
    let h = String(v, radix: 16, uppercase: true)
    return String(repeating: "0", count: max(0, 4 - h.count)) + h
  }
}
