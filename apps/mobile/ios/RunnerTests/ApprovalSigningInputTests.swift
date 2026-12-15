// 미검증 (Mac 빌드 필요) — written on Windows; never compiled or run.
// Pure tests: no Secure Enclave, Keychain or network, so they run on the simulator.
import XCTest

@testable import Runner

final class ApprovalSigningInputTests: XCTestCase {
  private func hex(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined() }

  private func bytes(hex: String) -> [UInt8] {
    var out: [UInt8] = []
    var i = hex.startIndex
    while i < hex.endIndex {
      let j = hex.index(i, offsetBy: 2)
      out.append(UInt8(hex[i..<j], radix: 16)!)
      i = j
    }
    return out
  }

  /// PROTOCOL.md §10.3 cross-language vector (same fields as Dart `approve_v1_test.dart`).
  private func vectorFields(
    text: String = "rm -rf /tmp/x", textDigest: [UInt8]? = nil, kind: String = "ssh.exec",
    cwd: String = "/home/test", keyId: String = "", keyFingerprint: String = "",
    hostKey: String = "SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
  )
    -> ApprovalSigningFields
  {
    ApprovalSigningFields(
      bridgeId: "00000000-0000-4000-8000-000000000001",
      deviceId: "dev-a",
      challengeId: "ch-00112233445566778899aabbccddeeff",
      requestId: "req-1",
      kind: kind,
      roomId: "room-1",
      sessionId: "sess-1",
      generation: 3,
      target: "support@host.example:22",
      profileId: "prof-1",
      profileDigest: [UInt8](repeating: 0x02, count: 32),
      cwd: cwd,
      keyId: keyId,
      keyFingerprint: keyFingerprint,
      hostKey: hostKey,
      text: text,
      textDigest: textDigest
        ?? bytes(hex: "56e9568a063f756214288981d1d1a7eaa6bf8feb375c6e4c64a6843deadabc6e"),
      nonce: [UInt8](repeating: 0x01, count: 32),
      expiresAt: "2026-12-02T00:00:30.000Z")
  }

  func testVectorMatchesProtocol() throws {
    let input = try ApprovalSigningInput.build(vectorFields())
    XCTAssertEqual(input.count, 413)
    XCTAssertEqual(
      hex(Bytes.sha256(input)), "5e66dd522a463b408459cb1ca647c5d25c94bc22a61eb6d09120d099f68f12d5")
  }

  func testVectorStartsWithDomainAndEndsWithExpiry() throws {
    let input = try ApprovalSigningInput.build(vectorFields())
    XCTAssertEqual(Array(input.prefix(4)), [0, 0, 0, 19])
    XCTAssertEqual(Array(input[4..<23]), Array("agettalk-approve-v1".utf8))
    XCTAssertEqual(Array(input.suffix(28)), [0, 0, 0, 24] + Array("2026-12-02T00:00:30.000Z".utf8))
  }

  func testDigestMismatchIsRejected() {
    let fields = vectorFields(text: "rm -rf /tmp/y")
    XCTAssertThrowsError(try ApprovalSigningInput.build(fields)) { error in
      XCTAssertEqual((error as? SecurityError)?.code, ErrorCodes.approvalDigestMismatch)
    }
  }

  func testUnknownKindIsRejected() {
    XCTAssertThrowsError(try ApprovalSigningInput.build(vectorFields(kind: "ssh.shell"))) { error in
      XCTAssertEqual((error as? SecurityError)?.code, ErrorCodes.invalidArgument)
    }
  }

  func testShortDigestIsRejected() {
    let fields = vectorFields(textDigest: [UInt8](repeating: 0, count: 31))
    XCTAssertThrowsError(try ApprovalSigningInput.build(fields)) { error in
      XCTAssertEqual((error as? SecurityError)?.code, ErrorCodes.invalidArgument)
    }
  }

  /// PROTOCOL.md §11.5: `ai.approve` binds `keyId = hostKey = ""`; anything else is refused.
  func testAiApproveRequiresEmptyKeyIdAndHostKey() throws {
    XCTAssertNoThrow(try ApprovalSigningInput.build(vectorFields(kind: "ai.approve", hostKey: "")))
    for f in [
      vectorFields(kind: "ai.approve", hostKey: "SHA256:AQEB"),
      vectorFields(kind: "ai.approve", keyId: "key-1", hostKey: ""),
    ] {
      XCTAssertThrowsError(try ApprovalSigningInput.build(f)) { error in
        XCTAssertEqual((error as? SecurityError)?.code, ErrorCodes.invalidArgument)
      }
    }
    XCTAssertNoThrow(
      try ApprovalSigningInput.build(vectorFields(keyId: "key-1", keyFingerprint: keyFp)))
  }

  private let keyFp = "SHA256:AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM"

  /// L3: the SSH key's fingerprint comes exactly with keyId and has the OpenSSH form.
  func testKeyFingerprintComesWithKeyId() {
    for f in [
      vectorFields(keyId: "key-1"),
      vectorFields(keyFingerprint: keyFp),
      vectorFields(keyId: "key-1", keyFingerprint: "sha256:x"),
    ] {
      XCTAssertThrowsError(try ApprovalSigningInput.build(f)) { error in
        XCTAssertEqual((error as? SecurityError)?.code, ErrorCodes.invalidArgument)
      }
    }
  }

  /// A long AI working folder keeps its end (the folder itself), with `…` in front.
  func testLongWorkingFolderKeepsItsEnd() {
    let cwd = "C:\\Users\\someone\\" + String(repeating: "x", count: 200) + "\\projects\\agettalk"
    let reason = ApprovalPrompt.reason(vectorFields(kind: "ai.approve", cwd: cwd, hostKey: ""))
    let line = reason.split(separator: "\n").first { $0.hasPrefix("작업 폴더: ") }.map(String.init)
    XCTAssertEqual(line?.hasPrefix("작업 폴더: …"), true)
    XCTAssertEqual(line?.hasSuffix("\\projects\\agettalk"), true)
    XCTAssertTrue(reason.hasSuffix(ApprovalPrompt.fullTextNote))
    XCTAssertEqual(ApprovalPrompt.revealTail("abcd", limit: 2).text, "…cd")
    XCTAssertEqual(ApprovalPrompt.revealTail("D:\\work", limit: 80).text, "D:\\work")
    XCTAssertFalse(ApprovalPrompt.reason(vectorFields()).contains("작업 폴더"))
  }

  func testEnrollmentPopLayout() {
    let spki = P256.spkiPrefix + [UInt8](repeating: 0x07, count: 64)
    XCTAssertEqual(spki.count, 91)
    let input = ApprovalSigningInput.enrollmentPop(
      bridgeId: "00000000-0000-4000-8000-000000000001", deviceId: "dev-a", spki: spki)
    // LP(26-byte domain) + LP(36) + LP(5) + LP(91)
    XCTAssertEqual(input.count, 30 + 40 + 9 + 95)
    XCTAssertEqual(Array(input.suffix(95).prefix(4)), [0, 0, 0, 91])
  }

  /// Same vector as Dart `test/ui/approval_reveal_test.dart` ("reveal rule vector").
  func testRevealRuleMatchesDart() {
    let input = "ls\nrm\u{202E}x\t\u{200B}\u{E0041}\r\u{2028}é"
    XCTAssertEqual(
      ApprovalPrompt.reveal(input).text,
      "ls↵\nrm⟨U+202E⟩x⟨U+0009⟩⟨U+200B⟩⟨U+E0041⟩⟨U+000D⟩⟨U+2028⟩é")
    XCTAssertFalse(ApprovalPrompt.reveal(input).truncated)
  }

  func testRevealNeverDeletes() {
    for v: UInt32 in [0x00, 0x1B, 0x7F, 0x85, 0x00AD, 0x034F, 0x061C, 0x200D, 0x2060, 0x2066, 0xFEFF, 0xE0001] {
      let s = "a" + String(Character(Unicode.Scalar(v)!)) + "b"
      let shown = ApprovalPrompt.reveal(s).text
      XCTAssertTrue(shown.contains("⟨U+"), String(v, radix: 16))
      XCTAssertTrue(shown.hasPrefix("a") && shown.hasSuffix("b"))
    }
  }

  func testPromptTruncationAddsNote() {
    XCTAssertEqual(ApprovalPrompt.visible(String(repeating: "a", count: 250), limit: 200).count, 201)
    let long = vectorFields(
      text: String(repeating: "a", count: 250),
      textDigest: Bytes.sha256(Array(String(repeating: "a", count: 250).utf8)))
    XCTAssertTrue(ApprovalPrompt.reason(long).hasSuffix(ApprovalPrompt.fullTextNote))
    XCTAssertFalse(ApprovalPrompt.reason(vectorFields()).contains(ApprovalPrompt.fullTextNote))
  }

  func testExpiryIsCheckedBeforeThePrompt() throws {
    let fields = vectorFields()  // expiresAt 2026-12-02T00:00:30.000Z
    let deadline = try XCTUnwrap(ApprovalSigningInput.expiry(fields.expiresAt))
    XCTAssertNoThrow(try ApprovalSigningInput.checkNotExpired(fields, now: deadline))
    XCTAssertNoThrow(
      try ApprovalSigningInput.checkNotExpired(
        fields, now: deadline.addingTimeInterval(ApprovalSigningInput.clockSkewAllowance - 1)))
    XCTAssertThrowsError(
      try ApprovalSigningInput.checkNotExpired(
        fields, now: deadline.addingTimeInterval(ApprovalSigningInput.clockSkewAllowance + 1))
    ) { error in
      XCTAssertEqual((error as? SecurityError)?.code, ErrorCodes.approvalExpired)
    }
    XCTAssertNil(ApprovalSigningInput.expiry("2026-12-02T00:00:30Z"))
  }

  func testPromptShowsKindTargetHostKeyAndCommand() {
    let reason = ApprovalPrompt.reason(vectorFields())
    XCTAssertTrue(reason.contains("SSH 명령"))
    XCTAssertTrue(reason.contains("support@host.example:22"))
    XCTAssertTrue(reason.contains("SHA256:AQEB"))
    XCTAssertTrue(reason.contains("rm -rf /tmp/x"))
  }

  // MARK: - Cross-language vectors (docs/security/approve-v1-vectors.json, S10)

  private func loadVectors(_ key: String = "vectors") throws -> [[String: Any]] {
    // 한계: 벡터 파일을 이 소스 파일의 빌드 시 경로(#filePath)에서 찾는다. 저장소를 그대로 둔 Mac에서
    // 빌드·실행할 때만 동작하며, 기기에서 돌리거나 소스 경로가 다른 곳(CI 캐시·복사본)에서는 파일을
    // 찾지 못해 실패한다(번들 리소스로 넣지 않은 이유: 문서 파일을 앱 번들에 넣지 않기 위해).
    // RunnerTests/ → ios/ → mobile/ → apps/ → repository root.
    var url = URL(fileURLWithPath: #filePath)
    for _ in 0..<5 { url.deleteLastPathComponent() }
    url.appendPathComponent("docs/security/approve-v1-vectors.json")
    let data = try Data(contentsOf: url)
    let doc = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
    XCTAssertEqual(doc["format"] as? String, "approve-v1")
    return try XCTUnwrap(doc[key] as? [[String: Any]])
  }

  private func fields(_ v: [String: Any]) throws -> ApprovalSigningFields {
    func s(_ k: String) throws -> String { try XCTUnwrap(v[k] as? String, k) }
    let e = try XCTUnwrap(v["expect"] as? [String: Any])
    let digest = try XCTUnwrap(e["textDigest"] as? String)
    return ApprovalSigningFields(
      bridgeId: try s("bridgeId"),
      deviceId: try s("deviceId"),
      challengeId: try s("challengeId"),
      requestId: try s("requestId"),
      kind: try s("kind"),
      roomId: try s("roomId"),
      sessionId: try s("sessionId"),
      generation: UInt64(try XCTUnwrap(v["generation"] as? Int)),
      target: try s("target"),
      profileId: try s("profileId"),
      profileDigest: bytes(hex: try s("profileDigestHex")),
      cwd: try s("cwd"),
      keyId: try s("keyId"),
      keyFingerprint: try s("keyFingerprint"),
      hostKey: try s("hostKey"),
      text: try s("text"),
      textDigest: bytes(hex: String(digest.dropFirst("sha256:".count))),
      nonce: bytes(hex: try s("nonceHex")),
      expiresAt: try s("expiresAt"))
  }

  func testEveryVectorMatchesByteForByte() throws {
    let vectors = try loadVectors()
    XCTAssertEqual(
      vectors.compactMap { $0["kind"] as? String },
      ["ssh.exec", "ssh.connect", "db.connect", "db.query", "db.export", "ai.approve"])
    XCTAssertEqual(
      Set(vectors.compactMap { $0["kind"] as? String }),
      ApprovalSigningInput.kinds.subtracting(ApprovalSigningInput.orchKinds))
    for v in vectors {
      let name = v["name"] as? String ?? "?"
      let e = try XCTUnwrap(v["expect"] as? [String: Any])
      let input = try ApprovalSigningInput.build(try fields(v))
      XCTAssertEqual(input.count, e["length"] as? Int, name)
      XCTAssertEqual(hex(Bytes.sha256(input)), e["sha256"] as? String, name)
      XCTAssertEqual(hex(input), e["hex"] as? String, name)
    }
  }

  func testAiApprovePromptShowsProfileFolderAndExcerpt() throws {
    let v = try XCTUnwrap(try loadVectors().first { $0["kind"] as? String == "ai.approve" })
    let reason = ApprovalPrompt.reason(try fields(v))
    XCTAssertTrue(reason.hasPrefix("AGETTALK AI CLI 응답 승인\n"))
    XCTAssertTrue(reason.contains("프로필: Claude Code"))
    XCTAssertTrue(reason.contains("작업 폴더: D:work프로젝트"))
    XCTAssertTrue(reason.contains("감지된 질문: Working...↵\nOverwrite 한글.txt? [y/N]"))
    XCTAssertFalse(reason.contains("호스트 키"))
  }

  /// `gatedVectors` (delegation.approve, schedule.approve, agent.confirm): enabled 2026-12-10 by
  /// the owner's decision (Rust build gates, Dart `ApproveV1Gates.enabled`, Kotlin `KINDS`). The
  /// native signer accepts them and builds exactly the vector's signing input. The phone has no
  /// native text builder for these kinds (and needs none: the native signer gets `text` and
  /// checks its digest), so only the signing input is compared.
  func testGatedVectorsMatchByteForByte() throws {
    let gated = try loadVectors("gatedVectors")
    XCTAssertEqual(
      Set(gated.compactMap { $0["kind"] as? String }), ApprovalSigningInput.orchKinds)
    for v in gated {
      let name = v["name"] as? String ?? "?"
      XCTAssertTrue(ApprovalSigningInput.kinds.contains(v["kind"] as? String ?? ""), name)
      let e = try XCTUnwrap(v["expect"] as? [String: Any])
      let input = try ApprovalSigningInput.build(try fields(v))
      XCTAssertEqual(input.count, e["length"] as? Int, name)
      XCTAssertEqual(hex(Bytes.sha256(input)), e["sha256"] as? String, name)
      XCTAssertEqual(hex(input), e["hex"] as? String, name)
    }
  }

  /// `browserVectors` (browser.credential, §13.9): gated off, so the native signer refuses them.
  func testBrowserVectorsAreRefusedWhileGatedOff() throws {
    let vs = try loadVectors("browserVectors")
    XCTAssertEqual(Set(vs.compactMap { $0["kind"] as? String }), ApprovalSigningInput.browserKinds)
    for v in vs {
      XCTAssertFalse(ApprovalSigningInput.kinds.contains(v["kind"] as? String ?? ""))
      XCTAssertThrowsError(try ApprovalSigningInput.build(try fields(v))) { error in
        XCTAssertEqual((error as? SecurityError)?.code, ErrorCodes.invalidArgument)
      }
    }
    XCTAssertTrue(ApprovalSigningInput.isBrowserCwd("site:site-00112233445566778899aabbccddeeff"))
    XCTAssertFalse(ApprovalSigningInput.isBrowserCwd("site:site-0011"))
  }

  /// §13.2 field rules of the orchestration kinds: a path as `cwd`, or any key or host key, is
  /// refused even with a valid digest.
  func testGatedKindsFieldRules() throws {
    let v = try XCTUnwrap(try loadVectors("gatedVectors").first)
    let ok = try fields(v)
    func with(cwd: String? = nil, hostKey: String? = nil) -> ApprovalSigningFields {
      ApprovalSigningFields(
        bridgeId: ok.bridgeId, deviceId: ok.deviceId, challengeId: ok.challengeId,
        requestId: ok.requestId, kind: ok.kind, roomId: ok.roomId, sessionId: ok.sessionId,
        generation: ok.generation, target: ok.target, profileId: ok.profileId,
        profileDigest: ok.profileDigest, cwd: cwd ?? ok.cwd, keyId: ok.keyId,
        keyFingerprint: ok.keyFingerprint, hostKey: hostKey ?? ok.hostKey, text: ok.text,
        textDigest: ok.textDigest, nonce: ok.nonce, expiresAt: ok.expiresAt)
    }
    XCTAssertNoThrow(try ApprovalSigningInput.build(ok))
    for bad in [with(cwd: "/home/x"), with(hostKey: "SHA256:AQEB")] {
      XCTAssertThrowsError(try ApprovalSigningInput.build(bad)) { error in
        XCTAssertEqual((error as? SecurityError)?.code, ErrorCodes.invalidArgument)
      }
    }
  }
}

final class SecurityParsingTests: XCTestCase {
  func testSpkiPinIsCanonical() throws {
    let spki = P256.spkiPrefix + [UInt8](repeating: 0x07, count: 64)
    let pin = try SpkiPin.parse(SpkiPin.fingerprint(of: spki))
    XCTAssertTrue(pin.matches(spki: spki))
    XCTAssertThrowsError(try SpkiPin.parse("sha256:abc"))
    XCTAssertThrowsError(try SpkiPin.parse("sha256:" + String(repeating: "B", count: 43)))
  }

  func testEndpoints() throws {
    let wss = try Endpoints.service("wss://192.168.0.10:18443/v1/ws")
    XCTAssertEqual(wss.host, "192.168.0.10")
    XCTAssertEqual(wss.port, 18443)
    XCTAssertEqual(wss.path, "/v1/ws")
    XCTAssertEqual(try Endpoints.service("wss://[::1]:18443/").authority, "[::1]:18443")
    XCTAssertThrowsError(try Endpoints.service("wss://host/v1/ws"))  // no port
    XCTAssertThrowsError(try Endpoints.service("ws://host:1/"))
    XCTAssertThrowsError(try Endpoints.service("wss://host:1/a/../b"))
    XCTAssertThrowsError(try Endpoints.pairing("https://host:1/path"))
    XCTAssertThrowsError(try Endpoints.pairing("https://user@host:1"))
  }

  func testHttpResponses() {
    func parse(_ s: String, eof: Bool = false) -> Http1.Parsed {
      Http1.parse(Array(s.utf8), eof: eof, maxBody: 16)
    }
    guard case .complete(200, let body) = parse("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
    else { return XCTFail("content-length") }
    XCTAssertEqual(body, Array("{}".utf8))
    guard case .complete(201, let chunked) = parse(
      "HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n")
    else { return XCTFail("chunked") }
    XCTAssertEqual(chunked, Array("{}".utf8))
    guard case .incomplete = parse("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n{}") else {
      return XCTFail("incomplete")
    }
    guard case .invalid = parse("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n", eof: true)
    else { return XCTFail("gzip") }
    guard case .invalid = parse("HTTP/1.1 200 OK\r\nContent-Length: 17\r\n\r\n") else {
      return XCTFail("too large")
    }
  }

  func testUuidAndAliases() {
    XCTAssertTrue(KeyAliases.isUuid("00000000-0000-4000-8000-000000000001"))
    XCTAssertFalse(KeyAliases.isUuid("00000000-0000-4000-8000-00000000000A"))
    let alias = "agettalk.device.00000000-0000-4000-8000-000000000001." + String(repeating: "a", count: 32)
    XCTAssertEqual(
      KeyAliases.bridgeId(ofDeviceAlias: alias), "00000000-0000-4000-8000-000000000001")
    XCTAssertNil(KeyAliases.bridgeId(ofDeviceAlias: alias + "0"))
  }
}
