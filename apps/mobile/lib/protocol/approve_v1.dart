/// 승인 키 서명 입력 (PROTOCOL.md §10.3, approve-v1). Rust
/// `bridge_rooms::challenge::signing_input` · `enrollment_pop_input` · `enrollment_code` 와
/// 바이트 단위로 같아야 한다.
///
/// **Dart 는 이 바이트를 네이티브에 넘기지 않는다.** 네이티브(S7 Kotlin, S8 Swift)는 MethodChannel
/// 로 받은 *필드*로 같은 바이트를 직접 조립해 서명한다(임의 바이트 서명 금지). 이 파일은
/// 교차 언어 벡터 시험, 시험용 가짜 서명기, 등록 6자리 코드 계산에 쓴다.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import 'rooms.dart';

const String approveDomain = 'agettalk-approve-v1';
const String enrollPopDomain = 'agettalk-approve-enroll-v1';
const String enrollCodeDomain = 'agettalk-approve-code-v1';

/// `LP(x)` = u32 big-endian 바이트 길이 ‖ x (§2.1).
class LpWriter {
  final BytesBuilder _out = BytesBuilder(copy: false);

  void bytes(List<int> field) {
    _out
      ..add((ByteData(4)..setUint32(0, field.length)).buffer.asUint8List())
      ..add(field);
  }

  void text(String s) => bytes(utf8.encode(s));

  /// `LP(u64be(v))`.
  void u64(int v) {
    if (v < 0) throw ArgumentError.value(v, 'u64', 'must be >= 0');
    bytes((ByteData(8)..setUint64(0, v)).buffer.asUint8List());
  }

  Uint8List take() => _out.takeBytes();
}

/// 서명에 묶이는 필드. 네이티브 채널(`approvalKey.sign`)의 인자도 정확히 이 필드들이다.
class ApprovalSigningFields {
  const ApprovalSigningFields({
    required this.bridgeId,
    required this.deviceId,
    required this.challengeId,
    required this.requestId,
    required this.kind,
    required this.roomId,
    required this.sessionId,
    required this.generation,
    required this.target,
    required this.profileId,
    required this.profileDigest,
    required this.cwd,
    required this.keyId,
    required this.hostKey,
    required this.text,
    required this.textDigest,
    required this.nonce,
    required this.expiresAt,
  });

  factory ApprovalSigningFields.fromChallenge(ApprovalChallenge c) =>
      ApprovalSigningFields(
        bridgeId: c.bridgeId,
        deviceId: c.deviceId,
        challengeId: c.challengeId,
        requestId: c.requestId,
        kind: c.kind.wire,
        roomId: c.roomId,
        sessionId: c.sessionId,
        generation: c.generation,
        target: c.target,
        profileId: c.profileId,
        profileDigest: c.profileDigestBytes,
        cwd: c.cwd,
        keyId: c.keyId ?? '',
        hostKey: c.hostKey ?? '',
        text: c.text,
        textDigest: c.textDigestBytes,
        nonce: c.nonceBytes,
        expiresAt: c.expiresAt,
      );

  final String bridgeId;
  final String deviceId;
  final String challengeId;
  final String requestId;
  final String kind;
  final String roomId;
  final String sessionId;
  final int generation;
  final String target;
  final String profileId;

  /// 32 B.
  final Uint8List profileDigest;
  final String cwd;

  /// 없으면 빈 문자열.
  final String keyId;

  /// 없으면 빈 문자열.
  final String hostKey;

  /// 원문. 네이티브는 `SHA-256(text) == textDigest` 를 확인하고 프롬프트에 앞부분을 보인다.
  final String text;

  /// 32 B.
  final Uint8List textDigest;

  /// 32 B.
  final Uint8List nonce;

  /// wire 문자열 그대로.
  final String expiresAt;

  /// 원문을 보여 주지 않는다.
  @override
  String toString() =>
      'ApprovalSigningFields($challengeId, $kind, room: $roomId)';
}

/// `LP("agettalk-approve-v1") ‖ LP(bridgeId) ‖ LP(deviceId) ‖ LP(challengeId) ‖
/// LP(requestId) ‖ LP(kind) ‖ LP(roomId) ‖ LP(sessionId) ‖ LP(u64be(generation)) ‖
/// LP(target) ‖ LP(profileId) ‖ LP(profileDigest) ‖ LP(cwd) ‖ LP(keyId|"") ‖
/// LP(hostKey|"") ‖ LP(SHA-256(text)) ‖ LP(nonce) ‖ LP(expiresAt)`.
///
/// `textDigest` 는 [ApprovalSigningFields.text] 에서 **다시 계산**한 값이어야 하며, 받은
/// 값과 다르면 [ArgumentError] 다(네이티브와 같은 규칙).
Uint8List approvalSigningInput(ApprovalSigningFields f) {
  if (f.profileDigest.length != 32 ||
      f.textDigest.length != 32 ||
      f.nonce.length != 32) {
    throw ArgumentError('digest and nonce fields must be 32 bytes');
  }
  final digest = sha256.convert(utf8.encode(f.text)).bytes;
  for (var i = 0; i < 32; i++) {
    if (digest[i] != f.textDigest[i]) {
      throw ArgumentError('textDigest does not match text');
    }
  }
  final w = LpWriter()
    ..text(approveDomain)
    ..text(f.bridgeId)
    ..text(f.deviceId)
    ..text(f.challengeId)
    ..text(f.requestId)
    ..text(f.kind)
    ..text(f.roomId)
    ..text(f.sessionId)
    ..u64(f.generation)
    ..text(f.target)
    ..text(f.profileId)
    ..bytes(f.profileDigest)
    ..text(f.cwd)
    ..text(f.keyId)
    ..text(f.hostKey)
    ..bytes(digest)
    ..bytes(f.nonce)
    ..text(f.expiresAt);
  return w.take();
}

/// `LP("agettalk-approve-enroll-v1") ‖ LP(bridgeId) ‖ LP(deviceId) ‖ LP(spkiDer)`.
Uint8List enrollmentPopInput({
  required String bridgeId,
  required String deviceId,
  required List<int> spkiDer,
}) {
  final w = LpWriter()
    ..text(enrollPopDomain)
    ..text(bridgeId)
    ..text(deviceId)
    ..bytes(spkiDer);
  return w.take();
}

/// PC 와 폰이 함께 보여 주는 6자리 코드. `decimal6` 은 §2.1 SAS 와 같다.
String enrollmentCode({
  required String bridgeId,
  required String deviceId,
  required List<int> spkiDer,
  required List<int> serverNonce,
}) {
  if (serverNonce.length != 32) {
    throw ArgumentError.value(serverNonce.length, 'serverNonce', 'must be 32 B');
  }
  final w = LpWriter()
    ..text(enrollCodeDomain)
    ..text(bridgeId)
    ..text(deviceId)
    ..bytes(spkiDer)
    ..bytes(serverNonce);
  final h = sha256.convert(w.take()).bytes;
  var r = 0;
  for (var i = 0; i < 8; i++) {
    r = (r * 256 + h[i]) % 1000000;
  }
  return r.toString().padLeft(6, '0');
}

/// `sha256:` + base64url(SHA-256(SPKI)) — `approvalKey.pending.fingerprint` 와 같은 형식.
String approvalKeyFingerprint(List<int> spkiDer) =>
    'sha256:${base64Url.encode(sha256.convert(spkiDer).bytes).replaceAll('=', '')}';
