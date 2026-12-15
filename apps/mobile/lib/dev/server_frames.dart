/// 서버 → 클라이언트 프레임을 만든다 (개발용 가짜 Bridge 와 시험 전용). 실제 앱 경로에서 쓰지 않는다.
library;

import 'dart:convert';
import 'dart:math';

import '../protocol/ids.dart';
import '../protocol/rooms.dart';

final Random _rng = Random.secure();

String serverFrame(
  String type,
  Map<String, Object?> payload, {
  String? roomId,
  String? sessionId,
  String? clientRequestId,
  int? sequence,
  DateTime? now,
}) => jsonEncode({
  'protocolVersion': 1,
  'eventId': generateUuidV4(),
  'type': type,
  'roomId': ?roomId,
  'sessionId': ?sessionId,
  'clientRequestId': ?clientRequestId,
  'sequence': sequence,
  'timestamp': formatRfc3339(now ?? DateTime.now()),
  'payload': payload,
});

/// [historyEpoch] 를 주면 AI 방 기능(`ai.v1`)도 알린다(§11.1).
String helloFrame({
  required String bridgeId,
  required String deviceId,
  String? historyEpoch,
  int sequence = 0,
  bool aiGroup = false,
  bool aiOrch = false,
  bool aiSched = false,
  bool aiActivity = false,
  List<String> extraCaps = const [],
}) => serverFrame('hello', {
  'deviceId': deviceId,
  'bridgeId': bridgeId,
  'protocolVersion': 1,
  'sequence': sequence,
  'historyEpoch': ?historyEpoch,
  'permissions': ['room.read', 'room.write', 'room.approve', 'room.create'],
  'capabilities': [
    'rooms.v1',
    'ssh.v1',
    'db.v1',
    'approve.v1',
    if (historyEpoch != null) 'ai.v1',
    // AI Talk 단체방(§12). ai.v1 위에서만 의미가 있다.
    if (historyEpoch != null && aiGroup) 'ai.group.v1',
    // 작업·위임(§13.1)과 스케줄(§13.6). ai.group.v1 위에서만 의미가 있다.
    if (historyEpoch != null && aiGroup && aiOrch) 'ai.orch.v1',
    if (historyEpoch != null && aiGroup && aiSched) 'ai.sched.v1',
    // lane 의 도구 목록(§12.2 `activity.watch`). ai.group.v1 위에서만 의미가 있다.
    if (historyEpoch != null && aiGroup && aiActivity) 'ai.activity.v1',
    // 그 밖(시험·개발용, 예: `browser.view.v1`).
    ...extraCaps,
  ],
});

String randomB64Url32() => base64Url
    .encode(List<int>.generate(32, (_) => _rng.nextInt(256)))
    .replaceAll('=', '');

/// `approval.challenge` payload. 원문 digest 와 형식은 §10.3 그대로다.
Map<String, Object?> challengePayload({
  required String challengeId,
  required ChallengeKind kind,
  required String bridgeId,
  required String deviceId,
  required String requestId,
  required String roomId,
  required String sessionId,
  required int generation,
  required String target,
  required String profileId,
  required String profileDigest,
  required String cwd,
  String? keyId,
  String? keyFingerprint,
  String? hostKey,
  required String text,
  String? nonce,
  required String expiresAt,
}) => {
  'v': 1,
  'challengeId': challengeId,
  'kind': kind.wire,
  'bridgeId': bridgeId,
  'deviceId': deviceId,
  'requestId': requestId,
  'roomId': roomId,
  'sessionId': sessionId,
  'generation': generation,
  'target': target,
  'profileId': profileId,
  'profileDigest': profileDigest,
  'cwd': cwd,
  'keyId': ?keyId,
  'keyFingerprint': ?keyFingerprint,
  'hostKey': ?hostKey,
  'text': text,
  'textDigest': hexDigestOf(utf8.encode(text)),
  'nonce': nonce ?? randomB64Url32(),
  'expiresAt': expiresAt,
};
