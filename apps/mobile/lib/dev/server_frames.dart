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
  DateTime? now,
}) => jsonEncode({
  'protocolVersion': 1,
  'eventId': generateUuidV4(),
  'type': type,
  'roomId': ?roomId,
  'sessionId': ?sessionId,
  'clientRequestId': ?clientRequestId,
  'sequence': null,
  'timestamp': formatRfc3339(now ?? DateTime.now()),
  'payload': payload,
});

String helloFrame({required String bridgeId, required String deviceId}) =>
    serverFrame('hello', {
      'deviceId': deviceId,
      'bridgeId': bridgeId,
      'protocolVersion': 1,
      'sequence': 0,
      'permissions': ['room.read', 'room.write', 'room.approve', 'room.create'],
      'capabilities': ['rooms.v1', 'ssh.v1', 'db.v1', 'approve.v1'],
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
  'hostKey': ?hostKey,
  'text': text,
  'textDigest': hexDigestOf(utf8.encode(text)),
  'nonce': nonce ?? randomB64Url32(),
  'expiresAt': expiresAt,
};
