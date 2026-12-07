// 교차 언어 approve-v1 벡터 (docs/security/approve-v1-vectors.json, S10). Kotlin·Swift 시험도
// 같은 파일을 읽는다. 서명 입력을 한 비트도 바꾸지 않았는지 확인한다.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:agettalk/protocol/approve_v1.dart';
import 'package:agettalk/protocol/rooms.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';

String _hex(List<int> b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

Uint8List _unhex(String s) => Uint8List.fromList([
  for (var i = 0; i < s.length; i += 2)
    int.parse(s.substring(i, i + 2), radix: 16),
]);

List<Map<String, Object?>> _vectors() {
  // `flutter test` 의 작업 폴더는 apps/mobile 이다.
  final f = File('../../docs/security/approve-v1-vectors.json');
  final doc = jsonDecode(f.readAsStringSync()) as Map<String, Object?>;
  if (doc['format'] != 'approve-v1') throw StateError('not approve-v1');
  return (doc['vectors']! as List).cast<Map<String, Object?>>();
}

/// 벡터를 서버가 보내는 `approval.challenge` payload 로. 빈 keyId·hostKey 는 와이어에 없다.
Map<String, Object?> _wire(Map<String, Object?> v) {
  final e = v['expect']! as Map<String, Object?>;
  return {
    'v': 1,
    'challengeId': v['challengeId'],
    'kind': v['kind'],
    'bridgeId': v['bridgeId'],
    'deviceId': v['deviceId'],
    'requestId': v['requestId'],
    'roomId': v['roomId'],
    'sessionId': v['sessionId'],
    'generation': v['generation'],
    'target': v['target'],
    'profileId': v['profileId'],
    'profileDigest': 'sha256:${v['profileDigestHex']}',
    'cwd': v['cwd'],
    if ((v['keyId']! as String).isNotEmpty) 'keyId': v['keyId'],
    if ((v['hostKey']! as String).isNotEmpty) 'hostKey': v['hostKey'],
    'text': v['text'],
    'textDigest': e['textDigest'],
    'nonce': base64Url
        .encode(_unhex(v['nonceHex']! as String))
        .replaceAll('=', ''),
    'expiresAt': v['expiresAt'],
  };
}

void main() {
  final vectors = _vectors();

  test('the file has the five kinds of S10', () {
    expect(vectors.map((v) => v['kind']).toList(), [
      'ssh.exec',
      'ssh.connect',
      'db.connect',
      'db.query',
      'ai.approve',
    ]);
  });

  for (final v in vectors) {
    final e = v['expect']! as Map<String, Object?>;
    group(v['name']! as String, () {
      test('fields -> signing input matches byte for byte', () {
        final input = approvalSigningInput(
          ApprovalSigningFields(
            bridgeId: v['bridgeId']! as String,
            deviceId: v['deviceId']! as String,
            challengeId: v['challengeId']! as String,
            requestId: v['requestId']! as String,
            kind: v['kind']! as String,
            roomId: v['roomId']! as String,
            sessionId: v['sessionId']! as String,
            generation: v['generation']! as int,
            target: v['target']! as String,
            profileId: v['profileId']! as String,
            profileDigest: _unhex(v['profileDigestHex']! as String),
            cwd: v['cwd']! as String,
            keyId: v['keyId']! as String,
            hostKey: v['hostKey']! as String,
            text: v['text']! as String,
            textDigest: _unhex((e['textDigest']! as String).substring(7)),
            nonce: _unhex(v['nonceHex']! as String),
            expiresAt: v['expiresAt']! as String,
          ),
        );
        expect(input.length, e['length']);
        expect(_hex(sha256.convert(input).bytes), e['sha256']);
        expect(_hex(input), e['hex']);
        expect(hexDigestOf(utf8.encode(v['text']! as String)), e['textDigest']);
      });

      test('wire challenge -> fromChallenge gives the same bytes', () {
        final c = ApprovalChallenge.fromPayload(_wire(v));
        expect(c.kind.wire, v['kind']);
        final input = approvalSigningInput(
          ApprovalSigningFields.fromChallenge(c),
        );
        expect(_hex(input), e['hex']);
      });
    });
  }

  test('ai.approve with a keyId or hostKey on the wire is rejected', () {
    final ai = vectors.firstWhere((v) => v['kind'] == 'ai.approve');
    for (final extra in [
      {'keyId': 'key-1'},
      {'hostKey': 'SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE'},
    ]) {
      expect(
        () => ApprovalChallenge.fromPayload({..._wire(ai), ...extra}),
        throwsA(anything),
      );
    }
  });
}
