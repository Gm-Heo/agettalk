import 'dart:convert';
import 'dart:typed_data';

import 'package:agettalk/protocol/approve_v1.dart';
import 'package:agettalk/protocol/rooms.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';

String hex(List<int> b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

/// PROTOCOL.md §10.3 교차 언어 벡터 (Rust `challenge::tests::signing_input_vector`).
const vectorSha256 =
    '5e66dd522a463b408459cb1ca647c5d25c94bc22a61eb6d09120d099f68f12d5';
const vectorLength = 413;
const vectorTextDigest =
    'sha256:56e9568a063f756214288981d1d1a7eaa6bf8feb375c6e4c64a6843deadabc6e';
const vectorHostKey = 'SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE';

/// 벡터 입력을 wire 형식(`approval.challenge` payload)으로.
Map<String, Object?> vectorChallengePayload() => {
  'v': 1,
  'challengeId': 'ch-00112233445566778899aabbccddeeff',
  'kind': 'ssh.exec',
  'bridgeId': '00000000-0000-4000-8000-000000000001',
  'deviceId': 'dev-a',
  'requestId': 'req-1',
  'roomId': 'room-1',
  'sessionId': 'sess-1',
  'generation': 3,
  'target': 'support@host.example:22',
  'profileId': 'prof-1',
  'profileDigest': 'sha256:${'02' * 32}',
  'cwd': '/home/test',
  'hostKey': vectorHostKey,
  'text': 'rm -rf /tmp/x',
  'textDigest': vectorTextDigest,
  'nonce': base64Url.encode(List.filled(32, 1)).replaceAll('=', ''),
  'expiresAt': '2026-12-02T00:00:30.000Z',
};

void main() {
  group('approve-v1 signing input (§10.3 vector)', () {
    test('field-built input matches the vector byte for byte', () {
      final input = approvalSigningInput(
        ApprovalSigningFields(
          bridgeId: '00000000-0000-4000-8000-000000000001',
          deviceId: 'dev-a',
          challengeId: 'ch-00112233445566778899aabbccddeeff',
          requestId: 'req-1',
          kind: 'ssh.exec',
          roomId: 'room-1',
          sessionId: 'sess-1',
          generation: 3,
          target: 'support@host.example:22',
          profileId: 'prof-1',
          profileDigest: Uint8List.fromList(List.filled(32, 2)),
          cwd: '/home/test',
          keyId: '',
          keyFingerprint: '',
          hostKey: vectorHostKey,
          text: 'rm -rf /tmp/x',
          textDigest: decodeHexDigest(vectorTextDigest)!,
          nonce: Uint8List.fromList(List.filled(32, 1)),
          expiresAt: '2026-12-02T00:00:30.000Z',
        ),
      );
      expect(input.sublist(0, 4), [0, 0, 0, 19]);
      expect(utf8.decode(input.sublist(4, 23)), 'agettalk-approve-v1');
      expect(input.length, vectorLength);
      expect(hex(sha256.convert(input).bytes), vectorSha256);
      expect(hexDigestOf(utf8.encode('rm -rf /tmp/x')), vectorTextDigest);
    });

    test('the wire challenge decodes to the same bytes', () {
      final c = ApprovalChallenge.fromPayload(vectorChallengePayload());
      final input = approvalSigningInput(ApprovalSigningFields.fromChallenge(c));
      expect(input.length, vectorLength);
      expect(hex(sha256.convert(input).bytes), vectorSha256);
    });

    test('a textDigest that does not match the text is refused', () {
      final c = ApprovalChallenge.fromPayload(vectorChallengePayload());
      final f = ApprovalSigningFields.fromChallenge(c);
      expect(
        () => approvalSigningInput(
          ApprovalSigningFields(
            bridgeId: f.bridgeId,
            deviceId: f.deviceId,
            challengeId: f.challengeId,
            requestId: f.requestId,
            kind: f.kind,
            roomId: f.roomId,
            sessionId: f.sessionId,
            generation: f.generation,
            target: f.target,
            profileId: f.profileId,
            profileDigest: f.profileDigest,
            cwd: f.cwd,
            keyId: f.keyId,
            keyFingerprint: f.keyFingerprint,
            hostKey: f.hostKey,
            text: 'rm -rf /',
            textDigest: f.textDigest,
            nonce: f.nonce,
            expiresAt: f.expiresAt,
          ),
        ),
        throwsArgumentError,
      );
    });
  });

  test('enrollment PoP input layout and 6-digit code', () {
    final spki = Uint8List.fromList([...approvalSpkiPrefix, 4, ...List.filled(64, 9)]);
    final pop = enrollmentPopInput(
      bridgeId: '00000000-0000-4000-8000-000000000001',
      deviceId: 'dev-a',
      spkiDer: spki,
    );
    expect(pop.length, 4 + 26 + 4 + 36 + 4 + 5 + 4 + 91);
    final a = enrollmentCode(
      bridgeId: 'b',
      deviceId: 'd',
      spkiDer: spki,
      serverNonce: List.filled(32, 7),
    );
    expect(a, matches(RegExp(r'^\d{6}$')));
    expect(
      enrollmentCode(bridgeId: 'b', deviceId: 'd', spkiDer: spki, serverNonce: List.filled(32, 7)),
      a,
    );
  });
}
