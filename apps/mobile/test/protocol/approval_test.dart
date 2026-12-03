import 'dart:convert';

import 'package:agettalk/protocol/protocol.dart';
import 'package:flutter_test/flutter_test.dart';

import 'fixtures.dart';

void main() {
  group('ApprovalRequest', () {
    test('parses a verified request', () {
      final r = ApprovalRequest.fromPayload(approvalPayload());
      expect(r.isVerified, isTrue);
      expect(r.source, ApprovalSource.cliAdapter);
      expect(r.generation, 3);
      expect(r.options.map((o) => o.id), ['once', 'deny']);
      expect(r.expiresAt, DateTime.utc(2026, 12, 1, 6, 2));
    });

    test('parses a detected request', () {
      final r = ApprovalRequest.fromPayload(
        approvalPayload(source: 'pty_detected', level: 'detected'),
      );
      expect(r.verificationLevel, VerificationLevel.detected);
    });

    test('rejects pty_detected claiming verified', () {
      expect(
        () => ApprovalRequest.fromPayload(
          approvalPayload(source: 'pty_detected', level: 'verified'),
        ),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    test('rejects unknown source / verificationLevel', () {
      expect(
        () => ApprovalRequest.fromPayload(approvalPayload(source: 'cli')),
        throwsProto(ProtocolErrorCodes.invalid),
      );
      expect(
        () => ApprovalRequest.fromPayload(approvalPayload(level: 'trusted')),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    test('rejects empty options, duplicate ids, unknown option fields', () {
      expect(
        () => ApprovalRequest.fromPayload(
          approvalPayload(overrides: {'options': <Object>[]}),
        ),
        throwsProto(ProtocolErrorCodes.invalid),
      );
      expect(
        () => ApprovalRequest.fromPayload(
          approvalPayload(
            overrides: {
              'options': [
                {'id': 'a', 'label': 'A'},
                {'id': 'a', 'label': 'B'},
              ],
            },
          ),
        ),
        throwsProto(ProtocolErrorCodes.invalid),
      );
      expect(
        () => ApprovalRequest.fromPayload(
          approvalPayload(
            overrides: {
              'options': [
                {'id': 'a', 'label': 'A', 'bytes': 'y\n'},
              ],
            },
          ),
        ),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    test('rejects malformed actionDigest', () {
      for (final d in [
        'abc',
        'sha256:',
        'md5:${'a' * 32}',
        'sha256:${'A' * 64}',
        'sha256:${'a' * 63}',
        'sha256:${'a' * 65}',
        // base64url(nopad) 43자 형식은 더 이상 허용하지 않는다 (hex 64자로 확정).
        'sha256:VmVyaWZpZWREZW1vRGlnZXN0T25seU5vdFJlYWwtX0E',
      ]) {
        expect(
          () => ApprovalRequest.fromPayload(
            approvalPayload(overrides: {'actionDigest': d}),
          ),
          throwsProto(ProtocolErrorCodes.invalid),
        );
      }
    });

    test('rejects unknown payload fields and oversized excerpts', () {
      expect(
        () => ApprovalRequest.fromPayload(
          approvalPayload(overrides: {'autoApprove': true}),
        ),
        throwsProto(ProtocolErrorCodes.invalid),
      );
      expect(
        () => ApprovalRequest.fromPayload(
          approvalPayload(
            overrides: {'rawExcerpt': 'x' * (ProtocolLimits.maxTextBytes + 1)},
          ),
        ),
        throwsProto(ProtocolErrorCodes.tooLarge),
      );
    });

    test('rejects envelope/payload room mismatch', () {
      final frame = envelopeJson(
        type: 'approval.request',
        payload: approvalPayload(),
        extra: {'roomId': 'a1d5e9c3-6b2f-4870-9d14-e3f2a1b0c9d8'},
      );
      expect(
        () => IncomingEvent.parse(frame),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    test('dispatches approval.request via IncomingEvent', () {
      final ev = IncomingEvent.parse(
        envelopeJson(type: 'approval.request', payload: approvalPayload()),
      );
      expect(ev, isA<ApprovalRequestEvent>());
    });

    test('isExpired', () {
      final r = ApprovalRequest.fromPayload(approvalPayload());
      expect(r.isExpired(DateTime.utc(2026, 12, 1, 6, 1)), isFalse);
      expect(r.isExpired(DateTime.utc(2026, 12, 1, 6, 2)), isTrue);
    });
  });

  group('ApprovalResponse', () {
    final req = ApprovalRequest.fromPayload(approvalPayload());

    test('sends only requestId, selectedOptionId, actionDigest', () {
      final resp = ApprovalResponse.forRequest(req, 'once');
      expect(resp.toPayload(), {
        'requestId': requestId,
        'selectedOptionId': 'once',
        'actionDigest': digest,
      });
      final m = jsonDecode(
        resp.toEnvelope(roomId: roomId, sessionId: sessionId).encode(),
      ) as Map<String, Object?>;
      expect(m['type'], 'approval.response');
      expect(m['sequence'], isNull);
      expect(m.containsKey('deviceId'), isFalse);
    });

    test('rejects options not offered by the request', () {
      expect(
        () => ApprovalResponse.forRequest(req, 'always'),
        throwsArgumentError,
      );
    });
  });
}
