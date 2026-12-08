import 'package:agettalk/protocol/json_guard.dart';
import 'package:agettalk/protocol/protocol.dart';
import 'package:flutter_test/flutter_test.dart';

import 'fixtures.dart' show throwsProto;

void main() {
  // `message.output` 은 이제 §11.2 AI 방 형식만 받는다(예전 `{source, text}` 는 Rust 가 만들지
  // 않는다). 엄격성 시험은 test/protocol/ai_rooms_test.dart.
  group('AiMessageOutput', () {
    Map<String, Object?> out(String text) => {
      'v': 1,
      'roomId': 'room-1',
      'generation': 1,
      'messageId': 'm-1',
      'origin': 'cli',
      'format': 'plain',
      'text': text,
      'confidence': 'normal',
      'truncated': false,
      'masked': false,
      'screen': false,
    };

    test('keeps markup as plain text', () {
      expect(AiMessageOutput.fromPayload(out('<b>x</b>')).text, '<b>x</b>');
    });

    test('rejects the legacy form', () {
      expect(
        () => AiMessageOutput.fromPayload({'source': 'cli', 'text': 'x'}),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    test('enforces the 32 KiB block limit', () {
      expect(
        () => AiMessageOutput.fromPayload(out('a' * (AiLimits.maxOutputTextBytes + 1))),
        throwsProto(ProtocolErrorCodes.tooLarge),
      );
      expect(
        AiMessageOutput.fromPayload(out('a' * AiLimits.maxOutputTextBytes)).text.length,
        AiLimits.maxOutputTextBytes,
      );
    });
  });

  group('ErrorPayload', () {
    test('parses known codes', () {
      final e = ErrorPayload.fromPayload({
        'code': 'approval.digest_mismatch',
        'message': 'stale',
      });
      expect(e.code, 'approval.digest_mismatch');
      expect(e.message, 'stale');
    });

    test('accepts proto.duplicate and proto.not_implemented', () {
      for (final code in ['proto.duplicate', 'proto.not_implemented']) {
        expect(
          ErrorPayload.fromPayload({'code': code, 'message': ''}).code,
          code,
        );
      }
    });

    test('ErrorCodes matches the Rust ErrorCode set exactly', () {
      expect(ErrorCodes.all, {
        'auth.principal_mismatch',
        'auth.revoked',
        'auth.expired',
        'perm.denied',
        'proto.invalid',
        'proto.too_large',
        'proto.unknown_type',
        'proto.duplicate',
        'proto.not_implemented',
        'rate.limited',
        'approval.not_found',
        'approval.expired',
        'approval.stale',
        'approval.digest_mismatch',
        'approval.already_consumed',
        'approval.invalid_option',
        'room.not_found',
        'room.input_locked',
        'lease.not_held',
        'emergency.locked',
      });
    });

    test('message is required (Rust always sends {code, message})', () {
      expect(
        () => ErrorPayload.fromPayload({'code': 'perm.denied'}),
        throwsProto(ProtocolErrorCodes.invalid),
      );
      expect(
        () => ErrorPayload.fromPayload({'code': 'perm.denied', 'message': 1}),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    test('an unknown well-formed code is kept (no close); malformed codes and unknown fields are rejected', () {
      final e = ErrorPayload.fromPayload({'code': 'auth.whatever', 'message': ''});
      expect(e.code, 'auth.whatever');
      expect(e.isKnown, isFalse);
      expect(ErrorPayload.fromPayload({'code': 'perm.denied', 'message': ''}).isKnown, isTrue);
      for (final bad in ['', 'Perm.Denied', 'perm denied', 'perm.', '.perm', 'a' * 40]) {
        expect(
          () => ErrorPayload.fromPayload({'code': bad, 'message': ''}),
          throwsProto(ProtocolErrorCodes.invalid),
          reason: bad,
        );
      }
      expect(
        () => ErrorPayload.fromPayload({
          'code': 'perm.denied',
          'message': '',
          'x': 1,
        }),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });
  });

  group('HelloPayload', () {
    Map<String, Object?> hello([Map<String, Object?> o = const {}]) => {
      'deviceId': '6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b',
      'bridgeId': '1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d',
      'protocolVersion': 1,
      'sequence': 0,
      'permissions': ['room.read', 'room.approve'],
      ...o,
    };

    test('parses the Rust hello shape', () {
      final h = HelloPayload.fromPayload(hello());
      expect(h.deviceId, '6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b');
      expect(h.protocolVersion, 1);
      expect(h.sequence, 0);
      expect(h.permissions, ['room.read', 'room.approve']);
    });

    test('rejects wrong version, missing/unknown fields, bad permissions', () {
      for (final bad in <Map<String, Object?>>[
        hello({'protocolVersion': 2}),
        hello({'role': 'admin'}),
        Map.of(hello())..remove('permissions'),
        hello({
          'permissions': [1],
        }),
        hello({
          'permissions': ['room read'],
        }),
        hello({
          'permissions': ['room.read', 'room.read'],
        }),
        hello({'sequence': -1}),
        hello({'deviceId': 'not-a-uuid'}),
      ]) {
        expect(
          () => HelloPayload.fromPayload(bad),
          throwsProto(ProtocolErrorCodes.invalid),
        );
      }
    });
  });

  group('RoomListResult', () {
    test('parses the empty list Rust currently sends', () {
      expect(RoomListResult.fromPayload({'rooms': []}).rooms, isEmpty);
    });

    test('rejects room entries (shape not yet defined) and unknown fields', () {
      expect(
        () => RoomListResult.fromPayload({
          'rooms': [
            {'id': 'x'},
          ],
        }),
        throwsProto(ProtocolErrorCodes.invalid),
      );
      expect(
        () => RoomListResult.fromPayload({'rooms': [], 'x': 1}),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });
  });

  group('json_guard helpers', () {
    test('utf8ByteLength', () {
      expect(utf8ByteLength('abc'), 3);
      expect(utf8ByteLength('가'), 3);
      expect(utf8ByteLength('😀'), 4);
      expect(utf8ByteLength('é'), 2);
    });

    test('parseRfc3339', () {
      expect(
        parseRfc3339('2026-12-01T06:00:00+09:00'),
        DateTime.utc(2026, 11, 30, 21),
      );
      expect(parseRfc3339('2026-12-01T06:00:00.123456789Z'), isNotNull);
      expect(parseRfc3339('2026-12-01 06:00:00Z'), isNull);
      expect(parseRfc3339('2026-12-01T25:00:00Z'), isNull);
      expect(parseRfc3339('2026-12-01T06:00:00'), isNull);
    });
  });
}
