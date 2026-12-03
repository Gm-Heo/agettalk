import 'package:agettalk/protocol/json_guard.dart';
import 'package:agettalk/protocol/protocol.dart';
import 'package:flutter_test/flutter_test.dart';

import 'fixtures.dart' show throwsProto;

void main() {
  group('MessageOutput', () {
    test('parses cli output', () {
      final m = MessageOutput.fromPayload({
        'source': 'cli',
        'text': '<b>x</b>',
      });
      expect(m.text, '<b>x</b>');
    });

    test('rejects other sources and unknown fields', () {
      expect(
        () => MessageOutput.fromPayload({'source': 'bridge', 'text': 'x'}),
        throwsProto(ProtocolErrorCodes.invalid),
      );
      expect(
        () => MessageOutput.fromPayload({
          'source': 'cli',
          'text': 'x',
          'html': '<script>',
        }),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    test('enforces 64 KiB text limit', () {
      expect(
        () => MessageOutput.fromPayload({
          'source': 'cli',
          'text': 'a' * (ProtocolLimits.maxTextBytes + 1),
        }),
        throwsProto(ProtocolErrorCodes.tooLarge),
      );
      expect(
        MessageOutput.fromPayload({
          'source': 'cli',
          'text': 'a' * ProtocolLimits.maxTextBytes,
        }).text.length,
        ProtocolLimits.maxTextBytes,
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

    test('rejects unknown codes and fields', () {
      expect(
        () =>
            ErrorPayload.fromPayload({'code': 'auth.whatever', 'message': ''}),
        throwsProto(ProtocolErrorCodes.invalid),
      );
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
