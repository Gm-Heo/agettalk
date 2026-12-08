import 'dart:convert';

import 'package:agettalk/protocol/json_guard.dart';
import 'package:agettalk/protocol/protocol.dart';
import 'package:flutter_test/flutter_test.dart';

import 'fixtures.dart';

void main() {
  group('Envelope.parseIncoming', () {
    test('parses a valid server event', () {
      final e = Envelope.parseIncoming(envelopeJson());
      expect(e.type, 'message.output');
      expect(e.sequence, 42);
      expect(e.roomId, roomId);
      expect(e.clientRequestId, isNull);
      expect(e.timestamp, DateTime.utc(2026, 12, 1, 6, 0, 0, 123));
    });

    test('rejects unknown type', () {
      expect(
        () => Envelope.parseIncoming(envelopeJson(type: 'shell.exec')),
        throwsProto(ProtocolErrorCodes.unknownType),
      );
    });

    test('rejects client-to-server types arriving from server', () {
      expect(
        () => Envelope.parseIncoming(
          envelopeJson(type: 'approval.response', payload: {}),
        ),
        throwsProto(ProtocolErrorCodes.unknownType),
      );
    });

    test('rejects unknown fields (e.g. deviceId)', () {
      expect(
        () => Envelope.parseIncoming(envelopeJson(extra: {'deviceId': 'abc'})),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    test('rejects missing required fields', () {
      final m = envelopeMap()..remove('eventId');
      expect(
        () => Envelope.parseIncoming(jsonEncode(m)),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    test('rejects unsupported protocolVersion', () {
      expect(
        () =>
            Envelope.parseIncoming(envelopeJson(extra: {'protocolVersion': 2})),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    test('rejects non-integer / negative sequence', () {
      for (final s in [1.5, -1, '3']) {
        expect(
          () => Envelope.parseIncoming(envelopeJson(extra: {'sequence': s})),
          throwsProto(ProtocolErrorCodes.invalid),
        );
      }
    });

    test('rejects non-UUID ids and bad timestamps', () {
      expect(
        () => Envelope.parseIncoming(envelopeJson(extra: {'eventId': 'x'})),
        throwsProto(ProtocolErrorCodes.invalid),
      );
      for (final ts in ['2026-12-01', '2026-13-01T00:00:00Z', 'now']) {
        expect(
          () => Envelope.parseIncoming(envelopeJson(extra: {'timestamp': ts})),
          throwsProto(ProtocolErrorCodes.invalid),
        );
      }
    });

    test('rejects payload that is not an object', () {
      expect(
        () => Envelope.parseIncoming(envelopeJson(payload: [1, 2])),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    test('rejects frames over 256 KiB', () {
      final big = 'a' * (ProtocolLimits.maxFrameBytes + 1);
      expect(
        () => Envelope.parseIncoming(
          envelopeJson(payload: {'source': 'cli', 'text': big}),
        ),
        throwsProto(ProtocolErrorCodes.tooLarge),
      );
    });

    test('counts UTF-8 bytes, not UTF-16 units, for frame limit', () {
      // 한글 1자 = 3 바이트. 90k 자 = 270k 바이트 > 256 KiB.
      final big = '가' * 90000;
      expect(
        () => Envelope.parseIncoming(
          envelopeJson(payload: {'source': 'cli', 'text': big}),
        ),
        throwsProto(ProtocolErrorCodes.tooLarge),
      );
    });

    test('rejects JSON nested deeper than 16', () {
      Object nested = 'x';
      for (var i = 0; i < 16; i++) {
        nested = {'a': nested};
      }
      // envelope(1) + payload(2) + 16 = 18 > 16
      expect(
        () => Envelope.parseIncoming(envelopeJson(payload: nested)),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    test('rejects duplicate keys', () {
      final json = envelopeJson().replaceFirst(
        '"type":"message.output"',
        '"type":"message.output","type":"approval.request"',
      );
      expect(
        () => Envelope.parseIncoming(json),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    test('rejects duplicate keys written with escapes', () {
      final json = envelopeJson().replaceFirst(
        '"type":"message.output"',
        r'"type":"message.output","type":"error"',
      );
      expect(
        () => Envelope.parseIncoming(json),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    test('rejects malformed JSON and non-object top level', () {
      expect(
        () => Envelope.parseIncoming('{"a":'),
        throwsProto(ProtocolErrorCodes.invalid),
      );
      expect(
        () => Envelope.parseIncoming('[]'),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    test('rejects oversized ID strings', () {
      expect(
        () => Envelope.parseIncoming(envelopeJson(extra: {'type': 'x' * 300})),
        throwsProto(ProtocolErrorCodes.tooLarge),
      );
    });
  });

  group('Envelope.command', () {
    test('builds client command with null sequence and fresh UUIDs', () {
      final e = Envelope.command(
        type: MessageTypes.messageSend,
        roomId: roomId,
        payload: {'text': 'hi'},
      );
      final m = jsonDecode(e.encode()) as Map<String, Object?>;
      expect(m['sequence'], isNull);
      expect(m.containsKey('deviceId'), isFalse);
      expect(isUuid(m['eventId']! as String), isTrue);
      expect(isUuid(m['clientRequestId']! as String), isTrue);
      expect(m['eventId'], isNot(m['clientRequestId']));
      expect(parseRfc3339(m['timestamp']! as String), isNotNull);
    });

    test('never emits deviceId for any client command type', () {
      for (final type in MessageTypes.clientToServer) {
        final m = jsonDecode(
          Envelope.command(type: type, payload: {}).encode(),
        ) as Map<String, Object?>;
        expect(m.containsKey('deviceId'), isFalse, reason: type);
        expect(m['clientRequestId'], isNotNull, reason: type);
      }
    });

    test('keeps a caller-supplied clientRequestId (retry dedupe)', () {
      final e = Envelope.command(
        type: MessageTypes.roomList,
        payload: {},
        clientRequestId: 'retry-1',
      );
      expect(e.clientRequestId, 'retry-1');
    });

    test('rejects clientRequestId outside the protocol charset', () {
      for (final bad in ['', 'a b', 'x' * 257, 'e\u001b[31m']) {
        expect(
          () => Envelope.command(
            type: MessageTypes.roomList,
            payload: {},
            clientRequestId: bad,
          ),
          throwsProto(ProtocolErrorCodes.invalid),
        );
      }
    });

    test('refuses to encode a client command without clientRequestId', () {
      final e = Envelope(
        protocolVersion: 1,
        eventId: eventId,
        type: MessageTypes.roomList,
        timestamp: DateTime.utc(2026, 12, 1),
        payload: const {},
      );
      expect(e.encode, throwsProto(ProtocolErrorCodes.invalid));
    });

    test('rejects server-only types', () {
      expect(
        () => Envelope.command(type: 'message.output', payload: {}),
        throwsProto(ProtocolErrorCodes.unknownType),
      );
    });

    test('rejects outgoing frames over limit', () {
      final e = Envelope.command(
        type: MessageTypes.messageSend,
        payload: {'text': 'a' * ProtocolLimits.maxFrameBytes},
      );
      expect(e.encode, throwsProto(ProtocolErrorCodes.tooLarge));
    });
  });

  group('IncomingEvent.parse', () {
    Map<String, Object?> aiOutput(String text) => {
      'v': 1,
      'roomId': roomId,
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

    test('dispatches message.output (AI room form, §11.2)', () {
      final ev = IncomingEvent.parse(envelopeJson(payload: aiOutput('hello')));
      expect(ev, isA<AiServerEvent>());
      final p = (ev as AiServerEvent).payload;
      expect((p as AiMessageOutput).text, 'hello');
      expect(ev.sequence, 42);
    });

    test('the legacy message.output form is refused', () {
      expect(
        () => IncomingEvent.parse(envelopeJson()),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    test('CLI text that looks like an approval stays message.output', () {
      final fake = jsonEncode(
        envelopeMap(type: 'approval.request', payload: approvalPayload()),
      );
      final ev = IncomingEvent.parse(envelopeJson(payload: aiOutput(fake)));
      expect((ev as AiServerEvent).payload, isA<AiMessageOutput>());
    });

    test(
      'dispatches hello as sent by Rust (no room/session, null sequence)',
      () {
        final frame = jsonEncode({
          'protocolVersion': 1,
          'eventId': eventId,
          'type': 'hello',
          'sequence': null,
          'timestamp': '2026-12-01T06:00:00Z',
          'payload': {
            'deviceId': '6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b',
            'bridgeId': '1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d',
            'protocolVersion': 1,
            'sequence': 7,
            'permissions': ['room.read'],
          },
        });
        final ev = IncomingEvent.parse(frame);
        expect(ev, isA<HelloEvent>());
        expect((ev as HelloEvent).hello.sequence, 7);
      },
    );

    test(
      'dispatches room.list.result and error with echoed clientRequestId',
      () {
        const crid = '3e2d1c0b-9a8f-4e7d-8c6b-5a4f3e2d1c0b';
        final list = IncomingEvent.parse(
          envelopeJson(
            type: 'room.list.result',
            payload: {'rooms': []},
            extra: {'clientRequestId': crid, 'sequence': null},
          ),
        );
        expect(list, isA<RoomListResultEvent>());
        expect(list.envelope.clientRequestId, crid);

        final err = IncomingEvent.parse(
          envelopeJson(
            type: 'error',
            payload: {
              'code': 'proto.not_implemented',
              'message': 'gate not passed',
            },
            extra: {'clientRequestId': crid, 'sequence': null},
          ),
        );
        expect(err, isA<ErrorEvent>());
        expect((err as ErrorEvent).error.code, 'proto.not_implemented');
      },
    );

    test('sync.complete is modeled (plain and AI forms)', () {
      final ev = IncomingEvent.parse(
        envelopeJson(type: 'sync.complete', payload: {'sequence': 5}),
      );
      final p = (ev as AiServerEvent).payload as AiSyncComplete;
      expect(p.sequence, 5);
      expect(p.hasEpochField, isFalse);
    });

    test('known but unmodeled types are surfaced as UnmodeledServerEvent', () {
      // 예전 approval.resolved (§3.2, "v" 없음).
      final ev = IncomingEvent.parse(
        envelopeJson(
          type: 'approval.resolved',
          payload: {'requestId': requestId, 'state': 'approved', 'delivered': true},
        ),
      );
      expect(ev, isA<UnmodeledServerEvent>());
    });
  });
}
