import 'dart:convert';

import 'package:agettalk/dev/server_frames.dart';
import 'package:agettalk/protocol/protocol.dart';
import 'package:flutter_test/flutter_test.dart';

import 'approve_v1_test.dart' show vectorChallengePayload;
import 'fixtures.dart' show throwsProto;

/// §10.5 이벤트마다 올바른 payload 하나와 선택 필드 목록.
final Map<String, (Map<String, Object?>, Set<String>)> validEvents = {
  'room.state': (
    {
      'v': 1,
      'roomId': 'room-1',
      'kind': 'ssh',
      'name': 'app',
      'envLabel': 'prod',
      'profileId': 'prof-1',
      'target': 'support@host.example:22',
      'state': 'connected',
      'remainingMs': 1000,
      'cwd': '/home/test',
    },
    {'remainingMs', 'cwd'},
  ),
  'connection.state': (
    {'v': 1, 'roomId': 'r', 'sessionId': 's', 'generation': 1, 'state': 'hostkey_check'},
    <String>{},
  ),
  'hostkey.pending': (
    {'v': 1, 'roomId': 'r', 'algorithm': 'ssh-ed25519', 'fingerprint': vectorHostKeyFp},
    <String>{},
  ),
  'secret.request': (
    {
      'v': 1,
      'roomId': 'r',
      'attemptId': 'att-1',
      'fields': [
        {'field': 'sshPassword', 'prompt': 'sshPassword', 'echo': false},
      ],
    },
    <String>{},
  ),
  'session.expiring': (
    {'v': 1, 'roomId': 'r', 'sessionId': 's', 'remainingMs': 60000},
    <String>{},
  ),
  'session.ended': (
    {'v': 1, 'roomId': 'r', 'sessionId': 's', 'reason': 'idle_timeout'},
    <String>{},
  ),
  'cwd.updated': ({'v': 1, 'roomId': 'r', 'path': '/srv', 'verified': true}, <String>{}),
  'command.prepared': (
    {'v': 1, 'roomId': 'r', 'requestId': 'req-1', 'policy': 'approval_required'},
    <String>{},
  ),
  'approval.challenge': (vectorChallengePayload(), {'keyId'}),
  'command.state': (
    {
      'v': 1,
      'roomId': 'r',
      'requestId': 'req-1',
      'state': 'failed',
      'exitCode': -1,
      'error': 'db.error',
    },
    {'exitCode', 'error'},
  ),
  'output.chunk': (
    {'v': 1, 'roomId': 'r', 'requestId': 'q', 'stream': 'stderr', 'text': 'x', 'seq': 0},
    <String>{},
  ),
  'log.batch': (
    {'v': 1, 'roomId': 'r', 'subscriptionId': 'sub', 'requestId': 'q', 'lines': ['a', 'b'], 'seq': 2},
    <String>{},
  ),
  'stream.gap': (
    {'v': 1, 'roomId': 'r', 'requestId': 'q', 'fromSeq': 1, 'toSeq': 3, 'droppedBytes': 30},
    {'requestId'},
  ),
  'log.state': (
    {'v': 1, 'roomId': 'r', 'requestId': 'q', 'subscriptionId': 'logf-1', 'state': 'stopped', 'reason': 'revoked'},
    {'subscriptionId'},
  ),
  'result.truncated': (
    {'v': 1, 'roomId': 'r', 'requestId': 'q', 'reason': 'rows'},
    <String>{},
  ),
  'sftp.list': (
    {
      'v': 1,
      'roomId': 'r',
      'path': '/srv',
      'entries': [
        {'name': 'a', 'kind': 'file', 'size': 1, 'mtime': 2},
      ],
      'truncated': false,
    },
    <String>{},
  ),
  'db.result.schema': (
    {
      'v': 1,
      'roomId': 'r',
      'requestId': 'q',
      'columns': [
        {'name': 'id', 'type': 'BIGINT'},
      ],
    },
    <String>{},
  ),
  'db.result.rows': (
    {
      'v': 1,
      'roomId': 'r',
      'requestId': 'q',
      'rows': [
        [
          {'t': 'null'},
          {'t': 'str', 'v': '', 'len': 0, 'trunc': false},
          {'t': 'int', 'v': '0'},
          {'t': 'bool', 'v': 'false'},
          {'t': 'bytes', 'len': 10},
          {'t': 'other', 'v': 'money', 'len': 8},
        ],
      ],
      'seq': 0,
    },
    <String>{},
  ),
  'db.result.done': (
    {'v': 1, 'roomId': 'r', 'requestId': 'q', 'rowCount': 1, 'affected': 0, 'elapsedMs': 5},
    {'affected'},
  ),
  'query.unsupported': (
    {'v': 1, 'roomId': 'r', 'suggestions': ['테이블 목록 보여줘']},
    <String>{},
  ),
  'approvalKey.pending': (
    {
      'v': 1,
      'enrollmentId': 'enr-1',
      'serverNonce': 'A' * 43,
      'fingerprint': 'sha256:${'A' * 43}',
    },
    <String>{},
  ),
  'approvalKey.status': (
    {'v': 1, 'fingerprint': 'sha256:${'A' * 43}', 'status': 'approved'},
    <String>{},
  ),
  'room.deleted': ({'v': 1, 'roomId': 'r'}, <String>{}),
  'profile.list.result': (
    {
      'v': 1,
      'items': [
        {
          'profileId': 'prof-1',
          'name': 'shop',
          'kind': 'db',
          'dialect': 'mysql',
          'envLabel': 'dev',
          'display': 'ro@127.0.0.1:3306/shop',
        },
      ],
    },
    <String>{},
  ),
};

const vectorHostKeyFp = 'SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE';

RoomPayload decode(String type, Map<String, Object?> payload) {
  final ev = IncomingEvent.parse(serverFrame(type, payload));
  expect(ev, isA<RoomServerEvent>(), reason: type);
  return (ev as RoomServerEvent).payload;
}

void main() {
  group('strict decoding of §10.5 events', () {
    test('every room event type is covered', () {
      expect(
        validEvents.keys.toSet()..add('room.list.result'),
        containsAll(MessageTypes.serverToClient.where(
          (t) => const {
            'room.state', 'connection.state', 'hostkey.pending', 'secret.request',
            'session.expiring', 'session.ended', 'cwd.updated', 'command.prepared',
            'approval.challenge', 'command.state', 'output.chunk', 'log.batch',
            'stream.gap', 'log.state', 'result.truncated', 'sftp.list', 'db.result.schema',
            'db.result.rows', 'db.result.done', 'query.unsupported',
            'approvalKey.pending', 'approvalKey.status', 'room.deleted',
            'profile.list.result',
          }.contains(t),
        )),
      );
    });

    for (final MapEntry(key: type, value: (payload, optional)) in validEvents.entries) {
      test('$type: accepts valid, refuses unknown and missing fields', () {
        decode(type, payload);
        expect(
          () => IncomingEvent.parse(serverFrame(type, {...payload, 'extra': 1})),
          throwsProto(ProtocolErrorCodes.invalid),
          reason: 'unknown field',
        );
        for (final k in payload.keys) {
          final without = Map.of(payload)..remove(k);
          if (optional.contains(k)) {
            decode(type, without);
          } else {
            expect(
              () => IncomingEvent.parse(serverFrame(type, without)),
              throwsA(isA<ProtocolException>()),
              reason: 'missing $k',
            );
          }
          expect(
            () => IncomingEvent.parse(serverFrame(type, {...payload, k: [1]})),
            throwsA(isA<ProtocolException>()),
            reason: 'wrong type $k',
          );
          // §10.5: 선택 필드도 생략만 허용하고 JSON null 은 거부한다.
          expect(
            () => IncomingEvent.parse(serverFrame(type, {...payload, k: null})),
            throwsProto(ProtocolErrorCodes.invalid),
            reason: 'explicit null $k',
          );
        }
        for (final k in optional) {
          if (payload.containsKey(k)) continue;
          expect(
            () => IncomingEvent.parse(serverFrame(type, {...payload, k: null})),
            throwsProto(ProtocolErrorCodes.invalid),
            reason: 'explicit null optional $k',
          );
        }
        expect(
          () => IncomingEvent.parse(serverFrame(type, {...payload, 'v': 2})),
          throwsProto(ProtocolErrorCodes.invalid),
        );
      });
    }

    test('profile.list.result items are strict', () {
      final item = {
        'profileId': 'prof-1',
        'name': 'shop',
        'kind': 'db',
        'display': 'ro@h:1/shop',
      };
      for (final bad in [
        {...item, 'tlsAnchor': 'AAAA'},
        {...item, 'kind': 'ai'},
        {...item, 'dialect': 'sqlite'},
        {...item, 'envLabel': 'staging'},
        {...item}..remove('display'),
      ]) {
        expect(
          () => decode('profile.list.result', {'v': 1, 'items': [bad]}),
          throwsA(isA<ProtocolException>()),
          reason: '$bad',
        );
      }
      expect(
        () => decode('profile.list.result', {'v': 1, 'items': [item, item]}),
        throwsA(isA<ProtocolException>()),
        reason: 'duplicate profileId',
      );
      expect(RoomCommands.profileList().payload, isEmpty);
      expect(RoomCommands.profileList().type, 'profile.list');
    });

    test('int and dec cells must be numbers in the Bridge formats', () {
      Map<String, Object?> rows(Map<String, Object?> cell) => {
        'v': 1, 'roomId': 'r', 'requestId': 'q', 'rows': [[cell]], 'seq': 0,
      };
      for (final v in ['0', '-12', '0042', '18446744073709551615']) {
        decode('db.result.rows', rows({'t': 'int', 'v': v}));
      }
      for (final v in ['12.50', '-0.000', '0.1', '1e300', '1.5E-7', '.5', '-Infinity', 'Infinity', 'NaN', '-0']) {
        decode('db.result.rows', rows({'t': 'dec', 'v': v}));
      }
      for (final (t, v) in [
        ('int', ''), ('int', '1.0'), ('int', '+1'), ('int', '١٢'), ('int', '1 '), ('int', 'abc'),
        ('dec', ''), ('dec', '1..2'), ('dec', '1e'), ('dec', 'inf'), ('dec', '1,5'), ('dec', '12\u{202E}'),
        ('int', '1' * 1025),
      ]) {
        expect(
          () => decode('db.result.rows', rows({'t': t, 'v': v})),
          throwsProto(ProtocolErrorCodes.invalid),
          reason: '$t "$v"',
        );
      }
    });

    test('masked cells carry nothing; masked columns and export flags parse (L7, L8)', () {
      Map<String, Object?> rows(Map<String, Object?> cell) => {
        'v': 1, 'roomId': 'r', 'requestId': 'q', 'rows': [[cell]], 'seq': 0,
      };
      final r = decode('db.result.rows', rows({'t': 'masked'})) as DbResultRowsPayload;
      expect(r.rows.single.single.tag, DbCellTag.masked);
      expect(r.rows.single.single.v, isNull);
      for (final extra in [
        {'v': 'x'}, {'len': 3}, {'trunc': false},
      ]) {
        expect(
          () => decode('db.result.rows', rows({'t': 'masked', ...extra})),
          throwsProto(ProtocolErrorCodes.invalid),
          reason: '$extra',
        );
      }
      final s = decode('db.result.schema', {
        'v': 1, 'roomId': 'r', 'requestId': 'q',
        'columns': [
          {'name': 'id', 'type': 'BIGINT'},
          {'name': 'password', 'type': 'VARCHAR', 'masked': true},
        ],
      }) as DbResultSchemaPayload;
      expect([for (final c in s.columns) c.masked], [false, true]);
      expect(s.export, isFalse);
      final e = decode('db.result.schema', {
        'v': 1, 'roomId': 'r', 'requestId': 'q', 'export': true,
        'columns': [{'name': 'id', 'type': 'BIGINT'}],
      }) as DbResultSchemaPayload;
      expect(e.export, isTrue);
    });

    test('envelope sessionId must match the payload sessionId', () {
      final payload = validEvents['connection.state']!.$1;
      IncomingEvent.parse(serverFrame('connection.state', payload, sessionId: 's'));
      expect(
        () => IncomingEvent.parse(serverFrame('connection.state', payload, sessionId: 'other')),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    test('nested objects refuse unknown fields', () {
      final p = validEvents['secret.request']!.$1;
      expect(
        () => decode('secret.request', {
          ...p,
          'fields': [
            {'field': 'sshPassword', 'prompt': 'x', 'echo': false, 'value': 'x'},
          ],
        }),
        throwsProto(ProtocolErrorCodes.invalid),
      );
      final rows = validEvents['db.result.rows']!.$1;
      expect(
        () => decode('db.result.rows', {
          ...rows,
          'rows': [
            [
              {'t': 'null', 'v': 'NULL'},
            ],
          ],
        }),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    test('approval.challenge checks digest, kind rules and formats', () {
      final c = vectorChallengePayload();
      for (final bad in <Map<String, Object?>>[
        {...c, 'text': 'rm -rf /'}, // digest mismatch
        {...c, 'kind': 'ssh.connect'}, // connect with text
        {...c, 'kind': 'db.query', 'hostKey': null}, // DB with cwd
        {...c, 'nonce': 'AQ'},
        {...c, 'expiresAt': '2026-12-02T00:00:30Z'},
        {...c, 'profileDigest': 'sha256:${'0' * 63}'},
        {...c, 'hostKey': 'SHA256:short'},
        {...c}..remove('hostKey'), // SSH without host key
        {...c, 'kind': 'ssh.forward'},
      ]) {
        bad.removeWhere((_, v) => v == null);
        expect(() => ApprovalChallenge.fromPayload(bad), throwsA(isA<ProtocolException>()));
      }
    });

    test('room ids that are not UUIDs pass the envelope (room-<hex>)', () {
      final ev = IncomingEvent.parse(
        serverFrame('room.state', {
          ...validEvents['room.state']!.$1,
          'roomId': 'room-0123456789abcdef0123456789abcdef',
        }, roomId: 'room-0123456789abcdef0123456789abcdef'),
      );
      expect(ev, isA<RoomServerEvent>());
      expect(
        () => IncomingEvent.parse(
          serverFrame('room.state', validEvents['room.state']!.$1, roomId: 'room-2'),
        ),
        throwsProto(ProtocolErrorCodes.invalid),
        reason: 'envelope roomId differs from payload',
      );
    });

    test('hello capabilities and room error codes', () {
      final h = HelloPayload.fromPayload({
        'deviceId': '6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b',
        'bridgeId': '00000000-0000-4000-8000-000000000001',
        'protocolVersion': 1,
        'sequence': 0,
        'permissions': [],
        'capabilities': ['rooms.v1', 'ssh.v1', 'db.v1', 'approve.v1'],
      });
      expect(h.supportsRooms, isTrue);
      for (final code in ['hostkey.unknown', 'auth.remote_failed', 'room.busy', 'internal']) {
        expect(ErrorPayload.fromPayload({'code': code, 'message': code}).code, code);
      }
      // A well-formed but unknown code is kept (shown generically), never fatal.
      final unknown = ErrorPayload.fromPayload({'code': 'remote.whatever', 'message': ''});
      expect(unknown.isKnown, isFalse);
      // A malformed code is still refused.
      expect(
        () => ErrorPayload.fromPayload({'code': 'Remote Whatever', 'message': ''}),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });
  });

  group('client commands (§10.2)', () {
    Map<String, Object?> payloadOf(Envelope e) =>
        (jsonDecode(e.encode()) as Map<String, Object?>)['payload']! as Map<String, Object?>;

    test('room.create carries only profileId, name and strict', () {
      expect(payloadOf(RoomCommands.create(profileId: 'prof-1', name: 'app')), {
        'profileId': 'prof-1',
        'name': 'app',
      });
      expect(
        payloadOf(RoomCommands.create(profileId: 'prof-1', name: 'app', strict: true)),
        {'profileId': 'prof-1', 'name': 'app', 'strict': true},
      );
      expect(
        () => RoomCommands.create(profileId: 'a b', name: 'app'),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    test('room commands put roomId in the payload only', () {
      final e = RoomCommands.connect('room-1');
      final m = jsonDecode(e.encode()) as Map<String, Object?>;
      expect(m['roomId'], isNull);
      expect(m['payload'], {'roomId': 'room-1'});
      expect(m['clientRequestId'], isNotNull);
    });

    test('@c detection matches the Rust table', () {
      const table = <String, String?>{
        '@c ls -al': 'ls -al',
        '@c\nls': 'ls',
        '@c  ls': ' ls',
        '@c SELECT 1;\n': 'SELECT 1;\n',
        '@cat /etc/passwd': null,
        '@c': null,
        '@c\tls': null,
        '@c\r\nls': null,
        '@C ls': null,
        ' @c ls': null,
        '\u{feff}@c ls': null,
        '＠c ls': null,
        '@с ls': null,
        '@c\u{00a0}ls': null,
        'please @c ls': null,
        '```\n@c ls\n```': null,
        '': null,
      };
      table.forEach((text, want) => expect(directCommand(text), want, reason: text));
      expect(payloadOf(RoomCommands.input('r', '@c ls'))['mode'], 'direct');
      expect(payloadOf(RoomCommands.input('r', '파일목록 보여줘'))['mode'], 'query');
      expect(() => RoomCommands.input('r', '@c \n'), throwsA(isA<ProtocolException>()));
    });

    test('secret.submit frame: one value, never in errors', () {
      final s = SecretSubmitFrame.encode(
        attemptId: 'att-1',
        field: 'sshPassword',
        value: 'hunter2-value',
      );
      final m = jsonDecode(s.frame) as Map<String, Object?>;
      expect(m['type'], 'secret.submit');
      expect(m['payload'], {'attemptId': 'att-1', 'field': 'sshPassword', 'value': 'hunter2-value'});
      try {
        SecretSubmitFrame.encode(attemptId: 'att-1', field: 'sshPassword', value: 'S' * 1025);
        fail('should refuse');
      } on ProtocolException catch (e) {
        expect(e.toString(), isNot(contains('SSSS')));
      }
    });
  });
  group('SSH/DB gaps L9/L10/L2', () {
    test('room.state.readOnly (L9) is an optional boolean', () {
      final base = validEvents['room.state']!.$1;
      expect(RoomStateInfo.fromPayload({...base, 'kind': 'db', 'readOnly': true}).readOnly, isTrue);
      expect(RoomStateInfo.fromPayload(base).readOnly, isNull);
      expect(
        () => RoomStateInfo.fromPayload({...base, 'readOnly': 'yes'}),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    test('command.state.errorDetail (L10): a bare code with an error only', () {
      final base = validEvents['command.state']!.$1;
      for (final d in ['mysql:1146', 'sqlstate:42P01', 'ora:942']) {
        expect(CommandStatePayload.fromPayload({...base, 'errorDetail': d}).errorDetail, d);
      }
      for (final bad in ['mysql:', 'Table x doesnt exist', 'sqlstate:42p01', 'ora:942 x', 'pg:1']) {
        expect(
          () => CommandStatePayload.fromPayload({...base, 'errorDetail': bad}),
          throwsProto(ProtocolErrorCodes.invalid),
          reason: bad,
        );
      }
      expect(
        () => CommandStatePayload.fromPayload({
          ...({...base}..remove('error')),
          'errorDetail': 'mysql:1',
        }),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    test('error.detail (L10) only on db.* codes; db.timeout is known', () {
      final e = ErrorPayload.fromPayload({'code': 'db.error', 'message': 'db.error', 'detail': 'ora:1017'});
      expect(e.detail, 'ora:1017');
      expect(ErrorPayload.fromPayload({'code': 'db.timeout', 'message': ''}).code, 'db.timeout');
      expect(
        () => ErrorPayload.fromPayload({'code': 'room.busy', 'message': '', 'detail': 'mysql:1'}),
        throwsProto(ProtocolErrorCodes.invalid),
      );
      expect(
        () => ErrorPayload.fromPayload({'code': 'db.error', 'message': '', 'detail': 'secret value'}),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    test('keyboard-interactive fields kbd-r-i (L2)', () {
      expect(SecretFieldNames.isKnown('kbd-1-1'), isTrue);
      expect(SecretFieldNames.isKnown('kbd-4-4'), isTrue);
      expect(SecretFieldNames.isKnown('kbd-5-1'), isFalse);
      expect(SecretFieldNames.isKnown('kbd-1-0'), isFalse);
    });
  });
}
