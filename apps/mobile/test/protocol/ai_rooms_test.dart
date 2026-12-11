// AI 방 프로토콜 (PROTOCOL.md §11) 엄격 파서와 명령 빌더 (S10).
import 'dart:convert';

import 'package:agettalk/dev/dev_fake_ai.dart' show aiStatePayload;
import 'package:agettalk/dev/server_frames.dart';
import 'package:agettalk/protocol/json_guard.dart';
import 'package:agettalk/protocol/protocol.dart';
import 'package:agettalk/ui/ai_text.dart' show aiReasonLabel;
import 'package:agettalk/ui/talk_text.dart' show talkDeliveryReasonLabel;
import 'package:flutter_test/flutter_test.dart';

import 'fixtures.dart' show throwsProto;

const room = 'room-ai-1';
const epoch = '0123456789abcdef0123456789abcdef';
const digest =
    'sha256:576dd8416de5619ea001d9662291d62444d1292a38e96956bc4651c01f14bca1';

AiPayload ai(String type, Map<String, Object?> payload, {String? roomId}) {
  final ev = IncomingEvent.parse(serverFrame(type, payload, roomId: roomId));
  if (ev is! AiServerEvent) throw StateError('not an AI event: $ev');
  return ev.payload;
}

Map<String, Object?> state({String phase = 'active'}) => aiStatePayload(
  roomId: room,
  name: 'AI 작업',
  phase: phase,
  generation: 2,
  sessionId: 'sess-2',
);

Map<String, Object?> output([String text = 'hi']) => {
  'v': 1,
  'roomId': room,
  'generation': 2,
  'messageId': 'm-1',
  'origin': 'cli',
  'format': 'plain',
  'text': text,
  'confidence': 'normal',
  'truncated': false,
  'masked': false,
  'screen': false,
};

Map<String, Object?> detected({Map<String, Object?> over = const {}}) => {
  'v': 1,
  'roomId': room,
  'requestId': 'ir-1',
  'sessionId': 'sess-2',
  'generation': 2,
  'source': 'pty_detected',
  'verificationLevel': 'detected',
  'kind': 'yes_no',
  'title': 'Overwrite? [y/N]',
  'rawExcerpt': 'Working...\nOverwrite? [y/N]',
  'options': [
    {'id': 'yes', 'label': 'y'},
    {'id': 'no', 'label': 'N'},
  ],
  'screenDigest': digest,
  'actionDigest': digest,
  'expiresAt': '2026-12-07T00:05:00Z',
  'signOptions': ['yes'],
  ...over,
};

/// type → (유효 payload, 생략 가능한 키, JSON null 이 허용되는 키).
final Map<String, (Map<String, Object?>, Set<String>, Set<String>)> valid = {
  'room.state': (state(), {'historyUnavailable'}, {'sessionId', 'profileName'}),
  'message.accepted': (
    {
      'v': 1,
      'roomId': room,
      'messageId': 'm-1',
      'state': 'failed',
      'reason': 'exited',
      'duplicate': false,
    },
    {'reason'},
    {},
  ),
  'room.create.failed': (
    {
      'v': 1,
      'roomId': room,
      'stage': 'starting',
      'code': 'exec.spawn_failed',
      'osCode': 2,
      'exitCode': 1,
    },
    {'osCode', 'exitCode'},
    {},
  ),
  'message.user': (
    {
      'v': 1,
      'roomId': room,
      'messageId': 'm-1',
      'deviceId': 'dev-a',
      'clientRequestId': 'c-1',
      'text': 'hello',
    },
    {},
    {},
  ),
  'message.delivery': (
    {
      'v': 1,
      'roomId': room,
      'messageId': 'm-1',
      'state': 'failed',
      'reason': 'lease_lost',
    },
    {'reason'},
    {},
  ),
  'message.delta': (
    {
      'v': 1,
      'roomId': room,
      'generation': 2,
      'messageId': 'm-1',
      'text': 'ab',
      'replaceFrom': 0,
    },
    {},
    {},
  ),
  'message.output': (output(), {}, {}),
  'screen.snapshot': (
    {
      'v': 1,
      'roomId': room,
      'generation': 2,
      'rev': 4,
      'rows': [
        {'i': 0, 'text': '\$ ls'},
        {'i': 1, 'text': '', 'masked': true},
      ],
      'cursor': {'row': 1, 'col': 0},
      'alt': false,
    },
    {},
    {},
  ),
  'room.activity': (
    {'v': 1, 'roomId': room, 'state': 'quiet', 'sinceMs': 1200},
    {},
    {},
  ),
  'interaction.detected': (detected(), {}, {'sessionId'}),
  'interaction.resolved': (
    {
      'v': 1,
      'roomId': room,
      'requestId': 'ir-1',
      'state': 'consumed',
      'deviceId': 'dev-a',
      'optionId': 'yes',
    },
    {},
    {},
  ),
  'approval.resolved': (
    {
      'v': 1,
      'roomId': room,
      'requestId': 'ir-1',
      'optionId': 'yes',
      'state': 'consumed',
    },
    {},
    {},
  ),
  'lease.lost': (
    {'v': 1, 'roomId': room, 'byDeviceName': 'iPad'},
    {'byDeviceName'},
    {},
  ),
  'session.ended': (
    {
      'v': 1,
      'roomId': room,
      'generation': 2,
      'sessionId': 'sess-2',
      'reason': 'exited',
      'exitCode': 0,
    },
    {'exitCode'},
    {'sessionId'},
  ),
  'room.history_cleared': ({'v': 1, 'roomId': room}, {}, {}),
  'history.clear.result': ({'v': 1, 'roomId': room}, {}, {}),
  'history.unavailable': (
    {'v': 1, 'roomId': room, 'code': 'history.unavailable'},
    {},
    {},
  ),
  'stream.gap': (
    {
      'v': 1,
      'roomId': room,
      'generation': 2,
      'reason': 'output_limit',
      'droppedBytes': 4096,
      'messageIds': ['m-1'],
    },
    {},
    {},
  ),
  'history.page.result': (
    {
      'v': 1,
      'roomId': room,
      'events': [
        {
          'seq': 3,
          'type': 'message.output',
          'timestamp': '2026-12-07T00:00:00Z',
          'payload': output(),
        },
      ],
      'more': true,
    },
    {},
    {},
  ),
  'sync.snapshot': (
    {
      'v': 1,
      'sequence': 10,
      'historyEpoch': epoch,
      'gap': true,
      'rooms': [
        {
          'roomId': room,
          'state': state(),
          'events': <Object?>[],
          'more': false,
          'history': 'ok',
        },
      ],
    },
    {'historyEpoch'},
    {'historyEpoch'},
  ),
  'sync.complete': (
    {'sequence': 10, 'historyEpoch': epoch, 'historyUnavailable': <String>[]},
    {'historyEpoch', 'historyUnavailable'},
    {'historyEpoch'},
  ),
  'sync.gap': ({'v': 1, 'fromSequence': 3, 'toSequence': 5}, {}, {}),
};

void main() {
  group('strict decoding of §11 events', () {
    test(
      'every AI server type the Rust bridge emits is listed and covered',
      () {
        for (final t in valid.keys) {
          expect(MessageTypes.serverToClient, contains(t), reason: t);
        }
      },
    );

    for (final MapEntry(key: type, value: (payload, optional, nullable))
        in valid.entries) {
      test('$type: valid, unknown/missing/wrong-type/null fields', () {
        ai(type, payload);
        expect(
          () => ai(type, {...payload, 'extra': 1}),
          throwsProto(ProtocolErrorCodes.invalid),
          reason: 'unknown field',
        );
        for (final k in payload.keys) {
          final without = Map.of(payload)..remove(k);
          if (optional.contains(k)) {
            ai(type, without);
          } else if (!(type == 'approval.resolved' && k == 'v')) {
            expect(
              () => ai(type, without),
              throwsA(anything),
              reason: 'missing $k',
            );
          }
          if (type == 'history.page.result' && k == 'events') {
            // 목록 안의 틀린 이벤트 하나는 그 자리만 건너뛴다(S10 리뷰).
            final p = ai(type, {
              ...payload,
              k: [1],
            }) as AiHistoryPageResult;
            expect(p.events, isEmpty);
            expect(p.skippedAt, [0]);
          } else {
            expect(
              () => ai(type, {
                ...payload,
                k: [1],
              }),
              throwsA(anything),
              reason: 'wrong type $k',
            );
          }
          if (nullable.contains(k)) {
            ai(type, {...payload, k: null});
          } else {
            expect(
              () => ai(type, {...payload, k: null}),
              throwsA(anything),
              reason: 'null $k',
            );
          }
        }
        if (payload.containsKey('v')) {
          expect(() => ai(type, {...payload, 'v': 2}), throwsA(anything));
        }
      });
    }

    test('envelope roomId must equal payload roomId', () {
      ai('message.output', output(), roomId: room);
      expect(
        () => ai('message.output', output(), roomId: 'other'),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });
  });

  group('room.state', () {
    test('parses the AI form; SSH/DB form still goes to RoomServerEvent', () {
      final s = ai('room.state', state()) as AiRoomState;
      expect(s.phase, AiPhase.active);
      expect(s.lease.mine, isTrue);
      expect(s.historyUnavailable, isNull);
      final ssh = IncomingEvent.parse(
        serverFrame('room.state', {
          'v': 1,
          'roomId': 'r',
          'kind': 'ssh',
          'name': 'n',
          'envLabel': 'dev',
          'profileId': 'p',
          'target': 't',
          'state': 'none',
        }),
      );
      expect(ssh, isA<RoomServerEvent>());
    });

    test('lease, access, phase and kind are closed sets', () {
      for (final bad in [
        {...state(), 'access': 'full'},
        {...state(), 'phase': 'running'},
        {
          ...state(),
          'lease': {'mine': true, 'holderName': 'x'},
        },
        {
          ...state(),
          'lease': {'mine': false, 'extra': 1},
        },
      ]) {
        expect(() => ai('room.state', bad), throwsA(anything));
      }
      final other = ai('room.state', {
        ...state(),
        'lease': {
          'mine': false,
          'holderName': 'iPad',
          'expiresAt': '2026-12-07T00:01:00Z',
        },
      }) as AiRoomState;
      expect(other.lease.holderName, 'iPad');
      expect(other.lease.held, isTrue);
    });
  });

  group('interaction.detected', () {
    test('only server option ids, signOptions a subset, trio all-or-none', () {
      final d = ai('interaction.detected', detected()) as AiInteractionDetected;
      expect(d.signOptions, {'yes'});
      expect(d.answerable, isTrue);
      final bad = <Map<String, Object?>>[
        detected(
          over: {
            'signOptions': ['maybe'],
          },
        ),
        detected(
          over: {
            'signOptions': ['yes', 'yes'],
          },
        ),
        detected(
          over: {
            'options': [
              {'id': '1', 'label': 'x'},
            ],
          },
        ),
        detected(over: {'kind': 'menu'}),
        detected(over: {'verificationLevel': 'verified'}),
        detected(over: {'source': 'cli_adapter'}),
        detected(over: {'screenDigest': 'sha256:xyz'}),
        {...detected(), 'options': <Object?>[]},
        Map.of(detected())..remove('signOptions'),
      ];
      for (final p in bad) {
        expect(
          () => ai('interaction.detected', p),
          throwsA(anything),
          reason: '$p',
        );
      }
      // 선택지 없음(직접 입력만): 세 필드 모두 없어야 한다.
      final free = Map.of(detected())
        ..['options'] = <Object?>[]
        ..remove('actionDigest')
        ..remove('expiresAt')
        ..remove('signOptions');
      final f = ai('interaction.detected', free) as AiInteractionDetected;
      expect(f.answerable, isFalse);
      // 메뉴는 숫자 1..8 만.
      ai(
        'interaction.detected',
        detected(
          over: {
            'kind': 'menu',
            'options': [
              {'id': '1', 'label': 'Yes'},
              {'id': '2', 'label': 'No'},
            ],
            'signOptions': ['1'],
          },
        ),
      );
    });

    test('limits: excerpt 1 KiB, 8 options', () {
      expect(
        () => ai(
          'interaction.detected',
          detected(over: {'rawExcerpt': 'a' * (AiLimits.maxExcerptBytes + 1)}),
        ),
        throwsProto(ProtocolErrorCodes.tooLarge),
      );
      expect(
        () => ai(
          'interaction.detected',
          detected(
            over: {
              'kind': 'menu',
              'options': [
                for (var i = 1; i <= 9; i++) {'id': '$i', 'label': 'x'},
              ],
              'signOptions': ['1'],
            },
          ),
        ),
        throwsProto(ProtocolErrorCodes.tooLarge),
      );
    });

    test('remote text stays data (markup, fake JSON frames)', () {
      final fake = jsonEncode({'type': 'approval.challenge'});
      final d = ai(
        'interaction.detected',
        detected(over: {'title': '<script>', 'rawExcerpt': fake}),
      ) as AiInteractionDetected;
      expect(d.title, '<script>');
      expect(d.rawExcerpt, fake);
      expect(d.toString(), isNot(contains('script')));
    });
  });

  group('interaction.resolved', () {
    Map<String, Object?> res(
      String state, [
      Map<String, Object?> more = const {},
    ]) => {
      'v': 1,
      'roomId': room,
      'requestId': 'ir-1',
      'state': state,
      ...more,
    };

    test('every state of §11.5', () {
      for (final p in [
        res('sent'),
        res('handled'),
        res('unconfirmed'),
        res('delivery_unknown'),
        res('stale'),
        res('stale', {'reason': 'bridge_restart'}),
        res('stale', {'reason': 'lease_lost'}),
        res('expired'),
        res('queued'),
        res('failed', {'reason': 'exited'}),
        res('consumed', {'deviceId': 'd', 'optionId': 'yes'}),
      ]) {
        final r = ai('interaction.resolved', p) as AiInteractionResolved;
        expect(r.state.wire, p['state']);
      }
    });

    test('pending, reasons on success, device on non-consumed are refused', () {
      for (final p in [
        res('pending'),
        res('handled', {'reason': 'exited'}),
        res('stale', {'reason': 'because'}),
        // S9 리뷰 뒤 서버가 보내지 않는 값(서명 무효 5회는 rate.limited).
        res('stale', {'reason': 'signature_refused'}),
        res('stale', {'deviceId': 'd', 'optionId': 'yes'}),
        res('consumed', {'deviceId': 'd'}),
      ]) {
        expect(
          () => ai('interaction.resolved', p),
          throwsA(anything),
          reason: '$p',
        );
      }
    });
  });

  group('other events', () {
    test('session.ended: every reason; SSH form unchanged', () {
      for (final r in [
        'exited',
        'killed',
        'bridge_restart',
        'consumer_stalled',
        'identity',
      ]) {
        final e = ai('session.ended', {
          'v': 1,
          'roomId': room,
          'generation': 2,
          'sessionId': null,
          'reason': r,
        }) as AiSessionEnded;
        expect(e.reason.wire, r);
        expect(e.sessionId, isNull);
      }
      expect(
        () => ai('session.ended', {
          'v': 1,
          'roomId': room,
          'generation': 2,
          'sessionId': null,
          'reason': 'idle_timeout',
        }),
        throwsA(anything),
      );
      final ssh = IncomingEvent.parse(
        serverFrame('session.ended', {
          'v': 1,
          'roomId': 'r',
          'sessionId': 's',
          'reason': 'idle_timeout',
        }),
      );
      expect(ssh, isA<RoomServerEvent>());
    });

    test('message.user: redacted secret, never both', () {
      final base = Map.of(valid['message.user']!.$1)..remove('text');
      final u =
          ai('message.user', {...base, 'redacted': true}) as AiMessageUser;
      expect(u.redacted, isTrue);
      expect(u.text, isNull);
      expect(
        () => ai('message.user', {...base, 'redacted': false}),
        throwsA(anything),
      );
      expect(
        () => ai('message.user', {...base, 'redacted': true, 'text': 'x'}),
        throwsA(anything),
      );
    });

    test('message.accepted/delivery: reason only with failed', () {
      expect(
        () => ai('message.accepted', {
          ...valid['message.accepted']!.$1,
          'state': 'queued',
        }),
        throwsA(anything),
      );
      expect(
        () => ai(
          'message.delivery',
          {
            ...valid['message.delivery']!.$1,
            'state': 'accepted',
            'reason': null,
          }..remove('reason'),
        ),
        throwsA(anything),
        reason: 'accepted is not a delivery state',
      );
      final dup = ai('message.accepted', {
        'v': 1,
        'roomId': room,
        'messageId': 'm-1',
        'state': 'sent',
        'duplicate': true,
      }) as AiMessageAccepted;
      expect(dup.duplicate, isTrue);
    });

    test('non-persisted frames: unknown well-formed values are kept, never a close', () {
      // room.create.failed: 모르는 코드·단계.
      final f = ai('room.create.failed', {
        ...valid['room.create.failed']!.$1,
        'stage': 'sandboxing',
        'code': 'exec.sandbox_denied',
      }) as AiCreateFailed;
      expect(f.stage, 'sandboxing');
      expect(f.code, 'exec.sandbox_denied');
      // message.accepted{failed}: 모르는 이유.
      final a = ai('message.accepted', {
        ...valid['message.accepted']!.$1,
        'reason': 'not_running',
      }) as AiMessageAccepted;
      expect(a.reason, 'not_running');
      // room.activity: 모르는 값은 조용함이 아니다.
      final act = ai('room.activity', {
        ...valid['room.activity']!.$1,
        'state': 'thinking',
      }) as AiRoomActivity;
      expect(act.quiet, isFalse);
      // sync.snapshot: 모르는 history 값은 damaged(끊김 표시).
      final snap = valid['sync.snapshot']!.$1;
      final rooms = (snap['rooms']! as List).cast<Map<String, Object?>>();
      final s = ai('sync.snapshot', {
        ...snap,
        'rooms': [
          {...rooms.single, 'history': 'partial'},
        ],
      }) as AiSyncSnapshot;
      expect(s.rooms.single.history, 'damaged');
      // 형식이 틀린 값은 여전히 거부한다.
      for (final (type, k, v) in const [
        ('room.create.failed', 'stage', 'Bad Stage'),
        ('room.create.failed', 'code', 'Not A Code'),
        ('message.accepted', 'reason', 'Bad Reason'),
        ('room.activity', 'state', ''),
      ]) {
        expect(
          () => ai(type, {...valid[type]!.$1, k: v}),
          throwsProto(ProtocolErrorCodes.invalid),
          reason: '$type.$k',
        );
      }
      // 영속 message.delivery 의 이유는 목록 그대로다.
      expect(
        () => ai('message.delivery', {...valid['message.delivery']!.$1, 'reason': 'not_running'}),
        throwsProto(ProtocolErrorCodes.invalid),
      );
      // 열린 질문 카드가 있어 쓰지 않은 텍스트(SEC-PROC-12)는 목록 안이다.
      final pending = ai('message.delivery', {
        ...valid['message.delivery']!.$1,
        'reason': 'interaction_pending',
      }) as AiMessageDelivery;
      expect(pending.reason, 'interaction_pending');
      expect(aiReasonLabel('interaction_pending'), '선택 대기 중: 카드에서 먼저 답하세요');
      expect(talkDeliveryReasonLabel('interaction_pending'), aiReasonLabel('interaction_pending'));
    });

    test('stream.gap: interaction_limit form; SSH form unchanged', () {
      final g = ai('stream.gap', {
        'v': 1,
        'roomId': room,
        'generation': 2,
        'reason': 'interaction_limit',
        'droppedCount': 3,
      }) as AiStreamGap;
      expect(g.outputLimit, isFalse);
      expect(g.droppedCount, 3);
      expect(
        () => ai('stream.gap', {
          'v': 1,
          'roomId': room,
          'generation': 2,
          'reason': 'interaction_limit',
          'droppedCount': 3,
          'messageIds': <String>[],
        }),
        throwsA(anything),
      );
    });

    test('screen.snapshot: masked rows have no text', () {
      final p = Map.of(valid['screen.snapshot']!.$1);
      expect(
        () => ai('screen.snapshot', {
          ...p,
          'rows': [
            {'i': 0, 'text': 'pw', 'masked': true},
          ],
        }),
        throwsA(anything),
      );
      expect(
        () => ai('screen.snapshot', {
          ...p,
          'rows': [
            {'i': 0, 'text': 'a'},
            {'i': 0, 'text': 'b'},
          ],
        }),
        throwsA(anything),
      );
    });

    test('message.delta / output: 32 KiB', () {
      expect(
        () => ai('message.delta', {
          ...valid['message.delta']!.$1,
          'text': 'a' * (AiLimits.maxOutputTextBytes + 1),
        }),
        throwsProto(ProtocolErrorCodes.tooLarge),
      );
    });

    test(
      'history events: a bad event (seq order, non-persisted type, other room, '
      'bad payload) is skipped in place, the rest is kept',
      () {
        final base = valid['history.page.result']!.$1;
        Map<String, Object?> ev(int seq, String type, Map<String, Object?> p) =>
            {
              'seq': seq,
              'type': type,
              'timestamp': '2026-12-07T00:00:00Z',
              'payload': p,
            };
        for (final (events, kept, skipped) in [
          (
            [
              ev(3, 'message.output', output()),
              ev(3, 'message.output', output()),
            ],
            [3],
            [1],
          ),
          ([ev(3, 'message.delta', valid['message.delta']!.$1)], <int>[], [0]),
          (
            [
              ev(2, 'message.output', output()),
              ev(3, 'message.output', {...output(), 'roomId': 'other'}),
              ev(4, 'message.output', {...output(), 'confidence': 'x'}),
              ev(5, 'message.output', output()),
            ],
            [2, 5],
            [1, 1],
          ),
          (<Object?>[1, 'x', null], <int>[], [0, 0, 0]),
        ]) {
          final p = ai('history.page.result', {
            ...base,
            'events': events,
          }) as AiHistoryPageResult;
          expect(p.events.map((e) => e.seq), kept);
          expect(p.skippedAt, skipped);
        }
        // 목록 자체가 틀리면 프레임 전체를 거부한다.
        expect(
          () => ai('history.page.result', {...base, 'events': 'x'}),
          throwsA(anything),
        );
        expect(
          () => ai('history.page.result', {
            ...base,
            'events': List.filled(AiLimits.maxPageEvents + 1, 1),
          }),
          throwsA(anything),
        );
      },
    );

    test('a malformed persisted event with a seq is surfaced, not thrown, for the session', () {
      final bad = {...output(), 'confidence': 'x'};
      final f = serverFrame('message.output', bad, roomId: room, sequence: 7);
      expect(() => IncomingEvent.parse(f), throwsA(anything));
      final ev = IncomingEvent.parseForSession(f);
      expect(ev, isA<MalformedAiPersistedEvent>());
      expect((ev as MalformedAiPersistedEvent).sequence, 7);
      expect(ev.roomIdHint, room);
      // seq 없는(비영속) 것, 영속이 아닌 type, envelope 오류는 그대로 거부한다.
      for (final frame in [
        serverFrame('message.output', bad, roomId: room),
        serverFrame('message.delta', {
          ...valid['message.delta']!.$1,
          'text': 1,
        }, sequence: 8),
        serverFrame('room.state', {...state(), 'kind': 'ssh'}, sequence: 9),
        '{"type":"message.output"}',
      ]) {
        expect(() => IncomingEvent.parseForSession(frame), throwsA(anything));
      }
      // AI 형식의 room.state 는 영속 대상이다.
      expect(
        IncomingEvent.parseForSession(
          serverFrame('room.state', {...state(), 'phase': 'x'}, sequence: 9),
        ),
        isA<MalformedAiPersistedEvent>(),
      );
    });

    test('room.state of an unknown room kind is hidden, as in room.list', () {
      final ev = IncomingEvent.parse(
        serverFrame('room.state', {'v': 1, 'roomId': 'r-9', 'kind': 'k8s'}),
      );
      expect(ev, isA<UnmodeledServerEvent>());
      expect(
        () => IncomingEvent.parse(
          serverFrame('room.state', {'v': 1, 'roomId': 'r-9', 'kind': 3}),
        ),
        throwsA(anything),
      );
    });

    test('sync.snapshot/complete: epoch format', () {
      expect(
        () => ai('sync.complete', {'sequence': 1, 'historyEpoch': 'ABC'}),
        throwsA(anything),
      );
      final c = ai('sync.complete', {'sequence': 3}) as AiSyncComplete;
      expect(c.hasEpochField, isFalse);
      expect(
        () =>
            ai('sync.snapshot', {...valid['sync.snapshot']!.$1, 'gap': false}),
        throwsA(anything),
      );
      expect(
        () => ai('sync.gap', {'v': 1, 'fromSequence': 5, 'toSequence': 4}),
        throwsA(anything),
      );
    });
  });

  group('room.list.result / hello / error', () {
    test('AI rooms are parsed strictly, unknown kinds hidden', () {
      final r = RoomListResult.fromPayload({
        'rooms': [
          state(),
          {
            'v': 1,
            'roomId': 'r-ssh',
            'kind': 'ssh',
            'name': 'n',
            'envLabel': 'dev',
            'profileId': 'p',
            'target': 't',
            'state': 'none',
          },
          {'kind': 'k8s', 'anything': 1},
        ],
      });
      expect(r.aiRooms.single.roomId, room);
      expect(r.rooms.single.roomId, 'r-ssh');
      expect(r.hiddenUnknown, 1);
      expect(
        () => RoomListResult.fromPayload({
          'rooms': [
            {...state(), 'extra': 1},
          ],
        }),
        throwsA(anything),
      );
      expect(
        () => RoomListResult.fromPayload({
          'rooms': [
            {'roomId': 'x'},
          ],
        }),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    test('a room without a terminal (pty 0x0 after a restart) is listed', () {
      final r = RoomListResult.fromPayload({
        'rooms': [
          {
            ...state(phase: 'interrupted'),
            'sessionId': null,
            'pty': {'rows': 0, 'cols': 0},
          },
        ],
      });
      expect((r.aiRooms.single.ptyRows, r.aiRooms.single.ptyCols), (0, 0));
    });

    test('hello: historyEpoch and ai.v1', () {
      final h = HelloPayload.fromPayload({
        'deviceId': '6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b',
        'bridgeId': '1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d',
        'protocolVersion': 1,
        'sequence': 7,
        'historyEpoch': epoch,
        'permissions': ['room.read'],
        'capabilities': ['ai.v1'],
      });
      expect(h.historyEpoch, epoch);
      expect(h.supportsAi, isTrue);
      expect(
        () => HelloPayload.fromPayload({
          'deviceId': '6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b',
          'bridgeId': '1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d',
          'protocolVersion': 1,
          'sequence': 7,
          'historyEpoch': 'nope',
          'permissions': ['room.read'],
        }),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    test('error: AI codes, holder only for lease.not_held', () {
      for (final c in ErrorCodes.ai) {
        expect(ErrorPayload.fromPayload({'code': c, 'message': c}).code, c);
      }
      final e = ErrorPayload.fromPayload({
        'code': 'lease.not_held',
        'message': 'x',
        'holder': 'iPad',
      });
      expect(e.holder, 'iPad');
      expect(
        () => ErrorPayload.fromPayload({
          'code': 'perm.denied',
          'message': 'x',
          'holder': 'iPad',
        }),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    test('ai.approve challenge: rawExcerpt over 1 KiB is refused', () {
      final text = 'a' * (AiChallengeLimits.maxTextBytes + 1);
      expect(
        () => ApprovalChallenge.fromPayload(
          challengePayload(
            challengeId: 'ch-1',
            kind: ChallengeKind.aiApprove,
            bridgeId: '1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d',
            deviceId: 'dev-a',
            requestId: 'ir-1',
            roomId: room,
            sessionId: 'sess-2',
            generation: 2,
            target: 'Claude Code',
            profileId: 'exec-1',
            profileDigest: digest,
            cwd: r'D:\work',
            text: text,
            expiresAt: '2026-12-07T00:00:30.000Z',
          ),
        ),
        throwsProto(ProtocolErrorCodes.tooLarge),
      );
    });
  });

  group('AiCommands', () {
    Map<String, Object?> wire(Envelope e) =>
        jsonDecode(e.encode()) as Map<String, Object?>;

    test(
      'room.create carries only profileId, name, cwdIndex (no path/args/env)',
      () {
        final m = wire(
          AiCommands.create(profileId: 'exec-1', name: 'AI', cwdIndex: 2),
        );
        expect((m['payload']! as Map).keys.toSet(), {
          'profileId',
          'name',
          'cwdIndex',
        });
        expect(m['roomId'], isNull);
        expect(
          () =>
              AiCommands.create(profileId: 'exec-1', name: 'AI', cwdIndex: 16),
          throwsProto(ProtocolErrorCodes.invalid),
        );
        expect(
          () => AiCommands.create(profileId: 'C:\\bin\\x.exe', name: 'AI'),
          throwsProto(ProtocolErrorCodes.invalid),
        );
      },
    );

    test('every command matches the Rust messages', () {
      expect(wire(AiCommands.ready(room, 2, 'sess-2'))['payload'], {
        'roomId': room,
        'generation': 2,
        'sessionId': 'sess-2',
      });
      expect(wire(AiCommands.start(room))['payload'], {
        'roomId': room,
        'resume': false,
      });
      expect(wire(AiCommands.stop(room))['payload'], {'roomId': room});
      expect(wire(AiCommands.key(room, AiKey.ctrlC))['payload'], {
        'roomId': room,
        'key': 'ctrl_c',
      });
      expect(wire(AiCommands.resize(room, rows: 40, cols: 120))['payload'], {
        'roomId': room,
        'rows': 40,
        'cols': 120,
      });
      expect(
        () => AiCommands.resize(room, rows: 9, cols: 120),
        throwsProto(ProtocolErrorCodes.invalid),
      );
      expect(wire(AiCommands.leaseAcquire(room, takeover: true))['payload'], {
        'roomId': room,
        'takeover': true,
      });
      expect(wire(AiCommands.leaseRelease(room))['type'], 'lease.release');
      expect(
        wire(AiCommands.interactionOption(room, 'ir-1', 'yes'))['payload'],
        {'roomId': room, 'interactionId': 'ir-1', 'optionId': 'yes'},
      );
      expect(wire(AiCommands.interactionText(room, 'ir-1', 'go'))['payload'], {
        'roomId': room,
        'interactionId': 'ir-1',
        'text': 'go',
      });
      expect(
        wire(
          AiCommands.approvalResponse(
            requestId: 'ir-1',
            selectedOptionId: 'yes',
            actionDigest: digest,
          ),
        )['payload'],
        {
          'requestId': 'ir-1',
          'selectedOptionId': 'yes',
          'actionDigest': digest,
        },
      );
      expect(
        () => AiCommands.approvalResponse(
          requestId: 'ir-1',
          selectedOptionId: 'yes',
          actionDigest: 'nope',
        ),
        throwsProto(ProtocolErrorCodes.invalid),
      );
      expect(
        wire(AiCommands.historyPage(room, beforeSeq: 9, limit: 20))['payload'],
        {'roomId': room, 'beforeSeq': 9, 'limit': 20},
      );
      expect(
        () => AiCommands.historyPage(room, limit: 101),
        throwsProto(ProtocolErrorCodes.invalid),
      );
      expect(
        wire(
          AiCommands.syncRequest(afterSequence: 5, historyEpoch: epoch),
        )['payload'],
        {'afterSequence': 5, 'historyEpoch': epoch},
      );
      expect(wire(AiCommands.syncRequest(afterSequence: 0))['payload'], {
        'afterSequence': 0,
      });
    });

    test('message.send: same clientRequestId can be reused; 16 KiB cap', () {
      final a = AiCommands.send(room, 'hi');
      final b = AiCommands.send(room, 'hi', clientRequestId: a.clientRequestId);
      expect(b.clientRequestId, a.clientRequestId);
      expect(wire(a)['payload'], {'roomId': room, 'text': 'hi'});
      expect(
        () => AiCommands.send(room, 'a' * (AiLimits.maxSendTextBytes + 1)),
        throwsProto(ProtocolErrorCodes.invalid),
      );
      expect(
        () => AiCommands.send(room, ''),
        throwsProto(ProtocolErrorCodes.invalid),
      );
    });

    test('secret frame: secret:true; errors never contain the value', () {
      const value = 'hunter2-Sup3r-Secret';
      final f = AiSecretSendFrame.encode(roomId: room, value: value);
      final m = jsonDecode(f.frame) as Map<String, Object?>;
      expect(m['payload'], {'roomId': room, 'text': value, 'secret': true});
      expect(m['clientRequestId'], f.clientRequestId);
      try {
        AiSecretSendFrame.encode(roomId: 'bad room', value: value);
        fail('must throw');
      } on ProtocolException catch (e) {
        expect(e.toString(), isNot(contains(value)));
      }
    });

    test('utf8ByteLength is used for limits', () {
      expect(utf8ByteLength('가'), 3);
    });
  });
}
