// AI Talk 단체방 프로토콜 (PROTOCOL.md §12): 엄격 파서와 명령 빌더.
import 'dart:convert';
import 'dart:typed_data';

import 'package:agettalk/dev/dev_fake_ai.dart' show aiStatePayload;
import 'package:agettalk/dev/server_frames.dart';
import 'package:agettalk/protocol/protocol.dart';
import 'package:crypto/crypto.dart' show sha256;
import 'package:flutter_test/flutter_test.dart';

import '../support/fake_bridge.dart' show fbBridgeId, fbDeviceId;
import '../support/talk_frames.dart';
import 'fixtures.dart' show throwsProto;

const invalid = ProtocolErrorCodes.invalid;
const tooLarge = ProtocolErrorCodes.tooLarge;

TalkPayload talk(String type, Map<String, Object?> payload, {String? roomId, int? seq}) {
  final ev = IncomingEvent.parse(serverFrame(type, payload, roomId: roomId, sequence: seq));
  if (ev is! TalkServerEvent) throw StateError('not a talk event: $ev');
  return ev.payload;
}

Uint8List png([int extra = 16]) => Uint8List.fromList([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
  ...List<int>.filled(extra, 7),
]);

Map<String, Object?> without(Map<String, Object?> m, String key) => {...m}..remove(key);

void main() {
  group('group room.state', () {
    test('parses kind ai_group', () {
      final s = talk('room.state', groupState()) as TalkGroupState;
      expect(s.roomId, talkGroup);
      expect(s.name, 'AI Talk');
      expect(s.emergency, isFalse);
    });

    test('AI room.state (kind ai) is not a talk frame', () {
      final ev = IncomingEvent.parse(
        serverFrame(
          'room.state',
          aiStatePayload(
            roomId: 'room-ai-1',
            name: 'AI',
            phase: 'active',
            generation: 1,
            sessionId: 's',
          ),
        ),
      );
      expect(ev, isA<AiServerEvent>());
    });

    test('rejects unknown field, null, missing v', () {
      expect(() => talk('room.state', {...groupState(), 'extra': 1}), throwsProto(invalid));
      expect(() => talk('room.state', {...groupState(), 'name': null}), throwsProto(invalid));
      expect(() => talk('room.state', without(groupState(), 'v')), throwsProto(invalid));
    });

    test('room.list.result splits ai_group into aiGroups', () {
      final ev = IncomingEvent.parse(
        serverFrame('room.list.result', {
          'rooms': [groupState()],
        }),
      );
      expect(ev, isA<RoomListResultEvent>());
      final r = (ev as RoomListResultEvent).result;
      expect(r.aiGroups.single.roomId, talkGroup);
      expect(r.aiRooms, isEmpty);
    });
  });

  group('participant.state', () {
    test('parses all fields', () {
      final p = talk(
        'participant.state',
        participant(
          state: 'limited?',
          excerpt: 'usage limit',
          project: 'app',
          iconId: 'a' * 64,
          iconRev: 3,
        ),
      ) as TalkParticipantState;
      expect(p.state, TalkAgentState.limited);
      expect(p.state.estimated, isTrue);
      expect(p.excerpt, 'usage limit');
      expect(p.project, 'app');
      expect(p.iconRev, 3);
      expect(p.laneId, laneClaude);
    });

    test('unknown but well-formed state / adapterKind / reason map to unknown (no close)', () {
      final s =
          talk(
                'participant.state',
                participant(state: 'thinking', adapterKind: 'llama', reason: 'warming_up'),
              )
              as TalkParticipantState;
      expect(s.state, TalkAgentState.unknown);
      expect(s.rawState, 'thinking');
      expect(s.adapterKind, TalkAdapterKind.unknown);
      expect(s.reason, 'warming_up');
      // 모르는 추정 상태(`?`)는 excerpt 를 가질 수 있다.
      final e =
          talk('participant.state', participant(state: 'busy?', excerpt: 'x')) as TalkParticipantState;
      expect(e.state, TalkAgentState.unknown);
      expect(e.excerpt, 'x');
      final known = talk('participant.state', participant(state: 'idle')) as TalkParticipantState;
      expect(known.rawState, 'idle');
    });

    test('malformed state / adapterKind / reason and bad handles are rejected', () {
      for (final bad in [
        participant(state: 'Thinking'),
        participant(state: 'a b'),
        participant(state: ''),
        participant(adapterKind: 'Llama!'),
        participant(reason: 'Bad Reason'),
        participant(handle: 'Claude'),
        participant(handle: 'a b'),
      ]) {
        expect(() => talk('participant.state', bad), throwsProto(invalid), reason: '$bad');
      }
    });

    test('a reserved handle is shown as "no handle" (no close, not routable)', () {
      for (final h in ['all', 'owner', 'schedule', 'system', 'bridge']) {
        final s = talk('participant.state', participant(handle: h)) as TalkParticipantState;
        expect(s.handle, isNull, reason: h);
        expect(s.name, 'Claude', reason: 'the agent itself is still displayable');
      }
    });

    test('excerpt only with an estimated state', () {
      expect(
        () => talk('participant.state', participant(state: 'idle', excerpt: 'x')),
        throwsProto(invalid),
      );
    });

    test('excerpt is at most 200 bytes', () {
      expect(
        () => talk('participant.state', participant(state: 'limited?', excerpt: 'x' * 201)),
        throwsProto(tooLarge),
      );
    });

    test('waitingFor only with reason waiting_for; waiting_for without waitingFor is tolerated', () {
      final bare = talk('participant.state', participant(reason: 'waiting_for'))
          as TalkParticipantState;
      expect(bare.reason, 'waiting_for');
      expect(bare.waitingFor, isNull);
      expect(
        () => talk('participant.state', participant(waitingFor: agentCodex)),
        throwsProto(invalid),
      );
      final ok = talk(
        'participant.state',
        participant(reason: 'waiting_for', waitingFor: agentCodex),
      ) as TalkParticipantState;
      expect(ok.waitingFor, agentCodex);
    });

    test('handle null (no @name yet) and a deleted profile (no handle/name/adapterKind)', () {
      final noHandle = talk(
        'participant.state',
        {...participant(state: 'installed', laneId: null), 'handle': null},
      ) as TalkParticipantState;
      expect(noHandle.handle, isNull);
      expect(noHandle.name, 'Claude');
      final gone = talk('participant.state', {
        'v': 1,
        'roomId': talkGroup,
        'agentId': agentClaude,
        'state': 'error',
        'since': '2026-12-08T00:00:00.000Z',
      }) as TalkParticipantState;
      expect(gone.handle, isNull);
      expect(gone.name, isNull);
      expect(gone.adapterKind, TalkAdapterKind.generic);
      // 다른 필드의 null 은 여전히 거부한다.
      expect(
        () => talk('participant.state', {...participant(), 'name': null}),
        throwsProto(invalid),
      );
    });

    test('iconId must be lowercase sha256 hex', () {
      expect(() => talk('participant.state', participant(iconId: 'A' * 64)), throwsProto(invalid));
    });
  });

  group('group message.user', () {
    test('routing is decoded; text xor redacted', () {
      final u = talk('message.user', groupUser(), seq: 5) as TalkUserMessage;
      expect(u.targets, [agentClaude]);
      expect(u.tokens, ['@claude']);
      expect(u.text, '@claude hi');
      final s = talk('message.user', groupUser(text: null)) as TalkUserMessage;
      expect(s.redacted, isTrue);
      expect(
        () => talk('message.user', {...groupUser(), 'redacted': true}),
        throwsProto(invalid),
      );
    });

    test('empty or duplicate targets are rejected', () {
      expect(() => talk('message.user', groupUser(targets: const [])), throwsProto(invalid));
      expect(
        () => talk('message.user', groupUser(targets: const [agentClaude, agentClaude])),
        throwsProto(invalid),
      );
    });

    test('more than 8 targets is rejected', () {
      expect(
        () => talk('message.user', groupUser(targets: [for (var i = 0; i < 9; i++) 'a$i'])),
        throwsA(isA<ProtocolException>()),
      );
    });

    test('a token that is not @/# is rejected', () {
      expect(() => talk('message.user', groupUser(tokens: const ['claude'])), throwsProto(invalid));
    });

    test('routing.relay: true only, with 2+ targets and text; absent means false', () {
      const two = [agentCodex, agentClaude];
      final u = talk('message.user', groupUser(targets: two, tokens: const [], relay: true))
          as TalkUserMessage;
      expect(u.relay, isTrue);
      expect(u.targets, two, reason: 'targets are the delivery order');
      expect((talk('message.user', groupUser()) as TalkUserMessage).relay, isFalse);
      Map<String, Object?> withRelay(Object? v, {List<String> targets = two, String? text = 'x'}) {
        final p = groupUser(targets: targets, tokens: const [], text: text);
        return {
          ...p,
          'routing': {...(p['routing']! as Map<String, Object?>), 'relay': v},
        };
      }

      expect(() => talk('message.user', withRelay(false)), throwsProto(invalid));
      expect(() => talk('message.user', withRelay('yes')), throwsProto(invalid));
      expect(
        () => talk('message.user', withRelay(true, targets: const [agentClaude])),
        throwsProto(invalid),
      );
      expect(() => talk('message.user', withRelay(true, text: null)), throwsProto(invalid));
      expect(
        () => talk('message.user', {
          ...groupUser(),
          'routing': {'targets': two, 'tokens': <String>[], 'order': 1},
        }),
        throwsProto(invalid),
      );
    });
  });

  group('talk.exchange', () {
    test('states, counts, persisted; an unknown state is other', () {
      for (final (w, s) in [
        ('running', TalkExchangeState.running),
        ('ended', TalkExchangeState.ended),
        ('capped', TalkExchangeState.capped),
        ('stopped', TalkExchangeState.stopped),
        ('brand_new', TalkExchangeState.other),
      ]) {
        final x = talk('talk.exchange', talkExchange(state: w, used: 10), seq: 4) as TalkExchange;
        expect(x.state, s);
        expect((x.used, x.max, x.groupMessageId), (10, 10, 'gm-1'));
      }
      expect(talkGroupPersistedTypes, contains('talk.exchange'));
      expect(MessageTypes.serverToClient, contains('talk.exchange'));
    });

    test('strict keys and field rules', () {
      expect(() => talk('talk.exchange', {...talkExchange(), 'text': 'x'}), throwsProto(invalid));
      for (final k in ['v', 'roomId', 'groupMessageId', 'state', 'used', 'max']) {
        expect(() => talk('talk.exchange', without(talkExchange(), k)), throwsProto(invalid), reason: k);
      }
      expect(() => talk('talk.exchange', talkExchange(used: 11)), throwsProto(invalid));
      expect(() => talk('talk.exchange', talkExchange(state: 'Bad!')), throwsProto(invalid));
    });
  });

  test('talk.stop_exchange command', () {
    final e = TalkCommands.stopExchange(talkGroup);
    expect(e.type, 'talk.stop_exchange');
    expect(MessageTypes.clientToServer, contains('talk.stop_exchange'));
    expect((jsonDecode(e.encode()) as Map<String, Object?>)['payload'], {'roomId': talkGroup});
    expect(() => TalkCommands.stopExchange('bad id!'), throwsProto(invalid));
  });

  group('relay.step', () {
    test('turn with relayed; done; skipped with a known reason', () {
      final t = talk(
        'relay.step',
        relayStep(
          agentId: agentCodex,
          step: 2,
          relayed: {
            'replies': [agentClaude],
            'earlier': 3,
            'cut': true,
          },
        ),
        seq: 9,
      ) as TalkRelayStep;
      expect(t.state, TalkRelayStepState.turn);
      expect((t.step, t.of), (2, 2));
      expect(t.relayed!.replies, [agentClaude]);
      expect(t.relayed!.earlier, 3);
      expect(t.relayed!.cut, isTrue);
      expect(t.reason, isNull);
      expect(t.depth, 0);
      final d = talk('relay.step', relayStep(state: 'done')) as TalkRelayStep;
      expect(d.state, TalkRelayStepState.done);
      for (final r in talkRelayReasons) {
        final s = talk('relay.step', relayStep(state: 'skipped', reason: r)) as TalkRelayStep;
        expect(s.reason, r);
      }
    });

    test('an unknown (future) reason is a generic skip; a malformed one is rejected', () {
      final s = talk('relay.step', relayStep(state: 'skipped', reason: 'brand_new')) as TalkRelayStep;
      expect(s.reason, talkRelayReasonOther);
      expect(
        () => talk('relay.step', relayStep(state: 'skipped', reason: 'Bad!')),
        throwsProto(invalid),
      );
    });

    test('reserved by/depth are accepted and kept', () {
      final s = talk('relay.step', relayStep(by: agentCodex, depth: 1)) as TalkRelayStep;
      expect(s.by, agentCodex);
      expect(s.depth, 1);
      expect(() => talk('relay.step', relayStep(depth: 0)), throwsProto(invalid));
    });

    test('strict keys and field rules', () {
      expect(() => talk('relay.step', {...relayStep(), 'text': 'x'}), throwsProto(invalid));
      expect(() => talk('relay.step', without(relayStep(), 'v')), throwsProto(invalid));
      expect(() => talk('relay.step', without(relayStep(), 'of')), throwsProto(invalid));
      expect(() => talk('relay.step', relayStep(state: 'waiting')), throwsProto(invalid));
      expect(() => talk('relay.step', relayStep(step: 3, of: 2)), throwsProto(invalid));
      expect(() => talk('relay.step', relayStep(step: 0)), throwsProto(invalid));
      expect(
        () => talk('relay.step', relayStep(state: 'skipped')),
        throwsProto(invalid),
        reason: 'skipped needs a reason',
      );
      expect(
        () => talk('relay.step', relayStep(reason: 'next')),
        throwsProto(invalid),
        reason: 'reason only with skipped',
      );
      final relayed = {'replies': <String>[], 'earlier': 0, 'cut': false};
      expect(
        () => talk('relay.step', relayStep(state: 'done', relayed: relayed)),
        throwsProto(invalid),
        reason: 'relayed only with turn',
      );
      expect(
        () => talk('relay.step', relayStep(relayed: {...relayed, 'text': 'x'})),
        throwsProto(invalid),
      );
      expect(
        () => talk('relay.step', relayStep(relayed: {...relayed, 'earlier': 13})),
        throwsProto(invalid),
      );
      expect(
        () => talk('relay.step', relayStep(relayed: {...relayed, 'replies': [agentClaude, agentClaude]})),
        throwsProto(invalid),
      );
    });

    test('relay.step is a stored group event (history and server types)', () {
      expect(MessageTypes.serverToClient, contains('relay.step'));
      final page = talk('history.page.result', {
        'roomId': talkGroup,
        'events': [
          {'seq': 2, 'type': 'relay.step', 'timestamp': '2026-12-07T00:00:00Z', 'payload': relayStep()},
        ],
        'hasMore': false,
      }) as TalkHistoryPage;
      expect(page.events.single.payload, isA<TalkRelayStep>());
      expect(page.skipped, 0);
    });
  });

  group('group message.delivery', () {
    test('parses and checks reason only with failed', () {
      final d = talk('message.delivery', groupDelivery(state: 'queued')) as TalkDelivery;
      expect(d.state, AiMessageState.queued);
      expect(
        () => talk('message.delivery', groupDelivery(state: 'sent', reason: 'exited')),
        throwsProto(invalid),
      );
      expect(() => talk('message.delivery', groupDelivery(state: 'accepted')), throwsProto(invalid));
    });

    test('by: the agent that caused the step (an id), absent for the owner step', () {
      expect((talk('message.delivery', groupDelivery()) as TalkDelivery).by, isNull);
      final d = talk('message.delivery', groupDelivery(by: agentCodex)) as TalkDelivery;
      expect(d.by, agentCodex);
      expect(
        () => talk('message.delivery', {...groupDelivery(), 'by': 'Not An Id!'}),
        throwsProto(invalid),
      );
    });

    test('an unknown (future) delivery state is "delivery unknown", never a close', () {
      final d = talk('message.delivery', groupDelivery(state: 'bounced')) as TalkDelivery;
      expect(d.state, AiMessageState.deliveryUnknown);
      final r =
          talk('message.delivery', groupDelivery(state: 'bounced', reason: 'exited')) as TalkDelivery;
      expect(r.reason, isNull, reason: 'a reason is only kept with failed');
      expect(() => talk('message.delivery', groupDelivery(state: 'Bounced!')), throwsProto(invalid));
    });

    test('every daemon delivery reason is accepted as itself', () {
      const daemon = [
        'not_running',
        'busy',
        'lease',
        'input_locked',
        'emergency_locked',
        'revoked',
        'too_large',
        'root_changed',
        'invalid',
        'perm',
        // §11 이유
        'exited',
        'emergency',
        'input_blocked',
        'lease_lost',
        'history_unavailable',
        'stale',
        // 열린 질문 카드가 있어 텍스트를 쓰지 않음(SEC-PROC-12)
        'interaction_pending',
        // 이어 답하기(설계 §6.1)
        'superseded',
      ];
      expect(talkDeliveryReasons, containsAll(daemon));
      for (final r in talkDeliveryReasons) {
        final d = talk('message.delivery', groupDelivery(state: 'failed', reason: r)) as TalkDelivery;
        expect(d.reason, r);
      }
    });

    test('an unknown (future) delivery reason keeps the event as a generic failure', () {
      final d = talk('message.delivery', groupDelivery(state: 'failed', reason: 'brand_new'))
          as TalkDelivery;
      expect(d.state, AiMessageState.failed);
      expect(d.reason, talkDeliveryReasonOther);
      // 형식은 여전히 엄격하다.
      expect(
        () => talk('message.delivery', groupDelivery(state: 'failed', reason: 'Bad Reason!')),
        throwsProto(invalid),
      );
      expect(
        () => talk('message.delivery', groupDelivery(state: 'sent', reason: 'brand_new')),
        throwsProto(invalid),
      );
    });
  });

  group('lane events', () {
    test('output: wrapper stripped, inner decoded strictly', () {
      final e = talk('message.output', laneOutput('m1', 'hello', turn: 'gm-1'), roomId: laneClaude)
          as TalkLaneEvent;
      expect(e.groupId, talkGroup);
      expect(e.agentId, agentClaude);
      expect(e.laneId, laneClaude);
      expect(e.turn?.groupMessageId, 'gm-1');
      expect((e.inner as AiMessageOutput).text, 'hello');
    });

    test('unknown inner field is still rejected', () {
      expect(
        () => talk('message.output', {...laneOutput('m1', 'x'), 'laneSecret': 1}),
        throwsProto(invalid),
      );
    });

    test('turn.laneId must be this lane', () {
      final p = laneOutput('m1', 'x', turn: 'gm-1');
      p['turn'] = {'groupMessageId': 'gm-1', 'laneId': 'lane-other'};
      expect(() => talk('message.output', p), throwsProto(invalid));
    });

    test('envelope roomId must equal the lane', () {
      expect(
        () => talk('message.output', laneOutput('m1', 'x'), roomId: talkGroup),
        throwsProto(invalid),
      );
    });

    // 실기기 2026-12-11: Bridge 재시작 뒤 sync.snapshot 앞의 lane `room.state`(비영속)가 터미널 없는
    // `pty:{0,0}` 이라 거부되어 연결이 매번 `protocol` 로 끊겼다. 아래는 Bridge 가 보낸 모양 그대로다.
    test('a lane without a terminal (pty 0x0, not persisted) keeps the link', () {
      final frame = jsonEncode({
        'protocolVersion': 1,
        'eventId': '40a6b5cc-0176-4c18-b111-2c557573f4ca',
        'type': 'room.state',
        'roomId': laneClaude,
        'sequence': null,
        'timestamp': '2026-12-11T02:13:04.0432765Z',
        'payload': {
          'access': 'workdir',
          'agentId': agentClaude,
          'emergency': false,
          'generation': 1,
          'groupId': talkGroup,
          'historyUnavailable': false,
          'inputLocked': true,
          'kind': 'ai',
          'lease': {'mine': false},
          'name': 'lane',
          'phase': 'interrupted',
          'profileId': agentClaude,
          'profileName': 'Agent claude',
          'project': 'chat-aaaaaaaaaa',
          'pty': {'cols': 0, 'rows': 0},
          'roomId': laneClaude,
          'sessionId': null,
          'shell': false,
          'v': 1,
        },
      });
      final ev = IncomingEvent.parseForSession(frame);
      expect(ev, isA<TalkServerEvent>());
      final s = ((ev as TalkServerEvent).payload as TalkLaneEvent).inner as AiRoomState;
      expect((s.phase, s.ptyRows, s.ptyCols), (AiPhase.interrupted, 0, 0));
      // 범위 밖은 여전히 거부한다.
      for (final bad in [
        {'rows': -1, 'cols': 0},
        {'rows': 0, 'cols': 1001},
      ]) {
        expect(
          () => talk('room.state', {...laneState(phase: 'interrupted'), 'pty': bad}),
          throwsProto(invalid),
        );
      }
    });

    test('lane room.state and interaction.detected decode as §11 payloads', () {
      expect((talk('room.state', laneState()) as TalkLaneEvent).inner, isA<AiRoomState>());
      expect(
        (talk('interaction.detected', laneDetected()) as TalkLaneEvent).inner,
        isA<AiInteractionDetected>(),
      );
    });
  });

  group('message.route_error', () {
    test('parses kind, token and choices', () {
      final e = talk('message.route_error', routeError()) as TalkRouteErrorEvent;
      expect(e.kind, TalkRouteErrorKind.unknown);
      expect(e.token, '@claud');
      expect(e.choices, ['claude', 'codex']);
    });

    test('multiple_projects and empty_body come with token ""', () {
      for (final (kind, want) in const [
        ('multiple_projects', TalkRouteErrorKind.multipleProjects),
        ('empty_body', TalkRouteErrorKind.emptyBody),
        ('no_targets', TalkRouteErrorKind.noTargets),
      ]) {
        final e = talk(
          'message.route_error',
          routeError(kind: kind, token: '', choices: const []),
        ) as TalkRouteErrorEvent;
        expect(e.kind, want);
        expect(e.token, '');
        expect(e.choices, isEmpty);
      }
    });

    test('unknown but well-formed kind is "other"; malformed kind and bad choices are rejected', () {
      final e = talk('message.route_error', routeError(kind: 'nope')) as TalkRouteErrorEvent;
      expect(e.kind, TalkRouteErrorKind.other);
      expect(() => talk('message.route_error', routeError(kind: 'No Pe')), throwsProto(invalid));
      expect(
        () => talk('message.route_error', routeError(choices: const ['a b\u0000'])),
        throwsProto(invalid),
      );
    });
  });

  group('agent.icon.result', () {
    Map<String, Object?> icon(Uint8List bytes, {String? id}) => {
      'v': 1,
      'roomId': talkGroup,
      'agentId': agentClaude,
      'iconId': id ?? sha256.convert(bytes).toString(),
      'mime': 'image/png',
      'data': base64.encode(bytes),
    };

    test('accepts a PNG whose sha256 matches', () {
      final b = png();
      final r = talk('agent.icon.result', icon(b)) as TalkIconResult;
      expect(r.bytes, b);
    });

    test('rejects sha256 mismatch, non-PNG, and too large', () {
      expect(() => talk('agent.icon.result', icon(png(), id: 'b' * 64)), throwsProto(invalid));
      final notPng = Uint8List.fromList(List.filled(32, 1));
      expect(() => talk('agent.icon.result', icon(notPng)), throwsProto(invalid));
      expect(
        () => talk('agent.icon.result', icon(png(TalkLimits.maxIconBytes))),
        throwsProto(tooLarge),
      );
      expect(
        () => talk('agent.icon.result', {...icon(png()), 'mime': 'image/svg+xml'}),
        throwsProto(invalid),
      );
    });
  });

  group('message.image / image.get.result (설계 §6.3)', () {
    test('message.image: persisted, no bytes, bounded', () {
      final r = talk('message.image', agentImage(), seq: 5) as TalkAgentImage;
      expect(r.imageId, 'img-1');
      expect((r.mime, r.width, r.height, r.bytes), ('image/png', 640, 480, 1000));
      expect(r.caption, 'chart');
      expect(r.groupMessageId, 'gmsg-1');
      expect(talkOrchPersistedTypes, contains('message.image'));
      expect(MessageTypes.serverToClient, contains('message.image'));
      expect(talk('message.image', agentImage(caption: null)), isA<TalkAgentImage>());
      // Bytes, a URL, or anything else unknown: refused.
      for (final extra in ['data', 'url']) {
        expect(
          () => talk('message.image', {...agentImage(), extra: 'x'}),
          throwsProto(invalid),
          reason: extra,
        );
      }
      expect(() => talk('message.image', agentImage(mime: 'image/svg+xml')), throwsProto(invalid));
      expect(() => talk('message.image', agentImage(width: 8193)), throwsProto(invalid));
      expect(() => talk('message.image', agentImage(height: 0)), throwsProto(invalid));
      // 한 변은 맞아도 합이 24 MP 를 넘으면 거부(Rust `MAX_PIXELS`); 딱 24 MP 는 된다.
      expect(
        () => talk('message.image', agentImage(width: 8192, height: 8192)),
        throwsProto(invalid),
      );
      expect(
        () => talk('message.image', agentImage(width: 6000, height: 4001)),
        throwsProto(invalid),
      );
      expect(talk('message.image', agentImage(width: 6000, height: 4000)), isA<TalkAgentImage>());
      expect(
        () => talk('message.image', agentImage(bytes: TalkLimits.maxImageBytes + 1)),
        throwsProto(invalid),
      );
      expect(() => talk('message.image', agentImage(caption: 'x' * 501)), throwsProto(tooLarge));
      expect(
        () => talk('message.image', without(agentImage(), 'groupMessageId')),
        throwsProto(invalid),
      );
    });

    test('image.get.result: one part whose size fits its place', () {
      final b = png();
      final r = talk('image.get.result', imagePart(b, bytes: b.length, parts: 1)) as TalkImageResult;
      expect(r.data, b);
      expect((r.part, r.parts, r.mime), (0, 1, 'image/png'));
      // The size of the data must be the part's.
      expect(
        () => talk('image.get.result', imagePart(b, bytes: b.length + 1, parts: 1)),
        throwsProto(invalid),
      );
      // A part past the last, a part count that does not fit the size.
      expect(
        () => talk('image.get.result', imagePart(b, bytes: b.length, part: 1, parts: 1)),
        throwsProto(invalid),
      );
      expect(
        () => talk('image.get.result', imagePart(b, bytes: b.length, parts: 2)),
        throwsProto(invalid),
      );
      // Two parts: the first is a full part, the last the rest.
      const total = TalkLimits.imagePartBytes + 10;
      final last = List<int>.filled(10, 1);
      final r2 =
          talk('image.get.result', imagePart(last, bytes: total, part: 1, parts: 2))
              as TalkImageResult;
      expect(r2.data.length, 10);
      expect(
        () => talk('image.get.result', imagePart(last, bytes: total, parts: 2)),
        throwsProto(invalid),
      );
      expect(
        () => talk('image.get.result', {...imagePart(b, bytes: b.length, parts: 1), 'mime': 'text/plain'}),
        throwsProto(invalid),
      );
    });

    test('magic bytes per type', () {
      expect(talkImageMagicMatches('image/png', png()), isTrue);
      expect(talkImageMagicMatches('image/jpeg', png()), isFalse);
      expect(talkImageMagicMatches('image/jpeg', Uint8List.fromList([0xff, 0xd8, 0xff, 0xe0])), isTrue);
      expect(talkImageMagicMatches('image/gif', Uint8List.fromList(ascii.encode('GIF89a..'))), isTrue);
      expect(
        talkImageMagicMatches('image/webp', Uint8List.fromList(ascii.encode('RIFF\x00\x00\x00\x00WEBPVP8 '))),
        isTrue,
      );
      expect(talkImageMagicMatches('image/png', Uint8List.fromList(ascii.encode('hello'))), isFalse);
    });
  });

  group('commands', () {
    Map<String, Object?> body(Envelope e) =>
        (jsonDecode(e.encode()) as Map<String, Object?>)['payload']! as Map<String, Object?>;

    test('send carries the raw text only', () {
      final e = TalkCommands.send(talkGroup, '@claude hi');
      expect(e.type, 'message.send');
      expect(body(e), {'roomId': talkGroup, 'text': '@claude hi'});
    });

    test('key names the agent, never a lane', () {
      final e = TalkCommands.key(talkGroup, agentClaude, AiKey.enter, project: 'app');
      expect(body(e), {'roomId': talkGroup, 'agentId': agentClaude, 'project': 'app', 'key': 'enter'});
    });

    test('limited until must be in the future and within 30 days', () {
      final now = DateTime.utc(2026, 12, 7);
      expect(
        body(TalkCommands.limited(talkGroup, agentClaude, on: true, now: now)),
        {'roomId': talkGroup, 'agentId': agentClaude, 'on': true},
      );
      expect(
        () => TalkCommands.limited(
          talkGroup,
          agentClaude,
          on: true,
          until: now.subtract(const Duration(minutes: 1)),
          now: now,
        ),
        throwsProto(invalid),
      );
      expect(
        () => TalkCommands.limited(
          talkGroup,
          agentClaude,
          on: true,
          until: now.add(const Duration(days: 31)),
          now: now,
        ),
        throwsProto(invalid),
      );
      expect(
        () => TalkCommands.limited(
          talkGroup,
          agentClaude,
          on: false,
          until: now.add(const Duration(hours: 1)),
          now: now,
        ),
        throwsProto(invalid),
      );
    });

    test('agent.icon requires a sha256 iconId', () {
      expect(() => TalkCommands.agentIcon(talkGroup, agentClaude, 'x'), throwsProto(invalid));
    });

    test('image.get names the group and the image; part only when not 0', () {
      final e = TalkCommands.imageGet(talkGroup, 'img-1');
      expect(e.type, 'image.get');
      expect(body(e), {'roomId': talkGroup, 'imageId': 'img-1'});
      expect(body(TalkCommands.imageGet(talkGroup, 'img-1', part: 3)), {
        'roomId': talkGroup,
        'imageId': 'img-1',
        'part': 3,
      });
      expect(
        () => TalkCommands.imageGet(talkGroup, 'img-1', part: TalkLimits.maxImageParts),
        throwsProto(invalid),
      );
      expect(MessageTypes.clientToServer, contains('image.get'));
    });

    test('all talk command types are client-to-server types', () {
      for (final t in const [
        'group.create',
        'group.invite',
        'group.remove',
        'participant.start',
        'participant.stop',
        'participant.limited',
        'participant.next',
        'ai.projects.list',
        'agent.icon',
      ]) {
        expect(MessageTypes.clientToServer, contains(t));
      }
    });

    test('participant.next names the group, the agent and the project (no lane)', () {
      final e = TalkCommands.next(talkGroup, agentCodex, project: 'app');
      expect(e.type, 'participant.next');
      expect(body(e), {'roomId': talkGroup, 'agentId': agentCodex, 'project': 'app'});
      expect(body(TalkCommands.next(talkGroup, agentCodex)), {
        'roomId': talkGroup,
        'agentId': agentCodex,
      });
      // "바로 전달" (ai.sendnow.v1): one waiting message.
      expect(body(TalkCommands.next(talkGroup, agentCodex, groupMessageId: 'gm-2')), {
        'roomId': talkGroup,
        'agentId': agentCodex,
        'groupMessageId': 'gm-2',
      });
      expect(
        () => TalkCommands.next(talkGroup, agentCodex, groupMessageId: 'bad id'),
        throwsA(isA<ProtocolException>()),
      );
    });
  });

  group('iconPreset', () {
    test('the preset id list is exactly the 24 PC ids', () {
      expect(talkPresetIconIds, [
        'preset:claude',
        'preset:codex',
        'preset:gemini',
        'preset:generic',
        for (var i = 1; i <= 20; i++) 'preset:$i',
      ]);
    });

    test('known preset is kept; unknown but well-formed falls back (null); bad form is rejected', () {
      final known = talk('participant.state', {...participant(), 'iconPreset': 'preset:7'})
          as TalkParticipantState;
      expect(known.iconPreset, 'preset:7');
      final unknown = talk('participant.state', {...participant(), 'iconPreset': 'preset:99'})
          as TalkParticipantState;
      expect(unknown.iconPreset, isNull);
      for (final bad in ['7', 'preset:', 'preset:Robot', 'icon:7', 'preset:a b']) {
        expect(
          () => talk('participant.state', {...participant(), 'iconPreset': bad}),
          throwsProto(invalid),
          reason: bad,
        );
      }
    });
  });

  group('group history (shape kept in ai_talk_history.dart)', () {
    Map<String, Object?> wire(int seq, String type, Map<String, Object?> payload) => {
      'seq': seq,
      'type': type,
      'timestamp': '2026-12-07T00:00:00Z',
      'payload': payload,
    };

    test('request: history.page{roomId, beforeSeq?, limit<=50}', () {
      final e = TalkCommands.historyPage(talkGroup, beforeSeq: 12, limit: 20);
      final m = jsonDecode(e.encode()) as Map<String, Object?>;
      expect(m['type'], 'history.page');
      expect(m['payload'], {'roomId': talkGroup, 'beforeSeq': 12, 'limit': 20});
      expect(
        (jsonDecode(TalkCommands.historyPage(talkGroup).encode()) as Map)['payload'],
        {'roomId': talkGroup, 'limit': 50},
      );
      expect(() => TalkCommands.historyPage(talkGroup, limit: 51), throwsProto(invalid));
      expect(() => TalkCommands.historyPage(talkGroup, beforeSeq: 0), throwsProto(invalid));
    });

    test('result with hasMore is a group page; events newest first', () {
      final page = talk('history.page.result', {
        'v': 1,
        'roomId': talkGroup,
        'events': [
          wire(3, 'message.output', laneOutput('o1', 'hi', turn: 'gm-1')),
          wire(2, 'message.delivery', groupDelivery()),
          wire(1, 'message.user', groupUser()),
        ],
        'hasMore': true,
      }) as TalkHistoryPage;
      expect(page.events.map((e) => e.seq), [3, 2, 1]);
      expect(page.events.first.payload, isA<TalkLaneEvent>());
      expect(page.hasMore, isTrue);
      expect(page.skipped, 0);
    });

    test('§11 page (more) is still an AI page', () {
      final ev = IncomingEvent.parse(
        serverFrame('history.page.result', {
          'v': 1,
          'roomId': 'room-ai-1',
          'events': <Object?>[],
          'more': false,
        }),
      );
      expect(ev, isA<AiServerEvent>());
    });

    test('out-of-order, foreign and unparsable events are skipped and counted', () {
      final page = talk('history.page.result', {
        'roomId': talkGroup,
        'events': [
          wire(5, 'message.user', groupUser()),
          wire(6, 'message.user', groupUser(messageId: 'gm-2')), // 순서 위반
          wire(4, 'message.output', {...laneOutput('o', 'x'), 'groupId': 'room-other'}),
          wire(3, 'message.user', {...groupUser(), 'extra': 1}),
          wire(2, 'participant.state', participant()), // 기록 type 아님
          wire(1, 'message.delivery', groupDelivery()),
        ],
        'hasMore': false,
      }) as TalkHistoryPage;
      expect(page.events.map((e) => e.seq), [5, 1]);
      expect(page.skipped, 4);
    });

    test('unknown top-level field is rejected', () {
      expect(
        () => talk('history.page.result', {
          'roomId': talkGroup,
          'events': <Object?>[],
          'hasMore': false,
          'cursor': 'x',
        }),
        throwsProto(invalid),
      );
    });

    test('snapshot: ai_group entry is decoded (ascending), AI rooms unchanged', () {
      final ev = IncomingEvent.parse(
        serverFrame('sync.snapshot', {
          'v': 1,
          'sequence': 9,
          'historyEpoch': '0' * 32,
          'gap': true,
          'rooms': [
            {
              'roomId': talkGroup,
              'state': groupState(),
              'events': [
                wire(1, 'message.user', groupUser()),
                wire(2, 'message.output', laneOutput('o1', 'hi')),
              ],
              'more': true,
              'history': 'ok',
            },
          ],
        }),
      ) as AiServerEvent;
      final s = ev.payload as AiSyncSnapshot;
      expect(s.rooms, isEmpty);
      final g = s.groups.single;
      expect(g.roomId, talkGroup);
      expect(g.events.map((e) => e.seq), [1, 2]);
      expect(g.more, isTrue);
      expect(s.otherRoomIds, [talkGroup]);
    });
  });

  test('hello: ai.group.v1 counts only with ai.v1', () {
    final ev = IncomingEvent.parse(
      helloFrame(bridgeId: fbBridgeId, deviceId: fbDeviceId, historyEpoch: '0' * 32, aiGroup: true),
    ) as HelloEvent;
    expect(ev.hello.supportsAiGroup, isTrue);
    final no = IncomingEvent.parse(
      helloFrame(bridgeId: fbBridgeId, deviceId: fbDeviceId, aiGroup: true),
    ) as HelloEvent;
    expect(no.hello.supportsAiGroup, isFalse);
  });
}
