// AI Talk 단체방 세션 모델: 타임라인(seq 순서·중복·replay), 에이전트별 말풍선, typing, route_error,
// 한도 표시·시작/멈춤, 아이콘 캐시, lane 승인 카드 전달, 잠금. 그리고 개발용 가짜 Bridge 시나리오.
import 'dart:convert';
import 'dart:typed_data';

import 'package:agettalk/dev/dev_fake_ai.dart';
import 'package:agettalk/dev/dev_fake_bridge.dart';
import 'package:agettalk/dev/dev_fake_talk.dart';
import 'package:agettalk/dev/fake_approval_key_store.dart';
import 'package:agettalk/protocol/protocol.dart';
import 'package:agettalk/session/ai_room_model.dart';
import 'package:agettalk/session/ai_talk_controller.dart';
import 'package:agettalk/session/ai_talk_model.dart';
import 'package:agettalk/session/pending_reply.dart';
import 'package:agettalk/session/room_repository.dart';
import 'package:agettalk/ui/widgets/talk_widgets.dart' show talkLostAgents, talkLostWhole;
import 'package:crypto/crypto.dart' show sha256;
import 'package:flutter_test/flutter_test.dart';

import '../support/fake_bridge.dart';
import '../support/fake_timers.dart';
import '../support/talk_frames.dart';

const epochA = '0123456789abcdef0123456789abcdef';

class H {
  H() {
    repo = RoomRepository(
      bridgeId: fbBridgeId,
      deviceId: fbDeviceId,
      displayName: 'PC',
      connector: connector,
      approvalKeys: FakeApprovalKeyStore(),
      monotonic: () => timers.now,
      wallClock: () => DateTime.utc(2026, 12, 7),
      aiTimer: timers.create,
    );
  }

  final connector = FakeConnector(historyEpoch: epochA, aiGroup: true);
  final timers = FakeTimers();
  late final RoomRepository repo;

  AiTalkController get talk => repo.talks.room(talkGroup)!;
  FakeConnection get bridge => connector.current;

  Future<void> connect({bool complete = true}) async {
    await repo.connect();
    await pumpEventQueue();
    bridge.event('room.list.result', {
      'rooms': [groupState()],
    }, crid: bridge.crid(bridge.last('room.list')));
    await pumpEventQueue();
    if (complete) await this.complete(0);
  }

  Future<void> complete(int sequence) async {
    bridge.event('sync.complete', {
      'sequence': sequence,
      'historyEpoch': epochA,
      'historyUnavailable': <String>[],
    }, crid: bridge.crid(bridge.last('sync.request')));
    await pumpEventQueue();
  }

  Future<void> ev(String type, Map<String, Object?> p, {int? seq, String? crid}) async {
    bridge.event(type, p, roomId: p['roomId'] as String?, crid: crid, sequence: seq);
    await pumpEventQueue();
  }

  Future<void> agents() async {
    await ev('participant.state', participant(state: 'running'));
    await ev(
      'participant.state',
      participant(agentId: agentCodex, handle: 'codex', name: 'Codex', adapterKind: 'codex', laneId: laneCodex),
    );
  }

  List<TalkMessage> agentBubbles() => [
    for (final i in talk.items)
      if (i is TalkMessage && i.sender == TalkSender.agent) i,
  ];

  Map<String, Object?> lastPayload(String type) => bridge.payload(bridge.last(type));
}

void main() {
  test('capability: talk is supported only when hello lists ai.group.v1', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    expect(h.talk.supported, isTrue);
    expect(h.talk.group?.roomId, talkGroup);

    final h2 = H()..connector.aiGroup = false;
    addTearDown(h2.repo.dispose);
    await h2.connect();
    expect(h2.talk.supported, isFalse);
    expect(() => h2.repo.talks.createChat('AI Talk'), throwsStateError);
  });

  test('send → accepted → user(seq) → delivery → delta → output: one user, one agent bubble', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.agents();

    final mine = h.talk.sendMessage('@claude hi');
    final sent = h.bridge.last('message.send');
    final crid = h.bridge.crid(sent);
    expect(h.bridge.payload(sent), {'roomId': talkGroup, 'text': '@claude hi'});

    await h.ev('message.accepted', {
      'v': 1,
      'roomId': talkGroup,
      'messageId': 'gm-1',
      'state': 'queued',
      'duplicate': false,
    }, crid: crid);
    expect(mine.messageId, 'gm-1');

    await h.ev('message.user', groupUser(deviceId: fbDeviceId, clientRequestId: crid), seq: 1);
    final users = h.talk.items.whereType<TalkMessage>().where((m) => m.sender == TalkSender.user);
    expect(users.single, same(mine));
    expect(mine.targets, [agentClaude]);
    expect(mine.seq, 1);

    await h.ev('message.delivery', groupDelivery(), seq: 2);
    expect(h.talk.typingAgents.map((p) => p.agentId), [agentClaude]);

    await h.ev('message.delta', laneDelta('o1', 'Wor', 0), seq: null);
    expect(h.talk.typingAgents, isEmpty, reason: 'first output ends typing');
    expect(h.agentBubbles().single.output!.isFinal, isFalse);

    await h.ev('message.output', laneOutput('o1', 'Working', turn: 'gm-1'), seq: 3);
    final b = h.agentBubbles().single;
    expect(b.output!.isFinal, isTrue);
    expect(b.output!.text, 'Working');
    expect(b.agentId, agentClaude);
    expect(b.turnMessageId, 'gm-1');
    expect(b.seq, 3);
  });

  test('two agents stream at once into separate bubbles', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.agents();

    await h.ev('message.delta', laneDelta('c1', 'A', 0));
    await h.ev('message.delta', laneDelta('x1', 'B', 0, agentId: agentCodex, laneId: laneCodex));
    await h.ev('message.delta', laneDelta('c1', 'AA', 0));
    expect(h.agentBubbles().length, 2);
    await h.ev('message.output', laneOutput('x1', 'Bdone', agentId: agentCodex, laneId: laneCodex), seq: 4);
    await h.ev('message.output', laneOutput('c1', 'Adone'), seq: 5);
    final bubbles = h.agentBubbles();
    expect(bubbles.map((b) => b.agentId), [agentCodex, agentClaude]);
    expect(bubbles.map((b) => b.output!.text), ['Bdone', 'Adone']);
  });

  test('timeline is ordered by seq and duplicates are dropped', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.agents();
    await h.ev('message.output', laneOutput('o5', 'five'), seq: 5);
    await h.ev('message.output', laneOutput('o4', 'four'), seq: 4);
    await h.ev('message.output', laneOutput('o4', 'four'), seq: 4);
    expect(h.agentBubbles().map((b) => b.output!.text), ['four', 'five']);
  });

  test('replayed deliveries do not show typing', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect(complete: false);
    await h.agents();
    await h.ev('message.user', groupUser(deviceId: 'other-device'), seq: 1);
    await h.ev('message.delivery', groupDelivery(), seq: 2);
    expect(h.talk.typingAgents, isEmpty);
    await h.complete(2);
    expect(h.talk.typingAgents, isEmpty);
  });

  for (final (label, state, reason) in const [
    ('idle', 'idle', null),
    ('no_reply', 'running', 'no_reply'),
    ('limited?', 'limited?', null),
    ('limited_manual', 'limited_manual', null),
    ('error', 'error', null),
    ('offline', 'offline', null),
  ]) {
    test('typing ends on $label', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.agents();
      await h.ev('message.delivery', groupDelivery(), seq: 1);
      expect(h.talk.typingAgents, isNotEmpty);
      await h.ev(
        'participant.state',
        participant(state: state, reason: reason, laneId: state == 'offline' ? null : laneClaude),
      );
      expect(h.talk.typingAgents, isEmpty);
    });
  }

  test('queued delivery shows typing even when the lane is idle; waiting_for shows a reason instead', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.agents();
    await h.ev('message.delivery', groupDelivery(agentId: agentCodex, state: 'queued'), seq: 1);
    expect(h.talk.typingAgents.map((p) => p.agentId), [agentCodex]);
    await h.ev(
      'participant.state',
      participant(
        agentId: agentCodex,
        handle: 'codex',
        name: 'Codex',
        adapterKind: 'codex',
        laneId: laneCodex,
        state: 'starting',
        reason: 'waiting_for',
        waitingFor: agentClaude,
      ),
    );
    expect(h.talk.typingAgents, isEmpty);
    expect(h.talk.waitingAgents.map((p) => p.agentId), [agentCodex]);
  });

  test('route_error replaces my message with a non-persistent card; a choice only fixes the draft', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.agents();
    h.talk.sendMessage('@claud hi');
    final crid = h.bridge.crid(h.bridge.last('message.send'));
    final before = h.bridge.sent.length;
    await h.ev('message.route_error', routeError(clientRequestId: crid));
    final card = h.talk.items.whereType<TalkRouteErrorItem>().single;
    expect(card.kind, TalkRouteErrorKind.unknown);
    expect(card.seq, isNull);
    expect(h.talk.items.whereType<TalkMessage>(), isEmpty);
    expect(h.talk.correctedText(card, 'claude'), '@claude hi');
    expect(h.talk.correctedText(card, 'not-a-choice'), isNull);
    expect(h.bridge.sent.length, before, reason: 'nothing is re-sent automatically');
    h.talk.dismiss(card);
    expect(h.talk.items, isEmpty);
  });

  test('manual limited, start and stop name the agent, never a lane', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.agents();
    final until = DateTime.utc(2026, 12, 7, 5);
    h.talk.setLimited(agentClaude, on: true, until: until);
    expect(h.lastPayload('participant.limited'), {
      'roomId': talkGroup,
      'agentId': agentClaude,
      'on': true,
      'until': '2026-12-07T05:00:00.000Z',
    });
    h.talk.start(agentCodex);
    expect(h.lastPayload('participant.start'), {'roomId': talkGroup, 'agentId': agentCodex});
    h.talk.stop(agentClaude);
    expect(h.lastPayload('participant.stop'), {'roomId': talkGroup, 'agentId': agentClaude});
    h.talk.sendKey(agentClaude, AiKey.enter);
    final key = h.lastPayload('message.key');
    expect(key['agentId'], agentClaude);
    expect(key.containsKey('roomId') && key['roomId'] == talkGroup, isTrue);
    expect(jsonEncode(h.bridge.sent), isNot(contains(laneClaude)));
  });

  test('server error for a talk request is reported to the talk controller', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.agents();
    h.talk.start(agentCodex);
    final crid = h.bridge.crid(h.bridge.last('participant.start'));
    await h.ev('error', {'code': 'ai.root_not_set', 'message': 'x'}, crid: crid);
    expect(h.talk.lastError, 'ai.root_not_set');
  });

  test('icons: fetched once per iconId, verified, cached, broken → preset', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    final bytes = Uint8List.fromList([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3]);
    final id = sha256.convert(bytes).toString();
    await h.ev('participant.state', participant(iconId: id, iconRev: 1));
    final req = h.bridge.last('agent.icon');
    expect(h.bridge.payload(req), {'roomId': talkGroup, 'agentId': agentClaude, 'iconId': id});
    await h.ev('participant.state', participant(iconId: id, iconRev: 1, state: 'running'));
    expect(h.bridge.ofType('agent.icon').length, 1, reason: 'same iconId/iconRev: no refetch');

    await h.ev('agent.icon.result', {
      'v': 1,
      'roomId': talkGroup,
      'agentId': agentClaude,
      'iconId': id,
      'mime': 'image/png',
      'data': base64.encode(bytes),
    }, crid: h.bridge.crid(req));
    final p = h.talk.participant(agentClaude)!;
    expect(h.talk.iconBytes(p), bytes);
    h.talk.markIconBroken(id);
    expect(h.talk.iconBytes(p), isNull);
  });

  test('images (설계 §6.3): fetched on demand part by part, checked, cached, errors kept', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.agents();
    const partBytes = TalkLimits.imagePartBytes;
    const total = partBytes + 5;
    final bytes = Uint8List(total)..setAll(0, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    await h.ev('message.image', agentImage(bytes: total, width: 2, height: 2), seq: 3);
    final item = h.talk.items.whereType<TalkMessage>().firstWhere((m) => m.image != null);
    expect(item.sender, TalkSender.agent);
    expect(item.output!.text, 'chart');
    final img = item.image!;
    expect(h.talk.imageState('img-1'), TalkImageLoad.idle);
    expect(h.bridge.ofType('image.get'), isEmpty, reason: 'only when the screen asks');

    h.talk.requestImage(img);
    h.talk.requestImage(img);
    await pumpEventQueue();
    expect(h.bridge.ofType('image.get').length, 1, reason: 'one fetch at a time per image');
    expect(h.talk.imageState('img-1'), TalkImageLoad.loading);
    final r0 = h.bridge.last('image.get');
    expect(h.bridge.payload(r0), {'roomId': talkGroup, 'imageId': 'img-1'});
    await h.ev(
      'image.get.result',
      imagePart(bytes.sublist(0, partBytes), bytes: total, parts: 2),
      crid: h.bridge.crid(r0),
    );
    final r1 = h.bridge.last('image.get');
    expect(h.bridge.payload(r1), {'roomId': talkGroup, 'imageId': 'img-1', 'part': 1});
    await h.ev(
      'image.get.result',
      imagePart(bytes.sublist(partBytes), bytes: total, part: 1, parts: 2),
      crid: h.bridge.crid(r1),
    );
    expect(h.talk.imageState('img-1'), TalkImageLoad.ready);
    expect(h.talk.imageOf('img-1'), bytes);
    // Cached: no new request.
    h.talk.requestImage(img);
    expect(h.bridge.ofType('image.get').length, 2);

    // An error is kept until "다시".
    await h.ev('message.image', agentImage(imageId: 'img-2', bytes: 10), seq: 4);
    final img2 = h.talk.items.whereType<TalkMessage>().last.image!;
    h.talk.requestImage(img2);
    await h.ev(
      'error',
      {'code': 'image.unknown', 'message': 'x'},
      crid: h.bridge.crid(h.bridge.last('image.get')),
    );
    expect(h.talk.imageState('img-2'), TalkImageLoad.failed);
    expect(h.talk.imageError('img-2'), 'image.unknown');
    h.talk.requestImage(img2);
    expect(h.bridge.ofType('image.get').length, 3);
    h.talk.retryImage(img2);
    expect(h.bridge.ofType('image.get').length, 4);
    // Bytes that are not the announced type: refused before any decode.
    await h.ev(
      'image.get.result',
      imagePart(List<int>.filled(10, 1), imageId: 'img-2', bytes: 10, parts: 1),
      crid: h.bridge.crid(h.bridge.last('image.get')),
    );
    expect(h.talk.imageState('img-2'), TalkImageLoad.failed);
    expect(h.talk.imageError('img-2'), 'image.mismatch');
    expect(h.talk.imageOf('img-2'), isNull);

    // The cache keeps the most recent ones.
    final small = Uint8List.fromList([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2]);
    for (var i = 0; i < TalkModelLimits.maxImages; i++) {
      await h.ev('message.image', agentImage(imageId: 'img-c$i', bytes: small.length), seq: 10 + i);
      h.talk.requestImage(h.talk.items.whereType<TalkMessage>().last.image!);
      await h.ev(
        'image.get.result',
        imagePart(small, imageId: 'img-c$i', bytes: small.length, parts: 1),
        crid: h.bridge.crid(h.bridge.last('image.get')),
      );
      expect(h.talk.imageOf('img-c$i'), small);
    }
    expect(h.talk.imageOf('img-1'), isNull, reason: 'the oldest went');
    expect(h.talk.imageState('img-1'), TalkImageLoad.idle);

    // The lock forgets the images.
    h.talk.lock();
    expect(h.talk.imageOf('img-c0'), isNull);
  });

  test('images: an answer for another image or part fails the asked one (no endless loading)',
      () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.agents();
    final png = Uint8List.fromList([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2]);
    await h.ev('message.image', agentImage(imageId: 'img-a', bytes: png.length), seq: 3);
    final a = h.talk.items.whereType<TalkMessage>().last.image!;
    h.talk.requestImage(a);
    // Another image's part under img-a's request.
    await h.ev(
      'image.get.result',
      imagePart(png, imageId: 'img-z', bytes: png.length, parts: 1),
      crid: h.bridge.crid(h.bridge.last('image.get')),
    );
    expect(h.talk.imageState('img-a'), TalkImageLoad.failed);
    expect(h.talk.imageError('img-a'), 'image.mismatch');
    // Another part than the one asked (part 1 for part 0).
    const total = TalkLimits.imagePartBytes + 2;
    await h.ev('message.image', agentImage(imageId: 'img-b', bytes: total), seq: 4);
    final b = h.talk.items.whereType<TalkMessage>().last.image!;
    h.talk.requestImage(b);
    await h.ev(
      'image.get.result',
      imagePart([1, 2], imageId: 'img-b', bytes: total, part: 1, parts: 2),
      crid: h.bridge.crid(h.bridge.last('image.get')),
    );
    expect(h.talk.imageState('img-b'), TalkImageLoad.failed);
    expect(h.talk.imageError('img-b'), 'image.mismatch');
    // "다시" then the right answer works.
    h.talk.retryImage(a);
    await h.ev(
      'image.get.result',
      imagePart(png, imageId: 'img-a', bytes: png.length, parts: 1),
      crid: h.bridge.crid(h.bridge.last('image.get')),
    );
    expect(h.talk.imageState('img-a'), TalkImageLoad.ready);
  });

  test('icon error: the same iconId is not asked again until it changes', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.ev('participant.state', participant(iconId: 'a' * 64, iconRev: 1));
    final crid = h.bridge.crid(h.bridge.last('agent.icon'));
    await h.ev('error', {'code': 'agent.icon_unknown', 'message': 'x'}, crid: crid);
    await h.ev('participant.state', participant(iconId: 'a' * 64, iconRev: 1, state: 'running'));
    expect(h.bridge.ofType('agent.icon').length, 1);
    await h.ev('participant.state', participant(iconId: 'b' * 64, iconRev: 2));
    expect(h.bridge.ofType('agent.icon').length, 2);
  });

  test('lane approval cards go through the AI room flow; lanes are hidden from the AI room list', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.agents();
    await h.ev('room.state', laneState(), seq: 1);
    await h.ev('interaction.detected', laneDetected(), seq: 2);
    final lane = h.repo.ai.room(laneClaude)!;
    expect(lane.cards.single.isPending, isTrue);
    expect(h.repo.ai.rooms, isEmpty);
    expect(h.repo.ai.isLane(laneClaude), isTrue);
    expect(h.repo.talks.known(talkGroup)!.agentOfLane(laneClaude), agentClaude);
    for (final m in h.bridge.ofType('history.page')) {
      expect(h.bridge.payload(m)['roomId'], isNot(laneClaude));
    }
    // 목록 갱신이 lane 을 지우지 않는다.
    h.repo.refreshRooms();
    await pumpEventQueue();
    h.bridge.event('room.list.result', {
      'rooms': [groupState()],
    }, crid: h.bridge.crid(h.bridge.last('room.list')));
    await pumpEventQueue();
    expect(h.repo.ai.room(laneClaude), isNotNull);
  });

  test('lock clears the conversation and the draft; unlock re-fetches the latest page', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.agents();
    await h.ev('message.output', laneOutput('o1', 'secret output'), seq: 1);
    h.talk.draft = 'half typed';
    h.repo.lock();
    expect(h.talk.items, isEmpty);
    expect(h.talk.draft, isEmpty);
    expect(() => h.talk.sendMessage('x'), throwsStateError);
    await h.ev('message.output', laneOutput('o2', 'while locked'), seq: 2);
    expect(h.talk.items, isEmpty);
    final pagesBefore = h.bridge.ofType('history.page').length;
    h.repo.unlock();
    expect(h.talk.items, isEmpty, reason: 'no gap marker: the history page refills');
    expect(h.bridge.ofType('history.page').length, pagesBefore + 1);
    expect(h.lastPayload('history.page'), {'roomId': talkGroup, 'limit': 50});
    expect(h.talk.loadingOlder, isTrue);
    expect(h.talk.participants, isNotEmpty, reason: 'participants stay');
  });

  Map<String, Object?> wire(int seq, String type, Map<String, Object?> payload) => {
    'seq': seq,
    'type': type,
    'timestamp': '2026-12-07T00:00:00Z',
    'payload': payload,
  };

  test('group snapshot replaces the timeline with the recent merged history', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.repo.connect();
    await pumpEventQueue();
    h.bridge.event('room.list.result', {
      'rooms': [groupState()],
    }, crid: h.bridge.crid(h.bridge.last('room.list')));
    await pumpEventQueue();
    await h.agents();
    final syncCrid = h.bridge.crid(h.bridge.last('sync.request'));
    h.bridge.event('sync.snapshot', {
      'v': 1,
      'sequence': 3,
      'historyEpoch': epochA,
      'gap': true,
      'rooms': [
        {
          'roomId': talkGroup,
          'state': groupState(),
          'events': [
            wire(1, 'message.user', groupUser(deviceId: 'other-device')),
            wire(2, 'message.delivery', groupDelivery()),
            wire(3, 'message.output', laneOutput('o1', 'past answer', turn: 'gm-1')),
          ],
          'more': true,
          'history': 'ok',
        },
      ],
    }, crid: syncCrid);
    await pumpEventQueue();
    await h.complete(3);
    final items = h.talk.items;
    expect(items.length, 2);
    expect(items.whereType<TalkGapItem>(), isEmpty, reason: 'history ok: no gap marker');
    final user = items.first as TalkMessage;
    expect(user.sender, TalkSender.user);
    expect(user.perAgent[agentClaude], AiDelivery.sent);
    expect((items.last as TalkMessage).output!.text, 'past answer');
    expect(h.talk.hasOlder, isTrue);
    expect(h.talk.typingAgents, isEmpty, reason: 'history never shows typing');
  });

  test('damaged snapshot history shows one gap marker at the top', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.repo.connect();
    await pumpEventQueue();
    h.bridge.event('sync.snapshot', {
      'v': 1,
      'sequence': 1,
      'historyEpoch': epochA,
      'gap': true,
      'rooms': [
        {
          'roomId': talkGroup,
          'state': groupState(),
          'events': [wire(1, 'message.user', groupUser(deviceId: 'other-device'))],
          'more': false,
          'history': 'damaged',
        },
      ],
    }, crid: h.bridge.crid(h.bridge.last('sync.request')));
    await pumpEventQueue();
    expect(h.talk.group?.roomId, talkGroup);
    expect(h.talk.items.first, isA<TalkGapItem>());
    expect(h.talk.items.length, 2);
    expect(h.talk.hasOlder, isFalse);
  });

  test('history.page: older events merge by seq, duplicates dropped, hasMore drives paging', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.agents();
    await h.ev('message.output', laneOutput('o10', 'ten'), seq: 10);
    await h.ev('message.output', laneOutput('o11', 'eleven'), seq: 11);

    h.talk.loadOlder();
    final req = h.bridge.last('history.page');
    expect(h.bridge.payload(req), {'roomId': talkGroup, 'beforeSeq': 10, 'limit': 50});
    expect(h.talk.loadingOlder, isTrue);
    h.talk.loadOlder();
    expect(h.bridge.ofType('history.page').length, 1, reason: 'one page at a time');

    await h.ev('history.page.result', {
      'roomId': talkGroup,
      'events': [
        wire(10, 'message.output', laneOutput('o10', 'ten')), // 이미 있음
        wire(9, 'message.output', laneOutput('o9', 'nine')),
        wire(8, 'message.delivery', groupDelivery()),
        wire(7, 'message.user', groupUser(deviceId: 'other-device')),
      ],
      'hasMore': false,
    }, crid: h.bridge.crid(req));
    final items = h.talk.items;
    expect(items.map((i) => i.seq), [7, 9, 10, 11]);
    expect((items.first as TalkMessage).perAgent[agentClaude], AiDelivery.sent);
    expect(h.talk.hasOlder, isFalse);
    expect(h.talk.loadingOlder, isFalse);
    expect(h.talk.typingAgents, isEmpty);
    expect(items.whereType<TalkGapItem>(), isEmpty);
    h.talk.loadOlder();
    expect(h.bridge.ofType('history.page').length, 1, reason: 'no more pages');
  });

  test('history.page with skipped events shows a gap above that page only', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.ev('message.output', laneOutput('o10', 'ten'), seq: 10);
    h.talk.loadOlder();
    await h.ev('history.page.result', {
      'roomId': talkGroup,
      'events': [
        wire(9, 'message.output', laneOutput('o9', 'nine')),
        wire(8, 'message.user', {...groupUser(), 'bogus': 1}),
        wire(7, 'message.output', laneOutput('o7', 'seven')),
      ],
      'hasMore': true,
    }, crid: h.bridge.crid(h.bridge.last('history.page')));
    final items = h.talk.items;
    expect(items.first, isA<TalkGapItem>());
    expect(items.skip(1).map((i) => i.seq), [7, 9, 10]);
    expect(h.talk.hasOlder, isTrue);
  });

  test('history.page error ends loading and can be retried', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    h.talk.loadOlder();
    await h.ev('error', {'code': 'history.unavailable', 'message': 'x'},
        crid: h.bridge.crid(h.bridge.last('history.page')));
    expect(h.talk.loadingOlder, isFalse);
    expect(h.talk.historyError, 'history.unavailable');
    h.talk.loadOlder();
    expect(h.bridge.ofType('history.page').length, 2);
  });

  test('icon preset: server preset wins over the adapterKind default; unknown falls back', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.ev('participant.state', {...participant(), 'iconPreset': 'preset:12'});
    expect(h.talk.participant(agentClaude)!.presetId, 'preset:12');
    await h.ev('participant.state', {...participant(), 'iconPreset': 'preset:99'});
    expect(h.talk.participant(agentClaude)!.presetId, 'preset:claude');
    await h.ev('participant.state', participant(adapterKind: 'generic'));
    expect(h.talk.participant(agentClaude)!.presetId, 'preset:generic');
  });

  test('participant.next: only for a waiting agent, names room+agent (no project), answered by room.state', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.agents();
    expect(() => h.talk.next(agentCodex), throwsStateError, reason: 'not waiting');
    await h.ev(
      'participant.state',
      participant(
        agentId: agentCodex,
        handle: 'codex',
        name: 'Codex',
        adapterKind: 'codex',
        laneId: laneCodex,
        project: 'app',
        reason: 'waiting_for',
        waitingFor: agentClaude,
      ),
    );
    expect(h.talk.waitingForName(agentCodex, project: 'app'), 'Claude',
        reason: 'waitingFor is an agentId');
    expect(h.talk.lanesOf(agentCodex).map((p) => p.project), ['app'],
        reason: 'same lane, new address replaces the old');
    h.talk.next(agentCodex, project: 'app');
    final req = h.bridge.last('participant.next');
    expect(h.bridge.payload(req), {'roomId': talkGroup, 'agentId': agentCodex});
    expect(jsonEncode(h.bridge.sent), isNot(contains(laneCodex)));
    await h.ev('room.state', groupState(), crid: h.bridge.crid(req));
    expect(h.talk.lastError, isNull);
  });

  group('deliver now (ai.sendnow.v1)', () {
    Future<H> rig({bool sendNow = true}) async {
      final h = H();
      if (sendNow) h.connector.extraCaps = const ['ai.sendnow.v1'];
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.agents();
      return h;
    }

    TalkMessage mineMsg(H h, String id) => h.talk.items.whereType<TalkMessage>().firstWhere(
      (m) => m.sender == TalkSender.user && m.messageId == id,
    );

    Future<void> waitingSecond(H h) async {
      // Claude is busy with gm-1; gm-2 to Claude waits for Claude's own turn. The Bridge shows
      // Claude as it is then (send_now.rs asserts it): `running`, no `waiting_for`.
      await h.ev('message.user', groupUser(deviceId: fbDeviceId), seq: 1);
      await h.ev('message.delivery', groupDelivery(), seq: 2);
      await h.ev(
        'message.user',
        groupUser(deviceId: fbDeviceId, messageId: 'gm-2', clientRequestId: 'crid-2', text: '@claude more'),
        seq: 3,
      );
      await h.ev(
        'participant.state',
        participant(state: 'running'),
      );
    }

    test('only a waiting, undelivered message of mine; sends its groupMessageId', () async {
      final h = await rig();
      expect(h.talk.supportsSendNow, isTrue);
      await waitingSecond(h);
      expect(h.talk.deliverNowAgents(mineMsg(h, 'gm-1')), isEmpty, reason: 'already delivered');
      final m = mineMsg(h, 'gm-2');
      expect(h.talk.deliverNowAgents(m), [agentClaude]);
      h.talk.deliverNow(m, agentClaude);
      final req = h.bridge.last('participant.next');
      expect(h.bridge.payload(req), {'roomId': talkGroup, 'agentId': agentClaude, 'groupMessageId': 'gm-2'});
      // A refusal (a prompt is shown) is shown; the message still waits.
      await h.ev('error', {'code': 'ai.interaction_pending', 'message': 'x'}, crid: h.bridge.crid(req));
      expect(h.talk.lastError, 'ai.interaction_pending');
      expect(h.talk.deliverNowAgents(m), [agentClaude]);
      // Written: no more button.
      await h.ev('message.delivery', groupDelivery(groupMessageId: 'gm-2'), seq: 4);
      expect(h.talk.deliverNowAgents(m), isEmpty);
    });

    test('an older Bridge: no button, and nothing is sent', () async {
      final h = await rig(sendNow: false);
      expect(h.talk.supportsSendNow, isFalse);
      await waitingSecond(h);
      final m = mineMsg(h, 'gm-2');
      expect(h.talk.deliverNowAgents(m), isEmpty);
      expect(() => h.talk.deliverNow(m, agentClaude), throwsStateError);
      expect(h.bridge.ofType('participant.next'), isEmpty);
    });

    test("another device's message and a message whose agent does not wait get no button", () async {
      final h = await rig();
      await h.ev('message.user', groupUser(), seq: 1);
      await h.ev('participant.state', participant(reason: 'waiting_for', waitingFor: agentCodex));
      expect(h.talk.deliverNowAgents(mineMsg(h, 'gm-1')), isEmpty, reason: 'not mine');
      await h.ev(
        'message.user',
        groupUser(deviceId: fbDeviceId, messageId: 'gm-2', clientRequestId: 'crid-2', targets: const [agentCodex], tokens: const ['@codex']),
        seq: 2,
      );
      expect(h.talk.deliverNowAgents(mineMsg(h, 'gm-2')), isEmpty, reason: 'codex does not wait');
    });
  });

  test('new group error codes reach the talk controller', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    for (final code in const ['ai.cwd_policy', 'profile.reapproval_required', 'store.unavailable']) {
      h.talk.invite('exec-1');
      await h.ev('error', {'code': code, 'message': 'x'},
          crid: h.bridge.crid(h.bridge.last('group.invite')));
      expect(h.talk.lastError, code);
    }
  });

  test('route_error multiple_projects / empty_body with token "" make a card without choices', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.agents();
    h.talk.sendMessage('#a #b hi');
    var crid = h.bridge.crid(h.bridge.last('message.send'));
    await h.ev(
      'message.route_error',
      routeError(clientRequestId: crid, token: '', kind: 'multiple_projects', choices: const []),
    );
    final card = h.talk.items.whereType<TalkRouteErrorItem>().single;
    expect(card.kind, TalkRouteErrorKind.multipleProjects);
    expect(card.token, '');
    expect(h.talk.correctedText(card, 'a'), isNull);
    h.talk
      ..dismiss(card)
      ..sendMessage('@claude ');
    crid = h.bridge.crid(h.bridge.last('message.send'));
    await h.ev(
      'message.route_error',
      routeError(clientRequestId: crid, token: '', kind: 'empty_body', choices: const []),
    );
    expect(h.talk.items.whereType<TalkRouteErrorItem>().single.kind, TalkRouteErrorKind.emptyBody);
  });

  test('a participant without handle stays out of routing; a deleted profile still shows', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.ev('participant.state', {...participant(state: 'installed', laneId: null), 'handle': null});
    final p = h.talk.participant(agentClaude)!;
    expect(p.hasHandle, isFalse);
    expect(p.name, 'Claude');
    await h.ev('participant.state', {
      'v': 1,
      'roomId': talkGroup,
      'agentId': agentCodex,
      'state': 'error',
      'since': '2026-12-08T00:00:00.000Z',
    });
    expect(h.talk.participant(agentCodex)!.presetId, 'preset:generic');
  });

  test('after a snapshot sync, re-sent lane cards keep one card per requestId; stale ones go', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.repo.connect();
    await pumpEventQueue();
    final syncCrid = h.bridge.crid(h.bridge.last('sync.request'));
    // 단체방 항목 바로 앞: lane room.state(순번 없음, 단체방은 아직 모름).
    await h.ev('room.state', laneState(), crid: syncCrid);
    expect(h.repo.ai.isLane(laneClaude), isTrue);
    expect(h.repo.talks.known(talkGroup)!.agentOfLane(laneClaude), agentClaude);
    h.bridge.event('sync.snapshot', {
      'v': 1,
      'sequence': 0,
      'historyEpoch': epochA,
      'gap': true,
      'rooms': [
        {'roomId': talkGroup, 'state': groupState(), 'events': <Object?>[], 'more': false, 'history': 'ok'},
      ],
    }, crid: syncCrid);
    await pumpEventQueue();
    expect(h.talk.group?.roomId, talkGroup);
    await h.complete(0);
    // sync.complete 뒤: 열린 카드를 다시 보낸다(순번 없음). 두 번 와도 한 장.
    await h.ev('interaction.detected', laneDetected());
    await h.ev('interaction.detected', laneDetected());
    await h.ev('interaction.detected', laneDetected(requestId: 'ir-2'));
    final lane = h.repo.ai.room(laneClaude)!;
    expect(lane.cards.map((c) => c.requestId), ['ir-1', 'ir-2']);

    // 다시 연결: 이번에는 ir-2 만 열려 있다 → ir-1 은 남지 않는다.
    h.bridge.drop();
    await pumpEventQueue();
    await h.repo.connect();
    await pumpEventQueue();
    final crid2 = h.bridge.crid(h.bridge.last('sync.request'));
    h.bridge.event('sync.snapshot', {
      'v': 1,
      'sequence': 0,
      'historyEpoch': epochA,
      'gap': true,
      'rooms': [
        {'roomId': talkGroup, 'state': groupState(), 'events': <Object?>[], 'more': false, 'history': 'ok'},
      ],
    }, crid: crid2);
    await pumpEventQueue();
    await h.complete(0);
    await h.ev('interaction.detected', laneDetected(requestId: 'ir-2'));
    expect(h.repo.ai.room(laneClaude)!.cards.map((c) => c.requestId), ['ir-2']);
  });

  test('a page cut by the frame limit (hasMore, nothing skipped) shows no gap and no duplicate', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.ev('message.output', laneOutput('o20', 'twenty'), seq: 20);
    h.talk.loadOlder();
    // 서버가 19..10 중 오래된 쪽(10..14)을 프레임 한도로 뺐다.
    await h.ev('history.page.result', {
      'roomId': talkGroup,
      'events': [
        for (var s = 19; s >= 15; s--) wire(s, 'message.output', laneOutput('o$s', 'n$s')),
      ],
      'hasMore': true,
    }, crid: h.bridge.crid(h.bridge.last('history.page')));
    expect(h.talk.items.whereType<TalkGapItem>(), isEmpty);
    expect(h.talk.items.map((i) => i.seq), [15, 16, 17, 18, 19, 20]);
    h.talk.loadOlder();
    final next = h.bridge.last('history.page');
    expect(h.bridge.payload(next)['beforeSeq'], 15, reason: 'continues from the oldest on screen');
    await h.ev('history.page.result', {
      'roomId': talkGroup,
      'events': [
        for (var s = 15; s >= 10; s--) wire(s, 'message.output', laneOutput('o$s', 'n$s')),
      ],
      'hasMore': false,
    }, crid: h.bridge.crid(next));
    expect(h.talk.items.map((i) => i.seq), [10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20]);
    expect(h.talk.items.whereType<TalkGapItem>(), isEmpty);
  });

  group('one participant.state per lane (agentId, project)', () {
    Future<void> twoLanes(H h, {String rootState = 'idle', String appState = 'idle'}) async {
      await h.ev('participant.state', participant(state: rootState));
      await h.ev(
        'participant.state',
        participant(state: appState, laneId: laneClaudeApp, project: 'app'),
      );
    }

    test('two lanes of one agent are two entries; one agent for chips and routing', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await twoLanes(h, appState: 'running');
      expect(h.talk.entries.length, 2);
      expect(h.talk.participants.map((p) => p.agentId), [agentClaude]);
      expect(h.talk.routeParticipants.length, 1);
      expect(h.talk.lanesOf(agentClaude).map((p) => p.project), [null, 'app']);
      // 대표: running 이 idle 보다 앞선다.
      expect(h.talk.participant(agentClaude)!.project, 'app');
      await h.ev(
        'participant.state',
        participant(state: 'idle', laneId: laneClaudeApp, project: 'app'),
      );
      // 둘 다 idle: 가장 최근에 바뀐 줄.
      expect(h.talk.participant(agentClaude)!.project, 'app');
      await h.ev('participant.state', participant(state: 'idle'));
      expect(h.talk.participant(agentClaude)!.project, isNull);
    });

    test('a lane-less state replaces the lanes; a lane state removes the lane-less one', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await twoLanes(h);
      await h.ev('participant.state', participant(state: 'needs_reapproval', laneId: null));
      expect(h.talk.entries.single.hasLane, isFalse);
      await h.ev(
        'participant.state',
        participant(state: 'offline', laneId: laneClaudeApp, project: 'app'),
      );
      expect(h.talk.entries.single.project, 'app');
    });

    test('#project message: typing and delivery belong to that lane only', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      // `sent` 의 점은 lane 이 `running` 일 때만(설계 §5.4, SEC-TALK-14): 두 lane 모두 running 이어야
      // "그 lane 에만" 을 가릴 수 있다.
      await twoLanes(h, rootState: 'running', appState: 'running');
      await h.ev(
        'message.user',
        groupUser(deviceId: 'other', tokens: const ['#app', '@claude'], text: '#app @claude go'),
        seq: 1,
      );
      await h.ev('message.delivery', groupDelivery(), seq: 2);
      expect(h.talk.typingAgents.map((p) => p.key), [(agentClaude, 'app')]);
      await h.ev(
        'message.delta',
        laneDelta('o1', 'wo', 0, laneId: laneClaudeApp, project: 'app'),
      );
      expect(h.talk.typingAgents, isEmpty);
      await h.ev(
        'message.output',
        laneOutput('o1', 'work done', laneId: laneClaudeApp, project: 'app', turn: 'gm-1'),
        seq: 3,
      );
      final b = h.agentBubbles().single;
      expect(b.project, 'app');
      expect(b.laneId, laneClaudeApp);
      expect(b.output!.text, 'work done');
      expect((h.talk.items.first as TalkMessage).perAgent[agentClaude], AiDelivery.sent);
    });

    test('no #project: the root lane gets the typing; failed delivery stops only it', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await twoLanes(h, appState: 'running');
      await h.ev('message.user', groupUser(deviceId: 'other'), seq: 1);
      await h.ev('message.delivery', groupDelivery(state: 'queued'), seq: 2);
      expect(h.talk.typingAgents.map((p) => p.key), [(agentClaude, null)]);
      await h.ev(
        'message.delivery',
        groupDelivery(state: 'failed', reason: 'not_running'),
        seq: 3,
      );
      expect(h.talk.typingAgents, isEmpty);
    });

    test('commands name the room and agent only: stop/key never carry a project; limited is per agent', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await twoLanes(h);
      h.talk.stop(agentClaude, project: 'app');
      expect(h.lastPayload('participant.stop'), {
        'roomId': talkGroup,
        'agentId': agentClaude,
        // 채팅방마다 폴더 하나: project 를 보내지 않는다.
      });
      h.talk.sendKey(agentClaude, AiKey.enter, project: 'app');
      expect(h.lastPayload('message.key').containsKey('project'), isFalse);
      h.talk.sendKey(agentClaude, AiKey.enter);
      expect(h.lastPayload('message.key').containsKey('project'), isFalse);
      h.talk.setLimited(agentClaude, on: true, until: DateTime.utc(2026, 12, 7, 5));
      expect(h.lastPayload('participant.limited').containsKey('project'), isFalse);
      expect(h.talk.lanesOf(agentClaude).every((l) => l.manualUntil != null), isTrue);
      expect(jsonEncode(h.bridge.sent), isNot(contains(laneClaudeApp)));
    });

    test('routing preview names the receiving lane and whether it runs', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await twoLanes(h, rootState: 'installed');
      // root lane 은 꺼져 있고(installed) app lane 만 실행 중.
      expect(h.talk.knownProjects, ['app']);
      final pv = previewTalkRouting('#app @claude hi', h.talk.routeParticipants, h.talk.knownProjects);
      final t = h.talk.laneTargets(pv.routing!.targets, pv.routing!.project).single;
      expect(t.project, 'app');
      expect(t.running, isTrue);
      final root = h.talk.laneTargets([agentClaude], null).single;
      expect(root.running, isFalse, reason: 'no root lane');
    });
  });

  test('lock clears pending message refs, projects and lastError', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.agents();
    h.talk.sendMessage('@claude secret plan');
    final crid = h.bridge.crid(h.bridge.last('message.send'));
    h.talk
      ..projects = const ['app']
      ..lastError = 'ai.root_not_set';
    h.talk.lock();
    expect(h.talk.owns(crid), isFalse, reason: 'no reference to the plaintext message');
    expect(h.talk.projects, isEmpty);
    expect(h.talk.lastError, isNull);
    expect(h.talk.items, isEmpty);
  });

  test('room.history_cleared for the group clears the timeline with a notice', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.ev('message.output', laneOutput('o1', 'old'), seq: 1);
    await h.ev('room.history_cleared', {'v': 1, 'roomId': talkGroup}, seq: 2);
    expect(h.repo.ai.room(talkGroup), isNull);
    final only = h.talk.items.single as TalkMessage;
    expect(only.code, 'history.cleared');
    expect(h.talk.hasOlder, isFalse);
  });

  test('group history.unavailable locks sending until room.state{historyUnavailable:false}', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.ev('history.unavailable', {'v': 1, 'roomId': talkGroup, 'code': 'history.unavailable'});
    expect(h.talk.historyLocked, isTrue);
    await h.ev('room.state', groupState());
    expect(h.talk.historyLocked, isTrue, reason: 'no historyUnavailable field: unchanged');
    await h.ev('room.state', {...groupState(), 'historyUnavailable': false});
    expect(h.talk.historyLocked, isFalse);

    // 같은 코드가 message.send / message.key 의 오류로 와도 잠긴다.
    await h.agents();
    h.talk.sendMessage('@claude hi');
    await h.ev('error', {'code': 'history.unavailable', 'message': 'x'},
        crid: h.bridge.crid(h.bridge.last('message.send')));
    expect(h.talk.historyLocked, isTrue);
    await h.ev('room.state', {...groupState(), 'historyUnavailable': false});
    h.talk.sendKey(agentClaude, AiKey.enter);
    await h.ev('error', {'code': 'history.unavailable', 'message': 'x'},
        crid: h.bridge.crid(h.bridge.last('message.key')));
    expect(h.talk.historyLocked, isTrue);
  });

  test('lane room.history_cleared drops only that lane\'s earlier output, with a notice', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.agents();
    await h.ev('message.output', laneOutput('o1', 'claude old'), seq: 1);
    await h.ev(
      'message.output',
      laneOutput('o2', 'codex old', agentId: agentCodex, laneId: laneCodex),
      seq: 2,
    );
    await h.ev(
      'room.history_cleared',
      {'v': 1, 'roomId': laneClaude, 'groupId': talkGroup, 'agentId': agentClaude},
      seq: 3,
    );
    final agentTexts = [for (final b in h.agentBubbles()) b.output!.text];
    expect(agentTexts, ['codex old']);
    final notice = h.talk.items.last as TalkMessage;
    expect(notice.code, 'lane.history_cleared');
    expect(notice.agentId, agentClaude);
  });

  test('a lane-scoped frame without groupId is unknown: counted and a gap, never drawn', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.agents();
    await h.ev('room.state', laneState(), seq: 1);
    final bare = {...laneOutput('o1', 'stray')}
      ..remove('groupId')
      ..remove('agentId');
    await h.ev('message.output', bare, seq: 2);
    expect(h.talk.unknownGroupEvents, 1);
    expect(h.talk.items.whereType<TalkGapItem>(), hasLength(1));
    expect(h.agentBubbles(), isEmpty);
    expect(h.repo.ai.room(laneClaude)!.items.whereType<AiOutputItem>(), isEmpty);
  });

  test('an unknown AI event for the group id is counted, not handed to the AI rooms', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.ev('room.activity', {'v': 1, 'roomId': talkGroup, 'state': 'output', 'sinceMs': 0});
    expect(h.talk.unknownGroupEvents, 1);
    expect(h.repo.ai.room(talkGroup), isNull);
  });

  test('delta then output through the talk path (live lane events carry groupId/agentId)', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.agents();
    await h.ev('message.delta', laneDelta('o9', 'partial', 0));
    expect(h.agentBubbles().single.output!.text, 'partial');
    expect(h.agentBubbles().single.output!.isFinal, isFalse);
    await h.ev('message.output', laneOutput('o9', 'partial and final'), seq: 1);
    expect(h.agentBubbles().single.output!.text, 'partial and final');
    expect(h.agentBubbles().single.output!.isFinal, isTrue);
    expect(h.repo.ai.room(laneClaude)?.items ?? const [], isEmpty,
        reason: 'output is drawn by the talk controller, not as an AI room');
  });

  group('participant.state(offline) and the stored session.ended of the same lane, either order', () {
    List<TalkMessage> endNotices(H h) => [
      for (final i in h.talk.items)
        if (i is TalkMessage && i.sender == TalkSender.system && i.code == 'session.ended.exited') i,
    ];

    void expectEnded(H h) {
      expect(h.talk.typingAgents, isEmpty, reason: 'no stuck typing');
      expect(h.talk.participant(agentClaude)!.state, TalkAgentState.offline);
      expect(endNotices(h), hasLength(1));
      expect(endNotices(h).single.seq, 3);
      expect(h.agentBubbles().where((b) => !b.output!.isFinal), isEmpty, reason: 'open delta dropped');
      final lane = h.repo.ai.room(laneClaude)!;
      expect(
        lane.items.whereType<AiNoticeItem>().where((n) => n.code == 'session.ended.exited'),
        hasLength(1),
      );
      expect(h.repo.ai.rooms, isEmpty, reason: 'the lane stays hidden');
    }

    Future<H> running() async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.agents();
      await h.ev('room.state', laneState(), seq: 1);
      await h.ev('message.delivery', groupDelivery(), seq: 2);
      expect(h.talk.typingAgents.map((p) => p.agentId), [agentClaude]);
      return h;
    }

    for (final laneless in [true, false]) {
      final offline = participant(state: 'offline', laneId: laneless ? null : laneClaude);
      final how = laneless ? 'lane-less offline' : 'offline on the lane';

      test('$how first, then session.ended', () async {
        final h = await running();
        await h.ev('message.delta', laneDelta('o1', 'par', 0));
        await h.ev('participant.state', offline);
        expect(h.talk.typingAgents, isEmpty);
        await h.ev('session.ended', laneSessionEnded(), seq: 3);
        expectEnded(h);
        // 끝난 뒤 늦게 온 전달(queued)도 꺼진 줄에 점을 켜지 않는다.
        await h.ev('message.delivery', groupDelivery(groupMessageId: 'gm-2', state: 'queued'), seq: 4);
        expect(h.talk.typingAgents, isEmpty);
      });

      test('session.ended first, then $how', () async {
        final h = await running();
        await h.ev('message.delta', laneDelta('o1', 'par', 0));
        await h.ev('session.ended', laneSessionEnded(), seq: 3);
        expect(h.talk.typingAgents, isEmpty);
        await h.ev('participant.state', offline);
        expectEnded(h);
      });
    }

    test('during replay: live offline before the replayed session.ended, then complete', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect(complete: false);
      await h.agents();
      await h.ev('room.state', laneState(), seq: 1);
      await h.ev('participant.state', participant(state: 'offline', laneId: null));
      await h.ev('session.ended', laneSessionEnded(), seq: 3);
      await h.complete(3);
      // sync.complete 뒤 다시 오는 상태(offline)와 같은 seq 의 재전송은 아무것도 바꾸지 않는다.
      await h.ev('participant.state', participant(state: 'offline', laneId: null));
      await h.ev('session.ended', laneSessionEnded(), seq: 3);
      expect(h.talk.typingAgents, isEmpty);
      expect(h.talk.participant(agentClaude)!.state, TalkAgentState.offline);
      expect(endNotices(h), hasLength(1));
      expect(
        h.repo.ai
            .room(laneClaude)!
            .items
            .whereType<AiNoticeItem>()
            .where((n) => n.code == 'session.ended.exited'),
        hasLength(1),
      );
    });
  });

  test('unlock asks for a sync so the Bridge re-sends open lane approval cards', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.agents();
    await h.ev('room.state', laneState(), seq: 1);
    await h.ev('interaction.detected', laneDetected(), seq: 2);
    expect(h.repo.ai.room(laneClaude)!.cards.single.isPending, isTrue);
    h.repo.lock();
    expect(h.repo.ai.room(laneClaude)!.cards, isEmpty, reason: 'lock clears the card');
    final syncs = h.bridge.ofType('sync.request').length;
    h.repo.unlock();
    h.timers.advance(const Duration(seconds: 1));
    await pumpEventQueue();
    expect(h.bridge.ofType('sync.request').length, syncs + 1);
    expect(
      h.bridge.ofType('history.page').map((m) => h.bridge.payload(m)['roomId']),
      isNot(contains(laneClaude)),
      reason: 'lane history is never paged by lane id',
    );
    await h.complete(2);
    // §12.1: sync.complete 뒤 아직 답하지 않은 lane 카드를 다시 보낸다(순번 없음).
    await h.ev('interaction.detected', laneDetected());
    expect(h.repo.ai.room(laneClaude)!.cards.single.isPending, isTrue, reason: 'card is back');
  });

  test('disconnect: my unanswered message becomes delivery_unknown and typing stops', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.agents();
    final m = h.talk.sendMessage('@claude hi');
    await h.ev('message.delivery', groupDelivery(), seq: 1);
    h.bridge.drop();
    await pumpEventQueue();
    expect(m.shownState, AiDelivery.deliveryUnknown);
    expect(h.talk.typingAgents, isEmpty);
  });

  test('dev fake: group, three agents, route_error and replies', () async {
    final repo = RoomRepository(
      bridgeId: devFakeBridgeId,
      deviceId: devFakeDeviceId,
      displayName: 'dev',
      connector: DevFakeConnector(
        latency: Duration.zero,
        aiStore: DevFakeAiStore(),
        talkStep: Duration.zero,
      ),
      approvalKeys: FakeApprovalKeyStore(),
    );
    addTearDown(repo.dispose);
    await repo.connect();
    await pumpEventQueue();
    final t = repo.talks.room(devTalkGroupId)!;
    expect(t.supported, isTrue);
    expect(t.group?.roomId, devTalkGroupId);
    expect(t.participants.map((p) => p.handle), ['claude', 'codex', 'gemini']);
    expect(t.participant('agent-gemini')!.estimated, isTrue);
    expect(repo.ai.rooms.map((r) => r.roomId), isNot(contains('lane-agent-claude')));

    t.sendMessage('@claud hi');
    await pumpEventQueue();
    expect(t.items.whereType<TalkRouteErrorItem>().single.choices, contains('claude'));

    t.sendMessage('@claude @codex hello');
    await pumpEventQueue();
    final agentOut = [
      for (final i in t.items)
        if (i is TalkMessage && i.sender == TalkSender.agent) i.agentId,
    ];
    expect(agentOut.toSet(), {'agent-claude', 'agent-codex'});
    expect(t.typingAgents, isEmpty);
    expect(t.participant('agent-codex')!.presetId, 'preset:7');
    expect(t.participant('agent-claude')!.presetId, 'preset:claude');

    // Claude 는 lane 두 개(root, #agettalk): 칩은 하나, 줄은 둘. #agettalk 메시지는 그 lane 이 답한다.
    expect(t.lanesOf('agent-claude').map((l) => l.project), [null, 'agettalk']);
    t.sendMessage('#agettalk @claude check');
    await pumpEventQueue();
    final projBubble = [
      for (final i in t.items)
        if (i is TalkMessage && i.sender == TalkSender.agent && i.project == 'agettalk') i,
    ];
    expect(projBubble, hasLength(1));
    expect(t.typingAgents, isEmpty);

    // 이 기기의 대화를 지우고 Bridge 기록에서 다시 받는다(history.page, 새것부터).
    final before = t.items.whereType<TalkMessage>().length;
    t
      ..clearLocal()
      ..hasOlder = true
      ..loadOlder();
    await pumpEventQueue();
    expect(t.loadingOlder, isFalse);
    expect(t.hasOlder, isFalse);
    expect(t.items.whereType<TalkMessage>().length, before);
  });

  // 2026-12-11 실기기: 방마다 제 폴더가 있어 lane 의 participant.state 는 언제나 `project`(방 폴더
  // 이름)를 가지는데, 메시지에는 `#` 토큰이 없다(project=null). (agentId, null) 줄을 찾지 못해 보내기·
  // message.user·delivery 어디서도 기다림이 생기지 않았다(점이 아예 안 보임).
  group('reply dots with the room folder as the lane project (device sequence)', () {
    const folder = 'chat-uxle56az3k';
    const text = '88년 8월 26일 3시 40분 목포태생이야\n서머타임이랑 지역시간보정해서 봐줘';

    Future<(H, String)> sentUntagged({String state = 'idle'}) async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev('participant.state', participant(state: state, project: folder));
      h.talk.sendMessage(text);
      final crid = h.bridge.crid(h.bridge.last('message.send'));
      return (h, crid);
    }

    test('an untagged message to an idle lane: dots from the send until the log reply', () async {
      final (h, crid) = await sentUntagged();
      final claude = h.talk.entry(agentClaude, null)!;
      expect(claude.project, folder);
      expect(h.talk.pendingReplies, [claude], reason: 'from the moment of sending');

      await h.ev('message.accepted', {
        'v': 1,
        'roomId': talkGroup,
        'messageId': 'gm-1',
        'state': 'accepted',
        'duplicate': false,
      }, crid: crid);
      await h.ev(
        'message.user',
        groupUser(deviceId: fbDeviceId, clientRequestId: crid, text: text, tokens: const []),
        seq: 10,
      );
      await h.ev('message.delivery', groupDelivery(state: 'queued'), seq: 11);
      await h.ev('message.delivery', groupDelivery(), seq: 12);
      await h.ev('participant.state', participant(state: 'running', project: folder));
      await h.ev('participant.state', participant(state: 'idle', project: folder));
      expect(h.talk.pendingReplies, [claude]);
      expect(claude.pendingReply!.afterSeq, 10);

      // The screen: a delta with nothing visible yet, the echo of the typed text, an empty block.
      await h.ev('message.delta', laneDelta('s1', '\n  ', 0, project: folder));
      expect(h.talk.pendingReplies, [claude]);
      expect(h.talk.streaming(claude), isFalse, reason: 'nothing visible: the dots stay');
      await h.ev(
        'message.output',
        laneOutput('s1', '❯ 88년 8월 26일 3시 40분 목포태생이야\n  서머타임이랑 지역시간보정해서 봐줘', screen: true, project: folder),
        seq: 13,
      );
      expect(h.talk.pendingReplies, [claude], reason: 'the echo of my own text is no reply');
      await h.ev('message.output', laneOutput('s2', ' \n ', screen: true, project: folder), seq: 14);
      expect(h.talk.pendingReplies, [claude], reason: 'nothing visible is no reply');

      // The reply from the session log.
      await h.ev('message.output', laneOutput('r1', '시간을 보정해서 사주를 세워 봤어요.', project: folder), seq: 15);
      expect(h.talk.pendingReplies, isEmpty);
      expect(h.agentBubbles().last.output!.text, '시간을 보정해서 사주를 세워 봤어요.');
    });

    test('a delta with visible text hides the dots; its block ends the wait', () async {
      final (h, crid) = await sentUntagged();
      final claude = h.talk.entry(agentClaude, null)!;
      await h.ev(
        'message.user',
        groupUser(deviceId: fbDeviceId, clientRequestId: crid, text: text, tokens: const []),
        seq: 10,
      );
      await h.ev('message.delta', laneDelta('r1', '시간을', 0, project: folder));
      expect(h.talk.streaming(claude), isTrue);
      expect(h.talk.pendingReplies, [claude], reason: 'hidden by the bubble, not ended');
      await h.ev('message.output', laneOutput('r1', '시간을 보정해서', project: folder), seq: 11);
      expect(h.talk.pendingReplies, isEmpty);
    });

    test('a lane that is not running yet still gets the dots; not_running ends them as stopped', () async {
      final (h, crid) = await sentUntagged(state: 'starting');
      final claude = h.talk.entry(agentClaude, null)!;
      expect(h.talk.pendingReplies, [claude]);
      await h.ev(
        'message.user',
        groupUser(deviceId: fbDeviceId, clientRequestId: crid, text: text, tokens: const []),
        seq: 10,
      );
      await h.ev('message.delivery', groupDelivery(state: 'failed', reason: 'not_running'), seq: 11);
      expect(claude.pendingReply!.end, PendingReplyEnd.stopped);
    });

    test('an offline lane gets no dots', () async {
      final (h, _) = await sentUntagged(state: 'offline');
      expect(h.talk.pendingReplies, isEmpty);
    });
  });

  // 이어 답하기(설계 §6.1, PROTOCOL §12.3 `relay.step`).
  group('relay turn order', () {
    Map<String, Object?> wire(int seq, String type, Map<String, Object?> payload) => {
      'seq': seq,
      'type': type,
      'timestamp': '2026-12-07T00:00:00Z',
      'payload': payload,
    };

    Future<(H, TalkMessage, String)> sentRelay() async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.agents();
      final mine = h.talk.sendMessage('hello both');
      final crid = h.bridge.crid(h.bridge.last('message.send'));
      return (h, mine, crid);
    }

    test('order from routing; dots only on turn; skip note; done', () async {
      final (h, mine, crid) = await sentRelay();
      final claude = h.talk.entry(agentClaude, null)!;
      final codex = h.talk.entry(agentCodex, null)!;
      // 순서를 알기 전: 대상마다 점.
      expect(h.talk.pendingReplies, [claude, codex]);
      expect(h.talk.relayWaitOf(claude), isNull);
      expect(h.talk.relayWaitOf(codex), isNull);

      await h.ev(
        'message.user',
        groupUser(
          deviceId: fbDeviceId,
          clientRequestId: crid,
          text: 'hello both',
          targets: const [agentCodex, agentClaude],
          tokens: const [],
          relay: true,
        ),
        seq: 10,
      );
      expect(mine.relay, isTrue);
      expect(mine.targets, [agentCodex, agentClaude], reason: 'delivery order');
      expect(h.talk.relayWaitOf(codex)!.current, isTrue);
      final wait = h.talk.relayWaitOf(claude)!;
      expect((wait.current, wait.step, wait.of), (false, 2, 2));
      expect(claude.pendingReply!.held, isTrue, reason: 'no timeout before its turn');
      expect(codex.pendingReply!.held, isFalse);

      await h.ev('message.delivery', groupDelivery(agentId: agentCodex), seq: 11);
      await h.ev('message.delivery', groupDelivery(state: 'queued'), seq: 12);
      await h.ev(
        'participant.state',
        participant(state: 'running', reason: 'waiting_for', waitingFor: agentCodex),
      );
      await h.ev('relay.step', relayStep(agentId: agentCodex, relayed: {
        'replies': <String>[],
        'earlier': 0,
        'cut': false,
      }), seq: 13);
      expect(mine.relayStateOf(agentCodex), TalkRelayState.turn);
      expect(mine.relayCurrent, agentCodex);
      expect(h.talk.relayHeld(claude), isTrue);

      // "건너뛰기": 다음 줄(기다리는 Claude)에 participant.next.
      expect(h.talk.relaySkipTarget(codex), same(claude));
      expect(h.talk.relaySkipTarget(claude), isNull);
      h.talk.skipTurn(codex);
      expect(h.lastPayload('participant.next'), {'roomId': talkGroup, 'agentId': agentClaude});

      await h.ev(
        'relay.step',
        relayStep(agentId: agentCodex, state: 'skipped', reason: 'no_reply'),
        seq: 14,
      );
      expect(mine.relayStateOf(agentCodex), TalkRelayState.skipped);
      expect(codex.pendingReply!.end, PendingReplyEnd.skipped);
      expect(codex.pendingReply!.endReason, 'no_reply');
      final note = h.talk.items.whereType<TalkMessage>().singleWhere((m) => m.code == 'relay.skipped');
      expect((note.agentId, note.detail, note.relayNext, note.seq), (agentCodex, 'no_reply', agentClaude, 14));

      await h.ev('participant.state', participant(state: 'running'));
      await h.ev('relay.step', relayStep(step: 2, relayed: {
        'replies': [agentCodex],
        'earlier': 2,
        'cut': true,
      }), seq: 15);
      expect(mine.relayCurrent, agentClaude);
      expect(h.talk.relayWaitOf(claude)!.current, isTrue);
      expect(claude.pendingReply!.held, isFalse);

      await h.ev('message.output', laneOutput('o1', 'answer', turn: 'gm-1'), seq: 16);
      expect(h.talk.pendingReplies, [codex], reason: 'only the ended wait is left');
      final reply = h.agentBubbles().single;
      final info = h.talk.relayStepOfReply(reply)!;
      expect(info.relayed!.replies, [agentCodex]);
      expect((info.relayed!.earlier, info.relayed!.cut), (2, true));

      await h.ev('relay.step', relayStep(step: 2, state: 'done'), seq: 17);
      expect(mine.relayStateOf(agentClaude), TalkRelayState.done);
      expect(mine.relayCurrent, isNull);
      expect(h.talk.relayStepOfReply(reply), isNotNull, reason: 'the chip stays after done');
    });

    test('superseded: a newer message cancels a step not yet written; it is no failure', () async {
      final (h, mine, crid) = await sentRelay();
      final codex = h.talk.entry(agentCodex, null)!;
      await h.ev(
        'message.user',
        groupUser(
          deviceId: fbDeviceId,
          clientRequestId: crid,
          text: 'hello both',
          targets: const [agentClaude, agentCodex],
          tokens: const [],
          relay: true,
        ),
        seq: 10,
      );
      await h.ev('relay.step', relayStep(), seq: 11);
      expect(h.talk.relayWaitOf(codex)!.current, isFalse);

      await h.ev(
        'message.delivery',
        groupDelivery(agentId: agentCodex, state: 'failed', reason: 'superseded'),
        seq: 12,
      );
      expect(mine.relayStateOf(agentCodex), TalkRelayState.superseded);
      expect(mine.perAgent[agentCodex], AiDelivery.failed);
      expect(mine.deliveries.containsKey(agentCodex), isFalse);
      expect(mine.reason, isNull, reason: 'superseded is not a failure reason');
      expect(codex.pendingReply!.end, PendingReplyEnd.skipped);
      expect(codex.pendingReply!.endReason, 'superseded');
      expect(mine.relayCurrent, agentClaude);
      expect(
        h.talk.items.whereType<TalkMessage>().where((m) => m.code == 'relay.skipped'),
        isEmpty,
        reason: 'no relay.step for superseded: no note',
      );
    });

    // 에이전트가 일으킨 단계(`by`, 설계 §6.2)의 전달은 사용자 메시지의 그 에이전트 단계가 아니다.
    Future<(H, TalkMessage, TalkParticipant)> relayed() async {
      final (h, mine, crid) = await sentRelay();
      await h.ev(
        'message.user',
        groupUser(
          deviceId: fbDeviceId,
          clientRequestId: crid,
          text: 'hello both',
          targets: const [agentCodex, agentClaude],
          tokens: const [],
          relay: true,
        ),
        seq: 10,
      );
      await h.ev('message.delivery', groupDelivery(agentId: agentCodex), seq: 11);
      await h.ev('relay.step', relayStep(agentId: agentCodex), seq: 12);
      return (h, mine, h.talk.entry(agentClaude, null)!);
    }

    test('stop after the owner step is done: no lost delivery, no retry for that agent', () async {
      final (h, mine, _) = await relayed();
      await h.ev('relay.step', relayStep(agentId: agentCodex, state: 'done'), seq: 13);
      await h.ev('message.delivery', groupDelivery(), seq: 14);
      await h.ev('relay.step', relayStep(step: 2), seq: 15);
      await h.ev('message.output', laneOutput('o1', 'answer', turn: 'gm-1'), seq: 16);
      await h.ev('relay.step', relayStep(step: 2, state: 'done'), seq: 17);
      expect(mine.relayStateOf(agentClaude), TalkRelayState.done);
      // Codex 가 Claude 에게 물었고, 소유자가 대화를 멈춰 Claude 의 물음 단계가 취소됐다.
      await h.ev(
        'message.delivery',
        groupDelivery(state: 'failed', reason: 'superseded', by: agentCodex),
        seq: 18,
      );
      await h.ev(
        'message.delivery',
        groupDelivery(state: 'failed', reason: 'not_running', by: agentCodex),
        seq: 19,
      );
      expect(mine.perAgent[agentClaude], AiDelivery.sent);
      expect(mine.reason, isNull);
      expect(mine.relayStateOf(agentClaude), TalkRelayState.done);
      expect(talkLostWhole(mine), isFalse);
      expect(talkLostAgents(mine), isEmpty, reason: 'no retry button for Claude');
    });

    test("an ask step superseded while the agent's owner step waits keeps its wait", () async {
      final (h, mine, claude) = await relayed();
      expect(h.talk.relayWaitOf(claude)!.current, isFalse);
      await h.ev(
        'message.delivery',
        groupDelivery(state: 'failed', reason: 'superseded', by: agentCodex),
        seq: 13,
      );
      expect(mine.relayStateOf(agentClaude), TalkRelayState.pending);
      expect(mine.perAgent.containsKey(agentClaude), isFalse);
      expect(claude.pendingReply, isNotNull);
      expect(claude.pendingReply!.end, isNull, reason: 'the wait bubble stays');
      expect(h.talk.relayWaitOf(claude), isNotNull);
    });

    test('a skipped step with an unknown reason, and the last step, note no handoff', () async {
      final (h, mine, crid) = await sentRelay();
      await h.ev(
        'message.user',
        groupUser(
          deviceId: fbDeviceId,
          clientRequestId: crid,
          text: 'hello both',
          targets: const [agentClaude, agentCodex],
          tokens: const [],
          relay: true,
        ),
        seq: 10,
      );
      await h.ev('relay.step', relayStep(step: 2, agentId: agentCodex), seq: 11);
      await h.ev(
        'relay.step',
        relayStep(step: 2, agentId: agentCodex, state: 'skipped', reason: 'brand_new'),
        seq: 12,
      );
      final note = h.talk.items.whereType<TalkMessage>().singleWhere((m) => m.code == 'relay.skipped');
      expect(note.detail, talkRelayReasonOther);
      expect(note.relayNext, isNull);
      expect(mine.relaySteps[agentCodex]!.reason, talkRelayReasonOther);
    });

    test('history restore: steps that came before their message are kept and adopted', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.agents();
      h.talk.loadOlder();
      await h.ev('history.page.result', {
        'roomId': talkGroup,
        'events': [
          wire(12, 'relay.step', relayStep(agentId: agentCodex, step: 2, state: 'done')),
          wire(11, 'message.output', laneOutput('o1', 'codex answer', agentId: agentCodex, laneId: laneCodex, turn: 'gm-1')),
          wire(10, 'relay.step', relayStep(agentId: agentCodex, step: 2, relayed: {
            'replies': [agentClaude],
            'earlier': 0,
            'cut': false,
          })),
          wire(9, 'relay.step', relayStep(state: 'skipped', reason: 'stalled')),
        ],
        'hasMore': true,
      }, crid: h.bridge.crid(h.bridge.last('history.page')));
      expect(
        h.talk.items.whereType<TalkMessage>().where((m) => m.code == 'relay.skipped'),
        isEmpty,
        reason: 'the message is not here yet',
      );

      h.talk.loadOlder();
      expect(h.lastPayload('history.page')['beforeSeq'], 9);
      await h.ev('history.page.result', {
        'roomId': talkGroup,
        'events': [
          wire(8, 'relay.step', relayStep()),
          wire(7, 'message.user', groupUser(
            deviceId: 'other-device',
            text: 'hello both',
            targets: const [agentClaude, agentCodex],
            tokens: const [],
            relay: true,
          )),
        ],
        'hasMore': false,
      }, crid: h.bridge.crid(h.bridge.last('history.page')));
      final m = h.talk.items.whereType<TalkMessage>().firstWhere((m) => m.sender == TalkSender.user);
      expect(m.relay, isTrue);
      expect(m.relayStateOf(agentClaude), TalkRelayState.skipped, reason: 'older turn does not undo it');
      expect(m.relaySteps[agentClaude]!.reason, 'stalled');
      expect(m.relayStateOf(agentCodex), TalkRelayState.done);
      expect(m.relayCurrent, isNull);
      final note = h.talk.items.whereType<TalkMessage>().singleWhere((m) => m.code == 'relay.skipped');
      expect((note.seq, note.relayNext), (9, agentCodex));
      expect(h.talk.items.map((i) => i.seq), [7, 9, 11]);
      expect(h.talk.relayStepOfReply(h.agentBubbles().single)!.relayed!.replies, [agentClaude]);
      expect(h.talk.pendingReplies, isEmpty, reason: 'history never starts a wait');
    });

    test('dev fake: a relay goes one agent at a time with relay.step', () async {
      final repo = RoomRepository(
        bridgeId: devFakeBridgeId,
        deviceId: devFakeDeviceId,
        displayName: 'dev',
        connector: DevFakeConnector(
          latency: Duration.zero,
          aiStore: DevFakeAiStore(),
          talkStep: Duration.zero,
        ),
        approvalKeys: FakeApprovalKeyStore(),
      );
      addTearDown(repo.dispose);
      await repo.connect();
      await pumpEventQueue();
      final t = repo.talks.room(devTalkGroupId)!;
      final m = t.sendMessage('@codex @gemini @claude go');
      await pumpEventQueue();
      expect(m.relay, isTrue);
      expect(m.targets, ['agent-codex', 'agent-gemini', 'agent-claude']);
      expect(m.relayStateOf('agent-codex'), TalkRelayState.done);
      expect(m.relayStateOf('agent-gemini'), TalkRelayState.skipped);
      expect(m.relaySteps['agent-gemini']!.reason, 'no_reply');
      expect(m.relayStateOf('agent-claude'), TalkRelayState.done);
      expect(m.relaySteps['agent-claude']!.relayed!.replies, ['agent-codex']);
      final note = t.items.whereType<TalkMessage>().singleWhere((x) => x.code == 'relay.skipped');
      expect((note.agentId, note.relayNext), ('agent-gemini', 'agent-claude'));
      expect(t.typingAgents, isEmpty);
    });
  });

  group('participant.activity (the running tool list)', () {
    Map<String, Object?> activity(List<Map<String, Object?>> items, {int? earlier, String laneId = laneClaude, String agentId = agentClaude}) => {
      'v': 1,
      'roomId': talkGroup,
      'agentId': agentId,
      'laneId': laneId,
      'items': items,
      'earlier': ?earlier,
    };
    Map<String, Object?> tool(String id, String state, {String tool = 'Bash', String? summary, int? ms, Duration ago = const Duration(seconds: 5)}) => {
      'id': id,
      'tool': tool,
      'summary': ?summary,
      'state': state,
      'startedAt': DateTime.now().toUtc().subtract(ago).toIso8601String(),
      'ms': ?ms,
    };

    Future<H> rig({bool activity = true}) async {
      final h = H()..connector.aiActivity = activity;
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.agents();
      return h;
    }

    test('activity.watch goes out after each sync only when the Bridge announces ai.activity.v1', () async {
      final old = await rig(activity: false);
      expect(old.talk.supportsActivity, isFalse);
      expect(old.bridge.ofType('activity.watch'), isEmpty, reason: 'an old Bridge does not know the command');

      final h = await rig();
      expect(h.talk.supportsActivity, isTrue);
      expect(h.bridge.ofType('activity.watch').length, 1);
      expect(h.lastPayload('activity.watch'), {'roomId': talkGroup});
      // Its answer is room.state; a refusal is silent.
      await h.ev('error', {'code': 'perm.denied', 'message': 'no'}, crid: h.bridge.crid(h.bridge.last('activity.watch')));
      expect(h.talk.lastError, isNull);
    });

    test('a room created during a connection is watched once, when its state first comes', () async {
      final h = await rig();
      int watches() => h.bridge.ofType('activity.watch').where((m) => h.bridge.payload(m)['roomId'] == 'room-new').length;
      await h.ev('room.state', {...groupState(), 'roomId': 'room-new'});
      expect(watches(), 1, reason: 'no sync.complete comes for it');
      await h.ev('room.state', {...groupState(), 'roomId': 'room-new'});
      expect(watches(), 1);

      final old = await rig(activity: false);
      await old.ev('room.state', {...groupState(), 'roomId': 'room-new'});
      expect(old.bridge.ofType('activity.watch'), isEmpty);
    });

    test('a list replaces the lane list; the current item is the last running one', () async {
      final h = await rig();
      await h.ev('participant.activity', activity([
        tool('t1', 'done', summary: 'cargo build', ms: 1200),
        tool('t2', 'running', tool: 'aseprite.draw', summary: 'legs layer'),
        tool('t3', 'failed', tool: 'Read', summary: 'main.rs', ms: 5),
      ], earlier: 4));
      final p = h.talk.entryOfLane(laneClaude)!;
      expect(p.tools.map((i) => i.id), ['t1', 't2', 't3']);
      expect(p.tools.map((i) => i.state), [TalkToolState.done, TalkToolState.running, TalkToolState.failed]);
      expect(p.toolsEarlier, 4);
      expect(p.currentTool!.id, 't2');
      expect(p.toolElapsed(p.tools[0], h.talk.monotonicNow), const Duration(milliseconds: 1200));
      final run = p.toolElapsed(p.tools[1], h.talk.monotonicNow)!;
      expect(run.inSeconds, inInclusiveRange(4, 6), reason: 'Bridge clock: sent time - startedAt');

      await h.ev('participant.activity', activity([tool('t9', 'done', ms: 1)]));
      expect(p.tools.single.id, 't9');
      expect(p.toolsEarlier, 0);
      expect(p.currentTool!.id, 't9', reason: 'nothing running: the last one');
      expect(h.talk.entryOfLane(laneCodex)!.tools, isEmpty, reason: 'per lane');
    });

    test('a list for another lane, agent or room, or a bad one, changes nothing', () async {
      final h = await rig();
      await h.ev('participant.activity', activity([tool('t1', 'running')], laneId: 'lane-unknown'));
      await h.ev('participant.activity', activity([tool('t1', 'running')], agentId: agentCodex));
      expect(h.talk.entryOfLane(laneClaude)!.tools, isEmpty);
      expect(h.talk.entryOfLane(laneCodex)!.tools, isEmpty);
      expect(
        () => TalkParticipantActivity.fromPayload({...activity([tool('t1', 'running')]), 'extra': 1}),
        throwsA(isA<ProtocolException>()),
      );
      expect(
        () => TalkParticipantActivity.fromPayload(activity([{...tool('t1', 'running'), 'output': 'x'}])),
        throwsA(isA<ProtocolException>()),
        reason: 'never an output field',
      );
      expect(
        () => TalkParticipantActivity.fromPayload(activity([tool('t1', 'running', tool: 'rm -rf /')])),
        throwsA(isA<ProtocolException>()),
      );
      expect(
        TalkParticipantActivity.fromPayload(activity([tool('t1', 'paused')])).items.single.state,
        TalkToolState.other,
        reason: 'an unknown state from a newer Bridge',
      );
    });

    test('lock, link loss and a stopped lane clear the list; unlock and a new sync watch again', () async {
      final h = await rig();
      Future<void> fill() => h.ev('participant.activity', activity([tool('t1', 'running', summary: 'ls')]));
      final p = h.talk.entryOfLane(laneClaude)!;

      await fill();
      h.repo.lock();
      expect(p.tools, isEmpty);
      await fill();
      expect(p.tools, isEmpty, reason: 'nothing while locked');
      final before = h.bridge.ofType('activity.watch').length;
      h.repo.unlock();
      expect(h.bridge.ofType('activity.watch').length, before + 1, reason: 're-sent: the current list comes back');

      await fill();
      expect(p.tools, isNotEmpty);
      await h.ev('participant.state', participant(state: 'offline'));
      expect(h.talk.entryOfLane(laneClaude)!.tools, isEmpty);

      await h.ev('participant.state', participant(state: 'running'));
      await fill();
      h.bridge.drop();
      await pumpEventQueue();
      expect(h.talk.entryOfLane(laneClaude)!.tools, isEmpty);
    });
  });
}
