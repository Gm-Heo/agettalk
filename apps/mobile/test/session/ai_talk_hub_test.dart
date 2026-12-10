// AI 채팅방 여러 개(AiTalkHub): 방마다 컨트롤러 하나, 이벤트는 방 id(lane 은 groupId)로 나뉘고, 목록·
// room.state·room.deleted 로 방이 생기고 빠진다. 새 채팅은 group.create → room.state → 차례로 초대.
import 'package:agettalk/dev/fake_approval_key_store.dart';
import 'package:agettalk/session/ai_talk_model.dart';
import 'package:agettalk/session/room_repository.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/fake_bridge.dart';
import '../support/fake_timers.dart';
import '../support/talk_frames.dart';

const epochA = '0123456789abcdef0123456789abcdef';
const room2 = 'room-talk-2';
const lane2 = 'lane-claude-2';

Map<String, Object?> state2({String name = 'Second'}) => {
  ...groupState(name: name),
  'roomId': room2,
  'folder': 'chat-k3v9qmw2xa',
};

class H {
  H() {
    repo = RoomRepository(
      bridgeId: fbBridgeId,
      deviceId: fbDeviceId,
      displayName: 'PC',
      connector: connector,
      approvalKeys: FakeApprovalKeyStore(),
      monotonic: () => timers.now,
      wallClock: () => DateTime.utc(2026, 12, 10),
      aiTimer: timers.create,
    );
  }

  final connector = FakeConnector(historyEpoch: epochA, aiGroup: true);
  final timers = FakeTimers();
  late final RoomRepository repo;
  FakeConnection get bridge => connector.current;

  Future<void> connect({List<Map<String, Object?>>? rooms, bool list = true}) async {
    await repo.connect();
    await pumpEventQueue();
    if (list) await this.list(rooms ?? [groupState(), state2()]);
    bridge.event('sync.complete', {
      'sequence': 0,
      'historyEpoch': epochA,
      'historyUnavailable': <String>[],
    }, crid: bridge.crid(bridge.last('sync.request')));
    await pumpEventQueue();
  }

  Future<void> list(List<Map<String, Object?>> rooms) async {
    final req = bridge.ofType('room.list').isEmpty ? null : bridge.last('room.list');
    bridge.event('room.list.result', {'rooms': rooms}, crid: req == null ? null : bridge.crid(req));
    await pumpEventQueue();
  }

  Future<void> ev(String type, Map<String, Object?> p, {int? seq, String? crid}) async {
    bridge.event(type, p, roomId: p['roomId'] as String?, crid: crid, sequence: seq);
    await pumpEventQueue();
  }

  List<String> agentTexts(String roomId) => [
    for (final i in repo.talks.room(roomId)!.items)
      if (i is TalkMessage && i.sender == TalkSender.agent) i.output!.text,
  ];
}

void main() {
  test('two rooms from room.list: one controller each, folder kept, events kept apart', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    final hub = h.repo.talks;
    expect(hub.rooms.map((c) => c.roomId), [talkGroup, room2]);
    final a = hub.room(talkGroup)!, b = hub.room(room2)!;
    expect(b.group!.folder, 'chat-k3v9qmw2xa');
    expect(a.group!.folder, isNull, reason: 'legacy room without a folder still loads');

    await h.ev('participant.state', participant(state: 'running'));
    await h.ev('participant.state', {
      ...participant(state: 'running', laneId: lane2, project: 'chat-k3v9qmw2xa'),
      'roomId': room2,
    });
    expect(a.participants.single.laneId, laneClaude);
    expect(b.participants.single.laneId, lane2);

    await h.ev('message.user', groupUser(text: 'to room one'), seq: 1);
    await h.ev('message.user', {...groupUser(messageId: 'gm-2', text: 'to room two'), 'roomId': room2}, seq: 2);
    await h.ev('message.output', laneOutput('o1', 'reply one'), seq: 3);
    await h.ev('message.output', {...laneOutput('o2', 'reply two', laneId: lane2), 'groupId': room2}, seq: 4);
    // 같은 seq 를 다시 받아도 어느 방에도 두 번 들어가지 않는다.
    await h.ev('message.output', {...laneOutput('o2', 'reply two', laneId: lane2), 'groupId': room2}, seq: 4);

    expect(h.agentTexts(talkGroup), ['reply one']);
    expect(h.agentTexts(room2), ['reply two']);
    String? userText(String id) => [
      for (final i in h.repo.talks.room(id)!.items)
        if (i is TalkMessage && i.sender == TalkSender.user) i.text,
    ].single;
    expect(userText(talkGroup), 'to room one');
    expect(userText(room2), 'to room two');
  });

  test('commands carry their own room id and never a project', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.ev('participant.state', {
      ...participant(state: 'installed', laneId: lane2, project: 'chat-k3v9qmw2xa'),
      'roomId': room2,
    });
    final b = h.repo.talks.room(room2)!;
    b.sendMessage('@claude hi');
    expect(h.bridge.payload(h.bridge.last('message.send'))['roomId'], room2);
    b.start(agentClaude, project: 'chat-k3v9qmw2xa');
    expect(h.bridge.payload(h.bridge.last('participant.start')), {'roomId': room2, 'agentId': agentClaude});

    // ai.folder_missing 는 그 방에만 보인다.
    h.bridge.event('error', {'code': 'ai.folder_missing', 'message': 'x'}, crid: h.bridge.crid(h.bridge.last('participant.start')));
    await pumpEventQueue();
    expect(b.lastError, 'ai.folder_missing');
    expect(h.repo.talks.room(talkGroup)!.lastError, isNull);
  });

  test('list add/remove: a later list drops a room, room.state adds one, room.deleted removes it', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    final hub = h.repo.talks;
    h.repo.refreshRooms();
    await h.list([state2()]);
    expect(hub.room(talkGroup), isNull);
    expect(hub.rooms.map((c) => c.roomId), [room2]);

    await h.ev('room.state', groupState(name: 'Back'));
    expect(hub.room(talkGroup)!.group!.name, 'Back');
    expect(hub.rooms.length, 2);

    await h.ev('room.deleted', {'v': 1, 'roomId': room2});
    expect(hub.room(room2), isNull);
    expect(hub.rooms.map((c) => c.roomId), [talkGroup]);
  });

  test('events before room.list are kept for that room; rooms missing from the list are dropped', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.repo.connect();
    await pumpEventQueue();
    await h.ev('participant.state', {...participant(state: 'running', laneId: lane2), 'roomId': room2});
    await h.ev('participant.state', {...participant(state: 'running'), 'roomId': 'room-gone'});
    expect(h.repo.talks.rooms, isEmpty, reason: 'not shown before the list');
    await h.list([state2()]);
    final b = h.repo.talks.room(room2)!;
    expect(b.participants.single.laneId, lane2);
    expect(h.repo.talks.room('room-gone'), isNull);
    // 목록 뒤의 모르는 방 이벤트는 방을 만들지 않는다.
    await h.ev('participant.state', {...participant(state: 'running'), 'roomId': 'room-late'});
    expect(h.repo.talks.room('room-late'), isNull);
    expect(h.repo.talks.rooms.length, 1);
  });

  test('createChat: group.create → room.state makes the room, then invites go one at a time', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect(rooms: [groupState()]);
    final hub = h.repo.talks;
    final crid = hub.createChat('Claude, Codex', profileIds: ['prof-a', 'prof-b']);
    expect(hub.creating, isTrue);
    expect(h.bridge.payload(h.bridge.last('group.create')), {'name': 'Claude, Codex'});
    expect(h.bridge.ofType('group.invite'), isEmpty);

    await h.ev('room.state', state2(name: 'Claude, Codex'), crid: crid);
    expect(hub.creating, isFalse);
    expect(hub.created, (crid, room2));
    final b = hub.room(room2)!;
    expect(h.bridge.ofType('group.invite').length, 1, reason: 'one at a time');
    final first = h.bridge.last('group.invite');
    expect(h.bridge.payload(first), {'roomId': room2, 'profileId': 'prof-a'});
    expect(b.inviting, isTrue);

    // 첫 초대 실패: 방에 보이고, 다음 초대는 그대로 간다.
    h.bridge.event('error', {'code': 'profile.reapproval_required', 'message': 'x'}, crid: h.bridge.crid(first));
    await pumpEventQueue();
    expect(b.lastError, 'profile.reapproval_required');
    expect(h.bridge.ofType('group.invite').length, 2);
    final second = h.bridge.last('group.invite');
    expect(h.bridge.payload(second), {'roomId': room2, 'profileId': 'prof-b'});
    await h.ev('room.state', state2(name: 'Claude, Codex'), crid: h.bridge.crid(second));
    expect(b.inviting, isFalse);
    expect(b.lastError, 'profile.reapproval_required', reason: 'the failure stays visible');
    expect(hub.room(room2), isNotNull, reason: 'the room stays');
  });

  test('createChat errors: ai.root_not_set makes no room; only one create at a time', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect(rooms: []);
    final hub = h.repo.talks;
    final crid = hub.createChat('Solo', profileIds: ['prof-a']);
    expect(() => hub.createChat('Again'), throwsStateError);
    h.bridge.event('error', {'code': 'ai.root_not_set', 'message': 'x'}, crid: crid);
    await pumpEventQueue();
    expect(hub.creating, isFalse);
    expect(hub.createError, 'ai.root_not_set');
    expect(hub.rooms, isEmpty);
    expect(h.bridge.ofType('group.invite'), isEmpty);
  });

  test('lock clears every room; a room made while locked starts locked', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.ev('message.user', groupUser(text: 'one'), seq: 1);
    await h.ev('message.user', {...groupUser(messageId: 'gm-2', text: 'two'), 'roomId': room2}, seq: 2);
    h.repo.lock();
    expect(h.repo.talks.room(talkGroup)!.items, isEmpty);
    expect(h.repo.talks.room(room2)!.items, isEmpty);
    await h.ev('room.state', {...groupState(name: 'Third'), 'roomId': 'room-talk-3'});
    expect(h.repo.talks.room('room-talk-3')!.locked, isTrue);
  });
}
