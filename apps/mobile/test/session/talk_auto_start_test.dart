// 채팅방을 열 때 꺼진 에이전트 자동 시작(설계 ai-talk-group §5.1): 열기 → 동기화 → 참가자 상태 뒤
// 한 번만 `participant.start`, 이 폰에서 멈춘 에이전트·오프라인·설정 끔은 보내지 않는다.
import 'package:agettalk/dev/fake_approval_key_store.dart';
import 'package:agettalk/session/ai_talk_controller.dart';
import 'package:agettalk/session/room_repository.dart';
import 'package:agettalk/session/talk_auto_start.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/fake_bridge.dart';
import '../support/fake_timers.dart';
import '../support/talk_frames.dart';

const epochA = '0123456789abcdef0123456789abcdef';

class H {
  H({bool enabled = true}) : prefs = TalkAutoStartPrefs(enabled: enabled) {
    repo = RoomRepository(
      bridgeId: fbBridgeId,
      deviceId: fbDeviceId,
      displayName: 'PC',
      connector: connector,
      approvalKeys: FakeApprovalKeyStore(),
      monotonic: () => timers.now,
      wallClock: () => DateTime.utc(2026, 12, 7),
      aiTimer: timers.create,
      talkAutoStart: prefs,
    );
  }

  final TalkAutoStartPrefs prefs;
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
    if (complete) await this.complete();
  }

  Future<void> complete() async {
    bridge.event('sync.complete', {
      'sequence': 0,
      'historyEpoch': epochA,
      'historyUnavailable': <String>[],
    }, crid: bridge.crid(bridge.last('sync.request')));
    await pumpEventQueue();
  }

  Future<void> state(Map<String, Object?> p) async {
    bridge.event('participant.state', p, roomId: talkGroup);
    await pumpEventQueue();
  }

  /// Claude 는 꺼짐(재시작으로 중단), Codex 도 꺼짐.
  Future<void> offlineAgents() async {
    await state(participant(state: 'offline'));
    await state(
      participant(
        agentId: agentCodex,
        handle: 'codex',
        name: 'Codex',
        adapterKind: 'codex',
        laneId: laneCodex,
        state: 'offline',
      ),
    );
  }

  void settle() => timers.advance(AiTalkController.autoStartQuiet);

  List<String> started() => [
    for (final m in bridge.ofType('participant.start'))
      bridge.payload(m)['agentId']! as String,
  ];
}

void main() {
  test('open → sync → offline lanes: participant.start once per agent, notice n', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect(complete: false);
    h.talk.roomOpened();
    await h.offlineAgents();
    h.settle();
    expect(h.started(), isEmpty, reason: 'waits for this link\'s sync.complete');

    await h.complete();
    await h.offlineAgents(); // the states the Bridge sends after the replay
    h.settle();
    expect(h.started(), [agentClaude, agentCodex]);
    expect(h.talk.takeAutoStarted(), 2);
    expect(h.talk.takeAutoStarted(), isNull);

    // Once per open: later offline states (start failed, crash) do not start again.
    await h.state(participant(state: 'offline'));
    h.settle();
    expect(h.started(), [agentClaude, agentCodex]);

    // Opening again is a new owner action.
    h.talk
      ..roomClosed()
      ..roomOpened();
    h.settle();
    expect(h.started(), [agentClaude, agentCodex], reason: 'both starts are still pending');
  });

  test('an agent the owner stopped from this phone is not started', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.state(participant(state: 'running'));
    h.talk.stop(agentClaude);
    expect(h.prefs.ownerStopped(talkGroup, agentClaude), isTrue);
    await h.offlineAgents();

    h.talk.roomOpened();
    h.settle();
    expect(h.started(), [agentCodex]);

    // The owner presses 시작: the record is gone.
    h.talk.start(agentClaude);
    expect(h.prefs.ownerStopped(talkGroup, agentClaude), isFalse);
  });

  test('skips installed, needs_reapproval, error, running, starting and no-handle agents', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.state(participant(state: 'installed', laneId: null));
    await h.state(
      participant(agentId: agentCodex, handle: 'codex', laneId: laneCodex, state: 'running'),
    );
    await h.state(participant(agentId: 'agent-c', handle: 'c', laneId: null, state: 'needs_reapproval'));
    await h.state(participant(agentId: 'agent-d', handle: 'd', laneId: 'lane-d', state: 'error'));
    await h.state(participant(agentId: 'agent-e', handle: 'e', laneId: 'lane-e', state: 'starting'));
    final noHandle = participant(agentId: 'agent-f', laneId: 'lane-f', state: 'offline')..['handle'] = null;
    await h.state(noHandle);
    h.talk.roomOpened();
    h.settle();
    expect(h.started(), isEmpty);
    expect(h.talk.takeAutoStarted(), isNull);
  });

  test('offline: nothing is sent', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.offlineAgents();
    final link = h.bridge;
    link.drop();
    await pumpEventQueue();
    expect(h.talk.online, isFalse);
    h.talk.roomOpened();
    h.settle();
    expect(link.ofType('participant.start'), isEmpty);
  });

  test('setting off: nothing is sent', () async {
    final h = H(enabled: false);
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.offlineAgents();
    h.talk.roomOpened();
    h.settle();
    expect(h.started(), isEmpty);
  });

  test('a refused start shows the existing error once and is not retried', () async {
    final h = H();
    addTearDown(h.repo.dispose);
    await h.connect();
    await h.state(participant(state: 'offline'));
    h.talk.roomOpened();
    h.settle();
    final m = h.bridge.last('participant.start');
    h.bridge.event('error', {'code': 'ai.root_not_set', 'message': 'x'}, crid: h.bridge.crid(m));
    await pumpEventQueue();
    expect(h.talk.lastError, 'ai.root_not_set');
    await h.state(participant(state: 'offline'));
    h.settle();
    expect(h.started(), [agentClaude]);
  });

  test('prefs encode/decode keep the switch and the stopped records', () {
    final text = TalkAutoStartPrefs.encode(false, [('room-1', 'agent-1'), ('room-2', 'agent-2')]);
    final (on, stopped) = TalkAutoStartPrefs.decode('$text\nstopped=bad line here\njunk');
    expect(on, isFalse);
    expect(stopped, [('room-1', 'agent-1'), ('room-2', 'agent-2')]);
    expect(TalkAutoStartPrefs.decode('').$1, isTrue);
  });
}
