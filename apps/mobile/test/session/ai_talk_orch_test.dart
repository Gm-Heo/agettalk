// AI Talk 작업·위임·스케줄 세션 모델 (PROTOCOL.md §13): 카드·작업 줄, 명령, 서명 흐름(대조·게이트),
// 기능 숨김(hello·feature.disabled), 스케줄 실행 배지, 기록 순서, 잠금. 그리고 개발용 가짜 Bridge.
import 'dart:convert';

import 'package:agettalk/dev/dev_fake_ai.dart' show DevFakeAiStore;
import 'package:agettalk/dev/dev_fake_bridge.dart';
import 'package:agettalk/dev/dev_fake_talk.dart' show devTalkGroupId;
import 'package:agettalk/dev/fake_approval_key_store.dart';
import 'package:agettalk/dev/server_frames.dart' show challengePayload;
import 'package:agettalk/protocol/protocol.dart';
import 'package:agettalk/session/ai_room_model.dart';
import 'package:agettalk/session/ai_talk_controller.dart';
import 'package:agettalk/session/ai_talk_model.dart';
import 'package:agettalk/session/room_repository.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/fake_bridge.dart';
import '../support/fake_timers.dart';
import '../support/talk_frames.dart';

const epochA = '0123456789abcdef0123456789abcdef';

class H {
  H({bool orch = true, bool sched = true, bool devFake = false}) {
    connector = FakeConnector(historyEpoch: epochA, aiGroup: true, aiOrch: orch, aiSched: sched);
    repo = RoomRepository(
      bridgeId: fbBridgeId,
      deviceId: fbDeviceId,
      displayName: 'PC',
      connector: connector,
      approvalKeys: keys,
      monotonic: () => timers.now,
      wallClock: () => DateTime.utc(2026, 12, 8),
      aiTimer: timers.create,
      isDevFake: devFake,
    );
  }

  late final FakeConnector connector;
  final timers = FakeTimers();
  final keys = FakeApprovalKeyStore();
  late final RoomRepository repo;

  AiTalkController get talk => repo.talks.room(talkGroup)!;
  FakeConnection get bridge => connector.current;

  Future<void> connect() async {
    await repo.connect();
    await pumpEventQueue();
    bridge.event('room.list.result', {
      'rooms': [groupState()],
    }, crid: bridge.crid(bridge.last('room.list')));
    await pumpEventQueue();
    bridge.event('sync.complete', {
      'sequence': 0,
      'historyEpoch': epochA,
      'historyUnavailable': <String>[],
    }, crid: bridge.crid(bridge.last('sync.request')));
    await pumpEventQueue();
    await ev('participant.state', participant(state: 'running'));
    await ev(
      'participant.state',
      participant(
        agentId: agentCodex,
        handle: 'codex',
        name: 'Codex',
        adapterKind: 'codex',
        laneId: laneCodex,
      ),
    );
    await ev(
      'participant.state',
      participant(state: 'running', laneId: laneClaudeApp, project: 'app'),
    );
  }

  Future<void> ev(String type, Map<String, Object?> p, {int? seq, String? crid}) async {
    bridge.event(type, p, roomId: p['roomId'] as String?, crid: crid, sequence: seq);
    await pumpEventQueue();
  }

  TalkTaskItem task([String id = 'task-1']) => talk.taskItem(id)!;
  TalkScheduleCardItem card() => talk.scheduleCardItem(schedDraft)!;

  /// 단체방 challenge (Bridge 가 카드·작업 값으로 만든 것과 같게).
  Map<String, Object?> challenge({
    required ChallengeKind kind,
    required String requestId,
    required String sessionId,
    required String text,
    String target = 'Claude',
    String profileId = agentClaude,
    String cwd = 'project:app',
    String challengeId = 'ch-1',
    int generation = 0,
  }) => challengePayload(
    challengeId: challengeId,
    kind: kind,
    bridgeId: fbBridgeId,
    deviceId: fbDeviceId,
    requestId: requestId,
    roomId: talkGroup,
    sessionId: sessionId,
    generation: generation,
    target: target,
    profileId: profileId,
    profileDigest: hexDigestOf(utf8.encode('profile')),
    cwd: cwd,
    text: text,
    expiresAt: '2026-12-08T00:00:30.000Z',
  );

  String scheduleText({String? instruction, String? rule}) => scheduleApproveText(
    ScheduleSigningSpec(
      scheduleId: schedDraft,
      agent: 'claude',
      project: 'app',
      mode: 'rw',
      // daemon `rule_line`: serde 형식의 intent(손으로 쓴 바이트) + tz + def.
      rule: rule ?? '{"kind":"daily","localTime":"09:00"} tz=Asia/Seoul def=$schedDigest',
      maxRuntimeMs: 900000,
      instruction: instruction ?? '어제 이슈를 요약해 줘',
    ),
  )!;

  /// 시트가 보여 주고 최소 시간이 지났다.
  void showAndDwell(TalkSignable item) {
    item.flow!.markShown();
    timers.advance(AiRoomLimits.approvalDwell);
  }
}

void main() {
  _exchangeGroup();
  _keptWhileAway();
  group('capabilities and feature.disabled', () {
    test('hello without ai.orch.v1 / ai.sched.v1 hides and ignores the events', () async {
      final h = H(orch: false, sched: false);
      addTearDown(h.repo.dispose);
      await h.connect();
      expect(h.talk.orchVisible, isFalse);
      expect(h.talk.schedVisible, isFalse);
      await h.ev('task.state', taskState());
      await h.ev('schedule.card', scheduleCard(), seq: 1);
      expect(h.talk.items.whereType<TalkTaskItem>(), isEmpty);
      expect(h.talk.items.whereType<TalkScheduleCardItem>(), isEmpty);
      expect(() => h.talk.requestScheduleList(), throwsStateError);
    });

    test('feature.disabled on a schedule command hides schedules for this connection', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      expect(h.talk.schedVisible, isTrue);
      h.talk.requestScheduleList();
      await h.ev(
        'error',
        {'code': 'feature.disabled', 'message': 'off'},
        crid: h.bridge.crid(h.bridge.last('schedule.list')),
      );
      expect(h.talk.schedVisible, isFalse);
      expect(h.talk.orchVisible, isTrue);
      expect(h.talk.scheduleListError, 'feature.disabled');
    });
  });

  group('tasks', () {
    test('task.state lines update in place; cancel sends task.cancel and clears on answer', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev('task.state', taskState(state: 'queued'));
      await h.ev('task.state', taskState(state: 'running'));
      final t = h.task();
      expect(h.talk.items.whereType<TalkTaskItem>(), hasLength(1));
      expect(t.last.state, TalkTaskStateKind.running);
      expect(t.history.map((e) => e.$2), ['queued', 'running']);

      h.talk.cancelTask(t);
      final sent = h.bridge.last('task.cancel');
      expect(h.bridge.payload(sent), {'roomId': talkGroup, 'taskId': 'task-1'});
      expect(t.pendingAction, 'task.cancel');
      expect(() => h.talk.cancelTask(t), throwsStateError, reason: 'one command at a time');
      await h.ev('task.state', taskState(state: 'cancelled'), crid: h.bridge.crid(sent));
      expect(t.pendingAction, isNull);
      expect(t.last.state.isTerminal, isTrue);
    });

    test('an error answer is shown on the card', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev('task.state', taskState(state: 'running'));
      h.talk.cancelTask(h.task());
      await h.ev(
        'error',
        {'code': 'task.already_terminal', 'message': 'x'},
        crid: h.bridge.crid(h.bridge.last('task.cancel')),
      );
      expect(h.task().pendingAction, isNull);
      expect(h.task().actionError, 'task.already_terminal');
    });

    test('held: resume decisions only while waiting for the owner', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev('task.state', taskState(state: 'running'));
      expect(() => h.talk.resumeHeld(h.task(), TalkHeldDecision.rerun), throwsStateError);
      await h.ev('task.state', taskState(state: 'held', reason: 'bridge_restart'));
      h.talk.resumeHeld(h.task(), TalkHeldDecision.markFailed);
      expect(h.bridge.payload(h.bridge.last('task.resume_held')), {
        'roomId': talkGroup,
        'taskId': 'task-1',
        'decision': 'mark_failed',
      });
    });

    test('unknown task state is kept without crashing', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev('task.state', taskState(state: 'levitating'));
      expect(h.task().last.state, TalkTaskStateKind.unknown);
      expect(h.task().last.rawState, 'levitating');
    });

    test('message.agent is an agent bubble tied to the task (data only)', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev('message.agent', agentMessage(taskId: 'task-9', text: 'report'), seq: 1);
      await h.ev('message.agent', agentMessage(taskId: 'task-9', text: 'report'), seq: 1);
      final b = h.talk.items.whereType<TalkMessage>().where((m) => m.viaMcp).single;
      expect(b.output!.text, 'report');
      expect(b.taskId, 'task-9');
      expect(b.agentId, agentCodex);
    });
  });

  group('delegation approval (gated kind)', () {
    Future<(H, TalkTaskItem)> pending({bool devFake = false}) async {
      final h = H(devFake: devFake);
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev(
        'task.state',
        taskState(
          taskId: 'task-2',
          rootTaskId: 'task-1',
          parentTaskId: 'task-1',
          from: 'claude',
          to: 'codex',
          state: 'pending_approval',
          depth: 1,
        ),
      );
      return (h, h.task('task-2'));
    }

    String text({String from = 'claude', int depth = 1}) => delegationApproveText(
      fromHandle: from,
      depth: depth,
      mode: 'rw',
      instruction: 'README 요약',
      actionDigest: List.filled(32, 7),
    );

    // 2026-12-10 소유자 결정: approve-v1 게이트를 켰다. 실제 Bridge 에서도 대조 뒤 서명한다.
    test('real Bridge: challenge is matched and signed (approve-v1 gate on)', () async {
      final (h, t) = await pending();
      h.talk.approveTask(t);
      final req = h.bridge.last('task.approve');
      expect(h.bridge.payload(req), {'roomId': talkGroup, 'taskId': 'task-2'});
      expect(t.flow!.stage, TalkSignStage.requesting);
      await h.ev(
        'approval.challenge',
        h.challenge(
          kind: ChallengeKind.delegationApprove,
          requestId: 'task-2',
          sessionId: 'task-1',
          target: 'Codex',
          profileId: agentCodex,
          text: text(),
        ),
        crid: h.bridge.crid(req),
      );
      expect(t.flow!.stage, TalkSignStage.challenged);
      expect(t.flow!.error, isNull);
      h.showAndDwell(t);
      await h.talk.confirmOrchSignature(t);
      expect(h.keys.signCalls.single.kind, 'delegation.approve');
      expect(t.flow!.stage, TalkSignStage.signSent);
      expect(h.bridge.last('approval.sign'), isNotNull);
    });

    test('dev fake: sign → approval.sign → approval.resolved{consumed} → done', () async {
      final (h, t) = await pending(devFake: true);
      h.talk.approveTask(t);
      await h.ev(
        'approval.challenge',
        h.challenge(
          kind: ChallengeKind.delegationApprove,
          requestId: 'task-2',
          sessionId: 'task-1',
          target: 'Codex',
          profileId: agentCodex,
          text: text(),
        ),
        crid: h.bridge.crid(h.bridge.last('task.approve')),
      );
      expect(t.flow!.stage, TalkSignStage.challenged);
      expect(() => h.talk.confirmOrchSignature(t), throwsStateError, reason: 'not shown yet');
      h.showAndDwell(t);
      await h.talk.confirmOrchSignature(t);
      expect(h.keys.signCalls.single.kind, 'delegation.approve');
      expect(h.keys.signCalls.single.cwd, 'project:app');
      final sign = h.bridge.last('approval.sign');
      expect(t.flow!.stage, TalkSignStage.signSent);
      await h.ev('approval.resolved', {
        'v': 1,
        'roomId': talkGroup,
        'requestId': 'task-2',
        'state': 'consumed',
      }, crid: h.bridge.crid(sign));
      expect(t.flow!.stage, TalkSignStage.done);
    });

    test('mismatching challenge (wrong header, task, cwd, kind, unsolicited) is refused', () async {
      for (final bad in <Map<String, Object?> Function(H)>[
        (h) => h.challenge(
          kind: ChallengeKind.delegationApprove,
          requestId: 'task-2',
          sessionId: 'task-1',
          target: 'Codex',
          profileId: agentCodex,
          text: text(from: 'codex'),
        ),
        (h) => h.challenge(
          kind: ChallengeKind.delegationApprove,
          requestId: 'task-3',
          sessionId: 'task-3',
          target: 'Codex',
          text: text(),
        ),
        (h) => h.challenge(
          kind: ChallengeKind.delegationApprove,
          requestId: 'task-2',
          sessionId: 'task-1',
          target: 'Codex',
          profileId: agentCodex,
          cwd: 'project:other',
          text: text(),
        ),
        (h) => h.challenge(
          kind: ChallengeKind.scheduleApprove,
          requestId: 'task-2',
          sessionId: 'task-1',
          target: 'Codex',
          profileId: agentCodex,
          text: text(),
        ),
        (h) => h.challenge(
          kind: ChallengeKind.delegationApprove,
          requestId: 'task-2',
          sessionId: 'task-1',
          target: 'Someone Else',
          profileId: agentCodex,
          text: text(),
        ),
        // 세션은 작업 트리의 root(daemon), 세대 0, 프로필 = 대상 agentId.
        (h) => h.challenge(
          kind: ChallengeKind.delegationApprove,
          requestId: 'task-2',
          sessionId: 'task-2',
          target: 'Codex',
          profileId: agentCodex,
          text: text(),
        ),
        (h) => h.challenge(
          kind: ChallengeKind.delegationApprove,
          requestId: 'task-2',
          sessionId: 'task-1',
          target: 'Codex',
          profileId: agentCodex,
          generation: 1,
          text: text(),
        ),
        (h) => h.challenge(
          kind: ChallengeKind.delegationApprove,
          requestId: 'task-2',
          sessionId: 'task-1',
          target: 'Codex',
          profileId: agentClaude,
          text: text(),
        ),
      ]) {
        final (h, t) = await pending(devFake: true);
        h.talk.approveTask(t);
        await h.ev('approval.challenge', bad(h), crid: h.bridge.crid(h.bridge.last('task.approve')));
        expect(t.flow!.stage, TalkSignStage.refused);
        expect(t.flow!.error, TalkOrchCodes.mismatch);
      }
      final (h, _) = await pending(devFake: true);
      await h.ev(
        'approval.challenge',
        h.challenge(
          kind: ChallengeKind.delegationApprove,
          requestId: 'task-2',
          sessionId: 'task-2',
          text: text(),
        ),
        // 형식은 맞지만(UUID) 이 기기가 보낸 적 없는 요청 ID. UUID 가 아니면 envelope 에서 먼저 거부된다.
        crid: '0f0f0f0f-0000-4000-8000-0000000000ff',
      );
      expect(h.talk.lastError, TalkOrchCodes.unsolicited);
      expect(h.bridge.ofType('approval.sign'), isEmpty);
    });

    test('reject sends task.reject; disconnect voids the flow', () async {
      final (h, t) = await pending();
      h.talk.rejectTask(t);
      expect(h.bridge.payload(h.bridge.last('task.reject')), {
        'roomId': talkGroup,
        'taskId': 'task-2',
      });
      final (h2, t2) = await pending(devFake: true);
      h2.talk.approveTask(t2);
      h2.repo.talks.onDisconnected();
      expect(t2.flow!.stage, TalkSignStage.voided);
      expect(t2.flow!.error, TalkOrchCodes.linkLost);
    });
  });

  group('schedule card', () {
    test('card shows, approve → challenge matched against the card (dev fake signs)', () async {
      final h = H(devFake: true);
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev('schedule.card', scheduleCard(), seq: 1);
      final c = h.card();
      expect(c.awaitingDecision, isTrue);
      expect(c.card.instruction, '어제 이슈를 요약해 줘');

      h.talk.approveSchedule(c);
      final req = h.bridge.last('schedule.approve');
      expect(h.bridge.payload(req), {'roomId': talkGroup, 'draftId': schedDraft});
      await h.ev(
        'approval.challenge',
        h.challenge(
          kind: ChallengeKind.scheduleApprove,
          requestId: schedDraft,
          sessionId: schedDraft,
          text: h.scheduleText(),
        ),
        crid: h.bridge.crid(req),
      );
      expect(c.flow!.stage, TalkSignStage.challenged);
      h.showAndDwell(c);
      await h.talk.confirmOrchSignature(c);
      final sign = h.bridge.last('approval.sign');
      await h.ev('schedule.card.update', scheduleCardUpdate(), seq: 2, crid: h.bridge.crid(sign));
      await h.ev('schedule.state', scheduleState(), seq: 3);
      expect(c.flow!.stage, TalkSignStage.done);
      expect(c.outcome, 'approved');
      expect(c.schedule!.state, TalkScheduleStateKind.active);
    });

    test('SEC-SCHED-14: a challenge whose text differs from the card is refused', () async {
      for (final text in [
        (H h) => h.scheduleText(instruction: '다른 지시문'),
        (H h) => h.scheduleText().replaceFirst('"rw"', '"ro"'),
        (H h) => h.scheduleText().replaceFirst('Asia/Seoul', 'UTC'),
        (H h) => 'not json',
      ]) {
        final h = H(devFake: true);
        addTearDown(h.repo.dispose);
        await h.connect();
        await h.ev('schedule.card', scheduleCard(), seq: 1);
        h.talk.approveSchedule(h.card());
        await h.ev(
          'approval.challenge',
          h.challenge(
            kind: ChallengeKind.scheduleApprove,
            requestId: schedDraft,
            sessionId: schedDraft,
            text: text(h),
          ),
          crid: h.bridge.crid(h.bridge.last('schedule.approve')),
        );
        expect(h.card().flow!.stage, TalkSignStage.refused);
        expect(h.card().flow!.error, TalkOrchCodes.mismatch);
        expect(h.keys.signCalls, isEmpty);
      }
    });

    // 2026-12-10 소유자 결정: approve-v1 게이트를 켰다. 실제 Bridge 에서도 서명한다.
    test('real Bridge: schedule.approve challenge is signed (gate on)', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev('schedule.card', scheduleCard(), seq: 1);
      final c = h.card();
      h.talk.approveSchedule(c);
      await h.ev(
        'approval.challenge',
        h.challenge(
          kind: ChallengeKind.scheduleApprove,
          requestId: schedDraft,
          sessionId: schedDraft,
          text: h.scheduleText(),
        ),
        crid: h.bridge.crid(h.bridge.last('schedule.approve')),
      );
      expect(c.flow!.stage, TalkSignStage.challenged);
      expect(c.flow!.error, isNull);
      h.showAndDwell(c);
      await h.talk.confirmOrchSignature(c);
      expect(h.keys.signCalls.single.kind, 'schedule.approve');
      expect(h.bridge.last('approval.sign'), isNotNull);
    });

    test('reject, then pause/resume/delete answered by schedule.state', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev('schedule.card', scheduleCard(), seq: 1);
      h.talk.rejectSchedule(h.card());
      expect(h.card().pendingAction, 'schedule.reject');
      await h.ev(
        'schedule.card.update',
        scheduleCardUpdate(state: 'rejected', scheduleId: null),
        seq: 2,
        crid: h.bridge.crid(h.bridge.last('schedule.reject')),
      );
      expect(h.card().outcome, 'rejected');
      expect(h.card().pendingAction, isNull);

      // 다른 초안이 등록된 경우의 제어.
      await h.ev('schedule.card', scheduleCard(draftId: 'sch-2'), seq: 3);
      await h.ev('schedule.card.update', scheduleCardUpdate(draftId: 'sch-2', scheduleId: 'sch-2'), seq: 4);
      await h.ev('schedule.state', scheduleState(scheduleId: 'sch-2'), seq: 5);
      h.talk.pauseSchedule('sch-2');
      expect(h.bridge.payload(h.bridge.last('schedule.pause')), {
        'roomId': talkGroup,
        'scheduleId': 'sch-2',
      });
      await h.ev(
        'schedule.state',
        scheduleState(scheduleId: 'sch-2', state: 'paused', reason: 'paused', by: fbDeviceId),
        seq: 6,
        crid: h.bridge.crid(h.bridge.last('schedule.pause')),
      );
      final c2 = h.talk.scheduleCardItem('sch-2')!;
      expect(c2.schedule!.state, TalkScheduleStateKind.paused);
      expect(c2.pendingAction, isNull);
    });

    test('history pages: a newer update (page 1) marks the older card (page 2)', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      Map<String, Object?> e(int seq, String type, Map<String, Object?> p) => {
        'seq': seq,
        'type': type,
        'timestamp': '2026-12-08T00:00:00.000Z',
        'payload': p,
      };
      h.talk.loadOlder();
      await h.ev('history.page.result', {
        'v': 1,
        'roomId': talkGroup,
        'events': [
          e(6, 'schedule.state', scheduleState()),
          e(5, 'schedule.card.update', scheduleCardUpdate()),
        ],
        'hasMore': true,
      }, crid: h.bridge.crid(h.bridge.last('history.page')));
      expect(h.talk.items.whereType<TalkScheduleCardItem>(), isEmpty);
      h.talk.loadOlder();
      await h.ev('history.page.result', {
        'v': 1,
        'roomId': talkGroup,
        'events': [e(1, 'schedule.card', scheduleCard())],
        'hasMore': false,
      }, crid: h.bridge.crid(h.bridge.last('history.page')));
      final c = h.card();
      expect(c.outcome, 'approved');
      expect(c.awaitingDecision, isFalse);
      expect(c.schedule?.state, TalkScheduleStateKind.active);
    });

    test('schedule.list answer fills the list; list error is kept', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      h.talk.requestScheduleList();
      expect(h.talk.scheduleListLoading, isTrue);
      await h.ev('schedule.list.result', {
        'v': 1,
        'roomId': talkGroup,
        'schedules': [scheduleState()],
        'schedulerOn': false,
      }, crid: h.bridge.crid(h.bridge.last('schedule.list')));
      expect(h.talk.scheduleListLoading, isFalse);
      expect(h.talk.knownSchedules.single.scheduleId, schedDraft);
      expect(h.talk.schedulerOn, isFalse);
    });

    test('lock clears cards and voids the flow', () async {
      final h = H(devFake: true);
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev('schedule.card', scheduleCard(), seq: 1);
      final c = h.card();
      h.talk.approveSchedule(c);
      h.talk.lock();
      expect(c.flow!.stage, TalkSignStage.voided);
      expect(h.talk.items.whereType<TalkScheduleCardItem>(), isEmpty);
      await h.ev(
        'approval.challenge',
        h.challenge(
          kind: ChallengeKind.scheduleApprove,
          requestId: schedDraft,
          sessionId: schedDraft,
          text: h.scheduleText(),
        ),
        crid: h.bridge.crid(h.bridge.last('schedule.approve')),
      );
      expect(h.keys.signCalls, isEmpty);
    });
  });

  group('confirm card (§13.7, agent.confirm)', () {
    String confirmText(String chosen) => agentConfirmText(
      askerHandle: 'claude',
      question: 'Deploy?\nv2 to staging',
      allowed: ['예', '아니요'],
      chosen: chosen,
    )!;

    Future<(H, TalkConfirmCardItem)> card() async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev('confirm.card', confirmCard(), seq: 5);
      return (h, h.talk.confirmCardItem(confirmCardId)!);
    }

    Map<String, Object?> ch(H h, {String chosen = '아니요', String requestId = confirmCardId}) =>
        h.challenge(
          kind: ChallengeKind.agentConfirm,
          requestId: requestId,
          sessionId: 'ses-confirm',
          text: confirmText(chosen),
        );

    test('answer → challenge matched with the chosen answer → signed → card answered', () async {
      final (h, c) = await card();
      expect(c.awaitingAnswer, isTrue);
      expect(() => h.talk.answerConfirm(c, '몰라'), throwsArgumentError);
      h.talk.answerConfirm(c, '아니요');
      final req = h.bridge.last('confirm.answer');
      expect(h.bridge.payload(req), {
        'roomId': talkGroup,
        'cardId': confirmCardId,
        'answer': '아니요',
      });
      expect(c.flow!.stage, TalkSignStage.requesting);
      await h.ev('approval.challenge', ch(h), crid: h.bridge.crid(req));
      expect(c.flow!.stage, TalkSignStage.challenged);
      h.showAndDwell(c);
      await h.talk.confirmOrchSignature(c);
      expect(h.keys.signCalls.single.kind, 'agent.confirm');
      final sign = h.bridge.last('approval.sign');
      expect(c.flow!.stage, TalkSignStage.signSent);
      await h.ev('approval.resolved', {
        'v': 1,
        'roomId': talkGroup,
        'requestId': confirmCardId,
        'state': 'consumed',
      }, crid: h.bridge.crid(sign));
      expect(c.flow!.stage, TalkSignStage.done);
      await h.ev('confirm.card.update', confirmCardUpdate(answer: '아니요'), seq: 6);
      expect(c.state, TalkConfirmState.answered);
      expect(c.answer, '아니요');
      expect(c.awaitingAnswer, isFalse);
      expect(() => h.talk.answerConfirm(c, '예'), throwsStateError);
    });

    test('a challenge for another answer, card, kind or text is refused, never signed', () async {
      for (final bad in <Map<String, Object?> Function(H)>[
        (h) => ch(h, chosen: '예'),
        (h) => ch(h, requestId: 'cfm-other'),
        (h) => {...ch(h), 'kind': 'delegation.approve'},
        (h) => {...ch(h), 'cwd': 'project:other'},
        (h) => {...ch(h), 'target': 'Codex'},
        (h) => {
          ...ch(h),
          'text': confirmText('아니요').replaceFirst('Deploy?', 'Deploy!'),
          'textDigest': hexDigestOf(utf8.encode(confirmText('아니요').replaceFirst('Deploy?', 'Deploy!'))),
        },
      ]) {
        final (h, c) = await card();
        h.talk.answerConfirm(c, '아니요');
        await h.ev(
          'approval.challenge',
          bad(h),
          crid: h.bridge.crid(h.bridge.last('confirm.answer')),
        );
        expect(c.flow!.stage, TalkSignStage.refused);
        expect(h.keys.signCalls, isEmpty);
      }
    });

    test('expiry or cancellation voids a waiting flow; errors stay on the card', () async {
      final (h, c) = await card();
      h.talk.answerConfirm(c, '예');
      await h.ev('confirm.card.update', confirmCardUpdate(state: 'cancelled', answer: null), seq: 6);
      expect(c.state, TalkConfirmState.cancelled);
      expect(c.flow!.stage, TalkSignStage.voided);
      expect(c.flow!.error, 'confirm.cancelled');
      final (h2, c2) = await card();
      h2.talk.answerConfirm(c2, '예');
      await h2.ev(
        'error',
        {'code': 'confirm.unknown', 'message': 'gone'},
        crid: h2.bridge.crid(h2.bridge.last('confirm.answer')),
      );
      expect(c2.flow!.stage, TalkSignStage.refused);
      expect(c2.flow!.error, 'confirm.unknown');
      expect(c2.state, TalkConfirmState.cancelled, reason: 'closed locally');
      expect(h2.talk.orchVisible, isTrue);
    });

    test('after a Bridge restart confirm.unknown closes the card locally; a later update wins',
        () async {
      final (h, c) = await card();
      h.talk.answerConfirm(c, '예');
      await h.ev(
        'error',
        {'code': 'confirm.unknown', 'message': 'gone'},
        crid: h.bridge.crid(h.bridge.last('confirm.answer')),
      );
      expect(c.state, TalkConfirmState.cancelled);
      expect(c.awaitingAnswer, isFalse);
      expect(c.answerableAt(DateTime.utc(2026, 12, 8)), isFalse);
      expect(() => h.talk.answerConfirm(c, '예'), throwsStateError);
      // 서버가 나중에 알린 끝이 이 기기의 표시를 바꾼다(lastSeq 는 그대로 두었다).
      await h.ev('confirm.card.update', confirmCardUpdate(state: 'expired', answer: null), seq: 6);
      expect(c.state, TalkConfirmState.expired);
    });

    test('approval.expired: on confirm.answer the card is expired; on approval.sign only when '
        'the card is past its deadline (a 30 s challenge expiry keeps it open)', () async {
      final (h, c) = await card();
      h.talk.answerConfirm(c, '예');
      await h.ev(
        'error',
        {'code': 'approval.expired', 'message': 'late'},
        crid: h.bridge.crid(h.bridge.last('confirm.answer')),
      );
      expect(c.state, TalkConfirmState.expired);
      expect(c.awaitingAnswer, isFalse);

      final (h2, c2) = await card();
      h2.talk.answerConfirm(c2, '아니요');
      await h2.ev('approval.challenge', ch(h2), crid: h2.bridge.crid(h2.bridge.last('confirm.answer')));
      h2.showAndDwell(c2);
      await h2.talk.confirmOrchSignature(c2);
      await h2.ev(
        'error',
        {'code': 'approval.expired', 'message': 'challenge'},
        crid: h2.bridge.crid(h2.bridge.last('approval.sign')),
      );
      expect(c2.flow!.stage, TalkSignStage.refused);
      expect(c2.state, TalkConfirmState.pending, reason: 'the card itself has not expired');
      expect(c2.awaitingAnswer, isTrue);

      // 다른 오류는 카드를 닫지 않는다.
      final (h3, c3) = await card();
      h3.talk.answerConfirm(c3, '예');
      await h3.ev(
        'error',
        {'code': 'approval.stale', 'message': 'x'},
        crid: h3.bridge.crid(h3.bridge.last('confirm.answer')),
      );
      expect(c3.state, TalkConfirmState.pending);
    });

    test('a card past its deadline by the phone clock is not answerable', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      // H 의 벽시계는 2026-12-08T00:00:00Z: 그 1초 전에 만료된 카드.
      final deadline = DateTime.utc(2026, 12, 8).millisecondsSinceEpoch - 1000;
      await h.ev('confirm.card', confirmCard(expiresAtMs: deadline), seq: 5);
      final c = h.talk.confirmCardItem(confirmCardId)!;
      expect(c.awaitingAnswer, isTrue, reason: 'the server has not said yet');
      expect(c.expiredAt(DateTime.utc(2026, 12, 8)), isTrue);
      expect(c.answerableAt(DateTime.utc(2026, 12, 8)), isFalse);
      expect(() => h.talk.answerConfirm(c, '예'), throwsStateError);
      expect(h.bridge.ofType('confirm.answer'), isEmpty);
    });

    test('history pages: the update (newer page) is applied to the older card', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      Map<String, Object?> e(int seq, String type, Map<String, Object?> p) => {
        'seq': seq,
        'type': type,
        'timestamp': '2026-12-08T00:00:00.000Z',
        'payload': p,
      };
      h.talk.loadOlder();
      await h.ev('history.page.result', {
        'v': 1,
        'roomId': talkGroup,
        'events': [e(7, 'confirm.card.update', confirmCardUpdate(state: 'expired', answer: null))],
        'hasMore': true,
      }, crid: h.bridge.crid(h.bridge.last('history.page')));
      expect(h.talk.confirmCardItem(confirmCardId), isNull);
      h.talk.loadOlder();
      await h.ev('history.page.result', {
        'v': 1,
        'roomId': talkGroup,
        'events': [e(5, 'confirm.card', confirmCard())],
        'hasMore': false,
      }, crid: h.bridge.crid(h.bridge.last('history.page')));
      final c = h.talk.confirmCardItem(confirmCardId)!;
      expect(c.state, TalkConfirmState.expired);
      expect(c.awaitingAnswer, isFalse);
    });

    test('lock clears confirm cards and voids the flow', () async {
      final (h, c) = await card();
      h.talk.answerConfirm(c, '예');
      h.talk.lock();
      expect(c.flow!.stage, TalkSignStage.voided);
      expect(h.talk.items.whereType<TalkConfirmCardItem>(), isEmpty);
      await h.ev('approval.challenge', ch(h, chosen: '예'),
          crid: h.bridge.crid(h.bridge.last('confirm.answer')));
      expect(h.keys.signCalls, isEmpty);
    });
  });

  group('scheduled run badge', () {
    test('outputs of the running scheduled task get the badge; others do not', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev('schedule.occurrence', scheduleOccurrence(), seq: 1);
      await h.ev(
        'task.state',
        taskState(taskId: 'task-s1', rootTaskId: 'task-s1', from: 'schedule', project: 'app'),
      );
      expect(h.task('task-s1').scheduled?.scheduleId, schedDraft);
      await h.ev(
        'message.output',
        laneOutput('o1', 'summary', laneId: laneClaudeApp, project: 'app'),
        seq: 2,
      );
      await h.ev('message.output', laneOutput('o2', 'root lane chat'), seq: 3);
      final bubbles = {
        for (final m in h.talk.items.whereType<TalkMessage>())
          if (m.sender == TalkSender.agent) m.output!.messageId: m,
      };
      expect(bubbles['o1']!.scheduled, isNotNull);
      expect(bubbles['o2']!.scheduled, isNull);

      await h.ev(
        'task.state',
        taskState(taskId: 'task-s1', rootTaskId: 'task-s1', from: 'schedule', state: 'succeeded'),
      );
      await h.ev(
        'message.output',
        laneOutput('o3', 'later', laneId: laneClaudeApp, project: 'app'),
        seq: 4,
      );
      final later = h.talk.items.whereType<TalkMessage>().firstWhere(
        (m) => m.output?.messageId == 'o3',
      );
      expect(later.scheduled, isNull, reason: 'the run ended');
    });
  });

  group('persisted orchestration events (history, replay, answers)', () {
    Map<String, Object?> e(int seq, String type, Map<String, Object?> p) => {
      'seq': seq,
      'type': type,
      'timestamp': '2026-12-08T00:00:00.000Z',
      'payload': p,
    };

    Future<void> page(H h, List<Map<String, Object?>> events, {required bool more}) async {
      h.talk.loadOlder();
      await h.ev('history.page.result', {
        'v': 1,
        'roomId': talkGroup,
        'events': events,
        'hasMore': more,
      }, crid: h.bridge.crid(h.bridge.last('history.page')));
    }

    test('task.state pages (newest first): newest state kept, card moves to where the task '
        'first showed, an old running state does not badge live output', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      Map<String, Object?> s(String state) => taskState(
        taskId: 'task-s1',
        rootTaskId: 'task-s1',
        from: 'schedule',
        project: 'app',
        state: state,
      );
      await page(h, [
        e(9, 'task.state', s('succeeded')),
        e(8, 'message.agent', agentMessage(taskId: 'task-x', text: 'later')),
      ], more: true);
      expect(h.task('task-s1').last.state, TalkTaskStateKind.succeeded);
      await page(h, [e(3, 'task.state', s('running')), e(2, 'task.state', s('queued'))], more: false);
      final t = h.task('task-s1');
      expect(h.talk.items.whereType<TalkTaskItem>(), hasLength(1));
      expect(t.last.state, TalkTaskStateKind.succeeded, reason: 'older pages never undo it');
      expect(t.lastSeq, 9);
      expect(t.seq, 2, reason: 'shown where the task first appeared, as live');
      final agent = h.talk.items.indexWhere((i) => i is TalkMessage && i.viaMcp);
      expect(h.talk.items.indexOf(t), lessThan(agent));
      await h.ev(
        'message.output',
        laneOutput('o9', 'after', laneId: laneClaudeApp, project: 'app'),
        seq: 10,
      );
      final m = h.talk.items.whereType<TalkMessage>().firstWhere(
        (m) => m.output?.messageId == 'o9',
      );
      expect(m.scheduled, isNull, reason: 'the stale running state is not a running task');
    });

    test('a re-approval card split across pages keeps its newest decision', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await page(h, [
        e(12, 'schedule.card.update', scheduleCardUpdate(draftId: 'sch-2', scheduleId: 'sch-3')),
      ], more: true);
      await page(h, [
        e(11, 'schedule.card', scheduleCard(draftId: 'sch-2', state: 'needs_reapproval')),
        e(6, 'schedule.card.update', scheduleCardUpdate(draftId: 'sch-2', scheduleId: 'sch-2')),
        e(5, 'schedule.card', scheduleCard(draftId: 'sch-2')),
      ], more: false);
      final c = h.talk.scheduleCardItem('sch-2')!;
      expect(h.talk.items.whereType<TalkScheduleCardItem>(), hasLength(1));
      expect(c.card.reapproval, isTrue, reason: 'the newest card');
      expect(c.outcome, 'approved');
      expect(c.scheduleId, 'sch-3', reason: 'the newest decision, not the older one');
      expect(c.awaitingDecision, isFalse);
      expect(c.lastSeq, 12);
    });

    test('schedule.clock: the newest stored note sets needsCheck, older pages do not', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      Map<String, Object?> clock(bool n) => {
        'v': 1,
        'roomId': talkGroup,
        'kind': 'clock_jump',
        'wallDeltaMs': 10800000,
        'monoDeltaMs': 30000,
        'needsCheck': n,
      };
      await page(h, [e(7, 'schedule.clock', clock(false))], more: true);
      expect(h.talk.clockNeedsCheck, isFalse);
      await page(h, [e(3, 'schedule.clock', clock(true))], more: false);
      expect(h.talk.clockNeedsCheck, isFalse, reason: 'an older note never overrides');
      // A replayed/live note (with or without seq) always sets it.
      await h.ev('schedule.clock', clock(true), seq: 20);
      expect(h.talk.clockNeedsCheck, isTrue);
      await h.ev('schedule.clock', clock(true));
      expect(h.talk.clockNeedsCheck, isTrue);
      expect(
        h.talk.items.whereType<TalkMessage>().where((m) => m.seq == 20),
        hasLength(1),
      );
    });

    test('reject/pause are answered by schedule.list.result; the stored group event (no crid) '
        'changes the card', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev('schedule.card', scheduleCard(), seq: 1);
      h.talk.rejectSchedule(h.card());
      final rej = h.bridge.crid(h.bridge.last('schedule.reject'));
      // The group's stored update comes first (committed before the answer), without crid.
      await h.ev('schedule.card.update', scheduleCardUpdate(state: 'rejected', scheduleId: null), seq: 2);
      expect(h.card().outcome, 'rejected');
      expect(h.talk.owns(rej), isTrue, reason: 'still waiting for its own answer');
      await h.ev('schedule.list.result', {
        'v': 1,
        'roomId': talkGroup,
        'schedules': <Object?>[],
        'schedulerOn': true,
      }, crid: rej);
      expect(h.talk.owns(rej), isFalse);
      expect(h.card().pendingAction, isNull);

      await h.ev('schedule.card', scheduleCard(draftId: 'sch-2'), seq: 3);
      await h.ev('schedule.card.update', scheduleCardUpdate(draftId: 'sch-2', scheduleId: 'sch-2'), seq: 4);
      await h.ev('schedule.state', scheduleState(scheduleId: 'sch-2'), seq: 5);
      h.talk.pauseSchedule('sch-2');
      final c2 = h.talk.scheduleCardItem('sch-2')!;
      expect(c2.pendingAction, 'schedule.pause');
      final pause = h.bridge.crid(h.bridge.last('schedule.pause'));
      final paused = scheduleState(scheduleId: 'sch-2', state: 'paused', reason: 'paused', by: fbDeviceId);
      // Even if the group event were missed, the answer ends the request and refreshes the list.
      await h.ev('schedule.list.result', {
        'v': 1,
        'roomId': talkGroup,
        'schedules': [paused],
        'schedulerOn': true,
      }, crid: pause);
      expect(h.talk.owns(pause), isFalse);
      expect(c2.pendingAction, isNull);
      expect(h.talk.scheduleListLoading, isFalse);
      expect(h.talk.knownSchedules.single.state, TalkScheduleStateKind.paused);
      await h.ev('schedule.state', paused, seq: 6);
      expect(c2.schedule!.state, TalkScheduleStateKind.paused);
    });

    test('an answer to another request type is not taken by schedule.list.result', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev('task.state', taskState(state: 'running'));
      h.talk.cancelTask(h.task());
      final cancel = h.bridge.crid(h.bridge.last('task.cancel'));
      await h.ev('schedule.list.result', {
        'v': 1,
        'roomId': talkGroup,
        'schedules': <Object?>[],
        'schedulerOn': true,
      }, crid: cancel);
      expect(h.talk.owns(cancel), isTrue);
      expect(h.task().pendingAction, 'task.cancel');
      expect(h.talk.scheduleList, isNull);
    });
  });

  group('security review: matching fails closed and is re-run before signing', () {
    String dtext({int depth = 1}) => delegationApproveText(
      fromHandle: 'claude',
      depth: depth,
      mode: 'rw',
      instruction: 'README 요약',
      actionDigest: List.filled(32, 7),
    );

    Map<String, Object?> pendingTask({String to = 'codex', int depth = 1}) => taskState(
      taskId: 'task-2',
      rootTaskId: 'task-1',
      parentTaskId: 'task-1',
      from: 'claude',
      to: to,
      state: 'pending_approval',
      depth: depth,
    );

    Future<H> challenged({
      String to = 'codex',
      String target = 'Codex',
      String profileId = agentCodex,
    }) async {
      final h = H(devFake: true);
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev('task.state', pendingTask(to: to));
      h.talk.approveTask(h.task('task-2'));
      await h.ev(
        'approval.challenge',
        h.challenge(
          kind: ChallengeKind.delegationApprove,
          requestId: 'task-2',
          sessionId: 'task-1',
          target: target,
          profileId: profileId,
          text: dtext(),
        ),
        crid: h.bridge.crid(h.bridge.last('task.approve')),
      );
      return h;
    }

    test('baseline: the matching delegation challenge is accepted', () async {
      final h = await challenged();
      expect(h.task('task-2').flow!.stage, TalkSignStage.challenged);
    });

    test('an unknown target participant is refused (no "unknown name passes")', () async {
      final h = await challenged(to: 'gemini', target: 'Gemini', profileId: 'agent-gemini');
      final t = h.task('task-2');
      expect(t.flow!.stage, TalkSignStage.refused);
      expect(t.flow!.error, TalkOrchCodes.mismatch);
    });

    test('task values changed after the challenge (still pending) → voided, never signed', () async {
      final h = await challenged();
      final t = h.task('task-2');
      await h.ev('task.state', pendingTask(depth: 2));
      expect(t.flow!.stage, TalkSignStage.challenged, reason: 'still pending_approval');
      h.showAndDwell(t);
      await h.talk.confirmOrchSignature(t);
      expect(t.flow!.stage, TalkSignStage.voided);
      expect(t.flow!.error, 'changed');
      expect(h.keys.signCalls, isEmpty);
      expect(h.bridge.ofType('approval.sign'), isEmpty);
    });

    test('target renamed after the challenge → voided, never signed', () async {
      final h = await challenged();
      final t = h.task('task-2');
      await h.ev(
        'participant.state',
        participant(
          agentId: agentCodex,
          handle: 'codex',
          name: 'Codex Two',
          adapterKind: 'codex',
          laneId: laneCodex,
        ),
      );
      h.showAndDwell(t);
      await h.talk.confirmOrchSignature(t);
      expect(t.flow!.stage, TalkSignStage.voided);
      expect(h.keys.signCalls, isEmpty);
    });

    Future<H> cardChallenge(
      String Function(H h) text, {
      Map<String, Object?> intent = schedIntent,
      String profileId = agentClaude,
    }) async {
      final h = H(devFake: true);
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev('schedule.card', scheduleCard(intent: intent), seq: 1);
      h.talk.approveSchedule(h.card());
      await h.ev(
        'approval.challenge',
        h.challenge(
          kind: ChallengeKind.scheduleApprove,
          requestId: schedDraft,
          sessionId: schedDraft,
          profileId: profileId,
          text: text(h),
        ),
        crid: h.bridge.crid(h.bridge.last('schedule.approve')),
      );
      return h;
    }

    String rule(String intentJson) => '$intentJson tz=Asia/Seoul def=$schedDigest';

    test('schedule rule: only the daemon bytes of the card intent match', () async {
      const interval = {'kind': 'interval', 'everySec': 900};
      final ok = await cardChallenge(
        (h) => h.scheduleText(rule: rule('{"kind":"interval","everySec":900}')),
        intent: interval,
      );
      expect(ok.card().flow!.stage, TalkSignStage.challenged);
      for (final bad in [
        '{"everySec":900,"kind":"interval"}', // 정렬된 키(daemon 형식 아님)
        '{"kind":"interval","everySec":900.0}', // 1 과 1.0
        '{"kind":"interval","everySec":900,"everySec":900}', // 키 중복
        '{"kind":"interval","everySec":900,"kind":"interval"}',
        '{"kind": "interval", "everySec": 900}', // 공백
        '{"kind":"interval","everySec":901}',
      ]) {
        final h = await cardChallenge((h) => h.scheduleText(rule: rule(bad)), intent: interval);
        expect(h.card().flow!.stage, TalkSignStage.refused, reason: bad);
        expect(h.card().flow!.error, TalkOrchCodes.mismatch, reason: bad);
      }
    });

    test('schedule: a card intent the phone cannot re-serialize, or another profile, is refused', () async {
      const odd = {'kind': 'daily', 'at': '09:00'};
      final h = await cardChallenge(
        (h) => h.scheduleText(rule: rule('{"kind":"daily","at":"09:00"}')),
        intent: odd,
      );
      expect(h.card().flow!.error, TalkOrchCodes.mismatch);
      final p = await cardChallenge((h) => h.scheduleText(), profileId: agentCodex);
      expect(p.card().flow!.error, TalkOrchCodes.mismatch);
    });

    test('approval.resolved{consumed} for another room or request does not touch the flow', () async {
      final h = await challenged();
      final t = h.task('task-2');
      h.showAndDwell(t);
      await h.talk.confirmOrchSignature(t);
      expect(t.flow!.stage, TalkSignStage.signSent);
      final sign = h.bridge.crid(h.bridge.last('approval.sign'));
      for (final p in [
        {'v': 1, 'roomId': 'room-other', 'requestId': 'task-2', 'state': 'consumed'},
        {'v': 1, 'roomId': talkGroup, 'requestId': 'task-9', 'state': 'consumed'},
      ]) {
        await h.ev('approval.resolved', p, crid: sign);
        expect(t.flow!.stage, TalkSignStage.signSent, reason: '$p');
        await h.ev('approval.resolved', p);
        expect(t.flow!.stage, TalkSignStage.signSent, reason: 'unsolicited $p');
      }
      await h.ev('approval.resolved', {
        'v': 1,
        'roomId': talkGroup,
        'requestId': 'task-2',
        'state': 'consumed',
      }, crid: sign);
      expect(t.flow!.stage, TalkSignStage.done);
    });
  });

  group('security review: lock, caps, pinned items', () {
    Map<String, Object?> e(int seq, String type, Map<String, Object?> p) => {
      'seq': seq,
      'type': type,
      'timestamp': '2026-12-08T00:00:00.000Z',
      'payload': p,
    };

    test('lock clears schedules, list, badges, message lanes and the clock flag; unlock refetches '
        'and the pending card comes back', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev('schedule.card', scheduleCard(), seq: 1);
      await h.ev('schedule.state', scheduleState(scheduleId: 'sch-2'), seq: 2);
      await h.ev('schedule.occurrence', scheduleOccurrence(), seq: 3);
      await h.ev(
        'task.state',
        taskState(taskId: 'task-s1', rootTaskId: 'task-s1', from: 'schedule', project: 'app'),
      );
      await h.ev('message.agent', agentMessage(laneId: 'lane-from-msg'), seq: 4);
      await h.ev('schedule.clock', {
        'v': 1,
        'roomId': talkGroup,
        'kind': 'clock_jump',
        'wallDeltaMs': 1,
        'monoDeltaMs': 1,
        'needsCheck': true,
      }, seq: 5);
      h.talk.requestScheduleList();
      await h.ev('schedule.list.result', {
        'v': 1,
        'roomId': talkGroup,
        'schedules': [scheduleState(scheduleId: 'sch-2')],
        'schedulerOn': true,
      }, crid: h.bridge.crid(h.bridge.last('schedule.list')));
      expect(h.talk.knownSchedules, isNotEmpty);
      expect(h.talk.clockNeedsCheck, isTrue);
      expect(h.talk.lanes, contains('lane-from-msg'));

      h.talk.lock();
      expect(h.talk.knownSchedules, isEmpty);
      expect(h.talk.scheduleList, isNull);
      expect(h.talk.scheduleState('sch-2'), isNull);
      expect(h.talk.clockNeedsCheck, isFalse);
      expect(h.talk.lanes, isNot(contains('lane-from-msg')));
      expect(h.talk.lanes, contains(laneClaude), reason: 'participant lanes stay');
      // 잠긴 동안의 스케줄 상태는 기억하지 않는다.
      await h.ev('schedule.state', scheduleState(scheduleId: 'sch-3'), seq: 6);
      expect(h.talk.scheduleState('sch-3'), isNull);

      final lists = h.bridge.ofType('schedule.list').length;
      h.talk.unlock();
      expect(h.bridge.ofType('schedule.list').length, lists + 1, reason: 'list refetched');
      await h.ev('history.page.result', {
        'v': 1,
        'roomId': talkGroup,
        'events': [e(1, 'schedule.card', scheduleCard())],
        'hasMore': false,
      }, crid: h.bridge.crid(h.bridge.last('history.page')));
      expect(h.card().awaitingDecision, isTrue, reason: 'pending card restored');
    });

    test('the 500-item cap never evicts a card or task awaiting a decision', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev('schedule.card', scheduleCard(), seq: 1);
      await h.ev(
        'task.state',
        taskState(taskId: 'task-p', rootTaskId: 'task-p', state: 'pending_approval'),
        seq: 2,
      );
      await h.ev(
        'task.state',
        taskState(taskId: 'task-h', rootTaskId: 'task-h', state: 'held'),
        seq: 3,
      );
      await h.ev(
        'task.state',
        taskState(taskId: 'task-d', rootTaskId: 'task-d', state: 'succeeded'),
        seq: 4,
      );
      for (var i = 0; i < TalkModelLimits.maxItems + 5; i++) {
        h.bridge.event(
          'message.output',
          laneOutput('o$i', 'x'),
          roomId: laneClaude,
          sequence: 10 + i,
        );
      }
      await pumpEventQueue();
      expect(h.talk.items.length, TalkModelLimits.maxItems);
      expect(h.talk.scheduleCardItem(schedDraft), isNotNull);
      expect(h.talk.taskItem('task-p'), isNotNull);
      expect(h.talk.taskItem('task-h'), isNotNull);
      expect(h.talk.taskItem('task-d'), isNull, reason: 'a finished task may go');
      expect(h.talk.hasOlder, isTrue);
    });

    Map<String, Object?> out(int s) => e(s, 'message.output', laneOutput('o$s', 'n$s'));

    Future<void> page(H h, List<Map<String, Object?>> events, {required bool more}) => h.ev(
      'history.page.result',
      {'v': 1, 'roomId': talkGroup, 'events': events, 'hasMore': more},
      crid: h.bridge.crid(h.bridge.last('history.page')),
    );

    test('after unlock, pages continue until a pending card / task older than the first page '
        'is back, then stop', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev('schedule.card', scheduleCard(), seq: 1);
      await h.ev(
        'task.state',
        taskState(taskId: 'task-p', rootTaskId: 'task-p', state: 'pending_approval'),
        seq: 2,
      );
      for (var s = 10; s < 70; s++) {
        await h.ev('message.output', laneOutput('o$s', 'n$s'), seq: s);
      }
      h.talk.lock();
      final pages = h.bridge.ofType('history.page').length;
      h.talk.unlock();
      expect(h.bridge.ofType('history.page').length, pages + 1);
      expect(h.bridge.payload(h.bridge.last('history.page')).containsKey('beforeSeq'), isFalse);
      await page(h, [for (var s = 69; s >= 20; s--) out(s)], more: true);
      expect(h.talk.scheduleCardItem(schedDraft), isNull);
      expect(h.bridge.ofType('history.page').length, pages + 2, reason: 'restore continues');
      expect(h.bridge.payload(h.bridge.last('history.page'))['beforeSeq'], 20);
      await page(h, [
        for (var s = 19; s >= 10; s--) out(s),
        e(2, 'task.state', taskState(taskId: 'task-p', rootTaskId: 'task-p', state: 'pending_approval')),
        e(1, 'schedule.card', scheduleCard()),
      ], more: true);
      expect(h.card().awaitingDecision, isTrue, reason: 'pending card restored');
      expect(h.task('task-p').last.state, TalkTaskStateKind.pendingApproval);
      expect(h.bridge.ofType('history.page').length, pages + 2,
          reason: 'the oldest pending seq is loaded: no more automatic pages');
      expect(h.talk.hasOlder, isTrue, reason: 'the user can still page further');
    });

    test('a pending card that arrived while locked is restored too; no pending → one page only',
        () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      h.talk.lock();
      await h.ev('schedule.card', scheduleCard(), seq: 5);
      for (var s = 10; s < 70; s++) {
        await h.ev('message.output', laneOutput('o$s', 'n$s'), seq: s);
      }
      final pages = h.bridge.ofType('history.page').length;
      h.talk.unlock();
      await page(h, [for (var s = 69; s >= 20; s--) out(s)], more: true);
      expect(h.bridge.payload(h.bridge.last('history.page'))['beforeSeq'], 20);
      await page(h, [for (var s = 19; s >= 10; s--) out(s), e(5, 'schedule.card', scheduleCard())],
          more: false);
      expect(h.card().awaitingDecision, isTrue);
      expect(h.bridge.ofType('history.page').length, pages + 2);

      // 결정 대기 항목이 없으면 잠금 해제는 최근 한 페이지만 받는다.
      final h2 = H();
      addTearDown(h2.repo.dispose);
      await h2.connect();
      await h2.ev('message.output', laneOutput('o9', 'x'), seq: 9);
      h2.talk
        ..lock()
        ..unlock();
      final p2 = h2.bridge.ofType('history.page').length;
      await page(h2, [for (var s = 69; s >= 20; s--) out(s)], more: true);
      expect(h2.bridge.ofType('history.page').length, p2, reason: 'no restore paging');
    });

    test('restore paging stops at the page cap', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      h.talk.lock();
      await h.ev('schedule.card', scheduleCard(), seq: 1);
      final pages = h.bridge.ofType('history.page').length;
      h.talk.unlock();
      // 한 페이지에 출력 하나씩(항목은 늘지만 결정 대기 seq 에 닿지 않음).
      var top = 100000;
      for (var i = 0; i <= AiTalkController.maxRestorePages + 2; i++) {
        await page(h, [out(top)], more: true);
        top--;
      }
      expect(
        h.bridge.ofType('history.page').length,
        pages + 1 + AiTalkController.maxRestorePages,
      );
    });

    test('load older pages from the evicted boundary, not from a pinned card below it', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev('schedule.card', scheduleCard(), seq: 1);
      final n = TalkModelLimits.maxItems + 5;
      for (var i = 0; i < n; i++) {
        h.bridge.event('message.output', laneOutput('live$i', 'x'), roomId: laneClaude, sequence: 10 + i);
      }
      await pumpEventQueue();
      // 500 = 카드 1 + 출력 499: 출력 10..15 가 버려졌다.
      expect(h.talk.items.length, TalkModelLimits.maxItems);
      expect(h.talk.items.first.seq, 1, reason: 'the pinned card stays');
      expect(h.talk.items[1].seq, 16);
      h.talk.loadOlder();
      expect(h.bridge.payload(h.bridge.last('history.page'))['beforeSeq'], 16,
          reason: 'not 1: that would skip 10..15');
      await page(h, [for (var s = 15; s >= 2; s--) out(s)], more: true);
      expect(h.talk.items.map((i) => i.seq).take(8), [1, 2, 3, 4, 5, 6, 7, 8]);
      // 카드가 결정된 뒤에도(더 이상 고정 아님) 경계는 빈틈 없는 구간에서 이어 간다.
      await h.ev('schedule.card.update', scheduleCardUpdate(state: 'rejected', scheduleId: null), seq: 10 + n);
      expect(h.card().awaitingDecision, isFalse);
      h.talk.loadOlder();
      expect(h.bridge.payload(h.bridge.last('history.page'))['beforeSeq'], 2);
    });

    test('a page whose events make no items still moves the boundary', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev('message.output', laneOutput('o50', 'x'), seq: 50);
      h.talk.loadOlder();
      await page(h, [
        for (var s = 49; s >= 40; s--) e(s, 'message.delivery', groupDelivery(groupMessageId: 'gm-$s')),
      ], more: true);
      h.talk.loadOlder();
      expect(h.bridge.payload(h.bridge.last('history.page'))['beforeSeq'], 40,
          reason: 'never the same page again');
    });

    test('lane → agent memory is capped (oldest first)', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      for (var i = 0; i < 300; i++) {
        h.bridge.event(
          'message.agent',
          agentMessage(messageId: 'amsg-$i', laneId: 'lane-m$i'),
          roomId: talkGroup,
          sequence: 10 + i,
        );
      }
      await pumpEventQueue();
      expect(h.talk.lanes.length, lessThanOrEqualTo(256));
      expect(h.talk.lanes, contains('lane-m299'));
      expect(h.talk.lanes, isNot(contains('lane-m0')));
    });
  });

  group('dev fake bridge', () {
    test('"매일" → schedule card; "위임" → pending delegation; approval signs end to end', () async {
      final conn = DevFakeConnector(
        latency: Duration.zero,
        aiStore: DevFakeAiStore(),
        talkStep: Duration.zero,
      );
      final keys = FakeApprovalKeyStore();
      var now = Duration.zero;
      final repo = RoomRepository(
        bridgeId: devFakeBridgeId,
        deviceId: devFakeDeviceId,
        displayName: 'dev',
        connector: conn,
        approvalKeys: keys,
        monotonic: () => now,
        isDevFake: true,
      );
      addTearDown(repo.dispose);
      await repo.connect();
      await pumpEventQueue(times: 50);
      final talk = repo.talks.room(devTalkGroupId)!;
      expect(talk.orchVisible, isTrue);
      expect(talk.schedVisible, isTrue);
      expect(talk.groupId, devTalkGroupId);

      talk.sendMessage('@claude 매일 9시에 이슈 요약해 줘');
      await pumpEventQueue(times: 50);
      final card = talk.items.whereType<TalkScheduleCardItem>().single;
      talk.approveSchedule(card);
      await pumpEventQueue(times: 50);
      expect(card.flow!.stage, TalkSignStage.challenged);
      card.flow!.markShown();
      now += const Duration(seconds: 2);
      await talk.confirmOrchSignature(card);
      await pumpEventQueue(times: 50);
      expect(card.outcome, 'approved');
      expect(card.schedule?.state, TalkScheduleStateKind.active);

      talk.sendMessage('@claude 위임 해 줘');
      await pumpEventQueue(times: 50);
      final pending = talk.items.whereType<TalkTaskItem>().firstWhere(
        (t) => t.last.state == TalkTaskStateKind.pendingApproval,
      );
      talk.approveTask(pending);
      await pumpEventQueue(times: 50);
      expect(pending.flow!.stage, TalkSignStage.challenged);
      pending.flow!.markShown();
      now += const Duration(seconds: 2);
      await talk.confirmOrchSignature(pending);
      await pumpEventQueue(times: 50);
      expect(pending.flow!.stage, TalkSignStage.done);
      expect(pending.last.state.isTerminal, isTrue);
      expect(keys.signCalls.map((f) => f.kind), ['schedule.approve', 'delegation.approve']);
    });
  });
}

// 에이전트끼리 대화(설계 §6.2, PROTOCOL §12.3 `talk.exchange`, §13.1 `message.agent{to}`).

void _exchangeGroup() {
  group('agent-to-agent talk (say_to)', () {
    Future<(H, TalkMessage)> started() async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev(
        'message.user',
        groupUser(
          text: 'which is best?',
          targets: const [agentCodex, agentClaude],
          tokens: const [],
          relay: true,
        ),
        seq: 10,
      );
      await h.ev('relay.step', relayStep(agentId: agentCodex), seq: 11);
      final m = h.talk.items.whereType<TalkMessage>().singleWhere((m) => m.messageId == 'gm-1');
      return (h, m);
    }

    test('ask bubble, agent steps beside the owner turn order, ended', () async {
      final (h, m) = await started();
      await h.ev(
        'message.agent',
        agentMessage(to: agentClaude, groupMessageId: 'gm-1', text: 'what do you think? @codex'),
        seq: 12,
      );
      final ask = h.talk.items.whereType<TalkMessage>().singleWhere((i) => i.viaMcp);
      expect((ask.agentId, ask.askTo), (agentCodex, agentClaude));
      expect(m.openAsks, {agentCodex: agentClaude});
      expect(h.talk.exchangeRunning, isFalse);
      await h.ev('talk.exchange', talkExchange(), seq: 13);
      expect(h.talk.exchangeRunning, isTrue);
      expect((m.exchange, m.exchangeUsed), (TalkExchangeState.running, 1));

      // Claude 의 물음 단계: 사용자 메시지의 차례(Claude 는 아직 대기)는 그대로.
      await h.ev(
        'relay.step',
        relayStep(step: 3, of: 3, by: agentCodex, depth: 1),
        seq: 14,
      );
      expect(m.agentTurn, (by: agentCodex, agent: agentClaude, answer: false));
      expect(m.relayStateOf(agentClaude), TalkRelayState.pending);
      expect(m.relayStateOf(agentCodex), TalkRelayState.turn);
      await h.ev(
        'relay.step',
        relayStep(step: 3, of: 3, by: agentCodex, depth: 1, state: 'done'),
        seq: 15,
      );
      expect(m.agentTurn, isNull);
      expect(m.relayStateOf(agentClaude), TalkRelayState.pending);
      // Claude 의 답이 Codex 에게 되돌아간다.
      await h.ev(
        'relay.step',
        relayStep(agentId: agentCodex, step: 4, of: 4, by: agentClaude, depth: 2),
        seq: 16,
      );
      expect(m.agentTurn, (by: agentClaude, agent: agentCodex, answer: true));
      expect(m.openAsks, isEmpty);
      await h.ev('talk.exchange', talkExchange(state: 'ended'), seq: 17);
      expect(h.talk.exchangeRunning, isFalse);
      expect(m.agentTurn, isNull);
      expect(
        h.talk.items.whereType<TalkMessage>().where((i) => i.code?.startsWith('talk.') ?? false),
        isEmpty,
        reason: 'ended leaves no notice',
      );
    });

    test('the cap leaves one notice; a new owner message ends the talk', () async {
      final (h, _) = await started();
      await h.ev('talk.exchange', talkExchange(), seq: 12);
      await h.ev('talk.exchange', talkExchange(state: 'capped', used: 10), seq: 13);
      await h.ev('talk.exchange', talkExchange(state: 'capped', used: 10), seq: 13);
      final notes = h.talk.items.whereType<TalkMessage>().where((i) => i.code == 'talk.capped');
      expect(notes, hasLength(1));
      expect(notes.single.seq, 13);
      expect(h.talk.exchangeRunning, isFalse);

      await h.ev('talk.exchange', talkExchange(used: 1), seq: 14);
      expect(h.talk.exchangeRunning, isTrue);
      await h.ev('message.user', groupUser(messageId: 'gm-2', clientRequestId: 'crid-2'), seq: 15);
      expect(h.talk.exchangeRunning, isFalse, reason: 'a new message ends the earlier talk');
      // 앞 메시지의 늦은 running 은 다시 켜지 않는다.
      await h.ev('talk.exchange', talkExchange(used: 2), seq: 16);
      expect(h.talk.exchangeRunning, isFalse);
    });

    test('stop sends talk.stop_exchange; stopped leaves a notice', () async {
      final (h, _) = await started();
      await h.ev('talk.exchange', talkExchange(), seq: 12);
      h.talk.stopExchange();
      final sent = h.bridge.last('talk.stop_exchange');
      expect(h.bridge.payload(sent), {'roomId': talkGroup});
      expect(h.talk.exchangeRunning, isFalse);
      await h.ev('room.state', groupState(), crid: h.bridge.crid(sent));
      await h.ev('talk.exchange', talkExchange(state: 'stopped'), seq: 13);
      expect(
        h.talk.items.whereType<TalkMessage>().where((i) => i.code == 'talk.stopped'),
        hasLength(1),
      );
    });

    test('dev fake: "물어" makes the first agent ask the next one', () async {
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
      final m = t.sendMessage('@codex @claude 서로 물어 봐');
      await pumpEventQueue(times: 200);
      final ask = t.items.whereType<TalkMessage>().singleWhere((i) => i.askTo != null);
      expect((ask.agentId, ask.askTo), ('agent-codex', 'agent-claude'));
      expect(m.exchange, TalkExchangeState.ended);
      expect(m.relayStateOf('agent-codex'), TalkRelayState.done);
      expect(m.relayStateOf('agent-claude'), TalkRelayState.done);
      expect(t.exchangeRunning, isFalse);
      expect(t.typingAgents, isEmpty);
    });
  });
}

/// 앱을 닫아 둔 사이의 것(2026-12-14): `sync.complete` 뒤 순번 없이 다시 오는 작업·확인 카드·초안.
void _keptWhileAway() {
  group('kept while away: re-sent after sync.complete without a sequence', () {
    Map<String, Object?> e(int seq, String type, Map<String, Object?> p) => {
      'seq': seq,
      'type': type,
      'timestamp': '2026-12-08T00:00:00.000Z',
      'payload': p,
    };

    Future<void> page(H h, List<Map<String, Object?>> events) async {
      h.talk.loadOlder();
      await h.ev('history.page.result', {
        'v': 1,
        'roomId': talkGroup,
        'events': events,
        'hasMore': false,
      }, crid: h.bridge.crid(h.bridge.last('history.page')));
    }

    Future<void> resend(H h) async {
      await h.ev('task.state', taskState(state: 'pending_approval'));
      await h.ev('confirm.card', confirmCard(expiresAtMs: neverExpiresAtMs));
      await h.ev(
        'schedule.card',
        scheduleCard(originalText: null, expiresAt: '9999-12-31T23:59:59Z'),
      );
    }

    test('one of each, then history gives the position and the original text; no duplicates, '
        'no state going back', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await resend(h);
      await resend(h);
      expect(h.talk.items.whereType<TalkTaskItem>(), hasLength(1));
      expect(h.talk.items.whereType<TalkConfirmCardItem>(), hasLength(1));
      expect(h.talk.items.whereType<TalkScheduleCardItem>(), hasLength(1));
      expect(h.card().card.originalText, isNull);

      // 페이지는 새것부터 온다.
      await page(h, [
        e(6, 'message.agent', agentMessage(text: 'after')),
        e(5, 'schedule.card', scheduleCard(expiresAt: '9999-12-31T23:59:59Z')),
        e(4, 'confirm.card', confirmCard(expiresAtMs: neverExpiresAtMs)),
        e(3, 'task.state', taskState(state: 'pending_approval')),
        e(2, 'task.state', taskState(state: 'draft')),
      ]);
      expect(h.talk.items.whereType<TalkTaskItem>(), hasLength(1));
      expect(h.talk.items.whereType<TalkConfirmCardItem>(), hasLength(1));
      expect(h.talk.items.whereType<TalkScheduleCardItem>(), hasLength(1));
      expect(h.task().last.state, TalkTaskStateKind.pendingApproval);
      expect(h.card().card.originalText, isNotNull);
      expect(h.card().awaitingDecision, isTrue);
      final seqs = [for (final i in h.talk.items) if (i.seq != null) i.seq!];
      expect(seqs, [...seqs]..sort(), reason: 'history order');
      expect(h.card().seq, 5);
    });

    test('items older than the loaded page stay below the history that is loaded later', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await resend(h);
      await page(h, [e(40, 'message.agent', agentMessage(text: 'newer history'))]);
      final msg = h.talk.items.indexWhere((i) => i is TalkMessage && i.viaMcp);
      expect(msg, lessThan(h.talk.items.indexOf(h.card())));
      expect(h.card().seq, isNull);
      expect(h.talk.confirmCardItem(confirmCardId)!.answerableAt(DateTime.utc(2200)), isTrue);
    });

    test('a re-sent draft keeps the known original text and the running signature', () async {
      final h = H(devFake: true);
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev('schedule.card', scheduleCard(), seq: 1);
      final c = h.card();
      final text = c.card.originalText;
      h.talk.approveSchedule(c);
      await h.ev('schedule.card', scheduleCard(originalText: null));
      expect(h.card(), same(c));
      expect(c.card.originalText, text);
      expect(c.flow!.stage, TalkSignStage.requesting);
      expect(c.lastSeq, 1);
    });

    test('a history running state behind a re-sent one does not revive the scheduled badge',
        () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev('schedule.occurrence', scheduleOccurrence(), seq: 1);
      Map<String, Object?> s(String state) => taskState(
        taskId: 'task-s1',
        rootTaskId: 'task-s1',
        from: 'schedule',
        project: 'app',
        state: state,
      );
      // Re-sent after sync.complete: it waits for the owner now.
      await h.ev('task.state', s('awaiting_approval'));
      await page(h, [e(3, 'task.state', s('running'))]);
      expect(h.task('task-s1').last.state, TalkTaskStateKind.awaitingApproval);
      await h.ev(
        'message.output',
        laneOutput('o1', 'screen', laneId: laneClaudeApp, project: 'app'),
        seq: 10,
      );
      final m = h.talk.items.whereType<TalkMessage>().firstWhere(
        (m) => m.output?.messageId == 'o1',
      );
      expect(m.scheduled, isNull, reason: 'the old running state is not a running task');
    });

    test('a re-sent state does not overwrite a newer sequenced one', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev('task.state', taskState(state: 'succeeded'), seq: 7);
      await h.ev('task.state', taskState(state: 'pending_approval'));
      expect(h.task().last.state, TalkTaskStateKind.succeeded);
      expect(h.task().lastSeq, 7);
    });

    test('lock and unlock ask for a sync; the re-sent confirm card is answerable again', () async {
      final h = H();
      addTearDown(h.repo.dispose);
      await h.connect();
      await h.ev('confirm.card', confirmCard(expiresAtMs: neverExpiresAtMs), seq: 5);
      h.talk.answerConfirm(h.talk.confirmCardItem(confirmCardId)!, '예');
      final before = h.bridge.ofType('sync.request').length;
      h.repo.lock();
      expect(h.bridge.ofType('approval.response'), isEmpty);
      expect(h.bridge.ofType('task.reject'), isEmpty);
      expect(h.bridge.ofType('schedule.reject'), isEmpty);
      h.timers.advance(const Duration(seconds: 5));
      h.repo.unlock();
      await pumpEventQueue();
      expect(h.bridge.ofType('sync.request').length, before + 1);
      await h.ev('confirm.card', confirmCard(expiresAtMs: neverExpiresAtMs));
      final c = h.talk.confirmCardItem(confirmCardId)!;
      h.talk.answerConfirm(c, '예');
      expect(c.flow!.stage, TalkSignStage.requesting);
    });
  });
}
