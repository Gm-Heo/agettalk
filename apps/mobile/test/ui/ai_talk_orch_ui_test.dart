// AI Talk 작업·스케줄 화면 (PROTOCOL.md §13): 스케줄 확인 카드(필수 값·만료·등록/거부), 등록 뒤 제어,
// 작업 줄(보낸 쪽 → 받는 쪽·프로젝트·취소·멈춘 작업 결정), 스케줄 실행 배지, 기능이 없을 때 숨김.
import 'package:agettalk/dev/fake_approval_key_store.dart';
import 'package:agettalk/dev/server_frames.dart' show challengePayload;
import 'package:agettalk/protocol/protocol.dart';
import 'package:agettalk/session/ai_talk_controller.dart';
import 'package:agettalk/session/ai_talk_model.dart';
import 'package:agettalk/session/room_repository.dart';
import 'package:agettalk/ui/screens/ai_talk_screen.dart';
import 'package:agettalk/ui/talk_text.dart';
import 'package:agettalk/ui/theme.dart';
import 'package:agettalk/ui/widgets/talk_orch_widgets.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/fake_bridge.dart';
import '../support/talk_frames.dart';

const epochA = '0123456789abcdef0123456789abcdef';

Future<void> flush(WidgetTester t, [int n = 4]) async {
  for (var i = 0; i < n; i++) {
    await t.pump(const Duration(milliseconds: 10));
  }
}

class OrchUi {
  OrchUi({bool orch = true, bool sched = true}) {
    connector = FakeConnector(historyEpoch: epochA, aiGroup: true, aiOrch: orch, aiSched: sched);
    repo = RoomRepository(
      bridgeId: fbBridgeId,
      deviceId: fbDeviceId,
      displayName: 'PC',
      connector: connector,
      approvalKeys: FakeApprovalKeyStore(),
      monotonic: () => Duration.zero,
      wallClock: () => DateTime.utc(2026, 12, 8),
    );
  }

  late final FakeConnector connector;
  late final RoomRepository repo;
  FakeConnection get bridge => connector.current;
  AiTalkController get talk => repo.talks.room(talkGroup)!;

  Future<void> online(WidgetTester t) async {
    await repo.connect();
    await flush(t);
    bridge.event('room.list.result', {
      'rooms': [groupState()],
    }, crid: bridge.crid(bridge.last('room.list')));
    await flush(t);
    bridge.event('sync.complete', {
      'sequence': 0,
      'historyEpoch': epochA,
      'historyUnavailable': <String>[],
    }, crid: bridge.crid(bridge.last('sync.request')));
    await flush(t);
    await ev(t, 'participant.state', participant(state: 'running'));
    await ev(t, 'participant.state', participant(state: 'running', laneId: laneClaudeApp, project: 'app'));
  }

  Future<void> ev(WidgetTester t, String type, Map<String, Object?> p, {int? seq, String? crid}) async {
    bridge.event(type, p, roomId: p['roomId'] as String?, crid: crid, sequence: seq);
    await flush(t);
  }

  Widget app(Widget home) => MaterialApp(theme: buildTheme(Brightness.dark), home: home);
}

void phone(WidgetTester t) {
  t.view.physicalSize = const Size(1080, 4000);
  t.view.devicePixelRatio = 2.75;
  addTearDown(t.view.reset);
}

/// 화면을 내려 타이머(만료 카운트다운)를 멈춘다.
Future<void> unmount(WidgetTester t) async {
  await t.pumpWidget(const SizedBox());
  await t.pump();
}

void main() {
  _neverExpiresUi();
  testWidgets('confirm card: title, detail, note, answer buttons; an answer sends confirm.answer; '
      'the update shows the answer', (t) async {
    phone(t);
    final h = OrchUi();
    await h.online(t);
    await h.ev(t, 'confirm.card', confirmCard(), seq: 1);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);

    final card = find.byKey(const ValueKey('talk-confirm-card-$confirmCardId'));
    expect(card, findsOneWidget);
    Finder inCard(String s) => find.descendant(of: card, matching: find.textContaining(s));
    expect(inCard('Deploy?'), findsOneWidget);
    expect(inCard('v2 to staging'), findsOneWidget);
    expect(inCard('Bridge는 실행을 통제하지 않습니다'), findsOneWidget);
    expect(inCard('답 대기'), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-confirm-expiry')), findsOneWidget);

    await t.ensureVisible(find.byKey(const ValueKey('talk-confirm-opt-1')));
    await t.tap(find.byKey(const ValueKey('talk-confirm-opt-1')));
    await flush(t);
    expect(h.bridge.payload(h.bridge.last('confirm.answer')), {
      'roomId': talkGroup,
      'cardId': confirmCardId,
      'answer': '아니요',
    });
    final opt0 = t.widget<OutlinedButton>(find.byKey(const ValueKey('talk-confirm-opt-0')));
    expect(opt0.onPressed, isNull, reason: 'busy while the answer is requested');

    await h.ev(t, 'confirm.card.update', confirmCardUpdate(answer: '예'), seq: 2);
    expect(inCard('답: 예'), findsOneWidget);
    expect(inCard('답함'), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-confirm-opt-0')), findsNothing);
    await unmount(t);
    h.repo.dispose();
  });

  testWidgets('confirm card: confirm.unknown (Bridge restarted) closes the card, no live buttons',
      (t) async {
    phone(t);
    final h = OrchUi();
    await h.online(t);
    await h.ev(t, 'confirm.card', confirmCard(), seq: 1);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    await t.ensureVisible(find.byKey(const ValueKey('talk-confirm-opt-0')));
    await t.tap(find.byKey(const ValueKey('talk-confirm-opt-0')));
    await flush(t);
    await h.ev(
      t,
      'error',
      {'code': 'confirm.unknown', 'message': 'gone'},
      crid: h.bridge.crid(h.bridge.last('confirm.answer')),
    );
    final card = find.byKey(const ValueKey('talk-confirm-card-$confirmCardId'));
    expect(find.descendant(of: card, matching: find.text('취소됨')), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-confirm-opt-0')), findsNothing);
    expect(find.byKey(const ValueKey('talk-confirm-opt-1')), findsNothing);
    expect(find.byKey(const ValueKey('talk-confirm-open-sign')), findsNothing);
    expect(find.byKey(const ValueKey('talk-confirm-expiry')), findsNothing);
    await unmount(t);
    h.repo.dispose();
  });

  testWidgets('confirm card past its deadline by the phone clock: no buttons, countdown stops',
      (t) async {
    phone(t);
    final h = OrchUi();
    await h.online(t);
    final deadline = DateTime.utc(2026, 12, 8, 0, 30);
    await h.ev(t, 'confirm.card', confirmCard(expiresAtMs: deadline.millisecondsSinceEpoch), seq: 1);
    var now = DateTime.utc(2026, 12, 8, 0, 29, 58);
    Widget view() => h.app(
      Scaffold(
        body: SingleChildScrollView(
          child: TalkConfirmCardView(
            item: h.talk.confirmCardItem(confirmCardId)!,
            talk: h.talk,
            enabled: true,
            now: () => now,
            onAnswer: (_) {},
            onOpenSign: () {},
          ),
        ),
      ),
    );
    await t.pumpWidget(view());
    expect(find.textContaining('답 만료까지 0분 2초'), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-confirm-opt-0')), findsOneWidget);

    now = deadline;
    await t.pump(const Duration(seconds: 1));
    expect(find.textContaining('답할 시간이 지났습니다'), findsOneWidget);
    expect(find.text('만료'), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-confirm-opt-0')), findsNothing);
    expect(find.byKey(const ValueKey('talk-confirm-opt-1')), findsNothing);
    expect(h.talk.confirmCardItem(confirmCardId)!.answerableAt(now), isFalse);

    // 1초 타이머가 멈췄다: 시계가 (시험에서) 되돌아가도 더는 다시 그리지 않는다.
    now = DateTime.utc(2026, 12, 8, 0, 29);
    await t.pump(const Duration(seconds: 3));
    expect(find.textContaining('답할 시간이 지났습니다'), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-confirm-opt-0')), findsNothing);
    await unmount(t);
    h.repo.dispose();
  });

  testWidgets('schedule card shows every bound value; 등록 sends schedule.approve', (t) async {
    phone(t);
    final h = OrchUi();
    await h.online(t);
    // 화면의 카운트다운은 실제 시계를 쓴다: 만료를 먼 미래로 둔다.
    await h.ev(t, 'schedule.card', scheduleCard(expiresAt: '2099-01-01T00:00:00.000Z'), seq: 1);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);

    final card = find.byKey(const ValueKey('talk-sched-card-$schedDraft'));
    expect(card, findsOneWidget);
    Finder inCard(String s) => find.descendant(of: card, matching: find.textContaining(s));
    expect(inCard('Claude · #app'), findsOneWidget);
    expect(inCard('매일 오전 9시'), findsOneWidget);
    expect(inCard('Asia/Seoul'), findsWidgets);
    expect(inCard('2026-12-11 09:00'), findsOneWidget, reason: 'third next run');
    expect(inCard('어제 이슈를 요약해 줘'), findsOneWidget, reason: 'full instruction');
    expect(inCard('@claude 매일 9시에'), findsOneWidget, reason: 'owner original sentence');
    expect(inCard(talkOverlapLabel('skip')), findsOneWidget);
    expect(inCard(talkMissedLabel('skip')), findsOneWidget);
    expect(inCard('최대 1번'), findsOneWidget);
    expect(
      find.descendant(of: card, matching: find.text('15분')),
      findsOneWidget,
      reason: 'maxRuntime 900 s',
    );
    expect(inCard('지우기 전까지'), findsOneWidget, reason: 'no end');
    expect(inCard('PC와 Bridge가 켜져 있을 때만 실행'), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-sched-expiry')), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-open-schedules')), findsOneWidget);

    await t.ensureVisible(find.byKey(const ValueKey('talk-sched-approve')));
    await t.tap(find.byKey(const ValueKey('talk-sched-approve')));
    await flush(t);
    expect(h.bridge.payload(h.bridge.last('schedule.approve')), {
      'roomId': talkGroup,
      'draftId': schedDraft,
    });
    expect(h.talk.card().flow?.stage, TalkSignStage.requesting);
    await unmount(t);
  });

  testWidgets('after registration the card shows state and 일시정지 / 삭제', (t) async {
    phone(t);
    final h = OrchUi();
    await h.online(t);
    await h.ev(t, 'schedule.card', scheduleCard(), seq: 1);
    await h.ev(t, 'schedule.card.update', scheduleCardUpdate(), seq: 2);
    await h.ev(t, 'schedule.state', scheduleState(), seq: 3);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    expect(find.byKey(const ValueKey('talk-sched-approve')), findsNothing);
    expect(find.byKey(const ValueKey('talk-sched-state')), findsOneWidget);
    expect(find.text(talkScheduleStateLabel(TalkScheduleStateKind.active)), findsOneWidget);
    final pause = find.byKey(const ValueKey('talk-sched-pause-$schedDraft'));
    await t.ensureVisible(pause);
    await t.tap(pause);
    await flush(t);
    expect(h.bridge.payload(h.bridge.last('schedule.pause')), {
      'roomId': talkGroup,
      'scheduleId': schedDraft,
    });
    expect(find.byKey(const ValueKey('talk-sched-delete-$schedDraft')), findsOneWidget);
    await unmount(t);
  });

  testWidgets('expiry countdown and expired card disable 등록', (t) async {
    phone(t);
    final h = OrchUi();
    await h.online(t);
    await h.ev(t, 'schedule.card', scheduleCard(), seq: 1);
    var now = DateTime.utc(2026, 12, 8, 0, 20);
    Widget view() => h.app(
      Scaffold(
        body: SingleChildScrollView(
          child: TalkScheduleCardView(
            item: h.talk.card(),
            talk: h.talk,
            enabled: true,
            now: () => now,
            onApprove: () {},
            onReject: () {},
            onOpenSign: () {},
            onPause: (_) {},
            onResume: (_) {},
            onDelete: (_) {},
          ),
        ),
      ),
    );
    await t.pumpWidget(view());
    expect(find.textContaining('확인 만료까지 10분 0초'), findsOneWidget);
    now = DateTime.utc(2026, 12, 8, 0, 31);
    await t.pump(const Duration(seconds: 1));
    expect(find.textContaining('확인 시간이 지났습니다'), findsOneWidget);
    final approve = t.widget<ButtonStyleButton>(find.byKey(const ValueKey('talk-sched-approve')));
    expect(approve.onPressed, isNull);
    await unmount(t);
  });

  testWidgets('task line: from → to · project, state, cancel; held shows decisions', (t) async {
    phone(t);
    final h = OrchUi();
    await h.online(t);
    await h.ev(
      t,
      'participant.state',
      participant(agentId: agentCodex, handle: 'codex', name: 'Codex', adapterKind: 'codex', laneId: laneCodex),
    );
    await h.ev(t, 'task.state', taskState(from: 'claude', to: 'codex', depth: 1, state: 'running'));
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    expect(find.text('Claude → Codex · #app'), findsOneWidget);
    expect(find.text(talkTaskStateLabel(TalkTaskStateKind.running)), findsOneWidget);
    await t.tap(find.byKey(const ValueKey('talk-task-cancel')));
    await flush(t);
    expect(h.bridge.payload(h.bridge.last('task.cancel')), {'roomId': talkGroup, 'taskId': 'task-1'});

    await h.ev(t, 'task.state', taskState(from: 'claude', to: 'codex', depth: 1, state: 'held'));
    await flush(t);
    for (final d in TalkHeldDecision.values) {
      expect(find.byKey(ValueKey('talk-task-resume-${d.wire}')), findsOneWidget);
    }
    expect(find.byKey(const ValueKey('talk-task-cancel')), findsNothing);
    await unmount(t);
  });

  testWidgets('pending approval: 승인 / 거부; unknown state shows without buttons', (t) async {
    phone(t);
    final h = OrchUi();
    await h.online(t);
    await h.ev(t, 'task.state', taskState(state: 'pending_approval'));
    await h.ev(t, 'task.state', taskState(taskId: 'task-2', rootTaskId: 'task-2', state: 'warp_speed'));
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    expect(find.byKey(const ValueKey('talk-task-approve')), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-task-reject')), findsOneWidget);
    expect(find.textContaining('알 수 없음 (warp_speed)'), findsOneWidget);
    await t.tap(find.byKey(const ValueKey('talk-task-reject')));
    await flush(t);
    expect(h.bridge.last('task.reject'), isNotNull);
    await unmount(t);
  });

  testWidgets('scheduled run output has the small scheduled badge', (t) async {
    phone(t);
    final h = OrchUi();
    await h.online(t);
    await h.ev(t, 'schedule.occurrence', scheduleOccurrence(), seq: 1);
    await h.ev(t, 'task.state', taskState(taskId: 'task-s1', rootTaskId: 'task-s1', from: 'schedule'));
    await h.ev(t, 'message.output', laneOutput('o1', 'summary', laneId: laneClaudeApp, project: 'app'), seq: 2);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    expect(find.byKey(const ValueKey('talk-scheduled-badge')), findsOneWidget);
    expect(find.text('summary'), findsOneWidget);
    await unmount(t);
  });

  testWidgets('without ai.orch.v1 / ai.sched.v1 nothing of this is shown', (t) async {
    phone(t);
    final h = OrchUi(orch: false, sched: false);
    await h.online(t);
    await h.ev(t, 'schedule.card', scheduleCard(), seq: 1);
    await h.ev(t, 'task.state', taskState());
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    expect(find.byKey(const ValueKey('talk-open-schedules')), findsNothing);
    expect(find.byKey(const ValueKey('talk-sched-card-$schedDraft')), findsNothing);
    expect(find.byKey(const ValueKey('talk-task-task-1')), findsNothing);
    await unmount(t);
  });

  testWidgets('card shows the definition digest (def=…)', (t) async {
    phone(t);
    final h = OrchUi();
    await h.online(t);
    await h.ev(t, 'schedule.card', scheduleCard(expiresAt: '2099-01-01T00:00:00.000Z'), seq: 1);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    final row = find.byKey(const ValueKey('talk-sched-digest'));
    expect(row, findsOneWidget);
    expect(
      find.descendant(of: row, matching: find.text('def=$schedDigest')),
      findsOneWidget,
    );
    expect(find.byKey(const ValueKey('talk-sched-hidden')), findsNothing, reason: 'clean card');
    await unmount(t);
  });

  testWidgets('hidden characters: "숨은 문자 N개" disables 등록 until the owner reveals them', (t) async {
    phone(t);
    final h = OrchUi();
    await h.online(t);
    await h.ev(
      t,
      'schedule.card',
      scheduleCard(
        expiresAt: '2099-01-01T00:00:00.000Z',
        // bidi override, zero-width space, tag 문자(U+E0041)
        instruction: '이슈 요약\u{202E}해 줘\u{200B}',
        originalText: '@claude 매일 \u{E0041}9시',
        ruleText: '매일\u{2066} 오전 9시',
      ),
      seq: 1,
    );
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    final warn = find.byKey(const ValueKey('talk-sched-hidden'));
    expect(warn, findsOneWidget);
    expect(find.descendant(of: warn, matching: find.text('숨은 문자 4개')), findsOneWidget);
    final approve = find.byKey(const ValueKey('talk-sched-approve'));
    expect(t.widget<ButtonStyleButton>(approve).onPressed, isNull);
    expect(find.textContaining('⟨U+202E⟩'), findsNothing, reason: 'not revealed yet');

    await t.ensureVisible(find.byKey(const ValueKey('talk-sched-reveal')));
    await t.tap(find.byKey(const ValueKey('talk-sched-reveal')));
    await flush(t);
    expect(find.textContaining('⟨U+202E⟩'), findsOneWidget);
    expect(find.textContaining('⟨U+200B⟩'), findsOneWidget);
    expect(find.textContaining('⟨U+E0041⟩'), findsOneWidget);
    expect(find.textContaining('⟨U+2066⟩'), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-sched-reveal')), findsNothing);
    expect(t.widget<ButtonStyleButton>(approve).onPressed, isNotNull);
    await t.ensureVisible(approve);
    await t.tap(approve);
    await flush(t);
    expect(h.bridge.last('schedule.approve'), isNotNull);
    await unmount(t);
  });

  testWidgets('sign sheet counts hidden characters prominently (values shown revealed)', (t) async {
    phone(t);
    final c = ApprovalChallenge.fromPayload(
      challengePayload(
        challengeId: 'ch-1',
        kind: ChallengeKind.delegationApprove,
        bridgeId: fbBridgeId,
        deviceId: fbDeviceId,
        requestId: 'task-2',
        roomId: talkGroup,
        sessionId: 'task-1',
        generation: 0,
        target: 'Codex',
        profileId: agentCodex,
        profileDigest: hexDigestOf([1, 2, 3]),
        cwd: 'project:app',
        text: '[from @claude · depth 1 · mode rw]\nREADME\u{202E} 요약\n[action sha256:${'0' * 64}]',
        expiresAt: '2099-01-01T00:00:30.000Z',
      ),
    );
    final item = TalkTaskItem(
      TalkTaskState(
        roomId: talkGroup,
        taskId: 'task-2',
        rootTaskId: 'task-1',
        from: 'claude',
        to: 'codex',
        project: 'app',
        mode: 'rw',
        state: TalkTaskStateKind.pendingApproval,
        rawState: 'pending_approval',
        depth: 1,
        since: DateTime.utc(2026, 12, 8),
      ),
    );
    item.flow = TalkSignFlow(requestCrid: 'r', clock: () => Duration.zero)
      ..stage = TalkSignStage.challenged
      ..challenge = c
      ..challengeReceivedAt = Duration.zero;
    await t.pumpWidget(
      MaterialApp(
        theme: buildTheme(Brightness.dark),
        home: Scaffold(body: TalkSignSheet(item: item, clock: () => Duration.zero)),
      ),
    );
    await flush(t);
    final warn = find.byKey(const ValueKey('talk-sign-hidden'));
    expect(warn, findsOneWidget);
    expect(find.descendant(of: warn, matching: find.textContaining('숨은 문자 1개')), findsOneWidget);
    expect(find.textContaining('⟨U+202E⟩'), findsOneWidget);
    await unmount(t);
  });

  testWidgets('a name differing only by an invisible character renders the escape', (t) async {
    phone(t);
    final h = OrchUi();
    await h.online(t);
    await h.ev(
      t,
      'participant.state',
      participant(agentId: agentCodex, handle: 'codex', name: 'Claude\u{034F}', laneId: laneCodex),
    );
    await h.ev(t, 'task.state', taskState(from: 'claude', to: 'codex', depth: 1));
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    expect(find.text('Claude → Claude⟨U+034F⟩ · #app'), findsOneWidget);
    await unmount(t);
  });

  testWidgets('unknown participant state / adapter kind render generically', (t) async {
    phone(t);
    final h = OrchUi();
    await h.online(t);
    await h.ev(
      t,
      'participant.state',
      participant(
        agentId: agentCodex,
        handle: 'codex',
        name: 'Codex',
        adapterKind: 'llama',
        state: 'dreaming',
        laneId: laneCodex,
      ),
    );
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    expect(t.takeException(), isNull);
    expect(h.talk.participant(agentCodex)!.state, TalkAgentState.unknown);
    await unmount(t);
  });

  testWidgets('schedule list sheet requests schedule.list and shows the answer', (t) async {
    phone(t);
    final h = OrchUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    await t.tap(find.byKey(const ValueKey('talk-open-schedules')));
    await flush(t);
    final req = h.bridge.last('schedule.list');
    await h.ev(t, 'schedule.list.result', {
      'v': 1,
      'roomId': talkGroup,
      'schedules': [scheduleState(state: 'paused', reason: 'paused')],
      'schedulerOn': true,
    }, crid: h.bridge.crid(req));
    await t.pump(const Duration(milliseconds: 400));
    expect(find.byKey(const ValueKey('talk-sched-row-$schedDraft')), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-sched-resume-$schedDraft')), findsOneWidget);
    await unmount(t);
  });
}

extension on AiTalkController {
  TalkScheduleCardItem card() => scheduleCardItem(schedDraft)!;
}

/// 만료 없음·제한 없음·교착(2026-12-14) 화면.
void _neverExpiresUi() {
  testWidgets('never-expiring confirm and schedule cards show no countdown', (t) async {
    phone(t);
    final h = OrchUi();
    await h.online(t);
    await h.ev(t, 'confirm.card', confirmCard(expiresAtMs: neverExpiresAtMs));
    await h.ev(t, 'schedule.card', scheduleCard(expiresAt: '9999-12-31T23:59:59Z'));
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    expect(find.byKey(const ValueKey('talk-confirm-expiry')), findsNothing);
    expect(find.byKey(const ValueKey('talk-sched-expiry')), findsNothing);
    final opt = t.widget<OutlinedButton>(find.byKey(const ValueKey('talk-confirm-opt-0')));
    expect(opt.onPressed, isNotNull);
    await unmount(t);
    h.repo.dispose();
  });

  testWidgets('task reason lock_deadlock is shown in Korean', (t) async {
    phone(t);
    final h = OrchUi();
    await h.online(t);
    await h.ev(t, 'task.state', taskState(state: 'failed', reason: 'lock_deadlock'), seq: 1);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    expect(find.textContaining(talkLockDeadlock), findsOneWidget);
    await unmount(t);
    h.repo.dispose();
  });

  test('u32::MAX seconds reads as unlimited; lock.deadlock has a text', () {
    expect(talkDurationLabel(4294967295), '제한 없음');
    expect(talkDurationLabel(900), '15분');
    expect(talkOrchErrorLabel('lock.deadlock'), talkLockDeadlock);
    expect(talkTaskReasonLabel('prompt_cleared'), 'prompt_cleared');
  });
}
