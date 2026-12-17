// AI Talk 화면 (G9): 목록의 한 줄, 참가자 칩·"추정", 에이전트별 말풍선, typing 점(애니메이션 끔이면
// 고정), route_error 카드(고르면 초안만), 자동완성, 감지 카드 머리, lane ID 비표시, 격리 배지.
import 'package:agettalk/dev/dev_fake_talk.dart' show devSamplePng;
import 'package:agettalk/dev/fake_approval_key_store.dart';
import 'package:agettalk/session/room_repository.dart';
import 'package:agettalk/ui/screens/ai_talk_screen.dart';
import 'package:agettalk/ui/screens/room_list_screen.dart';
import 'package:agettalk/ui/talk_text.dart';
import 'package:agettalk/ui/theme.dart';
import 'package:agettalk/ui/widgets/chat_meta.dart' show chatClock;
import 'package:agettalk/ui/widgets/talk_widgets.dart' show TalkTypingDots;
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/fake_bridge.dart';
import '../support/talk_frames.dart';

const epochA = '0123456789abcdef0123456789abcdef';
const forbidden = ['Restricted', 'Workspace', '제한 모드', '격리됨', '샌드박스'];

Future<void> flush(WidgetTester t, [int n = 4]) async {
  for (var i = 0; i < n; i++) {
    await t.pump(const Duration(milliseconds: 10));
  }
}

class TalkUi {
  TalkUi() {
    repo = RoomRepository(
      bridgeId: fbBridgeId,
      deviceId: fbDeviceId,
      displayName: 'PC',
      connector: connector,
      approvalKeys: FakeApprovalKeyStore(),
      monotonic: () => now,
      wallClock: () => DateTime.utc(2026, 12, 7),
    );
  }

  final connector = FakeConnector(historyEpoch: epochA, aiGroup: true);

  /// 휴대폰 단조 시계(시험이 앞으로 민다).
  Duration now = Duration.zero;
  late final RoomRepository repo;
  FakeConnection get bridge => connector.current;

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
    await ev(
      t,
      'participant.state',
      participant(
        agentId: agentCodex,
        handle: 'codex',
        name: 'Codex',
        adapterKind: 'codex',
        laneId: laneCodex,
        state: 'limited?',
        excerpt: 'usage limit reached',
      ),
    );
  }

  Future<void> ev(WidgetTester t, String type, Map<String, Object?> p, {int? seq, String? crid}) async {
    bridge.event(type, p, roomId: p['roomId'] as String?, crid: crid, sequence: seq);
    await flush(t);
  }

  Widget app(Widget home, {bool reduceMotion = false}) => MaterialApp(
    theme: buildTheme(Brightness.dark),
    builder: (context, child) => MediaQuery(
      data: MediaQuery.of(context).copyWith(disableAnimations: reduceMotion),
      child: child!,
    ),
    home: home,
  );
}

void phone(WidgetTester t) {
  t.view.physicalSize = const Size(1080, 2340);
  t.view.devicePixelRatio = 2.75;
  addTearDown(t.view.reset);
}

void expectNoForbidden(WidgetTester t) {
  for (final w in forbidden) {
    expect(find.textContaining(w), findsNothing, reason: w);
  }
}

void main() {
  statusStripTests();

  testWidgets('room list shows one AI Talk tile that opens the talk screen', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    await t.pumpWidget(h.app(RoomListScreen(repo: h.repo)));
    await t.pump(const Duration(milliseconds: 300));
    final tile = find.byKey(const ValueKey('ai-talk-tile-$talkGroup'));
    expect(tile, findsOneWidget);
    expect(find.descendant(of: tile, matching: find.text(talkTitle)), findsOneWidget);
    expect(find.descendant(of: tile, matching: find.text('참가자 2')), findsOneWidget);
    await t.tap(tile);
    await t.pump(const Duration(milliseconds: 50));
    await t.pump(const Duration(milliseconds: 300));
    expect(find.byType(AiTalkScreen), findsOneWidget);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('chips show names and the estimated mark; limited? notice shows the excerpt as text', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    expect(find.byKey(const ValueKey('talk-chip-$agentClaude')), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-chip-estimated-$agentCodex')), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-chip-estimated-$agentClaude')), findsNothing);
    expect(find.byKey(const ValueKey('talk-limited-$agentCodex')), findsOneWidget);
    expect(find.text('usage limit reached'), findsOneWidget);
    expect(find.text(talkAccessBadge), findsOneWidget);
    expectNoForbidden(t);
    expect(find.textContaining('lane-'), findsNothing, reason: 'lane ids are never shown');
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('per-agent bubbles; typing dots are static when animations are disabled', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup), reduceMotion: true));
    await flush(t);
    await h.ev(t, 'message.delivery', groupDelivery(), seq: 1);
    expect(find.byKey(const ValueKey('talk-typing-$agentClaude')), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-typing-static')), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-typing-animated')), findsNothing);

    await h.ev(t, 'message.output', laneOutput('o1', 'from claude'), seq: 2);
    expect(find.byKey(const ValueKey('talk-typing-$agentClaude')), findsNothing);
    expect(find.text('from claude'), findsOneWidget);
    expect(find.textContaining('lane-'), findsNothing);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('clean replies render as Markdown; screen-flagged output stays plain text', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup), reduceMotion: true));
    await flush(t);
    await h.ev(t, 'message.output', laneOutput('out-a-r1', '## Plan\n**bold** step'), seq: 1);
    expect(find.byKey(const ValueKey('reply-md')), findsOneWidget);
    expect(find.text('Plan'), findsOneWidget);
    expect(find.textContaining('## Plan'), findsNothing);

    await h.ev(t, 'message.output', laneOutput('o2', '## Screen\n**raw**', screen: true), seq: 2);
    expect(find.textContaining('## Screen\n**raw**'), findsOneWidget);
    expect(find.byKey(const ValueKey('reply-md')), findsOneWidget, reason: 'only the clean reply is formatted');
    await t.pumpWidget(const SizedBox());
  });

  testWidgets("an agent's MCP message (say) renders as Markdown; a screen fallback block stays plain", (t) async {
    phone(t);
    final h = TalkUi();
    h.connector.aiOrch = true;
    await h.online(t);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup), reduceMotion: true));
    await flush(t);
    await h.ev(t, 'message.agent', agentMessage(text: '## x\n**y** z'), seq: 1);
    expect(find.byKey(const ValueKey('reply-md')), findsOneWidget, reason: 'amsg-… is an MCP message');
    expect(find.textContaining('## x'), findsNothing);
    // 로그가 묶이지 않았을 때 화면 조립기의 블록(out-…-<n>)은 screen:false 여도 글자 그대로.
    await h.ev(t, 'message.output', laneOutput('out-a-3', '## Fallback\n**raw**'), seq: 2);
    expect(find.textContaining('## Fallback\n**raw**'), findsOneWidget);
    expect(find.byKey(const ValueKey('reply-md')), findsOneWidget);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('history replies render as Markdown too; history screen blocks stay plain text', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup), reduceMotion: true));
    await flush(t);
    final req = h.bridge.last('history.page');
    await h.ev(t, 'history.page.result', {
      'roomId': talkGroup,
      'events': [
        {
          'seq': 3,
          'type': 'message.output',
          'timestamp': '2026-12-07T00:00:00Z',
          'payload': laneOutput('o2', '## Screen\n**raw**', screen: true),
        },
        {
          'seq': 2,
          'type': 'message.output',
          'timestamp': '2026-12-07T00:00:00Z',
          'payload': laneOutput('out-a-r1', '## Plan\n**bold** step'),
        },
        {
          'seq': 1,
          'type': 'message.user',
          'timestamp': '2026-12-07T00:00:00Z',
          'payload': groupUser(deviceId: 'other-device', text: '@claude plan'),
        },
      ],
      'hasMore': false,
    }, crid: h.bridge.crid(req));
    expect(find.byKey(const ValueKey('reply-md')), findsOneWidget, reason: 'the clean history reply is formatted');
    expect(find.text('Plan'), findsOneWidget);
    expect(find.textContaining('## Plan'), findsNothing);
    expect(find.textContaining('## Screen\n**raw**'), findsOneWidget);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('typing dots animate when animations are allowed', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    await h.ev(t, 'message.delivery', groupDelivery(), seq: 1);
    expect(find.byKey(const ValueKey('talk-typing-animated')), findsOneWidget);
    await t.pumpWidget(const SizedBox());
  });

  group('reply dots', () {
    final dots = find.byKey(const ValueKey('talk-typing-$agentClaude'));
    final ended = find.byKey(const ValueKey('pending-reply-end'));

    Future<TalkUi> sent(WidgetTester t, {int times = 1}) async {
      phone(t);
      final h = TalkUi();
      await h.online(t);
      await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
      await flush(t);
      await h.ev(t, 'room.state', laneState(), seq: 1);
      expect(dots, findsNothing);
      for (var i = 0; i < times; i++) {
        await t.enterText(find.byKey(const ValueKey('talk-input')), '@claude hi $i');
        await t.pump();
        await t.tap(find.byKey(const ValueKey('talk-send')));
        await flush(t);
      }
      return h;
    }

    testWidgets('sending to an agent shows its dots at once; its reply replaces them', (t) async {
      final h = await sent(t);
      expect(dots, findsOneWidget);
      expect(find.descendant(of: dots, matching: find.byType(TalkTypingDots)), findsOneWidget);
      expect(find.byKey(const ValueKey('talk-typing-$agentCodex')), findsNothing, reason: 'not a target');
      final crid = h.bridge.crid(h.bridge.last('message.send'));
      await h.ev(t, 'message.user', groupUser(deviceId: fbDeviceId, clientRequestId: crid), seq: 5);
      await h.ev(t, 'message.delivery', groupDelivery(), seq: 6);
      expect(dots, findsOneWidget, reason: 'still waiting after delivery');
      await h.ev(t, 'message.output', laneOutput('o1', 'from claude'), seq: 7);
      expect(dots, findsNothing);
      expect(ended, findsNothing);
      expect(find.text('from claude'), findsOneWidget);
      await t.pumpWidget(const SizedBox());
    });

    // 2026-12-11 실기기 순서: lane 줄은 방 폴더를 project 로 가지고 메시지에는 `@` 가 없다. 보낸 순간부터
    // 로그 답까지 점이 보인다(빈 delta·내 글의 화면 되비침·빈 블록은 답이 아니다).
    testWidgets('device sequence: untagged send to a lane with the room folder, dots until the log reply', (t) async {
      phone(t);
      final h = TalkUi();
      await h.online(t);
      await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
      await flush(t);
      const folder = 'chat-uxle56az3k';
      // The bubble's key names the lane (agent#project).
      final dots = find.byKey(const ValueKey('talk-typing-$agentClaude#$folder'));
      await h.ev(t, 'participant.state', participant(state: 'idle', project: folder));
      await h.ev(t, 'room.state', laneState(project: folder), seq: 1);
      const text = '88년 8월 26일 3시 40분 목포태생이야 서머타임이랑 지역시간보정해서 봐줘';
      await t.enterText(find.byKey(const ValueKey('talk-input')), text);
      await t.pump();
      await t.tap(find.byKey(const ValueKey('talk-send')));
      await flush(t);
      expect(dots, findsOneWidget, reason: 'at once');
      final crid = h.bridge.crid(h.bridge.last('message.send'));
      await h.ev(
        t,
        'message.user',
        groupUser(deviceId: fbDeviceId, clientRequestId: crid, text: text, tokens: const []),
        seq: 5,
      );
      await h.ev(t, 'message.delivery', groupDelivery(state: 'queued'), seq: 6);
      await h.ev(t, 'message.delivery', groupDelivery(), seq: 7);
      expect(dots, findsOneWidget);
      await h.ev(t, 'message.delta', laneDelta('s1', '  ', 0, project: folder));
      expect(dots, findsOneWidget, reason: 'an open delta with nothing visible does not hide them');
      await h.ev(t, 'message.output', laneOutput('s1', '> $text', screen: true, project: folder), seq: 8);
      expect(dots, findsOneWidget, reason: 'the echo of my text is no reply');
      await h.ev(t, 'participant.state', participant(state: 'idle', project: folder));
      expect(dots, findsOneWidget);
      await h.ev(t, 'message.output', laneOutput('r1', '시간을 보정해서 봤어요', project: folder), seq: 9);
      expect(dots, findsNothing);
      expect(ended, findsNothing);
      expect(find.text('시간을 보정해서 봤어요'), findsOneWidget);
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('several sends show one bubble per agent', (t) async {
      final h = await sent(t, times: 3);
      expect(h.bridge.ofType('message.send').length, 3);
      expect(dots, findsOneWidget);
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('a pending card hides the dots and the dock shows it', (t) async {
      final h = await sent(t);
      await h.ev(t, 'interaction.detected', laneDetected(), seq: 3);
      expect(dots, findsNothing);
      expect(find.byKey(const ValueKey('ai-dock')), findsOneWidget);
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('link loss turns the bubble into "연결이 끊겼습니다"', (t) async {
      final h = await sent(t);
      h.bridge.drop();
      await flush(t);
      expect(find.byType(TalkTypingDots), findsNothing);
      expect(ended, findsOneWidget);
      expect(find.textContaining(pendingReplyLinkLost), findsOneWidget);
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('the lane stopping turns the bubble into "에이전트가 멈췄습니다"', (t) async {
      final h = await sent(t);
      await h.ev(t, 'session.ended', laneSessionEnded(), seq: 3);
      expect(find.byType(TalkTypingDots), findsNothing);
      expect(find.textContaining(pendingReplyStopped), findsOneWidget);
      await t.pumpWidget(const SizedBox());
    });
  });

  testWidgets('route_error card: choosing a name fixes the draft and sends nothing', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    await t.enterText(find.byKey(const ValueKey('talk-input')), '@claud hi');
    await t.pump();
    await t.tap(find.byKey(const ValueKey('talk-send')));
    await flush(t);
    final crid = h.bridge.crid(h.bridge.last('message.send'));
    await h.ev(t, 'message.route_error', routeError(clientRequestId: crid));
    expect(find.byKey(const ValueKey('talk-route-error')), findsOneWidget);
    final sends = h.bridge.ofType('message.send').length;
    await t.tap(find.byKey(const ValueKey('talk-route-choice-0')));
    await flush(t);
    final field = t.widget<TextField>(find.byKey(const ValueKey('talk-input')));
    expect(field.controller!.text, '@claude hi');
    expect(find.byKey(const ValueKey('talk-route-error')), findsNothing);
    expect(h.bridge.ofType('message.send').length, sends, reason: 'no automatic re-send');
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('@ autocomplete inserts the handle', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    await t.enterText(find.byKey(const ValueKey('talk-input')), '@cl');
    await t.pump();
    expect(find.byKey(const ValueKey('talk-suggestions')), findsOneWidget);
    await t.tap(find.text('@claude'));
    await t.pump();
    final field = t.widget<TextField>(find.byKey(const ValueKey('talk-input')));
    expect(field.controller!.text, '@claude ');
    await t.pumpWidget(const SizedBox());
  });

  // 2026-12-14: Bridge가 답을 정하지 못한 질문(선택지 없음)도 작업이 기다리는 동안 소유자가
  // 직접 입력으로 답한다. lane ID 로 `interaction.input{text}`, 비밀 입력은 없다(lane 으로 못 보냄).
  testWidgets('detected card header shows agent and "detected (unconfirmed)"; typed answer goes to the lane', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    await h.ev(t, 'room.state', laneState(), seq: 1);
    // 답할 카드가 없는 질문: 선택지도 서명 값도 없다(§11.5).
    final cardLess = {...laneDetected(), 'options': <Object?>[]}
      ..removeWhere((k, _) => k == 'actionDigest' || k == 'expiresAt' || k == 'signOptions');
    await h.ev(t, 'interaction.detected', cardLess, seq: 2);
    expect(find.text(talkDetectedUnconfirmed), findsOneWidget);
    expect(find.text('Claude'), findsWidgets);
    expect(find.textContaining('lane-'), findsNothing);
    await t.ensureVisible(find.byKey(const ValueKey('ai-text-open')));
    await t.pump();
    await t.tap(find.byKey(const ValueKey('ai-text-open')));
    await t.pump();
    expect(find.byKey(const ValueKey('ai-text-secret-toggle')), findsNothing);
    await t.enterText(find.byKey(const ValueKey('ai-text-field')), 'y');
    await t.tap(find.byKey(const ValueKey('ai-text-send')));
    await flush(t);
    final sent = h.bridge.payload(h.bridge.last('interaction.input'));
    expect(sent['roomId'], laneClaude);
    expect(sent['interactionId'], 'ir-1');
    expect(sent['text'], 'y');
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('a detected menu of a lane (folder trust) shows its choices', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    await h.ev(t, 'room.state', laneState(), seq: 1);
    await h.ev(t, 'interaction.detected', {
      ...laneDetected(),
      'kind': 'menu',
      'title': 'Security guide',
      'rawExcerpt': 'Security guide\n❯ No, exit\n  Yes, I trust this folder',
      'options': [
        {'id': '1', 'label': 'No, exit'},
        {'id': '2', 'label': 'Yes, I trust this folder'},
      ],
      'signOptions': ['1', '2'],
    }, seq: 2);
    expect(find.text(talkDetectedUnconfirmed), findsOneWidget);
    expect(find.textContaining('No, exit'), findsWidgets);
    expect(find.textContaining('Yes, I trust this folder'), findsWidgets);
    await t.pumpWidget(const SizedBox());
  });

  // 2026-12-11 소유자: 감지 카드는 타임라인에 넣지 않고 입력창 바로 위 고정 패널에 보인다.
  Map<String, Object?> resolved(String state, [Map<String, Object?> more = const {}, String requestId = 'ir-1']) => {
    'v': 1,
    'roomId': laneClaude,
    'requestId': requestId,
    'state': state,
    ...more,
    'groupId': talkGroup,
    'agentId': agentClaude,
  };
  final dock = find.byKey(const ValueKey('ai-dock'));
  final timeline = find.byKey(const ValueKey('talk-timeline'));

  testWidgets('a pending card shows in the panel above the composer, not in the timeline', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    await h.ev(t, 'room.state', laneState(), seq: 1);
    await h.ev(t, 'message.output', laneOutput('o1', 'before the card'), seq: 2);
    await h.ev(t, 'interaction.detected', laneDetected(), seq: 3);
    await h.ev(t, 'message.output', laneOutput('o2', 'after the card'), seq: 4);
    expect(dock, findsOneWidget);
    expect(find.descendant(of: dock, matching: find.byKey(const ValueKey('ai-option-0'))), findsOneWidget);
    expect(find.descendant(of: timeline, matching: find.byKey(const ValueKey('ai-interaction-card'))), findsNothing);
    expect(find.byKey(const ValueKey('ai-dock-count')), findsNothing, reason: 'one card: no 1/n');
    expect(find.byKey(const ValueKey('ai-card-dismiss')), findsNothing, reason: 'a pending card cannot be closed');
    // Above the composer, below the timeline.
    final dockTop = t.getTopLeft(dock).dy;
    expect(t.getTopLeft(find.text('after the card')).dy < dockTop, isTrue);
    expect(dockTop < t.getTopLeft(find.byKey(const ValueKey('talk-input'))).dy, isTrue);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('answering removes the card; a card answered elsewhere goes too', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    await h.ev(t, 'room.state', laneState(), seq: 1);
    await h.ev(t, 'interaction.detected', laneDetected(), seq: 2);
    // "no" needs no signature.
    await t.tap(find.byKey(const ValueKey('ai-option-1')));
    await flush(t);
    expect(h.bridge.payload(h.bridge.last('approval.response'))['selectedOptionId'], 'no');
    expect(dock, findsOneWidget, reason: 'stays while the answer is in progress');
    expect(find.byKey(const ValueKey('ai-flow-status')), findsOneWidget);
    await h.ev(t, 'interaction.resolved', resolved('consumed', {'deviceId': fbDeviceId, 'optionId': 'no'}), seq: 3);
    await h.ev(t, 'interaction.resolved', resolved('handled'), seq: 4);
    expect(dock, findsNothing);
    expect(find.byKey(const ValueKey('ai-interaction-card')), findsNothing);

    await h.ev(t, 'interaction.detected', laneDetected(requestId: 'ir-2'), seq: 5);
    expect(dock, findsOneWidget);
    await h.ev(t, 'interaction.resolved', resolved('consumed', {'deviceId': 'dev-2', 'optionId': 'yes'}, 'ir-2'), seq: 6);
    expect(dock, findsNothing);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('a failed answer keeps the card with its error until closed', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    await h.ev(t, 'room.state', laneState(), seq: 1);
    await h.ev(t, 'interaction.detected', laneDetected(), seq: 2);
    await t.tap(find.byKey(const ValueKey('ai-option-1')));
    await flush(t);
    // The question went stale before the answer landed: this device's answer failed.
    await h.ev(t, 'interaction.resolved', resolved('stale', {'reason': 'stale'}), seq: 3);
    expect(dock, findsOneWidget);
    final status = find.byKey(const ValueKey('ai-flow-status'));
    expect(status, findsOneWidget);
    expect(t.widget<Text>(status).data, startsWith('중단됨'));
    expect(find.byKey(const ValueKey('ai-option-0')), findsNothing, reason: 'no longer answerable');
    await t.tap(find.byKey(const ValueKey('ai-card-dismiss')));
    await flush(t);
    expect(dock, findsNothing);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('two pending cards: one at a time, oldest first, "1/2" and switchable', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    await h.ev(t, 'room.state', laneState(), seq: 1);
    await h.ev(t, 'interaction.detected', {...laneDetected(), 'rawExcerpt': 'first question'}, seq: 2);
    await h.ev(t, 'interaction.detected', {...laneDetected(requestId: 'ir-2'), 'rawExcerpt': 'second question'}, seq: 3);
    expect(find.byKey(const ValueKey('ai-interaction-card')), findsOneWidget);
    expect(t.widget<Text>(find.byKey(const ValueKey('ai-dock-count'))).data, '1/2');
    expect(find.text('first question'), findsOneWidget);
    expect(find.text('second question'), findsNothing);
    await t.tap(find.byKey(const ValueKey('ai-dock-next')));
    await flush(t);
    expect(t.widget<Text>(find.byKey(const ValueKey('ai-dock-count'))).data, '2/2');
    expect(find.text('second question'), findsOneWidget);
    expect(find.text('first question'), findsNothing);
    await t.tap(find.byKey(const ValueKey('ai-dock-prev')));
    await flush(t);
    expect(find.text('first question'), findsOneWidget);
    // The first one is answered elsewhere: the second is shown, no counter.
    await h.ev(t, 'interaction.resolved', resolved('consumed', {'deviceId': 'dev-2', 'optionId': 'yes'}), seq: 4);
    expect(find.text('second question'), findsOneWidget);
    expect(find.byKey(const ValueKey('ai-dock-count')), findsNothing);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('the panel collapses to one line and opens again; it cannot be closed while pending', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    await h.ev(t, 'room.state', laneState(), seq: 1);
    await h.ev(t, 'interaction.detected', laneDetected(), seq: 2);
    await t.tap(find.byKey(const ValueKey('ai-dock-collapse')));
    await flush(t);
    final line = find.byKey(const ValueKey('ai-dock-collapsed'));
    expect(line, findsOneWidget);
    expect(find.descendant(of: line, matching: find.textContaining('응답을 기다립니다')), findsOneWidget);
    expect(find.byKey(const ValueKey('ai-interaction-card')), findsNothing);
    expect(find.byKey(const ValueKey('ai-card-dismiss')), findsNothing);
    await t.tap(line);
    await flush(t);
    expect(find.byKey(const ValueKey('ai-interaction-card')), findsOneWidget);
    expect(find.byKey(const ValueKey('ai-option-0')), findsOneWidget);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('opening with no local chat loads the latest history page; button hides at the start', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    final req = h.bridge.last('history.page');
    expect(h.bridge.payload(req), {'roomId': talkGroup, 'limit': 50});
    await h.ev(t, 'history.page.result', {
      'roomId': talkGroup,
      'events': [
        {
          'seq': 2,
          'type': 'message.output',
          'timestamp': '2026-12-07T00:00:00Z',
          'payload': laneOutput('o1', 'scheduled result'),
        },
        {
          'seq': 1,
          'type': 'message.user',
          'timestamp': '2026-12-07T00:00:00Z',
          'payload': groupUser(deviceId: 'other-device', text: '@claude run nightly'),
        },
      ],
      'hasMore': false,
    }, crid: h.bridge.crid(req));
    expect(find.text('scheduled result'), findsOneWidget);
    expect(find.text('@claude run nightly'), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-load-older')), findsNothing);
    expect(find.byKey(const ValueKey('talk-older')), findsNothing);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('a server icon preset is drawn instead of the adapterKind default', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    await h.ev(t, 'participant.state', {...participant(), 'iconPreset': 'preset:7'});
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    expect(find.byKey(const ValueKey('talk-avatar-preset-preset:7')), findsWidgets);
    expect(find.byKey(const ValueKey('talk-avatar-preset-preset:claude')), findsNothing);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('same-folder wait: "waiting for @claude" line with a "send now" button (participant.next)', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    await h.ev(
      t,
      'participant.state',
      participant(
        agentId: agentCodex,
        handle: 'codex',
        name: 'Codex',
        adapterKind: 'codex',
        laneId: laneCodex,
        reason: 'waiting_for',
        waitingFor: agentClaude,
      ),
    );
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    expect(find.text('Claude 작업이 끝나면 Codex에게 전달해요'), findsOneWidget);
    expect(find.text(talkSendNow), findsOneWidget);
    await t.tap(find.byKey(const ValueKey('talk-next-$agentCodex')));
    await flush(t);
    expect(h.bridge.payload(h.bridge.last('participant.next')), {
      'roomId': talkGroup,
      'agentId': agentCodex,
    });
    expect(find.textContaining('lane-'), findsNothing);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('deliver now: a bolt button under my waiting message sends participant.next{groupMessageId}', (t) async {
    phone(t);
    final h = TalkUi()..connector.extraCaps = const ['ai.sendnow.v1'];
    await h.online(t);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    await h.ev(t, 'message.user', groupUser(deviceId: fbDeviceId), seq: 1);
    await h.ev(t, 'message.delivery', groupDelivery(), seq: 2);
    await h.ev(
      t,
      'message.user',
      groupUser(deviceId: fbDeviceId, messageId: 'gm-2', clientRequestId: 'crid-2', text: '@claude more'),
      seq: 3,
    );
    await h.ev(t, 'participant.state', participant(state: 'running'));
    final button = find.byKey(const ValueKey('talk-deliver-now-crid-2-$agentClaude'));
    expect(button, findsOneWidget);
    expect(find.byKey(const ValueKey('talk-deliver-now-crid-1-$agentClaude')), findsNothing);
    expect(find.text(talkDeliverNow()), findsOneWidget);
    await t.tap(button);
    await flush(t);
    expect(h.bridge.payload(h.bridge.last('participant.next')), {
      'roomId': talkGroup,
      'agentId': agentClaude,
      'groupMessageId': 'gm-2',
    });
    await h.ev(t, 'message.delivery', groupDelivery(groupMessageId: 'gm-2'), seq: 4);
    expect(button, findsNothing);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('deliver now: no button when the Bridge does not announce ai.sendnow.v1', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    await h.ev(t, 'message.user', groupUser(deviceId: fbDeviceId), seq: 1);
    await h.ev(t, 'participant.state', participant(state: 'running'));
    expect(find.text(talkDeliverNow()), findsNothing);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('relay: order line under the message, n-th wait, skip note, relay chip on the turn', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    await h.ev(
      t,
      'message.user',
      groupUser(text: 'hello both', targets: const [agentCodex, agentClaude], tokens: const [], relay: true),
      seq: 1,
    );
    await h.ev(t, 'message.delivery', groupDelivery(agentId: agentCodex), seq: 2);
    await h.ev(t, 'relay.step', relayStep(agentId: agentCodex), seq: 3);
    await h.ev(t, 'message.delivery', groupDelivery(state: 'queued'), seq: 4);
    final order = find.byKey(const ValueKey('talk-relay-order-crid-1'));
    expect(order, findsOneWidget);
    String plain() => t.widget<Text>(order).textSpan!.toPlainText();
    expect(plain(), '순서: Codex → Claude');
    expect(find.text('Claude · ${talkRelayWaitLabel(2)}'), findsOneWidget);
    expect(find.text('→ Codex, Claude'), findsNothing, reason: 'the order line replaces the targets');

    await h.ev(t, 'relay.step', relayStep(agentId: agentCodex, state: 'skipped', reason: 'no_reply'), seq: 5);
    await h.ev(
      t,
      'relay.step',
      relayStep(step: 2, relayed: {
        'replies': [agentCodex],
        'earlier': 1,
        'cut': false,
      }),
      seq: 6,
    );
    expect(plain(), '순서: Codex 응답 없음 → Claude');
    final spans = <TextSpan>[];
    t.widget<Text>(order).textSpan!.visitChildren((s) {
      if (s is TextSpan && s.text != null) spans.add(s);
      return true;
    });
    final codex = spans.firstWhere((s) => s.text == 'Codex');
    final claude = spans.firstWhere((s) => s.text == 'Claude');
    expect(codex.style?.decoration, TextDecoration.lineThrough);
    expect(claude.style?.fontWeight, FontWeight.w700, reason: 'the agent on turn is highlighted');
    expect(find.text('Codex 응답 없음 · Claude로 넘어감'), findsOneWidget);
    expect(find.text('Codex 답 포함해 전달 · 지난 대화 1개 포함'), findsOneWidget);
    expect(find.text('Claude · ${talkRelayWaitLabel(2)}'), findsNothing);
    expect(find.byType(TalkTypingDots), findsOneWidget, reason: 'dots only on the turn');
    expect(find.text(talkDeliveryReasonLabel('superseded')), findsNothing);
    expect(talkDeliveryReasonLabel('superseded'), '새 메시지로 취소됨');
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('agent talk: "Codex → Claude" ask bubble, step note, stop button, cap notice', (t) async {
    phone(t);
    final h = TalkUi();
    h.connector.aiOrch = true;
    await h.online(t);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    await h.ev(
      t,
      'message.user',
      groupUser(text: 'hello both', targets: const [agentCodex, agentClaude], tokens: const [], relay: true),
      seq: 1,
    );
    await h.ev(t, 'relay.step', relayStep(agentId: agentCodex), seq: 2);
    await h.ev(
      t,
      'message.agent',
      agentMessage(to: agentClaude, groupMessageId: 'gm-1', text: 'what do you think? @claude'),
      seq: 3,
    );
    await h.ev(t, 'talk.exchange', talkExchange(), seq: 4);
    expect(find.byKey(const ValueKey('talk-ask-amsg-1')), findsOneWidget);
    expect(find.text('Codex → Claude'), findsOneWidget);
    expect(find.text('what do you think? @claude'), findsOneWidget);

    await h.ev(t, 'relay.step', relayStep(step: 3, of: 3, by: agentCodex, depth: 1), seq: 5);
    expect(find.text('Codex가 Claude에게 물음'), findsOneWidget);
    final order = find.byKey(const ValueKey('talk-relay-order-crid-1'));
    expect(t.widget<Text>(order).textSpan!.toPlainText(), '순서: Codex → Claude');

    final stop = find.byKey(const ValueKey('talk-exchange-stop'));
    expect(stop, findsOneWidget);
    expect(find.text('AI 대화 멈춤'), findsOneWidget);
    await t.tap(stop);
    await flush(t);
    expect(h.bridge.payload(h.bridge.last('talk.stop_exchange')), {'roomId': talkGroup});
    expect(stop, findsNothing);

    await h.ev(t, 'talk.exchange', talkExchange(state: 'capped', used: 10), seq: 6);
    expect(find.text('AI끼리 대화가 100번에 도달해 멈췄습니다'), findsOneWidget);
    expect(find.text('Codex가 Claude에게 물음'), findsNothing);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('a lane awaiting ready shows a confirm button that sends room.ready to the lane', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    await h.ev(t, 'room.state', laneState(phase: 'awaiting_ready'));
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    expect(find.text('Claude: $talkAwaitingReady'), findsOneWidget);
    await t.tap(find.byKey(const ValueKey('talk-ready-confirm-$agentClaude')));
    await flush(t);
    final ready = h.bridge.last('room.ready');
    expect(h.bridge.payload(ready)['roomId'], laneClaude);
    await h.ev(t, 'room.state', laneState(), crid: h.bridge.crid(ready));
    expect(find.byKey(const ValueKey('talk-ready-$agentClaude')), findsNothing);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('one chip per agent with a lane label; the sheet expands lanes with per-lane buttons', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    await h.ev(
      t,
      'participant.state',
      participant(state: 'idle', laneId: laneClaudeApp, project: 'app'),
    );
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    expect(find.byKey(const ValueKey('talk-chip-$agentClaude')), findsOneWidget);
    // 대표는 running 인 root lane: "root +1".
    expect(find.byKey(const ValueKey('talk-chip-lanes-$agentClaude')), findsOneWidget);
    expect(find.text('root +1'), findsOneWidget);
    await t.tap(find.byKey(const ValueKey('talk-chip-$agentClaude')));
    // 첫 pump 는 시트 애니메이션을 시작만 한다: 한 번 더 넘겨 시트가 다 올라오게 한다.
    await t.pump();
    await t.pump(const Duration(milliseconds: 300));
    // 칩에서 연 에이전트는 펼쳐져 있다.
    expect(find.byKey(const ValueKey('talk-lane-$agentClaude')), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-lane-$agentClaude#app')), findsOneWidget);
    // 시트는 스크롤된다: 버튼을 화면에 들인 뒤 누른다.
    await t.ensureVisible(find.byKey(const ValueKey('talk-stop-$agentClaude#app')));
    await t.pump();
    await t.tap(find.byKey(const ValueKey('talk-stop-$agentClaude#app')));
    await flush(t);
    expect(h.bridge.payload(h.bridge.last('participant.stop')), {
      'roomId': talkGroup,
      'agentId': agentClaude,
      // 채팅방마다 폴더 하나: project 를 보내지 않는다.
    });
    await t.tap(find.byKey(const ValueKey('talk-lanes-toggle-$agentClaude')));
    await t.pump(const Duration(milliseconds: 50));
    expect(find.byKey(const ValueKey('talk-lane-$agentClaude#app')), findsNothing);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('composer preview names the receiving agents; no # project suggestions', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    await h.ev(
      t,
      'participant.state',
      participant(state: 'idle', laneId: laneClaudeApp, project: 'app'),
    );
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    await t.enterText(find.byKey(const ValueKey('talk-input')), '@claude hi');
    await flush(t);
    expect(find.text('→ Claude'), findsOneWidget);
    await t.enterText(find.byKey(const ValueKey('talk-input')), '#');
    await flush(t);
    expect(find.byKey(const ValueKey('talk-suggestions')), findsNothing);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('without chat rooms: the list offers 새 채팅; an unknown room id shows "no room"', (t) async {
    phone(t);
    final h = TalkUi();
    await h.repo.connect();
    await flush(t);
    h.bridge.event('room.list.result', {'rooms': <Object?>[]}, crid: h.bridge.crid(h.bridge.last('room.list')));
    await flush(t);
    // sync 를 끝낸다(안 끝내면 sync 시간 제한 타이머가 시험 끝까지 남는다).
    h.bridge.event('sync.complete', {
      'sequence': 0,
      'historyEpoch': epochA,
      'historyUnavailable': <String>[],
    }, crid: h.bridge.crid(h.bridge.last('sync.request')));
    await flush(t);
    await t.pumpWidget(h.app(RoomListScreen(repo: h.repo)));
    await t.pump(const Duration(milliseconds: 300));
    expect(find.byKey(const ValueKey('talk-no-chats')), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-new-chat')), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-create')), findsNothing);

    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    expect(find.byKey(const ValueKey('talk-room-gone')), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-input')), findsNothing);
    expect(h.bridge.ofType('group.create'), isEmpty);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('two chat rooms: one row each with name and last message preview; delete sends room.delete', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    const other = 'room-talk-2';
    await h.ev(t, 'room.state', {...groupState(name: 'Second'), 'roomId': other, 'folder': 'chat-abcdefghij'});
    await h.ev(t, 'message.user', groupUser(text: '@claude 안녕'), seq: 1);
    await t.pumpWidget(h.app(RoomListScreen(repo: h.repo)));
    await t.pump(const Duration(milliseconds: 300));
    expect(find.byKey(const ValueKey('ai-talk-tile-$talkGroup')), findsOneWidget);
    expect(find.byKey(const ValueKey('ai-talk-tile-$other')), findsOneWidget);
    expect(
      find.descendant(
        of: find.byKey(const ValueKey('ai-talk-tile-$talkGroup')),
        matching: find.text('나: @claude 안녕'),
      ),
      findsOneWidget,
    );
    expect(
      find.descendant(of: find.byKey(const ValueKey('ai-talk-tile-$other')), matching: find.text('Second')),
      findsOneWidget,
    );
    await t.tap(find.byKey(const ValueKey('ai-talk-menu-$other')));
    await t.pump();
    await t.pump(const Duration(milliseconds: 500));
    await t.tap(find.text('방 삭제').last);
    await t.pump();
    await t.pump(const Duration(milliseconds: 500));
    await t.tap(find.byKey(const ValueKey('room-delete-confirm')));
    await t.pump(const Duration(milliseconds: 300));
    final del = h.bridge.last('room.delete');
    expect(h.bridge.payload(del)['roomId'], other);
    h.bridge.event('room.deleted', {'v': 1, 'roomId': other}, roomId: other, crid: h.bridge.crid(del));
    await t.pump(const Duration(milliseconds: 300));
    expect(find.byKey(const ValueKey('ai-talk-tile-$other')), findsNothing);
    expect(find.byKey(const ValueKey('ai-talk-tile-$talkGroup')), findsOneWidget);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('an agent image: thumbnail after image.get, caption, tap opens the zoom viewer', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup), reduceMotion: true));
    await flush(t);
    await h.ev(
      t,
      'message.image',
      agentImage(width: 1, height: 1, bytes: devSamplePng.length, caption: '매출 추이'),
      seq: 1,
    );
    // Before its bytes: a placeholder of its size, and one request.
    expect(find.byKey(const ValueKey('talk-image-loading-img-1')), findsOneWidget);
    expect(find.text('매출 추이'), findsOneWidget);
    final req = h.bridge.last('image.get');
    expect(h.bridge.payload(req), {'roomId': talkGroup, 'imageId': 'img-1'});
    await h.ev(
      t,
      'image.get.result',
      imagePart(devSamplePng, bytes: devSamplePng.length, parts: 1),
      crid: h.bridge.crid(req),
    );
    final thumb = find.byKey(const ValueKey('talk-image-img-1'));
    expect(thumb, findsOneWidget);
    expect(find.byKey(const ValueKey('talk-image-loading-img-1')), findsNothing);
    await t.tap(thumb);
    await t.pump(const Duration(milliseconds: 50));
    await t.pump(const Duration(milliseconds: 400));
    expect(find.byKey(const ValueKey('talk-image-viewer')), findsOneWidget);
    expect(find.byType(InteractiveViewer), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-image-copy-caption')), findsOneWidget);
    expect(find.text('매출 추이'), findsWidgets);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('an image that cannot be fetched shows the error and a retry', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup), reduceMotion: true));
    await flush(t);
    await h.ev(t, 'message.image', agentImage(caption: null), seq: 1);
    final req = h.bridge.last('image.get');
    await h.ev(t, 'error', {'code': 'image.unknown', 'message': 'x'}, crid: h.bridge.crid(req));
    expect(find.byKey(const ValueKey('talk-image-failed-img-1')), findsOneWidget);
    await t.tap(find.byKey(const ValueKey('talk-image-retry-img-1')));
    await flush(t);
    expect(h.bridge.ofType('image.get').length, 2);
    expect(find.byKey(const ValueKey('talk-image-loading-img-1')), findsOneWidget);
    await t.pumpWidget(const SizedBox());
  });
}

// 입력창 위의 작업 상태 줄.
void statusStripTests() {
  Map<String, Object?> running(Duration ago) => {
    ...participant(state: 'running'),
    'since': DateTime.now().toUtc().subtract(ago).toIso8601String(),
  };
  final row = find.byKey(const ValueKey('talk-status-$agentClaude'));
  Finder says(String text) => find.descendant(of: row, matching: find.text(text));

  testWidgets('the status line ticks while working and says it stopped after', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    await h.ev(t, 'participant.state', running(const Duration(milliseconds: 192500)));
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    expect(says('Claude 작업 중 · 3분 12초'), findsOneWidget);
    // 첫 출력 뒤에도 남는다.
    await h.ev(t, 'room.state', laneState(), seq: 1);
    await h.ev(t, 'message.output', laneOutput('o1', 'not finished yet'), seq: 2);
    h.now += const Duration(seconds: 5);
    await t.pump(const Duration(seconds: 1));
    expect(says('Claude 작업 중 · 3분 17초'), findsOneWidget);

    await h.ev(t, 'interaction.detected', laneDetected(), seq: 3);
    expect(says('Claude $talkAwaitingApproval'), findsOneWidget);

    await h.ev(t, 'participant.state', participant(state: 'idle'));
    h.bridge.drop();
    await flush(t);
    expect(row, findsNothing, reason: 'a state of a lost link is not shown as current');
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('an idle lane reads as stopped; a start time in the future shows no number', (t) async {
    phone(t);
    final h = TalkUi();
    await h.online(t);
    await h.ev(t, 'participant.state', running(const Duration(hours: -1)));
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    expect(says('Claude $talkWorking'), findsOneWidget);
    await h.ev(t, 'participant.state', participant(state: 'idle'));
    final end = chatClock(DateTime.utc(2026, 12, 7));
    expect(says('Claude $talkTurnEnded · $end'), findsOneWidget);
    // 실행을 본 적 없는 idle 에는 끝 시각이 없다.
    await h.ev(t, 'participant.state', participant(state: 'starting'));
    await h.ev(t, 'participant.state', participant(state: 'idle'));
    expect(says('Claude $talkStoppedIdle'), findsOneWidget);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('the tool list: the current item under the row, tap opens the list and closes it', (t) async {
    phone(t);
    final h = TalkUi()..connector.aiActivity = true;
    await h.online(t);
    await h.ev(t, 'participant.state', running(const Duration(minutes: 3)));
    String ago(int s) => DateTime.now().toUtc().subtract(Duration(seconds: s)).toIso8601String();
    await h.ev(t, 'participant.activity', {
      'v': 1,
      'roomId': talkGroup,
      'agentId': agentClaude,
      'laneId': laneClaude,
      'earlier': 2,
      'items': [
        {'id': 't1', 'tool': 'Bash', 'summary': 'cargo test', 'state': 'done', 'startedAt': ago(60), 'ms': 1200},
        {'id': 't2', 'tool': 'Read', 'summary': 'main\u202E.rs', 'state': 'failed', 'startedAt': ago(30), 'ms': 400},
        {'id': 't3', 'tool': 'aseprite.draw', 'summary': '다리 레이어', 'state': 'running', 'startedAt': ago(12)},
      ],
    });
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    final tag = agentClaude;
    final current = find.byKey(ValueKey('talk-tool-current-$tag'));
    expect(current, findsOneWidget);
    expect(find.descendant(of: current, matching: find.text('aseprite.draw · 다리 레이어')), findsOneWidget);
    expect(find.byKey(ValueKey('talk-tool-list-$tag')), findsNothing);

    await t.tap(find.byKey(ValueKey('talk-tools-toggle-$tag')));
    await flush(t);
    final list = find.byKey(ValueKey('talk-tool-list-$tag'));
    expect(list, findsOneWidget);
    expect(current, findsNothing);
    Finder inList(String s) => find.descendant(of: list, matching: find.text(s));
    expect(inList(talkToolsEarlier(2)), findsOneWidget);
    expect(inList('Bash · cargo test'), findsOneWidget);
    expect(inList('Read · main.rs'), findsOneWidget, reason: 'hidden characters are dropped');
    expect(inList(talkToolDone), findsOneWidget);
    expect(inList(talkToolFailed), findsOneWidget);
    expect(inList(talkToolRunning), findsOneWidget);
    expect(inList('1.2초'), findsNothing);
    expect(inList('1초'), findsOneWidget);
    expect(inList('0.4초'), findsOneWidget);
    expect(find.textContaining(laneClaude), findsNothing, reason: 'no lane id on screen');

    await t.tap(find.byKey(ValueKey('talk-tools-toggle-$tag')));
    await flush(t);
    expect(list, findsNothing);
    expect(current, findsOneWidget);

    // The lane stopped: the list is gone, the row is the plain one.
    await h.ev(t, 'participant.state', participant(state: 'offline'));
    expect(find.byKey(ValueKey('talk-tools-$tag')), findsNothing);
    expect(says('Claude $talkStoppedOff'), findsOneWidget);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('several open tool lists with the keyboard up scroll inside a capped strip', (t) async {
    phone(t);
    final h = TalkUi()..connector.aiActivity = true;
    await h.online(t);
    final lanes = {agentClaude: laneClaude, agentCodex: laneCodex};
    await h.ev(t, 'participant.state', running(const Duration(minutes: 3)));
    await h.ev(
      t,
      'participant.state',
      participant(agentId: agentCodex, handle: 'codex', name: 'Codex', adapterKind: 'codex', laneId: laneCodex),
    );
    final at = DateTime.now().toUtc().toIso8601String();
    for (final e in lanes.entries) {
      await h.ev(t, 'participant.activity', {
        'v': 1,
        'roomId': talkGroup,
        'agentId': e.key,
        'laneId': e.value,
        'items': [
          for (var i = 0; i < 20; i++) {'id': 't$i', 'tool': 'Bash', 'summary': 'step $i', 'state': 'running', 'startedAt': at},
        ],
      });
    }
    await t.pumpWidget(h.app(AiTalkScreen(repo: h.repo, roomId: talkGroup)));
    await flush(t);
    for (final tag in lanes.keys) {
      final toggle = find.byKey(ValueKey('talk-tools-toggle-$tag'));
      await t.ensureVisible(toggle);
      await t.tap(toggle);
      await flush(t);
    }
    t.view.viewInsets = const FakeViewPadding(bottom: 900);
    await flush(t);
    final strip = t.getSize(find.byKey(const ValueKey('talk-status')));
    expect(strip.height, lessThanOrEqualTo((2340 - 900) / 2.75 * 0.3 + 0.5));
    expect(t.takeException(), isNull);
    await t.pumpWidget(const SizedBox());
  });
}
