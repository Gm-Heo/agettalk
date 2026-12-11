// AI CLI 방 화면 (S11): 말풍선·delta 커서·최종본 교체, 전달 칩, 초안 보관, 키 막대, 감지 카드와 서명
// 시트, 격리 표시 배지와 금지어, 비밀 입력, 목록·생성 흐름, Duo 둘째 영역, 터미널 보기.
import 'dart:io';

import 'package:agettalk/dev/dev_fake_ai.dart';
import 'package:agettalk/dev/fake_approval_key_store.dart';
import 'package:agettalk/dev/server_frames.dart';
import 'package:agettalk/protocol/protocol.dart';
import 'package:agettalk/session/ai_room_model.dart';
import 'package:agettalk/session/pending_reply.dart';
import 'package:agettalk/session/room_repository.dart';
import 'package:agettalk/ui/ai_text.dart';
import 'package:agettalk/ui/layout/duo_layout.dart';
import 'package:agettalk/ui/privacy.dart';
import 'package:agettalk/ui/room_text.dart' show errorLabel;
import 'package:agettalk/ui/screens/ai_exec_profile_loader.dart';
import 'package:agettalk/ui/screens/ai_room_create_screen.dart';
import 'package:agettalk/ui/screens/ai_room_screen.dart';
import 'package:agettalk/ui/screens/room_list_screen.dart';
import 'package:agettalk/ui/talk_text.dart';
import 'package:agettalk/ui/theme.dart';
import 'package:agettalk/ui/widgets/delivery_chip.dart';
import 'package:agettalk/ui/widgets/interaction_card.dart';
import 'package:agettalk/ui/widgets/safe_cli_text.dart';
import 'package:agettalk/ui/widgets/talk_widgets.dart' show TalkTypingDots;
import 'package:agettalk/ui/widgets/terminal_screen_view.dart';
import 'package:agettalk/ui/widgets/ui_kit.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/fake_bridge.dart';

const room = 'room-ai-1';
const epochA = '0123456789abcdef0123456789abcdef';
const digest = 'sha256:576dd8416de5619ea001d9662291d62444d1292a38e96956bc4651c01f14bca1';
const excerpt = 'Working...\nOverwrite 한글.txt? [y/N]';
const cwd = r'D:\work\프로젝트';

/// 격리 표시 원칙(§8)의 금지어.
const forbidden = ['Restricted', 'Workspace', '제한 모드', '격리됨', '샌드박스'];

Map<String, Object?> aiState({
  String phase = 'active',
  String? sessionId = 'sess-2',
  int generation = 2,
  bool mine = true,
  String? holder,
  bool inputLocked = false,
  bool shell = false,
  String roomId = room,
}) => {
  ...aiStatePayload(
    roomId: roomId,
    name: 'AI 작업',
    phase: phase,
    generation: generation,
    sessionId: sessionId,
    leaseMine: mine,
  ),
  'lease': {'mine': mine, 'holderName': ?holder},
  'inputLocked': inputLocked,
  'shell': shell,
};

Map<String, Object?> out(String id, String text) => {
  'v': 1,
  'roomId': room,
  'generation': 2,
  'messageId': id,
  'origin': 'cli',
  'format': 'plain',
  'text': text,
  'confidence': 'normal',
  'truncated': false,
  'masked': false,
  'screen': false,
};

Map<String, Object?> delta(String id, String text, int from) => {
  'v': 1,
  'roomId': room,
  'generation': 2,
  'messageId': id,
  'text': text,
  'replaceFrom': from,
};

Map<String, Object?> detected({String raw = excerpt}) => {
  'v': 1,
  'roomId': room,
  'requestId': 'ir-1',
  'sessionId': 'sess-2',
  'generation': 2,
  'source': 'pty_detected',
  'verificationLevel': 'detected',
  'kind': 'yes_no',
  'title': 'Overwrite?',
  'rawExcerpt': raw,
  'options': [
    {'id': 'yes', 'label': 'y'},
    {'id': 'no', 'label': 'N'},
  ],
  'screenDigest': digest,
  'actionDigest': digest,
  'expiresAt': '2026-12-07T00:05:00Z',
  'signOptions': ['yes'],
};

Future<void> flush(WidgetTester t, [int n = 4]) async {
  for (var i = 0; i < n; i++) {
    await t.pump(const Duration(milliseconds: 10));
  }
}

void phone(WidgetTester t) {
  t.view.physicalSize = const Size(1080, 2340);
  t.view.devicePixelRatio = 2.75;
  addTearDown(t.view.reset);
}

class AiUi {
  AiUi() {
    repo = RoomRepository(
      bridgeId: fbBridgeId,
      deviceId: fbDeviceId,
      displayName: 'PC',
      connector: connector,
      approvalKeys: keys,
      monotonic: () => clock,
      wallClock: () => now,
    );
  }

  final connector = FakeConnector(historyEpoch: epochA);
  final keys = FakeApprovalKeyStore();
  Duration clock = Duration.zero;
  DateTime now = DateTime.utc(2026, 12, 7);
  late final RoomRepository repo;

  FakeConnection get bridge => connector.current;

  Future<void> online(WidgetTester t, [Map<String, Object?>? state]) async {
    await repo.connect();
    await flush(t);
    bridge.event('room.list.result', {
      'rooms': [state ?? aiState()],
    }, crid: bridge.crid(bridge.last('room.list')));
    await flush(t);
    bridge.event('sync.complete', {
      'sequence': 0,
      'historyEpoch': epochA,
      'historyUnavailable': <String>[],
    }, crid: bridge.crid(bridge.last('sync.request')));
    await flush(t);
  }

  Future<void> live(WidgetTester t, String type, Map<String, Object?> p, {int? seq, String? crid}) async {
    bridge.event(type, p, roomId: p['roomId'] as String? ?? room, crid: crid, sequence: seq);
    await flush(t);
  }

  Widget app(Widget home, {AppLock? lock, NavigatorObserver? observer}) => MaterialApp(
    theme: buildTheme(Brightness.dark),
    navigatorObservers: [?observer],
    builder: lock == null ? null : (context, child) => AppLockScope(lock: lock, child: child!),
    home: home,
  );
}

Map<String, Object?> aiChallenge({String text = excerpt, String cwdText = cwd}) => challengePayload(
  challengeId: 'ch-1',
  kind: ChallengeKind.aiApprove,
  bridgeId: fbBridgeId,
  deviceId: fbDeviceId,
  requestId: 'ir-1',
  roomId: room,
  sessionId: 'sess-2',
  generation: 2,
  target: devAiProfileName,
  profileId: devAiProfileId,
  profileDigest: digest,
  cwd: cwdText,
  text: text,
  expiresAt: '2026-12-07T00:00:30.000Z',
);

/// 사라진(닫힌) 경로를 적는다.
class GoneRoutes extends NavigatorObserver {
  final List<Route<dynamic>> gone = [];

  @override
  void didPop(Route<dynamic> route, Route<dynamic>? previousRoute) => gone.add(route);

  @override
  void didRemove(Route<dynamic> route, Route<dynamic>? previousRoute) => gone.add(route);

  bool get sheetGone => gone.any((r) => r is ModalBottomSheetRoute);
}

/// 방 화면을 열고 카드에서 서명이 필요한 답을 골라 challenge 까지 받는다(시트는 아직 닫힘).
Future<AiUi> challenged(
  WidgetTester t, {
  String raw = excerpt,
  String cwdText = cwd,
  AppLock? lock,
  NavigatorObserver? observer,
}) async {
  phone(t);
  final h = AiUi();
  await h.online(t);
  await t.pumpWidget(h.app(AiRoomScreen(repo: h.repo, roomId: room), lock: lock, observer: observer));
  await flush(t);
  await h.live(t, 'interaction.detected', detected(raw: raw), seq: 6);
  await t.ensureVisible(find.byKey(const ValueKey('ai-option-0')));
  await t.pump();
  await t.tap(find.byKey(const ValueKey('ai-option-0')));
  await flush(t);
  await h.live(
    t,
    'approval.challenge',
    aiChallenge(text: raw, cwdText: cwdText),
    crid: h.bridge.crid(h.bridge.last('approval.response')),
  );
  return h;
}

Future<void> openSheet(WidgetTester t) async {
  await t.ensureVisible(find.byKey(const ValueKey('ai-sign-open')));
  await t.pump();
  await t.tap(find.byKey(const ValueKey('ai-sign-open')));
  await flush(t, 10);
}

AiApprovalCard cardOf(AiUi h) => h.repo.ai.room(room)!.items.whereType<AiApprovalCard>().single;

final signSheet = find.byKey(const ValueKey('ai-sign-sheet'));
FilledButton approveButton(WidgetTester t) => t.widget<FilledButton>(find.byKey(const ValueKey('ai-sign-approve')));

/// 서명 시트를 내용 끝까지 끌어 올린다(끝까지 본 뒤에만 승인할 수 있다).
Future<void> scrollSheetToEnd(WidgetTester t) async {
  final more = find.byKey(const ValueKey('ai-sign-more'));
  final scrollable = find.descendant(of: signSheet, matching: find.byType(Scrollable)).first;
  for (var i = 0; i < 20 && more.evaluate().isNotEmpty; i++) {
    await t.drag(scrollable, const Offset(0, -400));
    await t.pump(const Duration(milliseconds: 300));
  }
}

/// 화면의 모든 글자(Text·RichText·Tooltip·Semantics 라벨).
List<String> allText(WidgetTester t) => [
  for (final w in t.allWidgets)
    if (w is Text)
      w.data ?? w.textSpan?.toPlainText() ?? ''
    else if (w is RichText)
      w.text.toPlainText()
    else if (w is Tooltip)
      w.message ?? ''
    else if (w is Semantics)
      w.properties.label ?? '',
];

void expectNoForbidden(WidgetTester t) {
  for (final s in allText(t)) {
    for (final f in forbidden) {
      expect(s.contains(f), isFalse, reason: 'forbidden "$f" in "$s"');
    }
  }
}

void main() {
  testWidgets('bubbles: my message on the right with delivery; delta shows a cursor and the final output replaces it', (t) async {
    phone(t);
    final h = AiUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiRoomScreen(repo: h.repo, roomId: room)));
    await flush(t);

    await t.enterText(find.byKey(const ValueKey('ai-input')), 'hello cli');
    await t.pump();
    await t.tap(find.byKey(const ValueKey('ai-send')));
    await flush(t);
    final send = h.bridge.last('message.send');
    expect(h.bridge.payload(send)['text'], 'hello cli');
    expect(find.byKey(const ValueKey('ai-user-bubble')), findsOneWidget);
    expect(find.text('hello cli'), findsOneWidget);
    expect(find.byKey(const ValueKey('delivery-sending')), findsOneWidget);
    // 오른쪽 정렬.
    expect(
      t.getCenter(find.byKey(const ValueKey('ai-user-bubble'))).dx,
      greaterThan(t.getSize(find.byType(Scaffold)).width / 2),
    );

    await h.live(t, 'message.accepted', {
      'v': 1,
      'roomId': room,
      'messageId': 'u-1',
      'state': 'queued',
      'duplicate': false,
    }, crid: h.bridge.crid(send));
    expect(find.byKey(const ValueKey('delivery-waiting')), findsOneWidget);
    await h.live(t, 'message.delivery', {'v': 1, 'roomId': room, 'messageId': 'u-1', 'state': 'sent'}, seq: 3);
    expect(find.byKey(const ValueKey('delivery-sent')), findsOneWidget);

    await h.live(t, 'message.delta', delta('out-a-r1', '생각 중', 0));
    expect(find.byKey(const ValueKey('ai-output-live')), findsOneWidget);
    String body() => t
        .widget<Text>(find.byKey(const ValueKey('ai-output-text')))
        .textSpan!
        .toPlainText(includeSemanticsLabels: false);
    expect(body(), '생각 중▍');
    await h.live(t, 'message.delta', delta('out-a-r1', '…', 4));
    expect(body(), '생각 중…▍');

    await h.live(t, 'message.output', out('out-a-r1', '최종 답입니다'), seq: 4);
    expect(find.byKey(const ValueKey('ai-output-live')), findsNothing);
    expect(find.byKey(const ValueKey('ai-output')), findsOneWidget);
    expect(find.textContaining('최종 답입니다'), findsOneWidget);
    expect(find.byKey(const ValueKey('reply-md')), findsOneWidget, reason: 'clean reply renders as Markdown');
    expect(find.textContaining('생각 중'), findsNothing);
    // 출력 카드는 왼쪽.
    expect(
      t.getCenter(find.byKey(const ValueKey('ai-output'))).dx,
      lessThan(t.getSize(find.byType(Scaffold)).width / 2),
    );

    // 깨끗한 답(screen:false)은 기본 Markdown, 사용자가 일반 텍스트로 바꿀 수 있다.
    await h.live(t, 'message.output', out('out-a-r2', '# 제목\n- **굵게**'), seq: 5);
    expect(find.textContaining('# 제목'), findsNothing, reason: 'formatted by default');
    expect(find.byKey(const ValueKey('reply-md')), findsNWidgets(2));
    await t.tap(find.byKey(const ValueKey('ai-md-toggle')).first);
    await flush(t);
    expect(find.byKey(const ValueKey('reply-md')), findsOneWidget);
    expect(find.textContaining('# 제목'), findsOneWidget);
    // 화면에서 뽑은 출력은 글자 그대로.
    await h.live(t, 'message.output', {...out('m-3', '# 화면\n**x**'), 'screen': true}, seq: 6);
    expect(find.textContaining('# 화면'), findsOneWidget);
    expect(find.byKey(const ValueKey('reply-md')), findsOneWidget);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('history replies (snapshot and older page) render as Markdown; history screen blocks stay plain', (t) async {
    phone(t);
    final h = AiUi();
    await h.repo.connect();
    await flush(t);
    h.bridge.event('room.list.result', {
      'rooms': [aiState()],
    }, crid: h.bridge.crid(h.bridge.last('room.list')));
    await flush(t);
    Map<String, Object?> hist(int seq, Map<String, Object?> p) => {
      'seq': seq,
      'type': 'message.output',
      'timestamp': '2026-12-07T00:00:00Z',
      'payload': p,
    };
    h.bridge.event('sync.snapshot', {
      'v': 1,
      'sequence': 20,
      'historyEpoch': epochA,
      'gap': true,
      'rooms': [
        {
          'roomId': room,
          'state': aiState(),
          'events': [
            hist(19, out('out-a-r19', '# 제목\n- **굵게**')),
            hist(20, {...out('m-20', '# 화면\n**x**'), 'screen': true}),
          ],
          'more': true,
          'history': 'ok',
        },
      ],
    }, crid: h.bridge.crid(h.bridge.last('sync.request')));
    await flush(t);
    h.bridge.event('sync.complete', {
      'sequence': 20,
      'historyEpoch': epochA,
      'historyUnavailable': <String>[],
    }, crid: h.bridge.crid(h.bridge.last('sync.request')));
    await flush(t);
    await t.pumpWidget(h.app(AiRoomScreen(repo: h.repo, roomId: room)));
    await flush(t);
    expect(find.byKey(const ValueKey('reply-md')), findsOneWidget, reason: 'the clean snapshot reply is formatted');
    expect(find.textContaining('# 제목'), findsNothing);
    expect(find.textContaining('# 화면'), findsOneWidget, reason: 'a history screen block stays plain text');

    expect(h.repo.ai.loadOlder(room), isTrue);
    final req = h.bridge.last('history.page');
    await h.live(t, 'history.page.result', {
      'v': 1,
      'roomId': room,
      'events': [hist(18, out('out-a-r18', '## 이전\n**앞**'))],
      'more': false,
    }, crid: h.bridge.crid(req));
    await flush(t);
    expect(find.byKey(const ValueKey('reply-md')), findsNWidgets(2), reason: 'the older page reply is formatted');
    expect(find.textContaining('## 이전'), findsNothing);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('input lock keeps the text as a draft and sends nothing (lock, then link loss)', (t) async {
    phone(t);
    final h = AiUi();
    await h.online(t, aiState(inputLocked: true));
    await t.pumpWidget(h.app(AiRoomScreen(repo: h.repo, roomId: room)));
    await flush(t);

    await t.enterText(find.byKey(const ValueKey('ai-input')), '초안 글');
    await t.pump();
    expect(t.widget<IconButton>(find.byKey(const ValueKey('ai-send'))).onPressed, isNull);
    await t.tap(find.byKey(const ValueKey('ai-send')), warnIfMissed: false);
    await flush(t);
    expect(h.bridge.ofType('message.send'), isEmpty);
    expect(find.text('초안 글'), findsOneWidget, reason: 'kept as draft');
    expect(find.textContaining('초안으로 보관'), findsOneWidget);
    expect(find.byKey(const ValueKey('ai-input-lock')), findsOneWidget);

    // 잠금이 풀려도 저절로 보내지 않는다.
    await h.live(t, 'room.state', aiState());
    expect(h.bridge.ofType('message.send'), isEmpty);
    expect(find.text('초안 글'), findsOneWidget);
    expect(t.widget<IconButton>(find.byKey(const ValueKey('ai-send'))).onPressed, isNotNull);

    // 연결이 끊기면 다시 잠긴다.
    h.bridge.drop();
    await flush(t);
    expect(t.widget<IconButton>(find.byKey(const ValueKey('ai-send'))).onPressed, isNull);
    expect(find.textContaining('연결 끊김'), findsOneWidget);
    expect(find.text('초안 글'), findsOneWidget);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('link loss shows "전달 불확실" and resends only when the user taps (same clientRequestId)', (t) async {
    phone(t);
    final h = AiUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiRoomScreen(repo: h.repo, roomId: room)));
    await flush(t);
    await t.enterText(find.byKey(const ValueKey('ai-input')), 'once');
    await t.pump();
    await t.tap(find.byKey(const ValueKey('ai-send')));
    await flush(t);
    final crid = h.bridge.crid(h.bridge.last('message.send'));
    final first = h.bridge;
    first.drop();
    await flush(t);
    expect(find.byKey(const ValueKey('delivery-unknown')), findsOneWidget);
    expect(find.textContaining('다시 보내지 않음'), findsOneWidget);
    await h.online(t);
    expect(h.bridge.ofType('message.send'), isEmpty, reason: 'no automatic resend');
    await t.tap(find.byKey(const ValueKey('ai-retry-same')));
    await flush(t);
    expect(h.bridge.crid(h.bridge.last('message.send')), crid);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('H6: the draft survives closing and reopening the room screen and is never sent', (t) async {
    phone(t);
    final h = AiUi();
    await h.online(t, aiState(inputLocked: true));
    await t.pumpWidget(h.app(AiRoomScreen(repo: h.repo, roomId: room)));
    await flush(t);
    await t.enterText(find.byKey(const ValueKey('ai-input')), '나중에 보낼 글');
    await t.pump();
    await t.pumpWidget(const SizedBox());
    await flush(t);
    await h.live(t, 'room.state', aiState());
    await t.pumpWidget(h.app(AiRoomScreen(repo: h.repo, roomId: room)));
    await flush(t);
    expect(find.text('나중에 보낼 글'), findsOneWidget);
    expect(h.repo.ai.room(room)!.draft, '나중에 보낼 글');
    expect(h.bridge.ofType('message.send'), isEmpty);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('H3: a failed message goes back to the input as a draft only when tapped, never sent', (t) async {
    phone(t);
    final h = AiUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiRoomScreen(repo: h.repo, roomId: room)));
    await flush(t);
    await t.enterText(find.byKey(const ValueKey('ai-input')), 'ls -la');
    await t.pump();
    await t.tap(find.byKey(const ValueKey('ai-send')));
    await flush(t);
    await h.live(t, 'error', {'code': 'room.busy', 'message': 'x'}, crid: h.bridge.crid(h.bridge.last('message.send')));
    String input() => t
        .widget<EditableText>(
          find.descendant(of: find.byKey(const ValueKey('ai-input')), matching: find.byType(EditableText)),
        )
        .controller
        .text;
    expect(find.byKey(const ValueKey('delivery-failed')), findsOneWidget);
    expect(input(), isEmpty);
    await t.ensureVisible(find.byKey(const ValueKey('ai-redraft')));
    await t.tap(find.byKey(const ValueKey('ai-redraft')));
    await flush(t);
    expect(input(), 'ls -la');
    expect(h.bridge.ofType('message.send'), hasLength(1), reason: 'not sent again');
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('H3/H5: the room menu clears this phone only, or the Bridge history after the typed word', (t) async {
    phone(t);
    final h = AiUi();
    await h.online(t, aiState(phase: 'ended'));
    await t.pumpWidget(h.app(AiRoomScreen(repo: h.repo, roomId: room)));
    await flush(t);
    await h.live(t, 'message.output', out('m-1', 'old output'), seq: 1);
    expect(h.repo.ai.room(room)!.items.whereType<AiOutputItem>(), hasLength(1));

    await t.tap(find.byKey(const ValueKey('ai-room-menu')));
    await flush(t, 20);
    await t.tap(find.byKey(const ValueKey('ai-clear-local')));
    await flush(t, 20);
    await t.tap(find.byKey(const ValueKey('ai-clear-local-confirm')));
    await flush(t, 20);
    expect(h.repo.ai.room(room)!.items.whereType<AiOutputItem>(), isEmpty);
    expect(h.bridge.ofType('history.clear'), isEmpty);

    await t.tap(find.byKey(const ValueKey('ai-room-menu')));
    await flush(t, 20);
    await t.tap(find.byKey(const ValueKey('ai-clear-history')));
    await flush(t, 20);
    FilledButton confirm() => t.widget<FilledButton>(find.byKey(const ValueKey('ai-clear-history-confirm')));
    expect(confirm().onPressed, isNull, reason: 'the word is needed');
    await t.enterText(find.byKey(const ValueKey('ai-clear-history-word')), aiClearHistoryWord);
    await t.pump();
    await t.tap(find.byKey(const ValueKey('ai-clear-history-confirm')));
    await flush(t, 20);
    expect(h.bridge.ofType('history.clear'), hasLength(1));
    expect(h.bridge.payload(h.bridge.last('history.clear')), {'roomId': room});
    // The ended room asked for the exec profiles (resume button); let that unanswered ask time out.
    await t.pump(const Duration(seconds: 11));
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('H3: Bridge history clearing is not offered while the CLI runs', (t) async {
    phone(t);
    final h = AiUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiRoomScreen(repo: h.repo, roomId: room)));
    await flush(t);
    await t.tap(find.byKey(const ValueKey('ai-room-menu')));
    await flush(t, 20);
    final item = t.widget<PopupMenuItem<String>>(find.byKey(const ValueKey('ai-clear-history')));
    expect(item.enabled, isFalse);
    expect(find.textContaining('CLI 종료 후'), findsOneWidget);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('key bar works only for the lease holder; takeover is offered when another device holds it', (t) async {
    phone(t);
    final h = AiUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiRoomScreen(repo: h.repo, roomId: room)));
    await flush(t);
    for (final k in ['enter', 'esc', 'up', 'down', 'tab', 'ctrl_c', 'y', 'n']) {
      expect(find.byKey(ValueKey('ai-key-$k')), findsOneWidget);
    }
    await t.ensureVisible(find.byKey(const ValueKey('ai-key-ctrl_c')));
    await t.pump();
    await t.tap(find.byKey(const ValueKey('ai-key-ctrl_c')));
    await flush(t);
    expect(h.bridge.payload(h.bridge.last('message.key'))['key'], 'ctrl_c');
    expect(find.text('입력 권한: 이 기기'), findsOneWidget);

    await h.live(t, 'room.state', aiState(mine: false, holder: 'iPad'));
    expect(t.widget<OutlinedButton>(find.byKey(const ValueKey('ai-key-enter'))).onPressed, isNull);
    expect(find.textContaining('다른 기기 · iPad'), findsOneWidget);
    await t.tap(find.byKey(const ValueKey('ai-takeover')));
    await flush(t);
    await t.tap(find.byKey(const ValueKey('ai-takeover-confirm')));
    await flush(t);
    expect(h.bridge.payload(h.bridge.last('lease.acquire'))['takeover'], isTrue);

    // 아무도 갖지 않으면 키는 꺼져 있다(보유자만).
    await h.live(t, 'room.state', aiState(mine: false));
    expect(t.widget<OutlinedButton>(find.byKey(const ValueKey('ai-key-enter'))).onPressed, isNull);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('detected card: notice, raw excerpt, server options; a signed option goes to the signature sheet', (t) async {
    phone(t);
    final h = AiUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiRoomScreen(repo: h.repo, roomId: room)));
    await flush(t);
    await h.live(t, 'interaction.detected', detected(), seq: 6);

    expect(find.text(aiDetectedTitle), findsOneWidget);
    expect(find.text(aiDetectedNotice), findsOneWidget);
    expect(find.text(excerpt), findsOneWidget);
    expect(find.byKey(const ValueKey('ai-option-0')), findsOneWidget);
    expect(find.byKey(const ValueKey('ai-option-1')), findsOneWidget);
    expect(find.textContaining('서명 필요'), findsOneWidget);
    expect(find.byKey(const ValueKey('delivery-waiting')), findsOneWidget);
    expect(find.byKey(const ValueKey('ai-text-open')), findsOneWidget);

    await t.tap(find.byKey(const ValueKey('ai-option-0')));
    await flush(t);
    final resp = h.bridge.last('approval.response');
    expect(h.bridge.payload(resp)['selectedOptionId'], 'yes');
    expect(find.byKey(const ValueKey('ai-sign-sheet')), findsNothing, reason: 'no sheet before the challenge');

    await h.live(t, 'approval.challenge', challengePayload(
      challengeId: 'ch-1',
      kind: ChallengeKind.aiApprove,
      bridgeId: fbBridgeId,
      deviceId: fbDeviceId,
      requestId: 'ir-1',
      roomId: room,
      sessionId: 'sess-2',
      generation: 2,
      target: devAiProfileName,
      profileId: devAiProfileId,
      profileDigest: digest,
      cwd: cwd,
      text: excerpt,
      expiresAt: '2026-12-07T00:00:30.000Z',
    ), crid: h.bridge.crid(resp));
    expect(find.byKey(const ValueKey('ai-sign-sheet')), findsNothing, reason: 'the sheet never opens by itself');
    await t.tap(find.byKey(const ValueKey('ai-sign-open')));
    await flush(t, 10);

    final sheet = find.byKey(const ValueKey('ai-sign-sheet'));
    expect(sheet, findsOneWidget);
    Finder inSheet(Finder f) => find.descendant(of: sheet, matching: f);
    expect(inSheet(find.text(devAiProfileName)), findsOneWidget);
    expect(inSheet(find.text(cwd)), findsOneWidget);
    expect(inSheet(find.text('$devAiProfileId · $digest')), findsOneWidget);
    expect(inSheet(find.text(revealHidden(excerpt))), findsOneWidget);
    expect(inSheet(find.text(aiDetectedNotice)), findsOneWidget);
    expect(inSheet(find.byType(Appear)), findsNothing, reason: 'no entrance motion on the signature sheet');
    expect(inSheet(find.byType(GrainBackdrop)), findsNothing);
    expect(find.byType(GrainBackdrop), findsNothing);

    // 버튼 지연: 바로는 꺼져 있고 진입 애니메이션이 끝난 뒤 1초가 지나야 켜진다.
    expect(t.widget<FilledButton>(find.byKey(const ValueKey('ai-sign-approve'))).onPressed, isNull);
    await t.pump(const Duration(milliseconds: 500));
    expect(t.widget<FilledButton>(find.byKey(const ValueKey('ai-sign-approve'))).onPressed, isNull);
    await t.pump(const Duration(milliseconds: 1100));
    // 폰 화면보다 길면 끝까지 본 뒤에야 켜진다.
    await scrollSheetToEnd(t);
    expect(find.byKey(const ValueKey('ai-sign-more')), findsNothing);
    expect(t.widget<FilledButton>(find.byKey(const ValueKey('ai-sign-approve'))).onPressed, isNotNull);
    expect(h.keys.signCalls, isEmpty);

    // 저장소의 단조 시계도 같은 시간만큼 흐른다(모델도 최소 표시 시간을 다시 본다).
    h.clock += const Duration(milliseconds: 1100);
    await t.tap(find.byKey(const ValueKey('ai-sign-approve')));
    await flush(t, 10);
    await t.pump(const Duration(milliseconds: 500));
    expect(find.byKey(const ValueKey('ai-sign-sheet')), findsNothing);
    expect(h.keys.signCalls.single.text, excerpt);
    expect(h.keys.signCalls.single.cwd, cwd);
    expect(h.bridge.payload(h.bridge.last('approval.sign'))['challengeId'], 'ch-1');
    expect(find.textContaining('서명 보냄'), findsOneWidget);
    await t.pump(const Duration(seconds: 1));
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('cancelling the signature sheet signs nothing and shows it on the card', (t) async {
    phone(t);
    final h = AiUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiRoomScreen(repo: h.repo, roomId: room)));
    await flush(t);
    await h.live(t, 'interaction.detected', detected(), seq: 6);
    await t.tap(find.byKey(const ValueKey('ai-option-0')));
    await flush(t);
    final resp = h.bridge.last('approval.response');
    await h.live(t, 'approval.challenge', challengePayload(
      challengeId: 'ch-1',
      kind: ChallengeKind.aiApprove,
      bridgeId: fbBridgeId,
      deviceId: fbDeviceId,
      requestId: 'ir-1',
      roomId: room,
      sessionId: 'sess-2',
      generation: 2,
      target: devAiProfileName,
      profileId: devAiProfileId,
      profileDigest: digest,
      cwd: cwd,
      text: excerpt,
      expiresAt: '2026-12-07T00:00:30.000Z',
    ), crid: h.bridge.crid(resp));
    await t.tap(find.byKey(const ValueKey('ai-sign-open')));
    await flush(t, 10);
    await t.pump(const Duration(milliseconds: 500));
    await t.ensureVisible(find.byKey(const ValueKey('ai-sign-cancel')));
    await t.pump();
    await t.tap(find.byKey(const ValueKey('ai-sign-cancel')));
    await t.pump(const Duration(milliseconds: 500));
    await flush(t, 10);
    expect(h.keys.signCalls, isEmpty);
    expect(h.bridge.ofType('approval.sign'), isEmpty);
    expect(find.text('서명 취소 (보내지 않음)'), findsOneWidget);

    // 서버 상태(stale/expired/handled/unconfirmed)는 칩으로.
    await h.live(t, 'interaction.resolved', {'v': 1, 'roomId': room, 'requestId': 'ir-1', 'state': 'stale', 'reason': 'stale'}, seq: 7);
    expect(find.byKey(const ValueKey('delivery-invalid')), findsOneWidget);
    expect(find.byKey(const ValueKey('ai-option-0')), findsNothing);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('a detected card shows in the panel above the input, not in the chat; it goes once handled', (t) async {
    phone(t);
    final h = AiUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiRoomScreen(repo: h.repo, roomId: room)));
    await flush(t);
    await h.live(t, 'interaction.detected', detected(), seq: 6);
    final dock = find.byKey(const ValueKey('ai-dock'));
    expect(dock, findsOneWidget);
    expect(find.descendant(of: dock, matching: find.byKey(const ValueKey('ai-option-0'))), findsOneWidget);
    expect(
      find.descendant(of: find.byKey(const ValueKey('ai-chat-list')), matching: find.byKey(const ValueKey('ai-interaction-card'))),
      findsNothing,
    );
    expect(t.getTopLeft(dock).dy < t.getTopLeft(find.byKey(const ValueKey('ai-input-area'))).dy, isTrue);
    await h.live(t, 'interaction.resolved', {'v': 1, 'roomId': room, 'requestId': 'ir-1', 'state': 'handled'}, seq: 7);
    expect(dock, findsNothing);
    expect(find.byKey(const ValueKey('ai-interaction-card')), findsNothing);
    await t.pumpWidget(const SizedBox());
  });

  group('reply dots', () {
    final dots = find.byKey(const ValueKey('ai-pending'));
    final ended = find.byKey(const ValueKey('pending-reply-end'));

    Future<AiUi> sent(WidgetTester t, {int times = 1}) async {
      phone(t);
      final h = AiUi();
      await h.online(t, aiState());
      await t.pumpWidget(h.app(AiRoomScreen(repo: h.repo, roomId: room)));
      await flush(t);
      expect(dots, findsNothing);
      for (var i = 0; i < times; i++) {
        await t.enterText(find.byKey(const ValueKey('ai-input')), 'hello $i');
        await t.pump();
        await t.tap(find.byKey(const ValueKey('ai-send')));
        await flush(t);
      }
      return h;
    }

    testWidgets('sending shows the three dots at once; the reply replaces them', (t) async {
      final h = await sent(t);
      expect(dots, findsOneWidget);
      expect(find.descendant(of: dots, matching: find.byType(TalkTypingDots)), findsOneWidget);
      await h.live(t, 'message.accepted', {
        'v': 1,
        'roomId': room,
        'messageId': 'u-1',
        'state': 'queued',
        'duplicate': false,
      }, crid: h.bridge.crid(h.bridge.last('message.send')));
      await h.live(t, 'message.delivery', {'v': 1, 'roomId': room, 'messageId': 'u-1', 'state': 'sent'}, seq: 3);
      expect(dots, findsOneWidget, reason: 'still waiting after delivery');
      // An output from before the send (lower seq) is not the reply.
      await h.live(t, 'message.output', out('m-0', 'start screen'), seq: 2);
      expect(dots, findsOneWidget);
      await h.live(t, 'message.output', out('m-1', '답입니다'), seq: 4);
      expect(dots, findsNothing);
      expect(ended, findsNothing);
      expect(find.textContaining('답입니다'), findsOneWidget);
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('several sends show one bubble', (t) async {
      final h = await sent(t, times: 3);
      expect(h.bridge.ofType('message.send').length, 3);
      expect(dots, findsOneWidget);
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('a pending card hides the dots and the dock shows it', (t) async {
      final h = await sent(t);
      await h.live(t, 'interaction.detected', detected(), seq: 6);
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

    testWidgets('the room stopping turns the bubble into "에이전트가 멈췄습니다"', (t) async {
      final h = await sent(t);
      await h.live(t, 'room.state', aiState(phase: 'ended'));
      expect(find.byType(TalkTypingDots), findsNothing);
      expect(find.textContaining(pendingReplyStopped), findsOneWidget);
      await h.live(t, 'error', {'code': 'perm.denied', 'message': 'x'}, crid: h.bridge.crid(h.bridge.last('exec.profile.list')));
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('no reply in 10 minutes shows "응답이 없습니다"', (t) async {
      final h = await sent(t);
      h.clock += PendingReply.timeout;
      await t.pump(PendingReply.timeout);
      expect(find.byType(TalkTypingDots), findsNothing);
      expect(find.textContaining(pendingReplyNone), findsOneWidget);
      await t.pumpWidget(const SizedBox());
    });
  });

  testWidgets('the access badge is always shown and no forbidden word appears anywhere', (t) async {
    phone(t);
    final h = AiUi();
    await h.online(t, aiState(shell: true));
    await t.pumpWidget(h.app(AiRoomScreen(repo: h.repo, roomId: room)));
    await flush(t);
    await h.live(t, 'interaction.detected', detected(), seq: 6);
    await h.live(t, 'room.activity', {'v': 1, 'roomId': room, 'state': 'quiet', 'sinceMs': 1600});
    expect(find.text(aiAccessBadge), findsOneWidget);
    expect(find.byKey(const ValueKey('ai-shell-badge')), findsOneWidget);
    expect(find.text(aiQuietLabel), findsOneWidget);
    expectNoForbidden(t);
    for (final phase in ['awaiting_ready', 'ended', 'interrupted']) {
      await h.live(t, 'room.state', aiState(phase: phase));
      expect(find.text(aiAccessBadge), findsOneWidget, reason: phase);
      expectNoForbidden(t);
    }
    expect(find.byKey(const ValueKey('ai-restart')), findsOneWidget);
    await t.tap(find.byKey(const ValueKey('ai-restart')));
    await flush(t);
    expect(h.bridge.payload(h.bridge.last('room.start'))['resume'], isFalse);
    // 끝난 방을 보이면 프로필 목록을 한 번 묻는다. 끝내 둔다(시간 제한 타이머가 남지 않게).
    await h.live(t, 'error', {'code': 'perm.denied', 'message': 'x'}, crid: h.bridge.crid(h.bridge.last('exec.profile.list')));
    await t.pumpWidget(const SizedBox());

    // 문구 파일(SEC-ISO-LABEL): AI 화면·위젯 소스에 금지어 0건.
    for (final path in [
      'lib/ui/ai_text.dart',
      'lib/ui/screens/ai_room_screen.dart',
      'lib/ui/screens/ai_room_create_screen.dart',
      'lib/ui/widgets/interaction_card.dart',
      'lib/ui/widgets/delivery_chip.dart',
      'lib/ui/widgets/key_bar.dart',
      'lib/ui/widgets/terminal_screen_view.dart',
      'lib/ui/widgets/safe_markdown.dart',
    ]) {
      final src = File(path).readAsStringSync();
      for (final f in forbidden) {
        expect(src.contains(f), isFalse, reason: '$f in $path');
      }
    }
  });

  testWidgets('secret input: sent as secret, never on screen or in the model', (t) async {
    phone(t);
    final h = AiUi();
    await h.online(t);
    await t.pumpWidget(h.app(AiRoomScreen(repo: h.repo, roomId: room)));
    await flush(t);
    await t.tap(find.byKey(const ValueKey('ai-secret-toggle')));
    await t.pump();
    const value = 'hunter2-very-secret';
    await t.enterText(find.byKey(const ValueKey('ai-secret-field')), value);
    await t.pump();
    await t.tap(find.byKey(const ValueKey('ai-send')));
    await flush(t);
    expect(h.bridge.payload(h.bridge.last('message.send'))['secret'], isTrue);
    for (final s in allText(t)) {
      expect(s.contains(value), isFalse);
    }
    for (final e in t.widgetList<EditableText>(find.byType(EditableText))) {
      expect(e.controller.text.contains(value), isFalse);
    }
    expect(find.text('비밀 입력 (표시하지 않음)'), findsOneWidget);
    final r = h.repo.ai.room(room)!;
    final u = r.items.whereType<AiUserItem>().single;
    expect(u.text, isNull);
    final dump = [r.toString(), for (final i in r.items) i.toString(), h.repo.ai.rooms.toString()].join();
    expect(dump.contains(value), isFalse);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('delivery chips: every state has its own label and icon', (t) async {
    final looks = DeliveryLook.values;
    await t.pumpWidget(MaterialApp(
      home: Scaffold(body: Wrap(children: [for (final l in looks) DeliveryChip(look: l)])),
    ));
    for (final l in looks) {
      expect(find.byKey(ValueKey('delivery-${l.name}')), findsOneWidget);
      expect(find.text(l.label), findsOneWidget);
    }
    expect(looks.map((l) => l.label).toSet().length, looks.length);
    for (final (s, label) in [
      (AiInteractionState.pending, '대기'),
      (AiInteractionState.sent, '응답 전송됨'),
      (AiInteractionState.handled, 'CLI가 처리함'),
      (AiInteractionState.unconfirmed, '처리 확인 안 됨'),
      (AiInteractionState.deliveryUnknown, '전달 불확실 (다시 보내지 않음)'),
      (AiInteractionState.expired, '만료'),
      (AiInteractionState.stale, '무효'),
    ]) {
      expect(DeliveryLook.ofInteraction(s).label, label);
    }
    // 같은 색 계열이어도 모양(아이콘·채움)이 다르다.
    expect(DeliveryLook.handled.icon == DeliveryLook.answerSent.icon, isFalse);
    expect(DeliveryLook.unknown.solid, isTrue);
    expect(DeliveryLook.unconfirmed.solid, isFalse);
  });

  testWidgets('terminal view: auto-expands in screen mode, masked rows are not drawn, scrolls sideways', (t) async {
    final s = AiScreenView()
      ..alt = true
      ..rows[0] = const AiScreenRow(0, 'top line', false)
      ..rows[1] = const AiScreenRow(1, '', true)
      ..rows[2] = AiScreenRow(2, 'x' * 300, false);
    await t.pumpWidget(MaterialApp(home: Scaffold(body: TerminalScreenView(screen: s))));
    expect(find.byKey(const ValueKey('ai-screen-text')), findsOneWidget);
    final text = t.widget<Text>(find.byKey(const ValueKey('ai-screen-text'))).data!;
    expect(text.split('\n'), ['top line', '', 'x' * 300]);
    expect(find.text('가린 행 1'), findsOneWidget);
    final scroll = t.widget<SingleChildScrollView>(find.byKey(const ValueKey('ai-screen-hscroll')));
    expect(scroll.scrollDirection, Axis.horizontal);
    await t.tap(find.byKey(const ValueKey('ai-screen-toggle')));
    await t.pump();
    expect(find.byKey(const ValueKey('ai-screen-text')), findsNothing);

    s.alt = false;
    await t.pumpWidget(MaterialApp(home: Scaffold(body: TerminalScreenView(key: UniqueKey(), screen: s))));
    expect(find.byKey(const ValueKey('ai-screen-text')), findsNothing, reason: 'line mode starts folded');
  });

  // G9: 목록은 에이전트별 AI 방을 보이지 않는다(대신 "AI Talk" 한 줄, ai_talk_ui_test.dart).
  // 이 Bridge 는 ai.group.v1 을 알리지 않으므로 AI 줄이 없다.
  testWidgets('room list no longer lists per-agent AI rooms; no AI Talk tile without ai.group.v1', (t) async {
    t.view.physicalSize = const Size(1000, 700);
    t.view.devicePixelRatio = 1;
    addTearDown(t.view.reset);
    final h = AiUi();
    await h.online(t);
    addTearDown(h.repo.dispose);
    await t.pumpWidget(MaterialApp(
      theme: buildTheme(Brightness.dark),
      builder: (context, child) => DuoLayout(child: child!),
      home: RoomListScreen(repo: h.repo),
    ));
    await t.pump(const Duration(milliseconds: 50));
    await t.pump(const Duration(milliseconds: 300));
    expect(h.repo.ai.room(room), isNotNull, reason: 'the AI controller still knows the room');
    expect(find.byKey(const ValueKey('ai-room-tile-$room')), findsNothing);
    expect(find.byKey(ValueKey('ai-talk-tile-$room')), findsNothing);
    await t.pumpWidget(const SizedBox());
  });

  group('create flow', () {
    Future<AiUi> open(WidgetTester t, AiProfileLoader load) async {
      phone(t);
      final h = AiUi();
      await h.online(t);
      await t.pumpWidget(h.app(AiRoomCreateScreen(repo: h.repo, loadProfiles: load)));
      await flush(t);
      return h;
    }

    Future<List<AiProfileChoice>?> two(RoomRepository _) async => const [
      AiProfileChoice(profileId: 'exec-1', name: 'Claude', cwdLabels: [r'D:\w', r'D:\x']),
    ];

    Future<void> submit(WidgetTester t) async {
      await t.tap(find.byKey(const ValueKey('ai-profile-0')));
      await t.pump();
      await t.tap(find.byKey(const ValueKey('ai-cwd-1')));
      await t.pump();
      await t.enterText(find.byKey(const ValueKey('ai-create-name')), '작업');
      await t.tap(find.byKey(const ValueKey('ai-create-submit')));
      await flush(t);
    }

    testWidgets('success: profile + folder number -> awaiting_ready shows first output -> 시작 확인 -> open', (t) async {
      final h = await open(t, two);
      await submit(t);
      final c = h.bridge.last('room.create');
      expect(h.bridge.payload(c), {'profileId': 'exec-1', 'name': '작업', 'cwdIndex': 1});
      await h.live(t, 'room.state', aiState(phase: 'awaiting_ready'), crid: h.bridge.crid(c));
      await h.live(t, 'message.output', out('m-0', 'Welcome to Claude'), seq: 2);
      expect(find.text('시작 확인 대기'), findsOneWidget);
      expect(find.textContaining('Welcome to Claude'), findsOneWidget);
      await t.tap(find.byKey(const ValueKey('ai-create-confirm')));
      await flush(t);
      expect(h.bridge.payload(h.bridge.last('room.ready')), {'roomId': room, 'generation': 2, 'sessionId': 'sess-2'});
      await h.live(t, 'room.state', aiState(), crid: h.bridge.crid(h.bridge.last('room.ready')), seq: 3);
      await t.tap(find.byKey(const ValueKey('ai-create-open')));
      await t.pump(const Duration(milliseconds: 50));
      await t.pump(const Duration(milliseconds: 300));
      expect(find.byType(AiRoomScreen), findsOneWidget);
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('failure codes are shown in words', (t) async {
      final h = await open(t, two);
      await submit(t);
      await h.live(t, 'error', {'code': 'room.limit', 'message': 'x'}, crid: h.bridge.crid(h.bridge.last('room.create')));
      expect(find.byKey(const ValueKey('ai-create-failed')), findsOneWidget);
      expect(find.textContaining('방 개수 또는 실행 중 CLI 수 상한'), findsOneWidget);

      await t.tap(find.byKey(const ValueKey('ai-create-back')));
      await t.pump();
      await t.tap(find.byKey(const ValueKey('ai-create-submit')));
      await flush(t);
      await h.live(t, 'room.create.failed', {
        'v': 1,
        'roomId': 'room-ai-x',
        'stage': 'validating',
        'code': 'exec.identity',
      }, crid: h.bridge.crid(h.bridge.last('room.create')));
      expect(find.textContaining('실행 파일이 PC에서 승인한 것과 다릅니다'), findsOneWidget);
      expect(find.textContaining('프로필·실행 파일 확인'), findsOneWidget);
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('no profiles -> one line "PC에서 프로필을 등록하세요"; real Bridge without a list says so', (t) async {
      await open(t, (_) async => const []);
      expect(find.text('PC에서 프로필을 등록하세요'), findsOneWidget);
      expect(t.widget<FilledButton>(find.byKey(const ValueKey('ai-create-submit'))).onPressed, isNull);
      await t.pumpWidget(const SizedBox());
      await open(t, defaultAiProfiles);
      expect(find.byKey(const ValueKey('ai-profiles-unavailable')), findsOneWidget);
      expectNoForbidden(t);
      await t.pumpWidget(const SizedBox());
    });
  });

  // G9: "SSH·DB 방 만들기"(메뉴)는 SSH·DB 방만 만든다(AI 종류 선택 없음; AI 는 새 채팅으로 들어간다).
  testWidgets('room list: creating no longer offers an AI room kind', (t) async {
    phone(t);
    final h = AiUi();
    await h.online(t);
    await t.pumpWidget(h.app(RoomListScreen(repo: h.repo)));
    await t.pump(const Duration(milliseconds: 300));
    await t.tap(find.byTooltip('메뉴'));
    await t.pump();
    await t.pump(const Duration(milliseconds: 300));
    await t.tap(find.byKey(const ValueKey('room-create')));
    await t.pump();
    await t.pump(const Duration(milliseconds: 500));
    expect(find.byKey(const ValueKey('create-kind-ai')), findsNothing);
    expect(find.byKey(const ValueKey('create-kind-remote')), findsNothing);
    expect(find.byType(AiRoomCreateScreen), findsNothing);
    await t.pumpWidget(const SizedBox());
    // 만들기 시트가 보낸 `profile.list` 에 답하지 않았다: 저장소의 시간 제한 타이머를 흘려 보낸다.
    await t.pump(h.repo.profileListTimeout);
  });

  group('exec profile list wiring', () {
    Map<String, Object?> profile(String id, {String state = 'approved', bool resume = true, List<Object?>? slots}) => {
      'profileId': id,
      'name': 'Claude $id',
      'state': state,
      'shell': false,
      'access': 'workdir',
      'partialCheck': false,
      'signAllow': false,
      'detectors': 'basic',
      'readiness': 'user_confirm',
      'resume': resume,
      'cwdSlots': slots ?? [
        {'index': 0},
      ],
    };

    Future<void> answer(WidgetTester t, AiUi h, List<Map<String, Object?>> items, {bool truncated = false}) async {
      h.bridge.event(
        'exec.profile.list.result',
        {'v': 1, 'items': items, 'truncated': truncated},
        crid: h.bridge.crid(h.bridge.last('exec.profile.list')),
      );
      await flush(t);
    }

    Future<void> fail(WidgetTester t, AiUi h, String code) async {
      h.bridge.event(
        'error',
        {'code': code, 'message': code},
        crid: h.bridge.crid(h.bridge.last('exec.profile.list')),
      );
      await flush(t);
    }

    Future<AiUi> openCreate(WidgetTester t) async {
      phone(t);
      final h = AiUi();
      await h.online(t);
      await t.pumpWidget(
        h.app(AiRoomCreateScreen(repo: h.repo, loadProfiles: execProfileLoader((r) => r.listExecProfiles()))),
      );
      await flush(t);
      return h;
    }

    testWidgets('create screen: usable profiles only, folder count and titles from the server, cwdIndex sent', (t) async {
      final h = await openCreate(t);
      expect(h.bridge.payload(h.bridge.last('exec.profile.list')), isEmpty);
      await answer(t, h, [
        profile(
          'exec-1',
          slots: [
            {'index': 0, 'label': 'a\u202ePI\n'},
            {'index': 1},
          ],
        ),
        profile('exec-2', state: 'needs_reapproval'),
      ]);
      expect(find.byKey(const ValueKey('ai-profile-0')), findsOneWidget);
      expect(find.byKey(const ValueKey('ai-profile-1')), findsNothing);
      await t.tap(find.byKey(const ValueKey('ai-profile-0')));
      await t.pump();
      expect(find.text('aPI'), findsOneWidget);
      expect(find.text('폴더 2'), findsOneWidget);
      expect(find.byKey(const ValueKey('ai-cwd-1')), findsOneWidget);
      expect(find.byKey(const ValueKey('ai-cwd-2')), findsNothing);
      await t.tap(find.byKey(const ValueKey('ai-cwd-1')));
      await t.pump();
      await t.enterText(find.byKey(const ValueKey('ai-create-name')), '작업');
      await t.tap(find.byKey(const ValueKey('ai-create-submit')));
      await flush(t);
      expect(h.bridge.payload(h.bridge.last('room.create')), {'profileId': 'exec-1', 'name': '작업', 'cwdIndex': 1});
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('create screen: a truncated list says one line, a whole list does not', (t) async {
      final h = await openCreate(t);
      await answer(t, h, [profile('exec-1')], truncated: true);
      expect(find.byKey(const ValueKey('ai-profile-0')), findsOneWidget);
      expect(find.byKey(const ValueKey('ai-profiles-truncated')), findsOneWidget);
      expect(find.text('프로필이 더 있습니다(PC에서 정리하세요)'), findsOneWidget);
      await t.pumpWidget(const SizedBox());
      final g = await openCreate(t);
      await answer(t, g, [profile('exec-1')]);
      expect(find.byKey(const ValueKey('ai-profiles-truncated')), findsNothing);
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('create screen: proto.not_implemented -> "이 Bridge는 ...", a denied list -> "받지 못했습니다"', (t) async {
      final h = await openCreate(t);
      await fail(t, h, 'proto.not_implemented');
      expect(find.byKey(const ValueKey('ai-profiles-unavailable')), findsOneWidget);
      expect(find.textContaining('이 Bridge는'), findsOneWidget);
      await t.pumpWidget(const SizedBox());
      final g = await openCreate(t);
      await fail(t, g, 'perm.denied');
      expect(find.textContaining('받지 못했습니다'), findsOneWidget);
      await t.pumpWidget(const SizedBox());
    });

    // G9: 목록에서 AI 방 만들기로 가는 길이 없어져 'room list: the AI create flow asks the Bridge for
    // the exec profiles' 시험을 지웠다. 생성 화면 자체의 프로필 요청은 위 시험들이 직접 연다.

    test('aiCanResume: only an ended or interrupted room whose profile is known to resume', () {
      for (final phase in AiPhase.values) {
        final endedOrInterrupted = phase == AiPhase.ended || phase == AiPhase.interrupted;
        expect(aiCanResume(phase, true), endedOrInterrupted, reason: '$phase');
        expect(aiCanResume(phase, false), isFalse, reason: '$phase');
        expect(aiCanResume(phase, null), isFalse, reason: '$phase');
      }
    });

    Future<AiUi> openRoom(WidgetTester t, String phase) async {
      phone(t);
      final h = AiUi();
      await h.online(t, aiState(phase: phase));
      await t.pumpWidget(h.app(AiRoomScreen(repo: h.repo, roomId: room)));
      await flush(t);
      return h;
    }

    testWidgets('resume button: shown for an ended room when the profile resumes, sends resume: true', (t) async {
      final h = await openRoom(t, 'ended');
      await answer(t, h, [profile(devAiProfileId)]);
      expect(find.byKey(const ValueKey('ai-resume')), findsOneWidget);
      expect(find.byKey(const ValueKey('ai-restart')), findsOneWidget);
      await t.tap(find.byKey(const ValueKey('ai-resume')));
      await flush(t);
      expect(h.bridge.payload(h.bridge.last('room.start')), {'roomId': room, 'resume': true});
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('resume button: interrupted too; hidden when resume is false, the profile is missing or the list failed', (t) async {
      final a = await openRoom(t, 'interrupted');
      await answer(t, a, [profile(devAiProfileId)]);
      expect(find.byKey(const ValueKey('ai-resume')), findsOneWidget);
      await t.pumpWidget(const SizedBox());

      final b = await openRoom(t, 'ended');
      await answer(t, b, [profile(devAiProfileId, resume: false)]);
      expect(find.byKey(const ValueKey('ai-resume')), findsNothing);
      expect(find.byKey(const ValueKey('ai-restart')), findsOneWidget);
      await t.pumpWidget(const SizedBox());

      final c = await openRoom(t, 'ended');
      await answer(t, c, [profile('exec-other')]);
      expect(find.byKey(const ValueKey('ai-resume')), findsNothing);
      await t.pumpWidget(const SizedBox());

      final d = await openRoom(t, 'ended');
      await fail(t, d, 'perm.denied');
      expect(find.byKey(const ValueKey('ai-resume')), findsNothing);
      expect(find.byKey(const ValueKey('ai-restart')), findsOneWidget);
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('resume button: a running room neither shows it nor asks for the list', (t) async {
      final h = await openRoom(t, 'active');
      expect(h.bridge.ofType('exec.profile.list'), isEmpty);
      expect(find.byKey(const ValueKey('ai-resume')), findsNothing);
      await t.pumpWidget(const SizedBox());
    });
  });

  group('S11 review fixes', () {
    setUp(PrivacyChannel.resetForTest);
    tearDown(PrivacyChannel.resetForTest);

    testWidgets('L2: a session change closes the sheet at once (no tick wait) and signs nothing', (t) async {
      final gone = GoneRoutes();
      final h = await challenged(t, observer: gone);
      await openSheet(t);
      expect(signSheet, findsOneWidget);
      final c = cardOf(h);
      // 시트의 500ms 주기보다 짧은 40ms 안에 닫히기 시작한다.
      await h.live(t, 'room.state', aiState(sessionId: 'sess-3', generation: 3));
      expect(gone.sheetGone, isTrue);
      await t.pump(const Duration(milliseconds: 400));
      expect(signSheet, findsNothing);
      expect(c.flow!.stage, AiAnswerStage.voided);
      expect(h.keys.signCalls, isEmpty);
      expect(h.bridge.ofType('approval.sign'), isEmpty);
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('L2: TTL expiry closes the sheet and the card says the signing time ran out', (t) async {
      final h = await challenged(t);
      await openSheet(t);
      h.clock += const Duration(seconds: 30);
      await t.pump(const Duration(milliseconds: 600));
      await t.pump(const Duration(milliseconds: 400));
      await flush(t);
      expect(signSheet, findsNothing);
      expect(cardOf(h).flow!.error, 'approval.expired');
      expect(find.text('서명 시간이 지났습니다 (보내지 않음)'), findsOneWidget);
      expect(find.text('서명 취소 (보내지 않음)'), findsNothing);
      expect(h.keys.signCalls, isEmpty);
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('app lock during the sheet closes it, signs nothing; screen protection is held in pairs', (t) async {
      final lock = AppLock();
      addTearDown(lock.dispose);
      final h = await challenged(t, lock: lock);
      expect(PrivacyChannel.secureRequested, isTrue, reason: 'room screen');
      await openSheet(t);
      expect(PrivacyChannel.secureRequested, isTrue);
      final c = cardOf(h);
      lock.lock();
      h.repo.lock();
      await flush(t);
      await t.pump(const Duration(milliseconds: 400));
      expect(signSheet, findsNothing);
      expect(c.flow!.stage, AiAnswerStage.voided);
      expect(c.flow!.error, 'app.locked');
      expect(h.keys.signCalls, isEmpty);
      // 시트가 놓아도 방 화면이 잡은 보호는 남는다(짝이 맞음).
      expect(PrivacyChannel.secureRequested, isTrue);
      await t.pumpWidget(const SizedBox());
      expect(PrivacyChannel.secureRequested, isFalse);
      // 잠금이 건 백그라운드 유예 타이머(2분)를 끝까지 흘려 보낸다(시험 끝에 남지 않게). 그동안에도
      // 서명은 나가지 않는다.
      await t.pump(RoomRepository.backgroundGrace);
      expect(h.keys.signCalls, isEmpty);
      expect(h.bridge.ofType('approval.sign'), isEmpty);
    });

    testWidgets('L1: with a dialog above the sheet, closing removes only the sheet', (t) async {
      final lock = AppLock();
      addTearDown(lock.dispose);
      final h = await challenged(t, lock: lock);
      await openSheet(t);
      await t.pump(const Duration(milliseconds: 400));
      showDialog<void>(
        context: t.element(find.byKey(const ValueKey('ai-sign-target'))),
        builder: (_) => const AlertDialog(content: Text('above the sheet')),
      );
      await t.pump(const Duration(milliseconds: 300));
      expect(find.text('above the sheet'), findsOneWidget);
      lock.lock(); // 잠금 알림만(저장소 잠금 전): 시트가 스스로 닫힌다.
      await t.pump();
      await t.pump(const Duration(seconds: 1));
      expect(signSheet, findsNothing);
      expect(find.text('above the sheet'), findsOneWidget, reason: 'the dialog on top is not popped');
      expect(cardOf(h).flow!.error, 'approval.cancelled');
      expect(h.keys.signCalls, isEmpty);
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('L3: the dwell starts when the entrance animation ends', (t) async {
      final h = await challenged(t);
      // 내용이 한 화면에 다 들어가게(스크롤 잠금과 떼어 시간만 본다).
      t.view.physicalSize = const Size(1080, 4000);
      t.view.devicePixelRatio = 2;
      await t.pump();
      await t.ensureVisible(find.byKey(const ValueKey('ai-sign-open')));
      await t.pump();
      await t.tap(find.byKey(const ValueKey('ai-sign-open')));
      await t.pump();
      await t.pump(const Duration(milliseconds: 100));
      expect(cardOf(h).flow!.shown, isFalse, reason: 'still sliding in');
      // 진입이 끝난 프레임(+400ms)부터 1초를 잰다.
      await t.pump(const Duration(milliseconds: 300));
      expect(cardOf(h).flow!.shown, isTrue);
      await t.pump(const Duration(milliseconds: 800));
      expect(approveButton(t).onPressed, isNull, reason: '1 s has not passed since the sheet settled');
      await t.pump(const Duration(milliseconds: 300));
      expect(approveButton(t).onPressed, isNotNull);
      await t.tap(find.byKey(const ValueKey('ai-sign-cancel')));
      await t.pump(const Duration(milliseconds: 500));
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('L3: a long excerpt locks approval until scrolled to the end', (t) async {
      final long = List.generate(110, (i) => 'line $i').join('\n');
      final h = await challenged(t, raw: long);
      await openSheet(t);
      await t.pump(const Duration(seconds: 2));
      expect(find.byKey(const ValueKey('ai-sign-more')), findsOneWidget);
      expect(approveButton(t).onPressed, isNull);
      expect(find.text('끝까지 스크롤한 뒤 서명'), findsOneWidget);
      await scrollSheetToEnd(t);
      expect(find.byKey(const ValueKey('ai-sign-more')), findsNothing);
      expect(approveButton(t).onPressed, isNotNull);
      // 다시 위로 올려도 한 번 끝까지 본 것은 그대로다.
      await t.drag(find.descendant(of: signSheet, matching: find.byType(Scrollable)).first, const Offset(0, 400));
      await t.pump(const Duration(milliseconds: 300));
      expect(approveButton(t).onPressed, isNotNull);
      expect(h.keys.signCalls, isEmpty);
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('L4: right-to-left letters in the folder and excerpt are spelled out on the sheet', (t) async {
      const raw = 'Delete \u05D0\u05D1.txt? [y/N]';
      const rtlCwd = 'D:\\w\\\u0627\u0644';
      await challenged(t, raw: raw, cwdText: rtlCwd);
      await openSheet(t);
      Finder inSheet(Finder f) => find.descendant(of: signSheet, matching: f);
      expect(inSheet(find.text('Delete ⟨U+05D0⟩⟨U+05D1⟩.txt? [y/N]')), findsOneWidget);
      expect(inSheet(find.text('D:\\w\\⟨U+0627⟩⟨U+0644⟩')), findsOneWidget);
      expect(inSheet(find.textContaining('\u05D0')), findsNothing);
      expect(revealForSigning('a\u202Eb\u0645'), 'a⟨U+202E⟩b⟨U+0645⟩');
      expect(revealForSigning('한글 é'), '한글 é');
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('lock clears the chat draft and the card direct-input text', (t) async {
      phone(t);
      final lock = AppLock();
      addTearDown(lock.dispose);
      final h = AiUi();
      await h.online(t);
      await t.pumpWidget(h.app(AiRoomScreen(repo: h.repo, roomId: room), lock: lock));
      await flush(t);
      await h.live(t, 'interaction.detected', detected(), seq: 6);
      await t.enterText(find.byKey(const ValueKey('ai-input')), 'draft with secret');
      await t.ensureVisible(find.byKey(const ValueKey('ai-text-open')));
      await t.pump();
      await t.tap(find.byKey(const ValueKey('ai-text-open')));
      await t.pump();
      await t.enterText(find.byKey(const ValueKey('ai-text-field')), 'answer text');
      final cardText = t.widget<TextField>(find.byKey(const ValueKey('ai-text-field'))).controller!;
      final chat = t.widget<TextField>(find.byKey(const ValueKey('ai-input'))).controller!;
      lock.lock();
      await t.pump();
      expect(chat.text, isEmpty);
      expect(cardText.text, isEmpty);
      expect(find.byKey(const ValueKey('ai-text-field')), findsNothing);
      expect(h.bridge.ofType('interaction.input'), isEmpty);
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('L6: the card can send its answer as a secret (message.send secret) without showing it', (t) async {
      phone(t);
      final h = AiUi();
      await h.online(t);
      await t.pumpWidget(h.app(AiRoomScreen(repo: h.repo, roomId: room)));
      await flush(t);
      await h.live(t, 'interaction.detected', detected(), seq: 6);
      await t.ensureVisible(find.byKey(const ValueKey('ai-text-open')));
      await t.pump();
      await t.tap(find.byKey(const ValueKey('ai-text-open')));
      await t.pump();
      await t.tap(find.byKey(const ValueKey('ai-text-secret-toggle')));
      await t.pump();
      const value = 'card-secret-42';
      await t.enterText(find.byKey(const ValueKey('ai-text-secret-field')), value);
      await t.pump();
      await t.tap(find.byKey(const ValueKey('ai-text-send')));
      await flush(t);
      final send = h.bridge.payload(h.bridge.last('message.send'));
      expect(send['secret'], isTrue);
      expect(h.bridge.ofType('interaction.input'), isEmpty);
      for (final s in allText(t)) {
        expect(s.contains(value), isFalse);
      }
      for (final e in t.widgetList<EditableText>(find.byType(EditableText))) {
        expect(e.controller.text.contains(value), isFalse);
      }
      await t.pumpWidget(const SizedBox());
    });

    test('retry button: only for my own visible message whose result is unknown to both sides', () {
      AiUserItem u({bool mine = true, bool secret = false, bool lost = true, String? mid, int? seq}) =>
          AiUserItem(clientRequestId: 'c-1', mine: mine, text: secret ? null : 'x', secret: secret, messageId: mid)
            ..linkLost = lost
            ..seq = seq;
      bool can(AiUserItem i, {bool online = true, bool locked = false}) =>
          aiCanRetrySame(i, online: online, appLocked: locked);
      expect(can(u()), isTrue);
      expect(can(u(), online: false), isFalse);
      expect(can(u(), locked: true), isFalse);
      expect(can(u(mine: false)), isFalse);
      expect(can(u(secret: true)), isFalse);
      expect(can(u(lost: false)), isFalse);
      expect(can(u(mid: 'm-1')), isFalse, reason: 'the server already accepted it');
      expect(can(u(seq: 9)), isFalse, reason: 'it is in the server history');
    });

    test('aiInputLockReason: priority order', () {
      AiRoom r({
        AiPhase phase = AiPhase.active,
        bool emergency = false,
        bool inputLocked = false,
        bool other = false,
        bool blocked = false,
      }) => AiRoom(
        AiRoomState(
          roomId: room,
          name: 'n',
          profileId: 'p',
          profileName: 'p',
          phase: phase,
          generation: 1,
          sessionId: 's',
          inputLocked: inputLocked,
          emergency: emergency,
          lease: AiLease(mine: false, holderName: other ? 'iPad' : null),
          ptyRows: 24,
          ptyCols: 80,
          shell: false,
        ),
      )..historyBlocked = blocked;
      String? why(AiRoom x, {bool online = true, bool locked = false}) =>
          aiInputLockReason(x, online: online, appLocked: locked, now: DateTime.utc(2026));
      final all = r(phase: AiPhase.starting, emergency: true, inputLocked: true, other: true, blocked: true);
      expect(why(all, online: false, locked: true), '연결 끊김');
      expect(why(all, locked: true), '화면 잠김');
      expect(why(all), startsWith('PC에서 긴급 차단'));
      expect(why(r(phase: AiPhase.starting, inputLocked: true, other: true, blocked: true)), startsWith('기록 저장 문제'));
      expect(why(r(phase: AiPhase.starting, inputLocked: true, other: true)), 'CLI 시작 중');
      expect(why(r(phase: AiPhase.awaitingReady, inputLocked: true)), '시작 확인 전');
      expect(why(r(phase: AiPhase.ended, inputLocked: true)), 'CLI가 실행 중이 아님');
      expect(why(r(inputLocked: true, other: true)), startsWith('입력 막힘'));
      expect(why(r(other: true)), '다른 기기가 입력 권한을 가짐');
      expect(why(r()), isNull);
    });

    test('L7: unknown server codes are shown without hidden characters and length-capped', () {
      final long = 'x' * 500;
      expect(errorLabel('weird\u202E.code\nnext'), 'weird.codenext');
      expect(errorLabel(long).length, lessThan(100));
      expect(aiErrorLabel('profile.\u200Bodd'), contains('(profile.odd)'));
      expect(aiCreateStageLabel('st\u0007age'), 'stage');
      expect(aiOptionMeaning('9\n9'), '99번');
    });

    testWidgets('M2: with the keyboard open the input stays visible, extras fold, nothing overflows', (t) async {
      phone(t);
      final h = AiUi();
      await h.online(t, aiState(shell: true));
      h.repo.ai.room(room)!.screen.rows[0] = const AiScreenRow(0, 'screen line', false);
      for (var i = 0; i < 6; i++) {
        await h.live(t, 'message.output', out('m-$i', 'output $i\n' * 6), seq: 1 + i);
      }
      await t.pumpWidget(h.app(AiRoomScreen(repo: h.repo, roomId: room)));
      await flush(t);
      expect(find.byKey(const ValueKey('ai-screen-area')), findsOneWidget);
      expect(find.byKey(const ValueKey('ai-compact-strip')), findsNothing);

      t.view.viewInsets = const FakeViewPadding(bottom: 900);
      await t.pump();
      await flush(t);
      expect(t.takeException(), isNull);
      expect(find.byKey(const ValueKey('ai-screen-area')), findsNothing);
      expect(find.byKey(const ValueKey('ai-compact-strip')), findsOneWidget);
      expect(find.text(aiAccessBadge), findsOneWidget, reason: 'the access badge never disappears');
      expect(find.byKey(const ValueKey('ai-shell-badge')), findsOneWidget);
      final visibleBottom = (2340 - 900) / 2.75;
      final input = t.getRect(find.byKey(const ValueKey('ai-input')));
      expect(input.bottom, lessThanOrEqualTo(visibleBottom + 0.5));
      expect(input.top, greaterThan(0));
      expect(find.byKey(const ValueKey('ai-input')).hitTestable(), findsOneWidget);
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('M2/L8: landscape with a notch and the keyboard: side safe area, no overflow', (t) async {
      t.view.physicalSize = const Size(2340, 1080);
      t.view.devicePixelRatio = 2.75;
      t.view.padding = const FakeViewPadding(left: 132);
      t.view.viewPadding = const FakeViewPadding(left: 132);
      addTearDown(t.view.reset);
      final h = AiUi();
      await h.online(t, aiState(phase: 'awaiting_ready'));
      h.repo.ai.room(room)!.screen.rows[0] = const AiScreenRow(0, 'screen line', false);
      await h.live(t, 'interaction.detected', detected(), seq: 3);
      await t.pumpWidget(h.app(AiRoomScreen(repo: h.repo, roomId: room)));
      await flush(t);
      expect(t.takeException(), isNull);
      final inset = 132 / 2.75;
      expect(t.getRect(find.byKey(const ValueKey('ai-input'))).left, greaterThanOrEqualTo(inset));
      // The card is in the panel above the input (the chat itself is empty).
      expect(t.getRect(find.byKey(const ValueKey('ai-dock'))).left, greaterThanOrEqualTo(inset));

      t.view.viewInsets = const FakeViewPadding(bottom: 500);
      await t.pump();
      await flush(t);
      expect(t.takeException(), isNull);
      final input = t.getRect(find.byKey(const ValueKey('ai-input')));
      expect(input.bottom, lessThanOrEqualTo((1080 - 500) / 2.75 + 0.5));
      expect(input.left, greaterThanOrEqualTo(inset));
      expect(find.byKey(const ValueKey('ai-input')).hitTestable(), findsOneWidget);
      await t.pumpWidget(const SizedBox());
    });

    group('L9 create screen', () {
      Future<List<AiProfileChoice>?> one(RoomRepository _) async => const [
        AiProfileChoice(profileId: 'exec-1', name: 'Claude', cwdLabels: [r'D:\w']),
      ];

      testWidgets('warns when screen protection is missing and holds protection in pairs', (t) async {
        phone(t);
        final h = AiUi();
        await h.online(t);
        PrivacyChannel.missing.value = const {'privacy.setSecure'};
        await t.pumpWidget(h.app(AiRoomCreateScreen(repo: h.repo, loadProfiles: one)));
        await flush(t);
        expect(find.byKey(const ValueKey('privacy-missing')), findsOneWidget);
        expect(PrivacyChannel.secureRequested, isTrue);
        await t.pumpWidget(const SizedBox());
        expect(PrivacyChannel.secureRequested, isFalse);
      });

      testWidgets('no answer for 20 s shows "응답이 없습니다" and does not resend', (t) async {
        phone(t);
        final h = AiUi();
        await h.online(t);
        await t.pumpWidget(h.app(AiRoomCreateScreen(repo: h.repo, loadProfiles: one)));
        await flush(t);
        await t.tap(find.byKey(const ValueKey('ai-profile-0')));
        await t.pump();
        await t.enterText(find.byKey(const ValueKey('ai-create-name')), '작업');
        await t.tap(find.byKey(const ValueKey('ai-create-submit')));
        await flush(t);
        expect(find.byKey(const ValueKey('ai-create-waiting')), findsOneWidget);
        await t.pump(const Duration(seconds: 19));
        expect(find.byKey(const ValueKey('ai-create-no-response')), findsNothing);
        await t.pump(const Duration(seconds: 2));
        expect(find.byKey(const ValueKey('ai-create-no-response')), findsOneWidget);
        expect(find.textContaining('응답이 없습니다'), findsOneWidget);
        expect(h.bridge.ofType('room.create'), hasLength(1));
        await t.pumpWidget(const SizedBox());
      });
    });
  });
}
