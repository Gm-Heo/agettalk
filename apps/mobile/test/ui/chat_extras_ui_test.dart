// 채팅 부속 (2026-12-11): 말풍선 길게 눌러 복사(비밀·가린 출력 없음), 실패한 보내기 "재시도"(새 보내기,
// 전달 불명은 먼저 확인, 비밀은 다시 입력), 보낸·받은 시각과 날짜 구분선, 최신 메시지로 내려가기 버튼.
// 단체방(AiTalkScreen)과 1:1 AI 방(AiRoomScreen).
import 'package:agettalk/dev/dev_fake_ai.dart' show aiStatePayload;
import 'package:agettalk/dev/fake_approval_key_store.dart';
import 'package:agettalk/dev/server_frames.dart';
import 'package:agettalk/security/channel_methods.dart';
import 'package:agettalk/security/native_security_channel.dart';
import 'package:agettalk/session/room_repository.dart';
import 'package:agettalk/ui/screens/ai_room_screen.dart';
import 'package:agettalk/ui/screens/ai_talk_screen.dart';
import 'package:agettalk/ui/sensitive_clipboard.dart';
import 'package:agettalk/ui/theme.dart';
import 'package:agettalk/ui/widgets/chat_meta.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/fake_bridge.dart';
import '../support/talk_frames.dart';

const epochA = '0123456789abcdef0123456789abcdef';
const aiRoom = 'room-ai-1';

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

Widget app(Widget home, {bool reduceMotion = false}) => MaterialApp(
  theme: buildTheme(Brightness.dark),
  builder: (context, child) => MediaQuery(
    data: MediaQuery.of(context).copyWith(disableAnimations: reduceMotion),
    child: child!,
  ),
  home: home,
);

/// 클립보드: 네이티브 민감 복사(앱의 단일 경로), 없으면 Flutter 클립보드(`SystemChannels.platform`).
List<String> mockClipboard(WidgetTester t) {
  final copied = <String>[];
  final m = t.binding.defaultBinaryMessenger;
  m.setMockMethodCallHandler(NativeSecurityChannel.methods, (call) async {
    if (call.method == ChannelMethods.clipboardCopySensitive) {
      copied.add((call.arguments as Map)['text'] as String);
    }
    return null;
  });
  addTearDown(() => m.setMockMethodCallHandler(NativeSecurityChannel.methods, null));
  m.setMockMethodCallHandler(SystemChannels.platform, (call) async {
    if (call.method == 'Clipboard.setData') {
      final text = (call.arguments as Map)['text'] as String;
      if (text.isNotEmpty) copied.add(text);
    }
    return null;
  });
  addTearDown(() => m.setMockMethodCallHandler(SystemChannels.platform, null));
  return copied;
}

class TalkUi {
  TalkUi() {
    repo = RoomRepository(
      bridgeId: fbBridgeId,
      deviceId: fbDeviceId,
      displayName: 'PC',
      connector: connector,
      approvalKeys: FakeApprovalKeyStore(),
      monotonic: () => Duration.zero,
      wallClock: () => DateTime.utc(2026, 12, 7),
    );
  }

  final connector = FakeConnector(historyEpoch: epochA, aiGroup: true);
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
        state: 'running',
      ),
    );
  }

  Future<void> ev(
    WidgetTester t,
    String type,
    Map<String, Object?> p, {
    int? seq,
    String? crid,
    DateTime? at,
  }) async {
    bridge.push(
      serverFrame(
        type,
        p,
        roomId: p['roomId'] as String?,
        clientRequestId: crid,
        sequence: seq,
        now: at,
      ),
    );
    await flush(t);
  }

  Future<void> open(WidgetTester t, {bool reduceMotion = true}) async {
    await t.pumpWidget(app(AiTalkScreen(repo: repo, roomId: talkGroup), reduceMotion: reduceMotion));
    await flush(t);
  }

  Future<String> send(WidgetTester t, String text) async {
    await t.enterText(find.byKey(const ValueKey('talk-input')), text);
    await t.pump();
    await t.tap(find.byKey(const ValueKey('talk-send')));
    await flush(t);
    return bridge.crid(bridge.last('message.send'));
  }
}

Map<String, Object?> aiState() => {
  ...aiStatePayload(
    roomId: aiRoom,
    name: 'AI 작업',
    phase: 'active',
    generation: 2,
    sessionId: 'sess-2',
    leaseMine: true,
  ),
  'lease': {'mine': true},
  'inputLocked': false,
  'shell': false,
};

Map<String, Object?> aiOut(String id, String text, {bool masked = false}) => {
  'v': 1,
  'roomId': aiRoom,
  'generation': 2,
  'messageId': id,
  'origin': 'cli',
  'format': 'plain',
  'text': text,
  'confidence': 'normal',
  'truncated': false,
  'masked': masked,
  'screen': false,
};

class AiUi {
  AiUi() {
    repo = RoomRepository(
      bridgeId: fbBridgeId,
      deviceId: fbDeviceId,
      displayName: 'PC',
      connector: connector,
      approvalKeys: FakeApprovalKeyStore(),
      monotonic: () => Duration.zero,
      wallClock: () => DateTime.utc(2026, 12, 7),
    );
  }

  final connector = FakeConnector(historyEpoch: epochA);
  late final RoomRepository repo;
  FakeConnection get bridge => connector.current;

  Future<void> online(WidgetTester t) async {
    await repo.connect();
    await flush(t);
    bridge.event('room.list.result', {
      'rooms': [aiState()],
    }, crid: bridge.crid(bridge.last('room.list')));
    await flush(t);
    bridge.event('sync.complete', {
      'sequence': 0,
      'historyEpoch': epochA,
      'historyUnavailable': <String>[],
    }, crid: bridge.crid(bridge.last('sync.request')));
    await flush(t);
  }

  Future<void> live(WidgetTester t, String type, Map<String, Object?> p, {int? seq, String? crid, DateTime? at}) async {
    bridge.push(
      serverFrame(type, p, roomId: aiRoom, clientRequestId: crid, sequence: seq, now: at),
    );
    await flush(t);
  }

  Future<void> open(WidgetTester t) async {
    await t.pumpWidget(app(AiRoomScreen(repo: repo, roomId: aiRoom), reduceMotion: true));
    await flush(t);
  }

  Future<String> send(WidgetTester t, String text) async {
    await t.enterText(find.byKey(const ValueKey('ai-input')), text);
    await t.pump();
    await t.tap(find.byKey(const ValueKey('ai-send')));
    await flush(t);
    return bridge.crid(bridge.last('message.send'));
  }
}

Future<void> longPress(WidgetTester t, Finder f) async {
  await t.longPress(f);
  await t.pump();
  await t.pump(const Duration(milliseconds: 300));
}

/// 뒤집힌 타임라인의 스크롤 위치(0 = 가장 새로운 메시지).
double offsetOf(WidgetTester t, String listKey) => t
    .state<ScrollableState>(
      find.descendant(of: find.byKey(ValueKey(listKey)), matching: find.byType(Scrollable)).first,
    )
    .position
    .pixels;

final jumpButton = find.byKey(const ValueKey('jump-latest'));

void main() {
  group('group chat', () {
    testWidgets('long-press copies my text and the raw Markdown of a reply', (t) async {
      phone(t);
      final copied = mockClipboard(t);
      final h = TalkUi();
      await h.online(t);
      await h.open(t);
      await h.send(t, '@claude hi there');
      await h.ev(t, 'message.output', laneOutput('o1', '## Plan\n**bold** step'), seq: 2);

      await longPress(t, find.text('@claude hi there'));
      expect(find.text('복사'), findsOneWidget);
      await t.tap(find.text('복사'));
      await t.pump();
      await t.pump(const Duration(milliseconds: 500));
      expect(copied.last, '@claude hi there');
      expect(find.text('복사했습니다'), findsOneWidget);

      await longPress(t, find.text('Plan'));
      await t.tap(find.text('복사'));
      await t.pump();
      await t.pump(const Duration(milliseconds: 500));
      expect(copied.last, '## Plan\n**bold** step', reason: 'the raw Markdown, not the rendered text');
      await SensitiveClipboard.clearIfOwned();
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('secret and masked messages offer no copy', (t) async {
      phone(t);
      mockClipboard(t);
      final h = TalkUi();
      await h.online(t);
      await h.open(t);
      await h.ev(t, 'message.user', groupUser(deviceId: fbDeviceId, clientRequestId: 'c-secret', text: null), seq: 1);
      await h.ev(t, 'message.output', {...laneOutput('o1', 'token ****'), 'masked': true}, seq: 2);
      await longPress(t, find.text('비밀 입력 (값은 표시하지 않음)'));
      expect(find.text('복사'), findsNothing);
      await longPress(t, find.text('token ****'));
      expect(find.text('복사'), findsNothing);
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('a failed send shows 재시도; tapping it sends the same text as a new send', (t) async {
      phone(t);
      final h = TalkUi();
      await h.online(t);
      await h.open(t);
      final crid = await h.send(t, '@claude hi');
      await h.ev(t, 'error', {'code': 'room.busy', 'message': 'x'}, crid: crid);
      expect(find.byKey(const ValueKey('delivery-failed')), findsOneWidget);
      final retry = find.byKey(ValueKey('talk-retry-$crid'));
      expect(retry, findsOneWidget);
      await t.tap(retry);
      await flush(t);
      final sends = h.bridge.ofType('message.send');
      expect(sends, hasLength(2));
      expect(h.bridge.payload(sends.last)['text'], '@claude hi');
      expect(h.bridge.crid(sends.last), isNot(crid), reason: 'a new send');
      expect(retry, findsNothing);
      expect(find.text('다시 보냄'), findsOneWidget);
      expect(find.byKey(const ValueKey('talk-typing-$agentClaude')), findsOneWidget, reason: 'dots again');
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('one agent delivery_unknown: confirm first, then resend to that agent only', (t) async {
      phone(t);
      final h = TalkUi();
      await h.online(t);
      await h.open(t);
      final crid = await h.send(t, '@claude @codex hello');
      await h.ev(
        t,
        'message.user',
        groupUser(
          deviceId: fbDeviceId,
          clientRequestId: crid,
          text: '@claude @codex hello',
          targets: const [agentClaude, agentCodex],
          tokens: const ['@claude', '@codex'],
        ),
        seq: 1,
      );
      await h.ev(t, 'message.delivery', groupDelivery(), seq: 2);
      await h.ev(t, 'message.delivery', groupDelivery(agentId: agentCodex, state: 'delivery_unknown'), seq: 3);
      expect(find.byKey(ValueKey('talk-retry-$crid-$agentClaude')), findsNothing);
      final retry = find.byKey(ValueKey('talk-retry-$crid-$agentCodex'));
      expect(retry, findsOneWidget);

      await t.tap(retry);
      await flush(t);
      expect(find.text('이미 전달됐을 수 있습니다. 다시 보낼까요?'), findsOneWidget);
      await t.tap(find.text('취소'));
      await flush(t);
      expect(h.bridge.ofType('message.send'), hasLength(1), reason: 'cancel sends nothing');

      await t.tap(retry);
      await flush(t);
      await t.tap(find.byKey(const ValueKey('chat-resend-confirm')));
      await flush(t);
      final sends = h.bridge.ofType('message.send');
      expect(sends, hasLength(2));
      expect(h.bridge.payload(sends.last)['text'], '@codex hello');
      expect(find.text('다시 보냄 · Codex'), findsOneWidget);
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('a failed secret has no retry, only "다시 입력해 주세요"', (t) async {
      phone(t);
      final h = TalkUi();
      await h.online(t);
      await h.open(t);
      await h.ev(t, 'message.user', groupUser(deviceId: fbDeviceId, clientRequestId: 'c-secret', text: null), seq: 1);
      await h.ev(t, 'message.delivery', groupDelivery(state: 'failed'), seq: 2);
      expect(find.byKey(const ValueKey('delivery-failed')), findsOneWidget);
      expect(find.byKey(const ValueKey('talk-retry-secret')), findsOneWidget);
      expect(find.text('다시 입력해 주세요'), findsOneWidget);
      expect(find.textContaining('재시도'), findsNothing);
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('retry is disabled while offline', (t) async {
      phone(t);
      final h = TalkUi();
      await h.online(t);
      await h.open(t);
      final crid = await h.send(t, '@claude hi');
      await h.ev(t, 'error', {'code': 'room.busy', 'message': 'x'}, crid: crid);
      h.bridge.drop();
      await flush(t);
      final b = t.widget<TextButton>(
        find.descendant(of: find.byKey(ValueKey('talk-retry-$crid')), matching: find.byType(TextButton)),
      );
      expect(b.onPressed, isNull);
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('times under bubbles and a date divider when the day changes', (t) async {
      phone(t);
      final h = TalkUi();
      await h.online(t);
      await h.open(t);
      final d1 = DateTime.utc(2026, 12, 10, 3, 4);
      final d2 = DateTime.utc(2026, 12, 11, 5, 6);
      await h.ev(t, 'message.output', laneOutput('o1', 'yesterday'), seq: 1, at: d1);
      await h.ev(t, 'message.output', laneOutput('o2', 'today'), seq: 2, at: d2);
      expect(find.text(chatClock(d1)), findsOneWidget);
      expect(find.text(chatClock(d2)), findsOneWidget);
      expect(find.text(chatDayLabel(d1)), findsOneWidget);
      expect(find.text(chatDayLabel(d2)), findsOneWidget);
      expect(find.byType(ChatDayDivider), findsNWidgets(2));
      // 내 메시지는 보낸 시각.
      await h.send(t, '@claude hi');
      expect(find.text(chatClock(DateTime.utc(2026, 12, 7))), findsOneWidget);
      expect(chatDayLabel(DateTime(2026, 12, 11)), '2026년 12월 11일 (금)');
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('jump to latest: shows when scrolled up, counts new messages, tap and send go to the bottom', (t) async {
      phone(t);
      final h = TalkUi();
      await h.online(t);
      await h.open(t, reduceMotion: false);
      for (var i = 0; i < 30; i++) {
        await h.ev(t, 'message.output', laneOutput('o$i', 'line $i\nmore\nmore'), seq: i + 1);
      }
      expect(jumpButton, findsNothing);
      await t.drag(find.byKey(const ValueKey('talk-timeline')), const Offset(0, 900));
      await t.pump(const Duration(seconds: 1));
      expect(offsetOf(t, 'talk-timeline'), greaterThan(200));
      expect(jumpButton, findsOneWidget);

      await h.ev(t, 'message.output', laneOutput('new', 'fresh'), seq: 40);
      await t.pump();
      expect(find.byKey(const ValueKey('jump-latest-unread')), findsOneWidget);
      expect(offsetOf(t, 'talk-timeline'), greaterThan(200), reason: 'no yank while reading history');

      await t.tap(jumpButton);
      await t.pump();
      await t.pump(const Duration(seconds: 1));
      expect(offsetOf(t, 'talk-timeline'), 0);
      expect(jumpButton, findsNothing);

      // 위로 올라가 있을 때 보내면 맨 아래로.
      await t.enterText(find.byKey(const ValueKey('talk-input')), '@claude go');
      await t.pump();
      await t.drag(find.byKey(const ValueKey('talk-timeline')), const Offset(0, 900));
      await t.pump(const Duration(seconds: 1));
      expect(jumpButton, findsOneWidget);
      await t.tap(find.byKey(const ValueKey('talk-send')));
      await t.pump(const Duration(milliseconds: 100));
      expect(offsetOf(t, 'talk-timeline'), 0);

      // 입력창을 누르면(포커스) 맨 아래로.
      await t.drag(find.byKey(const ValueKey('talk-timeline')), const Offset(0, 900));
      await t.pump(const Duration(seconds: 1));
      expect(offsetOf(t, 'talk-timeline'), greaterThan(200));
      await t.tap(find.byKey(const ValueKey('talk-input')));
      await t.pump(const Duration(milliseconds: 100));
      expect(offsetOf(t, 'talk-timeline'), 0);
      await t.pumpWidget(const SizedBox());
    });
  });

  group('1:1 AI room', () {
    testWidgets('long-press copies a reply; masked output and secrets offer no copy', (t) async {
      phone(t);
      final copied = mockClipboard(t);
      final h = AiUi();
      await h.online(t);
      await h.open(t);
      await h.live(t, 'message.output', aiOut('o1', 'plain answer'), seq: 1);
      await h.live(t, 'message.output', aiOut('o2', 'pw ****', masked: true), seq: 2);
      await longPress(t, find.text('plain answer'));
      await t.tap(find.text('복사'));
      await t.pump();
      await t.pump(const Duration(milliseconds: 500));
      expect(copied.last, 'plain answer');
      expect(find.text('복사했습니다'), findsOneWidget);
      await longPress(t, find.text('pw ****'));
      expect(find.text('복사'), findsNothing);
      await SensitiveClipboard.clearIfOwned();
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('failed send: 재시도 sends again as a new send; delivery_unknown asks first', (t) async {
      phone(t);
      final h = AiUi();
      await h.online(t);
      await h.open(t);
      final crid = await h.send(t, 'ls');
      await h.live(t, 'error', {'code': 'room.busy', 'message': 'x'}, crid: crid);
      await t.ensureVisible(find.byKey(const ValueKey('ai-resend')));
      await t.tap(find.byKey(const ValueKey('ai-resend')));
      await flush(t);
      var sends = h.bridge.ofType('message.send');
      expect(sends, hasLength(2));
      expect(h.bridge.payload(sends.last)['text'], 'ls');
      expect(h.bridge.crid(sends.last), isNot(crid));
      expect(find.byKey(const ValueKey('ai-resent')), findsOneWidget);
      expect(find.byKey(const ValueKey('ai-pending')), findsOneWidget, reason: 'dots again');

      // 연결이 끊겨 결과를 모르는 메시지: 확인을 받고 보낸다.
      h.bridge.drop();
      await flush(t);
      await h.online(t);
      final unknown = find.byKey(const ValueKey('ai-resend'));
      expect(unknown, findsOneWidget);
      await t.ensureVisible(unknown);
      await t.tap(unknown);
      await flush(t);
      expect(find.text('이미 전달됐을 수 있습니다. 다시 보낼까요?'), findsOneWidget);
      await t.tap(find.byKey(const ValueKey('chat-resend-confirm')));
      await flush(t);
      sends = h.bridge.ofType('message.send');
      expect(sends, hasLength(1));
      expect(h.bridge.payload(sends.single)['text'], 'ls');
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('a failed secret shows "다시 입력해 주세요" and no retry', (t) async {
      phone(t);
      final h = AiUi();
      await h.online(t);
      await h.open(t);
      await t.tap(find.byKey(const ValueKey('ai-secret-toggle')));
      await t.pump();
      await t.enterText(find.byKey(const ValueKey('ai-secret-field')), 'hunter2');
      await t.pump();
      await t.tap(find.byKey(const ValueKey('ai-send')));
      await flush(t);
      final crid = h.bridge.crid(h.bridge.last('message.send'));
      await h.live(t, 'error', {'code': 'room.busy', 'message': 'x'}, crid: crid);
      expect(find.byKey(const ValueKey('ai-resend-secret')), findsOneWidget);
      expect(find.byKey(const ValueKey('ai-resend')), findsNothing);
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('times, a date divider and "전체 대화 복사" without secrets', (t) async {
      phone(t);
      final copied = mockClipboard(t);
      final h = AiUi();
      await h.online(t);
      await h.open(t);
      final d1 = DateTime.utc(2026, 12, 10, 3, 4);
      final d2 = DateTime.utc(2026, 12, 11, 5, 6);
      await h.live(t, 'message.output', aiOut('o1', 'first'), seq: 1, at: d1);
      await h.live(t, 'message.output', aiOut('o2', 'second'), seq: 2, at: d2);
      await h.live(
        t,
        'message.user',
        {
          'v': 1,
          'roomId': aiRoom,
          'messageId': 'u-9',
          'deviceId': fbDeviceId,
          'clientRequestId': 'c-9',
          'redacted': true,
        },
        seq: 3,
        at: d2,
      );
      expect(find.text(chatDayLabel(d1)), findsOneWidget);
      expect(find.text(chatDayLabel(d2)), findsOneWidget);
      expect(find.text(chatClock(d1)), findsOneWidget);

      await t.tap(find.byKey(const ValueKey('ai-room-menu')));
      await flush(t, 30);
      await t.tap(find.byKey(const ValueKey('ai-copy-all')));
      await flush(t, 30);
      expect(copied.last, '[${chatClock(d1)}] CLI: first\n[${chatClock(d2)}] CLI: second');
      await SensitiveClipboard.clearIfOwned();
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('jump to latest: shows when scrolled up; tap goes to the bottom', (t) async {
      phone(t);
      final h = AiUi();
      await h.online(t);
      await h.open(t);
      for (var i = 0; i < 30; i++) {
        await h.live(t, 'message.output', aiOut('o$i', 'line $i\nmore\nmore'), seq: i + 1);
      }
      await t.drag(find.byKey(const ValueKey('ai-chat-list')), const Offset(0, 900));
      await t.pump(const Duration(seconds: 1));
      expect(jumpButton, findsOneWidget);
      await t.tap(jumpButton);
      await t.pump();
      await t.pump(const Duration(seconds: 1));
      expect(offsetOf(t, 'ai-chat-list'), 0);
      expect(jumpButton, findsNothing);
      await t.pumpWidget(const SizedBox());
    });
  });
}
