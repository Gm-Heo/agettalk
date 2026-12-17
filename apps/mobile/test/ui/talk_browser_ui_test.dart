// 에이전트 브라우저 화면 (§13.9·§13.10): 작업 줄 "브라우저 조작 중 · origin", 누르면 보기 시트(열 때 open,
// 닫을 때 close, 꺼지면 "브라우저 닫힘", 보기만), 저장된 로그인 요청 카드(라벨·주소 둘 다·기간 선택).
import 'dart:convert';
import 'dart:typed_data';

import 'package:agettalk/dev/fake_approval_key_store.dart';
import 'package:agettalk/session/ai_talk_controller.dart';
import 'package:agettalk/session/room_repository.dart';
import 'package:agettalk/ui/screens/ai_talk_screen.dart';
import 'package:agettalk/ui/theme.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/browser_jpeg.dart';
import '../support/fake_bridge.dart';
import '../support/talk_frames.dart';

const epochA = '0123456789abcdef0123456789abcdef';
const requestId = 'bcr-0123456789abcdef0123456789abcdef';

Future<void> flush(WidgetTester t, [int n = 4]) async {
  for (var i = 0; i < n; i++) {
    await t.pump(const Duration(milliseconds: 10));
  }
}

Uint8List jpeg() => browserJpeg(320, 200);

class Ui {
  Ui({bool view = true, bool control = false, bool desktop = false}) {
    connector = FakeConnector(
      historyEpoch: epochA,
      aiGroup: true,
      aiActivity: true,
      extraCaps: [
        if (view) 'browser.view.v1',
        'browser.credential.v1',
        if (control) 'browser.control.v1',
        if (desktop) 'desktop.view.v1',
      ],
    );
    repo = RoomRepository(
      bridgeId: fbBridgeId,
      deviceId: fbDeviceId,
      displayName: 'PC',
      connector: connector,
      approvalKeys: FakeApprovalKeyStore(),
      monotonic: () => now,
      wallClock: () => DateTime.utc(2026, 12, 16),
    );
  }

  late final FakeConnector connector;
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
  }

  Future<void> ev(WidgetTester t, String type, Map<String, Object?> p, {String? crid}) async {
    bridge.event(type, p, roomId: p['roomId'] as String?, crid: crid);
    await flush(t);
  }

  Map<String, Object?> state(String s) => {
    'v': 1,
    'roomId': talkGroup,
    'agentId': agentClaude,
    'state': s,
    if (s != 'off') 'origin': 'https://example.com',
    'tabs': s == 'off' ? 0 : 1,
  };

  Widget app() => MaterialApp(
    theme: buildTheme(Brightness.dark),
    home: AiTalkScreen(repo: repo, roomId: talkGroup),
  );
}

void phone(WidgetTester t) {
  t.view.physicalSize = const Size(1080, 2340);
  t.view.devicePixelRatio = 2.75;
  addTearDown(t.view.reset);
}

void main() {
  controlUiTests();
  testWidgets('the work row shows the browser and opens a view-only sheet', (t) async {
    phone(t);
    final h = Ui();
    await h.online(t);
    await t.pumpWidget(h.app());
    await flush(t);
    expect(find.byKey(const ValueKey('talk-browser-strip')), findsNothing);
    await h.ev(t, 'browser.state', h.state('agent'));
    final row = find.byKey(const ValueKey('talk-browser-row-$agentClaude'));
    expect(row, findsOneWidget);
    expect(find.textContaining('Claude 브라우저 조작 중 · https://example.com'), findsOneWidget);

    await t.tap(row);
    await t.pump();
    await t.pump(const Duration(milliseconds: 400));
    expect(find.byKey(const ValueKey('talk-browser-sheet')), findsOneWidget);
    final open = h.bridge.last('browser.view.open');
    expect(h.bridge.payload(open), {'roomId': talkGroup, 'agentId': agentClaude});
    expect(find.byKey(const ValueKey('talk-browser-waiting')), findsOneWidget);
    expect(find.text('보기만'), findsOneWidget);

    await h.ev(t, 'browser.state', h.state('agent'), crid: h.bridge.crid(open));
    await h.ev(t, 'browser.frame', {
      'v': 1,
      'roomId': talkGroup,
      'agentId': agentClaude,
      'frameId': 1,
      'w': 320,
      'h': 200,
      'jpeg': base64.encode(jpeg()),
      'masked': true,
      'action': {'kind': 'type', 'text': '••••', 'at': '2026-12-16T00:00:00Z'},
    });
    expect(find.byKey(const ValueKey('talk-browser-frame')), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-browser-masked')), findsOneWidget);
    expect(find.text('입력: ••••'), findsOneWidget);

    await h.ev(t, 'browser.state', h.state('off'));
    expect(find.byKey(const ValueKey('talk-browser-off')), findsOneWidget);
    expect(find.text('브라우저 닫힘'), findsOneWidget);

    // Dismissed: the view closes.
    await t.tapAt(const Offset(20, 40));
    await t.pump();
    await t.pump(const Duration(milliseconds: 400));
    expect(find.byKey(const ValueKey('talk-browser-sheet')), findsNothing);
    expect(h.bridge.ofType('browser.view.close').length, 1);
    expect(h.repo.talks.room(talkGroup)!.browserView, isNull);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('nothing from the Bridge for 15 s shows "연결 끊김"', (t) async {
    phone(t);
    final h = Ui();
    await h.online(t);
    await t.pumpWidget(h.app());
    await flush(t);
    await h.ev(t, 'browser.state', h.state('idle'));
    await t.tap(find.byKey(const ValueKey('talk-browser-row-$agentClaude')));
    await t.pump();
    await t.pump(const Duration(milliseconds: 400));
    await h.ev(
      t,
      'browser.state',
      h.state('idle'),
      crid: h.bridge.crid(h.bridge.last('browser.view.open')),
    );
    expect(find.byKey(const ValueKey('talk-browser-stale')), findsNothing);
    h.now += const Duration(seconds: 16);
    await t.pump(const Duration(seconds: 16));
    await flush(t);
    expect(find.byKey(const ValueKey('talk-browser-stale')), findsOneWidget);
    expect(find.text('연결 끊김'), findsOneWidget);
    await t.pumpWidget(const SizedBox());
    await flush(t);
  });

  testWidgets('going to the background closes the view', (t) async {
    phone(t);
    final h = Ui();
    await h.online(t);
    await t.pumpWidget(h.app());
    await flush(t);
    await h.ev(t, 'browser.state', h.state('idle'));
    await t.tap(find.byKey(const ValueKey('talk-browser-row-$agentClaude')));
    await t.pump();
    await t.pump(const Duration(milliseconds: 400));
    expect(h.bridge.ofType('browser.view.open').length, 1);
    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    await t.pump();
    await t.pump(const Duration(milliseconds: 400));
    expect(h.bridge.ofType('browser.view.close').length, 1);
    expect(find.byKey(const ValueKey('talk-browser-sheet')), findsNothing);
    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('an old Bridge (no browser.view.v1) shows no browser row', (t) async {
    phone(t);
    final h = Ui(view: false);
    await h.online(t);
    await t.pumpWidget(h.app());
    await flush(t);
    expect(find.byKey(const ValueKey('talk-browser-strip')), findsNothing);
    expect(find.byKey(const ValueKey('talk-open-desktop-vm')), findsNothing);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('desktop.view.v1: the VM button opens the VM''s view under its pseudo agent', (t) async {
    phone(t);
    // Without the capability: no button (browser view and control alone are not enough).
    final old = Ui(control: true);
    await old.online(t);
    await t.pumpWidget(old.app());
    await flush(t);
    expect(find.byKey(const ValueKey('talk-open-desktop-vm')), findsNothing);
    await t.pumpWidget(const SizedBox());

    final h = Ui(control: true, desktop: true);
    await h.online(t);
    await t.pumpWidget(h.app());
    await flush(t);
    final button = find.byKey(const ValueKey('talk-open-desktop-vm'));
    expect(button, findsOneWidget);
    await t.tap(button);
    await t.pump();
    await t.pump(const Duration(milliseconds: 400));
    expect(find.byKey(const ValueKey('talk-browser-sheet')), findsOneWidget);
    final open = h.bridge.last('browser.view.open');
    expect(h.bridge.payload(open), {'roomId': talkGroup, 'agentId': 'desktop-vm'});
    await h.ev(t, 'browser.state', {
      'v': 1,
      'roomId': talkGroup,
      'agentId': 'desktop-vm',
      'state': 'idle',
      'title': 'Windows 11 VM',
      'tabs': 1,
    }, crid: h.bridge.crid(open));
    expect(find.textContaining('데스크톱 VM'), findsWidgets);
    final vmRow = find.byKey(const ValueKey('talk-browser-row-desktop-vm'));
    expect(h.repo.talks.room(talkGroup)!.browserState('desktop-vm'), isNotNull);
    await t.tapAt(const Offset(20, 40));
    await t.pump();
    await t.pump(const Duration(milliseconds: 400));
    final close = h.bridge.last('browser.view.close');
    expect(h.bridge.ofType('browser.view.close').length, 1);
    // The VM's state only comes while its view is open: its row goes with the view, and the
    // close's answer does not bring it back.
    await t.pump();
    expect(h.repo.talks.room(talkGroup)!.browserState('desktop-vm'), isNull);
    expect(vmRow, findsNothing);
    await h.ev(t, 'browser.state', {
      'v': 1,
      'roomId': talkGroup,
      'agentId': 'desktop-vm',
      'state': 'idle',
      'title': 'Windows 11 VM',
      'tabs': 1,
    }, crid: h.bridge.crid(close));
    expect(vmRow, findsNothing);
    expect(h.repo.talks.room(talkGroup)!.browserState('desktop-vm'), isNull);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('the saved-login card shows the site, both address forms and the scopes', (t) async {
    phone(t);
    final h = Ui();
    await h.online(t);
    await t.pumpWidget(h.app());
    await flush(t);
    await h.ev(t, 'browser.credential.request', {
      'v': 1,
      'roomId': talkGroup,
      'requestId': requestId,
      'agentId': agentClaude,
      'handle': 'claude',
      'laneId': laneClaude,
      'siteId': 'site-0123456789abcdef0123456789abcdef',
      'revision': 1,
      'label': '회사 메일',
      'origins': [
        {'ascii': 'https://xn--9n2bp8q.example', 'unicode': 'https://한국.example'},
      ],
      'scopes': ['session', '1d', '7d', '30d'],
      'createdAtMs': 1797000000000,
    });
    final card = find.byKey(const ValueKey('talk-browser-cred-$requestId'));
    expect(card, findsOneWidget);
    expect(find.text('회사 메일'), findsOneWidget);
    expect(find.text('https://한국.example'), findsOneWidget);
    expect(find.text('https://xn--9n2bp8q.example'), findsOneWidget);
    for (final s in ['session', '1d', '7d', '30d']) {
      expect(find.byKey(ValueKey('talk-browser-cred-scope-$s')), findsOneWidget);
    }
    expect(find.text('승인 (이번 실행만)'), findsOneWidget);
    await t.tap(find.byKey(const ValueKey('talk-browser-cred-scope-30d')));
    await t.pump();
    await t.tap(find.byKey(const ValueKey('talk-browser-cred-approve')));
    await flush(t);
    expect(h.bridge.payload(h.bridge.last('browser.credential.approve')), {
      'roomId': talkGroup,
      'requestId': requestId,
      'scope': '30d',
    });
    expect(find.text('승인 요청 중'), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-open-browser-approvals')), findsOneWidget);
    await t.pumpWidget(const SizedBox());
  });
}

void controlUiTests() {
  testWidgets('조작하기 → tap and drag on the picture, text and keys, 끝내기', (t) async {
    phone(t);
    final h = Ui(control: true);
    await h.online(t);
    await t.pumpWidget(h.app());
    await flush(t);
    await h.ev(t, 'browser.state', h.state('idle'));
    await t.tap(find.byKey(const ValueKey('talk-browser-row-$agentClaude')));
    await t.pump();
    await t.pump(const Duration(milliseconds: 400));
    final open = h.bridge.last('browser.view.open');
    await h.ev(t, 'browser.state', h.state('idle'), crid: h.bridge.crid(open));
    await h.ev(t, 'browser.frame', {
      'v': 1,
      'roomId': talkGroup,
      'agentId': agentClaude,
      'frameId': 1,
      'w': 320,
      'h': 200,
      'jpeg': base64.encode(jpeg()),
      'masked': false,
    });
    // View only until asked: a tap on the picture sends nothing.
    final picture = find.byKey(const ValueKey('talk-browser-frame'));
    await t.tap(picture);
    await flush(t);
    expect(h.bridge.ofType('browser.control.input'), isEmpty);
    expect(find.text('보기만'), findsOneWidget);

    await t.tap(find.byKey(const ValueKey('talk-browser-control-start')));
    await flush(t);
    final start = h.bridge.last('browser.control.start');
    await h.ev(t, 'browser.control', {
      'v': 1,
      'roomId': talkGroup,
      'agentId': agentClaude,
      'active': true,
    }, crid: h.bridge.crid(start));
    expect(find.byKey(const ValueKey('talk-browser-controlling')), findsOneWidget);

    // A tap at the picture's centre is (0.5, 0.5) of the page's view.
    await t.tap(picture);
    await flush(t);
    final tap = h.bridge.payload(h.bridge.last('browser.control.input'));
    expect(tap['kind'], 'tap');
    expect((tap['x']! as num).toDouble(), closeTo(0.5, 0.01));
    expect((tap['y']! as num).toDouble(), closeTo(0.5, 0.01));

    // Dragging up scrolls the page down (the sheet stays).
    await t.drag(picture, const Offset(0, -60));
    await t.pump(const Duration(milliseconds: 200));
    final scroll = h.bridge.ofType('browser.control.input').map(h.bridge.payload).last;
    expect(scroll['kind'], 'scroll');
    expect((scroll['dy']! as num).toDouble(), greaterThan(0));
    expect(find.byKey(const ValueKey('talk-browser-sheet')), findsOneWidget);

    // Text (Korean) and keys.
    await t.enterText(find.byKey(const ValueKey('talk-browser-text')), '안녕하세요');
    await t.tap(find.byKey(const ValueKey('talk-browser-text-send')));
    await flush(t);
    expect(h.bridge.payload(h.bridge.last('browser.control.input')), {
      'roomId': talkGroup,
      'agentId': agentClaude,
      'kind': 'text',
      'text': '안녕하세요',
    });
    // Refused while an agent's call runs: the note shows and the text comes back to the field.
    await h.ev(t, 'error', {
      'code': 'browser.agent_busy',
      'message': 'x',
    }, crid: h.bridge.crid(h.bridge.last('browser.control.input')));
    expect(find.byKey(const ValueKey('talk-browser-control-note')), findsOneWidget);
    expect(
      t.widget<TextField>(find.byKey(const ValueKey('talk-browser-text'))).controller!.text,
      '안녕하세요',
    );
    await t.tap(find.byKey(const ValueKey('talk-browser-key-Enter')));
    await flush(t);
    expect(h.bridge.payload(h.bridge.last('browser.control.input'))['key'], 'Enter');

    await t.tap(find.byKey(const ValueKey('talk-browser-control-end')));
    await flush(t);
    expect(h.bridge.ofType('browser.control.end').length, 1);
    expect(find.text('보기만'), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-browser-control-start')), findsOneWidget);
  });
}
