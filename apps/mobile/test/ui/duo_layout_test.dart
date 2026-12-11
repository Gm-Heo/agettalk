// 루트 레이아웃(lib/ui/layout/duo_layout.dart): 컷아웃 inset, 넓은 화면의 사이드바·두 영역, 좁은 화면 유지.
// iOS 전용 경로(duo_rail_kit 시스템 가장자리, duo_kit 접힘)는 실행하지 않는다(Mac·실기기 필요).
import 'dart:ui' show DisplayFeature, DisplayFeatureState, DisplayFeatureType;

import 'package:agettalk/dev/fake_approval_key_store.dart';
import 'package:agettalk/session/room_repository.dart';
import 'package:agettalk/ui/layout/duo_layout.dart';
import 'package:agettalk/ui/screens/ai_talk_screen.dart';
import 'package:agettalk/ui/screens/room_list_screen.dart';
import 'package:agettalk/ui/screens/room_screen.dart';
import 'package:agettalk/ui/theme.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/fake_bridge.dart';
import '../support/talk_frames.dart';

const _probe = ValueKey('probe');

DisplayFeature _cutout(Rect r) =>
    DisplayFeature(bounds: r, type: DisplayFeatureType.cutout, state: DisplayFeatureState.unknown);

DisplayFeature _hinge(Rect r) =>
    DisplayFeature(bounds: r, type: DisplayFeatureType.hinge, state: DisplayFeatureState.postureFlat);

void _view(WidgetTester t, Size size, {List<DisplayFeature> features = const [], FakeViewPadding? padding}) {
  t.view.physicalSize = size;
  t.view.devicePixelRatio = 1;
  t.view.displayFeatures = features;
  if (padding != null) t.view.padding = padding;
  addTearDown(t.view.reset);
}

Widget _app(Widget home) => MaterialApp(
  theme: buildTheme(Brightness.dark),
  builder: (context, child) => DuoLayout(child: child!),
  home: home,
);

Future<RoomRepository> _repo(WidgetTester t) async {
  final connector = FakeConnector();
  final repo = RoomRepository(
    bridgeId: fbBridgeId,
    deviceId: fbDeviceId,
    displayName: 'PC',
    connector: connector,
    approvalKeys: FakeApprovalKeyStore(),
    monotonic: () => Duration.zero,
  );
  await repo.connect();
  for (var i = 0; i < 4; i++) {
    await t.pump(const Duration(milliseconds: 10));
  }
  connector.current.event('room.list.result', {
    'rooms': [roomStatePayload()],
  }, crid: connector.current.crid(connector.current.last('room.list')));
  for (var i = 0; i < 4; i++) {
    await t.pump(const Duration(milliseconds: 10));
  }
  addTearDown(repo.dispose);
  return repo;
}

void main() {
  group('cutout and system insets', () {
    testWidgets('content ends before a cutout on the right edge', (t) async {
      _view(t, const Size(400, 800), features: [_cutout(const Rect.fromLTWH(340, 300, 60, 120))]);
      await t.pumpWidget(_app(const Scaffold(body: Align(alignment: Alignment.centerRight, child: SizedBox(key: _probe, width: 50, height: 50)))));
      expect(t.getTopRight(find.byKey(_probe)).dx, lessThanOrEqualTo(340));
    });

    testWidgets('content starts after a cutout on the left edge', (t) async {
      _view(t, const Size(400, 800), features: [_cutout(const Rect.fromLTWH(0, 300, 48, 120))]);
      await t.pumpWidget(_app(const Scaffold(body: Align(alignment: Alignment.centerLeft, child: SizedBox(key: _probe, width: 50, height: 50)))));
      expect(t.getTopLeft(find.byKey(_probe)).dx, greaterThanOrEqualTo(48));
    });

    testWidgets('system padding and a cutout on the same edge are not added twice', (t) async {
      _view(
        t,
        const Size(400, 800),
        features: [_cutout(const Rect.fromLTWH(0, 300, 30, 120))],
        padding: FakeViewPadding(left: 30),
      );
      await t.pumpWidget(_app(const Scaffold(body: Align(alignment: Alignment.centerLeft, child: SizedBox(key: _probe, width: 50, height: 50)))));
      expect(t.getTopLeft(find.byKey(_probe)).dx, 30);
    });

    testWidgets('no cutout: nothing changes', (t) async {
      _view(t, const Size(400, 800));
      await t.pumpWidget(_app(const Scaffold(body: Align(alignment: Alignment.centerLeft, child: SizedBox(key: _probe, width: 50, height: 50)))));
      expect(t.getTopLeft(find.byKey(_probe)).dx, 0);
    });

    test('cutoutInsets only counts cutouts touching an edge', () {
      const size = Size(400, 800);
      expect(cutoutInsets(size, [_cutout(const Rect.fromLTWH(100, 100, 50, 50))]), EdgeInsets.zero);
      expect(cutoutInsets(size, [_hinge(const Rect.fromLTWH(390, 0, 10, 800))]), EdgeInsets.zero);
      expect(cutoutInsets(size, [_cutout(const Rect.fromLTWH(150, 0, 100, 30))]), const EdgeInsets.only(top: 30));
      expect(cutoutInsets(size, [_cutout(const Rect.fromLTWH(340, 300, 60, 100))]), const EdgeInsets.only(right: 60));
    });
  });

  group('room list layout', () {
    testWidgets('wide: no FAB, the sidebar holds "SSH·DB 방 만들기", tapping a room opens the second pane', (t) async {
      _view(t, const Size(1000, 700));
      final repo = await _repo(t);
      await t.pumpWidget(_app(RoomListScreen(repo: repo)));
      await t.pump(const Duration(milliseconds: 50));
      await t.pump(const Duration(milliseconds: 50));

      expect(find.byType(FloatingActionButton), findsNothing);
      expect(find.byKey(const ValueKey('app-rail')), findsOneWidget);
      expect(find.descendant(of: find.byKey(const ValueKey('app-rail')), matching: find.text('SSH·DB 방 만들기')), findsOneWidget);
      expect(find.text('SSH·DB 방 만들기'), findsOneWidget);
      expect(find.byKey(const ValueKey('room-create')), findsOneWidget);
      expect(find.byKey(const ValueKey('detail-empty')), findsOneWidget);
      // 빈 상세 칸 글자는 앱 글꼴이다: Flutter 기본(빨간 글자·노란 이중 밑줄)이 아니다.
      for (final text in ['방을 선택하세요']) {
        final el = t.element(find.descendant(
          of: find.byKey(const ValueKey('detail-empty')),
          matching: find.textContaining(text, findRichText: true),
        ).first);
        final style = DefaultTextStyle.of(el).style;
        expect(style.decoration, isNot(TextDecoration.underline));
        expect(style.color, isNot(const Color(0xD0FF0000)));
      }

      await t.tap(find.byKey(const ValueKey('room-tile-room-1')));
      await t.pump(const Duration(milliseconds: 50));
      await t.pump(const Duration(milliseconds: 300));
      expect(find.byType(RoomScreen), findsOneWidget);
      expect(find.byKey(const ValueKey('detail-empty')), findsNothing);
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('wide: an AI talk room opens in the second pane, the list stays, back clears the pane', (t) async {
      _view(t, const Size(1000, 700));
      const epoch = '0123456789abcdef0123456789abcdef';
      final connector = FakeConnector(historyEpoch: epoch, aiGroup: true);
      final repo = RoomRepository(
        bridgeId: fbBridgeId,
        deviceId: fbDeviceId,
        displayName: 'PC',
        connector: connector,
        approvalKeys: FakeApprovalKeyStore(),
        monotonic: () => Duration.zero,
        wallClock: () => DateTime.utc(2026, 12, 7),
      );
      addTearDown(repo.dispose);
      Future<void> flush() async {
        for (var i = 0; i < 4; i++) {
          await t.pump(const Duration(milliseconds: 10));
        }
      }

      await repo.connect();
      await flush();
      final bridge = connector.current;
      bridge.event('room.list.result', {
        'rooms': [groupState(), roomStatePayload()],
      }, crid: bridge.crid(bridge.last('room.list')));
      await flush();
      bridge.event('sync.complete', {
        'sequence': 0,
        'historyEpoch': epoch,
        'historyUnavailable': <String>[],
      }, crid: bridge.crid(bridge.last('sync.request')));
      await flush();

      await t.pumpWidget(_app(RoomListScreen(repo: repo)));
      await t.pump(const Duration(milliseconds: 50));
      await t.pump(const Duration(milliseconds: 50));
      const tileKey = ValueKey('ai-talk-tile-$talkGroup');
      expect(find.byKey(tileKey), findsOneWidget);
      expect(find.byKey(const ValueKey('detail-empty')), findsOneWidget);

      await t.tap(find.byKey(tileKey));
      await t.pump(const Duration(milliseconds: 50));
      await t.pump(const Duration(milliseconds: 300));
      // 대화는 둘째 영역(오른쪽)에 열리고, 목록은 첫 영역에 그대로 있다.
      expect(find.byType(AiTalkScreen), findsOneWidget);
      expect(find.byKey(const ValueKey('detail-empty')), findsNothing);
      expect(find.byType(RoomListScreen), findsOneWidget);
      expect(find.byKey(tileKey), findsOneWidget);
      final listRight = t.getTopRight(find.byKey(tileKey)).dx;
      expect(t.getTopLeft(find.byType(AiTalkScreen)).dx, greaterThanOrEqualTo(listRight));
      // 목록에서 열린 방이 강조된다.
      final tileMaterial = t.widget<Material>(
        find.ancestor(of: find.byKey(tileKey), matching: find.byType(Material)).first,
      );
      expect(tileMaterial.type, MaterialType.canvas);

      // 뒤로 가기: 목록은 남고 둘째 영역만 비운다.
      await t.binding.handlePopRoute();
      await t.pump(const Duration(milliseconds: 50));
      await t.pump(const Duration(milliseconds: 300));
      expect(find.byType(AiTalkScreen), findsNothing);
      expect(find.byKey(const ValueKey('detail-empty')), findsOneWidget);
      expect(find.byType(RoomListScreen), findsOneWidget);
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('a hinge splits into two panes; the sidebar stays on the first side', (t) async {
      _view(t, const Size(900, 700), features: [_hinge(const Rect.fromLTWH(440, 0, 20, 700))]);
      final repo = await _repo(t);
      await t.pumpWidget(_app(RoomListScreen(repo: repo)));
      await t.pump(const Duration(milliseconds: 50));
      await t.pump(const Duration(milliseconds: 50));
      expect(find.byType(FloatingActionButton), findsNothing);
      expect(find.byKey(const ValueKey('detail-empty')), findsOneWidget);
      // 둘째 영역은 힌지 오른쪽에 있다.
      expect(t.getTopLeft(find.byKey(const ValueKey('detail-empty'))).dx, greaterThanOrEqualTo(460));
      expect(t.getTopRight(find.byKey(const ValueKey('room-tile-room-1'))).dx, lessThanOrEqualTo(440));
      await t.pumpWidget(const SizedBox());
    });

    testWidgets('narrow phone: "새 채팅" floating button, SSH·DB in the menu, no sidebar', (t) async {
      _view(t, const Size(400, 800));
      final repo = await _repo(t);
      await t.pumpWidget(_app(RoomListScreen(repo: repo)));
      await t.pump(const Duration(milliseconds: 50));
      expect(find.byType(FloatingActionButton), findsOneWidget);
      expect(find.byKey(const ValueKey('talk-new-chat')), findsOneWidget);
      expect(find.text('새 채팅'), findsOneWidget);
      // SSH·DB 방 만들기는 메뉴 안에만 있다.
      expect(find.byKey(const ValueKey('room-create')), findsNothing);
      await t.tap(find.byTooltip('메뉴'));
      await t.pump();
      await t.pump(const Duration(milliseconds: 300));
      expect(find.byKey(const ValueKey('room-create')), findsOneWidget);
      expect(find.text('SSH·DB 방 만들기'), findsOneWidget);
      await t.tapAt(const Offset(10, 790));
      await t.pump();
      await t.pump(const Duration(milliseconds: 300));
      expect(find.byKey(const ValueKey('app-rail')), findsNothing);
      expect(find.byKey(const ValueKey('detail-empty')), findsNothing);
      // 새로고침·메뉴는 앱 바에 그대로 있다.
      expect(find.byIcon(Icons.refresh), findsOneWidget);
      await t.pumpWidget(const SizedBox());
    });
  });
}
