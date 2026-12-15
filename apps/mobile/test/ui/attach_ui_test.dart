// 첨부 화면(docs/design/attachments.md §6): + 버튼 상태, 시트, 칩, 보내기는 모든 칩이 끝난 뒤에만,
// 말풍선의 격자.
import 'dart:io';

import 'package:agettalk/dev/fake_approval_key_store.dart';
import 'package:agettalk/protocol/protocol.dart';
import 'package:agettalk/session/room_repository.dart';
import 'package:agettalk/session/talk_uploads.dart';
import 'package:agettalk/ui/attach_picker.dart';
import 'package:agettalk/ui/screens/ai_talk_screen.dart';
import 'package:agettalk/ui/theme.dart';
import 'package:agettalk/ui/widgets/attach_strip.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/fake_bridge.dart';
import '../support/talk_frames.dart';

const epochA = '0123456789abcdef0123456789abcdef';

Future<void> flush(WidgetTester t, [int n = 4]) async {
  for (var i = 0; i < n; i++) {
    await t.pump(const Duration(milliseconds: 10));
  }
}

/// 시트 열기·닫기(화면에 계속 도는 표시가 있어 pumpAndSettle 은 끝나지 않는다).
Future<void> settle(WidgetTester t) async {
  await t.pump(const Duration(milliseconds: 50));
  await t.pump(const Duration(milliseconds: 400));
  await flush(t);
}

/// 고른 것을 메모리 파일로 돌려주는 가짜 고르기 창.
class FakePicker implements TalkAttachPicker {
  List<TalkPicked> next = const [];
  final List<int> limits = [];

  @override
  Future<List<TalkPicked>> camera() async => next;

  @override
  Future<List<TalkPicked>> library({required int limit}) async {
    limits.add(limit);
    return next;
  }

  @override
  Future<List<TalkPicked>> files() async => next;

  bool clipboardImage = false;

  @override
  Future<bool> hasClipboardImage() async => clipboardImage;

  @override
  Future<List<TalkPicked>> paste() async => next;

  @override
  Future<TalkAttachDraft> prepare(TalkPicked p, TalkAttachKind kind) async => TalkAttachDraft(
    kind: kind,
    name: p.name,
    source: MemoryAttachSource(Uint8List(p.length)),
    textType: kind == TalkAttachKind.text ? talkTextTypeOf(p.name) : null,
  );
}

TalkPicked picked(String name, int n) =>
    TalkPicked(path: '/cache/$name', name: name, length: n, from: TalkPickFrom.files);

class Ui {
  Ui() {
    repo = RoomRepository(
      bridgeId: fbBridgeId,
      deviceId: fbDeviceId,
      displayName: 'PC',
      connector: connector,
      approvalKeys: FakeApprovalKeyStore(),
      monotonic: () => Duration.zero,
      wallClock: () => DateTime.utc(2026, 12, 14),
    );
  }

  final connector = FakeConnector(historyEpoch: epochA, aiGroup: true);
  final picker = FakePicker();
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

  Widget app() => MaterialApp(
    theme: buildTheme(Brightness.dark),
    home: AiTalkScreen(repo: repo, roomId: talkGroup, picker: picker),
  );

  /// + → 시트에서 [from] 을 누른다.
  Future<void> attach(WidgetTester t, TalkPickFrom from) async {
    await t.tap(find.byKey(const ValueKey('talk-attach')));
    await settle(t);
    await t.tap(find.byKey(ValueKey('talk-attach-${from.name}')));
    await settle(t);
  }

  /// 지금 올리는 칩을 Bridge 가 끝까지 받는다.
  Future<void> finish(WidgetTester t, String uploadId, int n) async {
    await ev(t, 'attach.ready', {
      'v': 1,
      'roomId': talkGroup,
      'uploadId': uploadId,
      'partBytes': 131072,
      'received': 0,
    }, crid: bridge.crid(bridge.last('attach.begin')));
    await ev(t, 'attach.ack', {'v': 1, 'uploadId': uploadId, 'received': n});
    await ev(t, 'attach.done', {
      'v': 1,
      'uploadId': uploadId,
      'kind': 'pdf',
      'mime': 'application/pdf',
      'bytes': n,
      'sha256': 'sha256:${'0' * 64}',
    });
  }
}

void phone(WidgetTester t) {
  t.view.physicalSize = const Size(1080, 2340);
  t.view.devicePixelRatio = 2.75;
  addTearDown(t.view.reset);
}

IconButton sendButton(WidgetTester t) =>
    t.widget<IconButton>(find.byKey(const ValueKey('talk-send')));

void main() {
  setUp(resetTalkAttachPrivacyNote);

  testWidgets('send_waits_for_uploads: send is enabled only when every chip is done', (t) async {
    phone(t);
    final h = Ui();
    await h.online(t);
    await t.pumpWidget(h.app());
    await flush(t);
    h.picker.next = [picked('notes.pdf', 10)];
    await h.attach(t, TalkPickFrom.files);
    await flush(t);
    expect(find.byKey(const ValueKey('talk-attach-strip')), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-attach-uploading')), findsOneWidget);
    expect(sendButton(t).onPressed, isNull, reason: 'still uploading');
    await t.enterText(find.byKey(const ValueKey('talk-input')), 'see this');
    await flush(t);
    expect(sendButton(t).onPressed, isNull, reason: 'text does not bypass the wait');
    await h.finish(t, 'att-1', 10);
    expect(find.byKey(const ValueKey('talk-attach-uploading')), findsNothing);
    expect(sendButton(t).onPressed, isNotNull);
    await t.tap(find.byKey(const ValueKey('talk-send')));
    await flush(t);
    final send = h.bridge.payload(h.bridge.last('message.send'));
    expect(send['attachments'], ['att-1']);
    expect(send['text'], 'see this');
    expect(find.byKey(const ValueKey('talk-attach-strip')), findsNothing);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('attachments alone can be sent; commands with attachments are refused', (t) async {
    phone(t);
    final h = Ui();
    await h.online(t);
    await t.pumpWidget(h.app());
    await flush(t);
    h.picker.next = [picked('notes.pdf', 10)];
    await h.attach(t, TalkPickFrom.files);
    await flush(t);
    await h.finish(t, 'att-1', 10);
    await t.enterText(find.byKey(const ValueKey('talk-input')), '/compact');
    await flush(t);
    await t.tap(find.byKey(const ValueKey('talk-send')));
    await flush(t);
    expect(h.bridge.ofType('message.send'), isEmpty);
    expect(find.text(talkAttachErrorLabel('attach.with_command')), findsOneWidget);
    await t.enterText(find.byKey(const ValueKey('talk-input')), '');
    await flush(t);
    expect(sendButton(t).onPressed, isNotNull);
    await t.tap(find.byKey(const ValueKey('talk-send')));
    await flush(t);
    expect(h.bridge.payload(h.bridge.last('message.send'))['text'], '');
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('text over 12 KiB with attachments shows the limit and cannot be sent', (t) async {
    phone(t);
    final h = Ui();
    await h.online(t);
    await t.pumpWidget(h.app());
    await flush(t);
    h.picker.next = [picked('notes.pdf', 10)];
    await h.attach(t, TalkPickFrom.files);
    await flush(t);
    await h.finish(t, 'att-1', 10);
    await t.enterText(find.byKey(const ValueKey('talk-input')), 'a' * 12289);
    await flush(t);
    expect(find.byKey(const ValueKey('talk-attach-text-too-long')), findsOneWidget);
    expect(find.text(talkAttachTextTooLong), findsOneWidget);
    expect(sendButton(t).onPressed, isNull);
    await t.enterText(find.byKey(const ValueKey('talk-input')), 'a' * 12288);
    await flush(t);
    expect(find.byKey(const ValueKey('talk-attach-text-too-long')), findsNothing);
    expect(sendButton(t).onPressed, isNotNull);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('iPhone: the clipboard image is attached, an empty clipboard says so', (t) async {
    debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
    try {
      phone(t);
      final h = Ui();
      await h.online(t);
      await t.pumpWidget(h.app());
      await flush(t);
      // The notice covers the + button, so the empty clipboard comes last.
      h.picker.next = [picked('clipboard.png', 3)];
      await h.attach(t, TalkPickFrom.clipboard);
      expect(find.byType(TalkAttachStrip), findsOneWidget);
      h.picker.next = const [];
      await h.attach(t, TalkPickFrom.clipboard);
      expect(find.text(talkAttachNoClipboardImage), findsOneWidget);
      await t.pumpWidget(const SizedBox());
    } finally {
      debugDefaultTargetPlatformOverride = null;
    }
  });

  testWidgets('iPhone: the input menu paste attaches an image', (t) async {
    debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
    try {
      phone(t);
      final h = Ui();
      await h.online(t);
      await t.pumpWidget(h.app());
      await flush(t);
      h.picker
        ..clipboardImage = true
        ..next = [picked('clipboard.png', 3)];
      await t.tap(find.byKey(const ValueKey('talk-input')));
      await flush(t);
      t.state<EditableTextState>(find.byType(EditableText)).showToolbar();
      await flush(t);
      final menu = t.widget<AdaptiveTextSelectionToolbar>(find.byType(AdaptiveTextSelectionToolbar));
      menu.buttonItems!.singleWhere((b) => b.type == ContextMenuButtonType.paste).onPressed!();
      await flush(t);
      expect(find.byType(TalkAttachStrip), findsOneWidget);
      await t.pumpWidget(const SizedBox());
    } finally {
      debugDefaultTargetPlatformOverride = null;
    }
  });

  test('a PNG the phone keeps as it is stays on disk when its path is written differently', () async {
    TestWidgetsFlutterBinding.ensureInitialized();
    final dir = await Directory.systemTemp.createTemp('attach-same');
    final file = File('${dir.path}/a.png')..writeAsBytesSync([1, 2, 3]);
    await Directory('${dir.path}/sub').create();
    final other = '${dir.path}/sub/../a.png';
    const channel = MethodChannel('io.initl.agettalk/media_prep');
    final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(
      channel,
      (call) async => {'path': other, 'width': 1, 'height': 1, 'bytes': 3},
    );
    try {
      final draft = await const PlatformAttachPicker().prepare(
        TalkPicked(path: file.path, name: 'a.png', length: 3, from: TalkPickFrom.library),
        TalkAttachKind.image,
      );
      await Future<void>.delayed(const Duration(milliseconds: 200));
      expect(file.existsSync(), isTrue);
      expect(draft.source.length, 3);
    } finally {
      messenger.setMockMethodCallHandler(channel, null);
      await dir.delete(recursive: true);
    }
  });

  testWidgets('limits are checked before upload: too large video and the 10-file cap', (t) async {
    phone(t);
    final h = Ui();
    await h.online(t);
    await t.pumpWidget(h.app());
    await flush(t);
    h.picker.next = [picked('clip.mp4', 50000001)];
    await h.attach(t, TalkPickFrom.library);
    await flush(t);
    expect(find.text('50 MB가 넘는 영상은 보낼 수 없습니다. 잘라서 보내 주세요'), findsOneWidget);
    expect(h.bridge.ofType('attach.begin'), isEmpty);
    expect(h.picker.limits, [10]);
    await t.pump(const Duration(seconds: 5));
    await settle(t);
    h.picker.next = [for (var i = 0; i < 11; i++) picked('f$i.pdf', 10)];
    await h.attach(t, TalkPickFrom.files);
    await flush(t);
    expect(find.text('첨부는 한 번에 10개까지입니다'), findsOneWidget);
    expect(h.repo.talks.room(talkGroup)!.uploads.items, hasLength(10));
    expect(find.byKey(const ValueKey('talk-attach-chip-1')), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-attach-chip-11')), findsNothing);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('the sheet shows the location note once', (t) async {
    phone(t);
    final h = Ui();
    await h.online(t);
    await t.pumpWidget(h.app());
    await flush(t);
    await t.tap(find.byKey(const ValueKey('talk-attach')));
    await settle(t);
    expect(find.byKey(const ValueKey('talk-attach-sheet')), findsOneWidget);
    expect(find.text(talkAttachSheetCamera), findsOneWidget);
    expect(find.text(talkAttachSheetLibrary), findsOneWidget);
    expect(find.text(talkAttachSheetFiles), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-attach-privacy')), findsOneWidget);
    await t.tapAt(const Offset(10, 10));
    await settle(t);
    await t.tap(find.byKey(const ValueKey('talk-attach')));
    await settle(t);
    expect(find.byKey(const ValueKey('talk-attach-privacy')), findsNothing);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('+ button is greyed out with the reason when attach.disabled or offline', (t) async {
    phone(t);
    final h = Ui();
    await h.online(t);
    await t.pumpWidget(h.app());
    await flush(t);
    h.picker.next = [picked('notes.pdf', 10)];
    await h.attach(t, TalkPickFrom.files);
    await flush(t);
    h.bridge.event(
      'error',
      {'code': 'attach.disabled', 'message': 'off'},
      crid: h.bridge.crid(h.bridge.last('attach.begin')),
    );
    await flush(t);
    final plus = t.widget<IconButton>(find.byKey(const ValueKey('talk-attach')));
    expect(plus.tooltip, talkAttachDisabledReason);
    await t.tap(find.byKey(const ValueKey('talk-attach')));
    await flush(t);
    expect(find.byKey(const ValueKey('talk-attach-sheet')), findsNothing);
    expect(find.text(talkAttachDisabledReason), findsWidgets);
    // 실패한 칩은 "다시"를 보인다.
    expect(find.byKey(const ValueKey('talk-attach-retry-1')), findsOneWidget);
    await t.pumpWidget(const SizedBox());
  });

  testWidgets('bubble_shows_attachment_grid with +N and file chips', (t) async {
    phone(t);
    final h = Ui();
    await h.online(t);
    await t.pumpWidget(h.app());
    await flush(t);
    Map<String, Object?> img(int i) => {
      'id': 'att-$i',
      'kind': 'image',
      'mime': 'image/jpeg',
      'name': 'p$i.jpg',
      'path': 'uploads/p$i.jpg',
      'bytes': 100,
      'width': 400,
      'height': 300,
      'thumb': false,
    };
    await h.ev(t, 'message.user', {
      ...groupUser(text: ''),
      'attachments': [
        for (var i = 1; i <= 5; i++) img(i),
        {
          'id': 'att-doc',
          'kind': 'pdf',
          'mime': 'application/pdf',
          'name': 'spec.pdf',
          'path': 'uploads/spec.pdf',
          'bytes': 2048,
          'thumb': false,
        },
      ],
    }, crid: null);
    expect(find.byKey(const ValueKey('talk-attach-grid')), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-attach-tile-att-1')), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-attach-tile-att-4')), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-attach-tile-att-5')), findsNothing);
    expect(find.byKey(const ValueKey('talk-attach-more-att-4')), findsOneWidget);
    expect(find.text('+1'), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-attach-file-att-doc')), findsOneWidget);
    expect(find.text('spec.pdf'), findsOneWidget);
    expect(find.text('2.0 KB'), findsOneWidget);
    // 글 없이 첨부만: 글 말풍선은 그리지 않는다.
    expect(find.byKey(const ValueKey('talk-user-bubble-crid-1')), findsNothing);
    // PDF 는 정보 시트(경로 복사).
    await t.tap(find.byKey(const ValueKey('talk-attach-file-att-doc')));
    await settle(t);
    expect(find.byKey(const ValueKey('talk-attach-info')), findsOneWidget);
    expect(find.byKey(const ValueKey('talk-attach-copy-path')), findsOneWidget);
    await t.pumpWidget(const SizedBox());
  });
}
