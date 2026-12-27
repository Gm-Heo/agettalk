// S6b 화면의 핵심 시험 (빠른 시험만, 설계 D5).
import 'dart:convert';

import 'package:agettalk/dev/fake_approval_key_store.dart';
import 'package:agettalk/dev/server_frames.dart';
import 'package:agettalk/protocol/rooms.dart';
import 'package:agettalk/security/native_security_channel.dart';
import 'package:agettalk/session/room_models.dart';
import 'package:agettalk/session/room_repository.dart';
import 'package:agettalk/session/secret_input.dart';
import 'package:agettalk/ui/privacy.dart';
import 'package:agettalk/ui/screens/room_screen.dart';
import 'package:agettalk/ui/widgets/approval_sheet.dart';
import 'package:agettalk/ui/widgets/command_card.dart';
import 'package:agettalk/ui/widgets/command_input.dart';
import 'package:agettalk/ui/widgets/db_result.dart';
import 'package:agettalk/ui/widgets/room_header.dart';
import 'package:agettalk/ui/widgets/safe_cli_text.dart';
import 'package:agettalk/ui/widgets/sftp_list.dart';
import 'package:agettalk/ui/widgets/terminal_panel.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/fake_bridge.dart';

const hostKey = 'SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE';
const sshKeyFp = 'SHA256:AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM';
const digest = 'sha256:abababababababababababababababababababababababababababababababab';

Future<void> _flush(WidgetTester t, [int n = 4]) async {
  for (var i = 0; i < n; i++) {
    await t.pump(const Duration(milliseconds: 10));
  }
}

void _phone(WidgetTester t) {
  t.view.physicalSize = const Size(1080, 2340);
  t.view.devicePixelRatio = 2.75;
  addTearDown(t.view.reset);
}

/// 저장소 + 시험용 Bridge. 위젯 시험의 가짜 시간 안에서 돈다.
class UiHarness {
  UiHarness() {
    repo = RoomRepository(
      bridgeId: fbBridgeId,
      deviceId: fbDeviceId,
      displayName: 'PC',
      connector: connector,
      approvalKeys: keys,
      monotonic: () => clock,
    );
  }

  final connector = FakeConnector();
  final keys = FakeApprovalKeyStore();
  Duration clock = Duration.zero;
  late final RoomRepository repo;

  FakeConnection get bridge => connector.current;

  Map<String, Object?> challenge({
    String kind = 'ssh.connect',
    String text = '',
    String requestId = 'conn-1',
    String cwd = '',
    String id = 'ch-1',
    String? keyId,
    String? keyFingerprint,
  }) => challengePayload(
    challengeId: id,
    kind: ChallengeKind.byWire[kind]!,
    bridgeId: fbBridgeId,
    deviceId: fbDeviceId,
    requestId: requestId,
    roomId: 'room-1',
    sessionId: 'sess-1',
    generation: 1,
    target: 'support@host.example:22',
    profileId: 'prof-1',
    profileDigest: digest,
    cwd: cwd,
    hostKey: hostKey,
    keyId: keyId,
    keyFingerprint: keyFingerprint,
    text: text,
    nonce: base64Url.encode(List.filled(32, 5)).replaceAll('=', ''),
    expiresAt: '2026-12-03T00:00:30.000Z',
  );

  void conn(String state) => bridge.event('connection.state', {
    'v': 1, 'roomId': 'room-1', 'sessionId': 'sess-1', 'generation': 1, 'state': state,
  }, roomId: 'room-1');

  Future<void> online(WidgetTester t) async {
    await repo.connect();
    await _flush(t);
    bridge.event('room.list.result', {
      'rooms': [roomStatePayload()],
    }, crid: bridge.crid(bridge.last('room.list')));
    await _flush(t);
  }

  /// 연결 승인 challenge 까지 (화면 없이 승인하지 않는다).
  Future<void> startConnect(WidgetTester t) async {
    repo.connectRoom('room-1');
    bridge.event('connection.state', {
      'v': 1, 'roomId': 'room-1', 'sessionId': 'sess-1', 'generation': 1,
      'state': 'hostkey_check',
    }, roomId: 'room-1', crid: bridge.crid(bridge.last('room.connect')));
    bridge.event('approval.challenge', challenge(), roomId: 'room-1');
    await _flush(t);
  }

  Future<void> secretRequested(WidgetTester t) async {
    final p = repo.approvalsFor('room-1').single..markShown();
    await repo.approve(p);
    bridge.event('secret.request', {
      'v': 1, 'roomId': 'room-1', 'attemptId': 'att-1',
      'fields': [
        {'field': 'sshPassword', 'prompt': 'sshPassword', 'echo': false},
      ],
    }, roomId: 'room-1', crid: bridge.crid(bridge.last('approval.sign')));
    await _flush(t);
  }

  Future<void> connected(WidgetTester t) async {
    await startConnect(t);
    await secretRequested(t);
    final input = SecretInput()..controllerForTest.text = 'pw';
    repo.submitSecret(repo.secretPromptFor('room-1')!, 'sshPassword', input);
    input.dispose();
    conn('authenticating');
    conn('connected');
    bridge.event('cwd.updated', {
      'v': 1, 'roomId': 'room-1', 'path': '/home/test', 'verified': true,
    }, roomId: 'room-1');
    await _flush(t);
    keys.signCalls.clear();
  }

  Widget app() => MaterialApp(
    builder: (context, child) =>
        PrivacyGuard(
          repositories: () => [repo],
          lock: AppLock(grace: Duration.zero),
          child: child!,
        ),
    home: RoomScreen(repo: repo, roomId: 'room-1'),
  );
}

/// 방 화면의 "승인 요청 보기"를 눌러 시트를 연다(저절로 뜨지 않는다).
Future<void> _openApproval(WidgetTester t) async {
  await t.tap(find.byKey(const ValueKey('approval-open')));
  await _flush(t, 10);
  await t.pump(const Duration(milliseconds: 600));
}

Widget _wrap(Widget w) => MaterialApp(home: Scaffold(body: SingleChildScrollView(child: w)));

RoomView _room({String? cwd, bool verified = false}) =>
    RoomView(RoomStateInfo.fromPayload(roomStatePayload()))
      ..stage = ConnectStage.connected
      ..cwd = cwd
      ..cwdVerified = verified;

void main() {
  testWidgets('header shows "확인 불가" when the cwd is not verified', (t) async {
    await t.pumpWidget(_wrap(RoomHeader(room: _room(cwd: '/home/old'), remaining: null)));
    expect(find.textContaining('현재 경로 확인 불가'), findsOneWidget);
    expect(find.textContaining('/home/old (이전 정보)'), findsOneWidget);

    await t.pumpWidget(_wrap(RoomHeader(room: _room(), remaining: null)));
    expect(find.textContaining('현재 경로 확인 불가'), findsOneWidget);

    await t.pumpWidget(
      _wrap(
        RoomHeader(
          room: _room(cwd: '/home/test', verified: true),
          remaining: const Duration(seconds: 75),
        ),
      ),
    );
    expect(find.textContaining('확인 불가'), findsNothing);
    expect(find.text('/home/test'), findsOneWidget);
    expect(find.textContaining('support@host.example:22'), findsOneWidget);
    expect(find.text('운영'), findsOneWidget);
    expect(find.textContaining('남은 시간 1:15'), findsOneWidget);
  });

  testWidgets('@c switches the mode and Enter does not send', (t) async {
    final c = TextEditingController();
    addTearDown(c.dispose);
    final sent = <String>[];
    await t.pumpWidget(
      _wrap(CommandInput(controller: c, kind: RoomKind.ssh, enabled: true, onRun: sent.add)),
    );
    final field = find.byKey(const ValueKey('chat-input'));

    await t.enterText(field, '/home 파일목록 보여줘');
    await t.pump();
    expect(find.text('일반 조회'), findsOneWidget);
    await t.testTextInput.receiveAction(TextInputAction.send);
    await t.pump();
    expect(sent, ['/home 파일목록 보여줘'], reason: 'plain query may use Enter');

    const cmd = '@c rm -rf /tmp/x\necho done';
    await t.enterText(field, cmd);
    await t.pump();
    expect(find.textContaining('직접 명령'), findsWidgets);
    expect(find.text('일반 조회'), findsNothing);
    for (final a in [TextInputAction.send, TextInputAction.done, TextInputAction.newline, TextInputAction.go]) {
      await t.showKeyboard(field);
      await t.testTextInput.receiveAction(a);
      await t.pump();
    }
    expect(sent, hasLength(1), reason: 'Enter never sends a direct command');

    await t.tap(find.byKey(const ValueKey('chat-send')));
    await t.pump();
    expect(sent.last, cmd, reason: 'run button sends the full multi-line text');

    // DB 방은 "직접 SQL".
    c.text = '';
    await t.pumpWidget(
      _wrap(CommandInput(controller: c, kind: RoomKind.db, enabled: true, onRun: sent.add)),
    );
    await t.enterText(field, '@c SELECT 1');
    await t.pump();
    expect(find.textContaining('직접 SQL'), findsWidgets);
    // `@cat`, 선행 공백은 직접 모드가 아니다.
    await t.enterText(field, ' @c ls');
    await t.pump();
    expect(find.text('일반 조회'), findsOneWidget);
  });

  testWidgets('approval sheet shows every bound field and the full text; cancel sends nothing', (
    t,
  ) async {
    _phone(t);
    final h = UiHarness();
    await h.online(t);
    await h.connected(t);
    await t.pumpWidget(h.app());
    await _flush(t);

    const text = 'rm -rf /tmp/x\nsystemctl restart app-server --now';
    final entry = h.repo.submitInput('room-1', '@c $text');
    h.bridge.event('command.prepared', {
      'v': 1, 'roomId': 'room-1', 'requestId': 'req-7', 'policy': 'approval_required',
    }, roomId: 'room-1', crid: entry.clientRequestId);
    h.bridge.event(
      'approval.challenge',
      h.challenge(
        id: 'ch-9',
        kind: 'ssh.exec',
        text: text,
        requestId: 'req-7',
        cwd: '/home/test',
        keyId: 'key-1',
        keyFingerprint: sshKeyFp,
      ),
      roomId: 'room-1',
    );
    await _flush(t, 10);
    await t.pump(const Duration(milliseconds: 600));
    expect(find.text('명령 실행 승인'), findsNothing, reason: 'never auto-presented');
    expect(find.byKey(const ValueKey('approval-banner')), findsOneWidget);
    await _openApproval(t);

    expect(find.text('명령 실행 승인'), findsOneWidget);
    Finder inField(String key, Finder f) =>
        find.descendant(of: find.byKey(ValueKey(key)), matching: f);
    expect(inField('approval-target', find.text('support@host.example:22')), findsOneWidget);
    expect(inField('approval-cwd', find.text('/home/test')), findsOneWidget);
    expect(inField('approval-hostkey', find.text(hostKey)), findsOneWidget);
    // L3: the SSH key's id and public-key fingerprint, both signed.
    expect(inField('approval-keyid', find.text('key-1')), findsOneWidget);
    expect(inField('approval-keyid', find.text(sshKeyFp)), findsOneWidget);
    expect(inField('approval-profile', find.textContaining('prof-1')), findsOneWidget);
    expect(inField('approval-profile', find.textContaining(digest)), findsOneWidget);
    expect(inField('approval-room', find.textContaining('room-1')), findsOneWidget);
    expect(find.byKey(const ValueKey('approval-expiry')), findsOneWidget);
    expect(find.textContaining('만료까지'), findsOneWidget);
    // 원문 전체(두 줄 모두, 접지 않음).
    final shown = t.widget<Text>(
      find.descendant(of: find.byKey(const ValueKey('approval-text')), matching: find.byType(Text)),
    );
    expect(shown.data, revealHidden(text));
    expect(shown.data, 'rm -rf /tmp/x↵${'\n'}systemctl restart app-server --now');
    final prompt = h.repo.approvalsFor('room-1').single;
    expect(prompt.shown, isTrue);

    await t.tap(find.byKey(const ValueKey('approval-decline')));
    await _flush(t, 20);
    await t.pump(const Duration(milliseconds: 600));
    expect(h.keys.signCalls, isEmpty);
    expect(h.bridge.ofType('approval.sign'), hasLength(1), reason: 'only the earlier connect');
    expect(prompt.state, ApprovalPromptState.declined);
    expect(find.text('명령 실행 승인'), findsNothing);
  });

  testWidgets('approval sheet: timeout closes it and nothing is signed', (t) async {
    _phone(t);
    final h = UiHarness();
    await h.online(t);
    await t.pumpWidget(h.app());
    await h.startConnect(t);
    await _flush(t, 10);
    await t.pump(const Duration(milliseconds: 600));
    await _openApproval(t);
    expect(find.text('SSH 연결 승인'), findsOneWidget);
    expect(
      find.descendant(of: find.byKey(const ValueKey('approval-hostkey')), matching: find.text(hostKey)),
      findsOneWidget,
    );
    h.clock += const Duration(seconds: 31);
    await t.pump(const Duration(seconds: 1));
    await _flush(t, 20);
    await t.pump(const Duration(milliseconds: 600));
    expect(find.text('SSH 연결 승인'), findsNothing);
    expect(h.keys.signCalls, isEmpty);
    expect(h.bridge.ofType('approval.sign'), isEmpty);
  });

  testWidgets('unknown shows "실행 여부 불확실" and no retry', (t) async {
    final e = CommandEntry(
      roomId: 'room-1',
      clientRequestId: 'crid-1',
      mode: InputMode.direct,
      text: '@c rm -rf /tmp/x',
    )
      ..requestId = 'req-1'
      ..state = CommandState.unknown
      ..lostLocally = true;
    await t.pumpWidget(
      _wrap(
        CommandCard(
          entry: e,
          kind: RoomKind.ssh,
          target: 'support@host.example:22',
          now: Duration.zero,
          onCancel: () {},
          onOpenDir: (_) {},
          onSuggestion: (_) {},
        ),
      ),
    );
    expect(find.textContaining('실행 여부 불확실'), findsWidgets);
    final card = find.byType(CommandCard);
    expect(find.descendant(of: card, matching: find.byType(ButtonStyleButton)), findsNothing);
    expect(find.descendant(of: card, matching: find.byType(IconButton)).evaluate().where((el) {
      final k = el.widget.key;
      return k != const ValueKey('terminal-wrap') && k != const ValueKey('terminal-copy');
    }), isEmpty);
    expect(find.text('다시 실행'), findsNothing);
    expect(find.byIcon(Icons.replay), findsNothing);
  });

  testWidgets('NULL, "", 0 and false render distinctly', (t) async {
    const cells = [
      DbCell(tag: DbCellTag.nullValue),
      DbCell(tag: DbCellTag.str, v: '', len: 0, trunc: false),
      DbCell(tag: DbCellTag.int_, v: '0'),
      DbCell(tag: DbCellTag.bool_, v: 'false'),
      DbCell(tag: DbCellTag.bytes, len: 2048),
      DbCell(tag: DbCellTag.masked),
    ];
    await t.pumpWidget(
      _wrap(Column(children: [for (final c in cells) DbCellView(cell: c)])),
    );
    String rendered(int i) => find
        .descendant(of: find.byWidget(t.widgetList<DbCellView>(find.byType(DbCellView)).elementAt(i)), matching: find.byType(Text))
        .evaluate()
        .map((e) => (e.widget as Text).data)
        .join('|');
    final texts = [for (var i = 0; i < 4; i++) rendered(i)];
    expect(texts.toSet(), hasLength(4), reason: texts.join(' / '));
    expect(find.text('NULL'), findsOneWidget);
    expect(find.textContaining('빈 문자열'), findsOneWidget);
    expect(find.text('0'), findsOneWidget);
    expect(find.text('false'), findsOneWidget);
    expect(find.text('bool'), findsOneWidget);
    expect(find.textContaining('2.0 KiB'), findsOneWidget);
    expect(find.textContaining('내용 표시 안 함'), findsOneWidget);
    expect(find.byKey(const ValueKey('cell-masked')), findsOneWidget);
    expect(find.textContaining('가려짐'), findsOneWidget);
  });

  testWidgets('truncation is shown (terminal, DB, SFTP) and long output folds', (t) async {
    final long = List.generate(50, (i) => 'line $i').join('\n');
    await t.pumpWidget(_wrap(TerminalPanel(text: long, truncated: TruncReason.bytes)));
    expect(find.byKey(const ValueKey('terminal-truncated')), findsOneWidget);
    expect(find.textContaining('잘렸습니다'), findsOneWidget);
    expect(find.textContaining('전체 보기 (30줄 더)'), findsOneWidget);
    expect(find.textContaining('line 49'), findsNothing);
    await t.tap(find.byKey(const ValueKey('terminal-fold')));
    await t.pump();
    expect(find.textContaining('line 49'), findsOneWidget);

    final e = CommandEntry(
      roomId: 'room-1', clientRequestId: 'c', mode: InputMode.direct, text: '@c SELECT 1',
    )
      ..state = CommandState.completed
      ..columns = const [DbColumn(name: 'id', type: 'BIGINT')]
      ..truncated = TruncReason.rows
      ..dbDone = const DbResultDonePayload(
        roomId: 'room-1', requestId: 'r', rowCount: 200, affected: 3, elapsedMs: 12,
      );
    e.rows.add(const [DbCell(tag: DbCellTag.int_, v: '1')]);
    await t.pumpWidget(_wrap(DbResultView(entry: e, target: 'app@db:3306/shop')));
    expect(find.textContaining('잘림: 200행'), findsOneWidget);
    expect(find.textContaining('받은 행 200개'), findsOneWidget);
    expect(find.textContaining('영향받은 행 3'), findsOneWidget);
    expect(find.textContaining('DB shop'), findsOneWidget);

    final zero = CommandEntry(
      roomId: 'room-1', clientRequestId: 'z', mode: InputMode.query, text: 'q',
    )..dbDone = const DbResultDonePayload(
        roomId: 'room-1', requestId: 'r', rowCount: 0, elapsedMs: 1,
      );
    await t.pumpWidget(_wrap(DbResultView(entry: zero, target: 'app@db:3306/shop')));
    expect(find.text('조건에 맞는 데이터 없음'), findsOneWidget);

    await t.pumpWidget(
      _wrap(
        SftpListView(
          listing: const SftpListPayload(
            roomId: 'room-1', path: '/', entries: [], truncated: true,
          ),
          onOpenDir: (_) {},
        ),
      ),
    );
    expect(find.byKey(const ValueKey('sftp-truncated')), findsOneWidget);
  });

  testWidgets('folder tap lists it; file tap does nothing', (t) async {
    _phone(t);
    final h = UiHarness();
    await h.online(t);
    await h.connected(t);
    await t.pumpWidget(h.app());
    await _flush(t);

    await t.enterText(find.byKey(const ValueKey('chat-input')), '/home/test 파일목록 보여줘');
    await t.testTextInput.receiveAction(TextInputAction.send);
    await _flush(t);
    final q = h.bridge.last('input.submit');
    expect(h.bridge.payload(q)['text'], '/home/test 파일목록 보여줘');
    h.bridge.event('sftp.list', {
      'v': 1, 'roomId': 'room-1', 'path': '/home/test',
      'entries': [
        {'name': 'releases', 'kind': 'dir'},
        {'name': 'deploy.sh', 'kind': 'file', 'size': 120, 'mtime': 1796169600},
        {'name': '.env', 'kind': 'file', 'size': 10},
      ],
      'truncated': false,
    }, roomId: 'room-1', crid: h.bridge.crid(q));
    await _flush(t);
    expect(find.text('.env'), findsNothing, reason: 'hidden files are off by default');
    await t.tap(find.byKey(const ValueKey('sftp-hidden-toggle')));
    await t.pump();
    expect(find.text('.env'), findsOneWidget);

    final before = h.bridge.sent.length;
    await t.tap(find.text('deploy.sh'));
    await _flush(t);
    expect(h.bridge.sent.length, before, reason: 'file tap sends nothing');

    await t.tap(find.text('releases'));
    await _flush(t);
    expect(h.bridge.sent.length, before + 1);
    expect(h.bridge.payload(h.bridge.last('input.submit')), {
      'roomId': 'room-1', 'mode': 'query', 'text': '/home/test/releases 파일목록 보여줘',
    });
  });

  testWidgets('background clears results and locks the UI', (t) async {
    _phone(t);
    final h = UiHarness();
    await h.online(t);
    await h.connected(t);
    await t.pumpWidget(h.app());
    await _flush(t);

    final e = h.repo.submitInput('room-1', '@c cat notes.txt');
    h.bridge.event('command.prepared', {
      'v': 1, 'roomId': 'room-1', 'requestId': 'req-2', 'policy': 'auto_readonly',
    }, roomId: 'room-1', crid: e.clientRequestId);
    h.bridge.event('output.chunk', {
      'v': 1, 'roomId': 'room-1', 'requestId': 'req-2', 'stream': 'stdout',
      'text': 'TOP-SECRET-OUTPUT', 'seq': 0,
    }, roomId: 'room-1');
    h.bridge.event('command.state', {
      'v': 1, 'roomId': 'room-1', 'requestId': 'req-2', 'state': 'completed', 'exitCode': 0,
    }, roomId: 'room-1');
    await _flush(t);
    expect(find.textContaining('TOP-SECRET-OUTPUT'), findsOneWidget);

    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    await t.pump();
    expect(find.byKey(const ValueKey('privacy-obscure')), findsOneWidget);
    expect(e.output, isNotEmpty, reason: 'inactive (OS prompt) does not wipe');

    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
    await t.pump();
    expect(e.output, isEmpty);
    expect(h.repo.room('room-1')!.timeline.whereType<CommandEntry>(), isEmpty);

    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await t.pump();
    expect(find.byKey(const ValueKey('app-locked')), findsOneWidget, reason: 'locked on return');
    // 기기 인증이 없으면(notImplemented) 잠금을 유지한다. 인증 없이 여는 길은 없다(S7).
    final messenger = t.binding.defaultBinaryMessenger;
    final calls = <String>[];
    var implemented = false;
    messenger.setMockMethodCallHandler(NativeSecurityChannel.methods, (c) async {
      calls.add(c.method);
      if (!implemented || c.method != 'appLock.authenticate') throw MissingPluginException();
      return {'ok': true};
    });
    addTearDown(() => messenger.setMockMethodCallHandler(NativeSecurityChannel.methods, null));
    await t.tap(find.byKey(const ValueKey('app-unlock')));
    await _flush(t);
    expect(calls, contains('appLock.authenticate'));
    await _flush(t);
    expect(find.byKey(const ValueKey('app-locked')), findsOneWidget);
    expect(find.byKey(const ValueKey('app-unlock-without-auth')), findsNothing);
    implemented = true;
    await t.tap(find.byKey(const ValueKey('app-unlock')));
    await _flush(t);
    await t.pump();
    expect(find.byKey(const ValueKey('app-locked')), findsNothing);
    expect(h.repo.locked, isFalse);
    expect(find.textContaining('TOP-SECRET-OUTPUT'), findsNothing);
  });

  testWidgets('lock clears the typed command in the room input', (t) async {
    _phone(t);
    final h = UiHarness();
    await h.online(t);
    await h.connected(t);
    await t.pumpWidget(h.app());
    await _flush(t);
    await t.enterText(find.byKey(const ValueKey('chat-input')), '@c mysql -p hunter2');
    await t.pump();
    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
    await t.pump();
    expect(t.widget<TextField>(find.byKey(const ValueKey('chat-input'))).controller!.text, isEmpty);
    expect(h.repo.locked, isTrue);
    expect(h.bridge.ofType('input.submit'), isEmpty);
    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await t.pump();
    // 2분 백그라운드 유예 타이머(L12)를 끝낸다: 화면 잠금은 기기 인증 없이 풀리지 않는다.
    h.repo.unlock();
  });

  testWidgets('large text and landscape render without overflow', (t) async {
    t.view.physicalSize = const Size(2340, 1080);
    t.view.devicePixelRatio = 2.75;
    t.platformDispatcher.textScaleFactorTestValue = 2.0;
    addTearDown(t.view.reset);
    addTearDown(t.platformDispatcher.clearTextScaleFactorTestValue);
    final h = UiHarness();
    await h.online(t);
    await h.connected(t);
    await t.pumpWidget(h.app());
    await _flush(t);
    expect(find.byKey(const ValueKey('room-header')), findsOneWidget);
    expect(find.bySemanticsLabel(RegExp('현재 경로')), findsOneWidget);
    expect(find.byTooltip('상위 폴더'), findsOneWidget);
    expect(find.byTooltip('연결 해제'), findsOneWidget);
    expect(t.takeException(), isNull);
  });

  testWidgets('background clears a typed password', (t) async {
    _phone(t);
    final h = UiHarness();
    await h.online(t);
    await t.pumpWidget(h.app());
    await h.startConnect(t);
    await _flush(t, 10);
    await t.pump(const Duration(milliseconds: 600));
    await _openApproval(t);
    await t.pump(kApprovalDwell);
    await t.tap(find.byKey(const ValueKey('approval-approve')));
    await _flush(t, 10);
    await t.pump(const Duration(milliseconds: 600));
    h.bridge.event('secret.request', {
      'v': 1, 'roomId': 'room-1', 'attemptId': 'att-1',
      'fields': [
        {'field': 'sshPassword', 'prompt': 'sshPassword', 'echo': false},
      ],
    }, roomId: 'room-1', crid: h.bridge.crid(h.bridge.last('approval.sign')));
    await _flush(t);
    final field = find.byKey(const ValueKey('secret-field-sshPassword'));
    await t.enterText(field, 'pw-typed');
    expect(t.widget<TextField>(field).controller!.text, 'pw-typed');

    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
    await t.pump();
    expect(t.widget<TextField>(field).controller!.text, isEmpty);
    expect(h.bridge.ofType('secret.submit'), isEmpty);
    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    t.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await t.pump();
    // 2분 백그라운드 유예 타이머(L12)를 끝낸다: 화면 잠금은 기기 인증 없이 풀리지 않는다.
    h.repo.unlock();
  });
}
