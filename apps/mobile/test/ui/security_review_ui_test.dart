// 모바일 보안 리뷰 수정의 화면 시험: 잠금 해제 인증(M2), 승인 시트(M3), 비밀 입력 되돌리기 기록(L4),
// 클립보드(L1).
import 'dart:convert';

import 'package:agettalk/dev/fake_approval_key_store.dart';
import 'package:agettalk/dev/server_frames.dart';
import 'package:agettalk/protocol/rooms.dart';
import 'package:agettalk/security/channel_methods.dart';
import 'package:agettalk/security/native_security_channel.dart';
import 'package:agettalk/session/room_models.dart';
import 'package:agettalk/session/room_repository.dart';
import 'package:agettalk/session/secret_input.dart';
import 'package:agettalk/ui/privacy.dart';
import 'package:agettalk/ui/sensitive_clipboard.dart';
import 'package:agettalk/ui/widgets/approval_sheet.dart';
import 'package:agettalk/ui/widgets/command_input.dart';
import 'package:agettalk/ui/widgets/safe_cli_text.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/fake_bridge.dart';

void _phone(WidgetTester t) {
  t.view.physicalSize = const Size(1080, 2340);
  t.view.devicePixelRatio = 2.75;
  addTearDown(t.view.reset);
}

class _Auth implements DeviceAuthenticator {
  _Auth(this.results);
  final List<DeviceAuthResult> results;
  int calls = 0;

  @override
  Future<DeviceAuthResult> authenticate(String reason) async {
    final i = calls < results.length ? calls : results.length - 1;
    calls++;
    return results[i];
  }
}

ApprovalPrompt _prompt({String text = 'rm -rf /tmp/x', String kind = 'ssh.exec'}) =>
    ApprovalPrompt(
      ApprovalChallenge.fromPayload(
        challengePayload(
          challengeId: 'ch-1',
          kind: ChallengeKind.byWire[kind]!,
          bridgeId: fbBridgeId,
          deviceId: fbDeviceId,
          requestId: 'req-1',
          roomId: 'room-1',
          sessionId: 'sess-1',
          generation: 1,
          target: 'support@host.example:22',
          profileId: 'prof-1',
          profileDigest: 'sha256:${'ab' * 32}',
          cwd: kind == 'ssh.exec' ? '/home/test' : '',
          hostKey: 'SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE',
          text: text,
          nonce: base64Url.encode(List.filled(32, 5)).replaceAll('=', ''),
          expiresAt: '2026-12-03T00:00:30.000Z',
        ),
      ),
      Duration.zero,
    );

RoomRepository _repo() => RoomRepository(
  bridgeId: fbBridgeId,
  deviceId: fbDeviceId,
  displayName: 'PC',
  connector: FakeConnector(),
  approvalKeys: FakeApprovalKeyStore(),
  monotonic: () => Duration.zero,
);

/// 시트를 버튼으로 연다(시험용 앱).
Future<void> _openSheet(WidgetTester t, ApprovalPrompt p) async {
  final repo = _repo();
  addTearDown(repo.dispose);
  await t.pumpWidget(
    MaterialApp(
      home: Scaffold(
        body: Builder(
          builder: (context) => TextButton(
            onPressed: () => showApprovalSheet(context, repo: repo, prompt: p, roomName: 'app'),
            child: const Text('open'),
          ),
        ),
      ),
    ),
  );
  await t.tap(find.text('open'));
  await t.pump();
  await t.pump();
}

FilledButton _approveButton(WidgetTester t) =>
    t.widget<FilledButton>(find.byKey(const ValueKey('approval-approve')));

void main() {
  tearDown(PrivacyChannel.resetForTest);

  group('M2 unlock', () {
    Future<AppLock> lockedApp(WidgetTester t, _Auth auth) async {
      _phone(t);
      final lock = AppLock(authenticator: auth, grace: Duration.zero);
      addTearDown(lock.dispose);
      final repo = _repo();
      addTearDown(repo.dispose);
      await t.pumpWidget(
        MaterialApp(
          builder: (context, child) =>
              PrivacyGuard(repositories: () => [repo], lock: lock, child: child!),
          home: const Scaffold(body: Text('home')),
        ),
      );
      t.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      t.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
      t.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
      t.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
      t.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      t.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await t.pump();
      expect(lock.locked, isTrue);
      expect(repo.locked, isTrue);
      return lock;
    }

    testWidgets('back within 30 minutes needs no authentication; later it locks', (t) async {
      var now = DateTime(2026, 12, 27, 8);
      final lock = AppLock(now: () => now);
      addTearDown(lock.dispose);
      final repo = _repo();
      addTearDown(repo.dispose);
      await t.pumpWidget(
        MaterialApp(
          builder: (context, child) =>
              PrivacyGuard(repositories: () => [repo], lock: lock, child: child!),
          home: const Scaffold(body: Text('home')),
        ),
      );
      Future<void> away(Duration d) async {
        t.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
        t.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
        t.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
        now = now.add(d);
        t.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
        t.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
        t.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
        await t.pump();
      }

      await away(const Duration(minutes: 29));
      expect(lock.locked, isFalse);
      expect(repo.locked, isFalse);
      await away(const Duration(minutes: 30));
      expect(lock.locked, isTrue);
      expect(repo.locked, isTrue);
      await t.pump(RoomRepository.backgroundGrace);
    });

    testWidgets('unlock calls device authentication; failure keeps the app locked', (t) async {
      final auth = _Auth(const [
        DeviceAuthResult(DeviceAuthOutcome.denied),
        DeviceAuthResult(DeviceAuthOutcome.error, 'approval.no_credential'),
        DeviceAuthResult(DeviceAuthOutcome.ok),
      ]);
      final lock = await lockedApp(t, auth);
      await t.tap(find.byKey(const ValueKey('app-unlock')));
      await t.pump();
      expect(auth.calls, 1);
      expect(lock.locked, isTrue);
      expect(find.byKey(const ValueKey('app-lock-message')), findsOneWidget);

      await t.tap(find.byKey(const ValueKey('app-unlock')));
      await t.pump();
      expect(auth.calls, 2);
      expect(lock.locked, isTrue);
      expect(find.textContaining('기기 암호'), findsOneWidget);

      await t.tap(find.byKey(const ValueKey('app-unlock')));
      await t.pump();
      expect(auth.calls, 3);
      expect(lock.locked, isFalse);
      expect(find.byKey(const ValueKey('app-locked')), findsNothing);
    });

    for (final platform in [TargetPlatform.iOS, TargetPlatform.android]) {
      testWidgets('not-implemented on ${platform.name} is refused (no fallback)', (t) async {
        debugDefaultTargetPlatformOverride = platform;
        addTearDown(() => debugDefaultTargetPlatformOverride = null);
        final lock = await lockedApp(t, _Auth(const [DeviceAuthResult(DeviceAuthOutcome.notImplemented)]));
        await t.tap(find.byKey(const ValueKey('app-unlock')));
        await t.pump();
        expect(lock.locked, isTrue);
        expect(find.byKey(const ValueKey('app-unlock-without-auth')), findsNothing);
        expect(find.byKey(const ValueKey('app-unlock')), findsOneWidget);
        // 잠긴 채로 백그라운드 유예(2분)가 지나도 풀리지 않는다. 이 유예 타이머가 시험 끝에 남지
        // 않게 여기서 다 흘려 보낸다.
        await t.pump(RoomRepository.backgroundGrace);
        expect(lock.locked, isTrue);
        expect(find.byKey(const ValueKey('app-unlock-without-auth')), findsNothing);
        debugDefaultTargetPlatformOverride = null;
      });
    }

    test('native authenticator calls appLock.authenticate and reads {ok}', () async {
      TestWidgetsFlutterBinding.ensureInitialized();
      final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      final calls = <MethodCall>[];
      Object? reply;
      messenger.setMockMethodCallHandler(NativeSecurityChannel.methods, (c) async {
        calls.add(c);
        if (reply case final PlatformException e) throw e;
        return reply;
      });
      addTearDown(() => messenger.setMockMethodCallHandler(NativeSecurityChannel.methods, null));
      const auth = NativeDeviceAuthenticator();
      reply = {'ok': true};
      expect((await auth.authenticate('r')).outcome, DeviceAuthOutcome.ok);
      expect(calls.single.method, ChannelMethods.appLockAuthenticate);
      expect(calls.single.arguments, {'reason': 'r'});
      reply = {'ok': false};
      expect((await auth.authenticate('r')).outcome, DeviceAuthOutcome.denied);
      reply = {'ok': true, 'extra': 1};
      expect((await auth.authenticate('r')).outcome, DeviceAuthOutcome.error);
      reply = PlatformException(code: 'approval.locked_out');
      final r = await auth.authenticate('r');
      expect(r.outcome, DeviceAuthOutcome.error);
      expect(r.code, 'approval.locked_out');
      messenger.setMockMethodCallHandler(NativeSecurityChannel.methods, null);
      expect((await auth.authenticate('r')).outcome, DeviceAuthOutcome.notImplemented);
    });
  });

  group('M3 approval sheet', () {
    test('reveal rule vector (same as Swift testRevealRuleMatchesDart)', () {
      const input = 'ls\nrm\u{202E}x\t\u{200B}\u{E0041}\r\u{2028}é';
      expect(
        revealHidden(input),
        'ls↵\nrm⟨U+202E⟩x⟨U+0009⟩⟨U+200B⟩⟨U+E0041⟩⟨U+000D⟩⟨U+2028⟩é',
      );
      // 지우지 않는다: 숨은 문자마다 표시가 하나.
      for (final r in [0x00, 0x1B, 0x7F, 0x85, 0x00AD, 0x034F, 0x061C, 0x200D, 0x2060, 0x2066, 0xFEFF, 0xE0001]) {
        final shown = revealHidden('a${String.fromCharCode(r)}b');
        expect(shown, startsWith('a⟨U+'), reason: r.toRadixString(16));
        expect(shown, endsWith('⟩b'));
      }
    });

    testWidgets('hidden characters in the command are revealed, not deleted', (t) async {
      _phone(t);
      const text = 'echo safe\u{202E}#lmth.exe\u{200B}';
      await _openSheet(t, _prompt(text: text));
      final shown = t.widget<Text>(
        find.descendant(of: find.byKey(const ValueKey('approval-text')), matching: find.byType(Text)),
      );
      expect(shown.data, 'echo safe⟨U+202E⟩#lmth.exe⟨U+200B⟩');
      expect(shown.softWrap, isTrue);
    });

    testWidgets('approve is disabled until laid out and the dwell has passed', (t) async {
      _phone(t);
      final p = _prompt();
      await _openSheet(t, p);
      expect(p.shown, isTrue, reason: 'marked shown once laid out');
      expect(_approveButton(t).onPressed, isNull);
      await t.pump(kApprovalDwell - const Duration(milliseconds: 100));
      expect(_approveButton(t).onPressed, isNull);
      await t.pump(const Duration(milliseconds: 200));
      expect(_approveButton(t).onPressed, isNotNull);
    });

    testWidgets('a command longer than the screen shows a "더 있음" cue', (t) async {
      _phone(t);
      final long = List.generate(120, (i) => 'echo line $i').join('\n');
      await _openSheet(t, _prompt(text: long));
      await t.pump(const Duration(milliseconds: 600));
      expect(find.byKey(const ValueKey('approval-more')), findsOneWidget);
      expect(find.textContaining('아래에 더 있음'), findsOneWidget);
    });

    testWidgets('S11 L1: locking with a dialog above the sheet removes only the sheet (declined)', (t) async {
      _phone(t);
      final lock = AppLock();
      addTearDown(lock.dispose);
      final repo = _repo();
      addTearDown(repo.dispose);
      final p = _prompt();
      var result = 'open';
      await t.pumpWidget(
        MaterialApp(
          builder: (context, child) => AppLockScope(lock: lock, child: child!),
          home: Scaffold(
            body: Builder(
              builder: (context) => TextButton(
                onPressed: () async {
                  await showApprovalSheet(context, repo: repo, prompt: p, roomName: 'app');
                  result = 'closed';
                },
                child: const Text('open'),
              ),
            ),
          ),
        ),
      );
      await t.tap(find.text('open'));
      await t.pump();
      await t.pump(const Duration(milliseconds: 400));
      showDialog<void>(
        context: t.element(find.byKey(const ValueKey('approval-target'))),
        builder: (_) => const AlertDialog(content: Text('above the sheet')),
      );
      await t.pump(const Duration(milliseconds: 300));
      lock.lock();
      await t.pump();
      await t.pump(const Duration(seconds: 1));
      expect(find.byKey(const ValueKey('approval-target')), findsNothing);
      expect(find.text('above the sheet'), findsOneWidget, reason: 'the dialog on top is not popped');
      expect(result, 'closed');
      expect(p.state, ApprovalPromptState.declined);
    });

    testWidgets('a request declined elsewhere (background within the grace) closes the sheet', (t) async {
      _phone(t);
      final lock = AppLock();
      addTearDown(lock.dispose);
      final repo = _repo();
      addTearDown(repo.dispose);
      final p = _prompt();
      var result = 'open';
      await t.pumpWidget(
        MaterialApp(
          builder: (context, child) => AppLockScope(lock: lock, child: child!),
          home: Scaffold(
            body: Builder(
              builder: (context) => TextButton(
                onPressed: () async {
                  await showApprovalSheet(context, repo: repo, prompt: p, roomName: 'app');
                  result = 'closed';
                },
                child: const Text('open'),
              ),
            ),
          ),
        ),
      );
      await t.tap(find.text('open'));
      await t.pump();
      await t.pump(const Duration(milliseconds: 400));
      expect(find.byKey(const ValueKey('approval-target')), findsOneWidget);
      // What the rooms' lock does on going to background: the request is declined. The screen
      // lock stays off (back within 30 minutes).
      repo.decline(p);
      await t.pump();
      await t.pump(const Duration(seconds: 1));
      expect(lock.locked, isFalse);
      expect(find.byKey(const ValueKey('approval-target')), findsNothing);
      expect(result, 'closed');
      expect(p.state, ApprovalPromptState.declined);
    });

    testWidgets('a short connect approval shows no cue', (t) async {
      t.view.physicalSize = const Size(1080, 4000);
      t.view.devicePixelRatio = 1;
      addTearDown(t.view.reset);
      await _openSheet(t, _prompt(text: '', kind: 'ssh.connect'));
      await t.pump(const Duration(milliseconds: 600));
      expect(find.byKey(const ValueKey('approval-more')), findsNothing);
    });
  });

  testWidgets('L4: clearing a secret field drops its undo history (new controller)', (t) async {
    final input = SecretInput();
    addTearDown(input.dispose);
    await t.pumpWidget(
      MaterialApp(home: Scaffold(body: input.buildField(key: const ValueKey('f')))),
    );
    await t.enterText(find.byKey(const ValueKey('f')), 'pw-123');
    final before = t.widget<TextField>(find.byKey(const ValueKey('f'))).controller;
    input.clear();
    await t.pump();
    final after = t.widget<TextField>(find.byKey(const ValueKey('f'))).controller;
    expect(identical(before, after), isFalse);
    expect(after!.text, isEmpty);
    expect(before!.text, isEmpty);
  });

  testWidgets('L4: the command input turns off IME learning and autocorrect', (t) async {
    final c = TextEditingController();
    addTearDown(c.dispose);
    await t.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: CommandInput(controller: c, kind: RoomKind.ssh, enabled: true, onRun: (_) {}),
        ),
      ),
    );
    final f = t.widget<TextField>(find.byKey(const ValueKey('chat-input')));
    expect(f.enableIMEPersonalizedLearning, isFalse);
    expect(f.autocorrect, isFalse);
  });

  group('L1 clipboard', () {
    test('iOS copies through the native local-only method and clears its own item', () async {
      TestWidgetsFlutterBinding.ensureInitialized();
      debugDefaultTargetPlatformOverride = TargetPlatform.iOS;
      final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      final calls = <MethodCall>[];
      messenger.setMockMethodCallHandler(NativeSecurityChannel.methods, (c) async {
        calls.add(c);
        return null;
      });
      addTearDown(() {
        debugDefaultTargetPlatformOverride = null;
        messenger.setMockMethodCallHandler(NativeSecurityChannel.methods, null);
      });
      await SensitiveClipboard.copy('/home/test');
      expect(calls.single.method, ChannelMethods.clipboardCopySensitive);
      expect(calls.single.arguments, {'text': '/home/test', 'expirySeconds': 60});
      await SensitiveClipboard.clearIfOwned();
      expect(calls.last.method, ChannelMethods.clipboardClearOwn);
      calls.clear();
      await SensitiveClipboard.clearIfOwned();
      expect(calls, isEmpty, reason: 'nothing of ours left');
      debugDefaultTargetPlatformOverride = null;
    });

    test('Android uses the native sensitive clipboard and never blanks on a native error', () async {
      TestWidgetsFlutterBinding.ensureInitialized();
      debugDefaultTargetPlatformOverride = TargetPlatform.android;
      final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      final calls = <MethodCall>[];
      final set = <Object?>[];
      messenger.setMockMethodCallHandler(NativeSecurityChannel.methods, (c) async {
        calls.add(c);
        if (c.method == ChannelMethods.clipboardClearOwn) {
          throw PlatformException(code: 'internal');
        }
        return null;
      });
      messenger.setMockMethodCallHandler(SystemChannels.platform, (c) async {
        if (c.method == 'Clipboard.setData') set.add((c.arguments as Map)['text']);
        return null;
      });
      addTearDown(() {
        debugDefaultTargetPlatformOverride = null;
        messenger.setMockMethodCallHandler(NativeSecurityChannel.methods, null);
        messenger.setMockMethodCallHandler(SystemChannels.platform, null);
      });
      await SensitiveClipboard.copy('out');
      expect(calls.single.method, ChannelMethods.clipboardCopySensitive);
      expect(calls.single.arguments, {'text': 'out', 'expirySeconds': 60});
      expect(SensitiveClipboard.owned, isTrue);
      await SensitiveClipboard.clearIfOwned();
      expect(calls.last.method, ChannelMethods.clipboardClearOwn);
      expect(set, isEmpty, reason: 'the Flutter clipboard is never written or blanked');
      expect(SensitiveClipboard.owned, isFalse);
      debugDefaultTargetPlatformOverride = null;
    });

    test('without the native method it falls back to Clipboard and empties it on clear', () async {
      TestWidgetsFlutterBinding.ensureInitialized();
      final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      final set = <Object?>[];
      messenger.setMockMethodCallHandler(SystemChannels.platform, (c) async {
        if (c.method == 'Clipboard.setData') set.add((c.arguments as Map)['text']);
        return null;
      });
      addTearDown(() => messenger.setMockMethodCallHandler(SystemChannels.platform, null));
      await SensitiveClipboard.copy('out');
      expect(SensitiveClipboard.owned, isTrue);
      await SensitiveClipboard.clearIfOwned();
      expect(set, ['out', '']);
      expect(SensitiveClipboard.owned, isFalse);
    });
  });
}
