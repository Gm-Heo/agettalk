// QR 카메라 스캔: 화면 동작(가짜 스캐너)과 Dart 채널 래퍼(NativeQrScanner).
import 'dart:async';
import 'dart:io';

import 'package:agettalk/protocol/limits.dart';
import 'package:agettalk/security/channel_methods.dart';
import 'package:agettalk/security/native_security_channel.dart';
import 'package:agettalk/security/pairing_token_registry.dart';
import 'package:agettalk/security/qr_scanner.dart';
import 'package:agettalk/security/security_exception.dart';
import 'package:agettalk/ui/privacy.dart';
import 'package:agettalk/ui/screens/pairing_screen.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import '../security/native_fixtures.dart';

class _FakeScanner implements QrScanner {
  final List<Completer<String?>> scans = [];
  int cancels = 0;

  @override
  Future<String?> scan() {
    final c = Completer<String?>();
    scans.add(c);
    return c.future;
  }

  @override
  Future<void> cancel() async {
    cancels++;
    for (final c in scans) {
      if (!c.isCompleted) c.complete(null);
    }
  }
}

void main() {
  final scanButton = find.byKey(const ValueKey('qr-scan'));
  final error = find.byKey(const ValueKey('pairing-error'));
  final startButton = find.byKey(const ValueKey('pairing-start'));

  group('pairing screen scan', () {
    late _FakeScanner scanner;
    late List<MethodCall> calls;

    setUp(() {
      scanner = _FakeScanner();
      calls = [];
      PrivacyChannel.resetForTest();
    });

    Future<void> open(WidgetTester tester) async {
      tester.view.physicalSize = const Size(1080, 4000);
      tester.view.devicePixelRatio = 2;
      addTearDown(tester.view.reset);
      final messenger = tester.binding.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(NativeSecurityChannel.methods, (
        call,
      ) async {
        calls.add(call);
        return null;
      });
      addTearDown(
        () => messenger.setMockMethodCallHandler(
          NativeSecurityChannel.methods,
          null,
        ),
      );
      await tester.pumpWidget(
        MaterialApp(
          home: PairingScreen(
            registry: PairingTokenRegistry(),
            scanner: scanner,
          ),
        ),
      );
    }

    FilledButton scanWidget(WidgetTester tester) =>
        tester.widget<FilledButton>(scanButton);

    List<Object?> secureCalls() => [
      for (final c in calls)
        if (c.method == ChannelMethods.privacySetSecure)
          (c.arguments as Map)['enabled'],
    ];

    testWidgets(
      'a scanned pairing QR fills the screen; the token is not shown',
      (tester) async {
        await open(tester);
        expect(find.text('QR 스캔'), findsOneWidget);
        expect(find.textContaining('미구현'), findsNothing);

        await tester.tap(scanButton);
        await tester.pump();
        expect(scanner.scans, hasLength(1));
        // 스캔하는 동안 화면 보호를 잡고, 다른 동작은 막는다.
        expect(PrivacyChannel.secureRequested, isTrue);
        expect(scanWidget(tester).onPressed, isNull);
        expect(find.text('스캔 중…'), findsOneWidget);
        expect(
          tester
              .widget<OutlinedButton>(find.byKey(const ValueKey('qr-parse')))
              .onPressed,
          isNull,
        );

        scanner.scans.single.complete(qrJson());
        await tester.pump();
        await tester.pump();
        expect(PrivacyChannel.secureRequested, isFalse);
        expect(secureCalls(), [true, false]);
        expect(find.text('Home PC'), findsOneWidget);
        expect(tester.widget<FilledButton>(startButton).onPressed, isNotNull);
        expect(find.textContaining(testToken), findsNothing);
        // 스캔한 내용은 입력창에 들어가지 않는다.
        expect(
          tester
              .widget<TextField>(find.byKey(const ValueKey('qr-input')))
              .controller!
              .text,
          isEmpty,
        );
        expect(error, findsNothing);
        expect(scanWidget(tester).onPressed, isNotNull);
      },
    );

    testWidgets('a second tap while scanning does not start another scan', (
      tester,
    ) async {
      await open(tester);
      await tester.tap(scanButton);
      await tester.pump();
      await tester.tap(scanButton, warnIfMissed: false);
      await tester.pump();
      expect(scanner.scans, hasLength(1));
      scanner.scans.single.complete(null);
      await tester.pump();
    });

    testWidgets('cancelling changes nothing and shows no error', (
      tester,
    ) async {
      await open(tester);
      await tester.tap(scanButton);
      await tester.pump();
      scanner.scans.single.complete(null);
      await tester.pump();
      expect(error, findsNothing);
      expect(startButton, findsNothing);
      expect(PrivacyChannel.secureRequested, isFalse);
      expect(scanWidget(tester).onPressed, isNotNull);
    });

    testWidgets('a denied permission explains itself and pasting still works', (
      tester,
    ) async {
      await open(tester);
      for (final (code, text) in [
        (SecurityErrorCodes.qrPermissionDenied, '카메라 권한을 허용하지 않아'),
        (SecurityErrorCodes.qrPermissionPermanentlyDenied, '휴대폰 설정에서'),
        (SecurityErrorCodes.qrNoCamera, '카메라를 찾지 못했습니다'),
        (SecurityErrorCodes.qrCameraFailed, '카메라를 열지 못했습니다'),
        (SecurityErrorCodes.qrTooLarge, '너무 깁니다'),
      ]) {
        await tester.tap(scanButton);
        await tester.pump();
        scanner.scans.last.completeError(BridgeSecurityException(code));
        await tester.pump();
        await tester.pump();
        expect(find.textContaining(text), findsOneWidget, reason: code);
        expect(PrivacyChannel.secureRequested, isFalse);
      }

      await tester.enterText(find.byKey(const ValueKey('qr-input')), qrJson());
      await tester.tap(find.byKey(const ValueKey('qr-parse')));
      await tester.pump();
      expect(error, findsNothing);
      expect(find.text('Home PC'), findsOneWidget);
    });

    testWidgets('another QR is refused without echoing its content', (
      tester,
    ) async {
      await open(tester);
      await tester.tap(scanButton);
      await tester.pump();
      scanner.scans.single.complete('{"surpriseKey":"x"}');
      await tester.pump();
      await tester.pump();
      expect(find.textContaining('페어링 QR 코드가 아니거나'), findsOneWidget);
      expect(find.textContaining('surpriseKey'), findsNothing);
      expect(startButton, findsNothing);
    });

    testWidgets('a failed scan does not drop a QR read earlier', (
      tester,
    ) async {
      await open(tester);
      await tester.tap(scanButton);
      await tester.pump();
      scanner.scans.last.complete(qrJson());
      await tester.pump();
      await tester.pump();
      await tester.tap(scanButton);
      await tester.pump();
      scanner.scans.last.complete(null);
      await tester.pump();
      expect(find.text('Home PC'), findsOneWidget);
    });

    testWidgets('leaving the screen while scanning cancels the scan', (
      tester,
    ) async {
      await open(tester);
      await tester.tap(scanButton);
      await tester.pump();
      await tester.pumpWidget(const SizedBox());
      expect(scanner.cancels, 1);
      await tester.pump();
      expect(PrivacyChannel.secureRequested, isFalse);
    });
  });

  group('NativeQrScanner', () {
    TestWidgetsFlutterBinding.ensureInitialized();
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

    void reply(Object? Function(MethodCall call) handler) {
      messenger.setMockMethodCallHandler(
        NativeSecurityChannel.methods,
        (call) async => handler(call),
      );
    }

    tearDown(
      () => messenger.setMockMethodCallHandler(
        NativeSecurityChannel.methods,
        null,
      ),
    );

    test('returns the text, or null when cancelled', () async {
      final json = qrJson();
      reply((call) {
        expect(call.method, ChannelMethods.qrScan);
        return {'text': json};
      });
      expect(await const NativeQrScanner().scan(), json);
      reply((_) => null);
      expect(await const NativeQrScanner().scan(), isNull);
    });

    test('refuses malformed and oversized replies', () async {
      for (final bad in [
        {'text': ''},
        {'text': 1},
        {'text': 'x', 'more': 1},
        'x',
      ]) {
        reply((_) => bad);
        await expectLater(
          const NativeQrScanner().scan(),
          throwsCode(SecurityErrorCodes.malformedReply),
        );
      }
      reply((_) => {'text': 'x' * 4097});
      await expectLater(
        const NativeQrScanner().scan(),
        throwsCode(SecurityErrorCodes.qrTooLarge),
      );
    });

    test('keeps the fixed qr.* codes', () async {
      for (final code in [
        SecurityErrorCodes.qrNoCamera,
        SecurityErrorCodes.qrPermissionDenied,
        SecurityErrorCodes.qrPermissionPermanentlyDenied,
        SecurityErrorCodes.qrCameraFailed,
        SecurityErrorCodes.qrTooLarge,
        SecurityErrorCodes.busy,
      ]) {
        reply((_) => throw PlatformException(code: code));
        await expectLater(const NativeQrScanner().scan(), throwsCode(code));
      }
    });

    test('cancel calls native and ignores failures', () async {
      final seen = <String>[];
      reply((call) {
        seen.add(call.method);
        throw PlatformException(code: 'internal');
      });
      await const NativeQrScanner().cancel();
      expect(seen, [ChannelMethods.qrCancel]);
    });
  });

  test('Kotlin and Swift use the same qr.* codes and size limit as Dart', () {
    final kotlin = File(
      'android/app/src/main/kotlin/io/initl/agettalk/security/BridgeSecurityException.kt',
    ).readAsStringSync();
    final swift = File('ios/Runner/Security/SecurityError.swift')
        .readAsStringSync();
    for (final code in [
      SecurityErrorCodes.qrNoCamera,
      SecurityErrorCodes.qrPermissionDenied,
      SecurityErrorCodes.qrPermissionPermanentlyDenied,
      SecurityErrorCodes.qrCameraFailed,
      SecurityErrorCodes.qrTooLarge,
    ]) {
      expect(kotlin, contains('"$code"'));
      expect(swift, contains('"$code"'));
      expect(SecurityErrorCodes.native, contains(code));
    }
    expect(ProtocolLimits.maxQrPayloadBytes, 4 * 1024);
    expect(
      File(
        'android/app/src/main/kotlin/io/initl/agettalk/security/QrDecoder.kt',
      ).readAsStringSync(),
      contains('MAX_PAYLOAD_BYTES = 4 * 1024'),
    );
    expect(
      File('ios/Runner/Security/QrScanner.swift').readAsStringSync(),
      contains('maxPayloadBytes = 4 * 1024'),
    );
  });
}
