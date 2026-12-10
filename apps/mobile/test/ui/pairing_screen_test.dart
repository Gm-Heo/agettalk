import 'dart:convert';

import 'package:agettalk/security/bridge_credential_store.dart';
import 'package:agettalk/security/native_security_channel.dart';
import 'package:agettalk/security/pairing_token_registry.dart';
import 'package:agettalk/security/sas.dart';
import 'package:agettalk/session/app_model.dart';
import 'package:agettalk/ui/motion.dart';
import 'package:agettalk/ui/screens/pairing_screen.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import '../security/native_fixtures.dart';

Uint8List _json(Object body) => utf8.encode(jsonEncode(body));

/// 안내 단계의 점 입자는 움직임이 켜져 있으면 계속 물결쳐 pumpAndSettle 이 끝나지 않는다. 이 파일은
/// 페어링 절차만 보므로 앱 설정 "움직임"을 끈다(입자 움직임은 test/ui/motion_test.dart).
Widget pairingApp(PairingTokenRegistry registry) => MotionScope(
  prefs: MotionPrefs(enabled: false),
  child: MaterialApp(home: PairingScreen(registry: registry)),
);

void main() {
  late List<String> calls;
  late Map<String, Object? Function(Map<Object?, Object?> args)> handlers;
  List<int>? clientNonce;
  late PairingTokenRegistry registry;

  setUp(() {
    // 같은 QR 을 쓰는 테스트가 서로 막지 않도록 테스트마다 새 목록을 쓴다.
    registry = PairingTokenRegistry();
    calls = [];
    clientNonce = null;
    handlers = {
      'credential.get': (_) => null,
      'key.ensure': (_) => {
        'spki': deviceSpki,
        'securityLevel': 'trusted_environment',
      },
      'key.csr': (_) => Uint8List.fromList([0x30, 0]),
      'key.discard': (_) => null,
      'pairing.server_key': (_) => {'serverSpki': serverSpki},
      'pairing.reveal': (args) {
        final body = jsonDecode(utf8.decode(args['body']! as Uint8List));
        final nonce = (body as Map<String, Object?>)['clientNonce']! as String;
        clientNonce = base64Url.decode('$nonce=');
        return {
          'status': 200,
          'body': _json({'status': 'pending_approval'}),
          'serverSpki': serverSpki,
        };
      },
      'pairing.csr': (_) {
        return {
          'status': 200,
          'body': _json({
            'pairingId': testPairingId,
            'serverNonce': base64Url
                .encode(List.filled(32, 2))
                .replaceAll('=', ''),
          }),
          'serverSpki': serverSpki,
        };
      },
      'pairing.status': (_) => {
        'status': 200,
        'body': _json({'status': 'pending_approval'}),
        'serverSpki': serverSpki,
      },
      'credential.commit': (_) => null,
      'credential.delete': (_) => null,
    };
  });

  Future<void> paste(WidgetTester tester) async {
    await tester.enterText(find.byKey(const ValueKey('qr-input')), qrJson());
    await tester.tap(find.byKey(const ValueKey('qr-parse')));
    await tester.pump();
  }

  Future<void> open(WidgetTester tester, {AppModel? model}) async {
    tester.view.physicalSize = const Size(1080, 4000);
    tester.view.devicePixelRatio = 2;
    addTearDown(tester.view.reset);
    final messenger = tester.binding.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(NativeSecurityChannel.methods, (
      call,
    ) async {
      calls.add(call.method);
      return handlers[call.method]!(call.arguments as Map<Object?, Object?>);
    });
    addTearDown(
      () => messenger.setMockMethodCallHandler(
        NativeSecurityChannel.methods,
        null,
      ),
    );
    final app = pairingApp(registry);
    await tester.pumpWidget(
      model == null ? app : AppScope(model: model, child: app),
    );
    await paste(tester);
  }

  Future<void> start(WidgetTester tester) async {
    await tester.tap(find.byKey(const ValueKey('pairing-start')));
    for (var i = 0; i < 20; i++) {
      await tester.pump();
    }
  }

  final codeInput = find.byKey(const ValueKey('code-input'));
  final codeSubmit = find.byKey(const ValueKey('code-submit'));

  /// PC 에 표시될 코드.
  String pcCode() => Sas.compute(
    bridgeId: testBridgeId,
    serverSpkiDer: serverSpki,
    deviceSpkiDer: deviceSpki,
    clientNonce: clientNonce!,
    serverNonce: List.filled(32, 2),
  );

  Future<void> enterCode(WidgetTester tester, String code) async {
    await tester.enterText(codeInput, code);
    await tester.pump();
    await tester.tap(codeSubmit);
    await tester.pump();
  }

  void approve() => handlers['pairing.status'] = (_) => {
    'status': 200,
    'body': _json({
      'status': 'approved',
      'deviceId': testDeviceId,
      'certificateDer': base64.encode([1]),
      'caCertDer': base64.encode([2]),
      'serviceEndpoint': 'wss://192.168.0.10:18443/v1/ws',
      'permissions': ['room.read'],
    }),
    'serverSpki': serverSpki,
  };

  final success = find.byKey(const ValueKey('pairing-success'));
  final error = find.byKey(const ValueKey('pairing-error'));
  final sasCode = find.byKey(const ValueKey('sas-code'));
  final startButton = find.byKey(const ValueKey('pairing-start'));

  testWidgets('shows the code only after a match, success after storing', (
    tester,
  ) async {
    final semantics = tester.ensureSemantics();
    await open(tester);
    // 토큰은 화면에 남지 않는다.
    expect(find.textContaining(testToken), findsNothing);
    expect(codeInput, findsNothing);

    await start(tester);
    final code = pcCode();
    final spaced = code.split('').join(' ');
    final shown = '${code.substring(0, 3)} ${code.substring(3)}';
    void expectCodeHidden() {
      expect(sasCode, findsNothing);
      for (final text in [code, shown, spaced]) {
        expect(find.textContaining(text, findRichText: true), findsNothing);
        expect(find.bySemanticsLabel(RegExp(text)), findsNothing);
      }
    }

    expect(codeInput, findsOneWidget);
    expectCodeHidden();

    await enterCode(tester, code == '000000' ? '000001' : '000000');
    expect(find.textContaining('남은 횟수: 2번'), findsOneWidget);
    // 첫 번째 오류부터 중단하는 방법을 알린다.
    expect(find.textContaining('맞게 입력했는데도 다르면 멈추세요'), findsOneWidget);
    expect(find.textContaining('이 요청을 거절하고 새 QR 코드로'), findsOneWidget);
    expect(tester.widget<TextField>(codeInput).controller!.text, isEmpty);
    expectCodeHidden();

    await enterCode(tester, code == '000000' ? '000001' : '000000');
    expect(find.textContaining('남은 횟수: 1번'), findsOneWidget);
    expect(find.textContaining('맞게 입력했는데도 다르면 멈추세요'), findsOneWidget);
    expectCodeHidden();

    await enterCode(tester, code);
    expect(tester.widget<Text>(sasCode).data, shown);
    // Card 가 자식의 라벨을 합치므로 부분 일치로 찾는다.
    expect(find.bySemanticsLabel(RegExp(spaced)), findsOneWidget);
    expect(find.textContaining('확인한 뒤 PC에서 승인하세요'), findsOneWidget);
    expect(codeInput, findsNothing);
    expect(success, findsNothing);
    expect(calls, isNot(contains('credential.commit')));

    approve();
    await tester.pump(const Duration(seconds: 2));
    await tester.pumpAndSettle();
    expect(calls, contains('credential.commit'));
    expect(success, findsOneWidget);
    expect(find.textContaining('신뢰 실행 환경(TEE)'), findsOneWidget);
    expect(find.textContaining('브릿지 목록에 추가했습니다'), findsOneWidget);
    expect(error, findsNothing);
    expect(sasCode, findsNothing);
    expect(startButton, findsNothing);
    semantics.dispose();
  });

  testWidgets('an early approval is stored only after the code matches', (
    tester,
  ) async {
    approve();
    await open(tester);
    await start(tester);
    await tester.pump(const Duration(seconds: 10));
    expect(calls, contains('pairing.status'));
    expect(calls, isNot(contains('credential.commit')));
    expect(success, findsNothing);
    expect(codeInput, findsOneWidget);
    expect(sasCode, findsNothing);

    await enterCode(tester, pcCode());
    await tester.pumpAndSettle();
    expect(calls, contains('credential.commit'));
    expect(success, findsOneWidget);
  });

  testWidgets('three wrong codes end the attempt and warn about the PC', (
    tester,
  ) async {
    approve();
    await open(tester);
    await start(tester);
    final wrong = pcCode() == '000000' ? '000001' : '000000';
    for (var i = 0; i < 3; i++) {
      await enterCode(tester, wrong);
    }
    await tester.pump(const Duration(seconds: 2));
    await tester.pumpAndSettle();
    expect(find.textContaining('3번 틀려'), findsOneWidget);
    expect(find.textContaining('PC의 기기 목록에서 해제'), findsOneWidget);
    expect(codeInput, findsNothing);
    expect(sasCode, findsNothing);
    expect(startButton, findsNothing);
    expect(calls, contains('key.discard'));
    expect(calls, isNot(contains('credential.commit')));
  });

  testWidgets('the code field takes six digits, with no autofill', (
    tester,
  ) async {
    final semantics = tester.ensureSemantics();
    await open(tester);
    await start(tester);
    final field = tester.widget<TextField>(codeInput);
    expect(field.keyboardType, TextInputType.number);
    expect(field.autofillHints, isNull);
    expect(field.autocorrect, isFalse);
    expect(field.enableSuggestions, isFalse);
    expect(field.enableIMEPersonalizedLearning, isFalse);
    expect(find.bySemanticsLabel(RegExp('PC에 표시된 6자리 코드')), findsOneWidget);

    await tester.enterText(codeInput, '12a-3 4');
    await tester.pump();
    expect(field.controller!.text, '1234');
    expect(tester.widget<FilledButton>(codeSubmit).onPressed, isNull);
    await tester.enterText(codeInput, '１２３456789');
    await tester.pump();
    expect(field.controller!.text, '456789');
    expect(tester.widget<FilledButton>(codeSubmit).onPressed, isNotNull);
    semantics.dispose();

    await tester.tap(find.byKey(const ValueKey('pairing-cancel')));
    await tester.pump(const Duration(seconds: 2));
    await tester.pumpAndSettle();
  });

  testWidgets('names the PC and warns to use only its own screen', (
    tester,
  ) async {
    await open(tester);
    void expectShown() {
      expect(find.text('Home PC'), findsOneWidget);
      expect(find.text('https://192.168.0.10:18444'), findsOneWidget);
      expect(find.text('wss://192.168.0.10:18443/v1/ws'), findsOneWidget);
      expect(find.text(serverPin), findsOneWidget);
      expect(find.byKey(const ValueKey('own-pc-warning')), findsOneWidget);
      expect(find.textContaining('내 PC의 AGETTALK 화면에 표시된'), findsOneWidget);
    }

    expectShown();
    await start(tester);
    expect(codeInput, findsOneWidget);
    expectShown();
    await tester.tap(find.byKey(const ValueKey('pairing-cancel')));
    await tester.pump(const Duration(seconds: 2));
    await tester.pumpAndSettle();
  });

  testWidgets('leaving the screen discards the key despite an approval', (
    tester,
  ) async {
    approve();
    await open(tester);
    await start(tester);
    expect(calls, isNot(contains('key.discard')));
    await tester.pumpWidget(const SizedBox());
    await tester.pump(const Duration(seconds: 4));
    await tester.pumpAndSettle();
    expect(calls, contains('key.discard'));
    expect(calls, isNot(contains('credential.commit')));
  });

  testWidgets('a pin mismatch is a clear error that cannot be retried', (
    tester,
  ) async {
    handlers['pairing.csr'] = (_) =>
        throw PlatformException(code: 'pin.mismatch');
    await open(tester);
    await start(tester);
    expect(error, findsOneWidget);
    expect(find.textContaining('서버 키가 QR 코드의 지문과 다릅니다'), findsOneWidget);
    expect(sasCode, findsNothing);
    expect(success, findsNothing);
    expect(startButton, findsNothing);
    expect(calls, contains('key.discard'));
    expect(calls, isNot(contains('credential.commit')));
  });

  testWidgets('a software-backed key is refused and reported', (tester) async {
    handlers['key.ensure'] = (_) => {
      'spki': deviceSpki,
      'securityLevel': 'software',
    };
    await open(tester);
    await start(tester);
    expect(find.textContaining('보안 하드웨어로 보호되지 않아'), findsOneWidget);
    expect(success, findsNothing);
    expect(calls, isNot(contains('pairing.csr')));
  });

  testWidgets('failing to store after approval is an error, not success', (
    tester,
  ) async {
    approve();
    handlers['credential.commit'] = (_) =>
        throw PlatformException(code: 'cert.key_mismatch');
    await open(tester);
    await start(tester);
    await enterCode(tester, pcCode());
    await tester.pump(const Duration(seconds: 2));
    await tester.pumpAndSettle();
    expect(find.textContaining('이 기기의 키와 맞지 않아'), findsOneWidget);
    expect(find.textContaining('PC의 기기 목록에서 해제'), findsOneWidget);
    expect(success, findsNothing);
  });

  testWidgets('cancelling ends the attempt without storing', (tester) async {
    await open(tester);
    await start(tester);
    expect(codeInput, findsOneWidget);
    await tester.tap(find.byKey(const ValueKey('pairing-cancel')));
    await tester.pump(const Duration(seconds: 2));
    await tester.pumpAndSettle();
    expect(find.textContaining('페어링을 취소했습니다'), findsOneWidget);
    expect(sasCode, findsNothing);
    expect(success, findsNothing);
    expect(calls, isNot(contains('credential.commit')));
  });

  testWidgets('the same QR is refused on a new screen, before any native call', (
    tester,
  ) async {
    await open(tester);
    await start(tester);
    expect(codeInput, findsOneWidget);
    await tester.tap(find.byKey(const ValueKey('pairing-cancel')));
    await tester.pump(const Duration(seconds: 2));
    await tester.pumpAndSettle();
    expect(calls.where((c) => c == 'pairing.csr'), hasLength(1));
    // 시도한 QR 은 화면에서 지워지지만 같은 내용을 다시 붙여 넣을 수 있다.
    expect(startButton, findsNothing);
    final before = [...calls];

    for (final fresh in [false, true]) {
      if (fresh) {
        // 화면을 나갔다 다시 들어와도 목록은 앱 전체에서 유지된다.
        await tester.pumpWidget(const SizedBox());
        await tester.pumpWidget(
          pairingApp(registry),
        );
      }
      await paste(tester);
      await tester.tap(startButton);
      for (var i = 0; i < 10; i++) {
        await tester.pump();
      }
      expect(find.textContaining('이미 페어링을 시도했습니다'), findsOneWidget);
      expect(calls, before);
      expect(startButton, findsNothing);
    }
  });

  testWidgets('a pin conflict needs confirmed deletion', (tester) async {
    handlers['credential.get'] = (_) => {
      'bridgeId': testBridgeId,
      'pin': 'sha256:${'A' * 43}',
      'alias': testAlias,
      'deviceId': testDeviceId,
      'serviceEndpoint': 'wss://192.168.0.10:18443/v1/ws',
    };
    await open(tester);
    await start(tester);
    expect(find.textContaining('서버 키가 다릅니다'), findsOneWidget);
    expect(calls, ['credential.get']);

    final delete = find.byKey(const ValueKey('delete-existing'));
    await tester.tap(delete);
    await tester.pumpAndSettle();
    await tester.tap(find.text('취소'));
    await tester.pumpAndSettle();
    expect(calls, isNot(contains('credential.delete')));

    await tester.tap(delete);
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('confirm-delete')));
    await tester.pumpAndSettle();
    expect(calls, contains('credential.delete'));
    expect(delete, findsNothing);
    expect(success, findsNothing);
  });

  testWidgets('deleting a listed bridge also removes its repository', (
    tester,
  ) async {
    handlers['credential.get'] = (_) => {
      'bridgeId': testBridgeId,
      'pin': 'sha256:${'A' * 43}',
      'alias': testAlias,
      'deviceId': testDeviceId,
      'serviceEndpoint': 'wss://192.168.0.10:18443/v1/ws',
    };
    final deleted = <String>[];
    final model = AppModel(const [], (id) async => deleted.add(id));
    addTearDown(model.dispose);
    model.addPaired(
      BridgeCredential(
        bridgeId: testBridgeId,
        serverKeyFingerprint: 'sha256:${'A' * 43}',
        keyAlias: testAlias,
        deviceId: testDeviceId,
        serviceEndpoint: Uri.parse('wss://192.168.0.10:18443/v1/ws'),
      ),
      'Home PC',
    );
    await open(tester, model: model);
    await start(tester);
    await tester.tap(find.byKey(const ValueKey('delete-existing')));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('confirm-delete')));
    await tester.pumpAndSettle();
    expect(deleted, [testBridgeId]);
    expect(model.bridges, isEmpty);
    // 모델이 지우므로 화면이 따로 지우지 않는다.
    expect(calls, isNot(contains('credential.delete')));
    expect(find.byKey(const ValueKey('delete-existing')), findsNothing);
  });

  testWidgets(
    'other platforms are clearly unsupported and cannot start',
    (tester) async {
      await open(tester);
      expect(find.byKey(const ValueKey('pairing-unsupported')), findsOneWidget);
      expect(tester.widget<FilledButton>(startButton).onPressed, isNull);
      expect(calls, isEmpty);
    },
    variant: const TargetPlatformVariant({
      TargetPlatform.linux,
      TargetPlatform.windows,
    }),
  );
}
