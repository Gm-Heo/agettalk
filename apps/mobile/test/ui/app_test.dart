import 'package:agettalk/main.dart';
import 'package:agettalk/security/bridge_credential_store.dart';
import 'package:agettalk/session/app_model.dart';
import 'package:agettalk/session/room_models.dart';
import 'package:agettalk/ui/widgets/approval_sheet.dart';
import 'package:agettalk/ui/widgets/safe_cli_text.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import '../security/native_fixtures.dart';

void _usePhoneSurface(WidgetTester tester) {
  tester.view.physicalSize = const Size(1080, 2340);
  tester.view.devicePixelRatio = 2.75;
  addTearDown(tester.view.reset);
}

Future<void> _settle(WidgetTester tester) async {
  for (var i = 0; i < 10; i++) {
    await tester.pump(const Duration(milliseconds: 50));
  }
}

void main() {
  testWidgets('real mode starts with no bridges and no fake data', (tester) async {
    await tester.pumpWidget(AgettalkApp(model: AppModel()));
    expect(find.text('등록된 브릿지가 없습니다'), findsOneWidget);
    expect(find.text('QR 페어링'), findsOneWidget);
    expect(find.text('개발용 가짜'), findsNothing);
  });

  testWidgets(
    'pairing screen rejects bad payloads and never shows a fake code',
    (tester) async {
      _usePhoneSurface(tester);
      await tester.pumpWidget(AgettalkApp(model: AppModel()));
      await tester.tap(find.text('QR 페어링'));
      // 점 입자가 계속 물결치므로 pumpAndSettle 대신 화면 전환(250ms)이 끝날 만큼만 진행한다.
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      // 카메라 스캔이 주 버튼이고, 붙여넣기는 대체 경로로 남는다.
      expect(find.byKey(const ValueKey('qr-scan')), findsOneWidget);
      expect(find.text('QR 스캔'), findsOneWidget);
      expect(find.textContaining('미구현'), findsNothing);
      expect(find.text('카메라를 쓸 수 없을 때'), findsOneWidget);

      await tester.enterText(find.byKey(const ValueKey('qr-input')), '{"v":1}');
      await tester.tap(find.byKey(const ValueKey('qr-parse')));
      await tester.pump();
      expect(find.textContaining('잘못된 QR 페이로드'), findsOneWidget);

      await tester.enterText(find.byKey(const ValueKey('qr-input')), qrJson());
      await tester.tap(find.byKey(const ValueKey('qr-parse')));
      await tester.pump();
      expect(find.textContaining('잘못된 QR 페이로드'), findsNothing);
      expect(find.text('Home PC'), findsOneWidget);
      expect(find.byKey(const ValueKey('sas-code')), findsNothing);
    },
  );

  testWidgets('dev fake Bridge runs the screens through the repository', (
    tester,
  ) async {
    _usePhoneSurface(tester);
    final model = AppModel.devFake();
    final repo = model.bridges.single;
    expect(repo.isDevFake, isTrue);
    await tester.pumpWidget(AgettalkApp(model: model));
    expect(find.byKey(const ValueKey('dev-fake-notice')), findsOneWidget);

    await tester.tap(find.text('개발용 가짜 Bridge'));
    await _settle(tester);
    expect(repo.link, LinkState.online);
    expect(find.text('개발 서버'), findsOneWidget);
    expect(find.byKey(const ValueKey('dev-fake-notice')), findsWidgets);

    await tester.tap(find.text('개발 서버'));
    await _settle(tester);
    await tester.tap(find.byKey(const ValueKey('room-connect')));
    await _settle(tester);
    // 시트는 저절로 뜨지 않는다: "승인 요청 보기"를 눌러야 한다.
    expect(find.text('SSH 연결 승인'), findsNothing);
    await tester.tap(find.byKey(const ValueKey('approval-open')));
    await _settle(tester);
    expect(find.text('SSH 연결 승인'), findsOneWidget);
    expect(find.textContaining('SHA256:'), findsOneWidget);

    await tester.pump(kApprovalDwell);
    await tester.tap(find.byKey(const ValueKey('approval-approve')));
    await _settle(tester);
    final field = find.byKey(const ValueKey('secret-field-sshPassword'));
    expect(field, findsOneWidget);
    expect(tester.widget<TextField>(field).obscureText, isTrue);
    expect(tester.widget<TextField>(field).enableSuggestions, isFalse);
    await tester.enterText(field, 'pw-in-ui');
    await tester.tap(find.byKey(const ValueKey('secret-submit')));
    await _settle(tester);
    final room = repo.room('room-dev-ssh')!;
    expect(room.stage, ConnectStage.connected);
    expect(find.textContaining('pw-in-ui'), findsNothing);

    await tester.enterText(find.byKey(const ValueKey('chat-input')), '@c ls -al');
    await tester.pump();
    expect(find.textContaining('직접 명령'), findsWidgets);
    await tester.tap(find.byKey(const ValueKey('chat-send')));
    await _settle(tester);
    expect(find.textContaining('(개발용 가짜 출력)'), findsOneWidget);
    model.dispose();
  });

  testWidgets('a bridge can be removed from this phone after a confirmation', (tester) async {
    _usePhoneSurface(tester);
    final deleted = <String>[];
    final model = AppModel(const [], (id) async => deleted.add(id));
    model.addPaired(
      BridgeCredential(
        bridgeId: testBridgeId,
        serverKeyFingerprint: serverPin,
        keyAlias: 'agettalk.device.$testBridgeId.${'0' * 32}',
        deviceId: testDeviceId,
        serviceEndpoint: Uri.parse('wss://192.168.0.2:8443/ws'),
      ),
      'Home PC',
    );
    await tester.pumpWidget(AgettalkApp(model: model));
    expect(find.text('Home PC'), findsOneWidget);

    Future<void> openRemove() async {
      await tester.tap(find.byKey(const ValueKey('bridge-menu-$testBridgeId')));
      await _settle(tester);
      await tester.tap(find.byKey(const ValueKey('bridge-remove')));
      await _settle(tester);
    }

    await openRemove();
    expect(find.textContaining('PC'), findsWidgets);
    await tester.tap(find.text('취소'));
    await _settle(tester);
    expect(deleted, isEmpty, reason: 'nothing happens without the confirmation');
    expect(find.text('Home PC'), findsOneWidget);

    await openRemove();
    await tester.tap(find.byKey(const ValueKey('bridge-remove-confirm')));
    await _settle(tester);
    expect(deleted, [testBridgeId]);
    expect(model.bridges, isEmpty);
    expect(find.text('Home PC'), findsNothing);
    expect(find.text('이 휴대폰에서 브릿지를 지웠습니다'), findsOneWidget);
    model.dispose();
  });

  test('sanitizeCliText strips what the Bridge strips (§10.9)', () {
    expect(sanitizeCliText('a\u001b[31mb\u0007c\n\td'), 'a[31mbc\n\td');
    // Bridge `keep`: Cc, every Cf, U+034F, U+2028/2029, tag characters.
    final hidden = [
      0x202E, 0x2066, 0x200B, 0x200D, 0x2060, 0xFEFF, 0x00AD, 0x034F, 0x2028,
      0x2029, 0x061C, 0x0600, 0xFFF9, 0xE0001, 0xE0041, 0x1D173, 0x0085,
    ];
    for (final r in hidden) {
      expect(sanitizeCliText('x${String.fromCharCode(r)}y'), 'xy', reason: r.toRadixString(16));
    }
    expect(sanitizeCliText('é 日本 \u{1F600}'), 'é 日本 \u{1F600}');
    expect(sanitizeSingleLine('/home/a\nrm -rf x\t'), '/home/arm -rf x');
  });

  test('a very long displayed line is cut with a marker (L3)', () {
    final long = 'a' * (maxDisplayLineChars + 500);
    final cut = capDisplayLine(long);
    expect(cut, endsWith(lineCutMarker));
    expect(cut.length, maxDisplayLineChars + lineCutMarker.length);
    expect(capDisplayLines('short\n$long\nend').split('\n'), ['short', cut, 'end']);
    expect(capDisplayLine('ok'), 'ok');
  });

  test('splitCliSegments separates fenced code only', () {
    final s = splitCliSegments('a\n```\ncode\n```\n[link](http://x)');
    expect(s.map((e) => e.isCode), [false, true, false]);
    expect(s.last.text, '[link](http://x)');
  });
}
