import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';

import 'dev/dev_mode.dart';
import 'session/app_model.dart';
import 'session/attach_sweep.dart';
import 'session/talk_auto_start.dart';
import 'ui/screens/bridge_list_screen.dart';
import 'ui/layout/duo_layout.dart';
import 'ui/motion.dart';
import 'ui/privacy.dart';
import 'ui/theme.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  // 개발용 가짜 Bridge 는 debug/profile 에서 --dart-define 으로 켤 때만 쓴다.
  final model = kDevFakeBridge ? AppModel.devFake() : AppModel();
  if (!kDevFakeBridge) {
    // 저장된 브릿지를 되살린다.
    unawaited(model.restoreFromNative());
  }
  // 주인이 고른 "움직임"(있으면 시스템 설정보다 앞선다).
  unawaited(MotionPrefs.shared.restore());
  // 채팅방을 열 때 꺼진 에이전트 자동 시작(설정과 이 폰에서 멈춘 기록).
  unawaited(TalkAutoStartPrefs.shared.restore());
  // 앞선 실행이 남긴 첨부 고르기 사본·다시 인코딩 결과를 지운다(알려진 모양만, attach_sweep.dart).
  unawaited(sweepAttachCopiesAtStartup());
  // iOS(iPhone Duo)에서만 접힘 정보를 MediaQuery 로 올린다(duo_kit). 다른 플랫폼은 그대로 통과.
  runApp(DuoBridgeHost(child: AgettalkApp(model: model)));
}

class AgettalkApp extends StatelessWidget {
  const AgettalkApp({super.key, required this.model, this.motion});

  final AppModel model;

  /// 앱 설정 "움직임". 없으면 앱 공용 값([MotionPrefs.shared], 선택은 저장된다).
  final MotionPrefs? motion;

  @override
  Widget build(BuildContext context) {
    return AppScope(
      model: model,
      child: MotionScope(
        prefs: motion ?? MotionPrefs.shared,
        child: MaterialApp(
        title: 'AGETTALK',
        debugShowCheckedModeBanner: false,
        theme: buildTheme(Brightness.light),
        darkTheme: buildTheme(Brightness.dark),
        // Mono Dusk: 기본은 다크(라이트 테마는 값만 준비).
        themeMode: ThemeMode.dark,
        locale: const Locale('ko'),
        supportedLocales: const [Locale('ko'), Locale('en')],
        localizationsDelegates: GlobalMaterialLocalizations.delegates,
        // 백그라운드로 가면 결과를 지우고 화면을 잠근다 (S6b).
        builder: (context, child) =>
            PrivacyGuard(
              repositories: () => model.bridges,
              // 사이드바·안전영역·두 영역은 여기서 한 번만 처리한다(화면마다 따로 하지 않는다).
              child: DuoLayout(child: child!),
            ),
        home: const BridgeListScreen(),
        ),
      ),
    );
  }
}
