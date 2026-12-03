/// 개발용 가짜 Bridge 스위치.
///
/// `flutter run --dart-define=AGETTALK_DEV_FAKE_BRIDGE=true` 일 때만 켜진다. release 빌드에서는
/// 상수 false 이므로 가짜 코드는 트리 셰이킹으로 빠지며 실데이터로 쓰이지 않는다. 켜지면 화면은
/// 모든 목록·방에 "개발용 가짜 Bridge" 를 표시한다.
library;

import 'package:flutter/foundation.dart';

const bool kDevFakeBridge =
    !kReleaseMode && bool.fromEnvironment('AGETTALK_DEV_FAKE_BRIDGE');
