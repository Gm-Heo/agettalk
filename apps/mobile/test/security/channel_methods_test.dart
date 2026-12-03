// 네이티브 메서드 이름의 단일 목록(lib/security/channel_methods.dart)과 Dart 호출·iOS·Android 의
// `case` 를 대조한다 (보안 리뷰 M1: Dart `privacy.setSnapshotBlur` ↔ Swift `screen.setSecure`
// 불일치 같은 것을 막는다).
import 'dart:io';

import 'package:agettalk/security/channel_methods.dart';
import 'package:flutter_test/flutter_test.dart';

Set<String> _cases(String path, RegExp pattern) {
  final text = File(path).readAsStringSync();
  return {for (final m in pattern.allMatches(text)) m.group(1)!};
}

void main() {
  test('Dart never passes a literal method name to the native channel', () {
    final call = RegExp(
      r'''(?:invokeMethod|invokeVoid|invoke|_call)(?:<[^>(]*>)?\(\s*['"]([^'"]+)['"]''',
    );
    final offenders = <String>[];
    for (final f in Directory('lib').listSync(recursive: true).whereType<File>()) {
      if (!f.path.endsWith('.dart')) continue;
      for (final m in call.allMatches(f.readAsStringSync())) {
        offenders.add('${f.path}: ${m.group(1)}');
      }
    }
    expect(offenders, isEmpty, reason: 'use ChannelMethods constants');
  });

  test('iOS SecurityChannels.swift handles exactly the iOS names', () {
    final swift = _cases(
      'ios/Runner/Security/SecurityChannels.swift',
      RegExp(r'case "([A-Za-z]+\.[A-Za-z_]+)":'),
    );
    expect(swift, ChannelMethods.ios);
    // 인자 이름도 Dart 와 같다: privacy.* 는 {enabled}.
    final text = File('ios/Runner/Security/SecurityChannels.swift').readAsStringSync();
    expect(RegExp(r'a\.bool\("enabled"\)').allMatches(text), hasLength(2));
    expect(text, isNot(contains('screen.setSecure')));
  });

  test('Android SecurityChannels.kt handles the names not pending S7', () {
    final kotlin = _cases(
      'android/app/src/main/kotlin/io/initl/agettalk/security/SecurityChannels.kt',
      RegExp(r'"([A-Za-z]+\.[A-Za-z_]+)"\s*->'),
    );
    expect(
      kotlin,
      ChannelMethods.all
          .difference(ChannelMethods.androidPendingS7)
          .difference(ChannelMethods.iosOnly),
      reason: 'when S7 lands, move names out of androidPendingS7',
    );
  });
}
