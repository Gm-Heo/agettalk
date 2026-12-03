/// 원격 텍스트(터미널 출력, 경로) 복사의 단일 경로 (보안 리뷰 L1).
///
/// - iOS: 네이티브 `clipboard.copySensitive {text, expirySeconds}` — `UIPasteboard` 에
///   `.localOnly`(Universal Clipboard 로 다른 기기에 가지 않음)와 만료(약 60초)를 붙여 넣는다.
///   `clipboard.clearOwn` 은 이 앱이 넣은 항목이 아직 있을 때만(`changeCount` 비교) 비운다.
/// - Android(S7): 같은 메서드. `ClipDescription.EXTRA_IS_SENSITIVE` 와 무작위 표식을 붙여 넣고,
///   만료·잠금 때 표식이 같은 항목일 때만 비운다(내용은 읽지 않는다). 앱이 백그라운드라 OS 가
///   클립보드를 보여 주지 않으면 비우지 않고, 다시 앞으로 올 때 확인한다.
/// - 네이티브가 없을 때(`MissingPluginException`)만 Flutter `Clipboard` 로 넣고 비운다(민감 표시·만료
///   없음, 그 사이 다른 앱에서 복사한 것도 지워질 수 있다). 네이티브가 오류를 내면 빈 문자열로 덮지
///   않는다(다른 앱의 복사를 지우지 않는다).
/// - 호출자는 복사 전에 텍스트를 정리한다(`sanitizeCliText`, 경로는 `sanitizeSingleLine`).
library;

import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import '../security/channel_methods.dart';
import '../security/native_security_channel.dart';

abstract final class SensitiveClipboard {
  static const Duration expiry = Duration(seconds: 60);

  static bool _owned = false;
  static Timer? _expiryTimer;

  /// 시험용: 이 앱이 넣은 항목이 남아 있다고 보는지.
  @visibleForTesting
  static bool get owned => _owned;

  static Future<void> copy(String text) async {
    _expiryTimer?.cancel();
    if (_useNative) {
      try {
        await NativeSecurityChannel.methods.invokeMethod<void>(
          ChannelMethods.clipboardCopySensitive,
          {'text': text, 'expirySeconds': expiry.inSeconds},
        );
        _owned = true;
        return;
      } on MissingPluginException {
        // 아래 Flutter 클립보드로.
      } on PlatformException {
        // 네이티브가 거부했다: 일반 클립보드로 떨어뜨리지 않는다.
        _owned = false;
        rethrow;
      }
    }
    await Clipboard.setData(ClipboardData(text: text));
    _owned = true;
    _expiryTimer = Timer(expiry, () => unawaited(clearIfOwned()));
  }

  /// 이 앱이 넣은 항목이면 비운다. 앱 잠금 때 부른다.
  static Future<void> clearIfOwned() async {
    _expiryTimer?.cancel();
    _expiryTimer = null;
    if (!_owned) return;
    _owned = false;
    if (_useNative) {
      try {
        await NativeSecurityChannel.methods.invokeMethod<void>(
          ChannelMethods.clipboardClearOwn,
          const <String, Object?>{},
        );
        return;
      } on MissingPluginException {
        // 아래로.
      } on PlatformException {
        // 네이티브가 비우지 못했다: 다른 앱의 복사를 지울 수 있으므로 빈 문자열로 덮지 않는다.
        return;
      }
    }
    try {
      await Clipboard.setData(const ClipboardData(text: ''));
    } on Object catch (_) {
      // 비우지 못해도 잠금은 계속한다.
    }
  }

  /// iOS 와 Android(S7) 모두 네이티브가 있다.
  static bool get _useNative => NativeSecurityChannel.isSupported;
}
