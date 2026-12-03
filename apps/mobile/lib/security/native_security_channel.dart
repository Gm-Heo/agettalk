import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import 'security_exception.dart';

/// 네이티브 보안 코드와의 채널: Android `SecurityChannels.kt`, iOS
/// `ios/Runner/Security/SecurityChannels.swift`(**미검증 (Mac 빌드 필요)**).
///
/// 그 밖의 플랫폼은 구현이 없으며 항상 `platform.unsupported` 로 실패한다.
/// 소프트웨어 키나 검증 생략으로 대체하지 않는다.
abstract final class NativeSecurityChannel {
  static const MethodChannel methods = MethodChannel(
    'io.initl.agettalk/security',
  );
  static const EventChannel events = EventChannel(
    'io.initl.agettalk/ws_events',
  );

  static bool get isSupported =>
      !kIsWeb &&
      (defaultTargetPlatform == TargetPlatform.android ||
          defaultTargetPlatform == TargetPlatform.iOS);

  /// 모든 실패를 고정 코드의 [BridgeSecurityException] 으로 바꾼다.
  static Future<Object?> invoke(
    String method,
    Map<String, Object?> arguments,
  ) async {
    if (!isSupported) {
      throw const BridgeSecurityException(
        SecurityErrorCodes.unsupportedPlatform,
      );
    }
    try {
      return await methods.invokeMethod<Object?>(method, arguments);
    } on PlatformException catch (e) {
      throw BridgeSecurityException(
        SecurityErrorCodes.native.contains(e.code)
            ? e.code
            : SecurityErrorCodes.internal,
      );
    } on MissingPluginException {
      throw const BridgeSecurityException(
        SecurityErrorCodes.unsupportedPlatform,
      );
    }
  }

  /// 값이 없어야 하는 응답. 다른 값이 오면 실패로 처리한다.
  static Future<void> invokeVoid(
    String method,
    Map<String, Object?> arguments,
  ) async {
    if (await invoke(method, arguments) != null) malformed();
  }

  static Never malformed() =>
      throw const BridgeSecurityException(SecurityErrorCodes.malformedReply);
}

/// 네이티브 응답/이벤트 map 의 엄격한 리더. 키 집합과 타입이 정확히 맞아야 한다.
class NativeReply {
  NativeReply(Object? raw, Set<String> keys) : _map = _check(raw, keys);

  final Map<Object?, Object?> _map;

  static Map<Object?, Object?> _check(Object? raw, Set<String> keys) {
    if (raw is! Map ||
        raw.length != keys.length ||
        !keys.every(raw.containsKey)) {
      NativeSecurityChannel.malformed();
    }
    return raw;
  }

  String string(String key) {
    final v = _map[key];
    if (v is! String || v.isEmpty) NativeSecurityChannel.malformed();
    return v;
  }

  int integer(String key, {required int min, required int max}) {
    final v = _map[key];
    if (v is! int || v < min || v > max) NativeSecurityChannel.malformed();
    return v;
  }

  Uint8List bytes(
    String key, {
    required int maxLength,
    bool allowEmpty = false,
  }) => checkBytes(_map[key], maxLength: maxLength, allowEmpty: allowEmpty);

  static Uint8List checkBytes(
    Object? v, {
    required int maxLength,
    bool allowEmpty = false,
  }) {
    if (v is! Uint8List || v.length > maxLength || (v.isEmpty && !allowEmpty)) {
      NativeSecurityChannel.malformed();
    }
    return v;
  }
}
