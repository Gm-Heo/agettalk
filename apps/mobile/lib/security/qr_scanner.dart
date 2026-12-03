import 'dart:convert';

import '../protocol/limits.dart';
import 'channel_methods.dart';
import 'native_security_channel.dart';
import 'security_exception.dart';

/// 페어링 QR 카메라 스캔.
///
/// 돌려준 문자열에는 1회용 페어링 토큰이 들어 있다. 호출자는 곧바로 `QrPairingPayload.parse` 에
/// 넘기고, 로그·저장·복사하거나 입력창에 넣지 않는다.
abstract interface class QrScanner {
  /// QR 내용, 또는 사용자가 취소했으면 null. 실패는 [BridgeSecurityException] (`qr.*`, `busy`,
  /// `platform.unsupported` 등).
  Future<String?> scan();

  /// 진행 중인 [scan] 을 끝낸다(그 결과는 null). 진행 중이 아니면 아무것도 하지 않는다.
  Future<void> cancel();
}

/// Android `QrScanner.kt`(CameraX + ZXing), iOS `QrScanner.swift`(AVFoundation,
/// **미검증 (Mac 빌드 필요)**).
class NativeQrScanner implements QrScanner {
  const NativeQrScanner();

  @override
  Future<String?> scan() async {
    final raw = await NativeSecurityChannel.invoke(ChannelMethods.qrScan, {});
    if (raw == null) return null;
    final text = NativeReply(raw, const {'text'}).string('text');
    // 네이티브도 막지만 여기서 다시 확인한다.
    if (utf8.encode(text).length > ProtocolLimits.maxQrPayloadBytes) {
      throw const BridgeSecurityException(SecurityErrorCodes.qrTooLarge);
    }
    return text;
  }

  @override
  Future<void> cancel() async {
    try {
      await NativeSecurityChannel.invokeVoid(ChannelMethods.qrCancel, {});
    } on BridgeSecurityException {
      // 취소는 최선을 다할 뿐이다. 네이티브가 없거나 이미 끝났으면 할 일이 없다.
    }
  }
}
