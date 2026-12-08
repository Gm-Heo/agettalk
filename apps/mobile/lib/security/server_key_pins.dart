/// 서버 키 인계의 네이티브 쪽 (PROTOCOL.md §1.4, SEC-KEY-04·05).
///
/// 서명 확인과 저장은 모두 네이티브(Android `CredentialManager.pinNext`, iOS 미검증 (Mac 빌드
/// 필요))가 한다. Dart 는 받은 값을 넘기고 결과(다음 pin 과 기한)만 쓴다.
library;

import '../protocol/server_key.dart';
import 'channel_methods.dart';
import 'native_security_channel.dart';
import 'spki_pin.dart';

/// 네이티브가 확인해 보관한 다음 pin.
class PinnedNext {
  const PinnedNext(this.pin, this.until);

  final String pin;
  final DateTime until;
}

abstract interface class ServerKeyPins {
  /// [next] 를 저장된 pin 으로 확인하고 다음 pin 으로 보관한다. 확인에 실패하면
  /// `BridgeSecurityException`(`pin.mismatch` 등)이고 아무것도 바꾸지 않는다.
  Future<PinnedNext> pinNext(String bridgeId, ServerKeyNext next);

  /// 보관한 다음 pin 을 지운다.
  Future<void> clearNext(String bridgeId);

  /// 다음 pin 으로 연결이 됐다: 그 pin 을 기록의 pin 으로 바꾼다.
  Future<void> promote(String bridgeId, String pin);
}

class NativeServerKeyPins implements ServerKeyPins {
  const NativeServerKeyPins();

  /// `untilMillis` 의 상한(2^52, Kotlin 쪽 Long 이 그대로 온다).
  static const int _maxMillis = 1 << 52;

  @override
  Future<PinnedNext> pinNext(String bridgeId, ServerKeyNext next) async {
    final raw = await NativeSecurityChannel.invoke(
      ChannelMethods.credentialPinNext,
      {
        'bridgeId': bridgeId.toLowerCase(),
        'spkiDer': next.spkiDer,
        'currentSpkiDer': next.currentSpkiDer,
        'until': next.until,
        'signature': next.signature,
      },
    );
    final r = NativeReply(raw, const {'pin', 'untilMillis'});
    final pin = r.string('pin');
    final ms = r.integer('untilMillis', min: 0, max: _maxMillis);
    // 네이티브가 돌려준 pin 이 받은 키의 것이 아니면 쓰지 않는다.
    if (!SpkiPin.verifySpki(spkiDer: next.spkiDer, expectedFingerprint: pin)) {
      NativeSecurityChannel.malformed();
    }
    return PinnedNext(pin, DateTime.fromMillisecondsSinceEpoch(ms, isUtc: true));
  }

  @override
  Future<void> clearNext(String bridgeId) => NativeSecurityChannel.invokeVoid(
    ChannelMethods.credentialPinNextClear,
    {'bridgeId': bridgeId.toLowerCase()},
  );

  @override
  Future<void> promote(String bridgeId, String pin) =>
      NativeSecurityChannel.invokeVoid(ChannelMethods.credentialPinPromote, {
        'bridgeId': bridgeId.toLowerCase(),
        'pin': pin,
      });
}
