import 'dart:math';
import 'dart:typed_data';

import 'native_security_channel.dart';
import 'security_exception.dart';
import 'channel_methods.dart';

/// OS(`KeyInfo`)가 보고한 키 보안 수준. 원격 증명(attestation)으로 검증한 값이 아니다.
///
/// 소프트웨어 수준은 일부러 두지 않았다. 하드웨어 보호가 확인되지 않은 키는 거부한다.
enum KeySecurityLevel {
  strongBox('strongbox'),
  trustedEnvironment('trusted_environment'),

  /// 보안 하드웨어이지만 종류를 알 수 없음 (API 29–30 은 TEE/StrongBox 를 구분하지 못함).
  unknownSecure('unknown_secure');

  const KeySecurityLevel(this.wire);
  final String wire;
}

class DeviceKey {
  const DeviceKey({required this.spkiDer, required this.securityLevel});

  final Uint8List spkiDer;
  final KeySecurityLevel securityLevel;
}

/// 키 별칭 `agettalk.device.<bridgeId>.<32 hex>` (Kotlin `KeyAliases` 와 같은 규칙).
///
/// 브릿지마다 키가 다르고, 페어링할 때마다 새 별칭을 쓰므로 사용 중인 키를 덮어쓰지 않는다.
abstract final class DeviceKeyAlias {
  static String newCandidate(String bridgeId) {
    final random = Random.secure();
    final suffix = List.generate(
      16,
      (_) => random.nextInt(256).toRadixString(16).padLeft(2, '0'),
    ).join();
    return 'agettalk.device.${bridgeId.toLowerCase()}.$suffix';
  }
}

/// 기기 키 저장소 추상화 (요청서 §8.2, PROTOCOL.md §2).
///
/// 개인키는 Android Keystore·iOS Secure Enclave 안에서 생성되고 나오지 않는다 (iOS 는
/// `DeviceKeys.swift`, 미검증 (Mac 빌드 필요)).
/// Dart 는 공개키(SPKI)와 CSR 만 받는다. 개인키를 Dart 메모리, SharedPreferences, 파일,
/// SQLite, 로그에 두지 않는다.
///
/// 임의의 바이트에 서명하는 기능은 일부러 두지 않았다. 이 키는 TLS 신원이라 그런 기능이
/// 있으면 TLS CertificateVerify 를 위조할 수 있다. §5 서명은 ADR-0005 의 "남은 일" 참고.
abstract interface class DeviceKeyStore {
  /// 비내보내기 P-256 키를 생성(또는 기존 키 반환)한다. 하드웨어 보호가 아니면 실패한다.
  Future<DeviceKey> ensureKey(String alias);

  /// 페어링용 PKCS#10 CSR DER (하드웨어 키로 서명).
  Future<Uint8List> createCsr(String alias);

  /// 페어링에 실패한 후보 키를 지운다. 등록되어 사용 중인 키는 네이티브가 지우지 않는다.
  Future<void> discardCandidate(String alias);
}

/// 네이티브 구현: Android `AndroidDeviceKeys.kt`·`CredentialManager.kt`, iOS `DeviceKeys.swift`·
/// `CredentialManager.swift` (iOS 미검증 (Mac 빌드 필요)).
class NativeDeviceKeyStore implements DeviceKeyStore {
  const NativeDeviceKeyStore();

  static const int _maxCsrBytes = 4 * 1024;

  /// `id-ecPublicKey` + `prime256v1` + 비압축 점의 SPKI 헤더 (전체 91바이트).
  static const List<int> _p256SpkiPrefix = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, //
    0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
    0x42, 0x00, 0x04,
  ];

  @override
  Future<DeviceKey> ensureKey(String alias) async {
    final reply = NativeReply(
      await NativeSecurityChannel.invoke(ChannelMethods.keyEnsure, {'alias': alias}),
      const {'spki', 'securityLevel'},
    );
    final spki = reply.bytes('spki', maxLength: 91);
    if (spki.length != 91) NativeSecurityChannel.malformed();
    for (var i = 0; i < _p256SpkiPrefix.length; i++) {
      if (spki[i] != _p256SpkiPrefix[i]) NativeSecurityChannel.malformed();
    }
    final wire = reply.string('securityLevel');
    for (final level in KeySecurityLevel.values) {
      if (level.wire == wire) {
        return DeviceKey(spkiDer: spki, securityLevel: level);
      }
    }
    // 네이티브도 거부하지만, 알 수 없는 값은 여기서도 하드웨어 키로 보지 않는다.
    throw const BridgeSecurityException(
      SecurityErrorCodes.keyNotHardwareBacked,
    );
  }

  @override
  Future<Uint8List> createCsr(String alias) async => NativeReply.checkBytes(
    await NativeSecurityChannel.invoke(ChannelMethods.keyCsr, {'alias': alias}),
    maxLength: _maxCsrBytes,
  );

  @override
  Future<void> discardCandidate(String alias) =>
      NativeSecurityChannel.invokeVoid(ChannelMethods.keyDiscard, {'alias': alias});
}
