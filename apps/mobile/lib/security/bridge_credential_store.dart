import 'dart:typed_data';

import '../protocol/endpoint.dart';
import '../protocol/json_guard.dart';
import '../protocol/name_rules.dart';
import '../protocol/protocol_exception.dart';
import 'native_security_channel.dart';
import 'security_exception.dart';
import 'spki_pin.dart';
import 'channel_methods.dart';

/// 등록된 브릿지 하나의 접속 정보. 비밀은 없다 ([keyAlias] 는 Keystore 키의 이름일 뿐이다).
class BridgeCredential {
  const BridgeCredential({
    required this.bridgeId,
    required this.serverKeyFingerprint,
    required this.keyAlias,
    required this.deviceId,
    required this.serviceEndpoint,
    this.displayName,
    this.nextPin,
    this.nextPinUntil,
  });

  final String bridgeId;
  final String serverKeyFingerprint;
  final String keyAlias;
  final String deviceId;
  final Uri serviceEndpoint;

  /// 브릿지 표시 이름(QR 의 `serverName`). 이름 없이 저장된 이전 기록은 null.
  final String? displayName;

  /// Bridge 가 알린 다음 서버 pin 과 그 기한 (PROTOCOL.md §1.4). 네이티브가 서명을 확인해 보관한
  /// 것만 있다. 지금 pin 이 맞지 않을 때 기한 전이면 이것으로 한 번 더 연결한다.
  final String? nextPin;
  final DateTime? nextPinUntil;

  /// 저장할 수 있는 표시 이름의 최대 UTF-8 바이트 (QR 문자열 상한과 같다).
  static const int maxDisplayNameBytes = 256;

  /// 저장·표시해도 되는 이름인지 ([isValidName] + 길이).
  static bool isStorableName(String name) =>
      isValidName(name) && utf8ByteLength(name) <= maxDisplayNameBytes;
}

/// 브릿지별 기기 인증서 저장소. 인증서는 bridgeId·pin·키 별칭과 함께 저장된다.
abstract interface class BridgeCredentialStore {
  /// 없으면 null. 기록이 손상되었으면 null 이 아니라 오류다.
  Future<BridgeCredential?> get(String bridgeId);

  /// 네이티브가 인증서 공개키와 Keystore 키의 일치 등을 검증한 뒤에만 저장하고,
  /// 그 다음에 이전 키를 지운다. 저장 전에 실패하면 이전 등록은 그대로 남는다.
  Future<void> commit({
    required BridgeCredential credential,
    required Uint8List certificateDer,
    required Uint8List caCertDer,
  });

  /// 이 브릿지의 키와 인증서를 모두 지운다. PC 쪽 등록은 PC 에서 따로 해제해야 한다.
  Future<void> delete(String bridgeId);
}

/// `credential.list` 항목: 비밀·키 이름·주소 없이 브릿지와 기기 ID 만.
class StoredBridgeRef {
  const StoredBridgeRef(this.bridgeId, this.deviceId);

  final String bridgeId;
  final String deviceId;
}

class NativeBridgeCredentialStore implements BridgeCredentialStore {
  const NativeBridgeCredentialStore();

  /// 저장된 브릿지 목록 (`credential.list` → `[{bridgeId, deviceId}]`). 최대 [maxListed]개.
  ///
  /// 네이티브에 구현이 없으면(`notImplemented` → `platform.unsupported`) 빈
  /// 목록이다. 형식이 틀리면 [BridgeSecurityException] (`platform.malformed_reply`).
  Future<List<StoredBridgeRef>> list() async {
    final Object? raw;
    try {
      raw = await NativeSecurityChannel.invoke(ChannelMethods.credentialList, {});
    } on BridgeSecurityException catch (e) {
      if (e.code == SecurityErrorCodes.unsupportedPlatform) return const [];
      rethrow;
    }
    if (raw is! List || raw.length > maxListed) NativeSecurityChannel.malformed();
    final out = <StoredBridgeRef>[];
    for (final item in raw) {
      final r = NativeReply(item, const {'bridgeId', 'deviceId'});
      final bridgeId = r.string('bridgeId');
      final deviceId = r.string('deviceId');
      if (!isUuid(bridgeId) ||
          bridgeId != bridgeId.toLowerCase() ||
          !isUuid(deviceId) ||
          out.any((x) => x.bridgeId == bridgeId)) {
        NativeSecurityChannel.malformed();
      }
      out.add(StoredBridgeRef(bridgeId, deviceId));
    }
    return out;
  }

  static const int maxListed = 64;

  @override
  Future<BridgeCredential?> get(String bridgeId) async {
    final id = bridgeId.toLowerCase();
    final raw = await NativeSecurityChannel.invoke(ChannelMethods.credentialGet, {
      'bridgeId': id,
    });
    if (raw == null) return null;
    // `displayName` 은 이름을 함께 저장한 기록에만 있다(이전 기록에는 없다).
    final hasName = raw is Map && raw.containsKey('displayName');
    // `nextPin`·`nextPinUntil` 은 알린 다음 서버 키가 있을 때만 함께 온다(PROTOCOL.md §1.4).
    final hasNext = raw is Map && raw.containsKey('nextPin');
    final r = NativeReply(raw, {
      'bridgeId',
      'pin',
      'alias',
      'deviceId',
      'serviceEndpoint',
      if (hasName) 'displayName',
      if (hasNext) 'nextPin',
      if (hasNext) 'nextPinUntil',
    });
    String? name;
    if (hasName) {
      final v = raw['displayName'];
      if (v is! String) NativeSecurityChannel.malformed();
      // 규칙에 맞지 않는 이름은 쓰지 않는다(접속 정보는 그대로 쓸 수 있다).
      name = BridgeCredential.isStorableName(v) ? v : null;
    }
    final pin = r.string('pin');
    final alias = r.string('alias');
    final deviceId = r.string('deviceId');
    final Uri endpoint;
    try {
      endpoint = parseEndpoint(
        'credential.serviceEndpoint',
        r.string('serviceEndpoint'),
        'wss',
        allowPath: true,
      );
    } on ProtocolException {
      NativeSecurityChannel.malformed();
    }
    if (r.string('bridgeId') != id ||
        SpkiPin.decodeFingerprint(pin) == null ||
        !alias.startsWith('agettalk.device.$id.') ||
        !isUuid(deviceId)) {
      NativeSecurityChannel.malformed();
    }
    String? nextPin;
    DateTime? nextUntil;
    if (hasNext) {
      nextPin = r.string('nextPin');
      final ms = r.integer('nextPinUntil', min: 0, max: 1 << 52);
      if (SpkiPin.decodeFingerprint(nextPin) == null) {
        NativeSecurityChannel.malformed();
      }
      nextUntil = DateTime.fromMillisecondsSinceEpoch(ms, isUtc: true);
    }
    return BridgeCredential(
      bridgeId: id,
      serverKeyFingerprint: pin,
      keyAlias: alias,
      deviceId: deviceId,
      serviceEndpoint: endpoint,
      displayName: name,
      nextPin: nextPin,
      nextPinUntil: nextUntil,
    );
  }

  @override
  Future<void> commit({
    required BridgeCredential credential,
    required Uint8List certificateDer,
    required Uint8List caCertDer,
  }) => NativeSecurityChannel.invokeVoid(ChannelMethods.credentialCommit, {
    'bridgeId': credential.bridgeId.toLowerCase(),
    'alias': credential.keyAlias,
    'pin': credential.serverKeyFingerprint,
    'deviceId': credential.deviceId,
    'serviceEndpoint': endpointText(credential.serviceEndpoint),
    if (credential.displayName case final name?
        when BridgeCredential.isStorableName(name))
      'displayName': name,
    'certificateDer': certificateDer,
    'caCertDer': caCertDer,
  });

  @override
  Future<void> delete(String bridgeId) => NativeSecurityChannel.invokeVoid(
    ChannelMethods.credentialDelete,
    {'bridgeId': bridgeId.toLowerCase()},
  );
}
