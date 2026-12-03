import 'dart:convert';

import 'endpoint.dart';
import 'json_guard.dart';
import 'limits.dart';
import 'name_rules.dart';
import 'protocol_exception.dart';

/// QR 페어링 payload (PROTOCOL.md §2).
///
/// ```json
/// {"v":1,"bridgeId":"uuid","serverName":"Home Mac","endpoint":"wss://192.168.0.10:18443",
///  "pairingEndpoint":"https://192.168.0.10:18444","serverKeyFingerprint":"sha256:...",
///  "pairingToken":"base64url(32 bytes CSPRNG)","expiresAt":"RFC3339"}
/// ```
///
/// 주의: 요청서 §9.2 예시는 `version` 키를 쓰지만 단일 계약인 PROTOCOL.md 의 `v` 를 따른다.
///
/// [pairingToken] 은 비밀이다. [toString] 에 노출하지 않으며 로그에 남기지 않는다.
/// 이 토큰은 pairing listener 와의 TLS 에서 SPKI pin 검증이 **성공한 뒤에만** 전송해야 한다.
class QrPairingPayload {
  const QrPairingPayload({
    required this.bridgeId,
    required this.serverName,
    required this.endpoint,
    required this.pairingEndpoint,
    required this.serverKeyFingerprint,
    required this.pairingToken,
    required this.expiresAt,
  });

  static const int version = 1;

  static const Set<String> _fields = {
    'v',
    'bridgeId',
    'serverName',
    'endpoint',
    'pairingEndpoint',
    'serverKeyFingerprint',
    'pairingToken',
    'expiresAt',
  };

  /// base64url(nopad) 32바이트 = 43자.
  static final RegExp _tokenPattern = RegExp(r'^[A-Za-z0-9_-]{43}$');

  final String bridgeId;
  final String serverName;
  final Uri endpoint;
  final Uri pairingEndpoint;
  final String serverKeyFingerprint;
  final String pairingToken;
  final DateTime expiresAt;

  bool isExpired(DateTime now) => !now.toUtc().isBefore(expiresAt);

  static QrPairingPayload parse(String text) {
    final map = decodeStrictJsonObject(
      text,
      maxBytes: ProtocolLimits.maxQrPayloadBytes,
    );
    final r = StrictJsonReader(map, 'qr', _fields);
    final v = r.integer('v');
    if (v != version) {
      throw ProtocolException.invalid('qr: unsupported version $v');
    }
    final token = r.matching(
      'pairingToken',
      _tokenPattern,
      'base64url(nopad) of 32 bytes',
    );
    // 43자 base64url 은 32바이트 + 2비트이며, 남는 비트는 0 이어야 정규형이다.
    final List<int> decoded;
    try {
      decoded = base64Url.decode('$token=');
    } on FormatException {
      throw const ProtocolException.invalid(
        'qr.pairingToken: invalid base64url',
      );
    }
    if (decoded.length != 32 || base64Url.encode(decoded) != '$token=') {
      throw const ProtocolException.invalid(
        'qr.pairingToken: non-canonical base64url',
      );
    }
    // commitment 와 SAS 에 그대로 들어가므로 소문자만 허용한다 (PROTOCOL.md §2.1).
    final bridgeId = r.uuid('bridgeId');
    if (bridgeId != bridgeId.toLowerCase()) {
      throw const ProtocolException.invalid('qr.bridgeId: must be lowercase');
    }
    final serverName = r.string('serverName');
    if (!isValidName(serverName)) {
      throw const ProtocolException.invalid('qr.serverName: invalid name');
    }
    return QrPairingPayload(
      bridgeId: bridgeId,
      serverName: serverName,
      // Rust 는 서비스 WS 경로를 포함해 `wss://host:port/v1/ws` 를 보낸다.
      endpoint: parseEndpoint(
        'qr.endpoint',
        r.string('endpoint', maxBytes: 512),
        'wss',
        allowPath: true,
      ),
      pairingEndpoint: parseEndpoint(
        'qr.pairingEndpoint',
        r.string('pairingEndpoint', maxBytes: 512),
        'https',
      ),
      serverKeyFingerprint: r.matching(
        'serverKeyFingerprint',
        sha256Base64UrlPattern,
        'sha256:<base64url nopad>',
      ),
      pairingToken: token,
      expiresAt: r.timestamp('expiresAt'),
    );
  }

  @override
  String toString() =>
      'QrPairingPayload(bridgeId: $bridgeId, serverName: $serverName, '
      'endpoint: ${endpointText(endpoint)}, '
      'pairingEndpoint: ${endpointText(pairingEndpoint)}, '
      'serverKeyFingerprint: $serverKeyFingerprint, pairingToken: <redacted>, '
      'expiresAt: $expiresAt)';
}
