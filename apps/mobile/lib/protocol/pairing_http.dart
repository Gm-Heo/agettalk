import 'dart:convert';

import 'endpoint.dart';
import 'json_guard.dart';
import 'name_rules.dart';
import 'protocol_exception.dart';

/// Pairing listener HTTP 계약 (PROTOCOL.md §2, §2.1; Rust `bridge-protocol::pairing`,
/// `bridge-daemon::pairing_http`).
///
/// 모든 요청은 pairing listener 와의 TLS 에서 서버 SPKI pin 검증이 **성공한 뒤에만**
/// 보낸다. pairing token 은 비밀이며 로그·URL·쿼리에 넣지 않는다.
abstract final class PairingHttp {
  static const String csrPath = '/pair/v1/csr';

  static const String revealPath = '/pair/v1/reveal';

  /// status 와 reveal 요청의 pairing token 을 담는 HTTP 헤더. token 은 URL/쿼리에 넣지 않는다
  /// (로그 유출 방지, PROTOCOL.md §2.1).
  static const String tokenHeader = 'X-Agettalk-Pairing-Token';

  /// 페어링 응답 본문 상한 (Rust `MAX_PAIRING_BODY_BYTES` 와 동일).
  static const int maxBodyBytes = 16 * 1024;

  /// 페어링 JSON 깊이 상한 (PROTOCOL.md §2.1).
  static const int maxJsonDepth = 4;

  static const int nonceLength = 32;

  /// `GET /pair/v1/status/{pairingId}` 경로. [pairingId] 는 UUID 여야 한다.
  static String statusPath(String pairingId) {
    if (!isUuid(pairingId)) {
      throw ArgumentError.value(pairingId, 'pairingId', 'must be a UUID');
    }
    return '/pair/v1/status/$pairingId';
  }

  /// status 요청 헤더. token 은 오직 [tokenHeader] 로만 전송한다.
  static Map<String, String> statusHeaders(String pairingToken) => {
    tokenHeader: pairingToken,
  };
}

/// HTTP 오류 본문 `{"error": code}` 의 코드 (PROTOCOL.md §2.1).
abstract final class PairingErrorCodes {
  static const String unauthorized = 'pairing.unauthorized';
  static const String alreadyUsed = 'pairing.already_used';

  /// 공개한 nonce 가 commitment 와 맞지 않아 서버가 세션을 닫았다 (401).
  static const String commitmentMismatch = 'pairing.commitment_mismatch';

  /// PC 가 긴급 차단 중이다 (503).
  static const String emergencyLocked = 'emergency.locked';
  static const String lockedOut = 'pairing.locked_out';
  static const String closed = 'pairing.closed';
  static const String notFound = 'pairing.not_found';
  static const String protoInvalid = 'proto.invalid';

  /// 요청 처리가 제한 시간을 넘었다 (408, `bridge-daemon::server`). 서버가 요청을 처리했는지는
  /// 알 수 없다.
  static const String timeout = 'pairing.timeout';

  /// Rust `PairingError::Internal` (500).
  static const String internal = 'internal';

  static const Set<String> all = {
    unauthorized,
    alreadyUsed,
    commitmentMismatch,
    emergencyLocked,
    lockedOut,
    closed,
    notFound,
    protoInvalid,
    timeout,
    internal,
  };
}

Map<String, Object?> _decodeBody(String body) {
  final map = decodeStrictJsonObject(body, maxBytes: PairingHttp.maxBodyBytes);
  _checkDepth(map, 1);
  return map;
}

void _checkDepth(Object? v, int depth) {
  if (depth > PairingHttp.maxJsonDepth) {
    throw const ProtocolException.invalid('pairing: JSON nesting too deep');
  }
  if (v is Map) {
    for (final e in v.values) {
      if (e is Map || e is List) _checkDepth(e, depth + 1);
    }
  } else if (v is List) {
    for (final e in v) {
      if (e is Map || e is List) _checkDepth(e, depth + 1);
    }
  }
}

/// base64url(no pad) 32바이트 정규형을 디코드한다.
List<int> _decodeNonce(String context, String value) {
  if (!RegExp(r'^[A-Za-z0-9_-]{43}$').hasMatch(value)) {
    throw ProtocolException.invalid('$context: must be base64url of 32 bytes');
  }
  final List<int> bytes;
  try {
    bytes = base64Url.decode('$value=');
  } on FormatException {
    throw ProtocolException.invalid('$context: invalid base64url');
  }
  if (bytes.length != PairingHttp.nonceLength ||
      base64Url.encode(bytes) != '$value=') {
    throw ProtocolException.invalid('$context: non-canonical base64url');
  }
  return bytes;
}

String _encodeNonce(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

void _checkLength(String name, List<int> bytes) {
  if (bytes.length != PairingHttp.nonceLength) {
    throw ArgumentError.value(
      bytes.length,
      name,
      'must be ${PairingHttp.nonceLength} bytes',
    );
  }
}

List<int> _decodeStdBase64(String context, String value) {
  try {
    return base64.decode(value);
  } on FormatException {
    throw ProtocolException.invalid('$context: invalid base64');
  }
}

/// `POST /pair/v1/csr` 본문 (Rust `CsrRequest`).
///
/// - `csrDer`: 표준 base64 (패딩 포함)
/// - `clientCommitment`: base64url(no pad) of 32 bytes. `clientNonce` 는 보내지 않는다.
/// - `platform` ∈ `ios|android`
class PairingCsrRequest {
  PairingCsrRequest({
    required this.pairingToken,
    required List<int> csrDer,
    required this.deviceName,
    required this.platform,
    required List<int> clientCommitment,
  }) : csrDer = List.unmodifiable(csrDer),
       clientCommitment = List.unmodifiable(clientCommitment) {
    _checkLength('clientCommitment', clientCommitment);
    if (!platforms.contains(platform)) {
      throw ArgumentError.value(platform, 'platform', 'must be ios|android');
    }
    if (utf8ByteLength(deviceName) > maxDeviceNameBytes ||
        !isValidName(deviceName)) {
      throw ArgumentError.value(deviceName, 'deviceName', 'invalid');
    }
    if (base64.encode(csrDer).length > maxCsrBase64Bytes) {
      throw ArgumentError.value(csrDer.length, 'csrDer', 'too large');
    }
  }

  static const Set<String> platforms = {'ios', 'android'};
  static const int maxDeviceNameBytes = 256;
  static const int maxCsrBase64Bytes = 8 * 1024;

  /// 비밀. [toString] 에 노출하지 않는다.
  final String pairingToken;
  final List<int> csrDer;
  final String deviceName;
  final String platform;
  final List<int> clientCommitment;

  Map<String, Object?> toJson() => {
    'pairingToken': pairingToken,
    'csrDer': base64.encode(csrDer),
    'deviceName': deviceName,
    'platform': platform,
    'clientCommitment': _encodeNonce(clientCommitment),
  };

  String encode() => jsonEncode(toJson());

  @override
  String toString() =>
      'PairingCsrRequest(deviceName: $deviceName, platform: $platform, '
      'pairingToken: <redacted>)';
}

/// `POST /pair/v1/csr` 응답 `{pairingId, serverNonce}` (Rust `CsrResponse`).
class PairingCsrResponse {
  const PairingCsrResponse({
    required this.pairingId,
    required this.serverNonce,
  });

  final String pairingId;

  /// 원시 32바이트 (SAS 계산 입력).
  final List<int> serverNonce;

  static PairingCsrResponse parse(String body) {
    final r = StrictJsonReader(_decodeBody(body), 'pairing.csrResponse', {
      'pairingId',
      'serverNonce',
    });
    return PairingCsrResponse(
      pairingId: r.uuid('pairingId'),
      serverNonce: List.unmodifiable(
        _decodeNonce(
          'pairing.csrResponse.serverNonce',
          r.string('serverNonce'),
        ),
      ),
    );
  }
}

/// `POST /pair/v1/reveal` 본문. token 은 본문이 아니라 헤더로 보낸다.
class PairingRevealRequest {
  PairingRevealRequest({
    required this.pairingId,
    required List<int> clientNonce,
  }) : clientNonce = List.unmodifiable(clientNonce) {
    if (!isUuid(pairingId)) {
      throw ArgumentError.value(pairingId, 'pairingId', 'must be a UUID');
    }
    _checkLength('clientNonce', clientNonce);
  }

  final String pairingId;

  /// 보내기 전까지는 비밀이다. [toString] 에 노출하지 않는다.
  final List<int> clientNonce;

  Map<String, Object?> toJson() => {
    'pairingId': pairingId,
    'clientNonce': _encodeNonce(clientNonce),
  };

  String encode() => jsonEncode(toJson());

  @override
  String toString() =>
      'PairingRevealRequest(pairingId: $pairingId, clientNonce: <redacted>)';
}

/// `POST /pair/v1/reveal` 성공 응답. `{"status":"pending_approval"}` 만 허용한다.
abstract final class PairingRevealResponse {
  static void check(String body) {
    StrictJsonReader(_decodeBody(body), 'pairing.revealResponse', {
      'status',
    }).oneOf('status', {PairingStatus.pendingApproval.wire});
  }
}

enum PairingStatus {
  awaitingReveal('awaiting_reveal'),
  pendingApproval('pending_approval'),
  approved('approved'),
  rejected('rejected');

  const PairingStatus(this.wire);
  final String wire;
}

/// `GET /pair/v1/status/{pairingId}` 응답 (Rust `StatusResponse`).
///
/// `approved` 일 때만 `deviceId, certificateDer, caCertDer, serviceEndpoint,
/// permissions` 가 모두 존재하고, 그 외 상태에서는 모두 없어야 한다.
class PairingStatusResponse {
  const PairingStatusResponse({
    required this.status,
    this.deviceId,
    this.certificateDer,
    this.caCertDer,
    this.serviceEndpoint,
    this.permissions,
  });

  static const Set<String> _fields = {
    'status',
    'deviceId',
    'certificateDer',
    'caCertDer',
    'serviceEndpoint',
    'permissions',
  };

  static const Set<String> _approvedFields = {
    'deviceId',
    'certificateDer',
    'caCertDer',
    'serviceEndpoint',
    'permissions',
  };

  final PairingStatus status;
  final String? deviceId;
  final List<int>? certificateDer;
  final List<int>? caCertDer;
  final Uri? serviceEndpoint;
  final List<String>? permissions;

  static PairingStatusResponse parse(String body) {
    final map = _decodeBody(body);
    final r = StrictJsonReader(map, 'pairing.status', _fields);
    final wire = r.oneOf('status', {
      for (final s in PairingStatus.values) s.wire,
    });
    final status = PairingStatus.values.firstWhere((s) => s.wire == wire);
    if (status != PairingStatus.approved) {
      if (_approvedFields.any(map.containsKey)) {
        throw ProtocolException.invalid(
          'pairing.status: unexpected fields for "$wire"',
        );
      }
      return PairingStatusResponse(status: status);
    }
    final rawPerms = r.list('permissions');
    final perms = <String>[];
    for (var i = 0; i < rawPerms.length; i++) {
      final p = rawPerms[i];
      if (p is! String || !isProtocolId(p)) {
        throw ProtocolException.invalid(
          'pairing.status.permissions[$i] must be an identifier string',
        );
      }
      perms.add(p);
    }
    final endpoint = parseEndpoint(
      'pairing.status.serviceEndpoint',
      r.string('serviceEndpoint', maxBytes: 512),
      'wss',
      allowPath: true,
    );
    return PairingStatusResponse(
      status: status,
      deviceId: r.uuid('deviceId'),
      certificateDer: _decodeStdBase64(
        'pairing.status.certificateDer',
        r.string('certificateDer', maxBytes: PairingHttp.maxBodyBytes),
      ),
      caCertDer: _decodeStdBase64(
        'pairing.status.caCertDer',
        r.string('caCertDer', maxBytes: PairingHttp.maxBodyBytes),
      ),
      serviceEndpoint: endpoint,
      permissions: List.unmodifiable(perms),
    );
  }
}

/// HTTP 오류 본문 `{"error": code}` (Rust `PairingErrorBody`).
class PairingErrorBody {
  const PairingErrorBody(this.error);

  final String error;

  static PairingErrorBody parse(String body) {
    final r = StrictJsonReader(_decodeBody(body), 'pairing.error', {'error'});
    return PairingErrorBody(r.oneOf('error', PairingErrorCodes.all));
  }
}
