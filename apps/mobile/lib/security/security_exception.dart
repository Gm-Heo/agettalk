/// 보안 계층 오류. [code] 는 고정 문자열이며 토큰·URL·예외 메시지를 담지 않는다.
class BridgeSecurityException implements Exception {
  const BridgeSecurityException(this.code);

  final String code;

  @override
  String toString() => 'BridgeSecurityException($code)';
}

abstract final class SecurityErrorCodes {
  // 네이티브가 보내는 코드 (Kotlin `ErrorCodes` 와 같아야 한다).
  static const String invalidArgument = 'invalid_argument';
  static const String internal = 'internal';
  static const String busy = 'busy';
  static const String keyNotHardwareBacked = 'key.not_hardware_backed';
  static const String keyMissing = 'key.missing';
  static const String keyFailure = 'key.failure';
  static const String pinMismatch = 'pin.mismatch';
  static const String tlsFailure = 'tls.failure';
  static const String netFailure = 'net.failure';
  static const String netTimeout = 'net.timeout';
  static const String httpInvalid = 'http.invalid_response';
  static const String certInvalid = 'cert.invalid';
  static const String certKeyMismatch = 'cert.key_mismatch';
  static const String certExpired = 'cert.expired';
  static const String credentialMissing = 'credential.missing';
  static const String credentialCorrupt = 'credential.corrupt';
  static const String credentialStorage = 'credential.storage';
  static const String credentialPinConflict = 'credential.pin_conflict';
  static const String wsRejected = 'ws.rejected';
  static const String wsProtocol = 'ws.protocol';
  static const String wsBackpressure = 'ws.backpressure';
  static const String wsClosed = 'ws.closed';

  // 승인 키 (`approvalKey.*`, docs/design/mobile-approval-key-channel.md §4).
  static const String approvalCancelled = 'approval.cancelled';
  static const String approvalNoCredential = 'approval.no_credential';
  static const String approvalKeyInvalidated = 'approval.key_invalidated';
  static const String approvalDigestMismatch = 'approval.digest_mismatch';
  static const String approvalLockedOut = 'approval.locked_out';

  /// challenge 의 `expiresAt` 이 지났다(네이티브가 프롬프트 전에 확인). 서명하지 않았다.
  static const String approvalExpired = 'approval.expired';

  static const Set<String> native = {
    approvalCancelled,
    approvalNoCredential,
    approvalKeyInvalidated,
    approvalDigestMismatch,
    approvalLockedOut,
    approvalExpired,
    invalidArgument,
    internal,
    busy,
    keyNotHardwareBacked,
    keyMissing,
    keyFailure,
    pinMismatch,
    tlsFailure,
    netFailure,
    netTimeout,
    httpInvalid,
    certInvalid,
    certKeyMismatch,
    certExpired,
    credentialMissing,
    credentialCorrupt,
    credentialStorage,
    credentialPinConflict,
    wsRejected,
    wsProtocol,
    wsBackpressure,
    wsClosed,
  };

  // Dart 에서만 쓰는 코드. 서버의 `pairing.*` 코드는 PairingErrorCodes 값을 그대로 쓴다.
  static const String unsupportedPlatform = 'platform.unsupported';

  /// 네이티브 응답의 형식이 잘못됨. 성공으로 처리하지 않는다.
  static const String malformedReply = 'platform.malformed_reply';
  static const String pairingExpired = 'pairing.expired';
  static const String pairingRejected = 'pairing.rejected';
  static const String pairingCancelled = 'pairing.cancelled';

  /// 확인 코드를 세 번 틀려 중단했다.
  static const String pairingCodeMismatch = 'pairing.code_mismatch';
  static const String pairingServerError = 'pairing.server_error';

  /// 이 앱이 이미 시도했거나 시도 중인 토큰이다. 서버로 아무것도 보내지 않고 거절한다.
  static const String pairingTokenReused = 'pairing.token_reused';

  /// 토큰 목록이 가득 차서 새 시도를 받지 않는다.
  static const String pairingRegistryFull = 'pairing.registry_full';
}
