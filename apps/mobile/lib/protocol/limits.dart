/// 프로토콜 제한 상수. `docs/PROTOCOL.md` §3 및 Rust `bridge-protocol::limits` 와
/// 반드시 동일해야 한다.
abstract final class ProtocolLimits {
  /// 지원하는 프로토콜 버전.
  static const int protocolVersion = 1;

  /// WSS 텍스트 프레임 최대 크기 (UTF-8 바이트).
  static const int maxFrameBytes = 256 * 1024;

  /// JSON 최대 중첩 깊이 (최상위 객체 = 1).
  static const int maxJsonDepth = 16;

  /// 메시지 본문 등 긴 문자열 필드 최대 크기 (UTF-8 바이트).
  static const int maxTextBytes = 64 * 1024;

  /// ID·type 등 짧은 문자열 필드 최대 크기 (UTF-8 바이트).
  static const int maxIdBytes = 256;

  /// QR 페이로드 최대 크기 (UTF-8 바이트). PROTOCOL.md 에 명시값이 없어
  /// QR 용량(바이너리 최대 ~2.9 KB)을 근거로 모바일 측에서 보수적으로 둔다.
  static const int maxQrPayloadBytes = 4 * 1024;
}

/// Bridge 가 "만료 없음"으로 보내는 시각(2026-12-14, ms): 9999-12-31T23:59:59Z. 이 값 이상의
/// 만료는 카운트다운·만료 표시를 하지 않는다. `expiresAt`(RFC 3339)도 같은 시각이다.
const int neverExpiresAtMs = 253402300799000;

/// DB 오류의 거친 코드(PROTOCOL.md §10.6, L10): `mysql:<번호>`, `sqlstate:<5자>`,
/// `ora:<번호>`. 서버의 메시지·값은 들어오지 않는다. Rust `RemoteError::db_detail` 과 같은 형태.
final RegExp dbErrorDetailPattern = RegExp(
  r'^(mysql:[0-9]{1,5}|sqlstate:[0-9A-Z]{5}|ora:[0-9]{1,10})$',
);
