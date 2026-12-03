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
