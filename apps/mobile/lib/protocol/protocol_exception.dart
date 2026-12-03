/// 프로토콜 파싱/검증 실패. [code] 는 PROTOCOL.md §7 오류 코드를 사용한다.
class ProtocolException implements Exception {
  const ProtocolException(this.code, this.message);

  const ProtocolException.invalid(String message)
    : this(ProtocolErrorCodes.invalid, message);

  const ProtocolException.tooLarge(String message)
    : this(ProtocolErrorCodes.tooLarge, message);

  const ProtocolException.unknownType(String message)
    : this(ProtocolErrorCodes.unknownType, message);

  final String code;
  final String message;

  @override
  String toString() => 'ProtocolException($code): $message';
}

abstract final class ProtocolErrorCodes {
  static const String invalid = 'proto.invalid';
  static const String tooLarge = 'proto.too_large';
  static const String unknownType = 'proto.unknown_type';
}
