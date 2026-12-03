import 'dart:convert';

import 'ids.dart';
import 'json_guard.dart';
import 'limits.dart';
import 'message_types.dart';
import 'protocol_exception.dart';

/// WSS 텍스트 프레임 Envelope (PROTOCOL.md §3).
///
/// ```json
/// {"protocolVersion":1,"eventId":"uuid","type":"message.send","roomId":"uuid",
///  "sessionId":"uuid","clientRequestId":"uuid","sequence":null,
///  "timestamp":"RFC3339","payload":{}}
/// ```
///
/// - `deviceId`: PROTOCOL.md §3 상 클라이언트→서버 envelope 의 **선택** 필드
///   (TLS principal 과 다르면 `auth.principal_mismatch`). 그러나 모바일 클라이언트는
///   이 필드를 **절대 보내지 않는다** — principal 은 TLS 인증서가 결정한다.
///   서버→클라이언트 envelope(Rust `ServerEvent`)에는 deviceId 가 없으므로
///   수신 시에는 알 수 없는 필드로 거부한다.
/// - `clientRequestId`: 모든 클라이언트 명령에 **필수** (없으면 서버가 `proto.invalid`).
///   서버 이벤트에서는 요청에 대한 응답일 때만 echo 되며 그 외에는 생략된다.
/// - 수신 시 `roomId`/`sessionId`/`clientRequestId`/`sequence` 는 생략 또는 null 허용.
class Envelope {
  const Envelope({
    required this.protocolVersion,
    required this.eventId,
    required this.type,
    required this.timestamp,
    required this.payload,
    this.roomId,
    this.sessionId,
    this.clientRequestId,
    this.sequence,
  });

  static const Set<String> _fields = {
    'protocolVersion',
    'eventId',
    'type',
    'roomId',
    'sessionId',
    'clientRequestId',
    'sequence',
    'timestamp',
    'payload',
  };

  final int protocolVersion;
  final String eventId;
  final String type;
  final String? roomId;
  final String? sessionId;
  final String? clientRequestId;

  /// 서버→클라이언트 이벤트의 브릿지 단위 단조 증가 커서. 클라이언트 명령에서는 null.
  final int? sequence;
  final DateTime timestamp;
  final Map<String, Object?> payload;

  /// 서버에서 받은 프레임을 엄격하게 파싱한다. 서버→클라이언트 type 만 허용.
  static Envelope parseIncoming(String frame) =>
      _parse(frame, MessageTypes.serverToClient);

  static Envelope _parse(String frame, Set<String> allowedTypes) {
    final map = decodeStrictJsonObject(frame);
    final r = StrictJsonReader(map, 'envelope', _fields);
    final version = r.integer('protocolVersion');
    if (version != ProtocolLimits.protocolVersion) {
      throw ProtocolException.invalid('unsupported protocolVersion $version');
    }
    final type = r.string('type');
    if (!allowedTypes.contains(type)) {
      throw ProtocolException.unknownType('unknown or disallowed type "$type"');
    }
    return Envelope(
      protocolVersion: version,
      eventId: r.uuid('eventId'),
      type: type,
      // SSH·DB 방의 roomId 는 `room-` + hex 32자처럼 UUID 가 아닐 수 있다(PROTOCOL §10.9).
      // §3 의 ID 규칙만 강제한다.
      roomId: r.optionalProtocolId('roomId'),
      sessionId: r.optionalProtocolId('sessionId'),
      clientRequestId: r.optionalUuid('clientRequestId'),
      sequence: r.optionalInteger('sequence'),
      timestamp: r.timestamp('timestamp'),
      payload: r.object('payload'),
    );
  }

  /// 클라이언트→서버 명령 Envelope 를 만든다. eventId 는 CSPRNG UUIDv4,
  /// clientRequestId 는 지정하지 않으면 CSPRNG UUIDv4 (항상 존재), sequence 는 항상 null.
  /// 재전송 시 같은 clientRequestId 를 넘기면 서버가 `proto.duplicate` 로 중복 제거한다.
  factory Envelope.command({
    required String type,
    required Map<String, Object?> payload,
    String? roomId,
    String? sessionId,
    String? clientRequestId,
    DateTime? now,
  }) {
    if (!MessageTypes.clientToServer.contains(type)) {
      throw ProtocolException.unknownType('not a client command type: "$type"');
    }
    if (clientRequestId != null && !isProtocolId(clientRequestId)) {
      throw const ProtocolException.invalid(
        'clientRequestId must match the protocol identifier charset',
      );
    }
    return Envelope(
      protocolVersion: ProtocolLimits.protocolVersion,
      eventId: generateUuidV4(),
      type: type,
      roomId: roomId,
      sessionId: sessionId,
      clientRequestId: clientRequestId ?? generateUuidV4(),
      timestamp: (now ?? DateTime.now()).toUtc(),
      payload: payload,
    );
  }

  /// payload 를 보여 주지 않는다. `secret.submit` 의 값이 들어 있을 수 있다.
  @override
  String toString() => 'Envelope($type, clientRequestId: $clientRequestId)';

  /// 직렬화. `deviceId` 는 어떤 경우에도 포함하지 않는다.
  Map<String, Object?> toJson() => {
    'protocolVersion': protocolVersion,
    'eventId': eventId,
    'type': type,
    'roomId': roomId,
    'sessionId': sessionId,
    'clientRequestId': clientRequestId,
    'sequence': sequence,
    'timestamp': formatRfc3339(timestamp),
    'payload': payload,
  };

  /// 프레임 크기 제한을 확인한 뒤 JSON 문자열로 직렬화한다.
  /// 클라이언트 명령 type 인데 clientRequestId 가 없으면 보내지 않는다.
  String encode() {
    if (MessageTypes.clientToServer.contains(type) &&
        (clientRequestId == null || !isProtocolId(clientRequestId!))) {
      throw const ProtocolException.invalid(
        'client command requires a valid clientRequestId',
      );
    }
    final s = jsonEncode(toJson());
    if (utf8ByteLength(s) > ProtocolLimits.maxFrameBytes) {
      throw const ProtocolException.tooLarge('outgoing frame too large');
    }
    return s;
  }
}
