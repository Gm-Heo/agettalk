import 'envelope.dart';
import 'json_guard.dart';
import 'limits.dart';
import 'message_types.dart';
import 'protocol_exception.dart';
import 'rooms.dart' show RoomStateInfo;

Envelope _expectType(Envelope e, String type) {
  if (e.type != type) {
    throw ProtocolException.invalid('expected $type, got ${e.type}');
  }
  return e;
}

/// `hello` payload — WS 연결 직후 서버가 1회 보낸다 (PROTOCOL.md §3.2 구현 추가).
///
/// Rust `service::ws_loop`:
/// `{deviceId, bridgeId, protocolVersion, sequence, permissions}`.
///
/// [deviceId] 는 서버가 TLS principal 에서 결정한 값이다. 클라이언트는 이 값을
/// 명령에 다시 넣어 보내지 않는다 (principal 은 인증서가 결정).
class HelloPayload {
  const HelloPayload({
    required this.deviceId,
    required this.bridgeId,
    required this.protocolVersion,
    required this.sequence,
    required this.permissions,
    this.capabilities = const [],
  });

  static const Set<String> _fields = {
    'deviceId',
    'bridgeId',
    'protocolVersion',
    'sequence',
    'permissions',
    'capabilities',
  };

  static const int maxPermissions = 64;

  /// SSH·DB 방 기능 (PROTOCOL.md §10.1, §10.8).
  static const String capRooms = 'rooms.v1';
  static const String capSsh = 'ssh.v1';
  static const String capDb = 'db.v1';
  static const String capApprove = 'approve.v1';

  final String deviceId;
  final String bridgeId;
  final int protocolVersion;

  /// 연결 시점의 브릿지 단위 시퀀스 커서.
  final int sequence;
  final List<String> permissions;

  /// 선택 필드. 없으면 빈 목록이다 (방 기능 없는 예전 Bridge).
  final List<String> capabilities;

  bool get supportsRooms =>
      capabilities.contains(capRooms) && capabilities.contains(capApprove);

  static List<String> _idList(StrictJsonReader r, String key, bool optional) {
    if (optional && !r.has(key)) return const [];
    final raw = r.list(key, maxLength: maxPermissions);
    final out = <String>[];
    for (var i = 0; i < raw.length; i++) {
      final p = raw[i];
      if (p is! String || !isProtocolId(p)) {
        throw ProtocolException.invalid(
          'hello.$key[$i] must be an identifier string',
        );
      }
      if (out.contains(p)) {
        throw ProtocolException.invalid('hello.$key: duplicate "$p"');
      }
      out.add(p);
    }
    return List.unmodifiable(out);
  }

  static HelloPayload fromPayload(Map<String, Object?> payload) {
    final r = StrictJsonReader(payload, 'hello', _fields);
    final version = r.integer('protocolVersion');
    if (version != ProtocolLimits.protocolVersion) {
      throw ProtocolException.invalid(
        'hello: unsupported protocolVersion $version',
      );
    }
    return HelloPayload(
      deviceId: r.uuid('deviceId'),
      bridgeId: r.uuid('bridgeId'),
      protocolVersion: version,
      sequence: r.integer('sequence'),
      permissions: _idList(r, 'permissions', false),
      capabilities: _idList(r, 'capabilities', true),
    );
  }

  static HelloPayload fromEnvelope(Envelope e) =>
      fromPayload(_expectType(e, MessageTypes.hello).payload);
}

/// `room.list.result` payload — `room.list` 응답 (PROTOCOL.md §3.2 구현 추가).
///
/// 항목은 `room.state` payload 그대로다 (PROTOCOL.md §10.8, `"v": 1` 포함). 방은
/// Bridge 당 최대 256개(§10.5)이므로 그보다 많으면 거부한다.
class RoomListResult {
  const RoomListResult({required this.rooms});

  static const int maxRooms = 256;

  final List<RoomStateInfo> rooms;

  static RoomListResult fromPayload(Map<String, Object?> payload) {
    final r = StrictJsonReader(payload, 'room.list.result', {'rooms'});
    final raw = r.list('rooms', maxLength: maxRooms);
    final rooms = <RoomStateInfo>[];
    final seen = <String>{};
    for (var i = 0; i < raw.length; i++) {
      final item = raw[i];
      if (item is! Map<String, Object?>) {
        throw ProtocolException.invalid(
          'room.list.result.rooms[$i] must be an object',
        );
      }
      final room = RoomStateInfo.fromPayload(item);
      if (!seen.add(room.roomId)) {
        throw const ProtocolException.invalid(
          'room.list.result.rooms: duplicate roomId',
        );
      }
      rooms.add(room);
    }
    return RoomListResult(rooms: List.unmodifiable(rooms));
  }

  static RoomListResult fromEnvelope(Envelope e) =>
      fromPayload(_expectType(e, MessageTypes.roomListResult).payload);
}
