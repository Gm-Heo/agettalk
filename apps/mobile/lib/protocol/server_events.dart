import 'envelope.dart';
import 'json_guard.dart';
import 'limits.dart';
import 'message_types.dart';
import 'protocol_exception.dart';
import 'ai_rooms.dart' show AiRoomState;
import 'ai_talk.dart' show TalkGroupState;
import 'rooms.dart' show RoomKind, RoomStateInfo;
import 'server_key.dart';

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
    this.historyEpoch,
    this.certRenewDue = false,
    this.serverKeyNext,
  });

  static const Set<String> _fields = {
    'deviceId',
    'bridgeId',
    'protocolVersion',
    'sequence',
    'historyEpoch',
    'permissions',
    'capabilities',
    'certRenewDue',
    'serverKeyNext',
  };

  /// AI 방 기능 (PROTOCOL.md §11.1).
  static const String capAi = 'ai.v1';

  /// `history.db` 의 epoch (소문자 hex 32자, §11.4 S7). 기록을 열 수 없거나 AI 방이 없는 Bridge
  /// 면 null. **재개 지점(hwm)이 아니다**: 그 순간의 마지막 커밋 seq([sequence])도 마찬가지다.
  final String? historyEpoch;

  /// 이 연결의 기기 인증서가 갱신 창(만료 14일 전부터) 안이다 (PROTOCOL.md §1.3). Bridge 는 그때만
  /// `true` 로 보내고 그 밖에는 필드를 빼므로, 없으면 false 다.
  final bool certRenewDue;

  /// Bridge 가 알린 다음 서버 키(PROTOCOL.md §1.4). 준비된 키가 없으면 필드가 없어 null 이다.
  final ServerKeyNext? serverKeyNext;

  bool get supportsAi => capabilities.contains(capAi);

  /// AI 단체방 기능 (PROTOCOL.md §12.1). `ai.v1` 이 함께 있어야 한다.
  static const String capAiGroup = 'ai.group.v1';

  bool get supportsAiGroup => supportsAi && capabilities.contains(capAiGroup);

  /// 작업·위임 (PROTOCOL.md §13, `ai.group.v1` 필요). 기능이 꺼진 Bridge 는 알리지 않는다.
  static const String capAiOrch = 'ai.orch.v1';

  /// 스케줄 (PROTOCOL.md §13.3·§13.6, `ai.group.v1` 필요).
  static const String capAiSched = 'ai.sched.v1';

  bool get supportsAiOrch => supportsAiGroup && capabilities.contains(capAiOrch);
  bool get supportsAiSched => supportsAiGroup && capabilities.contains(capAiSched);

  /// lane 의 진행 중인 도구 목록(`activity.watch` → `participant.activity`, PROTOCOL.md §12.2·§12.3,
  /// `ai.group.v1` 필요). 이것을 알리지 않는 Bridge 에는 `activity.watch` 를 보내지 않는다.
  static const String capAiActivity = 'ai.activity.v1';

  bool get supportsAiActivity => supportsAiGroup && capabilities.contains(capAiActivity);

  /// 기다리는 메시지 하나를 지금 전달(`participant.next{groupMessageId}`, PROTOCOL.md §12.2,
  /// `ai.group.v1` 필요). 알리지 않는 Bridge 에는 그 필드를 보내지 않는다(버튼을 보이지 않는다).
  static const String capAiSendNow = 'ai.sendnow.v1';

  bool get supportsAiSendNow => supportsAiGroup && capabilities.contains(capAiSendNow);

  /// 에이전트 브라우저 실시간 보기(PROTOCOL.md §13.10, `ai.activity.v1` 필요). 기능이 켜져 있을 때만 알린다.
  /// 이것을 알리지 않는 Bridge 에는 `browser.view.*`·`activity.watch{browser}` 를 보내지 않는다.
  static const String capBrowserView = 'browser.view.v1';

  /// 저장된 로그인 사용 승인(PROTOCOL.md §13.9). 알릴 때만 `browser.credential` 서명을 켠다.
  static const String capBrowserCredential = 'browser.credential.v1';

  bool get supportsBrowserView => supportsAiActivity && capabilities.contains(capBrowserView);

  /// 보고 있는 에이전트 브라우저를 휴대폰에서 직접 조작(PROTOCOL.md §13.10, `browser.view.v1` 필요). 알리지
  /// 않는 Bridge 에는 `browser.control.*` 를 보내지 않는다("조작하기" 버튼을 보이지 않는다).
  static const String capBrowserControl = 'browser.control.v1';

  bool get supportsBrowserControl =>
      supportsBrowserView && capabilities.contains(capBrowserControl);

  /// 에이전트 데스크톱 VM 화면 보기·조작(설계 agent-desktop-vm.md §8). 브라우저 보기와 같은 `browser.*` 를 가짜
  /// 에이전트 `desktop-vm` 으로 쓴다(`browser.view.v1`·`browser.control.v1` 필요). 알릴 때만 "VM 화면" 버튼을 보인다.
  static const String capDesktopView = 'desktop.view.v1';

  bool get supportsDesktopView =>
      supportsBrowserControl && capabilities.contains(capDesktopView);
  bool get supportsBrowserCredential =>
      supportsAiGroup && capabilities.contains(capBrowserCredential);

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
    final epoch = r.optionalString('historyEpoch', maxBytes: 64);
    if (epoch != null && !historyEpochPattern.hasMatch(epoch)) {
      throw const ProtocolException.invalid(
        'hello.historyEpoch: must be 32 lowercase hex digits',
      );
    }
    return HelloPayload(
      deviceId: r.uuid('deviceId'),
      bridgeId: r.uuid('bridgeId'),
      protocolVersion: version,
      sequence: r.integer('sequence'),
      permissions: _idList(r, 'permissions', false),
      capabilities: _idList(r, 'capabilities', true),
      historyEpoch: epoch,
      certRenewDue: r.optionalBoolean('certRenewDue') ?? false,
      serverKeyNext: r.has('serverKeyNext')
          ? ServerKeyNext.fromPayload(r.object('serverKeyNext'))
          : null,
    );
  }

  static HelloPayload fromEnvelope(Envelope e) =>
      fromPayload(_expectType(e, MessageTypes.hello).payload);
}

/// `room.list.result` payload — `room.list` 응답 (PROTOCOL.md §3.2 구현 추가).
///
/// 항목은 `room.state` payload 그대로다 (PROTOCOL.md §10.8, `"v": 1` 포함). 방은
/// Bridge 당 최대 256개(§10.5)이므로 그보다 많으면 거부한다.
///
/// 종류(`kind`)로 나눈다: `ssh`·`db` 는 [rooms], `ai` 는 [aiRooms](§11.2 형식, 엄격). 그 밖의
/// 종류(이 앱이 모르는 방)는 목록에서 숨기고 [hiddenUnknown] 으로 센다(설계 ai-cli-rooms §7).
/// `kind` 가 문자열이 아니면 거부한다.
class RoomListResult {
  const RoomListResult({
    required this.rooms,
    this.aiRooms = const [],
    this.aiGroups = const [],
    this.hiddenUnknown = 0,
  });

  static const int maxRooms = 256;

  final List<RoomStateInfo> rooms;
  final List<AiRoomState> aiRooms;

  /// AI 채팅방(`kind:"ai_group"`, §12.1). 여러 개일 수 있다(방마다 폴더 하나).
  final List<TalkGroupState> aiGroups;
  final int hiddenUnknown;

  static RoomListResult fromPayload(Map<String, Object?> payload) {
    final r = StrictJsonReader(payload, 'room.list.result', {'rooms'});
    final raw = r.list('rooms', maxLength: maxRooms);
    final rooms = <RoomStateInfo>[];
    final ai = <AiRoomState>[];
    final groups = <TalkGroupState>[];
    var hidden = 0;
    final seen = <String>{};
    for (var i = 0; i < raw.length; i++) {
      final item = raw[i];
      if (item is! Map<String, Object?>) {
        throw ProtocolException.invalid(
          'room.list.result.rooms[$i] must be an object',
        );
      }
      final kind = item['kind'];
      if (kind is! String) {
        throw ProtocolException.invalid(
          'room.list.result.rooms[$i].kind must be a string',
        );
      }
      final String id;
      if (kind == 'ai') {
        final a = AiRoomState.fromPayload(item);
        ai.add(a);
        id = a.roomId;
      } else if (kind == 'ai_group') {
        final g = TalkGroupState.fromPayload(item);
        groups.add(g);
        id = g.roomId;
      } else if (RoomKind.byWire.containsKey(kind)) {
        final room = RoomStateInfo.fromPayload(item);
        rooms.add(room);
        id = room.roomId;
      } else {
        hidden++;
        continue;
      }
      if (!seen.add(id)) {
        throw const ProtocolException.invalid(
          'room.list.result.rooms: duplicate roomId',
        );
      }
    }
    return RoomListResult(
      rooms: List.unmodifiable(rooms),
      aiRooms: List.unmodifiable(ai),
      aiGroups: List.unmodifiable(groups),
      hiddenUnknown: hidden,
    );
  }

  static RoomListResult fromEnvelope(Envelope e) =>
      fromPayload(_expectType(e, MessageTypes.roomListResult).payload);
}
