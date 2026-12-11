import 'ai_exec_profiles.dart';
import 'ai_rooms.dart';
import 'ai_talk.dart';
import 'approval.dart';
import 'cert_renewal.dart';
import 'envelope.dart';
import 'error_payload.dart';
import 'json_guard.dart';
import 'message_types.dart';
import 'protocol_exception.dart';
import 'rooms.dart';
import 'server_events.dart';

/// 서버 → 클라이언트 이벤트를 타입별 모델로 분류한다.
sealed class IncomingEvent {
  const IncomingEvent(this.envelope);
  final Envelope envelope;

  /// 프레임을 엄격히 파싱한다. 실패 시 [ProtocolException].
  ///
  /// 순서: SSH·DB 방(§10.5) → AI 방(§11.2, §11.4) → 그 밖. 같은 type 이름(`room.state`,
  /// `session.ended`, `stream.gap`, `approval.challenge`)은 형식으로 나눈다([isAiRoomFrame]).
  /// `message.output` 은 AI 방 형식(§11.2)만 받는다.
  static IncomingEvent parse(String frame) =>
      _classify(Envelope.parseIncoming(frame));

  /// 세션(`BridgeSession`)이 쓰는 해석. [parse] 와 같지만 **envelope 은 정상이고 seq 가 붙은 AI 방
  /// 영속 이벤트**(§11.2 영속 type)의 payload 만 해석하지 못하면 던지지 않고
  /// [MalformedAiPersistedEvent] 를 돌려준다. 그것이 replay 의 한 줄인지 live 인지는 이벤트 순서를
  /// 아는 쪽(AI 컨트롤러)이 정한다: replay 면 그 이벤트만 건너뛰고, live 면 연결을 닫는다.
  /// envelope 자체·그 밖의 type 의 해석 실패는 그대로 [ProtocolException] 이다.
  ///
  /// `exec.profile.list.result`(seq 없음, 요청 기기에만 오는 답) 의 payload 를 해석하지 못하면
  /// [MalformedExecProfileListEvent]: 그 요청의 대기만 끝내고 연결은 닫지 않는다.
  static IncomingEvent parseForSession(String frame) {
    final e = Envelope.parseIncoming(frame);
    try {
      return _classify(e);
    } on ProtocolException {
      if (_isAiPersisted(e)) return MalformedAiPersistedEvent(e);
      if (e.type == MessageTypes.execProfileListResult && e.sequence == null) {
        return MalformedExecProfileListEvent(e);
      }
      rethrow;
    }
  }

  static bool _isAiPersisted(Envelope e) {
    if (e.sequence == null) return false;
    // 작업·스케줄 단체방 이벤트(§13)도 기록의 한 줄이다(새 형식 하나로 연결을 닫지 않는다).
    if (talkOrchPersistedTypes.contains(e.type)) return true;
    if (talkGroupPersistedTypes.contains(e.type)) return true;
    if (!aiPersistedTypes.contains(e.type)) return false;
    return switch (e.type) {
      // SSH·DB 방과 같은 이름: AI 형식으로 보이는 것만.
      MessageTypes.roomState || MessageTypes.sessionEnded => isAiRoomFrame(e),
      _ => true,
    };
  }

  static IncomingEvent _classify(Envelope e) {
    // AI 단체방(§12)·그 lane 의 이벤트를 먼저 본다(lane 이벤트는 §11 형식 + `groupId` 등이라 §11
    // 디코더가 알 수 없는 필드로 거부하기 때문).
    final talk = decodeTalkPayload(e);
    if (talk != null) return TalkServerEvent(e, talk);
    // 이 앱이 모르는 종류의 방 `room.state` 는 `room.list.result` 처럼 숨긴다(연결을 닫지 않는다).
    if (e.type == MessageTypes.roomState) {
      final kind = e.payload['kind'];
      if (kind is String &&
          kind != 'ai' &&
          !RoomKind.byWire.containsKey(kind)) {
        return UnmodeledServerEvent(e);
      }
    }
    final room = decodeRoomPayload(e);
    if (room != null) return RoomServerEvent(e, room);
    final ai = decodeAiPayload(e);
    if (ai != null) return AiServerEvent(e, ai);
    return switch (e.type) {
      MessageTypes.approvalRequest => ApprovalRequestEvent(
        e,
        ApprovalRequest.fromEnvelope(e),
      ),
      MessageTypes.error => ErrorEvent(e, ErrorPayload.fromEnvelope(e)),
      MessageTypes.hello => HelloEvent(e, HelloPayload.fromEnvelope(e)),
      MessageTypes.roomListResult => RoomListResultEvent(
        e,
        RoomListResult.fromEnvelope(e),
      ),
      MessageTypes.execProfileListResult => ExecProfileListEvent(
        e,
        AiExecProfileList.fromPayload(e.payload),
      ),
      MessageTypes.certRenewed => CertRenewedEvent(
        e,
        CertRenewedPayload.fromEnvelope(e),
      ),
      _ => UnmodeledServerEvent(e),
    };
  }
}

/// `exec.profile.list.result` (PROTOCOL.md §11.2). 요청 기기에만, seq 없음.
class ExecProfileListEvent extends IncomingEvent {
  const ExecProfileListEvent(super.envelope, this.list);
  final AiExecProfileList list;
}

/// `exec.profile.list.result` 인데 payload 를 해석하지 못했다([IncomingEvent.parseForSession]).
/// 내용은 쓰지 않는다. 그 `clientRequestId` 의 목록 요청만 `invalid` 로 끝난다.
class MalformedExecProfileListEvent extends IncomingEvent {
  const MalformedExecProfileListEvent(super.envelope);
}

class ApprovalRequestEvent extends IncomingEvent {
  const ApprovalRequestEvent(super.envelope, this.request);
  final ApprovalRequest request;
}

class ErrorEvent extends IncomingEvent {
  const ErrorEvent(super.envelope, this.error);
  final ErrorPayload error;
}

/// `cert.renewed` (PROTOCOL.md §1.3): 이 기기의 `cert.renew` 에 대한 답, seq 없음.
class CertRenewedEvent extends IncomingEvent {
  const CertRenewedEvent(super.envelope, this.renewed);
  final CertRenewedPayload renewed;
}

class HelloEvent extends IncomingEvent {
  const HelloEvent(super.envelope, this.hello);
  final HelloPayload hello;
}

class RoomListResultEvent extends IncomingEvent {
  const RoomListResultEvent(super.envelope, this.result);
  final RoomListResult result;
}

/// SSH·DB 방 이벤트 (PROTOCOL.md §10.5). `room.state`·`session.ended` 도 여기로 온다.
/// `approval.challenge` 는 `ai.approve` 도 여기로 온다(형식이 같다).
class RoomServerEvent extends IncomingEvent {
  const RoomServerEvent(super.envelope, this.payload);
  final RoomPayload payload;
}

/// AI 단체방·lane 이벤트 (PROTOCOL.md §12.3). [sequence] 는 영속 이벤트에만 있다.
class TalkServerEvent extends IncomingEvent {
  const TalkServerEvent(super.envelope, this.payload);
  final TalkPayload payload;
  int? get sequence => envelope.sequence;
}

/// AI 방 이벤트 (PROTOCOL.md §11.2·§11.4). [sequence] 는 영속 이벤트에만 있다.
class AiServerEvent extends IncomingEvent {
  const AiServerEvent(super.envelope, this.payload);
  final AiPayload payload;
  int? get sequence => envelope.sequence;
}

/// seq 가 붙은 AI 방 영속 이벤트인데 payload 를 해석하지 못했다([IncomingEvent.parseForSession]).
/// payload 는 크기·깊이·중복키 검사만 통과했으므로 **내용을 쓰지 않는다**. [roomIdHint] 는 끊김
/// 표시를 둘 방을 고르는 데만 쓴다(그 방이 이미 있을 때만).
class MalformedAiPersistedEvent extends IncomingEvent {
  const MalformedAiPersistedEvent(super.envelope);

  int get sequence => envelope.sequence!;

  /// envelope `roomId`, 없으면 payload `roomId`(식별자 형식일 때만).
  String? get roomIdHint {
    final r = envelope.roomId;
    if (r != null) return r;
    final p = envelope.payload['roomId'];
    return p is String && isProtocolId(p) ? p : null;
  }
}

/// 알려진 서버 type 이지만 payload 모델이 없는 이벤트(예전 `approval.resolved{requestId, state,
/// delivered}`, `interaction.detected` 의 §4 형식 등). payload 는 크기·깊이·중복키 검사만 통과한
/// 상태이므로 앱은 이 이벤트로 어떤 동작도 수행하지 않아야 한다.
class UnmodeledServerEvent extends IncomingEvent {
  const UnmodeledServerEvent(super.envelope);
}
