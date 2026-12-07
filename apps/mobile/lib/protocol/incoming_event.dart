import 'ai_rooms.dart';
import 'approval.dart';
import 'envelope.dart';
import 'error_payload.dart';
import 'message_types.dart';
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
  static IncomingEvent parse(String frame) {
    final e = Envelope.parseIncoming(frame);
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
      _ => UnmodeledServerEvent(e),
    };
  }
}

class ApprovalRequestEvent extends IncomingEvent {
  const ApprovalRequestEvent(super.envelope, this.request);
  final ApprovalRequest request;
}

class ErrorEvent extends IncomingEvent {
  const ErrorEvent(super.envelope, this.error);
  final ErrorPayload error;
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

/// AI 방 이벤트 (PROTOCOL.md §11.2·§11.4). [sequence] 는 영속 이벤트에만 있다.
class AiServerEvent extends IncomingEvent {
  const AiServerEvent(super.envelope, this.payload);
  final AiPayload payload;
  int? get sequence => envelope.sequence;
}

/// 알려진 서버 type 이지만 payload 모델이 없는 이벤트(예전 `approval.resolved{requestId, state,
/// delivered}`, `interaction.detected` 의 §4 형식 등). payload 는 크기·깊이·중복키 검사만 통과한
/// 상태이므로 앱은 이 이벤트로 어떤 동작도 수행하지 않아야 한다.
class UnmodeledServerEvent extends IncomingEvent {
  const UnmodeledServerEvent(super.envelope);
}
