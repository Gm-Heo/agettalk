import 'approval.dart';
import 'envelope.dart';
import 'error_payload.dart';
import 'message_output.dart';
import 'message_types.dart';
import 'rooms.dart';
import 'server_events.dart';

/// 서버 → 클라이언트 이벤트를 타입별 모델로 분류한다.
sealed class IncomingEvent {
  const IncomingEvent(this.envelope);
  final Envelope envelope;

  /// 프레임을 엄격히 파싱한다. 실패 시 [ProtocolException].
  static IncomingEvent parse(String frame) {
    final e = Envelope.parseIncoming(frame);
    final room = decodeRoomPayload(e);
    if (room != null) return RoomServerEvent(e, room);
    return switch (e.type) {
      MessageTypes.messageOutput => MessageOutputEvent(
        e,
        MessageOutput.fromEnvelope(e),
      ),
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

class MessageOutputEvent extends IncomingEvent {
  const MessageOutputEvent(super.envelope, this.output);
  final MessageOutput output;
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
class RoomServerEvent extends IncomingEvent {
  const RoomServerEvent(super.envelope, this.payload);
  final RoomPayload payload;
}

/// 알려진 서버 type 이지만 아직 payload 모델이 없는 이벤트
/// (approval.resolved, interaction.detected, sync.snapshot, sync.complete). payload 는
/// 크기·깊이·중복키 검사만 통과한 상태이므로 앱은 이 이벤트로 어떤 동작도 수행하지 않아야
/// 한다. 미구현.
class UnmodeledServerEvent extends IncomingEvent {
  const UnmodeledServerEvent(super.envelope);
}
