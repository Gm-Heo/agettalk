import 'envelope.dart';
import 'json_guard.dart';
import 'message_types.dart';
import 'protocol_exception.dart';

/// PROTOCOL.md §7 오류 코드. Rust `bridge-protocol::ErrorCode` 와 동일 집합.
abstract final class ErrorCodes {
  static const Set<String> all = {
    'auth.principal_mismatch',
    'auth.revoked',
    'auth.expired',
    'perm.denied',
    'proto.invalid',
    'proto.too_large',
    'proto.unknown_type',
    'proto.duplicate',
    'proto.not_implemented',
    'rate.limited',
    'approval.not_found',
    'approval.expired',
    'approval.stale',
    'approval.digest_mismatch',
    'approval.already_consumed',
    'approval.invalid_option',
    'room.not_found',
    'room.input_locked',
    'lease.not_held',
    'emergency.locked',
  };

  /// SSH·DB 방 오류 (PROTOCOL.md §10.6, §10.8). Rust `RoomError::code`,
  /// `RemoteError::code` 와 daemon 이 직접 보내는 코드.
  static const Set<String> rooms = {
    'room.busy',
    'room.closed',
    'room.expired',
    'command.illegal_state',
    'command.duplicate_mismatch',
    'command.text_mismatch',
    'approval.signature_invalid',
    'approval.key_not_enrolled',
    'profile.not_found',
    'profile.forbidden_target',
    'hostkey.unknown',
    'hostkey.mismatch',
    'hostkey.pending_full',
    'auth.remote_failed',
    'query.unsupported',
    'tunnel.denied',
    'remote.unreachable',
    'remote.failed',
    'db.error',
    'db.tls_required',
    'db.tls_untrusted',
    'db.tls_version',
    'db.channel_binding_required',
    'db.session_policy',
    'db.auth_unsupported',
    // Rust `RoomError::Internal` (상세 없음).
    'internal',
  };

  /// AI 방 오류 (PROTOCOL.md §11.6). Rust `AiError::code`, `FailCode::code`,
  /// `RoomError::code`(프로필), daemon 의 history 응답.
  static const Set<String> ai = {
    'history.unavailable',
    'history.damaged',
    'room.limit',
    'room.ready_timeout',
    'exec.identity',
    'exec.cwd',
    'exec.spawn_failed',
    'exec.exited_early',
    'profile.reapproval_required',
    'profile.confirmation_required',
    'profile.invalid',
    'profile.changed',
    'store.failed',
  };

  /// `error` payload 로 받을 수 있는 모든 코드.
  static const Set<String> known = {...all, ...rooms, ...ai};
}

/// WS close codes (PROTOCOL.md §7).
abstract final class CloseCodes {
  static const int authFailed = 4401;
  static const int forbidden = 4403;
  static const int emergencyLocked = 4408;
  static const int tooLarge = 4413;
  static const int rateLimited = 4429;
}

/// `error` payload (PROTOCOL.md §3.2): `{code, message}` — 두 필드 모두 필수.
///
/// Rust `service::error_event` 는 항상 `{"code": ..., "message": detail}` 을 보내며
/// envelope 에 요청의 `clientRequestId` 를 echo 한다 (프레임 파싱 실패 시에는 생략).
/// code 는 §7·§10.6 목록([ErrorCodes.known])에 있는 값만 허용한다. message 는 사람용 진단 문자열이며
/// 로직 분기에 쓰지 않는다.
class ErrorPayload {
  const ErrorPayload({required this.code, required this.message, this.holder});

  final String code;
  final String message;

  /// AI 방 `lease.not_held` 에만: 지금 lease 를 가진 기기의 이름(§11.3). 표시용 원격 텍스트다.
  final String? holder;

  static ErrorPayload fromPayload(Map<String, Object?> payload) {
    final r = StrictJsonReader(payload, 'error', {'code', 'message', 'holder'});
    final code = r.oneOf('code', ErrorCodes.known);
    final holder = r.optionalString('holder', maxBytes: 256);
    if (holder != null && code != 'lease.not_held') {
      throw const ProtocolException.invalid('error.holder: only for lease.not_held');
    }
    return ErrorPayload(
      code: code,
      message: r.string('message', maxBytes: 4096, allowEmpty: true),
      holder: holder,
    );
  }

  static ErrorPayload fromEnvelope(Envelope e) {
    if (e.type != MessageTypes.error) {
      throw ProtocolException.invalid('expected error, got ${e.type}');
    }
    return fromPayload(e.payload);
  }
}
