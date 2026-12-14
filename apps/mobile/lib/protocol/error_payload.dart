import 'envelope.dart';
import 'json_guard.dart';
import 'limits.dart';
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
    // 실행 시간 제한에 걸린 DB 질의 (L10).
    'db.timeout',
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

  /// AI 단체방 오류 (PROTOCOL.md §12.4, `ai.group.v1`). `room.limit`·`rate.limited`·`perm.denied`·
  /// `proto.invalid` 는 위에 있다.
  static const Set<String> aiGroup = {
    'group.exists',
    'group.limit',
    'agent.unknown',
    'agent.not_invited',
    'agent.handle_invalid',
    'agent.icon_unknown',
    'ai.root_not_set',
    'ai.root_changed',
    'ai.project_unknown',
    'ai.route_error',
    'ai.cwd_policy',
    'participant.disabled',
    // `profile.reapproval_required` 는 §11 집합에 이미 있다(const set 중복을 피함).
    'store.unavailable',
  };

  /// 작업·위임·스케줄 오류 (PROTOCOL.md §13.1·§13.3·§13.6; daemon `OrchError::code`,
  /// `SchedError::code`, `TransitionError::code`). `approval.stale`·`approval.expired`·
  /// `emergency.locked`·`history.unavailable`·`store.unavailable` 은 위에 있다.
  static const Set<String> orch = {
    'feature.disabled',
    'delegation.denied',
    'delegation.cycle',
    'delegation.limit',
    'lock.ancestor_holds',
    'lock.timeout',
    'task.unknown',
    'task.already_terminal',
    'task.conflict',
    'task.not_own',
    'task.illegal_transition',
    'schedule.limit',
    'schedule.invalid',
    'schedule.needs_confirmation',
    'schedule.draft_expired',
    'schedule.needs_reapproval',
    'schedule.unsigned',
    'schedule.unknown',
    'schedule.conflict',
    // 에이전트 확인 카드(§13.7): 모르는 카드(Bridge 재시작 뒤 등).
    'confirm.unknown',
  };

  /// 휴대폰 첨부 오류 (docs/design/attachments.md §3.4). `emergency.locked`·`history.unavailable`·
  /// `perm.denied`·`rate.limited`·`proto.invalid` 는 위에 있다.
  static const Set<String> attach = {
    'attach.disabled',
    'attach.denied',
    'attach.type',
    'attach.too_large',
    'attach.dimensions',
    'attach.hash',
    'attach.offset',
    'attach.unknown',
    'attach.not_ready',
    'attach.too_many',
    'attach.quota',
    'attach.disk',
    'attach.busy',
    'attach.folder',
    'attach.write',
    'attach.with_secret',
    'attach.with_command',
    'attach.changed',
  };

  /// `error` payload 로 받을 수 있는 모든 코드.
  static const Set<String> known = {...all, ...rooms, ...ai, ...aiGroup, ...orch, ...attach};
}

/// 오류 코드의 형식: 점으로 나뉜 소문자 낱말 둘 이상(`perm.denied`, `db.tls_required`) 또는 낱말
/// 하나(`internal`), 128자 이하. 목록 밖의 코드는 이 형식일 때만 받는다.
final RegExp errorCodePattern = RegExp(r'^[a-z][a-z0-9_]{0,31}(\.[a-z0-9_]{1,31}){0,3}$');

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
/// code 는 §7·§10.6 목록([ErrorCodes.known])의 값이거나, 형식([errorCodePattern])만 맞는 모르는 값
/// (새 daemon)이다. message 는 사람용 진단 문자열이며 로직 분기에 쓰지 않는다.
class ErrorPayload {
  const ErrorPayload({
    required this.code,
    required this.message,
    this.holder,
    this.detail,
    this.received,
  });

  final String code;
  final String message;

  /// [code] 가 이 앱이 아는 목록([ErrorCodes.known])에 있다. 아니면 화면은 일반 문구로 보인다.
  bool get isKnown => ErrorCodes.known.contains(code);

  /// AI 방 `lease.not_held` 에만: 지금 lease 를 가진 기기의 이름(§11.3). 표시용 원격 텍스트다.
  final String? holder;

  /// DB 오류에만: 서버 오류 번호의 거친 코드([dbErrorDetailPattern], §10.6 L10).
  final String? detail;

  /// `attach.offset` 에만(attachments.md §3.1 `attach.offset{received}`): Bridge 가 지금까지 받은
  /// 바이트 수. 휴대폰은 이 값을 믿지 않고 같은 `clientUploadId` 의 `attach.begin` 으로 다시 묻는다.
  final int? received;

  /// `received` 의 상한(첨부 하나의 가장 큰 한도보다 넉넉히).
  static const int maxReceived = 1 << 30;

  static ErrorPayload fromPayload(Map<String, Object?> payload) {
    final r = StrictJsonReader(payload, 'error', {
      'code',
      'message',
      'holder',
      'detail',
      'received',
    });
    // 모르는(새 daemon) 코드도 형식이 맞으면 받는다: 비영속 답 하나로 연결을 닫지 않는다. 코드는
    // 알려진 값과 정확히 같을 때만 분기에 쓰이므로 모르는 코드는 일반 오류로 끝난다([isKnown]).
    final code = r.matching('code', errorCodePattern, 'an error code');
    final holder = r.optionalString('holder', maxBytes: 256);
    if (holder != null && code != 'lease.not_held') {
      throw const ProtocolException.invalid('error.holder: only for lease.not_held');
    }
    final detail = r.optionalString('detail', maxBytes: 32);
    if (detail != null &&
        (!code.startsWith('db.') || !dbErrorDetailPattern.hasMatch(detail))) {
      throw const ProtocolException.invalid('error.detail');
    }
    final received = r.optionalInteger('received', max: maxReceived);
    if (received != null && code != 'attach.offset') {
      throw const ProtocolException.invalid('error.received: only for attach.offset');
    }
    return ErrorPayload(
      code: code,
      message: r.string('message', maxBytes: 4096, allowEmpty: true),
      holder: holder,
      detail: detail,
      received: received,
    );
  }

  static ErrorPayload fromEnvelope(Envelope e) {
    if (e.type != MessageTypes.error) {
      throw ProtocolException.invalid('expected error, got ${e.type}');
    }
    return fromPayload(e.payload);
  }
}
