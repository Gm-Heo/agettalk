/// AI CLI 방 프로토콜 (PROTOCOL.md §11, `ai.v1`). Rust `bridge-daemon/src/rooms/live/ai_rooms*`
/// 가 만드는 와이어와 같은 계약.
///
/// - 모든 AI 이벤트 payload 는 `"v": 1` 을 가진다(`sync.complete` 와 `sync.snapshot` 의 방 항목
///   제외: Rust 가 그렇게 보낸다). 알 수 없는 필드·빠진 필수 필드·잘못된 타입·목록 밖의 값은
///   `proto.invalid`, 상한을 넘으면 `proto.too_large` 다([StrictJsonReader]).
/// - **JSON `null` 은 Rust 가 `null` 을 실제로 보내는 필드에만** 허용한다(`room.state.sessionId`·
///   `profileName`, `interaction.detected.sessionId`, `session.ended.sessionId`, `historyEpoch`).
///   그 밖의 선택 필드는 생략만 허용한다.
/// - 원격 텍스트(CLI 출력·delta·질문 제목·발췌·선택지 라벨·화면 행·기기 이름·프로필 이름)는
///   **일반 문자열 데이터**다. 이 파일은 그 내용을 해석하거나 다른 이벤트·명령으로 만들지 않는다.
/// - 클라이언트 명령은 [AiCommands] 로만 만든다. `room.create` 는 프로필 ID·이름·작업 폴더 번호뿐이며
///   경로·인자·환경 필드를 만들 방법이 없다(타입으로 제한, §11.1).
/// - 어떤 `toString` 도 본문(사용자 입력·출력·발췌)을 보여 주지 않는다.
library;

import 'ai_talk.dart' show TalkSnapshotRoom;
import 'envelope.dart';
import 'error_payload.dart';
import 'json_guard.dart';
import 'message_types.dart';
import 'name_rules.dart';
import 'protocol_exception.dart';

/// §11 상한. Rust 값과 같다(괄호 안은 근거).
abstract final class AiLimits {
  static const int eventVersion = 1;

  /// `message.send` 본문 (§11.3, `bridge-protocol::check_text`·입력 큐 16 KiB).
  static const int maxSendTextBytes = 16 * 1024;

  /// `message.output`·`message.delta` 본문 (S8 `MAX_BLOCK_BYTES`).
  static const int maxOutputTextBytes = 32 * 1024;

  /// `rawExcerpt` (S8 `detect::MAX_EXCERPT`, 바이트).
  static const int maxExcerptBytes = 1024;

  /// `title` 160자, 선택지 라벨 80자 (S8). UTF-8 최대 4바이트로 잡는다.
  static const int maxTitleBytes = 160 * 4;
  static const int maxLabelBytes = 80 * 4;

  /// 메뉴 항목 최대 8개 (S8 `MAX_MENU_ITEMS`).
  static const int maxOptions = 8;

  /// `stream.gap.messageIds` (S8).
  static const int maxGapMessageIds = 64;

  /// 화면 행 (PTY 최대 60행) 과 한 행의 텍스트 (최대 200열).
  static const int maxScreenRows = 64;
  static const int maxScreenRowBytes = 4 * 1024;

  /// `sync.snapshot` 방 하나의 최근 이벤트 (S7 `SNAPSHOT_EVENTS`).
  static const int maxSnapshotEvents = 50;

  /// `history.page` (S7 `MAX_HISTORY_PAGE`).
  static const int maxPageEvents = 100;

  /// 방 수 (§10.5 Bridge 당 256).
  static const int maxRooms = 256;

  /// 기기·프로필 이름 (방 이름 규칙 256 B).
  static const int maxNameBytes = 256;

  /// PTY 크기 (`room.resize`, §11.3: 40..200 열 × 10..60 행).
  static const int minCols = 40;
  static const int maxCols = 200;
  static const int minRows = 10;
  static const int maxRows = 60;

  /// 작업 폴더 선택지 번호 (Rust `MAX_CWD_CHOICES` 16).
  static const int maxCwdIndex = 15;

  /// u32 (generation, exitCode).
  static const int maxU32 = 0xFFFFFFFF;
}

// ---------------------------------------------------------------- enums

T _enum<T>(StrictJsonReader r, String key, Map<String, T> values) =>
    values[r.oneOf(key, values.keys.toSet())] as T;

/// `room.state.phase` (설계 §4.1).
enum AiPhase {
  validating('validating'),
  starting('starting'),
  awaitingReady('awaiting_ready'),
  active('active'),
  ended('ended'),
  interrupted('interrupted'),
  failed('failed');

  const AiPhase(this.wire);
  final String wire;
  static final Map<String, AiPhase> byWire = {
    for (final v in values) v.wire: v,
  };

  /// 만드는 중(저장 전): 실패하면 방이 남지 않는다.
  bool get isCreating =>
      this == validating || this == starting || this == awaitingReady;
}

/// `message.accepted.state` 와 `message.delivery.state`. [accepted] 는 `message.accepted` 에만 온다.
enum AiMessageState {
  accepted('accepted'),
  queued('queued'),
  sent('sent'),
  failed('failed'),
  deliveryUnknown('delivery_unknown');

  const AiMessageState(this.wire);
  final String wire;
  static final Map<String, AiMessageState> byWire = {
    for (final v in values) v.wire: v,
  };
  static final Map<String, AiMessageState> deliveryWire = {
    for (final v in values)
      if (v != accepted) v.wire: v,
  };

  /// 더 바뀌지 않는다. 어느 것도 자동으로 다시 보내지 않는다.
  bool get isTerminal =>
      this == sent || this == failed || this == deliveryUnknown;
}

/// 실패 이유 (Rust `FailReason`) 와 `interaction.resolved.reason` 의 추가 값.
///
/// S9 리뷰 뒤 서버는 `stale{reason:"signature_refused"}` 를 보내지 않는다(서명 무효 5회는 그 기기의
/// 허용 답에 `rate.limited`, PROTOCOL.md §11.5). 그래서 그 값은 목록에 없다: 오면 `proto.invalid`
/// (live 는 연결 종료, replay·기록 안이면 그 이벤트만 건너뛴다).
abstract final class AiReasons {
  static const Set<String> delivery = {
    'exited',
    'emergency',
    'input_blocked',
    'lease_lost',
    'history_unavailable',
    'stale',
    // CLI 가 카드로 답할 질문(메뉴·Press Enter·커서의 y/n)을 띄우고 있어 텍스트를 쓰지 않음
    // (SEC-PROC-12, 2026-12-11). 키·카드 답은 그대로 간다.
    'interaction_pending',
  };
  static const Set<String> interaction = {...delivery, 'bridge_restart'};
}

/// `session.ended.reason` (§11.2).
enum AiEndReason {
  exited('exited'),
  killed('killed'),
  bridgeRestart('bridge_restart'),
  consumerStalled('consumer_stalled'),
  identity('identity'),

  /// AI 단체방 lane: PC 에서 root 폴더가 바뀌어 끝났다(§12.2, 다시 시작은 손으로).
  rootChanged('root_changed');

  const AiEndReason(this.wire);
  final String wire;
  static final Map<String, AiEndReason> byWire = {
    for (final v in values) v.wire: v,
  };
}

/// `interaction.resolved.state` (§11.5 표). [queued]·[failed] 는 직접 입력(`interaction.input
/// {text}`)의 전달 상태로만 온다.
enum AiInteractionState {
  pending('pending'),
  queued('queued'),
  consumed('consumed'),
  sent('sent'),
  handled('handled'),
  unconfirmed('unconfirmed'),
  deliveryUnknown('delivery_unknown'),
  stale('stale'),
  expired('expired'),
  failed('failed');

  const AiInteractionState(this.wire);
  final String wire;

  /// 와이어(`interaction.resolved`)에 오는 값. [pending] 은 `interaction.detected` 의 뜻이다.
  static final Map<String, AiInteractionState> resolvedWire = {
    for (final v in values)
      if (v != pending) v.wire: v,
  };

  bool get isFinal => switch (this) {
    handled ||
    unconfirmed ||
    deliveryUnknown ||
    stale ||
    expired ||
    failed => true,
    _ => false,
  };
}

/// 감지 종류 (S8 감지기 3종).
enum AiInteractionKind {
  yesNo('yes_no'),
  pressEnter('press_enter'),
  menu('menu');

  const AiInteractionKind(this.wire);
  final String wire;
  static final Map<String, AiInteractionKind> byWire = {
    for (final v in values) v.wire: v,
  };

  /// 서버가 만드는 선택지 ID (Rust `rooms::ai::output::answer_bytes`).
  bool allowsOptionId(String id) => switch (this) {
    yesNo => id == 'yes' || id == 'no',
    pressEnter => id == 'enter',
    menu => RegExp(r'^[1-8]$').hasMatch(id),
  };
}

/// `message.key` 의 서버 고정 표 (§11.3). 이 밖의 키를 보낼 방법이 없다.
enum AiKey {
  enter('enter'),
  esc('esc'),
  tab('tab'),
  up('up'),
  down('down'),
  left('left'),
  right('right'),
  ctrlC('ctrl_c'),
  ctrlD('ctrl_d'),
  y('y'),
  n('n');

  const AiKey(this.wire);
  final String wire;
}

/// `room.create.failed.stage` (Rust `Stage`).
const Set<String> aiCreateStages = {
  'draft',
  'validating',
  'starting',
  'identity',
  'awaiting_ready',
  'active',
};

// ---------------------------------------------------------------- reader helpers

/// AI 이벤트 payload 리더. `"v": 1` 필수, [nullable] 밖의 키에 JSON `null` 이면 거부.
StrictJsonReader _reader(
  Map<String, Object?> p,
  String ctx,
  Set<String> fields, {
  Set<String> nullable = const {},
  bool versioned = true,
}) {
  final r = StrictJsonReader(p, ctx, {if (versioned) 'v', ...fields});
  for (final MapEntry(:key, :value) in p.entries) {
    if (value == null && !nullable.contains(key)) {
      throw ProtocolException.invalid('$ctx.$key: must not be null');
    }
  }
  if (versioned) r.exactInteger('v', AiLimits.eventVersion);
  return r;
}

/// 원격 텍스트(빈 문자열 허용, 바이트 상한).
String _text(StrictJsonReader r, String key, int maxBytes) =>
    r.string(key, maxBytes: maxBytes, allowEmpty: true);

/// 키는 있어야 하고 값은 ID 또는 `null` (Rust `Option` 을 그대로 직렬화한 필드).
String? _nullableId(StrictJsonReader r, String key) {
  if (!r.has(key)) {
    throw ProtocolException.invalid('$key: missing (null when absent)');
  }
  return r.optionalProtocolId(key);
}

int _u32(StrictJsonReader r, String key) =>
    r.integer(key, max: AiLimits.maxU32);

Map<String, Object?> _object(StrictJsonReader r, String key) => r.object(key);

final RegExp _sha256Hex = RegExp(r'^sha256:[0-9a-f]{64}$');
/// `room.create.failed.stage` 의 형식. 목록([aiCreateStages]) 밖의 값도 형식이 맞으면 받는다.
final RegExp _stageToken = RegExp(r'^[a-z][a-z0-9_]{0,31}$');

/// `sync.snapshot` 방 항목의 `history`. 형식이 맞지만 모르는 값은 `damaged` 로 본다(끊김 표시).
String aiSnapshotHistory(StrictJsonReader r) {
  final v = r.matching('history', _stageToken, 'a history token');
  return const {'ok', 'damaged', 'unavailable'}.contains(v) ? v : 'damaged';
}

// ---------------------------------------------------------------- payloads

/// 서버 → 클라이언트 AI 방 이벤트 payload. 방이 없는 것(`sync.*`)은 [roomId] 가 null.
sealed class AiPayload {
  const AiPayload();
  String? get roomId;
}

/// `room.state.lease` — 연결(기기)마다 다시 만든 값.
class AiLease {
  const AiLease({required this.mine, this.holderName, this.expiresAt});

  /// 이 기기가 갖고 있다.
  final bool mine;

  /// 다른 기기가 가질 때 그 기기 이름(원격 텍스트, 표시용). 모르면 null.
  final String? holderName;

  /// 누군가 가질 때 만료 시각.
  final DateTime? expiresAt;

  /// 누가 가졌는지 모르거나 아무도 없다.
  bool get held => mine || holderName != null || expiresAt != null;

  static AiLease fromJson(Map<String, Object?> m) {
    final r = _reader(m, 'room.state.lease', const {
      'mine',
      'holderName',
      'expiresAt',
    }, versioned: false);
    final holder = r.optionalString(
      'holderName',
      maxBytes: AiLimits.maxNameBytes,
    );
    final mine = r.boolean('mine');
    if (mine && holder != null) {
      throw const ProtocolException.invalid(
        'room.state.lease.holderName: not with mine',
      );
    }
    return AiLease(
      mine: mine,
      holderName: holder,
      expiresAt: r.has('expiresAt') ? r.timestamp('expiresAt') : null,
    );
  }
}

/// `room.state` (AI 방, §11.2). `room.list.result` 의 AI 항목, `sync.snapshot` 의 `state` 도 같다.
class AiRoomState extends AiPayload {
  const AiRoomState({
    required this.roomId,
    required this.name,
    required this.profileId,
    required this.profileName,
    required this.phase,
    required this.generation,
    required this.sessionId,
    required this.inputLocked,
    required this.emergency,
    required this.lease,
    required this.ptyRows,
    required this.ptyCols,
    required this.shell,
    this.historyUnavailable,
  });

  @override
  final String roomId;
  final String name;
  final String profileId;

  /// 실행 프로필 이름(원격 텍스트). 프로필이 지워졌으면 null.
  final String? profileName;
  final AiPhase phase;
  final int generation;

  /// 시작마다 새 값. 재시작 뒤 첫 시작 전에는 null.
  final String? sessionId;
  final bool inputLocked;
  final bool emergency;
  final AiLease lease;

  /// 터미널 크기. 터미널이 없으면(시작 전·재시작 뒤) `0`.
  final int ptyRows;
  final int ptyCols;

  /// 셸 프로필(고위험). 표시용.
  final bool shell;

  /// 기록 저장 문제로 입력이 잠겼는가. 기록에 저장된(replay·page) `room.state` 에는 없다(null).
  final bool? historyUnavailable;

  static AiRoomState fromPayload(Map<String, Object?> p) {
    final r = _reader(
      p,
      'room.state',
      const {
        'roomId',
        'kind',
        'name',
        'profileId',
        'profileName',
        'phase',
        'generation',
        'sessionId',
        'inputLocked',
        'emergency',
        'lease',
        'pty',
        'access',
        'shell',
        'historyUnavailable',
      },
      nullable: const {'sessionId', 'profileName'},
    );
    r.oneOf('kind', const {'ai'});
    // §11.1·ADR-0003: 표시는 "작업 폴더 지정: 격리 아님" 하나뿐이다.
    r.oneOf('access', const {'workdir'});
    final name = r.string('name', maxBytes: AiLimits.maxNameBytes);
    if (!isValidName(name)) {
      throw const ProtocolException.invalid('room.state.name: invalid name');
    }
    final pty = _reader(_object(r, 'pty'), 'room.state.pty', const {
      'rows',
      'cols',
    }, versioned: false);
    return AiRoomState(
      roomId: r.protocolId('roomId'),
      name: name,
      profileId: r.protocolId('profileId'),
      profileName: r.has('profileName')
          ? r.optionalString('profileName', maxBytes: AiLimits.maxNameBytes)
          : throw const ProtocolException.invalid(
              'room.state.profileName: missing',
            ),
      phase: _enum(r, 'phase', AiPhase.byWire),
      generation: _u32(r, 'generation'),
      sessionId: _nullableId(r, 'sessionId'),
      inputLocked: r.boolean('inputLocked'),
      emergency: r.boolean('emergency'),
      lease: AiLease.fromJson(_object(r, 'lease')),
      // 터미널이 없으면(시작 전 `validating`·`starting`, 재시작 뒤 `interrupted`) Bridge 는 `0×0`
      // 을 보낸다(`rooms/ai/actor.rs` `size`). 거부하면 그 방 하나로 연결 전체가 끊긴다.
      ptyRows: pty.integer('rows', min: 0, max: 1000),
      ptyCols: pty.integer('cols', min: 0, max: 1000),
      shell: r.boolean('shell'),
      historyUnavailable: r.optionalBoolean('historyUnavailable'),
    );
  }

  @override
  String toString() => 'AiRoomState($roomId, ${phase.wire}, gen $generation)';
}

/// `message.accepted` — `message.send` 의 답 (같은 `clientRequestId` 의 중복이면 [duplicate]).
class AiMessageAccepted extends AiPayload {
  const AiMessageAccepted({
    required this.roomId,
    required this.messageId,
    required this.state,
    required this.duplicate,
    this.reason,
  });

  @override
  final String roomId;
  final String messageId;
  final AiMessageState state;
  final bool duplicate;
  final String? reason;

  static AiMessageAccepted fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'message.accepted', const {
      'roomId',
      'messageId',
      'state',
      'reason',
      'duplicate',
    });
    final state = _enum(r, 'state', AiMessageState.byWire);
    // 비영속 답: 모르는(새 daemon, 단체방의 에이전트별 이유 등) 실패 이유도 형식이 맞으면 그대로
    // 받는다(화면은 일반 문구). 영속 `message.delivery` 는 목록 그대로다.
    final reason = _reason(
      r,
      'message.accepted',
      state == AiMessageState.failed,
      lenient: true,
    );
    return AiMessageAccepted(
      roomId: r.protocolId('roomId'),
      messageId: r.protocolId('messageId'),
      state: state,
      duplicate: r.boolean('duplicate'),
      reason: reason,
    );
  }
}

String? _reason(StrictJsonReader r, String ctx, bool allowed, {bool lenient = false}) {
  if (!r.has('reason')) return null;
  if (!allowed) {
    throw ProtocolException.invalid('$ctx.reason: only when failed');
  }
  if (lenient) return r.matching('reason', _stageToken, 'a reason token');
  return r.oneOf('reason', AiReasons.delivery);
}

/// `room.create.failed` (요청 기기에만, 실패한 재시작에도). 방은 남지 않는다.
class AiCreateFailed extends AiPayload {
  const AiCreateFailed({
    required this.roomId,
    required this.stage,
    required this.code,
    this.osCode,
    this.exitCode,
  });

  @override
  final String roomId;
  final String stage;
  final String code;
  final int? osCode;
  final int? exitCode;

  static AiCreateFailed fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'room.create.failed', const {
      'roomId',
      'stage',
      'code',
      'osCode',
      'exitCode',
    });
    // 비영속 답이다: 모르는(새 daemon) 코드·단계도 형식이 맞으면 받는다(화면은 일반 문구,
    // `aiErrorLabel`·`aiCreateStageLabel`). 연결을 닫지 않는다.
    final code = r.matching('code', errorCodePattern, 'an error code');
    return AiCreateFailed(
      roomId: r.protocolId('roomId'),
      stage: r.matching('stage', _stageToken, 'a stage token'),
      code: code,
      osCode: r.optionalInteger(
        'osCode',
        min: -0x80000000,
        max: AiLimits.maxU32,
      ),
      exitCode: r.optionalInteger(
        'exitCode',
        min: -0x80000000,
        max: AiLimits.maxU32,
      ),
    );
  }
}

/// `message.user` (영속). 비밀이면 [text] 가 null 이고 [redacted] 다.
class AiMessageUser extends AiPayload {
  const AiMessageUser({
    required this.roomId,
    required this.messageId,
    required this.deviceId,
    required this.clientRequestId,
    required this.text,
  });

  @override
  final String roomId;
  final String messageId;
  final String deviceId;
  final String clientRequestId;

  /// 보낸 원문. 비밀(`redacted:true`)이면 null.
  final String? text;
  bool get redacted => text == null;

  static AiMessageUser fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'message.user', const {
      'roomId',
      'messageId',
      'deviceId',
      'clientRequestId',
      'text',
      'redacted',
    });
    final hasText = r.has('text');
    if (hasText == r.has('redacted')) {
      throw const ProtocolException.invalid(
        'message.user: exactly one of text and redacted',
      );
    }
    String? text;
    if (hasText) {
      text = _text(r, 'text', AiLimits.maxSendTextBytes);
    } else if (r.boolean('redacted') != true) {
      throw const ProtocolException.invalid(
        'message.user.redacted: must be true',
      );
    }
    return AiMessageUser(
      roomId: r.protocolId('roomId'),
      messageId: r.protocolId('messageId'),
      deviceId: r.protocolId('deviceId'),
      clientRequestId: r.protocolId('clientRequestId'),
      text: text,
    );
  }

  @override
  String toString() =>
      'AiMessageUser($messageId${redacted ? ', redacted' : ''})';
}

/// `message.delivery` (영속).
class AiMessageDelivery extends AiPayload {
  const AiMessageDelivery({
    required this.roomId,
    required this.messageId,
    required this.state,
    this.reason,
  });

  @override
  final String roomId;
  final String messageId;
  final AiMessageState state;
  final String? reason;

  static AiMessageDelivery fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'message.delivery', const {
      'roomId',
      'messageId',
      'state',
      'reason',
    });
    final state = _enum(r, 'state', AiMessageState.deliveryWire);
    return AiMessageDelivery(
      roomId: r.protocolId('roomId'),
      messageId: r.protocolId('messageId'),
      state: state,
      reason: _reason(r, 'message.delivery', state == AiMessageState.failed),
    );
  }
}

/// `message.delta` (비영속, 버려질 수 있음). 그 `messageId` 의 텍스트를 [replaceFrom] 번째 Unicode
/// scalar 부터 [text] 로 바꾼다.
class AiMessageDelta extends AiPayload {
  const AiMessageDelta({
    required this.roomId,
    required this.generation,
    required this.messageId,
    required this.text,
    required this.replaceFrom,
  });

  @override
  final String roomId;
  final int generation;
  final String messageId;
  final String text;
  final int replaceFrom;

  static AiMessageDelta fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'message.delta', const {
      'roomId',
      'generation',
      'messageId',
      'text',
      'replaceFrom',
    });
    return AiMessageDelta(
      roomId: r.protocolId('roomId'),
      generation: _u32(r, 'generation'),
      messageId: r.protocolId('messageId'),
      text: _text(r, 'text', AiLimits.maxOutputTextBytes),
      replaceFrom: r.integer('replaceFrom', max: AiLimits.maxOutputTextBytes),
    );
  }

  @override
  String toString() => 'AiMessageDelta($messageId, from $replaceFrom)';
}

/// `message.output` (영속): CLI 응답 블록의 최종본. 언제나 데이터다(SEC-APPR-05).
class AiMessageOutput extends AiPayload {
  const AiMessageOutput({
    required this.roomId,
    required this.generation,
    required this.messageId,
    required this.format,
    required this.text,
    required this.lowConfidence,
    required this.truncated,
    required this.masked,
    required this.screen,
  });

  @override
  final String roomId;
  final int generation;
  final String messageId;

  /// `plain`(universal 은 언제나) 또는 `markdown`(어댑터가 줄 때만).
  final String format;
  final String text;
  final bool lowConfidence;
  final bool truncated;

  /// secret 가림 때문에 빈 줄로 바뀐 행이 있다.
  final bool masked;

  /// screen 모드의 마지막 화면 카드.
  final bool screen;

  static AiMessageOutput fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'message.output', const {
      'roomId',
      'generation',
      'messageId',
      'origin',
      'format',
      'text',
      'confidence',
      'truncated',
      'masked',
      'screen',
    });
    r.oneOf('origin', const {'cli'});
    return AiMessageOutput(
      roomId: r.protocolId('roomId'),
      generation: _u32(r, 'generation'),
      messageId: r.protocolId('messageId'),
      format: r.oneOf('format', const {'plain', 'markdown'}),
      text: _text(r, 'text', AiLimits.maxOutputTextBytes),
      lowConfidence: r.oneOf('confidence', const {'normal', 'low'}) == 'low',
      truncated: r.boolean('truncated'),
      masked: r.boolean('masked'),
      screen: r.boolean('screen'),
    );
  }

  @override
  String toString() => 'AiMessageOutput($messageId, gen $generation)';
}

class AiScreenRow {
  const AiScreenRow(this.index, this.text, this.masked);
  final int index;
  final String text;
  final bool masked;
}

/// `screen.snapshot` (비영속, ≤ 4 Hz, 바뀐 행만). 가린 행은 텍스트가 비어 있다.
class AiScreenSnapshot extends AiPayload {
  const AiScreenSnapshot({
    required this.roomId,
    required this.generation,
    required this.rev,
    required this.rows,
    required this.cursorRow,
    required this.cursorCol,
    required this.alt,
  });

  @override
  final String roomId;
  final int generation;
  final int rev;
  final List<AiScreenRow> rows;
  final int cursorRow;
  final int cursorCol;
  final bool alt;

  static AiScreenSnapshot fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'screen.snapshot', const {
      'roomId',
      'generation',
      'rev',
      'rows',
      'cursor',
      'alt',
    });
    final raw = r.list('rows', maxLength: AiLimits.maxScreenRows);
    final rows = <AiScreenRow>[];
    final seen = <int>{};
    for (var i = 0; i < raw.length; i++) {
      final m = raw[i];
      if (m is! Map<String, Object?>) {
        throw ProtocolException.invalid(
          'screen.snapshot.rows[$i] must be an object',
        );
      }
      final x = _reader(m, 'screen.snapshot.rows', const {
        'i',
        'text',
        'masked',
      }, versioned: false);
      final masked = x.optionalBoolean('masked');
      if (masked == false) {
        throw const ProtocolException.invalid(
          'screen.snapshot.rows.masked: omitted unless true',
        );
      }
      final text = _text(x, 'text', AiLimits.maxScreenRowBytes);
      if (masked == true && text.isNotEmpty) {
        throw const ProtocolException.invalid(
          'screen.snapshot.rows: a masked row has no text',
        );
      }
      final index = x.integer('i', max: AiLimits.maxScreenRows - 1);
      if (!seen.add(index)) {
        throw const ProtocolException.invalid(
          'screen.snapshot.rows: duplicate i',
        );
      }
      rows.add(AiScreenRow(index, text, masked == true));
    }
    final c = _reader(_object(r, 'cursor'), 'screen.snapshot.cursor', const {
      'row',
      'col',
    }, versioned: false);
    return AiScreenSnapshot(
      roomId: r.protocolId('roomId'),
      generation: _u32(r, 'generation'),
      rev: r.integer('rev'),
      rows: List.unmodifiable(rows),
      cursorRow: c.integer('row', max: 1000),
      cursorCol: c.integer('col', max: 1000),
      alt: r.boolean('alt'),
    );
  }

  @override
  String toString() =>
      'AiScreenSnapshot($roomId, rev $rev, ${rows.length} rows)';
}

/// `room.activity` (비영속). `quiet` 는 완료가 아니다("출력 멈춤, 완료 여부 확인 불가").
class AiRoomActivity extends AiPayload {
  const AiRoomActivity({
    required this.roomId,
    required this.quiet,
    required this.sinceMs,
  });

  @override
  final String roomId;
  final bool quiet;
  final int sinceMs;

  static AiRoomActivity fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'room.activity', const {'roomId', 'state', 'sinceMs'});
    return AiRoomActivity(
      roomId: r.protocolId('roomId'),
      // 모르는(새 daemon) 활동 값은 "조용함 아님"으로 본다(표시만 바뀐다, 연결을 닫지 않는다).
      quiet: r.matching('state', _stageToken, 'an activity token') == 'quiet',
      sinceMs: r.integer('sinceMs'),
    );
  }
}

class AiOption {
  const AiOption(this.id, this.label);

  /// 서버가 정한 ID. 폰은 이 ID 만 보낸다(바이트는 서버가 정한다).
  final String id;

  /// 원격 텍스트(화면에서 읽은 항목 이름). 표시만 한다.
  final String label;
}

/// `interaction.detected` (영속). `verificationLevel` 은 언제나 `detected`: Bridge 가 화면에서
/// 질문처럼 보이는 것을 찾았을 뿐이다(§11.5).
class AiInteractionDetected extends AiPayload {
  const AiInteractionDetected({
    required this.roomId,
    required this.requestId,
    required this.sessionId,
    required this.generation,
    required this.kind,
    required this.title,
    required this.rawExcerpt,
    required this.options,
    required this.screenDigest,
    this.actionDigest,
    this.expiresAt,
    this.signOptions = const {},
  });

  @override
  final String roomId;
  final String requestId;
  final String? sessionId;
  final int generation;
  final AiInteractionKind kind;
  final String title;

  /// 감지 영역의 원문(≤ 1 KiB). 서명 입력의 `text` 가 이 값이다.
  final String rawExcerpt;

  /// 서버가 바이트를 정할 수 있는 선택지만. 비어 있으면 직접 입력만 가능하다.
  final List<AiOption> options;
  final String screenDigest;

  /// [options] 가 있을 때만 있다. 폰은 계산하지 않고 그대로 돌려준다.
  final String? actionDigest;
  final DateTime? expiresAt;

  /// 서명이 필요한 선택지 ID (허용 답).
  final Set<String> signOptions;

  bool get answerable => options.isNotEmpty;

  static AiInteractionDetected fromPayload(Map<String, Object?> p) {
    final r = _reader(
      p,
      'interaction.detected',
      const {
        'roomId',
        'requestId',
        'sessionId',
        'generation',
        'source',
        'verificationLevel',
        'kind',
        'title',
        'rawExcerpt',
        'options',
        'screenDigest',
        'actionDigest',
        'expiresAt',
        'signOptions',
      },
      nullable: const {'sessionId'},
    );
    // §4: pty_detected 는 언제나 detected 다. verified 는 받지 않는다.
    r.oneOf('source', const {'pty_detected'});
    r.oneOf('verificationLevel', const {'detected'});
    final kind = _enum(r, 'kind', AiInteractionKind.byWire);
    final raw = r.list('options', maxLength: AiLimits.maxOptions);
    final options = <AiOption>[];
    for (var i = 0; i < raw.length; i++) {
      final m = raw[i];
      if (m is! Map<String, Object?>) {
        throw ProtocolException.invalid('interaction.detected.options[$i]');
      }
      final o = _reader(m, 'interaction.detected.options', const {
        'id',
        'label',
      }, versioned: false);
      final id = o.protocolId('id');
      if (!kind.allowsOptionId(id) || options.any((x) => x.id == id)) {
        throw ProtocolException.invalid(
          'interaction.detected.options: bad id "$id" for ${kind.wire}',
        );
      }
      options.add(AiOption(id, _text(o, 'label', AiLimits.maxLabelBytes)));
    }
    final extras = ['actionDigest', 'expiresAt', 'signOptions'].where(r.has);
    if (options.isEmpty ? extras.isNotEmpty : extras.length != 3) {
      throw const ProtocolException.invalid(
        'interaction.detected: actionDigest/expiresAt/signOptions only (and all) with options',
      );
    }
    final signOptions = <String>{};
    if (r.has('signOptions')) {
      final s = r.list('signOptions', maxLength: AiLimits.maxOptions);
      for (final v in s) {
        if (v is! String ||
            !options.any((o) => o.id == v) ||
            !signOptions.add(v)) {
          throw const ProtocolException.invalid(
            'interaction.detected.signOptions: not an offered option',
          );
        }
      }
    }
    return AiInteractionDetected(
      roomId: r.protocolId('roomId'),
      requestId: r.protocolId('requestId'),
      sessionId: _nullableId(r, 'sessionId'),
      generation: _u32(r, 'generation'),
      kind: kind,
      title: _text(r, 'title', AiLimits.maxTitleBytes),
      rawExcerpt: _text(r, 'rawExcerpt', AiLimits.maxExcerptBytes),
      options: List.unmodifiable(options),
      screenDigest: r.matching('screenDigest', _sha256Hex, 'sha256 hex'),
      actionDigest: r.has('actionDigest')
          ? r.matching('actionDigest', actionDigestPattern, 'sha256 hex')
          : null,
      expiresAt: r.has('expiresAt') ? r.timestamp('expiresAt') : null,
      signOptions: Set.unmodifiable(signOptions),
    );
  }

  @override
  String toString() =>
      'AiInteractionDetected($requestId, ${kind.wire}, ${options.length} options)';
}

/// `interaction.resolved` (영속). [deviceId]·[optionId] 는 `consumed` 에만 있다.
class AiInteractionResolved extends AiPayload {
  const AiInteractionResolved({
    required this.roomId,
    required this.requestId,
    required this.state,
    this.reason,
    this.deviceId,
    this.optionId,
  });

  @override
  final String roomId;
  final String requestId;
  final AiInteractionState state;
  final String? reason;
  final String? deviceId;
  final String? optionId;

  static AiInteractionResolved fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'interaction.resolved', const {
      'roomId',
      'requestId',
      'state',
      'reason',
      'deviceId',
      'optionId',
    });
    final state = _enum(r, 'state', AiInteractionState.resolvedWire);
    final consumed = state == AiInteractionState.consumed;
    if (consumed != r.has('deviceId') || consumed != r.has('optionId')) {
      throw const ProtocolException.invalid(
        'interaction.resolved: deviceId/optionId only (and both) with consumed',
      );
    }
    final reasonAllowed = switch (state) {
      AiInteractionState.stale ||
      AiInteractionState.failed ||
      AiInteractionState.deliveryUnknown ||
      AiInteractionState.unconfirmed => true,
      _ => false,
    };
    if (r.has('reason') && !reasonAllowed) {
      throw ProtocolException.invalid(
        'interaction.resolved.reason: not with ${state.wire}',
      );
    }
    return AiInteractionResolved(
      roomId: r.protocolId('roomId'),
      requestId: r.protocolId('requestId'),
      state: state,
      reason: r.has('reason') ? r.oneOf('reason', AiReasons.interaction) : null,
      deviceId: r.optionalProtocolId('deviceId'),
      optionId: r.optionalProtocolId('optionId'),
    );
  }
}

/// `approval.resolved` (AI 방, 답한 기기에만): 답(또는 서명)이 받아들여져 큐에 들어갔다.
/// `"v"` 가 없는 예전 형식(§3.2 `{requestId, state, delivered}`)은 이 클래스가 아니다.
class AiApprovalResolved extends AiPayload {
  const AiApprovalResolved({
    required this.roomId,
    required this.requestId,
    required this.optionId,
  });

  @override
  final String roomId;
  final String requestId;
  final String optionId;

  static AiApprovalResolved fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'approval.resolved', const {
      'roomId',
      'requestId',
      'optionId',
      'state',
    });
    r.oneOf('state', const {'consumed'});
    return AiApprovalResolved(
      roomId: r.protocolId('roomId'),
      requestId: r.protocolId('requestId'),
      optionId: r.protocolId('optionId'),
    );
  }
}

/// `lease.lost` (비영속): 다른 기기가 lease 를 가져갔다.
class AiLeaseLost extends AiPayload {
  const AiLeaseLost({required this.roomId, this.byDeviceName});

  @override
  final String roomId;
  final String? byDeviceName;

  static AiLeaseLost fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'lease.lost', const {'roomId', 'byDeviceName'});
    return AiLeaseLost(
      roomId: r.protocolId('roomId'),
      byDeviceName: r.optionalString(
        'byDeviceName',
        maxBytes: AiLimits.maxNameBytes,
      ),
    );
  }
}

/// `session.ended` (AI 방, 영속).
class AiSessionEnded extends AiPayload {
  const AiSessionEnded({
    required this.roomId,
    required this.generation,
    required this.sessionId,
    required this.reason,
    this.exitCode,
  });

  @override
  final String roomId;
  final int generation;
  final String? sessionId;
  final AiEndReason reason;
  final int? exitCode;

  static AiSessionEnded fromPayload(Map<String, Object?> p) {
    final r = _reader(
      p,
      'session.ended',
      const {'roomId', 'generation', 'sessionId', 'reason', 'exitCode'},
      nullable: const {'sessionId'},
    );
    return AiSessionEnded(
      roomId: r.protocolId('roomId'),
      generation: _u32(r, 'generation'),
      sessionId: _nullableId(r, 'sessionId'),
      reason: _enum(r, 'reason', AiEndReason.byWire),
      exitCode: r.optionalInteger('exitCode', max: AiLimits.maxU32),
    );
  }
}

/// `room.history_cleared` (영속): 이 방의 기록이 지워졌다.
class AiHistoryCleared extends AiPayload {
  const AiHistoryCleared({required this.roomId});

  @override
  final String roomId;

  static AiHistoryCleared fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'room.history_cleared', const {'roomId'});
    return AiHistoryCleared(roomId: r.protocolId('roomId'));
  }
}

/// `history.clear.result` (비영속, 요청 기기에만): `history.clear` 가 그 방의 기록을 지웠다. 화면의
/// 항목은 이것이 아니라 뒤따르는 영속 `room.history_cleared` 로 지운다(모든 기기가 같게).
class AiHistoryClearResult extends AiPayload {
  const AiHistoryClearResult({required this.roomId});

  @override
  final String roomId;

  static AiHistoryClearResult fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'history.clear.result', const {'roomId'});
    return AiHistoryClearResult(roomId: r.protocolId('roomId'));
  }
}

/// `history.unavailable` (비영속): 기록 저장 실패로 방 입력이 다음 시작까지 잠겼다(프로세스는 유지).
class AiHistoryUnavailable extends AiPayload {
  const AiHistoryUnavailable({required this.roomId});

  @override
  final String roomId;

  static AiHistoryUnavailable fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'history.unavailable', const {'roomId', 'code'});
    r.oneOf('code', const {'history.unavailable'});
    return AiHistoryUnavailable(roomId: r.protocolId('roomId'));
  }
}

/// `stream.gap` (AI 방, 비영속). `output_limit`: 버려진 출력 블록([messageIds] 의 delta 는 버린다).
/// `interaction_limit`: 알리지 않은 감지 후보 수.
class AiStreamGap extends AiPayload {
  const AiStreamGap({
    required this.roomId,
    required this.generation,
    required this.outputLimit,
    this.droppedBytes = 0,
    this.messageIds = const [],
    this.droppedCount = 0,
  });

  @override
  final String roomId;
  final int generation;

  /// true: `output_limit`, false: `interaction_limit`.
  final bool outputLimit;
  final int droppedBytes;
  final List<String> messageIds;
  final int droppedCount;

  static AiStreamGap fromPayload(Map<String, Object?> p) {
    final reason = p['reason'];
    if (reason == 'output_limit') {
      final r = _reader(p, 'stream.gap', const {
        'roomId',
        'generation',
        'reason',
        'droppedBytes',
        'messageIds',
      });
      final ids = r.list('messageIds', maxLength: AiLimits.maxGapMessageIds);
      final out = <String>[];
      for (final v in ids) {
        if (v is! String || !isProtocolId(v)) {
          throw const ProtocolException.invalid(
            'stream.gap.messageIds: bad id',
          );
        }
        out.add(v);
      }
      return AiStreamGap(
        roomId: r.protocolId('roomId'),
        generation: _u32(r, 'generation'),
        outputLimit: true,
        droppedBytes: r.integer('droppedBytes'),
        messageIds: List.unmodifiable(out),
      );
    }
    final r = _reader(p, 'stream.gap', const {
      'roomId',
      'generation',
      'reason',
      'droppedCount',
    });
    r.oneOf('reason', const {'interaction_limit'});
    return AiStreamGap(
      roomId: r.protocolId('roomId'),
      generation: _u32(r, 'generation'),
      outputLimit: false,
      droppedCount: r.integer('droppedCount'),
    );
  }
}

/// 기록(replay 가 아닌 `sync.snapshot`·`history.page.result`)의 이벤트 하나.
class AiHistoryEvent {
  const AiHistoryEvent(this.seq, this.type, this.timestamp, this.payload);

  final int seq;
  final String type;
  final DateTime timestamp;
  final AiPayload payload;
}

/// 기록에 저장되는 type (S7 영속 대상).
const Set<String> aiPersistedTypes = {
  MessageTypes.roomState,
  MessageTypes.messageUser,
  MessageTypes.messageDelivery,
  MessageTypes.messageOutput,
  MessageTypes.interactionDetected,
  MessageTypes.interactionResolved,
  MessageTypes.sessionEnded,
  MessageTypes.roomHistoryCleared,
};

/// 기록 목록(`events`)을 읽는다. 목록 자체(배열·개수 상한)가 틀리면 프레임 전체를 거부하지만,
/// **이벤트 하나**가 틀리면(형식·모르는 값·다른 방·seq 역순) 그 이벤트만 건너뛰고 그 자리를
/// [skippedAt] 에 남긴다: 기록 한 줄 때문에 방 전체(또는 연결)를 잃지 않게 한다. 건너뛴 이벤트는
/// 어디에도 적용하지 않으며 화면은 그 자리에 끊김 표시를 둔다.
({List<AiHistoryEvent> events, List<int> skippedAt}) _historyEvents(
  StrictJsonReader r,
  String ctx,
  String roomId,
  int maxLength,
) {
  final raw = r.list('events', maxLength: maxLength);
  final out = <AiHistoryEvent>[];
  final skipped = <int>[];
  var last = -1;
  for (var i = 0; i < raw.length; i++) {
    try {
      final m = raw[i];
      if (m is! Map<String, Object?>) {
        throw ProtocolException.invalid('$ctx.events[$i] must be an object');
      }
      final e = _reader(m, '$ctx.events', const {
        'seq',
        'type',
        'timestamp',
        'payload',
      }, versioned: false);
      final seq = e.integer('seq', min: 1);
      if (seq <= last) {
        throw ProtocolException.invalid('$ctx.events: seq not increasing');
      }
      last = seq;
      final type = e.oneOf('type', aiPersistedTypes);
      final payload = _decodeTyped(type, _object(e, 'payload'));
      if (payload == null || payload.roomId != roomId) {
        throw ProtocolException.invalid('$ctx.events[$i]: another room');
      }
      out.add(AiHistoryEvent(seq, type, e.timestamp('timestamp'), payload));
    } on ProtocolException {
      skipped.add(out.length);
    }
  }
  return (
    events: List.unmodifiable(out),
    skippedAt: List.unmodifiable(skipped),
  );
}

/// `history.page.result` (요청 기기에만). 오래된 것부터, ≤ 100개·200 KiB.
class AiHistoryPageResult extends AiPayload {
  const AiHistoryPageResult({
    required this.roomId,
    required this.events,
    required this.more,
    this.skippedAt = const [],
  });

  @override
  final String roomId;
  final List<AiHistoryEvent> events;
  final bool more;

  /// 해석하지 못해 건너뛴 이벤트의 자리: 값 `k` 는 "[events] 의 `k` 번째 앞"(끝이면 길이).
  final List<int> skippedAt;

  static AiHistoryPageResult fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'history.page.result', const {
      'roomId',
      'events',
      'more',
    });
    final roomId = r.protocolId('roomId');
    final h = _historyEvents(
      r,
      'history.page.result',
      roomId,
      AiLimits.maxPageEvents,
    );
    return AiHistoryPageResult(
      roomId: roomId,
      events: h.events,
      skippedAt: h.skippedAt,
      more: r.boolean('more'),
    );
  }
}

/// `sync.snapshot` 의 방 하나.
class AiSnapshotRoom {
  const AiSnapshotRoom({
    required this.roomId,
    required this.state,
    required this.events,
    required this.more,
    required this.history,
    this.skippedAt = const [],
  });

  final String roomId;
  final AiRoomState state;
  final List<AiHistoryEvent> events;
  final bool more;

  /// 해석하지 못해 건너뛴 이벤트의 자리([AiHistoryPageResult.skippedAt] 와 같은 뜻).
  final List<int> skippedAt;

  /// `ok` / `damaged` / `unavailable`.
  final String history;
}

/// `sync.snapshot` (요청 기기에만, 방마다 한 프레임). 받은 방의 로컬 항목을 이것으로 바꾼다.
class AiSyncSnapshot extends AiPayload {
  const AiSyncSnapshot({
    required this.sequence,
    required this.historyEpoch,
    required this.rooms,
    this.groups = const [],
  });

  /// 이 sync 의 watermark W. **hwm 은 이 값으로 바꾸지 않는다**(`sync.complete` 에서만).
  final int sequence;
  final String? historyEpoch;
  final List<AiSnapshotRoom> rooms;

  /// AI 단체방(`kind:"ai_group"`, §12) 항목. 형식은 `ai_talk_history.dart` 한 곳에서 푼다.
  final List<TalkSnapshotRoom> groups;

  /// 단체방 ID 들.
  List<String> get otherRoomIds => [for (final g in groups) g.roomId];

  @override
  String? get roomId => null;

  static AiSyncSnapshot fromPayload(Map<String, Object?> p) {
    final r = _reader(
      p,
      'sync.snapshot',
      const {'sequence', 'historyEpoch', 'gap', 'rooms'},
      nullable: const {'historyEpoch'},
    );
    if (r.boolean('gap') != true) {
      throw const ProtocolException.invalid('sync.snapshot.gap: must be true');
    }
    final raw = r.list('rooms', maxLength: AiLimits.maxRooms);
    final rooms = <AiSnapshotRoom>[];
    final groups = <TalkSnapshotRoom>[];
    for (var i = 0; i < raw.length; i++) {
      final m = raw[i];
      if (m is! Map<String, Object?>) {
        throw ProtocolException.invalid(
          'sync.snapshot.rooms[$i] must be an object',
        );
      }
      // AI 단체방(§12, `kind:"ai_group"`): 단체방 형식(병합된 단체방+lane 기록)으로 푼다.
      final st = m['state'];
      if (st is Map<String, Object?> && st['kind'] == 'ai_group') {
        final g = TalkSnapshotRoom.fromEntry(m);
        if (groups.any((y) => y.roomId == g.roomId) || rooms.any((y) => y.roomId == g.roomId)) {
          throw const ProtocolException.invalid('sync.snapshot.rooms: bad roomId');
        }
        groups.add(g);
        continue;
      }
      final x = _reader(m, 'sync.snapshot.rooms', const {
        'roomId',
        'state',
        'events',
        'more',
        'history',
      }, versioned: false);
      final roomId = x.protocolId('roomId');
      final rawState = _object(x, 'state');
      if (groups.any((y) => y.roomId == roomId)) {
        throw const ProtocolException.invalid('sync.snapshot.rooms: bad roomId');
      }
      final state = AiRoomState.fromPayload(rawState);
      if (state.roomId != roomId || rooms.any((y) => y.roomId == roomId)) {
        throw const ProtocolException.invalid(
          'sync.snapshot.rooms: bad roomId',
        );
      }
      final h = _historyEvents(
        x,
        'sync.snapshot',
        roomId,
        AiLimits.maxSnapshotEvents,
      );
      rooms.add(
        AiSnapshotRoom(
          roomId: roomId,
          state: state,
          events: h.events,
          skippedAt: h.skippedAt,
          more: x.boolean('more'),
          history: aiSnapshotHistory(x),
        ),
      );
    }
    return AiSyncSnapshot(
      sequence: r.integer('sequence'),
      historyEpoch: _epoch(r),
      rooms: List.unmodifiable(rooms),
      groups: List.unmodifiable(groups),
    );
  }
}

String? _epoch(StrictJsonReader r) {
  if (!r.has('historyEpoch')) return null;
  final e = r.optionalString('historyEpoch', maxBytes: 64);
  if (e != null && !historyEpochPattern.hasMatch(e)) {
    throw const ProtocolException.invalid(
      'historyEpoch: must be 32 lowercase hex',
    );
  }
  return e;
}

/// `sync.complete` (요청 기기에만). **hwm 은 이 [sequence] 로만 바꾼다**(§11.4 S7 리뷰).
/// AI 방이 없는 Bridge 는 `{sequence}` 만 보낸다.
class AiSyncComplete extends AiPayload {
  const AiSyncComplete({
    required this.sequence,
    this.historyEpoch,
    this.hasEpochField = false,
    this.historyUnavailable = const [],
  });

  final int sequence;
  final String? historyEpoch;

  /// `historyEpoch` 키가 있었다(AI 방이 켜진 Bridge 의 답).
  final bool hasEpochField;

  /// 기록 문제로 입력이 잠긴 방.
  final List<String> historyUnavailable;

  @override
  String? get roomId => null;

  static AiSyncComplete fromPayload(Map<String, Object?> p) {
    final r = _reader(
      p,
      'sync.complete',
      const {'sequence', 'historyEpoch', 'historyUnavailable'},
      nullable: const {'historyEpoch'},
      versioned: false,
    );
    final blocked = <String>[];
    if (r.has('historyUnavailable')) {
      for (final v in r.list(
        'historyUnavailable',
        maxLength: AiLimits.maxRooms,
      )) {
        if (v is! String || !isProtocolId(v)) {
          throw const ProtocolException.invalid(
            'sync.complete.historyUnavailable: bad room id',
          );
        }
        blocked.add(v);
      }
    }
    return AiSyncComplete(
      sequence: r.integer('sequence'),
      historyEpoch: _epoch(r),
      hasEpochField: r.has('historyEpoch'),
      historyUnavailable: List.unmodifiable(blocked),
    );
  }
}

/// `sync.gap` (비영속): 이 연결이 받지 못한 seq 구간. `sync.request` 로 메운다.
class AiSyncGap extends AiPayload {
  const AiSyncGap({required this.fromSequence, required this.toSequence});

  final int fromSequence;
  final int toSequence;

  @override
  String? get roomId => null;

  static AiSyncGap fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'sync.gap', const {'fromSequence', 'toSequence'});
    final from = r.integer('fromSequence', min: 1);
    return AiSyncGap(
      fromSequence: from,
      toSequence: r.integer('toSequence', min: from),
    );
  }
}

AiPayload? _decodeTyped(String type, Map<String, Object?> p) => switch (type) {
  MessageTypes.roomState => AiRoomState.fromPayload(p),
  MessageTypes.messageAccepted => AiMessageAccepted.fromPayload(p),
  MessageTypes.roomCreateFailed => AiCreateFailed.fromPayload(p),
  MessageTypes.messageUser => AiMessageUser.fromPayload(p),
  MessageTypes.messageDelivery => AiMessageDelivery.fromPayload(p),
  MessageTypes.messageDelta => AiMessageDelta.fromPayload(p),
  MessageTypes.messageOutput => AiMessageOutput.fromPayload(p),
  MessageTypes.screenSnapshot => AiScreenSnapshot.fromPayload(p),
  MessageTypes.roomActivity => AiRoomActivity.fromPayload(p),
  MessageTypes.interactionDetected => AiInteractionDetected.fromPayload(p),
  MessageTypes.interactionResolved => AiInteractionResolved.fromPayload(p),
  MessageTypes.leaseLost => AiLeaseLost.fromPayload(p),
  MessageTypes.sessionEnded => AiSessionEnded.fromPayload(p),
  MessageTypes.roomHistoryCleared => AiHistoryCleared.fromPayload(p),
  MessageTypes.historyUnavailable => AiHistoryUnavailable.fromPayload(p),
  MessageTypes.streamGap => AiStreamGap.fromPayload(p),
  MessageTypes.historyPageResult => AiHistoryPageResult.fromPayload(p),
  MessageTypes.historyClearResult => AiHistoryClearResult.fromPayload(p),
  MessageTypes.syncSnapshot => AiSyncSnapshot.fromPayload(p),
  MessageTypes.syncComplete => AiSyncComplete.fromPayload(p),
  MessageTypes.syncGap => AiSyncGap.fromPayload(p),
  _ => null,
};

/// AI 방 이벤트 디코더. AI 방 type 이 아니면 null. `room.state`·`session.ended`·`stream.gap` 은
/// AI 형식일 때만([isAiRoomFrame] 과 같은 판단, 호출자가 먼저 SSH·DB 디코더를 거친다),
/// `approval.resolved` 는 `"v"` 가 있을 때만 여기서 해석한다.
AiPayload? decodeAiPayload(Envelope e) {
  final p = e.payload;
  final AiPayload? decoded = switch (e.type) {
    MessageTypes.approvalResolved =>
      p.containsKey('v') ? AiApprovalResolved.fromPayload(p) : null,
    _ => _decodeTyped(e.type, p),
  };
  // envelope 의 roomId 가 있으면 payload 와 같아야 한다(§11.1).
  if (decoded != null &&
      e.roomId != null &&
      decoded.roomId != null &&
      e.roomId != decoded.roomId) {
    throw const ProtocolException.invalid(
      'envelope roomId differs from payload',
    );
  }
  return decoded;
}

// ---------------------------------------------------------------- client -> server

/// AI 방 명령 (§11.3). envelope `roomId` 는 비우고 payload 에만 넣는다(둘이 다르면 거부되므로).
abstract final class AiCommands {
  static Envelope _cmd(
    String type,
    Map<String, Object?> payload, {
    String? clientRequestId,
  }) => Envelope.command(
    type: type,
    payload: payload,
    clientRequestId: clientRequestId,
  );

  static void _id(String what, String v) {
    if (!isProtocolId(v)) {
      throw ProtocolException.invalid('$what must be a protocol identifier');
    }
  }

  static void _text(String text) {
    final n = utf8ByteLength(text);
    if (n == 0 || n > AiLimits.maxSendTextBytes) {
      throw const ProtocolException.invalid('text must be 1 B..16 KiB');
    }
  }

  /// PC 에 등록·승인된 실행 프로필로 AI 방을 만든다. **경로·인자·환경·폴더 경로 필드는 없다**:
  /// 작업 폴더는 프로필의 선택지 번호([cwdIndex])로만 고른다(§11.1).
  static Envelope create({
    required String profileId,
    required String name,
    int? cwdIndex,
  }) {
    _id('profileId', profileId);
    if (!isValidName(name) || utf8ByteLength(name) > AiLimits.maxNameBytes) {
      throw const ProtocolException.invalid('room name is not allowed');
    }
    if (cwdIndex != null && (cwdIndex < 0 || cwdIndex > AiLimits.maxCwdIndex)) {
      throw const ProtocolException.invalid('cwdIndex out of range');
    }
    return _cmd(MessageTypes.roomCreate, {
      'profileId': profileId,
      'name': name,
      'cwdIndex': ?cwdIndex,
    });
  }

  /// `user_confirm` 시작 확인. [generation]·[sessionId] 는 지금 기다리는 시작의 값.
  static Envelope ready(String roomId, int generation, String sessionId) {
    _id('roomId', roomId);
    _id('sessionId', sessionId);
    if (generation < 0 || generation > AiLimits.maxU32) {
      throw const ProtocolException.invalid('generation out of range');
    }
    return _cmd(MessageTypes.roomReady, {
      'roomId': roomId,
      'generation': generation,
      'sessionId': sessionId,
    });
  }

  /// 명시적 재시작만. [resume] 은 프로필에 `resumeArgs` 가 있을 때만 서버가 받는다.
  static Envelope start(String roomId, {bool resume = false}) {
    _id('roomId', roomId);
    return _cmd(MessageTypes.roomStart, {'roomId': roomId, 'resume': resume});
  }

  static Envelope stop(String roomId) {
    _id('roomId', roomId);
    return _cmd(MessageTypes.roomStop, {'roomId': roomId});
  }

  /// 일반 메시지. 비밀은 [AiSecretSendFrame] 으로만 보낸다. [clientRequestId] 를 다시 쓰면 서버가
  /// 다시 쓰지 않고 기존 상태를 돌려준다(`message.accepted{duplicate}`).
  static Envelope send(String roomId, String text, {String? clientRequestId}) {
    _id('roomId', roomId);
    _text(text);
    return _cmd(MessageTypes.messageSend, {
      'roomId': roomId,
      'text': text,
    }, clientRequestId: clientRequestId);
  }

  static Envelope key(String roomId, AiKey key) {
    _id('roomId', roomId);
    return _cmd(MessageTypes.messageKey, {'roomId': roomId, 'key': key.wire});
  }

  static Envelope resize(
    String roomId, {
    required int rows,
    required int cols,
  }) {
    _id('roomId', roomId);
    if (rows < AiLimits.minRows ||
        rows > AiLimits.maxRows ||
        cols < AiLimits.minCols ||
        cols > AiLimits.maxCols) {
      throw const ProtocolException.invalid('pty size out of range');
    }
    return _cmd(MessageTypes.roomResize, {
      'roomId': roomId,
      'rows': rows,
      'cols': cols,
    });
  }

  static Envelope leaseAcquire(String roomId, {bool takeover = false}) {
    _id('roomId', roomId);
    return _cmd(MessageTypes.leaseAcquire, {
      'roomId': roomId,
      if (takeover) 'takeover': true,
    });
  }

  static Envelope leaseRelease(String roomId) {
    _id('roomId', roomId);
    return _cmd(MessageTypes.leaseRelease, {'roomId': roomId});
  }

  /// 감지된 질문에 서버가 준 선택지 ID 로 답한다. 승인 흐름은 [approvalResponse] 를 쓴다.
  static Envelope interactionOption(
    String roomId,
    String interactionId,
    String optionId,
  ) {
    _id('roomId', roomId);
    _id('interactionId', interactionId);
    _id('optionId', optionId);
    return _cmd(MessageTypes.interactionInput, {
      'roomId': roomId,
      'interactionId': interactionId,
      'optionId': optionId,
    });
  }

  /// 감지된 질문에 직접 입력으로 답한다(제어문자는 서버가 지운다).
  static Envelope interactionText(
    String roomId,
    String interactionId,
    String text,
  ) {
    _id('roomId', roomId);
    _id('interactionId', interactionId);
    _text(text);
    return _cmd(MessageTypes.interactionInput, {
      'roomId': roomId,
      'interactionId': interactionId,
      'text': text,
    });
  }

  /// `approval.response`. [actionDigest] 는 받은 값 그대로(폰은 계산하지 않는다).
  static Envelope approvalResponse({
    required String requestId,
    required String selectedOptionId,
    required String actionDigest,
  }) {
    _id('requestId', requestId);
    _id('selectedOptionId', selectedOptionId);
    if (!actionDigestPattern.hasMatch(actionDigest)) {
      throw const ProtocolException.invalid('actionDigest must be sha256 hex');
    }
    return _cmd(MessageTypes.approvalResponse, {
      'requestId': requestId,
      'selectedOptionId': selectedOptionId,
      'actionDigest': actionDigest,
    });
  }

  /// 오래된 기록 한 페이지. [beforeSeq] 가 없으면 가장 최근부터.
  static Envelope historyPage(String roomId, {int? beforeSeq, int limit = 50}) {
    _id('roomId', roomId);
    if (limit < 1 || limit > AiLimits.maxPageEvents) {
      throw const ProtocolException.invalid('limit must be 1..100');
    }
    if (beforeSeq != null && beforeSeq < 1) {
      throw const ProtocolException.invalid('beforeSeq must be >= 1');
    }
    return _cmd(MessageTypes.historyPage, {
      'roomId': roomId,
      'beforeSeq': ?beforeSeq,
      'limit': limit,
    });
  }

  /// `history.clear{roomId}` (H3): 그 방의 Bridge 기록을 지운다. 사용자가 확인한 뒤에만 보낸다.
  static Envelope historyClear(String roomId) {
    _id('roomId', roomId);
    return _cmd(MessageTypes.historyClear, {'roomId': roomId});
  }

  /// `sync.request{afterSequence, historyEpoch?}`. epoch 가 없거나 다르면 서버는 snapshot 으로 답한다.
  static Envelope syncRequest({
    required int afterSequence,
    String? historyEpoch,
  }) {
    if (afterSequence < 0) {
      throw const ProtocolException.invalid('afterSequence must be >= 0');
    }
    if (historyEpoch != null && !historyEpochPattern.hasMatch(historyEpoch)) {
      throw const ProtocolException.invalid('historyEpoch must be 32 hex');
    }
    return _cmd(MessageTypes.syncRequest, {
      'afterSequence': afterSequence,
      'historyEpoch': ?historyEpoch,
    });
  }
}

/// `message.send{secret:true}` 프레임 하나. 값은 이 함수 안에서만 프레임 문자열이 되고 어떤 객체
/// 에도 남기지 않는다(`secret_input.dart` 규칙). 오류 메시지에 값을 넣지 않는다.
///
/// 한계: Dart `String` 은 0으로 지울 수 없다(`SecretSubmitFrame` 과 같다).
abstract final class AiSecretSendFrame {
  static ({String frame, String clientRequestId}) encode({
    required String roomId,
    required String value,
  }) {
    if (!isProtocolId(roomId)) {
      throw const ProtocolException.invalid('message.send: bad room');
    }
    final n = utf8ByteLength(value);
    if (n == 0 || n > AiLimits.maxSendTextBytes) {
      throw const ProtocolException.invalid(
        'message.send: secret must be 1 B..16 KiB',
      );
    }
    final e = Envelope.command(
      type: MessageTypes.messageSend,
      payload: {'roomId': roomId, 'text': value, 'secret': true},
    );
    return (frame: e.encode(), clientRequestId: e.clientRequestId!);
  }
}
