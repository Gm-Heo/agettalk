// AI Talk 작업·위임·스케줄 메시지 (PROTOCOL.md §13.1·§13.6, capability `ai.orch.v1`·`ai.sched.v1`).
//
// 형식의 기준은 daemon 코드다(컴파일·시험 전):
// - `task.state`: `crates/bridge-daemon/src/orch/outbox.rs` `task_state_payload`
//   `{v, roomId, taskId, rootTaskId, parentTaskId?, from, to, project, mode, state, reason?, depth,
//   since}`. 지시문은 **싣지 않는다**(P3d). `from` 은 handle·`owner`·`schedule`.
// - `message.agent`: `orch_wire.rs` `GroupMcpPort::post` `{v, roomId, messageId, agentId, laneId,
//   text, taskId?, final?}`. 데이터일 뿐(라우팅·작업 생성에 쓰지 않음).
// - `schedule.*`: `crates/bridge-daemon/src/sched/model.rs`·`lifecycle.rs`·`engine.rs`. 이 이벤트들은
//   `null` 값을 쓴다(`originalText`, `scheduleId`, `by`, `handle`, `nextDueAt` …): 이 파일만 `null` 을
//   "없음"으로 받는다. 모르는 필드는 거부한다.
// - `approval.resolved{v, roomId:<group>, requestId:<taskId|cardId>, state:"consumed"}` (`optionId`
//   없음): `delegation.approve`·`agent.confirm` 서명이 검증됨(§13.1 P3e2, §13.7). §11 의
//   `approval.resolved` 는 늘 `optionId` 가 있다.
// - `confirm.card`·`confirm.card.update`(§13.7): `orch_wire/confirm.rs` `Card::payload`·
//   `CardChange::payload`. 에이전트의 확인 요청 카드. 답은 아무 권한도 주지 않는다.
//
// 상태 문자열이 목록 밖이면 **거부하지 않고** `unknown` 으로 받는다(새 daemon 상태로 화면이 죽지 않게).
// 원격 텍스트(지시문·원문·규칙 문구)는 데이터다. 어떤 `toString` 도 본문을 보여 주지 않는다.
part of 'ai_talk.dart';

/// §13 상한.
abstract final class OrchLimits {
  /// 위임 깊이 ≤ 2(설계 §3.2). 방어로 넉넉히.
  static const int maxDepth = 16;

  /// `message.agent.text`(MCP `send_message` 16 KiB).
  static const int maxAgentTextBytes = 16 * 1024;

  /// 스케줄 지시문(초안 4 KiB, Rust `MAX_DRAFT_INSTRUCTION_BYTES`).
  static const int maxInstructionBytes = 4 * 1024;

  /// 소유자 원문(`message.send` 16 KiB).
  static const int maxOriginalTextBytes = 16 * 1024;
  static const int maxRuleTextBytes = 1024;
  static const int maxRunLineBytes = 128;
  static const int maxNextRuns = 8;
  static const int maxNoteBytes = 256;
  static const int maxOccurrenceKeyBytes = 128;
  static const int maxBackoffSteps = 8;

  /// `schedule.list.result` (Rust `lifecycle::MAX_LIST`).
  static const int maxSchedules = 256;
}

final RegExp _orchToken = RegExp(r'^[a-z][a-z0-9_.:-]{0,63}$');
final RegExp _tzPattern = RegExp(r'^[A-Za-z0-9_+\-/]{1,64}$');

/// 정의 digest (소문자 hex 64자, `def=`).
final RegExp scheduleDigestPattern = RegExp(r'^[0-9a-f]{64}$');

/// 목록 밖·형식 밖 이유.
const String orchReasonOther = 'other';

String _orchReason(String v) => _orchToken.hasMatch(v) ? v : orchReasonOther;

/// `null` 을 "없음"으로 받는 리더(§13.6 형식). `"v": 1` 필수.
StrictJsonReader _nreader(Map<String, Object?> p, String ctx, Set<String> fields) {
  final r = StrictJsonReader(p, ctx, {'v', ...fields});
  r.exactInteger('v', TalkLimits.eventVersion);
  return r;
}

/// 한 줄 원격 텍스트(제어 문자 없음).
String _line(StrictJsonReader r, String key, int max, {bool allowEmpty = false}) {
  final v = r.string(key, maxBytes: max, allowEmpty: allowEmpty);
  if (v.runes.any((c) => c < 0x20 || c == 0x7f)) {
    throw ProtocolException.invalid('$key: control character');
  }
  return v;
}

String? _optLine(StrictJsonReader r, String key, int max) =>
    r.has(key) && r.optionalString(key, maxBytes: max) != null ? _line(r, key, max) : null;

/// 읽기 전용 모드는 없다(2026-12-10 소유자 결정): Bridge 는 늘 `rw` 를 보낸다. 예전 Bridge·기록의
/// `ro` 도 읽지만 뜻은 같다(화면에 모드를 보이지 않는다). 서명 문구는 받은 값 그대로 다시 만든다.
String _mode(StrictJsonReader r) => r.oneOf('mode', const {'ro', 'rw'});

/// `task.state.from`: 에이전트 handle, 또는 에이전트가 아닌 보낸 쪽([talkSystemSenders]).
/// 예약어는 handle 이 될 수 없으므로([isValidHandle]) 둘은 겹치지 않는다.
String _fromLabel(StrictJsonReader r) {
  final v = r.string('from', maxBytes: TalkRouteLimits.maxHandleBytes);
  if (talkSystemSenders.contains(v) || isValidHandle(v)) return v;
  throw const ProtocolException.invalid('from: bad handle');
}

String _tz(StrictJsonReader r) => r.matching('tz', _tzPattern, 'an IANA time zone');

List<String> _runs(StrictJsonReader r, String key) {
  final out = <String>[];
  for (final v in r.list(key, maxLength: OrchLimits.maxNextRuns)) {
    if (v is! String ||
        v.isEmpty ||
        utf8ByteLength(v) > OrchLimits.maxRunLineBytes ||
        v.runes.any((c) => c < 0x20 || c == 0x7f)) {
      throw ProtocolException.invalid('$key: bad run line');
    }
    out.add(v);
  }
  return List.unmodifiable(out);
}

// ---------------------------------------------------------------- tasks

/// 작업 상태(§13.1, Rust `TaskState::as_str`). 목록 밖은 [unknown].
enum TalkTaskStateKind {
  draft('draft'),
  pendingApproval('pending_approval'),
  queued('queued'),
  waitingLock('waiting_lock'),
  dispatching('dispatching'),
  running('running'),
  awaitingApproval('awaiting_approval'),
  waitingChild('waiting_child'),
  held('held'),
  needsConfirmation('needs_confirmation'),
  succeeded('succeeded'),
  outputReady('output_ready'),
  failed('failed'),
  timedOut('timed_out'),
  cancelled('cancelled'),
  rejected('rejected'),

  /// 이 앱이 모르는 상태(새 daemon). 표시만 하고 버튼은 없다.
  unknown('unknown');

  const TalkTaskStateKind(this.wire);
  final String wire;

  static TalkTaskStateKind of(String w) {
    for (final v in values) {
      if (v != unknown && v.wire == w) return v;
    }
    return unknown;
  }

  /// Rust `TaskState::is_terminal`.
  bool get isTerminal => switch (this) {
    succeeded || outputReady || failed || timedOut || cancelled || rejected => true,
    _ => false,
  };

  /// 소유자 결정(`task.resume_held`)을 기다린다.
  bool get needsOwnerDecision => this == held || this == needsConfirmation;
}

/// `task.resume_held.decision` (§13.1).
enum TalkHeldDecision {
  markSucceeded('mark_succeeded'),
  markFailed('mark_failed'),
  rerun('rerun'),
  cancel('cancel');

  const TalkHeldDecision(this.wire);
  final String wire;
}

/// `task.state` (§13.1). 지시문은 없다.
class TalkTaskState extends TalkOrchPayload {
  const TalkTaskState({
    required this.roomId,
    required this.taskId,
    required this.rootTaskId,
    required this.from,
    required this.to,
    required this.project,
    required this.mode,
    required this.state,
    required this.rawState,
    required this.depth,
    required this.since,
    this.parentTaskId,
    this.reason,
  });

  @override
  final String roomId;
  final String taskId;
  final String rootTaskId;
  final String? parentTaskId;

  /// 위임한 에이전트 handle, 또는 `owner`·`schedule`.
  final String from;

  /// 대상 에이전트 handle.
  final String to;
  final String project;

  /// 늘 `rw` (예전 `ro` 도 읽음, [_mode]).
  final String mode;
  final TalkTaskStateKind state;

  /// 받은 상태 문자열(모르는 상태의 표시용, 형식 검사됨).
  final String rawState;
  final String? reason;
  final int depth;
  final DateTime since;

  /// 스케줄 발화로 만든 작업(daemon `from_label = "schedule"`).
  bool get fromSchedule => from == 'schedule';

  /// 소유자가 직접 만든 작업.
  bool get fromOwner => from == 'owner';

  static TalkTaskState fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'task.state', const {
      'roomId',
      'taskId',
      'rootTaskId',
      'parentTaskId',
      'from',
      'to',
      'project',
      'mode',
      'state',
      'reason',
      'depth',
      'since',
    });
    final raw = r.matching('state', _orchToken, 'a state token');
    return TalkTaskState(
      roomId: r.protocolId('roomId'),
      taskId: r.protocolId('taskId'),
      rootTaskId: r.protocolId('rootTaskId'),
      parentTaskId: r.optionalProtocolId('parentTaskId'),
      from: _fromLabel(r),
      to: _handle(r, 'to'),
      project: _project(r, 'project'),
      mode: _mode(r),
      state: TalkTaskStateKind.of(raw),
      rawState: raw,
      reason: r.has('reason') ? _orchReason(r.string('reason', maxBytes: 128)) : null,
      depth: r.integer('depth', max: OrchLimits.maxDepth),
      since: r.timestamp('since'),
    );
  }

  @override
  String toString() => 'TalkTaskState($taskId, $rawState)';
}

/// `message.agent` (§13.1): 실행이 MCP `send_message` 로 올린 글, 또는 `say_to` 의 물음([to]·
/// [groupMessageId] 가 함께 있음, 설계 §6.2). **데이터일 뿐**(안의 `@x` 도 라우팅하지 않음).
class TalkAgentMessage extends TalkOrchPayload {
  const TalkAgentMessage({
    required this.roomId,
    required this.messageId,
    required this.agentId,
    required this.laneId,
    required this.text,
    this.taskId,
    this.isFinal = false,
    this.to,
    this.groupMessageId,
  });

  @override
  final String roomId;
  final String messageId;
  final String agentId;

  /// 내부용(보이지 않음).
  final String laneId;
  final String text;
  final String? taskId;
  final bool isFinal;

  /// `say_to` 의 물음이면 물은 상대 agentId.
  final String? to;

  /// `say_to` 의 물음이면 그 대화를 연 사용자 메시지.
  final String? groupMessageId;

  /// 에이전트가 다른 에이전트에게 물은 글.
  bool get isAsk => to != null;

  static TalkAgentMessage fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'message.agent', const {
      'roomId',
      'messageId',
      'agentId',
      'laneId',
      'text',
      'taskId',
      'final',
      'to',
      'groupMessageId',
    });
    final to = r.optionalProtocolId('to');
    final gmid = r.optionalProtocolId('groupMessageId');
    if ((to == null) != (gmid == null)) {
      throw const ProtocolException.invalid('message.agent: to and groupMessageId go together');
    }
    return TalkAgentMessage(
      roomId: r.protocolId('roomId'),
      messageId: r.protocolId('messageId'),
      agentId: r.protocolId('agentId'),
      laneId: r.protocolId('laneId'),
      text: r.string('text', maxBytes: OrchLimits.maxAgentTextBytes, allowEmpty: true),
      taskId: r.optionalProtocolId('taskId'),
      isFinal: r.optionalBoolean('final') ?? false,
      to: to,
      groupMessageId: gmid,
    );
  }

  @override
  String toString() => 'TalkAgentMessage($messageId)';
}

/// 에이전트가 올리는 이미지의 형식(§12.3 `message.image`, 설계 §6.3). Bridge 가 바이트로 판정한 것.
const Set<String> talkImageMimes = {'image/png', 'image/jpeg', 'image/gif', 'image/webp'};

/// `message.image` (§12.3, 영속): 에이전트가 MCP `send_image` 로 **스스로 올린** 이미지 한 장.
/// **바이트는 없다**(화면이 필요할 때 `image.get` 으로 받는다). 원격 URL 도 없다. 캡션은 데이터.
class TalkAgentImage extends TalkOrchPayload {
  const TalkAgentImage({
    required this.roomId,
    required this.agentId,
    required this.laneId,
    required this.imageId,
    required this.mime,
    required this.width,
    required this.height,
    required this.bytes,
    required this.groupMessageId,
    this.caption,
  });

  @override
  final String roomId;
  final String agentId;

  /// 내부용(보이지 않음).
  final String laneId;
  final String imageId;
  final String mime;
  final int width;
  final int height;

  /// 원본 크기(바이트).
  final int bytes;
  final String groupMessageId;
  final String? caption;

  static TalkAgentImage fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'message.image', const {
      'roomId',
      'agentId',
      'laneId',
      'imageId',
      'mime',
      'width',
      'height',
      'bytes',
      'caption',
      'groupMessageId',
    });
    final width = r.integer('width', min: 1, max: TalkLimits.maxImageSide);
    final height = r.integer('height', min: 1, max: TalkLimits.maxImageSide);
    // 한 변만이 아니라 합도 막는다: 8192×8192 를 디코드하면 RGBA 256 MiB.
    if (width * height > TalkLimits.maxImagePixels) {
      throw const ProtocolException.invalid('message.image: pixels');
    }
    return TalkAgentImage(
      roomId: r.protocolId('roomId'),
      agentId: r.protocolId('agentId'),
      laneId: r.protocolId('laneId'),
      imageId: r.protocolId('imageId'),
      mime: r.oneOf('mime', talkImageMimes),
      width: width,
      height: height,
      bytes: r.integer('bytes', min: 1, max: TalkLimits.maxImageBytes),
      caption: r.optionalString('caption', maxBytes: TalkLimits.maxImageCaptionBytes),
      groupMessageId: r.protocolId('groupMessageId'),
    );
  }

  @override
  String toString() => 'TalkAgentImage($imageId, $mime, $bytes B)';
}

/// `approval.resolved` 의 작업 형식(`optionId` 없음): `delegation.approve` 서명이 받아들여졌다.
/// 작업 자체의 변화는 뒤따르는 `task.state` 로 온다.
class TalkOrchApprovalConsumed extends TalkOrchPayload {
  const TalkOrchApprovalConsumed({required this.roomId, required this.requestId});

  @override
  final String roomId;
  final String requestId;

  static TalkOrchApprovalConsumed fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'approval.resolved(task)', const {'roomId', 'requestId', 'state'});
    r.oneOf('state', const {'consumed'});
    return TalkOrchApprovalConsumed(
      roomId: r.protocolId('roomId'),
      requestId: r.protocolId('requestId'),
    );
  }
}

// ---------------------------------------------------------------- schedules

/// `monitor` 정책(§11.4). 값은 표시만 한다.
class TalkMonitorPolicy {
  const TalkMonitorPolicy({
    this.minIntervalSec,
    this.maxDurationSec,
    this.maxCount,
    required this.condition,
    this.conditionValue,
  });

  final int? minIntervalSec;
  final int? maxDurationSec;
  final int? maxCount;

  /// `condition_met` / `text_equals`.
  final String condition;
  final String? conditionValue;
}

/// 카드의 `defaults`·상태의 `policies` (Rust `model::policies_json`).
///
/// **표시용이다.** 이 값들(겹침·놓침·재시도·끝·질문·감시)은 서명 문구에 직접 들어가지 않고 정의
/// digest(`def=`, [TalkScheduleCard.digest])로만 묶인다. 그 digest 는 카드에 없는 값(프로필 digest,
/// 프로젝트 파일 ID, tzdb, anchor)도 담아 휴대폰이 다시 계산할 수 없다(설계 ai-talk-orchestration
/// §11.6). `maxRuntimeSec` 만 서명 문구(`maxRuntimeMs`)로 직접 대조된다. 그래서 겹침·놓침·질문·감시
/// 조건 값은 형식(토큰)만 보고 모르는(새 daemon) 값도 그대로 받는다: 화면은 일반 문구로 보이며
/// `schedule.list.result`(비영속) 하나로 연결이 닫히지 않는다.
class TalkSchedulePolicies {
  const TalkSchedulePolicies({
    required this.overlap,
    required this.missed,
    required this.retryMax,
    required this.retryBackoffSec,
    required this.maxRuntimeSec,
    required this.onPrompt,
    this.endUntil,
    this.endCount,
    this.monitor,
  });

  /// `skip` / `queue`.
  final String overlap;

  /// `skip` / `once_on_return`.
  final String missed;
  final int retryMax;
  final List<int> retryBackoffSec;
  final int maxRuntimeSec;

  /// `wait` / `fail`.
  final String onPrompt;
  final DateTime? endUntil;
  final int? endCount;
  final TalkMonitorPolicy? monitor;

  static TalkSchedulePolicies fromMap(Map<String, Object?> m, String ctx) {
    final r = StrictJsonReader(m, ctx, const {
      'overlap',
      'missed',
      'retry',
      'maxRuntimeSec',
      'end',
      'onPrompt',
      'monitor',
    });
    final retry = StrictJsonReader(r.object('retry'), '$ctx.retry', const {'max', 'backoffSec'});
    final backoff = <int>[];
    for (final v in retry.list('backoffSec', maxLength: OrchLimits.maxBackoffSteps)) {
      if (v is! int || v < 0) throw ProtocolException.invalid('$ctx.retry.backoffSec');
      backoff.add(v);
    }
    final end = StrictJsonReader(r.object('end'), '$ctx.end', const {'until', 'count'});
    final until = end.optionalString('until', maxBytes: 64);
    TalkMonitorPolicy? monitor;
    if (r.has('monitor') && m['monitor'] != null) {
      final x = StrictJsonReader(r.object('monitor'), '$ctx.monitor', const {
        'minIntervalSec',
        'maxDurationSec',
        'maxCount',
        'condition',
        'conditionValue',
      });
      monitor = TalkMonitorPolicy(
        minIntervalSec: x.optionalInteger('minIntervalSec'),
        maxDurationSec: x.optionalInteger('maxDurationSec'),
        maxCount: x.optionalInteger('maxCount'),
        condition: x.matching('condition', _enumToken, 'a condition token'),
        conditionValue: x.optionalString('conditionValue', maxBytes: 256, allowEmpty: true),
      );
    }
    return TalkSchedulePolicies(
      overlap: r.matching('overlap', _enumToken, 'a policy token'),
      missed: r.matching('missed', _enumToken, 'a policy token'),
      retryMax: retry.integer('max', max: 64),
      retryBackoffSec: List.unmodifiable(backoff),
      maxRuntimeSec: r.integer('maxRuntimeSec', max: AiLimits.maxU32),
      onPrompt: r.matching('onPrompt', _enumToken, 'a policy token'),
      endUntil: until == null
          ? null
          : (parseRfc3339(until) ??
                (throw ProtocolException.invalid('$ctx.end.until: not a time'))),
      endCount: end.optionalInteger('count'),
      monitor: monitor,
    );
  }
}

/// `schedule.card` (§13.6): Bridge 가 만든 확인 카드. 카드 내용 = 서명 내용(SEC-SCHED-14).
class TalkScheduleCard extends TalkOrchPayload {
  const TalkScheduleCard({
    required this.roomId,
    required this.draftId,
    required this.agentId,
    required this.handle,
    required this.project,
    required this.mode,
    required this.ruleText,
    required this.intent,
    required this.tz,
    required this.nextRuns,
    required this.instruction,
    required this.defaults,
    required this.state,
    required this.digest,
    required this.note,
    this.originalText,
    this.expiresAt,
  });

  @override
  final String roomId;

  /// 초안 ID(= 스케줄 ID). 다시 승인이면 기존 스케줄 ID.
  final String draftId;
  final String agentId;
  final String handle;
  final String project;
  final String mode;

  /// 해석한 규칙(한국어, 서버 문구).
  final String ruleText;

  /// 해석한 의도(JSON 객체 그대로, `kind` 포함). 서명 문구의 `rule` 과 대조한다.
  final Map<String, Object?> intent;
  final String tz;

  /// 다음 실행(현지 시각 + tz, 서버 문구, ≤ 3).
  final List<String> nextRuns;

  /// 매 실행 때 보낼 지시문 전체(≤ 4 KiB).
  final String instruction;

  /// 소유자가 쓴 원문. 모르거나 비밀 메시지면 null.
  final String? originalText;
  final TalkSchedulePolicies defaults;

  /// 초안 만료. 없으면 null. 2026-12-14 부터 Bridge 는 만료 없는 시각([neverExpiresAtMs])을 보낸다.
  final DateTime? expiresAt;

  /// `draft` / `needs_reapproval`.
  final String state;

  /// 정의 digest(hex 64).
  final String digest;

  /// "PC와 Bridge가 켜져 있을 때만 실행".
  final String note;

  bool get reapproval => state == 'needs_reapproval';

  /// 원문만 바꾼 카드. `sync.complete` 뒤 다시 보낸 카드는 [originalText] 가 null 이라, 아는 원문을
  /// 지우지 않게 이것으로 이어 붙인다.
  TalkScheduleCard withOriginalText(String? text) => TalkScheduleCard(
    roomId: roomId,
    draftId: draftId,
    agentId: agentId,
    handle: handle,
    project: project,
    mode: mode,
    ruleText: ruleText,
    intent: intent,
    tz: tz,
    nextRuns: nextRuns,
    instruction: instruction,
    defaults: defaults,
    state: state,
    digest: digest,
    note: note,
    originalText: text,
    expiresAt: expiresAt,
  );

  static TalkScheduleCard fromPayload(Map<String, Object?> p) {
    final r = _nreader(p, 'schedule.card', const {
      'roomId',
      'draftId',
      'agentId',
      'handle',
      'project',
      'mode',
      'ruleText',
      'intent',
      'tz',
      'nextRuns',
      'instruction',
      'originalText',
      'defaults',
      'expiresAt',
      'state',
      'digest',
      'note',
    });
    final intent = r.object('intent');
    final kind = intent['kind'];
    if (kind is! String || !_orchToken.hasMatch(kind)) {
      throw const ProtocolException.invalid('schedule.card.intent.kind');
    }
    final exp = r.optionalString('expiresAt', maxBytes: 64);
    return TalkScheduleCard(
      roomId: r.protocolId('roomId'),
      draftId: r.protocolId('draftId'),
      agentId: r.protocolId('agentId'),
      handle: _handle(r, 'handle'),
      project: _project(r, 'project'),
      mode: _mode(r),
      ruleText: _line(r, 'ruleText', OrchLimits.maxRuleTextBytes),
      intent: Map.unmodifiable(intent),
      tz: _tz(r),
      nextRuns: _runs(r, 'nextRuns'),
      instruction: r.string('instruction', maxBytes: OrchLimits.maxInstructionBytes),
      originalText: r.optionalString(
        'originalText',
        maxBytes: OrchLimits.maxOriginalTextBytes,
        allowEmpty: true,
      ),
      defaults: TalkSchedulePolicies.fromMap(r.object('defaults'), 'schedule.card.defaults'),
      expiresAt: exp == null
          ? null
          : (parseRfc3339(exp) ??
                (throw const ProtocolException.invalid('schedule.card.expiresAt'))),
      state: r.oneOf('state', const {'draft', 'needs_reapproval'}),
      digest: r.matching('digest', scheduleDigestPattern, '64 hex'),
      note: _line(r, 'note', OrchLimits.maxNoteBytes, allowEmpty: true),
    );
  }

  @override
  String toString() => 'TalkScheduleCard($draftId, $state)';
}

/// `schedule.card.update` (§13.6).
class TalkScheduleCardUpdate extends TalkOrchPayload {
  const TalkScheduleCardUpdate({
    required this.roomId,
    required this.draftId,
    required this.state,
    this.scheduleId,
    this.by,
  });

  @override
  final String roomId;
  final String draftId;

  /// `approved` / `rejected` / `expired`.
  final String state;
  final String? scheduleId;
  final String? by;

  static TalkScheduleCardUpdate fromPayload(Map<String, Object?> p) {
    final r = _nreader(p, 'schedule.card.update', const {
      'roomId',
      'draftId',
      'state',
      'scheduleId',
      'by',
    });
    final state = r.oneOf('state', const {'approved', 'rejected', 'expired'});
    final sid = r.optionalProtocolId('scheduleId');
    if ((state == 'approved') != (sid != null)) {
      throw const ProtocolException.invalid('schedule.card.update.scheduleId: only when approved');
    }
    return TalkScheduleCardUpdate(
      roomId: r.protocolId('roomId'),
      draftId: r.protocolId('draftId'),
      state: state,
      scheduleId: sid,
      by: r.optionalProtocolId('by'),
    );
  }
}

/// 스케줄 상태(§13.6). 목록 밖은 [unknown].
enum TalkScheduleStateKind {
  draft('draft'),
  active('active'),
  paused('paused'),
  needsReapproval('needs_reapproval'),
  ended('ended'),
  unknown('unknown');

  const TalkScheduleStateKind(this.wire);
  final String wire;

  static TalkScheduleStateKind of(String w) {
    for (final v in values) {
      if (v != unknown && v.wire == w) return v;
    }
    return unknown;
  }
}

/// `schedule.state` (§13.6). `schedule.list.result` 의 항목도 같다.
class TalkScheduleState extends TalkOrchPayload {
  const TalkScheduleState({
    required this.roomId,
    required this.scheduleId,
    required this.agentId,
    required this.project,
    required this.mode,
    required this.state,
    required this.rawState,
    required this.ruleText,
    required this.tz,
    required this.nextRuns,
    required this.firedCount,
    required this.policies,
    required this.note,
    this.handle,
    this.nextDueAt,
    this.lastOccurrenceKey,
    this.reason,
    this.by,
  });

  @override
  final String roomId;
  final String scheduleId;
  final String agentId;
  final String? handle;
  final String project;
  final String mode;
  final TalkScheduleStateKind state;
  final String rawState;
  final String ruleText;
  final String tz;
  final List<String> nextRuns;
  final DateTime? nextDueAt;
  final int firedCount;
  final String? lastOccurrenceKey;
  final TalkSchedulePolicies policies;
  final String? reason;
  final String note;

  /// 명령으로 바뀐 경우 그 기기.
  final String? by;

  static TalkScheduleState fromPayload(Map<String, Object?> p) {
    final r = _nreader(p, 'schedule.state', const {
      'roomId',
      'scheduleId',
      'agentId',
      'handle',
      'project',
      'mode',
      'state',
      'ruleText',
      'tz',
      'nextRuns',
      'nextDueAt',
      'firedCount',
      'lastOccurrenceKey',
      'policies',
      'reason',
      'note',
      'by',
    });
    final raw = r.matching('state', _orchToken, 'a state token');
    final due = r.optionalString('nextDueAt', maxBytes: 64);
    final reason = r.optionalString('reason', maxBytes: 128);
    return TalkScheduleState(
      roomId: r.protocolId('roomId'),
      scheduleId: r.protocolId('scheduleId'),
      agentId: r.protocolId('agentId'),
      handle: r.has('handle') && p['handle'] != null ? _handle(r, 'handle') : null,
      project: _project(r, 'project'),
      mode: _mode(r),
      state: TalkScheduleStateKind.of(raw),
      rawState: raw,
      ruleText: _line(r, 'ruleText', OrchLimits.maxRuleTextBytes, allowEmpty: true),
      tz: _tz(r),
      nextRuns: _runs(r, 'nextRuns'),
      nextDueAt: due == null
          ? null
          : (parseRfc3339(due) ??
                (throw const ProtocolException.invalid('schedule.state.nextDueAt'))),
      firedCount: r.integer('firedCount', max: AiLimits.maxU32),
      lastOccurrenceKey: _optLine(r, 'lastOccurrenceKey', OrchLimits.maxOccurrenceKeyBytes),
      policies: TalkSchedulePolicies.fromMap(r.object('policies'), 'schedule.state.policies'),
      reason: reason == null ? null : _orchReason(reason),
      note: _line(r, 'note', OrchLimits.maxNoteBytes, allowEmpty: true),
      by: r.optionalProtocolId('by'),
    );
  }

  @override
  String toString() => 'TalkScheduleState($scheduleId, $rawState)';
}

/// 발생 하나의 결과(§13.6). 목록 밖은 [unknown].
enum TalkOccurrenceKind {
  fired('fired'),
  skipped('skipped'),
  missed('missed'),
  retry('retry'),
  failed('failed'),
  done('done'),
  needsConfirmation('needs_confirmation'),
  unknown('unknown');

  const TalkOccurrenceKind(this.wire);
  final String wire;

  static TalkOccurrenceKind of(String w) {
    for (final v in values) {
      if (v != unknown && v.wire == w) return v;
    }
    return unknown;
  }
}

/// `schedule.occurrence` (§13.6).
class TalkScheduleOccurrence extends TalkOrchPayload {
  const TalkScheduleOccurrence({
    required this.roomId,
    required this.scheduleId,
    required this.occurrenceKey,
    required this.state,
    required this.rawState,
    required this.attempt,
    required this.count,
    this.nominalLocal,
    this.dueAt,
    this.taskId,
    this.reason,
  });

  @override
  final String roomId;
  final String scheduleId;

  /// `YYYY-MM-DDTHH:MM@<tz>`, `<n>`, `once` (원격 문자열, 표시용).
  final String occurrenceKey;
  final String? nominalLocal;
  final DateTime? dueAt;
  final TalkOccurrenceKind state;
  final String rawState;
  final String? taskId;
  final String? reason;
  final int attempt;
  final int count;

  static TalkScheduleOccurrence fromPayload(Map<String, Object?> p) {
    final r = _nreader(p, 'schedule.occurrence', const {
      'roomId',
      'scheduleId',
      'occurrenceKey',
      'nominalLocal',
      'dueAt',
      'state',
      'taskId',
      'reason',
      'attempt',
      'count',
    });
    final raw = r.matching('state', _orchToken, 'a state token');
    final due = r.optionalString('dueAt', maxBytes: 64);
    final reason = r.optionalString('reason', maxBytes: 128);
    return TalkScheduleOccurrence(
      roomId: r.protocolId('roomId'),
      scheduleId: r.protocolId('scheduleId'),
      occurrenceKey: _line(r, 'occurrenceKey', OrchLimits.maxOccurrenceKeyBytes),
      nominalLocal: _optLine(r, 'nominalLocal', 64),
      dueAt: due == null
          ? null
          : (parseRfc3339(due) ??
                (throw const ProtocolException.invalid('schedule.occurrence.dueAt'))),
      state: TalkOccurrenceKind.of(raw),
      rawState: raw,
      taskId: r.optionalProtocolId('taskId'),
      reason: reason == null ? null : _orchReason(reason),
      attempt: r.integer('attempt', max: 64),
      count: r.integer('count', max: AiLimits.maxU32),
    );
  }
}

/// `schedule.clock` (§13.6): 벽시계가 단조시계와 어긋났다. 표시만 한다.
class TalkScheduleClock extends TalkOrchPayload {
  const TalkScheduleClock({
    required this.roomId,
    required this.kind,
    required this.wallDeltaMs,
    required this.monoDeltaMs,
    required this.needsCheck,
  });

  @override
  final String roomId;
  final String kind;
  final int wallDeltaMs;
  final int monoDeltaMs;
  final bool needsCheck;

  static const int _maxAbs = 1 << 53;

  static TalkScheduleClock fromPayload(Map<String, Object?> p) {
    final r = _nreader(p, 'schedule.clock', const {
      'roomId',
      'kind',
      'wallDeltaMs',
      'monoDeltaMs',
      'needsCheck',
    });
    return TalkScheduleClock(
      roomId: r.protocolId('roomId'),
      kind: r.matching('kind', _orchToken, 'a token'),
      wallDeltaMs: r.integer('wallDeltaMs', min: -_maxAbs, max: _maxAbs),
      monoDeltaMs: r.integer('monoDeltaMs', min: -_maxAbs, max: _maxAbs),
      needsCheck: r.boolean('needsCheck'),
    );
  }
}

/// `schedule.list.result` (요청 기기에만, 비영속).
class TalkScheduleList extends TalkOrchPayload {
  const TalkScheduleList({
    required this.roomId,
    required this.schedules,
    required this.schedulerOn,
  });

  @override
  final String roomId;
  final List<TalkScheduleState> schedules;

  /// 스케줄러가 켜져 있다(꺼져 있으면 아무것도 실행되지 않는다).
  final bool schedulerOn;

  static TalkScheduleList fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'schedule.list.result', const {'roomId', 'schedules', 'schedulerOn'});
    final roomId = r.protocolId('roomId');
    final out = <TalkScheduleState>[];
    for (final v in r.list('schedules', maxLength: OrchLimits.maxSchedules)) {
      if (v is! Map<String, Object?>) {
        throw const ProtocolException.invalid('schedule.list.result.schedules');
      }
      final s = TalkScheduleState.fromPayload(v);
      if (s.roomId != roomId) {
        throw const ProtocolException.invalid('schedule.list.result: other room');
      }
      out.add(s);
    }
    return TalkScheduleList(
      roomId: roomId,
      schedules: List.unmodifiable(out),
      schedulerOn: r.boolean('schedulerOn'),
    );
  }
}

// ---------------------------------------------------------------- confirm cards (§13.7)

/// 에이전트 확인 카드 상한(Rust `mcp::tools`·`bridge_rooms::tasks`).
abstract final class ConfirmLimits {
  static const int maxTitleBytes = 200;
  static const int maxDetailBytes = 4 * 1024;
  static const int maxOptions = 4;
  static const int maxOptionBytes = 32;
}

/// 답 하나: 1..32 바이트, 제어 문자·`|`·`[`·`]` 없음(Rust `valid_confirm_answers`).
bool _confirmOptionOk(String a) =>
    a.isNotEmpty &&
    utf8ByteLength(a) <= ConfirmLimits.maxOptionBytes &&
    !a.runes.any((c) => c < 0x20 || (c >= 0x7f && c <= 0x9f) || c == 0x7c || c == 0x5b || c == 0x5d);

/// `confirm.card` (§13.7): 에이전트가 MCP `request_approval` 로 묻는 카드. **답은 아무 권한도 주지
/// 않고 Bridge 는 실행을 통제하지 않는다.** 제목·설명·답은 데이터다.
class TalkConfirmCard extends TalkOrchPayload {
  const TalkConfirmCard({
    required this.roomId,
    required this.cardId,
    required this.agentId,
    required this.handle,
    required this.laneId,
    required this.project,
    required this.title,
    required this.detail,
    required this.options,
    required this.createdAtMs,
    required this.expiresAtMs,
    this.taskId,
  });

  @override
  final String roomId;
  final String cardId;
  final String agentId;
  final String handle;

  /// 내부용(보이지 않음).
  final String laneId;
  final String project;
  final String title;
  final String detail;

  /// 고를 수 있는 답(1..4, 서로 다름).
  final List<String> options;
  final int createdAtMs;

  /// 이 시각(Unix ms) 뒤에는 답할 수 없다(30분).
  final int expiresAtMs;
  final String? taskId;

  /// 서명 문구의 질문: 제목, 줄바꿈, 설명(Rust `RequestApprovalArgs::question`).
  String get question => '$title\n$detail';

  static TalkConfirmCard fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'confirm.card', const {
      'roomId',
      'cardId',
      'agentId',
      'handle',
      'laneId',
      'project',
      'taskId',
      'title',
      'detail',
      'options',
      'state',
      'createdAtMs',
      'expiresAtMs',
    });
    r.oneOf('state', const {'pending'});
    final options = <String>[];
    for (final v in r.list('options', maxLength: ConfirmLimits.maxOptions)) {
      if (v is! String || !_confirmOptionOk(v) || options.contains(v)) {
        throw const ProtocolException.invalid('confirm.card.options');
      }
      options.add(v);
    }
    if (options.isEmpty) throw const ProtocolException.invalid('confirm.card.options: empty');
    final detail = r.string('detail', maxBytes: ConfirmLimits.maxDetailBytes);
    return TalkConfirmCard(
      roomId: r.protocolId('roomId'),
      cardId: r.protocolId('cardId'),
      agentId: r.protocolId('agentId'),
      handle: _handle(r, 'handle'),
      laneId: r.protocolId('laneId'),
      project: _project(r, 'project'),
      taskId: r.optionalProtocolId('taskId'),
      title: _line(r, 'title', ConfirmLimits.maxTitleBytes),
      detail: detail,
      options: List.unmodifiable(options),
      createdAtMs: r.integer('createdAtMs'),
      expiresAtMs: r.integer('expiresAtMs'),
    );
  }

  @override
  String toString() => 'TalkConfirmCard($cardId)';
}

/// 확인 카드의 상태(§13.7).
enum TalkConfirmState {
  pending('pending'),
  answered('answered'),
  expired('expired'),
  cancelled('cancelled');

  const TalkConfirmState(this.wire);
  final String wire;

  static TalkConfirmState? of(String w) {
    for (final v in values) {
      if (v.wire == w) return v;
    }
    return null;
  }
}

/// `confirm.card.update` (§13.7): 서명된 답(`answered`+`answer`), 만료, 취소(실행 끝·긴급 잠금).
class TalkConfirmCardUpdate extends TalkOrchPayload {
  const TalkConfirmCardUpdate({
    required this.roomId,
    required this.cardId,
    required this.state,
    required this.atMs,
    this.answer,
  });

  @override
  final String roomId;
  final String cardId;
  final TalkConfirmState state;
  final int atMs;
  final String? answer;

  static TalkConfirmCardUpdate fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'confirm.card.update', const {
      'roomId',
      'cardId',
      'state',
      'answer',
      'atMs',
    });
    final state = TalkConfirmState.of(
      r.oneOf('state', const {'answered', 'expired', 'cancelled'}),
    )!;
    final answer = r.has('answer') ? r.string('answer', maxBytes: ConfirmLimits.maxOptionBytes) : null;
    if ((state == TalkConfirmState.answered) != (answer != null) ||
        (answer != null && !_confirmOptionOk(answer))) {
      throw const ProtocolException.invalid('confirm.card.update.answer: only when answered');
    }
    return TalkConfirmCardUpdate(
      roomId: r.protocolId('roomId'),
      cardId: r.protocolId('cardId'),
      state: state,
      answer: answer,
      atMs: r.integer('atMs'),
    );
  }

  @override
  String toString() => 'TalkConfirmCardUpdate($cardId, ${state.wire})';
}

/// 작업·스케줄 이벤트 type (영속 단체방 이벤트, 기록에 올 수 있는 것).
const Set<String> talkOrchPersistedTypes = {
  MessageTypes.taskState,
  MessageTypes.messageAgent,
  MessageTypes.messageImage,
  MessageTypes.scheduleCard,
  MessageTypes.scheduleCardUpdate,
  MessageTypes.scheduleState,
  MessageTypes.scheduleOccurrence,
  MessageTypes.scheduleClock,
  MessageTypes.confirmCard,
  MessageTypes.confirmCardUpdate,
};

/// type + payload 로 작업·스케줄 이벤트를 푼다. 아니면 null.
TalkOrchPayload? decodeOrchFrame(String type, Map<String, Object?> p) => switch (type) {
  MessageTypes.taskState => TalkTaskState.fromPayload(p),
  MessageTypes.messageAgent => TalkAgentMessage.fromPayload(p),
  MessageTypes.messageImage => TalkAgentImage.fromPayload(p),
  MessageTypes.scheduleCard => TalkScheduleCard.fromPayload(p),
  MessageTypes.scheduleCardUpdate => TalkScheduleCardUpdate.fromPayload(p),
  MessageTypes.scheduleState => TalkScheduleState.fromPayload(p),
  MessageTypes.scheduleOccurrence => TalkScheduleOccurrence.fromPayload(p),
  MessageTypes.scheduleClock => TalkScheduleClock.fromPayload(p),
  MessageTypes.scheduleListResult => TalkScheduleList.fromPayload(p),
  MessageTypes.confirmCard => TalkConfirmCard.fromPayload(p),
  MessageTypes.confirmCardUpdate => TalkConfirmCardUpdate.fromPayload(p),
  // §11 의 `approval.resolved` 는 늘 `optionId` 가, lane 의 것은 `groupId` 가, 예전 §4 형식은
  // `"v"` 가 없다. 작업 형식은 `v`·`state:"consumed"` 이고 `optionId` 가 없다.
  MessageTypes.approvalResolved
      when p.containsKey('v') &&
          p['state'] == 'consumed' &&
          !p.containsKey('optionId') &&
          !p.containsKey('groupId') =>
    TalkOrchApprovalConsumed.fromPayload(p),
  _ => null,
};

// ---------------------------------------------------------------- client -> server

/// 작업·스케줄 명령 (§13.1, §13.6). payload 에만 단체방 ID 를 넣는다. 모르는 필드는 서버가 거부한다.
abstract final class OrchCommands {
  static Envelope _cmd(String type, Map<String, Object?> payload) =>
      Envelope.command(type: type, payload: payload);

  static void _id(String what, String v) {
    if (!isProtocolId(v)) {
      throw ProtocolException.invalid('$what must be a protocol identifier');
    }
  }

  static Envelope _task(String type, String roomId, String taskId) {
    _id('roomId', roomId);
    _id('taskId', taskId);
    return _cmd(type, {'roomId': roomId, 'taskId': taskId});
  }

  static Envelope taskGet(String roomId, String taskId) =>
      _task(MessageTypes.taskGet, roomId, taskId);
  static Envelope taskCancel(String roomId, String taskId) =>
      _task(MessageTypes.taskCancel, roomId, taskId);

  /// `pending_approval` 작업의 `delegation.approve` challenge 를 요청한다.
  static Envelope taskApprove(String roomId, String taskId) =>
      _task(MessageTypes.taskApprove, roomId, taskId);
  static Envelope taskReject(String roomId, String taskId) =>
      _task(MessageTypes.taskReject, roomId, taskId);

  static Envelope taskResumeHeld(String roomId, String taskId, TalkHeldDecision d) {
    _id('roomId', roomId);
    _id('taskId', taskId);
    return _cmd(MessageTypes.taskResumeHeld, {
      'roomId': roomId,
      'taskId': taskId,
      'decision': d.wire,
    });
  }

  static Envelope _draft(String type, String roomId, String draftId) {
    _id('roomId', roomId);
    _id('draftId', draftId);
    return _cmd(type, {'roomId': roomId, 'draftId': draftId});
  }

  /// `approval.challenge(schedule.approve)` 를 요청한다. `needs_reapproval` 스케줄은 draftId=scheduleId.
  static Envelope scheduleApprove(String roomId, String draftId) =>
      _draft(MessageTypes.scheduleApprove, roomId, draftId);
  static Envelope scheduleReject(String roomId, String draftId) =>
      _draft(MessageTypes.scheduleReject, roomId, draftId);

  static Envelope _sched(String type, String roomId, String scheduleId) {
    _id('roomId', roomId);
    _id('scheduleId', scheduleId);
    return _cmd(type, {'roomId': roomId, 'scheduleId': scheduleId});
  }

  static Envelope schedulePause(String roomId, String scheduleId) =>
      _sched(MessageTypes.schedulePause, roomId, scheduleId);
  static Envelope scheduleResume(String roomId, String scheduleId) =>
      _sched(MessageTypes.scheduleResume, roomId, scheduleId);
  static Envelope scheduleDelete(String roomId, String scheduleId) =>
      _sched(MessageTypes.scheduleDelete, roomId, scheduleId);

  static Envelope scheduleList(String roomId) {
    _id('roomId', roomId);
    return _cmd(MessageTypes.scheduleList, {'roomId': roomId});
  }

  /// 확인 카드의 답(§13.7). Bridge 는 그 답의 `agent.confirm` challenge 로 답한다(서명해야 답이 된다).
  static Envelope confirmAnswer(String roomId, String cardId, String answer) {
    _id('roomId', roomId);
    _id('cardId', cardId);
    if (!_confirmOptionOk(answer)) {
      throw const ProtocolException.invalid('answer: not a valid confirm answer');
    }
    return _cmd(MessageTypes.confirmAnswer, {
      'roomId': roomId,
      'cardId': cardId,
      'answer': answer,
    });
  }
}
