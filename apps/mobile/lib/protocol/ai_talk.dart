/// AI Talk 단체방 프로토콜 (설계 ai-talk-group, PROTOCOL.md §12, capability `ai.group.v1`).
///
/// 규칙은 `ai_rooms.dart` 와 같다: 모든 payload 에 `"v": 1`, 알 수 없는 필드·빠진 필수 필드·잘못된
/// 타입·목록 밖의 값은 `proto.invalid`, 상한을 넘으면 `proto.too_large`, JSON `null` 은 받지 않는다.
///
/// 와이어 가정(PROTOCOL §12 가 정하지 않은 부분, daemon 이 맞춰야 한다 — 보고서의 목록과 같다):
/// - 단체방 `room.state`·`room.list.result` 항목: `{v, roomId, kind:"ai_group", name, emergency?,
///   historyUnavailable?}`.
/// - 단체방 `message.user` 는 §11 형식에 `routing{targets, tokens, relay?}` 가 **반드시** 붙는다(구분자).
/// - 이어 답하기의 단계는 단체방 `relay.step` (§12.3, 영속, 본문 없음): roomId 는 단체방,
///   `{v, roomId, groupMessageId, agentId, step, of, state, reason?, relayed?, by?, depth?}`.
/// - 단체방 `message.delivery` 는 `{v, roomId:<group>, groupMessageId, agentId, state, reason?}`
///   (구분자: `groupMessageId`).
/// - lane 이벤트는 §11 형식 그대로에 `groupId`(필수)·`agentId`(필수)·`project?`·`turn?{
///   groupMessageId, laneId}` 가 더해진다(구분자: `groupId`). envelope·payload `roomId` 는 lane.
/// - `agent.icon.result` 는 `{v, roomId?, agentId, iconId, mime:"image/png", data}`.
/// - `message.key` 는 `{roomId:<group>, agentId, project?, key}` (laneId 를 보내지 않는다).
///
/// 원격 텍스트(이름·excerpt·출력)는 데이터다. 이 파일은 그 내용으로 명령·라우팅을 만들지 않는다
/// (TG-D10, T66, T68). 어떤 `toString` 도 본문을 보여 주지 않는다.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' show sha256;

import 'ai_rooms.dart';
import 'approve_v1.dart' show BrowserRememberScope, BrowserShownOrigin, browserCredentialText, isBrowserHidingChar;
import 'envelope.dart';
import 'ids.dart' show formatRfc3339;
import 'json_guard.dart';
import 'message_types.dart';
import 'name_rules.dart';
import 'protocol_exception.dart';
import 'ai_talk_routing.dart';

part 'ai_talk_history.dart';
part 'ai_orch.dart';
part 'ai_talk_attach.dart';
part 'ai_browser.dart';

/// §12 상한(괄호 안은 근거).
abstract final class TalkLimits {
  static const int eventVersion = 1;

  /// 참가자 6 (설계 §8). 휴대폰은 방어로 이보다 넉넉하게 기억한다([maxKnownAgents]).
  static const int maxParticipants = 6;
  static const int maxKnownAgents = 16;

  /// 메시지 대상·토큰 8 (설계 §4).
  static const int maxTargets = TalkRouteLimits.maxTargets;
  static const int maxTokens = TalkRouteLimits.maxRouteTokens;

  /// `message.send.text` 16 KiB.
  static const int maxSendTextBytes = AiLimits.maxSendTextBytes;

  /// `participant.state.excerpt` 200 B (§12.3).
  static const int maxExcerptBytes = 200;

  /// `participant.activity` (§12.3): 항목 30(Bridge `tools::MAX_ITEMS`, 넉넉히 64), 요약 80자
  /// (가림 뒤 Bridge 상한 320 B, 넉넉히 512 B), 걸린 시간 7일까지(Bridge 가 그 안으로 자른다).
  static const int maxToolItems = 64;
  static const int maxToolSummaryBytes = 512;
  static const int maxToolMs = 7 * 24 * 3600 * 1000;

  /// `relay.step.step`·`of`·`depth` 상한. 대상 수(≤ 8)에 끼워 넣는 단계(`say_to` 100번과 그 되돌림)로
  /// `of` 가 늘어난다(≤ 208). 넉넉히 둔다.
  static const int maxRelaySteps = 256;

  /// `relay.step.relayed.earlier` 0..12 (설계 §6.1 backlog ≤ 12항목).
  static const int maxRelayEarlier = 12;

  /// 프로젝트 목록 64 (설계 §1.4), 이름 128 B (Rust `MAX_PROJECT_NAME_BYTES`).
  static const int maxProjects = 64;

  /// `route_error.choices`: 참가자 handle 또는 프로젝트 이름 목록.
  static const int maxChoices = 64;

  /// 아이콘 32 KiB (설계 §1.5). base64 는 4/3 배(패딩 포함).
  static const int maxIconBytes = 32 * 1024;
  static const int maxIconBase64 = ((maxIconBytes + 2) ~/ 3) * 4;

  /// 에이전트 이미지(설계 §6.3): 원본 5 MiB, 한 변 8192, 캡션 500 B (Rust `MAX_IMAGE_BYTES`,
  /// `image::MAX_SIDE`, `MAX_CAPTION_BYTES`).
  static const int maxImageBytes = 5 * 1024 * 1024;
  static const int maxImageSide = 8192;
  static const int maxImageCaptionBytes = 500;

  /// 가로×세로 합 24 MP (Rust `image::MAX_PIXELS`): 디코드하면 RGBA 약 96 MiB.
  static const int maxImagePixels = 24000000;

  /// `image.get.result` 한 조각 144 KiB(Rust `IMAGE_PART_BYTES`), 조각 수 ≤ 36.
  static const int imagePartBytes = 144 * 1024;
  static const int maxImageParts = (maxImageBytes + imagePartBytes - 1) ~/ imagePartBytes;
  static const int maxImagePartBase64 = ((imagePartBytes + 2) ~/ 3) * 4;

  /// 이름 규칙 256 B.
  static const int maxNameBytes = AiLimits.maxNameBytes;

  /// `route_error.token` (`@`/`#` + 128 B 이름 + `,`).
  static const int maxTokenBytes = 160;

  /// `participant.limited.until` 은 지금 + 30일 이내 (§12.2).
  static const Duration maxLimitedFor = Duration(days: 30);
}

// ---------------------------------------------------------------- enums

/// `participant.state.state` (§12.3). `?` 로 끝나는 값은 **추정**이다.
enum TalkAgentState {
  installed('installed'),
  needsReapproval('needs_reapproval'),
  offline('offline'),
  starting('starting'),
  idle('idle'),
  running('running'),
  loginNeeded('login_needed?'),
  limited('limited?'),
  limitedManual('limited_manual'),
  error('error'),

  /// 이 앱이 모르는(새 daemon) 상태. 형식(토큰)이 맞으면 이것으로 받아 일반 문구로 보인다(연결을
  /// 끊지 않는다). 받은 문자열은 [TalkParticipantState.rawState].
  unknown('unknown');

  const TalkAgentState(this.wire);
  final String wire;
  static final Map<String, TalkAgentState> byWire = {
    for (final v in values)
      if (v != unknown) v.wire: v,
  };

  /// 추정(패턴은 실제 CLI 로 검증되지 않음, 설계 §5.3). 화면은 "추정"을 붙인다.
  bool get estimated => wire.endsWith('?');

  /// typing 표시를 끝내는 상태 (설계 §5.4).
  bool get endsTyping => switch (this) {
    idle || limited || limitedManual || error || offline => true,
    _ => false,
  };
}

/// `adapterKind` (Rust `AdapterKind::as_str`). 실행 방식은 모두 generic PTY 다.
enum TalkAdapterKind {
  generic('generic'),
  claude('claude'),
  codex('codex'),
  gemini('gemini'),

  /// 이 앱이 모르는 종류(새 daemon). 아이콘은 generic 으로 그린다.
  unknown('unknown');

  const TalkAdapterKind(this.wire);
  final String wire;
  static final Map<String, TalkAdapterKind> byWire = {
    for (final v in values)
      if (v != unknown) v.wire: v,
  };
}

/// `message.route_error.kind` (§12.3).
enum TalkRouteErrorKind {
  unknown('unknown'),
  notInvited('not_invited'),
  noTargets('no_targets'),
  tooMany('too_many'),
  projectNotAllowed('project_not_allowed'),
  multipleProjects('multiple_projects'),
  emptyBody('empty_body'),

  /// 이 앱이 모르는 kind(새 daemon). `unknown` 은 이미 "모르는 이름"이라는 서버 값이므로 이름을
  /// 달리한다. 일반 문구("보내지 않았습니다")로 보인다.
  other('other');

  const TalkRouteErrorKind(this.wire);
  final String wire;
  static final Map<String, TalkRouteErrorKind> byWire = {
    for (final v in values)
      if (v != other) v.wire: v,
  };
}

/// 서버 열거값 토큰의 형식(소문자 낱말, 추정 상태의 `?` 하나). 형식이 맞지만 목록에 없는 값은
/// 거부하지 않고 각 enum 의 "모름" 값으로 받는다(새 daemon 값으로 연결이 끊기지 않게). 형식이 틀리면
/// 여전히 `proto.invalid`.
final RegExp _enumToken = RegExp(r'^[a-z][a-z0-9_.]{0,63}\??$');

/// [values] 에 있으면 그 값, 형식만 맞으면 [fallback].
T _lenientEnum<T>(StrictJsonReader r, String key, Map<String, T> values, T fallback) {
  final raw = r.matching(key, _enumToken, 'a token');
  return values[raw] ?? fallback;
}

/// `participant.state.reason` (§12.3): `no_reply`(120초 무출력, 원인 불명), `waiting_for`(순서 대기).
const Set<String> talkStateReasons = {'no_reply', 'waiting_for'};

/// 단체방 `message.delivery{failed}.reason`: §11 이유 + daemon 의 에이전트별 실패
/// (`rooms/live/ai_rooms/group.rs` `reason_of`·`not_running` 등). **이 목록 하나만** 쓴다.
/// 여기 없는 이유는 오류가 아니라 [talkDeliveryReasonOther] 로 받는다.
const Set<String> talkDeliveryReasons = {
  ...AiReasons.delivery,
  'not_running',
  'busy',
  'lease',
  'input_locked',
  'emergency_locked',
  'revoked',
  'too_large',
  'root_changed',
  'invalid',
  'perm',
  // 이어 답하기: 새 메시지가 와서 아직 차례가 오지 않은 전달을 취소함(설계 §6.1).
  'superseded',
};

/// `relay.step.reason` (§12.3, `skipped` 일 때만). 여기 없는(새) 이유는 [talkRelayReasonOther] 로
/// 받는다(화면은 일반 "건너뜀").
const Set<String> talkRelayReasons = {
  'no_reply',
  'stalled',
  'timeout',
  'next',
  'ended',
  'failed',
};

/// 목록에 없는(새) 이어 답하기 건너뜀 이유.
const String talkRelayReasonOther = 'other';

/// 목록에 없는(새) 전달 실패 이유.
const String talkDeliveryReasonOther = 'other';

final RegExp _reasonPattern = RegExp(r'^[a-z][a-z0-9_.]{0,63}$');

/// 사용자 PNG 의 `iconId`: SHA-256 소문자 hex 64자.
final RegExp talkIconIdPattern = RegExp(r'^[0-9a-f]{64}$');

/// 내장 preset 아이콘 ID (PC 관리 목록 `PRESET_ICON_IDS` 와 같은 24개, 순서 고정). 화면의
/// `presetIcons` 표는 정확히 이 ID 들을 쓴다.
const List<String> talkPresetIconIds = [
  'preset:claude',
  'preset:codex',
  'preset:gemini',
  'preset:generic',
  'preset:1', 'preset:2', 'preset:3', 'preset:4', 'preset:5',
  'preset:6', 'preset:7', 'preset:8', 'preset:9', 'preset:10',
  'preset:11', 'preset:12', 'preset:13', 'preset:14', 'preset:15',
  'preset:16', 'preset:17', 'preset:18', 'preset:19', 'preset:20',
];

/// `iconPreset` 의 형식(`preset:` + PC 저장 형식의 ID). 형식이 틀리면 `proto.invalid`.
final RegExp talkIconPresetPattern = RegExp(r'^preset:[a-z0-9][a-z0-9_-]{0,31}$');

/// 형식이 맞으면 알려진 ID 만 돌려준다(모르면 null → `adapterKind` 기본값으로 그린다).
String? _iconPreset(StrictJsonReader r) {
  final v = r.matching('iconPreset', talkIconPresetPattern, 'preset:<id>');
  return talkPresetIconIds.contains(v) ? v : null;
}

/// `"v": 1` 필수, JSON `null` 금지.
StrictJsonReader _reader(
  Map<String, Object?> p,
  String ctx,
  Set<String> fields, {
  bool versioned = true,
}) {
  final r = StrictJsonReader(p, ctx, {
    if (versioned) 'v',
    ...fields,
  }, allowNull: false);
  if (versioned) r.exactInteger('v', TalkLimits.eventVersion);
  return r;
}

String _handle(StrictJsonReader r, String key) {
  final h = r.string(key, maxBytes: TalkRouteLimits.maxHandleBytes);
  if (!isValidHandle(h)) throw ProtocolException.invalid('$key: bad handle');
  return h;
}

String _name(StrictJsonReader r, String key) {
  final n = r.string(key, maxBytes: TalkLimits.maxNameBytes);
  if (!isValidName(n)) throw ProtocolException.invalid('$key: invalid name');
  return n;
}

String _project(StrictJsonReader r, String key) {
  final p = r.string(key, maxBytes: TalkRouteLimits.maxProjectNameBytes);
  if (!isValidProjectName(p)) {
    throw ProtocolException.invalid('$key: bad project name');
  }
  return p;
}

List<String> _idList(StrictJsonReader r, String key, int max) {
  final out = <String>[];
  for (final v in r.list(key, maxLength: max)) {
    if (v is! String || !isProtocolId(v) || out.contains(v)) {
      throw ProtocolException.invalid('$key: bad or duplicate id');
    }
    out.add(v);
  }
  return List.unmodifiable(out);
}

// ---------------------------------------------------------------- payloads

/// 서버 → 클라이언트 단체방 이벤트. [roomId] 는 단체방(lane 이벤트는 lane, [TalkLaneEvent.groupId]).
sealed class TalkPayload {
  const TalkPayload();
  String? get roomId;
}

/// 작업·위임·스케줄 이벤트(§13, `ai_orch.dart`). [roomId] 는 언제나 단체방.
sealed class TalkOrchPayload extends TalkPayload {
  const TalkOrchPayload();
  @override
  String get roomId;
}

/// 단체방 `room.state` (`kind:"ai_group"`). `room.list.result` 의 항목도 같다.
class TalkGroupState extends TalkPayload {
  const TalkGroupState({
    required this.roomId,
    required this.name,
    this.emergency = false,
    this.historyUnavailable,
    this.folder,
  });

  @override
  final String roomId;
  final String name;
  final bool emergency;
  final bool? historyUnavailable;

  /// 이 채팅방의 폴더 이름(AI 루트 바로 아래, 경로 아님). 폴더가 없는 옛 방이면 null.
  final String? folder;

  static TalkGroupState fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'room.state(ai_group)', const {
      'roomId',
      'kind',
      'name',
      'emergency',
      'historyUnavailable',
      'folder',
    });
    r.oneOf('kind', const {'ai_group'});
    return TalkGroupState(
      roomId: r.protocolId('roomId'),
      name: _name(r, 'name'),
      emergency: r.optionalBoolean('emergency') ?? false,
      historyUnavailable: r.optionalBoolean('historyUnavailable'),
      folder: r.has('folder') ? _project(r, 'folder') : null,
    );
  }

  @override
  String toString() => 'TalkGroupState($roomId)';
}

/// `participant.state` (비영속, 연결·replay 뒤 다시 온다).
class TalkParticipantState extends TalkPayload {
  const TalkParticipantState({
    required this.roomId,
    required this.agentId,
    required this.state,
    required this.since,
    this.wireState,
    this.handle,
    this.name,
    this.adapterKind = TalkAdapterKind.generic,
    this.iconId,
    this.iconRev,
    this.iconPreset,
    this.project,
    this.laneId,
    this.reason,
    this.waitingFor,
    this.excerpt,
  });

  @override
  final String roomId;
  final String agentId;

  /// 받은 상태 문자열(디코더가 넣는다). 없으면 [state] 의 wire.
  final String? wireState;

  /// 받은 상태 문자열(형식 검사됨). [state] 가 [TalkAgentState.unknown] 일 때 표시용.
  String get rawState => wireState ?? state.wire;

  /// `@` 이름. daemon 은 프로필에 handle 이 없으면 `null` 을, 프로필이 지워졌으면(`state:"error"`)
  /// handle·name·adapterKind 를 아예 보내지 않는다(PROTOCOL §12.3 구현). 그때 null.
  final String? handle;

  /// 프로필 아이콘이 preset 일 때 그 ID(`preset:<id>`, [talkPresetIconIds] 중 하나). 형식은 맞지만
  /// 모르는 ID 면 null(화면은 `adapterKind` 기본값).
  final String? iconPreset;

  /// 표시 이름(원격 텍스트). 없으면 null.
  final String? name;

  /// 없으면 `generic`.
  final TalkAdapterKind adapterKind;
  final TalkAgentState state;
  final DateTime since;

  /// 사용자 PNG 일 때만(sha256 hex). 없으면 preset.
  final String? iconId;
  final int? iconRev;
  final String? project;

  /// 서버의 lane 방 ID. 이벤트를 묶는 데만 쓰고 **화면에 보이지 않으며 명령에 넣지 않는다.**
  final String? laneId;
  final String? reason;
  final String? waitingFor;

  /// 추정의 근거 한 줄(≤ 200 B). 데이터다: 링크·명령으로 해석하지 않는다(T68).
  final String? excerpt;

  static TalkParticipantState fromPayload(Map<String, Object?> raw) {
    // daemon 은 handle 이 없는 프로필에 `"handle": null` 을 보낸다(AgentMeta.handle: Option). 이
    // 필드 하나만 null 을 "없음"으로 받는다. 다른 필드의 null 은 그대로 거부한다.
    final p = raw.containsKey('handle') && raw['handle'] == null
        ? ({...raw}..remove('handle'))
        : raw;
    final r = _reader(p, 'participant.state', const {
      'roomId',
      'agentId',
      'handle',
      'name',
      'adapterKind',
      'iconId',
      'iconRev',
      'iconPreset',
      'state',
      'project',
      'laneId',
      'since',
      'reason',
      'waitingFor',
      'excerpt',
    });
    final rawState = r.matching('state', _enumToken, 'a state token');
    final state = TalkAgentState.byWire[rawState] ?? TalkAgentState.unknown;
    // 모르는(새) 이유는 형식만 맞으면 받는다(화면은 일반 문구). `waiting_for` 규칙은 그대로다.
    final reason = r.has('reason') ? r.matching('reason', _reasonPattern, 'a reason token') : null;
    // `waitingFor` 는 `waiting_for` 일 때만. 거꾸로 `waiting_for` 인데 `waitingFor` 가 없는 것은
    // 받아들인다(daemon 이 앞 lane 을 찾지 못한 경우: 이름 없이 "기다리는 중").
    if (r.has('waitingFor') && reason != 'waiting_for') {
      throw const ProtocolException.invalid(
        'participant.state.waitingFor: only with reason waiting_for',
      );
    }
    final excerpt = r.has('excerpt')
        ? r.string(
            'excerpt',
            maxBytes: TalkLimits.maxExcerptBytes,
            allowEmpty: true,
          )
        : null;
    // 추정 여부는 받은 문자열로 본다(모르는 상태도 `?` 로 끝나면 추정이다).
    if (excerpt != null && !rawState.endsWith('?')) {
      throw const ProtocolException.invalid(
        'participant.state.excerpt: only with an estimated state',
      );
    }
    return TalkParticipantState(
      roomId: r.protocolId('roomId'),
      agentId: r.protocolId('agentId'),
      // 예약어 handle(이 앱의 예약어 목록이 daemon 보다 새로울 수 있다)은 "handle 없음"으로 받는다:
      // 참가자는 보이지만 라우팅·자동완성에서 빠진다. 형식이 틀린 handle 은 그대로 거부한다.
      handle: r.has('handle') && !reservedHandles.contains(p['handle'])
          ? _handle(r, 'handle')
          : null,
      name: r.has('name') ? _name(r, 'name') : null,
      adapterKind: r.has('adapterKind')
          ? _lenientEnum(r, 'adapterKind', TalkAdapterKind.byWire, TalkAdapterKind.unknown)
          : TalkAdapterKind.generic,
      state: state,
      wireState: rawState,
      since: r.timestamp('since'),
      iconId: r.has('iconId')
          ? r.matching('iconId', talkIconIdPattern, 'sha256 hex')
          : null,
      iconRev: r.optionalInteger('iconRev', max: AiLimits.maxU32),
      iconPreset: r.has('iconPreset') ? _iconPreset(r) : null,
      project: r.has('project') ? _project(r, 'project') : null,
      laneId: r.optionalProtocolId('laneId'),
      reason: reason,
      waitingFor: r.optionalProtocolId('waitingFor'),
      excerpt: excerpt,
    );
  }

  @override
  String toString() => 'TalkParticipantState($agentId, ${state.wire})';
}

/// `message.route_error` (비영속, 요청 기기에만). **아무것도 전달되지 않았다.**
class TalkRouteErrorEvent extends TalkPayload {
  const TalkRouteErrorEvent({
    required this.roomId,
    required this.clientRequestId,
    required this.token,
    required this.kind,
    required this.choices,
  });

  @override
  final String roomId;
  final String clientRequestId;

  /// 문제가 된 토큰(원격 텍스트, 비어 있을 수 있다: `no_targets`·`too_many`).
  final String token;
  final TalkRouteErrorKind kind;

  /// 고를 수 있는 handle·프로젝트 이름.
  final List<String> choices;

  static TalkRouteErrorEvent fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'message.route_error', const {
      'roomId',
      'clientRequestId',
      'token',
      'kind',
      'choices',
    });
    final raw = r.list('choices', maxLength: TalkLimits.maxChoices);
    final choices = <String>[];
    for (final v in raw) {
      if (v is! String ||
          !(isValidHandle(v) || isValidProjectName(v)) ||
          choices.contains(v)) {
        throw const ProtocolException.invalid(
          'message.route_error.choices: not a handle or project name',
        );
      }
      choices.add(v);
    }
    final token = r.string(
      'token',
      maxBytes: TalkLimits.maxTokenBytes,
      allowEmpty: true,
    );
    if (token.isNotEmpty && !isValidName(token)) {
      throw const ProtocolException.invalid('message.route_error.token');
    }
    return TalkRouteErrorEvent(
      roomId: r.protocolId('roomId'),
      clientRequestId: r.protocolId('clientRequestId'),
      token: token,
      kind: _lenientEnum(r, 'kind', TalkRouteErrorKind.byWire, TalkRouteErrorKind.other),
      choices: List.unmodifiable(choices),
    );
  }

  @override
  String toString() => 'TalkRouteErrorEvent(${kind.wire})';
}

/// 단체방 `message.user` (영속). 서버가 해석한 [targets]·[tokens] 가 붙는다.
class TalkUserMessage extends TalkPayload {
  const TalkUserMessage({
    required this.roomId,
    required this.messageId,
    required this.deviceId,
    required this.clientRequestId,
    required this.text,
    required this.targets,
    required this.tokens,
    this.relay = false,
    this.attachments = const [],
  });

  @override
  final String roomId;
  final String messageId;
  final String deviceId;
  final String clientRequestId;

  /// 휴대폰 첨부(attachments.md §7). 없으면 빈 목록. 비밀 메시지에는 오지 않는다.
  final List<TalkAttachmentInfo> attachments;

  /// 비밀(`redacted:true`)이면 null.
  final String? text;
  bool get redacted => text == null;

  /// agentId, **전달 순서**(무지목·`@all` 은 Bridge 가 메시지마다 섞은 순서, `@a @b` 는 쓴 순서).
  final List<String> targets;

  /// 서버가 기록한 접두 토큰 문자열.
  final List<String> tokens;

  /// 이어 답하기(`routing.relay:true`, 설계 §6.1): 대상이 한 번에 하나씩 [targets] 순서로 받는다.
  /// 대상 둘 이상, 비밀도 `/`·`!` 명령도 아닐 때만.
  final bool relay;

  static TalkUserMessage fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'message.user(group)', const {
      'roomId',
      'messageId',
      'deviceId',
      'clientRequestId',
      'text',
      'redacted',
      'routing',
      'attachments',
    });
    final hasText = r.has('text');
    if (hasText == r.has('redacted')) {
      throw const ProtocolException.invalid(
        'message.user: exactly one of text and redacted',
      );
    }
    String? text;
    if (hasText) {
      text = r.string(
        'text',
        maxBytes: TalkLimits.maxSendTextBytes,
        allowEmpty: true,
      );
    } else if (!r.boolean('redacted')) {
      throw const ProtocolException.invalid('message.user.redacted: must be true');
    }
    final routing = _reader(r.object('routing'), 'message.user.routing', const {
      'targets',
      'tokens',
      'relay',
    }, versioned: false);
    final targets = _idList(routing, 'targets', TalkLimits.maxTargets);
    if (targets.isEmpty) {
      throw const ProtocolException.invalid('message.user.routing.targets: empty');
    }
    // `relay` 는 있으면 `true` 뿐이며, 대상 둘 이상인 비밀 아닌 메시지에만 온다.
    final relay = routing.has('relay');
    if (relay && (!routing.boolean('relay') || targets.length < 2 || !hasText)) {
      throw const ProtocolException.invalid('message.user.routing.relay');
    }
    final tokens = <String>[];
    for (final v in routing.list('tokens', maxLength: TalkLimits.maxTokens)) {
      if (v is! String ||
          utf8ByteLength(v) > TalkLimits.maxTokenBytes ||
          talkTokenOf(v) == null) {
        throw const ProtocolException.invalid('message.user.routing.tokens');
      }
      tokens.add(v);
    }
    // 첨부는 비밀 메시지와 함께 올 수 없다(`attach.with_secret`, 설계 §2.1).
    final attachments = r.has('attachments')
        ? TalkAttachmentInfo.listFrom(r)
        : const <TalkAttachmentInfo>[];
    if (attachments.isNotEmpty && !hasText) {
      throw const ProtocolException.invalid('message.user.attachments: not with redacted');
    }
    return TalkUserMessage(
      roomId: r.protocolId('roomId'),
      messageId: r.protocolId('messageId'),
      deviceId: r.protocolId('deviceId'),
      clientRequestId: r.protocolId('clientRequestId'),
      text: text,
      targets: targets,
      tokens: List.unmodifiable(tokens),
      relay: relay,
      attachments: attachments,
    );
  }

  @override
  String toString() => 'TalkUserMessage($messageId${redacted ? ', redacted' : ''})';
}

/// 단체방 `message.delivery` (영속): 한 에이전트 lane 으로의 전달 상태.
class TalkDelivery extends TalkPayload {
  const TalkDelivery({
    required this.roomId,
    required this.groupMessageId,
    required this.agentId,
    required this.state,
    this.reason,
    this.by,
  });

  @override
  final String roomId;
  final String groupMessageId;
  final String agentId;
  final AiMessageState state;
  final String? reason;

  /// 에이전트가 일으킨 단계(`say_to` 의 물음·되돌림, 설계 §6.2)의 전달이면 그 에이전트. 없으면 사용자
  /// 메시지의 단계(그 메시지의 대상별 상태·기다림은 이것만 바꾼다).
  final String? by;

  static TalkDelivery fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'message.delivery(group)', const {
      'roomId',
      'groupMessageId',
      'agentId',
      'state',
      'reason',
      'by',
    });
    // 모르는(새) 전달 상태는 형식만 맞으면 "전달 여부 모름"으로 받는다(연결을 끊지 않는다).
    final raw = r.matching('state', _enumToken, 'a state token');
    // `accepted` 는 `message.accepted` 에만 온다(전달 상태가 아니다): 새 값이 아니라 틀린 값이다.
    if (raw == AiMessageState.accepted.wire) {
      throw const ProtocolException.invalid('message.delivery.state: accepted');
    }
    final known = AiMessageState.deliveryWire[raw];
    final state = known ?? AiMessageState.deliveryUnknown;
    if (known != null && r.has('reason') && state != AiMessageState.failed) {
      throw const ProtocolException.invalid('message.delivery.reason: only when failed');
    }
    return TalkDelivery(
      roomId: r.protocolId('roomId'),
      groupMessageId: r.protocolId('groupMessageId'),
      agentId: r.protocolId('agentId'),
      state: state,
      reason: r.has('reason') && state == AiMessageState.failed ? _deliveryReason(r) : null,
      by: r.optionalProtocolId('by'),
    );
  }

  /// 형식(짧은 소문자 토큰)은 엄격히 보지만, 목록에 없는 새 이유는 이벤트를 버리지 않고
  /// [talkDeliveryReasonOther] 로 바꾼다(화면은 일반 "전달 안 됨").
  static String _deliveryReason(StrictJsonReader r) {
    final v = r.matching('reason', _reasonPattern, 'a reason token');
    return talkDeliveryReasons.contains(v) ? v : talkDeliveryReasonOther;
  }
}

/// `relay.step.state` (§12.3).
enum TalkRelayStepState {
  /// 지금 그 에이전트에게 썼다(그 차례).
  turn('turn'),

  /// 그 턴이 끝났다.
  done('done'),

  /// 끝을 기다리지 않고 넘겼거나 쓰지 못했다([TalkRelayStep.reason]).
  skipped('skipped');

  const TalkRelayStepState(this.wire);
  final String wire;
  static final Map<String, TalkRelayStepState> byWire = {for (final v in values) v.wire: v};
}

/// `relay.step.relayed` (`turn` 일 때만): 그 에이전트가 함께 받은 것. **텍스트는 없다.**
class TalkRelayed {
  const TalkRelayed({required this.replies, required this.earlier, required this.cut});

  /// 앞 에이전트 답 가운데 함께 받은 것(agentId, 순서대로).
  final List<String> replies;

  /// 함께 받은 지난 대화 항목 수(0..12).
  final int earlier;

  /// 길어서 자른 것이 있다.
  final bool cut;

  static TalkRelayed _from(StrictJsonReader r) {
    final x = _reader(r.object('relayed'), 'relay.step.relayed', const {
      'replies',
      'earlier',
      'cut',
    }, versioned: false);
    return TalkRelayed(
      replies: _idList(x, 'replies', TalkLimits.maxRelaySteps),
      earlier: x.integer('earlier', max: TalkLimits.maxRelayEarlier),
      cut: x.boolean('cut'),
    );
  }
}

/// 단체방 `relay.step` (영속): 이어 답하기(설계 §6.1)의 한 단계. `routing.relay:true` 메시지에만.
/// `superseded` 로 취소된 단계는 이것을 내지 않는다(`message.delivery` 만).
class TalkRelayStep extends TalkPayload {
  const TalkRelayStep({
    required this.roomId,
    required this.groupMessageId,
    required this.agentId,
    required this.step,
    required this.of,
    required this.state,
    this.reason,
    this.relayed,
    this.by,
    this.depth = 0,
  });

  @override
  final String roomId;
  final String groupMessageId;
  final String agentId;

  /// 1..[of]: 그 에이전트의 `routing.targets` 안 위치.
  final int step;

  /// 대상 수(끼워 넣는 단계가 생기면 늘 수 있다).
  final int of;
  final TalkRelayStepState state;

  /// `skipped` 일 때만: [talkRelayReasons] 중 하나 또는 [talkRelayReasonOther].
  final String? reason;

  /// `turn` 일 때만.
  final TalkRelayed? relayed;

  /// 그 단계를 일으킨 에이전트(없으면 사용자 메시지): `say_to` 로 물은 에이전트(질문 단계) 또는
  /// 답한 에이전트(되돌려 주는 단계), 설계 §6.2.
  final String? by;

  /// 사용자 메시지에서 몇 단계 떨어졌는지(없으면 0).
  final int depth;

  static TalkRelayStep fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'relay.step', const {
      'roomId',
      'groupMessageId',
      'agentId',
      'step',
      'of',
      'state',
      'reason',
      'relayed',
      'by',
      'depth',
    });
    final state = TalkRelayStepState.byWire[r.oneOf('state', TalkRelayStepState.byWire.keys.toSet())]!;
    final of = r.integer('of', min: 1, max: TalkLimits.maxRelaySteps);
    final step = r.integer('step', min: 1, max: of);
    if (r.has('reason') != (state == TalkRelayStepState.skipped)) {
      throw const ProtocolException.invalid('relay.step.reason: only and always when skipped');
    }
    if (r.has('relayed') && state != TalkRelayStepState.turn) {
      throw const ProtocolException.invalid('relay.step.relayed: only with turn');
    }
    String? reason;
    if (r.has('reason')) {
      final v = r.matching('reason', _reasonPattern, 'a reason token');
      reason = talkRelayReasons.contains(v) ? v : talkRelayReasonOther;
    }
    return TalkRelayStep(
      roomId: r.protocolId('roomId'),
      groupMessageId: r.protocolId('groupMessageId'),
      agentId: r.protocolId('agentId'),
      step: step,
      of: of,
      state: state,
      reason: reason,
      relayed: r.has('relayed') ? TalkRelayed._from(r) : null,
      by: r.optionalProtocolId('by'),
      depth: r.optionalInteger('depth', min: 1, max: TalkLimits.maxRelaySteps) ?? 0,
    );
  }

  @override
  String toString() => 'TalkRelayStep($agentId, $step/$of, ${state.wire})';
}


/// `talk.exchange.state` (§12.3). 모르는 값은 [other] (무시).
enum TalkExchangeState {
  /// 첫 `say_to` 를 받았다: 에이전트끼리 대화가 진행 중.
  running('running'),

  /// 열린 물음도 에이전트가 일으킨 턴도 남지 않았다.
  ended('ended'),

  /// 이 메시지의 100번을 다 썼다(메시지마다 한 번).
  capped('capped'),

  /// 소유자가 `talk.stop_exchange` 로 멈췄다.
  stopped('stopped'),

  /// 모르는 값(새 Bridge).
  other('');

  const TalkExchangeState(this.wire);
  final String wire;
  static TalkExchangeState of(String w) =>
      values.firstWhere((v) => v != other && v.wire == w, orElse: () => other);
}

/// 단체방 `talk.exchange` (영속, 본문 없음): 한 사용자 메시지의 **에이전트끼리 대화**(MCP
/// `say_to`, 설계 §6.2) 상태. 횟수는 Bridge 만 센다(휴대폰은 보여 주기만).
class TalkExchange extends TalkPayload {
  const TalkExchange({
    required this.roomId,
    required this.groupMessageId,
    required this.state,
    required this.used,
    required this.max,
  });

  @override
  final String roomId;
  final String groupMessageId;
  final TalkExchangeState state;

  /// 받은 `say_to` 수(되돌림은 세지 않음).
  final int used;

  /// 메시지당 상한(10).
  final int max;

  static TalkExchange fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'talk.exchange', const {
      'roomId',
      'groupMessageId',
      'state',
      'used',
      'max',
    });
    final max = r.integer('max', min: 1, max: TalkLimits.maxRelaySteps);
    return TalkExchange(
      roomId: r.protocolId('roomId'),
      groupMessageId: r.protocolId('groupMessageId'),
      state: TalkExchangeState.of(r.matching('state', _reasonPattern, 'a state token')),
      used: r.integer('used', min: 0, max: max),
      max: max,
    );
  }

  @override
  String toString() => 'TalkExchange($groupMessageId, ${state.wire}, $used/$max)';
}
/// `participant.activity.items[].state` (§12.3). 모르는 값은 [other] (끝난 것으로 그린다).
enum TalkToolState {
  running('running'),
  done('done'),
  failed('failed'),
  other('');

  const TalkToolState(this.wire);
  final String wire;
  static TalkToolState of(String w) =>
      values.firstWhere((v) => v != other && v.wire == w, orElse: () => other);
}

/// lane 의 도구 호출 하나(§12.3). [tool]·[summary] 는 **원격 텍스트**다(링크·명령으로 쓰지 않는다,
/// 화면은 다듬어 그린다). 출력·파일 내용은 오지 않는다.
class TalkToolItem {
  const TalkToolItem({
    required this.id,
    required this.tool,
    required this.state,
    required this.startedAt,
    this.summary,
    this.ms,
  });

  /// Bridge 가 만든 lane 안의 id(`t<n>`).
  final String id;
  final String tool;
  final String? summary;
  final TalkToolState state;
  final DateTime startedAt;

  /// 끝난 호출의 걸린 시간(ms).
  final int? ms;

  static TalkToolItem fromJson(Object? raw) {
    if (raw is! Map<String, Object?>) {
      throw const ProtocolException.invalid('participant.activity.items: must be objects');
    }
    final r = _reader(raw, 'participant.activity.items[]', const {
      'id',
      'tool',
      'summary',
      'state',
      'startedAt',
      'ms',
    }, versioned: false);
    return TalkToolItem(
      id: r.protocolId('id'),
      tool: r.matching('tool', _toolName, 'a tool name'),
      summary: r.optionalString('summary', maxBytes: TalkLimits.maxToolSummaryBytes),
      state: TalkToolState.of(r.matching('state', _reasonPattern, 'a state token')),
      startedAt: r.timestamp('startedAt'),
      ms: r.optionalInteger('ms', max: TalkLimits.maxToolMs),
    );
  }
}

final RegExp _toolName = RegExp(r'^[A-Za-z0-9_.\-]{1,64}$');

/// `participant.activity` (§12.3, 비영속, `activity.watch` 를 보낸 기기에만): lane 하나의 이번 턴
/// 도구 호출 목록 **전체**(받을 때마다 바꾼다). [earlier] 는 목록에서 빠진 이번 턴의 앞 호출 수.
class TalkParticipantActivity extends TalkPayload {
  const TalkParticipantActivity({
    required this.roomId,
    required this.agentId,
    required this.laneId,
    required this.items,
    this.earlier = 0,
  });

  @override
  final String roomId;
  final String agentId;

  /// 묶는 데만 쓴다(화면에 보이지 않는다).
  final String laneId;
  final List<TalkToolItem> items;
  final int earlier;

  static TalkParticipantActivity fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'participant.activity', const {
      'roomId',
      'agentId',
      'laneId',
      'items',
      'earlier',
    });
    return TalkParticipantActivity(
      roomId: r.protocolId('roomId'),
      agentId: r.protocolId('agentId'),
      laneId: r.protocolId('laneId'),
      items: List.unmodifiable(
        r.list('items', maxLength: TalkLimits.maxToolItems).map(TalkToolItem.fromJson),
      ),
      earlier: r.optionalInteger('earlier', max: 0xFFFFFFFF) ?? 0,
    );
  }

  @override
  String toString() => 'TalkParticipantActivity($laneId, ${items.length})';
}

/// 단체방 전용 영속 type(§12.3): 기록·replay 의 한 줄.
const Set<String> talkGroupPersistedTypes = {MessageTypes.relayStep, MessageTypes.talkExchange};

/// lane 이벤트의 순서 표시 (§12.3). "이 출력이 저 질문의 답"이라는 주장이 아니다.
class TalkTurn {
  const TalkTurn(this.groupMessageId, this.laneId);
  final String groupMessageId;
  final String laneId;
}

/// lane 에서 온 §11 이벤트 + 단체방 정보. [inner] 는 §11 디코더가 엄격히 푼 것이다.
class TalkLaneEvent extends TalkPayload {
  const TalkLaneEvent({
    required this.groupId,
    required this.agentId,
    required this.inner,
    this.project,
    this.turn,
  });

  final String groupId;
  final String agentId;
  final String? project;
  final TalkTurn? turn;
  final AiPayload inner;

  /// lane 방 ID([inner] 의 roomId).
  String get laneId => inner.roomId!;

  @override
  String? get roomId => laneId;

  static const Set<String> _wrapperKeys = {'groupId', 'agentId', 'project', 'turn'};

  /// lane 에서 올 수 있는 type.
  static const Set<String> laneTypes = {
    MessageTypes.roomState,
    MessageTypes.messageUser,
    MessageTypes.messageDelivery,
    MessageTypes.messageOutput,
    MessageTypes.messageDelta,
    MessageTypes.screenSnapshot,
    MessageTypes.roomActivity,
    MessageTypes.interactionDetected,
    MessageTypes.interactionResolved,
    MessageTypes.approvalResolved,
    MessageTypes.sessionEnded,
    MessageTypes.streamGap,
    MessageTypes.leaseLost,
    MessageTypes.historyUnavailable,
    MessageTypes.roomHistoryCleared,
  };

  static TalkLaneEvent fromEnvelope(String type, Map<String, Object?> p) {
    if (!laneTypes.contains(type)) {
      throw ProtocolException.invalid('lane event: unsupported type "$type"');
    }
    final wrap = StrictJsonReader(
      {
        for (final k in _wrapperKeys)
          if (p.containsKey(k)) k: p[k],
      },
      '$type(lane)',
      _wrapperKeys,
      allowNull: false,
    );
    final inner = <String, Object?>{
      for (final e in p.entries)
        if (!_wrapperKeys.contains(e.key)) e.key: e.value,
    };
    final AiPayload decoded = switch (type) {
      MessageTypes.roomState => AiRoomState.fromPayload(inner),
      MessageTypes.messageUser => AiMessageUser.fromPayload(inner),
      MessageTypes.messageDelivery => AiMessageDelivery.fromPayload(inner),
      MessageTypes.messageOutput => AiMessageOutput.fromPayload(inner),
      MessageTypes.messageDelta => AiMessageDelta.fromPayload(inner),
      MessageTypes.screenSnapshot => AiScreenSnapshot.fromPayload(inner),
      MessageTypes.roomActivity => AiRoomActivity.fromPayload(inner),
      MessageTypes.interactionDetected => AiInteractionDetected.fromPayload(inner),
      MessageTypes.interactionResolved => AiInteractionResolved.fromPayload(inner),
      MessageTypes.approvalResolved => AiApprovalResolved.fromPayload(inner),
      MessageTypes.sessionEnded => AiSessionEnded.fromPayload(inner),
      MessageTypes.streamGap => AiStreamGap.fromPayload(inner),
      MessageTypes.leaseLost => AiLeaseLost.fromPayload(inner),
      MessageTypes.roomHistoryCleared => AiHistoryCleared.fromPayload(inner),
      _ => AiHistoryUnavailable.fromPayload(inner),
    };
    TalkTurn? turn;
    if (wrap.has('turn')) {
      final t = _reader(wrap.object('turn'), '$type.turn', const {
        'groupMessageId',
        'laneId',
      }, versioned: false);
      turn = TalkTurn(t.protocolId('groupMessageId'), t.protocolId('laneId'));
      if (turn.laneId != decoded.roomId) {
        throw ProtocolException.invalid('$type.turn.laneId: not this lane');
      }
    }
    return TalkLaneEvent(
      groupId: wrap.protocolId('groupId'),
      agentId: wrap.protocolId('agentId'),
      project: wrap.has('project') ? _project(wrap, 'project') : null,
      turn: turn,
      inner: decoded,
    );
  }

  @override
  String toString() => 'TalkLaneEvent($agentId, ${inner.runtimeType})';
}

/// `ai.projects.list.result` (비영속, 요청 기기에만). 이름만, 경로 없음.
class TalkProjectList extends TalkPayload {
  const TalkProjectList({
    required this.roomId,
    required this.projects,
    required this.truncated,
  });

  @override
  final String roomId;
  final List<String> projects;
  final bool truncated;

  static TalkProjectList fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'ai.projects.list.result', const {
      'roomId',
      'projects',
      'truncated',
    });
    final out = <String>[];
    for (final v in r.list('projects', maxLength: TalkLimits.maxProjects)) {
      if (v is! String || !isValidProjectName(v) || out.contains(v)) {
        throw const ProtocolException.invalid('ai.projects.list.result.projects');
      }
      out.add(v);
    }
    return TalkProjectList(
      roomId: r.protocolId('roomId'),
      projects: List.unmodifiable(out),
      truncated: r.optionalBoolean('truncated') ?? false,
    );
  }
}

/// PNG 시그니처.
const List<int> _pngMagic = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

/// `agent.icon.result` (비영속, 요청 기기에만). 바이트는 크기·PNG 시그니처·sha256 이 [iconId] 와
/// 맞을 때만 받는다. **디코딩은 하지 않는다**(화면이 플랫폼 디코더로 그리고 실패하면 preset).
class TalkIconResult extends TalkPayload {
  const TalkIconResult({
    required this.roomId,
    required this.agentId,
    required this.iconId,
    required this.bytes,
  });

  @override
  final String? roomId;
  final String agentId;
  final String iconId;
  final Uint8List bytes;

  static TalkIconResult fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'agent.icon.result', const {
      'roomId',
      'agentId',
      'iconId',
      'mime',
      'data',
    });
    r.oneOf('mime', const {'image/png'});
    final iconId = r.matching('iconId', talkIconIdPattern, 'sha256 hex');
    final data = r.string('data', maxBytes: TalkLimits.maxIconBase64);
    final Uint8List bytes;
    try {
      bytes = base64.decode(data);
    } on FormatException {
      throw const ProtocolException.invalid('agent.icon.result.data: not base64');
    }
    if (bytes.isEmpty || bytes.length > TalkLimits.maxIconBytes) {
      throw const ProtocolException.tooLarge('agent.icon.result.data: size');
    }
    if (bytes.length < _pngMagic.length ||
        !_pngMagic.indexed.every((e) => bytes[e.$1] == e.$2)) {
      throw const ProtocolException.invalid('agent.icon.result.data: not a PNG');
    }
    if (sha256.convert(bytes).toString() != iconId) {
      throw const ProtocolException.invalid('agent.icon.result: iconId mismatch');
    }
    return TalkIconResult(
      roomId: r.optionalProtocolId('roomId'),
      agentId: r.protocolId('agentId'),
      iconId: iconId,
      bytes: bytes,
    );
  }

  @override
  String toString() => 'TalkIconResult($agentId, ${bytes.length} B)';
}

/// `image.get.result` (비영속, 요청 기기에만): 에이전트 이미지의 한 조각. 형식·크기·조각 번호만
/// 확인한다(조각을 이은 전체의 매직·크기는 컨트롤러가 본다). **디코딩은 하지 않는다.**
class TalkImageResult extends TalkPayload {
  const TalkImageResult({
    required this.roomId,
    required this.imageId,
    required this.mime,
    required this.bytes,
    required this.part,
    required this.parts,
    required this.data,
  });

  @override
  final String roomId;
  final String imageId;
  final String mime;

  /// 전체 이미지 크기.
  final int bytes;
  final int part;
  final int parts;
  final Uint8List data;

  static TalkImageResult fromPayload(Map<String, Object?> p) {
    final r = _reader(p, 'image.get.result', const {
      'roomId',
      'imageId',
      'mime',
      'bytes',
      'part',
      'parts',
      'data',
    });
    final bytes = r.integer('bytes', min: 1, max: TalkLimits.maxImageBytes);
    final parts = r.integer('parts', min: 1, max: TalkLimits.maxImageParts);
    final part = r.integer('part', max: TalkLimits.maxImageParts - 1);
    if (part >= parts ||
        parts != (bytes + TalkLimits.imagePartBytes - 1) ~/ TalkLimits.imagePartBytes) {
      throw const ProtocolException.invalid('image.get.result: part');
    }
    final Uint8List data;
    try {
      data = base64.decode(r.string('data', maxBytes: TalkLimits.maxImagePartBase64));
    } on FormatException {
      throw const ProtocolException.invalid('image.get.result.data: not base64');
    }
    final want = part + 1 == parts
        ? bytes - (parts - 1) * TalkLimits.imagePartBytes
        : TalkLimits.imagePartBytes;
    if (data.length != want) {
      throw const ProtocolException.invalid('image.get.result.data: size');
    }
    return TalkImageResult(
      roomId: r.protocolId('roomId'),
      imageId: r.protocolId('imageId'),
      mime: r.oneOf('mime', talkImageMimes),
      bytes: bytes,
      part: part,
      parts: parts,
      data: data,
    );
  }

  @override
  String toString() => 'TalkImageResult($imageId, $part/$parts)';
}

/// [bytes] 가 [mime] 의 시그니처로 시작하는지(디코드 전 확인).
bool talkImageMagicMatches(String mime, Uint8List bytes) {
  bool starts(List<int> m, [int at = 0]) =>
      bytes.length >= at + m.length && m.indexed.every((e) => bytes[at + e.$1] == e.$2);
  return switch (mime) {
    'image/png' => starts(_pngMagic),
    'image/jpeg' => starts(const [0xff, 0xd8, 0xff]),
    'image/gif' => starts(ascii.encode('GIF87a')) || starts(ascii.encode('GIF89a')),
    'image/webp' => starts(ascii.encode('RIFF')) && starts(ascii.encode('WEBP'), 8),
    _ => false,
  };
}

/// 단체방 type (lane 이 아닌 것).
const Set<String> talkOnlyTypes = {
  MessageTypes.participantState,
  MessageTypes.participantActivity,
  MessageTypes.messageRouteError,
  MessageTypes.aiProjectsListResult,
  MessageTypes.agentIconResult,
  MessageTypes.imageGetResult,
  MessageTypes.attachReady,
  MessageTypes.attachAck,
  MessageTypes.attachDone,
  MessageTypes.attachFailed,
  MessageTypes.attachCancelled,
  MessageTypes.attachThumbResult,
  MessageTypes.attachGetResult,
  MessageTypes.relayStep,
  MessageTypes.talkExchange,
  MessageTypes.browserState,
  MessageTypes.browserFrame,
  MessageTypes.browserControl,
  MessageTypes.browserCredentialRequest,
  MessageTypes.browserCredentialUpdate,
  MessageTypes.browserCredentialApprovals,
};

/// 단체방 이벤트 디코더. 단체방·lane 형식이 아니면 null(그러면 §10·§11 디코더가 본다).
/// 구분: 단체방 전용 type, `room.state{kind:"ai_group"}`, `groupId`(lane), `routing`(단체방
/// `message.user`), `groupMessageId`(단체방 `message.delivery`).
TalkPayload? decodeTalkPayload(Envelope e) {
  final decoded = decodeTalkFrame(e.type, e.payload);
  if (decoded != null &&
      e.roomId != null &&
      decoded.roomId != null &&
      e.roomId != decoded.roomId) {
    throw const ProtocolException.invalid('envelope roomId differs from payload');
  }
  return decoded;
}

/// type + payload 만으로 푼다(기록 안의 이벤트도 같은 규칙). 단체방 형식이 아니면 null.
TalkPayload? decodeTalkFrame(String type, Map<String, Object?> p) =>
    // 작업·스케줄(§13). 같은 이름의 §11 이벤트는 `approval.resolved` 하나이며 형식으로 나눈다.
    decodeOrchFrame(type, p) ??
    _decodeAttachFrame(type, p) ??
    _decodeBrowserFrame(type, p) ??
    _decodeGroupFrame(type, p);

TalkPayload? _decodeGroupFrame(String type, Map<String, Object?> p) => switch (type) {
  MessageTypes.participantState => TalkParticipantState.fromPayload(p),
  MessageTypes.participantActivity => TalkParticipantActivity.fromPayload(p),
  MessageTypes.messageRouteError => TalkRouteErrorEvent.fromPayload(p),
  MessageTypes.aiProjectsListResult => TalkProjectList.fromPayload(p),
  MessageTypes.agentIconResult => TalkIconResult.fromPayload(p),
  MessageTypes.imageGetResult => TalkImageResult.fromPayload(p),
  MessageTypes.relayStep => TalkRelayStep.fromPayload(p),
  MessageTypes.talkExchange => TalkExchange.fromPayload(p),
  MessageTypes.historyPageResult when TalkHistoryWire.isGroupPage(p) =>
    TalkHistoryPage.fromPayload(p),
  MessageTypes.roomState when p['kind'] == 'ai_group' => TalkGroupState.fromPayload(p),
  _ when p.containsKey('groupId') && TalkLaneEvent.laneTypes.contains(type) =>
    TalkLaneEvent.fromEnvelope(type, p),
  MessageTypes.messageUser when p.containsKey('routing') => TalkUserMessage.fromPayload(p),
  MessageTypes.messageDelivery when p.containsKey('groupMessageId') =>
    TalkDelivery.fromPayload(p),
  _ => null,
};

// ---------------------------------------------------------------- client -> server

/// 단체방 명령 (§12.2). envelope `roomId` 는 비우고 payload 에만 단체방 ID 를 넣는다. **lane ID·
/// 경로를 넣을 방법이 없다**(에이전트는 `agentId`, 폴더는 프로젝트 이름).
abstract final class TalkCommands {
  static Envelope _cmd(String type, Map<String, Object?> payload, {String? crid}) =>
      Envelope.command(type: type, payload: payload, clientRequestId: crid);

  static void _id(String what, String v) {
    if (!isProtocolId(v)) {
      throw ProtocolException.invalid('$what must be a protocol identifier');
    }
  }

  static void _proj(String? p) {
    if (p != null && !isValidProjectName(p)) {
      throw const ProtocolException.invalid('project name is not allowed');
    }
  }

  static Envelope groupCreate(String name) {
    if (!isValidName(name) || utf8ByteLength(name) > TalkLimits.maxNameBytes) {
      throw const ProtocolException.invalid('group name is not allowed');
    }
    return _cmd(MessageTypes.groupCreate, {'name': name});
  }

  static Envelope invite(String roomId, String profileId) {
    _id('roomId', roomId);
    _id('profileId', profileId);
    return _cmd(MessageTypes.groupInvite, {'roomId': roomId, 'profileId': profileId});
  }

  static Envelope remove(String roomId, String agentId) {
    _id('roomId', roomId);
    _id('agentId', agentId);
    return _cmd(MessageTypes.groupRemove, {'roomId': roomId, 'agentId': agentId});
  }

  static Envelope start(String roomId, String agentId, {String? project}) {
    _id('roomId', roomId);
    _id('agentId', agentId);
    _proj(project);
    return _cmd(MessageTypes.participantStart, {
      'roomId': roomId,
      'agentId': agentId,
      'project': ?project,
    });
  }

  static Envelope stop(String roomId, String agentId, {String? project}) {
    _id('roomId', roomId);
    _id('agentId', agentId);
    _proj(project);
    return _cmd(MessageTypes.participantStop, {
      'roomId': roomId,
      'agentId': agentId,
      'project': ?project,
    });
  }

  /// 같은 폴더 순서 대기를 풀고 그 에이전트에게 지금 보낸다(§12.2 `participant.next`).
  /// [groupMessageId] 가 있으면 그 메시지 하나만 지금 그 에이전트에게 쓴다(작업 중이어도, "바로
  /// 전달"). Bridge 가 `ai.sendnow.v1` 을 알릴 때만 넣는다(옛 Bridge 는 그 필드를 거절한다).
  static Envelope next(String roomId, String agentId, {String? project, String? groupMessageId}) {
    _id('roomId', roomId);
    _id('agentId', agentId);
    _proj(project);
    if (groupMessageId != null) _id('groupMessageId', groupMessageId);
    return _cmd(MessageTypes.participantNext, {
      'roomId': roomId,
      'agentId': agentId,
      'project': ?project,
      'groupMessageId': ?groupMessageId,
    });
  }

  /// 이 방의 현재 메시지에서 에이전트끼리 대화(`say_to`)를 멈춘다(§12.2 `talk.stop_exchange`).
  static Envelope stopExchange(String roomId) {
    _id('roomId', roomId);
    return _cmd(MessageTypes.talkStopExchange, {'roomId': roomId});
  }

  /// 이 방 lane 들의 도구 목록(`participant.activity`)을 받겠다(§12.2 `activity.watch`, 답은
  /// `room.state`). Bridge 가 `ai.activity.v1` 을 알릴 때만 보낸다. [browser] 는 에이전트 브라우저 상태
  /// (`browser.state`, §13.10)도 받겠다는 뜻이며 Bridge 가 `browser.view.v1` 을 알릴 때만 켠다.
  static Envelope activityWatch(String roomId, {bool browser = false}) {
    _id('roomId', roomId);
    return _cmd(MessageTypes.activityWatch, {'roomId': roomId, if (browser) 'browser': true});
  }

  /// 수동 한도 표시(`limited_manual`). [until] 은 켤 때만, [now] 보다 뒤이고 30일 이내.
  static Envelope limited(
    String roomId,
    String agentId, {
    required bool on,
    DateTime? until,
    required DateTime now,
  }) {
    _id('roomId', roomId);
    _id('agentId', agentId);
    if (until != null) {
      if (!on) throw const ProtocolException.invalid('until only when on');
      if (!until.isAfter(now) || until.isAfter(now.add(TalkLimits.maxLimitedFor))) {
        throw const ProtocolException.invalid('until must be within 30 days');
      }
    }
    return _cmd(MessageTypes.participantLimited, {
      'roomId': roomId,
      'agentId': agentId,
      'on': on,
      if (until != null) 'until': formatRfc3339(until.toUtc()),
    });
  }

  /// 원문을 그대로 보낸다. 토큰 해석은 서버가 한다. [attachments] 는 이 기기가 올린 uploadId
  /// (1..10, 순서대로, attachments.md §3.1). 첨부가 있으면 글은 비어도 된다(`"text": ""`).
  static Envelope send(
    String roomId,
    String text, {
    String? clientRequestId,
    List<String> attachments = const [],
  }) {
    _id('roomId', roomId);
    final n = utf8ByteLength(text);
    if ((n == 0 && attachments.isEmpty) || n > TalkLimits.maxSendTextBytes) {
      throw const ProtocolException.invalid('text must be 1 B..16 KiB');
    }
    if (attachments.isNotEmpty && n > TalkAttachLimits.maxTextWithAttachmentsBytes) {
      throw const ProtocolException.tooLarge('text with attachments must be at most 12 KiB');
    }
    if (attachments.length > TalkAttachLimits.maxPerMessage ||
        attachments.toSet().length != attachments.length) {
      throw const ProtocolException.invalid('attachments must be 1..10 distinct ids');
    }
    for (final a in attachments) {
      _id('attachments[]', a);
    }
    return _cmd(MessageTypes.messageSend, {
      'roomId': roomId,
      'text': text,
      if (attachments.isNotEmpty) 'attachments': attachments,
    }, crid: clientRequestId);
  }

  static Envelope projectsList(String roomId) {
    _id('roomId', roomId);
    return _cmd(MessageTypes.aiProjectsList, {'roomId': roomId});
  }

  /// 단체방 기록 한 페이지(형식은 [TalkHistoryWire] 한 곳).
  static Envelope historyPage(String roomId, {int? beforeSeq, int limit = TalkHistoryWire.maxLimit}) =>
      TalkHistoryWire.request(roomId, beforeSeq: beforeSeq, limit: limit);

  static Envelope agentIcon(String roomId, String agentId, String iconId) {
    _id('roomId', roomId);
    _id('agentId', agentId);
    if (!talkIconIdPattern.hasMatch(iconId)) {
      throw const ProtocolException.invalid('iconId must be sha256 hex');
    }
    return _cmd(MessageTypes.agentIcon, {
      'roomId': roomId,
      'agentId': agentId,
      'iconId': iconId,
    });
  }

  /// 에이전트 이미지의 한 조각(§12.2 `image.get`).
  static Envelope imageGet(String roomId, String imageId, {int part = 0}) {
    _id('roomId', roomId);
    _id('imageId', imageId);
    if (part < 0 || part >= TalkLimits.maxImageParts) {
      throw const ProtocolException.invalid('image part out of range');
    }
    return _cmd(MessageTypes.imageGet, {
      'roomId': roomId,
      'imageId': imageId,
      if (part != 0) 'part': part,
    });
  }

  /// 화면 모드 키 하나를 **고른 한 에이전트**에게(설계 §7).
  static Envelope key(String roomId, String agentId, AiKey key, {String? project}) {
    _id('roomId', roomId);
    _id('agentId', agentId);
    _proj(project);
    return _cmd(MessageTypes.messageKey, {
      'roomId': roomId,
      'agentId': agentId,
      'project': ?project,
      'key': key.wire,
    });
  }
}

/// 단체방 `message.send{secret:true}` 프레임 ([AiSecretSendFrame] 과 같은 규칙).
abstract final class TalkSecretSendFrame {
  static ({String frame, String clientRequestId}) encode({
    required String roomId,
    required String value,
  }) => AiSecretSendFrame.encode(roomId: roomId, value: value);
}
