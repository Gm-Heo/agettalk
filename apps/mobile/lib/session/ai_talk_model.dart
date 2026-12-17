/// AI Talk 단체방의 화면 모델 (설계 ai-talk-group §3~§7, PROTOCOL.md §12). 메모리에만 있다.
///
/// - [TalkParticipant]: 참가 에이전트 하나(`participant.state` 의 마지막 값 + 휴대폰이 그리는
///   typing 상태). `laneId` 는 이벤트를 묶는 데만 쓰며 화면에 보이지 않는다.
/// - [TalkItem]: 타임라인 항목. [TalkMessage](사용자·에이전트·시스템), [TalkRouteErrorItem]
///   (비영속, 아무것도 보내지 않은 메시지), [TalkGapItem](끊김).
///
/// 원격 텍스트는 데이터다: 이 모델은 그 내용으로 명령·라우팅을 만들지 않으며 어떤 `toString` 도
/// 본문을 보여 주지 않는다.
library;

import 'dart:typed_data';

import '../protocol/ai_talk.dart';
import '../protocol/approve_v1.dart' show BrowserRememberScope;
import '../protocol/json_guard.dart';
import '../protocol/rooms.dart' show ApprovalChallenge;
import 'ai_room_model.dart' show AiDelivery, AiOutputItem;
import 'pending_reply.dart';

abstract final class TalkModelLimits {
  /// 타임라인 항목 수. 넘으면 오래된 것부터 버린다.
  static const int maxItems = 500;

  /// 아이콘 캐시 항목 수(sha256 으로 찾는다).
  static const int maxIcons = 32;

  /// 받은 에이전트 이미지의 메모리 캐시(설계 §6.3): 12장·32 MiB, 오래 안 본 것부터 버린다.
  static const int maxImages = 12;
  static const int maxImageCacheBytes = 32 * 1024 * 1024;

  /// 동시에 받는 이미지 수와 기다리는 줄.
  static const int maxImageFetches = 2;
  static const int maxImageQueue = 32;

  /// 참가자 줄(lane) 수. daemon 은 저장 lane 63개까지 둔다(§12.2 한도).
  static const int maxLanes = 64;
}

/// `adapterKind` 의 기본 preset ID ([talkPresetIconIds] 중 하나, 화면의 `presetIcons` 와 같은 ID).
String talkDefaultPresetId(TalkAdapterKind k) => switch (k) {
  TalkAdapterKind.claude => 'preset:claude',
  TalkAdapterKind.codex => 'preset:codex',
  TalkAdapterKind.gemini => 'preset:gemini',
  TalkAdapterKind.generic || TalkAdapterKind.unknown => 'preset:generic',
};

/// 참가자 한 줄의 주소: agentId + 프로젝트(null = root 폴더). daemon 은 `participant.state` 를
/// lane 마다 하나 보낸다(lane 이 없는 에이전트는 project 없는 한 줄). 명령도 이 둘로 lane 을 고른다.
typedef TalkLaneKey = (String agentId, String? project);

/// 에이전트 대표 상태를 고르는 순위(작을수록 앞). 칩 하나가 에이전트의 여러 lane 을 대표할 때 쓴다:
/// 가장 활발한 lane, 같으면 가장 최근에 바뀐 lane([TalkParticipant.touched]).
int talkStateRank(TalkAgentState s) => switch (s) {
  TalkAgentState.running => 0,
  TalkAgentState.starting => 1,
  TalkAgentState.loginNeeded || TalkAgentState.limited => 2,
  TalkAgentState.limitedManual => 3,
  TalkAgentState.idle => 4,
  TalkAgentState.error => 5,
  TalkAgentState.needsReapproval => 6,
  TalkAgentState.offline => 7,
  TalkAgentState.installed => 8,
  TalkAgentState.unknown => 9,
};

/// lane 이 실행 중(메시지를 받을 수 있음)인 상태. daemon 은 active lane 에만 이 상태를 보낸다.
bool talkLaneRunning(TalkAgentState s) => const {
  TalkAgentState.idle,
  TalkAgentState.running,
  TalkAgentState.loginNeeded,
  TalkAgentState.limited,
  TalkAgentState.limitedManual,
}.contains(s);

/// lane 이 멈췄다(꺼짐·오류·재승인 필요·lane 없음): 보내도 답이 오지 않는다. `idle`·`no_reply`·추정
/// 상태는 추정일 뿐이라 멈춘 것이 아니다.
bool talkLaneStopped(TalkAgentState s) => const {
  TalkAgentState.offline,
  TalkAgentState.error,
  TalkAgentState.installed,
  TalkAgentState.needsReapproval,
}.contains(s);

/// 참가자 한 줄: 에이전트의 lane 하나(또는 lane 이 없는 에이전트). [key] 로 찾는다.
class TalkParticipant {
  TalkParticipant(TalkParticipantState s) : agentId = s.agentId, _s = s;

  final String agentId;
  TalkParticipantState _s;
  TalkParticipantState get last => _s;

  /// 이 줄의 주소(agentId, project).
  TalkLaneKey get key => (agentId, _s.project);

  /// lane 이 있는 줄(`laneId` 가 있음). 없으면 에이전트 전체를 나타내는 한 줄.
  bool get hasLane => _s.laneId != null;

  /// 마지막으로 바뀐 순번(대표 lane 고르기용, 컨트롤러가 매긴다).
  int touched = 0;

  /// `@` 이름. 없으면 ''(라우팅·자동완성에서 빠진다, [hasHandle]).
  String get handle => _s.handle ?? '';
  bool get hasHandle => _s.handle != null;

  /// 표시 이름. 없으면 `@handle`, 그것도 없으면 고정 문구.
  String get name => _s.name ?? (_s.handle == null ? '에이전트' : '@${_s.handle}');
  TalkAdapterKind get adapterKind => _s.adapterKind;
  TalkAgentState get state => _s.state;
  DateTime get since => _s.since;
  String? get iconId => _s.iconId;
  int? get iconRev => _s.iconRev;

  Duration? _elapsedAtReceipt;
  Duration _receivedAt = Duration.zero;

  /// 상태를 받았을 때 [since] 뒤로 흐른 시간([sinceStart] = Bridge 가 보낸 시각 - `since`, 둘 다
  /// Bridge 시계라 휴대폰 시계와 비교하지 않는다). [now] 는 휴대폰 단조 시계.
  void noteElapsed(Duration sinceStart, Duration now) {
    _elapsedAtReceipt = sinceStart.isNegative ? null : sinceStart;
    _receivedAt = now;
  }

  /// 지금 상태가 이어진 시간. 알 수 없으면 null(틀린 숫자를 보이지 않는다).
  Duration? elapsed(Duration now) {
    final base = _elapsedAtReceipt;
    return base == null ? null : base + (now - _receivedAt);
  }

  // ---- 진행 중인 작업(`participant.activity`, 이 연결에서 받은 것만)

  /// 이번 턴의 도구 호출(오래된 것부터, 원격 텍스트). 잠금·연결 끊김·lane 멈춤에 지운다.
  List<TalkToolItem> tools = const [];

  /// 목록에서 빠진 이번 턴의 앞 호출 수.
  int toolsEarlier = 0;

  DateTime? _toolsSentAt;
  Duration _toolsReceivedAt = Duration.zero;

  /// 목록을 통째로 바꾼다. [sentAt] 은 Bridge 가 보낸 시각(envelope), [now] 는 휴대폰 단조 시계.
  void noteTools(TalkParticipantActivity a, DateTime sentAt, Duration now) {
    tools = a.items;
    toolsEarlier = a.earlier;
    _toolsSentAt = sentAt;
    _toolsReceivedAt = now;
  }

  void clearTools() {
    tools = const [];
    toolsEarlier = 0;
    _toolsSentAt = null;
  }

  /// 실행 중인 호출이 이어진 시간(Bridge 시계끼리만 비교한다). 끝난 것은 `ms`. 모르면 null.
  Duration? toolElapsed(TalkToolItem i, Duration now) {
    if (i.state != TalkToolState.running) {
      final ms = i.ms;
      return ms == null ? null : Duration(milliseconds: ms);
    }
    final sent = _toolsSentAt;
    if (sent == null) return null;
    final base = sent.difference(i.startedAt);
    return base.isNegative ? null : base + (now - _toolsReceivedAt);
  }

  /// 접힌 줄에 보일 호출: 실행 중인 마지막 것, 없으면 마지막 것.
  TalkToolItem? get currentTool {
    for (final i in tools.reversed) {
      if (i.state == TalkToolState.running) return i;
    }
    return tools.isEmpty ? null : tools.last;
  }

  /// 서버가 알린 preset(알려진 ID 만). 없으면 null.
  String? get iconPreset => _s.iconPreset;

  /// 사용자 PNG 를 못 그릴 때 쓸 preset: 서버의 preset, 없으면 `adapterKind` 기본값.
  String get presetId => _s.iconPreset ?? talkDefaultPresetId(_s.adapterKind);
  String? get project => _s.project;
  String? get reason => _s.reason;
  String? get waitingFor => _s.waitingFor;

  /// 추정 근거 한 줄(데이터, 잠금 때 지운다).
  String? excerpt;

  /// 내부용 lane ID. **화면·명령에 쓰지 않는다.**
  String? get laneId => _s.laneId;

  /// 추정 상태(`login_needed?`, `limited?`): 화면에 "추정"을 붙인다.
  bool get estimated => _s.state.estimated;

  /// 사용자가 켠 한도 표시(무멘션·`@all` 에서 빠짐, `@직접` 은 전달).
  bool get manualLimited => _s.state == TalkAgentState.limitedManual;

  /// 순서 대기 중(설계 §6). typing 점 대신 이유를 보인다.
  /// `waitingFor` 가 없는 `waiting_for` 는 대기로 보지 않는다(실행 중·대기열로 그림, 대기 문구 없음).
  bool get waiting => _s.reason == 'waiting_for' && _s.waitingFor != null;

  /// 이 기기가 보낸 manual limited 의 `until`(서버는 돌려주지 않는다, 표시용).
  DateTime? manualUntil;

  /// 보낸 뒤 답을 기다리는 말풍선(클라이언트 전용, [PendingReply]). 타임라인은 이것을 그린다.
  PendingReply? pendingReply;

  // ---- typing (설계 §5.4, 클라이언트 렌더링, 영속 안 함). 목록 한 줄의 "입력 중"에 쓴다.

  /// 메시지가 이 에이전트에 `queued`/`sent` 된 뒤 아직 출력이 없다.
  bool awaitingOutput = false;

  /// 마지막 전달 상태가 `queued` 였다.
  bool deliveryQueued = false;

  /// 점 세 개를 그린다: 전달 뒤 출력 전이고, lane 이 `running` 이거나 전달이 `queued` 이며,
  /// 끝 상태(`idle`·`no_reply`·`limited*`·`error`·`offline`)가 오지 않았고, 순서 대기가 아님.
  /// 끝 상태가 "온 것"은 [apply] 가 [awaitingOutput] 을 지워 반영한다. 전달 전부터 쉬던(`idle`) lane 에
  /// `queued` 로 넣은 경우는 그 lane 이 곧 시작하므로 점을 그린다(나머지 끝 상태에서는 그리지 않는다).
  bool get typing =>
      awaitingOutput &&
      !waiting &&
      (state == TalkAgentState.running ||
          (deliveryQueued && (state == TalkAgentState.idle || !state.endsTyping))) &&
      _s.reason != 'no_reply';

  /// 이 휴대폰이 "실행 중"에서 끝나는 것을 본 턴의 끝 시각(Bridge 의 `since`). 그런 것을 보지 못했거나
  /// 그 뒤에 상태가 달라졌으면 null: 모르는 끝 시각은 보이지 않는다.
  DateTime? endedAt;

  void apply(TalkParticipantState s) {
    final idle = s.state == TalkAgentState.idle && s.reason != 'no_reply';
    if (idle && _s.state == TalkAgentState.running) {
      endedAt = s.since;
    } else if (!idle || _s.state != TalkAgentState.idle || _s.since != s.since) {
      endedAt = null;
    }
    // lane 이 멈췄거나 바뀌었다: 그 lane 의 작업 목록은 끝났다.
    if (talkLaneStopped(s.state) || s.state == TalkAgentState.starting || s.laneId != _s.laneId) {
      clearTools();
    }
    _s = s;
    excerpt = s.excerpt;
    if (s.state != TalkAgentState.limitedManual) manualUntil = null;
    if (s.state.endsTyping || s.reason == 'no_reply') {
      awaitingOutput = false;
      deliveryQueued = false;
    }
  }

  @override
  String toString() => 'TalkParticipant($agentId, ${state.wire})';
}

sealed class TalkItem {
  TalkItem();

  /// 기록의 seq(영속 이벤트에서 온 항목). 로컬·비영속 항목은 null.
  int? seq;

  /// 받은(또는 만든) 시각. 표시용.
  DateTime? at;
}

enum TalkSender { user, agent, system }

/// 타임라인 메시지. [sender] 에 따라 쓰는 필드가 다르다.
class TalkMessage extends TalkItem {
  /// 사용자 메시지(이 기기 또는 다른 기기).
  TalkMessage.user({
    required String this.clientRequestId,
    required this.mine,
    required this._text,
    required this.secret,
    this.messageId,
    this.state = AiDelivery.sending,
  }) : sender = TalkSender.user,
       agentId = null,
       project = null,
       output = null,
       laneId = null,
       code = null,
       detail = null;

  /// 에이전트 출력(말풍선 하나 = lane 의 출력 블록 하나).
  TalkMessage.agent({
    required String this.agentId,
    required String this.laneId,
    required AiOutputItem this.output,
    this.project,
    this.turnMessageId,
  }) : sender = TalkSender.agent,
       clientRequestId = null,
       mine = false,
       secret = false,
       _text = null,
       state = AiDelivery.sent,
       code = null,
       detail = null;

  /// 시스템 안내. [code] 는 고정 문자열이며 화면이 문구로 바꾼다.
  TalkMessage.system(String this.code, {this.agentId, this.detail})
    : sender = TalkSender.system,
      clientRequestId = null,
      mine = false,
      secret = false,
      _text = null,
      state = AiDelivery.sent,
      project = null,
      output = null,
      laneId = null;

  final TalkSender sender;

  // ---- user
  final String? clientRequestId;
  final bool mine;
  final bool secret;
  String? _text;
  String? get text => _text;
  String? messageId;
  AiDelivery state;
  String? reason;
  bool linkLost = false;
  bool duplicate = false;

  /// 사용자가 "재시도"로 같은 글을 새로 보냈다(메시지 전체). 새 보내기는 새 항목이다.
  bool retried = false;

  /// 에이전트별 "재시도"로 그 에이전트에게만 새로 보냈다(agentId).
  final Set<String> retriedAgents = {};

  /// 휴대폰 첨부(attachments.md §6.2). 없으면 빈 목록. 재시도는 이 id 들을 다시 보낸다.
  List<TalkAttachmentView> attachments = const [];

  /// 서버가 정한 대상(agentId)과 기록한 토큰.
  List<String> targets = const [];
  List<String> tokens = const [];

  /// 이 메시지가 간 프로젝트(`#이름` 토큰, 하나뿐). 없으면 root 폴더. daemon 은 이 토큰 말고는
  /// 프로젝트를 알리지 않는다(§12.3 `message.user`). 대상마다 그 (agentId, 이 프로젝트) lane 이 받는다.
  String? get routedProject {
    for (final t in tokens) {
      if (t.startsWith('#') && t.length > 1) return t.substring(1);
    }
    return null;
  }

  /// 에이전트별 전달 상태(`message.delivery`).
  final Map<String, AiDelivery> perAgent = {};

  /// 에이전트별 전달 상태 중 이어 답하기에서 새 메시지로 취소된 것(`superseded`)을 뺀 것. 취소는
  /// 실패가 아니다(그 에이전트는 다음 차례에 그 내용을 지난 대화로 받는다).
  Map<String, AiDelivery> get deliveries => {
    for (final e in perAgent.entries)
      if (relayStateOf(e.key) != TalkRelayState.superseded) e.key: e.value,
  };

  // ---- 이어 답하기(설계 §6.1, `routing.relay:true`)

  /// 대상이 [targets] 순서로 한 번에 하나씩 받는다.
  bool relay = false;

  // ---- 에이전트끼리 대화(설계 §6.2, `say_to`)

  /// 이 메시지의 에이전트끼리 대화 상태(`talk.exchange`). 없으면 대화 없음.
  TalkExchangeState? exchange;

  /// 받은 `say_to` 수(`talk.exchange.used`).
  int exchangeUsed = 0;

  /// 답을 기다리는 물음: 물은 에이전트 → 물은 상대(`message.agent{to}` 로 안다).
  final Map<String, String> openAsks = {};

  /// 지금 차례인 에이전트가 일으킨 단계(`relay.step{by}`): 일으킨 에이전트, 받는 에이전트, 되돌림인지.
  /// 이 단계들은 [relaySteps] 를 바꾸지 않는다(사용자 메시지의 차례·기다림과 따로).
  ({String by, String agent, bool answer})? agentTurn;

  /// 에이전트별 단계(`relay.step`·`message.delivery{superseded}`). 없으면 아직 차례 전.
  final Map<String, TalkRelayStepInfo> relaySteps = {};

  TalkRelayState relayStateOf(String agentId) =>
      relaySteps[agentId]?.state ?? TalkRelayState.pending;

  /// 지금 차례인 에이전트: `turn` 단계, 없으면 [targets] 순서로 아직 끝나지 않은 첫 단계(차례가 막
  /// 넘어가는 사이). 모두 끝났으면 null.
  String? get relayCurrent {
    if (!relay) return null;
    for (final t in targets) {
      if (relayStateOf(t) == TalkRelayState.turn) return t;
    }
    for (final t in targets) {
      if (relayStateOf(t) == TalkRelayState.pending) return t;
    }
    return null;
  }

  AiDelivery get shownState => linkLost && !state.isTerminal ? AiDelivery.deliveryUnknown : state;

  // ---- agent
  final String? agentId;

  /// 내부용(화면 모드 보기·카드 묶기). 보이지 않는다.
  final String? laneId;
  final String? project;
  final AiOutputItem? output;

  /// 이 출력 앞에 전달된 단체방 메시지(순서 표시일 뿐, "답"이라는 주장이 아니다).
  String? turnMessageId;

  /// 스케줄 실행의 출력(작은 배지). 그 실행의 `task.state{from:"schedule"}`·`schedule.occurrence` 로
  /// 휴대폰이 붙인 표시이며 서버가 출력마다 알리는 것이 아니다.
  TalkScheduleTag? scheduled;

  /// MCP `send_message` 로 올린 글(`message.agent`). 데이터일 뿐이다.
  bool viaMcp = false;

  /// MCP `say_to` 의 물음이면 물은 상대 agentId(`message.agent.to`, 설계 §6.2). 데이터일 뿐이다.
  String? askTo;

  /// `message.agent.taskId`(있을 때).
  String? taskId;

  /// MCP `send_image` 로 올린 이미지(`message.image`, 설계 §6.3). 바이트는 없다: 화면이 필요할 때
  /// 컨트롤러로 받는다(`AiTalkController.imageOf`). 캡션은 [output] 의 텍스트(데이터)다.
  TalkAgentImage? image;

  // ---- system
  final String? code;
  final String? detail;

  /// 이어 답하기 건너뜀 안내(`relay.skipped`)의 다음 에이전트(agentId). 없으면 마지막 단계.
  String? relayNext;

  void redact() => _text = null;

  int get approxBytes =>
      96 +
      (_text == null ? 0 : utf8ByteLength(_text!)) +
      (output == null ? 0 : output!.approxBytes);

  @override
  String toString() => 'TalkMessage(${sender.name}, seq $seq)';
}

/// 말풍선의 첨부 하나(attachments.md §6.2). 보낸 직후에는 이 기기의 정보(로컬 썸네일), 기록·다른
/// 기기에서는 `message.user.attachments` 의 색인. 이름·경로는 원격 텍스트(데이터)다.
class TalkAttachmentView {
  TalkAttachmentView({
    required this.id,
    required this.kind,
    required this.name,
    required this.bytes,
    this.mime,
    this.path,
    this.width,
    this.height,
    this.durationMs,
    this.hasThumb = false,
    this.localThumb,
  });

  factory TalkAttachmentView.fromInfo(TalkAttachmentInfo i) => TalkAttachmentView(
    id: i.id,
    kind: i.kind,
    name: i.name,
    bytes: i.bytes,
    mime: i.mime,
    path: i.path,
    width: i.width,
    height: i.height,
    durationMs: i.durationMs,
    hasThumb: i.thumb,
  );

  /// attachmentId(= 올릴 때의 uploadId).
  final String id;
  final TalkAttachKind kind;
  String name;
  int bytes;
  String? mime;

  /// 방 폴더 기준 경로(`uploads/…`). 서버가 알리기 전(보낸 직후)에는 null.
  String? path;
  int? width;
  int? height;
  int? durationMs;

  /// `attach.thumb` 로 받을 수 있다.
  bool hasThumb;

  /// 이 기기가 만든 썸네일(보낸 직후, 메모리에만).
  Uint8List? localThumb;

  /// 서버의 색인으로 고친다(로컬 썸네일은 남긴다).
  void merge(TalkAttachmentInfo i) {
    name = i.name;
    bytes = i.bytes;
    mime = i.mime;
    path = i.path;
    width = i.width ?? width;
    height = i.height ?? height;
    durationMs = i.durationMs ?? durationMs;
    hasThumb = i.thumb;
  }

  @override
  String toString() => 'TalkAttachmentView($id, ${kind.wire})';
}

/// 이어 답하기 한 단계의 상태(휴대폰 쪽). [pending] 은 아직 차례 전(이벤트 없음).
enum TalkRelayState {
  pending,
  turn,
  done,
  skipped,

  /// 새 메시지가 와서 아직 쓰지 않은 이 단계를 취소했다(`message.delivery{failed, superseded}`).
  superseded;

  bool get finished => this == done || this == skipped || this == superseded;
}

/// 메시지 하나의 에이전트 하나에 대한 이어 답하기 단계. 텍스트는 없다(ID·개수만).
class TalkRelayStepInfo {
  TalkRelayState state = TalkRelayState.pending;

  /// `skipped` 의 이유(`relay.step.reason`).
  String? reason;

  /// `turn` 에서 함께 받은 것(그 뒤 `done`·`skipped` 에도 남긴다: 답 말풍선의 표시).
  TalkRelayed? relayed;
  int? step;
  int? of;

  /// 예약(`by`·`depth`): 받아 두기만 한다.
  String? by;
  int depth = 0;

  /// 이 단계를 마지막으로 바꾼 영속 이벤트의 seq(기록이 더 새 상태를 덮지 않게).
  int? seq;
}

/// `message.route_error`: 서버가 라우팅하지 못해 **아무것도 보내지 않았다**. 비영속이며 사용자가
/// 고친 뒤 다시 보낸다(자동 재전송 없음).
class TalkRouteErrorItem extends TalkItem {
  TalkRouteErrorItem({
    required this.kind,
    required this.token,
    required this.choices,
    required this.text,
  });

  final TalkRouteErrorKind kind;

  /// 문제가 된 토큰(원격 텍스트).
  final String token;
  final List<String> choices;

  /// 보낸 원문(이 기기의 일반 메시지일 때만, 비밀이면 null). 고쳐 쓰기용.
  String? text;

  @override
  String toString() => 'TalkRouteErrorItem(${kind.wire})';
}

/// 스케줄 실행 출력 배지의 내용.
class TalkScheduleTag {
  const TalkScheduleTag({this.scheduleId, this.occurrence});
  final String? scheduleId;

  /// 명목 현지 시각 또는 occurrenceKey(원격 문자열, 표시용).
  final String? occurrence;
}

// ---------------------------------------------------------------- 작업·스케줄 (§13)

/// 작업·스케줄 서명 흐름 (approve-v1 `delegation.approve`·`schedule.approve`).
enum TalkSignStage {
  /// `task.approve`·`schedule.approve` 를 보냈다(challenge 대기).
  requesting,

  /// challenge 를 받고 카드와 대조했다. 화면이 보여 주고([TalkSignFlow.markShown]) 확인하면 서명한다.
  challenged,

  /// 키 저장소가 서명 중이다(생체·기기 인증).
  signing,

  /// `approval.sign` 을 보냈다.
  signSent,

  /// Bridge 가 받아들였다(`approval.resolved`·`schedule.card.update{approved}`).
  done,

  /// 서버가 거절했거나, challenge 가 카드와 맞지 않거나, 이 빌드가 이 종류에 서명하지 않는다.
  refused,

  /// 이 기기에서 서명하지 못했다(취소·실패·만료).
  signFailed,

  /// 연결 끊김·잠금으로 버렸다.
  voided;

  bool get inProgress =>
      this == requesting || this == challenged || this == signing || this == signSent;
}

class TalkSignFlow {
  TalkSignFlow({required this.requestCrid, this.clock});

  final Duration Function()? clock;
  String requestCrid;
  TalkSignStage stage = TalkSignStage.requesting;
  ApprovalChallenge? challenge;
  Duration? challengeReceivedAt;
  String? signRequestId;
  String? error;
  bool _shown = false;
  Duration? _shownAt;

  bool get shown => _shown;
  Duration? get shownAt => _shownAt;

  /// 서명 시트가 묶이는 값을 모두 보여 준 뒤 부른다(처음 한 번만 기록).
  void markShown() {
    if (challenge == null || _shown) return;
    _shown = true;
    _shownAt = clock?.call();
  }

  @override
  String toString() => 'TalkSignFlow(${stage.name})';
}

/// 서명 흐름·명령 대기를 가진 타임라인 항목(스케줄 카드·작업 카드).
mixin TalkSignable {
  TalkSignFlow? flow;

  /// 보낸 명령의 type(답 대기, 버튼을 막는다).
  String? pendingAction;

  /// 마지막 명령의 오류 코드(표시용).
  String? actionError;

  /// 이 항목을 마지막으로 바꾼 영속 이벤트의 seq(기록 페이지가 더 오래된 상태로 덮지 않게).
  int? lastSeq;
}

/// 스케줄 확인 카드(`schedule.card`) 하나와 그 뒤의 상태. 한 초안(draftId)마다 하나.
class TalkScheduleCardItem extends TalkItem with TalkSignable {
  TalkScheduleCardItem(this.card);

  /// 마지막 카드(다시 승인이면 새 카드로 바뀐다).
  TalkScheduleCard card;

  /// `approved` / `rejected` / `expired` (`schedule.card.update`). null 이면 아직 결정 전.
  String? outcome;
  String? scheduleId;
  String? decidedBy;

  /// 등록 뒤의 스케줄 상태(`schedule.state`).
  TalkScheduleState? schedule;

  String get draftId => card.draftId;

  /// 등록·거부 버튼을 보일 때: 결정 전 카드.
  bool get awaitingDecision => outcome == null;

  /// 이 카드가 가리키는 스케줄 ID(등록 뒤, 또는 다시 승인 카드면 draftId 자체).
  String? get effectiveScheduleId => scheduleId ?? (card.reapproval ? card.draftId : null);

  @override
  String toString() => 'TalkScheduleCardItem($draftId, ${outcome ?? card.state})';
}

/// 에이전트 확인 카드(`confirm.card`, §13.7) 하나와 그 끝(`confirm.card.update`). 카드마다 하나.
/// 답은 아무 권한도 주지 않는다(Bridge 는 실행을 통제하지 않는다).
class TalkConfirmCardItem extends TalkItem with TalkSignable {
  TalkConfirmCardItem(this.card);

  final TalkConfirmCard card;

  /// `pending` / `answered` / `expired` / `cancelled`.
  TalkConfirmState state = TalkConfirmState.pending;

  /// 서명된 답(`answered`).
  String? answer;

  /// 이 기기에서 고른 답(`confirm.answer` 를 보냈고 서명을 기다린다). challenge 대조에 쓴다.
  String? chosen;

  String get cardId => card.cardId;

  /// 서버가 알린 상태로 아직 답·만료·취소 전. 휴대폰 시계의 만료는 [answerableAt] 이 함께 본다.
  bool get awaitingAnswer => state == TalkConfirmState.pending;

  /// 휴대폰 시계로 본 만료(판단은 Bridge 가 한다; 지난 카드에는 답하지 않는다).
  bool expiredAt(DateTime now) => now.millisecondsSinceEpoch >= card.expiresAtMs;

  /// 답할 수 있다(답 버튼을 보일 때): 서버 상태가 `pending` 이고 휴대폰 시계로도 만료 전.
  bool answerableAt(DateTime now) => awaitingAnswer && !expiredAt(now);

  @override
  String toString() => 'TalkConfirmCardItem($cardId, ${state.wire})';
}

// ---------------------------------------------------------------- 에이전트 브라우저 (§13.9·§13.10)

/// 저장된 로그인 사용 요청 하나(`browser.credential.request`)와 그 끝. 타임라인에 넣지 않는다(비영속,
/// `sync.complete` 뒤 Bridge 가 다시 보낸다). 사용자 이름·비밀번호는 없다.
class TalkBrowserCredItem with TalkSignable {
  TalkBrowserCredItem(this.request);

  /// 마지막 요청(같은 requestId 로 다시 오면 바뀐다).
  TalkBrowserCredRequest request;

  /// `pending` / `approved` / `rejected` / `cancelled` (`browser.credential.update`).
  TalkBrowserCredState state = TalkBrowserCredState.pending;

  /// 이 기기에서 고른 기억 기간(`browser.credential.approve` 를 보냈다). challenge 대조에 쓴다.
  BrowserRememberScope? chosen;

  String get requestId => request.requestId;

  /// 아직 답하지 않은 요청(승인·거절 버튼을 보인다).
  bool get awaiting => state == TalkBrowserCredState.pending;

  @override
  String toString() => 'TalkBrowserCredItem($requestId, ${state.wire})';
}

/// 이 기기의 에이전트 브라우저 보기(하나만). 프레임은 메모리에만, 마지막 한 장만 둔다.
class TalkBrowserView {
  TalkBrowserView(this.agentId);

  final String agentId;

  /// `browser.view.open` 의 답(`browser.state`)을 받았다.
  bool opened = false;

  /// 마지막 프레임(보인 뒤 ack 한다).
  TalkBrowserFrame? frame;

  /// 마지막으로 받은 동작과 받은 때(단조 시계). 화면이 잠깐 보인다.
  TalkBrowserAction? action;
  Duration? actionAt;

  /// 이미 ack 한 프레임(같은 프레임을 두 번 ack 하지 않는다).
  int acked = 0;

  /// 보기 명령의 오류(표시용).
  String? error;

  /// 이 보기에 마지막으로 무엇(상태·프레임)이 온 때(단조 시계). Bridge 는 열린 보기에 몇 초마다 상태를
  /// 다시 보낸다.
  Duration heardAt = Duration.zero;

  /// [BrowserLimits.viewSilence] 동안 아무것도 오지 않았다: "연결 끊김", 지난 화면은 버렸다.
  bool stale = false;

  /// 이 기기가 직접 조작 중이다(`browser.control{active:true}` 를 받았다). 보기와 함께 끝난다.
  bool controlling = false;

  /// `browser.control.start` 를 보내고 답을 기다린다.
  bool controlStarting = false;

  /// 조작 시작·입력의 마지막 오류 코드(표시용).
  String? controlError;

  /// Bridge 가 조작을 끝낸 까닭(`idle`·`view`·`off`·`closed` 등, 표시용). 다시 시작하면 지운다.
  String? controlEnded;

  /// Bridge 가 거절한 글(에이전트가 작업 중·너무 빠름): 화면이 입력 칸에 돌려놓고 지운다. 메모리에만.
  String? unsentText;

  @override
  String toString() => 'TalkBrowserView($agentId, ${frame?.frameId})';
}

/// 작업 한 줄(`task.state`). 지시문은 없다(이벤트가 싣지 않음).
class TalkTaskItem extends TalkItem with TalkSignable {
  TalkTaskItem(TalkTaskState s) : last = s {
    apply(s);
  }

  TalkTaskState last;

  /// 지나온 상태(오래된 것부터, 최대 [maxHistory]).
  final List<(TalkTaskStateKind, String raw, String? reason, DateTime since)> history = [];
  static const int maxHistory = 16;

  /// 스케줄 실행 작업이면 그 배지 내용.
  TalkScheduleTag? scheduled;

  String get taskId => last.taskId;

  void apply(TalkTaskState s) {
    last = s;
    if (history.isEmpty || history.last.$2 != s.rawState || history.last.$3 != s.reason) {
      history.add((s.state, s.rawState, s.reason, s.since));
      while (history.length > maxHistory) {
        history.removeAt(0);
      }
    }
  }

  @override
  String toString() => 'TalkTaskItem($taskId, ${last.rawState})';
}

enum TalkGapKind {
  /// 기록 일부를 받지 못했다(snapshot·epoch 변경·해석 못 한 기록).
  history,

  /// 출력 일부가 버려졌다(`stream.gap{output_limit}`).
  output,

  /// 앱 잠금으로 이 기기의 대화를 지웠다.
  locked,
}

class TalkGapItem extends TalkItem {
  TalkGapItem(this.kind, {this.agentId});
  final TalkGapKind kind;
  final String? agentId;

  @override
  String toString() => 'TalkGapItem(${kind.name})';
}
