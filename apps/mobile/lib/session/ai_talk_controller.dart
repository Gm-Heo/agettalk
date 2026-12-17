/// AI Talk 단체방 상태 기계 (설계 ai-talk-group, PROTOCOL.md §12, capability `ai.group.v1`).
/// [RoomRepository] 가 연결·이벤트·잠금을 넘겨 준다. 화면은 이 클래스의 값과 동작 메서드만 쓴다.
///
/// 규칙 요약:
/// - **동기화**: 단체방·lane 의 영속 이벤트는 AI 방과 같은 Bridge seq 공간에 있다. 재개 지점과
///   중복 제거는 [AiRoomsController.sync] 하나를 함께 쓴다([SyncCursor.accept] 는 이벤트마다 한 번).
///   타임라인은 seq 순서로 끼워 넣는다(seq 없는 로컬·비영속 항목은 끝에).
/// - **lane 이벤트**: 출력(`message.output`/`delta`)은 이 컨트롤러가 에이전트마다 독립된 말풍선으로
///   그린다(lane 마다 열린 delta 하나). 승인·화면·세션 이벤트는 AI 방 컨트롤러로 넘긴다
///   ([AiRoomsController.handleLane]): 감지 카드·서명 흐름은 검증된 그 코드를 그대로 쓴다.
/// - **typing**: 순수 클라이언트 표시(영속 안 함, replay 로 되살리지 않음). live 의
///   `message.delivery{queued|sent}` 로 켜고 첫 출력·`idle`·`no_reply`·`limited*`·`error`·`offline`
///   에서 끈다([TalkParticipant.typing]). 목록 한 줄의 "입력 중"에만 쓴다.
/// - **답 기다림**: 타임라인의 기다림 말풍선([TalkParticipant.pendingReply], [PendingReply]). 보내는
///   즉시 대상 줄마다 켜고, 그 뒤의 다음 출력·멈춤·감지 카드·실패에서 끈다.
/// - **이어 답하기**(설계 §6.1): `routing.relay:true` 메시지는 대상이 `targets` 순서로 한 번에 하나씩
///   받는다. `relay.step`(영속)·`message.delivery{superseded}` 를 메시지의 단계([TalkRelayStepInfo])로
///   두고, 지금 차례 줄만 점 세 개, 나머지는 "n번째 대기"([relayWaitOf]). 건너뛴 단계는 안내 한 줄.
/// - **route_error**: 아무것도 보내지 않았다. 이 기기의 그 메시지를 타임라인에서 빼고 고칠 수 있는
///   카드(비영속)로 바꾼다. 자동으로 다시 보내지 않는다.
/// - **아이콘**: `iconId`·`iconRev` 가 바뀔 때만 `agent.icon` 을 요청하고 sha256 으로 캐시한다.
///   받은 바이트는 크기·PNG 시그니처·sha256 만 확인한다(디코딩은 화면이, 실패하면 preset).
/// - **기록**: `sync.snapshot` 의 단체방 항목(최근 병합 기록)으로 타임라인을 바꾸고, 더 오래된 것은
///   [loadOlder](`history.page`, 형식은 `protocol/ai_talk_history.dart` 한 곳)로 받아 seq 순서로 합친다
///   (중복 제거, typing·카드에 영향 없음). 끊김 표시는 기록이 손상·해석 불가를 알릴 때만.
/// - lane ID 는 내부에서만 쓴다: 화면에 보이지 않고 명령에 넣지 않는다(명령은 `agentId`·프로젝트).
/// - 로그를 남기지 않는다. 원격 텍스트(출력·excerpt·이름)로 명령·라우팅을 만들지 않는다(T66·T68).
library;

import 'dart:async';
import 'dart:collection';
import 'dart:typed_data';

import '../protocol/ai_rooms.dart';
import '../protocol/ai_talk.dart';
import '../protocol/ai_talk_routing.dart';
import '../protocol/approve_v1.dart';
import '../protocol/envelope.dart';
import '../protocol/incoming_event.dart';
import '../protocol/message_types.dart';
import '../protocol/rooms.dart'
    show ApprovalChallenge, BrowserChallengeLimits, ChallengeKind, OrchChallengeLimits, RoomCommands;
import '../security/approval_key.dart';
import '../security/security_exception.dart';
import 'ai_room_model.dart';
import 'ai_rooms_controller.dart' show AiLink, AiTimerFactory;
import 'ai_talk_model.dart';
import 'pending_reply.dart';
import 'secret_input.dart';
import 'sync_client.dart';
import 'talk_auto_start.dart';
import 'talk_uploads.dart';

part 'ai_talk_orch.dart';
part 'ai_talk_attach.dart';
part 'ai_talk_browser.dart';

class _TalkPending {
  const _TalkPending(this.type, [this.ref]);
  final String type;
  final Object? ref;
}

/// lane 이벤트를 AI 방 컨트롤러로 넘기는 통로 (seq 는 이미 받아들였다).
typedef TalkLaneForward = void Function(AiPayload p, {String? crid, int? seq});

/// AI 채팅방 **하나**의 상태 기계. 방마다 하나씩 [AiTalkHub] 가 만들고 이벤트를 나눠 준다
/// ([roomId] 는 바뀌지 않는다).
class AiTalkController {
  AiTalkController({
    required this.roomId,
    required this._sync,
    required this._now,
    TalkLaneForward? forwardLane,
    ApprovalKeyStore? approvalKeys,
    Duration Function()? clock,
    void Function()? onChanged,
    bool allowGatedSigning = false,
    TalkAutoStartPrefs? autoStart,
    AiTimerFactory? timer,
  }) : _forward = forwardLane,
       _keys = approvalKeys,
       _clock = clock ?? _stopwatchClock(),
       _changed = onChanged,
       _allowGated = allowGatedSigning,
       _autoPrefs = autoStart,
       _timer = timer ?? Timer.new;

  static Duration Function() _stopwatchClock() {
    final s = Stopwatch()..start();
    return () => s.elapsed;
  }

  /// 이 컨트롤러의 채팅방 id(고정).
  final String roomId;

  final SyncCursor _sync;
  final DateTime Function() _now;
  final TalkLaneForward? _forward;

  /// 작업·스케줄 서명(approve-v1)에 쓰는 승인 키. 없으면 서명하지 못한다.
  final ApprovalKeyStore? _keys;

  /// 단조 시계(challenge 30초·최소 표시 시간).
  final Duration Function() _clock;
  final void Function()? _changed;

  /// 개발용 가짜 Bridge(가짜 키)에서만 true: 게이트된 종류도 서명 흐름을 끝까지 보인다.
  /// 실제 Bridge 연결에서는 언제나 false(게이트는 [ApproveV1Gates] 가 정한다; 2026-12-10부터 켬).
  final bool _allowGated;

  // ---- 열 때 자동 시작 (설계 ai-talk-group §5.1, PROTOCOL §12 `participant.start`)

  /// 설정·이 폰에서 주인이 멈춘 에이전트. 없으면 자동 시작하지 않는다.
  final TalkAutoStartPrefs? _autoPrefs;
  final AiTimerFactory _timer;

  /// 화면이 방을 열었고 아직 자동 시작을 한 번 하지 않았다([roomOpened]).
  bool _autoArmed = false;
  Timer? _autoTimer;

  /// 이 연결의 `sync.complete` 를 받았다(그 뒤 참가자 상태가 한꺼번에 온다).
  bool _linkSynced = false;

  /// 이 연결에서 `participant.state` 를 받은 에이전트(지난 연결의 상태로 시작하지 않는다).
  final Set<String> _freshAgents = {};

  /// 참가자 상태가 몰려 오는 동안 기다리는 조용한 시간. 이 시간 동안 새 상태가 없으면 한 번 본다.
  static const Duration autoStartQuiet = Duration(milliseconds: 400);

  /// 마지막 자동 시작에서 `participant.start` 를 보낸 에이전트 수. 화면이 알림을 한 번 보이고
  /// [takeAutoStarted] 로 지운다.
  int? autoStarted;

  AiLink? _link;
  String? _deviceId;
  String? _bridgeId;
  bool _locked = false;

  /// 연결된 Bridge 가 `ai.group.v1`(과 `ai.v1`)을 알린다.
  bool supported = false;

  /// 연결된 Bridge 가 `ai.orch.v1`(작업·위임)을 알린다.
  bool supportsOrch = false;

  /// 연결된 Bridge 가 `ai.sched.v1`(스케줄)을 알린다.
  bool supportsSched = false;

  /// 연결된 Bridge 가 `ai.activity.v1`(lane 의 도구 목록)을 알린다. 그때만 `activity.watch` 를 보낸다.
  bool supportsActivity = false;

  /// 연결된 Bridge 가 `ai.sendnow.v1`(기다리는 메시지 하나를 바로 전달)을 알린다. 그때만 그 버튼을 보인다.
  bool supportsSendNow = false;

  /// 연결된 Bridge 가 `browser.view.v1`(에이전트 브라우저 실시간 보기, §13.10)을 알린다. 그때만
  /// `activity.watch{browser:true}`·`browser.view.*` 를 보낸다.
  bool supportsBrowserView = false;

  /// 연결된 Bridge 가 `browser.credential.v1`(저장된 로그인 승인, §13.9)을 알린다. 그때만 그 서명을 켠다.
  bool supportsBrowserCredential = false;

  /// 연결된 Bridge 가 `browser.control.v1`(보는 브라우저 직접 조작, §13.10)을 알린다. 그때만 "조작하기" 버튼을
  /// 보이고 `browser.control.*` 를 보낸다.
  bool supportsBrowserControl = false;

  /// 연결된 Bridge 가 `desktop.view.v1`(에이전트 데스크톱 VM 보기·조작)을 알린다. 그때만 "VM 화면" 버튼을 보인다.
  bool supportsDesktopView = false;

  // ---- 에이전트 브라우저 (§13.9·§13.10, ai_talk_browser.dart)

  /// 에이전트마다 마지막 `browser.state`(off 는 지운다). 메모리에만, 연결·잠금 때 지운다.
  final Map<String, TalkBrowserState> _browserStates = {};

  /// 이 기기의 보기(하나). 없으면 null.
  TalkBrowserView? _browserView;

  /// 저장된 로그인 요청(requestId → 항목, 받은 순서).
  final LinkedHashMap<String, TalkBrowserCredItem> _browserCreds = LinkedHashMap();

  /// 기억한 승인 목록(`browser.credential.approvals`). 받기 전이면 null.
  List<TalkBrowserApproval>? browserApprovals;
  bool browserApprovalsLoading = false;
  String? browserApprovalsError;

  /// 이 기기의 이 연결에서 `browser.view.open|close` 를 보낸 때(분당 상한, 단조 시계).
  final List<Duration> _browserViewSends = [];

  /// 기다리는 `browser.view.ack` 의 요청 id(답이 없어 오류 답만 맡는다, 몇 개만).
  final List<String> _browserAckCrids = [];

  /// 기다리는 `browser.control.input` 의 요청 id(답이 없어 오류 답만 맡는다, 몇 개만).
  final List<String> _browserInputCrids = [];

  /// 열린 보기의 감시(아무것도 오지 않음, [BrowserLimits.viewSilence]).
  Timer? _browserWatch;

  /// 이 연결에서 작업·스케줄 명령이 `feature.disabled` 를 받았다(그 부분을 숨긴다).
  bool orchDisabled = false;
  bool schedDisabled = false;

  // ---- 작업·스케줄 (§13, ai_talk_orch.dart)

  /// 알게 된 스케줄 상태(scheduleId → 마지막 `schedule.state`).
  final LinkedHashMap<String, TalkScheduleState> _schedules = LinkedHashMap();

  /// `schedule.list.result` 의 마지막 목록. 받기 전이면 null.
  List<TalkScheduleState>? scheduleList;
  bool? schedulerOn;
  bool scheduleListLoading = false;
  String? scheduleListError;

  /// 스케줄 실행 작업(taskId → 배지 내용).
  final LinkedHashMap<String, TalkScheduleTag> _scheduledTasks = LinkedHashMap();

  /// 실행 중인 스케줄 작업: (대상 handle, 프로젝트) → taskId. 그 lane 의 출력에 배지를 붙인다.
  final Map<(String, String), String> _runningScheduled = {};

  /// 시계 어긋남(`schedule.clock`)을 받았다. 화면이 안내한다.
  bool clockNeedsCheck = false;

  /// [clockNeedsCheck] 를 정한 마지막 영속 `schedule.clock` 의 seq(기록이 더 새 값을 덮지 않게).
  int? _clockSeq;

  /// 목록 시트의 마지막 일시정지·재개·삭제 오류.
  String? scheduleActionError;

  /// 스케줄 상태의 마지막 seq(기록이 더 새 상태를 덮지 않게).
  final Map<String, int> _scheduleSeq = {};

  /// 확인 카드의 결정(draftId → (update, seq)). 기록 페이지에서 카드보다 먼저 올 수 있다.
  final LinkedHashMap<String, (TalkScheduleCardUpdate, int?)> _cardOutcomes = LinkedHashMap();

  /// 에이전트 확인 카드의 끝(cardId → (update, seq)). 기록 페이지에서 카드보다 먼저 올 수 있다.
  final LinkedHashMap<String, (TalkConfirmCardUpdate, int?)> _confirmOutcomes = LinkedHashMap();

  /// 이 채팅방의 마지막 `room.state`. 목록·상태를 받기 전이면 null(화면에 보이지 않는다).
  TalkGroupState? group;

  /// 차례로 보낼 초대(새 채팅을 만든 직후, profileId). 앞 초대의 답(`room.state`·오류)이 오면 다음을
  /// 보낸다. 실패한 초대는 [lastError] 로 이 방에 보이고 방은 남는다.
  final List<String> _inviteQueue = [];

  /// 마지막 사용자 동작 오류 코드(표시용).
  String? lastError;

  /// 프로젝트 목록(`ai.projects.list.result`, 이름만).
  List<String> projects = const [];
  bool projectsTruncated = false;
  String? projectsError;
  String? _projectsRequest;

  /// 입력창 초안(H6 규칙: 저절로 보내지 않음, 잠금 때 지움).
  String draft = '';

  // ---- 휴대폰 첨부 (attachments.md, ai_talk_attach.dart)

  /// 입력창 위 칩(올리기 줄). 초안의 일부다: 잠그면 모두 취소한다.
  late final TalkUploads uploads = TalkUploads(
    roomId: roomId,
    send: (e) => _requireOnline().send(e),
    online: () => online && supported && !_locked && group != null,
    onChanged: () => _changed?.call(),
    onCode: (c) => _noteAttachCode(c),
    timer: _timer,
  );

  /// 이 연결에서 `attach.disabled`(PC 소유자 스위치 꺼짐)를 받았다. + 버튼을 흐리게 한다(다시 연결하면
  /// 다시 본다: PC 에서 켰을 수 있다).
  bool attachDisabled = false;

  /// 받은 첨부 썸네일(attachmentId → JPEG). 가장 최근에 본 것이 끝.
  final LinkedHashMap<String, Uint8List> _attachThumbs = LinkedHashMap();
  final Set<String> _attachThumbFailed = {};
  final Set<String> _attachThumbInFlight = {};

  /// 받는 중인 원본(attachmentId → 조각 모음).
  final Map<String, _AttachFetch> _attachFetch = {};

  /// 참가자 줄(lane 마다 하나, (agentId, project) 로 찾음).
  final LinkedHashMap<TalkLaneKey, TalkParticipant> _participants = LinkedHashMap();

  /// 에이전트를 처음 알게 된 순서(칩 순서).
  final LinkedHashSet<String> _agentOrder = LinkedHashSet();
  int _touch = 0;
  final Map<String, String> _laneAgent = {};
  final List<TalkItem> _items = [];
  final Map<String, TalkMessage> _openDelta = {};

  /// 메시지(`message.user`)보다 먼저 온 `relay.step`(기록 페이지 경계): groupMessageId → 단계들.
  /// 그 메시지가 들어오면 붙인다. ID·개수만 담는다.
  final LinkedHashMap<String, List<(TalkRelayStep, int?, DateTime)>> _orphanSteps =
      LinkedHashMap();
  static const int _maxOrphanMessages = 64;

  /// 에이전트끼리 대화가 진행 중인 사용자 메시지(`talk.exchange{running}` 부터 끝·새 메시지까지).
  String? _exchangeGmid;
  final Map<String, _TalkPending> _pending = {};

  /// 단체방 기록이 잠겨 보내기를 멈췄다(`history.unavailable`). 단체방
  /// `room.state{historyUnavailable:false}` 로 풀린다.
  bool historyLocked = false;

  /// 단체방 id 로 왔지만 이 컨트롤러가 모르는 AI 이벤트 수(버림, 진단용. 내용은 남기지 않는다).
  int unknownGroupEvents = 0;

  /// 이번 sync 에서 단체방 snapshot 을 적용했다(epoch 변경 정리를 다시 하지 않는다).
  bool _groupSnapshotted = false;

  // ---- 기록(형식은 protocol/ai_talk_history.dart 한 곳)

  /// 이보다 오래된 기록을 Bridge 에서 더 받을 수 있다(또는 아직 모른다). 처음에는 true.
  bool hasOlder = true;

  /// `history.page` 를 기다리는 중.
  bool loadingOlder = false;

  /// 마지막 기록 요청의 오류 코드.
  String? historyError;
  String? _pageRequest;

  /// 타임라인이 빈틈 없이 가진 가장 오래된 seq(다음 `history.page.beforeSeq`). 상한이 오래된 항목을
  /// 버리면 그 위로 올라간다: 결정 대기 항목(버리지 않음)이 그보다 오래돼도 그 사이를 건너뛰지 않는다.
  /// 타임라인을 비우면 null(그때는 가장 오래된 항목의 seq).
  int? _contiguousFrom;

  /// 기다리는 `history.page` 의 `beforeSeq`.
  int? _pageAsked;

  /// 잠금 해제 뒤 이 seq 까지 기록을 거슬러 받아 결정 대기 카드·작업을 되살린다(없으면 null).
  /// 잠글 때의 결정 대기 항목과 잠긴 동안 온 결정 대기 이벤트 중 가장 오래된 seq 다.
  int? _restoreFloor;
  int _restorePages = 0;

  /// 되살리기로 이어 받는 페이지 상한(페이지당 50개).
  static const int maxRestorePages = 40;

  // 아이콘 캐시(sha256 → PNG 바이트, 오래된 것부터 버림).
  final LinkedHashMap<String, Uint8List> _icons = LinkedHashMap();
  final Set<String> _brokenIcons = {};
  final Set<String> _iconFailed = {};
  final Set<String> _iconInFlight = {};

  bool get online => _link?.online ?? false;
  bool get locked => _locked;
  String? get groupId => group?.roomId;

  List<TalkItem> get items => List.unmodifiable(_items);
  /// 에이전트마다 한 줄: 대표 lane([participant]), 처음 알게 된 순서. 칩·참가자 수·자동완성용.
  List<TalkParticipant> get participants => List.unmodifiable([
    for (final a in _agentOrder)
      ?participant(a),
  ]);

  /// 모든 참가자 줄(에이전트 × lane).
  List<TalkParticipant> get entries => List.unmodifiable(_participants.values);

  /// 에이전트의 대표 줄(집계 상태): [talkStateRank] 가 가장 앞선 lane, 같으면 가장 최근에 바뀐 것.
  /// 이름·아이콘·handle 은 lane 마다 같으므로 어느 줄이든 같다.
  TalkParticipant? participant(String agentId) {
    TalkParticipant? best;
    for (final p in _participants.values) {
      if (p.agentId != agentId) continue;
      if (best == null) {
        best = p;
        continue;
      }
      final a = talkStateRank(p.state), b = talkStateRank(best.state);
      if (a < b || (a == b && p.touched > best.touched)) best = p;
    }
    return best;
  }

  /// 에이전트의 줄들: root 먼저, 그다음 프로젝트 이름 순.
  List<TalkParticipant> lanesOf(String agentId) {
    final l = [
      for (final p in _participants.values)
        if (p.agentId == agentId) p,
    ];
    l.sort((x, y) {
      final a = x.project, b = y.project;
      if (a == b) return 0;
      if (a == null) return -1;
      if (b == null) return 1;
      return a.compareTo(b);
    });
    return l;
  }

  /// (agentId, project) 줄. project 는 정확히 같거나, 대소문자만 다른 것이 하나뿐일 때.
  /// project 가 없으면(`#` 토큰 없는 메시지: 2026-12-10 부터 언제나) 그 에이전트의 줄이 하나뿐일 때
  /// 그 줄, 여럿이면 실행 중인 lane 이 하나뿐일 때 그 줄이다. 방마다 제 폴더가 있어 daemon 의 lane 줄은
  /// 언제나 `project`(방 폴더 이름)를 가진다: 정확히 (agentId, null) 인 줄은 없다.
  TalkParticipant? entry(String agentId, String? project) {
    final exact = _participants[(agentId, project)];
    if (exact != null) return exact;
    if (project == null) {
      final all = [
        for (final p in _participants.values)
          if (p.agentId == agentId) p,
      ];
      if (all.length == 1) return all.single;
      final live = [
        for (final p in all)
          if (p.hasLane && talkLaneRunning(p.state)) p,
      ];
      return live.length == 1 ? live.single : null;
    }
    final lower = project.toLowerCase();
    TalkParticipant? hit;
    for (final p in _participants.values) {
      if (p.agentId == agentId && p.project?.toLowerCase() == lower) {
        if (hit != null) return null;
        hit = p;
      }
    }
    return hit;
  }

  /// lane ID 의 줄(내부용).
  TalkParticipant? entryOfLane(String laneId) {
    for (final p in _participants.values) {
      if (p.laneId == laneId) return p;
    }
    return null;
  }

  /// lane 의 에이전트(내부용).
  String? agentOfLane(String laneId) => _laneAgent[laneId];

  /// 이 컨트롤러가 알게 된 lane(승인 카드·화면 보기를 묶는 데만).
  Iterable<String> get lanes => _laneAgent.keys;

  /// 라우팅 미리보기에 쓸 참가자. 서버가 아는 enabled·invited 값은 오지 않으므로 참가자는 모두
  /// 초대됨·사용으로 본다(미리보기일 뿐, 서버가 정한다).
  List<TalkRouteParticipant> get routeParticipants => [
    for (final p in participants)
      if (p.hasHandle)
        TalkRouteParticipant(
          agentId: p.agentId,
          handle: p.handle,
          manualLimited: p.manualLimited,
        ),
  ];

  /// 미리보기에 쓸 프로젝트 이름: 받은 목록 + 참가자 줄이 알린 프로젝트(중복 없음).
  List<String> get knownProjects => [
    ...{
      ...projects,
      for (final p in _participants.values)
        if (p.project != null) p.project!,
    },
  ];

  /// 메시지 [routedProject] 로 [targets] 각각의 어느 줄이 받을지(입력창 미리보기). 줄이 없거나
  /// 실행 중이 아니면 `running` 이 false(그 에이전트에게는 `failed(not_running)` 이 된다).
  List<({String agentId, String? project, TalkParticipant? lane, bool running})> laneTargets(
    List<String> targets,
    String? routedProject,
  ) {
    final out = <({String agentId, String? project, TalkParticipant? lane, bool running})>[];
    for (final t in targets) {
      final e = entry(t, routedProject);
      out.add((
        agentId: t,
        project: e?.project ?? routedProject,
        lane: e,
        running: e != null && e.hasLane && talkLaneRunning(e.state),
      ));
    }
    return out;
  }

  /// 지금 점 세 개를 그릴 줄(에이전트 × lane, 참가 순서).
  List<TalkParticipant> get typingAgents => [
    for (final p in _participants.values)
      if (p.typing) p,
  ];

  /// 답을 기다리는 말풍선을 그릴 줄(에이전트 × lane, 참가 순서). 대기열에 메시지가 여럿이어도 줄마다
  /// 하나([PendingReply]).
  List<TalkParticipant> get pendingReplies => [
    for (final p in _participants.values)
      if (p.pendingReply != null) p,
  ];

  /// 이 줄의 출력이 delta 로 자라는 중이고 보이는 글이 이미 있다(그 말풍선이 보이는 동안 기다림
  /// 말풍선은 숨긴다). 글이 아직 없는 delta(빈 줄·공백뿐)는 아무것도 보이지 않으므로 점을 숨기지 않는다.
  bool streaming(TalkParticipant p) {
    final id = p.laneId;
    if (id == null) return false;
    final open = _openDelta[id];
    return open != null && open.output!.text.trim().isNotEmpty;
  }

  /// 단조 시계(기다림의 시간 초과를 화면이 판단한다).
  Duration get monotonicNow => _clock();

  /// 이 연결에서 그 에이전트의 `participant.state` 를 받았다. 아니면 마지막으로 받은 상태는 지난
  /// 것이라 "작업 중"·"멈춤"으로 보이지 않는다.
  bool stateIsFresh(String agentId) => online && _freshAgents.contains(agentId);

  /// 보냈다(또는 전달이 시작됐다): 그 줄의 점 세 개를 켠다(이미 기다리면 이어 가고, 끝난 기다림은
  /// 새로 시작한다).
  PendingReply _awaitReply(TalkParticipant p, String? crid) {
    final now = _clock();
    var w = p.pendingReply;
    if (w == null || w.endAt(now) != null) w = p.pendingReply = PendingReply(now);
    if (crid != null) {
      w
        ..requests.add(crid)
        ..since = now;
    }
    return w;
  }

  /// 이 보내기는 보내지 못했다(실패·전달 불명): 그 요청을 기다리는 줄에서 빼고, 더 기다릴 보내기가
  /// 없으면 [end](기본 "연결이 끊겼습니다"). [routeError] 면(아무것도 보내지 않음, 카드가 대신한다)
  /// 표시를 끈다.
  void _dropRequest(
    String crid, {
    String? agentId,
    bool routeError = false,
    PendingReplyEnd end = PendingReplyEnd.linkLost,
  }) {
    for (final p in _participants.values) {
      if (agentId != null && p.agentId != agentId) continue;
      final w = p.pendingReply;
      if (w == null || !w.requests.remove(crid) || w.requests.isNotEmpty) continue;
      if (routeError) {
        p.pendingReply = null;
      } else {
        w.end ??= end;
      }
    }
  }

  // ------------------------------------------------------------ relay (설계 §6.1)

  /// 이 줄이 이어 답하기 안에서 기다리는 단계: 지금 차례(`turn`)인 메시지, 없으면 이 에이전트를 대상으로
  /// 한 가장 새 메시지가 이어 답하기이고 그 단계가 끝나지 않았을 때. [current] 면 점 세 개, 아니면
  /// "n번째 대기". 아니면 null(평소의 점).
  ({TalkMessage message, int step, int of, bool current})? relayWaitOf(TalkParticipant p) {
    TalkMessage? newest;
    for (var i = _items.length - 1; i >= 0; i--) {
      final m = _items[i];
      if (m is! TalkMessage || m.sender != TalkSender.user || !m.targets.contains(p.agentId)) {
        continue;
      }
      if (m.relay &&
          m.relayStateOf(p.agentId) == TalkRelayState.turn &&
          entry(p.agentId, m.routedProject) == p) {
        return _relayWait(m, p, current: true);
      }
      newest ??= m;
    }
    final m = newest;
    if (m == null || !m.relay || entry(p.agentId, m.routedProject) != p) return null;
    if (m.relayStateOf(p.agentId).finished) return null;
    // 차례가 막 넘어가는 사이(앞 단계 끝, 이 단계 `turn` 전)는 차례로 본다. 다른 메시지의 답을 기다리는
    // 줄(`waiting_for`)은 아직이다.
    return _relayWait(m, p, current: m.relayCurrent == p.agentId && !p.waiting);
  }

  ({TalkMessage message, int step, int of, bool current}) _relayWait(
    TalkMessage m,
    TalkParticipant p, {
    required bool current,
  }) {
    final info = m.relaySteps[p.agentId];
    return (
      message: m,
      step: info?.step ?? m.targets.indexOf(p.agentId) + 1,
      of: info?.of ?? m.targets.length,
      current: current,
    );
  }

  /// 이어 답하기에서 순서를 기다리는 줄(`waiting_for`). 화면은 "지금 전달" 대신 "건너뛰기"라 부른다.
  bool relayHeld(TalkParticipant p) => p.waiting && relayWaitOf(p) != null;

  /// 지금 차례인 [p] 를 건너뛸 때 `participant.next` 를 받을 줄: 같은 메시지의 다음 단계이며 순서를
  /// 기다리는 줄. 없으면(마지막 단계, 다음 줄이 기다리지 않음) null.
  TalkParticipant? relaySkipTarget(TalkParticipant p) {
    final r = relayWaitOf(p);
    if (r == null || !r.current) return null;
    final m = r.message;
    final idx = m.targets.indexOf(p.agentId);
    for (final t in m.targets.skip(idx + 1)) {
      if (m.relayStateOf(t) != TalkRelayState.pending) continue;
      final l = entry(t, m.routedProject);
      return l != null && l.waiting ? l : null;
    }
    return null;
  }

  /// "건너뛰기": 지금 차례인 [p] 의 단계를 끝내고 다음 에이전트에게 보낸다(§12.2 `participant.next`
  /// 를 다음 줄에, Bridge 가 지금 차례를 `skipped{next}` 로 끝낸다).
  void skipTurn(TalkParticipant p) {
    final n = relaySkipTarget(p);
    if (n == null) throw StateError('nothing to skip to');
    next(n.agentId, project: n.project);
  }

  /// 답 말풍선 [reply] 의 이어 답하기 단계(함께 받은 것 표시용). 그 차례의 첫 말풍선에만, 함께 받은
  /// 것이 있을 때만.
  TalkRelayStepInfo? relayStepOfReply(TalkMessage reply) {
    final turn = reply.turnMessageId;
    final agent = reply.agentId;
    if (turn == null || agent == null) return null;
    final m = _userByMessage(turn);
    final info = m == null || !m.relay ? null : m.relaySteps[agent];
    if (info?.relayed == null) return null;
    for (final i in _items) {
      if (i is TalkMessage &&
          i.sender == TalkSender.agent &&
          i.agentId == agent &&
          i.turnMessageId == turn) {
        return identical(i, reply) ? info : null;
      }
    }
    return null;
  }

  void _onRelayStep(TalkRelayStep s, int? seq, DateTime at, {bool historical = false}) {
    if (!_ours(s.roomId) || _locked) return;
    final m = _userByMessage(s.groupMessageId);
    if (m == null) {
      final l = _orphanSteps.putIfAbsent(s.groupMessageId, () => []);
      if (l.length < TalkLimits.maxRelaySteps * 2) l.add((s, seq, at));
      while (_orphanSteps.length > _maxOrphanMessages) {
        _orphanSteps.remove(_orphanSteps.keys.first);
      }
      return;
    }
    _applyRelayStep(m, s, seq, at, historical: historical);
  }

  /// 메시지보다 먼저 받아 둔 단계를 붙인다(기록에서 왔으므로 기다림에는 영향 없음).
  void _adoptOrphanSteps(TalkMessage m) {
    final id = m.messageId;
    final l = id == null ? null : _orphanSteps.remove(id);
    if (l == null) return;
    for (final (s, seq, at) in l) {
      _applyRelayStep(m, s, seq, at, historical: true);
    }
  }

  void _applyRelayStep(
    TalkMessage m,
    TalkRelayStep s,
    int? seq,
    DateTime at, {
    required bool historical,
  }) {
    final by = s.by;
    if (by != null) {
      _applyAgentStep(m, s, by, historical: historical);
      return;
    }
    final info = m.relaySteps[s.agentId] ??= TalkRelayStepInfo();
    final last = info.seq;
    // 더 새 상태를 덮지 않는다(기록 페이지는 live 뒤에 올 수 있다).
    if (seq != null && last != null && seq <= last) return;
    if (seq == null && info.state.finished) return;
    m.relay = true;
    info
      ..state = switch (s.state) {
        TalkRelayStepState.turn => TalkRelayState.turn,
        TalkRelayStepState.done => TalkRelayState.done,
        TalkRelayStepState.skipped => TalkRelayState.skipped,
      }
      ..reason = s.reason
      ..step = s.step
      ..of = s.of
      ..by = s.by
      ..depth = s.depth
      ..seq = seq ?? last;
    if (s.relayed case final r?) info.relayed = r;
    if (s.state == TalkRelayStepState.skipped) {
      // "Claude 응답 없음 · Codex로 넘어감" (기록에 남는 이벤트라 다시 열어도 보인다).
      _insert(
        TalkMessage.system('relay.skipped', agentId: s.agentId, detail: s.reason)
          ..relayNext = _relayNextAfter(m, s.agentId)
          ..seq = seq
          ..at = at,
        older: historical,
      );
    }
    if (historical) return;
    final p = entry(s.agentId, m.routedProject);
    final w = p?.pendingReply;
    if (p != null && w != null) {
      switch (s.state) {
        case TalkRelayStepState.turn:
          // 시간 초과는 그 차례부터 센다.
          if (w.end == null) w.since = _clock();
        case TalkRelayStepState.skipped:
          _endRelayWait(p, w, m, s.reason ?? talkRelayReasonOther);
        case TalkRelayStepState.done:
          break;
      }
    }
    _syncRelayHolds();
  }

  // ------------------------------------------------- 에이전트끼리 대화 (설계 §6.2)

  /// 에이전트가 일으킨 단계(`relay.step{by}`): 사용자 메시지의 차례·기다림([TalkMessage.relaySteps])은
  /// 바꾸지 않고, 지금 단계 한 줄([TalkMessage.agentTurn])만 고친다. 점 세 개는 평소처럼 그 lane 의
  /// 전달·상태로 켜진다.
  void _applyAgentStep(TalkMessage m, TalkRelayStep s, String by, {required bool historical}) {
    if (historical) return;
    switch (s.state) {
      case TalkRelayStepState.turn:
        // 물은 에이전트가 받는 단계면 되돌림(그 물음은 닫힌다), 아니면 물음.
        final answer = m.openAsks[s.agentId] == by;
        if (answer) m.openAsks.remove(s.agentId);
        m.agentTurn = (by: by, agent: s.agentId, answer: answer);
      case TalkRelayStepState.done || TalkRelayStepState.skipped:
        if (m.agentTurn?.agent == s.agentId) m.agentTurn = null;
    }
  }

  /// `talk.exchange` (영속): 그 메시지의 대화 상태. 한도·멈춤은 안내 한 줄을 남긴다(기록에도).
  void _onExchange(TalkExchange x, int? seq, DateTime at, {bool historical = false}) {
    if (!_ours(x.roomId) || _locked) return;
    final m = _userByMessage(x.groupMessageId);
    if (m != null) {
      m
        ..exchange = x.state
        ..exchangeUsed = x.used;
      if (x.state != TalkExchangeState.running) m.agentTurn = null;
    }
    if (!historical) {
      switch (x.state) {
        case TalkExchangeState.running:
          // 앞 메시지의 대화(이미 끝남)는 다시 켜지 않는다.
          final newest = _newestUserMessageId();
          if (newest == null || newest == x.groupMessageId) _exchangeGmid = x.groupMessageId;
        case TalkExchangeState.ended || TalkExchangeState.capped || TalkExchangeState.stopped:
          if (_exchangeGmid == x.groupMessageId) _exchangeGmid = null;
        case TalkExchangeState.other:
          break;
      }
    }
    final code = switch (x.state) {
      TalkExchangeState.capped => 'talk.capped',
      TalkExchangeState.stopped => 'talk.stopped',
      _ => null,
    };
    if (code == null) return;
    if (seq != null) {
      for (final i in _items) {
        if (i.seq == seq) return;
      }
    }
    _insert(
      TalkMessage.system(code)
        ..seq = seq
        ..at = at,
      older: historical,
    );
  }

  String? _newestUserMessageId() {
    for (var i = _items.length - 1; i >= 0; i--) {
      final m = _items[i];
      if (m is TalkMessage && m.sender == TalkSender.user && m.messageId != null) {
        return m.messageId;
      }
    }
    return null;
  }

  /// 에이전트끼리 대화가 진행 중이다("AI 대화 멈춤" 버튼).
  bool get exchangeRunning => _exchangeGmid != null && !_locked;

  /// 이 방의 현재 메시지에서 에이전트끼리 대화를 멈춘다(`talk.stop_exchange`). 답은 `room.state`,
  /// 대화가 진행 중이었으면 `talk.exchange{stopped}` 가 뒤따른다.
  void stopExchange() {
    _requireUnlocked();
    lastError = null;
    _send(
      TalkCommands.stopExchange(_requireGroup()),
      const _TalkPending(MessageTypes.talkStopExchange),
    );
    _exchangeGmid = null;
  }

  /// [m] 의 [agentId] 다음 단계 중 아직 끝나지 않은 첫 에이전트.
  String? _relayNextAfter(TalkMessage m, String agentId) {
    final idx = m.targets.indexOf(agentId);
    if (idx < 0) return null;
    for (final t in m.targets.skip(idx + 1)) {
      if (!m.relayStateOf(t).finished) return t;
    }
    return null;
  }

  /// 이어 답하기 단계가 넘겨졌거나 취소됐다: 그 메시지의 기다림을 그 이유로 끝낸다(이 줄이 더 기다릴
  /// 다른 보내기·이어 답하기가 있으면 이어 간다).
  void _endRelayWait(TalkParticipant p, PendingReply w, TalkMessage m, String reason) {
    final crid = m.clientRequestId;
    if (m.mine && crid != null) w.requests.remove(crid);
    if (w.requests.isNotEmpty || relayWaitOf(p) != null) return;
    if (w.end == null) {
      w
        ..end = PendingReplyEnd.skipped
        ..endReason = reason;
    }
  }

  /// 이어 답하기에서 아직 차례가 오지 않은 줄의 기다림은 시간 초과를 세지 않는다. 차례가 오면 그때부터.
  void _syncRelayHolds() {
    for (final p in _participants.values) {
      final w = p.pendingReply;
      if (w == null || w.end != null) continue;
      final r = relayWaitOf(p);
      final held = r != null && !r.current;
      if (w.held && !held) w.since = _clock();
      w.held = held;
    }
  }

  /// 순서 대기 중인 에이전트(점 대신 이유). daemon 은 보낼 것이 있을 때만 `waiting_for` 를 알리므로
  /// 이 기기가 전달을 보지 못했어도(다른 기기가 보냄, 다시 연결) 보인다.
  List<TalkParticipant> get waitingAgents => [
    for (final p in _participants.values)
      if (p.waiting) p,
  ];

  /// 이 clientRequestId 의 답을 이 컨트롤러가 기다린다.
  bool owns(String? crid) =>
      crid != null && (_pending.containsKey(crid) || uploads.ownsCrid(crid));

  bool get _replaying => _sync.phase == SyncPhase.requested;

  // ------------------------------------------------------------ link

  void onConnected({
    required AiLink link,
    required String deviceId,
    required bool supportsGroup,
    bool supportsOrch = false,
    bool supportsSched = false,
    bool supportsActivity = false,
    bool supportsSendNow = false,
    bool supportsBrowserView = false,
    bool supportsBrowserCredential = false,
    bool supportsBrowserControl = false,
    bool supportsDesktopView = false,
    String? bridgeId,
  }) {
    _link = link;
    _deviceId = deviceId;
    _bridgeId = bridgeId;
    supported = supportsGroup;
    this.supportsOrch = supportsGroup && supportsOrch;
    this.supportsSched = supportsGroup && supportsSched;
    this.supportsActivity = supportsGroup && supportsActivity;
    this.supportsSendNow = supportsGroup && supportsSendNow;
    this.supportsBrowserView = this.supportsActivity && supportsBrowserView;
    this.supportsBrowserCredential = supportsGroup && supportsBrowserCredential;
    this.supportsBrowserControl = this.supportsBrowserView && supportsBrowserControl;
    this.supportsDesktopView = this.supportsBrowserControl && supportsDesktopView;
    // `feature.disabled` 는 그 연결의 것이다(PC 에서 다시 켰을 수 있다).
    orchDisabled = false;
    schedDisabled = false;
    _groupSnapshotted = false;
    _iconInFlight.clear();
    _imagesStop();
    _autoLinkReset();
    // 첨부: 스위치는 PC 에서 다시 켰을 수 있다. 끊겼던 올리기는 같은 clientUploadId 로 한 번 잇는다.
    attachDisabled = false;
    uploads.linkUp();
  }

  /// 연결이 끊겼다. 답을 못 받은 메시지는 `delivery_unknown` 으로 보이고 다시 보내지 않는다.
  /// typing 은 끈다(영속 안 함).
  void onDisconnected() {
    _link = null;
    _autoLinkReset();
    _orchDisconnected();
    _browserLinkDown();
    _pending.clear();
    _projectsRequest = null;
    _pageRequest = null;
    loadingOlder = false;
    _inviteQueue.clear();
    _iconInFlight.clear();
    _imagesStop();
    uploads.linkDown();
    _attachStop();
    for (final id in _openDelta.keys.toList()) {
      _dropDelta(id);
    }
    for (final i in _items) {
      if (i is TalkMessage && i.sender == TalkSender.user && i.mine && !i.state.isTerminal) {
        i.linkLost = true;
      }
    }
    for (final p in _participants.values) {
      p
        ..awaitingOutput = false
        ..deliveryQueued = false
        // 다음 연결의 `activity.watch` 가 지금 목록을 다시 받는다.
        ..clearTools();
      p.pendingReply?.end ??= PendingReplyEnd.linkLost;
    }
  }

  /// 방이 목록에서 빠졌거나 저장소가 닫힌다. 본문을 지우고 더 보내지 않는다.
  void dispose() {
    // 연결을 놓기 전에: 열린 보기는 Bridge 에서도 닫는다.
    _browserForget();
    _link = null;
    roomClosed();
    _pending.clear();
    _inviteQueue.clear();
    _items.clear();
    _openDelta.clear();
    _orphanSteps.clear();
    _exchangeGmid = null;
    _orchReset();
    _imagesForget();
    uploads.clear();
    _attachForget();
    draft = '';
  }

  // ------------------------------------------------------------ lock

  /// 앱 잠금: 대화 본문·초안·excerpt·고쳐 쓰기 글을 지운다. 참가자 목록과 아이콘은 남긴다.
  void lock() {
    if (_locked) return;
    // 결정 대기 항목(서명 흐름을 끝내기 전에 본다)은 첫 기록 페이지보다 오래될 수 있다: 잠금 해제 뒤
    // 그 seq 까지 거슬러 받는다(내용이 아니라 seq 만 기억한다).
    for (final i in _items) {
      final s = i.seq;
      if (s != null && _awaitsDecision(i)) _noteRestore(s);
    }
    // 칩은 초안이다: 잠그기 전에 취소한다(연결돼 있으면 `attach.cancel` 로 staging 도 지운다).
    uploads.clear();
    _locked = true;
    _orchLock();
    _browserLock();
    _imagesForget();
    _attachForget();
    _items.clear();
    _openDelta.clear();
    _orphanSteps.clear();
    _exchangeGmid = null;
    _contiguousFrom = null;
    draft = '';
    // 답을 기다리는 보내기 요청이 원문을 담은 메시지를 붙들고 있다: 참조를 버린다(답은 무시됨, 잠금
    // 해제 뒤 기록에서 다시 받는다). 다른 요청은 본문이 없으므로 그대로 둔다.
    _pending.removeWhere((_, p) => p.ref is TalkMessage);
    projects = const [];
    projectsTruncated = false;
    lastError = null;
    for (final p in _participants.values) {
      p
        ..excerpt = null
        ..awaitingOutput = false
        ..pendingReply = null
        // 명령 머리·파일 이름도 대화 내용이다(잠금 해제 뒤 다음 목록부터 다시 보인다).
        ..clearTools();
    }
  }

  /// 잠금 해제: 지운 대화를 Bridge 기록에서 다시 받는다(최근 페이지부터, 연결돼 있을 때). 결정 대기
  /// 항목이 있었으면 그 seq 까지 페이지를 이어 받는다([_continueRestore]). 오프라인이면 다음
  /// `sync.complete` 뒤에 이어 간다.
  void unlock() {
    if (!_locked) return;
    _locked = false;
    hasOlder = true;
    _restorePages = 0;
    loadOlder();
    // 잠금 때 지운 작업 목록을 지금 것으로 다시 받는다.
    if (_linkSynced) _watchActivity();
    _orchUnlocked();
    _autoMaybe();
  }

  void _noteRestore(int seq) {
    final f = _restoreFloor;
    if (f == null || seq < f) _restoreFloor = seq;
  }

  /// 되살리기: 가장 오래된 결정 대기 seq 가 타임라인에 들어올 때까지 한 페이지씩 더 받는다. 더 받을
  /// 기록이 없거나, 상한([maxRestorePages], 타임라인 2배)에 닿으면 멈춘다.
  void _continueRestore() {
    final floor = _restoreFloor;
    if (floor == null || _locked || loadingOlder) return;
    final before = _pageBefore;
    if (!hasOlder ||
        (before != null && before <= floor) ||
        _restorePages >= maxRestorePages ||
        _items.length >= TalkModelLimits.maxItems * 2) {
      _restoreFloor = null;
      return;
    }
    if (!canLoadOlder) return; // 오프라인 등: 다음 sync.complete·페이지 답에서 다시 본다.
    _restorePages++;
    loadOlder();
  }

  // ------------------------------------------------------------ incoming

  /// `room.list.result` 의 이 방 항목([AiTalkHub] 가 나눠 준다).
  void onListed(TalkGroupState g) => _setGroup(g);

  /// 이 채팅방의 이벤트인가([roomId] 는 고정이다).
  bool _ours(String id) => id == roomId;

  /// 이 방의 AI 형식 이벤트인가: 방 id, 또는 이 방이 아는 lane id([AiTalkHub] 의 길잡이).
  bool claimsAi(String? id) => id != null && (id == roomId || _laneAgent.containsKey(id));

  void _setGroup(TalkGroupState g) {
    if (g.roomId != roomId) return;
    final first = group == null;
    group = g;
    if (g.historyUnavailable case final hu?) {
      historyLocked = hu;
      // 기록 잠금은 Bridge 의 에이전트끼리 대화도 지운다(그 끝 알림이 기록되지 못할 수 있다).
      if (hu) _exchangeGmid = null;
    }
    // 연결 중에 알게 된 방은 `sync.complete` 를 받지 않는다: 여기서 알린다. sync 중이면 그 끝에서 보낸다.
    if (first && !_replaying) _watchActivity();
  }

  /// AI 방 이벤트 중 단체방의 것(`message.accepted`·`history.unavailable` 등)을 맡는다. 맡았으면
  /// true(AI 방 컨트롤러로 보내지 않는다). sync 이벤트는 살펴보기만 하고 false.
  bool handleAi(AiServerEvent ev) {
    final p = ev.payload;
    final crid = ev.envelope.clientRequestId;
    switch (p) {
      case AiSyncSnapshot():
        if (crid != null && crid == _sync.inFlight) {
          for (final s in p.groups) {
            if (_ours(s.roomId)) {
              _groupSnapshotted = true;
              // 기록 epoch 가 바뀌었으면 지난 seq 는 뜻이 없다: 되살리기를 하지 않는다.
              final sameEpoch = p.historyEpoch == null || p.historyEpoch == _sync.epoch;
              if (!sameEpoch) _restoreFloor = null;
              _applySnapshot(s, keepPending: sameEpoch);
              break;
            }
          }
        }
        return false;
      case AiSyncComplete():
        // AI 컨트롤러가 적용하기 전에 본다(같은 조건: 완료한 적이 있고 epoch 가 바뀜).
        if (crid != null &&
            crid == _sync.inFlight &&
            _sync.hasCompleted &&
            p.historyEpoch != _sync.epoch &&
            !_groupSnapshotted &&
            group != null) {
          _resetTimeline();
        }
        _groupSnapshotted = false;
        // 잠금 해제 때 오프라인이었거나 연결이 끊겨 멈춘 되살리기를 이어 간다.
        if (crid != null && crid == _sync.inFlight) {
          _continueRestore();
          _linkSynced = true;
          _watchActivity();
          _autoMaybe();
          // 방을 알게 된 뒤: 기다리던 칩을 시작한다(첫 연결에서는 그 전에 방을 몰랐을 수 있다).
          uploads.linkUp();
        }
        return false;
      case AiSyncGap() || AiHistoryPageResult():
        return false;
      default:
        break;
    }
    // lane 의 프레임은 언제나 `groupId`·`agentId` 를 가진다(§12.3). 그것 없이 아는 lane id 로 온
    // AI 이벤트는 해석하지 않는다: 세어 두고, 영속이면 끊김을 남긴다(AI 방으로 그리지 않음).
    final rid = p.roomId;
    if (rid != null && _laneAgent.containsKey(rid)) {
      if (!_sync.accept(ev.sequence)) return true;
      unknownGroupEvents++;
      if (ev.sequence != null && !_locked) _markGap(TalkGapKind.history);
      return true;
    }
    if (p.roomId != roomId) return false;
    if (!_sync.accept(ev.sequence)) return true;
    // 단체방 id 로 오는 AI 이벤트 중 아는 것만 처리한다. 모르는 종류는 AI 방 컨트롤러로 보내지 않고
    // (단체방은 AI 방이 아니다: 그쪽은 모르는 방의 기록을 받으러 간다) 세어 두며, 영속이면 끊김을 남긴다.
    switch (p) {
      case AiMessageAccepted() || AiHistoryUnavailable() || AiHistoryCleared():
        break;
      default:
        unknownGroupEvents++;
        if (ev.sequence != null && !_locked) _markGap(TalkGapKind.history);
        return true;
    }
    switch (p) {
      case AiHistoryCleared():
        _items.clear();
        _openDelta.clear();
        _orphanSteps.clear();
        _exchangeGmid = null;
        _contiguousFrom = null;
        _restoreFloor = null;
        hasOlder = false;
        if (!_locked) {
          _insert(
            TalkMessage.system('history.cleared')
              ..seq = ev.sequence
              ..at = _now(),
          );
        }
      case AiMessageAccepted():
        final pend = _take(crid, const {MessageTypes.messageSend});
        final ref = pend?.ref;
        final item = ref is TalkMessage ? ref : (crid == null ? null : _userByRequest(crid));
        if (item != null && !_locked) {
          item
            ..messageId = p.messageId
            ..state = AiDelivery.of(p.state)
            ..reason = p.reason
            ..duplicate = p.duplicate
            ..linkLost = false;
          final c = item.clientRequestId;
          if (c != null) {
            if (item.state == AiDelivery.failed || item.state == AiDelivery.deliveryUnknown) {
              _dropRequest(c);
            } else {
              for (final x in _participants.values) {
                final w = x.pendingReply;
                if (w != null && w.requests.contains(c)) w.acknowledged = true;
              }
            }
          }
        }
      case AiHistoryUnavailable():
        // 단체방 기록이 잠겼다: 보내기를 멈춘다(배너). 단체방 `room.state{historyUnavailable:false}`
        // 가 오면 푼다. 에이전트끼리 대화도 끝났다(Bridge 가 지운다).
        historyLocked = true;
        _exchangeGmid = null;
      default:
        break;
    }
    return true;
  }

  /// 해석하지 못한 영속 이벤트(replay 의 한 줄)가 단체방의 것이면 끊김을 남긴다.
  void noteMalformed(String? roomId) {
    if (_locked || roomId == null) return;
    if (claimsAi(roomId)) _markGap(TalkGapKind.history);
  }

  /// 오류 답. 이 컨트롤러의 요청이 아니면 false.
  bool handleError(String? crid, String code) {
    // 올리기 줄의 명령(attach.begin·part·cancel)은 그 줄이 맡는다.
    if (uploads.onError(crid, code)) return true;
    final p = crid == null ? null : _pending.remove(crid);
    if (p == null) return false;
    _noteAttachCode(code);
    // 단체방 기록이 잠긴 동안의 보내기·키: 배너를 켠다(§12.4 `history.unavailable`).
    if (code == 'history.unavailable' &&
        (p.type == MessageTypes.messageSend || p.type == MessageTypes.messageKey)) {
      historyLocked = true;
      _exchangeGmid = null;
    }
    if (_browserError(p, code)) return true;
    if (_orchError(p, code)) return true;
    switch (p.type) {
      case MessageTypes.groupInvite:
        lastError = code;
        _pumpInvites();
      case MessageTypes.messageSend:
        final i = p.ref;
        if (i is TalkMessage && !i.state.isTerminal) {
          i
            ..state = AiDelivery.failed
            ..reason = code;
        }
        if (crid != null) _dropRequest(crid);
      case MessageTypes.aiProjectsList:
        if (_projectsRequest == crid) _projectsRequest = null;
        projectsError = code;
      case MessageTypes.historyPage:
        if (_pageRequest == crid) {
          _pageRequest = null;
          loadingOlder = false;
        }
        historyError = code;
      case MessageTypes.imageGet:
        _onImageError(p.ref, code);
      case MessageTypes.attachThumb || MessageTypes.attachGet:
        _onAttachError(p, code);
      // 보이기만 하는 목록: 거절돼도 알리지 않는다(상태 줄은 그대로 보인다).
      case MessageTypes.activityWatch:
        break;
      case MessageTypes.agentIcon:
        final id = p.ref;
        if (id is String) {
          _iconInFlight.remove(id);
          // `agent.icon_unknown` 등: 같은 iconId 는 iconRev 가 바뀌기 전에 다시 묻지 않는다.
          _iconFailed.add(id);
          while (_iconFailed.length > _maxRemembered) {
            _iconFailed.remove(_iconFailed.first);
          }
        }
      default:
        lastError = code;
    }
    return true;
  }

  void handle(TalkServerEvent ev) {
    final p = ev.payload;
    final crid = ev.envelope.clientRequestId;
    final seq = ev.sequence;
    if (!_sync.accept(seq)) return;
    switch (p) {
      case TalkOrchPayload():
        _onOrch(p, crid, seq, ev.envelope.timestamp);
      case TalkGroupState():
        _onGroupState(p, crid);
      case TalkParticipantState():
        _onParticipant(p, ev.envelope.timestamp);
      case TalkBrowserPayload():
        _onBrowser(p, crid);
      case TalkParticipantActivity():
        _onActivity(p, ev.envelope.timestamp);
      case TalkRouteErrorEvent():
        _onRouteError(p);
      case TalkUserMessage():
        _onUser(p, seq, ev.envelope.timestamp);
      case TalkDelivery():
        _onDelivery(p, seq: seq);
      case TalkRelayStep():
        _onRelayStep(p, seq, ev.envelope.timestamp);
      case TalkExchange():
        _onExchange(p, seq, ev.envelope.timestamp);
      case TalkLaneEvent():
        _onLane(p, crid, seq, ev.envelope.timestamp);
      case TalkProjectList():
        if (_take(crid, const {MessageTypes.aiProjectsList}) == null) return;
        _projectsRequest = null;
        projectsError = null;
        projects = p.projects;
        projectsTruncated = p.truncated;
      case TalkHistoryPage():
        if (_take(crid, const {MessageTypes.historyPage}) == null) return;
        if (_pageRequest == crid) _pageRequest = null;
        loadingOlder = false;
        historyError = null;
        if (!_ours(p.roomId) || _locked) return;
        hasOlder = p.hasMore;
        if (p.skipped > 0) {
          // 이 페이지 안에 해석하지 못한 기록이 있다: 그 페이지의 가장 오래된 자리 위에 끊김.
          final gap = TalkGapItem(TalkGapKind.history)..at = _now();
          if (p.events.isEmpty) {
            _items.insert(0, gap);
          } else {
            _insert(gap..seq = p.events.last.seq, older: true);
          }
        }
        // 새것부터 왔다: 오래된 것부터 적용해야 전달 상태가 그 메시지에 붙는다.
        for (final e in p.events.reversed) {
          _applyHistory(e);
        }
        // 이 페이지는 요청한 경계 바로 아래까지 빈틈이 없다(항목을 만들지 않는 이벤트도 센다:
        // 같은 페이지를 다시 묻지 않게).
        // 기다리는 동안 상한이 경계를 올렸으면(f > asked) 그 사이가 비므로 경계를 내리지 않는다.
        final asked = _pageAsked;
        _pageAsked = null;
        if (p.events.isNotEmpty) {
          final low = p.events.last.seq;
          final f = _contiguousFrom;
          if (f == null || (low < f && (asked == null || f <= asked))) _contiguousFrom = low;
        }
        _continueRestore();
      case TalkIconResult():
        final pend = _take(crid, const {MessageTypes.agentIcon});
        if (pend == null || pend.ref != p.iconId) return;
        _iconInFlight.remove(p.iconId);
        _icons.remove(p.iconId);
        _icons[p.iconId] = p.bytes;
        while (_icons.length > TalkModelLimits.maxIcons) {
          _icons.remove(_icons.keys.first);
        }
      case TalkImageResult():
        _onImagePart(p, crid);
      case TalkAttachReady():
        uploads.onReady(p, crid);
      case TalkAttachAck():
        uploads.onAck(p, crid);
      case TalkAttachDone():
        uploads.onDone(p, crid);
      case TalkAttachFailed():
        uploads.onFailed(p, crid);
      case TalkAttachCancelled():
        uploads.onCancelled(p, crid);
      case TalkAttachThumbResult():
        _onAttachThumb(p, crid);
      case TalkAttachGetResult():
        _onAttachPart(p, crid);
    }
  }

  void _onGroupState(TalkGroupState s, String? crid) {
    final pend = _take(crid, const {
      MessageTypes.groupInvite,
      MessageTypes.groupRemove,
      MessageTypes.participantStart,
      MessageTypes.participantStop,
      MessageTypes.participantLimited,
      MessageTypes.participantNext,
      MessageTypes.talkStopExchange,
      MessageTypes.activityWatch,
      MessageTypes.messageKey,
    });
    _setGroup(s);
    // 가정: `group.remove` 의 성공 답은 이 `room.state` 다(그 에이전트의 상태는 더 오지 않는다).
    final removed = pend?.type == MessageTypes.groupRemove ? pend!.ref : null;
    if (removed is String) {
      _participants.removeWhere((k, _) => k.$1 == removed);
      _agentOrder.remove(removed);
    }
    if (pend?.type == MessageTypes.groupInvite) _pumpInvites();
  }

  /// 이 연결에서 lane 들의 도구 목록을 받겠다고 알린다(`activity.watch`, sync 가 끝날 때마다). Bridge 가
  /// `ai.activity.v1` 을 알리지 않으면 보내지 않는다(옛 Bridge 는 모르는 명령이다). 답과 함께 지금 목록이 온다.
  void _watchActivity() {
    if (!supportsActivity || !online || group == null) return;
    _send(
      TalkCommands.activityWatch(roomId, browser: supportsBrowserView),
      const _TalkPending(MessageTypes.activityWatch),
    );
  }

  /// lane 하나의 도구 목록(통째로). 모르는 lane 이거나 다른 에이전트를 말하면 버린다.
  void _onActivity(TalkParticipantActivity a, DateTime sentAt) {
    if (!_ours(a.roomId)) return;
    final p = entryOfLane(a.laneId);
    if (p == null || p.agentId != a.agentId) return;
    if (_locked) return;
    p.noteTools(a, sentAt, _clock());
  }

  /// `participant.state` 하나 = 에이전트의 lane 하나(`laneId`·`project`). lane 이 없는 한 줄(`laneId`
  /// 없음: 꺼짐·프로필 없음·재승인 필요)은 그 에이전트 전체를 나타내므로 다른 줄을 대신하고, lane 줄이
  /// 오면 lane 없는 줄은 지운다.
  void _onParticipant(TalkParticipantState s, DateTime sentAt) {
    if (!_ours(s.roomId)) return;
    if (!_agentOrder.contains(s.agentId) && _agentOrder.length >= TalkLimits.maxKnownAgents) {
      return;
    }
    final key = (s.agentId, s.project);
    final before = participant(s.agentId);
    final iconChanged =
        before == null || before.iconId != s.iconId || before.iconRev != s.iconRev;
    if (s.laneId == null) {
      _participants.removeWhere((k, _) => k.$1 == s.agentId && k != key);
    } else {
      // lane 없는 줄, 그리고 같은 lane 의 옛 주소(root 가 바뀌어 프로젝트가 달라진 경우)를 지운다.
      _participants.removeWhere(
        (k, p) => k.$1 == s.agentId && k != key && (!p.hasLane || p.laneId == s.laneId),
      );
    }
    var p = _participants[key];
    if (p == null) {
      if (_participants.length >= TalkModelLimits.maxLanes) return;
      p = TalkParticipant(s);
      _participants[key] = p;
    }
    _agentOrder.add(s.agentId);
    p.touched = ++_touch;
    p
      ..apply(s)
      ..noteElapsed(sentAt.difference(s.since), _clock());
    // lane 이 멈췄다(꺼짐·오류·재승인 필요): 답 없이 기다림이 끝난다. `idle`·`no_reply` 는 추정일
    // 뿐이라 끝내지 않는다(답은 세션 로그에서 늦게 올 수 있다).
    if (talkLaneStopped(s.state)) {
      p.pendingReply?.end ??= PendingReplyEnd.stopped;
    }
    if (_locked) p.excerpt = null;
    final lane = s.laneId;
    if (lane != null) _noteLane(lane, s.agentId);
    if (iconChanged) {
      final id = s.iconId;
      if (id != null) _iconFailed.remove(id);
      _maybeFetchIcon(p);
    }
    if (_link != null) _freshAgents.add(s.agentId);
    _autoMaybe();
  }

  void _onRouteError(TalkRouteErrorEvent e) {
    if (!_ours(e.roomId)) return;
    _pending.remove(e.clientRequestId);
    _dropRequest(e.clientRequestId, routeError: true);
    final local = _userByRequest(e.clientRequestId);
    String? text;
    if (local != null) {
      text = local.secret ? null : local.text;
      _items.remove(local);
    }
    if (_locked) return;
    _items.add(
      TalkRouteErrorItem(
          kind: e.kind,
          token: e.token,
          choices: e.choices,
          text: text,
        )
        ..at = _now(),
    );
  }

  void _onUser(TalkUserMessage u, int? seq, DateTime at, {bool older = false}) {
    if (!_ours(u.roomId) || _locked) return;
    // 새 사용자 메시지는 앞 메시지의 에이전트끼리 대화를 끝낸다(Bridge 도 같은 때 끝냄, 설계 §6.2).
    if (!older) _exchangeGmid = null;
    final local = u.deviceId == _deviceId ? _userByRequest(u.clientRequestId) : null;
    if (local != null && local.seq == null) {
      _items.remove(local);
      local
        ..messageId = u.messageId
        ..seq = seq
        ..at = at
        ..targets = u.targets
        ..tokens = u.tokens
        ..relay = u.relay;
      _mergeAttachments(local, u.attachments);
      if (local.state == AiDelivery.sending) local.state = AiDelivery.accepted;
      _insert(local, older: older);
      _adoptOrphanSteps(local);
      if (!older) _settleTargets(local, u.targets, seq);
      return;
    }
    if (local != null || _userByMessage(u.messageId) != null) return;
    final m = TalkMessage.user(
        clientRequestId: u.clientRequestId,
        mine: u.deviceId == _deviceId,
        text: u.text,
        secret: u.redacted,
        messageId: u.messageId,
        state: AiDelivery.accepted,
      )
      ..seq = seq
      ..at = at
      ..targets = u.targets
      ..tokens = u.tokens
      ..relay = u.relay
      ..attachments = [for (final a in u.attachments) TalkAttachmentView.fromInfo(a)];
    _insert(m, older: older);
    _adoptOrphanSteps(m);
    if (!older && u.relay) _syncRelayHolds();
  }

  /// 서버가 정한 이 기기 메시지의 대상으로 기다림을 고친다: 미리보기와 달리 빠진 에이전트의 기다림을
  /// 빼고, 대상 줄마다 기다림을 켜고 그 seq 를 기준으로 둔다(그보다 큰 seq 의 출력이 답).
  void _settleTargets(TalkMessage m, List<String> targets, int? seq) {
    final crid = m.clientRequestId;
    if (crid == null || _locked) return;
    final lanes = [
      for (final t in targets) ?entry(t, m.routedProject),
    ];
    for (final p in _participants.values) {
      if (lanes.contains(p)) continue;
      final w = p.pendingReply;
      if (w != null && w.requests.remove(crid) && w.requests.isEmpty) p.pendingReply = null;
    }
    for (final p in lanes) {
      _awaitReply(p, crid).noteSeq(seq);
    }
    // 이어 답하기: 순서를 알았다. 지금 차례만 점, 나머지는 "n번째 대기".
    _syncRelayHolds();
  }

  void _onDelivery(TalkDelivery d, {bool historical = false, int? seq}) {
    if (!_ours(d.roomId)) return;
    final state = AiDelivery.of(d.state);
    final m = _userByMessage(d.groupMessageId);
    // 에이전트가 일으킨 단계(`by`, 설계 §6.2)의 전달은 사용자 메시지의 그 에이전트 단계가 아니다: 대상별
    // 상태·이어 답하기·이유·기다림은 건드리지 않고, live 의 `queued`/`sent` 면 typing 만 켠다.
    if (d.by != null) {
      if (historical || _replaying || _locked) return;
      if (state != AiDelivery.queued && state != AiDelivery.sent) return;
      final TalkParticipant? p;
      if (m != null) {
        p = entry(d.agentId, m.routedProject);
      } else {
        final l = lanesOf(d.agentId);
        p = l.length == 1 ? l.single : null;
      }
      p
        ?..awaitingOutput = true
        ..deliveryQueued = state == AiDelivery.queued;
      return;
    }
    final superseded = state == AiDelivery.failed && d.reason == 'superseded';
    if (m != null && !_locked) {
      m.perAgent[d.agentId] = state;
      if (superseded) {
        // 새 메시지가 아직 쓰지 않은 이 단계를 취소했다(실패가 아니다, `relay.step` 은 오지 않는다).
        final info = m.relaySteps[d.agentId] ??= TalkRelayStepInfo();
        final last = info.seq;
        if (!info.state.finished && (seq == null || last == null || seq > last)) {
          info
            ..state = TalkRelayState.superseded
            ..seq = seq ?? last;
        }
      } else if (d.reason != null) {
        m.reason = d.reason;
      }
    }
    // 기록에서 온 전달 상태는 지금의 typing 과 상관없다.
    if (historical) return;
    // 이 메시지의 프로젝트(`#` 토큰)로 그 에이전트의 어느 lane 이 받는지 정한다. 메시지를 모르면
    // 줄이 하나뿐일 때만.
    final TalkParticipant? p;
    if (m != null) {
      p = entry(d.agentId, m.routedProject);
    } else {
      final l = lanesOf(d.agentId);
      p = l.length == 1 ? l.single : null;
    }
    if (p == null) {
      // 줄을 정하지 못했다: 실패한 이 기기의 보내기는 그 에이전트의 기다림에서 뺀다.
      final crid = m?.clientRequestId;
      if (crid != null && (state == AiDelivery.failed || state == AiDelivery.deliveryUnknown)) {
        _dropRequest(crid, agentId: d.agentId);
      }
      return;
    }
    if (state == AiDelivery.queued || state == AiDelivery.sent) {
      // typing 은 live 에서만 켠다(replay 로 되살리지 않는다).
      if (!_replaying && !_locked) {
        p
          ..awaitingOutput = true
          ..deliveryQueued = state == AiDelivery.queued;
      }
      _deliveryWait(p, m, seq);
      if (m != null && m.relay) _syncRelayHolds();
    } else if (superseded) {
      // 다른 보내기·이어 답하기를 기다리면 그 줄은 이어 간다.
      final w = p.pendingReply;
      if (m != null && w != null && !_locked) _endRelayWait(p, w, m, 'superseded');
      _syncRelayHolds();
    } else {
      p
        ..awaitingOutput = false
        ..deliveryQueued = false;
      final crid = m?.clientRequestId;
      if (crid != null && (state == AiDelivery.failed || state == AiDelivery.deliveryUnknown)) {
        // 실행 중인 lane 이 없었다: 연결 문제가 아니라 멈춘 에이전트다.
        _dropRequest(
          crid,
          agentId: d.agentId,
          end: d.reason == 'not_running' ? PendingReplyEnd.stopped : PendingReplyEnd.linkLost,
        );
      }
    }
  }

  /// `queued`/`sent`: 이 기기가 기다리는 보내기면 기준 seq 를 둔다. 기다리지 않던 메시지(다른 기기가
  /// 보냄)의 live 전달이면 그때부터 기다린다(replay 로 되살리지 않는다).
  void _deliveryWait(TalkParticipant p, TalkMessage? m, int? seq) {
    if (_locked) return;
    final crid = m?.clientRequestId;
    var w = p.pendingReply;
    if (w == null || w.endAt(_clock()) != null) {
      if (_replaying) return;
      w = _awaitReply(p, m != null && m.mine ? crid : null);
    }
    if (w.requests.isEmpty || (crid != null && w.requests.contains(crid))) w.noteSeq(seq);
  }

  void _onLane(TalkLaneEvent e, String? crid, int? seq, DateTime at) {
    if (!_ours(e.groupId)) return;
    _noteLane(e.laneId, e.agentId);
    final inner = e.inner;
    switch (inner) {
      case AiMessageDelta():
        if (!_locked) _onDelta(e, inner, at);
      case AiMessageOutput():
        if (!_locked) _onOutput(e, inner, seq, at);
      case AiStreamGap() when inner.outputLimit:
        if (_locked) return;
        final open = _openDelta[e.laneId];
        if (open != null && inner.messageIds.contains(open.output!.messageId)) {
          _dropDelta(e.laneId);
        }
        _markGap(TalkGapKind.output, agentId: e.agentId);
      case AiInteractionDetected():
        // CLI 가 답 대신 확인을 묻는다: 기다림 대신 입력창 위 카드가 보인다.
        _entryOf(e)?.pendingReply = null;
        _forward?.call(inner, crid: crid, seq: seq);
      case AiRoomState() when !inner.phase.isCreating && inner.phase != AiPhase.active:
        // lane 이 멈췄거나 중단됐다.
        _entryOf(e)?.pendingReply?.end ??= PendingReplyEnd.stopped;
        _forward?.call(inner, crid: crid, seq: seq);
      case AiSessionEnded():
        _dropDelta(e.laneId);
        _stopTyping(e);
        _entryOf(e)?.pendingReply?.end ??= PendingReplyEnd.stopped;
        if (!_locked) {
          _insert(
            TalkMessage.system('session.ended.${inner.reason.wire}', agentId: e.agentId)
              ..seq = seq
              ..at = at,
          );
        }
        _forward?.call(inner, crid: crid, seq: seq);
      case AiHistoryCleared():
        // PC 가 이 lane 의 기록을 지웠다(§12.3): 이 lane 의 지난 출력을 시간줄에서 뺀다. 단체방
        // 메시지(사용자 글)는 단체방 기록이라 남는다.
        _dropDelta(e.laneId);
        _items.removeWhere(
          (i) =>
              i is TalkMessage &&
              i.sender == TalkSender.agent &&
              (i.laneId == e.laneId || (i.agentId == e.agentId && i.project == e.project)),
        );
        if (!_locked) {
          _insert(
            TalkMessage.system('lane.history_cleared', agentId: e.agentId, detail: e.project)
              ..seq = seq
              ..at = at,
          );
        }
        _forward?.call(inner, crid: crid, seq: seq);
      case AiMessageUser() || AiMessageDelivery():
        // lane 안의 입력 기록: 단체방의 `message.user`·`message.delivery` 로 이미 그린다.
        break;
      default:
        // 승인 카드·화면·lane 상태는 AI 방 컨트롤러의 검증된 흐름으로(그쪽이 잠금을 지킨다).
        _forward?.call(inner, crid: crid, seq: seq);
    }
  }

  /// 이 lane 이벤트의 줄: lane ID 로, 모르면 (agentId, project) 로.
  TalkParticipant? _entryOf(TalkLaneEvent e) =>
      entryOfLane(e.laneId) ?? entry(e.agentId, e.project);

  void _stopTyping(TalkLaneEvent e) {
    final p = _entryOf(e);
    if (p == null) return;
    p
      ..awaitingOutput = false
      ..deliveryQueued = false;
  }

  void _dropDelta(String laneId) {
    final d = _openDelta.remove(laneId);
    if (d != null) _items.remove(d);
  }

  TalkMessage? _outputByMessage(String laneId, String messageId) {
    for (final i in _items) {
      if (i is TalkMessage &&
          i.sender == TalkSender.agent &&
          i.laneId == laneId &&
          i.output!.messageId == messageId) {
        return i;
      }
    }
    return null;
  }

  void _onDelta(TalkLaneEvent e, AiMessageDelta d, DateTime at) {
    _stopTyping(e);
    var open = _openDelta[e.laneId];
    if (open != null && open.output!.messageId != d.messageId) {
      _dropDelta(e.laneId);
      open = null;
    }
    if (open == null) {
      if (_outputByMessage(e.laneId, d.messageId) != null) return; // 최종본이 이미 왔다
      open = TalkMessage.agent(
        agentId: e.agentId,
        laneId: e.laneId,
        project: e.project,
        turnMessageId: e.turn?.groupMessageId,
        output: AiOutputItem(messageId: d.messageId, generation: d.generation, text: ''),
      )..at = at;
      _tagScheduledOutput(open, e.agentId, e.project);
      _openDelta[e.laneId] = open;
      _insert(open);
    }
    open.output!.applyDelta(d);
  }

  void _onOutput(TalkLaneEvent e, AiMessageOutput o, int? seq, DateTime at) {
    _stopTyping(e);
    // 보낸 뒤의 다음 출력(화면 카드 포함)이 답이다: 기다림 말풍선을 이것이 대신한다. 보이는 글이 없는
    // 출력과 화면에 되비친 내 입력은 답이 아니다.
    final p = _entryOf(e);
    final w = p?.pendingReply;
    if (p != null && w != null && w.answeredBy(seq) && _isReply(w, o)) p.pendingReply = null;
    final open = _openDelta[e.laneId];
    if (open != null && open.output!.messageId == o.messageId) {
      _openDelta.remove(e.laneId);
      _items.remove(open);
      open.output!.applyFinal(o);
      // delta 에는 `turn` 이 없을 수 있다: 최종본이 알려 주면 그 차례에 묶는다.
      open.turnMessageId ??= e.turn?.groupMessageId;
      _insert(
        open
          ..seq = seq
          ..at = at,
      );
      return;
    }
    if (open != null) _dropDelta(e.laneId);
    final existing = _outputByMessage(e.laneId, o.messageId);
    if (existing != null) {
      existing.output!.applyFinal(o);
      existing.turnMessageId ??= e.turn?.groupMessageId;
      return;
    }
    final m = TalkMessage.agent(
        agentId: e.agentId,
        laneId: e.laneId,
        project: e.project,
        turnMessageId: e.turn?.groupMessageId,
        output: AiOutputItem(messageId: o.messageId, generation: o.generation, text: '')
          ..applyFinal(o),
      )
      ..seq = seq
      ..at = at;
    _tagScheduledOutput(m, e.agentId, e.project);
    _insert(m);
  }

  /// [o] 가 기다림 [w] 의 답이다: 보이는 글이 있고(가린 출력은 글이 없어도 답), 화면 블록이면 이
  /// 기기가 보낸 글의 되비침만은 아니다(줄 앞 프롬프트 문자·공백은 빼고 비교; 보낸 글 안에 들어 있고
  /// 그 절반 이상이면 되비침. 짧은 답이 질문 속 낱말과 같아도 답으로 본다).
  bool _isReply(PendingReply w, AiMessageOutput o) {
    if (o.masked) return true;
    final out = _foldEcho(o.text);
    if (out.isEmpty) return false;
    if (!o.screen) return true;
    for (final crid in w.requests) {
      final sent = _userByRequest(crid)?.text;
      if (sent == null) continue;
      final s = _foldEcho(sent);
      if (s.contains(out) && out.length * 2 >= s.length) return false;
    }
    return true;
  }

  static final _promptLead = RegExp(r'^[\s>❯›»$#]+');
  static final _spaces = RegExp(r'\s+');

  /// 줄마다 앞의 프롬프트 문자·공백을 빼고 공백을 하나로 접는다.
  static String _foldEcho(String s) => s
      .split('\n')
      .map((l) => l.replaceFirst(_promptLead, ''))
      .join(' ')
      .replaceAll(_spaces, ' ')
      .trim();

  // ------------------------------------------------------------ history

  /// `sync.snapshot` 의 단체방 항목을 적용한다: 타임라인을 snapshot 의 최근 기록으로 바꾸고(아직 서버에
  /// 없는 내 보내는 중 메시지는 남김), 더 오래된 기록이 있으면 [hasOlder]. 끊김 표시는 snapshot 이
  /// 기록 손상(`history != ok`)이나 해석 못 한 이벤트를 알릴 때만.
  void _applySnapshot(TalkSnapshotRoom s, {bool keepPending = true}) {
    _setGroup(s.state);
    final keep = [
      for (final i in _items)
        if (i is TalkMessage &&
            i.sender == TalkSender.user &&
            i.mine &&
            i.seq == null &&
            !i.state.isTerminal)
          i,
    ];
    // snapshot 은 최근 기록만 담는다: 버려지는 결정 대기 항목은 `sync.complete` 뒤 그 seq 까지 다시
    // 받는다([_continueRestore]).
    for (final i in keepPending ? _items : const <TalkItem>[]) {
      final q = i.seq;
      if (q != null && _awaitsDecision(i)) {
        _noteRestore(q);
        _restorePages = 0;
      }
    }
    _items.clear();
    _openDelta.clear();
    _orphanSteps.clear();
    _exchangeGmid = null;
    _pageRequest = null;
    loadingOlder = false;
    hasOlder = s.more || _locked;
    _contiguousFrom = null;
    if (_locked) return;
    if (s.events.isNotEmpty) _contiguousFrom = s.events.first.seq;
    if (s.history != 'ok' || s.skipped > 0) {
      _items.add(
        TalkGapItem(TalkGapKind.history)
          ..at = _now()
          ..seq = s.events.isEmpty ? null : s.events.first.seq,
      );
    }
    for (final e in s.events) {
      _applyHistory(e);
    }
    _items.addAll(keep);
  }

  /// 기록(snapshot·페이지)의 이벤트 하나. live 와 같은 병합 규칙이지만 seq 수락([SyncCursor])을 거치지
  /// 않고(이미 hwm 아래), typing·감지 카드·화면에 영향을 주지 않는다. 이미 있는 seq·메시지는 건너뛴다.
  void _applyHistory(TalkHistoryEvent e) {
    if (_locked) return;
    for (final i in _items) {
      if (i.seq == e.seq && i is! TalkGapItem) return;
    }
    final p = e.payload;
    switch (p) {
      case TalkUserMessage():
        _onUser(p, e.seq, e.timestamp, older: true);
      case TalkDelivery():
        _onDelivery(p, historical: true, seq: e.seq);
      case TalkRelayStep():
        _onRelayStep(p, e.seq, e.timestamp, historical: true);
      case TalkExchange():
        _onExchange(p, e.seq, e.timestamp, historical: true);
      case TalkLaneEvent():
        if (!_ours(p.groupId)) return;
        _noteLane(p.laneId, p.agentId);
        final inner = p.inner;
        switch (inner) {
          case AiMessageOutput():
            if (_outputByMessage(p.laneId, inner.messageId) != null) return;
            _insert(
              TalkMessage.agent(
                  agentId: p.agentId,
                  laneId: p.laneId,
                  project: p.project,
                  turnMessageId: p.turn?.groupMessageId,
                  output: AiOutputItem(
                    messageId: inner.messageId,
                    generation: inner.generation,
                    text: '',
                  )..applyFinal(inner),
                )
                ..seq = e.seq
                ..at = e.timestamp,
              older: true,
            );
          case AiSessionEnded():
            _insert(
              TalkMessage.system('session.ended.${inner.reason.wire}', agentId: p.agentId)
                ..seq = e.seq
                ..at = e.timestamp,
              older: true,
            );
          default:
            // 지난 감지 카드·lane 상태는 다시 띄우지 않는다(이미 끝났거나 live 가 알린다).
            break;
        }
      case TalkOrchPayload():
        _applyOrchHistory(p, e.seq, e.timestamp);
      default:
        break;
    }
  }

  /// 지금 더 오래된 기록을 요청할 수 있다.
  bool get canLoadOlder =>
      hasOlder &&
      !loadingOlder &&
      !_locked &&
      online &&
      supported &&
      group != null &&
      _items.length < TalkModelLimits.maxItems * 2;

  /// 다음 페이지의 `beforeSeq`: 빈틈 없는 구간의 아래 끝([_contiguousFrom]). 그 아래에 남은 결정 대기
  /// 항목(상한이 버리지 않음)은 경계로 쓰지 않는다: 그 사이에서 버려진 항목을 건너뛰지 않게.
  /// 경계를 모르면 가장 오래된 항목의 seq, 그것도 없으면 null(최근 페이지).
  int? get _pageBefore {
    final f = _contiguousFrom;
    if (f != null) return f;
    int? oldest;
    for (final i in _items) {
      final s = i.seq;
      if (s != null && (oldest == null || s < oldest)) oldest = s;
    }
    return oldest;
  }

  /// 더 오래된 기록 한 페이지를 요청한다([_pageBefore] 앞). 할 수 없으면 아무것도 안 한다.
  void loadOlder() {
    if (!canLoadOlder) return;
    final before = _pageBefore;
    try {
      _pageRequest = _send(
        TalkCommands.historyPage(roomId, beforeSeq: before),
        const _TalkPending(MessageTypes.historyPage),
      );
      _pageAsked = before;
      loadingOlder = true;
    } on Object {
      // 보내지 못했다: 다음 스크롤 때 다시 시도한다.
    }
  }

  // ------------------------------------------------------------ timeline

  /// seq 순서로 끼워 넣는다. seq 가 없으면 끝에 둔다. seq 가 있으면 그보다 큰 seq 를 가진 첫 항목
  /// 앞에(seq 없는 항목은 건너뛰어 비교하지 않는다). [older](기록 페이지)면 상한을 넘어도 오래된 것을
  /// 버리지 않는다(불러온 것을 바로 잃지 않게, [canLoadOlder] 가 2배에서 멈춘다).
  void _insert(TalkItem item, {bool older = false}) {
    final s = item.seq;
    var at = _items.length;
    if (s != null) {
      for (var i = 0; i < _items.length; i++) {
        final x = _items[i].seq;
        if (x != null && x > s) {
          at = i;
          break;
        }
      }
      // 순번 없이 다시 받은 결정 대기 카드·작업 줄은 지금 것이다: 지난 기록은 그 앞에 넣는다.
      while (older && at > 0 && _items[at - 1].seq == null && _items[at - 1] is TalkSignable) {
        at--;
      }
    }
    _items.insert(at, item);
    if (older) return;
    // 첫 live 항목: 그 위로는 빈틈이 없다(그 아래는 기록 페이지로 받는다).
    if (s != null && _contiguousFrom == null) _contiguousFrom = s;
    // 상한을 넘으면 오래된 것부터 버리되 결정을 기다리는 항목(결정 전 카드·승인 대기 작업·진행 중인
    // 서명)은 건너뛴다. 그런 항목만으로 2배를 넘으면(비정상 서버) 그때는 가장 오래된 것을 버린다.
    while (_items.length > TalkModelLimits.maxItems) {
      var i = _items.indexWhere((x) => !_awaitsDecision(x));
      if (i < 0) {
        if (_items.length <= TalkModelLimits.maxItems * 2) break;
        i = 0;
      }
      final old = _items.removeAt(i);
      _openDelta.removeWhere((_, v) => identical(v, old));
      // 버린 것은 Bridge 기록에서 다시 받을 수 있다. 빈틈 없는 구간은 이제 그 위부터다(아래에 남은
      // 결정 대기 항목을 경계로 삼지 않는다).
      final q = old.seq;
      final f = _contiguousFrom;
      if (q != null && (f == null || f <= q)) _contiguousFrom = q + 1;
      hasOlder = true;
    }
  }

  void _markGap(TalkGapKind kind, {String? agentId}) {
    final last = _items.isEmpty ? null : _items.last;
    if (last is TalkGapItem && last.kind == kind && last.agentId == agentId) return;
    _items.add(TalkGapItem(kind, agentId: agentId)..at = _now());
  }

  /// 기록을 다시 받을 수 없게 됐다(snapshot·epoch 변경). 아직 서버에 없는 내 보내는 중 메시지만
  /// 남기고 끊김을 표시한다.
  void _resetTimeline() {
    final keep = [
      for (final i in _items)
        if (i is TalkMessage &&
            i.sender == TalkSender.user &&
            i.mine &&
            i.seq == null &&
            !i.state.isTerminal)
          i,
    ];
    _items.clear();
    _openDelta.clear();
    _orphanSteps.clear();
    _exchangeGmid = null;
    _contiguousFrom = null;
    _restoreFloor = null;
    _items.add(TalkGapItem(TalkGapKind.history)..at = _now());
    _items.addAll(keep);
    hasOlder = true;
  }

  TalkMessage? _userByRequest(String crid) {
    for (final i in _items) {
      if (i is TalkMessage && i.sender == TalkSender.user && i.clientRequestId == crid) {
        return i;
      }
    }
    return null;
  }

  TalkMessage? _userByMessage(String messageId) {
    for (final i in _items) {
      if (i is TalkMessage && i.sender == TalkSender.user && i.messageId == messageId) {
        return i;
      }
    }
    return null;
  }

  // ------------------------------------------------------------ icons

  /// 캐시된 사용자 PNG. 없거나 디코딩에 실패한 적이 있으면 null(화면은 preset).
  Uint8List? iconBytes(TalkParticipant p) {
    final id = p.iconId;
    if (id == null || _brokenIcons.contains(id)) return null;
    return _icons[id];
  }

  /// 화면의 디코더가 실패했다: 이 iconId 는 앞으로 preset 으로 그린다(앱이 죽지 않음, 설계 §1.5).
  void markIconBroken(String iconId) {
    _brokenIcons.add(iconId);
    while (_brokenIcons.length > _maxRemembered) {
      _brokenIcons.remove(_brokenIcons.first);
    }
    _icons.remove(iconId);
  }

  // ------------------------------------------------------------ images (설계 §6.3)

  /// 받은 이미지(imageId → 바이트). 가장 최근에 본 것이 끝. 항목·바이트 상한을 넘으면 앞에서 버린다.
  final LinkedHashMap<String, Uint8List> _images = LinkedHashMap();
  int _imageCacheBytes = 0;

  /// 받는 중인 이미지(조각을 차례로).
  final Map<String, _ImageFetch> _imageFetch = {};

  /// 차례를 기다리는 이미지(동시에 [TalkModelLimits.maxImageFetches] 장까지 받는다).
  final List<TalkAgentImage> _imageQueue = [];

  /// 받지 못한 이미지 → 오류 코드. "다시"를 누르기 전에는 다시 묻지 않는다.
  final LinkedHashMap<String, String> _imageFailed = LinkedHashMap();

  /// 이미지 하나의 화면 상태.
  TalkImageLoad imageState(String imageId) {
    if (_images.containsKey(imageId)) return TalkImageLoad.ready;
    if (_imageFailed.containsKey(imageId)) return TalkImageLoad.failed;
    if (_imageFetch.containsKey(imageId) || _imageQueue.any((i) => i.imageId == imageId)) {
      return TalkImageLoad.loading;
    }
    return TalkImageLoad.idle;
  }

  /// 받은 이미지 바이트(형식·크기·시그니처를 확인한 것). 없으면 null. 본 것은 최근 쪽으로 옮긴다.
  Uint8List? imageOf(String imageId) {
    final b = _images.remove(imageId);
    if (b != null) _images[imageId] = b;
    return b;
  }

  /// 받지 못한 이유(오류 코드). 없으면 null.
  String? imageError(String imageId) => _imageFailed[imageId];

  /// 화면이 이미지를 보이려 한다: 없으면 받는다(이미 받았거나 받는 중이거나 실패했으면 아무것도 안
  /// 함). 연결이 없거나 잠겼으면 나중에 다시 부른다.
  void requestImage(TalkAgentImage img) {
    final id = img.imageId;
    if (_locked ||
        !online ||
        !supported ||
        img.roomId != groupId ||
        _images.containsKey(id) ||
        _imageFailed.containsKey(id) ||
        _imageFetch.containsKey(id) ||
        _imageQueue.any((i) => i.imageId == id)) {
      return;
    }
    if (_imageFetch.length >= TalkModelLimits.maxImageFetches) {
      if (_imageQueue.length < TalkModelLimits.maxImageQueue) _imageQueue.add(img);
      return;
    }
    _startImage(img);
  }

  /// "다시": 실패를 잊고 다시 받는다.
  void retryImage(TalkAgentImage img) {
    _imageFailed.remove(img.imageId);
    requestImage(img);
  }

  /// 화면의 디코더가 실패했다: 바이트를 버리고 실패로 둔다(앱은 오류 표시).
  void markImageBroken(String imageId) {
    final b = _images.remove(imageId);
    if (b != null) _imageCacheBytes -= b.length;
    _imageFailedAdd(imageId, 'image.decode');
  }

  void _imageFailedAdd(String imageId, String code) {
    _imageFailed.remove(imageId);
    _imageFailed[imageId] = code;
    while (_imageFailed.length > _maxRemembered) {
      _imageFailed.remove(_imageFailed.keys.first);
    }
  }

  void _startImage(TalkAgentImage img) {
    final f = _ImageFetch(img);
    _imageFetch[img.imageId] = f;
    if (!_askPart(f)) _imageDone(img.imageId);
  }

  /// 다음 조각을 묻는다. 보내지 못하면 false(그 이미지는 받는 중에서 빠진다; 다음에 다시 묻는다).
  bool _askPart(_ImageFetch f) {
    final g = groupId;
    if (g == null) return false;
    try {
      _send(
        TalkCommands.imageGet(g, f.ref.imageId, part: f.next),
        _TalkPending(MessageTypes.imageGet, (f.ref.imageId, f.next)),
      );
      return true;
    } on Object {
      return false;
    }
  }

  /// 받는 중에서 빼고 기다리던 다음 이미지를 시작한다.
  void _imageDone(String imageId) {
    _imageFetch.remove(imageId);
    while (_imageQueue.isNotEmpty && _imageFetch.length < TalkModelLimits.maxImageFetches) {
      final next = _imageQueue.removeAt(0);
      if (_images.containsKey(next.imageId) || _imageFailed.containsKey(next.imageId)) continue;
      _startImage(next);
    }
  }

  void _imageFailedWith(String imageId, String code) {
    _imageFailedAdd(imageId, code);
    _imageDone(imageId);
  }

  void _onImagePart(TalkImageResult p, String? crid) {
    final pend = _take(crid, const {MessageTypes.imageGet});
    if (pend == null) return;
    final ref = pend.ref;
    // 물은 것과 다른 답(다른 이미지·조각)이면 물은 이미지를 실패로 둔다: 답을 버리기만 하면
    // 다음 조각을 묻지 않아 "받는 중"에 영영 머문다.
    if (ref is! (String, int)) {
      if (_imageFetch.containsKey(p.imageId)) _imageFailedWith(p.imageId, 'image.mismatch');
      return;
    }
    final f = _imageFetch[ref.$1];
    if (f == null) return;
    if (ref.$1 != p.imageId || ref.$2 != p.part || f.next != p.part) {
      _imageFailedWith(ref.$1, 'image.mismatch');
      return;
    }
    // 알린 형식·크기와 다르면 받지 않는다.
    if (p.roomId != f.ref.roomId || p.mime != f.ref.mime || p.bytes != f.ref.bytes) {
      _imageFailedWith(p.imageId, 'image.mismatch');
      return;
    }
    f.data.add(p.data);
    f.next++;
    if (f.next < p.parts) {
      if (!_askPart(f)) _imageDone(p.imageId);
      return;
    }
    final bytes = f.data.takeBytes();
    if (bytes.length != f.ref.bytes || !talkImageMagicMatches(f.ref.mime, bytes)) {
      _imageFailedWith(p.imageId, 'image.mismatch');
      return;
    }
    if (_locked) {
      _imageDone(p.imageId);
      return;
    }
    _images[p.imageId] = bytes;
    _imageCacheBytes += bytes.length;
    while (_images.length > TalkModelLimits.maxImages ||
        (_imageCacheBytes > TalkModelLimits.maxImageCacheBytes && _images.length > 1)) {
      final first = _images.keys.first;
      _imageCacheBytes -= _images.remove(first)!.length;
    }
    _imageDone(p.imageId);
  }

  void _onImageError(Object? ref, String code) {
    if (ref is! (String, int)) return;
    if (!_imageFetch.containsKey(ref.$1)) return;
    _imageFailedWith(ref.$1, code);
  }

  /// 받는 중인 것을 모두 잊는다(연결이 끊김; 화면이 다시 부르면 처음부터 받는다).
  void _imagesStop() {
    _imageFetch.clear();
    _imageQueue.clear();
  }

  /// 받은 이미지도 지운다(잠금·방 없어짐).
  void _imagesForget() {
    _imagesStop();
    _images.clear();
    _imageCacheBytes = 0;
    _imageFailed.clear();
  }

  void _maybeFetchIcon(TalkParticipant p) {
    final id = p.iconId;
    final g = roomId;
    if (id == null ||
        !online ||
        !supported ||
        _icons.containsKey(id) ||
        _brokenIcons.contains(id) ||
        _iconFailed.contains(id) ||
        _iconInFlight.contains(id)) {
      return;
    }
    try {
      _send(TalkCommands.agentIcon(g, p.agentId, id), _TalkPending(MessageTypes.agentIcon, id));
      _iconInFlight.add(id);
    } on Object {
      // 보내지 못하면 preset 으로 둔다. 다음 상태 변경 때 다시 묻는다.
    }
  }

  // ------------------------------------------------------------ user actions

  AiLink _requireOnline() {
    final l = _link;
    if (l == null || !l.online) throw StateError('not connected');
    if (!supported) throw StateError('ai talk is not supported');
    return l;
  }

  void _requireUnlocked() {
    if (_locked) throw StateError('app is locked');
  }

  String _requireGroup() {
    if (group == null) throw StateError('unknown chat room');
    return roomId;
  }

  _TalkPending? _take(String? crid, Set<String> types) {
    if (crid == null) return null;
    final p = _pending[crid];
    if (p == null || !types.contains(p.type)) return null;
    return _pending.remove(crid);
  }

  String _send(Envelope e, _TalkPending p) {
    final l = _requireOnline();
    final crid = e.clientRequestId!;
    _pending[crid] = p;
    try {
      l.send(e);
    } on Object {
      _pending.remove(crid);
      rethrow;
    }
    return crid;
  }

  /// PC 에 등록·승인되고 handle 이 있는 실행 프로필을 초대한다. 요청 id 를 돌려준다.
  String invite(String profileId) {
    _requireUnlocked();
    lastError = null;
    return _send(
      TalkCommands.invite(_requireGroup(), profileId),
      const _TalkPending(MessageTypes.groupInvite),
    );
  }

  /// 여러 프로필을 **차례로** 초대한다(앞 초대의 답이 오면 다음). 하나가 실패해도 나머지는 보낸다.
  void inviteAll(List<String> profileIds) {
    _inviteQueue.addAll(profileIds);
    _pumpInvites();
  }

  /// 초대를 기다리는 중이다(차례 대기 포함).
  bool get inviting =>
      _inviteQueue.isNotEmpty || _pending.values.any((p) => p.type == MessageTypes.groupInvite);

  void _pumpInvites() {
    while (_inviteQueue.isNotEmpty) {
      if (_pending.values.any((p) => p.type == MessageTypes.groupInvite)) return;
      final id = _inviteQueue.removeAt(0);
      // 앞 초대의 실패([lastError])를 다음 초대가 지우지 않게 둔다.
      final shown = lastError;
      try {
        invite(id);
        lastError = shown;
        return;
      } on Object {
        // 보내지 못했다(연결 끊김·잠금): 남은 초대도 지금은 보낼 수 없다. 방은 남는다.
        lastError = _locked ? 'app.locked' : 'link.lost';
        _inviteQueue.clear();
      }
    }
  }

  void remove(String agentId) {
    _requireUnlocked();
    lastError = null;
    _send(
      TalkCommands.remove(_requireGroup(), agentId),
      _TalkPending(MessageTypes.groupRemove, agentId),
    );
    _autoPrefs?.clearStopped(roomId, agentId);
  }

  // 채팅방마다 폴더가 하나다(에이전트마다 lane 하나): 명령에 `project` 를 넣지 않는다(Bridge 가 방의
  // 폴더를 쓴다). [project] 인자는 화면이 줄을 고를 때만 쓴다.

  /// 주인의 시작. 이 폰에서 멈춘 기록을 지운다(다음에 열 때 다시 자동 시작 대상).
  void start(String agentId, {String? project}) {
    _sendStart(agentId);
    _autoPrefs?.clearStopped(roomId, agentId);
  }

  void _sendStart(String agentId) {
    _requireUnlocked();
    lastError = null;
    _send(
      TalkCommands.start(_requireGroup(), agentId),
      _TalkPending(MessageTypes.participantStart, agentId),
    );
  }

  /// 멈춤은 잠긴 동안에도 보낸다(줄이는 동작). 주인이 멈춘 에이전트는 열 때 자동 시작하지 않는다.
  void stop(String agentId, {String? project}) {
    lastError = null;
    _send(
      TalkCommands.stop(_requireGroup(), agentId),
      _TalkPending(MessageTypes.participantStop, agentId),
    );
    _autoPrefs?.markStopped(roomId, agentId);
  }

  // ------------------------------------------------------------ auto start on open

  /// 화면이 이 방을 열었다(주인의 동작). 설정이 켜져 있으면 이번 열기에 **한 번**, 이 연결의
  /// 동기화와 참가자 상태를 받은 뒤 꺼진 에이전트에 `participant.start` 를 보낸다
  /// ([autoStartQuiet] 동안 새 상태가 없을 때). Bridge 는 스스로 lane 을 띄우지 않는다.
  void roomOpened() {
    _autoArmed = _autoPrefs?.enabled ?? false;
    _autoMaybe();
  }

  /// 화면이 방을 닫았다: 아직 하지 않은 자동 시작을 버린다.
  void roomClosed() {
    _autoArmed = false;
    _autoTimer?.cancel();
    _autoTimer = null;
  }

  /// [autoStarted] 를 한 번 꺼낸다(알림용).
  int? takeAutoStarted() {
    final n = autoStarted;
    autoStarted = null;
    return n;
  }

  void _autoLinkReset() {
    _linkSynced = false;
    _freshAgents.clear();
    _autoTimer?.cancel();
    _autoTimer = null;
  }

  bool get _autoReady =>
      _autoArmed &&
      online &&
      supported &&
      !_locked &&
      _linkSynced &&
      group != null &&
      _freshAgents.isNotEmpty;

  void _autoMaybe() {
    if (!_autoReady) return;
    _autoTimer?.cancel();
    _autoTimer = _timer(autoStartQuiet, _autoRun);
  }

  void _autoRun() {
    _autoTimer = null;
    if (!_autoReady) return;
    _autoArmed = false;
    final prefs = _autoPrefs;
    if (prefs == null || !prefs.enabled) return;
    var n = 0;
    String? failed;
    for (final a in _agentOrder.toList()) {
      if (!_autoEligible(a, prefs)) continue;
      try {
        _sendStart(a);
        n++;
      } on Object {
        // 보내지 못했다(연결 끊김 등): 남은 것도 지금은 못 보낸다. 다시 시도하지 않는다.
        failed = 'link.lost';
        break;
      }
    }
    if (failed != null) lastError = failed;
    if (n > 0) autoStarted = n;
    if (n > 0 || failed != null) _changed?.call();
  }

  /// 자동 시작 대상: 이 연결에서 상태를 받았고, handle 이 있으며, 모든 lane 이 `offline`(끝남·
  /// 재시작으로 중단)이고, 이 폰에서 주인이 멈추지 않았고, 시작을 기다리는 중이 아니다.
  /// `installed`(lane 없음)·`needs_reapproval`·`error`·`limited_manual`·시작 중·실행 중은 빼고
  /// 아무것도 보이지 않는다(기존 화면이 그 상태를 보인다).
  bool _autoEligible(String agentId, TalkAutoStartPrefs prefs) {
    if (!_freshAgents.contains(agentId)) return false;
    final lanes = lanesOf(agentId);
    if (lanes.isEmpty) return false;
    for (final l in lanes) {
      if (!l.hasHandle || !l.hasLane || l.state != TalkAgentState.offline) return false;
    }
    if (prefs.ownerStopped(roomId, agentId)) return false;
    return !_pending.values.any(
      (p) => p.type == MessageTypes.participantStart && p.ref == agentId,
    );
  }

  /// 같은 폴더 순서 대기(`reason:"waiting_for"`)를 풀고 이 에이전트에게 지금 보낸다
  /// (§12.2 `participant.next`, 답은 단체방 `room.state`).
  void next(String agentId, {String? project}) {
    _requireUnlocked();
    lastError = null;
    final p = entry(agentId, project);
    if (p == null || !p.waiting) throw StateError('agent is not waiting');
    _send(
      TalkCommands.next(_requireGroup(), agentId),
      _TalkPending(MessageTypes.participantNext, agentId),
    );
  }

  /// 내 메시지 [m] 이 아직 전달되지 않았고 받을 에이전트가 작업 중이거나 다른 에이전트를 기다리는
  /// 곳("바로 전달" 버튼을 보일 대상). Bridge 가 `ai.sendnow.v1` 을 알릴 때만. 그 에이전트에게 전달
  /// 상태가 아직 없고(쓰기 전), 받을 줄이 `running`(자기 앞 작업 뒤에서 기다림: Bridge 는 이때
  /// `waiting_for` 를 보내지 않는다) 또는 `waiting_for` 이며, 이어 답하기 여러 대상이면 지금 차례인
  /// 첫 단계만. 실제로 기다리지 않으면 Bridge 가 `ai.not_waiting` 으로 답한다.
  List<String> deliverNowAgents(TalkMessage m) {
    if (!supportsSendNow || _locked) return const [];
    if (m.sender != TalkSender.user || !m.mine || m.messageId == null) return const [];
    final s = m.shownState;
    if (s == AiDelivery.sending || s == AiDelivery.failed || s == AiDelivery.deliveryUnknown) {
      return const [];
    }
    final relayFirst = m.relay && m.targets.length > 1 ? m.relayCurrent : null;
    return [
      for (final t in m.targets)
        if (m.perAgent[t] == null &&
            m.relayStateOf(t) == TalkRelayState.pending &&
            (relayFirst == null || relayFirst == t) &&
            _busyOrWaiting(entry(t, m.routedProject)))
          t,
    ];
  }

  static bool _busyOrWaiting(TalkParticipant? p) =>
      p != null && (p.waiting || p.state == TalkAgentState.running);

  /// "바로 전달": 기다리는 내 메시지 [m] 을 [agentId] 에게 지금 쓴다(작업 중이어도, §12.2
  /// `participant.next{groupMessageId}`). 그 에이전트가 질문을 보이는 중이면 Bridge 가 거절하고
  /// 메시지는 그대로 기다린다.
  void deliverNow(TalkMessage m, String agentId) {
    _requireUnlocked();
    lastError = null;
    final id = m.messageId;
    if (!supportsSendNow || id == null) throw StateError('deliver now is not available');
    final p = entry(agentId, m.routedProject);
    if (!_busyOrWaiting(p)) throw StateError('agent is not busy or waiting');
    _send(
      TalkCommands.next(_requireGroup(), agentId, project: p!.project, groupMessageId: id),
      _TalkPending(MessageTypes.participantNext, agentId),
    );
  }

  /// (agentId, project) lane 이 기다리는 앞 에이전트의 표시 이름(§12.3 `waitingFor` 는 agentId,
  /// 같은 폴더이므로 같은 프로젝트). 모르면 null. 원격 텍스트다(화면이 다듬는다).
  String? waitingForName(String agentId, {String? project}) {
    final w = entry(agentId, project)?.waitingFor;
    return w == null ? null : participant(w)?.name;
  }

  /// 수동 한도 표시. 자동 감지(`limited?`)는 에이전트를 빼지 않으며, 빼는 것은 이것뿐이다(설계 §5.3).
  void setLimited(String agentId, {required bool on, DateTime? until}) {
    _requireUnlocked();
    lastError = null;
    final now = _now();
    _send(
      TalkCommands.limited(_requireGroup(), agentId, on: on, until: until, now: now),
      _TalkPending(MessageTypes.participantLimited, agentId),
    );
    // 한도 표시는 에이전트 단위(§12.2 `participant.limited` 에 project 없음): 모든 줄에.
    for (final p in lanesOf(agentId)) {
      p.manualUntil = on ? until : null;
    }
  }

  /// 원문을 한 번 보낸다. 토큰 해석·대상은 서버가 정한다. 입력창 위 칩([uploads])이 있으면 모두
  /// 끝났을 때만 그 첨부를 함께 보내고(`message.send{attachments}`), 칩을 비우고 사본을 지운다. 아직
  /// 올리는 중이면 [StateError](자동으로 보내지 않는다).
  TalkMessage sendMessage(String text) {
    _requireUnlocked();
    final ups = uploads;
    if (ups.isNotEmpty && !ups.allDone) throw StateError('uploads are not done');
    final views = [for (final u in ups.items) _viewOfUpload(u)];
    final item = _sendText(text, views);
    if (ups.isNotEmpty) TalkUploads.discardSent(ups.takeForSend());
    return item;
  }

  TalkMessage _sendText(String text, List<TalkAttachmentView> attachments) {
    final env = TalkCommands.send(
      _requireGroup(),
      text,
      attachments: [for (final a in attachments) a.id],
    );
    final item = TalkMessage.user(
      clientRequestId: env.clientRequestId!,
      mine: true,
      text: text,
      secret: false,
    )
      ..at = _now()
      ..attachments = attachments;
    _send(env, _TalkPending(MessageTypes.messageSend, item));
    _items.add(item);
    // 보내는 즉시 받을 에이전트 쪽에 기다림 말풍선을 켠다. 대상은 미리보기로 짐작하고(서버가 정한다),
    // `message.user` 의 실제 대상으로 고친다([_onUser]).
    // 상태 추정(`idle` 등)과 상관없이 멈추지 않은 대상 줄이면 모두 기다린다.
    final routing = previewTalkRouting(text, routeParticipants, knownProjects).routing;
    if (routing != null) {
      for (final t in laneTargets(routing.targets, routing.project)) {
        final lane = t.lane;
        if (lane != null && lane.hasLane && !talkLaneStopped(lane.state)) {
          _awaitReply(lane, item.clientRequestId);
        }
      }
    }
    return item;
  }

  /// [m] 을 에이전트 [agentId] 에게만 다시 보낼 글: `@handle` + 원문의 `#프로젝트` 토큰 + 본문.
  /// 그 에이전트에게 handle 이 없거나 원문을 해석하지 못하면 null(그 에이전트만 고를 수 없다).
  String? retryTextFor(TalkMessage m, String agentId) {
    final text = m.text;
    final a = participant(agentId);
    if (text == null || a == null || !a.hasHandle) return null;
    final TalkParsedMessage parsed;
    try {
      parsed = parseTalkRouting(text);
    } on TalkRouteError {
      return null;
    }
    return [
      '@${a.handle}',
      for (final t in parsed.tokens)
        if (t.kind == TalkRouteTokenKind.project) t.display,
      parsed.body,
    ].join(' ');
  }

  /// 사용자가 누른 "재시도": 실패·전달 불명인 내 메시지의 글을 **새 보내기**로 한 번 보낸다
  /// ([sendMessage], 기다림 말풍선도 그 길로 켜진다). [agentId] 가 있으면 그 에이전트에게만
  /// (`@handle`, [retryTextFor]). 옛 항목은 [TalkMessage.retried]·[TalkMessage.retriedAgents] 로
  /// 표시한다. 비밀 메시지는 값이 없어 할 수 없다. `delivery_unknown` 확인은 화면이 먼저 받는다.
  TalkMessage retryMessage(TalkMessage m, {String? agentId}) {
    final text = m.text;
    if (m.sender != TalkSender.user || !m.mine || m.secret || text == null || m.retried) {
      throw StateError('cannot resend this message');
    }
    final String out;
    if (agentId == null) {
      // 이미 따로 다시 보낸 에이전트가 있으면 전체 재시도는 그 에이전트에게 또 보낸다: 막는다.
      if (m.retriedAgents.isNotEmpty) throw StateError('already resent to some agents');
      out = text;
    } else {
      if (m.retriedAgents.contains(agentId)) throw StateError('already resent');
      out = retryTextFor(m, agentId) ?? (throw StateError('agent has no handle'));
    }
    _requireUnlocked();
    // 첨부 id 도 함께 다시 보낸다(이미 방 폴더에 쓴 것은 Bridge 가 다시 쓰지 않는다, 설계 §3.3).
    final next = _sendText(out, List.of(m.attachments));
    if (agentId == null) {
      m.retried = true;
    } else {
      m.retriedAgents.add(agentId);
    }
    return next;
  }

  /// 비밀 입력. [input] 은 성공·실패와 상관없이 비운다. 값은 모델에 남지 않는다.
  TalkMessage sendSecret(SecretInput input) {
    if (_locked) {
      input.clear();
      throw StateError('app is locked');
    }
    final AiLink l;
    final String g;
    try {
      g = _requireGroup();
      l = _requireOnline();
    } on Object {
      input.clear();
      rethrow;
    }
    final value = input.take();
    if (value.isEmpty) throw StateError('empty secret');
    final enc = TalkSecretSendFrame.encode(roomId: g, value: value);
    final item = TalkMessage.user(
      clientRequestId: enc.clientRequestId,
      mine: true,
      text: null,
      secret: true,
    )..at = _now();
    _pending[enc.clientRequestId] = _TalkPending(MessageTypes.messageSend, item);
    try {
      l.sendFrame(enc.frame);
    } on Object {
      _pending.remove(enc.clientRequestId);
      rethrow;
    }
    _items.add(item);
    return item;
  }

  void requestProjects() {
    _requireUnlocked();
    if (_projectsRequest != null) return;
    projectsError = null;
    _projectsRequest = _send(
      TalkCommands.projectsList(_requireGroup()),
      const _TalkPending(MessageTypes.aiProjectsList),
    );
  }

  /// 화면 모드 키를 고른 **한** lane(에이전트 + 프로젝트)에게.
  void sendKey(String agentId, AiKey key, {String? project}) {
    _requireUnlocked();
    final p = entry(agentId, project);
    if (p == null) throw StateError('unknown agent');
    _send(
      TalkCommands.key(_requireGroup(), agentId, key),
      _TalkPending(MessageTypes.messageKey, agentId),
    );
  }

  /// route_error 카드에서 고른 [choice] 로 문제 토큰을 바꾼 글(초안용). 보내지 않는다.
  String? correctedText(TalkRouteErrorItem item, String choice) {
    final text = item.text;
    if (text == null || !item.choices.contains(choice)) return null;
    final prefix = item.token.startsWith('#') ? '#' : '@';
    final bad = item.token.endsWith(',') || item.token.endsWith(':')
        ? item.token.substring(0, item.token.length - 1)
        : item.token;
    final fixed = '$prefix$choice';
    if (bad.isEmpty) return '$fixed $text';
    // 접두 안의 같은 토큰(대소문자 무시)만 바꾼다. 본문은 건드리지 않는다.
    final parsed = _prefixEnd(text);
    final head = text.substring(0, parsed);
    final tail = text.substring(parsed);
    final re = RegExp(
      '(^|\\s)${RegExp.escape(bad)}(?=[,:]?(\\s|\$))',
      caseSensitive: false,
    );
    if (!re.hasMatch(head)) return '$fixed $text';
    return head.replaceFirstMapped(re, (m) => '${m[1]}$fixed') + tail;
  }

  int _prefixEnd(String text) {
    try {
      return parseTalkRouting(text).prefixEnd;
    } on TalkRouteError {
      return text.length;
    }
  }

  void dismiss(TalkRouteErrorItem item) => _items.remove(item);

  /// 이 기기 메모리의 대화만 지운다(Bridge 기록은 남는다).
  void clearLocal() {
    _orchLock();
    _items.clear();
    _openDelta.clear();
    _orphanSteps.clear();
    _exchangeGmid = null;
    _contiguousFrom = null;
  }
}

/// 에이전트 이미지의 화면 상태.
enum TalkImageLoad { idle, loading, ready, failed }

/// 받는 중인 이미지 한 장.
class _ImageFetch {
  _ImageFetch(this.ref);
  final TalkAgentImage ref;
  final BytesBuilder data = BytesBuilder(copy: false);
  int next = 0;
}
