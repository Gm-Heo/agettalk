/// AI Talk 단체방 화면 (설계 ai-talk-group, PROTOCOL.md §12, capability `ai.group.v1`).
///
/// - 위: 참가자 칩(아이콘·이름·상태 점·"추정"), 탭하면 참가자 시트.
/// - 가운데: 하나의 타임라인. 에이전트마다 독립 말풍선, 출력 전이면 점 세 개(응답 대기).
///   `limited?`·`login_needed?` 는 추정 안내로만 보이며 에이전트를 빼지 않는다.
/// - 감지 카드: 머리에 에이전트 이름·프로젝트·"감지됨(미확인)". 선택지나 직접 입력(카드의 lane ID 로
///   `interaction.input`, 비밀 입력은 없음)으로 답한다. 카드는 타임라인에 들어가지 않고 입력창 바로 위
///   고정 패널([InteractionDock])에 보인다. 답이 끝나면 사라지고, 이 기기의 답이 실패하면 오류와
///   함께 남아 닫을 수 있다.
/// - 화면 모드 "보기": 고른 **한** 에이전트의 터미널 화면과 키 막대(키는 그 에이전트에게만).
/// - 입력: `@` 자동완성(칩처럼 보임), 미리보기는 참고일 뿐 대상은 서버가 정한다. `#프로젝트`는 없다
///   (채팅방마다 폴더가 하나다).
///   route_error 는 보내지 않은 메시지 카드로 바뀌고, 고르면 **초안만** 고친다(자동 재전송 없음).
/// - 연결이 끊기거나 잠기면 보내지 않고 초안으로 둔다. 열려 있는 동안 화면 보호를 요청한다.
library;

import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/foundation.dart' show defaultTargetPlatform;
import 'package:flutter/material.dart';

import '../../protocol/ai_rooms.dart' show AiInteractionState, AiPhase;
import '../../protocol/ai_talk.dart' show TalkAttachLimits;
import '../../protocol/ai_talk_routing.dart';
import '../../session/ai_room_model.dart';
import '../../session/ai_rooms_controller.dart';
import '../../session/ai_talk_controller.dart';
import '../../session/ai_talk_model.dart';
import '../../session/pending_reply.dart';
import '../../session/room_repository.dart';
import '../../session/talk_uploads.dart';
import '../attach_picker.dart';
import '../privacy.dart';
import '../talk_icons.dart';
import '../talk_text.dart';
import '../theme.dart';
import '../widgets/attach_strip.dart';
import '../widgets/chat_meta.dart';
import '../widgets/dev_fake_banner.dart';
import '../widgets/interaction_card.dart';
import '../widgets/interaction_dock.dart';
import '../widgets/jump_to_latest.dart';
import '../widgets/key_bar.dart';
import '../widgets/safe_cli_text.dart';
import '../widgets/talk_browser_widgets.dart';
import '../widgets/talk_orch_widgets.dart';
import '../widgets/talk_participant_sheet.dart';
import '../widgets/talk_widgets.dart';
import '../widgets/terminal_screen_view.dart';
import '../widgets/ui_kit.dart';

/// 입력을 지금 보낼 수 없는 이유(고정 문구). null 이면 보낼 수 있다.
String? talkInputLockReason(AiTalkController t, {required bool appLocked}) {
  if (!t.online) return '연결 끊김';
  if (!t.supported) return '이 Bridge는 AI Talk를 지원하지 않습니다';
  if (appLocked) return '화면 잠김';
  final g = t.group;
  if (g == null) return '채팅방이 없습니다';
  if (g.emergency) return 'PC에서 긴급 차단 중 (CLI는 계속 실행됨)';
  if (t.historyLocked) return talkHistoryLocked;
  return null;
}

/// AI 채팅방 하나([roomId])의 화면.
class AiTalkScreen extends StatefulWidget {
  const AiTalkScreen({
    super.key,
    required this.repo,
    required this.roomId,
    this.picker = const PlatformAttachPicker(),
  });
  final RoomRepository repo;
  final String roomId;

  /// 첨부 고르기(카메라·앨범·파일). 시험은 가짜를 넣는다.
  final TalkAttachPicker picker;

  @override
  State<AiTalkScreen> createState() => _AiTalkScreenState();
}

class _AiTalkScreenState extends State<AiTalkScreen> {
  final _input = TalkComposerController();
  final _focus = FocusNode();
  /// 타임라인 스크롤과 "최신으로" 버튼.
  final _jump = TimelineJump();
  AppLock? _lock;

  /// 화면 모드로 보고 있는 줄(agentId, project). 키는 이 lane 에게만 간다.
  TalkLaneKey? _screenKey;

  /// 연 때의 이 방 컨트롤러. 방이 목록에서 빠져도 참조만 남는다(화면은 "없어짐"을 보인다).
  AiTalkController? _ctl;

  /// 사용자가 닫은 실패 카드(같은 객체).
  final Set<AiApprovalCard> _dismissed = Set.identity();

  RoomRepository get repo => widget.repo;
  AiTalkController get talk => _ctl!;
  AiRoomsController get ai => repo.ai;
  bool get _appLocked => AppLockScope.maybeOf(context)?.locked ?? false;

  /// 방이 아직 목록에 있다.
  bool get _present => _ctl != null && identical(repo.talks.room(widget.roomId), _ctl);

  @override
  void initState() {
    super.initState();
    PrivacyChannel.retainSecure();
    _ctl = repo.talks.room(widget.roomId);
    final t = _ctl;
    if (t != null && t.draft.isNotEmpty) _input.text = t.draft;
    _input.addListener(_keepDraft);
    _focus.addListener(_onComposerFocus);
    // 방을 연 주인의 동작: 설정이 켜져 있으면 꺼진 에이전트를 한 번 시작한다(동기화·참가자 상태 뒤).
    repo.addListener(_onAutoStarted);
    t?.roomOpened();
    // 앱을 열었을 때 이 기기에 대화가 없으면 Bridge 기록의 최근 페이지를 받는다.
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted || _ctl == null || talk.items.isNotEmpty) return;
      _loadOlder();
    });
  }

  void _loadOlder() {
    if (!_present || !talk.canLoadOlder) return;
    talk.loadOlder();
    if (mounted) setState(() {});
  }

  /// 위(오래된 쪽) 끝 가까이 스크롤하면 다음 페이지.
  bool _onScroll(ScrollNotification n) {
    if (n.metrics.axis == Axis.vertical && n.metrics.extentAfter < 240) _loadOlder();
    return false;
  }

  void _keepDraft() => _ctl?.draft = _input.text;

  /// 열 때 자동 시작의 알림(한 번).
  void _onAutoStarted() {
    final n = _ctl?.takeAutoStarted();
    if (n != null) _snack('에이전트 $n개를 시작했습니다');
  }

  /// 입력창을 누르면(포커스) 맨 아래로 내려간다.
  void _onComposerFocus() {
    if (_focus.hasFocus) _jump.toLatest();
  }

  /// 기다림이 "응답이 없습니다"로 바뀔 때 다시 그린다(가장 가까운 시간 초과 한 번).
  Timer? _replyTimeout;

  void _armReplyTimeout(List<PendingReply> waits, Duration now) {
    _replyTimeout?.cancel();
    _replyTimeout = null;
    Duration? next;
    for (final w in waits) {
      final left = w.remaining(now);
      if (left != null && (next == null || left < next)) next = left;
    }
    if (next == null) return;
    _replyTimeout = Timer(next, () {
      if (mounted) setState(() {});
    });
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final lock = AppLockScope.maybeOf(context);
    if (!identical(lock, _lock)) {
      _lock?.removeListener(_onLock);
      _lock = lock?..addListener(_onLock);
    }
  }

  void _onLock() {
    if (_lock?.locked ?? false) {
      _input.value = TextEditingValue.empty;
      _screenKey = null;
    }
  }

  @override
  void dispose() {
    repo.removeListener(_onAutoStarted);
    // 방을 떠난다: 열린 브라우저 보기도 닫는다(트리가 잠긴 동안 알리지 않도록 지금 작업 뒤에).
    final ctl = _ctl;
    if (ctl != null && ctl.browserView != null) scheduleMicrotask(ctl.closeBrowserView);
    _ctl?.roomClosed();
    _lock?.removeListener(_onLock);
    _input.removeListener(_keepDraft);
    _input.dispose();
    _replyTimeout?.cancel();
    _focus
      ..removeListener(_onComposerFocus)
      ..dispose();
    _jump.dispose();
    PrivacyChannel.releaseSecure();
    super.dispose();
  }

  void _snack(String text) {
    if (!mounted) return;
    ScaffoldMessenger.maybeOf(context)?.showSnackBar(SnackBar(content: Text(text)));
  }

  void _guard(void Function() action, [String fail = '지금은 할 수 없습니다']) {
    try {
      action();
    } on Object {
      _snack(fail);
    }
    if (mounted) setState(() {});
  }

  void _send() {
    final text = _input.text;
    final ups = talk.uploads;
    final empty = rustTrim(text).isEmpty;
    if (empty && ups.isEmpty) return;
    if (talkInputLockReason(talk, appLocked: _appLocked) != null) return;
    if (ups.isNotEmpty) {
      // 모든 칩이 끝나야 보낸다(자동으로 보내지 않음). 명령(/·!)에는 첨부를 붙일 수 없다.
      if (!ups.allDone) return;
      if (!empty && _isCommand(text)) {
        _snack(talkAttachErrorLabel('attach.with_command'));
        return;
      }
      if (talkAttachTextTooLongFor(text)) {
        _snack(talkAttachTextTooLong);
        return;
      }
    }
    try {
      talk.sendMessage(empty ? '' : text);
      _input.value = TextEditingValue.empty;
      _jump.toLatest();
    } on Object {
      _snack('보내지 못했습니다. 글은 입력창에 남아 있습니다.');
    }
    setState(() {});
  }

  static bool _isCommand(String text) {
    try {
      final body = parseTalkRouting(text).body;
      return body.startsWith('/') || body.startsWith('!');
    } on TalkRouteError {
      return false;
    }
  }

  /// + 버튼을 쓸 수 없는 이유. null 이면 쓸 수 있다.
  String? _attachReason(String? lockReason) =>
      lockReason ?? (talk.attachDisabled ? talkAttachDisabledReason : null);

  /// + → 시트 → 고르기 → 칩. 한도(10개·종류별 크기·합)는 올리기 전에 막는다.
  /// 입력창 메뉴. iPhone 에서 첨부할 수 있으면 기본 "붙여넣기"를 사진도 받는 것으로 바꾼다(기본 항목은
  /// 클립보드에 글이 있을 때만 나온다).
  List<ContextMenuButtonItem> _inputMenu(EditableTextState state, {required bool attach}) {
    final items = state.contextMenuButtonItems;
    if (!attach || defaultTargetPlatform != TargetPlatform.iOS) return items;
    final at = items.indexWhere((b) => b.type == ContextMenuButtonType.paste);
    final paste = ContextMenuButtonItem(
      type: ContextMenuButtonType.paste,
      onPressed: () => unawaited(_paste(state)),
    );
    if (at >= 0) return [...items]..[at] = paste;
    return [...items, paste];
  }

  Future<void> _paste(EditableTextState state) async {
    final image = await widget.picker.hasClipboardImage();
    if (!mounted || !state.mounted) return;
    if (!image) {
      await state.pasteText(SelectionChangedCause.toolbar);
      return;
    }
    state.hideToolbar();
    await _pickFrom(TalkPickFrom.clipboard);
  }

  Future<void> _attach() async {
    final from = await showTalkAttachSheet(context);
    if (from == null || !mounted || !_present) return;
    await _pickFrom(from);
  }

  Future<void> _pickFrom(TalkPickFrom from) async {
    final ups = talk.uploads;
    final left = TalkAttachLimits.maxPerMessage - ups.items.length;
    if (left <= 0) {
      _snack(talkAttachErrorLabel(TalkUploadRefusal.tooMany));
      return;
    }
    final List<TalkPicked> picked;
    try {
      picked = switch (from) {
        TalkPickFrom.camera => await widget.picker.camera(),
        TalkPickFrom.library => await widget.picker.library(limit: left),
        TalkPickFrom.files => await widget.picker.files(),
        TalkPickFrom.clipboard => await widget.picker.paste(),
      };
    } on Object {
      _snack('고르지 못했습니다');
      return;
    }
    if (!mounted || !_present) return;
    if (from == TalkPickFrom.clipboard && picked.isEmpty) {
      _snack(talkAttachNoClipboardImage);
      return;
    }
    String? refused;
    for (final p in picked) {
      final kind = talkAttachKindOf(p.name);
      if (kind == null) {
        refused ??= talkAttachErrorLabel('attach.kind');
        continue;
      }
      // 사진(JPEG·HEIC)의 종류별 크기는 다시 인코딩한 뒤 본다. 합계(100 MiB)는 고를 때의 크기로 지금 보고
      // 준비가 끝나면 다시 본다.
      final why = ups.check(kind, p.length);
      if (why != null) {
        refused ??= talkAttachErrorLabel(why, kind: kind);
        if (why == TalkUploadRefusal.tooMany) break;
        continue;
      }
      ups.add(p.name, kind, () => widget.picker.prepare(p, kind), declared: p.length);
    }
    if (refused != null) _snack(refused);
    setState(() {});
  }

  /// "재시도": 같은 글을 새로 보낸다([agentId] 가 있으면 그 에이전트에게만). `delivery_unknown` 은
  /// 이미 전달됐을 수 있으므로 먼저 묻는다.
  Future<void> _retry(TalkMessage m, String? agentId) async {
    if (talkResendNeedsConfirm(m, agentId: agentId)) {
      if (!await confirmResendUnknown(context) || !mounted) return;
    }
    if (!_present || talkInputLockReason(talk, appLocked: _appLocked) != null) {
      _snack('지금은 보낼 수 없습니다');
      return;
    }
    _guard(() => talk.retryMessage(m, agentId: agentId), '다시 보내지 못했습니다');
    _jump.toLatest();
  }

  void _pick(String word) {
    final at = talkActiveToken(_input.value);
    if (at == null) return;
    final (start, end, lead, _) = at;
    final t = _input.text;
    final insert = '$lead$word ';
    final rest = t.substring(end).replaceFirst(RegExp(r'^\S*\s?'), '');
    final next = t.substring(0, start) + insert + rest;
    _input.value = TextEditingValue(
      text: next,
      selection: TextSelection.collapsed(offset: start + insert.length),
    );
    _focus.requestFocus();
  }

  void _useChoice(TalkRouteErrorItem item, String choice) {
    final fixed = talk.correctedText(item, choice);
    if (fixed == null) {
      _snack('원문이 없어 고칠 수 없습니다. 다시 입력하세요.');
      return;
    }
    setState(() {
      talk.dismiss(item);
      _input.value = TextEditingValue(
        text: fixed,
        selection: TextSelection.collapsed(offset: fixed.length),
      );
    });
    _snack('초안을 고쳤습니다. 보내기를 눌러야 보냅니다.');
  }

  String _nameOf(String agentId) => talk.participant(agentId)?.name ?? '에이전트';

  /// lane 이 `awaiting_ready`(readiness=UserConfirm)인 참가자와 그 lane ID. `room.ready` 는
  /// lane ID 로 보낸다(§12.1). lane ID 는 화면에 보이지 않는다.
  List<(TalkParticipant, String)> _awaitingReady(List<TalkParticipant> people) => [
    for (final a in people)
      if (a.laneId case final lane?)
        if (ai.room(lane)?.state case final s?
            when s.phase == AiPhase.awaitingReady && s.sessionId != null)
          (a, lane),
  ];

  /// 아래 패널에 보일 감지 카드(lane 별, 오래된 것 먼저): 답을 기다리거나 이 기기의 답이 진행 중이거나
  /// 실패했다([aiCardVisible]). 실패한 카드는 사용자가 닫거나 같은 lane 에 새 카드가 감지되면 빠진다.
  List<(TalkParticipant?, AiApprovalCard)> _laneCards() {
    final out = <(TalkParticipant?, AiApprovalCard)>[];
    for (final lane in talk.lanes) {
      final cards = ai.room(lane)?.cards.toList() ?? const <AiApprovalCard>[];
      for (final (i, c) in cards.indexed) {
        if (aiCardVisible(c, dismissed: _dismissed.contains(c), replaced: i < cards.length - 1)) {
          out.add((talk.entryOfLane(lane) ?? talk.participant(talk.agentOfLane(lane) ?? ''), c));
        }
      }
    }
    // 오래된 것 먼저(lane 들은 같은 Bridge seq 공간). seq 없는 카드는 끝에, 같으면 받은 순서.
    final sorted = out.indexed.toList()
      ..sort((a, b) {
        final x = a.$2.$2.seq;
        final y = b.$2.$2.seq;
        if (x != null && y != null && x != y) return x.compareTo(y);
        if (x == null && y != null) return 1;
        if (x != null && y == null) return -1;
        return a.$1.compareTo(b.$1);
      });
    return [for (final (_, e) in sorted) e];
  }

  /// 추정 한도 안내: 에이전트마다 한 번(한도 표시는 에이전트 단위), 추정 상태인 첫 줄로.
  List<TalkParticipant> _estimatedNotices() {
    final seen = <String>{};
    return [
      for (final a in talk.entries)
        if (a.estimated && seen.add(a.agentId)) a,
    ];
  }

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: Listenable.merge([repo, PrivacyChannel.missing]),
    builder: (context, _) {
      final p = AppPalette.of(context);
      final theme = Theme.of(context);
      final g = _present ? talk.group : null;
      return Scaffold(
        appBar: AppBar(
          titleSpacing: 0,
          title: Row(
            children: [
              Flexible(
                child: Text(
                  g == null ? talkTitle : displayRemoteName(g.name),
                  overflow: TextOverflow.ellipsis,
                ),
              ),
              const SizedBox(width: Space.x2),
              const Tag(talkAccessBadge, tone: Tone.warn),
            ],
          ),
          actions: [
            if (g != null && talk.schedVisible)
              IconButton(
                key: const ValueKey('talk-open-schedules'),
                tooltip: '스케줄',
                icon: const Icon(Icons.event_repeat),
                onPressed: () => unawaited(
                  showTalkScheduleListSheet(
                    context,
                    talk: talk,
                    changes: repo,
                    enabled: () => _orchEnabled,
                  ),
                ),
              ),
            if (g != null && talk.desktopViewVisible)
              IconButton(
                key: const ValueKey('talk-open-desktop-vm'),
                tooltip: '데스크톱 VM 화면',
                icon: const Icon(Icons.desktop_windows_outlined),
                onPressed: () => _openBrowser(talkDesktopAgentId),
              ),
            if (g != null && talk.supportsBrowserCredential)
              IconButton(
                key: const ValueKey('talk-open-browser-approvals'),
                tooltip: '저장된 로그인 승인',
                icon: const Icon(Icons.key_outlined),
                onPressed: () => unawaited(
                  showTalkBrowserApprovalsSheet(
                    context,
                    talk: talk,
                    changes: repo,
                    enabled: () => _orchEnabled,
                  ),
                ),
              ),
            if (g != null)
              IconButton(
                key: const ValueKey('talk-open-participants'),
                tooltip: '참가자',
                icon: const Icon(Icons.group_outlined),
                onPressed: () =>
                    unawaited(showTalkParticipantSheet(context, repo: repo, talk: talk)),
              ),
          ],
        ),
        body: Column(
          children: [
            if (repo.isDevFake) const DevFakeNotice(),
            if (PrivacyChannel.missing.value.isNotEmpty)
              const NoticeBanner(
                tone: Tone.warn,
                icon: Icons.visibility_outlined,
                text: '이 기기에서 화면 보호를 켜지 못했습니다',
              ),
            Expanded(child: g == null ? _empty(context, p, theme) : _talk(context, p, theme)),
          ],
        ),
      );
    },
  );

  /// 방이 없다(삭제됐거나 목록에서 빠졌다). 새 채팅은 목록에서 만든다.
  Widget _empty(BuildContext context, AppPalette p, ThemeData theme) => Center(
    key: const ValueKey('talk-room-gone'),
    child: Padding(
      padding: const EdgeInsets.all(Space.x6),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          Icon(Icons.forum_outlined, size: 40, color: p.textMuted),
          const SizedBox(height: Space.x3),
          Text(
            '이 채팅방이 없습니다. 목록에서 다시 고르거나 새 채팅을 시작하세요.',
            textAlign: TextAlign.center,
            style: theme.textTheme.bodyMedium?.copyWith(color: p.textMuted),
          ),
        ],
      ),
    ),
  );

  Widget _talk(BuildContext context, AppPalette p, ThemeData theme) {
    final people = talk.participants;
    final items = talk.items;
    final waiting = talk.waitingAgents;
    final cards = _laneCards();
    // 답 기다림 말풍선: 감지 카드가 떠 있거나(입력창 위 카드가 대신한다) 출력이 자라는 중인 줄은 뺀다.
    final carded = {for (final (a, _) in cards) ?a?.laneId};
    final now = talk.monotonicNow;
    final pending = [
      for (final a in talk.pendingReplies)
        if (a.pendingReply!.endAt(now) != null || (!carded.contains(a.laneId) && !talk.streaming(a)))
          (a, a.pendingReply!),
    ];
    _armReplyTimeout([for (final (_, w) in pending) w], now);
    final lockReason = talkInputLockReason(talk, appLocked: _appLocked);
    final sk = _screenKey;
    final screenP = sk == null ? null : talk.entry(sk.$1, sk.$2);
    final screenLane = screenP?.laneId;
    final screenRoom = screenLane == null ? null : ai.room(screenLane);
    final err = talk.lastError;
    final creds = talk.browserCredRequests;
    final days = chatDayBreaks([for (final i in items) i.at]);
    _jump.observeNewest(items.isEmpty ? null : items.last);
    return LayoutBuilder(
      builder: (context, box) {
        final screenMax = math.max(120.0, box.maxHeight * 0.4);
        return Column(
          children: [
            if (people.isNotEmpty)
              SizedBox(
                height: 48,
                child: ListView(
                  key: const ValueKey('talk-chips'),
                  scrollDirection: Axis.horizontal,
                  padding: const EdgeInsets.symmetric(horizontal: Space.x3, vertical: Space.x2),
                  children: [
                    for (final a in people)
                      Padding(
                        padding: const EdgeInsets.only(right: Space.x2),
                        child: TalkParticipantChip(
                          participant: a,
                          talk: talk,
                          onTap: () => unawaited(
                            showTalkParticipantSheet(
                              context,
                              repo: repo,
                              talk: talk,
                              focusAgentId: a.agentId,
                            ),
                          ),
                        ),
                      ),
                  ],
                ),
              ),
            if (talk.historyLocked)
              const NoticeBanner(
                key: ValueKey('talk-history-locked'),
                tone: Tone.warn,
                icon: Icons.lock_clock_outlined,
                text: talkHistoryLocked,
              ),
            if (err != null && !(talk.historyLocked && err == 'history.unavailable'))
              NoticeBanner(
                key: const ValueKey('talk-last-error'),
                tone: Tone.danger,
                icon: Icons.error_outline,
                text: talkErrorLabel(err),
                action: TextButton(
                  onPressed: () => setState(() => talk.lastError = null),
                  child: const Text('닫기'),
                ),
              ),
            if (!_appLocked)
              for (final a in _estimatedNotices())
                TalkLimitedNotice(
                  participant: a,
                  onMarkLimited: talk.online
                      ? () => _guard(() => talk.setLimited(a.agentId, on: true))
                      : null,
                ),
            Expanded(
              child: JumpToLatestOverlay(
                jump: _jump,
                child: NotificationListener<ScrollNotification>(
                  onNotification: _onScroll,
                  child: ListView(
                    key: const ValueKey('talk-timeline'),
                    controller: _jump.scroll,
                    reverse: true,
                    padding: const EdgeInsets.symmetric(horizontal: Space.x3, vertical: Space.x2),
                    children: [
                      // 에이전트끼리 대화(설계 §6.2) 진행 중: 맨 아래 작은 멈춤 버튼.
                      if (talk.exchangeRunning)
                        TalkSystemLine(
                          key: const ValueKey('talk-exchange-running'),
                          text: 'AI끼리 대화 중',
                          action: TextButton.icon(
                            key: const ValueKey('talk-exchange-stop'),
                            onPressed: talk.online && !_appLocked
                                ? () => _guard(talk.stopExchange)
                                : null,
                            icon: const Icon(Icons.stop_circle_outlined, size: 16),
                            label: const Text('AI 대화 멈춤'),
                          ),
                        ),
                      // 이어 답하기의 순서 대기는 그 줄의 "n번째 대기"가 대신한다(건너뛰기는 지금 차례
                      // 줄에).
                      for (final a in waiting.reversed)
                        if (!(a.pendingReply != null && talk.relayHeld(a)))
                          TalkSystemLine(
                            key: ValueKey('talk-waiting-${talkLaneTag(a)}'),
                            text: talkWaitingLine(talk, a),
                            action: TextButton(
                              key: ValueKey('talk-next-${talkLaneTag(a)}'),
                              onPressed: talk.online && !_appLocked
                                  ? () => _guard(() => talk.next(a.agentId, project: a.project))
                                  : null,
                              child: Text(talk.relayHeld(a) ? talkRelaySkip : talkSendNow),
                            ),
                          ),
                      for (final (a, lane) in _awaitingReady(talk.entries).reversed)
                        TalkSystemLine(
                          key: ValueKey('talk-ready-${talkLaneTag(a)}'),
                          text: '${talkLaneName(a)}: $talkAwaitingReady',
                          // 글자 버튼은 안내 문장의 일부처럼 보였다: 눈에 띄는 채운 버튼으로.
                          action: FilledButton.icon(
                            key: ValueKey('talk-ready-confirm-${talkLaneTag(a)}'),
                            onPressed: talk.online && !_appLocked
                                ? () => _guard(() => ai.confirmReady(lane))
                                : null,
                            icon: const Icon(Icons.play_arrow, size: 18),
                            label: const Text('시작 확인'),
                          ),
                        ),
                      for (final (a, w) in pending.reversed)
                        TalkPendingRow(
                          participant: a,
                          talk: talk,
                          end: w.endAt(now),
                          endReason: w.endReason,
                          onSkip: talk.online && !_appLocked
                              ? () => _guard(() => talk.skipTurn(a))
                              : null,
                        ),
                      // 새 것부터(목록이 뒤집혀 있다). 날이 바뀌는 자리마다 그 항목 위에 날짜 구분선.
                      for (var i = items.length - 1; i >= 0; i--) ...[
                        _item(items[i]),
                        if (days[i] case final d?)
                          ChatDayDivider(key: ValueKey('talk-day-${chatDayKey(d)}'), day: d),
                      ],
                      // 맨 위: 더 오래된 기록(스크롤하면 저절로, 버튼으로도).
                      if (talk.hasOlder) _olderRow(p, theme),
                    ],
                  ),
                ),
              ),
            ),
            // 감지 카드: 타임라인 대신 입력창 바로 위 고정 패널(모달 아님, 채팅·키보드를 막지 않는다).
            if (cards.isNotEmpty)
              _dock(cards, box.maxHeight * (screenRoom != null ? 0.3 : 0.4), lockReason),
            if (screenP != null && screenRoom != null)
              _screen(screenP, screenRoom, screenMax, p, theme, lockReason),
            // 저장된 로그인 요청(§13.9): 타임라인이 아니라 입력창 위 카드.
            if (creds.isNotEmpty && !_appLocked)
              ConstrainedBox(
                key: const ValueKey('talk-browser-creds'),
                constraints: BoxConstraints(maxHeight: box.maxHeight * 0.45),
                child: SingleChildScrollView(
                  padding: const EdgeInsets.symmetric(horizontal: Space.x3, vertical: Space.x1),
                  child: Column(
                    children: [
                      for (final c in creds)
                        Padding(
                          padding: const EdgeInsets.only(bottom: Space.x2),
                          child: _browserCredCard(c),
                        ),
                    ],
                  ),
                ),
              ),
            if (!_appLocked) TalkBrowserStrip(talk: talk, onOpen: _openBrowser),
            TalkStatusStrip(
              talk: talk,
              approvalLanes: {
                for (final (a, c) in cards)
                  if (ai.shownCardState(c) == AiInteractionState.pending) ?a?.laneId,
              },
              approvalAgents: {
                for (final i in items)
                  if (i is TalkConfirmCardItem && i.answerableAt(DateTime.now())) i.card.agentId,
                for (final c in creds)
                  if (c.awaiting) c.request.agentId,
              },
            ),
            _composer(context, p, theme, lockReason, people),
          ],
        );
      },
    );
  }

  Widget _olderRow(AppPalette p, ThemeData theme) => Padding(
    key: const ValueKey('talk-older'),
    padding: const EdgeInsets.symmetric(vertical: Space.x2),
    child: Center(
      child: talk.loadingOlder
          ? SizedBox(
              width: 18,
              height: 18,
              child: CircularProgressIndicator(strokeWidth: 2, color: p.textMuted),
            )
          : TextButton(
              key: const ValueKey('talk-load-older'),
              onPressed: talk.canLoadOlder ? _loadOlder : null,
              child: Text(
                talk.historyError == null ? '이전 대화 불러오기' : '이전 대화를 받지 못했습니다 · 다시',
                style: theme.textTheme.labelSmall,
              ),
            ),
    ),
  );

  Widget _item(TalkItem item) => switch (item) {
    TalkMessage m when m.sender == TalkSender.user => TalkUserBubble(
      item: m,
      talk: talk,
      nameOf: _nameOf,
      onRetry: (agentId) => unawaited(_retry(m, agentId)),
      retryEnabled: talkInputLockReason(talk, appLocked: _appLocked) == null,
      canRetryAgent: (agentId) => talk.retryTextFor(m, agentId) != null,
      // 앞 작업을 기다리는 내 메시지: 작업 중인 에이전트에게 바로 넣는다(`ai.sendnow.v1` 일 때만).
      deliverNowAgents: talk.online && !_appLocked ? talk.deliverNowAgents(m) : const [],
      onDeliverNow: (agentId) => _guard(() => talk.deliverNow(m, agentId)),
    ),
    // 에이전트끼리 대화의 물음(`say_to`): "Codex → Claude" 작은 말풍선.
    TalkMessage m when m.sender == TalkSender.agent && m.askTo != null => TalkAskBubble(
      item: m,
      from: displayRemoteName(_nameOf(m.agentId!)),
      to: displayRemoteName(_nameOf(m.askTo!)),
    ),
    TalkMessage m when m.sender == TalkSender.agent => TalkAgentBubble(
      item: m,
      participant: talk.participant(m.agentId!),
      talk: talk,
      onScreenView: () => setState(
        () => _screenKey = talk.entryOfLane(m.laneId!)?.key ?? (m.agentId!, m.project),
      ),
    ),
    // 작업·스케줄(§13). 기능이 없거나 꺼졌으면 숨긴다.
    TalkScheduleCardItem c => talk.schedVisible ? _scheduleCard(c) : const SizedBox.shrink(),
    TalkTaskItem t => talk.orchVisible ? _taskCard(t) : const SizedBox.shrink(),
    // 에이전트 확인 카드(§13.7): 카드가 오면 보인다(작업·스케줄 capability 와 따로).
    TalkConfirmCardItem c => _confirmCard(c),
    TalkMessage m when m.code?.startsWith('schedule.') ?? false =>
      talk.schedVisible
          ? TalkSystemLine(
              text:
                  '${talkScheduleNoticeLabel(m.code!)}'
                  '${m.detail == null ? '' : ' · ${serverToken(m.detail!, maxChars: 60)}'}',
            )
          : const SizedBox.shrink(),
    // 이어 답하기의 건너뜀: "Claude 응답 없음 · Codex로 넘어감".
    TalkMessage m when m.code == 'relay.skipped' => TalkSystemLine(
      key: ValueKey('talk-relay-skip-note-${m.seq}'),
      text: talkRelaySkipNote(
        displayRemoteName(_nameOf(m.agentId!)),
        m.detail,
        m.relayNext == null ? null : displayRemoteName(_nameOf(m.relayNext!)),
      ),
    ),
    TalkMessage m => TalkSystemLine(
      text: m.agentId == null
          ? talkNoticeLabel(m.code!)
          : '${displayRemoteName(_nameOf(m.agentId!))}: ${talkNoticeLabel(m.code!)}',
    ),
    TalkRouteErrorItem r => TalkRouteErrorCard(
      item: r,
      onChoice: (c) => _useChoice(r, c),
      onDismiss: () => setState(() => talk.dismiss(r)),
    ),
    TalkGapItem g => TalkSystemLine(text: talkGapLabel(g)),
  };

  /// 버튼을 켤 수 있다(연결됨, 잠기지 않음).
  bool get _orchEnabled => talk.online && !_appLocked;

  Future<void> _openSign(TalkSignable item) async {
    await showTalkSignSheet(
      context,
      talk: talk,
      item: item,
      clock: repo.monotonicNow,
      changes: repo,
    );
    if (mounted) setState(() {});
  }

  /// 등록·승인을 요청하고, challenge 가 오면(컨트롤러가 `challenged`) 서명 시트를 연다.
  void _approveThenSign(TalkSignable item, void Function() request) {
    _guard(request);
    final flow = item.flow;
    if (flow == null) return;
    void check() {
      if (!mounted) {
        repo.removeListener(check);
        return;
      }
      if (!identical(item.flow, flow) || !flow.stage.inProgress) {
        repo.removeListener(check);
        if (flow.stage == TalkSignStage.refused && flow.error != null) {
          _snack(talkErrorLabel(flow.error!));
        }
        return;
      }
      if (flow.stage == TalkSignStage.challenged) {
        repo.removeListener(check);
        unawaited(_openSign(item));
      }
    }

    repo.addListener(check);
  }

  Widget _scheduleCard(TalkScheduleCardItem c) => TalkScheduleCardView(
    item: c,
    talk: talk,
    enabled: _orchEnabled,
    onApprove: () => _approveThenSign(c, () => talk.approveSchedule(c)),
    onReject: () => _guard(() => talk.rejectSchedule(c)),
    onOpenSign: () => unawaited(_openSign(c)),
    onPause: (id) => _guard(() => talk.pauseSchedule(id)),
    onResume: (id) => _guard(() => talk.resumeSchedule(id)),
    onDelete: (id) => _guard(() => talk.deleteSchedule(id)),
  );

  Widget _confirmCard(TalkConfirmCardItem c) => TalkConfirmCardView(
    item: c,
    talk: talk,
    enabled: _orchEnabled,
    onAnswer: (a) => _approveThenSign(c, () => talk.answerConfirm(c, a)),
    onOpenSign: () => unawaited(_openSign(c)),
  );

  Widget _browserCredCard(TalkBrowserCredItem c) => TalkBrowserCredCard(
    item: c,
    talk: talk,
    enabled: _orchEnabled,
    onApprove: (scope) => _approveThenSign(c, () => talk.approveBrowserCred(c, scope)),
    onReject: () => _guard(() => talk.rejectBrowserCred(c)),
    onOpenSign: () => unawaited(_openSign(c)),
    onDismiss: () => setState(() => talk.dismissBrowserCred(c)),
  );

  /// 에이전트 브라우저 보기 시트(보기만). 시트가 닫히면 보기도 닫힌다.
  void _openBrowser(String agentId) {
    if (_appLocked || !talk.browserViewVisible) return;
    unawaited(
      showTalkBrowserViewSheet(
        context,
        talk: talk,
        agentId: agentId,
        changes: repo,
        clock: repo.monotonicNow,
      ),
    );
  }

  Widget _taskCard(TalkTaskItem t) => TalkTaskCard(
    item: t,
    talk: talk,
    enabled: _orchEnabled,
    onCancel: () => _guard(() => talk.cancelTask(t)),
    onApprove: () => _approveThenSign(t, () => talk.approveTask(t)),
    onReject: () => _guard(() => talk.rejectTask(t)),
    onOpenSign: () => unawaited(_openSign(t)),
    onResume: (d) => _guard(() => talk.resumeHeld(t, d)),
  );

  /// 감지 카드 패널(입력창 바로 위). 머리에 에이전트 이름과 "감지됨(미확인)".
  Widget _dock(
    List<(TalkParticipant?, AiApprovalCard)> cards,
    double maxH,
    String? lockReason,
  ) => InteractionDock(
    entries: [
      for (final (who, c) in cards)
        InteractionDockEntry(
          card: c,
          name: who == null ? '에이전트' : displayRemoteName(who.name),
          avatar: TalkAvatar(participant: who, talk: talk, size: 20),
          badge: const Tag(talkDetectedUnconfirmed, tone: Tone.warn),
        ),
    ],
    ai: ai,
    // 직접 입력(`interaction.input`)은 카드의 lane ID 로 간다: Bridge가 답을 정하지 못한 질문도
    // 작업이 기다리는 동안 소유자가 답할 수 있다(2026-12-14). 비밀 입력은 lane 으로 못 보낸다.
    canText: lockReason == null,
    allowSecret: false,
    clock: repo.monotonicNow,
    changes: repo,
    maxHeight: maxH,
    onChanged: () {
      if (mounted) setState(() {});
    },
    onDismiss: (c) => setState(() => _dismissed.add(c)),
  );

  Widget _screen(
    TalkParticipant who,
    AiRoom room,
    double maxH,
    AppPalette p,
    ThemeData theme,
    String? lockReason,
  ) => DecoratedBox(
    key: const ValueKey('talk-screen-area'),
    decoration: BoxDecoration(border: Border(top: BorderSide(color: p.border))),
    child: ConstrainedBox(
      constraints: BoxConstraints(maxHeight: maxH),
      child: SingleChildScrollView(
        child: Padding(
          padding: const EdgeInsets.fromLTRB(Space.x3, Space.x2, Space.x3, Space.x2),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Row(
                children: [
                  TalkAvatar(participant: who, talk: talk, size: 18),
                  const SizedBox(width: Space.x2),
                  Expanded(
                    child: Text(
                      '${talkLaneName(who)} 화면',
                      style: theme.textTheme.labelMedium?.copyWith(color: p.text),
                    ),
                  ),
                  IconButton(
                    key: const ValueKey('talk-screen-close'),
                    tooltip: '닫기',
                    visualDensity: VisualDensity.compact,
                    icon: const Icon(Icons.close, size: 18),
                    onPressed: () => setState(() => _screenKey = null),
                  ),
                ],
              ),
              TerminalScreenView(screen: room.screen, maxHeight: math.max(48.0, maxH - 110)),
              const SizedBox(height: Space.x1),
              KeyBar(
                enabled: lockReason == null,
                disabledReason: lockReason,
                onKey: (k) => _guard(() => talk.sendKey(who.agentId, k, project: who.project)),
              ),
            ],
          ),
        ),
      ),
    ),
  );

  Widget _composer(
    BuildContext context,
    AppPalette p,
    ThemeData theme,
    String? lockReason,
    List<TalkParticipant> people,
  ) => DecoratedBox(
    decoration: BoxDecoration(
      color: p.bg,
      border: Border(top: BorderSide(color: p.border)),
    ),
    child: SafeArea(
      top: false,
      child: Padding(
        padding: const EdgeInsets.fromLTRB(Space.x3, Space.x2, Space.x3, Space.x2),
        child: ValueListenableBuilder<TextEditingValue>(
          valueListenable: _input,
          builder: (context, v, _) {
            final at = talkActiveToken(v);
            final preview = rustTrim(v.text).isEmpty
                ? null
                : previewTalkRouting(v.text, talk.routeParticipants, const []);
            final perr = preview?.error;
            final hint = perr == null || perr.code == 'empty_body'
                ? null
                : talkPreviewErrorLabel(perr.code);
            final routing = preview?.routing;
            final targets = routing == null
                ? null
                : talk.laneTargets(routing.targets, routing.project);
            final ups = talk.uploads;
            final uploading = ups.isNotEmpty && !ups.allDone;
            // 첨부가 있으면 글은 12 KiB 까지(설계 §13의 6): 넘으면 입력칸 위에 한도를 보이고 막는다.
            final tooLong = ups.isNotEmpty && talkAttachTextTooLongFor(v.text);
            // 보내기: (글 또는 첨부) 그리고 (모든 칩이 끝남). 올리는 중이면 "올리는 중 n/m".
            final canSend =
                lockReason == null &&
                (rustTrim(v.text).isNotEmpty || ups.isNotEmpty) &&
                !uploading &&
                !tooLong;
            final attachReason = _attachReason(lockReason);
            // 입력 묶음(@ 제안·보내기 포함)은 "입력창 안": 바깥을 누를 때만 키보드가 내려간다.
            return TextFieldTapRegion(
              child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                if (at != null && at.$3 == '@' && lockReason == null)
                  TalkSuggestions(
                    lead: at.$3,
                    typed: at.$4,
                    participants: people,
                    projects: const [],
                    talk: talk,
                    onPick: _pick,
                  ),
                if (hint != null && hint.isNotEmpty)
                  Text(
                    hint,
                    key: const ValueKey('talk-preview-error'),
                    style: theme.textTheme.labelSmall?.copyWith(color: p.warn),
                  )
                else if (targets != null && targets.isNotEmpty)
                  Text(
                    // 대상마다 이름, 그 lane 이 실행 중이 아니면 "(꺼짐)"(서버가 그 에이전트에게
                    // `failed(not_running)` 을 낸다).
                    '→ ${targets.map((t) {
                      final off = t.running ? '' : ' $talkLaneOff';
                      return '${displayRemoteName(_nameOf(t.agentId))}$off';
                    }).join(', ')}',
                    key: const ValueKey('talk-preview-targets'),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: theme.textTheme.labelSmall?.copyWith(color: p.textDim),
                  ),
                if (lockReason != null)
                  Text(
                    lockReason,
                    key: const ValueKey('talk-input-lock'),
                    style: theme.textTheme.labelSmall?.copyWith(color: p.textMuted),
                  ),
                if (ups.isNotEmpty) ...[
                  const SizedBox(height: Space.x1),
                  TalkAttachStrip(
                    uploads: ups.items,
                    enabled: lockReason == null,
                    onCancel: (u) => _guard(() => ups.cancel(u)),
                    onRetry: (u) => _guard(() => ups.retry(u)),
                  ),
                  if (uploading)
                    Text(
                      '올리는 중 ${ups.doneCount}/${ups.items.length}',
                      key: const ValueKey('talk-attach-uploading'),
                      style: theme.textTheme.labelSmall?.copyWith(color: p.textMuted),
                    ),
                  // 실패한 칩의 이유(첫 번째): 합계 100 MiB 초과·크기·형식 등은 칩만 봐서는 모른다.
                  if (ups.items.where((u) => u.state == TalkUploadState.failed).firstOrNull
                      case final f?)
                    Text(
                      f.cancelStuck
                          ? '지금은 뺄 수 없습니다(보내는 중). 잠시 뒤 ×를 다시 눌러 주세요'
                          : talkAttachErrorLabel(f.error ?? '', kind: f.kind),
                      key: const ValueKey('talk-attach-error'),
                      style: theme.textTheme.labelSmall?.copyWith(color: p.warn),
                    ),
                  if (tooLong)
                    Text(
                      talkAttachTextTooLong,
                      key: const ValueKey('talk-attach-text-too-long'),
                      style: theme.textTheme.labelSmall?.copyWith(color: p.warn),
                    ),
                ],
                const SizedBox(height: Space.x1),
                Row(
                  crossAxisAlignment: CrossAxisAlignment.end,
                  children: [
                    TalkAttachButton(
                      disabledReason: attachReason,
                      onPressed: () => unawaited(_attach()),
                    ),
                    Expanded(
                      child: TextField(
                        key: const ValueKey('talk-input'),
                        controller: _input,
                        focusNode: _focus,
                        onTapOutside: (_) => _focus.unfocus(),
                        minLines: 1,
                        maxLines: 5,
                        keyboardType: TextInputType.multiline,
                        enableSuggestions: false,
                        autocorrect: false,
                        // 입력창의 "붙여넣기": 클립보드가 사진이면 첨부, 아니면 글(iPhone).
                        contextMenuBuilder: (context, state) =>
                            AdaptiveTextSelectionToolbar.buttonItems(
                              anchors: state.contextMenuAnchors,
                              buttonItems: _inputMenu(state, attach: attachReason == null),
                            ),
                        decoration: InputDecoration(
                          hintText: '@이름 메시지  (이름 없으면 켜진 에이전트 모두)',
                          isDense: true,
                          filled: true,
                          fillColor: p.surface,
                          contentPadding: const EdgeInsets.symmetric(
                            horizontal: Space.x4,
                            vertical: Space.x3,
                          ),
                          border: OutlineInputBorder(
                            borderRadius: BorderRadius.circular(Radii.input),
                            borderSide: BorderSide(color: p.border),
                          ),
                          enabledBorder: OutlineInputBorder(
                            borderRadius: BorderRadius.circular(Radii.input),
                            borderSide: BorderSide(color: p.border),
                          ),
                        ),
                      ),
                    ),
                    const SizedBox(width: Space.x2),
                    IconButton.filled(
                      key: const ValueKey('talk-send'),
                      tooltip: '보내기',
                      onPressed: canSend ? _send : null,
                      icon: const Icon(Icons.arrow_upward),
                    ),
                  ],
                ),
              ],
              ),
            );
          },
        ),
      ),
    ),
  );
}

/// 이 기기 타임라인의 마지막 글(사용자 글 또는 에이전트 출력). 없으면 null. 잠기면 타임라인이
/// 비므로 null 이다. 한 줄로 줄이고 길면 자른다(원격 텍스트, 화면은 일반 텍스트로만 그린다).
TalkMessage? talkLastMessage(AiTalkController t) {
  final items = t.items;
  for (var i = items.length - 1; i >= 0; i--) {
    final m = items[i];
    if (m is! TalkMessage) continue;
    if (m.sender == TalkSender.user) return m;
    if (m.sender == TalkSender.agent && m.output!.text.trim().isNotEmpty) return m;
  }
  return null;
}

/// 목록 한 줄의 미리보기: 입력 중이면 그것, 아니면 마지막 글, 없으면 참가자 수.
String talkListSubtitle(AiTalkController t) {
  if (!t.supported) return '이 Bridge는 AI Talk를 지원하지 않음';
  if (t.typingAgents.isNotEmpty) return '입력 중…';
  final m = talkLastMessage(t);
  if (m != null) {
    final String text;
    if (m.sender == TalkSender.user) {
      final body = m.text ?? '';
      text = m.secret
          ? '나: (비밀 입력)'
          : body.trim().isEmpty && m.attachments.isNotEmpty
          ? '나: (첨부 ${m.attachments.length})'
          : '나: $body';
    } else {
      final who = t.participant(m.agentId!)?.name;
      text = '${who == null ? '' : '${displayRemoteName(who)}: '}${m.output!.text}';
    }
    final one = text.replaceAll(RegExp(r'\s+'), ' ').trim();
    final r = one.runes;
    return r.length > 80 ? '${String.fromCharCodes(r.take(80))}…' : one;
  }
  final n = t.participants.length;
  return n == 0 ? '참가자 없음 · 에이전트를 초대하세요' : '참가자 $n';
}
