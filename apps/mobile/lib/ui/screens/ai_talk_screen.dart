/// AI Talk 단체방 화면 (설계 ai-talk-group, PROTOCOL.md §12, capability `ai.group.v1`).
///
/// - 위: 참가자 칩(아이콘·이름·상태 점·"추정"), 탭하면 참가자 시트.
/// - 가운데: 하나의 타임라인. 에이전트마다 독립 말풍선, 출력 전이면 점 세 개(응답 대기).
///   `limited?`·`login_needed?` 는 추정 안내로만 보이며 에이전트를 빼지 않는다.
/// - 감지 카드: 머리에 에이전트 이름·프로젝트·"감지됨(미확인)". 선택지로만 답한다(직접 입력은
///   lane ID 가 필요해 이 화면에서 보내지 않는다). 카드는 감지된 자리(seq)에 메시지 사이로 끼고,
///   답이 끝나면 그 자리에 한 줄로 남는다. 답을 기다리는 카드가 있으면 타임라인 아래에 고정 줄 하나.
/// - 화면 모드 "보기": 고른 **한** 에이전트의 터미널 화면과 키 막대(키는 그 에이전트에게만).
/// - 입력: `@` 자동완성(칩처럼 보임), 미리보기는 참고일 뿐 대상은 서버가 정한다. `#프로젝트`는 없다
///   (채팅방마다 폴더가 하나다).
///   route_error 는 보내지 않은 메시지 카드로 바뀌고, 고르면 **초안만** 고친다(자동 재전송 없음).
/// - 연결이 끊기거나 잠기면 보내지 않고 초안으로 둔다. 열려 있는 동안 화면 보호를 요청한다.
library;

import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/material.dart';

import '../../protocol/ai_rooms.dart' show AiPhase;
import '../../protocol/ai_talk_routing.dart';
import '../../session/ai_room_model.dart';
import '../../session/ai_rooms_controller.dart';
import '../../session/ai_talk_controller.dart';
import '../../session/ai_talk_model.dart';
import '../../session/room_repository.dart';
import '../privacy.dart';
import '../talk_icons.dart';
import '../talk_text.dart';
import '../theme.dart';
import '../widgets/delivery_chip.dart';
import '../widgets/dev_fake_banner.dart';
import '../widgets/interaction_card.dart';
import '../widgets/key_bar.dart';
import '../widgets/safe_cli_text.dart';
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

/// 타임라인 항목([items], 오래된 것 먼저)과 감지 카드([cards])를 한 줄로 합친다. 단체방과 lane 의
/// 영속 이벤트는 같은 Bridge seq 공간이라 카드는 감지된 자리(seq)에 놓인다: seq 가 그보다 큰 첫 항목
/// 앞(seq 없는 항목은 비교하지 않는다, 컨트롤러가 항목을 끼우는 규칙과 같다). seq 없는 카드는 끝에.
/// 결과의 원소는 [TalkItem] 이거나 [C] 다.
List<Object> mergeTalkTimeline<C extends Object>(
  List<TalkItem> items,
  List<C> cards,
  int? Function(C) seqOf,
) {
  final out = List<Object>.of(items);
  // 안정 정렬: seq 순, 같으면(또는 seq 가 없으면) 받은 순서. seq 없는 카드는 끝에.
  final sorted = cards.indexed.toList()
    ..sort((a, b) {
      final x = seqOf(a.$2);
      final y = seqOf(b.$2);
      if (x != null && y != null && x != y) return x.compareTo(y);
      if (x == null && y != null) return 1;
      if (x != null && y == null) return -1;
      return a.$1.compareTo(b.$1);
    });
  for (final (_, c) in sorted) {
    final s = seqOf(c);
    var at = out.length;
    if (s != null) {
      for (var i = 0; i < out.length; i++) {
        final e = out[i];
        final x = e is TalkItem ? e.seq : null;
        if (x != null && x > s) {
          at = i;
          break;
        }
      }
    }
    out.insert(at, c);
  }
  return out;
}

/// AI 채팅방 하나([roomId])의 화면.
class AiTalkScreen extends StatefulWidget {
  const AiTalkScreen({super.key, required this.repo, required this.roomId});
  final RoomRepository repo;
  final String roomId;

  @override
  State<AiTalkScreen> createState() => _AiTalkScreenState();
}

class _AiTalkScreenState extends State<AiTalkScreen> {
  final _input = TalkComposerController();
  final _focus = FocusNode();
  final _timeline = ScrollController();
  AppLock? _lock;

  /// 화면 모드로 보고 있는 줄(agentId, project). 키는 이 lane 에게만 간다.
  TalkLaneKey? _screenKey;

  /// 연 때의 이 방 컨트롤러. 방이 목록에서 빠져도 참조만 남는다(화면은 "없어짐"을 보인다).
  AiTalkController? _ctl;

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
    _lock?.removeListener(_onLock);
    _input.removeListener(_keepDraft);
    _input.dispose();
    _focus.dispose();
    _timeline.dispose();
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
    if (rustTrim(text).isEmpty) return;
    if (talkInputLockReason(talk, appLocked: _appLocked) != null) return;
    try {
      talk.sendMessage(text);
      _input.value = TextEditingValue.empty;
    } on Object {
      _snack('보내지 못했습니다. 글은 입력창에 남아 있습니다.');
    }
    setState(() {});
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

  /// 이 화면이 타임라인에 그릴 감지 카드(lane 별): 답을 기다리는 것, 그리고 답한 것(이 기기의 답 흐름이
  /// 있거나 어느 기기가 골랐다). 답한 카드는 감지된 자리에 작게 남는다([_cardOpen]).
  List<(TalkParticipant?, AiApprovalCard)> _laneCards() => [
    for (final lane in talk.lanes)
      for (final c in ai.room(lane)?.cards ?? const Iterable<AiApprovalCard>.empty())
        if (c.isPending || c.flow != null || c.consumedOptionId != null)
          (talk.entryOfLane(lane) ?? talk.participant(talk.agentOfLane(lane) ?? ''), c),
  ];

  /// 카드 전체(선택지·서명 단계)를 보인다: 아직 답을 기다리거나 이 기기의 답이 진행 중이다. 아니면
  /// 한 줄로 작게.
  static bool _cardOpen(AiApprovalCard c) => c.isPending || (c.flow?.stage.inProgress ?? false);

  /// 타임라인 맨 아래 고정 줄(답을 기다리는 카드가 있을 때만)을 누르면 그 카드로 스크롤한다. 카드가 아직
  /// 그려지지 않았으면(목록 위쪽 멀리) 한 화면씩 올라가며 몇 번 더 찾는다.
  void _showCard(AiApprovalCard c, [int tries = 0]) {
    final ctx = GlobalObjectKey(c).currentContext;
    if (ctx != null) {
      unawaited(
        Scrollable.ensureVisible(
          ctx,
          alignment: 0.5,
          duration: const Duration(milliseconds: 250),
        ),
      );
      return;
    }
    if (tries >= 20 || !_timeline.hasClients) return;
    final pos = _timeline.position;
    if (pos.pixels >= pos.maxScrollExtent) return;
    _timeline.jumpTo(math.min(pos.pixels + pos.viewportDimension, pos.maxScrollExtent));
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) _showCard(c, tries + 1);
    });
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
    final typing = talk.typingAgents;
    final waiting = talk.waitingAgents;
    final cards = _laneCards();
    final timeline = mergeTalkTimeline(items, cards, (c) => c.$2.seq);
    final pending = [for (final c in cards) if (c.$2.isPending) c];
    final lockReason = talkInputLockReason(talk, appLocked: _appLocked);
    final sk = _screenKey;
    final screenP = sk == null ? null : talk.entry(sk.$1, sk.$2);
    final screenLane = screenP?.laneId;
    final screenRoom = screenLane == null ? null : ai.room(screenLane);
    final err = talk.lastError;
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
              child: NotificationListener<ScrollNotification>(
                onNotification: _onScroll,
                child: ListView(
                  key: const ValueKey('talk-timeline'),
                  controller: _timeline,
                  reverse: true,
                  padding: const EdgeInsets.symmetric(horizontal: Space.x3, vertical: Space.x2),
                  children: [
                    for (final a in waiting.reversed)
                      TalkSystemLine(
                        key: ValueKey('talk-waiting-${talkLaneTag(a)}'),
                        text:
                            '${talkLaneName(a)}: '
                            '${talkWaitingLabel(talk.waitingForHandle(a.agentId, project: a.project))}',
                        action: TextButton(
                          key: ValueKey('talk-next-${talkLaneTag(a)}'),
                          onPressed: talk.online && !_appLocked
                              ? () => _guard(() => talk.next(a.agentId, project: a.project))
                              : null,
                          child: const Text('지금 보내기'),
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
                    for (final a in typing.reversed) TalkTypingRow(participant: a, talk: talk),
                    // 감지 카드는 감지된 자리에(seq 순), 메시지 사이에 끼어 있다.
                    for (final e in timeline.reversed)
                      if (e is TalkItem)
                        _item(e)
                      else if (e case (final TalkParticipant? who, final AiApprovalCard c))
                        _card(who, c, p, theme),
                    // 맨 위: 더 오래된 기록(스크롤하면 저절로, 버튼으로도).
                    if (talk.hasOlder) _olderRow(p, theme),
                  ],
                ),
              ),
            ),
            if (pending.isNotEmpty) _pendingBar(pending, p, theme),
            if (screenP != null && screenRoom != null)
              _screen(screenP, screenRoom, screenMax, p, theme, lockReason),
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
    TalkMessage m when m.sender == TalkSender.user => TalkUserBubble(item: m, nameOf: _nameOf),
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

  /// 감지 카드 하나, 감지된 자리에. 답을 기다리거나 이 기기의 답이 진행 중이면 전체 카드, 끝났으면 한 줄.
  /// [GlobalObjectKey] 는 고정 줄에서 이 카드로 스크롤할 때 쓴다.
  Widget _card(TalkParticipant? who, AiApprovalCard c, AppPalette p, ThemeData theme) =>
      KeyedSubtree(
        key: GlobalObjectKey(c),
        child: _cardOpen(c) ? _fullCard(who, c, p, theme) : _compactCard(who, c, p, theme),
      );

  /// 끝난 카드: 이름·질문 한 줄·결과 칩.
  Widget _compactCard(TalkParticipant? who, AiApprovalCard c, AppPalette p, ThemeData theme) {
    final name = who == null ? '에이전트' : displayRemoteName(who.name);
    final title = sanitizeSingleLine(c.detected.title);
    return Padding(
      key: ValueKey('talk-card-compact-${c.requestId.hashCode}'),
      padding: const EdgeInsets.symmetric(vertical: Space.x1),
      child: Row(
        children: [
          TalkAvatar(participant: who, talk: talk, size: 16),
          const SizedBox(width: Space.x2),
          Expanded(
            child: Text(
              title.isEmpty ? '$name · 확인 요청' : '$name · $title',
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: theme.textTheme.bodySmall?.copyWith(color: p.textMuted),
            ),
          ),
          const SizedBox(width: Space.x2),
          DeliveryChip(look: DeliveryLook.ofInteraction(ai.shownCardState(c))),
        ],
      ),
    );
  }

  /// 답을 기다리는 카드가 있으면 타임라인 아래에 고정되는 한 줄. 누르면 (가장 최근) 카드로 간다.
  Widget _pendingBar(
    List<(TalkParticipant?, AiApprovalCard)> pending,
    AppPalette p,
    ThemeData theme,
  ) {
    final (who, c) = pending.last;
    final name = who == null ? '에이전트' : displayRemoteName(who.name);
    final more = pending.length > 1 ? ' 외 ${pending.length - 1}건' : '';
    return Material(
      color: p.warn.withValues(alpha: 0.10),
      child: InkWell(
        key: const ValueKey('talk-pending-bar'),
        onTap: () => _showCard(c),
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: Space.x3, vertical: Space.x2),
          child: Row(
            children: [
              Icon(Icons.help_outline_rounded, size: 16, color: p.warn),
              const SizedBox(width: Space.x2),
              Expanded(
                child: Text(
                  '$name: 확인을 기다립니다$more',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: theme.textTheme.labelMedium?.copyWith(color: p.text),
                ),
              ),
              Icon(Icons.arrow_upward_rounded, size: 16, color: p.textMuted),
            ],
          ),
        ),
      ),
    );
  }

  Widget _fullCard(TalkParticipant? who, AiApprovalCard c, AppPalette p, ThemeData theme) {
    final name = who == null ? '에이전트' : displayRemoteName(who.name);
    return Padding(
      key: ValueKey('talk-card-${c.requestId.hashCode}'),
      padding: const EdgeInsets.symmetric(vertical: Space.x2),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              TalkAvatar(participant: who, talk: talk, size: 20),
              const SizedBox(width: Space.x2),
              Flexible(
                child: Text(
                  name,
                  overflow: TextOverflow.ellipsis,
                  style: theme.textTheme.labelMedium?.copyWith(color: p.text),
                ),
              ),
              const SizedBox(width: Space.x2),
              const Tag(talkDetectedUnconfirmed, tone: Tone.warn),
            ],
          ),
          const SizedBox(height: Space.x1),
          InteractionCard(
            card: c,
            ai: ai,
            roomName: name,
            // 직접 입력은 lane ID 를 담아야 하므로 이 화면에서는 선택지로만 답한다.
            canText: false,
            clock: repo.monotonicNow,
            changes: repo,
            onChanged: () {
              if (mounted) setState(() {});
            },
          ),
        ],
      ),
    );
  }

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
            final canSend = lockReason == null && rustTrim(v.text).isNotEmpty;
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
                const SizedBox(height: Space.x1),
                Row(
                  crossAxisAlignment: CrossAxisAlignment.end,
                  children: [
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
      text = m.secret ? '나: (비밀 입력)' : '나: ${m.text ?? ''}';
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
