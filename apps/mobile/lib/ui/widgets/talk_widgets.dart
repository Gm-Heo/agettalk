/// AI Talk 화면 조각 (설계 ai-talk-group §1·§3·§5).
///
/// - 원격 텍스트(이름·출력·excerpt·토큰)는 [PlainRemoteText]/[serverToken] 으로만 그리고, 위젯 key·
///   명령에 넣지 않는다(key 는 agentId·고정 문자열).
/// - typing 점은 `MediaQuery.disableAnimations` 이면 움직이지 않는다.
/// - lane ID 는 여기 어디에도 보이지 않는다.
library;

import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/material.dart';

import '../../protocol/ai_talk.dart';
import '../../protocol/ai_talk_routing.dart';
import '../../session/ai_room_model.dart' show AiDelivery, AiOutputItem;
import '../../session/ai_talk_controller.dart';
import '../../session/ai_talk_model.dart';
import '../../session/pending_reply.dart';
import '../talk_icons.dart';
import '../talk_text.dart';
import '../theme.dart';
import 'chat_meta.dart';
import 'delivery_chip.dart';
import 'reply_markdown.dart';
import 'safe_cli_text.dart';
import 'talk_attach.dart';
import 'talk_image.dart';
import 'ui_kit.dart';

/// 위젯 키 접미사: 줄(에이전트 + 프로젝트). root 줄은 agentId 그대로.
String talkLaneTag(TalkParticipant a) =>
    a.project == null ? a.agentId : '${a.agentId}#${a.project}';

/// 순서 대기 한 줄("Codex 작업이 끝나면 Claude Code에게 전달해요").
String talkWaitingLine(AiTalkController talk, TalkParticipant a) {
  final ahead = talk.waitingForName(a.agentId, project: a.project);
  return talkWaitingLabel(ahead == null ? null : displayRemoteName(ahead), talkLaneName(a));
}

/// 사람에게 보일 줄 이름. 채팅방마다 폴더가 하나라 폴더(프로젝트) 이름은 붙이지 않는다.
String talkLaneName(TalkParticipant a) => displayRemoteName(a.name);

/// 상단 참가자 칩(에이전트마다 하나): 아이콘·이름·대표 상태 점·"추정". lane 이 여럿이면 대표 lane 의
/// 프로젝트와 나머지 수를 작게 붙인다(대표 = [AiTalkController.participant]).
class TalkParticipantChip extends StatelessWidget {
  const TalkParticipantChip({
    super.key,
    required this.participant,
    required this.talk,
    required this.onTap,
  });

  final TalkParticipant participant;
  final AiTalkController talk;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final a = participant;
    final (tone, filled) = talkStateTone(a.state);
    final laneCount = talk.lanesOf(a.agentId).length;
    final where = laneCount > 1
        ? '${a.project == null ? 'root' : '#${serverToken(a.project!, maxChars: 16)}'}'
              ' +${laneCount - 1}'
        : null;
    final label = '${displayRemoteName(a.name)}, ${talkStateLabel(a.state)}'
        '${a.estimated ? ', $talkEstimatedMark' : ''}'
        '${where == null ? '' : ', $where'}';
    return Semantics(
      button: true,
      label: label,
      excludeSemantics: true,
      child: InkWell(
        key: ValueKey('talk-chip-${a.agentId}'),
        borderRadius: BorderRadius.circular(Radii.input),
        onTap: onTap,
        child: Container(
          padding: const EdgeInsets.fromLTRB(Space.x1, Space.x1, Space.x3, Space.x1),
          decoration: BoxDecoration(
            color: p.surface,
            borderRadius: BorderRadius.circular(Radii.input),
            border: Border.all(color: p.border),
          ),
          child: Row(
            mainAxisSize: MainAxisSize.min,
            children: [
              Stack(
                clipBehavior: Clip.none,
                children: [
                  TalkAvatar(participant: a, talk: talk, size: 24),
                  Positioned(
                    right: -2,
                    bottom: -2,
                    child: StatusDot(tone: tone, filled: filled, size: 9),
                  ),
                ],
              ),
              const SizedBox(width: Space.x2),
              ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 120),
                child: Text(
                  displayRemoteName(a.name),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: Theme.of(context).textTheme.labelMedium?.copyWith(color: p.text),
                ),
              ),
              if (a.estimated) ...[
                const SizedBox(width: Space.x1),
                Text(
                  talkEstimatedMark,
                  key: ValueKey('talk-chip-estimated-${a.agentId}'),
                  style: Theme.of(context).textTheme.labelSmall?.copyWith(color: p.warn),
                ),
              ],
              if (where != null) ...[
                const SizedBox(width: Space.x1),
                Text(
                  where,
                  key: ValueKey('talk-chip-lanes-${a.agentId}'),
                  style: Theme.of(context).textTheme.labelSmall?.copyWith(color: p.textMuted),
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }
}

/// 작업 중인 줄의 천천히 숨 쉬는 점. 애니메이션을 끈 기기에서는 고정된 점.
class _WorkingDot extends StatefulWidget {
  const _WorkingDot();

  @override
  State<_WorkingDot> createState() => _WorkingDotState();
}

class _WorkingDotState extends State<_WorkingDot> with SingleTickerProviderStateMixin {
  late final AnimationController _c = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 900),
  );

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (MediaQuery.of(context).disableAnimations) {
      _c
        ..stop()
        ..value = 0;
    } else if (!_c.isAnimating) {
      _c.repeat(reverse: true);
    }
  }

  @override
  void dispose() {
    _c.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => FadeTransition(
    opacity: Tween<double>(begin: 1, end: 0.3).animate(_c),
    child: const StatusDot(tone: Tone.accent, size: 10),
  );
}

/// 입력창 바로 위의 작업 상태 줄: lane 마다 "Codex 작업 중 · 3분 12초" / "Codex 작업 끝 · 22:14" / "승인
/// 대기". 긴 작업의 중간 보고 말풍선은 마지막 답과 똑같이 보이므로, 턴이 끝났는지는 이 줄이 알린다(상태는
/// Bridge 의 `participant.state` 만 따르고, 답이 와도 바뀌지 않는다). 이 연결에서 받지 않은 상태는 보이지
/// 않는다. "작업 중"이 있는 동안만 1초마다 다시 그린다.
class TalkStatusStrip extends StatefulWidget {
  const TalkStatusStrip({
    super.key,
    required this.talk,
    this.approvalLanes = const {},
    this.approvalAgents = const {},
  });

  final AiTalkController talk;

  /// 답을 기다리는 CLI 승인 카드가 있는 lane: 무엇을 하든 "승인 대기".
  final Set<String> approvalLanes;

  /// 답을 기다리는 확인 카드(`request_approval`)를 낸 에이전트. 그 카드는 CLI 를 세우지 않으므로 실행
  /// 중이면 "작업 중"이 먼저다.
  final Set<String> approvalAgents;

  @override
  State<TalkStatusStrip> createState() => _TalkStatusStripState();
}

class _TalkStatusStripState extends State<TalkStatusStrip> with WidgetsBindingObserver {
  Timer? _tick;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
  }

  /// 키보드가 오르내리면 높이 상한을 다시 잡는다.
  @override
  void didChangeMetrics() => setState(() {});

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _tick?.cancel();
    super.dispose();
  }

  /// (글, 색, 채움, 작업 중). 보일 것이 없으면 null(꺼져 있던 lane 은 칩이 보인다).
  (String, Tone, bool, bool)? _status(TalkParticipant a) {
    if (widget.approvalLanes.contains(a.laneId)) {
      return (talkAwaitingApproval, Tone.warn, true, false);
    }
    if (a.state == TalkAgentState.running && !a.waiting) {
      final d = a.elapsed(widget.talk.monotonicNow);
      final text = d == null ? talkWorking : '$talkWorking · ${talkElapsedLabel(d)}';
      return (text, Tone.accent, true, true);
    }
    if (widget.approvalAgents.contains(a.agentId)) {
      return (talkAwaitingApproval, Tone.warn, true, false);
    }
    if (a.waiting) return (talkAwaitingTurn, Tone.neutral, false, false);
    final ended = a.endedAt;
    return switch (a.state) {
      TalkAgentState.idle => (
        a.reason == 'no_reply'
            ? talkNoReplyIdle
            : ended != null
            ? '$talkTurnEnded · ${chatClock(ended)}'
            : talkStoppedIdle,
        Tone.neutral,
        false,
        false,
      ),
      TalkAgentState.offline => (talkStoppedOff, Tone.neutral, false, false),
      TalkAgentState.installed || TalkAgentState.running => null,
      final s => (
        '${talkStateLabel(s)}${a.estimated ? ' ($talkEstimatedMark)' : ''}',
        talkStateTone(s).$1,
        talkStateTone(s).$2,
        false,
      ),
    };
  }

  /// 도구 목록을 펼친 줄(lane 태그). 화면 상태일 뿐이다.
  final Set<String> _open = {};

  Widget _row(TalkParticipant a, (String, Tone, bool, bool) s, AppPalette p, TextStyle? style) {
    final (text, tone, filled, working) = s;
    return Row(
      key: ValueKey('talk-status-${talkLaneTag(a)}'),
      mainAxisSize: MainAxisSize.min,
      children: [
        if (working) const _WorkingDot() else StatusDot(tone: tone, filled: filled, size: 10),
        const SizedBox(width: Space.x2),
        Flexible(
          child: Text(
            '${talkLaneName(a)} $text',
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: style?.copyWith(
              color: working
                  ? p.accent
                  : tone == Tone.neutral
                  ? p.textMuted
                  : p.text,
              fontFeatures: const [FontFeature.tabularFigures()],
            ),
          ),
        ),
      ],
    );
  }

  /// 도구 목록이 있는 줄: 머리(누르면 펼침·접힘) + 접혔을 때 지금 호출 한 줄 / 펼쳤을 때 목록.
  Widget _toolBlock(
    TalkParticipant a,
    (String, Tone, bool, bool) s,
    AppPalette p,
    TextStyle? style,
  ) {
    final tag = talkLaneTag(a);
    final open = _open.contains(tag);
    final now = widget.talk.monotonicNow;
    final current = a.currentTool;
    return Column(
      key: ValueKey('talk-tools-$tag'),
      crossAxisAlignment: CrossAxisAlignment.stretch,
      mainAxisSize: MainAxisSize.min,
      children: [
        Semantics(
          button: true,
          expanded: open,
          child: InkWell(
            key: ValueKey('talk-tools-toggle-$tag'),
            borderRadius: BorderRadius.circular(6),
            onTap: () => setState(() => open ? _open.remove(tag) : _open.add(tag)),
            child: Padding(
              padding: const EdgeInsets.symmetric(vertical: 2),
              child: Row(
                children: [
                  Expanded(
                    child: Align(alignment: Alignment.centerLeft, child: _row(a, s, p, style)),
                  ),
                  Icon(
                    open ? Icons.keyboard_arrow_down : Icons.keyboard_arrow_up,
                    size: 18,
                    color: p.textMuted,
                    semanticLabel: open ? talkToolsCollapse : talkToolsExpand,
                  ),
                ],
              ),
            ),
          ),
        ),
        if (!open && current != null)
          Padding(
            padding: const EdgeInsets.only(left: 10 + Space.x2),
            child: TalkToolLine(
              key: ValueKey('talk-tool-current-$tag'),
              item: current,
              elapsed: a.toolElapsed(current, now),
              compact: true,
            ),
          ),
        if (open)
          ConstrainedBox(
            constraints: BoxConstraints(maxHeight: MediaQuery.sizeOf(context).height * 0.3),
            child: ListView(
              key: ValueKey('talk-tool-list-$tag'),
              shrinkWrap: true,
              padding: const EdgeInsets.only(left: 10 + Space.x2, top: 2, bottom: 2),
              children: [
                if (a.toolsEarlier > 0)
                  Text(
                    talkToolsEarlier(a.toolsEarlier),
                    style: style?.copyWith(color: p.textDim),
                  ),
                for (final i in a.tools)
                  TalkToolLine(
                    key: ValueKey('talk-tool-$tag-${i.id}'),
                    item: i,
                    elapsed: a.toolElapsed(i, now),
                  ),
              ],
            ),
          ),
      ],
    );
  }

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final style = Theme.of(context).textTheme.labelMedium;
    final rows = [
      for (final a in widget.talk.entries)
        if (a.hasLane && widget.talk.stateIsFresh(a.agentId))
          if (_status(a) case final s?) (a, s),
    ];
    final ticking = rows.any(
      (r) => r.$2.$4 || r.$1.tools.any((i) => i.state == TalkToolState.running),
    );
    if (ticking) {
      _tick ??= Timer.periodic(const Duration(seconds: 1), (_) => setState(() {}));
    } else {
      _tick?.cancel();
      _tick = null;
    }
    if (rows.isEmpty) return const SizedBox.shrink();
    final withTools = [
      for (final r in rows)
        if (r.$1.tools.isNotEmpty) r,
    ];
    final plain = [
      for (final r in rows)
        if (r.$1.tools.isEmpty) r,
    ];
    // 줄 전체의 높이 상한(키보드를 뺀 화면 기준): 목록을 여러 개 펼쳐도 넘치지 않고 안에서 스크롤한다.
    final view = View.of(context);
    final visible = (view.physicalSize.height - view.viewInsets.bottom) / view.devicePixelRatio;
    return Container(
      key: const ValueKey('talk-status'),
      width: double.infinity,
      constraints: BoxConstraints(maxHeight: visible * 0.3),
      padding: const EdgeInsets.fromLTRB(Space.x3, Space.x2, Space.x3, Space.x1),
      child: SingleChildScrollView(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          mainAxisSize: MainAxisSize.min,
          children: [
            for (final (a, s) in withTools) _toolBlock(a, s, p, style),
            if (plain.isNotEmpty)
              Wrap(
                spacing: Space.x3,
                runSpacing: Space.x1,
                children: [for (final (a, s) in plain) _row(a, s, p, style)],
              ),
          ],
        ),
      ),
    );
  }
}

/// 도구 호출 한 줄: 상태(점 모양 + 글자) · 도구 이름 · 요약 · 걸린 시간. 이름·요약은 원격 텍스트라 한 줄로
/// 다듬어(숨은 문자·줄바꿈 없음) 데이터로만 그린다. [compact] 는 접힌 줄(상태 글자 없이).
class TalkToolLine extends StatelessWidget {
  const TalkToolLine({super.key, required this.item, this.elapsed, this.compact = false});

  final TalkToolItem item;
  final Duration? elapsed;
  final bool compact;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final style = Theme.of(context).textTheme.labelSmall;
    final (label, tone, filled) = switch (item.state) {
      TalkToolState.running => (talkToolRunning, Tone.accent, true),
      TalkToolState.failed => (talkToolFailed, Tone.warn, true),
      TalkToolState.done || TalkToolState.other => (talkToolDone, Tone.neutral, false),
    };
    final summary = item.summary;
    final what = summary == null || summary.isEmpty
        ? sanitizeSingleLine(item.tool)
        : '${sanitizeSingleLine(item.tool)} · ${sanitizeSingleLine(summary)}';
    final d = elapsed;
    final color = item.state == TalkToolState.running ? p.text : p.textMuted;
    return Semantics(
      label: compact ? null : label,
      child: Padding(
        padding: const EdgeInsets.symmetric(vertical: 1),
        child: Row(
          children: [
            StatusDot(tone: tone, filled: filled, size: 6),
            const SizedBox(width: Space.x2),
            if (!compact) ...[
              Text(label, style: style?.copyWith(color: toneColor(p, tone))),
              const SizedBox(width: Space.x2),
            ],
            Expanded(
              child: Text(
                what,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: style?.copyWith(color: color),
              ),
            ),
            if (d != null) ...[
              const SizedBox(width: Space.x2),
              Text(
                talkToolDuration(d),
                style: style?.copyWith(
                  color: p.textDim,
                  fontFeatures: const [FontFeature.tabularFigures()],
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

/// 점 세 개. 애니메이션을 끈 기기에서는 고정된 점.
class TalkTypingDots extends StatefulWidget {
  const TalkTypingDots({super.key, this.color});
  final Color? color;

  @override
  State<TalkTypingDots> createState() => _TalkTypingDotsState();
}

class _TalkTypingDotsState extends State<TalkTypingDots> with SingleTickerProviderStateMixin {
  late final AnimationController _c = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 1200),
  );

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final still = MediaQuery.of(context).disableAnimations;
    if (still) {
      _c.stop();
    } else if (!_c.isAnimating) {
      _c.repeat();
    }
  }

  @override
  void dispose() {
    _c.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final color = widget.color ?? AppPalette.of(context).textMuted;
    final still = MediaQuery.of(context).disableAnimations;
    Widget dot(double o) => Container(
      width: 6,
      height: 6,
      margin: const EdgeInsets.symmetric(horizontal: 2),
      decoration: BoxDecoration(color: color.withValues(alpha: o), shape: BoxShape.circle),
    );
    if (still) {
      return Row(
        key: const ValueKey('talk-typing-static'),
        mainAxisSize: MainAxisSize.min,
        children: [dot(0.9), dot(0.6), dot(0.35)],
      );
    }
    return AnimatedBuilder(
      animation: _c,
      builder: (context, _) => Row(
        key: const ValueKey('talk-typing-animated'),
        mainAxisSize: MainAxisSize.min,
        children: [
          for (var i = 0; i < 3; i++)
            dot(0.3 + 0.7 * (0.5 + 0.5 * math.sin((_c.value - i * 0.18) * 2 * math.pi))),
        ],
      ),
    );
  }
}

/// 답 없이 끝난 기다림의 한 줄. [reason] 은 [PendingReplyEnd.skipped] 의 이유.
String pendingReplyEndLabel(PendingReplyEnd e, {String? reason}) => switch (e) {
  PendingReplyEnd.linkLost => pendingReplyLinkLost,
  PendingReplyEnd.stopped => pendingReplyStopped,
  PendingReplyEnd.noReply => pendingReplyNone,
  PendingReplyEnd.skipped => talkRelayReasonLabel(reason),
};

/// 보낸 뒤 답을 기다리는 말풍선(에이전트 쪽, 타임라인 맨 아래): 아바타·이름·점 세 개. 답 없이
/// 끝났으면([end]) 그 자리에서 짧은 한 줄로 바뀐다. 단체방·1:1 AI 방이 함께 쓴다.
class PendingReplyBubble extends StatelessWidget {
  const PendingReplyBubble({
    super.key,
    required this.avatar,
    required this.name,
    required this.end,
    this.endReason,
    this.waitLabel,
    this.footer = const [],
  });

  final Widget avatar;

  /// 표시 이름(이미 다듬은 글자).
  final String name;
  final PendingReplyEnd? end;

  /// [PendingReplyEnd.skipped] 의 이유.
  final String? endReason;

  /// 점 세 개 대신 보일 짧은 글(이어 답하기의 "n번째 대기"). null 이면 점.
  final String? waitLabel;

  /// 말풍선 아래 작은 줄(이어 답하기의 함께 받은 것·건너뛰기).
  final List<Widget> footer;

  @override
  Widget build(BuildContext context) {
    final e = end;
    if (e != null) {
      return TalkSystemLine(
        key: const ValueKey('pending-reply-end'),
        text: '$name: ${pendingReplyEndLabel(e, reason: endReason)}',
      );
    }
    final p = AppPalette.of(context);
    final wait = waitLabel;
    if (wait != null) {
      // 차례를 기다린다: 점 없이 이름과 순서만 작게.
      return Padding(
        key: const ValueKey('pending-reply-wait'),
        padding: const EdgeInsets.symmetric(vertical: Space.x1),
        child: Row(
          children: [
            Opacity(opacity: 0.6, child: avatar),
            const SizedBox(width: Space.x2),
            Flexible(
              child: Text(
                '$name · $wait',
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: Theme.of(context).textTheme.labelSmall?.copyWith(color: p.textDim),
              ),
            ),
          ],
        ),
      );
    }
    return Semantics(
      label: '$name $talkTypingSemantics',
      excludeSemantics: true,
      child: Padding(
        padding: const EdgeInsets.symmetric(vertical: Space.x1),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            avatar,
            const SizedBox(width: Space.x2),
            Flexible(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    name,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: Theme.of(context).textTheme.labelSmall?.copyWith(color: p.textMuted),
                  ),
                  const SizedBox(height: Space.x1),
                  Container(
                    padding: const EdgeInsets.symmetric(horizontal: Space.x3, vertical: Space.x3),
                    decoration: BoxDecoration(
                      color: p.surface,
                      border: Border.all(color: p.border),
                      borderRadius: const BorderRadius.only(
                        topLeft: Radius.circular(Radii.bubbleTail),
                        topRight: Radius.circular(Radii.bubble),
                        bottomLeft: Radius.circular(Radii.bubble),
                        bottomRight: Radius.circular(Radii.bubble),
                      ),
                    ),
                    child: const TalkTypingDots(),
                  ),
                  if (footer.isNotEmpty) ...[
                    const SizedBox(height: Space.x1),
                    Wrap(
                      spacing: Space.x2,
                      runSpacing: Space.x1,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: footer,
                    ),
                  ],
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// 단체방에서 에이전트 줄 하나의 답 기다림 말풍선. 이어 답하기(설계 §6.1)면 지금 차례만 점 세 개와
/// 함께 받은 것·"건너뛰기", 나머지는 "n번째 대기".
class TalkPendingRow extends StatelessWidget {
  const TalkPendingRow({
    super.key,
    required this.participant,
    required this.talk,
    required this.end,
    this.endReason,
    this.onSkip,
  });
  final TalkParticipant participant;
  final AiTalkController talk;
  final PendingReplyEnd? end;
  final String? endReason;

  /// "건너뛰기"(지금 차례를 끝내고 다음 에이전트에게). null 이면 버튼을 끈다.
  final VoidCallback? onSkip;

  @override
  Widget build(BuildContext context) {
    final tag = talkLaneTag(participant);
    final r = end == null ? talk.relayWaitOf(participant) : null;
    final footer = <Widget>[];
    if (r != null && r.current) {
      final relayed = r.message.relaySteps[participant.agentId]?.relayed;
      if (relayed != null) {
        final chip = talkRelayedChip(relayed, talk, key: ValueKey('talk-relay-chip-$tag'));
        if (chip != null) footer.add(chip);
      }
      if (talk.relaySkipTarget(participant) != null) {
        footer.add(
          TextButton(
            key: ValueKey('talk-relay-skip-$tag'),
            style: TextButton.styleFrom(visualDensity: VisualDensity.compact),
            onPressed: onSkip,
            child: const Text(talkRelaySkip),
          ),
        );
      }
    }
    return KeyedSubtree(
      key: ValueKey('talk-typing-$tag'),
      child: PendingReplyBubble(
        avatar: TalkAvatar(participant: participant, talk: talk, size: 28),
        name: talkLaneName(participant),
        end: end,
        endReason: endReason,
        waitLabel: r != null && !r.current ? talkRelayWaitLabel(r.step) : null,
        footer: footer,
      ),
    );
  }
}

/// 차례에 함께 받은 것의 작은 표(`relay.step.relayed`). 받은 것이 없으면 null.
Widget? talkRelayedChip(TalkRelayed r, AiTalkController talk, {Key? key}) {
  final label = talkRelayChipLabel(
    [for (final a in r.replies) displayRemoteName(talk.participant(a)?.name ?? '에이전트')],
    earlier: r.earlier,
    cut: r.cut,
  );
  return label == null ? null : Tag(label, key: key, icon: Icons.forward_to_inbox_outlined);
}

/// 이어 답하기의 순서 한 줄: "순서: Claude → Codex → Gemini". 지금 차례는 강조, 끝난 것은 흐리게,
/// 건너뛴 것은 줄을 긋고 이유, 취소된 것은 "취소됨".
class TalkRelayOrderLine extends StatelessWidget {
  const TalkRelayOrderLine({super.key, required this.item, required this.nameOf});
  final TalkMessage item;
  final String Function(String agentId) nameOf;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final base = Theme.of(context).textTheme.labelSmall?.copyWith(color: p.textDim);
    final current = item.relayCurrent;
    final spans = <InlineSpan>[const TextSpan(text: '순서: ')];
    for (final (i, a) in item.targets.indexed) {
      if (i > 0) spans.add(const TextSpan(text: ' → '));
      final name = displayRemoteName(nameOf(a));
      final st = item.relayStateOf(a);
      final reason = item.relaySteps[a]?.reason;
      switch (st) {
        case TalkRelayState.turn || TalkRelayState.pending when a == current:
          spans.add(
            TextSpan(
              text: name,
              style: TextStyle(color: p.accent, fontWeight: FontWeight.w700),
            ),
          );
        case TalkRelayState.pending:
          spans.add(TextSpan(text: name));
        case TalkRelayState.turn:
          spans.add(TextSpan(text: name, style: TextStyle(color: p.accent)));
        case TalkRelayState.done:
          spans.add(
            TextSpan(text: name, style: TextStyle(color: p.textMuted.withValues(alpha: 0.6))),
          );
        case TalkRelayState.skipped || TalkRelayState.superseded:
          final why = talkRelayReasonLabel(
            st == TalkRelayState.superseded ? 'superseded' : reason,
          );
          spans
            ..add(
              TextSpan(
                text: name,
                style: TextStyle(
                  color: p.textMuted,
                  decoration: TextDecoration.lineThrough,
                ),
              ),
            )
            ..add(TextSpan(text: ' $why', style: TextStyle(color: p.textMuted)));
      }
    }
    return Text.rich(
      TextSpan(children: spans),
      key: ValueKey('talk-relay-order-${item.clientRequestId}'),
      style: base,
      textAlign: TextAlign.end,
    );
  }
}

bool _lost(AiDelivery s) => s == AiDelivery.failed || s == AiDelivery.deliveryUnknown;

/// 내 메시지 전체가 전달되지 않았다(실패·전달 불명·연결 끊김): 에이전트별 상태가 없으면 메시지 상태로,
/// 있으면 모두 잃었을 때. [talkDeliveryLook] 과 같은 기준이다.
bool talkLostWhole(TalkMessage m) {
  if (m.sender != TalkSender.user || !m.mine) return false;
  final s = m.shownState;
  // 이어 답하기에서 새 메시지로 취소된 전달(`superseded`)은 잃은 것이 아니다([TalkMessage.deliveries]).
  if (m.perAgent.isEmpty || s == AiDelivery.sending) return _lost(s);
  final d = m.deliveries;
  return d.isNotEmpty && d.values.every(_lost);
}

/// 일부 에이전트에게만 전달되지 않았다: 그 agentId 들(전체를 잃었으면 빈 목록).
List<String> talkLostAgents(TalkMessage m) {
  if (m.sender != TalkSender.user || !m.mine || talkLostWhole(m)) return const [];
  if (m.shownState == AiDelivery.sending) return const [];
  return [
    for (final e in m.deliveries.entries)
      if (_lost(e.value)) e.key,
  ];
}

/// 다시 보내기 전에 "이미 전달됐을 수 있음" 확인이 필요하다([agentId] 가 null 이면 메시지 전체).
bool talkResendNeedsConfirm(TalkMessage m, {String? agentId}) {
  if (agentId != null) return m.perAgent[agentId] == AiDelivery.deliveryUnknown;
  return m.shownState == AiDelivery.deliveryUnknown ||
      m.perAgent.values.contains(AiDelivery.deliveryUnknown);
}

/// 내(또는 다른 기기의) 메시지.
class TalkUserBubble extends StatelessWidget {
  const TalkUserBubble({
    super.key,
    required this.item,
    this.nameOf,
    this.onRetry,
    this.retryEnabled = false,
    this.canRetryAgent,
    this.onDeliverNow,
    this.deliverNowAgents = const [],
    this.talk,
  });
  final TalkMessage item;

  /// 첨부 썸네일·원본을 받을 컨트롤러. 없으면 첨부를 그리지 않는다.
  final AiTalkController? talk;

  /// agentId → 표시 이름(대상 줄).
  final String Function(String agentId)? nameOf;

  /// "재시도"(agentId 가 null 이면 메시지 전체). null 이면 버튼을 그리지 않는다.
  final void Function(String? agentId)? onRetry;

  /// 지금 보낼 수 있다(연결됨·잠기지 않음). 아니면 버튼을 끈다.
  final bool retryEnabled;

  /// 그 에이전트에게만 다시 보낼 수 있다(handle 이 있음).
  final bool Function(String agentId)? canRetryAgent;

  /// "바로 전달"(agentId): 앞 작업을 기다리는 이 메시지를 그 에이전트에게 지금 쓴다. null 이면 버튼을
  /// 그리지 않는다.
  final void Function(String agentId)? onDeliverNow;

  /// 버튼을 보일 에이전트(`AiTalkController.deliverNowAgents`).
  final List<String> deliverNowAgents;

  List<Widget> _deliverNow() {
    final d = onDeliverNow;
    if (d == null || deliverNowAgents.isEmpty) return const [];
    final many = item.targets.length > 1;
    return [
      for (final a in deliverNowAgents)
        ChatRetryButton(
          key: ValueKey('talk-deliver-now-${item.clientRequestId}-$a'),
          icon: Icons.bolt_rounded,
          label: talkDeliverNow(
            many ? displayRemoteName(nameOf?.call(a) ?? '에이전트') : null,
          ),
          onPressed: retryEnabled ? () => d(a) : null,
        ),
    ];
  }


  List<Widget> _retry() {
    final r = onRetry;
    if (r == null || !item.mine) return const [];
    // 이미 따로 다시 보낸 에이전트가 있으면 전체 재시도 대신 에이전트별로만 보인다(같은 에이전트에 두 번 가지 않게).
    final lostAll = talkLostWhole(item);
    final whole = lostAll && item.retriedAgents.isEmpty;
    final agents = lostAll && !whole
        ? [for (final e in item.perAgent.entries) if (_lost(e.value)) e.key]
        : talkLostAgents(item);
    if (!whole && agents.isEmpty) return const [];
    // 비밀 메시지는 값이 없어 다시 보낼 수 없다.
    if (item.secret || item.text == null) {
      return const [ChatMetaNote('다시 입력해 주세요', key: ValueKey('talk-retry-secret'))];
    }
    final crid = item.clientRequestId;
    if (whole) {
      return [
        if (item.retried)
          const ChatMetaNote('다시 보냄', key: ValueKey('talk-retried'))
        else
          ChatRetryButton(
            key: ValueKey('talk-retry-$crid'),
            onPressed: retryEnabled ? () => r(null) : null,
          ),
      ];
    }
    String name(String a) => displayRemoteName(nameOf?.call(a) ?? '에이전트');
    return [
      for (final a in agents)
        if (item.retriedAgents.contains(a))
          ChatMetaNote('다시 보냄 · ${name(a)}', key: ValueKey('talk-retried-$a'))
        else if (canRetryAgent?.call(a) ?? false)
          ChatRetryButton(
            key: ValueKey('talk-retry-$crid-$a'),
            label: '재시도 · ${name(a)}',
            onPressed: retryEnabled ? () => r(a) : null,
          ),
    ];
  }

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    final text = item.secret ? '비밀 입력 (값은 표시하지 않음)' : (item.text ?? '(지움)');
    // 글 없이 첨부만 보낸 메시지는 글 말풍선을 그리지 않는다.
    final showText =
        !(item.attachments.isNotEmpty && talk != null && !item.secret && (item.text ?? '').isEmpty);
    final targets = item.targets;
    final at = item.at;
    return Align(
      alignment: Alignment.centerRight,
      child: ConstrainedBox(
        constraints: BoxConstraints(maxWidth: MediaQuery.sizeOf(context).width * 0.8),
        child: Padding(
          padding: const EdgeInsets.symmetric(vertical: Space.x1),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.end,
            children: [
              // 첨부(사진 격자·영상 포스터·파일 칩)가 글 위에(attachments.md §6.2).
              if (item.attachments.isNotEmpty && talk != null)
                Padding(
                  padding: EdgeInsets.only(bottom: showText ? Space.x1 : 0),
                  child: TalkAttachmentGrid(
                    key: ValueKey('talk-attach-${item.clientRequestId}'),
                    items: item.attachments,
                    talk: talk!,
                  ),
                ),
              if (showText)
              CopyableBubble(
                key: ValueKey('talk-user-bubble-${item.clientRequestId}'),
                copyText: item.secret ? null : item.text,
                child: Container(
                  padding: const EdgeInsets.symmetric(horizontal: Space.x4, vertical: Space.x3),
                  decoration: BoxDecoration(
                    color: item.mine ? p.accent : p.surfaceAlt,
                    borderRadius: const BorderRadius.only(
                      topLeft: Radius.circular(Radii.bubble),
                      topRight: Radius.circular(Radii.bubbleTail),
                      bottomLeft: Radius.circular(Radii.bubble),
                      bottomRight: Radius.circular(Radii.bubble),
                    ),
                  ),
                  child: PlainRemoteText(
                    capDisplayLines(text),
                    style: theme.textTheme.bodyMedium?.copyWith(
                      color: item.mine ? p.onAccent : p.text,
                      fontStyle: item.secret ? FontStyle.italic : null,
                    ),
                  ),
                ),
              ),
              const SizedBox(height: Space.x1),
              Wrap(
                spacing: Space.x2,
                alignment: WrapAlignment.end,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  if (item.relay && targets.length > 1 && nameOf != null)
                    TalkRelayOrderLine(item: item, nameOf: nameOf!)
                  else if (targets.isNotEmpty && nameOf != null)
                    Text(
                      '→ ${targets.map((t) => displayRemoteName(nameOf!(t))).join(', ')}',
                      key: ValueKey('talk-targets-${item.clientRequestId}'),
                      style: theme.textTheme.labelSmall?.copyWith(color: p.textDim),
                    ),
                  // 에이전트끼리 대화의 지금 단계(설계 §6.2): "Codex가 Claude에게 물음".
                  if ((item.agentTurn, nameOf) case (final t?, final n?))
                    Text(
                      talkAgentStepNote(
                        displayRemoteName(n(t.by)),
                        displayRemoteName(n(t.agent)),
                        answer: t.answer,
                      ),
                      key: ValueKey('talk-agent-step-${item.clientRequestId}'),
                      style: theme.textTheme.labelSmall?.copyWith(color: p.accent),
                    ),
                  if (item.mine) DeliveryChip(look: talkDeliveryLook(item)),
                  ..._deliverNow(),
                  ..._retry(),
                  if (at != null) ChatTime(at),
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }
}

/// 에이전트끼리 대화의 물음(MCP `say_to`, 설계 §6.2): "Codex → Claude" 머리의 작은 말풍선. 테두리만
/// 있고 채우지 않아 에이전트 답 말풍선과 구별된다. **데이터일 뿐**(링크·멘션을 해석하지 않음).
class TalkAskBubble extends StatelessWidget {
  const TalkAskBubble({super.key, required this.item, required this.from, required this.to});
  final TalkMessage item;

  /// 이미 다듬은 이름.
  final String from;
  final String to;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    final o = item.output!;
    final at = item.at;
    return Padding(
      key: ValueKey('talk-ask-${o.messageId}'),
      padding: const EdgeInsets.symmetric(vertical: Space.x1),
      child: Align(
        alignment: Alignment.centerLeft,
        child: ConstrainedBox(
          constraints: BoxConstraints(maxWidth: MediaQuery.sizeOf(context).width * 0.8),
          child: CopyableBubble(
            copyText: o.text.trim().isEmpty ? null : o.text,
            child: Container(
              padding: const EdgeInsets.symmetric(horizontal: Space.x3, vertical: Space.x2),
              decoration: BoxDecoration(
                border: Border.all(color: p.border),
                borderRadius: BorderRadius.circular(Radii.bubble),
              ),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                mainAxisSize: MainAxisSize.min,
                children: [
                  Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      Icon(Icons.forum_outlined, size: 14, color: p.accent),
                      const SizedBox(width: Space.x1),
                      Flexible(
                        child: Text(
                          '$from → $to',
                          key: ValueKey('talk-ask-head-${o.messageId}'),
                          overflow: TextOverflow.ellipsis,
                          style: theme.textTheme.labelSmall?.copyWith(
                            color: p.accent,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                      ),
                      if (at != null) ...[const SizedBox(width: Space.x2), ChatTime(at)],
                    ],
                  ),
                  const SizedBox(height: Space.x1),
                  PlainRemoteText(
                    capDisplayLines(o.text),
                    style: theme.textTheme.bodySmall?.copyWith(color: p.text),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

/// 에이전트 출력을 복사할 글: 원문 그대로(Markdown 이면 Markdown 원문). 가린 출력·빈 출력은 null
/// (복사 메뉴 없음). 화면에서 뽑은 출력은 그 글 그대로 복사한다.
String? talkOutputCopyText(AiOutputItem o) =>
    o.masked || o.text.trim().isEmpty ? null : o.text;

/// 에이전트 출력(에이전트마다 독립 말풍선). 진행 중이면 커서를 붙인다.
class TalkAgentBubble extends StatelessWidget {
  const TalkAgentBubble({
    super.key,
    required this.item,
    required this.participant,
    required this.talk,
    this.onScreenView,
  });

  final TalkMessage item;
  final TalkParticipant? participant;
  final AiTalkController talk;

  /// 화면 모드로 만든 출력일 때 "보기" 버튼.
  final VoidCallback? onScreenView;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    final o = item.output!;
    final name = participant == null ? '에이전트' : displayRemoteName(participant!.name);
    final body = o.text + (o.isFinal ? '' : ' ▍');
    // 이어 답하기: 이 차례에 함께 받은 것(그 차례의 첫 말풍선에만).
    final relayed = talk.relayStepOfReply(item)?.relayed;
    final relayChip = relayed == null
        ? null
        : talkRelayedChip(relayed, talk, key: ValueKey('talk-relay-reply-chip-${item.agentId}'));
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: Space.x1),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          TalkAvatar(participant: participant, talk: talk, size: 28),
          const SizedBox(width: Space.x2),
          Flexible(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Flexible(
                      child: Text(
                        name,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: theme.textTheme.labelSmall?.copyWith(color: p.textMuted),
                      ),
                    ),
                    // 스케줄 실행의 출력(휴대폰이 붙인 표시, 서버가 출력마다 알리는 것이 아니다).
                    if (item.scheduled != null) ...[
                      const SizedBox(width: Space.x1),
                      const Tag(
                        talkScheduledBadge,
                        key: ValueKey('talk-scheduled-badge'),
                        icon: Icons.schedule,
                      ),
                    ],
                    if (item.at case final at?) ...[
                      const SizedBox(width: Space.x2),
                      ChatTime(at),
                    ],
                  ],
                ),
                if (relayChip != null) ...[
                  const SizedBox(height: Space.x1),
                  relayChip,
                ],
                const SizedBox(height: Space.x1),
                CopyableBubble(
                  copyText: talkOutputCopyText(o),
                  child: Container(
                    padding: const EdgeInsets.symmetric(horizontal: Space.x3, vertical: Space.x2),
                    decoration: BoxDecoration(
                      color: p.surface,
                      border: Border.all(color: p.border),
                      borderRadius: const BorderRadius.only(
                        topLeft: Radius.circular(Radii.bubbleTail),
                        topRight: Radius.circular(Radii.bubble),
                        bottomLeft: Radius.circular(Radii.bubble),
                        bottomRight: Radius.circular(Radii.bubble),
                      ),
                    ),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        // 에이전트가 올린 이미지(설계 §6.3): 썸네일, 아래 캡션(데이터, 글자 그대로).
                        if (item.image case final img?) ...[
                          TalkImageThumb(image: img, talk: talk, title: name),
                          if (o.text.isNotEmpty)
                            Padding(
                              padding: const EdgeInsets.only(top: Space.x2),
                              child: PlainRemoteText(
                                capDisplayLines(o.text),
                                style: theme.textTheme.bodySmall?.copyWith(color: p.text),
                              ),
                            ),
                        ]
                        // 깨끗한 답(세션 기록)과 에이전트가 MCP 로 보낸 말(`say`·`say_to`, messageId `amsg-…`)은
                        // Markdown, 화면에서 뽑은 것·가린 것은 글자 그대로.
                        else if (replyRendersMarkdown(o) || (item.viaMcp && o.isFinal && !o.masked))
                          ReplyMarkdown(o.text)
                        else
                          PlainRemoteText(
                            capDisplayLines(body),
                            style: AppFonts.monoStyle(fontSize: 13, color: p.text, height: 1.4),
                          ),
                        if (o.truncated || o.lowConfidence || o.masked)
                          Padding(
                            padding: const EdgeInsets.only(top: Space.x1),
                            child: Text(
                              [
                                if (o.truncated) '잘림',
                                if (o.lowConfidence) '화면에서 추출 (불확실)',
                                if (o.masked) '일부 가림',
                              ].join(' · '),
                              style: theme.textTheme.labelSmall?.copyWith(color: p.textDim),
                            ),
                          ),
                        if (o.screen && onScreenView != null)
                          TextButton(
                            key: ValueKey('talk-screen-view-${item.agentId}'),
                            onPressed: onScreenView,
                            child: const Text(talkScreenView),
                          ),
                      ],
                    ),
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

/// 시스템 안내·끊김 한 줄.
class TalkSystemLine extends StatelessWidget {
  const TalkSystemLine({super.key, required this.text, this.action});
  final String text;

  /// 줄 끝의 작은 버튼(예: 순서 대기 "지금 전달", 시작 확인). 없으면 글만.
  final Widget? action;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final label = Text(
      text,
      textAlign: TextAlign.center,
      style: Theme.of(context).textTheme.labelSmall?.copyWith(color: p.textDim),
    );
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: Space.x2),
      child: Center(
        child: action == null
            ? label
            : Wrap(
                alignment: WrapAlignment.center,
                crossAxisAlignment: WrapCrossAlignment.center,
                spacing: Space.x2,
                children: [label, action!],
              ),
      ),
    );
  }
}

String talkGapLabel(TalkGapItem g) => switch (g.kind) {
  TalkGapKind.history => '— 이전 대화 일부를 받지 못했습니다 —',
  TalkGapKind.output => '— 출력 일부가 버려졌습니다 —',
  TalkGapKind.locked => '— 화면 잠금으로 이 기기의 대화를 지웠습니다 —',
};

/// `limited?` 안내: 추정이며 에이전트를 빼지 않는다. 근거 한 줄은 일반 텍스트.
class TalkLimitedNotice extends StatelessWidget {
  const TalkLimitedNotice({super.key, required this.participant, required this.onMarkLimited});
  final TalkParticipant participant;
  final VoidCallback? onMarkLimited;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final excerpt = participant.excerpt;
    final login = participant.state == TalkAgentState.loginNeeded;
    return NoticeBanner(
      key: ValueKey('talk-limited-${participant.agentId}'),
      tone: Tone.warn,
      icon: Icons.help_outline,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            '${displayRemoteName(participant.name)}: '
            '${login ? '로그인이 필요해 보입니다' : '사용 한도에 걸린 것 같습니다'} ($talkEstimatedMark)',
            style: Theme.of(context).textTheme.bodySmall?.copyWith(color: p.text),
          ),
          if (excerpt != null)
            Padding(
              padding: const EdgeInsets.only(top: Space.x1),
              child: PlainRemoteText(
                serverToken(excerpt, maxChars: 200),
                maxLines: 2,
                style: AppFonts.monoStyle(fontSize: 12, color: p.textMuted),
              ),
            ),
          if (!login && onMarkLimited != null)
            Align(
              alignment: Alignment.centerRight,
              child: TextButton(
                key: ValueKey('talk-limited-mark-${participant.agentId}'),
                onPressed: onMarkLimited,
                child: const Text('한도 표시하기'),
              ),
            ),
        ],
      ),
    );
  }
}

/// route_error: 아무것도 보내지 않았다. 고를 수 있는 이름을 보이고, 고르면 초안만 고친다.
class TalkRouteErrorCard extends StatelessWidget {
  const TalkRouteErrorCard({
    super.key,
    required this.item,
    required this.onChoice,
    required this.onDismiss,
  });

  final TalkRouteErrorItem item;
  final ValueChanged<String> onChoice;
  final VoidCallback onDismiss;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    final prefix = item.token.startsWith('#') ? '#' : '@';
    return Container(
      key: const ValueKey('talk-route-error'),
      margin: const EdgeInsets.symmetric(vertical: Space.x2),
      padding: const EdgeInsets.all(Space.x3),
      decoration: BoxDecoration(
        color: p.surface,
        borderRadius: BorderRadius.circular(Radii.control),
        border: Border.all(color: p.warn.withValues(alpha: 0.6)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(Icons.call_split, size: 16, color: p.warn),
              const SizedBox(width: Space.x2),
              Expanded(
                child: Text(
                  '보내지 않음 · ${talkRouteErrorLabel(item.kind)}',
                  style: theme.textTheme.bodySmall?.copyWith(color: p.text),
                ),
              ),
              IconButton(
                key: const ValueKey('talk-route-error-dismiss'),
                tooltip: '닫기',
                visualDensity: VisualDensity.compact,
                icon: const Icon(Icons.close, size: 16),
                onPressed: onDismiss,
              ),
            ],
          ),
          if (item.token.isNotEmpty)
            Text(
              serverToken(item.token, maxChars: 40),
              style: AppFonts.monoStyle(fontSize: 12, color: p.textMuted),
            ),
          if (item.choices.isNotEmpty) ...[
            const SizedBox(height: Space.x2),
            Wrap(
              spacing: Space.x2,
              runSpacing: Space.x2,
              children: [
                for (final (i, c) in item.choices.take(12).indexed)
                  ActionChip(
                    key: ValueKey('talk-route-choice-$i'),
                    label: Text('$prefix${serverToken(c, maxChars: 32)}'),
                    onPressed: () => onChoice(c),
                  ),
              ],
            ),
          ],
        ],
      ),
    );
  }
}

/// 접두 토큰(`@이름`·`#프로젝트`)을 칩처럼 그리는 입력 컨트롤러. 보내는 글은 그대로다.
class TalkComposerController extends TextEditingController {
  TalkComposerController({super.text});

  @override
  TextSpan buildTextSpan({
    required BuildContext context,
    TextStyle? style,
    required bool withComposing,
  }) {
    final t = text;
    final end = talkPrefixTokenEnd(t);
    if (end == 0 || (withComposing && value.composing.isValid)) {
      return super.buildTextSpan(context: context, style: style, withComposing: withComposing);
    }
    final p = AppPalette.of(context);
    final chip = (style ?? const TextStyle()).copyWith(
      color: p.accent,
      fontWeight: FontWeight.w600,
      backgroundColor: p.accent.withValues(alpha: 0.12),
    );
    final spans = <TextSpan>[];
    var i = 0;
    for (final m in RegExp(r'[@#]\S+').allMatches(t.substring(0, end))) {
      if (m.start > i) spans.add(TextSpan(text: t.substring(i, m.start)));
      spans.add(TextSpan(text: m[0], style: chip));
      i = m.end;
    }
    spans.add(TextSpan(text: t.substring(i)));
    return TextSpan(style: style, children: spans);
  }
}

/// 단체방 메시지의 전달 모양: 에이전트별 상태가 오면 그것을 모아서(모두 `sent` 면 보냄, 하나라도
/// 실패·모름이면 그쪽), 아니면 단체방 접수 상태.
DeliveryLook talkDeliveryLook(TalkMessage m) {
  final s = m.shownState;
  if (m.perAgent.isEmpty || s == AiDelivery.sending) {
    return switch (s) {
      AiDelivery.sending => DeliveryLook.sending,
      AiDelivery.accepted || AiDelivery.queued => DeliveryLook.waiting,
      AiDelivery.sent => DeliveryLook.sent,
      AiDelivery.failed => DeliveryLook.failed,
      AiDelivery.deliveryUnknown => DeliveryLook.unknown,
    };
  }
  // 이어 답하기에서 새 메시지로 취소된 전달은 세지 않는다.
  final v = m.deliveries.values;
  if (v.contains(AiDelivery.failed)) return DeliveryLook.failed;
  if (v.contains(AiDelivery.deliveryUnknown)) return DeliveryLook.unknown;
  if (v.every((x) => x == AiDelivery.sent)) return DeliveryLook.sent;
  return DeliveryLook.waiting;
}

/// 글 앞쪽의 연속된 `@`/`#` 토큰이 끝나는 위치(최대 [TalkRouteLimits.maxRouteTokens] 개). 표시용.
int talkPrefixTokenEnd(String text) {
  var i = 0;
  var last = 0;
  var n = 0;
  final runes = text.runes.toList();
  // UTF-16 위치로 계산한다.
  var pos = 0;
  int adv(int r) => r > 0xFFFF ? 2 : 1;
  while (i < runes.length && n < TalkRouteLimits.maxRouteTokens) {
    while (i < runes.length && isRustWhitespace(runes[i])) {
      pos += adv(runes[i]);
      i++;
    }
    if (i >= runes.length || (runes[i] != 0x40 && runes[i] != 0x23)) break;
    while (i < runes.length && !isRustWhitespace(runes[i])) {
      pos += adv(runes[i]);
      i++;
    }
    last = pos;
    n++;
  }
  return last;
}

/// 커서가 접두 토큰을 쓰는 중이면 (시작, 끝, 접두 글자, 쓴 부분)을 준다.
(int, int, String, String)? talkActiveToken(TextEditingValue v) {
  final sel = v.selection;
  if (!sel.isValid || !sel.isCollapsed) return null;
  final t = v.text;
  final cur = sel.baseOffset;
  if (cur < 1 || cur > t.length) return null;
  var start = cur;
  while (start > 0 && !isRustWhitespace(t.codeUnitAt(start - 1))) {
    start--;
  }
  if (start >= t.length) return null;
  final lead = t[start];
  if (lead != '@' && lead != '#') return null;
  // 앞쪽이 모두 토큰이어야 한다(본문 안의 @ 는 라우팅이 아님).
  final before = t.substring(0, start);
  if (rustTrim(before).isNotEmpty && talkPrefixTokenEnd(before) < rustTrim(before).length) {
    return null;
  }
  return (start, cur, lead, t.substring(start + 1, cur));
}

/// 자동완성 후보 줄.
class TalkSuggestions extends StatelessWidget {
  const TalkSuggestions({
    super.key,
    required this.lead,
    required this.typed,
    required this.participants,
    required this.projects,
    required this.talk,
    required this.onPick,
  });

  final String lead;
  final String typed;
  final List<TalkParticipant> participants;
  final List<String> projects;
  final AiTalkController talk;
  final ValueChanged<String> onPick;

  @override
  Widget build(BuildContext context) {
    final q = typed.toLowerCase();
    final items = <(String, Widget?)>[
      if (lead == '@') ...[
        if ('all'.startsWith(q)) ('all', null),
        for (final a in participants)
          if (a.hasHandle && a.handle.startsWith(q))
            (a.handle, TalkAvatar(participant: a, talk: talk, size: 18)),
      ] else
        for (final pr in projects)
          if (pr.toLowerCase().startsWith(q)) (pr, null),
    ];
    if (items.isEmpty) return const SizedBox.shrink();
    return SizedBox(
      height: 40,
      child: ListView(
        key: const ValueKey('talk-suggestions'),
        scrollDirection: Axis.horizontal,
        children: [
          for (final (i, (word, avatar)) in items.take(16).indexed)
            Padding(
              padding: const EdgeInsets.only(right: Space.x2),
              child: ActionChip(
                key: ValueKey('talk-suggest-$i'),
                avatar: avatar,
                label: Text('$lead${serverToken(word, maxChars: 32)}'),
                onPressed: () => onPick(word),
              ),
            ),
        ],
      ),
    );
  }
}

/// 사용자 메시지의 에이전트별 전달 상태 중 실패만 짧게.
String? talkPerAgentProblem(TalkMessage m, String Function(String) nameOf) {
  final bad = [
    for (final e in m.deliveries.entries)
      if (e.value == AiDelivery.failed || e.value == AiDelivery.deliveryUnknown)
        displayRemoteName(nameOf(e.key)),
  ];
  if (bad.isEmpty) return null;
  final r = m.reason;
  final why = r == null || r == talkDeliveryReasonOther ? '' : ' (${talkDeliveryReasonLabel(r)})';
  return '전달 안 됨: ${bad.join(', ')}$why';
}
