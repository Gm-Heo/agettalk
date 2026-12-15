/// AI Talk 작업·위임·스케줄 화면 조각 (PROTOCOL.md §13.1·§13.6).
///
/// - [TalkScheduleCardView]: 스케줄 확인 카드. 에이전트·프로젝트, 한국어 규칙·시간대·다음 3번,
///   **보낼 지시문 전체**, 내가 쓴 원문, 기본값(겹침·놓침·재시도·최대 실행 시간·끝), 30분 만료 카운트다운,
///   등록(서명)·거부. 등록 뒤에는 상태와 일시정지·재개·삭제. 정의 digest(`def=`)를 보인다(정책 값은
///   이 digest 로만 서명에 묶인다). 지시문·규칙·원문에 숨은 문자가 있으면 "숨은 문자 N개" 경고를 띄우고
///   펼쳐 보기 전에는 등록 버튼을 끈다.
/// - [TalkTaskCard]: 작업 한 줄(보낸 쪽 → 받는 쪽, 프로젝트, 상태). 취소, 멈춘 작업의 결정, 승인 대기의
///   승인(서명)·거부. 지시문은 이벤트에 없으므로 보이지 않는다.
/// - [showTalkSignSheet]: approve-v1 서명 확인 시트(`delegation.approve`·`schedule.approve`). 묶이는
///   값을 모두 보이고, 진입 애니메이션 뒤 [TalkSignFlow.markShown], 최소 표시 시간·끝까지 스크롤 뒤에만
///   승인 버튼이 켜진다. 게이트된 종류는 컨트롤러가 이미 `refused` 로 두므로 이 시트가 열리지 않는다.
/// - [showTalkScheduleListSheet]: `schedule.list` 의 목록.
/// - [TalkConfirmCardView]: 에이전트 확인 카드(§13.7). 제목·설명·답 버튼·"Bridge는 실행을 통제하지
///   않습니다" 안내, 30분 만료. 답을 누르면 그 답의 `agent.confirm` 서명 시트가 열린다.
///
/// 원격 텍스트는 [PlainRemoteText]/[RevealedText]/[serverToken] 으로만 그리며 위젯 key 에는 ID 만 쓴다.
library;

import 'dart:async';

import 'package:flutter/material.dart';

import '../../protocol/ai_talk.dart';
import '../../protocol/limits.dart';
import '../../session/ai_room_model.dart' show AiRoomLimits;
import '../../session/ai_talk_controller.dart';
import '../../session/ai_talk_model.dart';
import '../privacy.dart';
import '../talk_icons.dart';
import '../talk_text.dart';
import '../theme.dart';
import 'approval_sheet.dart' show closeSheetRoute, kApprovalDwell;
import 'safe_cli_text.dart';
import 'ui_kit.dart';

/// 서명 흐름 상태를 사람 말로. null 이면 따로 보일 것이 없다.
String? talkSignFlowLabel(TalkSignFlow? f) {
  if (f == null) return null;
  final e = f.error;
  return switch (f.stage) {
    TalkSignStage.requesting => '승인 요청 중',
    TalkSignStage.challenged => '서명 확인 대기 (아직 보내지 않음)',
    TalkSignStage.signing => '기기 인증 중',
    TalkSignStage.signSent => '서명 보냄 (Bridge 확인 대기)',
    TalkSignStage.done => '승인됨',
    TalkSignStage.refused ||
    TalkSignStage.signFailed ||
    TalkSignStage.voided => e == null ? '승인하지 못했습니다' : talkErrorLabel(e),
  };
}

String _project(String project) => '#${serverToken(project, maxChars: 40)}';

/// 머리 줄: 아바타 + 이름 + 프로젝트. 읽기 전용 모드는 없다(2026-12-10 소유자 결정): 모든 작업이
/// 프로젝트 폴더에 쓸 수 있으므로 모드를 따로 보이지 않는다.
class _AgentHeader extends StatelessWidget {
  const _AgentHeader({
    required this.talk,
    required this.participant,
    required this.fallbackName,
    required this.project,
  });

  final AiTalkController talk;
  final TalkParticipant? participant;
  final String fallbackName;
  final String project;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    final name = participant == null ? fallbackName : displayRemoteName(participant!.name);
    return Row(
      children: [
        TalkAvatar(participant: participant, talk: talk, size: 24),
        const SizedBox(width: Space.x2),
        Flexible(
          child: Text(
            '$name · ${_project(project)}',
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: theme.textTheme.labelMedium?.copyWith(color: p.text),
          ),
        ),
      ],
    );
  }
}

// ---------------------------------------------------------------- confirm card (§13.7)

/// 확인 카드에 늘 보이는 안내.
const String talkConfirmNote = 'Bridge는 실행을 통제하지 않습니다 · 이 답은 아무 권한도 주지 않습니다';

/// 에이전트 확인 카드(MCP `request_approval`). 제목·설명·답 버튼과 안내. 답을 누르면
/// `confirm.answer` → 서명 시트(그 답의 `agent.confirm`). 답·만료·취소 뒤에는 결과만 보인다.
class TalkConfirmCardView extends StatefulWidget {
  const TalkConfirmCardView({
    super.key,
    required this.item,
    required this.talk,
    required this.enabled,
    required this.onAnswer,
    required this.onOpenSign,
    this.now = DateTime.now,
  });

  final TalkConfirmCardItem item;
  final AiTalkController talk;

  /// 연결돼 있고 잠기지 않았다(버튼을 켠다).
  final bool enabled;
  final void Function(String answer) onAnswer;

  /// 받은 challenge 의 서명 시트를 연다.
  final VoidCallback onOpenSign;

  /// 만료 카운트다운용 벽시계(시험에서 바꾼다).
  final DateTime Function() now;

  @override
  State<TalkConfirmCardView> createState() => _TalkConfirmCardViewState();
}

class _TalkConfirmCardViewState extends State<TalkConfirmCardView> {
  Timer? _tick;

  @override
  void initState() {
    super.initState();
    _syncTimer();
  }

  @override
  void didUpdateWidget(TalkConfirmCardView old) {
    super.didUpdateWidget(old);
    _syncTimer();
  }

  /// 답할 수 있을 때만 1초마다 다시 그린다(만료 카운트다운). 휴대폰 시계로 지난 카드는 멈춘다.
  void _syncTimer() {
    final need =
        widget.item.answerableAt(widget.now()) && widget.item.card.expiresAtMs < neverExpiresAtMs;
    if (need && _tick == null) {
      _tick = Timer.periodic(const Duration(seconds: 1), (_) {
        if (!mounted) return;
        setState(() {});
        if (!widget.item.answerableAt(widget.now())) {
          _tick?.cancel();
          _tick = null;
        }
      });
    } else if (!need) {
      _tick?.cancel();
      _tick = null;
    }
  }

  @override
  void dispose() {
    _tick?.cancel();
    super.dispose();
  }

  Duration get _left {
    final ms = widget.item.card.expiresAtMs - widget.now().millisecondsSinceEpoch;
    return ms <= 0 ? Duration.zero : Duration(milliseconds: ms);
  }

  @override
  Widget build(BuildContext context) {
    final item = widget.item;
    final c = item.card;
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    final flow = item.flow;
    final flowLabel = talkSignFlowLabel(flow);
    final left = _left;
    final expiredByClock = item.awaitingAnswer && left == Duration.zero;
    // 답 버튼: 서버 상태가 pending 이고 휴대폰 시계로도 만료 전일 때만.
    final answerable = item.awaitingAnswer && !expiredByClock;
    final busy = (flow?.stage.inProgress ?? false) || item.pendingAction != null;
    final hidden = countHiddenChars(c.title) + countHiddenChars(c.detail);
    final tag = switch (item.state) {
      TalkConfirmState.pending => Tag(expiredByClock ? '만료' : '답 대기', tone: Tone.warn),
      TalkConfirmState.answered => const Tag('답함', tone: Tone.accent),
      TalkConfirmState.expired => const Tag('만료'),
      TalkConfirmState.cancelled => const Tag('취소됨'),
    };
    return Padding(
      key: ValueKey('talk-confirm-card-${c.cardId}'),
      padding: const EdgeInsets.symmetric(vertical: Space.x2),
      child: SurfaceCard(
        padding: const EdgeInsets.all(Space.x3),
        borderColor: answerable ? p.softBorder(p.accent) : null,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                Icon(Icons.help_outline, size: 18, color: p.accent),
                const SizedBox(width: Space.x2),
                Expanded(child: Text('에이전트의 확인 요청', style: theme.textTheme.titleSmall)),
                tag,
              ],
            ),
            const SizedBox(height: Space.x2),
            _AgentHeader(
              talk: widget.talk,
              participant: widget.talk.participant(c.agentId),
              fallbackName: '@${c.handle}',
              project: c.project,
            ),
            const SizedBox(height: Space.x2),
            PlainRemoteText(
              c.title,
              key: const ValueKey('talk-confirm-title'),
              style: theme.textTheme.bodyLarge?.copyWith(fontWeight: FontWeight.w600),
            ),
            const SizedBox(height: Space.x1),
            PlainRemoteText(
              capDisplayLines(c.detail),
              key: const ValueKey('talk-confirm-detail'),
              style: theme.textTheme.bodyMedium?.copyWith(color: p.text),
            ),
            if (hidden > 0)
              Padding(
                padding: const EdgeInsets.only(top: Space.x1),
                child: Text(
                  '숨은 문자 $hidden개 — 서명 확인 화면에서 ⟨U+XXXX⟩ 로 펼쳐 보입니다',
                  key: const ValueKey('talk-confirm-hidden'),
                  style: theme.textTheme.bodySmall?.copyWith(color: p.danger),
                ),
              ),
            const SizedBox(height: Space.x2),
            Text(
              talkConfirmNote,
              key: const ValueKey('talk-confirm-note'),
              style: theme.textTheme.bodySmall?.copyWith(color: p.warn),
            ),
            if (item.state == TalkConfirmState.answered && item.answer != null)
              Padding(
                padding: const EdgeInsets.only(top: Space.x2),
                child: Text(
                  '답: ${sanitizeSingleLine(item.answer!)}',
                  key: const ValueKey('talk-confirm-answer'),
                  style: theme.textTheme.bodyMedium?.copyWith(color: p.text),
                ),
              ),
            if (item.awaitingAnswer && c.expiresAtMs < neverExpiresAtMs)
              Padding(
                padding: const EdgeInsets.only(top: Space.x1),
                child: Text(
                  expiredByClock
                      ? '답할 시간이 지났습니다 (30분)'
                      : '답 만료까지 ${left.inMinutes}분 ${left.inSeconds % 60}초',
                  key: const ValueKey('talk-confirm-expiry'),
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: left.inMinutes < 2 ? p.danger : p.textMuted,
                  ),
                ),
              ),
            if (flowLabel != null)
              Padding(
                padding: const EdgeInsets.only(top: Space.x1),
                child: Text(
                  flow?.stage == TalkSignStage.done ? '답 서명됨' : flowLabel,
                  key: const ValueKey('talk-confirm-flow'),
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: flow?.stage == TalkSignStage.refused ||
                            flow?.stage == TalkSignStage.signFailed
                        ? p.danger
                        : p.textMuted,
                  ),
                ),
              ),
            if (item.actionError != null && flow?.error != item.actionError)
              Padding(
                padding: const EdgeInsets.only(top: Space.x1),
                child: Text(
                  talkErrorLabel(item.actionError!),
                  style: theme.textTheme.bodySmall?.copyWith(color: p.danger),
                ),
              ),
            if (answerable) ...[
              const SizedBox(height: Space.x2),
              if (flow?.stage == TalkSignStage.challenged)
                FilledButton.icon(
                  key: const ValueKey('talk-confirm-open-sign'),
                  onPressed: widget.enabled ? widget.onOpenSign : null,
                  icon: const Icon(Icons.fingerprint),
                  label: Text('「${sanitizeSingleLine(item.chosen ?? '')}」 서명 확인'),
                )
              else
                Wrap(
                  spacing: Space.x2,
                  runSpacing: Space.x2,
                  children: [
                    for (final (i, o) in c.options.indexed)
                      OutlinedButton(
                        key: ValueKey('talk-confirm-opt-$i'),
                        onPressed: widget.enabled && !busy ? () => widget.onAnswer(o) : null,
                        child: Text(sanitizeSingleLine(o)),
                      ),
                  ],
                ),
            ],
          ],
        ),
      ),
    );
  }
}

// ---------------------------------------------------------------- schedule card

class TalkScheduleCardView extends StatefulWidget {
  const TalkScheduleCardView({
    super.key,
    required this.item,
    required this.talk,
    required this.enabled,
    required this.onApprove,
    required this.onReject,
    required this.onOpenSign,
    required this.onPause,
    required this.onResume,
    required this.onDelete,
    this.now = DateTime.now,
  });

  final TalkScheduleCardItem item;
  final AiTalkController talk;

  /// 연결돼 있고 잠기지 않았다(버튼을 켠다).
  final bool enabled;
  final VoidCallback onApprove;
  final VoidCallback onReject;

  /// 받은 challenge 의 서명 시트를 연다.
  final VoidCallback onOpenSign;
  final void Function(String scheduleId) onPause;
  final void Function(String scheduleId) onResume;
  final void Function(String scheduleId) onDelete;

  /// 만료 카운트다운용 벽시계(시험에서 바꾼다).
  final DateTime Function() now;

  @override
  State<TalkScheduleCardView> createState() => _TalkScheduleCardViewState();
}

/// 카드의 원격 텍스트(지시문·규칙 문구·원문)에 든 숨은 문자 수. 0 이 아니면 카드는 경고를 띄우고
/// 소유자가 펼쳐 보기 전에는 등록 버튼을 끈다.
int scheduleCardHiddenCount(TalkScheduleCard c) =>
    countHiddenChars(c.instruction) +
    countHiddenChars(c.ruleText) +
    countHiddenChars(c.originalText ?? '');

class _TalkScheduleCardViewState extends State<TalkScheduleCardView> {
  Timer? _tick;

  /// 소유자가 숨은 문자를 펼쳐 본 카드(다시 승인 카드로 바뀌면 다시 펼쳐야 한다).
  TalkScheduleCard? _revealedCard;

  @override
  void initState() {
    super.initState();
    _syncTimer();
  }

  @override
  void didUpdateWidget(TalkScheduleCardView old) {
    super.didUpdateWidget(old);
    _syncTimer();
  }

  /// 결정 전이고 만료 시각이 있을 때만 1초마다 다시 그린다(만료 없음 시각은 없는 것과 같다).
  void _syncTimer() {
    final need = widget.item.awaitingDecision && _left != null;
    if (need && _tick == null) {
      _tick = Timer.periodic(const Duration(seconds: 1), (_) {
        if (!mounted) return;
        setState(() {});
        if (!widget.item.awaitingDecision) {
          _tick?.cancel();
          _tick = null;
        }
      });
    } else if (!need) {
      _tick?.cancel();
      _tick = null;
    }
  }

  @override
  void dispose() {
    _tick?.cancel();
    super.dispose();
  }

  Duration? get _left {
    final e = widget.item.card.expiresAt;
    if (e == null || e.millisecondsSinceEpoch >= neverExpiresAtMs) return null;
    final l = e.difference(widget.now());
    return l.isNegative ? Duration.zero : l;
  }

  @override
  Widget build(BuildContext context) {
    final item = widget.item;
    final c = item.card;
    final talk = widget.talk;
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    final mono = AppFonts.monoStyle(fontSize: 13, color: p.text, height: 1.45);
    final d = c.defaults;
    final flow = item.flow;
    final flowLabel = talkSignFlowLabel(flow);
    final left = _left;
    final expiredByClock = item.awaitingDecision && left == Duration.zero;
    final busy = (flow?.stage.inProgress ?? false) || item.pendingAction != null;
    final s = item.schedule;
    final sid = item.effectiveScheduleId;
    // 지시문·규칙·원문의 숨은 문자(bidi 제어, tag 문자, zero-width 등)는 평소 화면 규칙으로는 지워져
    // 보이므로 서명될 글과 달라 보일 수 있다: 세어 경고하고, 펼치면 ⟨U+XXXX⟩ 로 보인다.
    final hidden = scheduleCardHiddenCount(c);
    final revealed = identical(_revealedCard, c);
    final hiddenBlocks = hidden > 0 && !revealed;

    Widget row(String label, Widget value, {Key? key}) =>
        KeyValueRow(key: key, label: label, value: value, labelWidth: 96);
    Widget plain(String v) => PlainRemoteText(v, style: theme.textTheme.bodySmall);
    Widget remote(String v, TextStyle? style) => revealed
        ? RevealedText(v, style: style, revealRtl: true)
        : PlainRemoteText(v, style: style);

    final end = [
      if (d.endUntil != null) '${formatLocalDateTime(d.endUntil!)}까지',
      if (d.endCount != null) '${d.endCount}번',
    ];
    return Padding(
      key: ValueKey('talk-sched-card-${c.draftId}'),
      padding: const EdgeInsets.symmetric(vertical: Space.x2),
      child: SurfaceCard(
        padding: const EdgeInsets.all(Space.x3),
        borderColor: item.awaitingDecision ? p.softBorder(p.accent) : null,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                Icon(Icons.event_repeat, size: 18, color: p.accent),
                const SizedBox(width: Space.x2),
                Expanded(
                  child: Text(
                    c.reapproval ? '스케줄 다시 승인' : '스케줄 확인',
                    style: theme.textTheme.titleSmall,
                  ),
                ),
                _outcomeTag(item, expiredByClock),
              ],
            ),
            const SizedBox(height: Space.x2),
            _AgentHeader(
              talk: talk,
              participant: talk.participant(c.agentId),
              fallbackName: '@${c.handle}',
              project: c.project,
            ),
            const SizedBox(height: Space.x2),
            if (hidden > 0)
              Container(
                key: const ValueKey('talk-sched-hidden'),
                margin: const EdgeInsets.only(bottom: Space.x2),
                padding: const EdgeInsets.all(Space.x2),
                decoration: BoxDecoration(
                  color: p.dangerSoft,
                  borderRadius: BorderRadius.circular(Radii.control),
                  border: Border.all(color: p.softBorder(p.danger)),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Text(
                      '숨은 문자 $hidden개',
                      style: theme.textTheme.titleSmall?.copyWith(color: p.danger),
                    ),
                    const SizedBox(height: Space.x1),
                    Text(
                      revealed
                          ? '지시문·규칙·원문의 보이지 않는 문자를 ⟨U+XXXX⟩ 로, 줄바꿈을 ↵ 로 보이고 있습니다. '
                                '보이는 글과 실제로 실행될 글이 다를 수 있으니 확인한 뒤 등록하세요.'
                          : '지시문·규칙·원문에 화면에 보이지 않는 문자가 있습니다. 펼쳐서 확인하기 전에는 '
                                '등록할 수 없습니다.',
                      style: theme.textTheme.bodySmall?.copyWith(color: p.text),
                    ),
                    if (!revealed)
                      Align(
                        alignment: Alignment.centerLeft,
                        child: TextButton.icon(
                          key: const ValueKey('talk-sched-reveal'),
                          onPressed: () => setState(() => _revealedCard = c),
                          icon: const Icon(Icons.visibility_outlined, size: 16),
                          label: const Text('숨은 문자 펼쳐 보기'),
                        ),
                      ),
                  ],
                ),
              ),
            row(
              '규칙',
              remote(c.ruleText, theme.textTheme.bodyMedium),
              key: const ValueKey('talk-sched-rule'),
            ),
            row('시간대', plain(c.tz)),
            row(
              '다음 실행',
              c.nextRuns.isEmpty
                  ? plain('없음')
                  : Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [for (final r in c.nextRuns.take(3)) plain(r)],
                    ),
              key: const ValueKey('talk-sched-next'),
            ),
            const SizedBox(height: Space.x2),
            Text('보낼 지시문 (매 실행마다 그대로)', style: theme.textTheme.labelMedium),
            const SizedBox(height: Space.x1),
            Container(
              key: const ValueKey('talk-sched-instruction'),
              padding: const EdgeInsets.all(Space.x2),
              decoration: BoxDecoration(
                color: p.code,
                borderRadius: BorderRadius.circular(Radii.control),
                border: Border.all(color: p.border),
              ),
              // 펼치면 자르지 않는다(지시문 ≤ 4 KiB): 숨은 문자가 잘린 꼬리에 있어도 보인다.
              child: revealed
                  ? RevealedText(c.instruction, style: mono, revealRtl: true)
                  : PlainRemoteText(capDisplayLines(c.instruction), style: mono),
            ),
            const SizedBox(height: Space.x2),
            row(
              '내가 쓴 말',
              c.originalText == null
                  ? plain('없음 (비밀 메시지이거나 알 수 없음)')
                  : remote(
                      revealed ? c.originalText! : capDisplayLines(c.originalText!),
                      theme.textTheme.bodySmall?.copyWith(color: p.textMuted),
                    ),
              key: const ValueKey('talk-sched-original'),
            ),
            Divider(height: Space.x4, color: p.border),
            row('겹칠 때', plain(talkOverlapLabel(d.overlap))),
            row('놓쳤을 때', plain(talkMissedLabel(d.missed))),
            row(
              '재시도',
              plain(
                d.retryMax == 0
                    ? '안 함'
                    : '최대 ${d.retryMax}번'
                          '${d.retryBackoffSec.isEmpty ? '' : ' (${d.retryBackoffSec.map(talkDurationLabel).join(', ')} 뒤)'}',
              ),
            ),
            row('최대 실행 시간', plain(talkDurationLabel(d.maxRuntimeSec))),
            row('끝', plain(end.isEmpty ? '지우기 전까지' : end.join(' 또는 '))),
            row('질문이 오면', plain(talkOnPromptLabel(d.onPrompt))),
            // 정의 digest(서명 `rule` 의 `def=`). 위 정책 값(겹침·놓침·재시도·최대 실행 시간·끝·질문·
            // 감시)은 카드가 보여 줄 뿐이며 서명과는 이 digest 로만 묶인다. digest 는 카드에 없는 값
            // (프로필 digest·프로젝트 파일 ID·tzdb·anchor)도 담아 휴대폰이 다시 계산할 수 없다
            // (설계 ai-talk-orchestration §11.6). PC 화면의 digest 와 대조할 수 있게 전체를 보인다.
            row(
              '정의 digest',
              Text(
                'def=${c.digest}',
                style: AppFonts.monoStyle(fontSize: 11, color: p.textMuted, height: 1.35),
              ),
              key: const ValueKey('talk-sched-digest'),
            ),
            const SizedBox(height: Space.x2),
            Text(
              c.note.isEmpty ? talkScheduleOnlyWhileOn : sanitizeSingleLine(c.note),
              key: const ValueKey('talk-sched-note'),
              style: theme.textTheme.bodySmall?.copyWith(color: p.warn),
            ),
            if (item.awaitingDecision && left != null)
              Padding(
                padding: const EdgeInsets.only(top: Space.x1),
                child: Text(
                  expiredByClock
                      ? '확인 시간이 지났습니다 (30분)'
                      : '확인 만료까지 ${left.inMinutes}분 ${left.inSeconds % 60}초',
                  key: const ValueKey('talk-sched-expiry'),
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: left.inMinutes < 2 ? p.danger : p.textMuted,
                  ),
                ),
              ),
            if (flowLabel != null)
              Padding(
                padding: const EdgeInsets.only(top: Space.x1),
                child: Text(
                  flowLabel,
                  key: const ValueKey('talk-sched-flow'),
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: flow?.stage == TalkSignStage.refused ||
                            flow?.stage == TalkSignStage.signFailed
                        ? p.danger
                        : p.textMuted,
                  ),
                ),
              ),
            if (item.actionError != null && flow?.error != item.actionError)
              Padding(
                padding: const EdgeInsets.only(top: Space.x1),
                child: Text(
                  talkErrorLabel(item.actionError!),
                  style: theme.textTheme.bodySmall?.copyWith(color: p.danger),
                ),
              ),
            const SizedBox(height: Space.x2),
            if (item.awaitingDecision)
              Row(
                children: [
                  Expanded(
                    child: OutlinedButton(
                      key: const ValueKey('talk-sched-reject'),
                      onPressed: widget.enabled && !busy ? widget.onReject : null,
                      child: const Text('거부'),
                    ),
                  ),
                  const SizedBox(width: Space.x2),
                  Expanded(
                    child: flow?.stage == TalkSignStage.challenged
                        ? FilledButton.icon(
                            key: const ValueKey('talk-sched-open-sign'),
                            onPressed: widget.enabled && !hiddenBlocks ? widget.onOpenSign : null,
                            icon: const Icon(Icons.fingerprint),
                            label: const Text('서명 확인'),
                          )
                        : FilledButton.icon(
                            key: const ValueKey('talk-sched-approve'),
                            onPressed: widget.enabled && !busy && !expiredByClock && !hiddenBlocks
                                ? widget.onApprove
                                : null,
                            icon: const Icon(Icons.fingerprint),
                            label: const Text('등록'),
                          ),
                  ),
                ],
              )
            else if (s != null && sid != null)
              _ScheduleControls(
                state: s,
                enabled: widget.enabled && item.pendingAction == null,
                onPause: () => widget.onPause(sid),
                onResume: () => widget.onResume(sid),
                onDelete: () => widget.onDelete(sid),
              ),
          ],
        ),
      ),
    );
  }

  Widget _outcomeTag(TalkScheduleCardItem item, bool expiredByClock) {
    final s = item.schedule;
    return switch (item.outcome) {
      null => Tag(expiredByClock ? '만료' : '확인 대기', tone: Tone.warn),
      'rejected' => const Tag('거부함'),
      'expired' => const Tag('만료'),
      _ =>
        s == null
            ? const Tag('등록됨', tone: Tone.accent)
            : Tag(
                talkScheduleStateLabel(s.state),
                key: const ValueKey('talk-sched-state'),
                tone: talkScheduleStateTone(s.state),
              ),
    };
  }
}

/// 등록된 스케줄의 일시정지·재개·삭제(상태에 맞는 것만).
class _ScheduleControls extends StatelessWidget {
  const _ScheduleControls({
    required this.state,
    required this.enabled,
    required this.onPause,
    required this.onResume,
    required this.onDelete,
  });

  final TalkScheduleState state;
  final bool enabled;
  final VoidCallback onPause;
  final VoidCallback onResume;
  final VoidCallback onDelete;

  @override
  Widget build(BuildContext context) {
    final k = state.state;
    final id = state.scheduleId;
    return Wrap(
      spacing: Space.x2,
      runSpacing: Space.x1,
      children: [
        if (k == TalkScheduleStateKind.active)
          OutlinedButton.icon(
            key: ValueKey('talk-sched-pause-$id'),
            onPressed: enabled ? onPause : null,
            icon: const Icon(Icons.pause, size: 16),
            label: const Text('일시정지'),
          ),
        if (k == TalkScheduleStateKind.paused)
          OutlinedButton.icon(
            key: ValueKey('talk-sched-resume-$id'),
            onPressed: enabled ? onResume : null,
            icon: const Icon(Icons.play_arrow, size: 16),
            label: const Text('재개'),
          ),
        if (k != TalkScheduleStateKind.ended && k != TalkScheduleStateKind.unknown)
          TextButton.icon(
            key: ValueKey('talk-sched-delete-$id'),
            onPressed: enabled ? onDelete : null,
            icon: const Icon(Icons.delete_outline, size: 16),
            label: const Text('삭제'),
          ),
      ],
    );
  }
}

/// 현지 시각 `YYYY-MM-DD HH:MM` (표시용).
String formatLocalDateTime(DateTime t) {
  final l = t.toLocal();
  String two(int v) => v.toString().padLeft(2, '0');
  return '${l.year}-${two(l.month)}-${two(l.day)} ${two(l.hour)}:${two(l.minute)}';
}

// ---------------------------------------------------------------- task card

class TalkTaskCard extends StatelessWidget {
  const TalkTaskCard({
    super.key,
    required this.item,
    required this.talk,
    required this.enabled,
    required this.onCancel,
    required this.onApprove,
    required this.onReject,
    required this.onOpenSign,
    required this.onResume,
  });

  final TalkTaskItem item;
  final AiTalkController talk;
  final bool enabled;
  final VoidCallback onCancel;
  final VoidCallback onApprove;
  final VoidCallback onReject;
  final VoidCallback onOpenSign;
  final void Function(TalkHeldDecision d) onResume;

  @override
  Widget build(BuildContext context) {
    final s = item.last;
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    final fromP = s.fromOwner || s.fromSchedule ? null : talk.participantByHandle(s.from);
    final toP = talk.participantByHandle(s.to);
    final from = talkTaskFromLabel(
      s.from,
      fromP == null ? null : displayRemoteName(fromP.name),
    );
    final to = toP == null ? '@${s.to}' : displayRemoteName(toP.name);
    final flow = item.flow;
    final flowLabel = talkSignFlowLabel(flow);
    final busy = item.pendingAction != null || (flow?.stage.inProgress ?? false);
    final on = enabled && !busy;
    final stateText = s.state == TalkTaskStateKind.unknown
        ? '${talkTaskStateLabel(s.state)} (${serverToken(s.rawState, maxChars: 24)})'
        : talkTaskStateLabel(s.state);
    return Padding(
      key: ValueKey('talk-task-${s.taskId}'),
      padding: const EdgeInsets.symmetric(vertical: Space.x1),
      child: SurfaceCard(
        padding: const EdgeInsets.symmetric(horizontal: Space.x3, vertical: Space.x2),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                TalkAvatar(participant: toP, talk: talk, size: 20),
                const SizedBox(width: Space.x2),
                Expanded(
                  child: Text(
                    '$from → $to · ${_project(s.project)}',
                    key: const ValueKey('talk-task-route'),
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                    style: theme.textTheme.labelMedium?.copyWith(color: p.text),
                  ),
                ),
                if (item.scheduled != null) ...[
                  const Tag(talkScheduledBadge, icon: Icons.schedule),
                  const SizedBox(width: Space.x1),
                ],
                Tag(
                  stateText,
                  key: const ValueKey('talk-task-state'),
                  tone: talkTaskStateTone(s.state),
                ),
              ],
            ),
            if (s.depth > 0 || s.reason != null)
              Padding(
                padding: const EdgeInsets.only(top: Space.x1),
                child: Text(
                  [
                    if (s.depth > 0) '위임 깊이 ${s.depth}',
                    if (s.reason != null) talkTaskReasonLabel(s.reason!),
                  ].join(' · '),
                  style: theme.textTheme.bodySmall?.copyWith(color: p.textMuted),
                ),
              ),
            if (flowLabel != null)
              Padding(
                padding: const EdgeInsets.only(top: Space.x1),
                child: Text(
                  flowLabel,
                  key: const ValueKey('talk-task-flow'),
                  style: theme.textTheme.bodySmall?.copyWith(color: p.textMuted),
                ),
              ),
            if (item.actionError != null && flow?.error != item.actionError)
              Padding(
                padding: const EdgeInsets.only(top: Space.x1),
                child: Text(
                  talkErrorLabel(item.actionError!),
                  key: const ValueKey('talk-task-error'),
                  style: theme.textTheme.bodySmall?.copyWith(color: p.danger),
                ),
              ),
            if (!s.state.isTerminal && s.state != TalkTaskStateKind.unknown)
              Padding(
                padding: const EdgeInsets.only(top: Space.x1),
                child: Wrap(
                  spacing: Space.x2,
                  runSpacing: Space.x1,
                  children: [
                    if (s.state == TalkTaskStateKind.pendingApproval) ...[
                      if (flow?.stage == TalkSignStage.challenged)
                        FilledButton.icon(
                          key: const ValueKey('talk-task-open-sign'),
                          onPressed: enabled ? onOpenSign : null,
                          icon: const Icon(Icons.fingerprint, size: 16),
                          label: const Text('서명 확인'),
                        )
                      else
                        FilledButton.icon(
                          key: const ValueKey('talk-task-approve'),
                          onPressed: on ? onApprove : null,
                          icon: const Icon(Icons.fingerprint, size: 16),
                          label: const Text('승인'),
                        ),
                      OutlinedButton(
                        key: const ValueKey('talk-task-reject'),
                        onPressed: on ? onReject : null,
                        child: const Text('거부'),
                      ),
                    ],
                    if (s.state.needsOwnerDecision)
                      for (final d in TalkHeldDecision.values)
                        OutlinedButton(
                          key: ValueKey('talk-task-resume-${d.wire}'),
                          onPressed: on ? () => onResume(d) : null,
                          child: Text(talkHeldDecisionLabel(d)),
                        ),
                    if (!s.state.needsOwnerDecision)
                      TextButton(
                        key: const ValueKey('talk-task-cancel'),
                        onPressed: on ? onCancel : null,
                        child: const Text('작업 취소'),
                      ),
                  ],
                ),
              ),
          ],
        ),
      ),
    );
  }
}

// ---------------------------------------------------------------- sign sheet

/// 서명 확인 시트를 띄운다. 승인하면 시트를 닫은 뒤 서명해 보낸다. 그 밖에 닫히면 서명하지 않는다.
Future<void> showTalkSignSheet(
  BuildContext context, {
  required AiTalkController talk,
  required TalkSignable item,
  required Duration Function() clock,
  Listenable? changes,
}) async {
  final approved = await showModalBottomSheet<bool>(
    context: context,
    isScrollControlled: true,
    useSafeArea: true,
    showDragHandle: true,
    builder: (_) => TalkSignSheet(item: item, clock: clock, changes: changes),
  );
  if (approved == true) {
    try {
      await talk.confirmOrchSignature(item);
    } on Object catch (_) {
      // 이미 무효: 서명하지 않았다.
    }
  } else {
    talk.cancelOrchSignature(item);
  }
}

class TalkSignSheet extends StatefulWidget {
  const TalkSignSheet({super.key, required this.item, required this.clock, this.changes});

  final TalkSignable item;

  /// 컨트롤러와 같은 단조 시계.
  final Duration Function() clock;
  final Listenable? changes;

  @override
  State<TalkSignSheet> createState() => _TalkSignSheetState();
}

class _TalkSignSheetState extends State<TalkSignSheet> {
  final GlobalKey _contentKey = GlobalKey();
  Timer? _tick;
  Timer? _dwell;
  AppLock? _lock;
  ModalRoute<Object?>? _route;
  Animation<double>? _entrance;
  ScrollController? _scroll;
  TalkSignFlow? _flowAtOpen;
  bool _closing = false;
  bool _shown = false;
  bool _ready = false;
  bool _moreBelow = false;
  bool _seenEnd = false;

  TalkSignFlow? get _flow => widget.item.flow;

  Duration get _left {
    final at = _flow?.challengeReceivedAt;
    if (at == null) return Duration.zero;
    final l = AiRoomLimits.challengeTtl - (widget.clock() - at);
    return l.isNegative ? Duration.zero : l;
  }

  bool get _invalid =>
      _left == Duration.zero ||
      !identical(widget.item.flow, _flowAtOpen) ||
      _flow?.stage != TalkSignStage.challenged;

  @override
  void initState() {
    super.initState();
    _flowAtOpen = widget.item.flow;
    PrivacyChannel.retainSecure();
    widget.changes?.addListener(_onChanged);
    WidgetsBinding.instance.addPostFrameCallback((_) => _afterLayout());
    _tick = Timer.periodic(const Duration(milliseconds: 500), (_) {
      if (!mounted) return;
      if (_invalid) {
        _close(false);
      } else {
        setState(() {});
        _updateMore();
      }
    });
  }

  void _onChanged() {
    if (!mounted || _closing) return;
    if (_invalid) _close(false);
  }

  void _afterLayout() {
    if (!mounted || _closing || _shown) return;
    final box = _contentKey.currentContext?.findRenderObject();
    if (box is! RenderBox || !box.hasSize) {
      WidgetsBinding.instance.addPostFrameCallback((_) => _afterLayout());
      return;
    }
    final anim = _route?.animation;
    if (anim != null && anim.status != AnimationStatus.completed) {
      if (_entrance == null) {
        _entrance = anim;
        anim.addStatusListener(_onEntrance);
      }
      return;
    }
    _shown = true;
    _flow?.markShown();
    _updateMore();
    _dwell = Timer(kApprovalDwell, () {
      if (mounted) setState(() => _ready = true);
    });
  }

  void _onEntrance(AnimationStatus s) {
    if (s != AnimationStatus.completed) return;
    _entrance?.removeStatusListener(_onEntrance);
    _entrance = null;
    _afterLayout();
  }

  void _updateMore() {
    final s = _scroll;
    if (!mounted || s == null || !s.hasClients) return;
    final more = s.position.extentAfter > 1;
    final seen = _seenEnd || (_shown && !more);
    if (more != _moreBelow || seen != _seenEnd) {
      setState(() {
        _moreBelow = more;
        _seenEnd = seen;
      });
    }
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _route ??= ModalRoute.of(context);
    final lock = AppLockScope.maybeOf(context);
    if (!identical(lock, _lock)) {
      _lock?.removeListener(_onLock);
      _lock = lock?..addListener(_onLock);
    }
  }

  void _onLock() {
    if (_lock?.locked ?? false) _close(false);
  }

  void _close(bool approved) {
    if (_closing || !mounted) return;
    _closing = true;
    closeSheetRoute(context, _route, approved);
  }

  @override
  void dispose() {
    _tick?.cancel();
    _dwell?.cancel();
    _entrance?.removeStatusListener(_onEntrance);
    widget.changes?.removeListener(_onChanged);
    _lock?.removeListener(_onLock);
    PrivacyChannel.releaseSecure();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final c = _flow?.challenge;
    final theme = Theme.of(context);
    final p = AppPalette.of(context);
    if (c == null) {
      return const SizedBox(height: 120, child: Center(child: Text('서명할 요청이 없습니다')));
    }
    final schedule = widget.item is TalkScheduleCardItem;
    final confirm = widget.item is TalkConfirmCardItem;
    final browser = widget.item is TalkBrowserCredItem;
    final mono = AppFonts.monoStyle(fontSize: 13, color: p.text, height: 1.45);
    final targetStyle = AppFonts.monoStyle(
      fontSize: 19,
      fontWeight: FontWeight.w700,
      color: p.text,
      height: 1.35,
    );
    final left = _left;
    final urgent = left.inSeconds <= 10;
    // 이 시트는 모든 값을 언제나 펼쳐(⟨U+XXXX⟩) 보인다. 숨은 문자가 있으면 그 수를 크게 알린다.
    final hidden =
        countHiddenChars(c.text) + countHiddenChars(c.target) + countHiddenChars(c.cwd);

    Widget field(String label, Widget value, {Key? key, bool boxed = false}) => Padding(
      key: key,
      padding: const EdgeInsets.only(bottom: Space.x3),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(label, style: theme.textTheme.labelMedium),
          const SizedBox(height: Space.x1),
          if (boxed)
            Container(
              padding: const EdgeInsets.all(Space.x3),
              decoration: BoxDecoration(
                color: p.code,
                borderRadius: BorderRadius.circular(Radii.control),
                border: Border.all(color: p.border),
              ),
              child: value,
            )
          else
            value,
        ],
      ),
    );

    return DraggableScrollableSheet(
      key: const ValueKey('talk-sign-sheet'),
      expand: false,
      initialChildSize: 0.9,
      minChildSize: 0.5,
      maxChildSize: 1,
      builder: (context, scroll) {
        _scroll = scroll;
        return Column(
          children: [
            Expanded(
              child: NotificationListener<ScrollNotification>(
                onNotification: (_) {
                  _updateMore();
                  return false;
                },
                child: SingleChildScrollView(
                  controller: scroll,
                  padding: const EdgeInsets.fromLTRB(Space.x5, 0, Space.x5, Space.x2),
                  child: Column(
                    key: _contentKey,
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      Row(
                        children: [
                          const AppAvatar(icon: Icons.fingerprint, tone: Tone.accent, size: 40),
                          const SizedBox(width: Space.x3),
                          Expanded(
                            child: Text(
                              browser
                                  ? '저장된 로그인 사용 승인 서명'
                                  : confirm
                                  ? '확인 요청 답 서명'
                                  : (schedule ? '스케줄 등록 서명' : '위임 작업 승인 서명'),
                              style: theme.textTheme.titleLarge,
                            ),
                          ),
                        ],
                      ),
                      const SizedBox(height: Space.x3),
                      Text(
                        browser
                            ? '서명하면 Bridge가 아래 사이트에 저장된 아이디·비밀번호를 이 에이전트의 '
                                  '브라우저에 대신 입력합니다(값은 휴대폰에 오지 않습니다). 기억 기간 동안은 '
                                  '다시 묻지 않습니다. 아래 서명 내용은 요청 카드와 고른 기간으로 대조했습니다. '
                            : confirm
                            ? '서명하면 아래 답이 묻는 에이전트에게 전해집니다. 이 답은 아무 권한도 주지 않으며 '
                                  'Bridge는 에이전트의 실행을 통제하지 않습니다. 아래 서명 내용은 카드와 고른 '
                                  '답으로 대조했습니다. '
                            : schedule
                            ? '서명하면 아래 지시문이 규칙에 따라 PC와 Bridge가 켜져 있을 때 반복해서 실행됩니다. '
                                  '아래 서명 내용은 카드와 대조했습니다. '
                            : '서명하면 이 작업이 대상 에이전트에게 전달됩니다. 아래 원문은 Bridge가 만든 '
                                  '서명 문구이며 지시문 앞부분과 전체의 digest 를 담습니다. ',
                        style: theme.textTheme.bodyMedium?.copyWith(color: p.textMuted),
                      ),
                      Text(
                        '보이지 않는 문자와 오른쪽에서 왼쪽으로 쓰는 문자는 ⟨U+XXXX⟩ 로, 줄바꿈은 ↵ 로 '
                        '표시합니다. 끝까지 스크롤해 모든 값을 본 뒤에 서명할 수 있습니다.',
                        style: theme.textTheme.bodySmall?.copyWith(color: p.textMuted),
                      ),
                      const SizedBox(height: Space.x3),
                      if (hidden > 0)
                        Container(
                          key: const ValueKey('talk-sign-hidden'),
                          margin: const EdgeInsets.only(bottom: Space.x3),
                          padding: const EdgeInsets.all(Space.x3),
                          decoration: BoxDecoration(
                            color: p.dangerSoft,
                            borderRadius: BorderRadius.circular(Radii.control),
                            border: Border.all(color: p.softBorder(p.danger)),
                          ),
                          child: Text(
                            '숨은 문자 $hidden개 — 아래 서명 내용에 ⟨U+XXXX⟩ 로 펼쳐 보입니다. '
                            '보이는 글과 실제로 전달·실행될 글이 다를 수 있습니다.',
                            style: theme.textTheme.bodyMedium?.copyWith(
                              color: p.danger,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                        ),
                      Semantics(
                        label: '남은 서명 시간 ${left.inSeconds}초',
                        child: Container(
                          key: const ValueKey('talk-sign-expiry'),
                          padding: const EdgeInsets.symmetric(
                            horizontal: Space.x3,
                            vertical: Space.x2,
                          ),
                          decoration: BoxDecoration(
                            color: urgent ? p.dangerSoft : p.surfaceAlt,
                            borderRadius: BorderRadius.circular(Radii.control),
                            border: Border.all(color: urgent ? p.softBorder(p.danger) : p.border),
                          ),
                          child: Text(
                            '만료까지 ${left.inSeconds}초 (${revealForSigning(c.expiresAt)}) · '
                            '시간이 지나면 보내지 않습니다',
                            style: theme.textTheme.bodySmall?.copyWith(
                              color: urgent ? p.danger : p.text,
                            ),
                          ),
                        ),
                      ),
                      const SizedBox(height: Space.x5),
                      field(
                        '대상 에이전트',
                        RevealedText(c.target, style: targetStyle, revealRtl: true),
                        key: const ValueKey('talk-sign-target'),
                      ),
                      field(
                        browser ? '사이트' : '프로젝트',
                        RevealedText(c.cwd, style: mono, revealRtl: true),
                        key: const ValueKey('talk-sign-cwd'),
                      ),
                      field(
                        '서명 내용 (전체)',
                        RevealedText(
                          c.text,
                          key: const ValueKey('talk-sign-text'),
                          style: mono,
                          revealRtl: true,
                        ),
                        boxed: true,
                      ),
                      Divider(height: Space.x5, color: p.border),
                      field(
                        '실행 프로필 (ID · digest)',
                        RevealedText(
                          '${c.profileId} · ${c.profileDigest}',
                          style: mono,
                          revealRtl: true,
                        ),
                        key: const ValueKey('talk-sign-digest'),
                      ),
                      RevealedText(
                        '종류 ${c.kind.wire} · 방 ${c.roomId} · 요청 ${c.requestId} · '
                        '세션 ${c.sessionId} · 세대 ${c.generation}',
                        key: const ValueKey('talk-sign-ids'),
                        style: theme.textTheme.bodySmall,
                        revealRtl: true,
                      ),
                    ],
                  ),
                ),
              ),
            ),
            if (_moreBelow)
              Container(
                key: const ValueKey('talk-sign-more'),
                width: double.infinity,
                decoration: BoxDecoration(
                  color: p.warnSoft,
                  border: Border(top: BorderSide(color: p.softBorder(p.warn))),
                ),
                padding: const EdgeInsets.symmetric(horizontal: Space.x5, vertical: 6),
                child: Text(
                  '▼ 아래에 더 있음 — 끝까지 스크롤해 확인하세요',
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: p.warn,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ),
            DecoratedBox(
              decoration: BoxDecoration(border: Border(top: BorderSide(color: p.border))),
              child: SafeArea(
                top: false,
                child: Padding(
                  padding: const EdgeInsets.fromLTRB(Space.x4, Space.x3, Space.x4, Space.x3),
                  child: Row(
                    children: [
                      Expanded(
                        child: OutlinedButton(
                          key: const ValueKey('talk-sign-cancel'),
                          onPressed: () => _close(false),
                          child: const Text('취소 (보내지 않음)', textAlign: TextAlign.center),
                        ),
                      ),
                      const SizedBox(width: Space.x2),
                      Expanded(
                        child: FilledButton.icon(
                          key: const ValueKey('talk-sign-approve'),
                          onPressed: !_ready || !_seenEnd || _closing || left == Duration.zero
                              ? null
                              : () => _close(true),
                          icon: const Icon(Icons.fingerprint),
                          label: Text(
                            _shown && !_seenEnd
                                ? '끝까지 스크롤한 뒤 서명'
                                : _ready
                                ? '서명 (생체·기기 인증)'
                                : '내용 확인 중…',
                            textAlign: TextAlign.center,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ],
        );
      },
    );
  }
}

// ---------------------------------------------------------------- schedule list

/// 스케줄 목록 시트(`schedule.list`). 열 때 목록을 요청한다.
Future<void> showTalkScheduleListSheet(
  BuildContext context, {
  required AiTalkController talk,
  required Listenable changes,
  required bool Function() enabled,
}) {
  try {
    talk.requestScheduleList();
  } on Object {
    // 보내지 못했다: 시트는 알고 있는 것만 보인다.
  }
  return showModalBottomSheet<void>(
    context: context,
    isScrollControlled: true,
    useSafeArea: true,
    showDragHandle: true,
    builder: (_) => ListenableBuilder(
      listenable: changes,
      builder: (context, _) => TalkScheduleListSheet(talk: talk, enabled: enabled()),
    ),
  );
}

class TalkScheduleListSheet extends StatefulWidget {
  const TalkScheduleListSheet({super.key, required this.talk, required this.enabled});
  final AiTalkController talk;
  final bool enabled;

  @override
  State<TalkScheduleListSheet> createState() => _TalkScheduleListSheetState();
}

class _TalkScheduleListSheetState extends State<TalkScheduleListSheet> {
  void _run(void Function() action) {
    try {
      action();
    } on Object {
      ScaffoldMessenger.maybeOf(
        context,
      )?.showSnackBar(const SnackBar(content: Text('지금은 할 수 없습니다')));
    }
    setState(() {});
  }

  @override
  Widget build(BuildContext context) {
    final talk = widget.talk;
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    final list = talk.knownSchedules;
    final err = talk.scheduleListError ?? talk.scheduleActionError;
    return DraggableScrollableSheet(
      key: const ValueKey('talk-sched-list'),
      expand: false,
      initialChildSize: 0.7,
      minChildSize: 0.4,
      maxChildSize: 1,
      builder: (context, scroll) => ListView(
        controller: scroll,
        padding: const EdgeInsets.fromLTRB(Space.x4, 0, Space.x4, Space.x4),
        children: [
          Row(
            children: [
              Expanded(child: Text('스케줄', style: theme.textTheme.titleLarge)),
              if (talk.scheduleListLoading)
                const SizedBox(
                  width: 18,
                  height: 18,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              else
                IconButton(
                  key: const ValueKey('talk-sched-list-refresh'),
                  tooltip: '새로 고침',
                  onPressed: widget.enabled ? () => _run(talk.requestScheduleList) : null,
                  icon: const Icon(Icons.refresh),
                ),
            ],
          ),
          Text(
            talkScheduleOnlyWhileOn,
            style: theme.textTheme.bodySmall?.copyWith(color: p.warn),
          ),
          if (talk.schedulerOn == false)
            const NoticeBanner(
              key: ValueKey('talk-sched-off'),
              tone: Tone.warn,
              icon: Icons.pause_circle_outline,
              text: 'PC에서 스케줄 실행이 꺼져 있습니다',
            ),
          if (talk.clockNeedsCheck)
            const NoticeBanner(
              tone: Tone.warn,
              icon: Icons.schedule,
              text: 'PC 시계가 크게 바뀌었습니다. 스케줄을 확인하세요',
            ),
          if (err != null)
            Padding(
              padding: const EdgeInsets.symmetric(vertical: Space.x2),
              child: Text(talkErrorLabel(err), style: TextStyle(color: p.danger)),
            ),
          if (list.isEmpty && !talk.scheduleListLoading)
            Padding(
              padding: const EdgeInsets.symmetric(vertical: Space.x6),
              child: Center(
                child: Text(
                  '등록된 스케줄이 없습니다',
                  style: theme.textTheme.bodyMedium?.copyWith(color: p.textMuted),
                ),
              ),
            ),
          for (final s in list) _row(s, p, theme),
        ],
      ),
    );
  }

  Widget _row(TalkScheduleState s, AppPalette p, ThemeData theme) {
    final talk = widget.talk;
    final who = talk.participant(s.agentId);
    final name = who == null
        ? (s.handle == null ? '에이전트' : '@${s.handle}')
        : displayRemoteName(who.name);
    return Padding(
      key: ValueKey('talk-sched-row-${s.scheduleId}'),
      padding: const EdgeInsets.symmetric(vertical: Space.x1),
      child: SurfaceCard(
        padding: const EdgeInsets.all(Space.x3),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                TalkAvatar(participant: who, talk: talk, size: 20),
                const SizedBox(width: Space.x2),
                Expanded(
                  child: Text(
                    '$name · ${_project(s.project)}',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: theme.textTheme.labelMedium,
                  ),
                ),
                Tag(
                  s.state == TalkScheduleStateKind.unknown
                      ? '${talkScheduleStateLabel(s.state)} (${serverToken(s.rawState, maxChars: 24)})'
                      : talkScheduleStateLabel(s.state),
                  tone: talkScheduleStateTone(s.state),
                ),
              ],
            ),
            const SizedBox(height: Space.x1),
            PlainRemoteText(s.ruleText, style: theme.textTheme.bodyMedium),
            Text(
              [
                s.tz,
                if (s.nextRuns.isNotEmpty) '다음 ${sanitizeSingleLine(s.nextRuns.first)}',
                '실행 ${s.firedCount}번',
              ].join(' · '),
              style: theme.textTheme.bodySmall?.copyWith(color: p.textMuted),
            ),
            _ScheduleControls(
              state: s,
              enabled: widget.enabled,
              onPause: () => _run(() => talk.pauseSchedule(s.scheduleId)),
              onResume: () => _run(() => talk.resumeSchedule(s.scheduleId)),
              onDelete: () => _run(() => talk.deleteSchedule(s.scheduleId)),
            ),
          ],
        ),
      ),
    );
  }
}
