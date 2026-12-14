/// 감지 카드를 타임라인 대신 입력창 바로 위 고정 패널로 보인다 (AI 방·AI Talk 공통).
///
/// - 답을 기다리는 카드, 이 기기의 답이 진행 중인 카드(서명·결과 대기), 이 기기의 답이 실패한 카드
///   ([aiCardVisible])만 들어온다. 답한·처리된·무효·만료 카드는 화면이 넘기지 않는다.
/// - 여러 장이면 한 번에 하나(오래된 것 먼저), "1/3" 표시와 이전·다음 버튼.
/// - 한 줄로 접을 수 있지만 답을 기다리는 카드는 닫을 수 없다. 실패한 카드만 닫기 버튼이 있다.
/// - 모달이 아니라 화면 Column 안(입력창 위)에 놓여 채팅·키보드를 막지 않는다. 높이는 화면이 준
///   [maxHeight] 까지, 넘치면 안에서 스크롤한다(challenge 를 받으면 서명 버튼이 보이게 끝으로).
///   펼칠 자리가 없으면(가로 화면 + 키보드) 한 줄로만 보이고, 누르면 키보드를 내린다.
library;

import 'package:flutter/material.dart';

import '../../session/ai_room_model.dart';
import '../../session/ai_rooms_controller.dart';
import '../theme.dart';
import 'interaction_card.dart';

/// 패널의 카드 한 장과 그 머리(누가 묻는지).
class InteractionDockEntry {
  const InteractionDockEntry({
    required this.card,
    required this.name,
    required this.avatar,
    this.badge,
  });

  final AiApprovalCard card;

  /// 묻는 에이전트(또는 방) 이름. 화면에 보일 값으로 이미 정리된 것.
  final String name;
  final Widget avatar;

  /// 이름 옆 표시(예: "감지됨(미확인)").
  final Widget? badge;
}

class InteractionDock extends StatefulWidget {
  const InteractionDock({
    super.key,
    required this.entries,
    required this.ai,
    required this.clock,
    required this.canText,
    required this.maxHeight,
    required this.onChanged,
    required this.onDismiss,
    this.changes,
    this.allowSecret = true,
  });

  /// 오래된 것 먼저.
  final List<InteractionDockEntry> entries;
  final AiRoomsController ai;
  final Duration Function() clock;
  final Listenable? changes;
  final bool canText;

  /// [InteractionCard.allowSecret].
  final bool allowSecret;

  /// 펼친 패널의 최대 높이(보통 화면 높이의 40%).
  final double maxHeight;
  final VoidCallback onChanged;

  /// 실패한 카드를 닫는다.
  final void Function(AiApprovalCard) onDismiss;

  @override
  State<InteractionDock> createState() => _InteractionDockState();
}

class _InteractionDockState extends State<InteractionDock> {
  /// 보고 있는 카드. 패널에서 빠지면 가장 오래된 카드로.
  AiApprovalCard? _current;
  bool _collapsed = false;

  int get _index {
    final i = widget.entries.indexWhere((e) => identical(e.card, _current));
    return i < 0 ? 0 : i;
  }

  void _go(int i) => setState(() => _current = widget.entries[i].card);

  final _scroll = ScrollController();

  /// 마지막으로 그린 카드와 그 답 단계. challenge 를 받으면 "서명 확인 보기"가 보이게 끝으로 스크롤한다.
  AiApprovalCard? _seenCard;
  AiAnswerStage? _seenStage;

  @override
  void dispose() {
    _scroll.dispose();
    super.dispose();
  }

  void _followStage(AiApprovalCard c) {
    final stage = c.flow?.stage;
    final changed = identical(c, _seenCard) && stage != _seenStage;
    _seenCard = c;
    _seenStage = stage;
    if (!changed || stage != AiAnswerStage.challenged) return;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted && _scroll.hasClients) {
        _scroll.jumpTo(_scroll.position.maxScrollExtent);
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    final entries = widget.entries;
    if (entries.isEmpty) return const SizedBox.shrink();
    final i = _index;
    final e = entries[i];
    _followStage(e.card);
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    final c = e.card;
    return Container(
      key: const ValueKey('ai-dock'),
      decoration: BoxDecoration(
        color: p.surface,
        borderRadius: const BorderRadius.vertical(
          top: Radius.circular(Radii.card),
        ),
        border: Border(
          top: BorderSide(color: c.isPending ? p.softBorder(p.warn) : p.border),
        ),
        boxShadow: [
          BoxShadow(
            color: Colors.black.withValues(alpha: 0.18),
            blurRadius: 12,
            offset: const Offset(0, -2),
          ),
        ],
      ),
      child: _collapsed || _tooShort
          ? _line(e, p, theme)
          : _panel(e, i, p, theme),
    );
  }

  /// 펼칠 자리가 없다(가로 화면에 키보드가 열림 등): 한 줄로만 보이고, 누르면 키보드를 내려 자리를 만든다.
  bool get _tooShort => widget.maxHeight < _minPanelHeight;
  static const double _minPanelHeight = 120;

  void _open() {
    if (_tooShort) {
      FocusManager.instance.primaryFocus?.unfocus();
    }
    setState(() => _collapsed = false);
  }

  Widget _line(InteractionDockEntry e, AppPalette p, ThemeData theme) {
    final failed = !e.card.isPending && aiAnswerFailed(e.card);
    final more = widget.entries.length > 1 ? ' (${widget.entries.length})' : '';
    return InkWell(
      key: const ValueKey('ai-dock-collapsed'),
      borderRadius: const BorderRadius.vertical(
        top: Radius.circular(Radii.card),
      ),
      onTap: _open,
      child: Padding(
        padding: const EdgeInsets.symmetric(
          horizontal: Space.x4,
          vertical: Space.x2,
        ),
        child: Row(
          children: [
            Icon(
              failed ? Icons.error_outline : Icons.help_outline_rounded,
              size: 16,
              color: failed ? p.danger : p.warn,
            ),
            const SizedBox(width: Space.x2),
            Expanded(
              child: Text(
                failed
                    ? '${e.name}: 답하지 못했습니다$more · 열기'
                    : '${e.name}가 응답을 기다립니다$more · 열기',
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: theme.textTheme.labelMedium?.copyWith(color: p.text),
              ),
            ),
            Icon(Icons.keyboard_arrow_up_rounded, size: 18, color: p.textMuted),
          ],
        ),
      ),
    );
  }

  Widget _panel(InteractionDockEntry e, int i, AppPalette p, ThemeData theme) {
    final n = widget.entries.length;
    final c = e.card;
    return ConstrainedBox(
      constraints: BoxConstraints(maxHeight: widget.maxHeight),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(Space.x4, Space.x2, Space.x1, 0),
            child: Row(
              children: [
                e.avatar,
                const SizedBox(width: Space.x2),
                Flexible(
                  child: Text(
                    e.name,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: theme.textTheme.labelMedium?.copyWith(color: p.text),
                  ),
                ),
                if (e.badge != null) ...[
                  const SizedBox(width: Space.x2),
                  e.badge!,
                ],
                const Spacer(),
                if (n > 1) ...[
                  IconButton(
                    key: const ValueKey('ai-dock-prev'),
                    tooltip: '이전',
                    visualDensity: VisualDensity.compact,
                    onPressed: i > 0 ? () => _go(i - 1) : null,
                    icon: const Icon(Icons.chevron_left_rounded),
                  ),
                  Text(
                    '${i + 1}/$n',
                    key: const ValueKey('ai-dock-count'),
                    style: theme.textTheme.labelSmall?.copyWith(
                      color: p.textMuted,
                    ),
                  ),
                  IconButton(
                    key: const ValueKey('ai-dock-next'),
                    tooltip: '다음',
                    visualDensity: VisualDensity.compact,
                    onPressed: i < n - 1 ? () => _go(i + 1) : null,
                    icon: const Icon(Icons.chevron_right_rounded),
                  ),
                ],
                IconButton(
                  key: const ValueKey('ai-dock-collapse'),
                  tooltip: '접기',
                  visualDensity: VisualDensity.compact,
                  onPressed: () => setState(() => _collapsed = true),
                  icon: const Icon(Icons.keyboard_arrow_down_rounded),
                ),
              ],
            ),
          ),
          Flexible(
            child: SingleChildScrollView(
              key: const ValueKey('ai-dock-scroll'),
              controller: _scroll,
              padding: const EdgeInsets.fromLTRB(
                Space.x4,
                Space.x1,
                Space.x4,
                Space.x3,
              ),
              child: InteractionCard(
                // 카드가 바뀌면 입력 상태(직접 입력·비밀)를 새로.
                key: ObjectKey(c),
                card: c,
                ai: widget.ai,
                roomName: e.name,
                canText: widget.canText,
                allowSecret: widget.allowSecret,
                clock: widget.clock,
                changes: widget.changes,
                framed: false,
                onChanged: widget.onChanged,
                onDismiss: () => widget.onDismiss(c),
              ),
            ),
          ),
        ],
      ),
    );
  }
}
