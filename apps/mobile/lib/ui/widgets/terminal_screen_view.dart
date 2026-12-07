/// CLI 화면 보기 (설계 ai-cli-rooms §7 `terminal_screen_view`, `screen.snapshot`).
///
/// - 고정폭, 줄바꿈 없이 가로로 스크롤한다(화면 그대로).
/// - screen 모드(alternate screen)나 [autoExpand] 면 저절로 펼친다. 사용자가 접거나 펼치면 그
///   선택을 따른다.
/// - 가린 행(`masked`, secret 가림)은 글자를 그리지 않는다(빈 행). 몇 행을 가렸는지만 보인다.
/// - 행 글자는 원격 텍스트다: 숨은 문자를 빼고([sanitizeCliText]) 그대로 그린다. 링크·명령으로
///   해석하지 않는다.
library;

import 'package:flutter/material.dart';

import '../../session/ai_room_model.dart';
import '../theme.dart';
import 'safe_cli_text.dart';
import 'ui_kit.dart';

/// 그리는 행 수 상한(서버의 한 snapshot 상한과 같다).
const int kTerminalMaxRows = 64;

class TerminalScreenView extends StatefulWidget {
  const TerminalScreenView({
    super.key,
    required this.screen,
    this.autoExpand = false,
    this.maxHeight = 280,
  });

  final AiScreenView screen;

  /// 저절로 펼칠 상황(예: 시작 확인 대기). [AiScreenView.alt] 면 언제나 펼친다.
  final bool autoExpand;
  final double maxHeight;

  @override
  State<TerminalScreenView> createState() => _TerminalScreenViewState();
}

class _TerminalScreenViewState extends State<TerminalScreenView> {
  /// 사용자가 고른 펼침 상태. null 이면 자동.
  bool? _userExpanded;

  bool get _expanded => _userExpanded ?? (widget.screen.alt || widget.autoExpand);

  /// 화면에 그릴 줄과 가린 줄 수.
  static (String, int) render(AiScreenView s) {
    if (s.rows.isEmpty) return ('', 0);
    final keys = s.rows.keys.toList()..sort();
    final last = keys.last;
    final first = last - kTerminalMaxRows + 1 > keys.first ? last - kTerminalMaxRows + 1 : keys.first;
    final lines = <String>[];
    var masked = 0;
    for (var i = first; i <= last; i++) {
      final row = s.rows[i];
      if (row == null) {
        lines.add('');
      } else if (row.masked) {
        masked++;
        lines.add('');
      } else {
        lines.add(capDisplayLine(sanitizeCliText(row.text).replaceAll('\n', ' ').replaceAll('\t', '    ')));
      }
    }
    return (lines.join('\n'), masked);
  }

  @override
  Widget build(BuildContext context) {
    final s = widget.screen;
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    final (text, masked) = render(s);
    final expanded = _expanded;
    return Container(
      key: const ValueKey('ai-screen-view'),
      decoration: BoxDecoration(
        color: p.code,
        borderRadius: BorderRadius.circular(Radii.control),
        border: Border.all(color: p.border),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        mainAxisSize: MainAxisSize.min,
        children: [
          InkWell(
            key: const ValueKey('ai-screen-toggle'),
            borderRadius: BorderRadius.circular(Radii.control),
            onTap: () => setState(() => _userExpanded = !expanded),
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: Space.x3, vertical: Space.x2),
              child: Row(
                children: [
                  Icon(Icons.terminal, size: 16, color: p.textMuted),
                  const SizedBox(width: Space.x2),
                  Expanded(
                    child: Text(
                      s.alt ? 'CLI 화면 (전체 화면 모드)' : 'CLI 화면',
                      style: theme.textTheme.labelMedium,
                    ),
                  ),
                  if (masked > 0)
                    Padding(
                      padding: const EdgeInsets.only(right: Space.x2),
                      child: Tag('가린 행 $masked', icon: Icons.visibility_off_outlined),
                    ),
                  Icon(
                    expanded ? Icons.expand_less : Icons.expand_more,
                    size: 18,
                    color: p.textMuted,
                    semanticLabel: expanded ? '접기' : '펼치기',
                  ),
                ],
              ),
            ),
          ),
          if (expanded)
            ConstrainedBox(
              constraints: BoxConstraints(maxHeight: widget.maxHeight),
              child: SingleChildScrollView(
                reverse: true,
                padding: const EdgeInsets.fromLTRB(Space.x3, 0, Space.x3, Space.x3),
                child: SingleChildScrollView(
                  key: const ValueKey('ai-screen-hscroll'),
                  scrollDirection: Axis.horizontal,
                  child: Text(
                    text.isEmpty ? ' ' : text,
                    key: const ValueKey('ai-screen-text'),
                    softWrap: false,
                    style: AppFonts.monoStyle(fontSize: 12, color: p.text, height: 1.35),
                  ),
                ),
              ),
            ),
        ],
      ),
    );
  }
}
