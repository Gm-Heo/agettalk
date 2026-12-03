/// 직접 명령 출력 패널 (요청서 §6 "직접 명령 출력").
///
/// 고정폭, 줄바꿈 전환, 긴 출력 접기(전체 보기), 명시적 복사 버튼만(선택·복사 메뉴 없음),
/// 잘림·누락 표시. Bridge 가 ANSI·제어 문자를 이미 지웠지만 여기서도 글자로만 그리고
/// ([PlainRemoteText]) 링크를 감지하거나 열지 않는다.
library;

import 'dart:async';

import 'package:flutter/material.dart';

import '../../protocol/rooms.dart';
import '../room_text.dart';
import '../sensitive_clipboard.dart';
import 'safe_cli_text.dart';

class TerminalPanel extends StatefulWidget {
  const TerminalPanel({
    super.key,
    required this.text,
    this.truncated,
    this.localCap = false,
    this.gaps = const [],
    this.gapsDropped = 0,
    this.droppedWhileLocked = 0,
    this.foldLines = 20,
  });

  final String text;

  /// Bridge 가 알린 잘림(`result.truncated`).
  final TruncReason? truncated;

  /// 폰의 1 MiB 상한에 걸려 뒤를 버렸다.
  final bool localCap;
  final List<StreamGapPayload> gaps;

  /// [gaps] 상한을 넘어 세기만 한 누락 구간 수.
  final int gapsDropped;

  /// 앱이 잠긴 동안 받고 버린 결과 프레임 수.
  final int droppedWhileLocked;
  final int foldLines;

  @override
  State<TerminalPanel> createState() => _TerminalPanelState();
}

class _TerminalPanelState extends State<TerminalPanel> {
  bool _wrap = true;
  bool _expanded = false;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final lines = widget.text.split('\n');
    if (lines.isNotEmpty && lines.last.isEmpty) lines.removeLast();
    final folded = !_expanded && lines.length > widget.foldLines;
    // 한 줄이 아주 길면 배치가 멈출 수 있어 줄마다 잘라 그린다(복사는 원문 그대로).
    final shown = [
      for (final l in folded ? lines.take(widget.foldLines) : lines)
        capDisplayLine(l),
    ].join('\n');
    final mono = TextStyle(
      fontFamily: 'monospace',
      fontSize: 13,
      color: scheme.onSurface,
    );

    final body = PlainRemoteText(
      shown.isEmpty ? '(출력 없음)' : shown,
      key: const ValueKey('terminal-text'),
      style: mono,
      softWrap: _wrap,
    );

    return Container(
      key: const ValueKey('terminal-panel'),
      margin: const EdgeInsets.only(top: 6),
      decoration: BoxDecoration(
        color: scheme.surfaceContainerHighest,
        borderRadius: BorderRadius.circular(6),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  '출력 ${lines.length}줄 · ${formatBytes(widget.text.length)}',
                  style: theme.textTheme.labelSmall,
                ),
              ),
              IconButton(
                key: const ValueKey('terminal-wrap'),
                tooltip: _wrap ? '줄바꿈 끄기' : '줄바꿈 켜기',
                visualDensity: VisualDensity.compact,
                isSelected: _wrap,
                icon: const Icon(Icons.wrap_text),
                onPressed: () => setState(() => _wrap = !_wrap),
              ),
              IconButton(
                key: const ValueKey('terminal-copy'),
                tooltip: '출력 복사',
                visualDensity: VisualDensity.compact,
                icon: const Icon(Icons.copy),
                onPressed: widget.text.isEmpty
                    ? null
                    : () {
                        unawaited(
                          SensitiveClipboard.copy(sanitizeCliText(widget.text)),
                        );
                        ScaffoldMessenger.maybeOf(context)?.showSnackBar(
                          const SnackBar(content: Text('출력을 복사했습니다')),
                        );
                      },
              ),
            ],
          ),
          Padding(
            padding: const EdgeInsets.fromLTRB(8, 0, 8, 8),
            child: _wrap
                ? body
                : SingleChildScrollView(
                    scrollDirection: Axis.horizontal,
                    child: body,
                  ),
          ),
          if (lines.length > widget.foldLines)
            TextButton(
              key: const ValueKey('terminal-fold'),
              onPressed: () => setState(() => _expanded = !_expanded),
              child: Text(
                _expanded
                    ? '접기'
                    : '전체 보기 (${lines.length - widget.foldLines}줄 더)',
              ),
            ),
          for (final g in widget.gaps)
            _Notice(
              icon: Icons.content_cut,
              text: '출력 일부 누락 (순번 ${g.fromSeq}–${g.toSeq})',
            ),
          if (widget.gapsDropped > 0)
            _Notice(
              icon: Icons.content_cut,
              text: '그 밖의 누락 구간 ${widget.gapsDropped}개',
            ),
          if (widget.droppedWhileLocked > 0)
            _Notice(
              key: const ValueKey('terminal-dropped-locked'),
              icon: Icons.lock_outline,
              text: '화면이 잠긴 동안 받은 결과 ${widget.droppedWhileLocked}건은 표시하지 않습니다.',
            ),
          if (widget.truncated != null || widget.localCap)
            _Notice(
              key: const ValueKey('terminal-truncated'),
              icon: Icons.warning_amber,
              text: widget.truncated != null
                  ? '출력이 잘렸습니다 (${_truncText(widget.truncated!)}). 뒤쪽은 받지 않았습니다.'
                  : '출력이 1 MiB를 넘어 뒤쪽을 표시하지 않습니다.',
            ),
        ],
      ),
    );
  }
}

String _truncText(TruncReason r) => switch (r) {
  TruncReason.bytes => '크기 상한 1 MiB',
  TruncReason.rows => '행 상한',
  TruncReason.lines => '줄 상한',
  TruncReason.entries => '항목 상한',
};

class _Notice extends StatelessWidget {
  const _Notice({super.key, required this.icon, required this.text});

  final IconData icon;
  final String text;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return Container(
      color: scheme.errorContainer,
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 4),
      child: Row(
        children: [
          Icon(icon, size: 16, color: scheme.onErrorContainer),
          const SizedBox(width: 6),
          Expanded(
            child: Text(text, style: TextStyle(color: scheme.onErrorContainer)),
          ),
        ],
      ),
    );
  }
}
