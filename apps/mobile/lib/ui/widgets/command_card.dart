/// 입력·명령 카드 (요청서 §6 "입력/실행 명령 카드", §4 "실행 여부 불확실").
///
/// 대상 서버, 실행 당시 cwd, 상태(대기/실행/완료/실패/불확실/취소), 경과 시간, exit code,
/// 정책 배지, 원문 전체. 실행 중·대기 중이면 취소 버튼.
/// **다시 실행 버튼은 어떤 상태에도 없다.** 특히 결과를 모르는 명령(`unknown`)은 "실행 여부
/// 불확실"로만 보이고, 사용자가 새로 입력해야 한다(자동·한 번 누름 재실행 금지).
library;

import 'package:flutter/material.dart';

import '../../protocol/rooms.dart';
import '../../session/room_models.dart';
import '../command_runs.dart';
import '../room_text.dart';
import '../theme.dart';
import 'db_result.dart';
import 'safe_cli_text.dart';
import 'sftp_list.dart';
import 'terminal_panel.dart';
import 'ui_kit.dart';

class CommandCard extends StatelessWidget {
  const CommandCard({
    super.key,
    required this.entry,
    required this.kind,
    required this.target,
    required this.now,
    this.onCancel,
    this.onOpenDir,
    this.onSuggestion,
  });

  final CommandEntry entry;
  final RoomKind kind;

  /// 방의 대상(`user@host:port[/db]`). 실행 정보가 없을 때 쓴다.
  final String target;

  /// 저장소 단조 시계의 지금.
  final Duration now;
  final VoidCallback? onCancel;
  final ValueChanged<String>? onOpenDir;

  /// "지원하지 않음" 제안을 입력창에 넣는다(보내지 않는다).
  final ValueChanged<String>? onSuggestion;

  bool get _unknown => entry.lostLocally || entry.state == CommandState.unknown;

  @override
  Widget build(BuildContext context) {
    final e = entry;
    final theme = Theme.of(context);
    final p = AppPalette.of(context);
    final run = commandRunOf(e);
    final direct = e.mode == InputMode.direct;
    final shownText = e.redacted
        ? '(화면 잠금으로 원문을 지웠습니다)'
        : (direct ? (directCommand(e.text) ?? e.text) : e.text);
    final label = commandStateLabel(e);
    final failed = const {
      CommandState.failed,
      CommandState.rejected,
    }.contains(e.state);
    final (Tone stateTone, bool stateFilled) = _unknown || failed
        ? (Tone.danger, true)
        : e.isFinished
        ? (Tone.accent, true)
        : (Tone.warn, false);
    final elapsed = run?.elapsed(now);
    final cancellable = !e.isFinished && e.requestId != null && onCancel != null;
    final onBubble = p.onAccent;

    return LayoutBuilder(
      key: ValueKey('command-${e.clientRequestId}'),
      builder: (context, box) {
        final bubbleMax = box.maxWidth * 0.86;
        return Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            // 내가 보낸 입력: 오른쪽 강조색 말풍선 (원문 전체, 여러 줄 그대로).
            Align(
              alignment: Alignment.centerRight,
              child: ConstrainedBox(
                constraints: BoxConstraints(maxWidth: bubbleMax),
                child: Container(
                  margin: const EdgeInsets.only(top: Space.x3),
                  padding: const EdgeInsets.fromLTRB(14, 10, 14, 10),
                  decoration: BoxDecoration(
                    color: p.accent,
                    borderRadius: const BorderRadius.only(
                      topLeft: Radius.circular(Radii.bubble),
                      topRight: Radius.circular(Radii.bubble),
                      bottomLeft: Radius.circular(Radii.bubble),
                      bottomRight: Radius.circular(Radii.bubbleTail),
                    ),
                  ),
                  child: PlainRemoteText(
                    shownText,
                    key: const ValueKey('command-text'),
                    style: direct
                        ? AppFonts.monoStyle(fontSize: 13.5, color: onBubble, height: 1.4)
                        : theme.textTheme.bodyMedium?.copyWith(
                            color: onBubble,
                            fontStyle: e.redacted ? FontStyle.italic : null,
                          ),
                  ),
                ),
              ),
            ),
            Padding(
              padding: const EdgeInsets.only(top: Space.x1, right: Space.x1),
              child: Wrap(
                alignment: WrapAlignment.end,
                spacing: 6,
                runSpacing: Space.x1,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Tag(
                    direct ? (kind == RoomKind.db ? '직접 SQL' : '직접 명령') : '조회',
                    tone: direct ? Tone.warn : Tone.neutral,
                  ),
                  if (e.policy == ExecPolicy.autoReadonly)
                    const Tag('읽기 전용 자동 허용'),
                  if (e.policy == ExecPolicy.approvalRequired)
                    const Tag('승인 필요', tone: Tone.accent),
                  if (elapsed != null)
                    Text(
                      '경과 ${formatElapsed(elapsed)}',
                      style: theme.textTheme.labelSmall,
                    ),
                ],
              ),
            ),
            // 결과: 왼쪽 카드.
            Align(
              alignment: Alignment.centerLeft,
              child: Container(
                width: double.infinity,
                margin: const EdgeInsets.only(top: Space.x2, bottom: Space.x1),
                padding: const EdgeInsets.fromLTRB(Space.x3 + 2, Space.x3, Space.x3 + 2, Space.x3),
                decoration: BoxDecoration(
                  color: p.surface,
                  borderRadius: const BorderRadius.only(
                    topLeft: Radius.circular(Radii.bubbleTail),
                    topRight: Radius.circular(Radii.card),
                    bottomLeft: Radius.circular(Radii.card),
                    bottomRight: Radius.circular(Radii.card),
                  ),
                  border: Border.all(
                    color: _unknown ? p.danger : p.border,
                    width: _unknown ? 1.5 : 1,
                  ),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Row(
                      children: [
                        StatusDot(tone: stateTone, filled: stateFilled),
                        const SizedBox(width: Space.x2),
                        Expanded(
                          child: Semantics(
                            label: '상태 $label',
                            child: Text(
                              label,
                              key: const ValueKey('command-state'),
                              style: theme.textTheme.titleSmall?.copyWith(
                                color: toneColor(p, stateTone),
                              ),
                            ),
                          ),
                        ),
                        if (e.exitCode != null)
                          Text(
                            'exit ${e.exitCode}',
                            key: const ValueKey('command-exit'),
                            style: AppFonts.monoStyle(
                              fontSize: 12,
                              fontWeight: FontWeight.w600,
                              color: e.exitCode == 0 ? p.textMuted : p.danger,
                            ),
                          ),
                      ],
                    ),
                    const SizedBox(height: Space.x1),
                    PlainRemoteText(_where(run), style: theme.textTheme.bodySmall),
                    if (_unknown)
                      Container(
                        key: const ValueKey('command-unknown'),
                        margin: const EdgeInsets.only(top: Space.x2),
                        padding: const EdgeInsets.all(Space.x3),
                        decoration: BoxDecoration(
                          color: p.dangerSoft,
                          borderRadius: BorderRadius.circular(Radii.control),
                          border: Border.all(color: p.softBorder(p.danger)),
                        ),
                        child: Text(
                          '실행 여부 불확실: 결과를 받기 전에 연결이 끊겼거나 세션이 끝났습니다. '
                          '실제로 실행되었을 수 있습니다. 자동으로 다시 실행하지 않습니다. '
                          '서버 상태를 먼저 확인하세요.',
                          style: theme.textTheme.bodySmall?.copyWith(
                            color: theme.colorScheme.onErrorContainer,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                      ),
                    if (e.error != null)
                      Padding(
                        padding: const EdgeInsets.only(top: Space.x2),
                        child: Text(
                          e.errorDetail == null
                              ? '오류: ${errorLabel(e.error!)}'
                              : '오류: ${errorLabel(e.error!)} · ${e.errorDetail}',
                          key: const ValueKey('command-error'),
                          style: theme.textTheme.bodySmall?.copyWith(color: p.danger),
                        ),
                      ),
                    ..._result(context),
                    if (cancellable)
                      Align(
                        alignment: Alignment.centerRight,
                        child: TextButton.icon(
                          key: const ValueKey('command-cancel'),
                          style: TextButton.styleFrom(foregroundColor: p.danger),
                          onPressed: onCancel,
                          icon: const Icon(Icons.stop_circle_outlined, size: 18),
                          label: Text(
                            e.state == CommandState.executing ? '실행 취소 요청' : '취소',
                          ),
                        ),
                      ),
                  ],
                ),
              ),
            ),
          ],
        );
      },
    );
  }

  String _where(CommandRun? run) {
    final t = run?.target ?? target;
    if (kind == RoomKind.db) return '대상 $t';
    final cwd = run?.cwd;
    final cwdText = cwd == null
        ? '경로 확인 불가'
        : (run!.cwdVerified ? cwd : '$cwd (확인 안 된 이전 정보)');
    return '대상 $t · 실행 당시 경로 $cwdText';
  }

  List<Widget> _result(BuildContext context) {
    final e = entry;
    final theme = Theme.of(context);
    final p = AppPalette.of(context);
    final note = theme.textTheme.bodySmall;
    final out = <Widget>[];
    final unsupported = e.unsupportedSuggestions;
    if (unsupported != null) {
      out.add(
        Padding(
          padding: const EdgeInsets.only(top: Space.x2),
          child: Column(
            key: const ValueKey('command-unsupported'),
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text('이 표현은 지원하지 않습니다', style: theme.textTheme.bodyMedium),
              if (unsupported.isNotEmpty) ...[
                const SizedBox(height: Space.x1),
                Text('가능한 조회:', style: note),
              ],
              const SizedBox(height: Space.x1),
              Wrap(
                spacing: 6,
                runSpacing: 6,
                children: [
                  for (final s in unsupported)
                    ActionChip(
                      label: PlainRemoteText(s, style: TextStyle(color: p.accent)),
                      tooltip: '입력창에 넣기 (보내지 않음)',
                      onPressed: onSuggestion == null ? null : () => onSuggestion!(s),
                    ),
                ],
              ),
            ],
          ),
        ),
      );
    }
    if (e.listing != null) {
      out.add(SftpListView(listing: e.listing!, onOpenDir: onOpenDir));
    }
    if (e.columns != null || e.dbDone != null || e.rows.isNotEmpty) {
      out.add(DbResultView(entry: e, target: commandRunOf(e)?.target ?? target));
    }
    final hasOutput = e.output.isNotEmpty || e.outputCapped;
    if (hasOutput || (kind == RoomKind.ssh && e.mode == InputMode.direct && e.isFinished)) {
      out.add(
        TerminalPanel(
          text: e.output,
          truncated: e.truncated,
          localCap: e.outputCapped,
          gaps: e.gaps,
          gapsDropped: e.gapsDropped,
          droppedWhileLocked: e.droppedWhileLocked,
        ),
      );
    } else {
      if (e.truncated != null && e.columns == null && e.dbDone == null) {
        out.add(
          Padding(
            padding: const EdgeInsets.only(top: Space.x2),
            child: Text(
              '결과가 잘렸습니다 (${e.truncated!.wire})',
              key: const ValueKey('terminal-truncated'),
              style: note?.copyWith(color: p.danger),
            ),
          ),
        );
      }
      if (e.droppedWhileLocked > 0) {
        out.add(
          Padding(
            padding: const EdgeInsets.only(top: Space.x2),
            child: Text(
              '화면이 잠긴 동안 받은 결과 ${e.droppedWhileLocked}건은 표시하지 않습니다.',
              key: const ValueKey('command-dropped-locked'),
              style: note,
            ),
          ),
        );
      }
    }
    if (e.resultsCleared && !e.redacted && e.droppedWhileLocked == 0) {
      out.add(
        Padding(
          padding: const EdgeInsets.only(top: Space.x2),
          child: Text(
            '메모리 상한으로 이 결과를 지웠습니다.',
            key: const ValueKey('command-results-cleared'),
            style: note,
          ),
        ),
      );
    }
    return out;
  }
}
