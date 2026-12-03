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
import 'db_result.dart';
import 'safe_cli_text.dart';
import 'sftp_list.dart';
import 'terminal_panel.dart';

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
    final scheme = theme.colorScheme;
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
    final stateColor = _unknown
        ? scheme.error
        : failed
        ? scheme.error
        : (e.isFinished ? scheme.primary : scheme.tertiary);
    final elapsed = run?.elapsed(now);
    final cancellable = !e.isFinished && e.requestId != null && onCancel != null;

    return Card(
      key: ValueKey('command-${e.clientRequestId}'),
      margin: const EdgeInsets.symmetric(vertical: 4),
      shape: _unknown
          ? RoundedRectangleBorder(
              side: BorderSide(color: scheme.error, width: 2),
              borderRadius: BorderRadius.circular(12),
            )
          : null,
      child: Padding(
        padding: const EdgeInsets.all(10),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Wrap(
              spacing: 8,
              runSpacing: 4,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                _Chip(
                  text: direct ? (kind == RoomKind.db ? '직접 SQL' : '직접 명령') : '조회',
                  color: direct ? scheme.tertiaryContainer : scheme.surfaceContainerHigh,
                ),
                Semantics(
                  label: '상태 $label',
                  child: Text(
                    label,
                    key: const ValueKey('command-state'),
                    style: TextStyle(color: stateColor, fontWeight: FontWeight.bold),
                  ),
                ),
                if (elapsed != null)
                  Text('경과 ${formatElapsed(elapsed)}', style: theme.textTheme.bodySmall),
                if (e.exitCode != null)
                  Text(
                    'exit ${e.exitCode}',
                    key: const ValueKey('command-exit'),
                    style: TextStyle(
                      fontFamily: 'monospace',
                      color: e.exitCode == 0 ? null : scheme.error,
                    ),
                  ),
                if (e.policy == ExecPolicy.autoReadonly)
                  const _Chip(text: '읽기 전용 자동 허용'),
                if (e.policy == ExecPolicy.approvalRequired)
                  const _Chip(text: '승인 필요'),
              ],
            ),
            const SizedBox(height: 6),
            // 보낸 원문 전체 (여러 줄 그대로).
            Container(
              padding: const EdgeInsets.all(6),
              color: scheme.surfaceContainerHighest,
              child: PlainRemoteText(
                shownText,
                key: const ValueKey('command-text'),
                style: direct ? const TextStyle(fontFamily: 'monospace') : null,
              ),
            ),
            const SizedBox(height: 4),
            PlainRemoteText(
              _where(run),
              style: theme.textTheme.bodySmall,
            ),
            if (_unknown)
              Container(
                key: const ValueKey('command-unknown'),
                margin: const EdgeInsets.only(top: 6),
                padding: const EdgeInsets.all(8),
                color: scheme.errorContainer,
                child: Text(
                  '실행 여부 불확실: 결과를 받기 전에 연결이 끊겼거나 세션이 끝났습니다. '
                  '실제로 실행되었을 수 있습니다. 자동으로 다시 실행하지 않습니다. '
                  '서버 상태를 먼저 확인하세요.',
                  style: TextStyle(color: scheme.onErrorContainer),
                ),
              ),
            if (e.error != null)
              Padding(
                padding: const EdgeInsets.only(top: 4),
                child: Text(
                  '오류: ${errorLabel(e.error!)}',
                  style: TextStyle(color: scheme.error),
                ),
              ),
            ..._result(context),
            if (cancellable)
              Align(
                alignment: Alignment.centerRight,
                child: TextButton.icon(
                  key: const ValueKey('command-cancel'),
                  onPressed: onCancel,
                  icon: const Icon(Icons.stop_circle_outlined),
                  label: Text(
                    e.state == CommandState.executing ? '실행 취소 요청' : '취소',
                  ),
                ),
              ),
          ],
        ),
      ),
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
    final out = <Widget>[];
    final unsupported = e.unsupportedSuggestions;
    if (unsupported != null) {
      out.add(
        Padding(
          padding: const EdgeInsets.only(top: 6),
          child: Column(
            key: const ValueKey('command-unsupported'),
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text('이 표현은 지원하지 않습니다'),
              if (unsupported.isNotEmpty) const Text('가능한 조회:'),
              Wrap(
                spacing: 6,
                children: [
                  for (final s in unsupported)
                    ActionChip(
                      label: PlainRemoteText(s),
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
          Text(
            '결과가 잘렸습니다 (${e.truncated!.wire})',
            key: const ValueKey('terminal-truncated'),
          ),
        );
      }
      if (e.droppedWhileLocked > 0) {
        out.add(
          Text(
            '화면이 잠긴 동안 받은 결과 ${e.droppedWhileLocked}건은 표시하지 않습니다.',
            key: const ValueKey('command-dropped-locked'),
          ),
        );
      }
    }
    if (e.resultsCleared && !e.redacted && e.droppedWhileLocked == 0) {
      out.add(
        const Text(
          '메모리 상한으로 이 결과를 지웠습니다.',
          key: ValueKey('command-results-cleared'),
        ),
      );
    }
    return out;
  }
}

class _Chip extends StatelessWidget {
  const _Chip({required this.text, this.color});

  final String text;
  final Color? color;

  @override
  Widget build(BuildContext context) => Container(
    padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 1),
    decoration: BoxDecoration(
      color: color ?? Theme.of(context).colorScheme.secondaryContainer,
      borderRadius: BorderRadius.circular(6),
    ),
    child: Text(text, style: const TextStyle(fontSize: 12)),
  );
}
