/// 방 상단 상태 (요청서 §6 "항상 보이는 상단 상태", §7 DB 상단). 스크롤과 관계없이 항상 보인다.
///
/// - 서버·계정은 PC 에 등록된 프로필의 `target` 에서만 온다.
/// - cwd 는 Bridge 가 검증한 값(`cwd.updated{verified:true}`, `room.state.cwd`)만 현재 경로로
///   보인다. 검증되지 않았으면 "현재 경로 확인 불가"이고, 마지막 경로는 "이전 정보"로 표시한다.
/// - 남은 시간은 Bridge 타이머 값을 단조 시계로 줄여 보여 줄 뿐이다(폰이 늘리지 않는다).
library;

import 'dart:async';

import 'package:flutter/material.dart';

import '../../protocol/rooms.dart';
import '../../session/room_models.dart';
import '../room_text.dart';
import '../sensitive_clipboard.dart';
import 'safe_cli_text.dart';

class RoomHeader extends StatelessWidget {
  const RoomHeader({
    super.key,
    required this.room,
    required this.remaining,
    this.onParent,
    this.onRefresh,
    this.onDisconnect,
  });

  final RoomView room;

  /// 남은 세션 시간 (없으면 null).
  final Duration? remaining;
  final VoidCallback? onParent;
  final VoidCallback? onRefresh;
  final VoidCallback? onDisconnect;

  @override
  Widget build(BuildContext context) {
    final r = room;
    final t = TargetParts.parse(r.info.target);
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    final prod = r.info.envLabel == EnvLabel.prod;
    final isSsh = r.info.kind == RoomKind.ssh;
    final connected = r.stage == ConnectStage.connected;
    final cwdOk = r.cwdVerified && r.cwd != null;
    final small = theme.textTheme.bodySmall;
    final mono = TextStyle(fontFamily: 'monospace', fontSize: small?.fontSize);

    final stateText = StringBuffer(connectStageLabel(r.stage));
    if (remaining != null) stateText.write(' · 남은 시간 ${formatClock(remaining!)}');

    return Material(
      key: const ValueKey('room-header'),
      color: prod ? scheme.errorContainer : scheme.surfaceContainerHigh,
      child: Padding(
        padding: const EdgeInsets.fromLTRB(12, 8, 4, 4),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Wrap(
              spacing: 6,
              runSpacing: 2,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                _Badge(
                  key: const ValueKey('header-env'),
                  text: envLabel(r.info.envLabel),
                  color: prod ? scheme.error : scheme.primary,
                  onColor: prod ? scheme.onError : scheme.onPrimary,
                ),
                Semantics(
                  label: '서버',
                  child: PlainRemoteText(r.info.name, style: theme.textTheme.titleSmall),
                ),
                Semantics(
                  label: '계정과 호스트',
                  child: PlainRemoteText(
                    '${t.account == null ? '' : '${t.account}@'}${t.hostPort}',
                    key: const ValueKey('header-target'),
                    style: mono,
                  ),
                ),
                if (!isSsh && t.database != null)
                  PlainRemoteText('DB ${t.database}', style: mono),
              ],
            ),
            if (isSsh)
              Row(
                key: const ValueKey('header-cwd'),
                children: [
                  Icon(
                    cwdOk ? Icons.folder_open : Icons.help_outline,
                    size: 16,
                    color: cwdOk ? null : scheme.error,
                  ),
                  const SizedBox(width: 4),
                  Expanded(
                    child: cwdOk
                        ? Semantics(
                            label: '현재 경로 (확인됨)',
                            child: PlainRemoteText(r.cwd!, style: mono),
                          )
                        : Text.rich(
                            TextSpan(
                              children: [
                                TextSpan(
                                  text: '현재 경로 확인 불가',
                                  style: TextStyle(
                                    color: scheme.error,
                                    fontWeight: FontWeight.bold,
                                  ),
                                ),
                                if (r.cwd != null)
                                  TextSpan(
                                    text: ' · 마지막 경로 ${sanitizeCliText(r.cwd!)} (이전 정보)',
                                    style: mono,
                                  ),
                              ],
                            ),
                          ),
                  ),
                  if (r.cwd != null)
                    IconButton(
                      key: const ValueKey('header-copy-path'),
                      tooltip: cwdOk ? '경로 복사' : '이전 경로 복사',
                      visualDensity: VisualDensity.compact,
                      icon: const Icon(Icons.copy, size: 18),
                      onPressed: () {
                        unawaited(
                          SensitiveClipboard.copy(sanitizeSingleLine(r.cwd!)),
                        );
                        ScaffoldMessenger.maybeOf(context)?.showSnackBar(
                          const SnackBar(content: Text('경로를 복사했습니다')),
                        );
                      },
                    ),
                ],
              ),
            Row(
              children: [
                Icon(
                  connected ? Icons.link : Icons.link_off,
                  size: 16,
                  color: connected ? scheme.primary : scheme.outline,
                ),
                const SizedBox(width: 4),
                Expanded(
                  child: Text(
                    stateText.toString(),
                    key: const ValueKey('header-state'),
                    style: small,
                  ),
                ),
                if (isSsh)
                  IconButton(
                    key: const ValueKey('header-parent'),
                    tooltip: '상위 폴더',
                    visualDensity: VisualDensity.compact,
                    icon: const Icon(Icons.drive_folder_upload),
                    onPressed: connected ? onParent : null,
                  ),
                IconButton(
                  key: const ValueKey('header-refresh'),
                  tooltip: isSsh ? '현재 위치 새로고침' : '새로고침',
                  visualDensity: VisualDensity.compact,
                  icon: const Icon(Icons.refresh),
                  onPressed: onRefresh,
                ),
                if (connected)
                  IconButton(
                    key: const ValueKey('header-disconnect'),
                    tooltip: '연결 해제',
                    visualDensity: VisualDensity.compact,
                    icon: const Icon(Icons.link_off),
                    onPressed: onDisconnect,
                  ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}

class _Badge extends StatelessWidget {
  const _Badge({
    super.key,
    required this.text,
    required this.color,
    required this.onColor,
  });

  final String text;
  final Color color;
  final Color onColor;

  @override
  Widget build(BuildContext context) => Container(
    padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 1),
    decoration: BoxDecoration(color: color, borderRadius: BorderRadius.circular(6)),
    child: Text(
      text,
      style: TextStyle(color: onColor, fontWeight: FontWeight.bold),
    ),
  );
}
