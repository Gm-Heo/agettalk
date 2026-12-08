/// 방 상단 상태 (요청서 §6 "항상 보이는 상단 상태", §7 DB 상단). 스크롤과 관계없이 항상 보인다.
///
/// - 서버·계정은 PC 에 등록된 프로필의 `target` 에서만 온다.
/// - cwd 는 Bridge 가 검증한 값(`cwd.updated{verified:true}`, `room.state.cwd`)만 현재 경로로
///   보인다. 검증되지 않았으면 "현재 경로 확인 불가"이고, 마지막 경로는 "이전 정보"로 표시한다.
/// - 남은 시간은 Bridge 타이머 값을 단조 시계로 줄여 보여 줄 뿐이다(폰이 늘리지 않는다).
/// - 운영 환경은 띠 전체를 위험 색으로 칠하고 "운영" 표시를 채워서 보인다.
library;

import 'dart:async';

import 'package:flutter/material.dart';

import '../../protocol/rooms.dart';
import '../../session/room_models.dart';
import '../room_text.dart';
import '../sensitive_clipboard.dart';
import '../theme.dart';
import 'safe_cli_text.dart';
import 'ui_kit.dart';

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
    final p = AppPalette.of(context);
    final prod = r.info.envLabel == EnvLabel.prod;
    final isSsh = r.info.kind == RoomKind.ssh;
    final connected = r.stage == ConnectStage.connected;
    final cwdOk = r.cwdVerified && r.cwd != null;
    final small = theme.textTheme.bodySmall;
    final mono = AppFonts.monoStyle(fontSize: 12.5, color: p.text);
    final monoMuted = AppFonts.monoStyle(fontSize: 12.5, color: p.textMuted);

    final stateText = StringBuffer(connectStageLabel(r.stage));
    if (remaining != null) stateText.write(' · 남은 시간 ${formatClock(remaining!)}');
    // 연결 전에는 경로를 모르는 것이 정상이므로 위험색은 연결된 동안에만 쓴다(문구는 같다).
    final cwdWarn = connected ? p.danger : p.textMuted;
    final stateLine = Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Icon(
          connected ? Icons.link : Icons.link_off,
          size: 16,
          color: connected ? p.accent : p.textMuted,
        ),
        const SizedBox(width: 6),
        Flexible(
          child: Text(
            stateText.toString(),
            key: const ValueKey('header-state'),
            style: AppFonts.monoStyle(fontSize: 12, color: connected ? p.text : p.textMuted),
          ),
        ),
      ],
    );

    Widget action(Key key, String tooltip, IconData icon, VoidCallback? onPressed) => IconButton(
      key: key,
      tooltip: tooltip,
      visualDensity: VisualDensity.compact,
      iconSize: 20,
      color: p.textMuted,
      icon: Icon(icon),
      onPressed: onPressed,
    );

    return Container(
      key: const ValueKey('room-header'),
      margin: const EdgeInsets.fromLTRB(Space.x3, Space.x2, Space.x3, 0),
      padding: const EdgeInsets.fromLTRB(Space.x3, Space.x2 + 2, Space.x1, Space.x1),
      decoration: BoxDecoration(
        color: prod ? p.dangerSoft : p.surface,
        borderRadius: BorderRadius.circular(Radii.card),
        border: Border.all(color: prod ? p.softBorder(p.danger) : p.border),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          // 1줄: 환경·대상(·SSH 는 연결 상태). 2줄: SSH 는 현재 경로, DB 는 연결 상태 + 동작 버튼.
          Padding(
            padding: const EdgeInsets.only(right: Space.x2),
            child: Wrap(
              spacing: Space.x2,
              runSpacing: Space.x1,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                Tag(
                  envLabel(r.info.envLabel),
                  key: const ValueKey('header-env'),
                  tone: prod ? Tone.danger : Tone.neutral,
                  solid: prod,
                ),
                // DB 방: 프로필이 읽기 전용인가 (L9). 쓰기 가능이면 눈에 띄게.
                if (!isSsh && r.info.readOnly != null)
                  Tag(
                    r.info.readOnly! ? '읽기 전용' : '쓰기 가능',
                    key: const ValueKey('header-readonly'),
                    icon: r.info.readOnly! ? Icons.lock_outline : Icons.edit_outlined,
                    tone: r.info.readOnly! ? Tone.neutral : Tone.warn,
                  ),
                Semantics(
                  label: '계정과 호스트',
                  child: PlainRemoteText(
                    '${t.account == null ? '' : '${t.account}@'}${t.hostPort}',
                    key: const ValueKey('header-target'),
                    style: theme.textTheme.bodyMedium?.copyWith(fontWeight: FontWeight.w600),
                  ),
                ),
                if (!isSsh && t.database != null)
                  PlainRemoteText('DB ${t.database}', style: small),
                if (isSsh) stateLine,
              ],
            ),
          ),
          Row(
            children: [
              if (isSsh) ...[
                Icon(
                  cwdOk ? Icons.folder_open_outlined : Icons.help_outline,
                  size: 16,
                  color: cwdOk ? p.textMuted : cwdWarn,
                ),
                const SizedBox(width: 6),
                Expanded(
                  child: KeyedSubtree(
                    key: const ValueKey('header-cwd'),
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
                                  style: small?.copyWith(
                                    color: cwdWarn,
                                    fontWeight: connected ? FontWeight.w700 : null,
                                  ),
                                ),
                                if (r.cwd != null)
                                  TextSpan(
                                    text: ' · 마지막 경로 ${sanitizeCliText(r.cwd!)} (이전 정보)',
                                    style: monoMuted,
                                  ),
                              ],
                            ),
                          ),
                  ),
                ),
                if (r.cwd != null)
                  action(
                    const ValueKey('header-copy-path'),
                    cwdOk ? '경로 복사' : '이전 경로 복사',
                    Icons.copy_rounded,
                    () {
                      unawaited(SensitiveClipboard.copy(sanitizeSingleLine(r.cwd!)));
                      ScaffoldMessenger.maybeOf(context)?.showSnackBar(
                        const SnackBar(content: Text('경로를 복사했습니다')),
                      );
                    },
                  ),
                action(
                  const ValueKey('header-parent'),
                  '상위 폴더',
                  Icons.drive_folder_upload_outlined,
                  connected ? onParent : null,
                ),
              ] else
                Expanded(child: stateLine),
              action(
                const ValueKey('header-refresh'),
                isSsh ? '현재 위치 새로고침' : '새로고침',
                Icons.refresh,
                onRefresh,
              ),
              if (connected)
                action(
                  const ValueKey('header-disconnect'),
                  '연결 해제',
                  Icons.link_off,
                  onDisconnect,
                ),
            ],
          ),
        ],
      ),
    );
  }
}
