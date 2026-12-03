/// 방 목록 (S6b). 방마다 이름·종류·환경·서버·계정·연결 상태·남은 시간을 보여 준다. 방은 PC 에
/// 등록된 프로필에서만 만들고([CreateRoomSheet]), 지우기는 방을 만든 기기만 된다(Bridge 가
/// 확인한다, §10.9).
library;

import 'dart:async';

import 'package:flutter/material.dart';

import '../../protocol/rooms.dart';
import '../../security/approval_key.dart';
import '../../session/room_models.dart';
import '../../session/room_repository.dart';
import '../room_text.dart';
import '../theme.dart';
import '../widgets/dev_fake_banner.dart';
import '../widgets/profile_picker.dart';
import '../widgets/safe_cli_text.dart';
import '../widgets/ui_kit.dart';
import 'bridge_list_screen.dart' show linkLabel, linkTone;
import 'room_screen.dart';

class RoomListScreen extends StatefulWidget {
  const RoomListScreen({
    super.key,
    required this.repo,
    this.loadProfiles = repositoryProfiles,
  });

  final RoomRepository repo;
  final ProfileLoader loadProfiles;

  @override
  State<RoomListScreen> createState() => _RoomListScreenState();
}

class _RoomListScreenState extends State<RoomListScreen> {
  Timer? _tick;

  /// 이 휴대폰의 승인 키 상태. 등록 단계가 바뀌면 다시 읽는다.
  Future<ApprovalKeyStatus>? _keyStatus;
  EnrollmentStage? _keyStatusStage;

  RoomRepository get repo => widget.repo;

  @override
  void initState() {
    super.initState();
    // 남은 시간 표시만 갱신한다(서버 타이머가 기준).
    _tick = Timer.periodic(const Duration(seconds: 1), (_) {
      if (mounted) setState(() {});
    });
  }

  @override
  void dispose() {
    _tick?.cancel();
    super.dispose();
  }

  Future<ApprovalKeyStatus> _readKeyStatus() {
    try {
      return repo.approvalKeyStatus();
    } on Object catch (e) {
      return Future.error(e);
    }
  }

  void _snack(String text) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(text)));
  }

  Future<void> _create() async {
    await showModalBottomSheet<bool>(
      context: context,
      isScrollControlled: true,
      useSafeArea: true,
      showDragHandle: true,
      builder: (_) => CreateRoomSheet(repo: repo, loadProfiles: widget.loadProfiles),
    );
  }

  Future<void> _delete(RoomView r) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) {
        final p = AppPalette.of(ctx);
        return AlertDialog(
          title: const Text('방 삭제'),
          content: PlainRemoteText(
            '"${r.info.name}" 방을 삭제할까요?\n'
            '연결된 세션은 바로 끝납니다. 방을 만든 기기만 삭제할 수 있습니다. '
            'PC에 등록된 접속 프로필은 지워지지 않습니다.',
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx, false),
              child: const Text('취소'),
            ),
            FilledButton(
              key: const ValueKey('room-delete-confirm'),
              style: FilledButton.styleFrom(
                backgroundColor: p.danger,
                foregroundColor: p.isDark ? p.bg : Colors.white,
              ),
              onPressed: () => Navigator.pop(ctx, true),
              child: const Text('삭제'),
            ),
          ],
        );
      },
    );
    if (ok != true) return;
    try {
      repo.deleteRoom(r.roomId);
    } on Object catch (_) {
      _snack('지금은 삭제할 수 없습니다');
    }
  }

  void _open(RoomView r) => Navigator.of(context).push(
    MaterialPageRoute<void>(
      builder: (_) => RoomScreen(repo: repo, roomId: r.roomId),
    ),
  );

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: repo,
      builder: (context, _) {
        final rooms = repo.rooms;
        final e = repo.enrollment;
        final online = repo.link == LinkState.online;
        final theme = Theme.of(context);
        final (tone, filled) = linkTone(repo.link);
        if (_keyStatus == null || _keyStatusStage != e.stage) {
          _keyStatusStage = e.stage;
          _keyStatus = _readKeyStatus();
        }
        return Scaffold(
          appBar: AppBar(
            titleSpacing: 0,
            title: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: [
                PlainRemoteText(repo.displayName, maxLines: 1),
                StatusLabel(
                  text: linkLabel(repo.link),
                  tone: tone,
                  filled: filled,
                  maxLines: 1,
                ),
              ],
            ),
            actions: [
              IconButton(
                tooltip: online ? '목록 새로고침' : '다시 연결',
                icon: const Icon(Icons.refresh),
                onPressed: online ? repo.refreshRooms : repo.connect,
              ),
              PopupMenuButton<String>(
                tooltip: '메뉴',
                onSelected: (v) {
                  if (v == 'enroll') {
                    repo.enrollApprovalKey().catchError((Object _) {
                      _snack('지금은 등록할 수 없습니다');
                    });
                  }
                },
                itemBuilder: (_) => const [
                  PopupMenuItem(value: 'enroll', child: Text('승인 키 등록')),
                ],
              ),
            ],
          ),
          floatingActionButton: FloatingActionButton.extended(
            key: const ValueKey('room-create'),
            onPressed: online ? _create : null,
            backgroundColor: online ? null : AppPalette.of(context).surfaceAlt,
            foregroundColor: online ? null : AppPalette.of(context).textMuted,
            icon: const Icon(Icons.add),
            label: const Text('방 만들기'),
          ),
          body: ListView(
            padding: const EdgeInsets.only(bottom: 96),
            children: [
              if (repo.isDevFake) const DevFakeNotice(),
              if (repo.linkError != null)
                NoticeBanner(
                  tone: Tone.danger,
                  icon: Icons.cloud_off_outlined,
                  text: errorLabel(repo.linkError!),
                ),
              if (repo.createError != null)
                NoticeBanner(
                  tone: Tone.danger,
                  icon: Icons.error_outline,
                  text: '방을 만들지 못했습니다: ${errorLabel(repo.createError!)}',
                ),
              _ApprovalKeyPanel(status: _keyStatus!, enrollment: e),
              SectionLabel(rooms.isEmpty ? '채팅방' : '채팅방 ${rooms.length}'),
              if (rooms.isEmpty)
                Padding(
                  padding: const EdgeInsets.symmetric(vertical: Space.x8),
                  child: Center(
                    child: Text(
                      '채팅방이 없습니다',
                      style: theme.textTheme.bodyMedium?.copyWith(
                        color: AppPalette.of(context).textMuted,
                      ),
                    ),
                  ),
                )
              else
                for (final r in rooms)
                  _RoomTile(
                    room: r,
                    now: repo.monotonicNow(),
                    onOpen: () => _open(r),
                    onDelete: online ? () => _delete(r) : null,
                  ),
            ],
          ),
        );
      },
    );
  }
}

String _enrollLabel(EnrollmentStage s) => switch (s) {
  EnrollmentStage.idle => '',
  EnrollmentStage.creating => '키 만드는 중',
  EnrollmentStage.sent => 'Bridge로 보냄',
  EnrollmentStage.pending => 'PC 승인 대기',
  EnrollmentStage.failed => '실패',
};

/// 승인 키: 이 휴대폰에 키가 있는지(`approvalKey.status`)와 진행 중인 등록.
class _ApprovalKeyPanel extends StatelessWidget {
  const _ApprovalKeyPanel({required this.status, required this.enrollment});

  final Future<ApprovalKeyStatus> status;
  final EnrollmentView enrollment;

  @override
  Widget build(BuildContext context) {
    final e = enrollment;
    final theme = Theme.of(context);
    final p = AppPalette.of(context);
    return FutureBuilder<ApprovalKeyStatus>(
      future: status,
      builder: (context, snap) {
        final data = snap.data;
        final (String text, Tone tone, bool filled) =
            snap.connectionState != ConnectionState.done
            ? ('승인 키 확인 중', Tone.neutral, false)
            : data == null
            ? ('승인 키 상태를 읽지 못했습니다', Tone.warn, false)
            : switch (data.state) {
                // 키가 이 휴대폰에 있다는 뜻일 뿐, PC 가 등록을 승인했는지는 PC 에서 확인한다.
                ApprovalKeyState.ready => ('이 휴대폰에 승인 키 있음', Tone.accent, true),
                ApprovalKeyState.none => ('승인 키 없음 · 메뉴에서 등록', Tone.neutral, false),
                ApprovalKeyState.invalidated => (
                  '승인 키 무효 (생체 정보 변경 등) · 다시 등록하세요',
                  Tone.danger,
                  true,
                ),
              };
        return SurfaceCard(
          key: const ValueKey('approval-key-status'),
          margin: const EdgeInsets.fromLTRB(Space.x3, Space.x3, Space.x3, 0),
          padding: const EdgeInsets.fromLTRB(Space.x4, Space.x3, Space.x4, Space.x3),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Icon(Icons.fingerprint, size: 20, color: toneColor(p, tone)),
                  const SizedBox(width: Space.x3),
                  Expanded(
                    child: StatusLabel(text: text, tone: tone, filled: filled),
                  ),
                ],
              ),
              if (e.stage != EnrollmentStage.idle) ...[
                const SizedBox(height: Space.x2),
                Container(
                  key: const ValueKey('enrollment'),
                  width: double.infinity,
                  padding: const EdgeInsets.all(Space.x3),
                  decoration: BoxDecoration(
                    color: p.surfaceAlt,
                    borderRadius: BorderRadius.circular(Radii.control),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text('승인 키 등록: ${_enrollLabel(e.stage)}', style: theme.textTheme.titleSmall),
                      if (e.code != null) ...[
                        const SizedBox(height: Space.x1),
                        Text(
                          'PC 화면의 코드와 같은지 확인하세요: ${e.code}',
                          style: theme.textTheme.bodySmall,
                        ),
                        const SizedBox(height: Space.x1),
                        Text(
                          e.code!,
                          semanticsLabel: e.code!.split('').join(' '),
                          style: AppFonts.monoStyle(
                            fontSize: 22,
                            fontWeight: FontWeight.w700,
                            color: p.text,
                          ).copyWith(letterSpacing: 4),
                        ),
                      ] else if (e.error != null)
                        Text(
                          errorLabel(e.error!),
                          style: theme.textTheme.bodySmall?.copyWith(color: p.danger),
                        ),
                    ],
                  ),
                ),
              ],
            ],
          ),
        );
      },
    );
  }
}

/// 방 상태의 색과 모양.
(Tone, bool) connectTone(ConnectStage s) => switch (s) {
  ConnectStage.idle => (Tone.neutral, false),
  ConnectStage.connected => (Tone.accent, true),
  ConnectStage.failed || ConnectStage.hostkeyUnknown => (Tone.danger, true),
  ConnectStage.detached => (Tone.warn, true),
  _ => (Tone.warn, false),
};

class _RoomTile extends StatelessWidget {
  const _RoomTile({
    required this.room,
    required this.now,
    required this.onOpen,
    required this.onDelete,
  });

  final RoomView room;
  final Duration now;
  final VoidCallback onOpen;
  final VoidCallback? onDelete;

  @override
  Widget build(BuildContext context) {
    final r = room;
    final t = TargetParts.parse(r.info.target);
    final theme = Theme.of(context);
    final p = AppPalette.of(context);
    final prod = r.info.envLabel == EnvLabel.prod;
    final live = r.stage == ConnectStage.connected || r.stage == ConnectStage.detached;
    final left = live ? r.remaining?.remainingAt(now) : null;
    // 이 폰이 시작한 흐름이 없으면 Bridge 가 본 세션 상태(다른 기기 세션 포함)를 보여 준다.
    final other = r.stage == ConnectStage.idle && r.session.isLive;
    final state = other
        ? '${sessionStateLabel(r.session)} (다른 연결)'
        : connectStageLabel(r.stage);
    final (tone, filled) = other ? (Tone.warn, false) : connectTone(r.stage);
    final target =
        '${t.account == null ? '' : '${t.account}@'}${t.hostPort}'
        '${t.database == null ? '' : ' · DB ${t.database}'}';
    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: Space.x2, vertical: 2),
      child: Material(
        type: MaterialType.transparency,
        child: InkWell(
          key: ValueKey('room-tile-${r.roomId}'),
          borderRadius: BorderRadius.circular(Radii.card),
          onTap: onOpen,
          child: Padding(
            padding: const EdgeInsets.fromLTRB(Space.x3, Space.x3, 0, Space.x3),
            child: Row(
              children: [
                AppAvatar(
                  icon: r.info.kind == RoomKind.ssh ? Icons.terminal : Icons.storage_outlined,
                  tone: prod ? Tone.danger : Tone.accent,
                  size: 48,
                  badge: StatusDot(tone: tone, filled: filled, size: 10),
                ),
                const SizedBox(width: Space.x3),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Row(
                        children: [
                          Flexible(
                            child: PlainRemoteText(
                              r.info.name,
                              maxLines: 1,
                              style: theme.textTheme.titleMedium,
                            ),
                          ),
                          const SizedBox(width: Space.x2),
                          Tag(
                            '${kindLabel(r.info.kind)} · ${envLabel(r.info.envLabel)}',
                            tone: prod ? Tone.danger : Tone.neutral,
                            solid: prod,
                          ),
                        ],
                      ),
                      const SizedBox(height: 3),
                      PlainRemoteText(
                        target,
                        maxLines: 1,
                        style: theme.textTheme.bodySmall,
                      ),
                      const SizedBox(height: 3),
                      StatusLabel(text: state, tone: tone, filled: filled, maxLines: 1),
                    ],
                  ),
                ),
                Column(
                  crossAxisAlignment: CrossAxisAlignment.end,
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    PopupMenuButton<String>(
                      key: ValueKey('room-menu-${r.roomId}'),
                      tooltip: '방 메뉴',
                      icon: Icon(Icons.more_vert, color: p.textMuted),
                      onSelected: (v) {
                        if (v == 'delete') onDelete?.call();
                      },
                      itemBuilder: (_) => [
                        PopupMenuItem(
                          value: 'delete',
                          enabled: onDelete != null,
                          child: const Text('방 삭제'),
                        ),
                      ],
                    ),
                    if (left != null)
                      Padding(
                        padding: const EdgeInsets.only(right: Space.x3),
                        child: Semantics(
                          label: '남은 시간 ${formatClock(left)}',
                          child: ExcludeSemantics(
                            child: Text(
                              formatClock(left),
                              style: AppFonts.monoStyle(
                                fontSize: 12,
                                fontWeight: FontWeight.w600,
                                color: left <= const Duration(minutes: 1) ? p.danger : p.accent,
                              ),
                            ),
                          ),
                        ),
                      ),
                  ],
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}
