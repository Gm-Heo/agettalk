/// 방 목록 (S6b). 방마다 이름·종류·환경·서버·계정·연결 상태·남은 시간을 보여 준다. 방은 PC 에
/// 등록된 프로필에서만 만들고([CreateRoomSheet]), 지우기는 방을 만든 기기만 된다(Bridge 가
/// 확인한다, §10.9).
library;

import 'dart:async';

import 'package:flutter/material.dart';

import '../../protocol/ai_rooms.dart' show AiPhase;
import '../../protocol/rooms.dart';
import '../../security/approval_key.dart';
import '../../session/ai_room_model.dart';
import '../../session/room_models.dart';
import '../../session/room_repository.dart';
import '../ai_text.dart';
import '../room_text.dart';
import '../layout/duo_layout.dart';
import '../theme.dart';
import '../widgets/app_rail.dart';
import '../widgets/dev_fake_banner.dart';
import '../widgets/profile_picker.dart';
import '../widgets/safe_cli_text.dart';
import '../widgets/ui_kit.dart';
import 'ai_exec_profile_loader.dart';
import 'ai_room_create_screen.dart';
import 'ai_room_screen.dart';
import 'bridge_list_screen.dart' show linkLabel, linkTone;
import 'room_screen.dart';

class RoomListScreen extends StatefulWidget {
  const RoomListScreen({
    super.key,
    required this.repo,
    this.loadProfiles = repositoryProfiles,
    this.loadAiProfiles = _repoExecProfiles,
  });

  static Future<List<AiProfileChoice>?> _repoExecProfiles(RoomRepository repo) =>
      execProfileLoader((r) => r.listExecProfiles())(repo);

  final RoomRepository repo;
  final ProfileLoader loadProfiles;

  /// AI CLI 방 만들기의 실행 프로필 목록.
  final AiProfileLoader loadAiProfiles;

  @override
  State<RoomListScreen> createState() => _RoomListScreenState();
}

class _RoomListScreenState extends State<RoomListScreen> {
  Timer? _tick;
  PaneController? _panes;

  /// 등장 효과를 이미 보인 방(방마다 한 번만).
  final _seenRooms = <String>{};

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
  void didChangeDependencies() {
    super.didChangeDependencies();
    _panes = AppLayoutScope.maybeOf(context)?.panes;
  }

  @override
  void dispose() {
    _tick?.cancel();
    // 이 목록을 떠나면 둘째 영역에 열려 있던 방도 닫는다.
    final panes = _panes;
    if (panes != null) WidgetsBinding.instance.addPostFrameCallback((_) => panes.clear());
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
    // AI CLI 방을 지원하는 Bridge 면 먼저 종류를 고른다.
    if (repo.ai.supported) {
      final kind = await showModalBottomSheet<String>(
        context: context,
        useSafeArea: true,
        showDragHandle: true,
        builder: (ctx) => SafeArea(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              ListTile(
                key: const ValueKey('create-kind-remote'),
                leading: const Icon(Icons.terminal),
                title: const Text('SSH · DB 방'),
                subtitle: const Text('PC에 등록된 접속 프로필로 원격 서버에 연결'),
                onTap: () => Navigator.pop(ctx, 'remote'),
              ),
              ListTile(
                key: const ValueKey('create-kind-ai'),
                leading: const Icon(Icons.smart_toy_outlined),
                title: const Text('AI CLI 방'),
                subtitle: const Text('PC에 등록된 실행 프로필로 이 PC에서 CLI 실행'),
                onTap: () => Navigator.pop(ctx, 'ai'),
              ),
              const SizedBox(height: Space.x2),
            ],
          ),
        ),
      );
      if (!mounted || kind == null) return;
      if (kind == 'ai') {
        await Navigator.of(context).push(
          MaterialPageRoute<void>(
            builder: (_) => AiRoomCreateScreen(
              repo: repo,
              loadProfiles: widget.loadAiProfiles,
              onOpenRoom: (ctx, id) {
                final scope = AppLayoutScope.maybeOf(context);
                if (scope != null && scope.twoPane) {
                  Navigator.of(ctx).pop();
                  scope.panes.select(repo, id, ai: true);
                } else {
                  Navigator.of(ctx).pushReplacement(
                    MaterialPageRoute<void>(builder: (_) => AiRoomScreen(repo: repo, roomId: id)),
                  );
                }
              },
            ),
          ),
        );
        return;
      }
    }
    if (!mounted) return;
    await showModalBottomSheet<bool>(
      context: context,
      isScrollControlled: true,
      useSafeArea: true,
      showDragHandle: true,
      builder: (_) => CreateRoomSheet(repo: repo, loadProfiles: widget.loadProfiles),
    );
  }

  void _openAi(AiRoom r) {
    final scope = AppLayoutScope.maybeOf(context);
    if (scope != null && scope.twoPane) {
      scope.panes.select(repo, r.roomId, ai: true);
      return;
    }
    Navigator.of(context).push(
      MaterialPageRoute<void>(builder: (_) => AiRoomScreen(repo: repo, roomId: r.roomId)),
    );
  }

  Future<void> _deleteAi(AiRoom r) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) {
        final p = AppPalette.of(ctx);
        return AlertDialog(
          title: const Text('방 삭제'),
          content: PlainRemoteText(
            '"${r.state.name}" 방을 삭제할까요?\n'
            '실행 중인 CLI는 끝납니다. PC에 등록된 실행 프로필은 지워지지 않습니다.',
          ),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('취소')),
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

  void _open(RoomView r) {
    final scope = AppLayoutScope.maybeOf(context);
    // 두 영역이면 둘째 영역에 연다. 아니면 전체 화면으로 연다.
    if (scope != null && scope.twoPane) {
      scope.panes.select(repo, r.roomId);
      return;
    }
    Navigator.of(context).push(
      MaterialPageRoute<void>(
        builder: (_) => RoomScreen(repo: repo, roomId: r.roomId),
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final scope = AppLayoutScope.maybeOf(context);
    // 사이드바 자리가 있으면 주 동작은 사이드바에 두고 플로팅 버튼·빈 상태 버튼은 없앤다.
    final hasRail = scope?.hasRail ?? false;
    return ListenableBuilder(
      listenable: Listenable.merge([repo, ?scope?.panes]),
      builder: (context, _) {
        final rooms = repo.rooms;
        final aiRooms = repo.ai.rooms;
        final noRooms = rooms.isEmpty && aiRooms.isEmpty;
        final e = repo.enrollment;
        final online = repo.link == LinkState.online;
        final theme = Theme.of(context);
        final (tone, filled) = linkTone(repo.link);
        if (_keyStatus == null || _keyStatusStage != e.stage) {
          _keyStatusStage = e.stage;
          _keyStatus = _readKeyStatus();
        }
        void enroll() => repo.enrollApprovalKey().catchError((Object _) {
          _snack('지금은 등록할 수 없습니다');
        });
        final railActions = hasRail
            ? [
                RailAction(
                  id: 'create',
                  key: const ValueKey('room-create'),
                  icon: Icons.add,
                  label: '방 만들기',
                  onPressed: online ? _create : null,
                ),
                RailAction(
                  id: 'refresh',
                  key: const ValueKey('rail-refresh'),
                  icon: Icons.refresh,
                  label: online ? '새로고침' : '다시 연결',
                  onPressed: online ? repo.refreshRooms : repo.connect,
                ),
                RailAction(
                  id: 'enroll',
                  key: const ValueKey('rail-enroll'),
                  icon: Icons.fingerprint,
                  label: '승인 키 등록',
                  onPressed: enroll,
                ),
              ]
            : const <RailAction>[];
        return RailRegistration(
          actions: railActions,
          child: Scaffold(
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
            // 사이드바가 있으면 같은 동작이 사이드바에 있다.
            actions: hasRail
                ? const []
                : [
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
          // 방이 없을 때는 빈 상태의 주 버튼 하나만 둔다(같은 key).
          floatingActionButton: noRooms || hasRail
              ? null
              : FloatingActionButton.extended(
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
              if (noRooms)
                const SizedBox(height: 150, child: GrainBackdrop(shape: GrainShape.hills))
              else
                const GrainHeader(title: '어느 서버와 대화할까요', highlight: ['대화']),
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
              SectionLabel(
                'ROOMS',
                trailing: noRooms
                    ? null
                    : Text(
                        '${rooms.length + aiRooms.length}',
                        style: AppFonts.monoStyle(
                          fontSize: 11,
                          color: AppPalette.of(context).textMuted,
                        ),
                      ),
              ),
              if (noRooms)
                Padding(
                  padding: const EdgeInsets.fromLTRB(Space.x5, Space.x2, Space.x5, Space.x4),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const DimHeadline('채팅방이 없습니다', highlight: ['채팅방']),
                      const SizedBox(height: Space.x3),
                      Text(
                        repo.ai.supported
                            ? 'PC에 등록된 접속 프로필·실행 프로필로 방을 만듭니다.'
                            : 'PC에 등록된 접속 프로필로 방을 만듭니다.',
                        style: theme.textTheme.bodyMedium?.copyWith(
                          color: AppPalette.of(context).textMuted,
                        ),
                      ),
                      const SizedBox(height: Space.x6),
                      if (!hasRail)
                        PressScale(
                          enabled: online,
                          child: FilledButton.icon(
                            key: const ValueKey('room-create'),
                            onPressed: online ? _create : null,
                            icon: const Icon(Icons.add),
                            label: const Text('방 만들기'),
                          ),
                        ),
                    ],
                  ),
                )
              else ...[
                for (final (i, r) in rooms.indexed)
                  Appear(
                    key: ValueKey('room-appear-${r.roomId}'),
                    // 처음 보이는 몇 개만, 방마다 한 번만.
                    animate: i < Motion.appearMaxItems && _seenRooms.add(r.roomId),
                    child: _RoomTile(
                      room: r,
                      now: repo.monotonicNow(),
                      onOpen: () => _open(r),
                      onDelete: online ? () => _delete(r) : null,
                      selected: scope?.panes.selected?.ai != true &&
                          scope?.panes.selected?.roomId == r.roomId &&
                          identical(scope?.panes.selected?.repo, repo),
                    ),
                  ),
                for (final (i, r) in aiRooms.indexed)
                  Appear(
                    key: ValueKey('room-appear-ai-${r.roomId}'),
                    animate: rooms.length + i < Motion.appearMaxItems && _seenRooms.add('ai:${r.roomId}'),
                    child: _AiRoomTile(
                      room: r,
                      onOpen: () => _openAi(r),
                      onDelete: online ? () => _deleteAi(r) : null,
                      selected: scope?.panes.selected?.ai == true &&
                          scope?.panes.selected?.roomId == r.roomId &&
                          identical(scope?.panes.selected?.repo, repo),
                    ),
                  ),
              ],
            ],
          ),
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
    this.selected = false,
  });

  final bool selected;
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
    return PressScale(
      child: Padding(
      padding: const EdgeInsets.symmetric(horizontal: Space.x2, vertical: 2),
      child: Material(
        type: MaterialType.transparency,
        child: Ink(
          decoration: BoxDecoration(
            color: selected ? p.surface : null,
            borderRadius: BorderRadius.circular(Radii.card),
          ),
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
                      const SizedBox(height: 4),
                      StatusLabel(text: state, tone: tone, filled: filled, maxLines: 1),
                      const SizedBox(height: 2),
                      PlainRemoteText(
                        target,
                        maxLines: 1,
                        style: theme.textTheme.bodySmall?.copyWith(color: p.textMuted),
                      ),
                    ],
                  ),
                ),
                Column(
                  crossAxisAlignment: CrossAxisAlignment.end,
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    if (left != null)
                      Padding(
                        padding: const EdgeInsets.only(right: Space.x3, top: Space.x2),
                        child: Semantics(
                          label: '남은 시간 ${formatClock(left)}',
                          child: ExcludeSemantics(
                            child: Text(
                              formatClock(left),
                              style: AppFonts.monoStyle(
                                fontSize: 12,
                                fontWeight: FontWeight.w500,
                                color: left <= const Duration(minutes: 1) ? p.danger : p.textMuted,
                              ),
                            ),
                          ),
                        ),
                      ),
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
                  ],
                ),
              ],
            ),
          ),
        ),
        ),
      ),
      ),
    );
  }
}

/// AI 방 목록의 상태 한 줄(고정 문구만; 대화 본문은 목록에 보이지 않는다).
String aiRoomSummary(AiRoom r) {
  final s = r.state;
  if (s.emergency) return '긴급 차단 중';
  if (r.cards.any((c) => c.isPending)) return '응답을 기다리는 질문 있음';
  if (r.historyBlocked) return '기록 저장 문제로 입력 잠김';
  if (s.phase == AiPhase.active) {
    if (r.openDelta != null) return '출력 중';
    if (r.quiet) return aiQuietLabel;
    if (s.inputLocked) return '입력 막힘';
  }
  return aiPhaseLabel(s.phase);
}

class _AiRoomTile extends StatelessWidget {
  const _AiRoomTile({
    required this.room,
    required this.onOpen,
    required this.onDelete,
    this.selected = false,
  });

  final AiRoom room;
  final VoidCallback onOpen;
  final VoidCallback? onDelete;
  final bool selected;

  @override
  Widget build(BuildContext context) {
    final s = room.state;
    final theme = Theme.of(context);
    final p = AppPalette.of(context);
    final (tone, filled) = aiPhaseTone(s.phase);
    return PressScale(
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: Space.x2, vertical: 2),
        child: Material(
          type: MaterialType.transparency,
          child: Ink(
            decoration: BoxDecoration(
              color: selected ? p.surface : null,
              borderRadius: BorderRadius.circular(Radii.card),
            ),
            child: InkWell(
              // key 는 원격 텍스트가 아닌 방 ID(프로토콜 ID 검사를 거친 값)로만 만든다(기존 타일과 같다).
              key: ValueKey('ai-room-tile-${room.roomId}'),
              borderRadius: BorderRadius.circular(Radii.card),
              onTap: onOpen,
              child: Padding(
                padding: const EdgeInsets.fromLTRB(Space.x3, Space.x3, 0, Space.x3),
                child: Row(
                  children: [
                    AppAvatar(
                      icon: Icons.smart_toy_outlined,
                      tone: s.shell ? Tone.warn : Tone.accent,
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
                                child: PlainRemoteText(s.name, maxLines: 1, style: theme.textTheme.titleMedium),
                              ),
                              const SizedBox(width: Space.x2),
                              Tag('AI', key: const ValueKey('ai-kind-tag'), tone: s.shell ? Tone.warn : Tone.neutral),
                              if (s.shell) ...[
                                const SizedBox(width: Space.x1),
                                const Tag('셸', tone: Tone.warn, solid: true),
                              ],
                            ],
                          ),
                          const SizedBox(height: 4),
                          StatusLabel(text: aiPhaseLabel(s.phase), tone: tone, filled: filled, maxLines: 1),
                          const SizedBox(height: 2),
                          PlainRemoteText(
                            '${s.profileName ?? '(지워진 프로필)'} · ${aiRoomSummary(room)}',
                            maxLines: 1,
                            style: theme.textTheme.bodySmall?.copyWith(color: p.textMuted),
                          ),
                        ],
                      ),
                    ),
                    PopupMenuButton<String>(
                      tooltip: '방 메뉴',
                      icon: Icon(Icons.more_vert, color: p.textMuted),
                      onSelected: (v) {
                        if (v == 'delete') onDelete?.call();
                      },
                      itemBuilder: (_) => [
                        PopupMenuItem(value: 'delete', enabled: onDelete != null, child: const Text('방 삭제')),
                      ],
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}
