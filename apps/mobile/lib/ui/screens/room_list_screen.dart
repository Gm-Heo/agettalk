/// 방 목록 (S6b). 방마다 이름·종류·환경·서버·계정·연결 상태·남은 시간을 보여 준다. 방은 PC 에
/// 등록된 프로필에서만 만들고([CreateRoomSheet]), 지우기는 방을 만든 기기만 된다(Bridge 가
/// 확인한다, §10.9).
library;

import 'dart:async';

import 'package:flutter/material.dart';

import '../../protocol/rooms.dart';
import '../../security/approval_key.dart';
import '../../session/ai_talk_controller.dart';
import '../../session/room_models.dart';
import '../../session/room_repository.dart';
import '../room_text.dart';
import '../talk_icons.dart';
import '../layout/duo_layout.dart';
import '../theme.dart';
import '../widgets/app_rail.dart';
import '../widgets/dev_fake_banner.dart';
import '../widgets/profile_picker.dart';
import '../widgets/safe_cli_text.dart';
import '../widgets/ui_kit.dart';
import 'ai_talk_screen.dart';
import 'bridge_list_screen.dart' show linkLabel, linkTone;
import 'new_chat_screen.dart';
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
  PaneController? _panes;

  /// 등장 효과를 이미 보인 방(방마다 한 번만).
  final _seenRooms = <String>{};

  /// 이 휴대폰의 승인 키 상태. 등록 단계가 바뀌면 다시 읽는다.
  Future<ApprovalKeyStatus>? _keyStatus;
  EnrollmentStage? _keyStatusStage;

  RoomRepository get repo => widget.repo;

  /// 남은 시간이 보이는 방이 있는 동안에만 1초마다 다시 그린다(서버 타이머가 기준).
  void _syncTick(bool counting) {
    if (counting) {
      _tick ??= Timer.periodic(const Duration(seconds: 1), (_) {
        if (mounted) setState(() {});
      });
    } else {
      _tick?.cancel();
      _tick = null;
    }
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

  /// "SSH·DB 방 만들기"(메뉴·사이드바)는 SSH·DB 방만 만든다. AI 채팅방은 "새 채팅"으로 만든다.
  Future<void> _create() async {
    await showModalBottomSheet<bool>(
      context: context,
      isScrollControlled: true,
      useSafeArea: true,
      showDragHandle: true,
      builder: (_) => CreateRoomSheet(repo: repo, loadProfiles: widget.loadProfiles),
    );
  }

  /// AI 채팅방 하나를 연다(1:1 AI 방은 열지 않는다). 고른 방은 [PaneController] 가 정하고, 배치가
  /// 둘째 영역 또는 전체 화면으로 그린다.
  void _openTalk(String roomId) {
    final scope = AppLayoutScope.maybeOf(context);
    if (scope != null) {
      scope.panes.select(repo, roomId, kind: PaneKind.talk);
      return;
    }
    Navigator.of(context).push(
      MaterialPageRoute<void>(builder: (_) => AiTalkScreen(repo: repo, roomId: roomId)),
    );
  }

  /// 새 AI 채팅: 에이전트를 고르고 이름을 정해 만든다(만들면 그 방이 열린다).
  void _newChat() {
    Navigator.of(context).push(
      MaterialPageRoute<void>(builder: (_) => NewChatScreen(repo: repo)),
    );
  }

  Future<void> _deleteTalk(AiTalkController t) async {
    final g = t.group;
    if (g == null) return;
    final ok = await _confirmDelete(
      '"${g.name}" 채팅방을 삭제할까요?\n'
      '실행 중인 에이전트는 멈춥니다. 방을 만든 기기만 삭제할 수 있습니다.',
    );
    if (ok != true) return;
    try {
      repo.deleteRoom(t.roomId);
    } on Object catch (_) {
      _snack('지금은 삭제할 수 없습니다');
    }
  }

  Future<void> _delete(RoomView r) async {
    final ok = await _confirmDelete(
      '"${r.info.name}" 방을 삭제할까요?\n'
      '연결된 세션은 바로 끝납니다. 방을 만든 기기만 삭제할 수 있습니다. '
      'PC에 등록된 접속 프로필은 지워지지 않습니다.',
    );
    if (ok != true) return;
    try {
      repo.deleteRoom(r.roomId);
    } on Object catch (_) {
      _snack('지금은 삭제할 수 없습니다');
    }
  }

  /// 승인 키 등록. PC 가 이미 승인한 키가 있으면 먼저 묻는다: 새 키를 만들면 이 휴대폰의 승인된
  /// 키가 지워지고, PC 에서 새 키를 승인할 때까지 서명이 거부된다.
  Future<void> _enroll() async {
    if (repo.serverKeyStatus == ServerKeyStatus.approved) {
      final ok = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: const Text('승인 키 다시 등록'),
          content: const Text(
            '이 휴대폰의 승인 키는 이미 PC에서 승인되었습니다.\n'
            '새 키를 만들면 지금 키는 지워지고, PC에서 새 키를 승인할 때까지 '
            '승인 서명이 거부됩니다.',
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx, false),
              child: const Text('취소'),
            ),
            FilledButton(
              key: const ValueKey('enroll-again-confirm'),
              onPressed: () => Navigator.pop(ctx, true),
              child: const Text('새 키 만들기'),
            ),
          ],
        ),
      );
      if (ok != true || !mounted) return;
    }
    try {
      await repo.enrollApprovalKey();
    } on Object catch (_) {
      _snack('지금은 등록할 수 없습니다');
    }
  }

  Future<bool?> _confirmDelete(String body) {
    return showDialog<bool>(
      context: context,
      builder: (ctx) {
        final p = AppPalette.of(ctx);
        return AlertDialog(
          title: const Text('방 삭제'),
          content: PlainRemoteText(body),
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
  }

  void _open(RoomView r) {
    final scope = AppLayoutScope.maybeOf(context);
    // 고른 방으로 정한다: 두 영역이면 둘째 영역, 아니면 전체 화면으로 그려진다.
    if (scope != null) {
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
        _syncTick(rooms.any((r) => (_timeLeft(r, repo.monotonicNow()) ?? Duration.zero) > Duration.zero));
        // AI 는 채팅방마다 한 줄(Bridge 가 `ai.group.v1` 을 알릴 때만), 최근 대화가 위로.
        final showTalk = repo.talks.supported;
        final talks = showTalk ? _byRecent(repo.talks.rooms) : const <AiTalkController>[];
        final noRooms = rooms.isEmpty && !showTalk;
        final e = repo.enrollment;
        final online = repo.link == LinkState.online;
        final theme = Theme.of(context);
        final (tone, filled) = linkTone(repo.link);
        if (_keyStatus == null || _keyStatusStage != e.stage) {
          _keyStatusStage = e.stage;
          _keyStatus = _readKeyStatus();
        }
        void enroll() => unawaited(_enroll());
        final railActions = hasRail
            ? [
                if (showTalk)
                  RailAction(
                    id: 'new-chat',
                    key: const ValueKey('talk-new-chat'),
                    icon: Icons.add_comment_outlined,
                    label: '새 채팅',
                    onPressed: online ? _newChat : null,
                  ),
                RailAction(
                  id: 'create',
                  key: const ValueKey('room-create'),
                  icon: Icons.dns_outlined,
                  label: 'SSH·DB 방 만들기',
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
        // 방이 열려 있으면(둘째 영역이든 전체 화면이든) 뒤로 가기는 목록을 닫지 않고 방 쪽을 닫는다.
        final paneOpen = scope?.panes.selected != null;
        return PopScope<Object?>(
          canPop: !paneOpen,
          onPopInvokedWithResult: (didPop, _) {
            if (!didPop && paneOpen) unawaited(scope?.panes.back());
          },
          child: RailRegistration(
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
            // 사이드바가 있으면 같은 동작이 사이드바에 있다. "새 채팅"은 플로팅 버튼에 있다.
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
                  if (v == 'sshdb') {
                    _create();
                  } else if (v == 'enroll') {
                    enroll();
                  }
                },
                itemBuilder: (_) => [
                  PopupMenuItem(
                    key: const ValueKey('room-create'),
                    value: 'sshdb',
                    enabled: online,
                    child: const Text('SSH·DB 방 만들기'),
                  ),
                  const PopupMenuItem(value: 'enroll', child: Text('승인 키 등록')),
                ],
              ),
            ],
          ),
          // 주 버튼은 "새 채팅" 하나. SSH·DB 방은 메뉴에서 만든다.
          floatingActionButton: hasRail
              ? null
              : FloatingActionButton.extended(
                  key: const ValueKey('talk-new-chat'),
                  onPressed: online && showTalk ? _newChat : null,
                  backgroundColor:
                      online && showTalk ? null : AppPalette.of(context).surfaceAlt,
                  foregroundColor:
                      online && showTalk ? null : AppPalette.of(context).textMuted,
                  icon: const Icon(Icons.add_comment_outlined),
                  label: const Text('새 채팅'),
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
              _ApprovalKeyPanel(
                status: _keyStatus!,
                enrollment: e,
                server: repo.serverKeyStatus,
              ),
              SectionLabel(
                'ROOMS',
                trailing: noRooms
                    ? null
                    : Text(
                        '${rooms.length + talks.length}',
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
                        hasRail
                            ? 'SSH·DB 방은 사이드바에서 만듭니다.'
                            : 'SSH·DB 방은 메뉴에서 만듭니다.',
                        style: theme.textTheme.bodyMedium?.copyWith(
                          color: AppPalette.of(context).textMuted,
                        ),
                      ),
                    ],
                  ),
                )
              else ...[
                if (showTalk && talks.isEmpty)
                  const _NoChatsRow(),
                for (final t in talks)
                  _AiTalkTile(
                    talk: t,
                    onOpen: () => _openTalk(t.roomId),
                    onDelete: online ? () => _deleteTalk(t) : null,
                    selected:
                        scope?.panes.selected?.isOf(repo, t.roomId, PaneKind.talk) ?? false,
                  ),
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
                      selected:
                          scope?.panes.selected?.isOf(repo, r.roomId, PaneKind.room) ?? false,
                    ),
                  ),
              ],
            ],
          ),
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
  EnrollmentStage.approved => 'PC에서 승인됨',
  EnrollmentStage.failed => '실패',
};

/// 승인 키: 이 휴대폰에 키가 있는지(`approvalKey.status`)와 진행 중인 등록.
class _ApprovalKeyPanel extends StatelessWidget {
  const _ApprovalKeyPanel({
    required this.status,
    required this.enrollment,
    required this.server,
  });

  final Future<ApprovalKeyStatus> status;
  final EnrollmentView enrollment;

  /// PC 가 이 키를 어떻게 갖고 있는지(`approvalKey.status`). 모르면 null.
  final ServerKeyStatus? server;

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
                // PC 의 상태(`approvalKey.status`)를 알면 그것을, 모르면 키가 있다는 것만 보인다.
                ApprovalKeyState.ready => switch (server) {
                  ServerKeyStatus.approved => ('승인 키: PC에서 승인됨', Tone.accent, true),
                  ServerKeyStatus.pending => (
                    '승인 키: PC 승인 대기 · PC에서 코드를 대조해 승인하세요',
                    Tone.warn,
                    false,
                  ),
                  ServerKeyStatus.revoked || ServerKeyStatus.none => (
                    '이 휴대폰의 키는 PC에서 승인되지 않았습니다 · 다시 등록 필요',
                    Tone.danger,
                    true,
                  ),
                  null => ('이 휴대폰에 승인 키 있음', Tone.accent, true),
                },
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

/// 방 목록에 보이는 남은 시간. 연결이 살아 있을 때만.
Duration? _timeLeft(RoomView r, Duration now) {
  final live = r.stage == ConnectStage.connected || r.stage == ConnectStage.detached;
  return live ? r.remaining?.remainingAt(now) : null;
}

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
    final left = _timeLeft(r, now);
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

/// 최근 대화가 있는 방이 위로(이 기기 타임라인의 마지막 시각). 시각이 없으면 알게 된 순서대로 아래에.
List<AiTalkController> _byRecent(List<AiTalkController> list) {
  final indexed = list.indexed.toList();
  indexed.sort((a, b) {
    final x = talkLastMessage(a.$2)?.at, y = talkLastMessage(b.$2)?.at;
    if (x != null && y != null && x != y) return y.compareTo(x);
    if (x != null && y == null) return -1;
    if (x == null && y != null) return 1;
    return a.$1.compareTo(b.$1);
  });
  return [for (final (_, t) in indexed) t];
}

String _clock(DateTime t) {
  final l = t.toLocal();
  String two(int n) => n.toString().padLeft(2, '0');
  return '${two(l.hour)}:${two(l.minute)}';
}

/// AI 채팅방이 하나도 없을 때의 한 줄(안내만; "새 채팅" 버튼은 플로팅 버튼·사이드바에 하나만 둔다).
class _NoChatsRow extends StatelessWidget {
  const _NoChatsRow();

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    return Padding(
      key: const ValueKey('talk-no-chats'),
      padding: const EdgeInsets.fromLTRB(Space.x4, Space.x2, Space.x3, Space.x2),
      child: Text(
        'AI 채팅이 없습니다. 새 채팅에서 에이전트를 골라 시작하세요.',
        style: Theme.of(context).textTheme.bodySmall?.copyWith(color: p.textMuted),
      ),
    );
  }
}

/// AI 채팅방 한 줄(요즘 채팅 앱처럼): 참가자 아이콘, 방 이름, 마지막 글 미리보기, 시각, 메뉴(삭제).
class _AiTalkTile extends StatelessWidget {
  const _AiTalkTile({
    required this.talk,
    required this.onOpen,
    required this.onDelete,
    this.selected = false,
  });

  final AiTalkController talk;
  final VoidCallback onOpen;
  final VoidCallback? onDelete;

  /// 두 영역에서 이 방이 둘째 영역에 열려 있다.
  final bool selected;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final p = AppPalette.of(context);
    final id = talk.roomId;
    final name = talk.group?.name ?? '';
    final typing = talk.typingAgents.isNotEmpty;
    final at = talkLastMessage(talk)?.at;
    return PressScale(
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: Space.x2, vertical: 2),
        child: Material(
          // 둘째 영역에 열려 있으면 방 줄처럼 강조한다.
          type: selected ? MaterialType.canvas : MaterialType.transparency,
          color: selected ? p.surface : null,
          borderRadius: selected ? BorderRadius.circular(Radii.card) : null,
          child: InkWell(
            key: ValueKey('ai-talk-tile-$id'),
            borderRadius: BorderRadius.circular(Radii.card),
            onTap: onOpen,
            child: Padding(
              padding: const EdgeInsets.fromLTRB(Space.x3, Space.x3, 0, Space.x3),
              child: Row(
                children: [
                  _TalkAvatars(talk: talk, typing: typing),
                  const SizedBox(width: Space.x3),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            Flexible(
                              child: PlainRemoteText(
                                name,
                                maxLines: 1,
                                style: theme.textTheme.titleMedium,
                              ),
                            ),
                            const SizedBox(width: Space.x2),
                            const Tag('AI', key: ValueKey('ai-kind-tag')),
                          ],
                        ),
                        const SizedBox(height: 4),
                        PlainRemoteText(
                          talkListSubtitle(talk),
                          key: ValueKey('ai-talk-preview-$id'),
                          maxLines: 1,
                          style: theme.textTheme.bodySmall?.copyWith(
                            color: typing ? p.accent : p.textMuted,
                          ),
                        ),
                      ],
                    ),
                  ),
                  Column(
                    crossAxisAlignment: CrossAxisAlignment.end,
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      if (at != null)
                        Padding(
                          padding: const EdgeInsets.only(right: Space.x3, top: Space.x2),
                          child: Text(
                            _clock(at),
                            style: theme.textTheme.labelSmall?.copyWith(color: p.textMuted),
                          ),
                        ),
                      PopupMenuButton<String>(
                        key: ValueKey('ai-talk-menu-$id'),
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
    );
  }
}

/// 참가자 아이콘(앞의 셋까지 겹쳐서). 참가자가 없으면 채팅 아이콘.
class _TalkAvatars extends StatelessWidget {
  const _TalkAvatars({required this.talk, required this.typing});

  final AiTalkController talk;
  final bool typing;

  @override
  Widget build(BuildContext context) {
    final people = talk.participants.take(3).toList();
    final badge = typing ? const StatusDot(tone: Tone.accent, size: 10) : null;
    if (people.isEmpty) return AppAvatar(icon: Icons.forum_outlined, size: 48, badge: badge);
    if (people.length == 1) {
      return Stack(
        clipBehavior: Clip.none,
        children: [
          TalkAvatar(participant: people.single, talk: talk, size: 48),
          if (badge != null) Positioned(right: -2, bottom: -2, child: badge),
        ],
      );
    }
    return SizedBox(
      width: 52,
      height: 48,
      child: Stack(
        clipBehavior: Clip.none,
        children: [
          for (final (i, a) in people.indexed)
            Positioned(
              left: i * 12.0,
              top: i * 8.0,
              child: TalkAvatar(participant: a, talk: talk, size: 30),
            ),
          if (badge != null) Positioned(right: -2, bottom: -2, child: badge),
        ],
      ),
    );
  }
}
