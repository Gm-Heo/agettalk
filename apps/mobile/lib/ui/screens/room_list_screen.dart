/// 방 목록 (S6b). 방마다 이름·종류·환경·서버·계정·연결 상태·남은 시간을 보여 준다. 방은 PC 에
/// 등록된 프로필에서만 만들고([CreateRoomSheet]), 지우기는 방을 만든 기기만 된다(Bridge 가
/// 확인한다, §10.9).
library;

import 'dart:async';

import 'package:flutter/material.dart';

import '../../protocol/rooms.dart';
import '../../session/room_models.dart';
import '../../session/room_repository.dart';
import '../room_text.dart';
import '../widgets/dev_fake_banner.dart';
import '../widgets/profile_picker.dart';
import '../widgets/safe_cli_text.dart';
import 'bridge_list_screen.dart' show linkLabel;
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

  void _snack(String text) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(text)));
  }

  Future<void> _create() async {
    await showModalBottomSheet<bool>(
      context: context,
      isScrollControlled: true,
      useSafeArea: true,
      builder: (_) => CreateRoomSheet(repo: repo, loadProfiles: widget.loadProfiles),
    );
  }

  Future<void> _delete(RoomView r) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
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
              backgroundColor: Theme.of(ctx).colorScheme.error,
              foregroundColor: Theme.of(ctx).colorScheme.onError,
            ),
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('삭제'),
          ),
        ],
      ),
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
        return Scaffold(
          appBar: AppBar(
            title: PlainRemoteText(repo.displayName, maxLines: 1),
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
            icon: const Icon(Icons.add),
            label: const Text('방 만들기'),
          ),
          body: Column(
            children: [
              if (repo.isDevFake) const DevFakeNotice(),
              ListTile(
                dense: true,
                title: Text(linkLabel(repo.link)),
                subtitle: repo.linkError == null
                    ? null
                    : Text(errorLabel(repo.linkError!)),
              ),
              if (repo.createError != null)
                ListTile(
                  dense: true,
                  leading: const Icon(Icons.error_outline),
                  title: Text('방을 만들지 못했습니다: ${errorLabel(repo.createError!)}'),
                ),
              if (e.stage != EnrollmentStage.idle)
                ListTile(
                  key: const ValueKey('enrollment'),
                  dense: true,
                  title: Text('승인 키 등록: ${_enrollLabel(e.stage)}'),
                  subtitle: Text(
                    e.code != null
                        ? 'PC 화면의 코드와 같은지 확인하세요: ${e.code}'
                        : (e.error == null ? '' : errorLabel(e.error!)),
                  ),
                ),
              const Divider(height: 1),
              Expanded(
                child: rooms.isEmpty
                    ? const Center(child: Text('채팅방이 없습니다'))
                    : ListView.separated(
                        itemCount: rooms.length,
                        separatorBuilder: (_, _) => const Divider(height: 1),
                        itemBuilder: (context, i) => _RoomTile(
                          room: rooms[i],
                          now: repo.monotonicNow(),
                          onOpen: () => _open(rooms[i]),
                          onDelete: online ? () => _delete(rooms[i]) : null,
                        ),
                      ),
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
    final scheme = Theme.of(context).colorScheme;
    final live = r.stage == ConnectStage.connected || r.stage == ConnectStage.detached;
    final left = live ? r.remaining?.remainingAt(now) : null;
    // 이 폰이 시작한 흐름이 없으면 Bridge 가 본 세션 상태(다른 기기 세션 포함)를 보여 준다.
    final state = r.stage == ConnectStage.idle && r.session.isLive
        ? '${sessionStateLabel(r.session)} (다른 연결)'
        : connectStageLabel(r.stage);
    return ListTile(
      key: ValueKey('room-tile-${r.roomId}'),
      leading: CircleAvatar(
        child: Icon(r.info.kind == RoomKind.ssh ? Icons.terminal : Icons.storage),
      ),
      title: Row(
        children: [
          Flexible(child: PlainRemoteText(r.info.name)),
          const SizedBox(width: 6),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 4),
            decoration: BoxDecoration(
              color: r.info.envLabel == EnvLabel.prod
                  ? scheme.errorContainer
                  : scheme.secondaryContainer,
              borderRadius: BorderRadius.circular(4),
            ),
            child: Text(
              '${kindLabel(r.info.kind)} · ${envLabel(r.info.envLabel)}',
              style: const TextStyle(fontSize: 12),
            ),
          ),
        ],
      ),
      subtitle: PlainRemoteText(
        '${t.account == null ? '' : '${t.account}@'}${t.hostPort}'
        '${t.database == null ? '' : ' · DB ${t.database}'}\n'
        '$state${left == null ? '' : ' · 남은 시간 ${formatClock(left)}'}',
      ),
      isThreeLine: true,
      onTap: onOpen,
      trailing: PopupMenuButton<String>(
        key: ValueKey('room-menu-${r.roomId}'),
        tooltip: '방 메뉴',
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
    );
  }
}
