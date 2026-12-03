/// 방 만들기: PC 에 등록된 접속 프로필을 고른다 (§10.7, 소유자 결정 "접속 대상은 PC에만 등록").
/// 폰은 profileId·방 이름·strict 만 보낸다. 대상·계정·포트는 입력받지 않는다.
///
/// 목록은 [RoomRepository.listProfiles](`profile.list`)로 받는다. 받지 못하면 실제 Bridge 에서는
/// 만들 수 없고, **개발용 가짜 Bridge 에서만** 프로필 ID 를 직접 입력할 수 있다.
library;

import 'package:flutter/material.dart';

import '../../protocol/name_rules.dart';
import '../../protocol/rooms.dart';
import '../../session/room_repository.dart';
import '../room_text.dart';
import 'safe_cli_text.dart';

/// 프로필 목록을 읽는다. 기본은 `repo.listProfiles`.
typedef ProfileLoader = Future<List<ProfileSummary>> Function(RoomRepository repo);

Future<List<ProfileSummary>> repositoryProfiles(RoomRepository repo) =>
    repo.listProfiles();

/// 방 만들기 시트. 만들기를 누르면 [RoomRepository.createRoom] 을 부른다.
class CreateRoomSheet extends StatefulWidget {
  const CreateRoomSheet({
    super.key,
    required this.repo,
    this.loadProfiles = repositoryProfiles,
  });

  final RoomRepository repo;
  final ProfileLoader loadProfiles;

  @override
  State<CreateRoomSheet> createState() => _CreateRoomSheetState();
}

class _CreateRoomSheetState extends State<CreateRoomSheet> {
  final _name = TextEditingController();
  final _typedId = TextEditingController();
  late Future<List<ProfileSummary>> _profiles = _load();
  String? _picked;
  bool _strict = false;
  String? _error;

  Future<List<ProfileSummary>> _load() {
    try {
      return widget.loadProfiles(widget.repo);
    } on Object catch (e) {
      return Future.error(e);
    }
  }

  @override
  void dispose() {
    _name.dispose();
    _typedId.dispose();
    super.dispose();
  }

  void _create(String profileId) {
    final name = _name.text.trim();
    if (!isValidName(name)) {
      setState(() => _error = '방 이름을 확인하세요');
      return;
    }
    try {
      widget.repo.createRoom(profileId: profileId, name: name, strict: _strict);
    } on Object catch (_) {
      setState(() => _error = '지금은 만들 수 없습니다 (연결·프로필 확인)');
      return;
    }
    Navigator.of(context).pop(true);
  }

  Widget _list(List<ProfileSummary> list) {
    if (list.isEmpty) {
      return const ListTile(
        key: ValueKey('profiles-empty'),
        leading: Icon(Icons.info_outline),
        title: Text('PC에 등록된 프로필이 없습니다'),
        subtitle: Text('PC 관리 화면이나 CLI에서 먼저 등록하세요.'),
      );
    }
    return RadioGroup<String>(
      groupValue: _picked,
      onChanged: (id) => setState(() => _picked = id),
      child: Column(
        children: [
          for (final p in list)
            RadioListTile<String>(
              key: ValueKey('profile-${p.profileId}'),
              value: p.profileId,
              title: PlainRemoteText(p.name),
              subtitle: PlainRemoteText(
                [
                  kindLabel(p.kind),
                  if (p.envLabel != null) envLabel(p.envLabel!),
                  ?p.dialect,
                  p.display,
                ].join(' · '),
              ),
            ),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return SafeArea(
      child: Padding(
        padding: EdgeInsets.only(
          left: 16,
          right: 16,
          top: 16,
          bottom: 16 + MediaQuery.viewInsetsOf(context).bottom,
        ),
        child: FutureBuilder<List<ProfileSummary>>(
          future: _profiles,
          builder: (context, snap) {
            final loading = snap.connectionState != ConnectionState.done;
            final list = snap.hasData ? snap.data : null;
            final failed = !loading && list == null;
            final devTyped = failed && widget.repo.isDevFake;
            final code = snap.error is ProfileListException
                ? (snap.error! as ProfileListException).code
                : 'link.lost';
            return SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Text('방 만들기', style: theme.textTheme.titleLarge),
                  const SizedBox(height: 4),
                  const Text('PC(Bridge)에 등록된 접속 프로필에서만 방을 만들 수 있습니다.'),
                  const SizedBox(height: 12),
                  if (loading)
                    const Center(child: CircularProgressIndicator())
                  else if (list != null)
                    _list(list)
                  else if (devTyped) ...[
                    const Text('개발용 가짜 Bridge: 프로필 ID를 직접 입력합니다.'),
                    TextField(
                      key: const ValueKey('create-profile'),
                      controller: _typedId,
                      decoration: const InputDecoration(labelText: '프로필 ID'),
                    ),
                  ] else
                    ListTile(
                      key: const ValueKey('profiles-unavailable'),
                      leading: const Icon(Icons.error_outline),
                      title: const Text('PC 프로필 목록을 받을 수 없습니다'),
                      subtitle: Text(
                        code == 'perm.denied'
                            ? '이 기기에는 방 만들기 권한이 없습니다. PC에서 권한을 주세요.'
                            : errorLabel(code),
                      ),
                      trailing: IconButton(
                        tooltip: '다시 불러오기',
                        icon: const Icon(Icons.refresh),
                        onPressed: () => setState(() => _profiles = _load()),
                      ),
                    ),
                  const SizedBox(height: 8),
                  TextField(
                    key: const ValueKey('create-name'),
                    controller: _name,
                    decoration: const InputDecoration(labelText: '방 이름'),
                  ),
                  SwitchListTile(
                    contentPadding: EdgeInsets.zero,
                    title: const Text('엄격 모드'),
                    subtitle: const Text('읽기 명령도 모두 승인을 받습니다'),
                    value: _strict,
                    onChanged: (v) => setState(() => _strict = v),
                  ),
                  if (_error != null)
                    Text(_error!, style: TextStyle(color: theme.colorScheme.error)),
                  const SizedBox(height: 8),
                  FilledButton(
                    key: const ValueKey('create-submit'),
                    onPressed: devTyped
                        ? () => _create(_typedId.text.trim())
                        : (_picked == null ? null : () => _create(_picked!)),
                    child: const Text('만들기'),
                  ),
                ],
              ),
            );
          },
        ),
      ),
    );
  }
}
