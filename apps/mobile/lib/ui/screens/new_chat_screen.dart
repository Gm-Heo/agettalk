/// 새 AI 채팅 (owner decision 2026-12-10). 1:1 채팅 = 에이전트 하나만 고른 채팅방이다.
///
/// 1. PC 에 등록·승인되고 `@이름`이 있는 실행 프로필에서 에이전트를 하나 이상 고른다.
/// 2. 방 이름은 고른 에이전트 이름으로 채워지며 고칠 수 있다(고치면 더 바꾸지 않는다).
/// 3. "만들기" → `group.create{name}`. 방이 생기면(`room.state`) 고른 에이전트를 차례로 초대하고
///    ([AiTalkHub.createChat]) 그 방을 연다. 초대 실패는 그 방에 보이고 방은 남는다.
/// 4. 만들기 실패는 쉬운 한국어로 보인다(`ai.root_not_set` 등, [talkErrorLabel]).
library;

import 'dart:async';

import 'package:flutter/material.dart';

import '../../protocol/ai_exec_profiles.dart';
import '../../protocol/ai_talk.dart' show TalkLimits;
import '../../protocol/json_guard.dart' show utf8ByteLength;
import '../../protocol/name_rules.dart';
import '../../session/room_repository.dart';
import '../layout/duo_layout.dart';
import '../talk_icons.dart';
import '../talk_text.dart';
import '../theme.dart';
import '../widgets/safe_cli_text.dart';
import '../widgets/ui_kit.dart';
import 'ai_talk_screen.dart';

/// 실행 프로필 목록을 받는다(시험은 가짜를 넣는다). null 이면 받을 수 없다.
typedef ExecProfileLoader = Future<AiExecProfileList?> Function(RoomRepository repo);

Future<AiExecProfileList?> repositoryExecProfiles(RoomRepository repo) =>
    repo.listExecProfiles();

/// 고른 에이전트 이름으로 만든 방 이름(이름 바이트 상한 안에서 자른다).
String newChatDefaultName(List<String> names) {
  final joined = names.map(displayRemoteName).join(', ');
  if (utf8ByteLength(joined) <= TalkLimits.maxNameBytes) return joined;
  final out = StringBuffer();
  for (final r in joined.runes) {
    final next = '$out${String.fromCharCode(r)}';
    if (utf8ByteLength(next) > TalkLimits.maxNameBytes) break;
    out.write(String.fromCharCode(r));
  }
  return out.toString();
}

class NewChatScreen extends StatefulWidget {
  const NewChatScreen({
    super.key,
    required this.repo,
    this.loadProfiles = repositoryExecProfiles,
  });

  final RoomRepository repo;
  final ExecProfileLoader loadProfiles;

  @override
  State<NewChatScreen> createState() => _NewChatScreenState();
}

class _NewChatScreenState extends State<NewChatScreen> {
  final _name = TextEditingController();

  /// 마지막으로 자동으로 채운 이름. 입력창 글이 이것과 다르면 사용자가 고친 것이다(그 뒤로는
  /// 에이전트 이름으로 바꾸지 않는다).
  String _autoName = '';

  bool _loading = true;
  AiExecProfileList? _list;

  /// 고른 profileId(고른 순서).
  final List<String> _picked = [];

  /// 보낸 `group.create` 의 요청 id. 답을 기다리는 동안 버튼을 끈다.
  String? _crid;
  String? _error;
  bool _opened = false;

  RoomRepository get repo => widget.repo;

  @override
  void initState() {
    super.initState();
    repo.addListener(_onRepo);
    unawaited(_load());
  }

  @override
  void dispose() {
    repo.removeListener(_onRepo);
    _name.dispose();
    super.dispose();
  }

  Future<void> _load() async {
    AiExecProfileList? list;
    try {
      list = await widget.loadProfiles(repo);
    } on Object {
      list = null;
    }
    if (!mounted) return;
    setState(() {
      _list = list;
      _loading = false;
    });
  }

  List<AiExecProfile> get _invitable => [
    for (final p in _list?.items ?? const <AiExecProfile>[])
      if (p.invitable) p,
  ];

  List<AiExecProfile> get _reserved => [
    for (final p in _list?.items ?? const <AiExecProfile>[])
      if (p.usable && p.reservedHandle != null) p,
  ];

  void _toggle(AiExecProfile p) {
    setState(() {
      if (!_picked.remove(p.profileId)) _picked.add(p.profileId);
      _error = null;
      if (_name.text == _autoName) {
        final byId = {for (final x in _invitable) x.profileId: x.name};
        _autoName = newChatDefaultName([
          for (final id in _picked)
            ?byId[id],
        ]);
        _name.text = _autoName;
      }
    });
  }

  String? get _nameProblem {
    final n = _name.text.trim();
    if (n.isEmpty) return '채팅방 이름을 적어 주세요.';
    if (!isValidName(n) || utf8ByteLength(n) > TalkLimits.maxNameBytes) {
      return '쓸 수 없는 이름입니다. 이모지·특수 문자를 빼거나 줄여 주세요.';
    }
    return null;
  }

  void _create() {
    final problem = _picked.isEmpty ? '에이전트를 하나 이상 골라 주세요.' : _nameProblem;
    if (problem != null) {
      setState(() => _error = problem);
      return;
    }
    try {
      _crid = repo.talks.createChat(_name.text.trim(), profileIds: List.of(_picked));
      _error = null;
    } on Object {
      _error = !repo.talks.online ? '연결이 끊겨 만들 수 없습니다.' : '지금은 만들 수 없습니다.';
    }
    setState(() {});
  }

  void _onRepo() {
    final crid = _crid;
    if (crid == null || !mounted) return;
    final hub = repo.talks;
    final made = hub.created;
    if (made != null && made.$1 == crid && !_opened) {
      final room = hub.room(made.$2);
      if (room == null) return;
      _opened = true;
      _crid = null;
      // 만든 방을 고른 방으로 정하고 이 화면은 닫는다: 두 영역이면 둘째 영역, 아니면 목록 위
      // 전체 화면으로 열린다(뒤로 가기는 목록으로).
      final scope = AppLayoutScope.maybeOf(context);
      if (scope != null) {
        scope.panes.select(repo, room.roomId, kind: PaneKind.talk);
        Navigator.of(context).pop();
        return;
      }
      unawaited(
        Navigator.of(context).pushReplacement(
          MaterialPageRoute<void>(builder: (_) => AiTalkScreen(repo: repo, roomId: room.roomId)),
        ),
      );
      return;
    }
    if (!hub.creating) {
      // 답 없이 끝났다: 오류, 또는 연결이 끊김.
      final code = hub.createError;
      _crid = null;
      setState(() {
        _error = code == null ? '연결이 끊겨 결과를 모릅니다. 목록을 새로고침해 확인해 주세요.' : talkErrorLabel(code);
      });
      if (code == 'internal') {
        // 방이 생겼는지 모른다: 목록을 다시 받는다.
        try {
          repo.refreshRooms();
        } on Object {
          // 연결이 없으면 다음 연결 때 받는다.
        }
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    final busy = _crid != null;
    final items = _invitable;
    final reserved = _reserved;
    return Scaffold(
      appBar: AppBar(
        title: const Text('새 채팅'),
        actions: [
          Padding(
            padding: const EdgeInsets.only(right: Space.x2),
            child: FilledButton(
              key: const ValueKey('new-chat-create'),
              onPressed: busy || _picked.isEmpty ? null : _create,
              child: Text(busy ? '만드는 중…' : '만들기'),
            ),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.fromLTRB(Space.x4, Space.x3, Space.x4, Space.x6),
        children: [
          TextField(
            key: const ValueKey('new-chat-name'),
            controller: _name,
            enabled: !busy,
            maxLines: 1,
            decoration: const InputDecoration(
              labelText: '채팅방 이름',
              hintText: '에이전트를 고르면 이름이 채워집니다',
            ),
          ),
          if (_error != null)
            Padding(
              padding: const EdgeInsets.only(top: Space.x3),
              child: NoticeBanner(
                key: const ValueKey('new-chat-error'),
                tone: Tone.danger,
                icon: Icons.error_outline,
                text: _error!,
              ),
            ),
          const SizedBox(height: Space.x4),
          Text('에이전트', style: theme.textTheme.titleSmall),
          const SizedBox(height: Space.x1),
          Text(
            '하나만 고르면 1:1 채팅입니다. 여럿을 고르면 @이름으로 부를 수 있습니다.',
            style: theme.textTheme.bodySmall?.copyWith(color: p.textMuted),
          ),
          const SizedBox(height: Space.x2),
          if (_loading)
            const Padding(
              padding: EdgeInsets.all(Space.x6),
              child: Center(child: CircularProgressIndicator()),
            )
          else if (_list == null)
            Text(
              'PC의 실행 프로필 목록을 받지 못했습니다.',
              key: const ValueKey('new-chat-no-list'),
              style: TextStyle(color: p.danger),
            )
          else if (items.isEmpty && reserved.isEmpty)
            Text(
              '고를 수 있는 에이전트가 없습니다. PC에서 프로필을 등록·승인하고 @이름을 정하세요.',
              key: const ValueKey('new-chat-empty'),
              style: TextStyle(color: p.textMuted),
            ),
          for (final (i, pr) in items.indexed)
            CheckboxListTile(
              key: ValueKey('new-chat-agent-$i'),
              value: _picked.contains(pr.profileId),
              onChanged: busy ? null : (_) => _toggle(pr),
              controlAffinity: ListTileControlAffinity.trailing,
              contentPadding: EdgeInsets.zero,
              secondary: TalkPresetAvatar(preset: presetFor(pr.adapterKind), size: 36),
              title: PlainRemoteText(displayRemoteName(pr.name), maxLines: 1),
              subtitle: Text('@${pr.handle}', style: TextStyle(color: p.textMuted)),
            ),
          for (final (i, pr) in reserved.indexed)
            ListTile(
              key: ValueKey('new-chat-reserved-$i'),
              enabled: false,
              contentPadding: EdgeInsets.zero,
              leading: TalkPresetAvatar(preset: presetFor(pr.adapterKind), size: 36),
              title: PlainRemoteText(displayRemoteName(pr.name), maxLines: 1),
              subtitle: Text('@${pr.reservedHandle} — 쓸 수 없는 @이름입니다. PC에서 바꾸세요.'),
            ),
        ],
      ),
    );
  }
}
