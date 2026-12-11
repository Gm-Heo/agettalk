/// AI CLI 방 만들기 (S11, 설계 ai-cli-rooms §4.1·§7, PROTOCOL.md §11.1·§11.3).
///
/// 1. PC 에 등록·승인된 **실행 프로필**을 고르고, 작업 폴더를 **번호**로 고르고, 방 이름을 쓴다.
///    휴대폰은 `{profileId, name, cwdIndex}` 만 보낸다(경로·인자·환경은 보낼 수 없다).
/// 2. Bridge 가 CLI 를 띄우면(`awaiting_ready`) 첫 출력과 CLI 화면을 보여 주고, 사용자가 보고
///    "시작 확인"(`room.ready`)을 누른다. 출력이 없다고 준비됐다고 추정하지 않는다.
/// 3. 실패는 코드(`exec.*`, `rate.limited`, `room.limit` 등)를 사람 말로 보인다. 실패한 방은 남지
///    않는다.
///
/// 실행 프로필 목록: `exec.profile.list`(§11.3) 로 받는다(`execProfileLoader`, 방 목록 화면이 넘긴다).
/// 기본 [defaultAiProfiles] 는 실제 Bridge 에서 `null`(받을 수 없음)이고, 개발용 가짜 Bridge 에서만
/// 그 프로필을 준다.
library;

import 'dart:async';
import 'dart:collection';

import 'package:flutter/material.dart';

import '../../dev/dev_fake_ai.dart' show devAiCwd, devAiProfileId, devAiProfileName;
import '../../protocol/ai_rooms.dart';
import '../../protocol/name_rules.dart';
import '../../session/ai_room_model.dart';
import '../../session/room_repository.dart';
import '../ai_text.dart';
import '../layout/duo_layout.dart';
import '../privacy.dart';
import '../theme.dart';
import '../widgets/dev_fake_banner.dart';
import '../widgets/safe_cli_text.dart';
import '../widgets/terminal_screen_view.dart';
import '../widgets/ui_kit.dart';
import 'ai_room_screen.dart';

/// 휴대폰에 보일 실행 프로필 하나. [cwdLabels] 는 작업 폴더 번호(0부터)마다의 보조 설명이며 비어
/// 있으면 번호만 고른다. [cwdCount] 는 고를 수 있는 작업 폴더 개수(서버가 준 값); null 이면
/// [cwdLabels] 길이, 그것도 비면 [kAiCwdChoices]. [cwdTitles] 는 번호마다 서버가 준 폴더 이름(정제된
/// 한 줄, 없으면 null → "폴더 N").
class AiProfileChoice {
  const AiProfileChoice({
    required this.profileId,
    required this.name,
    this.cwdLabels = const [],
    this.shell = false,
    this.cwdCount,
    this.cwdTitles = const [],
  });

  final String profileId;
  final String name;
  final List<String> cwdLabels;
  final bool shell;
  final int? cwdCount;
  final List<String?> cwdTitles;

  /// 화면에 그릴 작업 폴더 개수(1..[kAiCwdChoices]).
  int get cwdChoices =>
      (cwdCount ?? (cwdLabels.isEmpty ? kAiCwdChoices : cwdLabels.length)).clamp(1, kAiCwdChoices);

  /// 번호 [i] 의 제목: 서버가 준 이름, 없으면 "폴더 N".
  String cwdTitle(int i) {
    final t = i < cwdTitles.length ? cwdTitles[i] : null;
    return t == null || t.isEmpty ? '폴더 ${i + 1}' : t;
  }
}

/// 실행 프로필 목록을 읽는다. null 이면 이 Bridge 에서 목록을 받을 수 없다. 서버가 목록을
/// 잘랐다고 알렸으면(`truncated`) [AiProfileChoices] 로 돌려준다.
typedef AiProfileLoader = Future<List<AiProfileChoice>?> Function(RoomRepository repo);

/// 고를 수 있는 프로필 목록과, 서버가 상한 때문에 목록을 잘랐는지([truncated]).
class AiProfileChoices extends ListBase<AiProfileChoice> {
  AiProfileChoices(List<AiProfileChoice> items, {this.truncated = false})
    : _items = List.unmodifiable(items);

  final List<AiProfileChoice> _items;
  final bool truncated;

  @override
  int get length => _items.length;
  @override
  set length(int _) => throw UnsupportedError('read-only');
  @override
  AiProfileChoice operator [](int i) => _items[i];
  @override
  void operator []=(int i, AiProfileChoice v) => throw UnsupportedError('read-only');
}

/// 기본 목록: 개발용 가짜 Bridge 만 프로필을 준다(실제 Bridge 는 `execProfileLoader` 를 쓴다).
Future<List<AiProfileChoice>?> defaultAiProfiles(RoomRepository repo) async => repo.isDevFake
    ? const [
        AiProfileChoice(
          profileId: devAiProfileId,
          name: devAiProfileName,
          cwdLabels: [devAiCwd],
        ),
      ]
    : null;

/// 만들기 요청 뒤 이 시간 동안 답(방 상태·실패)이 없으면 "응답이 없습니다"를 보인다. 다시 보내지는
/// 않는다.
const Duration kAiCreateNoResponse = Duration(seconds: 20);

/// 휴대폰이 고를 수 있는 작업 폴더 번호 개수(`cwdIndex` 0..15).
const int kAiCwdChoices = AiLimits.maxCwdIndex + 1;

class AiRoomCreateScreen extends StatefulWidget {
  const AiRoomCreateScreen({
    super.key,
    required this.repo,
    this.loadProfiles = defaultAiProfiles,
    this.onOpenRoom,
  });

  final RoomRepository repo;
  final AiProfileLoader loadProfiles;

  /// 만든 방을 연다. 기본은 이 화면을 방 화면으로 바꾼다.
  final void Function(BuildContext context, String roomId)? onOpenRoom;

  @override
  State<AiRoomCreateScreen> createState() => _AiRoomCreateScreenState();
}

class _AiRoomCreateScreenState extends State<AiRoomCreateScreen> {
  final _name = TextEditingController();
  late final Future<List<AiProfileChoice>?> _profiles = _load();
  String? _picked;
  int _cwd = 0;
  String? _error;
  bool _submitted = false;

  /// 요청 뒤 [kAiCreateNoResponse] 가 지났다.
  bool _slow = false;
  Timer? _slowTimer;

  RoomRepository get repo => widget.repo;

  Future<List<AiProfileChoice>?> _load() {
    try {
      return widget.loadProfiles(repo);
    } on Object catch (e) {
      return Future.error(e);
    }
  }

  @override
  void initState() {
    super.initState();
    // 첫 출력·CLI 화면을 보여 줄 수 있으므로 화면 보호를 요청한다.
    PrivacyChannel.retainSecure();
  }

  @override
  void dispose() {
    _slowTimer?.cancel();
    _name.dispose();
    PrivacyChannel.releaseSecure();
    super.dispose();
  }

  void _create() {
    final id = _picked;
    final name = _name.text.trim();
    if (id == null) return;
    if (!isValidName(name)) {
      setState(() => _error = '방 이름을 확인하세요');
      return;
    }
    try {
      repo.ai.createRoom(profileId: id, name: name, cwdIndex: _cwd);
    } on Object catch (_) {
      setState(() => _error = '지금은 만들 수 없습니다 (연결 확인)');
      return;
    }
    _slowTimer?.cancel();
    _slowTimer = Timer(kAiCreateNoResponse, () {
      if (mounted) setState(() => _slow = true);
    });
    setState(() {
      _error = null;
      _submitted = true;
      _slow = false;
    });
  }

  void _open(String roomId) {
    final open = widget.onOpenRoom;
    if (open != null) {
      open(context, roomId);
      return;
    }
    // 만든 방을 고른 방으로 정하고 이 화면은 닫는다(두 영역이면 둘째 영역, 아니면 전체 화면).
    final scope = AppLayoutScope.maybeOf(context);
    if (scope != null) {
      scope.panes.select(repo, roomId, kind: PaneKind.aiRoom);
      Navigator.of(context).pop();
      return;
    }
    Navigator.of(context).pushReplacement(
      MaterialPageRoute<void>(builder: (_) => AiRoomScreen(repo: repo, roomId: roomId)),
    );
  }

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: Listenable.merge([repo, PrivacyChannel.missing]),
      builder: (context, _) => Scaffold(
        appBar: AppBar(title: const Text('AI CLI 방 만들기')),
        body: SafeArea(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (PrivacyChannel.missing.value.isNotEmpty)
                const NoticeBanner(
                  key: ValueKey('privacy-missing'),
                  tone: Tone.danger,
                  icon: Icons.screenshot_monitor_outlined,
                  text: '화면 보호 미구현: 이 빌드는 화면 캡처·녹화를 막지 못합니다.',
                ),
              Expanded(child: _submitted ? _progress(context) : _form(context)),
            ],
          ),
        ),
      ),
    );
  }

  // ---------------------------------------------------------------- 1. 고르기

  Widget _form(BuildContext context) {
    final theme = Theme.of(context);
    final p = AppPalette.of(context);
    return FutureBuilder<List<AiProfileChoice>?>(
      future: _profiles,
      builder: (context, snap) {
        final loading = snap.connectionState != ConnectionState.done;
        final list = snap.data;
        final unsupported = !loading && list == null;
        final picked = list?.where((x) => x.profileId == _picked).firstOrNull;
        final cwdCount = picked?.cwdChoices ?? 0;
        return ListView(
          padding: const EdgeInsets.fromLTRB(Space.x5, Space.x2, Space.x5, Space.x6),
          children: [
            if (repo.isDevFake) const DevFakeNotice(),
            Text(
              'PC에 등록·승인된 실행 프로필로만 만듭니다. 휴대폰은 경로·인자를 보내지 않습니다.',
              style: theme.textTheme.bodyMedium?.copyWith(color: p.textMuted),
            ),
            const SizedBox(height: Space.x2),
            const Align(
              alignment: Alignment.centerLeft,
              child: Tooltip(
                message: aiAccessStatement,
                child: Tag(aiAccessBadge, key: ValueKey('ai-create-access'), icon: Icons.folder_outlined),
              ),
            ),
            const SizedBox(height: Space.x4),
            const SectionLabel('PROFILE'),
            if (loading)
              const Padding(
                padding: EdgeInsets.all(Space.x4),
                child: Center(child: CircularProgressIndicator()),
              )
            else if (unsupported)
              NoticeBanner(
                key: const ValueKey('ai-profiles-unavailable'),
                tone: Tone.warn,
                icon: Icons.info_outline,
                margin: EdgeInsets.zero,
                text: snap.hasError
                    ? '실행 프로필 목록을 받지 못했습니다'
                    : '이 Bridge는 실행 프로필 목록을 휴대폰에 보내지 않습니다 (PC 프로그램 업데이트 필요)',
              )
            else if (list!.isEmpty)
              const NoticeBanner(
                key: ValueKey('ai-profiles-empty'),
                tone: Tone.neutral,
                icon: Icons.info_outline,
                margin: EdgeInsets.zero,
                text: 'PC에서 프로필을 등록하세요',
              )
            else
              RadioGroup<String>(
                groupValue: _picked,
                onChanged: (id) => setState(() {
                  _picked = id;
                  _cwd = 0;
                }),
                child: Column(
                  children: [
                    for (final (i, pr) in list.indexed)
                      RadioListTile<String>(
                        key: ValueKey('ai-profile-$i'),
                        value: pr.profileId,
                        contentPadding: EdgeInsets.zero,
                        title: PlainRemoteText(pr.name, maxLines: 2),
                        subtitle: pr.shell ? const Text(aiShellBadge) : null,
                      ),
                  ],
                ),
              ),
            if (list is AiProfileChoices && list.truncated)
              const NoticeBanner(
                key: ValueKey('ai-profiles-truncated'),
                tone: Tone.neutral,
                icon: Icons.info_outline,
                margin: EdgeInsets.only(top: Space.x2),
                text: '프로필이 더 있습니다(PC에서 정리하세요)',
              ),
            if (picked != null) ...[
              const SizedBox(height: Space.x3),
              const SectionLabel('FOLDER'),
              Text(
                picked.cwdLabels.isEmpty
                    ? 'PC에 등록한 작업 폴더 중 몇 번째를 쓸지 고르세요.'
                    : 'PC에 등록한 작업 폴더 중 하나를 고르세요.',
                style: theme.textTheme.bodySmall?.copyWith(color: p.textMuted),
              ),
              RadioGroup<int>(
                groupValue: _cwd,
                onChanged: (v) => setState(() => _cwd = v ?? 0),
                child: Column(
                  children: [
                    for (var i = 0; i < cwdCount; i++)
                      RadioListTile<int>(
                        key: ValueKey('ai-cwd-$i'),
                        value: i,
                        dense: true,
                        contentPadding: EdgeInsets.zero,
                        title: PlainRemoteText(
                          picked.cwdTitle(i),
                          maxLines: 1,
                          style: AppFonts.monoStyle(fontSize: 13, color: p.text),
                        ),
                        subtitle: i < picked.cwdLabels.length
                            ? PlainRemoteText(
                                picked.cwdLabels[i],
                                maxLines: 2,
                                style: AppFonts.monoStyle(fontSize: 12, color: p.textMuted),
                              )
                            : null,
                      ),
                  ],
                ),
              ),
            ],
            const SizedBox(height: Space.x3),
            TextField(
              key: const ValueKey('ai-create-name'),
              controller: _name,
              decoration: const InputDecoration(labelText: '방 이름'),
            ),
            if (_error != null)
              Padding(
                padding: const EdgeInsets.only(top: Space.x2),
                child: Text(_error!, style: theme.textTheme.bodySmall?.copyWith(color: p.danger)),
              ),
            const SizedBox(height: Space.x4),
            PressScale(
              enabled: _picked != null,
              child: FilledButton(
                key: const ValueKey('ai-create-submit'),
                onPressed: _picked == null || !repo.ai.online ? null : _create,
                child: const Text('만들기'),
              ),
            ),
          ],
        );
      },
    );
  }

  // ---------------------------------------------------------------- 2. 시작 확인

  Widget _failure(BuildContext context, String code, {String? stage, int? osCode, int? exitCode}) {
    final theme = Theme.of(context);
    final p = AppPalette.of(context);
    return ListView(
      padding: const EdgeInsets.all(Space.x5),
      children: [
        NoticeBanner(
          key: const ValueKey('ai-create-failed'),
          tone: Tone.danger,
          icon: Icons.error_outline,
          margin: EdgeInsets.zero,
          text: '방을 만들지 못했습니다: ${aiErrorLabel(code)}'
              '${stage == null ? '' : '\n단계: ${aiCreateStageLabel(stage)}'}'
              '${osCode == null ? '' : ' · OS 코드 $osCode'}'
              '${exitCode == null ? '' : ' · 종료 코드 $exitCode'}',
        ),
        const SizedBox(height: Space.x2),
        Text('실패한 방은 남지 않습니다.', style: theme.textTheme.bodySmall?.copyWith(color: p.textMuted)),
        const SizedBox(height: Space.x4),
        OutlinedButton(
          key: const ValueKey('ai-create-back'),
          onPressed: () {
            _slowTimer?.cancel();
            setState(() {
              _submitted = false;
              _slow = false;
            });
          },
          child: const Text('다시 고르기'),
        ),
      ],
    );
  }

  /// 요청 뒤 오래 답이 없다. 다시 보내지 않는다(같은 방이 두 번 만들어지지 않게).
  Widget _noResponse() => NoticeBanner(
    key: const ValueKey('ai-create-no-response'),
    tone: Tone.warn,
    icon: Icons.hourglass_bottom_rounded,
    margin: EdgeInsets.zero,
    text: '응답이 없습니다 (${kAiCreateNoResponse.inSeconds}초 넘음). 연결을 확인하세요. '
        '요청은 다시 보내지 않았습니다.',
  );

  Widget _progress(BuildContext context) {
    final ai = repo.ai;
    final id = ai.createdRoomId;
    final f = ai.lastCreateFailure;
    final err = ai.createError;
    if (id == null) {
      if (err != null) {
        return _failure(context, err, stage: f?.stage, osCode: f?.osCode, exitCode: f?.exitCode);
      }
      return ListView(
        padding: const EdgeInsets.all(Space.x5),
        children: [
          const Center(child: CircularProgressIndicator(key: ValueKey('ai-create-waiting'))),
          if (_slow) ...[
            const SizedBox(height: Space.x4),
            _noResponse(),
          ],
        ],
      );
    }
    final r = ai.room(id);
    if (r == null || r.state.phase == AiPhase.failed) {
      final notice = r?.items.whereType<AiNoticeItem>().where((n) => n.code == 'room.create.failed').lastOrNull;
      return _failure(
        context,
        err ?? notice?.detail ?? 'exec.exited_early',
        stage: f?.stage,
        osCode: f?.osCode,
        exitCode: f?.exitCode ?? notice?.number,
      );
    }
    final s = r.state;
    final theme = Theme.of(context);
    final p = AppPalette.of(context);
    final (tone, filled) = aiPhaseTone(s.phase);
    final outputs = r.items.whereType<AiOutputItem>().toList();
    final recent = outputs.length > 5 ? outputs.sublist(outputs.length - 5) : outputs;
    final ended = s.phase == AiPhase.ended || s.phase == AiPhase.interrupted;
    return ListView(
      padding: const EdgeInsets.fromLTRB(Space.x5, Space.x2, Space.x5, Space.x6),
      children: [
        PlainRemoteText(s.name, maxLines: 1, style: theme.textTheme.titleLarge),
        const SizedBox(height: Space.x1),
        StatusLabel(
          text: aiPhaseLabel(s.phase),
          textKey: const ValueKey('ai-create-phase'),
          tone: tone,
          filled: filled,
        ),
        const SizedBox(height: Space.x2),
        Text(
          s.phase == AiPhase.awaitingReady
              ? '첫 출력과 CLI 화면을 보고 기대한 프로그램이 맞으면 시작을 확인하세요. '
                    '출력이 없다고 준비된 것으로 보지 않습니다. 60초 안에 확인하지 않으면 CLI를 끝냅니다.'
              : s.phase == AiPhase.active
              ? '시작되었습니다.'
              : ended
              ? 'CLI가 끝났습니다.'
              : 'CLI를 시작하는 중입니다.',
          style: theme.textTheme.bodyMedium?.copyWith(color: p.textMuted),
        ),
        if (_slow && (s.phase == AiPhase.validating || s.phase == AiPhase.starting)) ...[
          const SizedBox(height: Space.x2),
          _noResponse(),
        ],
        const SizedBox(height: Space.x3),
        if (r.screen.rows.isNotEmpty) ...[
          TerminalScreenView(screen: r.screen, autoExpand: true),
          const SizedBox(height: Space.x3),
        ],
        const SectionLabel('FIRST OUTPUT'),
        if (recent.isEmpty)
          Text('아직 출력이 없습니다.', style: theme.textTheme.bodySmall?.copyWith(color: p.textMuted))
        else
          Container(
            key: const ValueKey('ai-create-output'),
            padding: const EdgeInsets.all(Space.x3),
            decoration: BoxDecoration(
              color: p.code,
              borderRadius: BorderRadius.circular(Radii.control),
              border: Border.all(color: p.border),
            ),
            child: PlainRemoteText(
              capDisplayLines(recent.map((o) => o.text).join('\n')),
              style: AppFonts.monoStyle(fontSize: 12.5, color: p.text, height: 1.4),
            ),
          ),
        const SizedBox(height: Space.x5),
        if (s.phase == AiPhase.awaitingReady)
          PressScale(
            enabled: s.sessionId != null && ai.online,
            child: FilledButton(
              key: const ValueKey('ai-create-confirm'),
              onPressed: s.sessionId != null && ai.online
                  ? () {
                      try {
                        ai.confirmReady(id);
                      } on Object catch (_) {
                        ScaffoldMessenger.maybeOf(context)?.showSnackBar(
                          const SnackBar(content: Text('지금은 확인할 수 없습니다')),
                        );
                      }
                    }
                  : null,
              child: const Text('시작 확인'),
            ),
          )
        else if (s.phase == AiPhase.active || ended)
          FilledButton(
            key: const ValueKey('ai-create-open'),
            onPressed: () => _open(id),
            child: const Text('방 열기'),
          ),
        if (s.phase.isCreating) ...[
          const SizedBox(height: Space.x2),
          OutlinedButton(
            key: const ValueKey('ai-create-cancel'),
            onPressed: () {
              try {
                ai.stop(id);
              } on Object catch (_) {
                // 연결이 없으면 Bridge 의 60초 제한으로 끝난다.
              }
              Navigator.of(context).maybePop();
            },
            child: const Text('그만두기 (CLI 종료)'),
          ),
        ],
      ],
    );
  }
}
