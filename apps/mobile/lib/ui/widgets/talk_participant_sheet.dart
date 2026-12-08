/// AI Talk 참가자 시트: 참가자 목록·초대·시작/멈춤·한도 표시(선택 기한)·내보내기.
///
/// 초대는 PC 에 등록·승인되고 `@이름`(handle)이 있는 실행 프로필만 고를 수 있다(PC 가 다시 확인).
/// 원격 텍스트(이름·excerpt)는 일반 텍스트로만 그린다. lane ID 는 보이지 않는다.
library;

import 'dart:async';

import 'package:flutter/material.dart';

import '../../protocol/ai_exec_profiles.dart';
import '../../protocol/ai_talk.dart';
import '../../session/ai_talk_controller.dart';
import '../../session/ai_talk_model.dart';
import '../../session/room_repository.dart';
import '../talk_icons.dart';
import '../talk_text.dart';
import '../theme.dart';
import 'safe_cli_text.dart';
import 'talk_widgets.dart' show talkLaneTag;
import 'ui_kit.dart';

/// 한도 표시 기한 선택지(없음 = PC 가 끌 때까지).
const List<(String, Duration?)> talkLimitedChoices = [
  ('기한 없음', null),
  ('1시간', Duration(hours: 1)),
  ('5시간', Duration(hours: 5)),
  ('24시간', Duration(hours: 24)),
];

Future<void> showTalkParticipantSheet(
  BuildContext context, {
  required RoomRepository repo,
  String? focusAgentId,
}) => showModalBottomSheet<void>(
  context: context,
  isScrollControlled: true,
  showDragHandle: true,
  builder: (ctx) => _TalkParticipantSheet(repo: repo, focusAgentId: focusAgentId),
);

class _TalkParticipantSheet extends StatefulWidget {
  const _TalkParticipantSheet({required this.repo, this.focusAgentId});
  final RoomRepository repo;
  final String? focusAgentId;

  @override
  State<_TalkParticipantSheet> createState() => _TalkParticipantSheetState();
}

class _TalkParticipantSheetState extends State<_TalkParticipantSheet> {
  AiTalkController get talk => widget.repo.talk;

  void _guard(void Function() f) {
    try {
      f();
    } on Object {
      final code = talk.lastError;
      ScaffoldMessenger.maybeOf(context)?.showSnackBar(
        SnackBar(content: Text(code == null ? '지금은 할 수 없습니다' : talkErrorLabel(code))),
      );
    }
    if (mounted) setState(() {});
  }

  Future<void> _limited(TalkParticipant a) async {
    if (a.manualLimited) {
      _guard(() => talk.setLimited(a.agentId, on: false));
      return;
    }
    final pick = await showDialog<(String, Duration?)>(
      context: context,
      builder: (ctx) => SimpleDialog(
        title: const Text('한도 표시'),
        children: [
          const Padding(
            padding: EdgeInsets.symmetric(horizontal: Space.x6),
            child: Text('표시하면 이름 없는 메시지와 @all 에서 빠집니다. @이름으로 부르면 그대로 전달됩니다.'),
          ),
          for (final (i, c) in talkLimitedChoices.indexed)
            SimpleDialogOption(
              key: ValueKey('talk-limited-until-$i'),
              onPressed: () => Navigator.pop(ctx, c),
              child: Text(c.$1),
            ),
        ],
      ),
    );
    if (pick == null || !mounted) return;
    final d = pick.$2;
    _guard(
      () => talk.setLimited(
        a.agentId,
        on: true,
        until: d == null ? null : DateTime.now().toUtc().add(d),
      ),
    );
  }

  Future<void> _invite() async {
    AiExecProfileList? list;
    try {
      list = await widget.repo.listExecProfiles();
    } on Object {
      list = null;
    }
    if (!mounted) return;
    final have = {
      for (final a in talk.participants)
        if (a.hasHandle) a.handle,
    };
    final items = [
      for (final pr in list?.items ?? const <AiExecProfile>[])
        if (pr.invitable && !have.contains(pr.handle)) pr,
    ];
    // PC 가 정한 @이름이 예약어인 프로필: 초대할 수 없음을 보인다(누를 수 없음).
    final reserved = [
      for (final pr in list?.items ?? const <AiExecProfile>[])
        if (pr.usable && pr.reservedHandle != null) pr,
    ];
    final picked = await showDialog<AiExecProfile>(
      context: context,
      builder: (ctx) => SimpleDialog(
        title: const Text('에이전트 초대'),
        children: [
          if (list == null)
            const Padding(
              padding: EdgeInsets.all(Space.x6),
              child: Text('PC의 실행 프로필 목록을 받지 못했습니다'),
            )
          else if (items.isEmpty && reserved.isEmpty)
            const Padding(
              padding: EdgeInsets.all(Space.x6),
              child: Text('초대할 수 있는 프로필이 없습니다. PC에서 프로필을 등록·승인하고 @이름을 정하세요.'),
            ),
          for (final (i, pr) in items.indexed)
            SimpleDialogOption(
              key: ValueKey('talk-invite-$i'),
              onPressed: () => Navigator.pop(ctx, pr),
              child: Text('${displayRemoteName(pr.name)}  @${pr.handle}'),
            ),
          for (final (i, pr) in reserved.indexed)
            SimpleDialogOption(
              key: ValueKey('talk-invite-reserved-$i'),
              child: Text(
                '${displayRemoteName(pr.name)}  @${pr.reservedHandle} — 쓸 수 없는 @이름입니다. PC에서 바꾸세요.',
                style: TextStyle(color: Theme.of(ctx).disabledColor),
              ),
            ),
        ],
      ),
    );
    if (picked == null || !mounted) return;
    _guard(() => talk.invite(picked.profileId));
  }

  Future<void> _remove(TalkParticipant a) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('내보내기'),
        content: Text('${displayRemoteName(a.name)}을(를) AI Talk에서 뺍니다. 실행 중이면 멈춥니다.'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('취소')),
          FilledButton(
            key: const ValueKey('talk-remove-confirm'),
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('내보내기'),
          ),
        ],
      ),
    );
    if (ok != true || !mounted) return;
    _guard(() => talk.remove(a.agentId));
  }

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: widget.repo,
    builder: (context, _) {
      final p = AppPalette.of(context);
      final theme = Theme.of(context);
      final list = talk.participants;
      final focus = widget.focusAgentId;
      final ordered = [
        ...list.where((a) => a.agentId == focus),
        ...list.where((a) => a.agentId != focus),
      ];
      final online = talk.online;
      return SafeArea(
        child: ConstrainedBox(
          constraints: BoxConstraints(maxHeight: MediaQuery.sizeOf(context).height * 0.8),
          child: ListView(
            key: const ValueKey('talk-participant-sheet'),
            shrinkWrap: true,
            padding: const EdgeInsets.fromLTRB(Space.x4, 0, Space.x4, Space.x4),
            children: [
              Row(
                children: [
                  Expanded(child: Text('참가자 ${list.length}', style: theme.textTheme.titleMedium)),
                  TextButton.icon(
                    key: const ValueKey('talk-invite'),
                    onPressed: online && list.length < 6 ? () => unawaited(_invite()) : null,
                    icon: const Icon(Icons.person_add_alt, size: 18),
                    label: const Text('초대'),
                  ),
                ],
              ),
              for (final a in ordered) _row(context, a, p, theme, online),
            ],
          ),
        ),
      );
    },
  );

  /// lane 이 여럿인 에이전트 중 펼친 것(처음에는 [_TalkParticipantSheet.focusAgentId]).
  late final Set<String> _expanded = {?widget.focusAgentId};

  Future<void> _startInProject(TalkParticipant a) async {
    if (talk.projects.isEmpty) {
      try {
        talk.requestProjects();
      } on Object {
        // 목록 없이 고를 수 없다: 아래 안내.
      }
    }
    final have = {for (final l in talk.lanesOf(a.agentId)) l.project};
    final pick = await showDialog<String>(
      context: context,
      builder: (ctx) => ListenableBuilder(
        listenable: widget.repo,
        builder: (ctx, _) {
          final names = [
            for (final n in talk.knownProjects)
              if (!have.contains(n)) n,
          ];
          return SimpleDialog(
            title: const Text('프로젝트에서 시작'),
            children: [
              if (names.isEmpty)
                const Padding(
                  padding: EdgeInsets.all(Space.x6),
                  child: Text('고를 수 있는 프로젝트가 없습니다 (PC의 root 폴더 아래 폴더 이름)'),
                ),
              for (final (i, n) in names.indexed)
                SimpleDialogOption(
                  key: ValueKey('talk-start-project-$i'),
                  onPressed: () => Navigator.pop(ctx, n),
                  child: Text('#${serverToken(n, maxChars: 40)}'),
                ),
            ],
          );
        },
      ),
    );
    if (pick == null || !mounted) return;
    _guard(() => talk.start(a.agentId, project: pick));
  }

  /// 에이전트 한 명: 머리(대표 상태·한도 표시·내보내기) + lane 줄들(시작/멈춤/지금 보내기).
  /// lane 이 하나면 그 줄의 버튼을 머리에 바로 둔다.
  Widget _row(BuildContext context, TalkParticipant a, AppPalette p, ThemeData theme, bool online) {
    final lanes = talk.lanesOf(a.agentId);
    final many = lanes.length > 1;
    final open = !many || _expanded.contains(a.agentId);
    final (tone, filled) = talkStateTone(a.state);
    final until = a.manualUntil;
    return Container(
      key: ValueKey('talk-participant-${a.agentId}'),
      margin: const EdgeInsets.only(top: Space.x3),
      padding: const EdgeInsets.all(Space.x3),
      decoration: BoxDecoration(
        color: p.surface,
        borderRadius: BorderRadius.circular(Radii.control),
        border: Border.all(color: p.border),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              TalkAvatar(participant: a, talk: talk, size: 32),
              const SizedBox(width: Space.x3),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      a.hasHandle
                          ? '${displayRemoteName(a.name)}  @${a.handle}'
                          : displayRemoteName(a.name),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: theme.textTheme.bodyMedium?.copyWith(color: p.text),
                    ),
                    const SizedBox(height: 2),
                    Row(
                      children: [
                        StatusDot(tone: tone, filled: filled),
                        const SizedBox(width: Space.x1),
                        Flexible(
                          child: Text(
                            many
                                ? '${talkStateLabel(a.state)}'
                                      '${a.estimated ? ' · $talkEstimatedMark' : ''}'
                                      ' · 폴더 ${lanes.length}개'
                                      '${until == null ? '' : ' · ${_untilLabel(until)}까지'}'
                                : _laneStatus(a, until),
                            style: theme.textTheme.labelSmall?.copyWith(color: p.textMuted),
                          ),
                        ),
                      ],
                    ),
                    if (!many) ..._reasonLine(a, p, theme),
                  ],
                ),
              ),
              if (many)
                IconButton(
                  key: ValueKey('talk-lanes-toggle-${a.agentId}'),
                  tooltip: open ? '폴더 접기' : '폴더 펼치기',
                  icon: Icon(open ? Icons.expand_less : Icons.expand_more),
                  onPressed: () => setState(() {
                    if (!_expanded.remove(a.agentId)) _expanded.add(a.agentId);
                  }),
                ),
            ],
          ),
          if (many && open)
            for (final l in lanes) _laneRow(l, p, theme, online),
          const SizedBox(height: Space.x2),
          Wrap(
            spacing: Space.x2,
            children: [
              if (!many) ..._laneButtons(a, online),
              OutlinedButton(
                key: ValueKey('talk-start-in-project-${a.agentId}'),
                onPressed: online ? () => unawaited(_startInProject(a)) : null,
                child: const Text('프로젝트에서 시작'),
              ),
              OutlinedButton(
                key: ValueKey('talk-limited-${a.agentId}'),
                onPressed: online ? () => unawaited(_limited(a)) : null,
                child: Text(a.manualLimited ? '한도 표시 끄기' : '한도 표시'),
              ),
              TextButton(
                key: ValueKey('talk-remove-${a.agentId}'),
                onPressed: online ? () => unawaited(_remove(a)) : null,
                child: Text('내보내기', style: TextStyle(color: p.danger)),
              ),
            ],
          ),
        ],
      ),
    );
  }

  /// 한 lane 의 상태 글: 상태 · 추정 · #프로젝트(root 는 "root") · 한도 기한.
  String _laneStatus(TalkParticipant l, DateTime? until) =>
      talkStateLabel(l.state) +
      (l.estimated ? ' · $talkEstimatedMark' : '') +
      (l.project == null
          ? (l.hasLane ? ' · root' : '')
          : ' · #${serverToken(l.project!, maxChars: 40)}') +
      (until == null ? '' : ' · ${_untilLabel(until)}까지');

  List<Widget> _reasonLine(TalkParticipant l, AppPalette p, ThemeData theme) => [
    if (l.waiting || l.reason == 'no_reply')
      Text(
        l.waiting
            ? talkWaitingLabel(talk.waitingForHandle(l.agentId, project: l.project))
            : talkReasonLabel(l.reason!),
        style: theme.textTheme.labelSmall?.copyWith(color: p.textDim),
      ),
  ];

  /// 이 lane(에이전트 + 프로젝트)에만 가는 버튼: 시작·지금 보내기·멈춤.
  List<Widget> _laneButtons(TalkParticipant l, bool online) {
    final tag = talkLaneTag(l);
    final running = l.state == TalkAgentState.starting || talkLaneRunning(l.state);
    final canStart = const {
      TalkAgentState.installed,
      TalkAgentState.error,
      TalkAgentState.offline,
    }.contains(l.state);
    return [
      if (canStart)
        OutlinedButton(
          key: ValueKey('talk-start-$tag'),
          onPressed: online ? () => _guard(() => talk.start(l.agentId, project: l.project)) : null,
          child: const Text('시작'),
        ),
      if (l.waiting)
        OutlinedButton(
          key: ValueKey('talk-sheet-next-$tag'),
          onPressed: online ? () => _guard(() => talk.next(l.agentId, project: l.project)) : null,
          child: const Text('지금 보내기'),
        ),
      if (running)
        OutlinedButton(
          key: ValueKey('talk-stop-$tag'),
          onPressed: online ? () => _guard(() => talk.stop(l.agentId, project: l.project)) : null,
          child: const Text('멈춤'),
        ),
    ];
  }

  Widget _laneRow(TalkParticipant l, AppPalette p, ThemeData theme, bool online) {
    final (tone, filled) = talkStateTone(l.state);
    return Padding(
      key: ValueKey('talk-lane-${talkLaneTag(l)}'),
      padding: const EdgeInsets.only(top: Space.x2, left: Space.x8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              StatusDot(tone: tone, filled: filled),
              const SizedBox(width: Space.x1),
              Flexible(
                child: Text(
                  _laneStatus(l, null),
                  style: theme.textTheme.labelSmall?.copyWith(color: p.textMuted),
                ),
              ),
            ],
          ),
          ..._reasonLine(l, p, theme),
          Wrap(spacing: Space.x2, children: _laneButtons(l, online)),
        ],
      ),
    );
  }

  String _untilLabel(DateTime t) {
    final l = t.toLocal();
    String two(int n) => n.toString().padLeft(2, '0');
    return '${l.month}/${l.day} ${two(l.hour)}:${two(l.minute)}';
  }
}
