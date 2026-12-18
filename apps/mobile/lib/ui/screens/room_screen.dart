/// SSH·DB 방 화면 (S6b). 상단 상태는 항상 보이고([RoomHeader]), 입력은 [CommandInput],
/// 승인은 [showApprovalSheet], 비밀번호는 [SecretPromptCard], 결과는 [CommandCard].
///
/// 원격 텍스트는 [PlainRemoteText]·[SafeCliText] 로만 그리며 링크를 열지 않는다. 이 화면이 열려
/// 있는 동안 네이티브 화면 보호(FLAG_SECURE·전환 화면 가림)를 요청한다([PrivacyChannel]).
library;

import 'dart:async';

import 'package:flutter/material.dart';

import '../../protocol/rooms.dart';
import '../../session/room_models.dart';
import '../../session/room_repository.dart';
import '../command_runs.dart';
import '../privacy.dart';
import '../room_text.dart';
import '../theme.dart';
import '../widgets/approval_sheet.dart';
import '../widgets/command_card.dart';
import '../widgets/command_input.dart';
import '../widgets/dev_fake_banner.dart';
import '../widgets/log_panel.dart';
import '../widgets/jump_to_latest.dart';
import '../widgets/room_header.dart';
import '../widgets/room_prompts.dart';
import '../widgets/safe_cli_text.dart';
import '../widgets/ui_kit.dart';
import 'room_list_screen.dart' show connectTone;

/// 만료 경고를 보이기 시작하는 남은 시간 (§5 "만료 1분 전에 알림").
const Duration kExpiryWarning = Duration(minutes: 1);

class RoomScreen extends StatefulWidget {
  const RoomScreen({super.key, required this.repo, required this.roomId});

  final RoomRepository repo;
  final String roomId;

  @override
  State<RoomScreen> createState() => _RoomScreenState();
}

class _RoomScreenState extends State<RoomScreen> {
  final _input = TextEditingController();
  Timer? _tick;
  bool _sheetOpen = false;
  AppLock? _lock;

  /// 이미 한 번 보인 항목(등장 효과는 처음 한 번만).
  final _appeared = Expando<bool>('appeared');

  /// 타임라인 스크롤과 "최신으로" 버튼.
  final _jump = TimelineJump();

  RoomRepository get repo => widget.repo;

  @override
  void initState() {
    super.initState();
    PrivacyChannel.retainSecure();
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final lock = AppLockScope.maybeOf(context);
    if (!identical(lock, _lock)) {
      _lock?.removeListener(_onLock);
      _lock = lock?..addListener(_onLock);
    }
  }

  /// 잠기면 입력 중이던 명령을 지운다(명령에 비밀이 들어갈 수 있다).
  void _onLock() {
    if (_lock?.locked ?? false) _input.value = TextEditingValue.empty;
  }

  @override
  void dispose() {
    _tick?.cancel();
    _lock?.removeListener(_onLock);
    _input.dispose();
    _jump.dispose();
    PrivacyChannel.releaseSecure();
    super.dispose();
  }

  void _snack(String text) {
    if (!mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(text)));
  }

  void _guard(void Function() action) {
    try {
      action();
    } on Object catch (_) {
      _snack('지금은 할 수 없습니다');
    }
  }

  void _send(String text) {
    try {
      submitTracked(repo, widget.roomId, text);
      _input.clear();
      _jump.toLatest();
    } on Object catch (_) {
      _snack('보낼 수 없습니다 (연결·입력 길이 확인). 입력은 그대로 남겨 두었습니다.');
    }
  }

  /// 고정 조회 문형을 보낸다(폴더 이동·현재 위치).
  void _query(String text) =>
      _guard(() => submitTracked(repo, widget.roomId, text));

  /// 아직 답하지 않았고 만료되지 않은 첫 승인 요청.
  ApprovalPrompt? _waitingApproval(RoomView r) {
    final now = repo.monotonicNow();
    for (final p in repo.approvalsFor(r.roomId)) {
      if (p.state == ApprovalPromptState.waiting &&
          now - p.receivedAt < RoomLimits.challengeTtl) {
        return p;
      }
    }
    return null;
  }

  /// 사용자가 "승인 요청 보기"를 눌렀을 때만 시트를 연다(저절로 띄우지 않는다).
  Future<void> _openApproval(RoomView r, ApprovalPrompt p) async {
    if (_sheetOpen) return;
    _sheetOpen = true;
    await showApprovalSheet(
      context,
      repo: repo,
      prompt: p,
      roomName: r.info.name,
    );
    _sheetOpen = false;
    if (mounted) setState(() {});
  }

  /// 시간이 흐르며 달라지는 것(남은 시간, 실행 중인 명령의 경과, 승인 요청 만료)이 있는 동안에만
  /// 1초마다 다시 그린다(서버 타이머가 기준).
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

  Duration? _remaining(RoomView r) {
    if (!(r.stage == ConnectStage.connected ||
        r.stage == ConnectStage.detached)) {
      return null;
    }
    return r.remaining?.remainingAt(repo.monotonicNow());
  }

  @override
  Widget build(BuildContext context) {
    final locked = AppLockScope.maybeOf(context)?.locked ?? false;
    return ListenableBuilder(
      listenable: Listenable.merge([repo, PrivacyChannel.missing]),
      builder: (context, _) {
        final r = repo.room(widget.roomId);
        if (r == null) {
          _syncTick(false);
          return Scaffold(
            appBar: AppBar(),
            body: const Center(child: Text('방이 없습니다 (삭제되었거나 목록에 없음)')),
          );
        }
        final waiting = locked ? null : _waitingApproval(r);
        final protectionMissing = PrivacyChannel.missing.value.isNotEmpty;
        final secret = repo.secretPromptFor(r.roomId);
        final connected = r.stage == ConnectStage.connected;
        final canConnect = const {
          ConnectStage.idle,
          ConnectStage.failed,
          ConnectStage.hostkeyUnknown,
        }.contains(r.stage);
        final remaining = _remaining(r);
        final warn =
            connected &&
            (r.expiringSoon ||
                (remaining != null && remaining <= kExpiryWarning));
        _syncTick(
          (remaining != null && remaining > Duration.zero) ||
              _waitingApproval(r) != null ||
              r.timeline.any((e) => e is CommandEntry && !e.isFinished && commandRunOf(e) != null),
        );
        final now = repo.monotonicNow();
        final entries = r.timeline.reversed.toList();
        _jump.observeNewest(entries.isEmpty ? null : entries.first);
        final isSsh = r.info.kind == RoomKind.ssh;
        final mq = MediaQuery.of(context);
        final bodyHeight = mq.size.height - mq.padding.top - kToolbarHeight;

        final p = AppPalette.of(context);
        final (stageTone, stageFilled) = connectTone(r.stage);

        return Scaffold(
          appBar: AppBar(
            titleSpacing: 0,
            title: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: [
                PlainRemoteText(r.info.name, maxLines: 1),
                StatusLabel(
                  text: connectStageLabel(r.stage),
                  tone: stageTone,
                  filled: stageFilled,
                  maxLines: 1,
                ),
              ],
            ),
            actions: [
              if (canConnect)
                IconButton(
                  key: const ValueKey('room-connect'),
                  tooltip: '연결',
                  color: p.accent,
                  icon: const Icon(Icons.power_settings_new),
                  onPressed: () => _guard(() => repo.connectRoom(r.roomId)),
                ),
              if (isSsh)
                IconButton(
                  key: const ValueKey('room-logs'),
                  tooltip: '로그 패널 (${r.logLines.length}줄)',
                  icon: Badge(
                    isLabelVisible: r.logLines.isNotEmpty,
                    label: Text('${r.logLines.length}'),
                    child: const Icon(Icons.subject),
                  ),
                  onPressed: () => Navigator.of(context).push(
                    MaterialPageRoute<void>(
                      builder: (_) => LogScreen(
                        listenable: repo,
                        room: () => repo.room(widget.roomId),
                        onStop: () => _guard(() => repo.stopLog(widget.roomId)),
                      ),
                    ),
                  ),
                ),
              const SizedBox(width: Space.x1),
            ],
          ),
          body: Column(
            children: [
              // 상단 고정 영역. 큰 글씨·가로 화면에서도 목록 자리를 남기도록 높이를 제한하고
              // 넘치면 그 안에서만 스크롤한다(항상 화면에 남는다).
              ConstrainedBox(
                constraints: BoxConstraints(maxHeight: bodyHeight * 0.4),
                child: SingleChildScrollView(
                  padding: const EdgeInsets.only(bottom: Space.x2),
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      if (repo.isDevFake) const DevFakeNotice(),
                      if (protectionMissing)
                        const NoticeBanner(
                          key: ValueKey('privacy-missing'),
                          tone: Tone.danger,
                          icon: Icons.screenshot_monitor_outlined,
                          text: '화면 보호 미구현: 이 빌드는 화면 캡처·녹화를 막지 못합니다.',
                        ),
                      if (waiting != null)
                        NoticeBanner(
                          key: const ValueKey('approval-banner'),
                          tone: Tone.accent,
                          icon: Icons.fingerprint,
                          text: waiting.challenge.kind.isConnect
                              ? '연결 승인 요청이 왔습니다'
                              : '실행 승인 요청이 왔습니다',
                          action: TextButton(
                            key: const ValueKey('approval-open'),
                            onPressed: _sheetOpen
                                ? null
                                : () => _openApproval(r, waiting),
                            child: const Text('승인 요청 보기'),
                          ),
                        ),
                      RoomHeader(
                        room: r,
                        remaining: remaining,
                        onParent: () => _query('상위 폴더'),
                        onRefresh: connected && isSsh
                            ? () => _query('현재 위치')
                            : () => _guard(repo.refreshRooms),
                        onDisconnect: () =>
                            _guard(() => repo.disconnectRoom(r.roomId)),
                      ),
                      if (warn)
                        NoticeBanner(
                          key: const ValueKey('expiry-warning'),
                          tone: Tone.warn,
                          icon: Icons.timer_outlined,
                          text:
                              '세션이 곧 끝납니다'
                              '${remaining == null ? '' : ' (남은 시간 ${formatClock(remaining)})'}. '
                              '사용하지 않아 끝나는 경우만 연장되며 최대 60분은 늘어나지 않습니다.',
                          action: TextButton(
                            key: const ValueKey('keepalive'),
                            onPressed: () =>
                                _guard(() => repo.keepAlive(r.roomId)),
                            child: const Text('계속 사용'),
                          ),
                        ),
                      if (r.stage == ConnectStage.hostkeyUnknown)
                        NoticeBanner(
                          key: const ValueKey('hostkey-banner'),
                          tone: Tone.danger,
                          icon: Icons.key_off_outlined,
                          child: PlainRemoteText(
                            'PC가 모르는 호스트 키입니다. PC 관리 화면에서 지문 전체를 대조해 승인한 뒤 '
                            '다시 연결하세요.'
                            '${r.pendingHostKey == null ? '' : '\n${r.pendingHostKey!.algorithm} ${r.pendingHostKey!.fingerprint}'}',
                          ),
                        ),
                      if (r.lastError != null &&
                          r.stage != ConnectStage.hostkeyUnknown)
                        NoticeBanner(
                          tone: Tone.danger,
                          icon: Icons.error_outline,
                          child: PlainRemoteText(errorLabel(r.lastError!)),
                        ),
                    ],
                  ),
                ),
              ),
              Expanded(
                child: entries.isEmpty
                    ? _EmptyRoom(connected: connected, isSsh: isSsh)
                    : JumpToLatestOverlay(
                      jump: _jump,
                      child: ListView.builder(
                        key: const ValueKey('chat-list'),
                        controller: _jump.scroll,
                        reverse: true,
                        padding: const EdgeInsets.fromLTRB(
                          Space.x3,
                          Space.x2,
                          Space.x3,
                          Space.x2,
                        ),
                        itemCount: entries.length,
                        itemBuilder: (context, i) {
                          final entry = entries[i];
                          // 처음 나타나는 항목만(긴 목록에서는 가장 새로운 몇 개만) 등장 효과.
                          final fresh = _appeared[entry] != true && i < Motion.appearMaxItems;
                          _appeared[entry] = true;
                          return Appear(
                            key: ObjectKey(entry),
                            animate: fresh,
                            child: switch (entry) {
                              NoticeEntry n => _NoticeLine(notice: n),
                              CommandEntry e => CommandCard(
                                entry: e,
                                kind: r.info.kind,
                                target: r.info.target,
                                now: now,
                                onCancel: () => _guard(() => repo.cancelCommand(e)),
                                onOpenDir: connected
                                    ? (path) => _query('$path 파일목록 보여줘')
                                    : null,
                                onSuggestion: (s) => _input.text = s,
                              ),
                            },
                          );
                        },
                      ),
                    ),
              ),
              // 하단 고정 영역(비밀번호 입력·입력창)도 높이를 제한한다.
              DecoratedBox(
                decoration: BoxDecoration(
                  color: p.bg,
                  border: Border(top: BorderSide(color: p.border)),
                ),
                child: ConstrainedBox(
                  constraints: BoxConstraints(maxHeight: bodyHeight * 0.5),
                  child: SingleChildScrollView(
                    reverse: true,
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        if (secret != null)
                          Padding(
                            padding: const EdgeInsets.fromLTRB(
                              Space.x3,
                              Space.x3,
                              Space.x3,
                              0,
                            ),
                            child: SecretPromptCard(
                              key: ValueKey(secret.attemptId),
                              repo: repo,
                              prompt: secret,
                            ),
                          ),
                        SafeArea(
                          top: false,
                          child: Padding(
                            padding: const EdgeInsets.fromLTRB(
                              Space.x3,
                              Space.x2,
                              Space.x3,
                              Space.x2,
                            ),
                            child: FocusJump(
                              onFocus: _jump.toLatest,
                              child: CommandInput(
                                controller: _input,
                                kind: r.info.kind,
                                enabled: connected,
                                onRun: _send,
                                favorites: repo.favorites,
                              ),
                            ),
                          ),
                        ),
                      ],
                    ),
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

/// 대화가 비었을 때의 안내.
class _EmptyRoom extends StatelessWidget {
  const _EmptyRoom({required this.connected, required this.isSsh});

  final bool connected;
  final bool isSsh;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    return Center(
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(Space.x6),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            AppAvatar(
              icon: connected ? Icons.chat_bubble_outline : Icons.power_settings_new,
              tone: connected ? Tone.accent : Tone.neutral,
              size: 48,
            ),
            const SizedBox(height: Space.x4),
            Text(
              connected
                  ? (isSsh
                        ? '예: "/home 파일목록 보여줘", "app.log 마지막 100줄 보여줘", "@c ls -al"'
                        : '예: "테이블 목록 보여줘", "orders 구조 보여줘", "@c SELECT …"')
                  : '연결 버튼을 눌러 연결하세요. 비밀번호는 연결할 때마다 묻고 저장하지 않습니다.',
              textAlign: TextAlign.center,
              style: theme.textTheme.bodyMedium?.copyWith(color: p.textMuted),
            ),
          ],
        ),
      ),
    );
  }
}

/// 시스템 알림: 가운데 작은 글자.
class _NoticeLine extends StatelessWidget {
  const _NoticeLine({required this.notice});

  final NoticeEntry notice;

  @override
  Widget build(BuildContext context) {
    final d = notice.detail;
    final p = AppPalette.of(context);
    final text = switch (notice.code) {
      'session.ended' =>
        d != null && EndReason.byWire[d] != null
            ? endReasonLabel(EndReason.byWire[d]!)
            : '세션이 끝났습니다',
      'session.expiring' => '세션이 1분 안에 끝납니다',
      'session.reattached' => '세션에 다시 연결했습니다',
      'session.lost' => '이전 세션이 끝났습니다. 다시 연결하세요',
      'background.disconnected' => '백그라운드 2분이 지나 원격 연결을 끊었습니다. 다시 연결하세요',
      'hostkey.pending' =>
        d == null ? 'PC에서 호스트 키 승인이 필요합니다' : 'PC에서 호스트 키 승인이 필요합니다: $d',
      'secret.sent' =>
        d == null ? '인증 정보 보냄 (저장하지 않음)' : '${secretFieldLabel(d)} 보냄 (저장하지 않음)',
      'secret.error' =>
        d == null ? '인증 정보 처리 실패' : '인증 정보 처리 실패: ${errorLabel(d)}',
      'approval.unsolicited' => '이 기기가 요청하지 않은 승인 요청을 무시했습니다',
      'approval.locked' => '화면이 잠긴 동안 온 승인 요청을 무시했습니다',
      'secret.unsolicited' => '승인하지 않은 연결의 비밀번호 요청을 무시했습니다',
      'stream.gap' => d == null ? '출력·로그 누락 구간이 있습니다' : '출력·로그 누락 구간: 순번 $d',
      _ => d == null ? notice.code : '${notice.code} · $d',
    };
    final warn = const {
      'session.expiring',
      'session.lost',
      'background.disconnected',
      'hostkey.pending',
      'secret.error',
      'stream.gap',
    }.contains(notice.code);
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: Space.x2),
      child: Center(
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: Space.x3, vertical: 5),
          decoration: BoxDecoration(
            color: warn ? p.warnSoft : p.surface,
            borderRadius: BorderRadius.circular(Radii.control),
            border: Border.all(color: warn ? p.softBorder(p.warn) : p.border),
          ),
          child: PlainRemoteText(
            text,
            style: Theme.of(context).textTheme.labelSmall?.copyWith(
              color: warn ? p.warn : p.textMuted,
              height: 1.4,
            ),
          ),
        ),
      ),
    );
  }
}
