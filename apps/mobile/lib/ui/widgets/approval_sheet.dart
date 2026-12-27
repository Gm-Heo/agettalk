/// 승인 시트 (요청서 §4 승인 프로토콜, PROTOCOL §10.3, 설계 §5.1 `approval_sheet`).
///
/// challenge 가 서명에 묶는 값을 **모두** 그린다: 종류, 대상, 프로필(ID·digest), 호스트 키 지문,
/// cwd, keyId, 원문 전체(접지 않고 줄바꿈), 방, 만료.
///
/// - 모든 값은 [RevealedText] 로 그린다: 제어·서식(Cf)·양방향·zero-width·U+2028/2029·tag 문자를
///   지우지 않고 `⟨U+XXXX⟩` 로 보인다(iOS 프롬프트와 같은 규칙). 화면의 글자는 서명할 바이트와
///   1:1 이다.
/// - 승인 버튼은 모든 값이 배치(layout)된 뒤 [kApprovalDwell] 이 지나야 켜진다. 그때
///   [ApprovalPrompt.markShown] 을 부른다.
/// - 내용이 화면보다 길면 "아래에 더 있음" 표시를 보인다.
/// - 시트는 저절로 뜨지 않는다. 방 화면의 "승인 요청 보기"를 눌러야 열린다(손가락 아래에서 갑자기
///   뜬 시트를 실수로 승인하지 않게).
///
/// 승인 → [RoomRepository.approve] (OS 생체·기기 인증 뒤 네이티브가 필드로 서명).
/// 취소·시트 닫기·만료·앱 잠금 → [RoomRepository.decline]. 서명하지 않으므로 아무것도 실행되지
/// 않는다. 연결 승인은 제목·설명이 다르고 호스트 키를 앞에 보여 준다.
library;

import 'dart:async';

import 'package:flutter/material.dart';

import '../../protocol/rooms.dart';
import '../../session/room_models.dart';
import '../../session/room_repository.dart';
import '../privacy.dart';
import '../room_text.dart';
import '../theme.dart';
import 'safe_cli_text.dart';
import 'ui_kit.dart';

/// 모든 값이 배치된 뒤 승인 버튼이 켜지기까지의 최소 시간.
const Duration kApprovalDwell = Duration(seconds: 1);

/// 시트 경로 [route] 만 닫는다. 위에 다른 경로(대화 상자 등)가 있을 때 `pop` 은 맨 위 경로를 닫아
/// 버리므로, 그때는 [NavigatorState.removeRoute] 로 이 경로만 없앤다(시트를 띄운 쪽은 [result] 를
/// 받는다). 이미 닫히는 중이면 아무것도 하지 않는다.
void closeSheetRoute(BuildContext context, ModalRoute<Object?>? route, bool result) {
  if (route == null) {
    Navigator.of(context).pop(result);
    return;
  }
  if (!route.isActive) return;
  final nav = route.navigator ?? Navigator.of(context);
  if (route.isCurrent) {
    nav.pop(result);
  } else {
    nav.removeRoute(route, result);
  }
}

/// 시트를 띄우고 닫힐 때까지 기다린다. 승인하지 않고 닫히면 거절한다.
Future<void> showApprovalSheet(
  BuildContext context, {
  required RoomRepository repo,
  required ApprovalPrompt prompt,
  required String roomName,
}) async {
  final approved = await showModalBottomSheet<bool>(
    context: context,
    isScrollControlled: true,
    useSafeArea: true,
    showDragHandle: true,
    builder: (_) => ApprovalSheet(repo: repo, prompt: prompt, roomName: roomName),
  );
  if (approved != true) repo.decline(prompt);
}

class ApprovalSheet extends StatefulWidget {
  const ApprovalSheet({
    super.key,
    required this.repo,
    required this.prompt,
    required this.roomName,
  });

  final RoomRepository repo;
  final ApprovalPrompt prompt;
  final String roomName;

  @override
  State<ApprovalSheet> createState() => _ApprovalSheetState();
}

class _ApprovalSheetState extends State<ApprovalSheet> {
  final GlobalKey _contentKey = GlobalKey();
  Timer? _tick;
  Timer? _dwell;
  AppLock? _lock;

  /// 이 시트의 경로(닫을 때 이것만 없앤다).
  ModalRoute<Object?>? _route;
  ScrollController? _scroll;
  bool _closing = false;
  bool _ready = false;
  bool _moreBelow = false;

  Duration get _left {
    final age = widget.repo.monotonicNow() - widget.prompt.receivedAt;
    final left = RoomLimits.challengeTtl - age;
    return left.isNegative ? Duration.zero : left;
  }

  @override
  void initState() {
    super.initState();
    PrivacyChannel.retainSecure();
    widget.repo.addListener(_onRepo);
    WidgetsBinding.instance.addPostFrameCallback((_) => _afterLayout());
    _tick = Timer.periodic(const Duration(milliseconds: 500), (_) {
      if (!mounted) return;
      if (_left == Duration.zero) {
        _close(false); // 만료: 서명하지 않는다.
      } else {
        setState(() {});
        _updateMore();
      }
    });
  }

  /// 모든 바인딩 값을 담은 내용이 배치되었는지 확인한 뒤 머무름 시간을 잰다.
  void _afterLayout() {
    if (!mounted) return;
    final box = _contentKey.currentContext?.findRenderObject();
    if (box is! RenderBox || !box.hasSize) {
      WidgetsBinding.instance.addPostFrameCallback((_) => _afterLayout());
      return;
    }
    widget.prompt.markShown();
    _updateMore();
    _dwell = Timer(kApprovalDwell, () {
      if (mounted) setState(() => _ready = true);
    });
  }

  void _updateMore() {
    final s = _scroll;
    if (!mounted || s == null || !s.hasClients) return;
    final more = s.position.extentAfter > 1;
    if (more != _moreBelow) setState(() => _moreBelow = more);
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    _route ??= ModalRoute.of(context);
    final lock = AppLockScope.maybeOf(context);
    if (!identical(lock, _lock)) {
      _lock?.removeListener(_onLock);
      _lock = lock?..addListener(_onLock);
    }
  }

  void _onLock() {
    if (_lock?.locked ?? false) _close(false);
  }

  /// 이 요청이 더는 기다리지 않으면(백그라운드에서 거절됨, 만료, 무효) 시트를 닫는다. 30분 유예
  /// 안에 돌아오면 화면 잠금은 없지만, 백그라운드로 갈 때 이미 거절된 요청이다.
  void _onRepo() {
    if (widget.prompt.state != ApprovalPromptState.waiting) _close(false);
  }

  void _close(bool approved) {
    if (_closing || !mounted) return;
    _closing = true;
    closeSheetRoute(context, _route, approved);
  }

  @override
  void dispose() {
    _tick?.cancel();
    _dwell?.cancel();
    _lock?.removeListener(_onLock);
    widget.repo.removeListener(_onRepo);
    PrivacyChannel.releaseSecure();
    super.dispose();
  }

  Future<void> _approve() async {
    if (_closing || !_ready) return;
    // 시트를 닫은 뒤 서명한다(OS 프롬프트가 시트 위에 뜬다). 결과는 방 화면이 보여 준다.
    _close(true);
    try {
      await widget.repo.approve(widget.prompt);
    } on Object catch (_) {
      // 이미 응답했거나 무효: 서명하지 않았다.
    }
  }

  @override
  Widget build(BuildContext context) {
    final c = widget.prompt.challenge;
    final theme = Theme.of(context);
    final p = AppPalette.of(context);
    final mono = AppFonts.monoStyle(fontSize: 13, color: p.text, height: 1.45);
    // 대상과 명령을 가장 크게 (ui-style.md "승인 요청은 하단 시트, 대상과 명령을 가장 크게").
    final targetStyle = AppFonts.monoStyle(
      fontSize: 19,
      fontWeight: FontWeight.w700,
      color: p.text,
      height: 1.35,
    );
    final commandStyle = AppFonts.monoStyle(fontSize: 15.5, color: p.text, height: 1.5);
    final isConnect = c.kind.isConnect;
    final title = switch (c.kind) {
      ChallengeKind.sshConnect => 'SSH 연결 승인',
      ChallengeKind.dbConnect => 'DB 연결 승인',
      ChallengeKind.sshExec => '명령 실행 승인',
      ChallengeKind.dbQuery => 'SQL 실행 승인',
      ChallengeKind.dbExport => 'DB 내보내기 승인 (가리지 않은 결과)',
      // AI 방 승인 화면은 S11(interaction_card). 이 시트로 오지 않지만 종류는 빠짐없이 둔다.
      ChallengeKind.aiApprove => 'AI CLI 응답 승인',
      // AI Talk 작업·스케줄 승인은 talk_orch_widgets.dart 의 시트로 간다(이 시트로 오지 않음).
      ChallengeKind.delegationApprove => '위임 작업 승인',
      ChallengeKind.scheduleApprove => '스케줄 등록 승인',
      ChallengeKind.agentConfirm => '에이전트 확인 요청 답',
      // 저장된 로그인 사용 승인(§13.9): 게이트가 꺼져 있어 이 시트로 오지 않는다.
      ChallengeKind.browserCredential => '저장된 로그인 사용 승인',
    };
    final left = _left;
    final urgent = left.inSeconds <= 10;
    final busy = widget.prompt.state != ApprovalPromptState.waiting;

    Widget field(String label, Widget value, {Key? key, bool boxed = false}) => Padding(
      key: key,
      padding: const EdgeInsets.only(bottom: Space.x3),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(label, style: theme.textTheme.labelMedium),
          const SizedBox(height: Space.x1),
          if (boxed)
            Container(
              padding: const EdgeInsets.all(Space.x3),
              decoration: BoxDecoration(
                color: p.code,
                borderRadius: BorderRadius.circular(Radii.control),
                border: Border.all(color: p.border),
              ),
              child: value,
            )
          else
            value,
        ],
      ),
    );

    final hostKey = field(
      '호스트 키 지문',
      c.hostKey == null
          ? Text('없음 (터널 없는 DB 연결)', style: theme.textTheme.bodyMedium)
          : RevealedText(c.hostKey!, style: mono),
      key: const ValueKey('approval-hostkey'),
      boxed: isConnect && c.hostKey != null,
    );

    // L3: 키 연결이면 키 이름과 공개키 지문을 함께 보여 준다(서명에 묶인 값 그대로).
    final sshKey = c.keyId == null
        ? null
        : field(
            'SSH 키 · 공개키 지문',
            Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                RevealedText(c.keyId!, style: mono),
                if (c.keyFingerprint != null) RevealedText(c.keyFingerprint!, style: mono),
              ],
            ),
            key: const ValueKey('approval-keyid'),
            boxed: isConnect,
          );

    return DraggableScrollableSheet(
      expand: false,
      initialChildSize: 0.9,
      minChildSize: 0.5,
      maxChildSize: 1,
      builder: (context, scroll) {
        _scroll = scroll;
        return Column(
          children: [
            Expanded(
              child: NotificationListener<ScrollNotification>(
                onNotification: (_) {
                  _updateMore();
                  return false;
                },
                // 모든 값을 한 번에 배치한다(지연 생성 목록을 쓰지 않는다).
                child: SingleChildScrollView(
                  controller: scroll,
                  padding: const EdgeInsets.fromLTRB(Space.x5, 0, Space.x5, Space.x2),
                  child: Column(
                    key: _contentKey,
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      Row(
                        children: [
                          AppAvatar(
                            icon: Icons.fingerprint,
                            tone: Tone.accent,
                            size: 40,
                          ),
                          const SizedBox(width: Space.x3),
                          Expanded(
                            child: Text(title, style: theme.textTheme.titleLarge),
                          ),
                        ],
                      ),
                      const SizedBox(height: Space.x3),
                      Text(
                        isConnect
                            ? '이 서버에 연결하려면 승인하세요. 호스트 키가 PC에 등록한 서버와 같은지 확인하세요. '
                                  '승인한 뒤 비밀번호를 따로 묻습니다.'
                            : '아래 원문 그대로 이 대상에서 실행됩니다. 원문 전체를 확인하세요. '
                                  '보이지 않는 문자는 ⟨U+XXXX⟩ 로, 줄바꿈은 ↵ 로 표시합니다.',
                        style: theme.textTheme.bodyMedium?.copyWith(color: p.textMuted),
                      ),
                      const SizedBox(height: Space.x3),
                      Semantics(
                        liveRegion: false,
                        label: '남은 승인 시간 ${left.inSeconds}초',
                        child: Container(
                          key: const ValueKey('approval-expiry'),
                          padding: const EdgeInsets.symmetric(
                            horizontal: Space.x3,
                            vertical: Space.x2,
                          ),
                          decoration: BoxDecoration(
                            color: urgent ? p.dangerSoft : p.surfaceAlt,
                            borderRadius: BorderRadius.circular(Radii.control),
                            border: Border.all(
                              color: urgent ? p.softBorder(p.danger) : p.border,
                            ),
                          ),
                          child: Row(
                            children: [
                              Icon(
                                Icons.timer_outlined,
                                size: 18,
                                color: urgent ? p.danger : p.textMuted,
                              ),
                              const SizedBox(width: Space.x2),
                              Expanded(
                                child: Text(
                                  '만료까지 ${left.inSeconds}초 (${c.expiresAt}) · 시간이 지나면 실행되지 않습니다',
                                  style: theme.textTheme.bodySmall?.copyWith(
                                    color: urgent ? p.danger : p.text,
                                  ),
                                ),
                              ),
                            ],
                          ),
                        ),
                      ),
                      const SizedBox(height: Space.x5),
                      field(
                        '대상',
                        RevealedText(c.target, style: targetStyle),
                        key: const ValueKey('approval-target'),
                      ),
                      if (!isConnect)
                        field(
                          c.kind.isDb ? 'SQL 원문 (전체)' : '명령 원문 (전체)',
                          RevealedText(
                            c.text,
                            key: const ValueKey('approval-text'),
                            style: commandStyle,
                          ),
                          boxed: true,
                        ),
                      if (isConnect) hostKey,
                      if (isConnect && sshKey != null) sshKey,
                      field(
                        '작업 경로 (cwd)',
                        c.cwd.isEmpty
                            ? Text(c.kind.isDb ? '없음 (DB)' : '없음', style: mono)
                            : RevealedText(c.cwd, style: mono),
                        key: const ValueKey('approval-cwd'),
                      ),
                      Divider(height: Space.x5, color: p.border),
                      field(
                        '방',
                        RevealedText(
                          '${widget.roomName} (${c.roomId})',
                          style: theme.textTheme.bodyMedium,
                        ),
                        key: const ValueKey('approval-room'),
                      ),
                      field(
                        '프로필',
                        RevealedText(
                          '${c.profileId} · ${c.profileDigest}',
                          style: mono,
                        ),
                        key: const ValueKey('approval-profile'),
                      ),
                      if (!isConnect) hostKey,
                      if (!isConnect && sshKey != null) sshKey,
                      Text(
                        '세션 ${c.sessionId} · 세대 ${c.generation} · 요청 ${c.requestId}',
                        style: theme.textTheme.bodySmall,
                      ),
                    ],
                  ),
                ),
              ),
            ),
            if (_moreBelow)
              Container(
                key: const ValueKey('approval-more'),
                width: double.infinity,
                decoration: BoxDecoration(
                  color: p.warnSoft,
                  border: Border(top: BorderSide(color: p.softBorder(p.warn))),
                ),
                padding: const EdgeInsets.symmetric(horizontal: Space.x5, vertical: 6),
                child: Text(
                  '▼ 아래에 더 있음 — 끝까지 스크롤해 확인하세요',
                  style: theme.textTheme.bodySmall?.copyWith(
                    color: p.warn,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ),
            DecoratedBox(
              decoration: BoxDecoration(
                border: Border(top: BorderSide(color: p.border)),
              ),
              child: SafeArea(
                top: false,
                child: Padding(
                  padding: const EdgeInsets.fromLTRB(Space.x4, Space.x3, Space.x4, Space.x3),
                  child: Row(
                    children: [
                      Expanded(
                        child: OutlinedButton(
                          key: const ValueKey('approval-decline'),
                          onPressed: () => _close(false),
                          child: const Text('취소 (실행 안 함)', textAlign: TextAlign.center),
                        ),
                      ),
                      const SizedBox(width: Space.x2),
                      Expanded(
                        child: FilledButton.icon(
                          key: const ValueKey('approval-approve'),
                          onPressed: !_ready || busy || left == Duration.zero
                              ? null
                              : _approve,
                          icon: const Icon(Icons.fingerprint),
                          label: Text(
                            _ready ? '승인 (생체·기기 인증)' : '내용 확인 중…',
                            textAlign: TextAlign.center,
                          ),
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ),
          ],
        );
      },
    );
  }
}

/// 방 화면의 승인 상태 한 줄 (시트가 닫힌 뒤 결과).
String approvalStateLabel(ApprovalPromptState s, String? error) => switch (s) {
  ApprovalPromptState.waiting => '승인 대기',
  ApprovalPromptState.signing => '기기 인증 중',
  ApprovalPromptState.sent => '승인 보냄',
  ApprovalPromptState.declined => '취소함 (실행 안 됨)',
  ApprovalPromptState.expired => '승인 시간 만료 (실행 안 됨)',
  ApprovalPromptState.failed =>
    '승인 실패${error == null ? '' : ': ${errorLabel(error)}'} (실행 안 됨)',
  ApprovalPromptState.voided => '무효 (실행 안 됨)',
};
