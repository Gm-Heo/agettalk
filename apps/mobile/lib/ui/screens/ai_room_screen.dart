/// AI CLI 방 화면 (S11, 설계 ai-cli-rooms §7·§8, PROTOCOL.md §11).
///
/// - 채팅 형식: CLI 출력은 왼쪽 카드(기본 고정폭 일반 텍스트, 메시지마다 "Markdown으로 보기"),
///   내 메시지는 오른쪽 흰 말풍선. 진행 중(delta) 출력은 커서(▍)로 표시하고 최종본이 오면 바뀐다.
/// - 상단 얇은 바: 방 이름, 단계(점 모양+글자), 실행 프로필 이름, **"작업 폴더 지정 · 격리 아님"
///   배지(항상)**, 셸 배지, 입력 권한(lease) 표시와 가져오기.
/// - 입력이 잠겼거나(이유 표시) 연결이 끊기면 보내지 않고 **초안으로 둔다**. 자동으로 보내지 않는다.
/// - 비밀 입력: [SecretInput] 규칙 그대로(`message.send{secret:true}`), 화면·기록에 값을 남기지 않는다.
/// - 원격 텍스트로 위젯 key·명령·화면 이동을 만들지 않는다. 로그를 남기지 않는다.
/// - 열려 있는 동안 화면 보호를 요청한다(SSH·DB 방과 같다, [PrivacyChannel]).
/// - 높이 배분은 실제 가용 높이(`LayoutBuilder`, AppBar·키보드 제외)로 정한다. 키보드가 열리면
///   터미널 보기와 상단 부가 정보를 접고 꼭 필요한 배지(격리 아님·셸·긴급 차단)만 한 줄로 남겨 입력창이
///   늘 보이게 한다. 가로 모드는 좌우 SafeArea 를 둔다.
library;

import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/material.dart';

import '../../protocol/ai_rooms.dart';
import '../../session/ai_room_model.dart';
import '../../session/ai_rooms_controller.dart';
import '../../session/pending_reply.dart';
import '../../session/room_repository.dart';
import '../../session/secret_input.dart';
import '../ai_text.dart';
import '../privacy.dart';
import '../room_text.dart' show formatBytes;
import '../theme.dart';
import '../widgets/chat_meta.dart';
import '../widgets/delivery_chip.dart';
import '../widgets/dev_fake_banner.dart';
import '../widgets/interaction_card.dart';
import '../widgets/interaction_dock.dart';
import '../widgets/jump_to_latest.dart';
import '../widgets/key_bar.dart';
import '../widgets/safe_cli_text.dart';
import '../widgets/reply_markdown.dart';
import '../widgets/talk_widgets.dart' show PendingReplyBubble;
import '../widgets/terminal_screen_view.dart';
import '../widgets/ui_kit.dart';

/// 입력을 지금 보낼 수 없는 이유(고정 문구). null 이면 보낼 수 있다.
String? aiInputLockReason(
  AiRoom r, {
  required bool online,
  required bool appLocked,
  DateTime? now,
}) {
  final s = r.state;
  if (!online) return '연결 끊김';
  if (appLocked) return '화면 잠김';
  if (s.emergency) return 'PC에서 긴급 차단 중 (CLI는 계속 실행됨)';
  if (r.historyBlocked) return '기록 저장 문제 (다음 시작까지)';
  switch (s.phase) {
    case AiPhase.validating || AiPhase.starting:
      return 'CLI 시작 중';
    case AiPhase.awaitingReady:
      return '시작 확인 전';
    case AiPhase.ended || AiPhase.interrupted || AiPhase.failed:
      return 'CLI가 실행 중이 아님';
    case AiPhase.active:
      break;
  }
  if (s.inputLocked) return '입력 막힘 (CLI가 읽지 않음 또는 종료 중)';
  if (aiLeaseHeldByOther(s.lease, now ?? DateTime.now())) return '다른 기기가 입력 권한을 가짐';
  return null;
}

/// 내 메시지에 "같은 요청으로 상태 확인" 버튼을 보일지. 연결이 끊겨 결과를 모르고, 서버가 아직
/// 받았다고 알린 적이 없으며(messageId·seq 없음), 값이 화면에 있는(비밀 아님) 내 메시지일 때만.
/// [AiRoomsController.retrySame] 이 거절할 경우에는 버튼을 보이지 않는다.
bool aiCanRetrySame(AiUserItem item, {required bool online, required bool appLocked}) =>
    online &&
    !appLocked &&
    item.mine &&
    !item.secret &&
    item.text != null &&
    item.linkLost &&
    item.messageId == null &&
    item.seq == null;

/// 보내지 못한 내 메시지에 "초안으로 다시 쓰기"를 보일지 (H3 재시도 규칙). 결과가 `failed`(쓰이지
/// 않음이 확실) 또는 `delivery_unknown`(쓰였을 수 있음)인, 값이 화면에 있는 내 메시지일 때만. 누르면
/// 글을 입력창에 **초안으로** 옮길 뿐이며 보내지 않는다(자동 재전송 없음). `delivery_unknown` 은
/// 이미 CLI 에 들어갔을 수 있으므로 화면이 먼저 확인을 받는다.
bool aiCanRedraft(AiUserItem item) =>
    item.mine &&
    !item.secret &&
    item.text != null &&
    (item.shownState == AiDelivery.failed ||
        item.shownState == AiDelivery.deliveryUnknown);

/// "Bridge 기록 지우기"를 고를 수 있는지: 연결됨, 잠기지 않음, CLI 가 실행 중이 아님(서버도 거절한다),
/// 진행 중인 지우기 없음.
bool aiCanClearHistory(AiRoom r, {required bool online, required bool appLocked}) =>
    online &&
    !appLocked &&
    r.clearRequestId == null &&
    const {AiPhase.ended, AiPhase.interrupted, AiPhase.failed}.contains(r.state.phase);

/// 다른 기기가 지금 입력 권한을 가졌다(만료 시각이 지났으면 아니다).
bool aiLeaseHeldByOther(AiLease l, DateTime now) {
  if (l.mine) return false;
  final exp = l.expiresAt;
  if (exp != null && !exp.isAfter(now)) return false;
  return l.holderName != null || exp != null;
}

/// "이어서 시작"(`room.start{resume:true}`) 버튼을 보일지. 방이 끝났거나(`ended`) Bridge 재시작으로
/// 멈췄을(`interrupted`) 때만, 그리고 프로필이 `resume` 을 지원한다고 **확인됐을** 때만
/// ([profileResume] == true; 프로필 정보를 못 구했으면 null → 숨김).
bool aiCanResume(AiPhase phase, bool? profileResume) =>
    (phase == AiPhase.ended || phase == AiPhase.interrupted) && profileResume == true;

/// 내 메시지에 "재시도"(새 보내기)를 보일지: 실패·전달 불명인 내 메시지이고 아직 다시 보내지 않음.
/// 비밀이면 버튼 대신 "다시 입력해 주세요"를 보인다(값이 없다).
bool aiLostMessage(AiUserItem item) =>
    item.mine &&
    (item.shownState == AiDelivery.failed || item.shownState == AiDelivery.deliveryUnknown);

/// 출력 블록을 복사할 글: 원문 그대로(Markdown 원문). 가린 출력·빈 출력은 null(복사 메뉴 없음).
String? aiOutputCopyText(AiOutputItem o) =>
    o.masked || o.text.trim().isEmpty ? null : o.text;

/// "전체 대화 복사": 지금 이 기기에 있는 대화를 `[HH:mm] 이름: 텍스트` 줄로. 비밀 입력·가린 출력·
/// 카드·안내는 넣지 않는다.
String aiTranscript(AiRoom r) {
  final out = StringBuffer();
  for (final i in r.items) {
    final String who;
    final String? text;
    switch (i) {
      case AiUserItem u:
        who = u.mine ? '나' : '다른 기기';
        text = u.secret ? null : u.text;
      case AiOutputItem o:
        who = 'CLI';
        text = aiOutputCopyText(o);
      default:
        continue;
    }
    if (text == null || text.trim().isEmpty) continue;
    final at = i.at;
    if (out.isNotEmpty) out.writeln();
    out.write('${at == null ? '' : '[${chatClock(at)}] '}$who: $text');
  }
  return out.toString();
}

/// 타임라인의 날짜 구분선 자리.
class _DayMark {
  const _DayMark(this.day);
  final DateTime day;
}

class AiRoomScreen extends StatefulWidget {
  const AiRoomScreen({super.key, required this.repo, required this.roomId});

  final RoomRepository repo;
  final String roomId;

  @override
  State<AiRoomScreen> createState() => _AiRoomScreenState();
}

class _AiRoomScreenState extends State<AiRoomScreen> {
  final _input = TextEditingController();
  final SecretInputGroup _secrets = SecretInputGroup(const ['ai']);
  bool _secretMode = false;
  AppLock? _lock;

  /// 처음 한 번만 등장 효과.
  final _appeared = Expando<bool>('appeared');

  /// 출력 블록마다 사용자가 고른 보기(없으면 [replyRendersMarkdown]: 깨끗한 답만 Markdown).
  final _markdown = Expando<bool>('markdown');

  /// 사용자가 닫은 실패 카드(같은 객체).
  final Set<AiApprovalCard> _dismissed = Set.identity();

  /// 타임라인 스크롤과 "최신으로" 버튼.
  final _jump = TimelineJump();

  RoomRepository get repo => widget.repo;
  AiRoomsController get ai => repo.ai;
  SecretInput get _secret => _secrets.inputs['ai']!;

  @override
  void initState() {
    super.initState();
    PrivacyChannel.retainSecure();
    // H6: 이 방의 초안을 이어서 쓴다. 바뀔 때마다 모델에 둔다(보내지는 않는다).
    final draft = ai.room(widget.roomId)?.draft ?? '';
    if (draft.isNotEmpty) _input.text = draft;
    _input.addListener(_keepDraft);
  }

  void _keepDraft() {
    ai.room(widget.roomId)?.draft = _input.text;
  }

  /// 보내지 못한 글을 입력창에 초안으로 옮긴다. 보내지 않는다. `delivery_unknown` 은 이미 CLI 에
  /// 들어갔을 수 있으므로 먼저 확인을 받는다.
  Future<void> _redraft(AiUserItem item) async {
    final text = item.text;
    if (text == null) return;
    if (item.shownState == AiDelivery.deliveryUnknown) {
      final ok = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: const Text('초안으로 다시 쓰기'),
          content: const Text(
            '이 메시지는 전달 여부를 모릅니다. 이미 CLI에 들어가 실행됐을 수 있습니다. '
            '글을 입력창에 초안으로 옮기며, 보내기를 누르기 전에는 보내지 않습니다.',
          ),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('취소')),
            FilledButton(
              key: const ValueKey('ai-redraft-confirm'),
              onPressed: () => Navigator.pop(ctx, true),
              child: const Text('초안으로 옮기기'),
            ),
          ],
        ),
      );
      if (ok != true || !mounted) return;
    }
    setState(() {
      _secretMode = false;
      _input.value = TextEditingValue(
        text: text,
        selection: TextSelection.collapsed(offset: text.length),
      );
    });
    _snack('초안으로 옮겼습니다. 보내기를 눌러야 보냅니다.');
  }

  /// "재시도": 같은 글을 새 보내기로 다시 보낸다. `delivery_unknown` 은 이미 CLI 에 들어갔을 수
  /// 있으므로 먼저 묻는다.
  Future<void> _resend(AiRoom r, AiUserItem item) async {
    if (item.shownState == AiDelivery.deliveryUnknown) {
      if (!await confirmResendUnknown(context) || !mounted) return;
    }
    final why = _reason(r);
    if (why != null) {
      _snack('보내지 않았습니다 ($why).');
      return;
    }
    _guard(() => ai.resend(item), '다시 보내지 못했습니다');
    _jump.toLatest();
  }

  /// H5: 이 기기 메모리의 대화 내용만 지운다(Bridge 기록은 남음).
  Future<void> _clearLocal(AiRoom r) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('이 기기에서 대화 지우기'),
        content: const Text(
          '이 휴대폰 메모리에 있는 이 방의 대화 내용을 지웁니다. Bridge의 기록은 남으며 '
          '"이전 기록 불러오기"로 다시 볼 수 있습니다. 입력창의 초안은 남습니다.',
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('취소')),
          FilledButton(
            key: const ValueKey('ai-clear-local-confirm'),
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('지우기'),
          ),
        ],
      ),
    );
    if (ok != true) return;
    _guard(() => ai.clearLocal(roomId: r.roomId));
  }

  /// H3: Bridge 에 저장된 이 방의 기록을 지운다. 되돌릴 수 없으므로 확인 단어를 입력받는다.
  Future<void> _clearHistory(AiRoom r) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => const _ClearHistoryDialog(),
    );
    if (ok != true) return;
    _guard(() => ai.clearHistory(r.roomId), '지금은 기록을 지울 수 없습니다');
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

  /// 잠기면 초안과 비밀 입력을 지운다(글에 비밀이 들어갈 수 있다).
  void _onLock() {
    if (_lock?.locked ?? false) {
      _input.value = TextEditingValue.empty;
      _secrets.clearAll();
    }
  }

  /// 기다림이 "응답이 없습니다"로 바뀔 때 다시 그린다.
  Timer? _replyTimeout;

  void _armReplyTimeout(PendingReply? w, Duration now) {
    _replyTimeout?.cancel();
    _replyTimeout = null;
    final left = w?.remaining(now);
    if (left == null) return;
    _replyTimeout = Timer(left, () {
      if (mounted) setState(() {});
    });
  }

  @override
  void dispose() {
    _replyTimeout?.cancel();
    _lock?.removeListener(_onLock);
    _input.removeListener(_keepDraft);
    _input.dispose();
    _jump.dispose();
    _secrets.dispose();
    PrivacyChannel.releaseSecure();
    super.dispose();
  }

  void _snack(String text) {
    if (!mounted) return;
    ScaffoldMessenger.maybeOf(context)?.showSnackBar(SnackBar(content: Text(text)));
  }

  void _guard(void Function() action, [String fail = '지금은 할 수 없습니다']) {
    try {
      action();
    } on Object catch (_) {
      _snack(fail);
    }
    if (mounted) setState(() {});
  }

  /// 방 화면이 끝난 방을 처음 보였을 때 프로필 목록을 한 번 요청했다(실패해도 다시 묻지 않는다).
  bool _resumeAsked = false;

  void _askResume() {
    if (_resumeAsked) return;
    _resumeAsked = true;
    unawaited(
      Future<void>.microtask(() async {
        try {
          await repo.listExecProfiles();
        } on Object catch (_) {
          // 프로필 정보를 못 구하면 "이어서 시작"은 숨긴다.
        }
        if (mounted) setState(() {});
      }),
    );
  }

  bool get _appLocked => AppLockScope.maybeOf(context)?.locked ?? false;

  String? _reason(AiRoom r) => aiInputLockReason(r, online: ai.online, appLocked: _appLocked);

  void _send(AiRoom r) {
    final text = _input.text;
    if (text.trim().isEmpty) return;
    final why = _reason(r);
    if (why != null) {
      // 보내지 않는다. 글은 입력창에 초안으로 남고 나중에도 저절로 보내지 않는다.
      _snack('보내지 않았습니다 ($why). 쓴 글은 초안으로 남겨 두었습니다.');
      setState(() {});
      return;
    }
    try {
      ai.sendMessage(r.roomId, text);
      _input.clear();
      _jump.toLatest();
    } on Object catch (_) {
      _snack('보내지 못했습니다 (연결·길이 확인). 쓴 글은 초안으로 남겨 두었습니다.');
    }
    setState(() {});
  }

  void _sendSecret(AiRoom r) {
    if (_secret.isEmpty) return;
    final why = _reason(r);
    if (why != null) {
      // 비밀은 초안으로 남기지 않는다.
      _secret.clear();
      _snack('보내지 않았습니다 ($why). 비밀 입력은 남기지 않고 지웠습니다.');
      setState(() {});
      return;
    }
    try {
      ai.sendSecret(r.roomId, _secret); // 성공·실패와 상관없이 비운다.
      _jump.toLatest();
    } on Object catch (_) {
      _secret.clear();
      _snack('비밀 입력을 보내지 못했습니다. 값은 지웠습니다.');
    }
    setState(() {});
  }

  Future<void> _takeover(AiRoom r) async {
    final name = r.state.lease.holderName;
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('입력 권한 가져오기'),
        content: PlainRemoteText(
          '${name == null ? '다른 기기' : '"$name" 기기'}가 가진 입력 권한을 이 기기로 가져옵니다. '
          '그 기기가 보내고 아직 쓰지 않은 입력은 취소됩니다.',
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('취소')),
          FilledButton(
            key: const ValueKey('ai-takeover-confirm'),
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('가져오기'),
          ),
        ],
      ),
    );
    if (ok != true) return;
    _guard(() => ai.acquireLease(r.roomId, takeover: true));
  }

  Future<void> _stop(AiRoom r) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) {
        final p = AppPalette.of(ctx);
        return AlertDialog(
          title: const Text('CLI 종료'),
          content: const Text('이 방의 CLI 프로세스를 끝냅니다. 다시 시작은 따로 눌러야 합니다.'),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('취소')),
            FilledButton(
              key: const ValueKey('ai-stop-confirm'),
              style: FilledButton.styleFrom(
                backgroundColor: p.danger,
                foregroundColor: p.isDark ? p.bg : Colors.white,
              ),
              onPressed: () => Navigator.pop(ctx, true),
              child: const Text('종료'),
            ),
          ],
        );
      },
    );
    if (ok != true) return;
    _guard(() => ai.stop(r.roomId));
  }

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: Listenable.merge([repo, PrivacyChannel.missing]),
      builder: (context, _) {
        final r = ai.room(widget.roomId);
        if (r == null) {
          return Scaffold(
            appBar: AppBar(),
            body: const Center(child: Text('방이 없습니다 (삭제되었거나 목록에 없음)')),
          );
        }
        final s = r.state;
        final p = AppPalette.of(context);
        final (tone, filled) = aiPhaseTone(s.phase);
        final why = _reason(r);
        final online = ai.online;
        final keysOn = why == null && s.lease.mine;
        // 키보드가 열렸다: 터미널 보기·상단 부가 정보를 접어 입력창이 언제나 보이게 한다.
        final keyboardOpen = MediaQuery.viewInsetsOf(context).bottom > 0;
        // 감지 카드는 타임라인에 넣지 않고 입력창 위 고정 패널([InteractionDock])에 보인다.
        final chrono = [
          for (final i in r.items)
            if (i is! AiApprovalCard) i,
        ];
        _jump.observeNewest(chrono.isEmpty ? null : chrono.last);
        // 새 것부터(목록이 뒤집혀 있다). 날이 바뀌는 자리마다 그 항목 위에 날짜 구분선([_DayMark]).
        final days = chatDayBreaks([for (final i in chrono) i.at]);
        final items = <Object>[
          for (var k = chrono.length - 1; k >= 0; k--) ...[
            chrono[k],
            if (days[k] case final d?) _DayMark(d),
          ],
        ];
        final allCards = r.cards.toList();
        final dockCards = [
          for (final (i, c) in allCards.indexed)
            if (aiCardVisible(c, dismissed: _dismissed.contains(c), replaced: i < allCards.length - 1)) c,
        ];
        final hasOlderRow = r.hasOlder || r.pageRequestId != null;
        // 답 기다림 말풍선(타임라인 맨 아래): 감지 카드가 떠 있거나(입력창 위 카드가 대신한다) 출력이
        // delta 로 자라는 중이면 점을 숨긴다. 답 없이 끝났으면 그 자리의 한 줄.
        final wait = r.pendingReply;
        final now = repo.monotonicNow();
        final showWait = wait != null &&
            (wait.endAt(now) != null || (dockCards.isEmpty && r.openDelta == null));
        _armReplyTimeout(showWait ? wait : null, now);
        final lead = showWait ? 1 : 0;
        final ended =const {AiPhase.ended, AiPhase.interrupted, AiPhase.failed}.contains(s.phase);
        final resumeInfo = repo.execProfileResume(s.profileId);
        if ((s.phase == AiPhase.ended || s.phase == AiPhase.interrupted) && resumeInfo == null && online) {
          _askResume();
        }
        final canResume = aiCanResume(s.phase, resumeInfo);
        final running = const {
          AiPhase.validating,
          AiPhase.starting,
          AiPhase.awaitingReady,
          AiPhase.active,
        }.contains(s.phase);
        final protectionMissing = PrivacyChannel.missing.value.isNotEmpty;
        final canText = why == null;

        return Scaffold(
          appBar: AppBar(
            titleSpacing: 0,
            toolbarHeight: 52,
            title: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              mainAxisSize: MainAxisSize.min,
              children: [
                PlainRemoteText(s.name, maxLines: 1),
                StatusLabel(
                  text: aiPhaseLabel(s.phase),
                  textKey: const ValueKey('ai-phase'),
                  tone: tone,
                  filled: filled,
                  maxLines: 1,
                ),
              ],
            ),
            actions: [
              if (running)
                IconButton(
                  key: const ValueKey('ai-stop'),
                  tooltip: 'CLI 종료',
                  icon: const Icon(Icons.stop_circle_outlined),
                  onPressed: online ? () => _stop(r) : null,
                ),
              PopupMenuButton<String>(
                key: const ValueKey('ai-room-menu'),
                tooltip: '대화 기록',
                icon: const Icon(Icons.more_vert),
                onSelected: (v) {
                  if (v == 'copy-all') unawaited(copyChatText(context, aiTranscript(r)));
                  if (v == 'local') unawaited(_clearLocal(r));
                  if (v == 'history') unawaited(_clearHistory(r));
                },
                itemBuilder: (ctx) => [
                  PopupMenuItem(
                    key: const ValueKey('ai-copy-all'),
                    value: 'copy-all',
                    enabled: !_appLocked && aiTranscript(r).isNotEmpty,
                    child: const Text('전체 대화 복사'),
                  ),
                  const PopupMenuItem(
                    key: ValueKey('ai-clear-local'),
                    value: 'local',
                    child: Text('이 기기에서 대화 지우기'),
                  ),
                  PopupMenuItem(
                    key: const ValueKey('ai-clear-history'),
                    value: 'history',
                    enabled: aiCanClearHistory(r, online: online, appLocked: _appLocked),
                    child: Text(
                      running ? 'Bridge 기록 지우기 (CLI 종료 후)' : 'Bridge 기록 지우기',
                    ),
                  ),
                ],
              ),
              const SizedBox(width: Space.x1),
            ],
          ),
          // 가로 모드: 노치·둥근 모서리 쪽 여백(좌우). 위는 AppBar, 아래는 입력 영역의 SafeArea.
          body: SafeArea(
            top: false,
            bottom: false,
            child: LayoutBuilder(
              builder: (context, box) {
            // 실제 가용 높이(AppBar·키보드를 뺀 body). 각 영역의 최대 높이 합이 이것을 넘지 않는다.
            final bodyHeight = box.maxHeight;
            final topMax = keyboardOpen ? math.min(40.0, bodyHeight * 0.15) : bodyHeight * 0.28;
            final showScreen = r.screen.rows.isNotEmpty && !keyboardOpen;
            final screenMax = bodyHeight * 0.25;
            final inputMax = bodyHeight * (keyboardOpen ? 0.55 : 0.4);
            return Column(
            children: [
              ConstrainedBox(
                constraints: BoxConstraints(maxHeight: topMax),
                child: keyboardOpen
                    ? _CompactStrip(room: r)
                    : SingleChildScrollView(
                  padding: const EdgeInsets.only(bottom: Space.x2),
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      if (repo.isDevFake) const DevFakeNotice(),
                      if (protectionMissing)
                        const NoticeBanner(
                          key: ValueKey('privacy-missing'),
                          tone: Tone.danger,
                          icon: Icons.screenshot_monitor_outlined,
                          text: '화면 보호 미구현: 이 빌드는 화면 캡처·녹화를 막지 못합니다.',
                        ),
                      _AiHeader(
                        room: r,
                        onTakeover: online ? () => _takeover(r) : null,
                        onRelease: online ? () => _guard(() => ai.releaseLease(r.roomId)) : null,
                      ),
                      if (s.emergency)
                        const NoticeBanner(
                          key: ValueKey('ai-emergency'),
                          tone: Tone.danger,
                          icon: Icons.gpp_maybe_outlined,
                          text: 'PC에서 긴급 차단 중입니다. 입력은 막혔지만 CLI는 계속 실행됩니다. '
                              'CLI 종료는 PC에서 따로 고릅니다.',
                        ),
                      if (s.phase == AiPhase.awaitingReady)
                        NoticeBanner(
                          key: const ValueKey('ai-awaiting-ready'),
                          tone: Tone.warn,
                          icon: Icons.play_circle_outline,
                          text: '첫 출력과 CLI 화면을 확인한 뒤 시작을 확인하세요. 확인 전에는 보낼 수 없습니다.',
                          action: TextButton(
                            key: const ValueKey('ai-confirm-ready'),
                            onPressed: online && s.sessionId != null
                                ? () => _guard(() => ai.confirmReady(r.roomId))
                                : null,
                            child: const Text('시작 확인'),
                          ),
                        ),
                      if (r.lastError != null)
                        NoticeBanner(
                          key: const ValueKey('ai-last-error'),
                          tone: Tone.danger,
                          icon: Icons.error_outline,
                          text: aiErrorLabel(r.lastError!),
                        ),
                    ],
                  ),
                ),
              ),
              Expanded(
                child: items.isEmpty && !hasOlderRow && !showWait
                    ? Center(
                        child: Padding(
                          padding: const EdgeInsets.all(Space.x6),
                          child: Text(
                            s.phase == AiPhase.active
                                ? 'CLI에 보낼 글을 아래에 쓰세요. Enter는 줄바꿈이고, 보내기 버튼으로 보냅니다.'
                                : '아직 대화가 없습니다.',
                            textAlign: TextAlign.center,
                            style: Theme.of(context).textTheme.bodyMedium?.copyWith(color: p.textMuted),
                          ),
                        ),
                      )
                    : JumpToLatestOverlay(
                      jump: _jump,
                      child: ListView.builder(
                        key: const ValueKey('ai-chat-list'),
                        controller: _jump.scroll,
                        reverse: true,
                        padding: const EdgeInsets.fromLTRB(Space.x3, Space.x2, Space.x3, Space.x2),
                        itemCount: lead + items.length + (hasOlderRow ? 1 : 0),
                        itemBuilder: (context, at) {
                          if (showWait && at == 0) {
                            return PendingReplyBubble(
                              key: const ValueKey('ai-pending'),
                              avatar: const AppAvatar(icon: Icons.terminal_rounded, size: 28),
                              name: displayRemoteName(s.name),
                              end: wait.endAt(now),
                            );
                          }
                          final i = at - lead;
                          if (i == items.length) return _OlderRow(room: r, onLoad: () => _guard(() => ai.loadOlder(r.roomId)));
                          final entry = items[i];
                          if (entry is _DayMark) {
                            return ChatDayDivider(
                              key: ValueKey('ai-day-${chatDayKey(entry.day)}'),
                              day: entry.day,
                            );
                          }
                          final item = entry as AiItem;
                          final fresh = _appeared[item] != true && i < Motion.appearMaxItems;
                          _appeared[item] = true;
                          final Widget child = switch (item) {
                            AiUserItem u => _UserBubble(
                              item: u,
                              retry: aiCanRetrySame(u, online: online, appLocked: _appLocked),
                              onRetry: () => _guard(() => ai.retrySame(u)),
                              redraft: !_appLocked && aiCanRedraft(u),
                              onRedraft: () => unawaited(_redraft(u)),
                              resendEnabled: why == null,
                              onResend: () => unawaited(_resend(r, u)),
                            ),
                            AiOutputItem o => _OutputBubble(
                              item: o,
                              markdown: _markdown[o] ?? replyRendersMarkdown(o),
                              onToggle: () => setState(() => _markdown[o] = !(_markdown[o] ?? replyRendersMarkdown(o))),
                            ),
                            // 감지 카드는 위에서 걸렀다(아래 패널에 보인다).
                            AiApprovalCard _ => const SizedBox.shrink(),
                            AiNoticeItem n => _NoticeLine(item: n),
                            AiGapItem g => _GapMarker(item: g),
                          };
                          return Appear(
                            key: ObjectKey(item),
                            animate: fresh,
                            child: child,
                          );
                        },
                      ),
                    ),
              ),
              if (showScreen)
                ConstrainedBox(
                  key: const ValueKey('ai-screen-area'),
                  constraints: BoxConstraints(maxHeight: screenMax),
                  // 머리줄까지 넣어 넘치지 않게(글자 크기를 키워도) 바깥도 스크롤한다.
                  child: SingleChildScrollView(
                    child: Padding(
                      padding: const EdgeInsets.fromLTRB(Space.x3, 0, Space.x3, Space.x2),
                      child: TerminalScreenView(
                        screen: r.screen,
                        autoExpand: s.phase == AiPhase.awaitingReady,
                        maxHeight: math.max(48.0, screenMax - 56),
                      ),
                    ),
                  ),
                ),
              // 감지 카드: 입력창 바로 위 고정 패널(모달 아님, 채팅·키보드를 막지 않는다).
              if (dockCards.isNotEmpty)
                InteractionDock(
                  entries: [
                    for (final c in dockCards)
                      InteractionDockEntry(
                        card: c,
                        name: s.name,
                        avatar: const AppAvatar(icon: Icons.terminal_rounded, size: 20),
                      ),
                  ],
                  ai: ai,
                  canText: canText,
                  clock: repo.monotonicNow,
                  changes: repo,
                  maxHeight: bodyHeight * (keyboardOpen ? 0.25 : (showScreen ? 0.3 : 0.4)),
                  onChanged: () {
                    if (mounted) setState(() {});
                  },
                  onDismiss: (c) => setState(() => _dismissed.add(c)),
                ),
              DecoratedBox(
                decoration: BoxDecoration(
                  color: p.bg,
                  border: Border(top: BorderSide(color: p.border)),
                ),
                child: ConstrainedBox(
                  key: const ValueKey('ai-input-area'),
                  constraints: BoxConstraints(maxHeight: inputMax),
                  child: SingleChildScrollView(
                    reverse: true,
                    child: SafeArea(
                      top: false,
                      child: Padding(
                        padding: const EdgeInsets.fromLTRB(Space.x3, Space.x2, Space.x3, Space.x2),
                        child: Column(
                          mainAxisSize: MainAxisSize.min,
                          crossAxisAlignment: CrossAxisAlignment.stretch,
                          children: [
                            if (ended)
                              Padding(
                                padding: const EdgeInsets.only(bottom: Space.x2),
                                child: Row(
                                  children: [
                                    Expanded(
                                      child: Text(
                                        s.phase == AiPhase.interrupted
                                            ? 'Bridge가 다시 시작되어 멈췄습니다. 저절로 다시 실행하지 않습니다.'
                                            : 'CLI가 실행 중이 아닙니다.',
                                        style: Theme.of(context).textTheme.bodySmall?.copyWith(color: p.textMuted),
                                      ),
                                    ),
                                    if (canResume) ...[
                                      PressScale(
                                        enabled: online,
                                        child: OutlinedButton.icon(
                                          key: const ValueKey('ai-resume'),
                                          onPressed: online
                                              ? () => _guard(() => ai.start(r.roomId, resume: true))
                                              : null,
                                          icon: const Icon(Icons.history),
                                          label: const Text('이어서 시작'),
                                        ),
                                      ),
                                      const SizedBox(width: Space.x2),
                                    ],
                                    PressScale(
                                      enabled: online,
                                      child: FilledButton.icon(
                                        key: const ValueKey('ai-restart'),
                                        onPressed: online ? () => _guard(() => ai.start(r.roomId)) : null,
                                        icon: const Icon(Icons.restart_alt),
                                        label: const Text('다시 시작'),
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                            if (why != null)
                              Padding(
                                padding: const EdgeInsets.only(bottom: Space.x2),
                                child: Semantics(
                                  liveRegion: true,
                                  child: Row(
                                    key: const ValueKey('ai-input-lock'),
                                    children: [
                                      Icon(Icons.lock_outline, size: 14, color: p.warn),
                                      const SizedBox(width: Space.x1 + 2),
                                      Expanded(
                                        child: ValueListenableBuilder<TextEditingValue>(
                                          valueListenable: _input,
                                          builder: (context, v, _) => Text(
                                            '입력 잠김: $why'
                                            '${!_secretMode && v.text.trim().isNotEmpty ? ' · 쓴 글은 초안으로 보관 (자동으로 보내지 않음)' : ''}',
                                            style: Theme.of(context).textTheme.labelSmall?.copyWith(color: p.warn),
                                          ),
                                        ),
                                      ),
                                    ],
                                  ),
                                ),
                              ),
                            KeyBar(
                              enabled: keysOn,
                              disabledReason: why ?? (s.lease.mine ? null : '입력 권한이 이 기기에 없음'),
                              onKey: (k) => _guard(() => ai.sendKey(r.roomId, k)),
                            ),
                            const SizedBox(height: Space.x2),
                            FocusJump(
                              onFocus: _jump.toLatest,
                              child: _InputRow(
                                input: _input,
                                secret: _secret,
                                secretMode: _secretMode,
                                locked: why != null,
                                onToggleSecret: () {
                                  setState(() {
                                    _secretMode = !_secretMode;
                                    _secret.clear();
                                  });
                                },
                                onSend: () => _secretMode ? _sendSecret(r) : _send(r),
                              ),
                            ),
                          ],
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ],
            );
              },
            ),
          ),
        );
      },
    );
  }
}

/// 키보드가 열렸을 때의 한 줄 상단: 꼭 보여야 하는 표시(격리 아님 배지, 셸, 긴급 차단)만 남긴다.
class _CompactStrip extends StatelessWidget {
  const _CompactStrip({required this.room});

  final AiRoom room;

  @override
  Widget build(BuildContext context) {
    final s = room.state;
    // 높이가 모자라면 잘린다(넘치지 않게 세로로도 스크롤 영역에 둔다).
    return SingleChildScrollView(
      key: const ValueKey('ai-compact-strip'),
      child: SingleChildScrollView(
        scrollDirection: Axis.horizontal,
        padding: const EdgeInsets.symmetric(horizontal: Space.x3, vertical: Space.x1),
        child: Row(
          children: [
            Tooltip(
              message: aiAccessStatement,
              child: Semantics(
                label: aiAccessStatement,
                child: const ExcludeSemantics(
                  child: Tag(aiAccessBadge, key: ValueKey('ai-access-badge'), icon: Icons.folder_outlined),
                ),
              ),
            ),
            if (s.shell) ...[
              const SizedBox(width: Space.x2),
              const Tag(
                aiShellBadge,
                key: ValueKey('ai-shell-badge'),
                tone: Tone.warn,
                solid: true,
                icon: Icons.warning_amber_rounded,
              ),
            ],
            if (s.emergency) ...[
              const SizedBox(width: Space.x2),
              const Tag(
                'PC에서 긴급 차단 중',
                key: ValueKey('ai-emergency-compact'),
                tone: Tone.danger,
                solid: true,
                icon: Icons.gpp_maybe_outlined,
              ),
            ],
          ],
        ),
      ),
    );
  }
}

/// 상단 정보: 실행 프로필, 격리 표시 배지(항상), 셸 배지, 입력 권한, 출력 상태.
class _AiHeader extends StatelessWidget {
  const _AiHeader({required this.room, required this.onTakeover, required this.onRelease});

  final AiRoom room;
  final VoidCallback? onTakeover;
  final VoidCallback? onRelease;

  @override
  Widget build(BuildContext context) {
    final s = room.state;
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    final other = aiLeaseHeldByOther(s.lease, DateTime.now());
    final holder = s.lease.holderName;
    return Padding(
      padding: const EdgeInsets.fromLTRB(Space.x4, Space.x2, Space.x4, 0),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(Icons.smart_toy_outlined, size: 16, color: p.textMuted),
              const SizedBox(width: Space.x2),
              Expanded(
                child: PlainRemoteText(
                  s.profileName ?? '(PC에서 지워진 프로필)',
                  key: const ValueKey('ai-profile-name'),
                  maxLines: 1,
                  style: AppFonts.monoStyle(fontSize: 13, color: p.text, fontWeight: FontWeight.w500),
                ),
              ),
            ],
          ),
          const SizedBox(height: Space.x2),
          Wrap(
            spacing: Space.x2,
            runSpacing: Space.x1 + 2,
            children: [
              Tooltip(
                message: aiAccessStatement,
                child: Semantics(
                  label: aiAccessStatement,
                  child: ExcludeSemantics(
                    child: Tag(
                      aiAccessBadge,
                      key: const ValueKey('ai-access-badge'),
                      icon: Icons.folder_outlined,
                    ),
                  ),
                ),
              ),
              if (s.shell)
                const Tag(
                  aiShellBadge,
                  key: ValueKey('ai-shell-badge'),
                  tone: Tone.warn,
                  solid: true,
                  icon: Icons.warning_amber_rounded,
                ),
              if (room.quiet)
                const Tag(aiQuietLabel, key: ValueKey('ai-quiet'), icon: Icons.pause_circle_outline),
            ],
          ),
          const SizedBox(height: Space.x2),
          Row(
            key: const ValueKey('ai-lease'),
            children: [
              Expanded(
                child: s.lease.mine
                    ? const StatusLabel(text: '입력 권한: 이 기기', tone: Tone.accent, maxLines: 1)
                    : other
                    ? StatusLabel(
                        text: '입력 권한: 다른 기기${holder == null ? '' : ' · ${serverToken(holder, maxChars: 64)}'}',
                        tone: Tone.warn,
                        maxLines: 1,
                      )
                    : const StatusLabel(
                        text: '입력 권한: 없음 (보내면 자동으로 얻음)',
                        tone: Tone.neutral,
                        filled: false,
                        maxLines: 1,
                      ),
              ),
              if (s.lease.mine)
                TextButton(
                  key: const ValueKey('ai-lease-release'),
                  onPressed: onRelease,
                  style: TextButton.styleFrom(textStyle: theme.textTheme.labelMedium),
                  child: const Text('놓기'),
                )
              else if (other)
                TextButton(
                  key: const ValueKey('ai-takeover'),
                  onPressed: onTakeover,
                  style: TextButton.styleFrom(textStyle: theme.textTheme.labelMedium),
                  child: const Text('가져오기'),
                ),
            ],
          ),
        ],
      ),
    );
  }
}

/// 하단 둥근 입력창. 비밀 모드면 [SecretInput.buildField] 고정 설정.
class _InputRow extends StatelessWidget {
  const _InputRow({
    required this.input,
    required this.secret,
    required this.secretMode,
    required this.locked,
    required this.onToggleSecret,
    required this.onSend,
  });

  final TextEditingController input;
  final SecretInput secret;
  final bool secretMode;
  final bool locked;
  final VoidCallback onToggleSecret;
  final VoidCallback onSend;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    OutlineInputBorder border(Color c, [double w = 1]) => OutlineInputBorder(
      borderRadius: BorderRadius.circular(Radii.input),
      borderSide: BorderSide(color: c, width: w),
    );
    return ValueListenableBuilder<TextEditingValue>(
      valueListenable: input,
      builder: (context, value, _) {
        final hasText = secretMode || value.text.trim().isNotEmpty;
        final canSend = !locked && hasText;
        // 입력 줄(비밀 토글·보내기 포함)은 "입력창 안": 바깥을 누를 때만 키보드가 내려간다.
        return TextFieldTapRegion(
          child: Row(
          crossAxisAlignment: CrossAxisAlignment.end,
          children: [
            SizedBox(
              width: 44,
              height: 48,
              child: IconButton(
                key: const ValueKey('ai-secret-toggle'),
                tooltip: secretMode ? '일반 입력으로' : '비밀 입력 (화면·기록에 남지 않음)',
                isSelected: secretMode,
                icon: Icon(secretMode ? Icons.lock : Icons.lock_open_outlined, color: secretMode ? p.warn : p.textMuted),
                onPressed: onToggleSecret,
              ),
            ),
            Expanded(
              child: secretMode
                  ? secret.buildField(
                      key: const ValueKey('ai-secret-field'),
                      label: '비밀 입력 (화면·기록에 남지 않음)',
                      onSubmitted: onSend,
                    )
                  : ConstrainedBox(
                      constraints: BoxConstraints(maxHeight: MediaQuery.sizeOf(context).height * 0.3),
                      child: TextField(
                        key: const ValueKey('ai-input'),
                        controller: input,
                        minLines: 1,
                        maxLines: null,
                        keyboardType: TextInputType.multiline,
                        textInputAction: TextInputAction.newline,
                        onTapOutside: (_) => FocusScope.of(context).unfocus(),
                        autocorrect: false,
                        enableIMEPersonalizedLearning: false,
                        smartDashesType: SmartDashesType.disabled,
                        smartQuotesType: SmartQuotesType.disabled,
                        style: theme.textTheme.bodyLarge,
                        decoration: InputDecoration(
                          hintText: locked ? '입력 잠김 · 쓴 글은 초안으로 남습니다' : 'CLI에 보낼 글',
                          hintMaxLines: 1,
                          fillColor: p.surface,
                          contentPadding: const EdgeInsets.symmetric(horizontal: 18, vertical: 12),
                          enabledBorder: border(p.border),
                          focusedBorder: border(p.accent, 1.5),
                        ),
                      ),
                    ),
            ),
            const SizedBox(width: Space.x2),
            SizedBox(
              width: 48,
              height: 48,
              child: PressScale(
                enabled: canSend,
                child: IconButton.filled(
                  key: const ValueKey('ai-send'),
                  tooltip: secretMode ? '비밀 입력 보내기' : '보내기',
                  style: IconButton.styleFrom(
                    backgroundColor: p.accent,
                    foregroundColor: p.onAccent,
                    disabledBackgroundColor: p.surfaceAlt,
                    disabledForegroundColor: p.textMuted,
                    shape: const CircleBorder(),
                  ),
                  icon: const Icon(Icons.arrow_upward_rounded),
                  onPressed: canSend ? onSend : null,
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

/// 내 메시지(오른쪽, 흰 말풍선·검은 글자)와 전달 상태.
class _UserBubble extends StatelessWidget {
  const _UserBubble({
    required this.item,
    required this.retry,
    required this.onRetry,
    required this.redraft,
    required this.onRedraft,
    required this.resendEnabled,
    required this.onResend,
  });

  final AiUserItem item;

  /// "재시도"(새 보내기, [aiLostMessage]). 지금 보낼 수 없으면 꺼진다.
  final bool resendEnabled;
  final VoidCallback onResend;

  /// [aiCanRetrySame].
  final bool retry;
  final VoidCallback onRetry;

  /// [aiCanRedraft].
  final bool redraft;
  final VoidCallback onRedraft;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    final text = item.text;
    return Align(
      alignment: Alignment.centerRight,
      child: ConstrainedBox(
        constraints: BoxConstraints(maxWidth: MediaQuery.sizeOf(context).width * 0.85),
        child: Padding(
          padding: const EdgeInsets.symmetric(vertical: Space.x1),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.end,
            children: [
              if (!item.mine)
                Padding(
                  padding: const EdgeInsets.only(bottom: 2, right: Space.x1),
                  child: Text('다른 기기', style: theme.textTheme.labelSmall),
                ),
              CopyableBubble(
                copyText: item.secret ? null : text,
                child: Container(
                  key: const ValueKey('ai-user-bubble'),
                  padding: const EdgeInsets.fromLTRB(14, 10, 14, 10),
                  decoration: BoxDecoration(
                    color: p.accent,
                    borderRadius: const BorderRadius.only(
                      topLeft: Radius.circular(Radii.bubble),
                      topRight: Radius.circular(Radii.bubble),
                      bottomLeft: Radius.circular(Radii.bubble),
                      bottomRight: Radius.circular(Radii.bubbleTail),
                    ),
                  ),
                  child: item.secret || text == null
                      ? Row(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            Icon(Icons.lock, size: 16, color: p.onAccent),
                            const SizedBox(width: Space.x2),
                            Text(
                              '비밀 입력 (표시하지 않음)',
                              style: theme.textTheme.bodyMedium?.copyWith(color: p.onAccent),
                            ),
                          ],
                        )
                      : PlainRemoteText(
                          capDisplayLines(text),
                          style: theme.textTheme.bodyMedium?.copyWith(color: p.onAccent),
                        ),
                ),
              ),
              const SizedBox(height: Space.x1),
              Wrap(
                spacing: Space.x2,
                alignment: WrapAlignment.end,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  DeliveryChip(
                    look: DeliveryLook.ofMessage(item),
                    reason: item.reason == null ? null : aiReasonLabel(item.reason!),
                  ),
                  // 같은 요청으로 다시 보내기(중복 없음)가 있으면 그것만 보인다: 새 보내기는 두 번 실행될 수 있다.
                  if (aiLostMessage(item) && !retry)
                    if (item.secret || text == null)
                      const ChatMetaNote('다시 입력해 주세요', key: ValueKey('ai-resend-secret'))
                    else if (item.retried)
                      const ChatMetaNote('다시 보냄', key: ValueKey('ai-resent'))
                    else
                      ChatRetryButton(
                        key: const ValueKey('ai-resend'),
                        onPressed: resendEnabled ? onResend : null,
                      ),
                  if (item.at case final at?) ChatTime(at),
                ],
              ),
              if (retry)
                Padding(
                  padding: const EdgeInsets.only(top: Space.x1),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.end,
                    children: [
                      Text(
                        '연결이 끊겨 결과를 모릅니다. 다시 보내지 않았습니다.',
                        textAlign: TextAlign.end,
                        style: theme.textTheme.labelSmall?.copyWith(color: p.warn),
                      ),
                      TextButton(
                        key: const ValueKey('ai-retry-same'),
                        onPressed: onRetry,
                        child: const Text('같은 요청으로 상태 확인'),
                      ),
                    ],
                  ),
                ),
              if (redraft)
                TextButton(
                  key: const ValueKey('ai-redraft'),
                  onPressed: onRedraft,
                  child: const Text('초안으로 다시 쓰기'),
                ),
            ],
          ),
        ),
      ),
    );
  }
}

/// CLI 출력(왼쪽 카드). 깨끗한 답([replyRendersMarkdown])은 기본 [ReplyMarkdown], 화면·가린 출력은
/// 고정폭 일반 텍스트. 사용자가 메시지별로 바꿀 수 있다.
class _OutputBubble extends StatelessWidget {
  const _OutputBubble({required this.item, required this.markdown, required this.onToggle});

  final AiOutputItem item;
  final bool markdown;
  final VoidCallback onToggle;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    final live = !item.isFinal;
    final mono = AppFonts.monoStyle(fontSize: 13, color: p.text, height: 1.45);
    final body = sanitizeCliText(item.text);
    return Align(
      alignment: Alignment.centerLeft,
      child: ConstrainedBox(
        constraints: BoxConstraints(maxWidth: MediaQuery.sizeOf(context).width * 0.92),
        child: CopyableBubble(
          copyText: aiOutputCopyText(item),
          child: Container(
            key: ValueKey(live ? 'ai-output-live' : 'ai-output'),
            margin: const EdgeInsets.symmetric(vertical: Space.x1),
            padding: const EdgeInsets.fromLTRB(14, 8, 14, 10),
            decoration: BoxDecoration(
              color: p.surface,
              border: Border.all(color: p.border),
              borderRadius: const BorderRadius.only(
                topLeft: Radius.circular(Radii.bubble),
                topRight: Radius.circular(Radii.bubble),
                bottomLeft: Radius.circular(Radii.bubbleTail),
                bottomRight: Radius.circular(Radii.bubble),
              ),
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Text('CLI', style: AppFonts.monoStyle(fontSize: 11, color: p.textMuted)),
                    if (item.at case final at?) ...[
                      const SizedBox(width: Space.x2),
                      ChatTime(at),
                    ],
                    const SizedBox(width: Space.x2),
                    Expanded(
                      child: Wrap(
                        spacing: Space.x1,
                        runSpacing: 2,
                        children: [
                          if (live) const Tag('출력 중', key: ValueKey('ai-output-live-tag')),
                          if (item.screen) const Tag('마지막 화면'),
                          if (item.lowConfidence) const Tag('정확도 낮음', tone: Tone.warn),
                          if (item.truncated) const Tag('일부 잘림', tone: Tone.warn),
                          if (item.masked) const Tag('가린 줄 있음', icon: Icons.visibility_off_outlined),
                        ],
                      ),
                    ),
                    if (!live && body.isNotEmpty)
                      TextButton(
                        key: const ValueKey('ai-md-toggle'),
                        onPressed: onToggle,
                        style: TextButton.styleFrom(
                          visualDensity: VisualDensity.compact,
                          textStyle: theme.textTheme.labelSmall,
                        ),
                        child: Text(markdown ? '일반 텍스트로 보기' : 'Markdown으로 보기'),
                      ),
                  ],
                ),
                const SizedBox(height: Space.x1),
                if (markdown && !live)
                  ReplyMarkdown(item.text, style: theme.textTheme.bodyMedium?.copyWith(color: p.text))
                else
                  Text.rich(
                    TextSpan(
                      children: [
                        TextSpan(text: capDisplayLines(body)),
                        if (live)
                          TextSpan(
                            text: '▍',
                            semanticsLabel: '출력 중',
                            style: TextStyle(color: p.textMuted),
                          ),
                      ],
                    ),
                    key: const ValueKey('ai-output-text'),
                    style: mono,
                  ),
                if (item.broken)
                  Padding(
                    padding: const EdgeInsets.only(top: Space.x1),
                    child: Text(
                      '중간 출력을 놓쳤습니다. 최종 출력을 기다리는 중',
                      style: theme.textTheme.labelSmall?.copyWith(color: p.warn),
                    ),
                  ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

/// 시스템 알림: 가운데 작은 글자.
class _NoticeLine extends StatelessWidget {
  const _NoticeLine({required this.item});

  final AiNoticeItem item;

  static String label(AiNoticeItem n) {
    final c = n.code;
    if (c.startsWith('session.ended.')) return aiEndLabel(c.substring('session.ended.'.length), n.number);
    return switch (c) {
      'lease.lost' => n.deviceName == null
          ? '다른 기기가 입력 권한을 가져갔습니다'
          : '"${serverToken(n.deviceName!, maxChars: 64)}" 기기가 입력 권한을 가져갔습니다',
      'history.cleared' => '이 방의 기록이 지워졌습니다',
      'history.unavailable' => '기록을 저장하지 못해 다음 시작까지 입력이 잠깁니다 (CLI는 계속 실행됨)',
      'room.create.failed' =>
        '시작 실패: ${aiErrorLabel(n.detail ?? '')}${n.number == null ? '' : ' (종료 코드 ${n.number})'}',
      'approval.unsolicited' => '이 기기가 요청하지 않은 서명 요청을 무시했습니다',
      'approval.mismatch' => '서명 요청이 질문과 맞지 않아 서명하지 않았습니다',
      // 모르는 코드: 원문을 그대로 두지 않는다(숨은 문자·줄바꿈 제거, 길이 상한).
      _ => serverToken(c),
    };
  }

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final warn = item.code != 'history.cleared' && !item.code.startsWith('session.ended.killed');
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: Space.x2),
      child: Center(
        child: Container(
          key: const ValueKey('ai-notice'),
          padding: const EdgeInsets.symmetric(horizontal: Space.x3, vertical: 5),
          decoration: BoxDecoration(
            color: warn ? p.warnSoft : p.surface,
            borderRadius: BorderRadius.circular(Radii.control),
            border: Border.all(color: warn ? p.softBorder(p.warn) : p.border),
          ),
          child: Text(
            label(item),
            textAlign: TextAlign.center,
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

/// 끊김 표시(출력 일부 누락·감지 후보 누락·기록 일부 없음).
class _GapMarker extends StatelessWidget {
  const _GapMarker({required this.item});

  final AiGapItem item;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final text = switch (item.kind) {
      AiGapKind.output =>
        '출력 일부가 빠졌습니다${item.count > 0 ? ' (${formatBytes(item.count)})' : ''}',
      AiGapKind.interaction => '감지한 질문 ${item.count}개를 알리지 않았습니다 (분당 상한)',
      AiGapKind.history => '여기서부터 앞쪽 기록 일부를 받지 못했습니다',
    };
    return Padding(
      key: const ValueKey('ai-gap'),
      padding: const EdgeInsets.symmetric(vertical: Space.x2),
      child: Row(
        children: [
          Expanded(child: Divider(color: p.softBorder(p.warn))),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: Space.x2),
            child: Text(
              '⋯ $text ⋯',
              style: Theme.of(context).textTheme.labelSmall?.copyWith(color: p.warn),
            ),
          ),
          Expanded(child: Divider(color: p.softBorder(p.warn))),
        ],
      ),
    );
  }
}

/// 목록 맨 위(가장 오래된 쪽): 이전 기록 불러오기.
class _OlderRow extends StatelessWidget {
  const _OlderRow({required this.room, required this.onLoad});

  final AiRoom room;
  final VoidCallback onLoad;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    final Widget child;
    if (room.pageRequestId != null) {
      child = Text('이전 기록 불러오는 중…', style: theme.textTheme.labelSmall?.copyWith(color: p.textMuted));
    } else if (room.canLoadOlder) {
      child = TextButton.icon(
        key: const ValueKey('ai-load-older'),
        onPressed: onLoad,
        icon: const Icon(Icons.history, size: 16),
        label: const Text('이전 기록 불러오기'),
      );
    } else {
      child = Text(
        '더 오래된 기록은 이 화면에 두지 않습니다 (메모리 상한)',
        style: theme.textTheme.labelSmall?.copyWith(color: p.textMuted),
      );
    }
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: Space.x2),
      child: Center(child: child),
    );
  }
}

/// "Bridge 기록 지우기" 확인 (H3, 설계 §5.2). 되돌릴 수 없으므로 확인 단어 "지우기"를 그대로
/// 입력해야 버튼이 켜진다. 지우는 것은 Bridge 의 이 방 기록뿐이며 방·CLI·다른 방은 그대로다.
class _ClearHistoryDialog extends StatefulWidget {
  const _ClearHistoryDialog();

  @override
  State<_ClearHistoryDialog> createState() => _ClearHistoryDialogState();
}

/// [_ClearHistoryDialog] 의 확인 단어.
const String aiClearHistoryWord = '지우기';

class _ClearHistoryDialogState extends State<_ClearHistoryDialog> {
  final _word = TextEditingController();

  @override
  void dispose() {
    _word.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final ok = _word.text.trim() == aiClearHistoryWord;
    return AlertDialog(
      title: const Text('Bridge 기록 지우기'),
      content: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Text(
            'Bridge에 저장된 이 방의 대화 기록을 모두 지웁니다. 되돌릴 수 없고, 이 방을 보는 '
            '모든 기기에서 사라집니다. 방과 CLI 설정은 남습니다. 저장 장치 특성상 디스크에서 '
            '완전히 지워짐은 보장하지 않습니다.',
          ),
          const SizedBox(height: Space.x3),
          TextField(
            key: const ValueKey('ai-clear-history-word'),
            controller: _word,
            autocorrect: false,
            enableSuggestions: false,
            decoration: const InputDecoration(
              labelText: '확인하려면 "$aiClearHistoryWord" 입력',
            ),
            onChanged: (_) => setState(() {}),
          ),
        ],
      ),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context, false), child: const Text('취소')),
        FilledButton(
          key: const ValueKey('ai-clear-history-confirm'),
          style: FilledButton.styleFrom(
            backgroundColor: p.danger,
            foregroundColor: p.isDark ? p.bg : Colors.white,
          ),
          onPressed: ok ? () => Navigator.pop(context, true) : null,
          child: const Text('기록 지우기'),
        ),
      ],
    );
  }
}
