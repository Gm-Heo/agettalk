/// 감지된 입력 요청 카드와 서명 확인 시트 (설계 ai-cli-rooms §6.3·§7 `interaction_card`,
/// PROTOCOL.md §11.5).
///
/// 카드:
/// - 제목 "감지된 입력 요청 (검증 안 됨)"과 [aiDetectedNotice] 를 **언제나** 보인다
///   (`verificationLevel:"detected"` 의 뜻, SEC-APPR-06).
/// - 감지 원문(`rawExcerpt`)을 고정폭 일반 텍스트로 그대로 보인다(숨은 문자만 뺀다).
/// - 선택지 버튼은 **서버가 준 것만**(`options`). 바이트는 서버가 정하고 폰은 ID 만 보낸다.
///   `signOptions` 에 든 답은 서명 확인 시트를 거친다([AiRoomsController.answer] →
///   `approval.challenge{ai.approve}` → [showAiSignatureSheet] → [AiRoomsController.confirmSignature]).
/// - "직접 입력"은 `interaction.input{text}` ([AiRoomsController.answerText]). 비밀 프롬프트일 수
///   있으므로 "비밀로 보내기"를 켜면 방 화면의 비밀 입력과 같은 경로([SecretInput] →
///   [AiRoomsController.sendSecret])로 보낸다. 앱이 잠기면 쓴 글·비밀 입력을 지운다.
/// - 시트는 저절로 뜨지 않는다: challenge 를 받으면 카드에 "서명 확인 보기"가 생기고 사용자가 눌러야
///   열린다(손가락 아래에서 갑자기 뜬 시트를 실수로 승인하지 않게, 기존 승인 시트와 같은 규칙).
///
/// 서명 시트: 기존 `approval_sheet.dart` 규칙을 그대로 쓴다 — 서명에 묶이는 값(대상 프로필, 작업
/// 폴더, 프로필 ID·digest, 감지 원문, 방·세션·요청)을 모두 [RevealedText] 로 그리고(강한 RTL
/// 문자도 ⟨U+XXXX⟩), 모든 값이 배치되고 **시트 진입 애니메이션이 끝난 뒤** [AiAnswerFlow.markShown]
/// 을 부르고 [kApprovalDwell] 이 지나야 하며, 내용이 화면보다 길면 **끝까지 스크롤한 뒤에야** 승인
/// 버튼이 켜진다. 입자·등장 효과 등 움직임을 쓰지 않는다. 화면 보호를 요청하고, 앱이 잠기거나
/// 컨트롤러가 흐름을 무효로 하면(세션 변경·연결 끊김) 바로, 만료되면 닫힌다(서명 안 함). 닫을 때는
/// 시트 경로만 없앤다([closeSheetRoute]).
library;

import 'dart:async';

import 'package:flutter/material.dart';

import '../../protocol/ai_rooms.dart';
import '../../session/ai_room_model.dart';
import '../../session/ai_rooms_controller.dart';
import '../../session/secret_input.dart';
import '../../security/security_exception.dart';
import '../ai_text.dart';
import '../privacy.dart';
import '../theme.dart';
import 'approval_sheet.dart' show closeSheetRoute, kApprovalDwell;
import 'delivery_chip.dart';
import 'safe_cli_text.dart';
import 'ui_kit.dart';

/// 카드 제목(필수 문구).
const String aiDetectedTitle = '감지된 입력 요청 (검증 안 됨)';

/// 서명 흐름 상태를 사람 말로. null 이면 따로 보일 것이 없다.
String? aiFlowLabel(AiAnswerFlow? f) {
  if (f == null) return null;
  final e = f.error;
  return switch (f.stage) {
    AiAnswerStage.none => null,
    AiAnswerStage.responding => '답을 보내는 중',
    AiAnswerStage.challenged => '서명 확인 대기 (아직 보내지 않음)',
    AiAnswerStage.signing => '기기 인증 중',
    AiAnswerStage.signSent => '서명 보냄 (Bridge 확인 대기)',
    AiAnswerStage.consumed => '응답 접수됨',
    AiAnswerStage.refused => e == 'rate.limited'
        ? '서명 무효가 5번 되어 이 기기는 이 질문에 더 서명할 수 없습니다'
        : '거부됨${e == null ? '' : ': ${aiErrorLabel(e)}'}',
    AiAnswerStage.signFailed => switch (e) {
      SecurityErrorCodes.approvalCancelled => '서명 취소 (보내지 않음)',
      SecurityErrorCodes.approvalExpired => '서명 시간이 지났습니다 (보내지 않음)',
      null => '서명하지 못했습니다 (보내지 않음)',
      _ => '서명하지 못했습니다: ${aiErrorLabel(e)} (보내지 않음)',
    },
    AiAnswerStage.voided => '중단됨${e == null ? '' : ': ${aiErrorLabel(e)}'} (보내지 않음)',
  };
}

/// 이 기기의 답 시도가 실패로 끝났고(거부·서명 실패·중단) 아무도 답하지 않았다. 카드는 오류와 함께
/// 남아 왜 안 됐는지 보인다.
bool aiAnswerFailed(AiApprovalCard c) =>
    c.consumedOptionId == null &&
    switch (c.flow?.stage) {
      AiAnswerStage.refused || AiAnswerStage.signFailed || AiAnswerStage.voided => true,
      _ => false,
    };

/// 입력창 위 패널([InteractionDock])에 카드를 보인다: 답을 기다리거나, 이 기기의 답이 진행 중(서명·결과
/// 대기)이거나, 이 기기의 답이 실패했고 사용자가 닫지 않았으며 새 감지 카드가 대신하지 않았다.
/// 답한·처리된·무효·만료 카드는 사라진다.
bool aiCardVisible(AiApprovalCard c, {required bool dismissed, required bool replaced}) =>
    c.isPending ||
    (c.flow?.stage.inProgress ?? false) ||
    (aiAnswerFailed(c) && !dismissed && !replaced);

class InteractionCard extends StatefulWidget {
  const InteractionCard({
    super.key,
    required this.card,
    required this.ai,
    required this.roomName,
    required this.canText,
    required this.onChanged,
    required this.clock,
    this.changes,
    this.onDismiss,
    this.framed = true,
    this.allowSecret = true,
  });

  /// 직접 입력에 "비밀로 보내기"를 둔다. 대화방 lane 카드는 false: 비밀 입력은 lane ID 로
  /// 보낼 수 없다(`message.send` 는 그룹으로만). 직접 입력(`interaction.input`)은 lane ID 로 간다.
  final bool allowSecret;

  /// 자기 테두리·배경(카드)을 그린다. 아래 고정 패널([InteractionDock]) 안에서는 false.
  final bool framed;

  /// 실패한 답의 카드를 닫는다(답을 기다리는 카드에는 보이지 않는다). null 이면 닫기 버튼이 없다.
  final VoidCallback? onDismiss;

  final AiApprovalCard card;
  final AiRoomsController ai;
  final String roomName;

  /// 컨트롤러와 같은 단조 시계(서명 만료 표시).
  final Duration Function() clock;

  /// 컨트롤러 변경 통지(보통 `RoomRepository`). 서명 시트가 이것을 듣고 흐름이 바뀌면 바로 닫힌다.
  final Listenable? changes;

  /// 직접 입력을 보낼 수 있다(연결됨·입력 잠금 없음·다른 기기가 입력 권한을 갖지 않음).
  final bool canText;

  /// 동작 뒤 부모 화면을 다시 그린다.
  final VoidCallback onChanged;

  @override
  State<InteractionCard> createState() => _InteractionCardState();
}

class _InteractionCardState extends State<InteractionCard> {
  final _text = TextEditingController();

  /// "비밀로 보내기": 방 화면의 비밀 입력과 같은 규칙([SecretInput], `message.send{secret:true}`).
  final SecretInputGroup _secrets = SecretInputGroup(const ['card']);
  bool _typing = false;
  bool _secretMode = false;
  bool _sheetOpen = false;
  AppLock? _lock;

  AiApprovalCard get card => widget.card;
  SecretInput get _secret => _secrets.inputs['card']!;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final lock = AppLockScope.maybeOf(context);
    if (!identical(lock, _lock)) {
      _lock?.removeListener(_onLock);
      _lock = lock?..addListener(_onLock);
    }
  }

  /// 잠기면 직접 입력 글과 비밀 입력을 지운다(답에 비밀이 들어갈 수 있다).
  void _onLock() {
    if (!(_lock?.locked ?? false)) return;
    _text.value = TextEditingValue.empty;
    _secrets.clearAll();
    if (mounted && (_typing || _secretMode)) {
      setState(() {
        _typing = false;
        _secretMode = false;
      });
    }
  }

  @override
  void dispose() {
    _lock?.removeListener(_onLock);
    _text.dispose();
    _secrets.dispose();
    super.dispose();
  }

  void _snack(String s) {
    if (!mounted) return;
    ScaffoldMessenger.maybeOf(context)?.showSnackBar(SnackBar(content: Text(s)));
  }

  void _answer(AiOption o) {
    try {
      widget.ai.answer(card, o.id);
    } on Object catch (_) {
      _snack('지금은 답할 수 없습니다');
    }
    widget.onChanged();
  }

  void _sendText() {
    final t = _text.text;
    if (t.trim().isEmpty) return;
    try {
      widget.ai.answerText(card, t);
      _text.clear();
      setState(() => _typing = false);
    } on Object catch (_) {
      _snack('보낼 수 없습니다. 입력은 그대로 남겨 두었습니다.');
    }
    widget.onChanged();
  }

  /// 비밀 답: 방의 비밀 입력과 같은 경로(`message.send{secret:true}`). 값은 성공·실패와 상관없이
  /// 지우고 초안으로 남기지 않는다.
  void _sendSecret() {
    if (_secret.isEmpty) return;
    if (!widget.canText) {
      _secret.clear();
      _snack('보내지 않았습니다. 비밀 입력은 남기지 않고 지웠습니다.');
      setState(() {});
      return;
    }
    try {
      widget.ai.sendSecret(card.roomId, _secret);
      setState(() {
        _typing = false;
        _secretMode = false;
      });
    } on Object catch (_) {
      _secret.clear();
      _snack('비밀 입력을 보내지 못했습니다. 값은 지웠습니다.');
      setState(() {});
    }
    widget.onChanged();
  }

  void _toggleSecret() {
    setState(() {
      _secretMode = !_secretMode;
      _secret.clear();
    });
  }

  Future<void> _openSheet() async {
    if (_sheetOpen) return;
    _sheetOpen = true;
    await showAiSignatureSheet(
      context,
      ai: widget.ai,
      card: card,
      roomName: widget.roomName,
      clock: widget.clock,
      changes: widget.changes,
    );
    _sheetOpen = false;
    if (mounted) setState(() {});
    widget.onChanged();
  }

  @override
  Widget build(BuildContext context) {
    final d = card.detected;
    final p = AppPalette.of(context);
    final theme = Theme.of(context);
    final answerable = widget.ai.answerable(card);
    final flow = card.flow;
    final flowText = aiFlowLabel(flow);
    final waitingText = card.isPending && card.textRequestId == null && widget.canText;
    final chipReason = card.reason == null ? null : aiReasonLabel(card.reason!);
    final chosen = card.consumedOptionId;
    final body = Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Icon(Icons.help_outline_rounded, size: 18, color: p.warn),
              const SizedBox(width: Space.x2),
              Expanded(
                child: Text(
                  aiDetectedTitle,
                  key: const ValueKey('ai-detected-title'),
                  style: theme.textTheme.titleSmall,
                ),
              ),
              const SizedBox(width: Space.x2),
              Flexible(
                child: DeliveryChip(
                  look: DeliveryLook.ofInteraction(widget.ai.shownCardState(card)),
                  reason: chipReason ??
                      (card.isPending && !widget.ai.online ? '연결 끊김 · 다시 연결 뒤 확인' : null),
                ),
              ),
            ],
          ),
          const SizedBox(height: Space.x2),
          Text(
            aiDetectedNotice,
            key: const ValueKey('ai-detected-notice'),
            style: theme.textTheme.bodySmall?.copyWith(color: p.warn, height: 1.4),
          ),
          const SizedBox(height: Space.x3),
          Container(
            padding: const EdgeInsets.all(Space.x3),
            decoration: BoxDecoration(
              color: p.code,
              borderRadius: BorderRadius.circular(Radii.control),
              border: Border.all(color: p.border),
            ),
            child: SingleChildScrollView(
              scrollDirection: Axis.horizontal,
              child: PlainRemoteText(
                capDisplayLines(d.rawExcerpt),
                key: const ValueKey('ai-excerpt'),
                softWrap: false,
                style: AppFonts.monoStyle(fontSize: 13, color: p.text, height: 1.4),
              ),
            ),
          ),
          const SizedBox(height: Space.x3),
          if (d.options.isEmpty)
            Text(
              'Bridge가 이 질문의 답을 정하지 못했습니다. 직접 입력이나 키 막대를 쓰세요.',
              style: theme.textTheme.bodySmall?.copyWith(color: p.textMuted),
            )
          else if (card.isPending)
            Wrap(
              spacing: Space.x2,
              runSpacing: Space.x2,
              children: [
                for (final (i, o) in d.options.indexed)
                  PressScale(
                    enabled: answerable,
                    child: OutlinedButton.icon(
                      key: ValueKey('ai-option-$i'),
                      onPressed: answerable ? () => _answer(o) : null,
                      icon: Icon(
                        d.signOptions.contains(o.id) ? Icons.fingerprint : Icons.reply_rounded,
                        size: 18,
                      ),
                      label: Text(
                        '${aiOptionMeaning(o.id)} · ${sanitizeSingleLine(o.label)}'
                        '${d.signOptions.contains(o.id) ? ' (서명 필요)' : ''}',
                      ),
                    ),
                  ),
              ],
            ),
          if (chosen != null)
            Padding(
              padding: const EdgeInsets.only(top: Space.x2),
              child: Text(
                '고른 답: ${aiOptionMeaning(chosen)}',
                style: theme.textTheme.bodySmall?.copyWith(color: p.textMuted),
              ),
            ),
          if (flowText != null)
            Padding(
              padding: const EdgeInsets.only(top: Space.x2),
              child: Text(
                flowText,
                key: const ValueKey('ai-flow-status'),
                style: theme.textTheme.bodySmall?.copyWith(
                  color: switch (flow!.stage) {
                    AiAnswerStage.refused || AiAnswerStage.signFailed || AiAnswerStage.voided => p.danger,
                    _ => p.textMuted,
                  },
                ),
              ),
            ),
          if (widget.onDismiss != null && !card.isPending && aiAnswerFailed(card))
            Align(
              alignment: Alignment.centerLeft,
              child: TextButton(
                key: const ValueKey('ai-card-dismiss'),
                onPressed: widget.onDismiss,
                child: const Text('닫기'),
              ),
            ),
          if (flow?.stage == AiAnswerStage.challenged)
            Padding(
              padding: const EdgeInsets.only(top: Space.x2),
              child: FilledButton.icon(
                key: const ValueKey('ai-sign-open'),
                onPressed: _sheetOpen ? null : _openSheet,
                icon: const Icon(Icons.fingerprint),
                label: const Text('서명 확인 보기'),
              ),
            ),
          if (card.isPending) ...[
            const SizedBox(height: Space.x2),
            if (!_typing)
              Align(
                alignment: Alignment.centerLeft,
                child: TextButton.icon(
                  key: const ValueKey('ai-text-open'),
                  onPressed: waitingText ? () => setState(() => _typing = true) : null,
                  icon: const Icon(Icons.keyboard_outlined, size: 18),
                  label: Text(card.textRequestId != null ? '직접 입력 보내는 중' : '직접 입력'),
                ),
              )
            else
              Row(
                children: [
                  if (widget.allowSecret)
                  IconButton(
                    key: const ValueKey('ai-text-secret-toggle'),
                    tooltip: _secretMode ? '일반 입력으로' : '비밀로 보내기 (화면·기록에 남지 않음)',
                    isSelected: _secretMode,
                    onPressed: _toggleSecret,
                    icon: Icon(
                      _secretMode ? Icons.lock : Icons.lock_open_outlined,
                      color: _secretMode ? p.warn : p.textMuted,
                    ),
                  ),
                  Expanded(
                    child: _secretMode
                        ? _secret.buildField(
                            key: const ValueKey('ai-text-secret-field'),
                            label: '비밀 답 (화면·기록에 남지 않음)',
                            onSubmitted: _sendSecret,
                          )
                        : TextField(
                            key: const ValueKey('ai-text-field'),
                            controller: _text,
                            autocorrect: false,
                            enableIMEPersonalizedLearning: false,
                            smartDashesType: SmartDashesType.disabled,
                            smartQuotesType: SmartQuotesType.disabled,
                            maxLines: 1,
                            decoration: const InputDecoration(hintText: 'CLI에 보낼 답'),
                            onSubmitted: (_) => _sendText(),
                          ),
                  ),
                  const SizedBox(width: Space.x2),
                  IconButton(
                    key: const ValueKey('ai-text-send'),
                    tooltip: _secretMode ? '비밀 답 보내기' : '직접 입력 보내기',
                    onPressed: _secretMode
                        ? (card.isPending && widget.canText ? _sendSecret : null)
                        : (waitingText ? _sendText : null),
                    icon: const Icon(Icons.arrow_upward_rounded),
                  ),
                  IconButton(
                    tooltip: '닫기',
                    onPressed: () => setState(() {
                      _typing = false;
                      _secretMode = false;
                      _secret.clear();
                    }),
                    icon: const Icon(Icons.close),
                  ),
                ],
              ),
          ],
        ],
      );
    if (!widget.framed) {
      return KeyedSubtree(key: const ValueKey('ai-interaction-card'), child: body);
    }
    return SurfaceCard(
      key: const ValueKey('ai-interaction-card'),
      padding: const EdgeInsets.all(Space.x4),
      borderColor: card.isPending ? p.softBorder(p.warn) : p.border,
      child: body,
    );
  }
}

// ---------------------------------------------------------------- 서명 시트

/// 서명 확인 시트를 띄운다. 승인하면 시트를 닫은 뒤 서명해 보낸다. 그 밖에(취소·닫기·만료·잠금·
/// 무효) 닫히면 서명하지 않는다([AiRoomsController.cancelSignature]).
Future<void> showAiSignatureSheet(
  BuildContext context, {
  required AiRoomsController ai,
  required AiApprovalCard card,
  required String roomName,
  required Duration Function() clock,
  Listenable? changes,
}) async {
  final approved = await showModalBottomSheet<bool>(
    context: context,
    isScrollControlled: true,
    useSafeArea: true,
    showDragHandle: true,
    builder: (_) => AiSignatureSheet(
      ai: ai,
      card: card,
      roomName: roomName,
      clock: clock,
      changes: changes,
    ),
  );
  if (approved == true) {
    try {
      await ai.confirmSignature(card);
    } on Object catch (_) {
      // 이미 무효: 서명하지 않았다.
    }
  } else {
    ai.cancelSignature(card);
  }
}

class AiSignatureSheet extends StatefulWidget {
  const AiSignatureSheet({
    super.key,
    required this.ai,
    required this.card,
    required this.roomName,
    required this.clock,
    this.changes,
  });

  final AiRoomsController ai;
  final AiApprovalCard card;
  final String roomName;

  /// 컨트롤러와 같은 단조 시계(`RoomRepository.monotonicNow`).
  final Duration Function() clock;

  /// 컨트롤러 변경 통지. 흐름이 `challenged` 가 아니게 되면(잠금·세션 변경·연결 끊김·다른 답)
  /// 기다리지 않고 바로 닫힌다.
  final Listenable? changes;

  @override
  State<AiSignatureSheet> createState() => _AiSignatureSheetState();
}

class _AiSignatureSheetState extends State<AiSignatureSheet> {
  final GlobalKey _contentKey = GlobalKey();
  Timer? _tick;
  Timer? _dwell;
  AppLock? _lock;

  /// 이 시트의 경로. 닫을 때 이 경로만 없앤다(위에 다른 경로가 있어도 그것을 닫지 않는다).
  ModalRoute<Object?>? _route;

  /// 진입 애니메이션을 기다리는 중이면 그 애니메이션.
  Animation<double>? _entrance;
  ScrollController? _scroll;
  AiAnswerFlow? _flowAtOpen;
  bool _closing = false;
  bool _shown = false;
  bool _ready = false;
  bool _moreBelow = false;

  /// 내용의 끝까지 한 번이라도 화면에 들어왔다(작업 폴더·digest 까지 보였다).
  bool _seenEnd = false;

  AiAnswerFlow? get _flow => widget.card.flow;

  /// challenge 를 받은 때부터 30초(컨트롤러와 같은 단조 시계).
  Duration get _left {
    final at = _flow?.challengeReceivedAt;
    if (at == null) return Duration.zero;
    final l = AiRoomLimits.challengeTtl - (widget.clock() - at);
    return l.isNegative ? Duration.zero : l;
  }

  /// 만료·무효·다른 시도로 바뀜: 서명하지 않고 닫아야 한다.
  bool get _invalid =>
      _left == Duration.zero ||
      !identical(widget.card.flow, _flowAtOpen) ||
      _flow?.stage != AiAnswerStage.challenged;

  @override
  void initState() {
    super.initState();
    _flowAtOpen = widget.card.flow;
    PrivacyChannel.retainSecure();
    widget.changes?.addListener(_onChanged);
    WidgetsBinding.instance.addPostFrameCallback((_) => _afterLayout());
    // 남은 시간 표시와 만료(단조 시계) 확인.
    _tick = Timer.periodic(const Duration(milliseconds: 500), (_) {
      if (!mounted) return;
      if (_invalid) {
        _close(false); // 만료·무효: 서명하지 않는다.
      } else {
        setState(() {});
        _updateMore();
      }
    });
  }

  /// 컨트롤러가 바뀌었다고 알렸다: 흐름이 무효가 되었으면 바로 닫는다.
  void _onChanged() {
    if (!mounted || _closing) return;
    if (_invalid) _close(false);
  }

  /// 서명에 묶이는 값을 모두 담은 내용이 배치되고 시트 진입 애니메이션이 끝난 뒤에야 보였다고
  /// 표시하고([AiAnswerFlow.markShown]) 머무름 시간을 잰다. 컨트롤러도 같은 시각부터
  /// [AiRoomLimits.approvalDwell] 을 다시 잰다.
  void _afterLayout() {
    if (!mounted || _closing || _shown) return;
    final box = _contentKey.currentContext?.findRenderObject();
    if (box is! RenderBox || !box.hasSize) {
      WidgetsBinding.instance.addPostFrameCallback((_) => _afterLayout());
      return;
    }
    final anim = _route?.animation;
    if (anim != null && anim.status != AnimationStatus.completed) {
      if (_entrance == null) {
        _entrance = anim;
        anim.addStatusListener(_onEntrance);
      }
      return;
    }
    _shown = true;
    _flow?.markShown();
    _updateMore();
    _dwell = Timer(kApprovalDwell, () {
      if (mounted) setState(() => _ready = true);
    });
  }

  void _onEntrance(AnimationStatus s) {
    if (s != AnimationStatus.completed) return;
    _entrance?.removeStatusListener(_onEntrance);
    _entrance = null;
    _afterLayout();
  }

  void _updateMore() {
    final s = _scroll;
    if (!mounted || s == null || !s.hasClients) return;
    final more = s.position.extentAfter > 1;
    final seen = _seenEnd || (_shown && !more);
    if (more != _moreBelow || seen != _seenEnd) {
      setState(() {
        _moreBelow = more;
        _seenEnd = seen;
      });
    }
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

  void _close(bool approved) {
    if (_closing || !mounted) return;
    _closing = true;
    closeSheetRoute(context, _route, approved);
  }

  @override
  void dispose() {
    _tick?.cancel();
    _dwell?.cancel();
    _entrance?.removeStatusListener(_onEntrance);
    widget.changes?.removeListener(_onChanged);
    _lock?.removeListener(_onLock);
    PrivacyChannel.releaseSecure();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final f = _flow;
    final c = f?.challenge;
    final theme = Theme.of(context);
    final p = AppPalette.of(context);
    if (f == null || c == null) {
      return const SizedBox(height: 120, child: Center(child: Text('서명할 요청이 없습니다')));
    }
    final mono = AppFonts.monoStyle(fontSize: 13, color: p.text, height: 1.45);
    final targetStyle = AppFonts.monoStyle(fontSize: 19, fontWeight: FontWeight.w700, color: p.text, height: 1.35);
    final excerptStyle = AppFonts.monoStyle(fontSize: 15, color: p.text, height: 1.5);
    final left = _left;
    final urgent = left.inSeconds <= 10;
    final option = widget.card.detected.options.where((o) => o.id == f.optionId).firstOrNull;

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

    return DraggableScrollableSheet(
      key: const ValueKey('ai-sign-sheet'),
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
                          const AppAvatar(icon: Icons.fingerprint, tone: Tone.accent, size: 40),
                          const SizedBox(width: Space.x3),
                          Expanded(child: Text('AI CLI 응답 서명', style: theme.textTheme.titleLarge)),
                        ],
                      ),
                      const SizedBox(height: Space.x3),
                      Text(
                        aiDetectedNotice,
                        key: const ValueKey('ai-sign-notice'),
                        style: theme.textTheme.bodyMedium?.copyWith(color: p.warn),
                      ),
                      const SizedBox(height: Space.x2),
                      Text(
                        '서명하면 고른 답이 이 CLI의 입력으로 쓰입니다. 아래 원문은 화면에서 감지한 것이며 '
                        '실제로 무엇을 승인하는지는 확인되지 않았습니다. '
                        '보이지 않는 문자와 오른쪽에서 왼쪽으로 쓰는 문자는 ⟨U+XXXX⟩ 로, 줄바꿈은 ↵ 로 표시합니다. '
                        '끝까지 스크롤해 모든 값을 본 뒤에 서명할 수 있습니다.',
                        style: theme.textTheme.bodyMedium?.copyWith(color: p.textMuted),
                      ),
                      const SizedBox(height: Space.x3),
                      Semantics(
                        label: '남은 서명 시간 ${left.inSeconds}초',
                        child: Container(
                          key: const ValueKey('ai-sign-expiry'),
                          padding: const EdgeInsets.symmetric(horizontal: Space.x3, vertical: Space.x2),
                          decoration: BoxDecoration(
                            color: urgent ? p.dangerSoft : p.surfaceAlt,
                            borderRadius: BorderRadius.circular(Radii.control),
                            border: Border.all(color: urgent ? p.softBorder(p.danger) : p.border),
                          ),
                          child: Row(
                            children: [
                              Icon(Icons.timer_outlined, size: 18, color: urgent ? p.danger : p.textMuted),
                              const SizedBox(width: Space.x2),
                              Expanded(
                                child: Text(
                                  '만료까지 ${left.inSeconds}초 (${revealForSigning(c.expiresAt)}) · 시간이 지나면 보내지 않습니다',
                                  style: theme.textTheme.bodySmall?.copyWith(color: urgent ? p.danger : p.text),
                                ),
                              ),
                            ],
                          ),
                        ),
                      ),
                      const SizedBox(height: Space.x5),
                      field(
                        '대상 (실행 프로필)',
                        RevealedText(c.target, style: targetStyle, revealRtl: true),
                        key: const ValueKey('ai-sign-target'),
                      ),
                      field(
                        '고른 답',
                        RevealedText(
                          option == null
                              ? aiOptionMeaning(f.optionId)
                              : '${aiOptionMeaning(option.id)} · ${option.label}',
                          style: mono,
                          revealRtl: true,
                        ),
                        key: const ValueKey('ai-sign-option'),
                      ),
                      field(
                        '감지 원문 (전체)',
                        RevealedText(c.text, key: const ValueKey('ai-sign-excerpt'), style: excerptStyle, revealRtl: true),
                        boxed: true,
                      ),
                      field(
                        '작업 폴더',
                        c.cwd.isEmpty ? Text('없음', style: mono) : RevealedText(c.cwd, style: mono, revealRtl: true),
                        key: const ValueKey('ai-sign-cwd'),
                      ),
                      Divider(height: Space.x5, color: p.border),
                      field(
                        '프로필 (ID · digest)',
                        RevealedText('${c.profileId} · ${c.profileDigest}', style: mono, revealRtl: true),
                        key: const ValueKey('ai-sign-digest'),
                      ),
                      field(
                        '방',
                        RevealedText(
                          '${widget.roomName} (${c.roomId})',
                          style: theme.textTheme.bodyMedium,
                          revealRtl: true,
                        ),
                        key: const ValueKey('ai-sign-room'),
                      ),
                      RevealedText(
                        '세션 ${c.sessionId} · 세대 ${c.generation} · 요청 ${c.requestId}',
                        key: const ValueKey('ai-sign-ids'),
                        style: theme.textTheme.bodySmall,
                        revealRtl: true,
                      ),
                    ],
                  ),
                ),
              ),
            ),
            if (_moreBelow)
              Container(
                key: const ValueKey('ai-sign-more'),
                width: double.infinity,
                decoration: BoxDecoration(
                  color: p.warnSoft,
                  border: Border(top: BorderSide(color: p.softBorder(p.warn))),
                ),
                padding: const EdgeInsets.symmetric(horizontal: Space.x5, vertical: 6),
                child: Text(
                  '▼ 아래에 더 있음 — 끝까지 스크롤해 확인하세요',
                  style: theme.textTheme.bodySmall?.copyWith(color: p.warn, fontWeight: FontWeight.w600),
                ),
              ),
            DecoratedBox(
              decoration: BoxDecoration(border: Border(top: BorderSide(color: p.border))),
              child: SafeArea(
                top: false,
                child: Padding(
                  padding: const EdgeInsets.fromLTRB(Space.x4, Space.x3, Space.x4, Space.x3),
                  child: Row(
                    children: [
                      Expanded(
                        child: OutlinedButton(
                          key: const ValueKey('ai-sign-cancel'),
                          onPressed: () => _close(false),
                          child: const Text('취소 (보내지 않음)', textAlign: TextAlign.center),
                        ),
                      ),
                      const SizedBox(width: Space.x2),
                      Expanded(
                        child: FilledButton.icon(
                          key: const ValueKey('ai-sign-approve'),
                          onPressed: !_ready || !_seenEnd || _closing || left == Duration.zero ? null : () => _close(true),
                          icon: const Icon(Icons.fingerprint),
                          label: Text(
                            _shown && !_seenEnd
                                ? '끝까지 스크롤한 뒤 서명'
                                : _ready
                                ? '서명 (생체·기기 인증)'
                                : '내용 확인 중…',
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
