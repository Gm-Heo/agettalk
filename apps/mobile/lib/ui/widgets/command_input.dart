/// 방 입력창 (요청서 §3, 설계 §5.1 `command_input`).
///
/// - 일반 조회: 고정 문형만. Enter(전송 키)로 보낼 수 있다.
/// - 직접 모드: 텍스트가 정확히 `@c ` 또는 `@c\n` 으로 시작할 때([directCommand], Bridge 와 같은
///   판별). 입력창이 "직접 명령"(SSH)·"직접 SQL"(DB)로 바뀌고, **Enter 는 줄바꿈일 뿐 보내지
///   않는다.** 실행 버튼으로만 보낸다. 여러 줄을 모두 보여 준다.
library;

import 'package:flutter/material.dart';

import '../../protocol/rooms.dart';
import '../theme.dart';
import 'motion_kit.dart';

class CommandInput extends StatefulWidget {
  const CommandInput({
    super.key,
    required this.controller,
    required this.kind,
    required this.enabled,
    required this.onRun,
  });

  final TextEditingController controller;
  final RoomKind kind;
  final bool enabled;

  /// 보낼 원문 전체(`@c ` 포함)를 받는다.
  final ValueChanged<String> onRun;

  @override
  State<CommandInput> createState() => _CommandInputState();
}

class _CommandInputState extends State<CommandInput> {
  bool get _direct => directCommand(widget.controller.text) != null;

  void _run() {
    final text = widget.controller.text;
    if (text.trim().isEmpty || !widget.enabled) return;
    widget.onRun(text);
  }

  /// 전송 키. 직접 모드면 아무것도 하지 않는다(실행 버튼만 보낸다).
  void _onSubmitted(String _) {
    if (_direct) return;
    _run();
  }

  @override
  Widget build(BuildContext context) {
    return ValueListenableBuilder<TextEditingValue>(
      valueListenable: widget.controller,
      builder: (context, value, _) {
        final direct = directCommand(value.text) != null;
        final p = AppPalette.of(context);
        final theme = Theme.of(context);
        final modeLabel = direct
            ? (widget.kind == RoomKind.db ? '직접 SQL' : '직접 명령')
            : '일반 조회';
        final canSend = widget.enabled && value.text.trim().isNotEmpty;
        // 직접 모드는 경고 색 테두리로 입력창 자체가 달라 보이게 한다.
        final edge = direct ? p.softBorder(p.warn) : p.border;
        OutlineInputBorder border(Color c, [double w = 1]) => OutlineInputBorder(
          borderRadius: BorderRadius.circular(Radii.input),
          borderSide: BorderSide(color: c, width: w),
        );
        return Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Semantics(
              liveRegion: true,
              child: AnimatedContainer(
                key: const ValueKey('input-mode'),
                duration: Motion.of(context, Motion.fast),
                padding: const EdgeInsets.symmetric(horizontal: Space.x2, vertical: 3),
                decoration: BoxDecoration(
                  color: direct ? p.warnSoft : p.surface,
                  borderRadius: BorderRadius.circular(Radii.chip),
                  border: Border.all(color: edge),
                ),
                child: Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Icon(
                      direct ? Icons.terminal : Icons.search,
                      size: 14,
                      color: direct ? p.warn : p.textMuted,
                    ),
                    const SizedBox(width: 6),
                    Flexible(
                      child: Text(
                        direct
                            ? '$modeLabel · Enter는 줄바꿈, 실행 버튼으로 보냅니다'
                            : modeLabel,
                        style: theme.textTheme.labelSmall?.copyWith(
                          fontWeight: direct ? FontWeight.w700 : FontWeight.w600,
                          color: direct ? p.warn : p.textMuted,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ),
            const SizedBox(height: Space.x2),
            Row(
              crossAxisAlignment: CrossAxisAlignment.end,
              children: [
                Expanded(
                  child: ConstrainedBox(
                    constraints: BoxConstraints(
                      maxHeight: MediaQuery.sizeOf(context).height * 0.35,
                    ),
                    child: TextField(
                      key: const ValueKey('chat-input'),
                      controller: widget.controller,
                      enabled: widget.enabled,
                      minLines: 1,
                      maxLines: null,
                      keyboardType: TextInputType.multiline,
                      textInputAction: direct
                          ? TextInputAction.newline
                          : TextInputAction.send,
                      onSubmitted: direct ? null : _onSubmitted,
                      // 명령에 비밀이 들어갈 수 있다: 자동 수정·키보드 학습을 끈다.
                      autocorrect: false,
                      enableIMEPersonalizedLearning: false,
                      enableSuggestions: !direct,
                      smartDashesType: SmartDashesType.disabled,
                      smartQuotesType: SmartQuotesType.disabled,
                      style: direct
                          ? AppFonts.monoStyle(fontSize: 14, color: p.text)
                          : theme.textTheme.bodyLarge,
                      decoration: InputDecoration(
                        hintText: widget.enabled
                            ? (widget.kind == RoomKind.db
                                  ? '예: 테이블 목록 보여줘 · @c SELECT …'
                                  : '예: /home 파일목록 보여줘 · @c ls -al')
                            : '연결되지 않음',
                        hintMaxLines: 1,
                        fillColor: widget.enabled ? p.surface : p.bg,
                        contentPadding: const EdgeInsets.symmetric(
                          horizontal: 18,
                          vertical: 12,
                        ),
                        enabledBorder: border(edge),
                        focusedBorder: border(direct ? p.warn : p.accent, 1.5),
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
                      key: const ValueKey('chat-send'),
                      tooltip: direct ? '$modeLabel 실행' : '조회 보내기',
                      style: IconButton.styleFrom(
                        backgroundColor: direct ? p.warn : p.accent,
                        foregroundColor: direct ? (p.isDark ? p.bg : Colors.white) : p.onAccent,
                        disabledBackgroundColor: p.surfaceAlt,
                        disabledForegroundColor: p.textMuted,
                        shape: const CircleBorder(),
                      ),
                      icon: Icon(direct ? Icons.play_arrow_rounded : Icons.arrow_upward_rounded),
                      onPressed: canSend ? _run : null,
                    ),
                  ),
                ),
              ],
            ),
          ],
        );
      },
    );
  }
}
