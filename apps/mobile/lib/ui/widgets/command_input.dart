/// 방 입력창 (요청서 §3, 설계 §5.1 `command_input`).
///
/// - 일반 조회: 고정 문형만. Enter(전송 키)로 보낼 수 있다.
/// - 직접 모드: 텍스트가 정확히 `@c ` 또는 `@c\n` 으로 시작할 때([directCommand], Bridge 와 같은
///   판별). 입력창이 "직접 명령"(SSH)·"직접 SQL"(DB)로 바뀌고, **Enter 는 줄바꿈일 뿐 보내지
///   않는다.** 실행 버튼으로만 보낸다. 여러 줄을 모두 보여 준다.
library;

import 'package:flutter/material.dart';

import '../../protocol/rooms.dart';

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
        final scheme = Theme.of(context).colorScheme;
        final modeLabel = direct
            ? (widget.kind == RoomKind.db ? '직접 SQL' : '직접 명령')
            : '일반 조회';
        return Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Semantics(
              liveRegion: true,
              child: Container(
                key: const ValueKey('input-mode'),
                padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
                decoration: BoxDecoration(
                  color: direct ? scheme.tertiaryContainer : scheme.surfaceContainerHigh,
                  borderRadius: BorderRadius.circular(6),
                ),
                child: Text(
                  direct
                      ? '$modeLabel · Enter는 줄바꿈, 실행 버튼으로 보냅니다'
                      : modeLabel,
                  style: TextStyle(
                    fontSize: 12,
                    fontWeight: direct ? FontWeight.bold : null,
                    color: direct ? scheme.onTertiaryContainer : null,
                  ),
                ),
              ),
            ),
            const SizedBox(height: 4),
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
                          ? const TextStyle(fontFamily: 'monospace')
                          : null,
                      decoration: InputDecoration(
                        hintText: widget.enabled
                            ? (widget.kind == RoomKind.db
                                  ? '예: 테이블 목록 보여줘 · @c SELECT …'
                                  : '예: /home 파일목록 보여줘 · @c ls -al')
                            : '연결되지 않음',
                        border: const OutlineInputBorder(),
                        isDense: true,
                      ),
                    ),
                  ),
                ),
                const SizedBox(width: 4),
                IconButton.filled(
                  key: const ValueKey('chat-send'),
                  tooltip: direct ? '$modeLabel 실행' : '조회 보내기',
                  icon: Icon(direct ? Icons.play_arrow : Icons.send),
                  onPressed: widget.enabled && value.text.trim().isNotEmpty
                      ? _run
                      : null,
                ),
              ],
            ),
          ],
        );
      },
    );
  }
}
