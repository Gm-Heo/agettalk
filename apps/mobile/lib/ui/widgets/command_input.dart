/// 방 입력창 (요청서 §3, 설계 §5.1 `command_input`).
///
/// - 일반 조회: 고정 문형만. Enter(전송 키)로 보낼 수 있다.
/// - 직접 모드: 텍스트가 정확히 `@c ` 또는 `@c\n` 으로 시작할 때([directCommand], Bridge 와 같은
///   판별). 입력창이 "직접 명령"(SSH)·"직접 SQL"(DB)로 바뀌고, **Enter 는 줄바꿈일 뿐 보내지
///   않는다.** 실행 버튼으로만 보낸다. 여러 줄을 모두 보여 준다.
/// - 직접 SQL(DB): 줄바꿈하면 윗줄의 들여쓰기를 이어 가고(`(` 로 끝나면 두 칸 더), 들여쓰기·
///   내어쓰기 버튼이 선택한 줄들을 두 칸씩 옮긴다(L14). 첫 줄(`@c` 가 있는 줄)은 옮기지 않는다.
/// - 즐겨찾기(L13): 템플릿만, 사용자가 저장할 때만([QueryFavorites]).
library;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../protocol/rooms.dart';
import '../../session/query_favorites.dart';
import '../theme.dart';
import 'motion_kit.dart';

const String _indentUnit = '  ';

/// 줄바꿈 하나를 친 직후면 윗줄의 들여쓰기를 이어 붙인다. 그 밖의 편집은 그대로 둔다.
TextEditingValue sqlAutoIndent(TextEditingValue old, TextEditingValue next) {
  final sel = next.selection;
  if (!sel.isValid || !sel.isCollapsed || sel.start < 1) return next;
  final pos = sel.start;
  if (next.text.length != old.text.length + 1 || next.text[pos - 1] != '\n') {
    return next;
  }
  if (next.text.replaceRange(pos - 1, pos, '') != old.text) return next;
  final lineStart = pos < 2 ? 0 : next.text.lastIndexOf('\n', pos - 2) + 1;
  final line = next.text.substring(lineStart, pos - 1);
  final lead = RegExp(r'^[ \t]*').firstMatch(line)!.group(0)!;
  final indent = line.trimRight().endsWith('(') ? '$lead$_indentUnit' : lead;
  if (indent.isEmpty) return next;
  return TextEditingValue(
    text: next.text.replaceRange(pos, pos, indent),
    selection: TextSelection.collapsed(offset: pos + indent.length),
  );
}

/// 선택한 줄들(커서만 있으면 그 줄)을 두 칸 들이거나([outdent] 면 내어) 쓴다. 첫 줄은 그대로.
TextEditingValue indentLines(TextEditingValue v, {required bool outdent}) {
  final text = v.text;
  final sel = v.selection.isValid
      ? v.selection
      : TextSelection.collapsed(offset: text.length);
  final firstNl = text.indexOf('\n');
  if (firstNl < 0) return v;
  var i = sel.start == 0 ? 0 : text.lastIndexOf('\n', sel.start - 1) + 1;
  if (i == 0) i = firstNl + 1;
  if (i > sel.end) return v;
  final out = StringBuffer(text.substring(0, i));
  var a = sel.start;
  var b = sel.end;
  var shift = 0;
  int moved(int o, int lineStart, int cut, int add) {
    if (o < lineStart) return o;
    if (cut > 0) return o < lineStart + cut ? lineStart : o - cut;
    return o + add;
  }

  while (true) {
    final nl = text.indexOf('\n', i);
    final end = nl < 0 ? text.length : nl;
    final line = text.substring(i, end);
    var cut = 0;
    var add = 0;
    if (outdent) {
      cut = line.startsWith(_indentUnit)
          ? 2
          : (line.startsWith(' ') || line.startsWith('\t') ? 1 : 0);
      out.write(line.substring(cut));
    } else {
      add = _indentUnit.length;
      out
        ..write(_indentUnit)
        ..write(line);
    }
    // 원래 좌표에서 이 줄의 효과를 적용한다(앞 줄들의 효과는 [shift] 에 쌓였다).
    if (sel.start >= i) a = moved(sel.start, i, cut, add) + shift;
    if (sel.end >= i) b = moved(sel.end, i, cut, add) + shift;
    shift += add - cut;
    final next = end + 1;
    final last =
        nl < 0 || next > sel.end || (!sel.isCollapsed && next == sel.end);
    if (last) {
      if (nl >= 0) out.write(text.substring(nl));
      break;
    }
    out.write('\n');
    i = next;
  }
  final t = out.toString();
  return TextEditingValue(
    text: t,
    selection: TextSelection(
      baseOffset: a.clamp(0, t.length),
      extentOffset: b.clamp(0, t.length),
    ),
  );
}

class CommandInput extends StatefulWidget {
  const CommandInput({
    super.key,
    required this.controller,
    required this.kind,
    required this.enabled,
    required this.onRun,
    this.favorites,
  });

  final TextEditingController controller;
  final RoomKind kind;
  final bool enabled;

  /// 템플릿 즐겨찾기 (L13). 없으면 버튼을 보이지 않는다.
  final QueryFavorites? favorites;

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

  late final TextInputFormatter _autoIndent = TextInputFormatter.withFunction(
    (old, next) => widget.kind == RoomKind.db && directCommand(next.text) != null
        ? sqlAutoIndent(old, next)
        : next,
  );

  void _shift({required bool outdent}) {
    final c = widget.controller;
    c.value = indentLines(c.value, outdent: outdent);
  }

  Future<void> _openFavorites() async {
    final fav = widget.favorites;
    if (fav == null) return;
    final picked = await showModalBottomSheet<String>(
      context: context,
      showDragHandle: true,
      useSafeArea: true,
      builder: (context) => _FavoritesSheet(
        favorites: fav,
        kind: widget.kind,
        current: widget.controller.text,
      ),
    );
    if (picked != null && mounted) {
      widget.controller.value = TextEditingValue(
        text: picked,
        selection: TextSelection.collapsed(offset: picked.length),
      );
    }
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
        // 입력 묶음(모드 표시·들여쓰기·보내기 버튼)은 "입력창 안"으로 친다: 여기를 눌러도
        // 키보드가 내려가지 않고, 바깥(메시지 목록 등)을 누를 때만 내려간다.
        return TextFieldTapRegion(
          child: Column(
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
            if (direct && widget.kind == RoomKind.db || widget.favorites != null)
              Row(
                mainAxisSize: MainAxisSize.min,
                children: [
                  if (direct && widget.kind == RoomKind.db) ...[
                    IconButton(
                      key: const ValueKey('sql-outdent'),
                      tooltip: '내어쓰기',
                      visualDensity: VisualDensity.compact,
                      iconSize: 18,
                      icon: const Icon(Icons.format_indent_decrease),
                      onPressed: widget.enabled ? () => _shift(outdent: true) : null,
                    ),
                    IconButton(
                      key: const ValueKey('sql-indent'),
                      tooltip: '들여쓰기',
                      visualDensity: VisualDensity.compact,
                      iconSize: 18,
                      icon: const Icon(Icons.format_indent_increase),
                      onPressed: widget.enabled ? () => _shift(outdent: false) : null,
                    ),
                  ],
                  if (widget.favorites != null)
                    IconButton(
                      key: const ValueKey('favorites-open'),
                      tooltip: '즐겨찾기 (템플릿)',
                      visualDensity: VisualDensity.compact,
                      iconSize: 18,
                      icon: const Icon(Icons.star_outline_rounded),
                      onPressed: _openFavorites,
                    ),
                ],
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
                      inputFormatters: [_autoIndent],
                      minLines: 1,
                      maxLines: null,
                      keyboardType: TextInputType.multiline,
                      textInputAction: direct
                          ? TextInputAction.newline
                          : TextInputAction.send,
                      onSubmitted: direct ? null : _onSubmitted,
                      onTapOutside: (_) => FocusScope.of(context).unfocus(),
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
          ),
        );
      },
    );
  }
}

/// 즐겨찾기 목록. 고르면 그 템플릿을 입력창에 넣는다(보내지 않는다).
class _FavoritesSheet extends StatelessWidget {
  const _FavoritesSheet({
    required this.favorites,
    required this.kind,
    required this.current,
  });

  final QueryFavorites favorites;
  final RoomKind kind;
  final String current;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final p = AppPalette.of(context);
    return ListenableBuilder(
      listenable: favorites,
      builder: (context, _) {
        final items = favorites.of(kind);
        return Padding(
          padding: const EdgeInsets.fromLTRB(Space.x4, 0, Space.x4, Space.x4),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text('즐겨찾기 (템플릿)', style: theme.textTheme.titleMedium),
              const SizedBox(height: Space.x1),
              Text(
                '템플릿만 저장합니다. 비밀번호·개인정보 같은 실제 값은 넣지 마세요. '
                '이 기기 메모리에만 있고 앱을 끝내면 사라집니다.',
                style: theme.textTheme.bodySmall?.copyWith(color: p.textMuted),
              ),
              const SizedBox(height: Space.x2),
              Align(
                alignment: AlignmentDirectional.centerStart,
                child: TextButton.icon(
                  key: const ValueKey('favorites-save'),
                  icon: const Icon(Icons.star_rounded, size: 18),
                  label: const Text('지금 입력을 템플릿으로 저장'),
                  onPressed: current.trim().isEmpty
                      ? null
                      : () => favorites.add(kind, current),
                ),
              ),
              if (items.isEmpty)
                Padding(
                  padding: const EdgeInsets.all(Space.x2),
                  child: Text('저장한 템플릿이 없습니다', style: theme.textTheme.bodySmall),
                ),
              Flexible(
                child: ListView(
                  shrinkWrap: true,
                  children: [
                    for (final (i, t) in items.indexed)
                      ListTile(
                        key: ValueKey('favorite-$i'),
                        dense: true,
                        title: Text(
                          t,
                          maxLines: 3,
                          overflow: TextOverflow.ellipsis,
                          style: AppFonts.monoStyle(fontSize: 13, color: p.text),
                        ),
                        onTap: () => Navigator.of(context).pop(t),
                        trailing: IconButton(
                          key: ValueKey('favorite-remove-$i'),
                          tooltip: '지우기',
                          icon: const Icon(Icons.delete_outline, size: 18),
                          onPressed: () => favorites.remove(kind, t),
                        ),
                      ),
                  ],
                ),
              ),
            ],
          ),
        );
      },
    );
  }
}
