/// 채팅 말풍선의 작은 부속(단체방·1:1 AI 방이 함께 쓴다): 보낸·받은 시각(`HH:mm`), 날이 바뀌는
/// 자리의 날짜 구분선, 길게 눌러 "복사" 메뉴, "재시도" 작은 버튼.
///
/// - 시각은 기기 시간대로 보인다(서버 timestamp 는 UTC).
/// - 복사는 [SensitiveClipboard] 한 길로만 하며 숨은 문자를 뺀다([sanitizeCliText]). 비밀·가린 메시지는
///   부르는 쪽이 [CopyableBubble.copyText] 를 null 로 넘겨 메뉴를 만들지 않는다.
library;

import 'dart:async';

import 'package:flutter/material.dart';

import '../sensitive_clipboard.dart';
import '../theme.dart';
import 'safe_cli_text.dart';

String _two(int v) => v.toString().padLeft(2, '0');

/// 기기 시간대의 `HH:mm`.
String chatClock(DateTime t) {
  final l = t.toLocal();
  return '${_two(l.hour)}:${_two(l.minute)}';
}

const List<String> _weekdays = ['월', '화', '수', '목', '금', '토', '일'];

/// 날짜 구분선의 글: `2026년 12월 11일 (목)`.
String chatDayLabel(DateTime t) {
  final l = t.toLocal();
  return '${l.year}년 ${l.month}월 ${l.day}일 (${_weekdays[l.weekday - 1]})';
}

/// 날짜 구분선 위젯 key 용 `yyyy-mm-dd`(기기 시간대).
String chatDayKey(DateTime t) {
  final l = t.toLocal();
  return '${l.year}-${_two(l.month)}-${_two(l.day)}';
}

bool _sameDay(DateTime a, DateTime b) {
  final x = a.toLocal(), y = b.toLocal();
  return x.year == y.year && x.month == y.month && x.day == y.day;
}

/// 오래된 것부터 놓인 시각들([ats])에서 항목 앞에 날짜 구분선이 올 자리: 같은 길이의 목록이며 구분선이
/// 필요한 자리에 그 날(시각), 아니면 null. 시각을 모르는 항목은 건너뛴다(구분선을 만들지 않는다).
List<DateTime?> chatDayBreaks(List<DateTime?> ats) {
  DateTime? prev;
  final out = <DateTime?>[];
  for (final t in ats) {
    if (t != null && (prev == null || !_sameDay(prev, t))) {
      out.add(t);
    } else {
      out.add(null);
    }
    if (t != null) prev = t;
  }
  return out;
}

/// 말풍선 아래·옆의 작은 시각.
class ChatTime extends StatelessWidget {
  const ChatTime(this.at, {super.key});
  final DateTime at;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    return Text(
      chatClock(at),
      key: const ValueKey('chat-time'),
      style: Theme.of(context).textTheme.labelSmall?.copyWith(
        color: p.textDim,
        fontSize: 10.5,
        fontFeatures: const [FontFeature.tabularFigures()],
      ),
    );
  }
}

/// 날이 바뀌는 자리의 가는 구분선과 날짜.
class ChatDayDivider extends StatelessWidget {
  const ChatDayDivider({super.key, required this.day});
  final DateTime day;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final line = Expanded(child: Divider(color: p.border, height: 1, thickness: 1));
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: Space.x3),
      child: Row(
        children: [
          line,
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: Space.x3),
            child: Text(
              chatDayLabel(day),
              style: Theme.of(context).textTheme.labelSmall?.copyWith(
                color: p.textMuted,
                letterSpacing: 0.4,
              ),
            ),
          ),
          line,
        ],
      ),
    );
  }
}

/// 원격 텍스트를 복사하고 짧게 알린다.
Future<void> copyChatText(BuildContext context, String text, {String done = '복사했습니다'}) async {
  final messenger = ScaffoldMessenger.maybeOf(context);
  try {
    await SensitiveClipboard.copy(sanitizeCliText(text));
  } on Object catch (_) {
    messenger?.showSnackBar(const SnackBar(content: Text('복사하지 못했습니다')));
    return;
  }
  messenger?.showSnackBar(SnackBar(content: Text(done)));
}

/// 길게 누르면 작은 메뉴("복사")를 띄우는 말풍선. [copyText] 가 null 이면(비밀·가린 메시지) 아무것도
/// 하지 않는다. 링크 탭 등 안쪽의 짧은 탭은 그대로 간다.
class CopyableBubble extends StatelessWidget {
  const CopyableBubble({super.key, required this.copyText, required this.child});

  /// 복사할 원문(에이전트 답이면 Markdown 원문). null 이면 복사할 수 없다.
  final String? copyText;
  final Widget child;

  Future<void> _menu(BuildContext context, Offset at) async {
    final text = copyText;
    if (text == null) return;
    final overlay = Overlay.of(context).context.findRenderObject() as RenderBox?;
    if (overlay == null) return;
    final pick = await showMenu<String>(
      context: context,
      position: RelativeRect.fromRect(
        Rect.fromLTWH(at.dx, at.dy, 1, 1),
        Offset.zero & overlay.size,
      ),
      items: const [
        PopupMenuItem(
          key: ValueKey('chat-copy'),
          value: 'copy',
          height: 40,
          child: Row(
            children: [Icon(Icons.copy_rounded, size: 18), SizedBox(width: Space.x2), Text('복사')],
          ),
        ),
      ],
    );
    if (pick == 'copy' && context.mounted) await copyChatText(context, text);
  }

  @override
  Widget build(BuildContext context) {
    if (copyText == null) return child;
    return GestureDetector(
      behavior: HitTestBehavior.opaque,
      onLongPressStart: (d) => unawaited(_menu(context, d.globalPosition)),
      child: child,
    );
  }
}

/// 상태 칩 옆의 작은 "재시도". [onPressed] 가 null 이면 꺼진다(연결 끊김·잠김).
class ChatRetryButton extends StatelessWidget {
  const ChatRetryButton({
    super.key,
    required this.onPressed,
    this.label = '재시도',
    this.icon = Icons.refresh_rounded,
  });
  final VoidCallback? onPressed;
  final String label;
  final IconData icon;

  @override
  Widget build(BuildContext context) => TextButton.icon(
    onPressed: onPressed,
    style: TextButton.styleFrom(
      visualDensity: VisualDensity.compact,
      padding: const EdgeInsets.symmetric(horizontal: Space.x2),
      minimumSize: const Size(0, 28),
      tapTargetSize: MaterialTapTargetSize.shrinkWrap,
      textStyle: Theme.of(context).textTheme.labelSmall,
    ),
    icon: Icon(icon, size: 14),
    label: Text(label),
  );
}

/// 칩 옆의 작은 안내(예: "다시 보냄", "다시 입력해 주세요").
class ChatMetaNote extends StatelessWidget {
  const ChatMetaNote(this.text, {super.key});
  final String text;

  @override
  Widget build(BuildContext context) => Text(
    text,
    style: Theme.of(context).textTheme.labelSmall?.copyWith(color: AppPalette.of(context).textMuted),
  );
}

/// "전달됐을 수 있음" 확인. 다시 보내려면 true.
Future<bool> confirmResendUnknown(BuildContext context) async {
  final ok = await showDialog<bool>(
    context: context,
    builder: (ctx) => AlertDialog(
      content: const Text('이미 전달됐을 수 있습니다. 다시 보낼까요?'),
      actions: [
        TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('취소')),
        FilledButton(
          key: const ValueKey('chat-resend-confirm'),
          onPressed: () => Navigator.pop(ctx, true),
          child: const Text('다시 보내기'),
        ),
      ],
    ),
  );
  return ok == true;
}
