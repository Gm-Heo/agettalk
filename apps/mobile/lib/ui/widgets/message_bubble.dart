import 'package:flutter/material.dart';

import '../theme.dart';
import 'safe_cli_text.dart';

/// 채팅 말풍선. [fromUser] 가 true 면 오른쪽 강조색, CLI 출력은 왼쪽 카드.
class MessageBubble extends StatelessWidget {
  const MessageBubble({
    super.key,
    required this.text,
    required this.fromUser,
    this.caption,
  });

  final String text;
  final bool fromUser;
  final String? caption;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final p = AppPalette.of(context);
    final fg = fromUser ? p.onAccent : p.text;
    return Align(
      alignment: fromUser ? Alignment.centerRight : Alignment.centerLeft,
      child: ConstrainedBox(
        constraints: BoxConstraints(
          maxWidth: MediaQuery.sizeOf(context).width * 0.85,
        ),
        child: Container(
          margin: const EdgeInsets.symmetric(vertical: Space.x1),
          padding: const EdgeInsets.fromLTRB(14, 10, 14, 10),
          decoration: BoxDecoration(
            color: fromUser ? p.accent : p.surface,
            border: fromUser ? null : Border.all(color: p.border),
            borderRadius: BorderRadius.only(
              topLeft: const Radius.circular(Radii.bubble),
              topRight: const Radius.circular(Radii.bubble),
              bottomLeft: Radius.circular(fromUser ? Radii.bubble : Radii.bubbleTail),
              bottomRight: Radius.circular(fromUser ? Radii.bubbleTail : Radii.bubble),
            ),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              if (caption != null)
                Padding(
                  padding: const EdgeInsets.only(bottom: Space.x1),
                  child: Text(
                    caption!,
                    style: theme.textTheme.labelSmall?.copyWith(
                      color: fg.withValues(alpha: 0.7),
                    ),
                  ),
                ),
              fromUser
                  ? SelectableText(text, style: TextStyle(color: fg))
                  : SafeCliText(text, style: TextStyle(color: fg)),
            ],
          ),
        ),
      ),
    );
  }
}
