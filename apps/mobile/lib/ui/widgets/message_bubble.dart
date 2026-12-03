import 'package:flutter/material.dart';

import 'safe_cli_text.dart';

/// 채팅 말풍선. [fromUser] 가 true 면 오른쪽, CLI 출력은 왼쪽.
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
    final scheme = theme.colorScheme;
    final bg = fromUser ? scheme.primary : scheme.surfaceContainerHigh;
    final fg = fromUser ? scheme.onPrimary : scheme.onSurface;
    return Align(
      alignment: fromUser ? Alignment.centerRight : Alignment.centerLeft,
      child: ConstrainedBox(
        constraints: BoxConstraints(
          maxWidth: MediaQuery.sizeOf(context).width * 0.85,
        ),
        child: Container(
          margin: const EdgeInsets.symmetric(vertical: 4),
          padding: const EdgeInsets.fromLTRB(12, 8, 12, 8),
          decoration: BoxDecoration(
            color: bg,
            borderRadius: BorderRadius.only(
              topLeft: const Radius.circular(16),
              topRight: const Radius.circular(16),
              bottomLeft: Radius.circular(fromUser ? 16 : 4),
              bottomRight: Radius.circular(fromUser ? 4 : 16),
            ),
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              if (caption != null)
                Padding(
                  padding: const EdgeInsets.only(bottom: 4),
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
