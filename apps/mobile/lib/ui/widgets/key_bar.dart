/// AI 방 키 막대 (설계 ai-cli-rooms §7 `key_bar`, §4.2 키 표).
///
/// Enter, Esc, ↑, ↓, Tab, Ctrl+C, y, n. 서버 고정 표의 이름(`message.key`)만 보낸다(바이트는
/// 서버가 정한다). 입력 권한(lease)을 이 기기가 가졌고 입력이 잠기지 않았을 때만 켠다.
library;

import 'package:flutter/material.dart';

import '../../protocol/ai_rooms.dart';
import '../ai_text.dart';
import '../theme.dart';
import 'ui_kit.dart';

/// 막대에 놓는 키(순서 그대로).
const List<AiKey> kAiKeyBarKeys = [
  AiKey.enter,
  AiKey.esc,
  AiKey.up,
  AiKey.down,
  AiKey.tab,
  AiKey.ctrlC,
  AiKey.y,
  AiKey.n,
];

class KeyBar extends StatelessWidget {
  const KeyBar({
    super.key,
    required this.enabled,
    required this.onKey,
    this.disabledReason,
  });

  final bool enabled;
  final ValueChanged<AiKey> onKey;

  /// 꺼져 있을 때 읽어 줄 이유(고정 문구).
  final String? disabledReason;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    return Semantics(
      container: true,
      label: enabled ? '키 막대' : '키 막대 (꺼짐${disabledReason == null ? '' : ': $disabledReason'})',
      child: SingleChildScrollView(
        key: const ValueKey('ai-key-bar'),
        scrollDirection: Axis.horizontal,
        child: Row(
          children: [
            for (final k in kAiKeyBarKeys)
              Padding(
                padding: const EdgeInsets.only(right: Space.x1 + 2),
                child: PressScale(
                  enabled: enabled,
                  child: OutlinedButton(
                    key: ValueKey('ai-key-${k.wire}'),
                    onPressed: enabled ? () => onKey(k) : null,
                    style: OutlinedButton.styleFrom(
                      minimumSize: const Size(44, 36),
                      padding: const EdgeInsets.symmetric(horizontal: Space.x3),
                      foregroundColor: p.text,
                      disabledForegroundColor: p.textMuted,
                      side: BorderSide(color: p.border),
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(Radii.chip),
                      ),
                    ),
                    child: Text(
                      aiKeyLabel(k).$1,
                      semanticsLabel: aiKeyLabel(k).$2,
                      style: AppFonts.monoStyle(fontSize: 13, fontWeight: FontWeight.w500),
                    ),
                  ),
                ),
              ),
          ],
        ),
      ),
    );
  }
}
