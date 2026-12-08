/// 구역 이름: 작은 대문자 + 넓은 자간 + 고정폭 (Mono Dusk, 예: `ROOMS`).
library;

import 'package:flutter/material.dart';

import '../theme.dart';

class SectionLabel extends StatelessWidget {
  const SectionLabel(this.text, {super.key, this.trailing, this.padding});

  final String text;

  /// 오른쪽 끝(개수 등).
  final Widget? trailing;
  final EdgeInsetsGeometry? padding;

  /// 화면에 그려지는 글자(대문자). 한글은 그대로다.
  String get shown => text.toUpperCase();

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final style = AppFonts.monoStyle(
      fontSize: 11,
      color: p.textMuted,
      fontWeight: FontWeight.w500,
      height: 1.3,
    ).copyWith(letterSpacing: 1.8);
    return Padding(
      padding: padding ?? const EdgeInsets.fromLTRB(Space.x5, Space.x6, Space.x5, Space.x2),
      child: Row(
        children: [
          Expanded(
            child: Semantics(
              header: true,
              label: text,
              child: ExcludeSemantics(child: Text(shown, style: style)),
            ),
          ),
          ?trailing,
        ],
      ),
    );
  }
}
