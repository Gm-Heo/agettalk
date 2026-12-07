/// 큰 고정폭 제목: 문장에서 지정한 단어만 밝게, 나머지는 흐리게 (Mono Dusk).
///
/// 실제 글자는 [text] 그대로인 일반 `Text.rich` 이다(스크린 리더는 한 문장으로 읽는다).
/// 원격 텍스트(방 이름 등)를 넣지 않는다: 앱이 정한 문구 전용이다.
library;

import 'package:flutter/material.dart';

import '../theme.dart';

class DimHeadline extends StatelessWidget {
  const DimHeadline(
    this.text, {
    super.key,
    this.highlight = const [],
    this.fontSize = 30,
    this.textAlign = TextAlign.start,
  });

  final String text;

  /// 밝게 보일 단어(문장 안에서 처음 나오는 곳부터 모두). 하나도 없으면 문장 전체를 밝게 둔다.
  final List<String> highlight;
  final double fontSize;
  final TextAlign textAlign;

  /// [text] 를 (조각, 밝음) 으로 나눈다. 조각을 이으면 항상 [text] 와 같다.
  static List<(String, bool)> split(String text, List<String> highlight) {
    final words = [for (final w in highlight) if (w.isNotEmpty) w];
    final out = <(String, bool)>[];
    var i = 0;
    var plainStart = 0;
    while (i < text.length) {
      String? hit;
      for (final w in words) {
        if (text.startsWith(w, i) && (hit == null || w.length > hit.length)) hit = w;
      }
      if (hit == null) {
        i++;
        continue;
      }
      if (i > plainStart) out.add((text.substring(plainStart, i), false));
      out.add((hit, true));
      i += hit.length;
      plainStart = i;
    }
    if (plainStart < text.length) out.add((text.substring(plainStart), false));
    return out;
  }

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final parts = split(text, highlight);
    final anyBright = parts.any((e) => e.$2);
    final base = AppFonts.monoStyle(
      fontSize: fontSize,
      fontWeight: FontWeight.w500,
      height: 1.25,
    ).copyWith(letterSpacing: -fontSize * 0.02);
    return Text.rich(
      TextSpan(
        children: [
          for (final (s, bright) in parts)
            TextSpan(
              text: s,
              style: base.copyWith(color: bright || !anyBright ? p.text : p.headlineDim),
            ),
        ],
      ),
      textAlign: textAlign,
    );
  }
}
