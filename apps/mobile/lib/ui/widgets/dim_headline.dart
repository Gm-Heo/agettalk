/// 큰 고정폭 제목: 문장에서 지정한 단어만 밝게, 나머지는 흐리게 (Mono Dusk).
///
/// 실제 글자는 [text] 그대로인 일반 `Text.rich` 이다(스크린 리더는 한 문장으로 읽는다).
/// 원격 텍스트(방 이름 등)를 넣지 않는다: 앱이 정한 문구 전용이다.
library;

import 'package:flutter/material.dart';

import '../motion.dart';
import '../theme.dart';

class DimHeadline extends StatefulWidget {
  const DimHeadline(
    this.text, {
    super.key,
    this.highlight = const [],
    this.fontSize = 30,
    this.textAlign = TextAlign.start,
    this.animate = true,
  });

  final String text;

  /// 처음 나타날 때 밝은 단어가 흐린 색에서 밝아지는 효과(600ms, 한 번). 움직임이 꺼져 있으면 없다.
  /// 보안 문구·확인 절차 화면에서는 false.
  final bool animate;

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
  State<DimHeadline> createState() => _DimHeadlineState();
}

class _DimHeadlineState extends State<DimHeadline> with SingleTickerProviderStateMixin {
  // 1 = 다 밝아진 상태. 효과가 없으면 처음부터 1.
  late final AnimationController _c = AnimationController(
    vsync: this,
    duration: Motion.headline,
    value: 1,
  );
  late final CurvedAnimation _t = CurvedAnimation(parent: _c, curve: Motion.headlineCurve);
  bool _started = false;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    // 처음 한 번만(첫 로드). 다시 만들어져도 재생하지 않는다.
    if (_started) return;
    _started = true;
    if (widget.animate && MotionPrefs.allowed(context)) _c.forward(from: 0);
  }

  @override
  void dispose() {
    _t.dispose();
    _c.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    final parts = DimHeadline.split(widget.text, widget.highlight);
    final anyBright = parts.any((e) => e.$2);
    final fontSize = widget.fontSize;
    final base = AppFonts.monoStyle(
      fontSize: fontSize,
      fontWeight: FontWeight.w500,
      height: 1.25,
    ).copyWith(letterSpacing: -fontSize * 0.02);
    return AnimatedBuilder(
      animation: _t,
      builder: (context, _) {
        // 밝은 단어: 흐린 색 -> 밝은 색. 흐린 단어는 그대로.
        final bright = Color.lerp(p.headlineDim, p.text, _t.value)!;
        return Text.rich(
          TextSpan(
            children: [
              for (final (s, isBright) in parts)
                TextSpan(
                  text: s,
                  style: base.copyWith(
                    color: isBright || !anyBright ? bright : p.headlineDim,
                  ),
                ),
            ],
          ),
          textAlign: widget.textAlign,
        );
      },
    );
  }
}
