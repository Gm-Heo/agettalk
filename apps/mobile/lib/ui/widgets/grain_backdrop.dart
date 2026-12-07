/// 점 입자(스티플) 언덕·파동 배경 (Mono Dusk). 장식이다.
///
/// - 정적이다: 시드가 같으면 늘 같은 그림이고 움직임·애니메이션이 없다(시스템의 동작 줄이기와
///   무관하게 안전). [RepaintBoundary] 안에서 한 번만 그리고, 크기·색이 바뀔 때만 다시 그린다.
/// - 접근성 트리와 터치에서 제외된다([ExcludeSemantics], [IgnorePointer]).
/// - 아주 옅게: 본문 색을 낮은 투명도로만 쓴다.
/// - 홈 머리·빈 목록·연결/페어링 안내에만 쓴다. 대화·승인·입력·보안 문구 화면에는 쓰지 않는다.
library;

import 'dart:math' as math;
import 'dart:typed_data';
import 'dart:ui' show PointMode;

import 'package:flutter/material.dart';

import '../theme.dart';
import 'dim_headline.dart';

enum GrainShape { hills, wave }

class GrainBackdrop extends StatelessWidget {
  const GrainBackdrop({
    super.key,
    this.shape = GrainShape.hills,
    this.seed = 7,
    this.intensity = 1,
  });

  final GrainShape shape;

  /// 고정 시드: 같은 값이면 같은 점 배치.
  final int seed;

  /// 1 이 기본(옅음). 0 이면 아무것도 그리지 않는다.
  final double intensity;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    return ExcludeSemantics(
      child: IgnorePointer(
        child: RepaintBoundary(
          child: CustomPaint(
            painter: GrainPainter(
              color: p.text,
              shape: shape,
              seed: seed,
              intensity: intensity,
              maxAlpha: p.isDark ? 0.26 : 0.20,
            ),
            size: Size.infinite,
          ),
        ),
      ),
    );
  }
}

class GrainPainter extends CustomPainter {
  const GrainPainter({
    required this.color,
    required this.shape,
    required this.seed,
    required this.intensity,
    required this.maxAlpha,
  });

  final Color color;
  final GrainShape shape;
  final int seed;
  final double intensity;
  final double maxAlpha;

  /// 점 개수 (면적에 비례, 상한 있음).
  static int countFor(Size size) => (size.width * size.height / 70).round().clamp(0, 3200);

  /// 능선의 높이(0..1, 위가 0).
  static double ridge(GrainShape shape, double x) {
    final w = shape == GrainShape.hills ? 0.14 : 0.08;
    final base = shape == GrainShape.hills ? 0.52 : 0.50;
    return base +
        w * math.sin(2 * math.pi * (1.1 * x + 0.15)) +
        w * 0.55 * math.sin(2 * math.pi * (2.6 * x + 0.55)) -
        (shape == GrainShape.hills ? 0.10 * x : 0);
  }

  /// 점 위치를 세 단계 진하기(가까움·중간·먼)로 나눠 돌려준다. 시드가 같으면 같다.
  static List<Float32List> points(Size size, GrainShape shape, int seed) {
    final rnd = math.Random(seed);
    final n = countFor(size);
    final near = <double>[];
    final mid = <double>[];
    final far = <double>[];
    for (var i = 0; i < n; i++) {
      final x = rnd.nextDouble();
      final r = ridge(shape, x) * size.height;
      // 능선 아래로 지수 분포(능선 가까이 촘촘, 아래로 갈수록 성김). 위쪽으로 새는 점은 적다.
      final u = rnd.nextDouble();
      var d = -math.log(1 - u) * size.height * (shape == GrainShape.hills ? 0.13 : 0.09);
      if (shape == GrainShape.wave && rnd.nextBool()) d = -d;
      if (shape == GrainShape.hills && rnd.nextDouble() < 0.06) d = -d * 0.4;
      final y = r + d;
      if (y < 0 || y > size.height) continue;
      final k = d.abs() / size.height;
      final bucket = k < 0.035 ? near : (k < 0.11 ? mid : far);
      bucket
        ..add(x * size.width)
        ..add(y);
    }
    return [Float32List.fromList(near), Float32List.fromList(mid), Float32List.fromList(far)];
  }

  @override
  void paint(Canvas canvas, Size size) {
    if (intensity <= 0 || size.isEmpty) return;
    final layers = points(size, shape, seed);
    // (알파 배율, 점 크기): 고운 입자라 크기는 1~1.4 논리 픽셀.
    const look = [(1.0, 1.4), (0.62, 1.2), (0.30, 1.0)];
    for (var i = 0; i < layers.length; i++) {
      final (a, w) = look[i];
      final paint = Paint()
        ..color = color.withValues(alpha: (maxAlpha * a * intensity).clamp(0, 1))
        ..strokeWidth = w
        ..strokeCap = StrokeCap.round
        ..isAntiAlias = true;
      canvas.drawRawPoints(PointMode.points, layers[i], paint);
    }
  }

  @override
  bool shouldRepaint(GrainPainter old) =>
      old.color != color ||
      old.shape != shape ||
      old.seed != seed ||
      old.intensity != intensity ||
      old.maxAlpha != maxAlpha;
}

/// 홈 머리: 점 입자 위쪽에 큰 [DimHeadline] 한 줄(앱이 정한 문구만; 원격 텍스트 금지).
class GrainHeader extends StatelessWidget {
  const GrainHeader({
    super.key,
    required this.title,
    this.highlight = const [],
    this.height = 132,
    this.shape = GrainShape.hills,
  });

  final String title;
  final List<String> highlight;
  final double height;
  final GrainShape shape;

  @override
  Widget build(BuildContext context) {
    return SizedBox(
      height: height,
      child: Stack(
        children: [
          // 글자와 겹치는 머리는 더 옅게.
          Positioned.fill(child: GrainBackdrop(shape: shape, intensity: 0.6)),
          Padding(
            padding: const EdgeInsets.fromLTRB(Space.x5, Space.x4, Space.x5, 0),
            child: Align(
              alignment: Alignment.topLeft,
              child: DimHeadline(title, highlight: highlight, fontSize: 24),
            ),
          ),
        ],
      ),
    );
  }
}
