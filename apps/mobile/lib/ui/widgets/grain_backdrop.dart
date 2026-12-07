/// 점 입자(스티플) 언덕·파동 배경 (Mono Dusk). 장식이다. 터치·드래그에 반응한다.
///
/// - 가만히 있을 때는 정적이다: 시드가 같으면 늘 같은 그림이고 [Ticker] 는 멈춰 있다(프레임을 요청하지
///   않는다). 손가락이 닿거나 점이 제자리로 돌아오는 동안에만 tick 하고, 다 돌아오면 멈춘다.
/// - 손가락 근처의 점이 부드럽게 밀려났다가 천천히 제자리로 돌아온다. 시스템 "동작 줄이기"나 앱 설정
///   "움직임" 꺼짐이면 Ticker 를 만들지 않고 늘 정적이다([MotionPrefs]).
/// - 점 수 상한 [Motion.grainMaxPoints]. 반응 중 프레임이 느리면([GrainFrameBudget]) 점 수를 줄인다.
/// - 접근성 트리에서 제외된다([ExcludeSemantics]). 터치는 [Listener] 로 위치만 읽고 막지 않는다:
///   위·아래 위젯과 스크롤은 그대로 동작한다.
/// - 아주 옅게: 본문 색을 낮은 투명도로만 쓴다.
/// - 홈 머리·빈 목록·연결/페어링 안내에만 쓴다. 대화·승인·입력·보안 문구 화면에는 쓰지 않는다.
library;

import 'dart:math' as math;
import 'dart:typed_data';
import 'dart:ui' show PointMode;

import 'package:flutter/material.dart';
import 'package:flutter/scheduler.dart';

import '../motion.dart';
import '../theme.dart';
import 'dim_headline.dart';

enum GrainShape { hills, wave }

/// 프레임 시간을 재서 점 수 배율(quality)을 낮춘다. 올리지는 않는다(왔다갔다 방지).
class GrainFrameBudget {
  GrainFrameBudget({this.window = 12, this.slowMs = Motion.grainSlowFrameMs, this.minQuality = 0.4});

  /// 이만큼 모인 프레임의 평균으로 판단한다.
  final int window;
  final double slowMs;
  final double minQuality;

  /// 1 = 전부, 낮을수록 점이 적다.
  double quality = 1;

  final List<double> _samples = [];

  /// 한 프레임의 간격(ms)을 넣는다. 배율이 바뀌었으면 true.
  bool add(double frameMs) {
    // 앱이 멈췄다 돌아온 간격 등은 성능이 아니다.
    if (frameMs <= 0 || frameMs > 250) return false;
    _samples.add(frameMs);
    if (_samples.length < window) return false;
    final avg = _samples.reduce((a, b) => a + b) / _samples.length;
    _samples.clear();
    if (avg > slowMs && quality > minQuality + 1e-9) {
      quality = math.max(minQuality, quality * 0.75);
      return true;
    }
    return false;
  }
}

/// 한 배경의 점들: 제자리([base])와 지금 그릴 위치([cur]), 밀린 정도(disp).
class GrainField {
  GrainField(this.size, this.shape, this.seed, this.quality)
    : base = GrainPainter.points(size, shape, seed, quality: quality) {
    cur = [for (final l in base) Float32List.fromList(l)];
    _disp = [for (final l in base) Float32List(l.length)];
  }

  final Size size;
  final GrainShape shape;
  final int seed;
  final double quality;
  final List<Float32List> base;
  late final List<Float32List> cur;
  late final List<Float32List> _disp;

  int get count => base.fold<int>(0, (n, l) => n + l.length ~/ 2);

  bool matches(Size s, GrainShape sh, int sd, double q) =>
      size == s && shape == sh && seed == sd && quality == q;

  /// 한 걸음(초 단위 [dt]). [pointers] 근처의 점은 바깥으로 밀리고([flow] 만큼 쓸리고), 나머지는
  /// 제자리로 지수 감쇠한다. 남은 최대 밀림(dp)을 돌려준다.
  double step(double dt, Iterable<Offset> pointers, Offset flow) {
    final decay = math.exp(-dt / (Motion.grainReturn.inMicroseconds / 1e6));
    final follow = 1 - math.exp(-dt / (Motion.grainPush.inMicroseconds / 1e6));
    const r = Motion.grainRadius;
    const r2 = r * r;
    final ps = pointers.toList(growable: false);
    var maxD = 0.0;
    for (var li = 0; li < base.length; li++) {
      final b = base[li], c = cur[li], d = _disp[li];
      for (var i = 0; i < b.length; i += 2) {
        final bx = b[i], by = b[i + 1];
        var tx = 0.0, ty = 0.0;
        var hit = false;
        for (final p in ps) {
          final ox = bx - p.dx, oy = by - p.dy;
          final d2 = ox * ox + oy * oy;
          if (d2 >= r2) continue;
          hit = true;
          final dist = math.sqrt(d2);
          var f = 1 - dist / r;
          f *= f;
          if (dist > 1e-3) {
            tx += ox / dist * f * Motion.grainPushDistance;
            ty += oy / dist * f * Motion.grainPushDistance;
          }
          tx += flow.dx * f;
          ty += flow.dy * f;
        }
        var dx = d[i], dy = d[i + 1];
        if (hit) {
          dx += (tx - dx) * follow;
          dy += (ty - dy) * follow;
        } else {
          dx *= decay;
          dy *= decay;
        }
        d[i] = dx;
        d[i + 1] = dy;
        c[i] = bx + dx;
        c[i + 1] = by + dy;
        final m = dx.abs() + dy.abs();
        if (m > maxD) maxD = m;
      }
    }
    return maxD;
  }

  /// 모든 점을 제자리에 놓는다.
  void reset() {
    for (var li = 0; li < base.length; li++) {
      cur[li].setAll(0, base[li]);
      _disp[li].fillRange(0, _disp[li].length, 0);
    }
  }

  /// 시험·진단용: 제자리에서 가장 멀리 떨어진 점의 거리(dp).
  double get maxDisplacement {
    var m = 0.0;
    for (final d in _disp) {
      for (var i = 0; i < d.length; i += 2) {
        final v = math.sqrt(d[i] * d[i] + d[i + 1] * d[i + 1]);
        if (v > m) m = v;
      }
    }
    return m;
  }
}

class GrainBackdrop extends StatefulWidget {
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
  State<GrainBackdrop> createState() => GrainBackdropState();
}

class _Repaint extends ChangeNotifier {
  void poke() => notifyListeners();
}

class GrainBackdropState extends State<GrainBackdrop> with SingleTickerProviderStateMixin {
  final _repaint = _Repaint();
  final _budget = GrainFrameBudget();
  final Map<int, Offset> _pointers = {};
  Offset _flow = Offset.zero;
  Ticker? _ticker;
  Duration? _last;
  GrainField? _field;
  bool _motion = true;

  /// 이 배경이 지금 Ticker 를 돌리고 있는가(시험·진단용).
  bool get debugTickerActive => _ticker?.isActive ?? false;

  /// 한 번이라도 Ticker 를 만들었는가(동작 줄이기에서는 만들지 않는다).
  bool get debugTickerCreated => _ticker != null;

  GrainField? get debugField => _field;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final allowed = MotionPrefs.allowed(context);
    if (_motion && !allowed) _freeze();
    _motion = allowed;
  }

  @override
  void dispose() {
    _ticker?.dispose();
    _repaint.dispose();
    super.dispose();
  }

  /// 움직임이 꺼졌다: 멈추고 제자리로.
  void _freeze() {
    _pointers.clear();
    _flow = Offset.zero;
    _stop();
    _field?.reset();
    _repaint.poke();
  }

  void _stop() {
    final t = _ticker;
    if (t != null && t.isActive) t.stop();
    _last = null;
  }

  void _kick() {
    final t = _ticker ??= createTicker(_onTick);
    if (!t.isActive) {
      _last = null;
      t.start();
    }
  }

  void _onDown(PointerDownEvent e) {
    if (!_motion || widget.intensity <= 0) return;
    _pointers[e.pointer] = e.localPosition;
    _kick();
  }

  void _onMove(PointerMoveEvent e) {
    if (!_pointers.containsKey(e.pointer)) return;
    _pointers[e.pointer] = e.localPosition;
    // 천천히 흐르는 정도까지만: 한 번의 움직임이 쓸어가는 양을 작게 제한한다.
    final d = e.localDelta * 0.5;
    const cap = 6.0;
    _flow = d.distance > cap ? d / d.distance * cap : d;
  }

  void _onEnd(PointerEvent e) {
    _pointers.remove(e.pointer);
  }

  void _onTick(Duration elapsed) {
    final field = _field;
    if (field == null) return;
    final prev = _last;
    _last = elapsed;
    final dtRaw = prev == null ? 1 / 60 : (elapsed - prev).inMicroseconds / 1e6;
    if (prev != null && _budget.add(dtRaw * 1000)) {
      // 느리다: 점을 줄인다(같은 시드의 앞부분이라 그림은 거의 같다).
      _field = GrainField(field.size, field.shape, field.seed, _budget.quality);
      // 칠하는 쪽이 새 점들을 보게 다시 만든다(드문 일).
      setState(() {});
    }
    final dt = dtRaw.clamp(0.0, 0.05);
    final maxD = _field!.step(dt, _pointers.values, _flow);
    _flow = _flow * math.exp(-dt / 0.12);
    _repaint.poke();
    if (_pointers.isEmpty && maxD < 0.05) {
      _field!.reset();
      _stop();
      _repaint.poke();
    }
  }

  GrainField _ensureField(Size size) {
    final f = _field;
    if (f != null && f.matches(size, widget.shape, widget.seed, _budget.quality)) return f;
    return _field = GrainField(size, widget.shape, widget.seed, _budget.quality);
  }

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    return ExcludeSemantics(
      child: Listener(
        behavior: HitTestBehavior.translucent,
        onPointerDown: _onDown,
        onPointerMove: _onMove,
        onPointerUp: _onEnd,
        onPointerCancel: _onEnd,
        child: RepaintBoundary(
          child: LayoutBuilder(
            builder: (context, c) {
              final size = Size(
                c.maxWidth.isFinite ? c.maxWidth : 0,
                c.maxHeight.isFinite ? c.maxHeight : 0,
              );
              return CustomPaint(
                painter: GrainPainter(
                  field: size.isEmpty ? null : _ensureField(size),
                  color: p.text,
                  intensity: widget.intensity,
                  maxAlpha: p.isDark ? 0.26 : 0.20,
                  repaint: _repaint,
                ),
                size: Size.infinite,
              );
            },
          ),
        ),
      ),
    );
  }
}

class GrainPainter extends CustomPainter {
  const GrainPainter({
    required this.field,
    required this.color,
    required this.intensity,
    required this.maxAlpha,
    super.repaint,
  });

  final GrainField? field;
  final Color color;
  final double intensity;
  final double maxAlpha;

  /// 점 개수 (면적에 비례, 상한 [Motion.grainMaxPoints]). [quality] 로 줄인다.
  static int countFor(Size size, {double quality = 1}) =>
      (size.width * size.height / 70 * quality).round().clamp(0, Motion.grainMaxPoints);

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
  static List<Float32List> points(Size size, GrainShape shape, int seed, {double quality = 1}) {
    final rnd = math.Random(seed);
    final n = countFor(size, quality: quality);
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
    final f = field;
    if (f == null || intensity <= 0 || size.isEmpty) return;
    // (알파 배율, 점 크기): 고운 입자라 크기는 1~1.4 논리 픽셀.
    const look = [(1.0, 1.4), (0.62, 1.2), (0.30, 1.0)];
    for (var i = 0; i < f.cur.length; i++) {
      final (a, w) = look[i];
      final paint = Paint()
        ..color = color.withValues(alpha: (maxAlpha * a * intensity).clamp(0, 1))
        ..strokeWidth = w
        ..strokeCap = StrokeCap.round
        ..isAntiAlias = true;
      canvas.drawRawPoints(PointMode.points, f.cur[i], paint);
    }
  }

  /// 칠한 곳을 터치 대상으로 삼지 않는다: 아래에 깔린 위젯도 터치를 받는다(위치는 [Listener] 가 읽는다).
  @override
  bool? hitTest(Offset position) => false;

  @override
  bool shouldRepaint(GrainPainter old) =>
      !identical(old.field, field) ||
      old.color != color ||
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
