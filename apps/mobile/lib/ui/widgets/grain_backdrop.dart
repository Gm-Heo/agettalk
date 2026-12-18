/// 점 입자(스티플) 언덕·파동 배경 (Mono Dusk). 장식이다. 터치·드래그에 반응한다.
///
/// - 움직임이 허용되면 점들이 물결처럼 천천히 일렁인다(진행파, [GrainField.wave]). 손가락이 닿지 않은
///   동안에는 [Timer] 로 초당 20번만 칠하고 그 사이에는 프레임을 만들지 않는다(부하·배터리). [Ticker] 는
///   손을 댄 때부터 점이 제자리로 돌아올 때까지만 돈다. 화면이 가려지거나(다른 화면이 위에 덮임 등,
///   [TickerMode]) 앱이 백그라운드면 둘 다 멈춘다.
/// - 화면 어디에도 [GrainBackdropState.restAfter] 동안 터치가 없으면 물결을 쉰다(점은 그대로 멈춘다). 다음
///   터치에 이어서 흐른다.
/// - 손가락 근처의 점이 부드럽게 밀려났다가 천천히 제자리로 돌아온다(물결 위에 더해진다). 시스템
///   움직임이 꺼져 있으면(앱 설정 "움직임" 끔, 또는 고르지 않았을 때 시스템 "동작 줄이기") Ticker 를
///   만들지 않고 늘 정적이다([MotionPrefs]; 주인이 켜면 시스템과 관계없이 움직인다):
///   시드가 같으면 늘 같은 그림이다.
/// - 점 수 상한 [Motion.grainMaxPoints]. 반응 중 프레임이 느리면([GrainFrameBudget]) 점 수를 줄인다.
/// - 접근성 트리에서 제외된다([ExcludeSemantics]). 터치는 [Listener] 로 위치만 읽고 막지 않는다:
///   위·아래 위젯과 스크롤은 그대로 동작한다.
/// - 아주 옅게: 본문 색을 낮은 투명도로만 쓴다.
/// - 홈 머리·빈 목록·연결/페어링 안내에만 쓴다. 대화·승인·입력·보안 문구 화면에는 쓰지 않는다.
library;

import 'dart:async';
import 'dart:math' as math;
import 'dart:typed_data';
import 'dart:ui' show PointMode;

import 'package:flutter/gestures.dart';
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

  /// 물결 진폭(dp, 세로)·주기(초)·파장(dp).
  static const double waveAmplitude = 4.5;
  static const double wavePeriod = 3;
  static const double waveLength = 260;

  /// 처음 켜질 때 물결이 갑자기 튀지 않게 이 시간(초) 동안 진폭을 0 에서 키운다.
  static const double waveFadeIn = 1.2;

  /// 시각 [t](초)에 x 위치의 점이 물결로 움직이는 양. 오른쪽으로 흐르는 큰 파동 + 반대로 느리게 흐르는
  /// 작은 파동. 늘 `|dx| <= 0.35·A`, `|dy| <= A` 이다(A = [waveAmplitude] × [amp]).
  static Offset wave(double x, double t, {double amp = 1}) {
    const tau = 2 * math.pi;
    final a = waveAmplitude * amp;
    final p1 = tau * (x / waveLength - t / wavePeriod);
    final p2 = tau * (x / (waveLength * 0.55) + t / (wavePeriod * 1.7)) + 1.3;
    final dy = a * (0.75 * math.sin(p1) + 0.25 * math.sin(p2));
    final dx = a * 0.35 * math.cos(p1);
    return Offset(dx, dy);
  }

  /// 한 걸음(초 단위 [dt]). [pointers] 근처의 점은 바깥으로 밀리고([flow] 만큼 쓸리고), 나머지는
  /// 제자리로 지수 감쇠한다. [time] 이 있으면 그 시각의 물결([wave], 진폭 배율 [waveAmp])을 더해
  /// 그린다. 남은 최대 밀림(dp, 물결은 빼고)을 돌려준다.
  double step(double dt, Iterable<Offset> pointers, Offset flow, {double? time, double waveAmp = 1}) {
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
        if (time != null) {
          final w = wave(bx, time, amp: waveAmp);
          c[i] = bx + dx + w.dx;
          c[i + 1] = by + dy + w.dy;
        } else {
          c[i] = bx + dx;
          c[i + 1] = by + dy;
        }
        final m = dx.abs() + dy.abs();
        if (m > maxD) maxD = m;
      }
    }
    return maxD;
  }

  /// 손가락에 밀린 양만 0 으로 한다(물결은 다음 [step] 이 다시 더한다).
  void settle() {
    for (final d in _disp) {
      d.fillRange(0, d.length, 0);
    }
  }

  /// 모든 점을 제자리에 놓는다.
  void reset() {
    for (var li = 0; li < base.length; li++) {
      cur[li].setAll(0, base[li]);
      _disp[li].fillRange(0, _disp[li].length, 0);
    }
  }

  /// 시험·진단용: 손가락에 밀려 제자리에서 가장 멀리 떨어진 점의 거리(dp). 물결은 넣지 않는다.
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

class GrainBackdropState extends State<GrainBackdrop> with SingleTickerProviderStateMixin, WidgetsBindingObserver {
  final _repaint = _Repaint();
  final _budget = GrainFrameBudget();
  final Map<int, Offset> _pointers = {};
  Offset _flow = Offset.zero;
  Ticker? _ticker;
  Duration? _last;

  /// 손이 닿지 않은 동안의 물결 걸음([_idleFrame] 마다).
  Timer? _idle;
  bool _visible = true;
  bool _foreground = true;

  /// 마지막 터치 뒤 물결 타이머가 돈 시간. [restAfter] 가 되면 쉰다.
  Duration _untouched = Duration.zero;

  /// 터치 없이 이만큼 지나면 물결을 쉰다.
  static const restAfter = Duration(seconds: 15);

  /// 물결 시각(초). 칠한 걸음의 시간만 더한다: 가려졌다 돌아와도 물결이 튀지 않는다.
  double _waveTime = 0;
  GrainField? _field;
  bool _motion = true;

  /// 손이 닿지 않은 동안 물결을 다시 칠하는 간격(초당 20번).
  static const _idleFrame = Duration(milliseconds: 50);

  /// 이 배경이 지금 Ticker 를 돌리고 있는가(시험·진단용).
  bool get debugTickerActive => _ticker?.isActive ?? false;

  /// 물결 타이머가 돌고 있는가(시험·진단용).
  bool get debugIdleActive => _idle?.isActive ?? false;

  /// 한 번이라도 Ticker 를 만들었는가(동작 줄이기에서는 만들지 않는다).
  bool get debugTickerCreated => _ticker != null;

  GrainField? get debugField => _field;

  /// 시험·진단용: 물결 시각(초).
  double get debugWaveTime => _waveTime;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    GestureBinding.instance.pointerRouter.addGlobalRoute(_onAnyPointer);
    _foreground = _inFront(WidgetsBinding.instance.lifecycleState);
  }

  static bool _inFront(AppLifecycleState? s) =>
      s == null || s == AppLifecycleState.resumed || s == AppLifecycleState.inactive;

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    _foreground = _inFront(state);
    if (state == AppLifecycleState.resumed) _untouched = Duration.zero;
    _syncIdle();
  }

  /// 화면 어디든 터치하면 쉬던 물결이 다시 흐른다.
  void _onAnyPointer(PointerEvent e) {
    if (e is! PointerDownEvent) return;
    _untouched = Duration.zero;
    _syncIdle();
  }

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    final allowed = MotionPrefs.allowed(context);
    if (_motion && !allowed) _freeze();
    _motion = allowed;
    final visible = TickerMode.valuesOf(context).enabled;
    if (visible && !_visible) _untouched = Duration.zero;
    _visible = visible;
    _syncIdle();
  }

  @override
  void didUpdateWidget(GrainBackdrop oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.intensity != widget.intensity) {
      if (widget.intensity <= 0) _freeze();
      _syncIdle();
    }
  }

  /// 움직임이 허용되고 그릴 것이 보이면 물결 타이머를 돌린다(Ticker 가 도는 동안에는 Ticker 가 그린다).
  void _syncIdle() {
    final run = _motion && widget.intensity > 0 && _visible && _foreground && _untouched < restAfter;
    if (!run || debugTickerActive) {
      _idle?.cancel();
      _idle = null;
      return;
    }
    _idle ??= Timer.periodic(_idleFrame, (_) {
      _advance(_idleFrame.inMicroseconds / 1e6);
      _untouched += _idleFrame;
      if (_untouched >= restAfter) _syncIdle();
    });
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    GestureBinding.instance.pointerRouter.removeGlobalRoute(_onAnyPointer);
    _idle?.cancel();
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
    _idle?.cancel();
    _idle = null;
    _last = null;
    _waveTime = 0;
  }

  void _kick() {
    final t = _ticker ??= createTicker(_onTick);
    if (!t.isActive) {
      _last = null;
      _idle?.cancel();
      _idle = null;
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
    // 프레임 예산은 실제 프레임 간격으로 잰다.
    if (prev != null && _budget.add((elapsed - prev).inMicroseconds / 1000)) {
      // 느리다: 점을 줄인다(같은 시드의 앞부분이라 그림은 거의 같다).
      _field = GrainField(field.size, field.shape, field.seed, _budget.quality);
      // 칠하는 쪽이 새 점들을 보게 다시 만든다(드문 일).
      setState(() {});
    }
    final dtRaw = prev == null ? 1 / 60 : (elapsed - prev).inMicroseconds / 1e6;
    // 가려졌다 돌아온 긴 간격은 짧게 친다: 밀린 점과 물결이 갑자기 뛰지 않는다.
    final maxD = _advance(dtRaw.clamp(0.0, 0.05));
    // 다 돌아왔다: 밀린 양은 0 으로 하고, 물결은 타이머로 넘긴다.
    if (_pointers.isEmpty && maxD < 0.05) {
      _field!.settle();
      _ticker!.stop();
      _last = null;
      _syncIdle();
    }
  }

  /// 물결과 밀림을 [dt] 초만큼 움직여 다시 칠한다. 남은 최대 밀림을 돌려준다.
  double _advance(double dt) {
    final field = _field;
    if (field == null) return 0;
    _waveTime += dt;
    // 켜질 때 진폭을 부드럽게(smoothstep) 0 에서 1 로.
    final a = math.min(1.0, _waveTime / GrainField.waveFadeIn);
    final maxD = field.step(dt, _pointers.values, _flow, time: _waveTime, waveAmp: a * a * (3 - 2 * a));
    _flow = _flow * math.exp(-dt / 0.12);
    _repaint.poke();
    return maxD;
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
