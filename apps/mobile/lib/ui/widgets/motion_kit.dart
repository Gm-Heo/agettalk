/// 마이크로 인터랙션 공용 위젯: [PressScale](눌림), [Appear](등장). 지속시간·곡선은 `motion.dart`
/// 토큰만 쓰고, 켜도 되는지는 [MotionPrefs.allowed] 가 정한다.
///
/// 둘 다 자식의 동작·key·접근성을 바꾸지 않는다(제스처 경쟁에 끼지 않고, 의미 트리를 만들지 않는다).
library;

import 'dart:async';

import 'package:flutter/gestures.dart' show kTouchSlop;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../motion.dart';

/// 탭 느낌: 눌리는 동안 0.97 로 살짝 줄고, 탭이 끝나면 가벼운 햅틱.
///
/// 포인터를 [Listener] 로 읽기만 하므로 자식의 탭·스크롤 동작은 그대로다. 손가락이 [kTouchSlop]
/// 이상 움직이면(스크롤·드래그) 눌림을 풀고 햅틱도 내지 않는다. [enabled] 가 false 면(비활성
/// 버튼) 아무것도 하지 않는다. 햅틱은 움직임 설정과 별개의 촉각 피드백이라 동작 줄이기에서도 낸다.
class PressScale extends StatefulWidget {
  const PressScale({super.key, required this.child, this.enabled = true, this.haptic = true});

  final Widget child;
  final bool enabled;
  final bool haptic;

  @override
  State<PressScale> createState() => _PressScaleState();
}

class _PressScaleState extends State<PressScale> {
  int? _pointer;
  Offset _start = Offset.zero;
  bool _moved = false;
  bool _down = false;

  void _onDown(PointerDownEvent e) {
    if (!widget.enabled || _pointer != null) return;
    _pointer = e.pointer;
    _start = e.position;
    _moved = false;
    setState(() => _down = true);
  }

  void _onMove(PointerMoveEvent e) {
    if (e.pointer != _pointer || _moved) return;
    if ((e.position - _start).distance > kTouchSlop) {
      _moved = true;
      setState(() => _down = false);
    }
  }

  void _onUp(PointerUpEvent e) {
    if (e.pointer != _pointer) return;
    final tap = !_moved;
    _pointer = null;
    if (_down) setState(() => _down = false);
    if (tap && widget.haptic && widget.enabled) {
      // 햅틱 실패(플랫폼 미지원 등)는 조용히 넘긴다.
      unawaited(HapticFeedback.selectionClick().catchError((Object _) {}));
    }
  }

  void _onCancel(PointerCancelEvent e) {
    if (e.pointer != _pointer) return;
    _pointer = null;
    if (_down) setState(() => _down = false);
  }

  @override
  Widget build(BuildContext context) {
    final on = MotionPrefs.allowed(context);
    return Listener(
      behavior: HitTestBehavior.translucent,
      onPointerDown: _onDown,
      onPointerMove: _onMove,
      onPointerUp: _onUp,
      onPointerCancel: _onCancel,
      child: AnimatedScale(
        scale: on && _down ? Motion.pressScale : 1,
        duration: on ? Motion.press : Duration.zero,
        curve: Motion.pressCurve,
        child: widget.child,
      ),
    );
  }
}

/// 처음 나타날 때 한 번: 8dp 아래에서 올라오며 페이드(200ms).
///
/// [animate] 가 false 거나 움직임이 꺼져 있으면 효과 없이 바로 보인다. 구조는 늘 같아서(감싸는 위젯이
/// 바뀌지 않아) 자식의 상태가 유지된다. 어느 항목에 쓸지(처음 보이는 몇 개만)는 호출하는 쪽이 정한다.
class Appear extends StatefulWidget {
  const Appear({super.key, required this.child, this.animate = true});

  final Widget child;
  final bool animate;

  @override
  State<Appear> createState() => _AppearState();
}

class _AppearState extends State<Appear> with SingleTickerProviderStateMixin {
  late final AnimationController _c = AnimationController(vsync: this, duration: Motion.appear, value: 1);
  late final CurvedAnimation _t = CurvedAnimation(parent: _c, curve: Motion.appearCurve);
  bool _started = false;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    // 처음 한 번만 시작한다(의존성이 바뀌어도 다시 재생하지 않는다).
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
    return FadeTransition(
      opacity: _t,
      child: AnimatedBuilder(
        animation: _t,
        child: widget.child,
        builder: (context, child) =>
            Transform.translate(offset: Offset(0, (1 - _t.value) * Motion.appearOffset), child: child),
      ),
    );
  }
}
