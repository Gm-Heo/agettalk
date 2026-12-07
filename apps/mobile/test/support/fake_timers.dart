import 'dart:async';

/// 시험이 시각을 직접 움직이는 타이머. [now] 는 시험의 단조 시계와 같은 값을 쓴다
/// (`AiRoomsController(timer: timers.create, clock: () => timers.now)`).
class FakeTimers {
  Duration now = Duration.zero;
  final List<_FakeTimer> _timers = [];

  Timer create(Duration after, void Function() fire) {
    final t = _FakeTimer(now + after, fire);
    _timers.add(t);
    return t;
  }

  /// 아직 울리지 않은 타이머 수.
  int get pending => _timers.where((t) => t.isActive).length;

  /// [by] 만큼 시각을 옮기며 그 사이에 울릴 타이머를 시각 순서대로 울린다(울리며 새로 건 것 포함).
  void advance(Duration by) {
    final end = now + by;
    while (true) {
      final due = _timers.where((t) => t.isActive && t.due <= end).toList()
        ..sort((a, b) => a.due.compareTo(b.due));
      if (due.isEmpty) break;
      final t = due.first;
      if (t.due > now) now = t.due;
      t.fire();
    }
    now = end;
    _timers.removeWhere((t) => !t.isActive);
  }
}

class _FakeTimer implements Timer {
  _FakeTimer(this.due, this._callback);

  final Duration due;
  final void Function() _callback;
  bool _active = true;

  void fire() {
    if (!_active) return;
    _active = false;
    _callback();
  }

  @override
  void cancel() => _active = false;

  @override
  bool get isActive => _active;

  @override
  int get tick => _active ? 0 : 1;
}
