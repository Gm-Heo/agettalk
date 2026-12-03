import 'package:agettalk/protocol/rooms.dart';
import 'package:agettalk/session/room_models.dart';
import 'package:agettalk/ui/privacy.dart';
import 'package:agettalk/ui/widgets/log_panel.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

RoomView room() => RoomView(
  const RoomStateInfo(
    roomId: 'room-1',
    kind: RoomKind.ssh,
    name: 'app',
    envLabel: EnvLabel.dev,
    profileId: 'prof-1',
    target: 'u@h:22',
    state: SessionState.connected,
  ),
);

Future<void> show(WidgetTester t, RoomView r, VoidCallback onStop) => t.pumpWidget(
  MaterialApp(home: Scaffold(body: LogPanel(room: r, onStop: onStop))),
);

OutlinedButton stopButton(WidgetTester t) =>
    t.widget<OutlinedButton>(find.byKey(const ValueKey('log-stop')));

void main() {
  testWidgets('stop is enabled only while following; pause is separate', (t) async {
    var stops = 0;
    final r = room()..logLines.addAll(['one', 'two']);
    await show(t, r, () => stops++);
    expect(stopButton(t).onPressed, isNull, reason: 'nothing to stop');
    expect(find.textContaining('받고 있지 않습니다'), findsOneWidget);

    r
      ..follow = (LogFollowView('logf-1', 'q-1')..rotations = 1)
      ..addLogGap(
        const StreamGapPayload(
          roomId: 'room-1',
          requestId: null,
          subscriptionId: 'logf-1',
          fromSeq: 3,
          toSeq: 5,
          droppedBytes: 2048,
        ),
      );
    await show(t, r, () => stops++);
    expect(find.textContaining('실시간 로그 받는 중'), findsOneWidget);
    expect(find.textContaining('파일 교체 1회'), findsOneWidget);
    expect(find.textContaining('누락 구간: 순번 3–5'), findsOneWidget);

    // Pausing the display does not stop the subscription.
    await t.tap(find.byKey(const ValueKey('log-pause')));
    await t.pump();
    expect(stops, 0);
    expect(stopButton(t).onPressed, isNotNull);

    await t.tap(find.byKey(const ValueKey('log-stop')));
    expect(stops, 1);

    r.follow!
      ..active = false
      ..stopReason = 'max_duration';
    await show(t, r, () => stops++);
    expect(find.textContaining('최대 30분'), findsOneWidget);
    expect(stopButton(t).onPressed, isNull);
  });

  testWidgets('paused: new lines are counted even when the buffer is full', (t) async {
    // The buffer is at its cap: each new line drops the oldest, the length stays the same.
    final r = room()
      ..logLines.addAll(['a', 'b', 'c'])
      ..logLinesReceived = 3;
    await show(t, r, () {});
    await t.tap(find.byKey(const ValueKey('log-pause')));
    await t.pump();
    expect(find.textContaining('새 줄 0개'), findsOneWidget);
    for (final l in ['d', 'e']) {
      r
        ..logLines.removeAt(0)
        ..logLines.add(l)
        ..logLinesReceived += 1;
    }
    await show(t, r, () {});
    expect(r.logLines.length, 3);
    expect(find.textContaining('새 줄 2개'), findsOneWidget);
  });

  testWidgets('follows the bottom when line heights vary', (t) async {
    final long = 'wrapped ' * 100;
    final r = room()
      ..logLines.addAll([
        for (var i = 0; i < 300; i++) 'short $i',
        for (var i = 0; i < 300; i++) '$long$i',
        'LAST',
      ]);
    await show(t, r, () {});
    await t.pumpAndSettle();
    expect(find.text('LAST').hitTestable(), findsOneWidget, reason: 'on open');

    r.logLines.addAll([for (var i = 0; i < 50; i++) '$long$i', 'APPENDED']);
    await show(t, r, () {});
    await t.pumpAndSettle();
    expect(find.text('APPENDED').hitTestable(), findsOneWidget, reason: 'after an append');
  });

  testWidgets('app lock drops the paused snapshot', (t) async {
    final lock = AppLock();
    addTearDown(lock.dispose);
    final r = room()..logLines.addAll(['secret line']);
    await t.pumpWidget(
      AppLockScope(
        lock: lock,
        child: MaterialApp(home: Scaffold(body: LogPanel(room: r))),
      ),
    );
    await t.tap(find.byKey(const ValueKey('log-pause')));
    await t.pump();

    // What RoomRepository.lock() does to the room, then the screen lock.
    r
      ..logLines.clear()
      ..logTimes.clear();
    lock.lock();
    await t.pump();
    expect(find.text('secret line'), findsNothing);
    expect(find.text('표시 일시정지'), findsOneWidget);
    expect(find.textContaining('0/0줄'), findsOneWidget);
  });

  test('log times line up from the end and are dropped with their lines', () {
    final r = room()..logLines.addAll(['old']);
    final t1 = DateTime(2026, 1, 1, 9, 5, 7);
    final t2 = t1.add(const Duration(seconds: 1));
    r
      ..logLines.addAll(['a', 'b'])
      ..logTimes.addAll([t1, t2]);
    expect([for (var i = 0; i < 3; i++) r.logTimeAt(i)], [null, t1, t2]);
    r.dropLogFront(2);
    expect(r.logLines, ['b']);
    expect(r.logTimes, [t2]);
    expect(r.logTimeAt(0), t2);
    expect(formatLogTime(t1), '09:05:07');
  });

  testWidgets('each line shows its time; time and auto-scroll can be turned off', (t) async {
    final at = DateTime(2026, 1, 1, 13, 4, 5);
    final r = room()
      ..logLines.addAll([for (var i = 0; i < 200; i++) 'line $i'])
      ..logTimes.addAll(List.filled(200, at));
    await show(t, r, () {});
    await t.pump();
    expect(find.text('line 199'), findsOneWidget, reason: 'follows the bottom');
    expect(find.text('13:04:05'), findsWidgets);

    await t.tap(find.byKey(const ValueKey('log-show-time')));
    await t.pump();
    expect(find.text('13:04:05'), findsNothing);

    expect(find.byKey(const ValueKey('log-jump-bottom')), findsNothing);
    await t.tap(find.byKey(const ValueKey('log-autoscroll')));
    await t.pump();
    expect(find.byKey(const ValueKey('log-jump-bottom')), findsOneWidget);
    await t.drag(find.byKey(const ValueKey('log-lines')), const Offset(0, 20000));
    await t.pumpAndSettle();
    expect(find.text('line 0'), findsOneWidget);
    await t.tap(find.byKey(const ValueKey('log-jump-bottom')));
    await t.pumpAndSettle();
    expect(find.text('line 199'), findsOneWidget);
    expect(find.byKey(const ValueKey('log-jump-bottom')), findsNothing);
  });
}
