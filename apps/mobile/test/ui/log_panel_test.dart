import 'package:agettalk/protocol/rooms.dart';
import 'package:agettalk/session/room_models.dart';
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
}
