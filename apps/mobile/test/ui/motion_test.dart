// 인터랙티브 애니메이션: 토큰·MotionPrefs, 점 입자 반응(Ticker 수명·점 수 상한·복귀), PressScale,
// 등장·상태 점·제목·화면 전환, 승인 시트(입자 없음, 지연은 애니메이션과 독립).
import 'dart:convert';
import 'dart:io' show Directory, File, pid;

import 'package:agettalk/dev/fake_approval_key_store.dart';
import 'package:agettalk/dev/server_frames.dart';
import 'package:agettalk/protocol/rooms.dart';
import 'package:agettalk/session/room_repository.dart';
import 'package:agettalk/ui/motion.dart';
import 'package:agettalk/ui/theme.dart';
import 'package:agettalk/ui/widgets/approval_sheet.dart';
import 'package:agettalk/ui/widgets/command_input.dart';
import 'package:agettalk/ui/widgets/settings_sheet.dart';
import 'package:agettalk/ui/widgets/ui_kit.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import '../support/fake_bridge.dart';

/// [prefs] 는 앱 설정 "움직임", [systemReduce] 는 시스템 "동작 줄이기".
Widget _app(Widget child, {MotionPrefs? prefs, bool systemReduce = false}) => MotionScope(
  prefs: prefs ?? MotionPrefs(),
  child: MaterialApp(
    theme: buildTheme(Brightness.dark),
    builder: (context, c) => systemReduce
        ? MediaQuery(data: MediaQuery.of(context).copyWith(disableAnimations: true), child: c!)
        : c!,
    home: Scaffold(body: child),
  ),
);

class _MemoryStore implements MotionStore {
  bool? value;

  @override
  Future<bool?> load() async => value;

  @override
  Future<void> save(bool? enabled) async => value = enabled;
}

Widget _grain() => const Center(child: SizedBox(width: 360, height: 200, child: GrainBackdrop()));

GrainBackdropState _grainState(WidgetTester t) => t.state<GrainBackdropState>(find.byType(GrainBackdrop));

Future<void> _frames(WidgetTester t, int n) async {
  for (var i = 0; i < n; i++) {
    await t.pump(const Duration(milliseconds: 16));
  }
}

List<String> _recordHaptics(WidgetTester t) {
  final calls = <String>[];
  t.binding.defaultBinaryMessenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
    if (call.method == 'HapticFeedback.vibrate') calls.add(call.arguments as String);
    return null;
  });
  addTearDown(() => t.binding.defaultBinaryMessenger.setMockMethodCallHandler(SystemChannels.platform, null));
  return calls;
}

void main() {
  group('tokens and MotionPrefs', () {
    test('duration tokens match the spec', () {
      expect(Motion.press, const Duration(milliseconds: 150));
      expect(Motion.appear, const Duration(milliseconds: 200));
      expect(Motion.page, const Duration(milliseconds: 250));
      expect(Motion.headline, const Duration(milliseconds: 600));
      expect(Motion.pressScale, 0.97);
      expect(Motion.appearOffset, 8);
      expect(Motion.grainMaxPoints, 1800);
    });

    testWidgets('allowed: on by default, only the owner choice turns it off (system reduce-motion ignored)', (t) async {
      final prefs = MotionPrefs();
      bool? seen;
      Widget probe() => Builder(
        builder: (context) {
          seen = MotionPrefs.allowed(context);
          return const SizedBox();
        },
      );
      await t.pumpWidget(_app(probe(), prefs: prefs));
      expect(seen, isTrue);
      prefs.enabled = false;
      await t.pump();
      expect(seen, isFalse);
      prefs.enabled = true;
      await t.pump();
      expect(seen, isTrue);
      // 시스템 동작 줄이기는 보지 않는다: 고르지 않았으면(기본) 켜짐.
      await t.pumpWidget(_app(probe(), prefs: prefs, systemReduce: true));
      expect(seen, isTrue);
      prefs.enabled = null;
      await t.pump();
      expect(seen, isTrue);
      // 주인이 끄면 시스템과 관계없이 꺼짐.
      prefs.enabled = false;
      await t.pump();
      expect(seen, isFalse);
      // 앱 설정 범위 밖(scope 없음)에서도 켜짐.
      await t.pumpWidget(MaterialApp(home: probe()));
      expect(seen, isTrue);
    });

    testWidgets('settings sheet switch flips MotionPrefs', (t) async {
      final prefs = MotionPrefs();
      await t.pumpWidget(_app(const SettingsSheet(), prefs: prefs));
      expect(find.text('움직임'), findsOneWidget);
      await t.tap(find.byKey(const ValueKey('motion-switch')));
      await t.pump();
      expect(prefs.enabled, isFalse);
      await t.tap(find.byKey(const ValueKey('motion-switch')));
      await t.pump();
      expect(prefs.enabled, isTrue);
    });

    testWidgets('settings sheet under system reduce-motion: shows on (system ignored), a tap turns it off', (t) async {
      final prefs = MotionPrefs();
      await t.pumpWidget(_app(const SettingsSheet(), prefs: prefs, systemReduce: true));
      expect(t.widget<SwitchListTile>(find.byKey(const ValueKey('motion-switch'))).value, isTrue);
      expect(find.textContaining('시스템 설정'), findsNothing);
      await t.tap(find.byKey(const ValueKey('motion-switch')));
      await t.pump();
      expect(prefs.enabled, isFalse);
      expect(t.widget<SwitchListTile>(find.byKey(const ValueKey('motion-switch'))).value, isFalse);
      await t.tap(find.byKey(const ValueKey('motion-switch')));
      await t.pump();
      expect(prefs.enabled, isTrue);
    });

    test('the owner choice is saved and restored (null = on)', () async {
      final store = _MemoryStore();
      final prefs = MotionPrefs(store: store);
      prefs.enabled = true;
      await Future<void>.delayed(Duration.zero);
      expect(store.value, isTrue);
      prefs.enabled = false;
      await Future<void>.delayed(Duration.zero);
      expect(store.value, isFalse);

      final restarted = MotionPrefs(store: store);
      expect(restarted.enabled, isNull);
      await restarted.restore();
      expect(restarted.enabled, isFalse);
      expect(restarted.effective(systemReduced: false), isFalse);

      store.value = true;
      final again = MotionPrefs(store: store);
      await again.restore();
      expect(again.effective(systemReduced: true), isTrue);
      // 고르지 않았으면 시스템이 줄여도 켜짐.
      expect(MotionPrefs().effective(systemReduced: true), isTrue);
    });

    test('FileMotionStore writes on/off and reads them back', () async {
      expect(FileMotionStore.parse('motion=on\n'), isTrue);
      expect(FileMotionStore.parse('motion=off\r\n'), isFalse);
      expect(FileMotionStore.parse('motion=maybe'), isNull);
      expect(FileMotionStore.parse(''), isNull);
      final dir = Directory('../../target/tmp-tests/mobile-motion-$pid');
      addTearDown(() async {
        if (await dir.exists()) await dir.delete(recursive: true);
      });
      final store = FileMotionStore(File('${dir.path}/sub/agettalk_prefs.txt'));
      expect(await store.load(), isNull);
      await store.save(true);
      expect(await store.load(), isTrue);
      await store.save(false);
      expect(await store.load(), isFalse);
      await store.save(null);
      expect(await store.load(), isNull);
    });
  });

  group('GrainBackdrop', () {
    test('point count is capped at 1800 and shrinks with quality', () {
      expect(GrainPainter.countFor(const Size(3000, 3000)), 1800);
      expect(GrainPainter.countFor(const Size(3000, 3000), quality: 0.5), 1800);
      expect(GrainPainter.countFor(const Size(360, 200)), 1029);
      expect(GrainPainter.countFor(const Size(360, 200), quality: 0.5), lessThan(GrainPainter.countFor(const Size(360, 200))));
      final f = GrainField(const Size(3000, 3000), GrainShape.hills, 7, 1);
      expect(f.count, lessThanOrEqualTo(1800));
    });

    test('frame budget lowers quality only for sustained slow frames, never below the floor', () {
      final fast = GrainFrameBudget();
      for (var i = 0; i < 100; i++) {
        expect(fast.add(16.7), isFalse);
      }
      expect(fast.quality, 1);

      final slow = GrainFrameBudget();
      var changes = 0;
      for (var i = 0; i < 200; i++) {
        if (slow.add(33)) changes++;
      }
      expect(changes, greaterThan(0));
      expect(slow.quality, closeTo(0.4, 1e-9));

      // 앱이 멈췄다 돌아온 긴 간격은 성능으로 치지 않는다.
      final pause = GrainFrameBudget();
      for (var i = 0; i < 50; i++) {
        pause.add(2000);
      }
      expect(pause.quality, 1);
    });

    test('idle wave is a small travelling wave within its amplitude', () {
      const a = GrainField.waveAmplitude;
      expect(a, inInclusiveRange(3, 6));
      expect(GrainField.wavePeriod, inInclusiveRange(2, 4));
      for (var x = 0.0; x < 400; x += 13) {
        for (var s = 0.0; s < 10; s += 0.7) {
          final w = GrainField.wave(x, s);
          expect(w.dy.abs(), lessThanOrEqualTo(a + 1e-9));
          expect(w.dx.abs(), lessThanOrEqualTo(0.35 * a + 1e-9));
        }
      }
      // 시간이 흐르면 같은 자리의 점이 움직이고, 진폭 0 이면 움직이지 않는다.
      expect((GrainField.wave(100, 0) - GrainField.wave(100, 2)).distance, greaterThan(1));
      expect(GrainField.wave(100, 3, amp: 0), Offset.zero);
    });

    testWidgets('at rest the dots drift like a slow wave; a timer paints it 20 times a second', (t) async {
      await t.pumpWidget(_app(_grain()));
      final state = _grainState(t);
      expect(state.debugIdleActive, isTrue);
      expect(state.debugTickerCreated, isFalse);
      final field = state.debugField!;
      // 첫 진폭 키우기(1.2초)가 끝나게.
      await _frames(t, 100);
      final snap = [for (final l in field.cur) List<double>.of(l)];
      final w0 = state.debugWaveTime;
      await _frames(t, 60);
      expect(state.debugWaveTime - w0, greaterThan(0.8));
      var moved = 0;
      var maxOff = 0.0;
      for (var li = 0; li < snap.length; li++) {
        for (var i = 0; i < snap[li].length; i += 2) {
          final d = Offset(field.cur[li][i] - snap[li][i], field.cur[li][i + 1] - snap[li][i + 1]);
          if (d.distance > 0.2) moved++;
        }
        for (var i = 0; i < snap[li].length; i++) {
          final off = (field.cur[li][i] - field.base[li][i]).abs();
          if (off > maxOff) maxOff = off;
        }
      }
      expect(moved, greaterThan(field.count ~/ 2));
      // 손을 대지 않았으니 밀림은 없고, 물결만큼만 제자리에서 벗어난다.
      expect(field.maxDisplacement, 0);
      expect(maxOff, inExclusiveRange(1, GrainField.waveAmplitude + 1e-3));
      expect(state.debugIdleActive, isTrue);
      // 손을 대지 않으면 매 프레임을 예약하는 Ticker 는 없다.
      expect(t.binding.transientCallbackCount, 0);

      // 50ms 마다 한 번만 칠한다(16ms 프레임 12개 중 3~4개).
      var steps = 0;
      for (var i = 0; i < 12; i++) {
        final before = state.debugWaveTime;
        await t.pump(const Duration(milliseconds: 16));
        if (state.debugWaveTime != before) steps++;
      }
      expect(steps, inInclusiveRange(3, 4));
    });

    testWidgets('without touch the wave rests after a while; a touch anywhere wakes it', (t) async {
      await t.pumpWidget(_app(_grain()));
      final state = _grainState(t);
      await t.pump(GrainBackdropState.restAfter + const Duration(seconds: 1));
      expect(state.debugIdleActive, isFalse);
      final rested = state.debugWaveTime;
      await t.pump(const Duration(seconds: 5));
      expect(state.debugWaveTime, rested);
      // 배경 밖을 터치해도 다시 흐른다(멈춘 시각에서 이어서).
      await t.tapAt(const Offset(2, 2));
      expect(state.debugIdleActive, isTrue);
      await _frames(t, 10);
      expect(state.debugWaveTime, greaterThan(rested));
    });

    testWidgets('a covered route stops the wave (TickerMode)', (t) async {
      await t.pumpWidget(_app(TickerMode(enabled: false, child: _grain())));
      final state = _grainState(t);
      await _frames(t, 10);
      expect(state.debugWaveTime, 0);
      expect(state.debugIdleActive, isFalse);
      expect(t.binding.transientCallbackCount, 0);
    });

    testWidgets('touch moves nearby dots on top of the wave, then they return home', (t) async {
      await t.pumpWidget(_app(_grain()));
      final state = _grainState(t);
      final field = state.debugField!;
      final base = [for (final l in field.base) List<double>.of(l)];

      final g = await t.startGesture(t.getCenter(find.byType(GrainBackdrop)));
      await _frames(t, 8);
      expect(state.debugTickerActive, isTrue);
      expect(t.binding.transientCallbackCount, greaterThan(0));
      expect(field.maxDisplacement, greaterThan(1));
      var moved = 0;
      for (var li = 0; li < base.length; li++) {
        for (var i = 0; i < base[li].length; i++) {
          if ((field.cur[li][i] - base[li][i]).abs() > GrainField.waveAmplitude + 0.5) moved++;
        }
      }
      expect(moved, greaterThan(20));

      await g.moveBy(const Offset(40, 0));
      await _frames(t, 4);
      await g.up();
      // 손을 떼면 천천히 돌아온다(바로 사라지지 않는다).
      await _frames(t, 3);
      expect(field.maxDisplacement, greaterThan(0));

      // 프레임 간격 16ms(느린 프레임으로 점 수가 줄지 않게). 약 5τ 뒤 밀림은 0, 물결은 계속.
      await _frames(t, 250);
      expect(field.maxDisplacement, 0);
      expect(state.debugTickerActive, isFalse);
      expect(state.debugIdleActive, isTrue);
      for (var li = 0; li < base.length; li++) {
        for (var i = 0; i < base[li].length; i++) {
          expect((field.cur[li][i] - base[li][i]).abs(), lessThanOrEqualTo(GrainField.waveAmplitude + 1e-3));
        }
      }
    });

    testWidgets('app "motion" off never creates a Ticker and stays static, even when touched', (t) async {
      await t.pumpWidget(_app(_grain(), prefs: MotionPrefs(enabled: false)));
      await t.pumpAndSettle();
      final g = await t.startGesture(t.getCenter(find.byType(GrainBackdrop)));
      await _frames(t, 6);
      expect(_grainState(t).debugTickerCreated, isFalse);
      expect(t.binding.transientCallbackCount, 0);
      expect(_grainState(t).debugField!.maxDisplacement, 0);
      await g.up();
    });

    testWidgets('system reduce-motion is ignored: with no owner choice the backdrop moves', (t) async {
      await t.pumpWidget(_app(_grain(), systemReduce: true));
      await _frames(t, 5);
      expect(_grainState(t).debugIdleActive, isTrue);
    });

    testWidgets('the wave stops while the app is in the background', (t) async {
      await t.pumpWidget(_app(_grain()));
      expect(_grainState(t).debugIdleActive, isTrue);
      t.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
      expect(_grainState(t).debugIdleActive, isFalse);
      t.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      expect(_grainState(t).debugIdleActive, isTrue);
    });

    testWidgets('app "motion" switch off never creates a Ticker; turning off mid-touch freezes', (t) async {
      final off = MotionPrefs(enabled: false);
      await t.pumpWidget(_app(_grain(), prefs: off));
      final g0 = await t.startGesture(t.getCenter(find.byType(GrainBackdrop)));
      await _frames(t, 4);
      expect(_grainState(t).debugTickerCreated, isFalse);
      await g0.up();

      final prefs = MotionPrefs();
      await t.pumpWidget(_app(_grain(), prefs: prefs));
      await _frames(t, 5);
      final g = await t.startGesture(t.getCenter(find.byType(GrainBackdrop)));
      await _frames(t, 5);
      expect(_grainState(t).debugTickerActive, isTrue);
      prefs.enabled = false;
      await t.pump();
      expect(_grainState(t).debugTickerActive, isFalse);
      final field = _grainState(t).debugField!;
      expect(field.maxDisplacement, 0);
      // 물결도 멈추고 모든 점이 제자리.
      for (var li = 0; li < field.base.length; li++) {
        expect(field.cur[li], field.base[li]);
      }
      await g.up();
      // 꺼진 뒤에는 점 입자 쪽에서 프레임을 요청하지 않는다(다른 위젯의 짧은 애니메이션은 끝나게 둔다).
      await t.pumpAndSettle();
      expect(t.binding.transientCallbackCount, 0);
      await _frames(t, 5);
      expect(t.binding.transientCallbackCount, 0);
      expect(t.binding.hasScheduledFrame, isFalse);

      // 다시 켜면 물결이 다시 돈다.
      prefs.enabled = true;
      await _frames(t, 5);
      expect(_grainState(t).debugIdleActive, isTrue);
    });

    testWidgets('does not intercept input: a button under the dots still taps', (t) async {
      var taps = 0;
      await t.pumpWidget(
        _app(
          Stack(
            children: [
              Center(child: ElevatedButton(key: const ValueKey('under'), onPressed: () => taps++, child: const Text('go'))),
              const Positioned.fill(child: GrainBackdrop()),
            ],
          ),
        ),
      );
      await t.tap(find.byKey(const ValueKey('under')));
      expect(taps, 1);
    });
  });

  group('PressScale', () {
    testWidgets('keeps key and onTap, shrinks to 0.97 while pressed, haptic on tap', (t) async {
      final haptics = _recordHaptics(t);
      var taps = 0;
      await t.pumpWidget(
        _app(
          Center(
            child: PressScale(
              child: ElevatedButton(key: const ValueKey('b'), onPressed: () => taps++, child: const Text('x')),
            ),
          ),
        ),
      );
      expect(find.byKey(const ValueKey('b')), findsOneWidget);
      double scale() => t.widget<AnimatedScale>(find.byType(AnimatedScale).first).scale;
      expect(scale(), 1);

      final g = await t.startGesture(t.getCenter(find.byKey(const ValueKey('b'))));
      await t.pump(const Duration(milliseconds: 200));
      expect(scale(), Motion.pressScale);
      await g.up();
      await t.pump(const Duration(milliseconds: 200));
      expect(scale(), 1);
      expect(taps, 1);
      expect(haptics, ['HapticFeedbackType.selectionClick']);

      // 끌어서 벗어나면(스크롤) 햅틱 없이 풀린다.
      final d = await t.startGesture(t.getCenter(find.byKey(const ValueKey('b'))));
      await d.moveBy(const Offset(0, 80));
      await t.pump(const Duration(milliseconds: 200));
      expect(scale(), 1);
      await d.up();
      expect(haptics.length, 1);
    });

    testWidgets('disabled does nothing; reduce motion skips the scale but keeps the tap', (t) async {
      final haptics = _recordHaptics(t);
      await t.pumpWidget(
        _app(
          const Center(
            child: PressScale(enabled: false, child: ElevatedButton(onPressed: null, child: Text('x'))),
          ),
        ),
      );
      await t.tap(find.text('x'), warnIfMissed: false);
      expect(haptics, isEmpty);

      var taps = 0;
      await t.pumpWidget(
        _app(
          Center(child: PressScale(child: ElevatedButton(onPressed: () => taps++, child: const Text('y')))),
          prefs: MotionPrefs(enabled: false),
        ),
      );
      final g = await t.startGesture(t.getCenter(find.text('y')));
      await t.pump(const Duration(milliseconds: 200));
      expect(t.widget<AnimatedScale>(find.byType(AnimatedScale).first).scale, 1);
      await g.up();
      expect(taps, 1);
    });

    testWidgets('chat-send keeps its key and still sends', (t) async {
      final haptics = _recordHaptics(t);
      final c = TextEditingController(text: 'ls');
      addTearDown(c.dispose);
      final sent = <String>[];
      await t.pumpWidget(
        _app(
          Align(
            alignment: Alignment.bottomCenter,
            child: CommandInput(controller: c, kind: RoomKind.ssh, enabled: true, onRun: sent.add),
          ),
        ),
      );
      expect(find.descendant(of: find.byType(PressScale), matching: find.byKey(const ValueKey('chat-send'))), findsOneWidget);
      await t.tap(find.byKey(const ValueKey('chat-send')));
      expect(sent, ['ls']);
      expect(haptics.length, 1);
      // 비어 있으면 보내지 못하고 햅틱도 없다.
      c.clear();
      await t.pump();
      await t.tap(find.byKey(const ValueKey('chat-send')), warnIfMissed: false);
      expect(sent.length, 1);
      expect(haptics.length, 1);
    });
  });

  group('Appear, StatusDot, DimHeadline, page transition', () {
    double opacityOf(WidgetTester t) =>
        t.widget<FadeTransition>(find.descendant(of: find.byType(Appear), matching: find.byType(FadeTransition))).opacity.value;

    testWidgets('Appear fades in once; off or animate:false shows at once', (t) async {
      await t.pumpWidget(_app(const Appear(child: Text('hi'))));
      expect(find.text('hi'), findsOneWidget);
      expect(opacityOf(t), 0);
      await t.pump(); // 첫 tick 이 시작 시각을 잡는다.
      await t.pump(const Duration(milliseconds: 100));
      expect(opacityOf(t), inExclusiveRange(0, 1));
      await t.pump(const Duration(milliseconds: 150));
      expect(opacityOf(t), 1);
      // 다시 그려도 재생하지 않는다.
      await t.pumpWidget(_app(const Appear(child: Text('hi'))));
      expect(opacityOf(t), 1);

      await t.pumpWidget(_app(const Appear(animate: false, child: Text('a'))));
      expect(opacityOf(t), 1);
      await t.pumpWidget(_app(const Appear(child: Text('b')), prefs: MotionPrefs(enabled: false)));
      expect(opacityOf(t), 1);
      // 시스템 동작 줄이기는 보지 않는다: 새로 등장하면 페이드한다.
      await t.pumpWidget(_app(const Appear(key: ValueKey('c'), child: Text('c')), systemReduce: true));
      expect(opacityOf(t), 0);
    });

    testWidgets('StatusDot keeps its shape (fill vs ring) and transitions', (t) async {
      Widget dot(bool filled) => _app(Center(child: StatusDot(tone: Tone.accent, filled: filled)));
      BoxDecoration deco() => t.widget<AnimatedContainer>(find.byType(AnimatedContainer)).decoration! as BoxDecoration;
      await t.pumpWidget(dot(true));
      expect(deco().color, AppPalette.dark.accent);
      await t.pumpWidget(dot(false));
      await t.pump(const Duration(milliseconds: 100));
      await t.pumpAndSettle();
      expect(deco().color, Colors.transparent);
      expect(deco().border, isNotNull);
      expect(t.takeException(), isNull);
    });

    testWidgets('DimHeadline brightens once over 600ms; not for animate:false or motion off', (t) async {
      Color? brightColor() {
        final tx = t.widget<Text>(find.byType(Text));
        return (tx.textSpan! as TextSpan).children!.cast<TextSpan>().last.style!.color;
      }

      const h = DimHeadline('Work from anywhere', highlight: ['anywhere']);
      await t.pumpWidget(_app(h));
      expect(brightColor(), AppPalette.dark.headlineDim);
      await t.pump(); // 첫 tick 이 시작 시각을 잡는다.
      await t.pump(const Duration(milliseconds: 300));
      expect(brightColor(), isNot(AppPalette.dark.headlineDim));
      expect(brightColor(), isNot(AppPalette.dark.text));
      await t.pump(const Duration(milliseconds: 400));
      expect(brightColor(), AppPalette.dark.text);

      await t.pumpWidget(_app(const DimHeadline('Work from anywhere', highlight: ['anywhere'], animate: false)));
      expect(brightColor(), AppPalette.dark.text);
      await t.pumpWidget(_app(h, prefs: MotionPrefs(enabled: false)));
      expect(brightColor(), AppPalette.dark.text);
    });

    testWidgets('page transition slides horizontally while fading (250ms)', (t) async {
      await t.pumpWidget(
        _app(
          Builder(
            builder: (context) => TextButton(
              onPressed: () => Navigator.of(context).push(
                MaterialPageRoute<void>(builder: (_) => const Scaffold(body: Text('next'))),
              ),
              child: const Text('open'),
            ),
          ),
        ),
      );
      await t.tap(find.text('open'));
      await t.pump();
      await t.pump(const Duration(milliseconds: 60));
      final slides = t.widgetList<SlideTransition>(find.byType(SlideTransition)).where((s) => s.position.value.dx > 0.001);
      expect(slides, isNotEmpty);
      await t.pump(const Duration(milliseconds: 250));
      await t.pumpAndSettle();
      expect(find.text('next'), findsOneWidget);
    });
  });

  group('approval sheet', () {
    Future<(RoomRepository, FakeConnector)> prompt(WidgetTester t) async {
      final connector = FakeConnector();
      var clock = Duration.zero;
      final repo = RoomRepository(
        bridgeId: fbBridgeId,
        deviceId: fbDeviceId,
        displayName: 'PC',
        connector: connector,
        approvalKeys: FakeApprovalKeyStore(),
        monotonic: () => clock,
      );
      Future<void> flush() async {
        for (var i = 0; i < 4; i++) {
          await t.pump(const Duration(milliseconds: 10));
        }
      }

      await repo.connect();
      await flush();
      final bridge = connector.current;
      bridge.event('room.list.result', {
        'rooms': [roomStatePayload()],
      }, crid: bridge.crid(bridge.last('room.list')));
      await flush();
      repo.connectRoom('room-1');
      bridge.event('connection.state', {
        'v': 1, 'roomId': 'room-1', 'sessionId': 'sess-1', 'generation': 1, 'state': 'hostkey_check',
      }, roomId: 'room-1', crid: bridge.crid(bridge.last('room.connect')));
      bridge.event(
        'approval.challenge',
        challengePayload(
          challengeId: 'ch-1',
          kind: ChallengeKind.sshConnect,
          bridgeId: fbBridgeId,
          deviceId: fbDeviceId,
          requestId: 'conn-1',
          roomId: 'room-1',
          sessionId: 'sess-1',
          generation: 1,
          target: 'support@host.example:22',
          profileId: 'prof-1',
          profileDigest: 'sha256:${'ab' * 32}',
          cwd: '',
          hostKey: 'SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE',
          text: '',
          nonce: base64Url.encode(List.filled(32, 5)).replaceAll('=', ''),
          expiresAt: '2026-12-03T00:00:30.000Z',
        ),
        roomId: 'room-1',
      );
      await flush();
      return (repo, connector);
    }

    for (final (label, prefs, reduce) in [
      ('motion on', null, false),
      ('motion off', MotionPrefs(enabled: false), false),
      ('system reduce (ignored, motion on)', null, true),
    ]) {
      testWidgets('no particles, and the approve delay is independent of animation ($label)', (t) async {
        t.view.physicalSize = const Size(1080, 2340);
        t.view.devicePixelRatio = 2.75;
        addTearDown(t.view.reset);
        final (repo, _) = await prompt(t);
        final p = repo.approvalsFor('room-1').single;
        await t.pumpWidget(
          _app(ApprovalSheet(repo: repo, prompt: p, roomName: 'room'), prefs: prefs, systemReduce: reduce),
        );
        await t.pump(const Duration(milliseconds: 50));

        expect(find.byType(GrainBackdrop), findsNothing);
        expect(find.byType(GrainHeader), findsNothing);
        expect(find.byType(Appear), findsNothing);
        expect(find.byType(PressScale), findsNothing);

        FilledButton approve() => t.widget<FilledButton>(find.byKey(const ValueKey('approval-approve')));
        // 1초가 지나기 전에는 켜지지 않고 "내용 확인 중…" 이 그대로 보인다.
        expect(approve().onPressed, isNull);
        expect(find.text('내용 확인 중…'), findsOneWidget);
        await t.pump(const Duration(milliseconds: 800));
        expect(approve().onPressed, isNull);
        expect(find.text('내용 확인 중…'), findsOneWidget);
        await t.pump(kApprovalDwell);
        expect(approve().onPressed, isNotNull);
        expect(find.text('승인 (생체·기기 인증)'), findsOneWidget);
        await t.pumpWidget(const SizedBox());
      });
    }
  });
}
