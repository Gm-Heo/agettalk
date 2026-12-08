// Mono Dusk: 팔레트 대비(WCAG AA), DimHeadline 원문 보존, GrainBackdrop 접근성 제외.

import 'package:agettalk/ui/theme.dart';
import 'package:agettalk/ui/widgets/ui_kit.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

double contrast(Color a, Color b) {
  final la = a.computeLuminance();
  final lb = b.computeLuminance();
  final hi = la > lb ? la : lb;
  final lo = la > lb ? lb : la;
  return (hi + 0.05) / (lo + 0.05);
}

Widget _app(Widget child, {Brightness b = Brightness.dark}) => MaterialApp(
  theme: buildTheme(b),
  home: Scaffold(body: child),
);

void main() {
  for (final (name, p) in [('dark', AppPalette.dark), ('light', AppPalette.light)]) {
    group('palette $name', () {
      test('text pairs meet WCAG AA 4.5:1', () {
        for (final (label, fg, bg) in [
          ('text/bg', p.text, p.bg),
          ('text/surface', p.text, p.surface),
          ('muted/bg', p.textMuted, p.bg),
          ('muted/surface', p.textMuted, p.surface),
          ('muted/surfaceAlt', p.textMuted, p.surfaceAlt),
          ('onAccent/accent', p.onAccent, p.accent),
          ('warn/bg', p.warn, p.bg),
          ('warn/surface', p.warn, p.surface),
          ('danger/bg', p.danger, p.bg),
          ('danger/surface', p.danger, p.surface),
          ('accent/bg', p.accent, p.bg),
        ]) {
          expect(contrast(fg, bg), greaterThanOrEqualTo(4.5), reason: label);
        }
      });

      test('dim headline words meet the large-text 3:1', () {
        expect(contrast(p.headlineDim, p.bg), greaterThanOrEqualTo(3.0));
      });

      test('accent is monochrome (no blue, no green)', () {
        final c = p.accent;
        expect((c.r - c.g).abs() < 0.02 && (c.g - c.b).abs() < 0.02, isTrue);
      });
    });
  }

  test('dark palette has the Mono Dusk values', () {
    const d = AppPalette.dark;
    expect(d.bg, const Color(0xFF0B0B0C));
    expect(d.surface, const Color(0xFF121213));
    expect(d.border, const Color(0xFF242426));
    expect(d.text, const Color(0xFFEDEDED));
    expect(d.textMuted, const Color(0xFF8C8C90));
    expect(d.textDim, const Color(0xFF5A5A5E));
    expect(d.accent, const Color(0xFFFFFFFF));
    expect(d.warn, const Color(0xFFFFB86B));
    expect(d.danger, const Color(0xFFFF6B7A));
  });

  group('DimHeadline', () {
    test('split pieces always rejoin to the original text', () {
      for (final (t, h) in [
        ('Work from anywhere', ['anywhere']),
        ('채팅방이 없습니다', ['채팅방']),
        ('내 PC에 연결하세요', ['내 PC', 'PC']),
        ('plain', <String>[]),
        ('plain', ['zzz']),
        ('aa aa', ['aa']),
        ('', ['x']),
      ]) {
        expect(DimHeadline.split(t, h).map((e) => e.$1).join(), t);
      }
      expect(DimHeadline.split('Work from anywhere', ['anywhere']), [
        ('Work from ', false),
        ('anywhere', true),
      ]);
    });

    testWidgets('renders the original sentence as one plain Text.rich', (tester) async {
      await tester.pumpWidget(
        _app(const DimHeadline('Work from anywhere', highlight: ['anywhere'])),
      );
      expect(find.text('Work from anywhere'), findsOneWidget);
      // 첫 로드에서 한 번 밝아진다(600ms). 끝나면 밝은 단어는 본문 색.
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 700));
      final t = tester.widget<Text>(find.byType(Text));
      expect(t.textSpan!.toPlainText(), 'Work from anywhere');
      final spans = (t.textSpan! as TextSpan).children!.cast<TextSpan>();
      expect(spans.first.style!.color, AppPalette.dark.headlineDim);
      expect(spans.last.style!.color, AppPalette.dark.text);
      expect(spans.last.style!.fontFamily, AppFonts.mono);
    });
  });

  group('GrainBackdrop', () {
    testWidgets('is excluded from semantics and touches', (tester) async {
      final handle = tester.ensureSemantics();
      await tester.pumpWidget(
        _app(
          const Stack(
            children: [
              Positioned.fill(child: GrainBackdrop()),
              Align(child: Text('visible')),
            ],
          ),
        ),
      );
      final ex = find.descendant(of: find.byType(GrainBackdrop), matching: find.byType(ExcludeSemantics));
      expect(ex, findsOneWidget);
      expect(tester.widget<ExcludeSemantics>(ex).excluding, isTrue);
      // 입자는 터치를 막지 않는다: IgnorePointer 대신 위치만 읽는 Listener.
      expect(find.descendant(of: find.byType(GrainBackdrop), matching: find.byType(IgnorePointer)), findsNothing);
      expect(find.descendant(of: find.byType(GrainBackdrop), matching: find.byType(Listener)), findsOneWidget);
      expect(find.descendant(of: find.byType(GrainBackdrop), matching: find.byType(RepaintBoundary)), findsOneWidget);
      expect(find.bySemanticsLabel('visible'), findsOneWidget);
      handle.dispose();
    });

    test('grain points are deterministic, inside the box, and not empty', () {
      const size = Size(360, 140);
      for (final shape in GrainShape.values) {
        final a = GrainPainter.points(size, shape, 7);
        final b = GrainPainter.points(size, shape, 7);
        final c = GrainPainter.points(size, shape, 8);
        expect(a.map((l) => l.toList()).toList(), b.map((l) => l.toList()).toList());
        expect(a.map((l) => l.toList()).toList(), isNot(c.map((l) => l.toList()).toList()));
        final total = a.fold<int>(0, (n, l) => n + l.length ~/ 2);
        expect(total, greaterThan(200));
        for (final l in a) {
          for (var i = 0; i < l.length; i += 2) {
            expect(l[i], inInclusiveRange(0, size.width));
            expect(l[i + 1], inInclusiveRange(0, size.height));
          }
        }
      }
    });
  });

  testWidgets('SectionLabel shows upper-case text but keeps the original semantics label', (tester) async {
    final handle = tester.ensureSemantics();
    await tester.pumpWidget(_app(const SectionLabel('Rooms')));
    expect(find.text('ROOMS'), findsOneWidget);
    expect(find.bySemanticsLabel('Rooms'), findsOneWidget);
    handle.dispose();
  });
}
