// 에이전트 답 Markdown 렌더러: 제목·굵게·목록·표·코드 블록, HTML 은 글자, 이미지는 대체 글,
// 링크는 열지 않는다, 해석은 글마다 한 번.
import 'package:agettalk/session/ai_room_model.dart';
import 'package:agettalk/ui/widgets/reply_markdown.dart';
import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

Widget wrap(Widget w) => MaterialApp(home: Scaffold(body: SingleChildScrollView(child: w)));

/// 화면의 모든 RichText 글을 이어 붙인다.
String allText(WidgetTester t) =>
    t.widgetList<RichText>(find.byType(RichText)).map((r) => r.text.toPlainText()).join('\n');

/// 화면의 모든 TextSpan(글이 없는 묶음 span 포함) 중 [test] 를 만족하는 첫 span.
TextSpan? findSpan(WidgetTester t, bool Function(TextSpan) test) {
  TextSpan? walk(InlineSpan s) {
    if (s is! TextSpan) return null;
    if (test(s)) return s;
    for (final c in s.children ?? const <InlineSpan>[]) {
      final hit = walk(c);
      if (hit != null) return hit;
    }
    return null;
  }

  for (final r in t.widgetList<RichText>(find.byType(RichText))) {
    final hit = walk(r.text);
    if (hit != null) return hit;
  }
  return null;
}

/// [label] 글을 가진 span 중 recognizer 가 붙은 것.
TextSpan? linkSpan(WidgetTester t, String label) =>
    findSpan(t, (s) => s.recognizer != null && s.toPlainText() == label);

void main() {
  setUp(clearReplyMarkdownCache);

  testWidgets('heading, bold, list render formatted without the markup', (t) async {
    await t.pumpWidget(wrap(const ReplyMarkdown('# Title\n\nSome **bold** and *it* ~~del~~ 🎉\n\n- one\n- two\n  - nested\n1. first\n2. second')));
    expect(find.byKey(const ValueKey('reply-md')), findsOneWidget);
    final text = allText(t);
    expect(text, contains('Title'));
    expect(text, isNot(contains('# Title')));
    expect(text, isNot(contains('**')));
    expect(text, contains('🎉'));
    expect(find.text('•'), findsNWidgets(2));
    expect(find.text('◦'), findsOneWidget);
    expect(find.text('1.'), findsOneWidget);
    expect(find.text('2.'), findsOneWidget);
    expect(find.text('nested'), findsOneWidget);

    // 제목은 머리글, 굵게는 굵게.
    final header = find.byWidgetPredicate((w) => w is Semantics && w.properties.header == true);
    final heading = t.widget<RichText>(find.descendant(of: header, matching: find.byType(RichText)).first);
    expect(heading.text.toPlainText(), 'Title');
    expect(findSpan(t, (s) => s.style?.fontWeight == FontWeight.w700 && s.toPlainText() == 'bold'), isNotNull);
  });

  testWidgets('GFM table renders as a bordered, horizontally scrollable table', (t) async {
    await t.pumpWidget(wrap(const ReplyMarkdown('| Name | Value |\n|:-----|------:|\n| a | **1** |\n| b | 2 |')));
    final table = find.byKey(const ValueKey('reply-md-table'));
    expect(table, findsOneWidget);
    expect(t.widget<SingleChildScrollView>(table).scrollDirection, Axis.horizontal);
    final tw = t.widget<Table>(find.byType(Table));
    expect(tw.children.length, 3);
    expect(tw.border, isNotNull);
    expect(find.text('Name'), findsOneWidget);
    expect(find.text('1'), findsOneWidget);
    expect(allText(t), isNot(contains('|')));
  });

  testWidgets('fenced code block is monospace and scrolls horizontally', (t) async {
    await t.pumpWidget(wrap(const ReplyMarkdown('Run:\n\n```bash\necho "<b>hi</b>" && ls\n```\n\nand `inline` code')));
    final code = find.byKey(const ValueKey('reply-md-code'));
    expect(code, findsOneWidget);
    final txt = t.widget<Text>(find.descendant(of: code, matching: find.byType(Text)));
    expect(txt.data, 'echo "<b>hi</b>" && ls');
    expect(txt.style?.fontFamily, 'JetBrainsMono');
    expect(txt.softWrap, isFalse);
    expect(
      t.widget<SingleChildScrollView>(find.descendant(of: code, matching: find.byType(SingleChildScrollView))).scrollDirection,
      Axis.horizontal,
    );
    expect(allText(t), contains('inline'));
    expect(allText(t), isNot(contains('`')));
  });

  testWidgets('HTML is shown as text, never interpreted', (t) async {
    await t.pumpWidget(wrap(const ReplyMarkdown('a <script>alert(1)</script> b\n\n<div onclick="x">block</div>\n\n&lt;i&gt;')));
    final text = allText(t);
    expect(text, contains('<script>alert(1)</script>'));
    expect(text, contains('<div onclick="x">block</div>'));
    expect(text, contains('<i>'));
  });

  testWidgets('a remote image becomes its alt text (nothing is loaded)', (t) async {
    await t.pumpWidget(wrap(const ReplyMarkdown('see ![diagram alt](https://example.com/x.png) here')));
    expect(find.byType(Image), findsNothing);
    final text = allText(t);
    expect(text, contains('diagram alt'));
    expect(text, isNot(contains('example.com')));
  });

  testWidgets('a link is accent text and tapping only shows the address dialog (never launched)', (t) async {
    final launched = <MethodCall>[];
    const launcher = MethodChannel('plugins.flutter.io/url_launcher');
    t.binding.defaultBinaryMessenger.setMockMethodCallHandler(launcher, (call) async {
      launched.add(call);
      return null;
    });
    addTearDown(() => t.binding.defaultBinaryMessenger.setMockMethodCallHandler(launcher, null));

    const url = 'https://example.com/path?q=1';
    await t.pumpWidget(wrap(const ReplyMarkdown('open [the docs]($url) please')));
    expect(find.textContaining(url), findsNothing, reason: 'only the label is shown inline');
    final span = linkSpan(t, 'the docs');
    expect(span, isNotNull);
    expect(span!.style?.color, isNotNull);
    expect(find.byKey(const ValueKey('md-link-dialog')), findsNothing, reason: 'not opened automatically');

    (span.recognizer! as TapGestureRecognizer).onTap!();
    await t.pumpAndSettle();
    expect(find.byKey(const ValueKey('md-link-dialog')), findsOneWidget);
    expect(find.text(url), findsOneWidget);
    expect(launched, isEmpty);
    await t.tap(find.text('닫기'));
    await t.pumpAndSettle();
  });

  testWidgets('parses once per text', (t) async {
    replyMarkdownParseCount = 0;
    await t.pumpWidget(wrap(const ReplyMarkdown('**a**')));
    await t.pumpWidget(wrap(const ReplyMarkdown('**a**', style: TextStyle(fontSize: 15))));
    expect(replyMarkdownParseCount, 1);
    // 위젯이 새로 만들어져도(목록 스크롤) 캐시에서 꺼낸다.
    await t.pumpWidget(const SizedBox());
    await t.pumpWidget(wrap(const ReplyMarkdown('**a**')));
    expect(replyMarkdownParseCount, 1);
    await t.pumpWidget(wrap(const ReplyMarkdown('*b*')));
    expect(replyMarkdownParseCount, 2);
  });

  testWidgets('too long input falls back to plain text', (t) async {
    await t.pumpWidget(wrap(ReplyMarkdown('# x\n' * (kReplyMarkdownMaxChars ~/ 4 + 1))));
    expect(find.byKey(const ValueKey('reply-md-fallback')), findsOneWidget);
    expect(find.byKey(const ValueKey('reply-md')), findsNothing);
  });

  testWidgets('single tildes are literal; only ~~double~~ strikes through', (t) async {
    await t.pumpWidget(wrap(const ReplyMarkdown('작업 01:00~03:00, 나이 4~13 | 1992~2001 and ~~gone~~')));
    final text = allText(t);
    expect(text, contains('01:00~03:00'));
    expect(text, contains('4~13 | 1992~2001'));
    expect(text, isNot(contains('~~')));
    final struck = findSpan(t, (s) => s.style?.decoration == TextDecoration.lineThrough);
    expect(struck, isNotNull);
    expect(struck!.toPlainText(), 'gone');
  });

  testWidgets('a TUI box table becomes a monospace, horizontally scrolling code block', (t) async {
    const table = '┌──────┬───────┐\n│ 단계 │ 시각  │\n├──────┼───────┤\n│ 시작 │ 01:00 │\n└──────┴───────┘';
    await t.pumpWidget(wrap(const ReplyMarkdown('● 일정입니다:\n\n$table\n\n끝.')));
    final code = find.byKey(const ValueKey('reply-md-code'));
    expect(code, findsOneWidget);
    final txt = t.widget<Text>(find.descendant(of: code, matching: find.byType(Text)));
    expect(txt.data, table);
    expect(txt.softWrap, isFalse);
    expect(txt.style?.fontFamily, 'JetBrainsMono');
    // `┌` 줄은 문단으로 갈라지지 않는다: 코드 블록 밖 글에는 상자 문자가 없다.
    final outside = t
        .widgetList<RichText>(find.byType(RichText))
        .where((r) => !r.text.toPlainText().contains('│'))
        .map((r) => r.text.toPlainText())
        .join('\n');
    expect(outside, isNot(contains('┌')));
    expect(allText(t), contains('일정입니다:'));
    expect(allText(t), contains('끝.'));
  });

  testWidgets('a ●-prefixed TUI capture loses the marker and its 2-space indent', (t) async {
    await t.pumpWidget(wrap(const ReplyMarkdown('● 첫 줄입니다\n  이어지는 줄\n\n  - 하나\n  - 둘')));
    final text = allText(t);
    expect(text, isNot(contains('●')));
    expect(text, contains('첫 줄입니다'));
    expect(find.text('•'), findsNWidgets(2));
    expect(find.byKey(const ValueKey('reply-md-code')), findsNothing);
  });

  test('clean Markdown is passed through unchanged', () {
    const clean = '# T\n\n- a\n  - b\n\n```\n● not a marker\n┌─┐\n```\n\n    indented code\n\n| x | y |\n|---|---|\n| 1 | 2 |';
    expect(identical(normalizeReplyText(clean), clean), isTrue);
    const plain = 'just **text** with ~ and 4~13';
    expect(identical(normalizeReplyText(plain), plain), isTrue);
  });

  test('TUI normalization: marker, dedent, box fencing', () {
    expect(
      normalizeReplyText('● 답\n  ┌─┐\n  │a│\n  └─┘\n  끝'),
      '답\n```\n┌─┐\n│a│\n└─┘\n```\n끝',
    );
    expect(normalizeReplyText('위\n──────\n아래'), '위\n```\n──────\n```\n아래');
  });

  test('only a final, unmasked reply from the session log renders as Markdown', () {
    AiOutputItem item({
      String id = 'out-0a1b-r3',
      bool screen = false,
      bool low = false,
      bool masked = false,
      bool isFinal = true,
    }) =>
        AiOutputItem(messageId: id, generation: 1, text: '# x', isFinal: isFinal)
          ..screen = screen
          ..lowConfidence = low
          ..masked = masked;
    expect(replyRendersMarkdown(item()), isTrue);
    expect(replyRendersMarkdown(item(screen: true)), isFalse);
    expect(replyRendersMarkdown(item(low: true)), isFalse);
    expect(replyRendersMarkdown(item(masked: true)), isFalse);
    expect(replyRendersMarkdown(item(isFinal: false)), isFalse);
    // 화면 조립기의 블록(로그가 묶이지 않았을 때의 대체 출력)과 Bridge 알림은 screen:false 여도 글자 그대로.
    expect(replyRendersMarkdown(item(id: 'out-0a1b-3')), isFalse);
    expect(replyRendersMarkdown(item(id: 'out-0a1b-n1')), isFalse);
    expect(replyRendersMarkdown(item(id: 'out-0a1b-r')), isFalse);
  });
}
