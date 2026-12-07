// 안전한 Markdown 부분집합 (S11): 허용 요소, HTML·이미지는 글자, 링크는 주소 보기·복사만, 숨은 문자,
// 상한과 폴백.
import 'package:agettalk/security/channel_methods.dart';
import 'package:agettalk/security/native_security_channel.dart';
import 'package:agettalk/ui/widgets/safe_markdown.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

String plain(List<MdInline> xs) => xs
    .map(
      (i) => switch (i) {
        MdText(:final text) => text,
        MdBold(:final children) => '<b>${plain(children)}</b>',
        MdItalic(:final children) => '<i>${plain(children)}</i>',
        MdCodeSpan(:final text) => '<code>$text</code>',
        MdLink(:final text, :final url) => '<a $url>$text</a>',
      },
    )
    .join();

Widget wrap(Widget w) => MaterialApp(home: Scaffold(body: SingleChildScrollView(child: w)));

void main() {
  test('allowed blocks and inlines', () {
    final b = parseSafeMarkdown(
      '# Title\n\nSome **bold** and *it* and `code` here.\n'
      '- one\n  - nested _x_\n1. first\n\n```\nfn main() {}\n<b>raw</b>\n```',
    )!;
    expect(b[0], isA<MdHeading>());
    expect((b[0] as MdHeading).level, 1);
    expect(plain((b[1] as MdParagraph).inlines), 'Some <b>bold</b> and <i>it</i> and <code>code</code> here.');
    final li = b.whereType<MdListItem>().toList();
    expect([for (final l in li) (l.depth, l.marker)], [(0, '•'), (1, '•'), (0, '1.')]);
    expect(plain(li[1].inlines), 'nested <i>x</i>');
    expect((b.last as MdCodeBlock).text, 'fn main() {}\n<b>raw</b>');
  });

  test('HTML and images stay literal text; snake_case is not emphasis', () {
    final b = parseSafeMarkdown('<img src=x onerror=y> ![alt](http://h/i.png) a_b_c')!;
    expect(plain((b.single as MdParagraph).inlines), '<img src=x onerror=y> ![alt](http://h/i.png) a_b_c');
  });

  test('links are parsed as text + url only', () {
    final b = parseSafeMarkdown('see [docs](https://example.com/a?b=1) now')!;
    expect(plain((b.single as MdParagraph).inlines), 'see <a https://example.com/a?b=1>docs</a> now');
    // 주소에 공백이 있으면 링크가 아니다.
    expect(plain((parseSafeMarkdown('[x](a b)')!.single as MdParagraph).inlines), '[x](a b)');
  });

  test('control, bidi and invisible characters are removed before parsing', () {
    String c(int code) => String.fromCharCode(code);
    final b = parseSafeMarkdown('ab${c(0x202E)}cd${c(0x200B)}ef${c(0x07)} **x${c(0x2066)}y**')!;
    expect(plain((b.single as MdParagraph).inlines), 'abcdef <b>xy</b>');
  });

  test('limits: too long or too deep falls back to plain text', () {
    expect(parseSafeMarkdown('a' * (kSafeMarkdownMaxChars + 1)), isNull);
    expect(parseSafeMarkdown('${' ' * (kSafeMarkdownMaxDepth * 2)}- deep'), isNull);
    expect(parseSafeMarkdown('${' ' * ((kSafeMarkdownMaxDepth - 1) * 2)}- ok'), isNotNull);
    expect(parseSafeMarkdown('- a\n' * (kSafeMarkdownMaxBlocks + 1)), isNull);
    expect(parseSafeMarkdown('**a *b* a**'), isNotNull);
  });

  testWidgets('fallback renders the sanitized text as is', (t) async {
    final long = 'x' * (kSafeMarkdownMaxChars + 1);
    await t.pumpWidget(wrap(SafeMarkdown(long)));
    expect(find.byKey(const ValueKey('md-fallback')), findsOneWidget);
    expect(find.byKey(const ValueKey('md-view')), findsNothing);
  });

  testWidgets('tapping a link shows the full address and only offers copy (nothing is opened)', (t) async {
    final copied = <String>[];
    final launched = <MethodCall>[];
    // 복사는 네이티브 민감 클립보드(앱의 단일 경로)로, 없으면 Flutter 클립보드로 간다.
    t.binding.defaultBinaryMessenger.setMockMethodCallHandler(NativeSecurityChannel.methods, (call) async {
      if (call.method == ChannelMethods.clipboardCopySensitive) {
        copied.add((call.arguments as Map)['text'] as String);
      }
      return null;
    });
    t.binding.defaultBinaryMessenger.setMockMethodCallHandler(SystemChannels.platform, (call) async {
      if (call.method == 'Clipboard.setData') {
        copied.add((call.arguments as Map)['text'] as String);
      }
      return null;
    });
    // 링크를 열려고 하면(url_launcher 등) 이 채널로 온다. 아무것도 오지 않아야 한다.
    const launcher = MethodChannel('plugins.flutter.io/url_launcher');
    t.binding.defaultBinaryMessenger.setMockMethodCallHandler(launcher, (call) async {
      launched.add(call);
      return null;
    });
    addTearDown(() {
      t.binding.defaultBinaryMessenger.setMockMethodCallHandler(SystemChannels.platform, null);
      t.binding.defaultBinaryMessenger.setMockMethodCallHandler(NativeSecurityChannel.methods, null);
      t.binding.defaultBinaryMessenger.setMockMethodCallHandler(launcher, null);
    });

    const url = 'https://example.com/very/long/path?token=abc';
    await t.pumpWidget(wrap(const SafeMarkdown('open [the docs]($url) please')));
    expect(find.text('the docs'), findsOneWidget);
    expect(find.textContaining(url), findsNothing, reason: 'only the label is shown inline');
    await t.tap(find.text('the docs'));
    await t.pumpAndSettle();
    expect(find.byKey(const ValueKey('md-link-dialog')), findsOneWidget);
    expect(find.text(url), findsOneWidget);
    await t.tap(find.byKey(const ValueKey('md-link-copy')));
    await t.pumpAndSettle();
    expect(copied, [url]);
    expect(launched, isEmpty);
    expect(find.byKey(const ValueKey('md-link-dialog')), findsNothing);
    // 복사 만료 타이머(60초)를 흘려보낸다.
    await t.pump(const Duration(seconds: 61));
  });
}
