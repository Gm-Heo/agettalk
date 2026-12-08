/// 안전한 Markdown 부분집합 (설계 ai-cli-rooms §7 `safe_markdown`, §6.1 "Markdown 렌더링은 사용자가
/// 메시지별로 켤 때만").
///
/// 허용: 문단, 제목(`#`~`######`), 목록(`-`·`*`·`+`·`1.`), 굵게(`**`·`__`), 기울임(`*`·`_`),
/// 인라인 코드(`` ` ``), 코드 블록(```` ``` ````). 그 밖은 **글자 그대로** 보인다:
/// - HTML 은 해석하지 않는다(태그도 글자다). 이미지(`![..](..)`)는 그리지 않고 원문 글자로 둔다.
///   원격 글꼴·원격 자원을 읽지 않는다(네트워크 없음).
/// - 링크(`[글](주소)`)는 글자로만 보이고, 누르면 **전체 주소를 보여 주고 복사만** 제공한다. 브라우저나
///   다른 앱을 열지 않는다.
/// - 숨은 문자(제어·양방향·zero-width·tag 등)는 Bridge 와 같은 규칙으로 먼저 뺀다
///   ([sanitizeCliText]). 링크 주소 창은 [RevealedText] 로 그린다.
/// - 입력 길이([kSafeMarkdownMaxChars]), 블록 수([kSafeMarkdownMaxBlocks]), 중첩 깊이
///   ([kSafeMarkdownMaxDepth]) 상한을 넘거나 해석에 실패하면 **일반 텍스트로 폴백**한다.
/// - 입력 폭주 방어: [kSafeMarkdownMaxLineChars] 를 넘는 줄은 해석하지 않고 그 줄만 글자 그대로,
///   정규식은 역추적이 없는 것만 쓰며(제목은 문자열 처리), 인라인 탐색 총량이
///   [kSafeMarkdownWorkBudget] 을 넘으면 문서 전체를 일반 텍스트로 폴백한다. 해석 결과는 글이
///   바뀔 때까지 위젯에 둔다.
/// - 링크 주소 창은 표시된 글자와 실제 주소를 함께 보이고, 글자가 주소처럼 보이는데 다르거나
///   호스트에 ASCII 밖 글자·`xn--`·`@` 가 있으면 경고한다([linkWarnings]).
library;

import 'package:flutter/material.dart';

import '../sensitive_clipboard.dart';
import '../theme.dart';
import 'safe_cli_text.dart';

const int kSafeMarkdownMaxChars = 32 * 1024;
const int kSafeMarkdownMaxBlocks = 2000;

/// 목록 들여쓰기 단계와 강조 중첩의 상한.
const int kSafeMarkdownMaxDepth = 4;

// ---------------------------------------------------------------- 모델

sealed class MdBlock {
  const MdBlock();
}

class MdParagraph extends MdBlock {
  const MdParagraph(this.inlines);
  final List<MdInline> inlines;
}

class MdHeading extends MdBlock {
  const MdHeading(this.level, this.inlines);
  final int level;
  final List<MdInline> inlines;
}

class MdListItem extends MdBlock {
  const MdListItem(this.depth, this.marker, this.inlines);
  final int depth;

  /// `•` 또는 `1.` 같은 표시.
  final String marker;
  final List<MdInline> inlines;
}

class MdCodeBlock extends MdBlock {
  const MdCodeBlock(this.text);
  final String text;
}

sealed class MdInline {
  const MdInline();
}

class MdText extends MdInline {
  const MdText(this.text);
  final String text;
}

class MdBold extends MdInline {
  const MdBold(this.children);
  final List<MdInline> children;
}

class MdItalic extends MdInline {
  const MdItalic(this.children);
  final List<MdInline> children;
}

class MdCodeSpan extends MdInline {
  const MdCodeSpan(this.text);
  final String text;
}

class MdLink extends MdInline {
  const MdLink(this.text, this.url);
  final String text;
  final String url;
}

class _TooDeep implements Exception {
  const _TooDeep();
}

/// 해석 작업량 예산을 다 썼다(이차 시간 입력).
class _TooCostly implements Exception {
  const _TooCostly();
}

/// 한 줄의 해석 상한(UTF-16 단위). 넘는 줄은 해석하지 않고 그 줄만 일반 텍스트로 둔다.
const int kSafeMarkdownMaxLineChars = 2048;

/// 문서 하나의 인라인 해석(기울임·굵게·링크·인라인 코드 탐색) 총 작업량 예산(글자 단위로 센
/// 탐색 길이). 넘으면 문서 전체를 일반 텍스트로 폴백한다. 보통 글은 입력 길이의 몇 배 안에 끝난다.
const int kSafeMarkdownWorkBudget = 16 * kSafeMarkdownMaxChars;

class _Budget {
  _Budget(this.left);
  int left;

  void spend(int n) {
    left -= n;
    if (left < 0) throw const _TooCostly();
  }
}

// ---------------------------------------------------------------- 해석

final RegExp _listItem = RegExp(r'^( *)([-*+]|\d{1,9}[.)])[ \t]+(.*)$');
final RegExp _fence = RegExp(r'^ {0,3}```');

/// 해석한 블록. 상한을 넘거나 해석할 수 없으면 null(일반 텍스트로 보인다).
List<MdBlock>? parseSafeMarkdown(String input) {
  try {
    return _parse(input);
  } on Object {
    return null;
  }
}

bool _isBlank(int c) => c == 0x20 || c == 0x09;

/// `^ {0,3}(#{1,6})[ \t]+(.*?)[ \t#]*$` 와 같은 뜻을 정규식 없이(선형 시간): (단계, 내용).
(int, String)? _headingOf(String line) {
  var i = 0;
  while (i < 3 && i < line.length && line.codeUnitAt(i) == 0x20) {
    i++;
  }
  var n = 0;
  while (i + n < line.length && line.codeUnitAt(i + n) == 0x23) {
    n++;
  }
  if (n < 1 || n > 6) return null;
  var j = i + n;
  if (j >= line.length || !_isBlank(line.codeUnitAt(j))) return null;
  while (j < line.length && _isBlank(line.codeUnitAt(j))) {
    j++;
  }
  var end = line.length;
  while (end > j && (_isBlank(line.codeUnitAt(end - 1)) || line.codeUnitAt(end - 1) == 0x23)) {
    end--;
  }
  return (n, line.substring(j, end));
}

List<MdBlock>? _parse(String input) {
  if (input.length > kSafeMarkdownMaxChars) return null;
  final text = sanitizeCliText(input);
  final lines = text.split('\n');
  final blocks = <MdBlock>[];
  final para = <String>[];
  final budget = _Budget(kSafeMarkdownWorkBudget);

  void add(MdBlock b) {
    blocks.add(b);
    if (blocks.length > kSafeMarkdownMaxBlocks) throw const _TooDeep();
  }

  void flush() {
    if (para.isEmpty) return;
    add(MdParagraph(_inline(para.join('\n'), 0, budget)));
    para.clear();
  }

  var i = 0;
  while (i < lines.length) {
    final line = lines[i];
    if (_fence.hasMatch(line)) {
      flush();
      final code = <String>[];
      i++;
      while (i < lines.length && !_fence.hasMatch(lines[i])) {
        code.add(lines[i]);
        i++;
      }
      i++; // 닫는 펜스(없으면 끝까지 코드).
      add(MdCodeBlock(code.join('\n')));
      continue;
    }
    if (line.length > kSafeMarkdownMaxLineChars) {
      // 해석하지 않는다: 이 줄만 글자 그대로(표시 길이는 자른다).
      flush();
      add(MdParagraph([MdText(capDisplayLine(line))]));
      i++;
      continue;
    }
    if (line.trim().isEmpty) {
      flush();
      i++;
      continue;
    }
    final h = _headingOf(line);
    if (h != null) {
      flush();
      add(MdHeading(h.$1, _inline(h.$2, 0, budget)));
      i++;
      continue;
    }
    final li = _listItem.firstMatch(line);
    if (li != null) {
      flush();
      final depth = li.group(1)!.length ~/ 2;
      if (depth >= kSafeMarkdownMaxDepth) throw const _TooDeep();
      final m = li.group(2)!;
      final marker = RegExp(r'^\d').hasMatch(m) ? '${m.substring(0, m.length - 1)}.' : '•';
      add(MdListItem(depth, marker, _inline(li.group(3)!, 0, budget)));
      i++;
      continue;
    }
    para.add(line);
    i++;
  }
  flush();
  return blocks;
}

bool _isWordChar(int c) =>
    (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5A) || (c >= 0x61 && c <= 0x7A);

const String _escapable = r'\`*_[]()#+-.!<>{}|~';

/// [s] 에서 [from] 부터 [pattern] 을 찾고, 훑은 길이만큼 [b] 를 쓴다.
int _find(String s, String pattern, int from, _Budget b) {
  final at = s.indexOf(pattern, from);
  b.spend((at < 0 ? s.length : at) - from + 1);
  return at;
}

List<MdInline> _inline(String s, int depth, _Budget b) {
  if (depth > kSafeMarkdownMaxDepth) throw const _TooDeep();
  final out = <MdInline>[];
  final buf = StringBuffer();

  void text() {
    if (buf.isEmpty) return;
    out.add(MdText(buf.toString()));
    buf.clear();
  }

  var i = 0;
  while (i < s.length) {
    b.spend(1);
    final c = s[i];
    // 이스케이프: 다음 문장 부호를 글자로.
    if (c == r'\' && i + 1 < s.length && _escapable.contains(s[i + 1])) {
      buf.write(s[i + 1]);
      i += 2;
      continue;
    }
    if (c == '`') {
      final end = _find(s, '`', i + 1, b);
      if (end > i + 1) {
        text();
        out.add(MdCodeSpan(s.substring(i + 1, end)));
        i = end + 1;
        continue;
      }
    }
    // 이미지: 그리지 않고 원문 글자 그대로 둔다.
    if (c == '!' && i + 1 < s.length && s[i + 1] == '[') {
      final img = _linkAt(s, i + 1, b);
      if (img != null) {
        buf.write(s.substring(i, img.$3));
        i = img.$3;
        continue;
      }
    }
    if (c == '[') {
      final link = _linkAt(s, i, b);
      if (link != null) {
        text();
        out.add(MdLink(link.$1, link.$2));
        i = link.$3;
        continue;
      }
    }
    if ((c == '*' || c == '_') && i + 1 < s.length && s[i + 1] == c) {
      final leftOk = c == '*' || i == 0 || !_isWordChar(s.codeUnitAt(i - 1));
      if (leftOk && i + 2 < s.length && s[i + 2] != ' ') {
        final end = _find(s, '$c$c', i + 2, b);
        if (end > i + 2) {
          text();
          out.add(MdBold(_inline(s.substring(i + 2, end), depth + 1, b)));
          i = end + 2;
          continue;
        }
      }
    }
    if (c == '*' || c == '_') {
      final leftOk = c == '*' || i == 0 || !_isWordChar(s.codeUnitAt(i - 1));
      var end = -1;
      if (leftOk && i + 1 < s.length && s[i + 1] != ' ' && s[i + 1] != c) {
        var j = i + 1;
        while (true) {
          j = _find(s, c, j, b);
          if (j < 0) break;
          // 겹친 구분자(`**`)의 일부는 닫는 기호가 아니다.
          final doubled = j + 1 < s.length && s[j + 1] == c;
          if (!doubled && s[j - 1] != ' ') {
            end = j;
            break;
          }
          j += doubled ? 2 : 1;
        }
      }
      if (end > i + 1) {
        text();
        out.add(MdItalic(_inline(s.substring(i + 1, end), depth + 1, b)));
        i = end + 1;
        continue;
      }
    }
    buf.write(c);
    i++;
  }
  text();
  return out;
}

/// `[글](주소)` 를 [start] 에서 찾는다: (글, 주소, 끝 다음 위치). 주소에 공백·줄바꿈이 있으면 링크가
/// 아니다.
(String, String, int)? _linkAt(String s, int start, _Budget b) {
  if (s[start] != '[') return null;
  final close = _find(s, ']', start + 1, b);
  if (close < 0 || close + 1 >= s.length || s[close + 1] != '(') return null;
  final end = _find(s, ')', close + 2, b);
  if (end < 0) return null;
  final label = s.substring(start + 1, close);
  final url = s.substring(close + 2, end);
  if (label.isEmpty || label.contains('\n') || url.isEmpty || url.contains(RegExp(r'\s'))) {
    return null;
  }
  return (label, url, end + 1);
}

// ---------------------------------------------------------------- 그리기

/// 시험용: [SafeMarkdown] 이 실제로 해석한 횟수(같은 글이면 다시 해석하지 않는다).
@visibleForTesting
int safeMarkdownParseCount = 0;

class SafeMarkdown extends StatefulWidget {
  const SafeMarkdown(this.text, {super.key, this.style});

  final String text;
  final TextStyle? style;

  @override
  State<SafeMarkdown> createState() => _SafeMarkdownState();
}

/// 해석 결과를 글이 바뀔 때까지 둔다(다시 그릴 때마다 해석하지 않는다).
class _SafeMarkdownState extends State<SafeMarkdown> {
  String? _source;
  List<MdBlock>? _blocks;
  String _fallback = '';

  void _ensureParsed() {
    final t = widget.text;
    if (_source != null && (identical(_source, t) || _source == t)) return;
    _source = t;
    safeMarkdownParseCount++;
    _blocks = parseSafeMarkdown(t);
    _fallback = _blocks == null ? capDisplayLines(sanitizeCliText(t)) : '';
  }

  @override
  Widget build(BuildContext context) {
    _ensureParsed();
    final blocks = _blocks;
    final style = widget.style;
    final base = style ?? Theme.of(context).textTheme.bodyMedium ?? const TextStyle();
    if (blocks == null) {
      // 폴백: 일반 텍스트(숨은 문자만 뺀다).
      return Text(
        _fallback,
        key: const ValueKey('md-fallback'),
        style: base,
      );
    }
    final p = AppPalette.of(context);
    return Column(
      key: const ValueKey('md-view'),
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        for (final b in blocks)
          Padding(
            padding: const EdgeInsets.only(bottom: Space.x1 + 2),
            child: switch (b) {
              MdParagraph(:final inlines) => Text.rich(TextSpan(children: _spans(context, inlines, base)), style: base),
              MdHeading(:final level, :final inlines) => Semantics(
                header: true,
                child: Text.rich(
                  TextSpan(children: _spans(context, inlines, base)),
                  style: base.copyWith(
                    fontSize: switch (level) {
                      1 => 20.0,
                      2 => 18.0,
                      3 => 16.5,
                      _ => (base.fontSize ?? 14) + 1,
                    },
                    fontWeight: FontWeight.w700,
                    height: 1.3,
                  ),
                ),
              ),
              MdListItem(:final depth, :final marker, :final inlines) => Padding(
                padding: EdgeInsets.only(left: depth * 16.0),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    SizedBox(
                      width: 22,
                      child: Text(marker, style: base.copyWith(color: p.textMuted)),
                    ),
                    Expanded(
                      child: Text.rich(TextSpan(children: _spans(context, inlines, base)), style: base),
                    ),
                  ],
                ),
              ),
              MdCodeBlock(:final text) => Container(
                width: double.infinity,
                padding: const EdgeInsets.all(Space.x3),
                decoration: BoxDecoration(
                  color: p.code,
                  borderRadius: BorderRadius.circular(Radii.control),
                  border: Border.all(color: p.border),
                ),
                child: SingleChildScrollView(
                  scrollDirection: Axis.horizontal,
                  child: Text(
                    capDisplayLines(text),
                    softWrap: false,
                    style: AppFonts.monoStyle(fontSize: 12.5, color: p.text, height: 1.4),
                  ),
                ),
              ),
            },
          ),
      ],
    );
  }

  List<InlineSpan> _spans(BuildContext context, List<MdInline> inlines, TextStyle base) {
    final p = AppPalette.of(context);
    return [
      for (final i in inlines)
        switch (i) {
          MdText(:final text) => TextSpan(text: text),
          MdBold(:final children) => TextSpan(
            style: const TextStyle(fontWeight: FontWeight.w700),
            children: _spans(context, children, base),
          ),
          MdItalic(:final children) => TextSpan(
            style: const TextStyle(fontStyle: FontStyle.italic),
            children: _spans(context, children, base),
          ),
          MdCodeSpan(:final text) => TextSpan(
            text: text,
            style: AppFonts.monoStyle(
              fontSize: (base.fontSize ?? 14) - 1,
              color: p.text,
            ).copyWith(backgroundColor: p.surfaceAlt),
          ),
          MdLink(:final text, :final url) => WidgetSpan(
            alignment: PlaceholderAlignment.baseline,
            baseline: TextBaseline.alphabetic,
            child: _MdLinkText(text: text, url: url, style: base),
          ),
        },
    ];
  }
}

/// 링크 글자. 누르면 전체 주소와 복사 버튼만 보인다(열지 않는다).
class _MdLinkText extends StatelessWidget {
  const _MdLinkText({required this.text, required this.url, required this.style});

  final String text;
  final String url;
  final TextStyle style;

  @override
  Widget build(BuildContext context) {
    final p = AppPalette.of(context);
    return Semantics(
      button: true,
      label: '링크 주소 보기: $text',
      excludeSemantics: true,
      child: GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTap: () => showLinkAddress(context, url, label: text),
        child: Text(
          text,
          style: style.copyWith(
            color: p.text,
            decoration: TextDecoration.underline,
            decorationStyle: TextDecorationStyle.dotted,
            decorationColor: p.textMuted,
          ),
        ),
      ),
    );
  }
}

// ---------------------------------------------------------------- 링크 주소 확인

/// 주소의 호스트 부분(`scheme://[userinfo@]host[:port]/…`). 형식이 달라도 추정만 한다(표시·경고용).
({String host, bool userInfo}) linkHostOf(String url) {
  final scheme = url.indexOf('://');
  var rest = scheme >= 0 ? url.substring(scheme + 3) : (url.startsWith('//') ? url.substring(2) : url);
  var cut = rest.length;
  for (var i = 0; i < rest.length; i++) {
    final c = rest[i];
    if (c == '/' || c == '?' || c == '#' || c == r'\') {
      cut = i;
      break;
    }
  }
  rest = rest.substring(0, cut);
  final at = rest.lastIndexOf('@');
  final userInfo = at >= 0;
  if (userInfo) rest = rest.substring(at + 1);
  if (!rest.startsWith('[')) {
    final colon = rest.lastIndexOf(':');
    if (colon >= 0) rest = rest.substring(0, colon);
  }
  return (host: rest, userInfo: userInfo);
}

/// 표시된 글자가 주소처럼 보이는가(공백 없고 `://`·`www.`·점 있는 호스트 모양).
bool looksLikeUrl(String label) {
  final t = label.trim();
  if (t.isEmpty || t.contains(RegExp(r'\s'))) return false;
  if (t.contains('://') || t.toLowerCase().startsWith('www.')) return true;
  final host = linkHostOf(t).host;
  final dot = host.indexOf('.');
  return dot > 0 && dot < host.length - 1;
}

/// 호스트의 ASCII 밖 글자를 `⟨U+XXXX⟩` 로 푼다(같아 보이는 다른 글자 확인).
String revealHost(String host) {
  final out = StringBuffer();
  for (final r in host.runes) {
    if (r < 0x21 || r > 0x7E) {
      out.write('⟨U+${r.toRadixString(16).toUpperCase().padLeft(4, '0')}⟩');
    } else {
      out.writeCharCode(r);
    }
  }
  return out.toString();
}

/// 링크 주소 창의 경고 문구(없으면 빈 목록).
List<String> linkWarnings(String label, String url) {
  final w = <String>[];
  final (:host, :userInfo) = linkHostOf(url);
  if (looksLikeUrl(label) && label.trim() != url) {
    final shownHost = linkHostOf(label.trim()).host.toLowerCase();
    w.add(
      shownHost != host.toLowerCase()
          ? '표시된 글자는 주소처럼 보이지만 실제 주소의 호스트가 다릅니다'
          : '표시된 글자와 실제 주소가 다릅니다',
    );
  }
  if (host.runes.any((r) => r > 0x7E)) {
    w.add('호스트에 영문·숫자가 아닌 글자가 있습니다 (비슷하게 생긴 다른 주소일 수 있음)');
  }
  if (host.toLowerCase().split('.').any((l) => l.startsWith('xn--'))) {
    w.add('호스트가 국제화 도메인(xn--)입니다 (비슷하게 생긴 다른 주소일 수 있음)');
  }
  if (userInfo) w.add('주소에 @ 가 있습니다. 실제 호스트는 @ 뒤의 이름입니다');
  return w;
}

/// 링크 주소 창: 표시된 글자와 실제 주소를 함께, 숨은 문자까지 보이게 그리고, 복사만 한다.
Future<void> showLinkAddress(BuildContext context, String url, {String? label}) => showDialog<void>(
  context: context,
  builder: (ctx) {
    final p = AppPalette.of(ctx);
    final theme = Theme.of(ctx);
    final mono = AppFonts.monoStyle(fontSize: 13, color: p.text, height: 1.4);
    final host = linkHostOf(url).host;
    final warnings = label == null ? linkWarnings('', url) : linkWarnings(label, url);
    Widget box(String title, Widget child) => Padding(
      padding: const EdgeInsets.only(top: Space.x3),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(title, style: theme.textTheme.labelMedium),
          const SizedBox(height: Space.x1),
          Container(
            padding: const EdgeInsets.all(Space.x3),
            decoration: BoxDecoration(
              color: p.code,
              borderRadius: BorderRadius.circular(Radii.control),
              border: Border.all(color: p.border),
            ),
            child: child,
          ),
        ],
      ),
    );
    return AlertDialog(
      key: const ValueKey('md-link-dialog'),
      title: const Text('링크 주소'),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            const Text('이 앱은 링크를 열지 않습니다. 주소 전체를 확인한 뒤 필요하면 복사하세요.'),
            for (final (i, w) in warnings.indexed)
              Padding(
                padding: const EdgeInsets.only(top: Space.x2),
                child: Row(
                  key: ValueKey('md-link-warning-$i'),
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Icon(Icons.warning_amber_rounded, size: 16, color: p.danger),
                    const SizedBox(width: Space.x1 + 2),
                    Expanded(
                      child: Text(w, style: theme.textTheme.bodySmall?.copyWith(color: p.danger)),
                    ),
                  ],
                ),
              ),
            if (label != null)
              box('표시된 글자', RevealedText(label, key: const ValueKey('md-link-label'), style: mono)),
            box('실제 주소', RevealedText(url, key: const ValueKey('md-link-url'), style: mono)),
            if (host.isNotEmpty)
              box('호스트', Text(revealHost(host), key: const ValueKey('md-link-host'), style: mono)),
          ],
        ),
      ),
      actions: [
        TextButton(
          key: const ValueKey('md-link-copy'),
          onPressed: () async {
            final nav = Navigator.of(ctx);
            final messenger = ScaffoldMessenger.maybeOf(ctx);
            try {
              await SensitiveClipboard.copy(sanitizeSingleLine(url));
              messenger?.showSnackBar(const SnackBar(content: Text('주소를 복사했습니다 (1분 뒤 지움)')));
            } on Object catch (_) {
              messenger?.showSnackBar(const SnackBar(content: Text('복사하지 못했습니다')));
            }
            nav.pop();
          },
          child: const Text('복사'),
        ),
        TextButton(
          onPressed: () => Navigator.of(ctx).pop(),
          child: const Text('닫기'),
        ),
      ],
    );
  },
);
