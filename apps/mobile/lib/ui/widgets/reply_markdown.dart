/// 에이전트 답(CLI 세션 기록에서 온 깨끗한 답, `screen:false`)을 Markdown 으로 그린다.
///
/// 해석은 dart-lang 공식 `markdown` 패키지(GFM)로 하고, AST 를 직접 위젯·TextSpan 으로 옮긴다.
/// 모델 출력이므로 안전하게:
/// - HTML 은 해석하지 않는다(`encodeHtml: false` 로 받은 글자를 그대로 글자로 보인다).
/// - 이미지는 불러오지 않고 대체 글(alt)만 보인다. 네트워크를 쓰지 않는다.
/// - 링크는 강조색 글자일 뿐 열지 않는다. 누르면 [showLinkAddress](주소 확인·복사만)를 띄운다.
/// - 숨은 문자는 먼저 뺀다([sanitizeCliText]), 긴 줄은 자른다([capDisplayLines]).
/// - 너무 길거나 해석에 실패하면 일반 텍스트로 보인다.
/// - 해석 결과는 글 단위로 캐시한다(다시 그릴 때마다 해석하지 않는다).
library;

import 'dart:collection';

import 'package:flutter/gestures.dart';
import 'package:flutter/material.dart';
import 'package:markdown/markdown.dart' as md;

import '../../session/ai_room_model.dart' show AiOutputItem;
import '../theme.dart';
import 'safe_cli_text.dart';
import 'safe_markdown.dart' show showLinkAddress;

/// 이보다 긴 답은 해석하지 않고 일반 텍스트로 보인다.
const int kReplyMarkdownMaxChars = 64 * 1024;

/// 블록 중첩(목록·인용) 상한. 넘는 부분은 글자만 보인다.
const int kReplyMarkdownMaxDepth = 8;

/// 세션 기록에서 온 답의 messageId 꼴(PROTOCOL "응답 출처": `out-<uuid>-r<n>`). 화면 조립기의 블록은
/// `out-<uuid>-<n>`, Bridge 알림은 `-n<n>` 이다.
final RegExp _logReplyId = RegExp(r'-r\d+$');

/// 세션 기록(CLI 로그)에서 온 깨끗한 답인가. 화면 조립기의 블록은 `screen:false` 여도 아니다(로그가 묶이지
/// 않았을 때의 대체 출력: TUI 의 테두리·들여쓰기·되돌아 보인 입력이 섞일 수 있다).
bool isLogReply(AiOutputItem o) => _logReplyId.hasMatch(o.messageId);

/// 이 출력을 Markdown 으로 그리는가: 최종본이고, 세션 기록에서 온 답이며, 화면에서 뽑은 것(확실도 낮음)이
/// 아니고, 가린 줄이 없을 때만.
bool replyRendersMarkdown(AiOutputItem o) =>
    o.isFinal && isLogReply(o) && !o.screen && !o.lowConfidence && !o.masked;

/// 시험용: 실제로 해석한 횟수(캐시에 있으면 늘지 않는다).
@visibleForTesting
int replyMarkdownParseCount = 0;

/// 시험용: 캐시를 비운다.
@visibleForTesting
void clearReplyMarkdownCache() => _cache.clear();

const int _cacheSize = 64;
final LinkedHashMap<String, List<md.Node>?> _cache = LinkedHashMap();

/// [text](이미 정리된 글)를 해석한다. 실패·상한 초과면 null.
List<md.Node>? _parse(String text) {
  if (_cache.containsKey(text)) {
    final hit = _cache.remove(text);
    _cache[text] = hit; // 최근 사용으로 옮긴다.
    return hit;
  }
  replyMarkdownParseCount++;
  List<md.Node>? nodes;
  if (text.length <= kReplyMarkdownMaxChars) {
    try {
      nodes = md.Document(
        extensionSet: _replyExtensions,
        encodeHtml: false,
      ).parse(normalizeReplyText(text));
    } on Object {
      nodes = null;
    }
  }
  _cache[text] = nodes;
  if (_cache.length > _cacheSize) _cache.remove(_cache.keys.first);
  return nodes;
}

/// 취소선은 `~~두 개~~` 만. 패키지의 GFM 취소선은 `~하나~` 도 받아서 `01:00~03:00 … 4~13` 같은
/// 범위 표기 사이를 지워 버린다. 한 개짜리 `~` 는 패턴에 걸리지 않으므로 그냥 글자다.
class _DoubleTildeStrikethroughSyntax extends md.DelimiterSyntax {
  _DoubleTildeStrikethroughSyntax()
    : super(
        '~~+',
        requiresDelimiterRun: true,
        allowIntraWord: true,
        startCharacter: 0x7E, // ~
        tags: [md.DelimiterTag('del', 2)],
      );
}

/// GFM 과 같되 취소선만 [_DoubleTildeStrikethroughSyntax] 로 바꾼다.
final md.ExtensionSet _replyExtensions = md.ExtensionSet(
  md.ExtensionSet.gitHubFlavored.blockSyntaxes,
  [
    for (final s in md.ExtensionSet.gitHubFlavored.inlineSyntaxes)
      if (s is md.StrikethroughSyntax) _DoubleTildeStrikethroughSyntax() else s,
  ],
);

final RegExp _fenceOpen = RegExp(r'^ {0,3}(`{3,}|~{3,})');
final RegExp _tuiMarker = RegExp(r'^[●⏺] ');

/// 앞 공백을 뺀 첫 글자가 상자 그림 문자(U+2500–U+257F)인 줄: TUI 가 그린 표·틀.
bool _isBoxLine(String line) {
  final t = line.trimLeft();
  if (t.isEmpty) return false;
  final c = t.codeUnitAt(0);
  return c >= 0x2500 && c <= 0x257F;
}

/// 줄마다 fenced code 안(여는·닫는 줄 포함)인지.
List<bool> _fencedLines(List<String> lines) {
  final out = List<bool>.filled(lines.length, false);
  String? fence; // 열린 울타리(문자 반복). null 이면 밖.
  for (var i = 0; i < lines.length; i++) {
    final m = _fenceOpen.firstMatch(lines[i]);
    if (fence == null) {
      if (m != null) {
        fence = m.group(1);
        out[i] = true;
      }
    } else {
      out[i] = true;
      final g = m?.group(1);
      if (g != null && g[0] == fence[0] && g.length >= fence.length && lines[i].trim() == g) fence = null;
    }
  }
  return out;
}

/// CLI 화면(TUI)을 그대로 옮긴 답을 Markdown 으로 읽을 수 있게 고친다. 깨끗한 Markdown 은 그대로 돌려준다.
///
/// fenced code 밖에서 줄 첫머리의 `● `/`⏺ ` 또는 상자 그림 줄이 있을 때만 TUI 로 본다. 그러면:
/// - 줄 첫머리 `● `/`⏺ ` 표시를 뺀다. 그 뒤 2칸 들여 쓴 이어지는 줄은 2칸 내어 쓴다(4칸 코드 블록이 되지 않게).
/// - 이어진 상자 그림 줄(`┌─┬─┐`, `│ a │`, `└─┘`, 홀로 선 `────`)은 fenced code 로 감싸
///   고정폭·줄바꿈 없음·가로 스크롤로 보이게 한다. 이미 fenced code 안인 줄은 건드리지 않는다.
String normalizeReplyText(String text) {
  if (!text.contains('●') && !text.contains('⏺') && !RegExp('[─-╿]').hasMatch(text)) return text;
  var lines = text.split('\n');
  var fenced = _fencedLines(lines);
  var tui = false;
  for (var i = 0; i < lines.length && !tui; i++) {
    if (!fenced[i] && (_tuiMarker.hasMatch(lines[i]) || _isBoxLine(lines[i]))) tui = true;
  }
  if (!tui) return text;

  // 1) 표시 빼기 + 이어지는 줄 내어 쓰기. 표시 줄부터, 2칸 미만으로 시작하는 글 줄 전까지가 한 덩어리.
  final out = <String>[];
  var inMarked = false;
  for (var i = 0; i < lines.length; i++) {
    var l = lines[i];
    if (!fenced[i] && _tuiMarker.hasMatch(l)) {
      out.add(l.substring(2));
      inMarked = true;
      continue;
    }
    if (inMarked && l.trim().isNotEmpty) {
      if (l.startsWith('  ')) {
        l = l.substring(2);
      } else if (!fenced[i]) {
        inMarked = false;
      }
    }
    out.add(l);
  }

  // 2) 상자 그림 줄 묶음을 fenced code 로.
  lines = out;
  fenced = _fencedLines(lines);
  final res = <String>[];
  var inBox = false;
  for (var i = 0; i < lines.length; i++) {
    final box = !fenced[i] && _isBoxLine(lines[i]);
    if (box && !inBox) {
      res.add('```');
      inBox = true;
    } else if (!box && inBox) {
      res.add('```');
      inBox = false;
    }
    res.add(lines[i]);
  }
  if (inBox) res.add('```');
  return res.join('\n');
}

const Set<String> _blockTags = {
  'h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'p', 'ul', 'ol', 'li', 'blockquote', 'pre', 'hr', //
  'table', 'thead', 'tbody', 'tr', 'section', 'div',
};

bool _isBlock(md.Node n) => n is md.Element && _blockTags.contains(n.tag);

/// 에이전트 답 Markdown. [text] 는 원문(정리·자르기는 여기서 한다).
class ReplyMarkdown extends StatefulWidget {
  const ReplyMarkdown(this.text, {super.key, this.style});

  final String text;

  /// 본문 글자 모양. 없으면 테마의 bodyMedium.
  final TextStyle? style;

  @override
  State<ReplyMarkdown> createState() => _ReplyMarkdownState();
}

class _ReplyMarkdownState extends State<ReplyMarkdown> {
  String? _source;
  String _clean = '';
  List<md.Node>? _nodes;
  final List<GestureRecognizer> _recognizers = [];

  void _ensureParsed() {
    final t = widget.text;
    if (_source != null && (identical(_source, t) || _source == t)) return;
    _source = t;
    _clean = capDisplayLines(sanitizeCliText(t));
    _nodes = _parse(_clean);
  }

  void _disposeRecognizers() {
    for (final r in _recognizers) {
      r.dispose();
    }
    _recognizers.clear();
  }

  @override
  void dispose() {
    _disposeRecognizers();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    _ensureParsed();
    _disposeRecognizers();
    final theme = Theme.of(context);
    final p = AppPalette.of(context);
    final base = (widget.style ?? theme.textTheme.bodyMedium ?? const TextStyle()).copyWith(color: p.text);
    final nodes = _nodes;
    if (nodes == null) {
      return Text(_clean, key: const ValueKey('reply-md-fallback'), style: base);
    }
    final r = _Renderer(context, p, theme, base, _recognizers);
    return Column(
      key: const ValueKey('reply-md'),
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisSize: MainAxisSize.min,
      spacing: Space.x2,
      children: r.blocks(nodes, 0),
    );
  }
}

class _Renderer {
  _Renderer(this.context, this.p, this.theme, this.base, this.recognizers);

  final BuildContext context;
  final AppPalette p;
  final ThemeData theme;
  final TextStyle base;
  final List<GestureRecognizer> recognizers;

  // ------------------------------------------------------------ 블록

  List<Widget> blocks(List<md.Node> nodes, int depth, {TextStyle? style}) {
    final s = style ?? base;
    final out = <Widget>[];
    final inline = <md.Node>[];
    void flush() {
      if (inline.isEmpty) return;
      out.add(_paragraph(List.of(inline), s));
      inline.clear();
    }

    for (final n in nodes) {
      if (_isBlock(n)) {
        flush();
        final w = _block(n as md.Element, depth, s);
        if (w != null) out.add(w);
      } else {
        inline.add(n);
      }
    }
    flush();
    return out;
  }

  Widget _paragraph(List<md.Node> nodes, TextStyle style) =>
      Text.rich(TextSpan(children: spans(nodes, style)), style: style);

  Widget? _block(md.Element e, int depth, TextStyle style) {
    final children = e.children ?? const <md.Node>[];
    if (depth >= kReplyMarkdownMaxDepth) {
      return Text(e.textContent, style: style);
    }
    switch (e.tag) {
      case 'h1' || 'h2' || 'h3' || 'h4' || 'h5' || 'h6':
        return Semantics(
          header: true,
          child: Text.rich(TextSpan(children: spans(children, _heading(e.tag))), style: _heading(e.tag)),
        );
      case 'p':
        return _paragraph(children, style);
      case 'hr':
        return Divider(height: Space.x2, thickness: 1, color: p.border);
      case 'pre':
        return _codeBlock(e.textContent);
      case 'blockquote':
        return Container(
          padding: const EdgeInsets.only(left: Space.x3),
          decoration: BoxDecoration(border: Border(left: BorderSide(color: p.border, width: 3))),
          child: _column(blocks(children, depth + 1, style: style.copyWith(color: p.textMuted))),
        );
      case 'ul' || 'ol':
        return _list(e, depth, style);
      case 'table':
        return _table(e);
      default: // section·div·li 단독 등: 안쪽만.
        return _column(blocks(children, depth + 1, style: style));
    }
  }

  Widget _column(List<Widget> children) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    mainAxisSize: MainAxisSize.min,
    spacing: Space.x1,
    children: children,
  );

  TextStyle _heading(String tag) {
    final t = theme.textTheme;
    final s = switch (tag) {
      'h1' => t.titleLarge,
      'h2' => t.titleMedium?.copyWith(fontSize: 17),
      'h3' => t.titleMedium,
      _ => t.titleSmall?.copyWith(fontSize: base.fontSize),
    };
    return (s ?? base.copyWith(fontWeight: FontWeight.w600)).copyWith(color: p.text, height: 1.35);
  }

  Widget _codeBlock(String code) {
    final text = code.endsWith('\n') ? code.substring(0, code.length - 1) : code;
    return Container(
      key: const ValueKey('reply-md-code'),
      padding: const EdgeInsets.all(Space.x3 - 2),
      decoration: BoxDecoration(
        color: p.surfaceAlt,
        borderRadius: BorderRadius.circular(Radii.chip),
        border: Border.all(color: p.border),
      ),
      child: SingleChildScrollView(
        scrollDirection: Axis.horizontal,
        child: Text(
          text,
          softWrap: false,
          style: AppFonts.monoStyle(fontSize: 12.5, color: p.text, height: 1.4),
        ),
      ),
    );
  }

  Widget _list(md.Element e, int depth, TextStyle style) {
    final ordered = e.tag == 'ol';
    final start = int.tryParse(e.attributes['start'] ?? '') ?? 1;
    final items = (e.children ?? const <md.Node>[]).whereType<md.Element>().where((c) => c.tag == 'li').toList();
    return Padding(
      padding: EdgeInsets.only(left: depth == 0 ? 0 : Space.x2),
      child: _column([
        for (final (i, li) in items.indexed)
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              SizedBox(
                width: ordered ? 26 : 16,
                child: Text(
                  ordered ? '${start + i}.' : (depth == 0 ? '•' : '◦'),
                  style: style.copyWith(color: p.textMuted),
                ),
              ),
              Expanded(child: _column(blocks(li.children ?? const [], depth + 1, style: style))),
            ],
          ),
      ]),
    );
  }

  Widget _table(md.Element e) {
    final rows = <(md.Element, bool)>[];
    for (final part in (e.children ?? const <md.Node>[]).whereType<md.Element>()) {
      final head = part.tag == 'thead';
      for (final tr in (part.children ?? const <md.Node>[]).whereType<md.Element>()) {
        if (tr.tag == 'tr') rows.add((tr, head));
      }
    }
    if (rows.isEmpty) return const SizedBox.shrink();
    final cols = rows.map((r) => (r.$1.children ?? const []).length).reduce((a, b) => a > b ? a : b);
    if (cols == 0) return const SizedBox.shrink();
    final headStyle = base.copyWith(fontWeight: FontWeight.w600);
    return SingleChildScrollView(
      key: const ValueKey('reply-md-table'),
      scrollDirection: Axis.horizontal,
      child: Table(
        defaultColumnWidth: const IntrinsicColumnWidth(),
        defaultVerticalAlignment: TableCellVerticalAlignment.top,
        border: TableBorder.all(color: p.border, borderRadius: BorderRadius.circular(Radii.chip)),
        children: [
          for (final (tr, head) in rows)
            TableRow(
              decoration: head ? BoxDecoration(color: p.surfaceAlt) : null,
              children: [
                for (var c = 0; c < cols; c++)
                  _cell(c < (tr.children ?? const []).length ? tr.children![c] : null, head ? headStyle : base),
              ],
            ),
        ],
      ),
    );
  }

  Widget _cell(md.Node? cell, TextStyle style) {
    final el = cell is md.Element ? cell : null;
    final align = switch (el?.attributes['align']) {
      'center' => TextAlign.center,
      'right' => TextAlign.right,
      _ => TextAlign.left,
    };
    return ConstrainedBox(
      constraints: const BoxConstraints(maxWidth: 280),
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: Space.x2, vertical: Space.x1 + 2),
        child: Text.rich(TextSpan(children: spans(el?.children ?? const [], style)), style: style, textAlign: align),
      ),
    );
  }

  // ------------------------------------------------------------ 인라인

  List<InlineSpan> spans(List<md.Node> nodes, TextStyle style, [int depth = 0]) {
    final out = <InlineSpan>[];
    for (final n in nodes) {
      if (n is md.Text) {
        out.add(TextSpan(text: n.text));
        continue;
      }
      if (n is! md.Element) {
        out.add(TextSpan(text: n.textContent));
        continue;
      }
      final kids = n.children ?? const <md.Node>[];
      if (depth >= kReplyMarkdownMaxDepth) {
        out.add(TextSpan(text: n.textContent));
        continue;
      }
      switch (n.tag) {
        case 'strong':
          out.add(TextSpan(style: const TextStyle(fontWeight: FontWeight.w700), children: spans(kids, style, depth + 1)));
        case 'em':
          out.add(TextSpan(style: const TextStyle(fontStyle: FontStyle.italic), children: spans(kids, style, depth + 1)));
        case 'del':
          out.add(
            TextSpan(
              style: TextStyle(decoration: TextDecoration.lineThrough, decorationColor: p.textMuted),
              children: spans(kids, style, depth + 1),
            ),
          );
        case 'code':
          out.add(
            TextSpan(
              text: n.textContent,
              style: AppFonts.monoStyle(
                fontSize: (style.fontSize ?? 14) - 1,
                color: p.text,
              ).copyWith(backgroundColor: p.surfaceAlt),
            ),
          );
        case 'a':
          out.add(_link(n, kids, style, depth));
        case 'img':
          // 원격 이미지는 불러오지 않는다: 대체 글만.
          final alt = n.attributes['alt'] ?? '';
          out.add(
            TextSpan(
              text: alt.isEmpty ? '[이미지]' : alt,
              style: TextStyle(color: p.textMuted, fontStyle: FontStyle.italic),
            ),
          );
        case 'br':
          out.add(const TextSpan(text: '\n'));
        case 'input':
          out.add(TextSpan(text: n.attributes.containsKey('checked') ? '☑ ' : '☐ '));
        default:
          out.add(TextSpan(children: spans(kids, style, depth + 1)));
      }
    }
    return out;
  }

  InlineSpan _link(md.Element a, List<md.Node> kids, TextStyle style, int depth) {
    final url = a.attributes['href'] ?? '';
    final label = a.textContent;
    final children = spans(kids, style, depth + 1);
    if (url.isEmpty) return TextSpan(children: children);
    final tap = TapGestureRecognizer()..onTap = () => showLinkAddress(context, url, label: label);
    recognizers.add(tap);
    return TextSpan(
      style: TextStyle(color: p.accent, decoration: TextDecoration.underline, decorationColor: p.accent),
      recognizer: tap,
      children: children,
    );
  }
}
