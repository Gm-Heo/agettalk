/// AI Talk 라우팅 미리보기 (설계 ai-talk-group §4, PROTOCOL.md §12.2). Rust
/// `crates/bridge-rooms/src/talk.rs` 의 `parse_routing`·`resolve_routing` 을 그대로 옮긴 것이며
/// `docs/security/ai-talk-routing-vectors.json` 으로 같은지 시험한다.
///
/// **미리보기일 뿐이다.** 휴대폰은 원문 텍스트를 그대로 보내고(`message.send{text}`), 토큰 해석과
/// 대상 결정은 언제나 **서버**가 한다. 이 파일의 결과로 무엇을 보내거나 빼지 않는다(입력창의
/// 칩 표시·"누구에게 갈지" 안내에만 쓴다).
///
/// 접두 규칙: 텍스트 맨 앞에서 공백으로 이어지는 `@handle`·`@all`·`#project` 단어만 토큰이다.
/// 첫 일반 단어에서 끝난다. 토큰 끝의 `,` 또는 `:` 하나는 허용한다. 위치는 Rust 의 바이트 대신
/// Dart 의 UTF-16 위치를 쓰지만, 공백 문자는 모두 BMP 라서 자르는 자리는 같다.
library;

import 'json_guard.dart' show utf8ByteLength;
import 'name_rules.dart';

/// Rust 상수와 같다.
abstract final class TalkRouteLimits {
  static const int maxHandleBytes = 32;
  static const int maxProjectNameBytes = 128;
  static const int maxProjectNameChars = 64;
  static const int maxRouteTokens = 8;
  static const int maxTargets = 8;
}

const String _allWord = 'all';

const Set<String> _deviceNames = {
  'con', 'prn', 'aux', 'nul', //
  'com1', 'com2', 'com3', 'com4', 'com5', 'com6', 'com7', 'com8', 'com9',
  'lpt1', 'lpt2', 'lpt3', 'lpt4', 'lpt5', 'lpt6', 'lpt7', 'lpt8', 'lpt9',
};

/// Rust `char::is_whitespace` (Unicode White_Space). Dart `trim()` 은 U+FEFF 도 지우므로 쓰지 않는다.
bool isRustWhitespace(int c) =>
    (c >= 0x09 && c <= 0x0d) ||
    c == 0x20 ||
    c == 0x85 ||
    c == 0xa0 ||
    c == 0x1680 ||
    (c >= 0x2000 && c <= 0x200a) ||
    c == 0x2028 ||
    c == 0x2029 ||
    c == 0x202f ||
    c == 0x205f ||
    c == 0x3000;

/// Rust `str::trim` (양끝의 [isRustWhitespace] 만 지운다).
String rustTrim(String s) {
  var a = 0;
  var b = s.length;
  while (a < b && isRustWhitespace(s.codeUnitAt(a))) {
    a++;
  }
  while (b > a && isRustWhitespace(s.codeUnitAt(b - 1))) {
    b--;
  }
  return s.substring(a, b);
}

bool _isAsciiLower(int c) => c >= 0x61 && c <= 0x7a;
bool _isAsciiDigit(int c) => c >= 0x30 && c <= 0x39;

/// Rust `str::to_ascii_lowercase`: ASCII 대문자만 바꾼다.
String _asciiLower(String s) {
  final b = StringBuffer();
  for (final c in s.codeUnits) {
    b.writeCharCode(c >= 0x41 && c <= 0x5a ? c + 0x20 : c);
  }
  return b.toString();
}

/// 에이전트 handle 로 쓸 수 없는 낱말. `all` 은 전원 토큰이고, 나머지는 작업의 보낸 쪽(`from`)·
/// 시스템 주체 이름이라 에이전트가 가지면 "누가 보냈나"가 헷갈린다(`@owner`, `[from @schedule …]`).
/// Rust `AgentHandle::new` 의 예약어와 같아야 한다(`ai-talk-routing-vectors.json`).
const Set<String> reservedHandles = {_allWord, 'owner', 'schedule', 'system', 'bridge'};

/// 작업 `from` 에 오는 에이전트가 아닌 보낸 쪽(daemon `from_label`): 소유자, 스케줄, (예비) 시스템·Bridge.
const Set<String> talkSystemSenders = {'owner', 'schedule', 'system', 'bridge'};

/// `[a-z][a-z0-9_-]{0,31}`, [reservedHandles] 아님 (Rust `AgentHandle::new`).
bool isValidHandle(String s) {
  if (s.isEmpty || s.length > TalkRouteLimits.maxHandleBytes || reservedHandles.contains(s)) {
    return false;
  }
  final u = s.codeUnits;
  if (!_isAsciiLower(u.first)) return false;
  for (final c in u) {
    if (!(_isAsciiLower(c) || _isAsciiDigit(c) || c == 0x5f || c == 0x2d)) {
      return false;
    }
  }
  return true;
}

/// Rust `char::is_alphanumeric`(Unicode Alphabetic 또는 Numeric = Nd·Nl·No). 한글(`왔다감`) 포함.
final RegExp _alnum = RegExp(r'^[\p{Alphabetic}\p{N}]$', unicode: true);

/// Rust `ProjectName::new`: root 의 직계 하위 폴더 이름(경로가 아니다). 2026-12-08 규칙:
/// 첫 글자는 Unicode 글자·숫자, 나머지는 글자·숫자 또는 `.` `_` `-` 하나씩(공백·다른 구두점 없음),
/// 1..=64 글자(Unicode scalar)이고 UTF-8 128바이트 이하, `.` 로 끝나지 않음, Windows 장치 이름
/// (`con`, `nul.txt` 처럼 첫 `.` 앞이 장치 이름) 거부. 표시 이름 규칙([isValidName]: 제어·보이지 않는
/// 문자·bidi·이모지)도 지킨다.
bool isValidProjectName(String s) {
  if (s.isEmpty || utf8ByteLength(s) > TalkRouteLimits.maxProjectNameBytes) return false;
  final runes = s.runes.toList();
  if (runes.length > TalkRouteLimits.maxProjectNameChars) return false;
  for (var i = 0; i < runes.length; i++) {
    final ch = String.fromCharCode(runes[i]);
    final ok = _alnum.hasMatch(ch) || (i > 0 && (ch == '.' || ch == '_' || ch == '-'));
    if (!ok) return false;
  }
  if (s.endsWith('.')) return false;
  if (!isValidName(s)) return false;
  final stem = _asciiLower(s.split('.').first);
  return !_deviceNames.contains(stem);
}

enum TalkRouteTokenKind { agent, all, project }

/// 접두 토큰 하나. [value] 는 agent 면 소문자 handle, project 면 입력한 그대로(`#` 뺌).
class TalkRouteToken {
  const TalkRouteToken.agent(this.value) : kind = TalkRouteTokenKind.agent;
  const TalkRouteToken.all() : kind = TalkRouteTokenKind.all, value = _allWord;
  const TalkRouteToken.project(this.value) : kind = TalkRouteTokenKind.project;

  final TalkRouteTokenKind kind;
  final String value;

  /// 사용자가 쓰는 모양(`@claude`, `@all`, `#name`).
  String get display => switch (kind) {
    TalkRouteTokenKind.agent => '@$value',
    TalkRouteTokenKind.all => '@$_allWord',
    TalkRouteTokenKind.project => '#$value',
  };

  @override
  bool operator ==(Object other) =>
      other is TalkRouteToken && other.kind == kind && other.value == value;

  @override
  int get hashCode => Object.hash(kind, value);

  @override
  String toString() => 'TalkRouteToken($display)';
}

/// 단어 하나가 토큰이면 그것, 아니면 null (Rust `token_of`).
TalkRouteToken? talkTokenOf(String word) {
  var w = word;
  if (w.endsWith(',') || w.endsWith(':')) w = w.substring(0, w.length - 1);
  if (w.startsWith('@')) {
    final h = _asciiLower(w.substring(1));
    if (h == _allWord) return const TalkRouteToken.all();
    return isValidHandle(h) ? TalkRouteToken.agent(h) : null;
  }
  if (!w.startsWith('#')) return null;
  final p = w.substring(1);
  return isValidProjectName(p) ? TalkRouteToken.project(p) : null;
}

/// 라우팅을 할 수 없는 이유. 코드는 Rust `RouteError::code` 와 같다.
class TalkRouteError implements Exception {
  const TalkRouteError(this.code, {this.token, this.choices = const []});

  /// `unknown_agent`, `unknown_project`, `multiple_projects`, `not_active`, `no_targets`,
  /// `too_many_targets`, `empty_body`, `too_many_tokens`.
  final String code;

  /// 문제가 된 토큰(`@x`, `#y`). 해당 없으면 null.
  final String? token;
  final List<String> choices;

  @override
  String toString() => 'TalkRouteError($code)';
}

/// 접두와 본문으로 나눈 메시지.
class TalkParsedMessage {
  const TalkParsedMessage(this.tokens, this.body, this.prefixEnd);
  final List<TalkRouteToken> tokens;
  final String body;

  /// 원문에서 접두(토큰들)가 끝나는 UTF-16 위치(입력창의 칩 표시용).
  final int prefixEnd;
}

/// 오류 토큰의 최대 글자 수(Unicode scalar, Rust `MAX_ERROR_TOKEN_CHARS`).
const int maxErrorTokenChars = 64;

/// 기호 앞에 보이지 않게 붙을 수 있는 zero-width 문자(붙여 넣은 BOM 등, Rust `is_invisible_lead`).
bool _isInvisibleLead(int c) =>
    c == 0xFEFF || c == 0x200B || c == 0x200C || c == 0x200D || c == 0x2060;

/// 접두의 단어가 토큰은 아니지만 멘션처럼 보이면(zero-width 를 건너뛴 첫 글자가 `@`·`＠`·`#`·`＃`)
/// 그 메시지를 거부하는 오류(Rust `mistyped_mention`, fail closed). 아니면 null(접두가 끝난다).
/// 토큰은 zero-width 앞부분을 뺀 단어를 [maxErrorTokenChars] 글자로 자른 것이다.
TalkRouteError? _mistypedMention(String word) {
  final runes = word.runes.toList();
  var i = 0;
  while (i < runes.length && _isInvisibleLead(runes[i])) {
    i++;
  }
  if (i == runes.length) return null;
  final end = runes.length - i > maxErrorTokenChars ? i + maxErrorTokenChars : runes.length;
  final token = String.fromCharCodes(runes.sublist(i, end));
  return switch (runes[i]) {
    0x40 || 0xFF20 => TalkRouteError('unknown_agent', token: token),
    0x23 || 0xFF03 => TalkRouteError('unknown_project', token: token),
    _ => null,
  };
}

/// 원문의 맨 앞 접두를 나눈다 (Rust `parse_routing`). 오류: `too_many_tokens`, `empty_body`, 그리고
/// 접두에서 멘션처럼 보이지만 토큰이 아닌 단어(`@1abc`, `@owner`, `＠claude`, BOM 뒤의 `@claude`)는
/// 모두에게 보내지 않고 `unknown_agent`·`unknown_project`(choices 없음)로 거부한다(fail closed).
TalkParsedMessage parseTalkRouting(String text) {
  final tokens = <TalkRouteToken>[];
  var pos = 0;
  while (true) {
    var start = pos;
    while (start < text.length && isRustWhitespace(text.codeUnitAt(start))) {
      start++;
    }
    var end = start;
    while (end < text.length && !isRustWhitespace(text.codeUnitAt(end))) {
      end++;
    }
    final word = text.substring(start, end);
    final token = talkTokenOf(word);
    if (token == null) {
      final e = _mistypedMention(word);
      if (e != null) throw e;
      break;
    }
    if (!tokens.contains(token)) {
      if (tokens.length == TalkRouteLimits.maxRouteTokens) {
        throw const TalkRouteError('too_many_tokens');
      }
      tokens.add(token);
    }
    pos = end;
  }
  final body = rustTrim(text.substring(pos));
  if (body.isEmpty) throw const TalkRouteError('empty_body');
  return TalkParsedMessage(List.unmodifiable(tokens), body, pos);
}

/// 라우터가 보는 참가자 (Rust `ParticipantView`).
class TalkRouteParticipant {
  const TalkRouteParticipant({
    required this.agentId,
    required this.handle,
    this.enabled = true,
    this.manualLimited = false,
    this.invited = true,
  });

  final String agentId;
  final String handle;
  final bool enabled;
  final bool manualLimited;
  final bool invited;

  bool get isActive => invited && enabled && !manualLimited;
  bool get isAddressable => invited && enabled;
}

/// 누구에게, 어느 프로젝트로.
class TalkRouting {
  const TalkRouting(this.targets, this.project);

  /// agentId, 토큰 순서, 중복 없음.
  final List<String> targets;
  final String? project;
}

String? _findProject(String name, List<String> known) {
  for (final p in known) {
    if (p == name) return p;
  }
  final lower = name.toLowerCase();
  String? hit;
  for (final p in known) {
    if (p.toLowerCase() == lower) {
      if (hit != null) return null;
      hit = p;
    }
  }
  return hit;
}

bool _asciiEqualsIgnoreCase(String a, String b) =>
    a.length == b.length && _asciiLower(a) == _asciiLower(b);

/// 토큰을 대상과 프로젝트로 (Rust `resolve_routing`). 프로젝트를 먼저 정한다.
TalkRouting resolveTalkRouting(
  List<TalkRouteToken> tokens,
  List<TalkRouteParticipant> participants,
  List<String> knownProjects,
) {
  String? project;
  for (final t in tokens) {
    if (t.kind != TalkRouteTokenKind.project) continue;
    final p = _findProject(t.value, knownProjects);
    if (p == null) {
      throw TalkRouteError(
        'unknown_project',
        token: t.display,
        choices: List.unmodifiable(knownProjects),
      );
    }
    if (project != null && project != p) {
      throw const TalkRouteError('multiple_projects');
    }
    project = p;
  }
  final targets = <String>[];
  void push(String id) {
    if (!targets.contains(id)) targets.add(id);
  }

  var named = false;
  for (final t in tokens) {
    switch (t.kind) {
      case TalkRouteTokenKind.project:
        break;
      case TalkRouteTokenKind.all:
        named = true;
        for (final p in participants) {
          if (p.isActive) push(p.agentId);
        }
      case TalkRouteTokenKind.agent:
        named = true;
        TalkRouteParticipant? found;
        for (final p in participants) {
          if (_asciiEqualsIgnoreCase(p.handle, t.value)) {
            found = p;
            break;
          }
        }
        if (found == null) {
          throw TalkRouteError(
            'unknown_agent',
            token: t.display,
            choices: List.unmodifiable([for (final p in participants) p.handle]),
          );
        }
        if (!found.isAddressable) {
          throw TalkRouteError('not_active', token: t.display);
        }
        push(found.agentId);
    }
  }
  if (!named) {
    for (final p in participants) {
      if (p.isActive) push(p.agentId);
    }
  }
  if (targets.isEmpty) throw const TalkRouteError('no_targets');
  if (targets.length > TalkRouteLimits.maxTargets) {
    throw const TalkRouteError('too_many_targets');
  }
  return TalkRouting(List.unmodifiable(targets), project);
}

/// 미리보기 결과(입력창 아래 안내). 오류여도 보내기는 막지 않는다: 서버가 정한다.
class TalkRoutePreview {
  const TalkRoutePreview({this.parsed, this.routing, this.error});
  final TalkParsedMessage? parsed;
  final TalkRouting? routing;
  final TalkRouteError? error;
}

TalkRoutePreview previewTalkRouting(
  String text,
  List<TalkRouteParticipant> participants,
  List<String> knownProjects,
) {
  final TalkParsedMessage parsed;
  try {
    parsed = parseTalkRouting(text);
  } on TalkRouteError catch (e) {
    return TalkRoutePreview(error: e);
  }
  try {
    return TalkRoutePreview(
      parsed: parsed,
      routing: resolveTalkRouting(parsed.tokens, participants, knownProjects),
    );
  } on TalkRouteError catch (e) {
    return TalkRoutePreview(parsed: parsed, error: e);
  }
}
