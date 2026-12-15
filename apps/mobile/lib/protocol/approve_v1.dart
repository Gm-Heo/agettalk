/// 승인 키 서명 입력 (PROTOCOL.md §10.3, approve-v1). Rust
/// `bridge_rooms::challenge::signing_input` · `enrollment_pop_input` · `enrollment_code` 와
/// 바이트 단위로 같아야 한다.
///
/// **Dart 는 이 바이트를 네이티브에 넘기지 않는다.** 네이티브(S7 Kotlin, S8 Swift)는 MethodChannel
/// 로 받은 *필드*로 같은 바이트를 직접 조립해 서명한다(임의 바이트 서명 금지). 이 파일은
/// 교차 언어 벡터 시험, 시험용 가짜 서명기, 등록 6자리 코드 계산에 쓴다.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import 'rooms.dart';

const String approveDomain = 'agettalk-approve-v1';
const String enrollPopDomain = 'agettalk-approve-enroll-v1';
const String enrollCodeDomain = 'agettalk-approve-code-v1';

/// `LP(x)` = u32 big-endian 바이트 길이 ‖ x (§2.1).
class LpWriter {
  final BytesBuilder _out = BytesBuilder(copy: false);

  void bytes(List<int> field) {
    _out
      ..add((ByteData(4)..setUint32(0, field.length)).buffer.asUint8List())
      ..add(field);
  }

  void text(String s) => bytes(utf8.encode(s));

  /// `LP(u64be(v))`.
  void u64(int v) {
    if (v < 0) throw ArgumentError.value(v, 'u64', 'must be >= 0');
    bytes((ByteData(8)..setUint64(0, v)).buffer.asUint8List());
  }

  Uint8List take() => _out.takeBytes();
}

/// 서명에 묶이는 필드. 네이티브 채널(`approvalKey.sign`)의 인자도 정확히 이 필드들이다.
class ApprovalSigningFields {
  const ApprovalSigningFields({
    required this.bridgeId,
    required this.deviceId,
    required this.challengeId,
    required this.requestId,
    required this.kind,
    required this.roomId,
    required this.sessionId,
    required this.generation,
    required this.target,
    required this.profileId,
    required this.profileDigest,
    required this.cwd,
    required this.keyId,
    required this.keyFingerprint,
    required this.hostKey,
    required this.text,
    required this.textDigest,
    required this.nonce,
    required this.expiresAt,
  });

  factory ApprovalSigningFields.fromChallenge(ApprovalChallenge c) =>
      ApprovalSigningFields(
        bridgeId: c.bridgeId,
        deviceId: c.deviceId,
        challengeId: c.challengeId,
        requestId: c.requestId,
        kind: c.kind.wire,
        roomId: c.roomId,
        sessionId: c.sessionId,
        generation: c.generation,
        target: c.target,
        profileId: c.profileId,
        profileDigest: c.profileDigestBytes,
        cwd: c.cwd,
        keyId: c.keyId ?? '',
        keyFingerprint: c.keyFingerprint ?? '',
        hostKey: c.hostKey ?? '',
        text: c.text,
        textDigest: c.textDigestBytes,
        nonce: c.nonceBytes,
        expiresAt: c.expiresAt,
      );

  final String bridgeId;
  final String deviceId;
  final String challengeId;
  final String requestId;
  final String kind;
  final String roomId;
  final String sessionId;
  final int generation;
  final String target;
  final String profileId;

  /// 32 B.
  final Uint8List profileDigest;
  final String cwd;

  /// 없으면 빈 문자열.
  final String keyId;

  /// [keyId] 가 가리키는 SSH 키의 공개키 지문(`SHA256:...`, L3). [keyId] 와 함께만 있다.
  /// 없으면 빈 문자열.
  final String keyFingerprint;

  /// 없으면 빈 문자열.
  final String hostKey;

  /// 원문. 네이티브는 `SHA-256(text) == textDigest` 를 확인하고 프롬프트에 앞부분을 보인다.
  final String text;

  /// 32 B.
  final Uint8List textDigest;

  /// 32 B.
  final Uint8List nonce;

  /// wire 문자열 그대로.
  final String expiresAt;

  /// 원문을 보여 주지 않는다.
  @override
  String toString() =>
      'ApprovalSigningFields($challengeId, $kind, room: $roomId)';
}

/// `LP("agettalk-approve-v1") ‖ LP(bridgeId) ‖ LP(deviceId) ‖ LP(challengeId) ‖
/// LP(requestId) ‖ LP(kind) ‖ LP(roomId) ‖ LP(sessionId) ‖ LP(u64be(generation)) ‖
/// LP(target) ‖ LP(profileId) ‖ LP(profileDigest) ‖ LP(cwd) ‖ LP(keyId|"") ‖
/// LP(keyFingerprint|"") ‖ LP(hostKey|"") ‖ LP(SHA-256(text)) ‖ LP(nonce) ‖ LP(expiresAt)`.
///
/// `textDigest` 는 [ApprovalSigningFields.text] 에서 **다시 계산**한 값이어야 하며, 받은
/// 값과 다르면 [ArgumentError] 다(네이티브와 같은 규칙).
Uint8List approvalSigningInput(ApprovalSigningFields f) {
  if (f.profileDigest.length != 32 ||
      f.textDigest.length != 32 ||
      f.nonce.length != 32) {
    throw ArgumentError('digest and nonce fields must be 32 bytes');
  }
  final digest = sha256.convert(utf8.encode(f.text)).bytes;
  for (var i = 0; i < 32; i++) {
    if (digest[i] != f.textDigest[i]) {
      throw ArgumentError('textDigest does not match text');
    }
  }
  final w = LpWriter()
    ..text(approveDomain)
    ..text(f.bridgeId)
    ..text(f.deviceId)
    ..text(f.challengeId)
    ..text(f.requestId)
    ..text(f.kind)
    ..text(f.roomId)
    ..text(f.sessionId)
    ..u64(f.generation)
    ..text(f.target)
    ..text(f.profileId)
    ..bytes(f.profileDigest)
    ..text(f.cwd)
    ..text(f.keyId)
    ..text(f.keyFingerprint)
    ..text(f.hostKey)
    ..bytes(digest)
    ..bytes(f.nonce)
    ..text(f.expiresAt);
  return w.take();
}

/// `LP("agettalk-approve-enroll-v1") ‖ LP(bridgeId) ‖ LP(deviceId) ‖ LP(spkiDer)`.
Uint8List enrollmentPopInput({
  required String bridgeId,
  required String deviceId,
  required List<int> spkiDer,
}) {
  final w = LpWriter()
    ..text(enrollPopDomain)
    ..text(bridgeId)
    ..text(deviceId)
    ..bytes(spkiDer);
  return w.take();
}

/// PC 와 폰이 함께 보여 주는 6자리 코드. `decimal6` 은 §2.1 SAS 와 같다.
String enrollmentCode({
  required String bridgeId,
  required String deviceId,
  required List<int> spkiDer,
  required List<int> serverNonce,
}) {
  if (serverNonce.length != 32) {
    throw ArgumentError.value(serverNonce.length, 'serverNonce', 'must be 32 B');
  }
  final w = LpWriter()
    ..text(enrollCodeDomain)
    ..text(bridgeId)
    ..text(deviceId)
    ..bytes(spkiDer)
    ..bytes(serverNonce);
  final h = sha256.convert(w.take()).bytes;
  var r = 0;
  for (var i = 0; i < 8; i++) {
    r = (r * 256 + h[i]) % 1000000;
  }
  return r.toString().padLeft(6, '0');
}

// ---------------------------------------------------------------- 게이트된 종류 (§13.2)

/// 새 challenge 종류(`delegation.approve`·`schedule.approve`·`agent.confirm`)의 서명 게이트.
///
/// Rust `ChallengeKind::build_gate` 와 같은 뜻. 교차 언어 벡터는
/// `docs/security/approve-v1-vectors.json` 의 `gatedVectors` 에 있고 Rust·Dart 빌더와 서명 입력,
/// 네이티브 서명기(Kotlin·Swift `KINDS`)가 그 값과 같다. 2026-12-10 소유자 결정으로 Rust 빌드
/// 게이트와 함께 셋 모두 [enabled] 에 넣었다(실제 CLI로 시험하기 위해서; SEC-OPEN-05 등은 아직
/// 결정 필요). 끄려면 [enabled] 에서 빼면 된다: 컨트롤러가 대조까지만 하고 `approval.kind_gated` 로
/// 멈춘다.
abstract final class ApproveV1Gates {
  static const Set<ChallengeKind> gated = {
    ChallengeKind.delegationApprove,
    ChallengeKind.scheduleApprove,
    ChallengeKind.agentConfirm,
    // §13.9 저장된 로그인(2026-12-15): Rust `browser_credentials` 빌드 게이트와 함께 꺼져 있다.
    // 벡터는 `browserVectors`.
    ChallengeKind.browserCredential,
  };

  /// 켠 게이트 종류(2026-12-10 소유자 결정: 셋 모두).
  static const Set<ChallengeKind> enabled = {
    ChallengeKind.delegationApprove,
    ChallengeKind.scheduleApprove,
    ChallengeKind.agentConfirm,
  };

  static bool signable(ChallengeKind k) => !gated.contains(k) || enabled.contains(k);

  /// [signable], 그리고 Bridge 가 `browser.credential.v1` 을 알리면([browserCredential]) 저장된 로그인
  /// 승인도 켠다(Bridge 쪽 `browser_credentials` 게이트가 켜져 있을 때만 알린다; 2026-12-16).
  static bool signableWith(ChallengeKind k, {required bool browserCredential}) =>
      signable(k) || (browserCredential && k == ChallengeKind.browserCredential);
}

/// Rust `bridge_rooms::tasks` 상수(서명 문구).
abstract final class OrchTextLimits {
  static const int delegationInstructionBytes = 2048;
  static const int scheduleInlineInstructionBytes = 1024;
  static const int scheduleInstructionPrefixBytes = 512;
  static const int maxScheduleRuleBytes = 256;
  static const int confirmQuestionBytes = 4096;
  static const int maxConfirmAnswers = 4;
  static const int maxConfirmAnswerBytes = 32;
}

/// 바이트 [max] 이하이면서 문자 경계에서 끝나는 가장 긴 앞부분 (Rust `utf8_prefix`).
String utf8Prefix(String s, int max) {
  final out = StringBuffer();
  var n = 0;
  for (final r in s.runes) {
    final w = r < 0x80 ? 1 : r < 0x800 ? 2 : r < 0x10000 ? 3 : 4;
    if (n + w > max) break;
    n += w;
    out.writeCharCode(r);
  }
  return out.toString();
}

int _utf8Len(String s) => utf8.encode(s).length;

/// Rust `char::is_control` (일반 범주 Cc).
bool _isControl(int r) => r <= 0x1f || (r >= 0x7f && r <= 0x9f);

/// `sha256:` + 소문자 hex (Rust `text_digest_hex`).
String sha256Hex(List<int> bytes) =>
    'sha256:${sha256.convert(bytes).bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join()}';

/// Rust `tasks::write_json_str`: `"`·`\`·U+0000..001F 만 이스케이프(`\u00xx` 소문자), 나머지는 그대로.
void _jsonStr(String s, StringBuffer out) {
  out.write('"');
  for (final r in s.runes) {
    if (r == 0x22) {
      out.write(r'\"');
    } else if (r == 0x5c) {
      out.write(r'\\');
    } else if (r < 0x20) {
      out.write('\\u${r.toRadixString(16).padLeft(4, '0')}');
    } else {
      out.writeCharCode(r);
    }
  }
  out.write('"');
}

/// Rust `tasks::canonical`: 키를 바이트 순서로 정렬, 공백 없음. 값은 `String`·`int`(≥0)·`null`·
/// 중첩 맵만.
String canonicalOrchJson(Map<String, Object?> fields) {
  final out = StringBuffer();
  void write(Object? v) {
    switch (v) {
      case null:
        out.write('null');
      case final String s:
        _jsonStr(s, out);
      case final int n when n >= 0:
        out.write(n);
      case final Map<String, Object?> m:
        final keys = m.keys.toList()..sort(_byteCompare);
        out.write('{');
        for (final (i, k) in keys.indexed) {
          if (i > 0) out.write(',');
          _jsonStr(k, out);
          out.write(':');
          write(m[k]);
        }
        out.write('}');
      default:
        throw ArgumentError.value(v, 'value', 'not a canonical JSON value');
    }
  }

  write(fields);
  return out.toString();
}

int _byteCompare(String a, String b) {
  final x = utf8.encode(a), y = utf8.encode(b);
  for (var i = 0; i < x.length && i < y.length; i++) {
    if (x[i] != y[i]) return x[i] - y[i];
  }
  return x.length - y.length;
}

/// Rust `tasks::delegation_text` (v2: `[instruction N bytes]` 줄, 지시문 줄마다 `> ` 접두). [actionDigest] 는 서버가 계산한 32 B(휴대폰은 계산하지 않는다:
/// 위임 지시문 전체가 휴대폰에 오지 않는다).
String delegationApproveText({
  required String fromHandle,
  required int depth,
  required String mode,
  required String instruction,
  required List<int> actionDigest,
}) {
  if (actionDigest.length != 32) throw ArgumentError('actionDigest must be 32 bytes');
  final total = _utf8Len(instruction);
  final out = StringBuffer('[from @$fromHandle · depth $depth · mode $mode]\n[instruction $total bytes]\n');
  final prefix = utf8Prefix(instruction, OrchTextLimits.delegationInstructionBytes);
  for (final line in _instructionLines(prefix)) {
    out
      ..write('> ')
      ..write(line)
      ..write('\n');
  }
  if (_utf8Len(prefix) < total) {
    out.write('[… $total bytes · ${sha256Hex(utf8.encode(instruction))}]\n');
  }
  final hex = actionDigest.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
  out.write('[action sha256:$hex]');
  return out.toString();
}

/// Rust `is_line_break` 로 나눈 줄(`\n` `\r` U+000B U+000C U+0085 U+2028 U+2029, `\r\n` 은 한 번).
/// 빈 줄은 남기고, 끝의 줄바꿈 뒤 빈 줄도 남긴다.
List<String> _instructionLines(String s) {
  final lines = <String>[];
  var start = 0;
  for (var i = 0; i < s.length; i++) {
    final c = s.codeUnitAt(i);
    if (c == 0x0a || c == 0x0b || c == 0x0c || c == 0x0d || c == 0x85 || c == 0x2028 || c == 0x2029) {
      lines.add(s.substring(start, i));
      if (c == 0x0d && i + 1 < s.length && s.codeUnitAt(i + 1) == 0x0a) i++;
      start = i + 1;
    }
  }
  lines.add(s.substring(start));
  return lines;
}

/// `delegation.approve` 문구의 첫 줄(휴대폰이 `task.state` 로 대조할 수 있는 부분). 둘째 줄
/// (`[instruction N bytes]`)은 지시문 전체를 모르는 휴대폰이 다시 만들 수 없어 대조하지 않는다.
String delegationApproveHeader({
  required String fromHandle,
  required int depth,
  required String mode,
}) => '[from @$fromHandle · depth $depth · mode $mode]\n';

// ---------------------------------------------------------------- browser.credential (§13.9)

/// Rust `browser_cred::RememberScope`: 승인을 얼마나 기억하는지(최대 30일).
enum BrowserRememberScope {
  session('session'),
  day1('1d'),
  day7('7d'),
  day30('30d');

  const BrowserRememberScope(this.wire);
  final String wire;
}

/// 카드에 보이는 주소 하나: ASCII(punycode) 형식과, 다를 때만 Unicode 형식.
class BrowserShownOrigin {
  const BrowserShownOrigin(this.ascii, [this.unicode]);
  final String ascii;
  final String? unicode;
}

/// Rust `browser_cred::is_hiding_char`: 글을 숨기거나 순서를 바꾸는 문자.
bool isBrowserHidingChar(int r) =>
    r == 0x00ad ||
    r == 0x061c ||
    r == 0x180e ||
    (r >= 0x200b && r <= 0x200f) ||
    (r >= 0x202a && r <= 0x202e) ||
    (r >= 0x2060 && r <= 0x2064) ||
    (r >= 0x2066 && r <= 0x206f) ||
    r == 0xfeff;

/// Rust `char::is_whitespace`(Unicode White_Space).
bool _isWhitespace(int r) =>
    (r >= 0x09 && r <= 0x0d) ||
    r == 0x20 ||
    r == 0x85 ||
    r == 0xa0 ||
    r == 0x1680 ||
    (r >= 0x2000 && r <= 0x200a) ||
    r == 0x2028 ||
    r == 0x2029 ||
    r == 0x202f ||
    r == 0x205f ||
    r == 0x3000;

bool _browserDelimiter(int r) =>
    _isWhitespace(r) || r == 0x5b || r == 0x5d || r == 0x28 || r == 0x29;

final RegExp _browserSiteId = RegExp(r'^site-[0-9a-f]{32}$');
final RegExp _browserAgentId = RegExp(r'^[A-Za-z0-9._:-]{1,128}$');

bool _browserLabelOk(String s) =>
    s.isNotEmpty &&
    _utf8Len(s) <= 128 &&
    !s.runes.any((r) => _isControl(r) || isBrowserHidingChar(r));

bool _browserOriginOk(BrowserShownOrigin o) {
  final a = o.ascii;
  final asciiOk = a.isNotEmpty &&
      _utf8Len(a) <= 300 &&
      a.codeUnits.every((c) => c > 0x20 && c < 0x7f) &&
      !a.runes.any(_browserDelimiter);
  final u = o.unicode;
  final unicodeOk = u == null ||
      (u.isNotEmpty &&
          _utf8Len(u) <= 300 &&
          u != a &&
          !u.runes.any((r) => _isControl(r) || isBrowserHidingChar(r) || _browserDelimiter(r)));
  return asciiOk && unicodeOk;
}

/// Rust `browser_cred::browser_credential_text`: 휴대폰이 요청 카드와 소유자가 고른 기억 기간으로
/// 같은 바이트를 다시 만든다. 형식에 맞지 않으면 null. 사용자 이름·비밀번호는 들어가지 않는다.
String? browserCredentialText({
  required String handle,
  required String siteId,
  required int revision,
  required String label,
  required List<BrowserShownOrigin> origins,
  required String agentId,
  required BrowserRememberScope scope,
}) {
  if (!_browserSiteId.hasMatch(siteId) ||
      revision <= 0 ||
      !_browserLabelOk(label) ||
      origins.isEmpty ||
      origins.length > 8 ||
      !origins.every(_browserOriginOk) ||
      !_browserAgentId.hasMatch(agentId)) {
    return null;
  }
  final t = StringBuffer('[browser sign-in · @$handle]\n[site $siteId rev $revision] $label\n');
  for (final o in origins) {
    final u = o.unicode;
    t.write(u == null ? '[origin ${o.ascii}]\n' : '[origin ${o.ascii} ($u)]\n');
  }
  t.write('[agent $agentId]\n[remember ${scope.wire}]');
  return t.toString();
}

/// Rust `tasks::ScheduleSpec`.
class ScheduleSigningSpec {
  const ScheduleSigningSpec({
    required this.scheduleId,
    required this.agent,
    required this.project,
    required this.mode,
    required this.rule,
    required this.maxRuntimeMs,
    required this.instruction,
  });

  final String scheduleId;

  /// 에이전트 handle.
  final String agent;
  final String project;

  /// 늘 `rw` (읽기 전용 모드는 없다, 2026-12-10). 서버가 보낸 값 그대로 문구에 넣는다.
  final String mode;

  /// `<intentJson> tz=<tz> def=<64hex>` (서버가 만든 문자열 그대로).
  final String rule;
  final int maxRuntimeMs;
  final String instruction;
}

/// Rust `tasks::schedule_text`. 규칙이 비었거나 256 B 초과·제어 문자면 null.
String? scheduleApproveText(ScheduleSigningSpec s) {
  if (s.rule.isEmpty ||
      _utf8Len(s.rule) > OrchTextLimits.maxScheduleRuleBytes ||
      s.rule.runes.any(_isControl)) {
    return null;
  }
  final bytes = _utf8Len(s.instruction);
  return canonicalOrchJson({
    'scheduleId': s.scheduleId,
    'agent': s.agent,
    'project': s.project,
    'mode': s.mode,
    'rule': s.rule,
    'maxRuntimeMs': s.maxRuntimeMs,
    if (bytes <= OrchTextLimits.scheduleInlineInstructionBytes)
      'instruction': s.instruction
    else ...{
      'instructionPrefix': utf8Prefix(s.instruction, OrchTextLimits.scheduleInstructionPrefixBytes),
      'instructionSha256': sha256Hex(utf8.encode(s.instruction)),
      'instructionBytes': bytes,
    },
  });
}

/// `rule` 의 끝(`" tz=<tz> def=<digest>"`). 카드의 tz·digest 와 묶였는지 보는 데 쓴다.
String scheduleRuleSuffix({required String tz, required String digestHex}) =>
    ' tz=$tz def=$digestHex';

final RegExp _intentLocalTime = RegExp(r'^([01][0-9]|2[0-3]):[0-5][0-9]$');
final RegExp _intentLocalDateTime = RegExp(
  r'^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]$',
);

/// 카드 `intent` 를 Rust `bridge_storage::orchestration::ScheduleIntent::to_json` 과 **같은 바이트**로
/// 쓴다. daemon 은 이 글을 그대로 서명 `rule` 의 앞에 둔다(`sched/model.rs` `rule_line`).
///
/// serde derive 형식이다: `kind` 태그가 먼저, 그다음 필드가 **선언 순서**(정렬 아님, 그래서
/// [canonicalOrchJson] 이 아니다: `interval` 은 `{"kind":"interval","everySec":N}`), 공백 없음.
/// 네 모양(`once`·`interval`·`daily`·`weekly`) 중 하나와 정확히 같을 때만 글을 돌려주고, 그 밖(모르는
/// 키·빠진 키·다른 타입·`1.0` 같은 실수·모르는 `kind`)은 null 이다. 문자열 값은 시각 형식만 받으므로
/// 이스케이프할 글자가 없다.
String? scheduleIntentJson(Map<String, Object?> intent) {
  bool exactly(Set<String> keys) =>
      intent.length == keys.length && keys.every(intent.containsKey);
  String? time(String key, RegExp re) {
    final v = intent[key];
    return v is String && re.hasMatch(v) ? v : null;
  }

  switch (intent['kind']) {
    case 'once':
      final t = time('localDateTime', _intentLocalDateTime);
      if (!exactly(const {'kind', 'localDateTime'}) || t == null) return null;
      return '{"kind":"once","localDateTime":"$t"}';
    case 'interval':
      final n = intent['everySec'];
      if (!exactly(const {'kind', 'everySec'}) || n is! int || n < 0) return null;
      return '{"kind":"interval","everySec":$n}';
    case 'daily':
      final t = time('localTime', _intentLocalTime);
      if (!exactly(const {'kind', 'localTime'}) || t == null) return null;
      return '{"kind":"daily","localTime":"$t"}';
    case 'weekly':
      final t = time('localTime', _intentLocalTime);
      final days = intent['weekdays'];
      if (!exactly(const {'kind', 'localTime', 'weekdays'}) ||
          t == null ||
          days is! List ||
          days.isEmpty ||
          days.any((d) => d is! int || d < 1 || d > 7)) {
        return null;
      }
      return '{"kind":"weekly","localTime":"$t","weekdays":[${days.join(',')}]}';
    default:
      return null;
  }
}

/// Rust `tasks::valid_confirm_answers`.
bool validConfirmAnswers(List<String> allowed) {
  bool ok(String a) =>
      a.isNotEmpty &&
      _utf8Len(a) <= OrchTextLimits.maxConfirmAnswerBytes &&
      !a.runes.any((r) => _isControl(r) || r == 0x7c || r == 0x5b || r == 0x5d);
  if (allowed.isEmpty || allowed.length > OrchTextLimits.maxConfirmAnswers) return false;
  for (var i = 0; i < allowed.length; i++) {
    if (!ok(allowed[i]) || allowed.sublist(0, i).contains(allowed[i])) return false;
  }
  return true;
}

/// Rust `tasks::confirm_text`. 답이 틀리거나 [chosen] 이 목록에 없으면 null.
String? agentConfirmText({
  required String askerHandle,
  required String question,
  required List<String> allowed,
  required String chosen,
}) {
  if (!validConfirmAnswers(allowed) || !allowed.contains(chosen)) return null;
  return '[@$askerHandle asks]\n'
      '${utf8Prefix(question, OrchTextLimits.confirmQuestionBytes)}\n'
      '[answers: ${allowed.join(' | ')}]\n'
      '[answer: $chosen]';
}

/// `sha256:` + base64url(SHA-256(SPKI)) — `approvalKey.pending.fingerprint` 와 같은 형식.
String approvalKeyFingerprint(List<int> spkiDer) =>
    'sha256:${base64Url.encode(sha256.convert(spkiDer).bytes).replaceAll('=', '')}';
