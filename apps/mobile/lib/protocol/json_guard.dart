import 'dart:convert';

import 'limits.dart';
import 'protocol_exception.dart';

/// UTF-8 인코딩 바이트 길이 (인코딩 버퍼를 만들지 않고 계산).
int utf8ByteLength(String s) {
  var bytes = 0;
  for (final rune in s.runes) {
    if (rune < 0x80) {
      bytes += 1;
    } else if (rune < 0x800) {
      bytes += 2;
    } else if (rune < 0x10000) {
      bytes += 3;
    } else {
      bytes += 4;
    }
  }
  return bytes;
}

/// 크기·깊이·중복 키를 먼저 검사한 뒤 JSON 객체로 디코드한다.
///
/// - 전체 크기가 [maxBytes] 를 넘으면 `proto.too_large`.
/// - 중첩 깊이가 [ProtocolLimits.maxJsonDepth] 를 넘으면 `proto.invalid`.
/// - 같은 객체 안에서 중복 키가 있으면 `proto.invalid` (Rust serde 와 동작을
///   맞추고, 마지막 값 우선 규칙을 이용한 필드 밀반입을 막기 위함).
/// - 최상위가 객체가 아니면 `proto.invalid`.
Map<String, Object?> decodeStrictJsonObject(
  String text, {
  int maxBytes = ProtocolLimits.maxFrameBytes,
}) {
  // 빠른 상한: UTF-16 코드 유닛 수는 UTF-8 바이트 수 이하이다.
  if (text.length > maxBytes || utf8ByteLength(text) > maxBytes) {
    throw ProtocolException.tooLarge('frame exceeds $maxBytes bytes');
  }
  _scanStructure(text);
  final Object? decoded;
  try {
    decoded = jsonDecode(text);
  } on FormatException catch (e) {
    throw ProtocolException.invalid('malformed JSON: ${e.message}');
  }
  if (decoded is! Map<String, Object?>) {
    throw const ProtocolException.invalid('top-level JSON must be an object');
  }
  return decoded;
}

class _Container {
  _Container.object() : isObject = true, keys = <String>{};
  _Container.array() : isObject = false, keys = null;

  final bool isObject;
  final Set<String>? keys;
  bool expectKey = true;
}

/// 문자열 리터럴을 건너뛰며 괄호 깊이와 객체 키 중복을 검사한다.
/// 문법 오류 자체는 이후 [jsonDecode] 가 검출한다.
void _scanStructure(String text) {
  final stack = <_Container>[];
  var i = 0;
  final n = text.length;
  while (i < n) {
    final c = text.codeUnitAt(i);
    switch (c) {
      case 0x7B: // {
        stack.add(_Container.object());
        if (stack.length > ProtocolLimits.maxJsonDepth) {
          throw const ProtocolException.invalid('JSON nesting too deep');
        }
        i++;
      case 0x5B: // [
        stack.add(_Container.array());
        if (stack.length > ProtocolLimits.maxJsonDepth) {
          throw const ProtocolException.invalid('JSON nesting too deep');
        }
        i++;
      case 0x7D || 0x5D: // } ]
        if (stack.isNotEmpty) stack.removeLast();
        i++;
      case 0x2C: // ,
        if (stack.isNotEmpty && stack.last.isObject) {
          stack.last.expectKey = true;
        }
        i++;
      case 0x3A: // :
        if (stack.isNotEmpty && stack.last.isObject) {
          stack.last.expectKey = false;
        }
        i++;
      case 0x22: // "
        final start = i;
        i++;
        while (i < n) {
          final d = text.codeUnitAt(i);
          if (d == 0x5C) {
            i += 2;
            continue;
          }
          if (d == 0x22) break;
          i++;
        }
        if (i >= n) {
          throw const ProtocolException.invalid('unterminated string');
        }
        i++; // closing quote
        if (stack.isNotEmpty && stack.last.isObject && stack.last.expectKey) {
          final Object? key;
          try {
            key = jsonDecode(text.substring(start, i));
          } on FormatException {
            throw const ProtocolException.invalid('malformed object key');
          }
          if (!stack.last.keys!.add(key! as String)) {
            throw ProtocolException.invalid('duplicate key "$key"');
          }
        }
      default:
        i++;
    }
  }
}

final RegExp _uuidPattern = RegExp(
  r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$',
);

final RegExp _rfc3339Pattern = RegExp(
  r'^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$',
);

/// `sha256:` + base64url(nopad) 32바이트 = 43자.
final RegExp sha256Base64UrlPattern = RegExp(r'^sha256:[A-Za-z0-9_-]{43}$');

/// actionDigest 형식 (PROTOCOL.md §4 구현 확정): `sha256:` + 소문자 hex 64자.
/// 모바일은 이 값을 계산하지 않고 받은 값을 그대로 echo 한다.
final RegExp actionDigestPattern = RegExp(r'^sha256:[0-9a-f]{64}$');

/// `historyEpoch` (PROTOCOL.md §11.4 S7): 소문자 hex 32자 (128비트).
final RegExp historyEpochPattern = RegExp(r'^[0-9a-f]{32}$');

/// ID류 필드 문자 집합 (PROTOCOL.md §3, Rust `validate::check_id`):
/// `[A-Za-z0-9-_.:+/=]`, 1..256 바이트.
final RegExp _protocolIdPattern = RegExp(r'^[A-Za-z0-9\-_.:+/=]{1,256}$');

bool isUuid(String s) => _uuidPattern.hasMatch(s);

/// Rust `check_id` 와 같은 규칙의 ID 문자열인지 확인한다.
bool isProtocolId(String s) => _protocolIdPattern.hasMatch(s);

/// RFC 3339 타임스탬프를 엄격하게 파싱한다 (UTC 로 반환).
DateTime? parseRfc3339(String s) {
  final m = _rfc3339Pattern.firstMatch(s);
  if (m == null) return null;
  final month = int.parse(m.group(2)!);
  final day = int.parse(m.group(3)!);
  final hour = int.parse(m.group(4)!);
  final minute = int.parse(m.group(5)!);
  final second = int.parse(m.group(6)!);
  if (month < 1 || month > 12) return null;
  if (day < 1 || day > 31) return null;
  if (hour > 23 || minute > 59 || second > 60) return null;
  final offset = m.group(8)!;
  if (offset != 'Z') {
    final oh = int.parse(offset.substring(1, 3));
    final om = int.parse(offset.substring(4, 6));
    if (oh > 23 || om > 59) return null;
  }
  // 분수초는 마이크로초까지만 유지 (Dart DateTime 정밀도).
  var normalized = s;
  final frac = m.group(7);
  if (frac != null && frac.length > 7) {
    normalized = s.replaceFirst(frac, frac.substring(0, 7));
  }
  // 윤초(60)는 DateTime 이 다음 분으로 정규화한다.
  return DateTime.tryParse(normalized)?.toUtc();
}

/// 허용 키 목록을 강제하는 엄격한 JSON 객체 리더.
class StrictJsonReader {
  /// [allowedKeys] 밖의 키가 있으면 즉시 `proto.invalid` 를 던진다.
  ///
  /// [allowNull] 이 false 면 어떤 키든 값이 JSON `null` 이면 `proto.invalid` 다(PROTOCOL §10.5
  /// "선택 필드는 값이 없으면 생략한다"). §3 envelope 처럼 `null` 을 허용하는 형식만 true 로 둔다.
  StrictJsonReader(
    this._map,
    this._context,
    Set<String> allowedKeys, {
    bool allowNull = true,
  }) {
    for (final MapEntry(:key, :value) in _map.entries) {
      if (!allowedKeys.contains(key)) {
        throw ProtocolException.invalid('$_context: unknown field "$key"');
      }
      if (!allowNull && value == null) {
        throw ProtocolException.invalid(
          '$_context.$key: must be omitted, not null',
        );
      }
    }
  }

  final Map<String, Object?> _map;
  final String _context;

  bool has(String key) => _map.containsKey(key);

  Never _fail(String key, String why) =>
      throw ProtocolException.invalid('$_context.$key: $why');

  Object? _require(String key) {
    if (!_map.containsKey(key)) _fail(key, 'missing');
    return _map[key];
  }

  String _checkString(String key, Object? v, int maxBytes, bool allowEmpty) {
    if (v is! String) _fail(key, 'must be a string');
    if (!allowEmpty && v.isEmpty) _fail(key, 'must not be empty');
    if (utf8ByteLength(v) > maxBytes) {
      throw ProtocolException.tooLarge(
        '$_context.$key: exceeds $maxBytes bytes',
      );
    }
    return v;
  }

  String string(
    String key, {
    int maxBytes = ProtocolLimits.maxIdBytes,
    bool allowEmpty = false,
  }) => _checkString(key, _require(key), maxBytes, allowEmpty);

  String? optionalString(
    String key, {
    int maxBytes = ProtocolLimits.maxIdBytes,
    bool allowEmpty = false,
  }) {
    final v = _map[key];
    if (v == null) return null;
    return _checkString(key, v, maxBytes, allowEmpty);
  }

  String uuid(String key) {
    final v = string(key);
    if (!isUuid(v)) _fail(key, 'must be a UUID');
    return v;
  }

  String? optionalUuid(String key) {
    final v = optionalString(key);
    if (v != null && !isUuid(v)) _fail(key, 'must be a UUID');
    return v;
  }

  /// PROTOCOL.md §3 ID 규칙(`[A-Za-z0-9-_.:+/=]`, 1..256 B)의 필수 ID.
  String protocolId(String key) {
    final v = string(key);
    if (!isProtocolId(v)) _fail(key, 'must be a protocol identifier');
    return v;
  }

  String? optionalProtocolId(String key) {
    final v = optionalString(key);
    if (v != null && !isProtocolId(v)) {
      _fail(key, 'must be a protocol identifier');
    }
    return v;
  }

  bool boolean(String key) {
    final v = _require(key);
    if (v is! bool) _fail(key, 'must be a boolean');
    return v;
  }

  bool? optionalBoolean(String key) {
    final v = _map[key];
    if (v == null) return null;
    if (v is! bool) _fail(key, 'must be a boolean');
    return v;
  }

  /// 값이 있어야 하고 정확히 [expected] 여야 하는 정수 (예: 이벤트 payload `"v": 1`).
  void exactInteger(String key, int expected) {
    final v = _require(key);
    if (v is! int || v != expected) _fail(key, 'must be $expected');
  }

  String matching(String key, RegExp pattern, String description) {
    final v = string(key);
    if (!pattern.hasMatch(v)) _fail(key, 'must be $description');
    return v;
  }

  String oneOf(String key, Set<String> values) {
    final v = string(key);
    if (!values.contains(v)) _fail(key, 'unsupported value "$v"');
    return v;
  }

  int integer(String key, {int min = 0, int? max}) {
    final v = _require(key);
    if (v is! int) _fail(key, 'must be an integer');
    if (v < min) _fail(key, 'must be >= $min');
    if (max != null && v > max) _fail(key, 'must be <= $max');
    return v;
  }

  int? optionalInteger(String key, {int min = 0, int? max}) {
    final v = _map[key];
    if (v == null) return null;
    if (v is! int) _fail(key, 'must be an integer');
    if (v < min) _fail(key, 'must be >= $min');
    if (max != null && v > max) _fail(key, 'must be <= $max');
    return v;
  }

  DateTime timestamp(String key) {
    final v = string(key, maxBytes: 64);
    return parseRfc3339(v) ?? _fail(key, 'must be an RFC 3339 timestamp');
  }

  Map<String, Object?> object(String key) {
    final v = _require(key);
    if (v is! Map<String, Object?>) _fail(key, 'must be an object');
    return v;
  }

  List<Object?> list(String key, {int maxLength = 64}) {
    final v = _require(key);
    if (v is! List<Object?>) _fail(key, 'must be an array');
    if (v.length > maxLength) {
      throw ProtocolException.tooLarge(
        '$_context.$key: more than $maxLength items',
      );
    }
    return v;
  }
}
