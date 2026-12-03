import 'protocol_exception.dart';

/// `scheme://host:port[/path]`. 원문을 그대로 검사한다.
///
/// Dart `Uri` 는 기본 포트를 지운다 (`https://h:443` 은 `hasPort == false` 이고 `toString()` 에도
/// 포트가 없다). 그래서 원문에 포트가 있었는지 `Uri` 로는 알 수 없다. 경로의 `..` 도 `Uri` 가
/// 먼저 없애므로 원문에서 검사한다.
final RegExp _endpointPattern = RegExp(
  r'^(https|wss)://(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+):([1-9][0-9]{0,4})(/.*)?$',
);

final RegExp _ipv4Pattern = RegExp(
  r'^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$',
);

final RegExp _hostLabel = RegExp(
  r'^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$',
);

/// 점 네 개짜리 IPv4. 선행 0 은 거부한다 (Rust `Ipv4Addr` 와 같다). 모두 0 이면 미지정 주소다.
bool _isIpv4(String s, {bool allowUnspecified = false}) {
  final m = _ipv4Pattern.firstMatch(s);
  if (m == null) return false;
  final octets = [for (var i = 1; i <= 4; i++) int.parse(m.group(i)!)];
  if (octets.any((o) => o > 255)) return false;
  return allowUnspecified || octets.any((o) => o != 0);
}

/// 대괄호 안의 IPv6. 미지정 주소(`::`)는 거부한다. zone ID 는 [_endpointPattern] 이 이미 막는다.
bool _isIpv6(String s) {
  var text = s;
  final dot = s.lastIndexOf('.');
  if (dot >= 0) {
    // 끝의 IPv4 부분만 우리 규칙(선행 0 금지)으로 검사하고 나머지는 `Uri` 에 맡긴다.
    final colon = s.lastIndexOf(':');
    if (colon < 0 || !_isIpv4(s.substring(colon + 1), allowUnspecified: true)) {
      return false;
    }
    text = '${s.substring(0, colon + 1)}0:0';
  }
  try {
    return Uri.parseIPv6Address(text).any((byte) => byte != 0);
  } on FormatException {
    return false;
  }
}

/// PROTOCOL.md §2.1 "QR host" 와 Rust `bridge-daemon::config::is_host_name`: 이름은 label 이
/// 1~63자의 영문자·숫자·하이픈이고 하이픈으로 시작하거나 끝나지 않으며, 전체가 253자 이하이고,
/// 마지막 label 이 영문자로 시작해야 한다. 밑줄, 끝의 점, 빈 label 은 안 된다.
bool _isHostName(String s) {
  if (s.length > 253) return false;
  final labels = s.split('.');
  if (!labels.every(_hostLabel.hasMatch)) return false;
  return RegExp('^[A-Za-z]').hasMatch(labels.last);
}

bool _isValidHost(String host) {
  if (host.startsWith('[')) return _isIpv6(host.substring(1, host.length - 1));
  return _isIpv4(host) || _isHostName(host);
}

/// 단순 경로 (`/v1/ws` 등): 비어 있지 않은 비예약 문자 세그먼트만.
final RegExp _simplePath = RegExp(r'^(/[A-Za-z0-9._~-]+)+/?$');

/// TLS 엔드포인트를 엄격하게 파싱한다 (Kotlin `Endpoints` 와 같은 규칙).
///
/// 평문 scheme, 포트 생략, 사용자 정보, 쿼리, 프래그먼트를 거부한다. [allowPath] 가 false 이면
/// 경로도 거부한다. 다시 문자열로 만들 때는 `toString()` 이 아니라 [endpointText] 를 쓴다.
Uri parseEndpoint(
  String context,
  String value,
  String scheme, {
  bool allowPath = false,
}) {
  final match = _endpointPattern.firstMatch(value);
  final uri = match == null ? null : Uri.tryParse(value);
  final path = match?.group(4) ?? '';
  final pathOk =
      path.isEmpty ||
      path == '/' ||
      (allowPath &&
          _simplePath.hasMatch(path) &&
          !path.split('/').any((s) => s == '.' || s == '..'));
  if (match == null ||
      uri == null ||
      match.group(1) != scheme ||
      uri.host.isEmpty ||
      !_isValidHost(match.group(2)!) ||
      int.parse(match.group(3)!) > 65535 ||
      !pathOk) {
    throw ProtocolException.invalid(
      '$context: must be $scheme://host:port${allowPath ? '[/path]' : ''}',
    );
  }
  return uri;
}

/// 포트를 항상 포함한 표기. 네이티브에 넘기거나 화면에 표시할 때 쓴다.
String endpointText(Uri uri) {
  final host = uri.host.contains(':') ? '[${uri.host}]' : uri.host;
  return '${uri.scheme}://$host:${uri.port}${uri.path}';
}
