/// 사용자가 정하는 이름(기기 이름, 방 이름) 규칙. Rust `bridge-protocol::text` 의
/// `is_forbidden_display_char` / `is_emoji_char` / `is_valid_name` 과 정확히 같아야 한다
/// (PROTOCOL.md §9 "이름 규칙"). 파일 이름에는 적용하지 않는다. 길이 제한은 호출자 몫.
library;

/// 표시 금지 문자 (Rust `is_forbidden_display_char`): C0/C1 제어 문자와 보이지 않는/방향 전환 서식 문자.
bool isForbiddenDisplayRune(int c) =>
    c <= 0x1f ||
    (c >= 0x7f && c <= 0x9f) ||
    c == 0x00ad ||
    c == 0x061c ||
    c == 0x180e ||
    (c >= 0x200b && c <= 0x200f) ||
    (c >= 0x2028 && c <= 0x202e) ||
    (c >= 0x2060 && c <= 0x2064) ||
    (c >= 0x2066 && c <= 0x206f) ||
    c == 0xfeff ||
    (c >= 0xfff9 && c <= 0xfffb);

/// [isForbiddenDisplayRune] 밖이지만 화면에서 보이지 않는 서식 문자(Cf 등): combining grapheme joiner,
/// 아랍 숫자 기호·끝 표시, 시리아 약어 표시, 이집트 상형·두플로얀·음악 서식 제어, 짝 없는 surrogate.
/// 화면의 [isHiddenRemoteChar](`safe_cli_text.dart`)는 이것과 [isForbiddenDisplayRune]·tag 문자를 합친
/// **한 목록**이다. 이름 규칙([isValidName])은 Rust 와 같아야 하므로 이것을 거부하지 않는다: 대신
/// 이름을 그릴 때 이 문자를 `⟨U+XXXX⟩` 로 보인다(보이지 않는 글자 하나만 다른 두 이름이 같게 보이지
/// 않게, `displayRemoteName`).
bool isInvisibleFormatRune(int c) =>
    c == 0x034f ||
    (c >= 0x0600 && c <= 0x0605) ||
    c == 0x06dd ||
    c == 0x070f ||
    (c >= 0x0890 && c <= 0x0891) ||
    c == 0x08e2 ||
    c == 0x110bd ||
    c == 0x110cd ||
    (c >= 0x13430 && c <= 0x1343f) ||
    (c >= 0x1bca0 && c <= 0x1bca3) ||
    (c >= 0x1d173 && c <= 0x1d17a) ||
    (c >= 0xe0000 && c <= 0xe007f) ||
    (c >= 0xd800 && c <= 0xdfff);

/// 이모지 및 관련 문자 (Rust `is_emoji_char`).
bool isEmojiRune(int c) =>
    c == 0x20e3 ||
    (c >= 0x2300 && c <= 0x23ff) ||
    (c >= 0x25fd && c <= 0x25fe) ||
    (c >= 0x2600 && c <= 0x27bf) ||
    (c >= 0x2b00 && c <= 0x2bff) ||
    (c >= 0xfe00 && c <= 0xfe0f) ||
    (c >= 0x1f000 && c <= 0x1faff) ||
    (c >= 0x1fc00 && c <= 0x1fffd) ||
    (c >= 0xe0000 && c <= 0xe007f);

/// Unicode White_Space (Rust `char::is_whitespace`). Dart `trim()` 은 U+FEFF 도 지우므로
/// 직접 정의한다.
bool _isWhiteSpace(int c) =>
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

/// Rust `is_valid_name`: trim 후 비어 있지 않고, 금지 문자·이모지가 없다.
/// 짝 없는 서로게이트는 거부한다 (Rust `String` 은 유효한 UTF-8 만 담는다).
bool isValidName(String s) {
  var hasNonSpace = false;
  for (final r in s.runes) {
    if (r >= 0xd800 && r <= 0xdfff) return false;
    if (isForbiddenDisplayRune(r) || isEmojiRune(r)) return false;
    if (!_isWhiteSpace(r)) hasNonSpace = true;
  }
  return hasNonSpace;
}
