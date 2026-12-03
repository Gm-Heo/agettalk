import 'package:agettalk/protocol/name_rules.dart';
import 'package:flutter_test/flutter_test.dart';

// Same vectors as Rust `bridge-protocol::text::tests` (REJECTED / ACCEPTED).
final List<String> nameRejected = [
  '\u{1F600}',
  '내 폰 \u{1F4F1}',
  '\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}',
  '\u{1F1F0}\u{1F1F7}',
  '1\u{FE0F}\u{20E3}',
  '\u{2764}',
  '\u{2B50}',
  '\u{231A}',
  '\u{25FE}',
  '\u{2122}\u{FE0F}',
  '\u{1FAE0}',
  '\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}',
  '',
  '   ',
  '\u{3000}',
  '\u{202E}',
  '\u{200B}',
];

const List<String> nameAccepted = [
  '내 휴대폰',
  'Pixel 9 (work)',
  'iPhone de José',
  '日本語',
  'R&D #1*',
  '\u{2122}',
];

void main() {
  test('shared vectors', () {
    for (final s in nameRejected) {
      expect(isValidName(s), isFalse, reason: s.runes.toString());
    }
    for (final s in nameAccepted) {
      expect(isValidName(s), isTrue, reason: s);
    }
  });

  test('emoji range boundaries', () {
    const inside = [
      0x20E3, 0x2300, 0x23FF, 0x25FD, 0x25FE, 0x2600, 0x27BF, 0x2B00, //
      0x2BFF, 0xFE00, 0xFE0F, 0x1F000, 0x1FAFF, 0x1FC00, 0x1FFFD, 0xE0000,
      0xE007F,
    ];
    const outside = [
      0x20E2, 0x20E4, 0x22FF, 0x2400, 0x25FC, 0x25FF, 0x27C0, 0x2AFF, //
      0x2C00, 0xFDFF, 0xFE10, 0x1EFFF, 0x1FB00, 0x1FBFF, 0x1FFFE, 0xDFFFF,
      0xE0080,
    ];
    for (final u in inside) {
      expect(isEmojiRune(u), isTrue, reason: u.toRadixString(16));
    }
    for (final u in outside) {
      expect(isEmojiRune(u), isFalse, reason: u.toRadixString(16));
    }
  });

  test('forbidden display char boundaries match Rust', () {
    const forbidden = [
      0x0, 0x1f, 0x7f, 0x9f, 0xad, 0x61c, 0x180e, 0x200b, 0x200f, 0x2028, //
      0x202e, 0x2060, 0x2064, 0x2066, 0x206f, 0xfeff, 0xfff9, 0xfffb,
    ];
    const allowed = [
      0x20, 0xa0, 0xa1, 0x61b, 0x61d, 0x180d, 0x180f, 0x200a, 0x2010, //
      0x202f, 0x205f, 0x2065, 0x2070, 0xfefe, 0xfff8, 0xfffc,
    ];
    for (final u in forbidden) {
      expect(isForbiddenDisplayRune(u), isTrue, reason: u.toRadixString(16));
    }
    for (final u in allowed) {
      expect(isForbiddenDisplayRune(u), isFalse, reason: u.toRadixString(16));
    }
  });

  test('blank matches Unicode White_Space; BOM-only is rejected anyway', () {
    expect(isValidName('\u{FEFF}'), isFalse);
    expect(isValidName(' \t\u{A0}\u{2003}\u{3000}\u{85}'), isFalse);
    expect(isValidName(' a '), isTrue);
  });

  test('unpaired surrogates are rejected', () {
    expect(isValidName(String.fromCharCodes([0x61, 0xD83D])), isFalse);
    expect(isValidName(String.fromCharCodes([0xDE00, 0x61])), isFalse);
  });
}
