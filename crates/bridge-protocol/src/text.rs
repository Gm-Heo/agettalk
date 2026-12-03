//! Character rules for short, human-visible names (device names, file names) that end up in
//! approval prompts or listings. Shared so the protocol and the safe-path layer apply one rule.

/// True for characters that must never appear in a displayed name: C0/C1 controls (`Cc`) and
/// invisible / direction-changing format characters (`Cf`) that can disguise what a user sees
/// (bidi overrides and isolates, zero-width characters, BOM, invisible operators, ...).
pub fn is_forbidden_display_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'                  // soft hyphen
            | '\u{061C}'                // Arabic letter mark
            | '\u{180E}'                // Mongolian vowel separator
            | '\u{200B}'..='\u{200F}'   // ZWSP, ZWNJ, ZWJ, LRM, RLM
            | '\u{2028}'..='\u{202E}'   // line/para separators, LRE/RLE/PDF/LRO/RLO
            | '\u{2060}'..='\u{2064}'   // word joiner, invisible operators
            | '\u{2066}'..='\u{206F}'   // LRI/RLI/FSI/PDI, deprecated format chars
            | '\u{FEFF}'                // BOM / ZWNBSP
            | '\u{FFF9}'..='\u{FFFB}' // interlinear annotation
        )
}

/// True if `s` contains any [`is_forbidden_display_char`] character.
pub fn has_forbidden_display_char(s: &str) -> bool {
    s.chars().any(is_forbidden_display_char)
}

/// True for emoji and emoji-related characters. User-chosen names (device and room names) must
/// not contain any of them. Explicit ranges, no external tables; `apps/mobile/lib/protocol/
/// name_rules.dart` mirrors this list exactly. File names are NOT subject to this rule.
pub fn is_emoji_char(c: char) -> bool {
    matches!(
        c,
        '\u{20E3}'                      // combining enclosing keycap
        | '\u{2300}'..='\u{23FF}'       // misc technical (watch, hourglass, ...)
        | '\u{25FD}'..='\u{25FE}'       // medium-small squares
        | '\u{2600}'..='\u{27BF}'       // misc symbols, dingbats
        | '\u{2B00}'..='\u{2BFF}'       // misc symbols and arrows (star, ...)
        | '\u{FE00}'..='\u{FE0F}'       // variation selectors
        | '\u{1F000}'..='\u{1FAFF}'     // pictographs, regional indicators, emoticons, ...
        | '\u{1FC00}'..='\u{1FFFD}'
        | '\u{E0000}'..='\u{E007F}' // tag characters
    )
}

/// Rule for user-chosen names (device names, room names): not blank after `trim`, no
/// [`is_forbidden_display_char`], no [`is_emoji_char`]. Length limits stay with the callers.
pub fn is_valid_name(s: &str) -> bool {
    !s.trim().is_empty()
        && !s
            .chars()
            .any(|c| is_forbidden_display_char(c) || is_emoji_char(c))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Shared with `apps/mobile/test/protocol/name_rules_test.dart`.
    pub(crate) const REJECTED: &[&str] = &[
        "\u{1F600}",
        "내 폰 \u{1F4F1}",
        "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}",
        "\u{1F1F0}\u{1F1F7}",
        "1\u{FE0F}\u{20E3}",
        "\u{2764}",
        "\u{2B50}",
        "\u{231A}",
        "\u{25FE}",
        "\u{2122}\u{FE0F}",
        "\u{1FAE0}",
        "\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}",
        "",
        "   ",
        "\u{3000}",
        "\u{202E}",
        "\u{200B}",
    ];
    pub(crate) const ACCEPTED: &[&str] = &[
        "내 휴대폰",
        "Pixel 9 (work)",
        "iPhone de José",
        "日本語",
        "R&D #1*",
        "\u{2122}",
    ];

    #[test]
    fn name_shared_vectors() {
        for s in REJECTED {
            assert!(!is_valid_name(s), "{s:?}");
        }
        for s in ACCEPTED {
            assert!(is_valid_name(s), "{s:?}");
        }
    }

    #[test]
    fn emoji_range_boundaries() {
        let inside = [
            0x20E3, 0x2300, 0x23FF, 0x25FD, 0x25FE, 0x2600, 0x27BF, 0x2B00, 0x2BFF, 0xFE00, 0xFE0F,
            0x1F000, 0x1FAFF, 0x1FC00, 0x1FFFD, 0xE0000, 0xE007F,
        ];
        let outside = [
            0x20E2, 0x20E4, 0x22FF, 0x2400, 0x25FC, 0x25FF, 0x25FF, 0x27C0, 0x2AFF, 0x2C00, 0xFDFF,
            0xFE10, 0x1EFFF, 0x1FB00, 0x1FBFF, 0x1FFFE, 0xDFFFF, 0xE0080,
        ];
        for u in inside {
            assert!(is_emoji_char(char::from_u32(u).unwrap()), "{u:X}");
        }
        for u in outside {
            assert!(!is_emoji_char(char::from_u32(u).unwrap()), "{u:X}");
        }
    }

    #[test]
    fn rejects_controls_bidi_and_invisibles() {
        for c in [
            '\u{0}', '\u{1b}', '\u{7f}', '\u{9b}', '\u{202A}', '\u{202E}', '\u{2066}', '\u{2069}',
            '\u{200B}', '\u{200D}', '\u{200F}', '\u{FEFF}', '\u{2060}', '\u{061C}',
        ] {
            assert!(is_forbidden_display_char(c), "{c:?}");
        }
    }

    #[test]
    fn accepts_ordinary_text() {
        for s in ["Pixel 9", "보고서 v2.pdf", "iPhone de José", "日本語"] {
            assert!(!has_forbidden_display_char(s), "{s}");
        }
    }
}
