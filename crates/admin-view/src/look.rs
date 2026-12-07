//! The pure parts of the "Mono Dusk" look (`docs/design/ui-style.md`, "PC 관리 프로그램에도 같은
//! 방향 적용"): which words of a big headline are bright, and how a section label is written.
//! No egui: the GUI only paints what these return.
//!
//! Only the app's own texts go through here (screen names, section titles). Never a text from
//! the daemon or a phone.

/// `text` cut into `(piece, bright)`. Every occurrence of a word of `highlight` is bright, the
/// longest one first where two start at the same place; the rest is dim. Joined, the pieces are
/// always `text`. With nothing to highlight (or no match), the whole text is one bright piece:
/// a headline is never all dim.
pub fn dim_split<'a>(text: &'a str, highlight: &[&str]) -> Vec<(&'a str, bool)> {
    let words: Vec<&str> = highlight
        .iter()
        .copied()
        .filter(|w| !w.is_empty())
        .collect();
    let mut out = Vec::new();
    let mut plain_start = 0;
    let mut i = 0;
    while i < text.len() {
        let rest = &text[i..];
        let hit = words
            .iter()
            .filter(|w| rest.starts_with(**w))
            .max_by_key(|w| w.len());
        match hit {
            Some(word) => {
                if i > plain_start {
                    out.push((&text[plain_start..i], false));
                }
                out.push((&text[i..i + word.len()], true));
                i += word.len();
                plain_start = i;
            }
            None => {
                // The next character boundary.
                i += rest.chars().next().map_or(1, char::len_utf8);
            }
        }
    }
    if plain_start < text.len() {
        out.push((&text[plain_start..], false));
    }
    if !out.iter().any(|(_, bright)| *bright) {
        return if text.is_empty() {
            Vec::new()
        } else {
            vec![(text, true)]
        };
    }
    out
}

/// The headline of a screen: its last word bright, the words before it dim ("접속 **프로필**").
/// A one-word title is all bright.
pub fn headline_parts(title: &str) -> Vec<(&str, bool)> {
    let trimmed = title.trim_end();
    match trimmed.rfind(' ') {
        Some(at) => dim_split(title, &[&trimmed[at + 1..]]),
        None => dim_split(title, &[]),
    }
}

/// A section label as it is drawn: upper case (`devices` → `DEVICES`). Hangul has no case and
/// stays as it is. The wide letter spacing is the painter's (it is not spaces in the text, so a
/// screen reader reads the word).
pub fn section_label(text: &str) -> String {
    text.trim().to_uppercase()
}
