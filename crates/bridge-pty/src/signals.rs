//! Estimate "usage limit reached" and "login needed" from the last closed output block of a CLI
//! (AI-group lane, task G2). Pure text analysis: nothing here writes to a child or changes state.
//!
//! The result is an **estimate** and **display-only data**: it may be shown to the owner as a
//! hint ("looks limited", "looks logged out"), but it never changes routing, starts, stops or
//! retries anything by itself. What routing does is decided elsewhere and only by the owner's
//! own switch (`manualLimited`): an agent is left out of `@all` only when the owner marked it
//! limited by hand. A CLI that prints a limit phrase (or a user who makes it print one) can at
//! most change a label. The excerpt in [`Signal`] is DATA from the CLI: it must never be
//! interpreted (no markup, no links, no commands) and callers must show it as plain text only.
//!
//! Rules: only the last [`MAX_WINDOW_BYTES`] of the block are looked at, and of those only the
//! **final non-empty line** (the status a CLI prints right before its prompt returns). ANSI
//! escapes and control characters are removed first; an escape that is never terminated ends at
//! the next line break or after [`MAX_ESCAPE`] characters, so it cannot hide the rest of the
//! window. The final line does not count (no signal at all; earlier lines are never tried) when it
//! is the echoed user input or a part of it, lies inside a ``` fence, starts with `+`, `-`, `*`,
//! `>` or `|` (diff / list / quote / table), or is longer than [`MAX_PROSE`] characters (prose,
//! not a status line).
//!
//! UNVERIFIED: every phrase in [`LIMIT_PATTERNS`], [`GENERIC_LIMIT_TOPICS`],
//! [`GENERIC_LIMIT_HINTS`] and [`LOGIN_PATTERNS`] is a guess about what the real CLIs print and has
//! not been checked against them. Edit the tables when real output is known.

/// Most bytes of the block that are looked at (the end of it).
pub const MAX_WINDOW_BYTES: usize = 4096;
/// Most characters an escape sequence (CSI, OSC) may run without its terminator; it also ends at
/// a line break, which is kept.
pub const MAX_ESCAPE: usize = 256;
/// A line longer than this (characters) is prose and never matches.
pub const MAX_PROSE: usize = 240;
/// Longest excerpt (characters).
pub const MAX_EXCERPT: usize = 160;
/// Longest `until_hint` (characters).
const MAX_HINT: usize = 48;

/// Which CLI produced the block. The daemon maps its own adapter kind to this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterKindHint {
    Generic,
    Claude,
    Codex,
    Gemini,
}

/// What was estimated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalKind {
    Limited,
    LoginNeeded,
}

/// An estimated state. `excerpt` is sanitized CLI text (single line, at most [`MAX_EXCERPT`]
/// characters, no control characters): show it as plain text only. `until_hint` is raw text such
/// as `resets at 3pm`, only when clearly present; no time is computed from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signal {
    pub kind: SignalKind,
    pub excerpt: String,
    pub until_hint: Option<String>,
}

/// UNVERIFIED phrases (lowercase) per CLI that mean "limit reached". Edit here.
const LIMIT_PATTERNS: &[(AdapterKindHint, &[&str])] = &[
    (
        AdapterKindHint::Claude,
        &["usage limit reached", "limit will reset at", "5-hour limit"],
    ),
    (
        AdapterKindHint::Codex,
        &["you've hit your usage limit", "try again in"],
    ),
    (
        AdapterKindHint::Gemini,
        &["quota exceeded", "resource_exhausted"],
    ),
];

/// UNVERIFIED generic fallback: a line with any topic AND any hint counts as "limited".
const GENERIC_LIMIT_TOPICS: &[&str] = &[
    "usage limit",
    "rate limit",
    "quota",
    "too many requests",
    "429",
];
/// See [`GENERIC_LIMIT_TOPICS`].
const GENERIC_LIMIT_HINTS: &[&str] = &["try again", "reset", "later"];

/// UNVERIFIED phrases (lowercase) that mean "login needed", for every CLI. Not `api key` or
/// `/login`: answers that merely talk about API keys or the login command used them too often.
const LOGIN_PATTERNS: &[&str] = &["please log in", "not authenticated", "login required"];

/// Markers (lowercase) after which a reset / retry time is read.
const UNTIL_MARKERS: &[&str] = &[
    "resets at",
    "reset at",
    "resets in",
    "reset in",
    "resets on",
    "reset on",
    "try again in",
    "try again at",
    "try again after",
];

/// Estimates a limit or login state from the last closed output block.
///
/// `echoed_input` is what the user sent for this block; a final line that is (a part of) it does
/// not count. Only the final non-empty line can match (see the module docs). Never panics, work is
/// bounded by [`MAX_WINDOW_BYTES`]. Display-only: see the module docs.
pub fn detect_signal(
    kind: AdapterKindHint,
    block: &str,
    echoed_input: Option<&str>,
) -> Option<Signal> {
    let window = tail_window(block);
    let clean = sanitize_text(window);
    let echo_lines: Vec<String> = echoed_input
        .map(|e| {
            let e = tail_window(e);
            let lines: Vec<String> = sanitize_text(e)
                .split(['\n', '\r'])
                .map(|l| normalize(l).to_ascii_lowercase())
                .filter(|l| !l.is_empty())
                .collect();
            // The whole input on one line too: a CLI may re-wrap it differently.
            let mut all = lines.clone();
            if lines.len() > 1 {
                all.push(lines.join(" "));
            }
            all
        })
        .unwrap_or_default();

    // Fence state is tracked over the whole window; then only the final line is looked at.
    let mut in_fence = false;
    let mut last: Option<(String, bool)> = None; // (normalized line, usable)
    for raw in clean.split(['\n', '\r']) {
        let line = normalize(raw);
        if line.is_empty() {
            continue;
        }
        if line.starts_with("```") {
            in_fence = !in_fence;
            last = Some((line, false));
            continue;
        }
        let usable = !in_fence && !is_quoted(&line);
        last = Some((line, usable));
    }
    let (line, usable) = last?;
    if !usable || line.chars().count() > MAX_PROSE {
        return None;
    }
    let lower = line.to_ascii_lowercase();
    if is_echo(&lower, &echo_lines) {
        return None;
    }
    let sk = if is_limited(kind, &lower) {
        SignalKind::Limited
    } else if LOGIN_PATTERNS.iter().any(|p| contains_phrase(&lower, p)) {
        SignalKind::LoginNeeded
    } else {
        return None;
    };
    let until_hint = if sk == SignalKind::Limited {
        until_hint(&line, &lower)
    } else {
        None
    };
    Some(Signal {
        kind: sk,
        excerpt: truncate_chars(&line, MAX_EXCERPT),
        until_hint,
    })
}

/// The last [`MAX_WINDOW_BYTES`] of `s`, starting on a character boundary.
fn tail_window(s: &str) -> &str {
    if s.len() <= MAX_WINDOW_BYTES {
        return s;
    }
    let mut start = s.len() - MAX_WINDOW_BYTES;
    while !s.is_char_boundary(start) {
        start += 1;
    }
    &s[start..]
}

/// Removes ANSI escape sequences (CSI, OSC, two-byte) and control characters except `\n` and
/// `\r` (kept as line breaks); a tab becomes a space. Bidi / zero-width format characters go too.
/// A CSI or OSC without its terminator ends at the next line break (which is kept) or after
/// [`MAX_ESCAPE`] characters, so an unterminated one cannot swallow the rest of the window.
fn sanitize_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\u{1b}' => match it.next() {
                Some('[') => {
                    let mut n_seen = 0;
                    for n in it.by_ref() {
                        if n == '\n' || n == '\r' {
                            out.push(n);
                            break;
                        }
                        n_seen += 1;
                        if ('\u{40}'..='\u{7e}').contains(&n) || n_seen >= MAX_ESCAPE {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let mut n_seen = 0;
                    while let Some(n) = it.next() {
                        if n == '\n' || n == '\r' {
                            out.push(n);
                            break;
                        }
                        if n == '\u{7}' {
                            break;
                        }
                        if n == '\u{1b}' {
                            // The `\` of ST, only when it is one.
                            if it.peek() == Some(&'\\') {
                                it.next();
                            }
                            break;
                        }
                        n_seen += 1;
                        if n_seen >= MAX_ESCAPE {
                            break;
                        }
                    }
                }
                Some(n @ ('\n' | '\r')) => out.push(n),
                _ => {}
            },
            '\n' | '\r' => out.push(c),
            '\t' => out.push(' '),
            c if c.is_control() || is_format_char(c) => {}
            c => out.push(c),
        }
    }
    out
}

/// Invisible format characters (T68): zero-width and bidi marks, embeddings, overrides and
/// isolates, word joiner and invisible operators, the BOM, the Arabic letter mark (U+061C), the
/// Mongolian vowel separator (U+180E), the interlinear annotation characters (U+FFF9-FFFB) and
/// the tag characters (U+E0000-E007F, which can spell hidden text).
fn is_format_char(c: char) -> bool {
    matches!(c,
        '\u{061c}'
        | '\u{180e}'
        | '\u{200b}'..='\u{200f}'
        | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{2069}'
        | '\u{feff}'
        | '\u{fff9}'..='\u{fffb}'
        | '\u{e0000}'..='\u{e007f}')
}

/// Trims and collapses runs of whitespace to one space.
fn normalize(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Diff / quote / table lines (and list dashes or stars) are not status lines.
fn is_quoted(line: &str) -> bool {
    matches!(line.chars().next(), Some('+' | '-' | '*' | '>' | '|'))
}

/// True when the line equals what the user typed or is a part of it (one of its lines, or the
/// whole input joined). A line that merely *contains* the input (the CLI's own text around it)
/// is not skipped: a real status line after a short input must still count.
fn is_echo(lower: &str, echo_lines: &[String]) -> bool {
    echo_lines.iter().any(|e| e.contains(lower))
}

fn is_limited(kind: AdapterKindHint, lower: &str) -> bool {
    let specific = LIMIT_PATTERNS
        .iter()
        .filter(|(k, _)| *k == kind)
        .flat_map(|(_, ps)| ps.iter())
        .any(|p| contains_phrase(lower, p));
    specific
        || (GENERIC_LIMIT_TOPICS
            .iter()
            .any(|p| contains_phrase(lower, p))
            && GENERIC_LIMIT_HINTS
                .iter()
                .any(|p| contains_phrase(lower, p)))
}

/// Substring search; an all-digit phrase (`429`) must not touch other digits.
fn contains_phrase(lower: &str, phrase: &str) -> bool {
    if !phrase.bytes().all(|b| b.is_ascii_digit()) {
        return lower.contains(phrase);
    }
    lower.match_indices(phrase).any(|(i, m)| {
        let before = lower[..i].chars().next_back();
        let after = lower[i + m.len()..].chars().next();
        !before.is_some_and(|c| c.is_ascii_digit()) && !after.is_some_and(|c| c.is_ascii_digit())
    })
}

/// Raw text from the earliest marker to the end of the sentence, if something follows it.
/// `lower` is the ASCII-lowercase of `line` (same byte offsets).
fn until_hint(line: &str, lower: &str) -> Option<String> {
    let at = UNTIL_MARKERS.iter().filter_map(|m| lower.find(m)).min()?;
    let rest = &line[at..];
    let mut end = rest.len();
    let bytes = rest.as_bytes();
    for (i, b) in bytes.iter().enumerate() {
        if *b == b'.' && bytes.get(i + 1).is_none_or(|n| *n == b' ') {
            end = i;
            break;
        }
    }
    let text = rest[..end].trim();
    // Needs something after the marker words (at least one more word).
    if text.split(' ').count() < 3 {
        return None;
    }
    Some(truncate_chars(text, MAX_HINT))
}

fn truncate_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use AdapterKindHint::*;

    fn sig(kind: AdapterKindHint, block: &str) -> Option<Signal> {
        detect_signal(kind, block, None)
    }

    fn is(kind: AdapterKindHint, block: &str, want: SignalKind) -> bool {
        sig(kind, block).is_some_and(|s| s.kind == want)
    }

    #[test]
    fn claude_patterns() {
        for p in [
            "Claude usage limit reached.",
            "Your limit will reset at 3pm",
            "5-hour limit hit",
        ] {
            assert!(is(Claude, p, SignalKind::Limited), "{p}");
        }
    }

    #[test]
    fn codex_patterns() {
        assert!(is(
            Codex,
            "You've hit your usage limit.",
            SignalKind::Limited
        ));
        assert!(is(
            Codex,
            "Please try again in 2 hours",
            SignalKind::Limited
        ));
    }

    #[test]
    fn gemini_patterns() {
        assert!(is(Gemini, "Quota exceeded for metric", SignalKind::Limited));
        assert!(is(
            Gemini,
            "status: RESOURCE_EXHAUSTED",
            SignalKind::Limited
        ));
    }

    #[test]
    fn kind_specific_does_not_cross_over() {
        assert!(sig(Gemini, "5-hour limit").is_none());
        assert!(sig(Claude, "quota exceeded").is_none());
        assert!(sig(Generic, "5-hour limit").is_none());
    }

    #[test]
    fn generic_fallback_needs_topic_and_hint() {
        for p in [
            "Rate limit hit, try again later",
            "Too many requests, resets soon",
            "HTTP 429 - please retry later",
            "usage limit: reset tomorrow",
            "quota used up, try again",
        ] {
            assert!(is(Generic, p, SignalKind::Limited), "{p}");
            assert!(is(Claude, p, SignalKind::Limited), "{p}");
        }
        assert!(sig(Generic, "rate limit").is_none());
        assert!(sig(Generic, "try again later").is_none());
        assert!(sig(Generic, "error 14290 try again").is_none());
    }

    #[test]
    fn login_patterns() {
        for p in [
            "Please log in to continue",
            "Error: not authenticated",
            "Login required",
        ] {
            assert!(is(Generic, p, SignalKind::LoginNeeded), "{p}");
            assert!(is(Gemini, p, SignalKind::LoginNeeded), "{p}");
        }
        // Dropped: an answer about API keys or the login command is no login signal.
        for p in [
            "Run /login to authenticate",
            "Missing API key",
            "Set the API key in your shell profile first.",
            "Use /login if you switch accounts.",
        ] {
            assert!(sig(Generic, p).is_none(), "{p}");
            assert!(sig(Claude, p).is_none(), "{p}");
        }
    }

    #[test]
    fn case_insensitive() {
        assert!(is(Generic, "PLEASE LOG IN", SignalKind::LoginNeeded));
        assert!(is(Claude, "USAGE LIMIT REACHED", SignalKind::Limited));
    }

    #[test]
    fn until_hint_is_raw_text() {
        let s = sig(
            Claude,
            "Usage limit reached. Your limit will reset at 3pm (Asia/Seoul).",
        )
        .unwrap();
        assert_eq!(s.until_hint.as_deref(), Some("reset at 3pm (Asia/Seoul)"));
        let s = sig(
            Codex,
            "You've hit your usage limit. Try again in 2 hours 5 minutes",
        )
        .unwrap();
        assert_eq!(
            s.until_hint.as_deref(),
            Some("Try again in 2 hours 5 minutes")
        );
        let s = sig(Claude, "5-hour limit reached").unwrap();
        assert_eq!(s.until_hint, None);
        let s = sig(Claude, "usage limit reached, resets at").unwrap();
        assert_eq!(s.until_hint, None);
    }

    #[test]
    fn code_fence_is_ignored() {
        let b = "Here is an example:\n```\nrate limit hit, try again later\n```\ndone";
        assert!(sig(Generic, b).is_none());
        let b = "```\nPlease log in\n";
        assert!(sig(Generic, b).is_none());
    }

    #[test]
    fn text_after_closed_fence_counts() {
        let b = "```\ncode\n```\nPlease log in";
        assert!(is(Generic, b, SignalKind::LoginNeeded));
    }

    #[test]
    fn diff_quote_and_table_lines_are_ignored() {
        for p in [
            "+ rate limit reached, try again later",
            "- Please log in",
            "> usage limit reached",
            "| quota | reset |",
            "  +    login required",
            "* usage limit reached",
            "  * Please log in",
        ] {
            assert!(sig(Claude, p).is_none(), "{p}");
        }
    }

    #[test]
    fn long_prose_is_ignored() {
        let long = format!("Please log in {}", "word ".repeat(60));
        assert!(long.chars().count() > MAX_PROSE);
        assert!(sig(Generic, &long).is_none());
    }

    /// Only the final non-empty line can match: a phrase further up (a quoted log, an
    /// explanation) is never a signal.
    #[test]
    fn only_the_final_non_empty_line_counts() {
        assert!(sig(Generic, "Please log in\nok").is_none());
        assert!(sig(Claude, "Usage limit reached\nHere is the fix.").is_none());
        let b = "Please log in\nl1\nl2\nl3\nl4\nl5\nl6\nl7";
        assert!(sig(Generic, b).is_none());
        // Blank lines after it do not matter.
        assert!(is(
            Generic,
            "intro\nPlease log in\n\n \n\r\n",
            SignalKind::LoginNeeded
        ));
        assert!(is(
            Claude,
            "work done\nUsage limit reached",
            SignalKind::Limited
        ));
        // An unusable final line does not fall back to an earlier one.
        assert!(sig(Generic, "Please log in\n> quoted").is_none());
        assert!(sig(Generic, "Please log in\n```").is_none());
    }

    #[test]
    fn echoed_input_is_skipped() {
        let echo = "why do I get rate limit errors, should I try again later?";
        let b = format!("> {echo}\nAnswer follows.");
        assert!(detect_signal(Generic, &b, Some(echo)).is_none());
        // Echo without prefix, and a wrapped part of it.
        assert!(detect_signal(Generic, echo, Some(echo)).is_none());
        assert!(
            detect_signal(
                Generic,
                "rate limit errors, should I try again later?",
                Some(echo)
            )
            .is_none()
        );
        // Without the echo information it would match.
        assert!(detect_signal(Generic, echo, None).is_some());
        // A different real line still matches.
        let b = format!("{echo}\nRate limit reached, try again later");
        assert!(detect_signal(Generic, &b, Some(echo)).is_some());
    }

    #[test]
    fn user_text_quoting_rate_limit_is_not_a_signal() {
        let echo = "explain the rate limit, try again";
        assert!(detect_signal(Generic, "explain the rate limit, try again", Some(echo)).is_none());
        // A multi-line input re-wrapped by the CLI onto one line is still the echo.
        let echo = "rate limit\ntry again later";
        assert!(detect_signal(Generic, "rate limit try again later", Some(echo)).is_none());
    }

    /// A line that merely contains a (short) input is the CLI's own text, not the echo.
    #[test]
    fn a_line_containing_the_input_is_not_skipped() {
        let echo = "hi";
        let b = "Usage limit reached, hi there. Try again in 5 hours";
        assert!(detect_signal(Claude, b, Some(echo)).is_some());
        let echo = "go";
        assert!(detect_signal(Generic, "Please log in to go on", Some(echo)).is_some());
    }

    /// An unterminated OSC or CSI ends at the next line break (or after `MAX_ESCAPE`
    /// characters), so the status line after it is still seen.
    #[test]
    fn unterminated_escape_does_not_swallow_the_window() {
        let b = "\u{1b}]0;title without end\nPlease log in";
        assert!(is(Generic, b, SignalKind::LoginNeeded));
        let b = "\u{1b}[12;34\nPlease log in";
        assert!(is(Generic, b, SignalKind::LoginNeeded));
        let b = format!("\u{1b}]8;;{} Please log in", "x".repeat(MAX_ESCAPE + 10));
        // The escape ends after MAX_ESCAPE characters; the text after it is kept.
        let s = sig(Generic, &b).unwrap();
        assert!(s.excerpt.ends_with("Please log in"), "{}", s.excerpt);
        assert_eq!(sanitize_text("\u{1b}]x\u{1b}y"), "y");
        assert_eq!(sanitize_text("\u{1b}]x\u{1b}\\y"), "y");
        assert_eq!(sanitize_text("a\u{1b}\nb"), "a\nb");
    }

    #[test]
    fn ansi_noise_is_removed() {
        let b = "\u{1b}[31mUsage\u{1b}[0m \u{1b}[1mlimit\u{1b}[0m reached\u{1b}[K";
        let s = sig(Claude, b).unwrap();
        assert_eq!(s.excerpt, "Usage limit reached");
        let b = "\u{1b}]0;title\u{7}\u{1b}]8;;http://x\u{1b}\\Please log in\u{1b}]8;;\u{1b}\\";
        let s = sig(Generic, b).unwrap();
        assert_eq!(s.excerpt, "Please log in");
        assert!(sig(Generic, "\u{1b}").is_none());
        assert!(sig(Generic, "\u{1b}[").is_none());
    }

    #[test]
    fn multibyte_text() {
        let b = "한국어 안내 🙂 Please log in 후 계속하세요";
        let s = sig(Generic, b).unwrap();
        assert_eq!(s.kind, SignalKind::LoginNeeded);
        assert!(s.excerpt.contains("🙂"));
        // Window cut inside multi-byte characters must not panic.
        let big = "한".repeat(MAX_WINDOW_BYTES) + "\nPlease log in";
        assert!(is(Generic, &big, SignalKind::LoginNeeded));
        let big = "🙂".repeat(5000);
        assert!(sig(Generic, &big).is_none());
    }

    #[test]
    fn empty_and_whitespace_input() {
        assert!(sig(Generic, "").is_none());
        assert!(sig(Generic, " \n\t\r\n").is_none());
        assert!(detect_signal(Generic, "", Some("")).is_none());
    }

    #[test]
    fn huge_input_is_bounded() {
        let mut b = "Please log in\n".to_string();
        b.push_str(&"x".repeat(5_000_000));
        assert!(sig(Generic, &b).is_none());
        let mut b = "x".repeat(5_000_000);
        b.push_str("\nPlease log in");
        assert!(is(Generic, &b, SignalKind::LoginNeeded));
        let huge_echo = "y".repeat(3_000_000);
        assert!(detect_signal(Generic, "Please log in", Some(&huge_echo)).is_some());
    }

    #[test]
    fn excerpt_is_sanitized() {
        let b = "Please\u{0} log\u{7}\u{8} in\u{202e} now\u{200b}\t\t  ok";
        let s = sig(Generic, b).unwrap();
        assert!(!s.excerpt.chars().any(|c| c.is_control()));
        assert!(!s.excerpt.contains('\u{202e}'));
        assert!(!s.excerpt.contains('\n'));
        assert!(s.excerpt.starts_with("Please log in now ok"));
        // Tag characters, the Arabic letter mark, the Mongolian vowel separator and the
        // interlinear annotation characters are invisible too.
        let b = "Please\u{e0041}\u{e007f} log\u{61c} in\u{180e} now\u{fff9}\u{fffa}\u{fffb}";
        let s = sig(Generic, b).unwrap();
        assert_eq!(s.excerpt, "Please log in now");
        for c in [
            '\u{e0000}',
            '\u{e0020}',
            '\u{e007f}',
            '\u{61c}',
            '\u{180e}',
            '\u{fffa}',
        ] {
            assert!(is_format_char(c), "{c:?}");
        }
        for c in ['a', '\u{e0080}', '\u{fff8}', '\u{fffc}', '한'] {
            assert!(!is_format_char(c), "{c:?}");
        }
        let long = format!("Please log in {}", "a".repeat(200));
        let s = sig(Generic, &long).unwrap();
        assert_eq!(s.excerpt.chars().count(), MAX_EXCERPT);
        let long = format!("Please log in {}", "한".repeat(200));
        let s = sig(Generic, &long).unwrap();
        assert_eq!(s.excerpt.chars().count(), MAX_EXCERPT);
    }

    #[test]
    fn excerpt_is_the_matching_line_only() {
        let b = "first\nsecond line\nUsage limit reached";
        let s = sig(Claude, b).unwrap();
        assert_eq!(s.excerpt, "Usage limit reached");
    }

    #[test]
    fn last_matching_line_wins() {
        let b = "Please log in\nUsage limit reached";
        assert!(is(Claude, b, SignalKind::Limited));
        let b = "Usage limit reached\nPlease log in";
        assert!(is(Claude, b, SignalKind::LoginNeeded));
    }

    #[test]
    fn carriage_return_separates_lines() {
        assert!(is(
            Generic,
            "progress 50%\rPlease log in\r",
            SignalKind::LoginNeeded
        ));
    }
}
