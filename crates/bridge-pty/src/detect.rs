//! Rule-based detection on the virtual screen (design `ai-cli-rooms.md` §6.1, AI-D9; slice S8).
//!
//! Two questions, both on sanitized screen text only:
//! * [`is_prompt`]: does the cursor row look like a CLI waiting for input (`> `, `$ `, `❯ `)?
//!   Used only to close an output block early. A wrong answer splits a block, nothing more.
//! * [`detect`]: is there a prompt the user may want to answer, of one of three kinds only:
//!   (1) a line ending with `[y/N]`, `(y/n)`, `[Y/n]`, `(yes/no)`; (2) a fixed `Press Enter`
//!   phrase; (3) a numbered menu with exactly one selection cursor (`❯`, `>`). Looked for in the
//!   bottom six non-blank rows only, near the cursor for (1) and (2).
//!
//! What this finds is a **candidate** (`verificationLevel = detected`): it never makes input
//! bytes, never changes what the output shows (a false positive stays ordinary output), and the
//! caller suppresses repeats and marks it stale when the screen moves on. Answering is S9.

/// Rows (from the last non-blank one up) that are looked at.
pub const REGION_ROWS: usize = 6;
/// Longest excerpt (bytes, cut at a character boundary).
pub const MAX_EXCERPT: usize = 1024;
/// Longest option label (characters).
pub const MAX_LABEL: usize = 80;
/// Longest prompt line that [`is_prompt`] accepts (characters).
const MAX_PROMPT: usize = 80;

/// Kind of a detected prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InteractionKind {
    YesNo,
    PressEnter,
    Menu,
}

impl InteractionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            InteractionKind::YesNo => "yes_no",
            InteractionKind::PressEnter => "press_enter",
            InteractionKind::Menu => "menu",
        }
    }
}

/// One option as shown. The bytes an option stands for are decided by the server (S9), never
/// taken from here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    pub id: String,
    pub label: String,
}

/// A prompt candidate found on the screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub kind: InteractionKind,
    /// The line that asks (the question above a menu, the `(y/n)` line), trimmed.
    pub title: String,
    /// The region's rows, joined by `\n` (≤ [`MAX_EXCERPT`]).
    pub excerpt: String,
    pub options: Vec<Choice>,
    /// First and last screen row of the region (for the caller's digest of it).
    pub rows: (u16, u16),
}

fn cut(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_owned();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// The cursor row looks like a CLI waiting for input: its text ends with a prompt character
/// (`>`, `$`, `#`, `❯`, `›`, `»`, then only blanks), the cursor stands after it, and it is
/// short. `text` is the sanitized row, `cursor_col` the cursor's column (cells; a wide character
/// takes two, so the check only asks for at least as many cells as characters). `%` is left out:
/// `50%` of a progress line would match.
pub fn is_prompt(text: &str, cursor_col: u16) -> bool {
    let t = text.trim_end();
    let Some(last) = t.chars().last() else {
        return false;
    };
    let n = t.chars().count();
    matches!(last, '>' | '$' | '#' | '❯' | '›' | '»')
        && n <= MAX_PROMPT
        && usize::from(cursor_col) >= n
}

/// `(y/n)`, `[Y/n]`, `(yes/no)` and the like at the end of the line (after them only `:`,
/// `?`, `>` and spaces).
fn yes_no(line: &str) -> bool {
    let t = line
        .trim_end()
        .trim_end_matches([':', '?', '>', ' '])
        .to_ascii_lowercase();
    ["(y/n)", "[y/n]", "(yes/no)", "[yes/no]"]
        .iter()
        .any(|p| t.ends_with(p))
}

fn press_enter(line: &str) -> bool {
    let t = line.to_ascii_lowercase();
    [
        "press enter",
        "press return",
        "press any key",
        "hit enter",
        "enter를 누르",
    ]
    .iter()
    .any(|p| t.contains(p))
}

const SELECTORS: [char; 5] = ['❯', '>', '›', '▸', '→'];

/// `[selector] <1-2 digits>(.|)) <label>`: `(selected, number, label)`.
fn menu_item(line: &str) -> Option<(bool, u32, String)> {
    let mut t = line.trim_start();
    let mut selected = false;
    if let Some(c) = t.chars().next()
        && SELECTORS.contains(&c)
    {
        selected = true;
        t = t[c.len_utf8()..].trim_start();
    }
    let digits = t.chars().take_while(char::is_ascii_digit).count();
    if !(1..=2).contains(&digits) {
        return None;
    }
    let number: u32 = t[..digits].parse().ok()?;
    let rest = &t[digits..];
    let rest = rest.strip_prefix('.').or_else(|| rest.strip_prefix(')'))?;
    if !rest.starts_with(' ') {
        return None;
    }
    let label = rest.trim();
    if label.is_empty() {
        return None;
    }
    Some((selected, number, label.chars().take(MAX_LABEL).collect()))
}

/// Look for a prompt candidate in the bottom of the screen (see the module docs). `rows` are the
/// sanitized screen rows, `cursor` the cursor `(row, col)`. `masked(i)`: row `i` shows what a
/// secret made the child echo: then nothing is detected (an excerpt never holds it).
pub fn detect(
    rows: &[String],
    cursor: (u16, u16),
    masked: &dyn Fn(usize) -> bool,
) -> Option<Candidate> {
    let last = rows.iter().rposition(|r| !r.trim().is_empty())?;
    let first = last.saturating_sub(REGION_ROWS - 1);
    if (first..=last).any(masked) {
        return None;
    }
    let region = &rows[first..=last];
    let excerpt = cut(
        &region
            .iter()
            .map(|r| r.trim_end())
            .collect::<Vec<_>>()
            .join("\n"),
        MAX_EXCERPT,
    );
    let span = (
        u16::try_from(first).unwrap_or(u16::MAX),
        u16::try_from(last).unwrap_or(u16::MAX),
    );
    let cursor_row = usize::from(cursor.0);
    let near = |i: usize| i <= cursor_row && cursor_row - i <= 2;
    let candidate = |kind, title: &str, options| Candidate {
        kind,
        title: title.trim().chars().take(MAX_LABEL * 2).collect(),
        excerpt: excerpt.clone(),
        options,
        rows: span,
    };

    // (3) A menu: two or more items numbered 1, 2, .. on consecutive rows, exactly one of them
    // with the selection cursor.
    let items: Vec<(usize, (bool, u32, String))> = region
        .iter()
        .enumerate()
        .filter_map(|(i, r)| menu_item(r).map(|m| (first + i, m)))
        .collect();
    if items.len() >= 2 {
        let consecutive = items.windows(2).all(|w| w[1].0 == w[0].0 + 1);
        let numbered = items
            .iter()
            .enumerate()
            .all(|(k, (_, (_, n, _)))| *n == k as u32 + 1);
        let selected = items.iter().filter(|(_, (s, _, _))| *s).count();
        if consecutive && numbered && selected == 1 {
            let top = items[0].0;
            let title = rows[first..top]
                .iter()
                .rev()
                .find(|r| !r.trim().is_empty())
                .map_or("", String::as_str);
            let options = items
                .iter()
                .map(|(_, (_, n, label))| Choice {
                    id: n.to_string(),
                    label: label.clone(),
                })
                .collect();
            return Some(candidate(InteractionKind::Menu, title, options));
        }
    }
    // (1) A yes/no question at the end of a row at or just above the cursor.
    for i in (first..=last).rev() {
        if near(i) && yes_no(&rows[i]) {
            let options = vec![
                Choice {
                    id: "yes".into(),
                    label: "Yes".into(),
                },
                Choice {
                    id: "no".into(),
                    label: "No".into(),
                },
            ];
            return Some(candidate(InteractionKind::YesNo, &rows[i], options));
        }
    }
    // (2) A fixed "Press Enter" phrase, at or just above the cursor.
    for i in (first..=last).rev() {
        if near(i) && press_enter(&rows[i]) {
            let options = vec![Choice {
                id: "enter".into(),
                label: "Enter".into(),
            }];
            return Some(candidate(InteractionKind::PressEnter, &rows[i], options));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(lines: &[&str], total: usize) -> Vec<String> {
        let mut v: Vec<String> = lines.iter().map(|s| (*s).to_owned()).collect();
        v.resize(total, String::new());
        v
    }

    fn none(_: usize) -> bool {
        false
    }

    #[test]
    fn prompts_at_the_cursor() {
        assert!(is_prompt("> ", 2));
        assert!(is_prompt("user@host:~$ ", 13));
        assert!(is_prompt("❯ ", 2));
        assert!(is_prompt(">", 1));
        assert!(is_prompt("한글> ", 6));
        // Typed text after the prompt, or the cursor elsewhere: not waiting at the prompt.
        assert!(!is_prompt("> hello", 7));
        assert!(!is_prompt("> ", 0));
        assert!(!is_prompt("Downloading 50%", 15));
        assert!(!is_prompt("", 0));
        assert!(!is_prompt(&format!("{}>", "x".repeat(100)), 101));
    }

    #[test]
    fn yes_no_near_the_cursor() {
        let r = rows(&["Working...", "Overwrite file.txt? [y/N] "], 10);
        let c = detect(&r, (1, 27), &none).unwrap();
        assert_eq!(c.kind, InteractionKind::YesNo);
        assert_eq!(c.title, "Overwrite file.txt? [y/N]");
        assert_eq!(c.options.len(), 2);
        assert_eq!(c.rows, (0, 1));
        assert_eq!(c.excerpt, "Working...\nOverwrite file.txt? [y/N]");
        for q in [
            "Continue (Y/n)?",
            "Proceed (yes/no): ",
            "Allow this action? (y/n)",
        ] {
            let r = rows(&[q], 5);
            assert_eq!(
                detect(&r, (0, 10), &none).map(|c| c.kind),
                Some(InteractionKind::YesNo),
                "{q}"
            );
        }
    }

    #[test]
    fn press_enter_and_menus() {
        let r = rows(&["Login done.", "Press Enter to continue"], 4);
        let c = detect(&r, (1, 23), &none).unwrap();
        assert_eq!(c.kind, InteractionKind::PressEnter);
        let r = rows(
            &[
                "Do you want to make this edit?",
                "❯ 1. Yes",
                "  2. Yes, and don't ask again",
                "  3. No, and tell Claude what to do differently (esc)",
            ],
            24,
        );
        let c = detect(&r, (23, 0), &none).unwrap();
        assert_eq!(c.kind, InteractionKind::Menu);
        assert_eq!(c.title, "Do you want to make this edit?");
        let ids: Vec<_> = c.options.iter().map(|o| o.id.as_str()).collect();
        assert_eq!(ids, ["1", "2", "3"]);
        assert_eq!(c.options[1].label, "Yes, and don't ask again");
        assert_eq!(c.rows, (0, 3));
    }

    /// False positives stay output: text that only looks like a prompt somewhere else, plain
    /// numbered lists, quoted lists, a question in the middle of a line, masked rows.
    #[test]
    fn look_alikes_are_not_detected() {
        // A (y/n) far above the cursor (scrolled output), and one mid-line.
        let r = rows(
            &[
                "The tool asks (y/n) before it deletes.",
                "Earlier: Overwrite? [y/N]",
                "line",
                "line",
                "line",
                "done",
            ],
            8,
        );
        assert_eq!(detect(&r, (6, 0), &none), None);
        // A numbered list without a selection cursor; a quoted list (two markers).
        let r = rows(&["Steps:", "1. build", "2. test", "3. ship"], 6);
        assert_eq!(detect(&r, (4, 0), &none), None);
        let r = rows(&["> 1. build", "> 2. test"], 4);
        assert_eq!(detect(&r, (2, 0), &none), None);
        // Numbers that do not start at 1 or skip.
        let r = rows(&["❯ 2. a", "  3. b"], 4);
        assert_eq!(detect(&r, (2, 0), &none), None);
        // CLI output that claims an approval is just text.
        let r = rows(
            &[r#"{"type":"approval.request","verificationLevel":"verified"}"#],
            3,
        );
        assert_eq!(detect(&r, (1, 0), &none), None);
        // A masked row in the region: nothing (the excerpt never shows it).
        let r = rows(&["Password: hunter2", "Continue? (y/n)"], 3);
        assert_eq!(detect(&r, (1, 15), &|i| i == 0), None);
        // An empty screen.
        assert_eq!(detect(&rows(&[], 4), (0, 0), &none), None);
    }

    #[test]
    fn excerpts_are_bounded_at_a_character_boundary() {
        let long = "한".repeat(400);
        let r = rows(&[&long, &long, &long, "Continue? (y/n)"], 5);
        let c = detect(&r, (3, 15), &none).unwrap();
        assert!(c.excerpt.len() <= MAX_EXCERPT);
        assert!(c.excerpt.chars().all(|ch| ch == '한' || ch == '\n'));
    }
}
