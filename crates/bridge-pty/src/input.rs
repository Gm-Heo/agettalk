//! User text to terminal input bytes (docs/design/ai-cli-rooms.md 4.2, SEC-PROC-03).
//!
//! Every control character except `\n` and `\t` is removed, so the text can hold no `ESC`: it
//! cannot end a bracketed paste early (`ESC [ 2 0 1 ~`) or start any other sequence. Nothing is
//! cut to fit: text over the limit is refused.

/// The most bytes of text one message may hold (before anything is removed).
pub const MAX_TEXT_BYTES: usize = 16 * 1024;

const PASTE_START: &[u8] = b"\x1b[200~";
const PASTE_END: &[u8] = b"\x1b[201~";

/// Why text was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InputError {
    #[error("text is longer than {MAX_TEXT_BYTES} bytes")]
    TooLarge,
    #[error("a shell room takes one line at a time")]
    MultiLine,
}

/// What the child's terminal state and the room's profile ask for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InputMode {
    /// The child turned bracketed paste on ([`crate::TerminalConverter::bracketed_paste`]).
    pub bracketed_paste: bool,
    /// A shell profile: more than one line is refused.
    pub shell: bool,
}

/// Remove every control character except `\n` and `\t` (C0, DEL and C1 included; so also `\r`).
pub fn strip_controls(text: &str) -> String {
    text.chars()
        .filter(|&c| c == '\n' || c == '\t' || !c.is_control())
        .collect()
}

/// The bytes to write to the child for one message: the cleaned text, then `\r` (inside
/// `ESC[200~ ... ESC[201~` first when bracketed paste is on).
pub fn text_to_input(text: &str, mode: InputMode) -> Result<Vec<u8>, InputError> {
    if text.len() > MAX_TEXT_BYTES {
        return Err(InputError::TooLarge);
    }
    let clean = strip_controls(text);
    if mode.shell && clean.contains('\n') {
        return Err(InputError::MultiLine);
    }
    let mut out = Vec::with_capacity(clean.len() + PASTE_START.len() + PASTE_END.len() + 1);
    if mode.bracketed_paste {
        out.extend_from_slice(PASTE_START);
        out.extend_from_slice(clean.as_bytes());
        out.extend_from_slice(PASTE_END);
    } else {
        out.extend_from_slice(clean.as_bytes());
    }
    out.push(b'\r');
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: InputMode = InputMode {
        bracketed_paste: false,
        shell: false,
    };
    const PASTE: InputMode = InputMode {
        bracketed_paste: true,
        shell: false,
    };

    #[test]
    fn plain_text_gets_a_carriage_return() {
        assert_eq!(
            text_to_input("hi 한글", PLAIN).unwrap(),
            "hi 한글\r".as_bytes()
        );
        assert_eq!(text_to_input("a\nb\tc", PLAIN).unwrap(), b"a\nb\tc\r");
        assert_eq!(text_to_input("", PLAIN).unwrap(), b"\r");
    }

    #[test]
    fn bracketed_paste_wraps_the_text() {
        assert_eq!(
            text_to_input("a\nb", PASTE).unwrap(),
            b"\x1b[200~a\nb\x1b[201~\r"
        );
    }

    #[test]
    fn controls_are_removed() {
        let all_c0: String = (0u8..0x20).map(char::from).collect();
        let c1: String = ('\u{80}'..='\u{9f}').collect();
        let text = format!("a{all_c0}{c1}\u{7f}b");
        // Only `\n` (0x0a) and `\t` (0x09) survive.
        assert_eq!(text_to_input(&text, PLAIN).unwrap(), b"a\t\nb\r");
        assert_eq!(strip_controls("x\u{1b}y\u{7f}z\u{9b}w\r"), "xyzw");
    }

    /// SEC-PROC-03: the paste end sequence cannot be injected, in either mode.
    #[test]
    fn the_paste_end_sequence_cannot_be_injected() {
        for attack in [
            "a\x1b[201~rm -rf ~",
            "\x1b[201~",
            "\x1b\x1b[201~[201~",
            "\u{9b}201~",
            "\x1b[2\x1b[201~01~",
        ] {
            let out = text_to_input(attack, PASTE).unwrap();
            let body = &out[PASTE_START.len()..out.len() - PASTE_END.len() - 1];
            assert!(!body.contains(&0x1b), "{attack:?}");
            assert!(!body.windows(PASTE_END.len()).any(|w| w == PASTE_END));
            // Exactly one end marker: the one the bridge adds.
            assert_eq!(
                out.windows(PASTE_END.len())
                    .filter(|w| *w == PASTE_END)
                    .count(),
                1
            );
            assert!(!text_to_input(attack, PLAIN).unwrap().contains(&0x1b));
        }
    }

    #[test]
    fn the_limit_is_exact_and_nothing_is_cut() {
        let ok = "a".repeat(MAX_TEXT_BYTES);
        assert_eq!(text_to_input(&ok, PLAIN).unwrap().len(), MAX_TEXT_BYTES + 1);
        let over = "a".repeat(MAX_TEXT_BYTES + 1);
        assert_eq!(text_to_input(&over, PLAIN), Err(InputError::TooLarge));
        assert_eq!(text_to_input(&over, PASTE), Err(InputError::TooLarge));
        // Bytes, not characters: 3-byte characters.
        let wide = "한".repeat(MAX_TEXT_BYTES / 3);
        assert_eq!(wide.len(), MAX_TEXT_BYTES - 1);
        assert!(text_to_input(&wide, PLAIN).is_ok());
        let wide = "한".repeat(MAX_TEXT_BYTES / 3 + 1);
        assert_eq!(text_to_input(&wide, PLAIN), Err(InputError::TooLarge));
    }

    #[test]
    fn a_shell_room_refuses_more_than_one_line() {
        let shell = InputMode {
            bracketed_paste: false,
            shell: true,
        };
        assert_eq!(text_to_input("ls -l", shell).unwrap(), b"ls -l\r");
        assert_eq!(text_to_input("ls\nrm x", shell), Err(InputError::MultiLine));
        assert_eq!(text_to_input("ls\n", shell), Err(InputError::MultiLine));
        // A carriage return is removed, so it does not make a second line either.
        assert_eq!(text_to_input("ls\rrm x", shell).unwrap(), b"lsrm x\r");
        let shell_paste = InputMode {
            bracketed_paste: true,
            shell: true,
        };
        assert_eq!(
            text_to_input("a\nb", shell_paste),
            Err(InputError::MultiLine)
        );
    }
}
