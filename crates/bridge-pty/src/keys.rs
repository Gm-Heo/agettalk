//! Key buttons to bytes (docs/design/ai-cli-rooms.md 4.2). A fixed table: the name comes from
//! the phone, the bytes never do.

/// A key name that is not in the table.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown key name")]
pub struct UnknownKey;

/// The bytes for a key button. `application_cursor` is the child's application cursor mode
/// ([`crate::TerminalConverter::application_cursor`]): it only changes the four arrow keys
/// (`ESC O A` instead of `ESC [ A`). Names are matched exactly (lower case); anything else is
/// refused.
pub fn key_bytes(name: &str, application_cursor: bool) -> Result<&'static [u8], UnknownKey> {
    Ok(match (name, application_cursor) {
        ("enter", _) => b"\r",
        ("esc", _) => b"\x1b",
        ("tab", _) => b"\t",
        ("up", false) => b"\x1b[A",
        ("down", false) => b"\x1b[B",
        ("right", false) => b"\x1b[C",
        ("left", false) => b"\x1b[D",
        ("up", true) => b"\x1bOA",
        ("down", true) => b"\x1bOB",
        ("right", true) => b"\x1bOC",
        ("left", true) => b"\x1bOD",
        ("ctrl_c", _) => b"\x03",
        ("ctrl_d", _) => b"\x04",
        ("y", _) => b"y",
        ("n", _) => b"n",
        _ => return Err(UnknownKey),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_keys() {
        for (name, bytes) in [
            ("enter", &b"\r"[..]),
            ("esc", b"\x1b"),
            ("tab", b"\t"),
            ("ctrl_c", b"\x03"),
            ("ctrl_d", b"\x04"),
            ("y", b"y"),
            ("n", b"n"),
        ] {
            assert_eq!(key_bytes(name, false), Ok(bytes), "{name}");
            assert_eq!(key_bytes(name, true), Ok(bytes), "{name} (application)");
        }
    }

    #[test]
    fn cursor_keys_follow_the_cursor_mode() {
        for (name, normal, application) in [
            ("up", &b"\x1b[A"[..], &b"\x1bOA"[..]),
            ("down", b"\x1b[B", b"\x1bOB"),
            ("right", b"\x1b[C", b"\x1bOC"),
            ("left", b"\x1b[D", b"\x1bOD"),
        ] {
            assert_eq!(key_bytes(name, false), Ok(normal), "{name}");
            assert_eq!(key_bytes(name, true), Ok(application), "{name}");
        }
    }

    #[test]
    fn unknown_names_are_refused() {
        for name in [
            "", "Enter", "ENTER", "ctrl_z", "ctrl-c", "\x1b", "enter ", "f1", "a", "yes", "\r",
            "up\0",
        ] {
            assert_eq!(key_bytes(name, false), Err(UnknownKey), "{name:?}");
            assert_eq!(key_bytes(name, true), Err(UnknownKey), "{name:?}");
        }
    }
}
