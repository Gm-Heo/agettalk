//! The base environment of a child (docs/design/ai-cli-rooms.md 3.1, N3).
//!
//! The child gets nothing from the Bridge's own environment except this short list, plus what its
//! profile declares. `AGETTALK_*` and every other name are never passed on.

use std::ffi::{OsStr, OsString};

/// Names copied from the Bridge's environment (Windows), when they are set there.
pub const WINDOWS_NAMES: &[&str] = &[
    "SystemRoot",
    "SystemDrive",
    "windir",
    "ComSpec",
    "PATHEXT",
    "PATH",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "USERNAME",
    "PROCESSOR_ARCHITECTURE",
    "NUMBER_OF_PROCESSORS",
];

/// Names copied from the Bridge's environment (Linux, macOS), when they are set there.
pub const UNIX_NAMES: &[&str] = &[
    "PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR", "SHELL",
];

/// The fixed value of `TERM`.
pub const TERM_VALUE: &str = "xterm-256color";

/// The base environment for this OS, read from the Bridge's environment, plus `TERM`.
pub fn base_environment() -> Vec<(OsString, OsString)> {
    base_environment_from(|name| std::env::var_os(name))
}

/// Like [`base_environment`], with the lookup given (the tests use it). Names that `get` does not
/// know are left out. Anything starting with `AGETTALK_` is refused whatever `get` says.
pub fn base_environment_from(get: impl Fn(&str) -> Option<OsString>) -> Vec<(OsString, OsString)> {
    let names = if cfg!(windows) {
        WINDOWS_NAMES
    } else {
        UNIX_NAMES
    };
    let mut out: Vec<(OsString, OsString)> = names
        .iter()
        .filter(|n| !is_internal(OsStr::new(n)))
        .filter_map(|n| get(n).map(|v| (OsString::from(n), v)))
        .collect();
    out.push((OsString::from("TERM"), OsString::from(TERM_VALUE)));
    out
}

/// Bridge-internal names (`AGETTALK_*`, any letter case) that must never reach a child.
pub fn is_internal(name: &OsStr) -> bool {
    let n = name.to_string_lossy();
    n.len() >= 9 && n.is_char_boundary(9) && n[..9].eq_ignore_ascii_case("AGETTALK_")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_listed_names_and_term_come_through() {
        let env = base_environment_from(|n| Some(OsString::from(format!("v-{n}"))));
        let names: Vec<String> = env
            .iter()
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect();
        let expected = if cfg!(windows) {
            WINDOWS_NAMES
        } else {
            UNIX_NAMES
        };
        assert_eq!(names.len(), expected.len() + 1);
        for n in expected {
            assert!(names.iter().any(|x| x == n), "{n}");
        }
        assert!(env.iter().any(|(k, v)| k == "TERM" && v == TERM_VALUE));
        assert!(!names.iter().any(|n| n == "COLORTERM"));
    }

    #[test]
    fn unset_names_are_left_out_and_internal_ones_never_pass() {
        let env = base_environment_from(|n| {
            (n == "PATH" || n.starts_with("AGETTALK_")).then(|| OsString::from("x"))
        });
        assert_eq!(env.len(), 2);
        assert!(env.iter().all(|(k, _)| k == "PATH" || k == "TERM"));
        assert!(is_internal(OsStr::new("AGETTALK_TOKEN")));
        assert!(is_internal(OsStr::new("agettalk_x")));
        assert!(!is_internal(OsStr::new("AGETTALK")));
        assert!(!is_internal(OsStr::new("PATH")));
    }
}
