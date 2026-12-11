//! The base environment of a child (docs/design/ai-cli-rooms.md 3.1, N3).
//!
//! The child gets nothing from the Bridge's own environment except this short list, plus what its
//! profile declares. `AGETTALK_*` and every other name are never passed on.
//!
//! **The one exception** (design `ai-talk-orchestration.md` §7, PROTOCOL §13.4, SEC-MCP-08):
//! [`McpEnv`], the Bridge-made `AGETTALK_MCP_URL` and `AGETTALK_MCP_TOKEN`. It never travels in
//! a `(name, value)` list: the names are fixed here, the caller gives only the two values (checked
//! for their exact shapes), and it reaches the spawn through its own field
//! (`SpawnOptions::mcp_env`). A profile or anything else that puts an `AGETTALK_*` name in the
//! environment list is still refused ([`is_internal`]).

use std::ffi::{OsStr, OsString};

/// The variable carrying the Bridge's MCP endpoint (only through [`McpEnv`]).
pub const MCP_URL_NAME: &str = "AGETTALK_MCP_URL";
/// The variable carrying a run token (only through [`McpEnv`]).
pub const MCP_TOKEN_NAME: &str = "AGETTALK_MCP_TOKEN";

/// The two Bridge-made MCP variables of one lane session. Not `Clone`, no `Display`; `Debug`
/// shows neither value. Its values are set on the child only (never argv, never a file, never a
/// log).
pub struct McpEnv {
    url: OsString,
    token: OsString,
}

impl McpEnv {
    /// `url` must be exactly `http://127.0.0.1:<port 1-65535>/mcp`; `token` exactly 43
    /// base64url characters (32 bytes, no padding). Anything else is `None`, so this can carry
    /// nothing but a loopback endpoint and a run token.
    pub fn new(url: &str, token: &str) -> Option<Self> {
        (is_mcp_url(url) && is_run_token(token)).then(|| Self {
            url: OsString::from(url),
            token: OsString::from(token),
        })
    }

    /// The `(name, value)` pairs to set on the child, after its checked environment.
    pub fn pairs(&self) -> [(&OsStr, &OsStr); 2] {
        [
            (OsStr::new(MCP_URL_NAME), self.url.as_os_str()),
            (OsStr::new(MCP_TOKEN_NAME), self.token.as_os_str()),
        ]
    }

    /// The token's bytes, for the session's output mask only (the reader replaces them before
    /// any output leaves the session). Crate-private: nothing outside the PTY layer reads it.
    pub(crate) fn token_bytes(&self) -> Option<Vec<u8>> {
        self.token.to_str().map(|s| s.as_bytes().to_vec())
    }
}

impl std::fmt::Debug for McpEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("McpEnv(<redacted>)")
    }
}

fn is_mcp_url(url: &str) -> bool {
    let Some(port) = url
        .strip_prefix("http://127.0.0.1:")
        .and_then(|r| r.strip_suffix("/mcp"))
    else {
        return false;
    };
    !port.is_empty()
        && port.len() <= 5
        && port.bytes().all(|b| b.is_ascii_digit())
        && !port.starts_with('0')
        && port.parse::<u16>().is_ok_and(|p| p != 0)
}

fn is_run_token(token: &str) -> bool {
    token.len() == 43
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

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

/// Set on every child, like `TERM`: Claude Code draws on the main screen (its classic renderer)
/// even when its own settings ask for the alternate screen (`"tui": "fullscreen"`). A full-screen
/// program on the alternate screen makes no output blocks at all (`assemble`, screen mode), so a
/// room or group lane would never show a reply. A fixed value that names nothing of the Bridge;
/// other programs ignore it, and a profile may still declare its own value.
pub const CLASSIC_SCREEN: (&str, &str) = ("CLAUDE_CODE_DISABLE_ALTERNATE_SCREEN", "1");

/// Set on every child, like [`CLASSIC_SCREEN`] (SEC-PROC-11, 2026-12-11): Claude Code never
/// updates itself in a room or lane (its auto-updater is off). A CLI's own update flow is not
/// the Bridge's to run on the owner's behalf: an update menu answered by a chat message's Enter
/// once ran a remote install script (Codex, see `THREAT_MODEL.md`). Only this name, not
/// `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC` (it turns off more than updates). Other programs
/// ignore it; a profile may still declare its own value (the owner's profile has the last word).
pub const NO_AUTOUPDATE: (&str, &str) = ("DISABLE_AUTOUPDATER", "1");

/// The base environment for this OS, read from the Bridge's environment, plus `TERM`,
/// [`CLASSIC_SCREEN`] and [`NO_AUTOUPDATE`].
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
    out.push((
        OsString::from(CLASSIC_SCREEN.0),
        OsString::from(CLASSIC_SCREEN.1),
    ));
    out.push((
        OsString::from(NO_AUTOUPDATE.0),
        OsString::from(NO_AUTOUPDATE.1),
    ));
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
        assert_eq!(names.len(), expected.len() + 3);
        for n in expected {
            assert!(names.iter().any(|x| x == n), "{n}");
        }
        assert!(env.iter().any(|(k, v)| k == "TERM" && v == TERM_VALUE));
        assert!(!names.iter().any(|n| n == "COLORTERM"));
        // Fixed, never read from the Bridge's environment (the lookup says `v-...` for all).
        assert!(
            env.iter()
                .any(|(k, v)| k == CLASSIC_SCREEN.0 && v == CLASSIC_SCREEN.1)
        );
        // So is the update switch (SEC-PROC-11).
        assert!(
            env.iter()
                .any(|(k, v)| k == NO_AUTOUPDATE.0 && v == NO_AUTOUPDATE.1)
        );
    }

    #[test]
    fn unset_names_are_left_out_and_internal_ones_never_pass() {
        let env = base_environment_from(|n| {
            (n == "PATH" || n.starts_with("AGETTALK_")).then(|| OsString::from("x"))
        });
        assert_eq!(env.len(), 4);
        assert!(env.iter().all(|(k, _)| k == "PATH"
            || k == "TERM"
            || k == CLASSIC_SCREEN.0
            || k == NO_AUTOUPDATE.0));
        assert!(is_internal(OsStr::new("AGETTALK_TOKEN")));
        assert!(is_internal(OsStr::new("agettalk_x")));
        assert!(!is_internal(OsStr::new("AGETTALK")));
        assert!(!is_internal(OsStr::new("PATH")));
    }

    const TOKEN: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ0123-_x";

    /// SEC-MCP-08: the exception carries exactly the two fixed names, only a loopback MCP URL
    /// and a run-token shape, and shows no value in `Debug`. Both names are still internal, so a
    /// `(name, value)` list (a profile) can never carry them.
    #[test]
    fn sec_mcp_08_env_exception_only() {
        assert_eq!(TOKEN.len(), 43);
        let m = McpEnv::new("http://127.0.0.1:47123/mcp", TOKEN).unwrap();
        let p = m.pairs();
        assert_eq!(
            p[0],
            (
                OsStr::new(MCP_URL_NAME),
                OsStr::new("http://127.0.0.1:47123/mcp")
            )
        );
        assert_eq!(p[1], (OsStr::new(MCP_TOKEN_NAME), OsStr::new(TOKEN)));
        assert!(is_internal(OsStr::new(MCP_URL_NAME)));
        assert!(is_internal(OsStr::new(MCP_TOKEN_NAME)));
        let shown = format!("{m:?}");
        assert!(
            !shown.contains(TOKEN) && !shown.contains("47123"),
            "{shown}"
        );

        for url in [
            "http://localhost:47123/mcp",
            "http://127.0.0.1:0/mcp",
            "http://127.0.0.1:065535/mcp",
            "http://127.0.0.1:70000/mcp",
            "http://127.0.0.1:/mcp",
            "http://127.0.0.1:47123/mcp/x",
            "https://127.0.0.1:47123/mcp",
            "http://10.0.0.1:47123/mcp",
            "http://127.0.0.1:4a/mcp",
        ] {
            assert!(McpEnv::new(url, TOKEN).is_none(), "{url}");
        }
        let long = format!("{TOKEN}A");
        for token in [
            "",
            &TOKEN[..42],
            long.as_str(),
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ0123-_=",
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ0123-_\0",
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ0123 _x",
        ] {
            assert!(
                McpEnv::new("http://127.0.0.1:47123/mcp", token).is_none(),
                "{token:?}"
            );
        }
        // The base list never yields them either, whatever the Bridge's environment holds.
        let env = base_environment_from(|_| Some(OsString::from("x")));
        assert!(env.iter().all(|(k, _)| !is_internal(k)));
    }
}
