//! Where the Bridge keeps its files, in one place for the daemon and the CLI (design
//! unix-bridge.md W16). Nothing here creates, opens or checks anything: the users of a path check
//! it themselves (the data directory, the record folder and the key file each have their own
//! walk from `/`).
//!
//! | | Windows | Linux | macOS |
//! |---|---|---|---|
//! | data directory | `%LOCALAPPDATA%\AGETTALK` | `$XDG_DATA_HOME/agettalk` (`~/.local/share/agettalk`) | `~/Library/Application Support/AGETTALK` |
//! | rollback records | `HKCU\Software\AGETTALK\Bridge\Rollback` (daemon `config::RECORD_ROOT`) | `$XDG_STATE_HOME/agettalk/rollback` (`~/.local/state/agettalk/rollback`) | `~/Library/Application Support/AGETTALK Guard/rollback` |
//! | key | DPAPI | `$XDG_STATE_HOME/agettalk/bridge-key` | the login Keychain |
//!
//! The records and the key are outside the data directory on purpose: a copy of the data directory
//! must not bring its own record back. An environment variable is used only if it is an absolute
//! path; one that is set but relative is refused, never skipped or joined to the current folder.
//! An empty one counts as unset (the XDG rule).

use std::ffi::OsString;
use std::path::PathBuf;

/// The default data directory, from the environment. `None` if it can't be known safely (see the
/// module text).
pub fn default_data_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        windows_data_dir(std::env::var_os("LOCALAPPDATA"))
    }
    #[cfg(target_os = "linux")]
    {
        linux_data_dir(std::env::var_os("XDG_DATA_HOME"), std::env::var_os("HOME")).ok()
    }
    #[cfg(target_os = "macos")]
    {
        macos_dir(std::env::var_os("HOME"), "AGETTALK").ok()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

/// `%LOCALAPPDATA%\AGETTALK`, if the variable is an absolute path.
pub fn windows_data_dir(local_app_data: Option<OsString>) -> Option<PathBuf> {
    let base = PathBuf::from(local_app_data?);
    base.is_absolute().then(|| base.join("AGETTALK"))
}

/// Linux and macOS: the folder for the rollback records and (Linux) the key file, outside the data
/// directory.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn state_dir() -> Result<PathBuf, &'static str> {
    #[cfg(target_os = "linux")]
    {
        linux_state_dir(std::env::var_os("XDG_STATE_HOME"), std::env::var_os("HOME"))
    }
    #[cfg(target_os = "macos")]
    {
        macos_dir(std::env::var_os("HOME"), "AGETTALK Guard")
    }
}

/// Linux and macOS: the folder above all rollback records, `<state dir>/rollback`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn default_record_root() -> Result<PathBuf, &'static str> {
    Ok(state_dir()?.join("rollback"))
}

/// Linux: the passphrase-locked key file that `agettalk-bridge init-key` makes (design 2.1).
#[cfg(target_os = "linux")]
pub fn default_key_file() -> Result<PathBuf, &'static str> {
    Ok(state_dir()?.join("bridge-key"))
}

/// An XDG base folder: `var` if it is set and not empty (it must be absolute), else
/// `$HOME/<fallback>`.
pub fn xdg_dir(
    var: Option<OsString>,
    name: &'static str,
    home: Option<OsString>,
    fallback: &str,
) -> Result<PathBuf, &'static str> {
    match var.filter(|v| !v.is_empty()) {
        Some(v) => {
            let p = PathBuf::from(v);
            if p.is_absolute() { Ok(p) } else { Err(name) }
        }
        None => Ok(home_dir(home)?.join(fallback)),
    }
}

fn home_dir(home: Option<OsString>) -> Result<PathBuf, &'static str> {
    let home = PathBuf::from(home.filter(|v| !v.is_empty()).ok_or("HOME is not set")?);
    if home.is_absolute() {
        Ok(home)
    } else {
        Err("HOME is not an absolute path")
    }
}

/// `$XDG_DATA_HOME/agettalk`, or `$HOME/.local/share/agettalk`.
pub fn linux_data_dir(
    data_home: Option<OsString>,
    home: Option<OsString>,
) -> Result<PathBuf, &'static str> {
    let base = xdg_dir(
        data_home,
        "XDG_DATA_HOME is set but is not an absolute path",
        home,
        ".local/share",
    )?;
    Ok(base.join("agettalk"))
}

/// `$XDG_STATE_HOME/agettalk`, or `$HOME/.local/state/agettalk`.
pub fn linux_state_dir(
    state_home: Option<OsString>,
    home: Option<OsString>,
) -> Result<PathBuf, &'static str> {
    let base = xdg_dir(
        state_home,
        "XDG_STATE_HOME is set but is not an absolute path",
        home,
        ".local/state",
    )?;
    Ok(base.join("agettalk"))
}

/// `$HOME/Library/Application Support/<name>`.
pub fn macos_dir(home: Option<OsString>, name: &str) -> Result<PathBuf, &'static str> {
    Ok(home_dir(home)?
        .join("Library/Application Support")
        .join(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(s: &str) -> Option<OsString> {
        Some(s.into())
    }

    /// R3 of the design: the Windows place is the one it always was.
    #[test]
    fn windows_keeps_local_app_data() {
        let base = if cfg!(windows) {
            r"C:\Users\me\AppData\Local"
        } else {
            "/c/Users/me/AppData/Local"
        };
        assert_eq!(
            windows_data_dir(os(base)),
            Some(PathBuf::from(base).join("AGETTALK"))
        );
        assert_eq!(windows_data_dir(os("relative")), None);
        assert_eq!(windows_data_dir(None), None);
        #[cfg(windows)]
        assert_eq!(
            default_data_dir(),
            windows_data_dir(std::env::var_os("LOCALAPPDATA"))
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn xdg_folders_or_their_defaults() {
        assert_eq!(
            linux_data_dir(os("/data"), os("/home/me")),
            Ok(PathBuf::from("/data/agettalk"))
        );
        for unset in [None, os("")] {
            assert_eq!(
                linux_data_dir(unset.clone(), os("/home/me")),
                Ok(PathBuf::from("/home/me/.local/share/agettalk"))
            );
            assert_eq!(
                linux_state_dir(unset, os("/home/me")),
                Ok(PathBuf::from("/home/me/.local/state/agettalk"))
            );
        }
        assert_eq!(
            linux_state_dir(os("/var/state"), os("/home/me")),
            Ok(PathBuf::from("/var/state/agettalk"))
        );
        assert_eq!(
            macos_dir(os("/Users/me"), "AGETTALK Guard"),
            Ok(PathBuf::from(
                "/Users/me/Library/Application Support/AGETTALK Guard"
            ))
        );
    }

    /// A relative value would depend on the current folder: refused, never skipped or joined.
    #[cfg(not(windows))]
    #[test]
    fn relative_or_missing_values_are_refused() {
        for (var, home) in [
            (os("state"), os("/home/me")),
            (os("./state"), os("/home/me")),
            (None, os("home/me")),
            (None, None),
            (os(""), os("")),
        ] {
            assert!(linux_state_dir(var.clone(), home.clone()).is_err());
            assert!(linux_data_dir(var, home.clone()).is_err());
            if home
                .as_deref()
                .is_none_or(|h| h.is_empty() || h == "home/me")
            {
                assert!(macos_dir(home, "AGETTALK").is_err());
            }
        }
    }

    /// The records and the key are never inside the data directory.
    #[cfg(not(windows))]
    #[test]
    fn records_and_key_are_outside_the_data_directory() {
        let home = os("/home/me");
        let data = linux_data_dir(None, home.clone()).unwrap();
        let state = linux_state_dir(None, home.clone()).unwrap();
        assert!(!state.starts_with(&data) && !data.starts_with(&state));
        let data = macos_dir(home.clone(), "AGETTALK").unwrap();
        let state = macos_dir(home, "AGETTALK Guard").unwrap();
        assert!(!state.starts_with(&data) && !data.starts_with(&state));
    }
}
