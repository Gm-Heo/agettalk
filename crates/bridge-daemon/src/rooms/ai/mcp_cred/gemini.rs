//! Gemini CLI lanes (2026-12-11): the CLI has no launch option that adds an MCP server, so the
//! Bridge writes a **project** settings file into the lane's own room folder,
//! `<room folder>/.gemini/settings.json`, right before the spawn, and takes it out when the
//! session ends ([`Placed`]'s drop).
//!
//! Checked against the CLI's source (google-gemini/gemini-cli `main`, 2026-12-11; the CLI itself
//! is **not installed on this PC**, so the lane is **장치 검증 필요**):
//! - `mcpServers` is merged key by key across the settings files (`SHALLOW_MERGE`), so the
//!   owner's own servers stay; an `agettalk` entry here wins over one in the user file.
//! - String values are expanded from the environment (`$VAR`, `${VAR}`), so the file names
//!   `${AGETTALK_MCP_TOKEN}` and never holds the token.
//! - Project settings are read only in a **trusted** folder (folder trust is on by default):
//!   the owner trusts the room folders once (the AI root as a parent folder, or the CLI's own
//!   trust prompt in the lane); the Bridge does not trust a folder on the owner's behalf.
//! - Not the system-settings override (`GEMINI_CLI_SYSTEM_SETTINGS_PATH`): the CLI skips a
//!   system settings file that is not owned by root/Administrators with every folder above it
//!   (`isFileAndDirectorySecureSync`), which no file of the Bridge is; and it would hide the
//!   machine's own system settings and defaults.
//!
//! No update setting is written here (SEC-PROC-11, 2026-12-11): the keys that turn Gemini's
//! auto-update and its notice off could not be confirmed against this PC (no CLI, no source at
//! hand), and a key the CLI does not know may stop it with a settings error at its start. The
//! file is written only for lanes with MCP anyway. **장치 검증 필요** before adding one.
//!
//! Only a file the Bridge can tell is its own is ever replaced or removed: a `.gemini` that is
//! a link, or a `settings.json` with anything else in it (the owner's or the AI's), is left as
//! it is and the lane starts without the server (a warning in the log).

use std::collections::HashMap;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

use bridge_pty::env::MCP_TOKEN_NAME;

/// The CLI's project folder and file, below the lane's working folder.
pub const DIR: &str = ".gemini";
pub const FILE: &str = "settings.json";

/// A file bigger than this is never the Bridge's (ours is about 200 bytes).
const OURS_MAX: u64 = 4096;

/// The whole project settings file of a lane: the `agettalk` server at `url` (the listener's
/// checked `http://127.0.0.1:<port>/mcp`) with the token's variable **name** in its header.
pub fn project_settings(url: &str) -> Vec<u8> {
    let v = serde_json::json!({
        "mcpServers": {
            "agettalk": {
                "httpUrl": url,
                "headers": { "Authorization": format!("Bearer ${{{MCP_TOKEN_NAME}}}") },
            }
        }
    });
    let mut out = serde_json::to_vec_pretty(&v).unwrap_or_default();
    out.push(b'\n');
    out
}

/// `http://127.0.0.1:<1-5 digits>/mcp`, the only URL the Bridge ever writes.
fn bridge_url(url: &str) -> bool {
    url.strip_prefix("http://127.0.0.1:")
        .and_then(|r| r.strip_suffix("/mcp"))
        .is_some_and(|p| (1..=5).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
}

/// A file the Bridge wrote, for this or an earlier port (a session that did not end cleanly).
fn is_ours(bytes: &[u8]) -> bool {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return false;
    };
    let Some(url) = v
        .pointer("/mcpServers/agettalk/httpUrl")
        .and_then(serde_json::Value::as_str)
    else {
        return false;
    };
    bridge_url(url)
        && serde_json::from_slice::<serde_json::Value>(&project_settings(url)).ok() == Some(v)
}

/// Why the file was not placed. The lane starts without the server.
#[derive(Debug)]
pub enum NotPlaced {
    /// `.gemini` is not a plain folder, or `settings.json` is not the Bridge's.
    Foreign,
    Io(io::Error),
}

/// What the Bridge put in one folder; dropping it removes the file if it is still exactly the
/// one written, and the `.gemini` folder if the Bridge made it and it is empty. Never fails
/// loudly.
#[derive(Debug)]
struct Files {
    file: PathBuf,
    /// The `.gemini` folder, when the Bridge made it.
    made_dir: Option<PathBuf>,
    bytes: Vec<u8>,
}

impl Drop for Files {
    fn drop(&mut self) {
        if let Ok(Some(now)) = read_plain(&self.file)
            && now == self.bytes
        {
            let _ = fs::remove_file(&self.file);
        }
        if let Some(dir) = &self.made_dir {
            // Only an empty folder goes; anything put in it meanwhile stays.
            let _ = fs::remove_dir(dir);
        }
    }
}

/// The files placed, by path, with the sessions using each. The path is fixed by the CLI, so
/// every Gemini lane of one group room (one folder) shares it: the last session to end takes
/// it out, and a later lane never "replaces" a file an earlier one still uses. A leaf lock
/// (held over the small file's I/O only).
fn shared() -> MutexGuard<'static, HashMap<PathBuf, (usize, Files)>> {
    static SHARED: OnceLock<Mutex<HashMap<PathBuf, (usize, Files)>>> = OnceLock::new();
    SHARED
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// One session's use of a placed project settings file; the file goes with the last one
/// ([`Files`]).
#[derive(Debug)]
pub struct Placed {
    file: PathBuf,
}

impl Placed {
    pub fn path(&self) -> &Path {
        &self.file
    }
}

impl Drop for Placed {
    fn drop(&mut self) {
        let mut map = shared();
        if let Some((n, _)) = map.get_mut(&self.file) {
            *n -= 1;
            if *n == 0 {
                // Its `Files` drop takes the file out.
                map.remove(&self.file);
            }
        }
    }
}

fn plain_dir(p: &Path) -> io::Result<Option<bool>> {
    match fs::symlink_metadata(p) {
        Ok(m) => Ok(Some(m.file_type().is_dir() && !m.file_type().is_symlink())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// The file as it is, when it is a plain small file (`None`: there is none).
fn read_plain(p: &Path) -> Result<Option<Vec<u8>>, NotPlaced> {
    match fs::symlink_metadata(p) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(NotPlaced::Io(e)),
        Ok(m) if !m.file_type().is_file() || m.len() > OURS_MAX => Err(NotPlaced::Foreign),
        Ok(_) => fs::read(p).map(Some).map_err(NotPlaced::Io),
    }
}

/// `bytes` into `file`, new: never through a link or over a file that appeared meanwhile. A
/// half-written file is taken out again.
fn write_new(file: &Path, bytes: &[u8]) -> Result<(), NotPlaced> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(file)
        .map_err(NotPlaced::Io)?;
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(file);
        return Err(NotPlaced::Io(e));
    }
    Ok(())
}

/// Writes [`project_settings`] into `<cwd>/.gemini/settings.json` (`cwd`: the lane's folder,
/// held by the launcher). A stale file of the Bridge is replaced; anything else stops it. A
/// file another running session of the Bridge placed there is shared ([`shared`]): it is
/// counted, and written again only when it is gone or names another port (a listener started
/// again: the earlier sessions already read it at their start).
pub fn place(cwd: &Path, url: &str) -> Result<Placed, NotPlaced> {
    let dir = cwd.join(DIR);
    let file = dir.join(FILE);
    let want = project_settings(url);
    let mut map = shared();
    if let Some((n, files)) = map.get_mut(&file) {
        match plain_dir(&dir).map_err(NotPlaced::Io)? {
            Some(true) => {}
            _ => return Err(NotPlaced::Foreign),
        }
        match read_plain(&file)? {
            Some(now) if now == want => {}
            Some(now) if is_ours(&now) => {
                fs::remove_file(&file).map_err(NotPlaced::Io)?;
                write_new(&file, &want)?;
            }
            Some(_) => return Err(NotPlaced::Foreign),
            None => write_new(&file, &want)?,
        }
        files.bytes = want;
        *n += 1;
        return Ok(Placed { file });
    }
    let existed = match plain_dir(&dir).map_err(NotPlaced::Io)? {
        Some(true) => true,
        Some(false) => return Err(NotPlaced::Foreign),
        None => false,
    };
    // The owner's or the AI's own file: not ours to touch, then or on drop.
    let stale = match existed.then(|| read_plain(&file)).transpose()?.flatten() {
        None => false,
        Some(old) if is_ours(&old) => true,
        Some(_) => return Err(NotPlaced::Foreign),
    };
    let made_dir = if existed {
        None
    } else {
        // Not `create_dir_all`: the lane's folder itself must already be there.
        fs::create_dir(&dir).map_err(NotPlaced::Io)?;
        Some(dir)
    };
    let files = Files {
        file: file.clone(),
        made_dir,
        bytes: want,
    };
    // From here on a failure drops `files`, which undoes what was done.
    if stale {
        fs::remove_file(&files.file).map_err(NotPlaced::Io)?;
    }
    write_new(&files.file, &files.bytes)?;
    map.insert(file.clone(), (1, files));
    Ok(Placed { file })
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "http://127.0.0.1:47123/mcp";

    fn root() -> (bridge_storage::test_support::TestRoot, PathBuf) {
        // A private folder below `AGETTALK_TEST_ROOT`, deleted when the root is dropped.
        let t = bridge_storage::test_support::TestRoot::new();
        let lane = t.path().join("lane");
        fs::create_dir_all(&lane).unwrap();
        (t, lane)
    }

    #[test]
    fn the_settings_name_the_variable_never_a_token() {
        let bytes = project_settings(URL);
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"mcpServers": {"agettalk": {
                "httpUrl": URL,
                "headers": {"Authorization": "Bearer ${AGETTALK_MCP_TOKEN}"},
            }}})
        );
        assert!(is_ours(&bytes));
        assert!(is_ours(&project_settings("http://127.0.0.1:1/mcp")));
        // Anything more, or another URL, is someone else's.
        for other in [
            br#"{"mcpServers":{"agettalk":{"httpUrl":"http://127.0.0.1:47123/mcp","headers":{"Authorization":"Bearer ${AGETTALK_MCP_TOKEN}"}},"x":{"command":"y"}}}"#.as_slice(),
            br#"{"mcpServers":{"agettalk":{"httpUrl":"http://10.0.0.1:47123/mcp","headers":{"Authorization":"Bearer ${AGETTALK_MCP_TOKEN}"}}}}"#,
            br#"{"mcpServers":{"agettalk":{"httpUrl":"http://127.0.0.1:47123/mcp","headers":{"Authorization":"Bearer abc"}}}}"#,
            b"{}",
            b"not json",
        ] {
            assert!(!is_ours(other), "{}", String::from_utf8_lossy(other));
        }
    }

    #[test]
    fn placed_in_the_lane_folder_and_removed_with_its_folder() {
        let (_t, lane) = root();
        let p = place(&lane, URL).unwrap();
        let file = lane.join(DIR).join(FILE);
        assert_eq!(p.path(), file);
        assert_eq!(fs::read(&file).unwrap(), project_settings(URL));
        drop(p);
        assert!(!file.exists());
        assert!(!lane.join(DIR).exists(), "the folder the Bridge made goes");
        assert!(lane.exists());
    }

    #[test]
    fn a_stale_file_of_the_bridge_is_replaced_and_an_existing_folder_stays() {
        let (_t, lane) = root();
        let dir = lane.join(DIR);
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join(FILE), project_settings("http://127.0.0.1:1/mcp")).unwrap();
        let p = place(&lane, URL).unwrap();
        assert_eq!(fs::read(dir.join(FILE)).unwrap(), project_settings(URL));
        drop(p);
        assert!(!dir.join(FILE).exists());
        assert!(dir.is_dir(), "a folder that was there stays");
    }

    #[test]
    fn a_foreign_file_is_never_touched() {
        let (_t, lane) = root();
        let dir = lane.join(DIR);
        fs::create_dir(&dir).unwrap();
        let theirs = br#"{"mcpServers":{"mine":{"command":"x"}}}"#;
        fs::write(dir.join(FILE), theirs).unwrap();
        assert!(matches!(place(&lane, URL), Err(NotPlaced::Foreign)));
        assert_eq!(fs::read(dir.join(FILE)).unwrap(), theirs);

        // `.gemini` as a file: refused, left alone.
        let (_t2, lane2) = root();
        fs::write(lane2.join(DIR), b"x").unwrap();
        assert!(matches!(place(&lane2, URL), Err(NotPlaced::Foreign)));
        assert_eq!(fs::read(lane2.join(DIR)).unwrap(), b"x");
    }

    #[test]
    fn a_file_changed_during_the_session_stays_and_so_does_its_folder() {
        let (_t, lane) = root();
        let p = place(&lane, URL).unwrap();
        let file = lane.join(DIR).join(FILE);
        fs::write(&file, b"{\"edited\":true}").unwrap();
        drop(p);
        assert_eq!(fs::read(&file).unwrap(), b"{\"edited\":true}");
    }

    /// Two Gemini lanes of one room folder: the second shares the first's file (never
    /// "replaces" it), and only the last one to end takes it out.
    #[test]
    fn two_lanes_of_one_folder_share_the_file() {
        let (_t, lane) = root();
        let file = lane.join(DIR).join(FILE);
        let a = place(&lane, URL).unwrap();
        let b = place(&lane, URL).unwrap();
        assert_eq!(fs::read(&file).unwrap(), project_settings(URL));
        drop(a);
        assert_eq!(
            fs::read(&file).unwrap(),
            project_settings(URL),
            "B still uses it"
        );
        // A third after a listener restart: the file names the new port, still shared.
        let other = "http://127.0.0.1:1/mcp";
        let c = place(&lane, other).unwrap();
        assert_eq!(fs::read(&file).unwrap(), project_settings(other));
        drop(b);
        assert!(file.exists());
        drop(c);
        assert!(!file.exists() && !lane.join(DIR).exists());
        // A new session after all ended places it again.
        let d = place(&lane, URL).unwrap();
        assert!(file.exists());
        drop(d);
        assert!(!file.exists());
    }

    #[test]
    fn no_lane_folder_no_file() {
        let (_t, lane) = root();
        let gone = lane.join("missing");
        assert!(matches!(place(&gone, URL), Err(NotPlaced::Io(_))));
        assert!(!gone.exists());
    }
}
