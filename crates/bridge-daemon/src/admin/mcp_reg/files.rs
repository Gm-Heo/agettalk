//! The file side of CLI registration (design ai-talk-orchestration.md §9, SEC-REG-03, -07).
//!
//! * A CLI's config file is only ever a file **below the home folder**, reached through real
//!   folders: a link or reparse point anywhere below the home folder, something that is not a
//!   file, or a file over 4 MiB is refused before a byte of it is read ([`FileRefusal`]).
//! * It is read through one open handle (on Windows opened without following a reparse point
//!   and sharing read only, so nobody writes it while it is read).
//! * It is written as a temporary file in the same folder, flushed ([`stage_target`]), and only
//!   then — after the caller compared the file once more — renamed over the old one
//!   ([`Staged::commit`]; `std::fs::rename`: `MoveFileExW(MOVEFILE_REPLACE_EXISTING)` on
//!   Windows, `rename(2)` elsewhere), so a reader sees the old or the new file, never a part.
//! * Backups go to `<data dir>/mcp-backups/` (private to the owner like the data folder: on
//!   Windows it inherits the data folder's protected DACL and is checked with
//!   `bridge_storage::private_dir_problem`; elsewhere it is `0700`, files `0600`). Each is named
//!   `<adapter>-<unix ms>-<12 hex>.bak`, which holds no secret and no path (the millisecond is
//!   unique per backup, so the IDs sort in write order); [`MAX_BACKUP_GENERATIONS`] per adapter
//!   are kept, and any older one a stored record still names.
//!
//! Nothing here runs anything, and no error carries file content.
//!
//! Accepted (THREAT_MODEL T79): the folders below home are checked by path and then used by
//! path, so on Windows a folder swapped for a junction between the check and the rename could
//! send the write elsewhere. Doing that needs write access to the owner's home, i.e. the
//! owner's own rights.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use bridge_rooms::mcp_reg::{AdapterId, MAX_BACKUP_GENERATIONS, scan::MAX_CONFIG_BYTES};

/// Why a config file is not used. Nothing was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FileRefusal {
    /// A symbolic link, junction or other reparse point (the file or a folder below home).
    Link,
    /// Not a regular file (or a folder on the way is not a folder), or not below home.
    NotFile,
    /// Over [`MAX_CONFIG_BYTES`].
    TooLarge,
    /// It could not be opened or read.
    Unreadable,
}

#[cfg(windows)]
fn is_link(m: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    m.file_type().is_symlink() || m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_link(m: &fs::Metadata) -> bool {
    m.file_type().is_symlink()
}

/// Every folder from below `home` down to `path`'s parent is a real folder (missing ones are
/// fine: nothing is there to follow). `path` must be below `home` with no `..`.
fn check_parents(home: &Path, path: &Path) -> Result<(), FileRefusal> {
    let rel = path.strip_prefix(home).map_err(|_| FileRefusal::NotFile)?;
    let mut parts: Vec<Component<'_>> = rel.components().collect();
    if parts.is_empty() || parts.iter().any(|c| !matches!(c, Component::Normal(_))) {
        return Err(FileRefusal::NotFile);
    }
    parts.pop();
    let mut dir = home.to_path_buf();
    for c in parts {
        dir.push(c);
        match fs::symlink_metadata(&dir) {
            Ok(m) if is_link(&m) => return Err(FileRefusal::Link),
            Ok(m) if !m.is_dir() => return Err(FileRefusal::NotFile),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(FileRefusal::Unreadable),
        }
    }
    Ok(())
}

/// What is at `path` now, without following it. `Ok(None)`: nothing.
fn target_meta(path: &Path) -> Result<Option<fs::Metadata>, FileRefusal> {
    match fs::symlink_metadata(path) {
        Ok(m) if is_link(&m) => Err(FileRefusal::Link),
        Ok(m) if !m.is_file() => Err(FileRefusal::NotFile),
        Ok(m) if m.len() > MAX_CONFIG_BYTES as u64 => Err(FileRefusal::TooLarge),
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(FileRefusal::Unreadable),
    }
}

#[cfg(windows)]
fn open_no_follow(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 0x1;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

/// `O_NOFOLLOW | O_NONBLOCK`: a link swapped in after the look is refused (`ELOOP`) instead of
/// followed, and a FIFO can't make the open wait (it is then refused as not a file).
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn open_no_follow(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .custom_flags(open_flags::NOFOLLOW | open_flags::NONBLOCK)
        .open(path)
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn open_no_follow(path: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).open(path)
}

/// `open(2)` flags, written out as in `rooms::ai::launch::open_flags` (the crate has no `libc`;
/// that module stops the build on a Linux target whose values are not written out).
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod open_flags {
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    pub(super) const NOFOLLOW: i32 = 0o100000;
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    pub(super) const NOFOLLOW: i32 = 0o400000;
    #[cfg(target_os = "linux")]
    pub(super) const NONBLOCK: i32 = 0o4000;
    #[cfg(target_os = "macos")]
    pub(super) const NOFOLLOW: i32 = 0x0100;
    #[cfg(target_os = "macos")]
    pub(super) const NONBLOCK: i32 = 0x0004;
}

/// The same file as `before` (Unix: the name was not swapped for a link between the check and
/// the open). On Windows the handle was opened without following a reparse point.
#[cfg(unix)]
fn same_file(before: &fs::Metadata, after: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    before.dev() == after.dev() && before.ino() == after.ino()
}

#[cfg(not(unix))]
fn same_file(_: &fs::Metadata, _: &fs::Metadata) -> bool {
    true
}

/// Read a CLI config file below `home`. `Ok(None)`: it does not exist.
pub(crate) fn read_target(home: &Path, path: &Path) -> Result<Option<Vec<u8>>, FileRefusal> {
    check_parents(home, path)?;
    let Some(before) = target_meta(path)? else {
        return Ok(None);
    };
    let file = match open_no_follow(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(FileRefusal::Unreadable),
    };
    let held = file.metadata().map_err(|_| FileRefusal::Unreadable)?;
    if is_link(&held) || !same_file(&before, &held) {
        return Err(FileRefusal::Link);
    }
    if !held.is_file() {
        return Err(FileRefusal::NotFile);
    }
    if held.len() > MAX_CONFIG_BYTES as u64 {
        return Err(FileRefusal::TooLarge);
    }
    let mut bytes = Vec::with_capacity(usize::try_from(held.len()).unwrap_or(0));
    file.take(MAX_CONFIG_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| FileRefusal::Unreadable)?;
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(FileRefusal::TooLarge);
    }
    Ok(Some(bytes))
}

fn random_hex<const N: usize>() -> io::Result<String> {
    let bytes = bridge_security::rng::random_bytes::<N>()
        .map_err(|_| io::Error::other("the OS RNG failed"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Write `bytes` to `path` below `home` as a whole: [`stage_target`], then [`Staged::commit`].
pub(crate) fn write_target(home: &Path, path: &Path, bytes: &[u8]) -> Result<(), WriteError> {
    stage_target(home, path, bytes)?.commit()
}

/// New bytes for a config file, written and flushed to a temporary file next to it, not in
/// place yet. Dropped without [`Self::commit`]: the temporary file is removed.
#[derive(Debug)]
pub(crate) struct Staged {
    home: PathBuf,
    path: PathBuf,
    tmp: PathBuf,
    committed: bool,
}

impl Staged {
    /// Rename the temporary file over the target (nothing slow before it: the folders on the
    /// way are checked again, no file is read). `Err`: the old file is still there.
    pub(crate) fn commit(mut self) -> Result<(), WriteError> {
        check_parents(&self.home, &self.path).map_err(WriteError::Refused)?;
        fs::rename(&self.tmp, &self.path).map_err(|_| WriteError::Io)?;
        self.committed = true;
        if let Some(parent) = self.path.parent() {
            sync_dir(parent);
        }
        Ok(())
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.tmp);
        }
    }
}

/// The first half of a write: `bytes` in a new temporary file in `path`'s folder, written and
/// flushed (`fsync`). A missing folder below home is created (one CLI's own folder, like
/// `~/.codex`). Refused if `path` or a folder on the way is a link.
pub(crate) fn stage_target(home: &Path, path: &Path, bytes: &[u8]) -> Result<Staged, WriteError> {
    check_parents(home, path).map_err(WriteError::Refused)?;
    let parent = path
        .parent()
        .ok_or(WriteError::Refused(FileRefusal::NotFile))?;
    if !parent.exists() {
        fs::create_dir_all(parent).map_err(|_| WriteError::Io)?;
        check_parents(home, path).map_err(WriteError::Refused)?;
    }
    let old = match fs::symlink_metadata(path) {
        Ok(m) if is_link(&m) => return Err(WriteError::Refused(FileRefusal::Link)),
        Ok(m) if !m.is_file() => return Err(WriteError::Refused(FileRefusal::NotFile)),
        Ok(m) => Some(m),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(_) => return Err(WriteError::Io),
    };
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(WriteError::Refused(FileRefusal::NotFile))?;
    let tmp = parent.join(format!(
        ".{name}.agettalk-{}.tmp",
        random_hex::<6>().map_err(|_| WriteError::Io)?
    ));
    let mut f = new_file(&tmp, old.as_ref()).map_err(|_| WriteError::Io)?;
    // From here on the guard removes the temporary file on any refusal.
    let staged = Staged {
        home: home.to_path_buf(),
        path: path.to_path_buf(),
        tmp,
        committed: false,
    };
    let written = f.write_all(bytes).and_then(|()| f.sync_all());
    // Closed before the guard may delete it (Windows can't delete an open file).
    drop(f);
    written.map_err(|_| WriteError::Io)?;
    Ok(staged)
}

/// Delete `path` below `home` (a restore to "there was no file"). Refused for a link.
pub(crate) fn remove_target(home: &Path, path: &Path) -> Result<(), WriteError> {
    check_parents(home, path).map_err(WriteError::Refused)?;
    match target_meta(path) {
        Ok(None) => Ok(()),
        Ok(Some(_)) | Err(FileRefusal::TooLarge) => {
            fs::remove_file(path).map_err(|_| WriteError::Io)?;
            if let Some(parent) = path.parent() {
                sync_dir(parent);
            }
            Ok(())
        }
        Err(r) => Err(WriteError::Refused(r)),
    }
}

/// A write did not happen (or not as a whole: the old file is still there).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteError {
    Refused(FileRefusal),
    Io,
}

/// The temporary file: new (never an existing name), with the old file's permission bits on
/// Unix (`0600` for a new one); on Windows it inherits the folder's DACL like a new file of the
/// CLI's would.
#[cfg(unix)]
fn new_file(path: &Path, old: Option<&fs::Metadata>) -> io::Result<File> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mode = old.map_or(0o600, |m| m.permissions().mode() & 0o777);
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
}

#[cfg(not(unix))]
fn new_file(path: &Path, _old: Option<&fs::Metadata>) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

#[cfg(unix)]
fn sync_dir(dir: &Path) {
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_dir(_: &Path) {}

// ------------------------------------------------------------------ backups

/// The first bytes of a backup file, then one byte: 0 = there was no file, 1 = its bytes follow.
const BACKUP_MAGIC: &[u8; 8] = b"AGTMCPB1";

/// `<data dir>/mcp-backups/`.
#[derive(Debug, Clone)]
pub(crate) struct Backups {
    dir: PathBuf,
}

/// `<adapter>-<unix ms>-<12 hex>`, the form `bridge_admin::proto::McpBackupId` accepts.
pub(crate) fn backup_id_ok(id: &str, adapter: AdapterId) -> bool {
    let Some(rest) = id
        .strip_prefix(adapter.as_str())
        .and_then(|r| r.strip_prefix('-'))
    else {
        return false;
    };
    let Some((ms, hex)) = rest.split_once('-') else {
        return false;
    };
    (1..=20).contains(&ms.len())
        && ms.bytes().all(|b| b.is_ascii_digit())
        && hex.len() == 12
        && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn backup_ms(id: &str) -> u64 {
    id.split('-')
        .nth(1)
        .and_then(|ms| ms.parse().ok())
        .unwrap_or(0)
}

/// The last millisecond used in a backup ID by this process.
static LAST_BACKUP_MS: Mutex<u64> = Mutex::new(0);

/// The millisecond of a new backup ID: `now_ms`, but always after `floor` and after every ID
/// this process made before (a counter when the clock gives the same millisecond twice, or
/// goes back). So the IDs of one adapter are in the order they were written ([`Backups::list`]
/// sorts by it), never by their random part.
fn next_backup_ms(now_ms: u64, floor: u64) -> u64 {
    let mut last = LAST_BACKUP_MS.lock().unwrap_or_else(|p| p.into_inner());
    let ms = now_ms.max(floor).max(last.saturating_add(1));
    *last = ms;
    ms
}

impl Backups {
    /// The backup folder, created private if it is not there.
    pub(crate) fn open(data_dir: &Path) -> io::Result<Self> {
        let dir = data_dir.join("mcp-backups");
        private_dir(&dir)?;
        Ok(Self { dir })
    }

    fn path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.bak"))
    }

    /// Keep `before` (`None`: there was no file) as a new backup of `adapter`. Returns its ID,
    /// which sorts after every earlier backup of `adapter` ([`next_backup_ms`]).
    pub(crate) fn write(
        &self,
        adapter: AdapterId,
        before: Option<&[u8]>,
        now_ms: u64,
    ) -> io::Result<String> {
        let floor = self
            .list(adapter)
            .last()
            .map_or(0, |id| backup_ms(id).saturating_add(1));
        let ms = next_backup_ms(now_ms, floor);
        let id = format!("{}-{ms}-{}", adapter.as_str(), random_hex::<6>()?);
        let path = self.path(&id);
        let result = (|| -> io::Result<()> {
            let mut f = backup_file(&path)?;
            f.write_all(BACKUP_MAGIC)?;
            match before {
                None => f.write_all(&[0])?,
                Some(b) => {
                    f.write_all(&[1])?;
                    f.write_all(b)?;
                }
            }
            f.sync_all()
        })();
        if let Err(e) = result {
            let _ = fs::remove_file(&path);
            return Err(e);
        }
        sync_dir(&self.dir);
        Ok(id)
    }

    /// What backup `id` holds: `Ok(None)` = there was no file.
    pub(crate) fn read(&self, id: &str) -> io::Result<Option<Vec<u8>>> {
        let path = self.path(id);
        let m = fs::symlink_metadata(&path)?;
        if is_link(&m) || !m.is_file() {
            return Err(io::Error::other("a backup is not a file"));
        }
        let mut bytes = Vec::new();
        open_no_follow(&path)?
            .take(MAX_CONFIG_BYTES as u64 + 10)
            .read_to_end(&mut bytes)?;
        let body = bytes
            .strip_prefix(BACKUP_MAGIC.as_slice())
            .ok_or_else(|| io::Error::other("not a backup"))?;
        match body.split_first() {
            Some((0, [])) => Ok(None),
            Some((1, rest)) if rest.len() <= MAX_CONFIG_BYTES => Ok(Some(rest.to_vec())),
            _ => Err(io::Error::other("not a backup")),
        }
    }

    /// The backups of `adapter`, oldest first.
    pub(crate) fn list(&self, adapter: AdapterId) -> Vec<String> {
        let mut ids: Vec<String> = fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                let id = name.strip_suffix(".bak")?;
                backup_id_ok(id, adapter).then(|| id.to_owned())
            })
            .collect();
        ids.sort_by(|a, b| backup_ms(a).cmp(&backup_ms(b)).then_with(|| a.cmp(b)));
        ids
    }

    /// The newest [`MAX_BACKUP_GENERATIONS`] of `adapter`, oldest first: the ones a record
    /// names, and [`Self::prune_to`] keeps. Nothing is deleted.
    pub(crate) fn newest(&self, adapter: AdapterId) -> Vec<String> {
        let mut ids = self.list(adapter);
        let extra = ids.len().saturating_sub(MAX_BACKUP_GENERATIONS);
        ids.drain(..extra);
        ids
    }

    /// Once the record naming `kept` ([`Self::newest`]) is stored: delete the backups of
    /// `adapter` older than the newest of `kept` that are not in it (best effort). One written
    /// after `kept` was taken (another command) is never touched, nor one in `named`: every
    /// backup ID any stored record names (backups are per adapter, records per agent, and
    /// another agent of the same CLI may still name an older one as the one to restore).
    pub(crate) fn prune_to(&self, adapter: AdapterId, kept: &[String], named: &BTreeSet<String>) {
        let Some(newest) = kept.last() else {
            return;
        };
        for id in self.list(adapter) {
            if id == *newest {
                break;
            }
            if !kept.contains(&id) && !named.contains(&id) {
                let _ = fs::remove_file(self.path(&id));
            }
        }
    }

    /// Delete one backup (best effort; a write that was not recorded).
    pub(crate) fn discard(&self, id: &str) {
        let _ = fs::remove_file(self.path(id));
    }
}

#[cfg(unix)]
fn backup_file(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn backup_file(path: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

fn not_private(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, what.to_owned())
}

#[cfg(unix)]
fn private_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let m = fs::symlink_metadata(dir)?;
    if !m.file_type().is_dir() {
        return Err(not_private(
            "the backup folder is not a folder (or is a link)",
        ));
    }
    if m.mode() & 0o077 != 0 {
        return Err(not_private("other users can open the backup folder"));
    }
    Ok(())
}

/// Created inside the data folder, whose protected DACL it inherits; then checked like the data
/// folder itself (an existing folder open to another account is not used).
#[cfg(windows)]
fn private_dir(dir: &Path) -> io::Result<()> {
    match fs::create_dir(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let m = fs::symlink_metadata(dir)?;
    if !m.is_dir() || is_link(&m) {
        return Err(not_private(
            "the backup folder is not a folder (or is a link)",
        ));
    }
    if let Some(why) = bridge_storage::private_dir_problem(dir)? {
        return Err(not_private(&format!(
            "other accounts can open the backup folder ({why})"
        )));
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn private_dir(_: &Path) -> io::Result<()> {
    Err(not_private("no private folders on this platform"))
}
