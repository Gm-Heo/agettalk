//! Identity of an AI room executable right before and right after it is started
//! (docs/design/ai-cli-rooms.md §3.5, N1, N2; threats T43-T45; SEC-PROF-02..06, 10).
//!
//! Pure I/O: this module opens, hashes and compares. It decides nothing about profiles. Which
//! mismatch needs the PC owner's approval again, what is audited and when a child is killed is
//! the caller's policy (bridge-rooms `exec_profile`, the daemon). Every error fails closed: the
//! caller must not start the process, or must kill it before writing a single byte of input.
//!
//! The order a caller follows (design §3.5):
//! 1. [`open_and_hash`] the executable with the approved [`ExeSnapshot`], and [`open_entry_file`]
//!    every approved entry file. Each returns a [`HeldExe`] that keeps the file open.
//! 2. [`HeldDir::open_cwd`] the chosen working folder.
//! 3. Spawn **[`HeldExe::canonical_path`]**, never the requested path or a bare name, with the
//!    folder of [`HeldDir::canonical_path`] as working directory. Keep the child's process handle
//!    (Windows) or leave it unreaped (Unix) until step 4 is done, so its process ID cannot be
//!    reused.
//! 4. [`verify_running`] with the child's process ID, before any input is written.
//! 5. Drop the handles.
//!
//! What the held handles do:
//! - **Windows**: the executable and entry files are opened with `FILE_SHARE_READ` only, so while
//!   they are held nobody can write to, delete or rename them (N2: `claude.exe` cannot vanish so
//!   that a `claude.cmd` next to it is found through `PATHEXT`). The folder is opened with
//!   `FILE_FLAG_BACKUP_SEMANTICS` and without `FILE_SHARE_DELETE`, so it cannot be deleted or
//!   renamed (N1: a missing folder must not turn into a start in the user's home folder).
//! - **Unix**: the file is opened with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` below its parent
//!   folder, which is reached from `/` one name at a time without following a link
//!   ([`crate::dir::Dir::open_checked`]: every folder on the way is owned by root or the current
//!   user and only a root-owned sticky folder may be writable by others). The file must not be
//!   setuid or setgid, must be owned by the current user or root and must not be writable by
//!   group or others; its parent folder likewise (no sticky exception there). Unix cannot forbid
//!   other openers, so a short window stays between the hash and `execve` (T43 residual); the
//!   check after the start covers a replaced file, and [`verify_running`] also refuses when the
//!   held file was changed in place (size or change time) since it was hashed. The change time
//!   is a coarse clock, so a change inside the same tick is not seen; the only writers are the
//!   owner and root, and size and hash are checked separately.
//!
//! Before anything is opened on Windows, `\\.\` paths, `\\?\` paths that are not `\\?\X:\` and
//! device names (`CON`, `NUL`, `COM1`, ...) as a component are refused (small copy of the S1
//! string rule; this crate does not depend on bridge-rooms).
//!
//! The check after the start ([`verify_running`]):
//! - **Windows**: `QueryFullProcessImageNameW` gives the image path; the file ID of that path
//!   must be the held file's. **The working folder of another process cannot be read on
//!   Windows**: the held folder handle (no delete sharing) stands in for it (T45 residual).
//! - **Linux**: `stat` of `/proc/<pid>/exe` and `/proc/<pid>/cwd` (device and inode).
//! - **macOS** (**macOS 미검증**: written and type-checked only, never run on a Mac):
//!   `proc_pidpath` then `stat` of that path, and `proc_pidinfo(PROC_PIDVNODEPATHINFO)` for the
//!   working folder.
//!
//! Paths: a canonical path is the one this module reports ([`ExeSnapshot::canonical_path`],
//! [`HeldDir::canonical_path`]). Windows: `GetFinalPathNameByHandleW(FILE_NAME_NORMALIZED |
//! VOLUME_NAME_DOS)` on the open handle, i.e. the `\\?\X:\…` form with the on-disk spelling,
//! like `std::fs::canonicalize`. Unix: `realpath`. Comparisons are exact (no case folding), so
//! approved values must come from this module ([`measure`], [`HeldDir::open`]).
//!
//! Not this module's job: the `.exe`-only rule and the refusal of `.cmd/.bat/.ps1/.vbs/.lnk` and
//! paths without an extension (N2, SEC-PROF-05) are S1 policy in bridge-rooms `exec_profile`.
//! A caller must hand over the exact, absolute path of an approved `.exe`; this module never
//! searches `PATH` or tries `PATHEXT` extensions, and a path without the file is an error. Nor
//! does it judge Windows ACLs.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as platform;
// `pub(crate)`: `chat_root` reuses the device-path rule and the file ID of a handle.
#[cfg(windows)]
pub(crate) mod windows;
#[cfg(windows)]
use windows as platform;

/// How long [`verify_running`] waits for a child to show its new image. A freshly forked Unix
/// child still shows the Bridge's own executable until `execve`; the start functions of `std`
/// and portable-pty return after `execve`, so the wait is normally zero.
pub const VERIFY_TIMEOUT: Duration = Duration::from_secs(2);
const VERIFY_POLL: Duration = Duration::from_millis(5);
const HASH_CHUNK: usize = 64 * 1024;

/// Identity of a file system object, as design §3.1 `fileId` (same shape as bridge-rooms
/// `exec_profile::FileId`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FileId {
    /// Volume serial number and 128-bit file ID (`FILE_ID_INFO`).
    Windows {
        volume_serial: u64,
        file_id: [u8; 16],
    },
    /// Device and inode.
    Unix { dev: u64, ino: u64 },
}

/// What an open executable or entry file was measured to be. The approved values of a profile
/// have this shape; [`measure`] produces them at registration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExeSnapshot {
    pub canonical_path: PathBuf,
    pub file_id: FileId,
    pub size: u64,
    /// SHA-256 of the content, read from the open handle.
    pub sha256: [u8; 32],
}

/// Why an identity check refused. Each mismatch has its own kind (path, file ID, size, hash,
/// mode, owner, folder, running image, time-out). Values that were found are included so the PC
/// can show old and new; nothing here is secret.
#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("not an absolute path")]
    NotAbsolute,
    #[error("not a regular file")]
    NotAFile,
    #[error("not a directory")]
    NotADirectory,
    /// Unix: a symbolic link appeared on the canonical path while it was being walked.
    #[error("symbolic link on the canonical path: {}", at.display())]
    Link { at: PathBuf },
    /// The canonical path is not the approved one (a link now points elsewhere, the file moved,
    /// or the approved path was not canonical).
    #[error("canonical path differs from the approved one: {}", found.display())]
    PathMismatch { found: PathBuf },
    /// Another file is at the approved path (replaced, or copied back).
    #[error("file identity differs from the approved one")]
    FileIdMismatch { found: FileId },
    /// The file system gave no usable file ID (all zero or all one bits).
    #[error("the file system reports no usable file identity")]
    FileIdUnavailable,
    #[error("size differs from the approved one: {found}")]
    SizeMismatch { found: u64 },
    #[error("SHA-256 differs from the approved one")]
    HashMismatch { found: [u8; 32] },
    /// Unix: the held file changed (size or change time) while it was hashed or since.
    #[error("the file changed while it was held")]
    ChangedWhileHeld,
    /// Unix: the file is setuid or setgid.
    #[error("setuid or setgid file (mode {mode:o})")]
    SetId { mode: u32 },
    /// Unix: the file or a folder above it may be written by group or others.
    #[error("writable by group or others (mode {mode:o}): {}", at.display())]
    Mode { at: PathBuf, mode: u32 },
    /// Unix: the file or a folder above it is owned by neither the current user nor root.
    #[error("owned by uid {uid}: {}", at.display())]
    Owner { at: PathBuf, uid: u32 },
    /// The working folder's canonical path is not the approved one.
    #[error("working folder differs from the approved one: {}", found.display())]
    CwdMismatch { found: PathBuf },
    /// The started process runs another file than the held one.
    #[error("the started process runs another file")]
    ImageMismatch { found: FileId },
    /// Linux, macOS: the started process has another working folder than the held one.
    #[error("the started process has another working folder")]
    RunningCwdMismatch { found: FileId },
    /// The started process did not show its new image within [`VERIFY_TIMEOUT`].
    #[error("timed out waiting for the started process")]
    Timeout,
    #[error("{0}")]
    Io(#[from] io::Error),
}

/// An executable or entry file held open after it was checked and hashed. While it lives,
/// Windows refuses every write, delete and rename of the file. Closed on drop; never inherited
/// by a child process.
#[derive(Debug)]
pub struct HeldExe {
    snapshot: ExeSnapshot,
    file: File,
    stamp: platform::Stamp,
}

impl HeldExe {
    /// What was measured on the open handle.
    pub fn snapshot(&self) -> &ExeSnapshot {
        &self.snapshot
    }

    /// The path to spawn: the canonical path of the held file.
    pub fn canonical_path(&self) -> &Path {
        &self.snapshot.canonical_path
    }
}

/// A working folder held open. While it lives, Windows refuses deleting or renaming it. Closed
/// on drop; never inherited by a child process.
#[derive(Debug)]
pub struct HeldDir {
    canonical_path: PathBuf,
    file_id: FileId,
    _handle: platform::DirHandle,
}

impl HeldDir {
    /// Open the folder at the absolute `path` and measure it, without an approved value to
    /// compare with: for registering a `cwdChoices` entry. Its [`HeldDir::canonical_path`] is
    /// the value to store.
    pub fn open(path: &Path) -> Result<HeldDir, IdentityError> {
        open_dir(path, None)
    }

    /// Open the approved working folder `canonical` before a start. Refuses a folder that does
    /// not exist (SEC-PROF-10: never a silent start in the home folder), is not a folder, or
    /// whose canonical path is not exactly `canonical` ([`IdentityError::CwdMismatch`]).
    pub fn open_cwd(canonical: &Path) -> Result<HeldDir, IdentityError> {
        open_dir(canonical, Some(canonical))
    }

    pub fn canonical_path(&self) -> &Path {
        &self.canonical_path
    }

    pub fn file_id(&self) -> FileId {
        self.file_id
    }

    /// The held folder's descriptor, for `*at` calls below it (`chat_root`).
    #[cfg(unix)]
    pub(crate) fn unix_dir(&self) -> &crate::dir::Dir {
        self._handle.dir()
    }
}

fn open_dir(path: &Path, expected: Option<&Path>) -> Result<HeldDir, IdentityError> {
    if !path.is_absolute() {
        return Err(IdentityError::NotAbsolute);
    }
    let (handle, canonical_path, file_id) = platform::open_dir(path, expected)?;
    Ok(HeldDir {
        canonical_path,
        file_id,
        _handle: handle,
    })
}

/// Open the file at the absolute `path` (links followed to the canonical path), apply the
/// owner and mode rules (Unix), hash it on the open handle and keep it open. No approved value
/// is compared: for registering a profile or an entry file. Store
/// [`HeldExe::snapshot`] as the approved values.
pub fn measure(path: &Path) -> Result<HeldExe, IdentityError> {
    open_and_check(path, None, |_| Ok(()))
}

/// Right before a start: open `path` (the profile's `requestedPath`) as [`measure`] does and
/// compare with the approved `expected` in this order: canonical path, file ID, size, SHA-256.
/// The first difference is the error.
pub fn open_and_hash(path: &Path, expected: &ExeSnapshot) -> Result<HeldExe, IdentityError> {
    open_and_check(path, Some(&expected.canonical_path), |o| {
        if o.file_id != expected.file_id {
            return Err(IdentityError::FileIdMismatch { found: o.file_id });
        }
        if o.size != expected.size {
            return Err(IdentityError::SizeMismatch { found: o.size });
        }
        Ok(())
    })
    .and_then(|held| {
        if held.snapshot.sha256 != expected.sha256 {
            return Err(IdentityError::HashMismatch {
                found: held.snapshot.sha256,
            });
        }
        Ok(held)
    })
}

/// Right before a start: an interpreter's entry file (AI-D3), approved as an absolute path and a
/// SHA-256 only. The path must be canonical already (store [`ExeSnapshot::canonical_path`] from
/// [`measure`]); same rules and the same hold as the executable.
pub fn open_entry_file(path: &Path, expected_sha256: &[u8; 32]) -> Result<HeldExe, IdentityError> {
    let held = open_and_check(path, Some(path), |_| Ok(()))?;
    if &held.snapshot.sha256 != expected_sha256 {
        return Err(IdentityError::HashMismatch {
            found: held.snapshot.sha256,
        });
    }
    Ok(held)
}

/// What the platform layer measured on a freshly opened file, before hashing.
struct Opened {
    file: File,
    canonical: PathBuf,
    file_id: FileId,
    size: u64,
    stamp: platform::Stamp,
}

fn open_and_check(
    path: &Path,
    expected_canonical: Option<&Path>,
    before_hash: impl FnOnce(&Opened) -> Result<(), IdentityError>,
) -> Result<HeldExe, IdentityError> {
    if !path.is_absolute() {
        return Err(IdentityError::NotAbsolute);
    }
    let opened = platform::open_file(path, expected_canonical)?;
    before_hash(&opened)?;
    let sha256 = hash_exactly(&opened.file, opened.size)?;
    // Unix: nothing stops a writer, so the file must be the same after reading as before.
    platform::check_unchanged(&opened.file, &opened.stamp)?;
    Ok(HeldExe {
        snapshot: ExeSnapshot {
            canonical_path: opened.canonical,
            file_id: opened.file_id,
            size: opened.size,
            sha256,
        },
        file: opened.file,
        stamp: opened.stamp,
    })
}

/// SHA-256 of the whole file from its start, which must be exactly `size` bytes long.
fn hash_exactly(mut file: &File, size: u64) -> Result<[u8; 32], IdentityError> {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; HASH_CHUNK];
    let mut total: u64 = 0;
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        total += n as u64;
        if total > size {
            return Err(IdentityError::ChangedWhileHeld);
        }
        hasher.update(&buf[..n]);
    }
    if total != size {
        return Err(IdentityError::ChangedWhileHeld);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(hasher.finalize().as_slice());
    Ok(out)
}

/// After the start and before any input: the process `pid` must run the held executable (by
/// file ID) and, on Linux and macOS, have the held folder as its working folder. Also refuses a
/// held file that changed since it was hashed (Unix).
///
/// `pid` must belong to a child whose handle the caller still holds (Windows) or which is not
/// yet reaped (Unix), so the ID cannot have been reused. A process that already ended is an
/// error.
///
/// Windows does not check the working folder (it cannot be read from another process); the held
/// [`HeldDir`] is what keeps it in place (design §3.5 residual).
pub fn verify_running(pid: u32, exe: &HeldExe, cwd: &HeldDir) -> Result<(), IdentityError> {
    if pid == 0 {
        return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
    }
    let image = wait_for_image(VERIFY_TIMEOUT, || platform::running_image(pid))?;
    if image != exe.snapshot.file_id {
        return Err(IdentityError::ImageMismatch { found: image });
    }
    platform::check_unchanged(&exe.file, &exe.stamp)?;
    platform::check_running_cwd(pid, cwd.file_id)
}

/// Poll `observe` until it reports an image (`Some`) or `timeout` passes. `None` means the child
/// still shows the parent's image (not yet `execve`d).
fn wait_for_image(
    timeout: Duration,
    mut observe: impl FnMut() -> Result<Option<FileId>, IdentityError>,
) -> Result<FileId, IdentityError> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(id) = observe()? {
            return Ok(id);
        }
        if Instant::now() >= deadline {
            return Err(IdentityError::Timeout);
        }
        std::thread::sleep(VERIFY_POLL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waiting_for_the_image_times_out() {
        let mut calls = 0;
        let r = wait_for_image(Duration::from_millis(30), || {
            calls += 1;
            Ok(None)
        });
        assert!(matches!(r, Err(IdentityError::Timeout)), "{r:?}");
        assert!(calls >= 2);
    }

    #[test]
    fn waiting_for_the_image_returns_once_it_shows() {
        let id = FileId::Unix { dev: 1, ino: 2 };
        let mut calls = 0;
        let r = wait_for_image(VERIFY_TIMEOUT, || {
            calls += 1;
            Ok((calls == 3).then_some(id))
        });
        assert_eq!(r.unwrap(), id);
        assert_eq!(calls, 3);
    }

    #[test]
    fn waiting_for_the_image_stops_at_an_error() {
        let r = wait_for_image(VERIFY_TIMEOUT, || {
            Err(io::Error::from(io::ErrorKind::NotFound).into())
        });
        assert!(matches!(r, Err(IdentityError::Io(_))), "{r:?}");
    }

    #[test]
    fn relative_paths_are_refused() {
        for p in ["tool.exe", "./tool", "dir/tool"] {
            assert!(matches!(
                measure(Path::new(p)),
                Err(IdentityError::NotAbsolute)
            ));
            assert!(matches!(
                HeldDir::open(Path::new(p)),
                Err(IdentityError::NotAbsolute)
            ));
        }
    }
}
