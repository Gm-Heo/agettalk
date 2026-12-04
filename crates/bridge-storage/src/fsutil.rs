//! Durable file operations and the single-instance lock.
//!
//! Implemented for Windows, and for Linux and macOS (design unix-bridge.md W5, W6). Elsewhere
//! everything returns `Unsupported`, so nothing can run on semantics that were never tested.
//!
//! Unix: every file is created with mode 0600 and every folder with 0700, set exactly whatever
//! the umask (a looser mode would make the store's own permission check refuse it). The folder of
//! each path is opened from `/` without following links and with the ancestor rule of design 2.2
//! (`bridge_os::dir::Dir::open_checked`), and the operation is done by name on that open folder.
//! Each change is flushed with the folder that holds it.

use std::fs;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
use std::fs::File;
use std::io;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
use std::io::Write;
use std::path::Path;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
use std::path::PathBuf;

/// Distinguishes "absent" from "could not tell": only a definite NotFound counts as absent, so an
/// access error can never be mistaken for a first run. Does not follow links.
pub(crate) fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Create a new file with `data` and flush it to disk. Fails if it already exists.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn write_new(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut f = File::create_new(path)?;
    f.write_all(data)?;
    f.sync_all()
}

/// Replace `path` atomically: readers see the old or the new content, never a mix. `data` is
/// always already sealed or protected, so a leftover `.tmp` file reveals nothing.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn replace(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    {
        let mut f = File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    durable_rename(&tmp, path, true)
}

/// Create the new folder `path` (its parent must exist). Windows: it inherits the protected DACL
/// of the data directory.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) fn create_dir(path: &Path) -> io::Result<()> {
    fs::create_dir(path)
}

/// Exclusive claim on a data directory, released by the OS when the handle closes (also on a
/// crash). The lock file itself is never deleted.
#[derive(Debug)]
pub(crate) struct DirLock {
    #[cfg(windows)]
    _file: fs::File,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    lock: bridge_os::LockFile,
}

impl DirLock {
    /// The locked file, for checking its permissions. Opening it a second time could fail, because
    /// this handle shares nothing.
    #[cfg(windows)]
    pub(crate) fn file(&self) -> &fs::File {
        &self._file
    }

    /// The locked file, for checking that it is the one listed in the directory and its
    /// permissions.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn file(&self) -> &fs::File {
        self.lock.file()
    }
}

pub(crate) enum LockError {
    InUse,
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    Io(io::Error),
    /// Unix: the lock was taken, but by then the name referred to another file or to none. The
    /// lock was let go.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Replaced,
    /// Unix: opening or creating the lock file failed, or it is not a regular file (a link is
    /// never followed).
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    Os(bridge_os::Error),
}

#[cfg(windows)]
mod imp {
    use super::{DirLock, LockError};
    use std::fs::OpenOptions;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::Path;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_OPEN_REPARSE_POINT, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        MoveFileExW,
    };

    /// Virus scanners and indexers briefly open new files; retry a little before giving up.
    const ATTEMPTS: u32 = 10;
    const PAUSE: Duration = Duration::from_millis(30);

    fn is_code(e: &io::Error, code: u32) -> bool {
        e.raw_os_error().and_then(|c| u32::try_from(c).ok()) == Some(code)
    }

    #[allow(unsafe_code)]
    fn move_once(from: &[u16], to: &[u16], flags: u32) -> io::Result<()> {
        // SAFETY: both paths are NUL-terminated UTF-16 buffers that outlive the call.
        if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), flags) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn wide(p: &Path) -> Vec<u16> {
        p.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    /// Rename that returns only after it reached the disk (`MOVEFILE_WRITE_THROUGH`).
    pub fn durable_rename(from: &Path, to: &Path, overwrite: bool) -> io::Result<()> {
        let (from, to) = (wide(from), wide(to));
        let flags = MOVEFILE_WRITE_THROUGH
            | if overwrite {
                MOVEFILE_REPLACE_EXISTING
            } else {
                0
            };
        let mut attempt = 1;
        loop {
            match move_once(&from, &to, flags) {
                Err(e)
                    if attempt < ATTEMPTS
                        && (is_code(&e, ERROR_ACCESS_DENIED)
                            || is_code(&e, ERROR_SHARING_VIOLATION)) =>
                {
                    attempt += 1;
                    std::thread::sleep(PAUSE);
                }
                r => return r,
            }
        }
    }

    impl DirLock {
        /// Share mode 0: no other handle, in this or any process, can open the file until ours
        /// closes. That also holds when the directory is reached through another path.
        ///
        /// **This follows links, so only tests use it**, to show the difference. The store locks
        /// only through `acl::CheckedDir::lock`.
        #[cfg(test)]
        pub fn acquire(path: &Path) -> Result<Self, LockError> {
            Self::acquire_with(path, 0)
        }

        /// Share mode 0, as above. A link at `path` is opened itself, never followed. Opening
        /// it can still succeed, so the caller must check [`Self::file`].
        pub fn acquire_nofollow(path: &Path) -> Result<Self, LockError> {
            Self::acquire_with(path, FILE_FLAG_OPEN_REPARSE_POINT)
        }

        fn acquire_with(path: &Path, flags: u32) -> Result<Self, LockError> {
            let mut attempt = 1;
            loop {
                let r = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .share_mode(0)
                    .custom_flags(flags)
                    .open(path);
                match r {
                    Ok(f) => return Ok(Self { _file: f }),
                    Err(e) if is_code(&e, ERROR_SHARING_VIOLATION) => {
                        if attempt >= ATTEMPTS {
                            return Err(LockError::InUse);
                        }
                        attempt += 1;
                        std::thread::sleep(PAUSE);
                    }
                    Err(e) => return Err(LockError::Io(e)),
                }
            }
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod imp {
    use super::{DirLock, LockError};
    use bridge_os::dir::{Dir, Error as OsError, LockError as OsLockError};
    use bridge_os::ids::current_uid;
    use std::ffi::{OsStr, OsString};
    use std::io::{self, Write};
    use std::path::Path;

    /// An error of `bridge_os` as an `io::Error`, keeping the kind where there is one.
    fn io_error(e: OsError) -> io::Error {
        match e {
            OsError::Io(e) => e,
            OsError::Exists => io::ErrorKind::AlreadyExists.into(),
            // The rename was done; only the flush after it failed. Still a failure: after a crash
            // either name could be there.
            OsError::NotFlushed(e) => io::Error::new(
                e.kind(),
                format!("renamed, but flushing the folder failed: {e}"),
            ),
            e @ (OsError::BadPath
            | OsError::Link
            | OsError::WrongKind { .. }
            | OsError::Unsafe(_)) => io::Error::other(e.to_string()),
        }
    }

    /// The folder of `path`, opened from `/` without following links and with the ancestor rule
    /// (owned by root or this account, writable by nobody else), and the last name of `path`.
    fn parent_of(path: &Path) -> io::Result<(Dir, &OsStr)> {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("not a path to a file or folder: {}", path.display()),
            ));
        };
        let dir = Dir::open_checked(parent, current_uid()).map_err(|e| match e.error {
            OsError::Io(source) => {
                io::Error::new(source.kind(), format!("{}: {source}", e.at.display()))
            }
            other => io::Error::other(format!("{}: {other}", e.at.display())),
        })?;
        Ok((dir, name))
    }

    /// Create a new file with `data` (mode 0600) and flush it and its folder. Fails if the name
    /// exists in any form, a link included.
    pub fn write_new(path: &Path, data: &[u8]) -> io::Result<()> {
        let (dir, name) = parent_of(path)?;
        let mut f = dir.create_file(name).map_err(io_error)?;
        f.write_all(data)?;
        f.sync_all()?;
        dir.sync()
    }

    /// Replace `path` atomically: readers see the old or the new content, never a mix. `data` is
    /// always already sealed or protected, so a leftover `.tmp` file reveals nothing. A leftover
    /// `.tmp` (or a link of that name) is removed first, never written through; the new one has
    /// mode 0600.
    pub fn replace(path: &Path, data: &[u8]) -> io::Result<()> {
        let (dir, name) = parent_of(path)?;
        let mut tmp = OsString::from(name);
        tmp.push(".tmp");
        match dir.remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.is_not_found() => {}
            Err(e) => return Err(io_error(e)),
        }
        {
            let mut f = dir.create_file(&tmp).map_err(io_error)?;
            f.write_all(data)?;
            f.sync_all()?;
        }
        dir.rename_replace(&tmp, &dir, name).map_err(io_error)
    }

    /// Create the new folder `path` with mode 0700 and flush its parent. If that flush fails, the
    /// folder is removed again, so that a retry makes and flushes it anew.
    pub fn create_dir(path: &Path) -> io::Result<()> {
        let (dir, name) = parent_of(path)?;
        dir.create_dir_flushed(name).map(drop).map_err(io_error)
    }

    /// Rename `from` to `to` (files or folders) and flush both folders. Without `overwrite`, an
    /// existing `to` of any kind, an empty folder included, fails with `AlreadyExists` and nothing
    /// is renamed (Linux `renameat2(RENAME_NOREPLACE)`, macOS `renameatx_np(RENAME_EXCL)`).
    pub fn durable_rename(from: &Path, to: &Path, overwrite: bool) -> io::Result<()> {
        let (from_dir, from_name) = parent_of(from)?;
        let (to_dir, to_name) = parent_of(to)?;
        if overwrite {
            from_dir.rename_replace(from_name, &to_dir, to_name)
        } else {
            from_dir.rename_noreplace(from_name, &to_dir, to_name)
        }
        .map_err(io_error)
    }

    impl DirLock {
        /// Open or create (0600) the lock file `name` in the open folder `dir`, without following
        /// a link, and take an exclusive `flock` without waiting. Released when this is dropped or
        /// the process ends; not inherited by child processes. The caller must still check that
        /// [`DirLock::file`] is the file listed in `dir`, and its permissions.
        pub fn acquire_at(dir: &Dir, name: &OsStr) -> Result<Self, LockError> {
            match dir.lock_file(name) {
                Ok(lock) => Ok(Self { lock }),
                Err(OsLockError::InUse) => Err(LockError::InUse),
                Err(OsLockError::Replaced) => Err(LockError::Replaced),
                Err(OsLockError::Other(e)) => Err(LockError::Os(e)),
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use std::fs;
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

        use super::*;
        use crate::test_dir_unix::TestDir;

        fn mode(p: &Path) -> u32 {
            fs::symlink_metadata(p).unwrap().mode() & 0o7777
        }

        #[test]
        fn new_files_and_folders_get_exact_private_modes() {
            let t = TestDir::new();
            let dir = t.join("staging");
            create_dir(&dir).unwrap();
            assert_eq!(mode(&dir), 0o700);
            let e = create_dir(&dir).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::AlreadyExists, "{e}");

            let file = dir.join("db.key");
            write_new(&file, b"one").unwrap();
            assert_eq!(mode(&file), 0o600);
            assert_eq!(fs::read(&file).unwrap(), b"one");
            let e = write_new(&file, b"two").unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::AlreadyExists, "{e}");
            assert_eq!(fs::read(&file).unwrap(), b"one");
            // Not through a link either, also not one to a missing target.
            symlink(t.join("nowhere"), dir.join("link")).unwrap();
            assert!(write_new(&dir.join("link"), b"x").is_err());
            assert!(!t.join("nowhere").exists());
        }

        #[test]
        fn replace_is_private_and_never_writes_through_a_leftover() {
            let t = TestDir::new();
            let anchor = t.join("anchor");
            replace(&anchor, b"first").unwrap();
            assert_eq!(mode(&anchor), 0o600);
            let ino = fs::metadata(&anchor).unwrap().ino();
            replace(&anchor, b"second").unwrap();
            assert_eq!(fs::read(&anchor).unwrap(), b"second");
            assert_ne!(
                fs::metadata(&anchor).unwrap().ino(),
                ino,
                "replaced by a rename"
            );
            assert!(!t.join("anchor.tmp").exists());

            // A loose leftover, and a link in place of the leftover: removed, not written to.
            fs::write(t.join("anchor.tmp"), b"old").unwrap();
            fs::set_permissions(t.join("anchor.tmp"), fs::Permissions::from_mode(0o644)).unwrap();
            replace(&anchor, b"third").unwrap();
            assert_eq!(mode(&anchor), 0o600);
            fs::write(t.join("target"), b"keep").unwrap();
            symlink(t.join("target"), t.join("anchor.tmp")).unwrap();
            replace(&anchor, b"fourth").unwrap();
            assert_eq!(fs::read(&anchor).unwrap(), b"fourth");
            assert_eq!(fs::read(t.join("target")).unwrap(), b"keep");
        }

        #[test]
        fn a_rename_without_overwrite_never_replaces_anything() {
            let t = TestDir::new();
            create_dir(&t.join("store.init")).unwrap();
            write_new(&t.join("store.init/bridge.db"), b"db").unwrap();
            // An existing file, and an existing empty folder, which a plain rename would replace.
            fs::write(t.join("store"), b"x").unwrap();
            let e = durable_rename(&t.join("store.init"), &t.join("store"), false).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::AlreadyExists, "{e}");
            fs::remove_file(t.join("store")).unwrap();
            fs::create_dir(t.join("store")).unwrap();
            let e = durable_rename(&t.join("store.init"), &t.join("store"), false).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::AlreadyExists, "{e}");
            assert!(t.join("store.init/bridge.db").exists());
            fs::remove_dir(t.join("store")).unwrap();
            durable_rename(&t.join("store.init"), &t.join("store"), false).unwrap();
            assert_eq!(fs::read(t.join("store/bridge.db")).unwrap(), b"db");
            assert!(!t.join("store.init").exists());
        }

        /// The folder of each path is reached without links and only through folders that nobody
        /// else may write to.
        #[test]
        fn links_and_loose_folders_on_the_way_are_refused() {
            let t = TestDir::new();
            fs::create_dir(t.join("real")).unwrap();
            symlink(t.join("real"), t.join("link")).unwrap();
            assert!(write_new(&t.join("link/file"), b"x").is_err());
            assert!(replace(&t.join("link/file"), b"x").is_err());
            assert!(create_dir(&t.join("link/dir")).is_err());
            assert_eq!(fs::read_dir(t.join("real")).unwrap().count(), 0);

            fs::set_permissions(t.join("real"), fs::Permissions::from_mode(0o777)).unwrap();
            assert!(write_new(&t.join("real/file"), b"x").is_err());
            assert!(!t.join("real/file").exists());
        }

        /// A failed folder flush is an error, also after the rename was done (`NotFlushed`), and
        /// a new folder whose parent was not flushed is removed again, so a retry flushes it.
        #[test]
        fn failed_folder_flushes_are_errors() {
            use bridge_os::test_hooks::{clear, fail_sync_after};
            let t = TestDir::new();
            let file = t.join("anchor");
            replace(&file, b"old").unwrap();
            fail_sync_after(0);
            let e = replace(&file, b"new").unwrap_err();
            assert!(!clear());
            assert!(e.to_string().contains("renamed, but flushing"), "{e}");
            // The rename was done; only its flush is in doubt.
            assert_eq!(fs::read(&file).unwrap(), b"new");
            assert!(!t.join("anchor.tmp").exists());

            fail_sync_after(0);
            assert!(write_new(&t.join("new"), b"x").is_err());
            assert!(!clear());

            fail_sync_after(0);
            assert!(create_dir(&t.join("store")).is_err());
            assert!(!clear());
            assert!(!t.join("store").exists(), "an unflushed folder was kept");
            create_dir(&t.join("store")).unwrap();
        }
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod imp {
    use std::io;
    use std::path::Path;

    pub fn durable_rename(_from: &Path, _to: &Path, _overwrite: bool) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

pub(crate) use imp::durable_rename;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use imp::{create_dir, replace, write_new};
