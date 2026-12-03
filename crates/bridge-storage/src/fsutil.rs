//! Durable file operations and the single-instance lock.
//!
//! Only implemented for Windows. Elsewhere everything returns `Unsupported`, so nothing can run
//! on semantics that were never tested.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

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
pub(crate) fn write_new(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut f = File::create_new(path)?;
    f.write_all(data)?;
    f.sync_all()
}

/// Replace `path` atomically: readers see the old or the new content, never a mix. `data` is
/// always already sealed or protected, so a leftover `.tmp` file reveals nothing.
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

/// Exclusive claim on a data directory, released by the OS when the handle closes (also on a
/// crash). The lock file itself is never deleted.
#[derive(Debug)]
pub(crate) struct DirLock {
    _file: File,
}

impl DirLock {
    /// The locked file, for checking its permissions. Opening it a second time could fail, because
    /// this handle shares nothing.
    #[cfg(windows)]
    pub(crate) fn file(&self) -> &File {
        &self._file
    }
}

pub(crate) enum LockError {
    InUse,
    Io(io::Error),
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

#[cfg(not(windows))]
mod imp {
    use super::{DirLock, LockError};
    use std::io;
    use std::path::Path;

    pub fn durable_rename(_from: &Path, _to: &Path, _overwrite: bool) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    impl DirLock {
        pub fn acquire(_path: &Path) -> Result<Self, LockError> {
            Err(LockError::Io(io::ErrorKind::Unsupported.into()))
        }
    }
}

pub(crate) use imp::durable_rename;
