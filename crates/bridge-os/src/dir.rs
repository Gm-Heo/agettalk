//! Directory handles (design 2.2, W5).
//!
//! A [`Dir`] is an open directory descriptor. Everything below it is reached with `*at` calls on
//! that descriptor and a single name, never with a path string, and never through a symbolic
//! link. So once a directory has been checked, a rename of something above it cannot redirect
//! what is opened, created, locked or renamed inside it.
//!
//! What this module does not judge: who may own what. [`Dir::open_checked`] applies the ancestor
//! rule on the way down; the data folder rules ([`crate::meta::check_private_dir`],
//! [`crate::meta::check_private_file`]) are for the caller, on [`Meta`] from the same handles.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fmt;
use std::fs::File;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use crate::meta::{self, Kind, Meta, Violation};
use crate::sys::{check, clear_errno, component, errno_is, retry};

/// Why an operation on a directory was refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Not an absolute path of plain names (for a walk), or not a single plain name (for a `*at`
    /// call): empty, `.`, `..`, contains `/` or NUL.
    #[error("not an absolute path of plain names, or not a single plain name")]
    BadPath,
    /// A symbolic link where a directory or file was expected. Never followed.
    #[error("symbolic link (not followed)")]
    Link,
    #[error("expected {expected:?}, found {found:?}")]
    WrongKind { expected: Kind, found: Kind },
    /// The target of a create or a no-overwrite rename already exists.
    #[error("already exists")]
    Exists,
    #[error("{0}")]
    Unsafe(#[from] Violation),
    /// A rename was done, but flushing a directory after it failed: the new name is in place
    /// now, but whether it survives a crash or power loss is not known. Not the same as
    /// [`Error::Io`] from a rename, which means nothing was renamed.
    #[error("renamed, but flushing the folder failed: {0}")]
    NotFlushed(io::Error),
    #[error("{0}")]
    Io(#[from] io::Error),
}

impl Error {
    /// `ENOENT`: the name does not exist (and nothing else went wrong).
    pub fn is_not_found(&self) -> bool {
        matches!(self, Error::Io(e) if e.kind() == io::ErrorKind::NotFound)
    }
}

/// A walk failed at `at` (the path up to and including the component that failed).
#[derive(Debug)]
pub struct WalkError {
    pub at: PathBuf,
    pub error: Error,
}

impl fmt::Display for WalkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.at.display(), self.error)
    }
}

impl std::error::Error for WalkError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// Whether a file system is on this machine, and (macOS) keeps owners.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Locality {
    Local,
    /// A network or user-space file system, or on macOS a local volume mounted with ownership
    /// ignored (then every account can change everything on it); the text names it for messages.
    Remote(String),
}

/// An open directory. Closed on drop. The descriptor is close-on-exec, like every descriptor
/// this crate opens, so child processes never inherit it.
#[derive(Debug)]
pub struct Dir {
    fd: OwnedFd,
    path: PathBuf,
    /// Opened with [`SEARCH_FLAGS`] ([`Dir::open_dir_search`]): only for going through.
    search_only: bool,
}

impl AsFd for Dir {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

/// An exclusive `flock` on a file, held until this is dropped or the process ends (also by a
/// crash or `SIGKILL`: the kernel releases it). Not inherited by child processes.
#[derive(Debug)]
pub struct LockFile {
    file: File,
}

impl LockFile {
    /// The locked file, for checking it (with [`Meta::of`]) or reading it.
    pub fn file(&self) -> &File {
        &self.file
    }
}

#[derive(Debug, thiserror::Error)]
pub enum LockError {
    /// Another open file description holds the lock (another instance).
    #[error("locked by another instance")]
    InUse,
    /// The lock was taken, but by then the name no longer referred to the locked file (it was
    /// removed or replaced meanwhile). The lock is let go: it would not keep out an instance that
    /// opens the name now.
    #[error("the lock file was removed or replaced while it was being locked")]
    Replaced,
    #[error("{0}")]
    Other(#[from] Error),
}

const DIR_FLAGS: libc::c_int =
    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NOCTTY;
/// A directory opened only to go through it: needs search (x) permission, not read (r), so a
/// root-owned 0711 folder such as `/home` on some systems can be passed. The handle serves as the
/// directory of `*at` calls and for `fstat`/`fstatfs`. Linux `O_PATH` (`O_DIRECTORY` and
/// `O_NOFOLLOW` keep their meaning: a link is refused with `ENOTDIR`); macOS `O_SEARCH`
/// (`O_EXEC | O_DIRECTORY`).
#[cfg(target_os = "linux")]
const SEARCH_FLAGS: libc::c_int =
    libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
#[cfg(target_os = "macos")]
const SEARCH_FLAGS: libc::c_int =
    libc::O_SEARCH | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NOCTTY;
/// `O_NONBLOCK`: opening a FIFO that was put in place of a file must not hang. It has no effect
/// on regular files, and anything else is refused right after the open.
const FILE_FLAGS: libc::c_int =
    libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NOCTTY | libc::O_NONBLOCK;
const DIR_MODE: libc::mode_t = 0o700;
const FILE_MODE: libc::mode_t = 0o600;

fn openat(dir: BorrowedFd<'_>, name: &CStr, flags: libc::c_int) -> io::Result<OwnedFd> {
    openat_raw(dir.as_raw_fd(), name, flags)
}

/// `dirfd` is a valid descriptor or `AT_FDCWD`.
#[allow(unsafe_code)]
fn openat_raw(dirfd: libc::c_int, name: &CStr, flags: libc::c_int) -> io::Result<OwnedFd> {
    let mode = libc::c_uint::from(FILE_MODE);
    // SAFETY: `name` is NUL-terminated and outlives the call; the mode argument is only read
    // with O_CREAT and is passed with the promoted type `openat` expects.
    let fd = retry(|| check(unsafe { libc::openat(dirfd, name.as_ptr(), flags, mode) }))?;
    // SAFETY: `openat` succeeded, so `fd` is a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[allow(unsafe_code)]
fn fstatat_nofollow(dir: BorrowedFd<'_>, name: &CStr) -> io::Result<Meta> {
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `name` is NUL-terminated; `st` is writable memory of the size `fstatat` fills.
    check(unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    })?;
    // SAFETY: `fstatat` succeeded, so it filled the whole structure.
    Ok(Meta::from_stat(unsafe { st.assume_init_ref() }))
}

#[allow(unsafe_code)]
fn fchmod(fd: BorrowedFd<'_>, mode: libc::mode_t) -> io::Result<()> {
    // SAFETY: plain call on a valid descriptor.
    retry(|| check(unsafe { libc::fchmod(fd.as_raw_fd(), mode) })).map(drop)
}

/// After a failed `O_NOFOLLOW` open: was the name a link? Linux reports a link opened with
/// `O_DIRECTORY | O_NOFOLLOW` as `ENOTDIR`, macOS as `ELOOP`; `lstat` tells them apart. Only used
/// to word the error: the open has already failed.
fn classify_open_error(dir: BorrowedFd<'_>, name: &CStr, e: io::Error) -> Error {
    if (errno_is(&e, libc::ELOOP) || errno_is(&e, libc::ENOTDIR))
        && let Ok(m) = fstatat_nofollow(dir, name)
    {
        return match m.kind() {
            Kind::Symlink => Error::Link,
            found if errno_is(&e, libc::ENOTDIR) => Error::WrongKind {
                expected: Kind::Dir,
                found,
            },
            _ => Error::Io(e),
        };
    }
    Error::Io(e)
}

fn name_of(name: &OsStr) -> Result<CString, Error> {
    component(name).ok_or(Error::BadPath)
}

fn expect(m: &Meta, expected: Kind) -> Result<(), Error> {
    let found = m.kind();
    if found == expected {
        Ok(())
    } else {
        Err(Error::WrongKind { expected, found })
    }
}

impl Dir {
    /// Open the absolute `path` one component at a time from `/`, each with
    /// `openat(O_DIRECTORY | O_NOFOLLOW)`, and check every directory on the way, `/` and `path`
    /// itself included, with [`meta::check_ancestor`] for the account `me`, on the `fstat` of the
    /// open handle. A symbolic link anywhere is refused, not followed: give the canonical path.
    ///
    /// `.` components are dropped by [`Path::components`]; `..` is refused.
    ///
    /// The folders on the way are opened only to go through them ([`Dir::open_dir_search`]), so
    /// they need search permission, not read permission; only `path` itself is opened for
    /// reading, like [`Dir::open_dir`].
    pub fn open_checked(path: &Path, me: u32) -> Result<Dir, WalkError> {
        let fail = |at: &Path, error: Error| WalkError {
            at: at.to_path_buf(),
            error,
        };
        let mut parts = path.components();
        if parts.next() != Some(Component::RootDir)
            || !parts.clone().all(|c| matches!(c, Component::Normal(_)))
        {
            return Err(fail(path, Error::BadPath));
        }
        let names: Vec<&OsStr> = parts.map(|c| c.as_os_str()).collect();
        let mut at = PathBuf::from("/");
        // The directory argument is ignored for an absolute name.
        let search_only = !names.is_empty();
        let flags = if search_only { SEARCH_FLAGS } else { DIR_FLAGS };
        let fd = openat_raw(libc::AT_FDCWD, c"/", flags).map_err(|e| fail(&at, Error::Io(e)))?;
        let mut dir = Dir {
            fd,
            path: at.clone(),
            search_only,
        };
        dir.check_ancestor(me).map_err(|e| fail(&at, e))?;
        for (i, name) in names.iter().enumerate() {
            at.push(name);
            let last = i + 1 == names.len();
            dir = if last {
                dir.open_dir(name)
            } else {
                dir.open_dir_search(name)
            }
            .map_err(|e| fail(&at, e))?;
            dir.check_ancestor(me).map_err(|e| fail(&at, e))?;
        }
        Ok(dir)
    }

    /// `/` opened only to go through it ([`Dir::open_dir_search`]), and checked with
    /// [`meta::check_ancestor`] for the account `me`: the start of a walk that opens each folder
    /// below by name. Needs search permission on `/`, not read permission.
    pub fn open_root(me: u32) -> Result<Dir, Error> {
        let fd = openat_raw(libc::AT_FDCWD, c"/", SEARCH_FLAGS)?;
        let dir = Dir {
            fd,
            path: PathBuf::from("/"),
            search_only: true,
        };
        dir.check_ancestor(me)?;
        Ok(dir)
    }

    fn check_ancestor(&self, me: u32) -> Result<(), Error> {
        meta::check_ancestor(&self.meta()?, me)?;
        Ok(())
    }

    /// The path this handle was opened by. For messages only: the directory may have been
    /// renamed since, and the handle still refers to the same directory.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// `fstat` of this directory.
    pub fn meta(&self) -> io::Result<Meta> {
        Meta::of(self)
    }

    /// Whether this directory was deleted while the handle was held (no longer reachable by any
    /// path). Linux: `nlink` is 0. macOS (APFS): a deleted directory keeps `nlink` 2, so the path
    /// the kernel gives for the handle (`F_GETPATH`) is looked up again: no entry there, or an
    /// entry that is another object (`dev`, `ino`), means deleted. If the kernel gives no path, a
    /// new file is made inside it (`O_CREAT | O_EXCL`) and removed again: `ENOENT` means deleted.
    pub fn is_unlinked(&self) -> io::Result<bool> {
        let held = self.meta()?;
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::fs::MetadataExt;
            if let Ok(path) = self.kernel_path() {
                return match std::fs::symlink_metadata(&path) {
                    Ok(now) => Ok(now.dev() != held.dev || now.ino() != held.ino),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
                    Err(e) => Err(e),
                };
            }
            let name = OsString::from(format!(".agettalk-probe-{}", std::process::id()));
            match self.create_file(&name) {
                Ok(_) => {
                    let _ = self.remove_file(&name);
                    Ok(false)
                }
                Err(e) if e.is_not_found() => Ok(true),
                Err(Error::Exists) => Ok(false),
                Err(e) => Err(io::Error::other(e.to_string())),
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            Ok(held.nlink == 0)
        }
    }

    /// Open the subdirectory `name` without following a link. Checks nothing about its owner or
    /// mode.
    pub fn open_dir(&self, name: &OsStr) -> Result<Dir, Error> {
        self.open_dir_with(name, DIR_FLAGS)
    }

    /// Open the subdirectory `name` only to go through it, without following a link: needs
    /// search (x) permission on it, not read (r). Checks nothing about its owner or mode.
    ///
    /// The handle works as the directory of every `*at` method here and for [`Dir::meta`] and
    /// [`Dir::locality`]. [`Dir::entries`], [`Dir::sync`] and [`Dir::has_extended_acl`] open
    /// the folder again for reading (`openat(".")`) and so need read permission. Calls that need
    /// a readable descriptor on [`AsFd::as_fd`] itself (`fchmod`, `fsync`, `getdents`) fail on
    /// Linux with `EBADF`.
    ///
    /// macOS: `O_SEARCH`; a system that does not know the flag opens for reading instead, which
    /// then needs read permission as before.
    pub fn open_dir_search(&self, name: &OsStr) -> Result<Dir, Error> {
        self.open_dir_with(name, SEARCH_FLAGS)
    }

    fn open_dir_with(&self, name: &OsStr, flags: libc::c_int) -> Result<Dir, Error> {
        let c = name_of(name)?;
        let fd = openat(self.as_fd(), &c, flags)
            .map_err(|e| classify_open_error(self.as_fd(), &c, e))?;
        Ok(Dir {
            fd,
            path: self.path.join(name),
            search_only: flags == SEARCH_FLAGS,
        })
    }

    /// This folder opened again for reading: a new open file description with its own read
    /// position. Needs read permission.
    fn reopen(&self) -> io::Result<OwnedFd> {
        openat(self.as_fd(), c".", DIR_FLAGS)
    }

    /// Create the subdirectory `name` with mode 0700 and open it. [`Error::Exists`] if the name
    /// exists in any form, a link included.
    ///
    /// The mode is set exactly after the open, so a umask that removes group, other, or the
    /// owner's write or search bits does not matter. A umask that removes the owner's read bit
    /// (0400) does: the folder is made, but the open fails with `PermissionDenied` and the empty
    /// folder stays.
    #[allow(unsafe_code)]
    pub fn create_dir(&self, name: &OsStr) -> Result<Dir, Error> {
        let c = name_of(name)?;
        // SAFETY: `c` is NUL-terminated and outlives the call.
        retry(|| check(unsafe { libc::mkdirat(self.fd.as_raw_fd(), c.as_ptr(), DIR_MODE) }))
            .map_err(|e| {
                if errno_is(&e, libc::EEXIST) {
                    Error::Exists
                } else {
                    Error::Io(e)
                }
            })?;
        let d = self.open_dir(name)?;
        fchmod(d.as_fd(), DIR_MODE)?;
        Ok(d)
    }

    /// [`Dir::create_dir`], then flush this directory, so that the new name survives a crash. If
    /// that flush fails, the new folder is removed again (only while it is empty, which it is
    /// unless someone else filled it meanwhile) and the flush error is returned: a later attempt
    /// then creates it again and flushes again, instead of finding a folder whose name may not be
    /// on disk and never flushing it. If the removal fails too, the folder stays, unflushed.
    pub fn create_dir_flushed(&self, name: &OsStr) -> Result<Dir, Error> {
        let d = self.create_dir(name)?;
        if let Err(e) = self.sync() {
            drop(d);
            let _ = self.remove_dir(name);
            return Err(Error::Io(e));
        }
        Ok(d)
    }

    /// Remove the empty subdirectory `name` (`unlinkat(AT_REMOVEDIR)`; a link is never followed:
    /// it is not a directory, so this fails). This directory is not flushed.
    #[allow(unsafe_code)]
    pub fn remove_dir(&self, name: &OsStr) -> Result<(), Error> {
        let c = name_of(name)?;
        // SAFETY: `c` is NUL-terminated and outlives the call.
        retry(|| {
            check(unsafe { libc::unlinkat(self.fd.as_raw_fd(), c.as_ptr(), libc::AT_REMOVEDIR) })
        })?;
        Ok(())
    }

    /// Create the new file `name` for writing with mode 0600 (set exactly, whatever the umask).
    /// [`Error::Exists`] if the name exists in any form (`O_EXCL` does not follow links).
    pub fn create_file(&self, name: &OsStr) -> Result<File, Error> {
        let c = name_of(name)?;
        let fd = openat(
            self.as_fd(),
            &c,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | FILE_FLAGS,
        )
        .map_err(|e| {
            if errno_is(&e, libc::EEXIST) {
                Error::Exists
            } else {
                Error::Io(e)
            }
        })?;
        fchmod(fd.as_fd(), FILE_MODE)?;
        Ok(File::from(fd))
    }

    /// Open the existing regular file `name`, read-only or read-write, without following a link.
    /// Anything that is not a regular file (FIFO, socket, device, directory) is refused after the
    /// open and closed again. Checks nothing about its owner or mode.
    pub fn open_file(&self, name: &OsStr, write: bool) -> Result<File, Error> {
        let c = name_of(name)?;
        let access = if write { libc::O_RDWR } else { libc::O_RDONLY };
        let fd = openat(self.as_fd(), &c, access | FILE_FLAGS).map_err(|e| {
            if errno_is(&e, libc::ELOOP) {
                Error::Link
            } else {
                classify_open_error(self.as_fd(), &c, e)
            }
        })?;
        expect(&Meta::of(&fd)?, Kind::File)?;
        Ok(File::from(fd))
    }

    /// Remove the name `name` of a non-directory entry (`unlinkat` without `AT_REMOVEDIR`; a link
    /// is removed itself, never its target). The directory is not flushed.
    #[allow(unsafe_code)]
    pub fn remove_file(&self, name: &OsStr) -> Result<(), Error> {
        let c = name_of(name)?;
        // SAFETY: `c` is NUL-terminated and outlives the call.
        retry(|| check(unsafe { libc::unlinkat(self.fd.as_raw_fd(), c.as_ptr(), 0) }))?;
        Ok(())
    }

    /// `lstat` of `name`: a link is described, not followed. For judging entries without opening
    /// them (an entry that another account owns may not be openable at all).
    pub fn stat_at(&self, name: &OsStr) -> Result<Meta, Error> {
        let c = name_of(name)?;
        Ok(fstatat_nofollow(self.as_fd(), &c)?)
    }

    /// The names in this directory, without `.` and `..`, in no particular order. Several
    /// threads may list the same handle at once: each listing has its own read position.
    pub fn entries(&self) -> Result<Vec<OsString>, Error> {
        Ok(self.entries_max(usize::MAX)?.0)
    }

    /// Like [`Self::entries`], but at most `max` names: the listing stops there, and `true` says
    /// that there were more (not read). For a directory someone else may fill.
    #[allow(unsafe_code)]
    pub fn entries_max(&self, max: usize) -> Result<(Vec<OsString>, bool), Error> {
        // A new open file description, not a duplicate of `self.fd`: a duplicate would share the
        // read position, so two listings at once would each miss names (and macOS `fdopendir`
        // may start from where the last listing stopped). Also needed because `closedir` closes
        // the descriptor it was given.
        let own = self.reopen()?.into_raw_fd();
        // SAFETY: `own` is a valid directory descriptor that nothing else owns; on success the
        // stream owns it.
        let stream = unsafe { libc::fdopendir(own) };
        if stream.is_null() {
            let e = io::Error::last_os_error();
            // SAFETY: `fdopendir` failed, so `own` is still ours to close.
            drop(unsafe { OwnedFd::from_raw_fd(own) });
            return Err(e.into());
        }
        struct Stream(*mut libc::DIR);
        impl Drop for Stream {
            fn drop(&mut self) {
                // SAFETY: the stream came from a successful `fdopendir` and is closed only here.
                unsafe { libc::closedir(self.0) };
            }
        }
        let stream = Stream(stream);
        let mut names = Vec::new();
        loop {
            clear_errno();
            // SAFETY: valid, open stream, used by this thread only.
            let ent = unsafe { libc::readdir(stream.0) };
            if ent.is_null() {
                let e = io::Error::last_os_error();
                if e.raw_os_error().unwrap_or(0) != 0 {
                    return Err(e.into());
                }
                break;
            }
            // SAFETY: a non-null entry from `readdir` holds a NUL-terminated name and stays valid
            // until the next `readdir` or `closedir` on this stream; the bytes are copied first.
            // `&raw const` takes the address of `d_name` without making a reference to the whole
            // declared array, which the C library may not have filled (names are often shorter
            // than the array, and Linux entries may even end before its end).
            let name = unsafe { CStr::from_ptr((&raw const (*ent).d_name).cast::<libc::c_char>()) }
                .to_bytes();
            if name != b"." && name != b".." {
                if names.len() == max {
                    return Ok((names, true));
                }
                names.push(OsStr::from_bytes(name).to_os_string());
            }
        }
        Ok((names, false))
    }

    /// Flush this directory's entries to disk (after a create or rename in it). On macOS with
    /// `F_FULLFSYNC`, which also empties the drive's cache, like `File::sync_all` does there; only
    /// where the file system does not support that (`ENOTSUP`, `EINVAL`, `ENOTTY`) with an
    /// ordinary `fsync`. Any other error is returned.
    #[allow(unsafe_code)]
    pub fn sync(&self) -> io::Result<()> {
        #[cfg(feature = "test-hooks")]
        crate::test_hooks::sync_fault()?;
        let reopened = if self.search_only {
            Some(self.reopen()?)
        } else {
            None
        };
        let fd = reopened.as_ref().unwrap_or(&self.fd).as_raw_fd();
        #[cfg(target_os = "macos")]
        {
            // SAFETY: plain call on a valid descriptor.
            match retry(|| check(unsafe { libc::fcntl(fd, libc::F_FULLFSYNC) })) {
                Ok(_) => return Ok(()),
                // Not supported by this file system: an ordinary fsync is the best there is.
                Err(e)
                    if [libc::ENOTSUP, libc::EINVAL, libc::ENOTTY]
                        .iter()
                        .any(|&code| errno_is(&e, code)) => {}
                Err(e) => return Err(e),
            }
        }
        // SAFETY: plain call on a valid descriptor.
        retry(|| check(unsafe { libc::fsync(fd) })).map(drop)
    }

    /// Rename `from` (in this directory) to `to` in `to_dir` **only if `to` does not exist**,
    /// atomically (Linux `renameat2(RENAME_NOREPLACE)`, macOS `renameatx_np(RENAME_EXCL)`; works
    /// for directories too, also onto an empty directory that a plain `rename` would replace).
    /// [`Error::Exists`] leaves both names untouched. A file system without this support fails
    /// with an error; there is no non-atomic fallback. Both directories are flushed afterwards.
    ///
    /// Errors: see [`Dir::rename_replace`].
    pub fn rename_noreplace(&self, from: &OsStr, to_dir: &Dir, to: &OsStr) -> Result<(), Error> {
        self.rename(from, to_dir, to, false)
    }

    /// Rename `from` to `to` in `to_dir`, atomically replacing a file `to` (a reader sees the old
    /// or the new file, never neither). Both directories are flushed afterwards.
    ///
    /// Only the directories are flushed, not the file: **flush the file's data first**
    /// (`File::sync_all`), or after a crash the new name may refer to an empty or partly written
    /// file.
    ///
    /// Errors: [`Error::NotFlushed`] means the rename was done and only the flush after it
    /// failed (the new name is in place, but may not survive a crash). Any other error means
    /// nothing was renamed.
    pub fn rename_replace(&self, from: &OsStr, to_dir: &Dir, to: &OsStr) -> Result<(), Error> {
        self.rename(from, to_dir, to, true)
    }

    fn rename(&self, from: &OsStr, to_dir: &Dir, to: &OsStr, replace: bool) -> Result<(), Error> {
        let (from_c, to_c) = (name_of(from)?, name_of(to)?);
        // Before the rename, so that every error after it is a flush error.
        let same_dir = self.meta()?.same_object(&to_dir.meta()?);
        retry(|| rename_at(self.as_fd(), &from_c, to_dir.as_fd(), &to_c, replace)).map_err(
            |e| {
                if !replace && errno_is(&e, libc::EEXIST) {
                    Error::Exists
                } else {
                    Error::Io(e)
                }
            },
        )?;
        to_dir.sync().map_err(Error::NotFlushed)?;
        if !same_dir {
            self.sync().map_err(Error::NotFlushed)?;
        }
        Ok(())
    }

    /// Open or create the lock file `name` (0600 when created; an existing one is not changed),
    /// without following a link, and take an exclusive `flock` without waiting (design 2.2
    /// "단일 인스턴스"). The lock belongs to this open file description: another open of the same
    /// file, in this process or another, gets [`LockError::InUse`].
    ///
    /// After the lock is taken, the name must still refer to the locked file
    /// ([`LockError::Replaced`] if it was removed or replaced in between).
    pub fn lock_file(&self, name: &OsStr) -> Result<LockFile, LockError> {
        self.lock_file_then(name, || {})
    }

    /// [`Dir::lock_file`], running `between` after the `flock` and before the name is checked
    /// again (for tests).
    #[allow(unsafe_code)]
    fn lock_file_then(&self, name: &OsStr, between: impl FnOnce()) -> Result<LockFile, LockError> {
        let c = name_of(name)?;
        let file = match self.create_file_rw(&c) {
            Ok(f) => f,
            Err(Error::Exists) => self.open_file(name, true)?,
            Err(e) => return Err(e.into()),
        };
        // SAFETY: plain call on a valid descriptor.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if let Err(e) = check(rc) {
            return Err(if errno_is(&e, libc::EWOULDBLOCK) {
                LockError::InUse
            } else {
                LockError::Other(e.into())
            });
        }
        between();
        // The file could have been removed or replaced between the open and the lock: then this
        // lock is on a file that nobody else will open by this name.
        let held = Meta::of(&file).map_err(Error::Io)?;
        match self.stat_at(name) {
            Ok(now) if now.same_object(&held) => Ok(LockFile { file }),
            Ok(_) => Err(LockError::Replaced),
            Err(e) if e.is_not_found() => Err(LockError::Replaced),
            Err(e) => Err(e.into()),
        }
    }

    fn create_file_rw(&self, c: &CStr) -> Result<File, Error> {
        let fd = openat(
            self.as_fd(),
            c,
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | FILE_FLAGS,
        )
        .map_err(|e| {
            if errno_is(&e, libc::EEXIST) {
                Error::Exists
            } else {
                Error::Io(e)
            }
        })?;
        fchmod(fd.as_fd(), FILE_MODE)?;
        Ok(File::from(fd))
    }

    /// Whether the file system holding this directory is on this machine (design 2.2): on Linux
    /// `statfs` `f_type` is not a network or FUSE file system ([`remote_fs_name`]); on macOS
    /// `MNT_LOCAL` is set and `MNT_IGNORE_OWNERSHIP` is not.
    pub fn locality(&self) -> io::Result<Locality> {
        locality(self.as_fd())
    }

    /// Whether an access control list grants something the mode bits don't show. See
    /// [`has_extended_acl`].
    pub fn has_extended_acl(&self) -> io::Result<bool> {
        // An `O_SEARCH` handle is not opened for reading; the ACL call gets a readable one.
        if self.search_only && cfg!(target_os = "macos") {
            return has_extended_acl(&self.reopen()?);
        }
        has_extended_acl(self)
    }

    /// macOS: the path of this directory as the kernel knows it from the open handle
    /// (`fcntl(F_GETPATH_NOFIRMLINK)`), so without firmlinks: `/Users/me` is reported as
    /// `/System/Volumes/Data/Users/me`, whichever of the two spellings opened it. The letter case
    /// and Unicode form of its names are not guaranteed: see [`Dir::disk_name`].
    #[cfg(target_os = "macos")]
    pub fn kernel_path(&self) -> io::Result<PathBuf> {
        crate::macos::path_without_firmlinks(self.as_fd())
    }

    /// macOS: the name of this directory as it is stored on disk (`fgetattrlist(ATTR_CMN_NAME)` on
    /// the open handle), in its stored letter case and Unicode form, whatever spelling a
    /// case-insensitive or normalization-insensitive file system accepted when it was opened.
    /// At the root of a mounted volume it is the volume's name instead (see `macos::stored_name`).
    #[cfg(target_os = "macos")]
    pub fn disk_name(&self) -> io::Result<std::ffi::OsString> {
        crate::macos::stored_name(self.as_fd())
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn rename_at(
    from_dir: BorrowedFd<'_>,
    from: &CStr,
    to_dir: BorrowedFd<'_>,
    to: &CStr,
    replace: bool,
) -> io::Result<()> {
    let flags: libc::c_uint = if replace { 0 } else { libc::RENAME_NOREPLACE };
    // The raw system call (Linux 3.15+) rather than the glibc 2.28 wrapper, so the binary does
    // not depend on the C library version for it.
    // SAFETY: both names are NUL-terminated and outlive the call; the arguments have the types
    // of `renameat2(int, const char *, int, const char *, unsigned int)`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            from_dir.as_raw_fd(),
            from.as_ptr(),
            to_dir.as_raw_fd(),
            to.as_ptr(),
            flags,
        )
    };
    if rc == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn rename_at(
    from_dir: BorrowedFd<'_>,
    from: &CStr,
    to_dir: BorrowedFd<'_>,
    to: &CStr,
    replace: bool,
) -> io::Result<()> {
    let flags: libc::c_uint = if replace { 0 } else { libc::RENAME_EXCL };
    // SAFETY: both names are NUL-terminated and outlive the call.
    check(unsafe {
        libc::renameatx_np(
            from_dir.as_raw_fd(),
            from.as_ptr(),
            to_dir.as_raw_fd(),
            to.as_ptr(),
            flags,
        )
    })
    .map(drop)
}

/// Linux network and user-space file systems by `statfs` `f_type` (design 2.2 lists NFS, CIFS,
/// SMB2, 9P and FUSE; the older SMB, the other network file systems, the cluster file systems on
/// shared disks (Lustre, GFS2, OCFS2) and VirtualBox shared folders are added). `None` means
/// local.
pub fn remote_fs_name(magic: u64) -> Option<&'static str> {
    Some(match magic {
        0x0000_6969 => "nfs",
        0x0000_517b => "smb",
        0xff53_4d42 => "cifs",
        0xfe53_4d42 => "smb2",
        0x0102_1997 => "9p",
        0x6573_5546 => "fuse",
        0x5346_414f => "afs",
        0x6b41_4653 => "kafs",
        0x00c3_6400 => "ceph",
        0x7375_7245 => "coda",
        0x0000_564c => "ncp",
        0x0bd0_0bd0 => "lustre",
        0x0116_1970 => "gfs2",
        0x7461_636f => "ocfs2",
        0x786f_4256 => "vboxsf",
        _ => return None,
    })
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn locality(fd: BorrowedFd<'_>) -> io::Result<Locality> {
    let mut st = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: valid descriptor; `st` is writable memory of the size `fstatfs` fills.
    retry(|| check(unsafe { libc::fstatfs(fd.as_raw_fd(), st.as_mut_ptr()) }))?;
    // SAFETY: `fstatfs` succeeded, so it filled the whole structure.
    let st = unsafe { st.assume_init_ref() };
    // `f_type` is a signed or unsigned word depending on the architecture; the magic numbers
    // are 32-bit values.
    #[allow(clippy::unnecessary_cast)]
    let magic = (st.f_type as u64) & 0xffff_ffff;
    Ok(match remote_fs_name(magic) {
        Some(name) => Locality::Remote(name.to_owned()),
        None => Locality::Local,
    })
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn locality(fd: BorrowedFd<'_>) -> io::Result<Locality> {
    let mut st = MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: valid descriptor; `st` is writable memory of the size `fstatfs` fills.
    retry(|| check(unsafe { libc::fstatfs(fd.as_raw_fd(), st.as_mut_ptr()) }))?;
    // SAFETY: `fstatfs` succeeded, so it filled the whole structure.
    let st = unsafe { st.assume_init_ref() };
    // SAFETY: `f_fstypename` is a NUL-terminated array inside `st`.
    let name = unsafe { CStr::from_ptr(st.f_fstypename.as_ptr()) };
    let name = name.to_string_lossy();
    Ok(macos_locality(st.f_flags, &name))
}

/// `MNT_LOCAL` in `<sys/mount.h>`.
#[cfg(any(target_os = "macos", test))]
const MNT_LOCAL: u32 = 0x0000_1000;
/// `MNT_IGNORE_OWNERSHIP` (also named `MNT_UNKNOWNPERMISSIONS`) in `<sys/mount.h>`: the volume is
/// mounted so that the owner and mode of every file are ignored (the default for external drives
/// until "Ignore ownership on this volume" is turned off). Every account may then read and change
/// everything on it, whatever the mode bits say.
#[cfg(any(target_os = "macos", test))]
const MNT_IGNORE_OWNERSHIP: u32 = 0x0020_0000;

/// The macOS rule on the `statfs` flags and file system name: local, and owners not ignored.
#[cfg(any(target_os = "macos", test))]
fn macos_locality(flags: u32, fs_name: &str) -> Locality {
    if flags & MNT_LOCAL == 0 {
        Locality::Remote(fs_name.to_owned())
    } else if flags & MNT_IGNORE_OWNERSHIP != 0 {
        Locality::Remote(format!("{fs_name} (mounted with ownership ignored)"))
    } else {
        Locality::Local
    }
}

/// Whether an access control list on this open file or directory may grant access that the mode
/// bits don't show (design 2.2).
///
/// - macOS: any extended ACL entry counts (`acl_get_fd_np(ACL_TYPE_EXTENDED)`), allow or deny:
///   they apply regardless of the mode bits.
/// - Linux: always `false`. A POSIX ACL cannot grant more than its mask, and the mask is what the
///   group bits of the mode show; the owner and other entries are the mode bits themselves. So a
///   mode with no group/other bits has no effective ACL grants, and the mode checks in
///   [`crate::meta`] already cover it.
pub fn has_extended_acl(handle: &impl AsFd) -> io::Result<bool> {
    #[cfg(target_os = "macos")]
    {
        crate::macos::has_extended_acl(handle.as_fd())
    }
    #[cfg(target_os = "linux")]
    {
        let _ = handle;
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Dir, Locality, LockError, MNT_IGNORE_OWNERSHIP, MNT_LOCAL, macos_locality, remote_fs_name,
    };

    /// macOS (judged on Linux from the flags alone): only a local volume that keeps owners is
    /// local. A drive mounted with ownership ignored lets every account change everything.
    #[test]
    fn macos_volumes_that_ignore_owners_are_refused() {
        assert_eq!(macos_locality(MNT_LOCAL, "apfs"), Locality::Local);
        assert_eq!(macos_locality(MNT_LOCAL | 0x1, "apfs"), Locality::Local);
        assert_eq!(macos_locality(0, "smbfs"), Locality::Remote("smbfs".into()));
        let ignored = macos_locality(MNT_LOCAL | MNT_IGNORE_OWNERSHIP, "apfs");
        assert_eq!(
            ignored,
            Locality::Remote("apfs (mounted with ownership ignored)".into())
        );
        assert!(matches!(
            macos_locality(MNT_IGNORE_OWNERSHIP, "msdos"),
            Locality::Remote(_)
        ));
    }

    /// `/` is opened only to go through it, and checked like every folder on a path.
    #[test]
    fn the_root_is_opened_for_search_only() {
        let root = Dir::open_root(crate::ids::current_uid()).unwrap();
        assert_eq!(root.path(), std::path::Path::new("/"));
        assert!(root.search_only);
        assert!(root.meta().unwrap().kind() == crate::Kind::Dir);
    }

    /// A created folder is flushed with its parent; an empty one can be removed again.
    #[test]
    fn folders_are_created_flushed_and_removed() {
        let t = temp("create-flushed");
        let d = Dir::open_checked(&t.0, crate::ids::current_uid()).unwrap();
        let name = OsStr::new("sub");
        let sub = d.create_dir_flushed(name).unwrap();
        assert!(sub.meta().unwrap().kind() == crate::Kind::Dir);
        assert!(matches!(
            d.create_dir_flushed(name),
            Err(super::Error::Exists)
        ));
        drop(sub);
        d.remove_dir(name).unwrap();
        assert!(!t.0.join("sub").exists());
        assert!(d.remove_dir(name).unwrap_err().is_not_found());
    }
    /// `entries_max` stops at `max` names and says that there were more; `entries` reads them
    /// all.
    #[test]
    fn listings_can_be_bounded() {
        let t = temp("entries-max");
        for i in 0..10 {
            std::fs::write(t.0.join(format!("f{i}")), b"").unwrap();
        }
        let d = Dir::open_checked(&t.0, crate::ids::current_uid()).unwrap();
        assert_eq!(d.entries().unwrap().len(), 10);
        let (some, more) = d.entries_max(4).unwrap();
        assert_eq!((some.len(), more), (4, true));
        let (all, more) = d.entries_max(10).unwrap();
        assert_eq!((all.len(), more), (10, false));
        let (none, more) = d.entries_max(0).unwrap();
        assert_eq!((none.len(), more), (0, true));
    }
    use std::ffi::OsStr;
    use std::path::PathBuf;

    /// A fresh 0700 folder under the canonical temporary folder, removed on drop.
    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn temp(tag: &str) -> Temp {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let p = base.join(format!("bridge-os-unit-{tag}-{}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        Temp(p)
    }

    /// The name is checked again after the `flock`: a lock on a file that was replaced or removed
    /// in the meantime is let go, never reported as held.
    #[test]
    fn lock_file_refuses_a_name_changed_while_locking() {
        let t = temp("lock-swap");
        let d = Dir::open_checked(&t.0, crate::ids::current_uid()).unwrap();
        let name = OsStr::new("bridge.lock");
        let lock = t.0.join(name);

        // replaced by another file
        let r = d.lock_file_then(name, || {
            std::fs::write(t.0.join("other"), b"").unwrap();
            std::fs::rename(t.0.join("other"), &lock).unwrap();
        });
        assert!(matches!(r, Err(LockError::Replaced)), "{r:?}");
        // the replacement is not locked by the failed attempt
        drop(d.lock_file(name).unwrap());

        // removed
        let r = d.lock_file_then(name, || std::fs::remove_file(&lock).unwrap());
        assert!(matches!(r, Err(LockError::Replaced)), "{r:?}");

        // left alone: locked, and the name is the locked file
        let held = d.lock_file_then(name, || {}).unwrap();
        let m = crate::Meta::of(held.file()).unwrap();
        assert!(m.same_object(&d.stat_at(name).unwrap()));
    }

    #[test]
    fn remote_magics() {
        for (magic, name) in [
            (0x6969, "nfs"),
            (0xff53_4d42, "cifs"),
            (0xfe53_4d42, "smb2"),
            (0x0102_1997, "9p"),
            (0x6573_5546, "fuse"),
            (0x0bd0_0bd0, "lustre"),
            (0x0116_1970, "gfs2"),
            (0x7461_636f, "ocfs2"),
            (0x786f_4256, "vboxsf"),
        ] {
            assert_eq!(remote_fs_name(magic), Some(name));
        }
        // ext4, xfs, btrfs, tmpfs, overlayfs, zfs, f2fs
        for local in [
            0xef53,
            0x5846_5342,
            0x9123_683e,
            0x0102_1994,
            0x794c_7630,
            0x2fc1_2fc1,
            0xf2f5_2010,
        ] {
            assert_eq!(remote_fs_name(local), None, "{local:x}");
        }
    }
}
