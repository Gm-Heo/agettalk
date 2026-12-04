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
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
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

/// Whether a file system is on this machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Locality {
    Local,
    /// A network or user-space file system; the text names it for messages.
    Remote(String),
}

/// An open directory. Closed on drop. The descriptor is close-on-exec, like every descriptor
/// this crate opens, so child processes never inherit it.
#[derive(Debug)]
pub struct Dir {
    fd: OwnedFd,
    path: PathBuf,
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
    #[error("{0}")]
    Other(#[from] Error),
}

const DIR_FLAGS: libc::c_int =
    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NOCTTY;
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
        let mut at = PathBuf::from("/");
        // The directory argument is ignored for an absolute name.
        let fd =
            openat_raw(libc::AT_FDCWD, c"/", DIR_FLAGS).map_err(|e| fail(&at, Error::Io(e)))?;
        let mut dir = Dir {
            fd,
            path: at.clone(),
        };
        dir.check_ancestor(me).map_err(|e| fail(&at, e))?;
        for part in parts {
            let name = part.as_os_str();
            at.push(name);
            dir = dir.open_dir(name).map_err(|e| fail(&at, e))?;
            dir.check_ancestor(me).map_err(|e| fail(&at, e))?;
        }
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

    /// Open the subdirectory `name` without following a link. Checks nothing about its owner or
    /// mode.
    pub fn open_dir(&self, name: &OsStr) -> Result<Dir, Error> {
        let c = name_of(name)?;
        let fd = openat(self.as_fd(), &c, DIR_FLAGS)
            .map_err(|e| classify_open_error(self.as_fd(), &c, e))?;
        Ok(Dir {
            fd,
            path: self.path.join(name),
        })
    }

    /// Create the subdirectory `name` with mode 0700 (set exactly, whatever the umask) and open
    /// it. [`Error::Exists`] if the name exists in any form, a link included.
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

    /// The names in this directory, without `.` and `..`, in no particular order.
    #[allow(unsafe_code)]
    pub fn entries(&self) -> Result<Vec<OsString>, Error> {
        // A duplicate, because `closedir` closes the descriptor it was given.
        let dup = retry(|| {
            // SAFETY: plain call on a valid descriptor.
            check(unsafe { libc::fcntl(self.fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) })
        })?;
        // SAFETY: `dup` is a valid directory descriptor that nothing else owns; on success the
        // stream owns it.
        let stream = unsafe { libc::fdopendir(dup) };
        if stream.is_null() {
            let e = io::Error::last_os_error();
            // SAFETY: `fdopendir` failed, so `dup` is still ours to close.
            drop(unsafe { OwnedFd::from_raw_fd(dup) });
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
        // The duplicate shares the read position with `self.fd`: start from the beginning.
        // SAFETY: valid, open stream.
        unsafe { libc::rewinddir(stream.0) };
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
            let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) }.to_bytes();
            if name != b"." && name != b".." {
                names.push(OsStr::from_bytes(name).to_os_string());
            }
        }
        Ok(names)
    }

    /// Flush this directory's entries to disk (after a create or rename in it). On macOS with
    /// `F_FULLFSYNC`, which also empties the drive's cache, like `File::sync_all` does there.
    #[allow(unsafe_code)]
    pub fn sync(&self) -> io::Result<()> {
        let fd = self.fd.as_raw_fd();
        #[cfg(target_os = "macos")]
        {
            // SAFETY: plain call on a valid descriptor.
            if retry(|| check(unsafe { libc::fcntl(fd, libc::F_FULLFSYNC) })).is_ok() {
                return Ok(());
            }
            // Not supported by this file system: an ordinary fsync is the best there is.
        }
        // SAFETY: plain call on a valid descriptor.
        retry(|| check(unsafe { libc::fsync(fd) })).map(drop)
    }

    /// Rename `from` (in this directory) to `to` in `to_dir` **only if `to` does not exist**,
    /// atomically (Linux `renameat2(RENAME_NOREPLACE)`, macOS `renameatx_np(RENAME_EXCL)`; works
    /// for directories too, also onto an empty directory that a plain `rename` would replace).
    /// [`Error::Exists`] leaves both names untouched. A file system without this support fails
    /// with an error; there is no non-atomic fallback. Both directories are flushed afterwards.
    pub fn rename_noreplace(&self, from: &OsStr, to_dir: &Dir, to: &OsStr) -> Result<(), Error> {
        self.rename(from, to_dir, to, false)
    }

    /// Rename `from` to `to` in `to_dir`, atomically replacing a file `to` (a reader sees the old
    /// or the new file, never neither). Both directories are flushed afterwards.
    pub fn rename_replace(&self, from: &OsStr, to_dir: &Dir, to: &OsStr) -> Result<(), Error> {
        self.rename(from, to_dir, to, true)
    }

    fn rename(&self, from: &OsStr, to_dir: &Dir, to: &OsStr, replace: bool) -> Result<(), Error> {
        let (from_c, to_c) = (name_of(from)?, name_of(to)?);
        retry(|| rename_at(self.as_fd(), &from_c, to_dir.as_fd(), &to_c, replace)).map_err(
            |e| {
                if !replace && errno_is(&e, libc::EEXIST) {
                    Error::Exists
                } else {
                    Error::Io(e)
                }
            },
        )?;
        to_dir.sync()?;
        if !self.meta()?.same_object(&to_dir.meta()?) {
            self.sync()?;
        }
        Ok(())
    }

    /// Open or create the lock file `name` (0600 when created; an existing one is not changed),
    /// without following a link, and take an exclusive `flock` without waiting (design 2.2
    /// "단일 인스턴스"). The lock belongs to this open file description: another open of the same
    /// file, in this process or another, gets [`LockError::InUse`].
    #[allow(unsafe_code)]
    pub fn lock_file(&self, name: &OsStr) -> Result<LockFile, LockError> {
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
        Ok(LockFile { file })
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
    /// `MNT_LOCAL` is set.
    pub fn locality(&self) -> io::Result<Locality> {
        locality(self.as_fd())
    }

    /// Whether an access control list grants something the mode bits don't show. See
    /// [`has_extended_acl`].
    pub fn has_extended_acl(&self) -> io::Result<bool> {
        has_extended_acl(self)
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
/// SMB2, 9P and FUSE; the older SMB and the other network file systems are added). `None` means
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
    if st.f_flags & (libc::MNT_LOCAL as u32) != 0 {
        return Ok(Locality::Local);
    }
    // SAFETY: `f_fstypename` is a NUL-terminated array inside `st`.
    let name = unsafe { CStr::from_ptr(st.f_fstypename.as_ptr()) };
    Ok(Locality::Remote(name.to_string_lossy().into_owned()))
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
    use super::remote_fs_name;

    #[test]
    fn remote_magics() {
        for (magic, name) in [
            (0x6969, "nfs"),
            (0xff53_4d42, "cifs"),
            (0xfe53_4d42, "smb2"),
            (0x0102_1997, "9p"),
            (0x6573_5546, "fuse"),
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
