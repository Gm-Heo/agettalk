//! Linux and macOS side of [`super`]: the link-free walk to the file, the owner and mode rules,
//! and the image and working folder of a started process.
//!
//! macOS parts (`running_image`, `check_running_cwd`, `pid_path`): **macOS 미검증** — written
//! against the libc declarations and type-checked only; never run on a Mac.

use std::ffi::{CString, OsStr};
use std::fs::File;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use super::{FileId, IdentityError, Opened};
use crate::dir::{Dir, Error as DirError, WalkError};
use crate::ids::current_uid;
use crate::meta::{Kind, Meta, Violation};

const SET_ID: u32 = 0o6000;
/// Write for group or other.
const GO_WRITE: u32 = 0o022;

/// Size and change time of the held file when it was opened: a write in place changes the change
/// time even when the size stays. ctime is a coarse clock, so a change inside the same tick is
/// not seen; the only writers are the owner and root, and size and hash are checked separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Stamp {
    size: u64,
    ctime: (i64, i64),
}

/// The held folder.
#[derive(Debug)]
pub(super) struct DirHandle {
    _dir: Dir,
}

impl DirHandle {
    pub(crate) fn dir(&self) -> &Dir {
        &self._dir
    }
}

/// Why a file or its parent folder fails the rules of design §3.5 step 2. Pure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rule {
    NotAFile,
    SetId { mode: u32 },
    Owner { uid: u32 },
    Mode { mode: u32 },
}

/// The executable or entry file: a regular file, neither setuid nor setgid, owned by `me` or
/// root, not writable by group or others.
fn check_file(m: &Meta, me: u32) -> Result<(), Rule> {
    if m.kind() != Kind::File {
        return Err(Rule::NotAFile);
    }
    if m.perm() & SET_ID != 0 {
        return Err(Rule::SetId { mode: m.perm() });
    }
    check_owner_and_write(m, me)
}

/// The folder that holds the file: owned by `me` or root and not writable by group or others,
/// sticky or not (a sticky `/tmp` lets anyone create the name before the file is approved).
fn check_parent(m: &Meta, me: u32) -> Result<(), Rule> {
    check_owner_and_write(m, me)
}

fn check_owner_and_write(m: &Meta, me: u32) -> Result<(), Rule> {
    if m.uid != 0 && m.uid != me {
        return Err(Rule::Owner { uid: m.uid });
    }
    if m.perm() & GO_WRITE != 0 {
        return Err(Rule::Mode { mode: m.perm() });
    }
    Ok(())
}

fn rule_error(at: &Path, r: Rule) -> IdentityError {
    match r {
        Rule::NotAFile => IdentityError::NotAFile,
        Rule::SetId { mode } => IdentityError::SetId { mode },
        Rule::Owner { uid } => IdentityError::Owner {
            at: at.to_path_buf(),
            uid,
        },
        Rule::Mode { mode } => IdentityError::Mode {
            at: at.to_path_buf(),
            mode,
        },
    }
}

/// A walk error. `expected` is what the failing name should have been (`WrongKind`).
fn dir_error(at: &Path, e: DirError, expected: Kind) -> IdentityError {
    match e {
        DirError::Link => IdentityError::Link {
            at: at.to_path_buf(),
        },
        DirError::WrongKind { .. } if expected == Kind::File => IdentityError::NotAFile,
        DirError::WrongKind { .. } => IdentityError::NotADirectory,
        DirError::Unsafe(Violation::Owner { uid }) => IdentityError::Owner {
            at: at.to_path_buf(),
            uid,
        },
        DirError::Unsafe(
            Violation::WritableByOthers { mode } | Violation::AccessibleByOthers { mode },
        ) => IdentityError::Mode {
            at: at.to_path_buf(),
            mode,
        },
        DirError::Unsafe(Violation::WrongKind { .. }) => IdentityError::NotADirectory,
        DirError::Unsafe(Violation::HardLinked { .. }) | DirError::BadPath => {
            IdentityError::Io(io::ErrorKind::InvalidInput.into())
        }
        DirError::Io(e) | DirError::NotFlushed(e) => IdentityError::Io(e),
        DirError::Exists => IdentityError::Io(io::ErrorKind::AlreadyExists.into()),
    }
}

fn walk_error(w: WalkError) -> IdentityError {
    dir_error(&w.at, w.error, Kind::Dir)
}

pub(super) fn open_file(path: &Path, expected: Option<&Path>) -> Result<Opened, IdentityError> {
    // Step 1: the canonical path now, compared before anything is opened.
    let canonical = std::fs::canonicalize(path)?;
    if let Some(expected) = expected
        && canonical.as_os_str() != expected.as_os_str()
    {
        return Err(IdentityError::PathMismatch { found: canonical });
    }
    let (Some(parent), Some(name)) = (canonical.parent(), canonical.file_name()) else {
        return Err(IdentityError::NotAFile);
    };
    let me = current_uid();
    // Step 2: from `/` to the parent without following a link, every folder on the way owned by
    // root or `me` and not writable by others (except a root-owned sticky folder), then the
    // stricter parent rule, then the file by name below the held parent: what is opened is the
    // file at the canonical path, whatever is renamed above it meanwhile.
    let dir = Dir::open_checked(parent, me).map_err(walk_error)?;
    check_parent(&dir.meta()?, me).map_err(|r| rule_error(parent, r))?;
    // O_RDONLY | O_NOFOLLOW | O_CLOEXEC (and O_NOCTTY | O_NONBLOCK, so a FIFO put in its place
    // cannot hang the open); anything but a regular file is refused.
    let file = dir
        .open_file(name, false)
        .map_err(|e| dir_error(&canonical, e, Kind::File))?;
    let (meta, stamp) = fstat(&file)?;
    check_file(&meta, me).map_err(|r| rule_error(&canonical, r))?;
    Ok(Opened {
        file,
        canonical,
        file_id: id_of(&meta),
        size: meta.size,
        stamp,
    })
}

pub(super) fn check_unchanged(file: &File, stamp: &Stamp) -> Result<(), IdentityError> {
    let (_, now) = fstat(file)?;
    if now != *stamp {
        return Err(IdentityError::ChangedWhileHeld);
    }
    Ok(())
}

pub(super) fn open_dir(
    path: &Path,
    expected: Option<&Path>,
) -> Result<(DirHandle, PathBuf, FileId), IdentityError> {
    let canonical = std::fs::canonicalize(path)?;
    if let Some(expected) = expected
        && canonical.as_os_str() != expected.as_os_str()
    {
        return Err(IdentityError::CwdMismatch { found: canonical });
    }
    // From `/` one name at a time, each `O_DIRECTORY | O_NOFOLLOW`; the last opened for reading.
    // No owner or mode rule: a working folder may be shared (design §3.5 step 3 asks only for
    // the canonical path).
    let me = current_uid();
    let mut dir = Dir::open_root(me).map_err(|e| dir_error(Path::new("/"), e, Kind::Dir))?;
    let mut parts = canonical.components();
    if parts.next() != Some(Component::RootDir) {
        return Err(IdentityError::NotAbsolute);
    }
    let names: Vec<&OsStr> = parts
        .map(|c| match c {
            Component::Normal(n) => Ok(n),
            _ => Err(IdentityError::CwdMismatch {
                found: canonical.clone(),
            }),
        })
        .collect::<Result<_, _>>()?;
    let mut at = PathBuf::from("/");
    for (i, name) in names.iter().enumerate() {
        at.push(name);
        dir = if i + 1 == names.len() {
            dir.open_dir(name)
        } else {
            dir.open_dir_search(name)
        }
        .map_err(|e| dir_error(&at, e, Kind::Dir))?;
    }
    let meta = dir.meta()?;
    if meta.kind() != Kind::Dir {
        return Err(IdentityError::NotADirectory);
    }
    Ok((DirHandle { _dir: dir }, canonical, id_of(&meta)))
}

fn id_of(m: &Meta) -> FileId {
    FileId::Unix {
        dev: m.dev,
        ino: m.ino,
    }
}

/// `fstat` with the change time, which [`Meta`] does not carry.
#[allow(unsafe_code)]
#[allow(clippy::unnecessary_cast)] // `time_t` and the nanosecond field differ by target
fn fstat(file: &impl AsFd) -> io::Result<(Meta, Stamp)> {
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: the descriptor is valid while `file` is borrowed; `st` is writable memory of the
    // size `fstat` fills.
    crate::sys::check(unsafe { libc::fstat(file.as_fd().as_raw_fd(), st.as_mut_ptr()) })?;
    // SAFETY: `fstat` succeeded, so it filled the whole structure.
    let st = unsafe { st.assume_init_ref() };
    let meta = Meta::from_stat(st);
    let stamp = Stamp {
        size: meta.size,
        ctime: (st.st_ctime as i64, st.st_ctime_nsec as i64),
    };
    Ok((meta, stamp))
}

/// `stat` of a path, links followed (for `/proc/<pid>/exe` that is the running image itself,
/// even if its name was removed).
#[allow(unsafe_code)]
fn stat_path(p: &Path) -> io::Result<Meta> {
    let c = CString::new(p.as_os_str().as_bytes())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `c` is NUL-terminated and outlives the call; `st` is writable memory of the size
    // `stat` fills.
    crate::sys::check(unsafe { libc::stat(c.as_ptr(), st.as_mut_ptr()) })?;
    // SAFETY: `stat` succeeded, so it filled the whole structure.
    Ok(Meta::from_stat(unsafe { st.assume_init_ref() }))
}

/// `None` while the child still runs the Bridge's own executable (forked, not yet `execve`d).
#[cfg(target_os = "linux")]
pub(super) fn running_image(pid: u32) -> Result<Option<FileId>, IdentityError> {
    let image = stat_path(Path::new(&format!("/proc/{pid}/exe")))?;
    let own = stat_path(Path::new("/proc/self/exe"))?;
    if image.same_object(&own) {
        return Ok(None);
    }
    Ok(Some(id_of(&image)))
}

#[cfg(target_os = "linux")]
pub(super) fn check_running_cwd(pid: u32, dir: FileId) -> Result<(), IdentityError> {
    let found = id_of(&stat_path(Path::new(&format!("/proc/{pid}/cwd")))?);
    if found != dir {
        return Err(IdentityError::RunningCwdMismatch { found });
    }
    Ok(())
}

/// macOS 미검증. `proc_pidpath`, then `stat` of that path. Between the two the name could be
/// pointed at another file, but only by an account that may write in the folders on the way,
/// which [`open_file`] allowed to root and the current user only.
#[cfg(target_os = "macos")]
pub(super) fn running_image(pid: u32) -> Result<Option<FileId>, IdentityError> {
    let pid =
        libc::pid_t::try_from(pid).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let image = stat_path(&pid_path(pid)?)?;
    let own_pid = libc::pid_t::try_from(std::process::id())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let own = stat_path(&pid_path(own_pid)?)?;
    if image.same_object(&own) {
        return Ok(None);
    }
    Ok(Some(id_of(&image)))
}

/// macOS 미검증. `proc_pidpath` into a `PROC_PIDPATHINFO_MAXSIZE` buffer.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn pid_path(pid: libc::pid_t) -> io::Result<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: `buf` is writable for the given number of bytes; the call returns the length of
    // the path it wrote (without NUL), or 0 and sets errno.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if n <= 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(n as usize);
    Ok(PathBuf::from(std::ffi::OsString::from_vec(buf)))
}

/// macOS 미검증. `proc_pidinfo(PROC_PIDVNODEPATHINFO)`: device and inode of the working folder
/// (`pvi_cdir`). The device number is kept as `Meta` keeps it (32 bits).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub(super) fn check_running_cwd(pid: u32, dir: FileId) -> Result<(), IdentityError> {
    let pid =
        libc::pid_t::try_from(pid).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let size = size_of::<libc::proc_vnodepathinfo>();
    let mut info = MaybeUninit::<libc::proc_vnodepathinfo>::zeroed();
    // SAFETY: `info` is writable for `size` bytes; the call writes at most that many and
    // returns how many it wrote, or 0 or less on failure.
    let n = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDVNODEPATHINFO,
            0,
            info.as_mut_ptr().cast(),
            size as libc::c_int,
        )
    };
    if n <= 0 {
        return Err(io::Error::last_os_error().into());
    }
    if n as usize != size {
        return Err(io::Error::from(io::ErrorKind::InvalidData).into());
    }
    // SAFETY: zero-initialised plain data, fully written by the call.
    let info = unsafe { info.assume_init() };
    let st = &info.pvi_cdir.vip_vi.vi_stat;
    let found = FileId::Unix {
        dev: u64::from(st.vst_dev),
        ino: st.vst_ino,
    };
    if found != dir {
        return Err(IdentityError::RunningCwdMismatch { found });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: u32 = 1000;
    const OTHER: u32 = 1001;
    const S_IFREG: u32 = 0o100_000;
    const S_IFDIR: u32 = 0o040_000;

    fn meta(kind: u32, perm: u32, uid: u32) -> Meta {
        Meta {
            dev: 1,
            ino: 2,
            mode: kind | perm,
            uid,
            gid: uid,
            nlink: 1,
            size: 10,
        }
    }

    #[test]
    fn file_rules() {
        for (perm, uid) in [
            (0o755, ME),
            (0o700, ME),
            (0o755, 0),
            (0o555, 0),
            (0o750, ME),
        ] {
            assert_eq!(
                check_file(&meta(S_IFREG, perm, uid), ME),
                Ok(()),
                "{perm:o}"
            );
        }
        for perm in [0o4755, 0o2755, 0o6755, 0o4700] {
            assert_eq!(
                check_file(&meta(S_IFREG, perm, ME), ME),
                Err(Rule::SetId { mode: perm }),
                "{perm:o}"
            );
        }
        for perm in [0o775, 0o757, 0o777, 0o720, 0o702] {
            assert_eq!(
                check_file(&meta(S_IFREG, perm, ME), ME),
                Err(Rule::Mode { mode: perm }),
                "{perm:o}"
            );
        }
        assert_eq!(
            check_file(&meta(S_IFREG, 0o755, OTHER), ME),
            Err(Rule::Owner { uid: OTHER })
        );
        assert_eq!(
            check_file(&meta(S_IFDIR, 0o755, ME), ME),
            Err(Rule::NotAFile)
        );
    }

    #[test]
    fn parent_rules() {
        for (perm, uid) in [(0o755, 0), (0o700, ME), (0o711, 0)] {
            assert_eq!(check_parent(&meta(S_IFDIR, perm, uid), ME), Ok(()));
        }
        // No sticky exception for the folder that holds the executable.
        for (perm, uid) in [(0o1777, 0), (0o775, ME), (0o757, 0), (0o2775, ME)] {
            assert_eq!(
                check_parent(&meta(S_IFDIR, perm, uid), ME),
                Err(Rule::Mode { mode: perm }),
                "{perm:o}"
            );
        }
        assert_eq!(
            check_parent(&meta(S_IFDIR, 0o755, OTHER), ME),
            Err(Rule::Owner { uid: OTHER })
        );
    }
}
