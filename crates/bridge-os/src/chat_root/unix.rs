//! Linux and macOS side of [`super`]: owner and mode of the root, file system locality and mount
//! points, and project folders reached with `*at` calls below the held root.
//!
//! macOS: written for it and type-checked with the rest of the crate; the `chat_root` tests have
//! not been run on a Mac (**macOS 미검증**).

use std::ffi::OsStr;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use super::{ForbiddenReason, OwnerFileError, PlaceError, RootError, RootWarning, UserId};
use crate::dir::{Error as DirError, Locality};
use crate::exe_identity::{FileId, HeldDir};
use crate::ids::current_uid;
use crate::meta::{Kind, Meta};

/// The uid.
pub(super) type RawUser = u32;

/// Write for group or other.
const GO_WRITE: u32 = 0o022;

pub(super) fn current_user() -> io::Result<RawUser> {
    Ok(current_uid())
}

pub(super) fn default_system_dirs() -> Vec<PathBuf> {
    let mut dirs = vec![
        "/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/libx32", "/proc", "/run",
        "/sbin", "/snap", "/sys", "/usr", "/var",
    ];
    if cfg!(target_os = "macos") {
        dirs.extend(["/System", "/Library", "/private", "/cores"]);
    }
    dirs.into_iter().map(PathBuf::from).collect()
}

/// Nothing to refuse by string on Unix (NUL is refused by the caller).
pub(super) fn check_path_string(_p: &Path) -> Result<(), RootError> {
    Ok(())
}

pub(super) fn is_link(p: &Path) -> io::Result<bool> {
    Ok(std::fs::symlink_metadata(p)?.file_type().is_symlink())
}

/// A network or user-space file system ([`crate::dir::Dir::locality`]) is a network folder; the
/// top of a mounted file system (its device differs from its parent's) is a file system root.
pub(super) fn check_location(held: &HeldDir) -> Result<(), RootError> {
    let dir = held.unix_dir();
    if let Locality::Remote(_) = dir.locality().map_err(RootError::Io)? {
        return Err(RootError::Forbidden(ForbiddenReason::Network));
    }
    let meta = dir.meta().map_err(RootError::Io)?;
    if let Some(parent) = held.canonical_path().parent() {
        let up = std::fs::metadata(parent).map_err(RootError::Io)?;
        if up.dev() != meta.dev {
            return Err(RootError::Forbidden(ForbiddenReason::FilesystemRoot));
        }
    }
    Ok(())
}

/// Owner must be `user`, no write bit for group or others (design §1.4 step 3). Read on the held
/// handle.
pub(super) fn check_owner(held: &HeldDir, user: &UserId) -> Result<Vec<RootWarning>, RootError> {
    let meta = held.unix_dir().meta().map_err(RootError::Io)?;
    owner_rule(&meta, user.uid())?;
    Ok(Vec::new())
}

/// The same rule at a lane start, for the uid of this process.
pub(super) fn recheck_owner(held: &HeldDir) -> Result<(), RootError> {
    let meta = held.unix_dir().meta().map_err(RootError::Io)?;
    owner_rule(&meta, current_uid())
}

/// Pure.
fn owner_rule(m: &Meta, me: u32) -> Result<(), RootError> {
    if m.uid != me {
        return Err(RootError::UnsafeOwner { uid: m.uid });
    }
    if m.perm() & GO_WRITE != 0 {
        return Err(RootError::UnsafeMode { mode: m.perm() });
    }
    Ok(())
}

/// Folder names among the first `max` entries of the held root (`lstat` of each, links are not
/// folders), and whether it has more entries (not read). Entries that vanish meanwhile and names
/// that are not UTF-8 are left out.
pub(super) fn subdir_names(root: &HeldDir, max: usize) -> Result<(Vec<String>, bool), RootError> {
    let dir = root.unix_dir();
    let (entries, more) = dir.entries_max(max).map_err(dir_io)?;
    let mut names = Vec::new();
    for name in entries {
        let Ok(m) = dir.stat_at(&name) else { continue };
        if m.kind() != Kind::Dir {
            continue;
        }
        if let Ok(name) = name.into_string() {
            names.push(name);
        }
    }
    Ok((names, more))
}

/// `name` is among the first `max` entries of the held root, byte for byte.
pub(super) fn has_exact_entry(root: &HeldDir, name: &str, max: usize) -> Result<bool, RootError> {
    let (entries, _) = root.unix_dir().entries_max(max).map_err(dir_io)?;
    Ok(entries.iter().any(|n| n.as_os_str() == OsStr::new(name)))
}

/// `openat(O_DIRECTORY | O_NOFOLLOW)` of `name` below the held root: a link is refused, never
/// followed. The file ID is compared with the open by path afterwards.
pub(super) fn project_by_handle(root: &HeldDir, name: &str) -> Result<Option<FileId>, RootError> {
    match root.unix_dir().open_dir(OsStr::new(name)) {
        Ok(d) => {
            let m = d.meta().map_err(RootError::Io)?;
            Ok(Some(FileId::Unix {
                dev: m.dev,
                ino: m.ino,
            }))
        }
        Err(DirError::Link) => Err(RootError::ProjectEscapes),
        Err(e) if e.is_not_found() => Err(RootError::UnknownProject),
        Err(DirError::WrongKind { .. } | DirError::BadPath) => Err(RootError::UnknownProject),
        Err(e) => Err(dir_io(e)),
    }
}

/// `mkdirat(name, 0700)` below the held root, the root flushed (`AlreadyExists` when the name is
/// taken in any form, a link included).
pub(super) fn create_dir_below(root: &HeldDir, name: &str) -> io::Result<()> {
    match root.unix_dir().create_dir_flushed(OsStr::new(name)) {
        Ok(_) => Ok(()),
        Err(DirError::Exists) => Err(io::ErrorKind::AlreadyExists.into()),
        Err(DirError::Io(e)) => Err(e),
        Err(other) => Err(io::Error::other(other.to_string())),
    }
}

/// `unlinkat(AT_REMOVEDIR)` of `name` below the held root when it is a folder (opened with
/// `O_NOFOLLOW`) with the ID `expected` (any when `None`). Not empty, missing, a link or another
/// folder: `Ok(false)`, nothing removed.
pub(super) fn remove_empty_dir_below(
    root: &HeldDir,
    name: &str,
    expected: Option<FileId>,
) -> io::Result<bool> {
    let dir = root.unix_dir();
    let id = match dir.open_dir(OsStr::new(name)) {
        Ok(d) => {
            let m = d.meta()?;
            FileId::Unix {
                dev: m.dev,
                ino: m.ino,
            }
        }
        Err(DirError::Io(e)) if !matches!(e.kind(), io::ErrorKind::NotFound) => return Err(e),
        Err(_) => return Ok(false),
    };
    if expected.is_some_and(|e| e != id) {
        return Ok(false);
    }
    match dir.remove_dir(OsStr::new(name)) {
        Ok(()) => Ok(true),
        Err(DirError::Io(e))
            if e.raw_os_error() == Some(libc::ENOTEMPTY)
                || e.raw_os_error() == Some(libc::EEXIST)
                || e.kind() == io::ErrorKind::NotFound =>
        {
            Ok(false)
        }
        Err(DirError::Io(e)) => Err(e),
        Err(other) => Err(io::Error::other(other.to_string())),
    }
}

/// [`super::read_owner_file`]: `lstat` first (a link is refused, not followed), then the open
/// with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, then the opened file must be the one looked at
/// (device and inode) and a regular file within `max`.
pub(super) fn open_owner_file(p: &Path, max: u64) -> Result<std::fs::File, OwnerFileError> {
    use std::os::unix::fs::OpenOptionsExt;
    let before = std::fs::symlink_metadata(p).map_err(|_| OwnerFileError::Unreadable)?;
    if before.file_type().is_symlink() {
        return Err(OwnerFileError::Link);
    }
    if !before.file_type().is_file() {
        return Err(OwnerFileError::NotFile);
    }
    if before.len() > max {
        return Err(OwnerFileError::TooLarge);
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(p)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                OwnerFileError::Link
            } else {
                OwnerFileError::Unreadable
            }
        })?;
    let after = file.metadata().map_err(|_| OwnerFileError::Unreadable)?;
    if !after.file_type().is_file() {
        return Err(OwnerFileError::NotFile);
    }
    if (after.dev(), after.ino()) != (before.dev(), before.ino()) {
        return Err(OwnerFileError::Changed);
    }
    if after.len() > max {
        return Err(OwnerFileError::TooLarge);
    }
    Ok(file)
}

/// Device and inode of an open file.
pub(super) fn handle_id(f: &std::fs::File) -> io::Result<FileId> {
    let m = f.metadata()?;
    Ok(FileId::Unix {
        dev: m.dev(),
        ino: m.ino(),
    })
}

/// Device and inode of the folder at `p`, links followed (`stat`).
pub(super) fn dir_id(p: &Path) -> io::Result<FileId> {
    let m = std::fs::metadata(p)?;
    Ok(FileId::Unix {
        dev: m.dev(),
        ino: m.ino(),
    })
}

/// Device and inode of the folder at `p` itself, never followed: `open(O_RDONLY | O_DIRECTORY |
/// O_NOFOLLOW | O_CLOEXEC)` (a link fails with `ELOOP`, anything but a folder with `ENOTDIR`),
/// then `fstat` of the handle.
pub(super) fn folder_id_nofollow(p: &Path) -> Result<FileId, super::RoomFileError> {
    use super::RoomFileError;
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(p)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => RoomFileError::Link,
            // Some kernels answer `ENOTDIR` for a link with `O_DIRECTORY`; tell them apart.
            _ if is_link(p).unwrap_or(false) => RoomFileError::Link,
            Some(libc::ENOTDIR) => RoomFileError::NotFile,
            _ => RoomFileError::Unreadable,
        })?;
    let m = file.metadata().map_err(|_| RoomFileError::Unreadable)?;
    if !m.is_dir() {
        return Err(RoomFileError::NotFile);
    }
    Ok(FileId::Unix {
        dev: m.dev(),
        ino: m.ino(),
    })
}

/// How many names (hard links) the open file has (`fstat`'s `st_nlink`).
pub(super) fn link_count(f: &std::fs::File) -> io::Result<u64> {
    Ok(f.metadata()?.nlink())
}

pub(super) fn name_is_not_device(_name: &str) -> bool {
    true
}

fn dir_file_id(d: &crate::dir::Dir) -> Result<FileId, PlaceError> {
    let m = d.meta().map_err(|_| PlaceError::Folder)?;
    Ok(FileId::Unix {
        dev: m.dev,
        ino: m.ino,
    })
}

/// `openat(O_DIRECTORY | O_NOFOLLOW)` of `sub` below the held room: a link or anything but a
/// folder is [`PlaceError::Folder`]; missing, `mkdirat(0700)` (the room flushed). Its device and
/// inode.
pub(super) fn open_or_make_subdir(room: &HeldDir, sub: &str) -> Result<FileId, PlaceError> {
    let d = room.unix_dir();
    let name = OsStr::new(sub);
    let dir = match d.open_dir(name) {
        Ok(x) => x,
        Err(e) if e.is_not_found() => match d.create_dir_flushed(name) {
            Ok(x) => x,
            Err(DirError::Exists) => d.open_dir(name).map_err(|_| PlaceError::Folder)?,
            Err(_) => return Err(PlaceError::Write),
        },
        Err(_) => return Err(PlaceError::Folder),
    };
    dir_file_id(&dir)
}

/// `openat(O_CREAT | O_EXCL | O_NOFOLLOW, 0600)` of `name` below `sub` (opened again without
/// following, and it must be the folder `sub_id`). A taken name is [`PlaceError::Exists`].
pub(super) fn create_new_file(
    room: &HeldDir,
    sub: &str,
    name: &str,
    sub_id: FileId,
) -> Result<NewFile, PlaceError> {
    let dir = room
        .unix_dir()
        .open_dir(OsStr::new(sub))
        .map_err(|_| PlaceError::Folder)?;
    if dir_file_id(&dir)? != sub_id {
        return Err(PlaceError::Folder);
    }
    let file = dir.create_file(OsStr::new(name)).map_err(|e| match e {
        DirError::Exists => PlaceError::Exists,
        DirError::BadPath => PlaceError::Refused,
        _ => PlaceError::Write,
    })?;
    Ok(NewFile {
        file,
        dir,
        name: name.into(),
    })
}

/// A file [`create_new_file`] made, with the sub-folder it was made in (held open).
pub(super) struct NewFile {
    pub(super) file: std::fs::File,
    dir: crate::dir::Dir,
    name: std::ffi::OsString,
}

impl NewFile {
    /// Remove this file from the folder it was made in (wherever that folder is now), only
    /// while the name there is still this file (device and inode). `false`: it may still be
    /// there.
    pub(super) fn discard(self) -> bool {
        let Ok(id) = handle_id(&self.file) else {
            return false;
        };
        drop(self.file);
        if let Ok(m) = self.dir.stat_at(&self.name)
            && m.kind() == Kind::File
            && (FileId::Unix {
                dev: m.dev,
                ino: m.ino,
            }) == id
        {
            return self.dir.remove_file(&self.name).is_ok();
        }
        false
    }
}

/// Remove the file at `p` when it is a regular file (`lstat`: not a link) and, when given, has
/// the device and inode `expected`. `Ok(false)`: nothing removed.
pub(super) fn remove_file_if(p: &Path, expected: Option<FileId>) -> io::Result<bool> {
    let m = match std::fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if !m.file_type().is_file() {
        return Ok(false);
    }
    if expected.is_some_and(|want| {
        want != FileId::Unix {
            dev: m.dev(),
            ino: m.ino(),
        }
    }) {
        return Ok(false);
    }
    std::fs::remove_file(p).map(|()| true)
}

/// `statvfs`: the blocks free to an unprivileged user times the fragment size.
#[allow(unsafe_code)]
pub(super) fn free_space(p: &Path) -> io::Result<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut st = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `c` is NUL-terminated and outlives the call; `st` is writable memory of the size
    // `statvfs` fills.
    crate::sys::check(unsafe { libc::statvfs(c.as_ptr(), st.as_mut_ptr()) })?;
    // SAFETY: `statvfs` succeeded, so it filled the structure.
    let st = unsafe { st.assume_init() };
    // The field types differ by OS (u32 on macOS, u64 on Linux).
    #[allow(clippy::useless_conversion)]
    Ok(u64::from(st.f_bavail).saturating_mul(u64::from(st.f_frsize)))
}

fn dir_io(e: DirError) -> RootError {
    match e {
        DirError::Io(e) => RootError::Io(e),
        other => RootError::Io(io::Error::other(other.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: u32 = 1000;

    fn meta(perm: u32, uid: u32) -> Meta {
        Meta {
            dev: 1,
            ino: 2,
            mode: 0o040_000 | perm,
            uid,
            gid: uid,
            nlink: 2,
            size: 0,
        }
    }

    #[test]
    fn owner_and_mode() {
        for perm in [0o700, 0o755, 0o750, 0o711, 0o1755] {
            assert!(owner_rule(&meta(perm, ME), ME).is_ok(), "{perm:o}");
        }
        for perm in [0o770, 0o775, 0o757, 0o777, 0o1777, 0o720] {
            assert!(
                matches!(owner_rule(&meta(perm, ME), ME), Err(RootError::UnsafeMode { mode }) if mode == perm),
                "{perm:o}"
            );
        }
        // Root-owned is refused too: the root must be the user's own folder.
        for uid in [0, ME + 1] {
            assert!(matches!(
                owner_rule(&meta(0o755, uid), ME),
                Err(RootError::UnsafeOwner { uid: u }) if u == uid
            ));
        }
    }
}
