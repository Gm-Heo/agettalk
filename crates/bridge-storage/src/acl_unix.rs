//! Data directory permissions on Linux and macOS (docs/design/unix-bridge.md 2.2, W4): the Unix
//! counterpart of `acl` (Windows F2), with the same API for the store flow.
//!
//! Other local accounts must not be able to replace, read or block anything in the store:
//!
//! * [`CheckedDir::prepare`] takes only an absolute path of plain names. It opens every folder
//!   from `/` down by name on the folder above it, without following links (`bridge_os::dir`),
//!   and judges the *open handle* (`fstat`). Every folder on the way must be owned by root or this
//!   account and writable by nobody else, except a root-owned sticky folder such as `/tmp`
//!   (`bridge_os::meta::check_ancestor`). Once a folder passes, no other account can swap the next
//!   name, so the order matters. Missing folders are created with mode 0700 by the same call that
//!   then opens and checks them.
//! * The data directory itself: owned by this account, no access at all for group or other
//!   (`check_private_dir`), on a local file system (not NFS, SMB, 9P, FUSE and the like; macOS
//!   `MNT_LOCAL`), and on macOS without an extended ACL, which applies whatever the mode says.
//! * [`CheckedDir::lock`] takes an exclusive `flock` on `bridge.lock`, opened or created (0600) by
//!   name on the held directory, without following a link.
//! * [`LockedDir::check_contents`] first walks the path again: it must still lead to the held
//!   directory. Then it checks every entry, known or not: `store` and `store.init` are the only
//!   folders (holding files only), every file is a regular file of this account with no access for
//!   group or other and exactly one link, every entry has the device number (`st_dev`) of the data
//!   directory, and on macOS nothing has an extended ACL. The device number refuses a mount of
//!   another file system inside the directory. It does **not** see a bind mount of a folder or
//!   file of the same file system (same `st_dev`): only root can make one, which is out of scope.
//!   Entries are judged by `lstat` before
//!   they are opened, then again on the open handle, which must be the same object. The lock file
//!   is judged on the handle that holds the lock, which must be the file listed under that name.
//!
//! Each step consumes the one before, so this order is the only possible one. The result, a
//! [`VerifiedDir`], owns the lock. Nothing that already existed is ever changed: a loose mode is
//! refused, not tightened (the Windows rule).
//!
//! Limits (design 2.2): the ACLs of the folders above the data directory are not read on macOS
//! (the home folder carries an "everyone deny delete" entry by default). Linux POSIX ACLs need no
//! check of their own: with no group or other bits in the mode, the ACL mask grants nothing. Out
//! of scope, as on Windows: the same account and root.
//!
//! [`PathId`]: Linux takes the checked path itself (`realpath` of a path without links is that
//! path). **A bind mount gives one directory a second path**, and so a second `PathId` and a
//! second rollback record, which is absent when the directory is opened through the other path.
//! Past generation 1 that is a review (`NoRecord`), never a new record; at generation 1 a store
//! that was ever initialized is refused as well (`Store::inspect`). Only root can make a bind
//! mount. macOS takes the path from the open handle without firmlinks, with each name in its
//! stored spelling (`real_path`), so `/Users/me` and `/System/Volumes/Data/Users/me`, and every
//! letter case or Unicode form that the file system accepts, give the same `PathId` (not run on a
//! Mac yet).

use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use bridge_os::dir::{Dir, Error as OsError, Locality};
use bridge_os::ids::current_uid;
use bridge_os::meta::{self, Kind, Meta, Violation};
use ring::digest;

use crate::fsutil::{DirLock, LockError};
pub(crate) use crate::layout::Layout;
use crate::layout::{BROWSER_DIR, Names, SUBDIRS};
use crate::store::LOCK_FILE;

// ---------------------------------------------------------------------------- path (pure)

/// The names of a strictly written absolute path: `/` followed by plain names, at least one, each
/// separated by exactly one `/`. One trailing `/` is fine. Refuses relative paths, `.`, `..` and
/// repeated `/`, which `Path::components` would hide.
pub(crate) fn parse(path: &Path) -> Result<Vec<&OsStr>, &'static str> {
    let mut parts = path.components();
    if parts.next() != Some(Component::RootDir) {
        return Err("it must be an absolute path, such as /home/me/.local/share/agettalk");
    }
    let mut names = Vec::new();
    for part in parts {
        match part {
            Component::Normal(name) => names.push(name),
            _ => return Err("it must not contain '.' or '..'"),
        }
    }
    if names.is_empty() {
        return Err("it must not be the root folder");
    }
    let mut plain = Vec::new();
    for name in &names {
        plain.push(b'/');
        plain.extend_from_slice(name.as_bytes());
    }
    let text = path.as_os_str().as_bytes();
    if text.strip_suffix(b"/").unwrap_or(text) != plain.as_slice() {
        return Err("it must not contain '.', '..' or a repeated '/'");
    }
    Ok(names)
}

/// A path for an error message. Planted names must not be able to inject control or
/// direction-changing characters into the owner's terminal.
pub(crate) fn show(path: &Path) -> String {
    let mut out = String::new();
    for c in path.to_string_lossy().chars() {
        match c {
            '/' | '\'' | '"' => out.push(c),
            c => out.extend(c.escape_debug()),
        }
    }
    out
}

/// Identifies a data directory by its real path (design 2.2): SHA-256 of
/// `"agettalk-data-dir-unix-v1\0"` and the bytes of the path. It names the folder of the rollback
/// record of the directory, as the Windows `PathId` names its registry key. See the module text
/// for the path it is computed from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PathId(pub [u8; 32]);

impl PathId {
    fn of(real_path: &[u8]) -> Self {
        let mut ctx = digest::Context::new(&digest::SHA256);
        ctx.update(b"agettalk-data-dir-unix-v1\0");
        ctx.update(real_path);
        let mut id = [0; 32];
        id.copy_from_slice(ctx.finish().as_ref());
        Self(id)
    }
}

impl fmt::Display for PathId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

// ---------------------------------------------------------------------------- errors

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum KindProblem {
    #[error(
        "it is a symbolic link. Links are never followed. Choose a data directory whose whole \
         path has no links: give its real path"
    )]
    Link,
    #[error("it is not a directory")]
    NotADirectory,
    #[error("it is not a regular file")]
    NotAFile,
    #[error("directories are not allowed here")]
    UnexpectedDirectory,
    #[error("it has {0} hard links instead of one")]
    HardLinks(u64),
    #[error("it is on another file system than the data directory (a mount point)")]
    MountPoint,
    #[error("what was opened is not at this path")]
    Elsewhere,
    #[error("the open lock file is not the one in this directory")]
    LockNotListed,
    #[error("the lock file was removed or replaced while it was being locked")]
    LockReplaced,
    /// A program error: see [`VerifiedDir::recheck`].
    #[error(
        "it cannot be checked again while this process has its database open (a program error)"
    )]
    DatabaseOpen,
    /// macOS: the stored spelling of its real path could not be determined.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    #[error("its real path could not be determined")]
    NoRealPath,
}

/// A permission rule that an entry breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rule {
    /// Its owner or mode (`bridge_os::meta`).
    Mode(Violation),
    /// macOS: it has an extended access control list, which can grant other accounts access that
    /// its mode does not show.
    ExtendedAcl,
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Rule::Mode(v) => write!(f, "it is {v}"),
            Rule::ExtendedAcl => f.write_str(
                "it has an access control list (ACL), which can give other accounts access that \
                 its mode does not show",
            ),
        }
    }
}

/// Why a data directory was refused. Nothing that already existed was changed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum DirError {
    #[error("the data directory path '{path}' is not supported: {reason}")]
    Path { path: String, reason: &'static str },
    #[error(
        "'{path}' cannot hold the data directory: it is on a {file_system} file system. Choose a \
         folder on a local disk"
    )]
    Volume { path: String, file_system: String },
    #[error("'{path}' is not safe: {problem}")]
    Kind { path: String, problem: KindProblem },
    #[error("the permissions of '{path}' are not safe: {rule}")]
    Permissions { path: String, rule: Rule },
    #[error("another AGETTALK Bridge is already using '{path}'")]
    InUse { path: String },
    #[error("cannot {what} '{path}': {source}")]
    Io {
        what: &'static str,
        path: String,
        source: io::Error,
    },
}

fn kind_err(path: &Path, problem: KindProblem) -> DirError {
    DirError::Kind {
        path: show(path),
        problem,
    }
}

fn io_err(what: &'static str, path: &Path) -> impl FnOnce(io::Error) -> DirError {
    let path = show(path);
    move |source| DirError::Io { what, path, source }
}

/// A broken rule of `bridge_os::meta`, with the clearer kind errors of the Windows check.
fn violation(path: &Path, v: Violation) -> DirError {
    match v {
        Violation::WrongKind {
            found: Kind::Symlink,
            ..
        } => kind_err(path, KindProblem::Link),
        Violation::WrongKind {
            expected: Kind::Dir,
            ..
        } => kind_err(path, KindProblem::NotADirectory),
        Violation::WrongKind {
            found: Kind::Dir, ..
        } => kind_err(path, KindProblem::UnexpectedDirectory),
        Violation::WrongKind { .. } => kind_err(path, KindProblem::NotAFile),
        Violation::HardLinked { links } => kind_err(path, KindProblem::HardLinks(links)),
        v @ (Violation::Owner { .. }
        | Violation::WritableByOthers { .. }
        | Violation::AccessibleByOthers { .. }) => DirError::Permissions {
            path: show(path),
            rule: Rule::Mode(v),
        },
    }
}

/// An error of a `bridge_os` call on `path`.
fn os_err(what: &'static str, path: &Path) -> impl FnOnce(OsError) -> DirError {
    move |e| match e {
        OsError::Link => kind_err(path, KindProblem::Link),
        OsError::WrongKind {
            found: Kind::Symlink,
            ..
        } => kind_err(path, KindProblem::Link),
        OsError::WrongKind {
            expected: Kind::Dir,
            ..
        } => kind_err(path, KindProblem::NotADirectory),
        OsError::WrongKind { .. } => kind_err(path, KindProblem::NotAFile),
        OsError::Unsafe(v) => violation(path, v),
        OsError::BadPath => DirError::Path {
            path: show(path),
            reason: "it contains a name that is not allowed",
        },
        OsError::Exists => io_err(what, path)(io::ErrorKind::AlreadyExists.into()),
        OsError::Io(e) | OsError::NotFlushed(e) => io_err(what, path)(e),
    }
}

// ---------------------------------------------------------------------------- checks

/// The data directory itself, or a folder inside it, on its open handle.
fn check_private_dir(dir: &Dir, path: &Path, me: u32) -> Result<Meta, DirError> {
    let m = dir.meta().map_err(io_err("inspect", path))?;
    meta::check_private_dir(&m, me).map_err(|v| violation(path, v))?;
    check_acl(dir.has_extended_acl(), path)?;
    Ok(m)
}

fn check_acl(found: io::Result<bool>, path: &Path) -> Result<(), DirError> {
    if found.map_err(io_err("read the access control list of", path))? {
        return Err(DirError::Permissions {
            path: show(path),
            rule: Rule::ExtendedAcl,
        });
    }
    Ok(())
}

/// The file `name` in `dir`: judged by `lstat` first (a file of another account may not even be
/// openable), then opened without following a link and judged again on the handle, which must be
/// the same object. Everything must be on the device `dev`.
fn check_file(dir: &Dir, name: &OsStr, path: &Path, me: u32, dev: u64) -> Result<(), DirError> {
    let seen = dir.stat_at(name).map_err(os_err("inspect", path))?;
    meta::check_private_file(&seen, me).map_err(|v| violation(path, v))?;
    if seen.dev != dev {
        return Err(kind_err(path, KindProblem::MountPoint));
    }
    let file = dir.open_file(name, false).map_err(os_err("open", path))?;
    let held = Meta::of(&file).map_err(io_err("inspect", path))?;
    if !held.same_object(&seen) {
        return Err(kind_err(path, KindProblem::Elsewhere));
    }
    meta::check_private_file(&held, me).map_err(|v| violation(path, v))?;
    check_acl(bridge_os::dir::has_extended_acl(&file), path)
}

/// Open the folder `name` in `dir`, creating it (0700) if it is missing; `search` opens it only to
/// go through it, and `rule` is what it must pass. The caller must check the result in either
/// case: someone else may have created the name first. Only a folder that cannot be opened is
/// judged here, by `lstat`, so that a folder of another account is refused for its owner rather
/// than for the failed open.
fn open_or_create(
    dir: &Dir,
    name: &OsStr,
    path: &Path,
    search: bool,
    rule: impl Fn(&Meta) -> Result<(), Violation>,
) -> Result<Dir, DirError> {
    let open = |d: &Dir| {
        if search {
            d.open_dir_search(name)
        } else {
            d.open_dir(name)
        }
    };
    match open(dir) {
        Ok(d) => return Ok(d),
        Err(e) if e.is_not_found() => {}
        Err(e) => {
            if let Ok(m) = dir.stat_at(name) {
                rule(&m).map_err(|v| violation(path, v))?;
            }
            return Err(os_err("open", path)(e));
        }
    }
    #[cfg(test)]
    tests::before_create(path);
    // Flushed with its parent. If that flush fails, the new folder is removed again, so that the
    // next start creates and flushes it again instead of trusting a name that may not be on disk.
    match dir.create_dir_flushed(name) {
        Ok(d) => Ok(d),
        // Made by someone else meanwhile: open it like any other.
        Err(OsError::Exists) => open(dir).map_err(os_err("open", path)),
        Err(e) => Err(os_err("create", path)(e)),
    }
}

/// A data directory whose path, owner, mode, file system and ACL were checked. Nothing inside it
/// was opened, not even the lock file. Holds the directory open.
#[derive(Debug)]
pub(crate) struct CheckedDir {
    dir: Dir,
    /// The path as checked (plain names, no links).
    path: PathBuf,
    /// The real path, for [`PathId`].
    real: Vec<u8>,
    /// The held directory's own identity.
    meta: Meta,
    me: u32,
}

impl CheckedDir {
    /// Check the path from `/` down and create what is missing. Call this before opening or
    /// creating anything in the directory, including the lock file.
    pub(crate) fn prepare(path: &Path) -> Result<Self, DirError> {
        let names = parse(path).map_err(|reason| DirError::Path {
            path: show(path),
            reason,
        })?;
        let me = current_uid();
        let mut at = PathBuf::from("/");
        // Checks `/` with the ancestor rule. Only gone through, like every folder on the way.
        let mut dir = Dir::open_root(me).map_err(os_err("open", &at))?;
        let last = names.len();
        for (i, name) in names.iter().enumerate() {
            at.push(name);
            let is_data = i + 1 == last;
            // The folders on the way only need to be gone through (a root-owned 0711 `/home`).
            let next = open_or_create(&dir, name, &at, !is_data, |m| {
                if is_data {
                    meta::check_private_dir(m, me)
                } else {
                    meta::check_ancestor(m, me)
                }
            })?;
            if !is_data {
                let m = next.meta().map_err(io_err("inspect", &at))?;
                meta::check_ancestor(&m, me).map_err(|v| violation(&at, v))?;
            }
            dir = next;
        }
        let meta = check_private_dir(&dir, &at, me)?;
        match dir.locality().map_err(io_err("inspect", &at))? {
            Locality::Local => {}
            Locality::Remote(file_system) => {
                return Err(DirError::Volume {
                    path: show(&at),
                    file_system,
                });
            }
        }
        let real = real_path(&at, &dir, &meta, me)?;
        Ok(Self {
            dir,
            path: at,
            real,
            meta,
            me,
        })
    }

    /// Lock the directory, through the held handle.
    pub(crate) fn lock(self) -> Result<LockedDir, DirError> {
        let path = self.path.join(LOCK_FILE);
        match DirLock::acquire_at(&self.dir, OsStr::new(LOCK_FILE)) {
            Ok(lock) => Ok(LockedDir { dir: self, lock }),
            Err(e) => Err(lock_error(e, &self.path, &path)),
        }
    }

    /// Computed from the real path of the checked directory.
    pub(crate) fn path_id(&self) -> PathId {
        PathId::of(&self.real)
    }

    /// Check the directory again, and everything in it. Nothing is deleted or changed.
    fn check_contents(&self, lock: &DirLock) -> Result<Layout, DirError> {
        // The path that the store uses must still lead to the held directory, through checked
        // folders only.
        let again =
            Dir::open_checked(&self.path, self.me).map_err(|e| os_err("open", &e.at)(e.error))?;
        let again = again.meta().map_err(io_err("inspect", &self.path))?;
        if !again.same_object(&self.meta) {
            return Err(kind_err(&self.path, KindProblem::Elsewhere));
        }
        let me = self.me;
        let dev = check_private_dir(&self.dir, &self.path, me)?.dev;
        let mut lock_seen = false;
        let mut names = Names::default();
        let listed = self.dir.entries().map_err(os_err("list", &self.path))?;
        for name in listed {
            names.note(&name);
            let path = self.path.join(&name);
            if name == LOCK_FILE {
                // Through the handle that holds the lock: it must be the listed file, so the lock
                // was taken on this file and not on one that was swapped in or out.
                let seen = self.dir.stat_at(&name).map_err(os_err("inspect", &path))?;
                let held = Meta::of(lock.file()).map_err(io_err("inspect", &path))?;
                if !held.same_object(&seen) {
                    return Err(kind_err(&path, KindProblem::LockNotListed));
                }
                meta::check_private_file(&held, me).map_err(|v| violation(&path, v))?;
                if held.dev != dev {
                    return Err(kind_err(&path, KindProblem::MountPoint));
                }
                check_acl(bridge_os::dir::has_extended_acl(lock.file()), &path)?;
                lock_seen = true;
                continue;
            }
            let opaque = name == BROWSER_DIR;
            if !opaque && !SUBDIRS.iter().any(|d| name == *d) {
                check_file(&self.dir, &name, &path, me, dev)?;
                continue;
            }
            let seen = self.dir.stat_at(&name).map_err(os_err("inspect", &path))?;
            meta::check_private_dir(&seen, me).map_err(|v| violation(&path, v))?;
            if seen.dev != dev {
                return Err(kind_err(&path, KindProblem::MountPoint));
            }
            if opaque {
                continue;
            }
            let sub = self.dir.open_dir(&name).map_err(os_err("open", &path))?;
            if !check_private_dir(&sub, &path, me)?.same_object(&seen) {
                return Err(kind_err(&path, KindProblem::Elsewhere));
            }
            for inner in sub.entries().map_err(os_err("list", &path))? {
                check_file(&sub, &inner, &path.join(&inner), me, dev)?;
            }
        }
        if !lock_seen {
            return Err(kind_err(
                &self.path.join(LOCK_FILE),
                KindProblem::LockNotListed,
            ));
        }
        Ok(names.layout())
    }
}

/// Why the lock was not taken. `dir` is the data directory, `path` the lock file.
fn lock_error(e: LockError, dir: &Path, path: &Path) -> DirError {
    match e {
        LockError::InUse => DirError::InUse { path: show(dir) },
        LockError::Replaced => kind_err(path, KindProblem::LockReplaced),
        LockError::Os(e) => os_err("lock", path)(e),
    }
}

/// Linux: the real path of the checked directory at `path` (whose `fstat` is `held`), for
/// [`PathId`]: `realpath`, which must lead to the same directory, again without links and through
/// checked folders only. As `path` has no links, this is `path` itself; see the module text for
/// bind mounts.
#[cfg(target_os = "linux")]
fn real_path(path: &Path, _dir: &Dir, held: &Meta, me: u32) -> Result<Vec<u8>, DirError> {
    let real = std::fs::canonicalize(path).map_err(io_err("find the real path of", path))?;
    let again = Dir::open_checked(&real, me).map_err(|e| os_err("open", &e.at)(e.error))?;
    let again = again.meta().map_err(io_err("inspect", &real))?;
    if !again.same_object(held) {
        return Err(kind_err(path, KindProblem::Elsewhere));
    }
    Ok(real.into_os_string().into_vec())
}

/// macOS: one spelling for each directory, whatever spelling opened it. The path comes from the
/// held handle without firmlinks (`Dir::kernel_path`), and each of its names is replaced by the
/// name stored on disk (`Dir::disk_name`, on the handle of that folder, opened again from `/`
/// without links and through checked folders only), **except where the folder is on another
/// device than its parent** (a mount point): there `ATTR_CMN_NAME` gives the volume's name, so the
/// kernel's name is kept (S5 review a). The walk must end at the held directory. Not run on a Mac
/// yet (design S5 "[Mac 필요]"): `real_paths_on_this_mac` prints what it gives there.
#[cfg(target_os = "macos")]
fn real_path(path: &Path, dir: &Dir, held: &Meta, me: u32) -> Result<Vec<u8>, DirError> {
    let kernel = dir
        .kernel_path()
        .map_err(io_err("find the real path of", path))?;
    let names = parse(&kernel).map_err(|_| kind_err(path, KindProblem::NoRealPath))?;
    let mut real = PathBuf::from("/");
    let mut at = PathBuf::from("/");
    let mut walk = Dir::open_root(me).map_err(os_err("open", &at))?;
    let mut parent_dev = walk.meta().map_err(io_err("inspect", &at))?.dev;
    for name in names {
        at.push(name);
        let next = walk.open_dir_search(name).map_err(os_err("open", &at))?;
        let m = next.meta().map_err(io_err("inspect", &at))?;
        meta::check_ancestor(&m, me).map_err(|v| violation(&at, v))?;
        // The root of a mounted volume (`/System/Volumes/Data`, `/Volumes/X`): its stored name is
        // the volume's name, not the name of the mount point, so the kernel's name is kept there.
        // That name comes from the mount table, which has one spelling.
        let stored = if m.dev == parent_dev {
            next.disk_name()
                .map_err(io_err("find the stored name of", &at))?
        } else {
            name.to_os_string()
        };
        real.push(stored);
        parent_dev = m.dev;
        walk = next;
    }
    let end = walk.meta().map_err(io_err("inspect", &at))?;
    if !end.same_object(held) {
        return Err(kind_err(path, KindProblem::Elsewhere));
    }
    Ok(real.into_os_string().into_vec())
}

/// A checked directory that is locked by this process. Only its lock file was opened. The one
/// thing to do with it is [`Self::check_contents`].
#[derive(Debug)]
pub(crate) struct LockedDir {
    dir: CheckedDir,
    lock: DirLock,
}

impl LockedDir {
    /// Check everything inside, before any of it is read. On failure, this releases the lock.
    pub(crate) fn check_contents(self) -> Result<VerifiedDir, DirError> {
        let layout = self.check()?;
        Ok(VerifiedDir {
            locked: self,
            layout,
            database: AtomicBool::new(false),
        })
    }

    fn check(&self) -> Result<Layout, DirError> {
        self.dir.check_contents(&self.lock)
    }
}

/// Proof that the path, the lock file and the contents were checked, in that order, and that the
/// lock is still held: this owns it, cannot be cloned, and never gives it away.
#[derive(Debug)]
pub(crate) struct VerifiedDir {
    locked: LockedDir,
    layout: Layout,
    /// Set once a database in the directory may be open in this process ([`Self::recheck`]).
    database: AtomicBool,
}

impl VerifiedDir {
    pub(crate) fn path_id(&self) -> PathId {
        self.locked.dir.path_id()
    }

    /// From the latest check.
    pub(crate) fn layout(&self) -> Layout {
        self.layout
    }

    /// A database in this directory was opened, or may be: from now on [`Self::recheck`] refuses.
    pub(crate) fn note_database(&self) {
        self.database.store(true, Ordering::Relaxed);
    }

    /// Check everything again, for example after a store was created. If this fails, the layout is
    /// [`Layout::Unexpected`] until it succeeds.
    ///
    /// **Never while this process has a database in the directory open.** The check opens and
    /// closes every file, and on Unix closing *any* descriptor of a file drops every `fcntl` lock
    /// that the process holds on it, also SQLite's on `bridge.db`: another process could then
    /// write to the database under SQLite's feet. `RecordStore::recheck_contents` refuses once a
    /// database was checked under this record; the only callers recheck after a new store was
    /// created and closed again, or for `FORGET`, where the directory holds no store. So this
    /// refuses for good once [`Self::note_database`] was called.
    pub(crate) fn recheck(&mut self) -> Result<Layout, DirError> {
        if self.database.load(Ordering::Relaxed) {
            return Err(kind_err(&self.locked.dir.path, KindProblem::DatabaseOpen));
        }
        self.layout = Layout::Unexpected;
        self.layout = self.locked.check()?;
        Ok(self.layout)
    }
}

#[cfg(test)]
pub(crate) mod tests;
