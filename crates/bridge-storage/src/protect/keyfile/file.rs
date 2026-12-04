//! The key file on disk (Linux; design 2.1): where it may be, who may own it, and how it is
//! written.
//!
//! Rules, checked on open handles through `bridge-os` (the same primitives the data folder check
//! of S3 uses):
//! - The path is absolute and has no `.`/`..`; no component is a symbolic link (never followed).
//! - Every folder from `/` down, the key folder included, is owned by root or this account and
//!   writable by nobody else (except a root-owned sticky folder), `bridge_os::meta::check_ancestor`.
//! - The key folder is owned by this account with no access for group or other (0700), on a local
//!   file system.
//! - The file is a regular file owned by this account, no access for group or other (0600), one
//!   link, exactly [`FILE_LEN`] bytes. Its type and owner are judged from `lstat` before it is
//!   opened, and again from `fstat` of the open handle, which must be the same file.
//!
//! A loose mode is refused, never repaired. Nothing is ever created by [`KeyFile::open`]: only
//! [`create`] (`agettalk-bridge init-key`) makes the folders (0700) and the file (0600). Both
//! writers put the new file in `<name>.new` (created exclusively, so two writers cannot overlap),
//! flush it, check that it unlocks, and rename it into place, flushing the folder. A leftover
//! `<name>.new` stops both writers until the owner deletes it: it is never removed silently.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use bridge_os::dir::{Dir, Error as DirError, Locality};
use bridge_os::ids::current_uid;
use bridge_os::meta::{self, Meta};
use bridge_security::rng::random_bytes;
use zeroize::{Zeroize, Zeroizing};

use super::{FILE_LEN, FormatError, Passphrase, check_header, open as open_file_bytes, seal};
use crate::protect::wrapped::{KEK_LEN, WrappedKek};

#[derive(Debug, thiserror::Error)]
pub enum KeyFileError {
    #[error(
        "there is no key file at {}. Run `agettalk-bridge init-key` first",
        .0.display()
    )]
    NotFound(PathBuf),
    #[error("a key file already exists at {}. It was not changed", .0.display())]
    Exists(PathBuf),
    #[error(
        "{} exists: another init-key or change-passphrase is running, or one was interrupted. \
         If none is running, delete that file and try again",
        .0.display()
    )]
    Leftover(PathBuf),
    #[error(
        "the key file location must be an absolute path without '.', '..' or a trailing '/': {}",
        .0.display()
    )]
    BadPath(PathBuf),
    /// A folder or the file breaks the rules (link, owner, mode, links, type), or could not be
    /// opened or examined.
    #[error(
        "{}: {error}. The key file was not written. Check the owner and permissions (folders \
         0700, the key file 0600, no links) and try again",
        at.display()
    )]
    Unsafe { at: PathBuf, error: DirError },
    #[error(
        "{} is on a {} file system; the key file must be on a local disk",
        .0.display(),
        .1
    )]
    Remote(PathBuf, String),
    #[error("{}: {}", .0.display(), .1)]
    Format(PathBuf, FormatError),
    #[error("the key file at {} was replaced while it was being used; nothing was written", .0.display())]
    Changed(PathBuf),
    /// The final rename (or the flush after it) failed: the old or the new file is in place.
    #[error(
        "{}: putting the new key file in place was not confirmed ({error}). Either the old or \
         the new file is there; run the command again to see which",
        at.display()
    )]
    NotConfirmed { at: PathBuf, error: DirError },
    #[error("{}: {}", .0.display(), .1)]
    Io(PathBuf, io::Error),
}

impl KeyFileError {
    /// The passphrase did not unlock the file (or the file was changed): the only error that
    /// asking again can fix.
    pub fn is_rejected(&self) -> bool {
        matches!(self, KeyFileError::Format(_, FormatError::Rejected))
    }
}

/// A checked key file, read into memory. Holds the key folder open, so a rename of anything above
/// it cannot redirect a later write. Holds the file open too: while it is open its inode cannot be
/// freed and given to another file, so "the name still has the device and inode of `meta`" means
/// "the name is still this file".
#[derive(Debug)]
pub struct KeyFile {
    dir: Dir,
    name: OsString,
    path: PathBuf,
    /// Kept open only so that `meta` keeps naming this file (see above).
    _file: File,
    meta: Meta,
    bytes: [u8; FILE_LEN],
}

impl KeyFile {
    /// Check and read the existing key file at `path` (see the module text). Creates nothing,
    /// asks for nothing, runs no key derivation.
    pub fn open(path: &Path) -> Result<KeyFile, KeyFileError> {
        let (folder, name) = split(path)?;
        let me = current_uid();
        let dir = walk(folder, me, false)?.ok_or_else(|| KeyFileError::NotFound(path.into()))?;
        let unsafe_file = |error: DirError| KeyFileError::Unsafe {
            at: path.into(),
            error,
        };
        let seen = match dir.stat_at(name) {
            Ok(m) => m,
            Err(e) if e.is_not_found() => return Err(KeyFileError::NotFound(path.into())),
            Err(e) => return Err(unsafe_file(e)),
        };
        meta::check_private_file(&seen, me).map_err(|v| unsafe_file(v.into()))?;
        let mut file = dir.open_file(name, false).map_err(unsafe_file)?;
        let held = Meta::of(&file).map_err(|e| KeyFileError::Io(path.into(), e))?;
        if !held.same_object(&seen) {
            return Err(KeyFileError::Changed(path.into()));
        }
        meta::check_private_file(&held, me).map_err(|v| unsafe_file(v.into()))?;
        if held.size != FILE_LEN as u64 {
            return Err(KeyFileError::Format(
                path.into(),
                FormatError::Length(held.size),
            ));
        }
        let mut buf = Vec::with_capacity(FILE_LEN + 1);
        (&mut file)
            .take(FILE_LEN as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|e| KeyFileError::Io(path.into(), e))?;
        check_header(&buf).map_err(|e| KeyFileError::Format(path.into(), e))?;
        let mut bytes = [0u8; FILE_LEN];
        bytes.copy_from_slice(&buf);
        Ok(KeyFile {
            dir,
            name: name.to_os_string(),
            path: path.into(),
            _file: file,
            meta: held,
            bytes,
        })
    }

    /// For `change-passphrase`, before asking for anything: [`KeyFileError::Leftover`] if a
    /// `<name>.new` is there (another writer is running, or one was interrupted), which would
    /// stop [`KeyFile::change_passphrase`] only after every passphrase was typed. Creates nothing.
    pub fn check_no_leftover(&self) -> Result<(), KeyFileError> {
        let tmp = tmp_name(&self.name);
        match self.dir.stat_at(&tmp) {
            Ok(_) => Err(KeyFileError::Leftover(sibling(&self.path, &tmp))),
            Err(e) if e.is_not_found() => Ok(()),
            Err(error) => Err(KeyFileError::Unsafe {
                at: sibling(&self.path, &tmp),
                error,
            }),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The protector for the store, if `pass` unlocks the file. A wrong passphrase is
    /// [`KeyFileError::is_rejected`].
    pub fn unlock(&self, pass: &Passphrase) -> Result<WrappedKek, KeyFileError> {
        Ok(WrappedKek::new(self.kek(pass)?))
    }

    fn kek(&self, pass: &Passphrase) -> Result<Zeroizing<[u8; KEK_LEN]>, KeyFileError> {
        open_file_bytes(&self.bytes, pass).map_err(|e| KeyFileError::Format(self.path.clone(), e))
    }

    /// Lock the same KEK with `new` instead of `old` (design 2.1: only the wrapping changes, so
    /// the store, its keys and its records stay as they are). The file is replaced only if `old`
    /// unlocks it, the new file unlocks with `new`, and, right before the rename, the name still
    /// refers to the file that was read (held open, see [`KeyFile`]) with the bytes that were read.
    /// What another process of this account does between that check and the rename is not
    /// covered (the same account is out of scope).
    pub fn change_passphrase(
        &self,
        old: &Passphrase,
        new: &Passphrase,
    ) -> Result<(), KeyFileError> {
        let kek = self.kek(old)?;
        let bytes = seal_checked(&kek, new, &self.path)?;
        let tmp = NewFile::write(&self.dir, &self.name, &bytes, &self.path)?;
        if !self.unchanged()? {
            return Err(KeyFileError::Changed(self.path.clone()));
        }
        tmp.rename_into_place(&self.dir, &self.name, true)
            .map_err(|e| KeyFileError::NotConfirmed {
                at: self.path.clone(),
                error: e,
            })
    }

    /// Whether the name still refers to the file that was read, and that file still holds the
    /// bytes that were read: the same device and inode (meaningful because the file is held
    /// open), and the same content when opened again by name, without following a link.
    fn unchanged(&self) -> Result<bool, KeyFileError> {
        let unsafe_file = |error: DirError| KeyFileError::Unsafe {
            at: self.path.clone(),
            error,
        };
        match self.dir.stat_at(&self.name) {
            Ok(m) if m.same_object(&self.meta) => {}
            Ok(_) => return Ok(false),
            Err(e) if e.is_not_found() => return Ok(false),
            Err(e) => return Err(unsafe_file(e)),
        }
        let mut file = match self.dir.open_file(&self.name, false) {
            Ok(f) => f,
            Err(e) if e.is_not_found() => return Ok(false),
            Err(e) => return Err(unsafe_file(e)),
        };
        let io = |e| KeyFileError::Io(self.path.clone(), e);
        if !Meta::of(&file).map_err(io)?.same_object(&self.meta) {
            return Ok(false);
        }
        let mut now = Vec::with_capacity(FILE_LEN + 1);
        (&mut file)
            .take(FILE_LEN as u64 + 1)
            .read_to_end(&mut now)
            .map_err(io)?;
        Ok(now.as_slice() == self.bytes.as_slice())
    }
}

/// `<name>.new`, made by this process. Removed on drop unless it was renamed into place, and only
/// while that name still refers to the file made here.
struct NewFile<'a> {
    dir: &'a Dir,
    name: OsString,
    meta: Meta,
    placed: bool,
}

impl<'a> NewFile<'a> {
    /// Create `<name>.new` exclusively (0600), write `bytes` and flush them.
    fn write(
        dir: &'a Dir,
        name: &OsStr,
        bytes: &[u8; FILE_LEN],
        path: &Path,
    ) -> Result<NewFile<'a>, KeyFileError> {
        let tmp = tmp_name(name);
        let tmp_path = sibling(path, &tmp);
        let mut f = dir.create_file(&tmp).map_err(|e| match e {
            DirError::Exists => KeyFileError::Leftover(tmp_path.clone()),
            error => KeyFileError::Unsafe {
                at: tmp_path.clone(),
                error,
            },
        })?;
        let meta = Meta::of(&f).map_err(|e| KeyFileError::Io(tmp_path.clone(), e));
        let meta = match meta {
            Ok(m) => m,
            Err(e) => {
                // Made here a moment ago; nothing else knows of it.
                let _ = dir.remove_file(&tmp);
                return Err(e);
            }
        };
        let new = NewFile {
            dir,
            name: tmp,
            meta,
            placed: false,
        };
        f.write_all(bytes)
            .and_then(|()| f.sync_all())
            .map_err(|e| KeyFileError::Io(tmp_path, e))?;
        Ok(new)
    }

    /// Rename into `name` in `dir` (replacing it or not) and flush the folder. The data was
    /// flushed by [`NewFile::write`] before. An error after a successful rename
    /// ([`DirError::NotFlushed`]) is still an error: the new file is in place, but after a crash
    /// either file could be there.
    fn rename_into_place(mut self, dir: &Dir, name: &OsStr, replace: bool) -> Result<(), DirError> {
        let r = if replace {
            self.dir.rename_replace(&self.name, dir, name)
        } else {
            self.dir.rename_noreplace(&self.name, dir, name)
        };
        // Renamed (also when only the flush failed): `<name>.new` no longer names this file, and
        // `Drop` has nothing to remove.
        self.placed = matches!(r, Ok(()) | Err(DirError::NotFlushed(_)));
        r
    }
}

impl Drop for NewFile<'_> {
    fn drop(&mut self) {
        if self.placed {
            return;
        }
        if let Ok(m) = self.dir.stat_at(&self.name)
            && m.same_object(&self.meta)
        {
            let _ = self.dir.remove_file(&self.name);
        }
    }
}

/// For `init-key`, before asking for a passphrase: `Ok` if no key file (and no leftover
/// `<name>.new`) is at `path` and the folders that exist pass the rules. Creates nothing.
pub fn check_absent(path: &Path) -> Result<(), KeyFileError> {
    let (folder, name) = split(path)?;
    let Some(dir) = walk(folder, current_uid(), false)? else {
        return Ok(());
    };
    absent(&dir, name, path)
}

fn absent(dir: &Dir, name: &OsStr, path: &Path) -> Result<(), KeyFileError> {
    let tmp = tmp_name(name);
    for (n, err) in [
        (name, KeyFileError::Exists(path.into())),
        (&*tmp, KeyFileError::Leftover(sibling(path, &tmp))),
    ] {
        match dir.stat_at(n) {
            Ok(_) => return Err(err),
            Err(e) if e.is_not_found() => {}
            Err(e) => {
                return Err(KeyFileError::Unsafe {
                    at: sibling(path, n),
                    error: e,
                });
            }
        }
    }
    Ok(())
}

/// `agettalk-bridge init-key`: make a new random KEK and write it locked with `pass` to `path`.
/// Missing folders are created (0700); an existing key file is never replaced.
pub fn create(path: &Path, pass: &Passphrase) -> Result<(), KeyFileError> {
    let (folder, name) = split(path)?;
    let dir =
        walk(folder, current_uid(), true)?.ok_or_else(|| KeyFileError::NotFound(folder.into()))?;
    absent(&dir, name, path)?;
    let mut raw = random_bytes::<KEK_LEN>()
        .map_err(|_| KeyFileError::Format(path.into(), FormatError::Random))?;
    let kek = Zeroizing::new(raw);
    raw.zeroize();
    let bytes = seal_checked(&kek, pass, path)?;
    let tmp = NewFile::write(&dir, name, &bytes, path)?;
    tmp.rename_into_place(&dir, name, false)
        .map_err(|e| match e {
            DirError::Exists => KeyFileError::Exists(path.into()),
            error => KeyFileError::NotConfirmed {
                at: path.into(),
                error,
            },
        })
}

/// Seal, and prove the result opens to the same KEK before anything is written: a file that does
/// not unlock would lose the KEK for good.
fn seal_checked(
    kek: &[u8; KEK_LEN],
    pass: &Passphrase,
    path: &Path,
) -> Result<[u8; FILE_LEN], KeyFileError> {
    let format = |e| KeyFileError::Format(path.into(), e);
    let bytes = seal(kek, pass).map_err(format)?;
    if *open_file_bytes(&bytes, pass).map_err(format)? != *kek {
        return Err(format(FormatError::Internal));
    }
    Ok(bytes)
}

/// The key folder and the file name. Absolute, plain names only.
fn split(path: &Path) -> Result<(&Path, &OsStr), KeyFileError> {
    let bad = || KeyFileError::BadPath(path.into());
    let mut parts = path.components();
    let plain = parts.next() == Some(Component::RootDir)
        && parts.all(|c| matches!(c, Component::Normal(_)));
    // `components` hides a trailing `/` and inner `.`; refuse them rather than guess.
    let text = path.as_os_str().as_encoded_bytes();
    if !plain
        || text.ends_with(b"/")
        || text.windows(3).any(|w| w == b"/./")
        || text.ends_with(b"/.")
    {
        return Err(bad());
    }
    match (path.parent(), path.file_name()) {
        (Some(folder), Some(name)) if folder != Path::new("/") => Ok((folder, name)),
        _ => Err(bad()),
    }
}

/// Open the absolute `folder` from `/` without following links, checking each folder with the
/// ancestor rule and `folder` itself with the private rule and for a local file system. A
/// missing folder is created (0700) if `create`, else the result is `None`.
fn walk(folder: &Path, me: u32, create: bool) -> Result<Option<Dir>, KeyFileError> {
    let unsafe_at = |at: &Path, error: DirError| KeyFileError::Unsafe {
        at: at.into(),
        error,
    };
    let root = Path::new("/");
    // `/` and the folders on the way are only gone through (a root-owned 0711 `/home`).
    let mut dir = Dir::open_root(me).map_err(|e| unsafe_at(root, e))?;
    let mut at = root.to_path_buf();
    let names: Vec<&OsStr> = folder.components().skip(1).map(|c| c.as_os_str()).collect();
    for (i, &name) in names.iter().enumerate() {
        at.push(name);
        // The key folder is opened for reading.
        let open = |d: &Dir| {
            if i + 1 == names.len() {
                d.open_dir(name)
            } else {
                d.open_dir_search(name)
            }
        };
        let next = match open(&dir) {
            Ok(d) => d,
            // Flushed with its parent. If that flush fails, the new folder is removed again, so
            // that the next run creates and flushes it again.
            Err(e) if e.is_not_found() && create => match dir.create_dir_flushed(name) {
                Ok(d) => d,
                // Made by someone else meanwhile: open it like any other.
                Err(DirError::Exists) => open(&dir).map_err(|e| unsafe_at(&at, e))?,
                Err(e) => return Err(unsafe_at(&at, e)),
            },
            Err(e) if e.is_not_found() => return Ok(None),
            Err(e) => return Err(unsafe_at(&at, e)),
        };
        let m = next.meta().map_err(|e| KeyFileError::Io(at.clone(), e))?;
        meta::check_ancestor(&m, me).map_err(|v| unsafe_at(&at, v.into()))?;
        dir = next;
    }
    let m = dir.meta().map_err(|e| KeyFileError::Io(at.clone(), e))?;
    meta::check_private_dir(&m, me).map_err(|v| unsafe_at(&at, v.into()))?;
    match dir
        .locality()
        .map_err(|e| KeyFileError::Io(at.clone(), e))?
    {
        Locality::Local => Ok(Some(dir)),
        Locality::Remote(fs) => Err(KeyFileError::Remote(at, fs)),
    }
}

fn tmp_name(name: &OsStr) -> OsString {
    let mut t = name.to_os_string();
    t.push(".new");
    t
}

fn sibling(path: &Path, name: &OsStr) -> PathBuf {
    path.with_file_name(name)
}

#[cfg(test)]
mod tests;
