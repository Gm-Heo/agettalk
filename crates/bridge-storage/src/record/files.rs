//! Th        if self.dir.is_unlinked().map_err(|e| io_code(&e))? { Linux and macOS [`SlotBackend`] (docs/design/unix-bridge.md 2.3): the slots are the files
//! `A` and `B` in `<record root>/<path id>/`. Errors are `errno` values. Only `ENOENT` for a name in
//! a folder that still exists counts as "does not exist".
//!
//! * **Where.** [`locate`] opens the record root from `/` one name at a time, without following a
//!   link: every folder on the way must be owned by root or this account and writable by nobody
//!   else (`bridge_os::meta::check_ancestor`, as for the data directory). The record root and the
//!   folder of this record are private: owned by this account, no access for group or other, on
//!   a local file system, and on macOS without an extended ACL. A missing folder is created only
//!   when writing (0700, flushed with its parent).
//! * **A slot** is a regular file of this account, mode 0600 or stricter, exactly one link, on the
//!   folder's file system, and on macOS without an extended ACL; a symbolic link is refused, never
//!   followed. A slot of another kind (a folder, a FIFO) reads as [`Stored::OtherType`], so it is
//!   kept and refused like an unknown value.
//! * **Set, then flush** (the registry's `RegSetValueExW` and `RegFlushKey`): a write puts the
//!   value in `<slot>.tmp` (made new, 0600), flushes that file, and renames it over the slot,
//!   which also flushes the folder (`Dir::rename_replace`). [`SlotBackend::flush_slots`] flushes
//!   both slot files and the folder again; the record confirms a write only after it.
//! * **Opening flushes before reading** (`RecordStore::open`), like Windows: both slot files and
//!   the folder, so that a value set before a crash, but not flushed, is on disk before it is
//!   relied on.
//! * A leftover `<slot>.tmp` is never read. A write removes its own one before it makes a new one;
//!   nothing else deletes it.
//! * **A folder that was deleted** while it was held (Linux: `nlink` 0; macOS: its kernel path no longer
//!   leads to it, because APFS keeps `nlink` 2 for a deleted folder: `Dir::is_unlinked`) fails every later call with
//!   `ENOENT` ([`SlotDir::GONE`]), also a read, which never reports such a slot as absent: the
//!   handle can never be used again, like a deleted registry key.
//!
//! Limits (design 2.3): the same account and root can change the files. A restore of the home
//! folder, a snapshot or an image that brings back the record folder together with the data
//! directory is not detected. The flushes rely on the file system honouring `fsync` (and on macOS
//! `F_FULLFSYNC`); power loss was not tested.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use bridge_os::dir::{Dir, Error as OsError, Locality};
use bridge_os::errno;
use bridge_os::meta::{self, Kind, Meta};

use super::{RecordError, RecordRoot, SlotBackend, SlotName, Stored, User};
use crate::acl_unix::{PathId, Rule, show};

/// The folder of one record, held open. Every call works by name on this handle.
#[derive(Debug)]
pub(crate) struct SlotDir {
    dir: Dir,
    me: u32,
    /// The device of the folder: every slot must be on it.
    dev: u64,
}

/// One slot exactly as read.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Value {
    Absent,
    TooLarge,
    /// Not a regular file (a folder, a FIFO, a socket or a device).
    OtherType,
    Data(Vec<u8>),
}

fn code_of(e: i32) -> u32 {
    u32::try_from(e).unwrap_or(errno::EIO as u32)
}

fn io_code(e: &io::Error) -> u32 {
    code_of(e.raw_os_error().unwrap_or(errno::EIO))
}

/// A `bridge_os` error as an `errno` value.
fn os_code(e: &OsError) -> u32 {
    code_of(match e {
        OsError::Io(e) | OsError::NotFlushed(e) => e.raw_os_error().unwrap_or(errno::EIO),
        OsError::Exists => errno::EEXIST,
        OsError::Link => errno::ELOOP,
        OsError::WrongKind { .. } | OsError::BadPath => errno::EINVAL,
        OsError::Unsafe(_) => errno::EPERM,
    })
}

fn tmp_name(slot: SlotName) -> OsString {
    let mut name = OsString::from(slot.value_name());
    name.push(".tmp");
    name
}

fn slot_name(slot: SlotName) -> &'static OsStr {
    OsStr::new(slot.value_name())
}

/// The names a record folder may hold: the two slots and the leftovers of writes.
fn is_known(name: &OsStr) -> bool {
    [SlotName::A, SlotName::B]
        .into_iter()
        .any(|s| name == slot_name(s) || name == tmp_name(s))
}

/// Errors while walking to the record: `at` is the folder that failed.
struct Walk<'a> {
    at: &'a Path,
}

impl Walk<'_> {
    fn access(&self, what: &'static str, code: u32) -> RecordError {
        RecordError::Access {
            what,
            key: show(self.at),
            code,
        }
    }

    fn os(&self, what: &'static str) -> impl FnOnce(OsError) -> RecordError + '_ {
        move |e| match e {
            OsError::Link
            | OsError::WrongKind {
                found: Kind::Symlink,
                ..
            } => RecordError::Link(show(self.at)),
            OsError::Unsafe(v) => self.unsafe_(v),
            e => self.access(what, os_code(&e)),
        }
    }

    fn io(&self, what: &'static str) -> impl FnOnce(io::Error) -> RecordError + '_ {
        move |e| self.access(what, io_code(&e))
    }

    fn unsafe_(&self, v: meta::Violation) -> RecordError {
        if matches!(
            v,
            meta::Violation::WrongKind {
                found: Kind::Symlink,
                ..
            }
        ) {
            return RecordError::Link(show(self.at));
        }
        RecordError::Permissions {
            key: show(self.at),
            violation: Rule::Mode(v),
        }
    }

    /// A private folder: this account's, no access for others, local, no extended ACL.
    fn private(&self, dir: &Dir, me: u32) -> Result<Meta, RecordError> {
        let m = dir.meta().map_err(self.io("inspect"))?;
        meta::check_private_dir(&m, me).map_err(|v| self.unsafe_(v))?;
        if dir.has_extended_acl().map_err(self.io("read the ACL of"))? {
            return Err(RecordError::Permissions {
                key: show(self.at),
                violation: Rule::ExtendedAcl,
            });
        }
        match dir.locality().map_err(self.io("inspect"))? {
            Locality::Local => Ok(m),
            // Never keep the record there.
            Locality::Remote(file_system) => Err(RecordError::Remote {
                key: show(self.at),
                file_system,
            }),
        }
    }
}

/// Open the folder `name` in `dir`, or create it (0700, flushed with `dir`) if it is missing and
/// `create`. `search`: only to go through it. `None` if it is missing and not `create`.
fn open_or_create(
    dir: &Dir,
    name: &OsStr,
    walk: &Walk<'_>,
    me: u32,
    search: bool,
    create: bool,
) -> Result<Option<Dir>, RecordError> {
    let open = |d: &Dir| {
        if search {
            d.open_dir_search(name)
        } else {
            d.open_dir(name)
        }
    };
    match open(dir) {
        Ok(d) => return Ok(Some(d)),
        Err(e) if e.is_not_found() && !create => return Ok(None),
        Err(e) if e.is_not_found() => {}
        Err(e) => {
            // A folder of another account may not even be openable: judge it by `lstat` first,
            // so that it is refused for its owner or mode rather than for the failed open.
            if let Ok(m) = dir.stat_at(name) {
                let rule = if search {
                    meta::check_ancestor(&m, me)
                } else {
                    meta::check_private_dir(&m, me)
                };
                rule.map_err(|v| walk.unsafe_(v))?;
            }
            return Err(walk.os("open")(e));
        }
    }
    match dir.create_dir_flushed(name) {
        Ok(d) => Ok(Some(d)),
        // Made by someone else meanwhile: open it like any other, and check it.
        Err(OsError::Exists) => open(dir).map(Some).map_err(walk.os("open")),
        Err(e) => Err(walk.os("create")(e)),
    }
}

/// Find the record folder of `path_id` below `root` from `/` (see the module text). Creates the
/// missing folders only if `create`; otherwise `None` if one is missing. The slots in it are
/// checked by `lstat` here, so that a link or a loose file is reported as such; reading checks
/// them again on the open handle.
pub(crate) fn locate(
    root: &RecordRoot,
    path_id: &PathId,
    me: u32,
    create: bool,
) -> Result<Option<SlotDir>, RecordError> {
    let names: Vec<&OsStr> = root.path().iter().skip(1).collect();
    let mut at = PathBuf::from("/");
    let mut dir = Dir::open_root(me).map_err(Walk { at: &at }.os("open"))?;
    // The folder above the record root, kept for the flush below.
    let mut parent = None;
    for (i, name) in names.iter().enumerate() {
        at.push(name);
        let walk = Walk { at: &at };
        let is_root = i + 1 == names.len();
        let Some(next) = open_or_create(&dir, name, &walk, me, !is_root, create)? else {
            return Ok(None);
        };
        if is_root {
            walk.private(&next, me)?;
        } else {
            let m = next.meta().map_err(walk.io("inspect"))?;
            meta::check_ancestor(&m, me).map_err(|v| walk.unsafe_(v))?;
        }
        parent = Some(std::mem::replace(&mut dir, next));
    }
    let id = OsString::from(path_id.to_string());
    at.push(&id);
    let walk = Walk { at: &at };
    let Some(slots) = open_or_create(&dir, &id, &walk, me, false, create)? else {
        return Ok(None);
    };
    // For a write: a folder whose creation was interrupted before its parent was flushed is found
    // as an existing one next time, and nothing else would ever flush that parent. So the record
    // root (which lists the record folder) and the folder above it (which lists the root) are
    // flushed here, whether they were made now or before. Only for the folders this record needs
    // most; folders higher up were flushed when this program made them, or were there already.
    // A folder above that this account may only go through (a root-owned 0711 folder) can't be
    // opened to be flushed; this program could not have made the root there either.
    if create {
        let root_at = root.path();
        dir.sync().map_err(Walk { at: root_at }.io("flush"))?;
        if let (Some(parent), Some(parent_at)) = (&parent, root_at.parent()) {
            match parent.sync() {
                Err(e) if matches!(e.raw_os_error(), Some(errno::EACCES | errno::EPERM)) => {}
                r => r.map_err(Walk { at: parent_at }.io("flush"))?,
            }
        }
    }
    let m = walk.private(&slots, me)?;
    for slot in [SlotName::A, SlotName::B] {
        let at = at.join(slot.value_name());
        let walk = Walk { at: &at };
        match slots.stat_at(slot_name(slot)) {
            Ok(seen) if seen.kind() == Kind::Symlink => return Err(RecordError::Link(show(&at))),
            // Another kind is read as such, and refused there.
            Ok(seen) if seen.kind() != Kind::File => {}
            Ok(seen) => {
                meta::check_private_file(&seen, me).map_err(|v| walk.unsafe_(v))?;
                if seen.dev != m.dev {
                    return Err(walk.access("use", code_of(errno::EXDEV)));
                }
            }
            Err(e) if e.is_not_found() => {}
            Err(e) => return Err(walk.os("inspect")(e)),
        }
    }
    Ok(Some(SlotDir {
        dir: slots,
        me,
        dev: m.dev,
    }))
}

impl SlotDir {
    /// `ENOENT` once the held folder was deleted: no call through it can work again.
    fn gone(&self) -> Result<(), u32> {
        let m = self.dir.meta().map_err(|e| io_code(&e))?;
        if m.nlink == 0 {
            return Err(Self::GONE);
        }
        Ok(())
    }

    /// Open the slot for reading, without following a link. A regular file is checked on the
    /// handle: owner, mode, links, device and ACL; a slot that breaks a rule is an error (`EPERM`
    /// or `EXDEV`), never a value.
    fn open_slot(&self, slot: SlotName) -> Result<Found, u32> {
        let file = match self.dir.open_file(slot_name(slot), false) {
            Ok(f) => f,
            Err(e) if e.is_not_found() => {
                // A deleted folder has no slots at all, which is not the same as absent ones.
                self.gone()?;
                return Ok(Found::Absent);
            }
            Err(OsError::WrongKind { .. }) => return Ok(Found::Other),
            Err(e) => return Err(os_code(&e)),
        };
        let m = Meta::of(&file).map_err(|e| io_code(&e))?;
        if meta::check_private_file(&m, self.me).is_err() {
            return Err(code_of(errno::EPERM));
        }
        if m.dev != self.dev {
            return Err(code_of(errno::EXDEV));
        }
        if bridge_os::dir::has_extended_acl(&file).map_err(|e| io_code(&e))? {
            return Err(code_of(errno::EPERM));
        }
        Ok(Found::File(file, m.size))
    }
}

/// What a slot name holds.
enum Found {
    Absent,
    /// Not a regular file, and not a link.
    Other,
    /// The open file and its size.
    File(File, u64),
}

impl SlotBackend for SlotDir {
    type Value = Value;

    const ABSENT: Value = Value::Absent;
    const GONE: u32 = errno::ENOENT as u32;

    fn display_name(root: &RecordRoot, path_id: &PathId) -> String {
        show(&root.path().join(path_id.to_string()))
    }

    fn locate(
        root: &RecordRoot,
        path_id: &PathId,
        user: &User,
        create: bool,
    ) -> Result<Option<Self>, RecordError> {
        locate(root, path_id, *user, create)
    }

    /// Both slot files, then the folder; then the folder must still exist.
    fn flush_slots(&self) -> Result<(), u32> {
        for slot in [SlotName::A, SlotName::B] {
            match self.dir.open_file(slot_name(slot), false) {
                Ok(f) => f.sync_all().map_err(|e| io_code(&e))?,
                Err(e) if e.is_not_found() => {}
                // Nothing of ours to flush: it is read, and refused, as it is.
                Err(OsError::WrongKind { .. }) => {}
                Err(e) => return Err(os_code(&e)),
            }
        }
        self.dir.sync().map_err(|e| io_code(&e))?;
        self.gone()
    }

    fn read(&self, slot: SlotName, max: usize) -> Result<Value, u32> {
        let (file, size) = match self.open_slot(slot)? {
            Found::Absent => return Ok(Value::Absent),
            Found::Other => return Ok(Value::OtherType),
            Found::File(file, size) => (file, size),
        };
        if size > max as u64 {
            return Ok(Value::TooLarge);
        }
        let mut data = Vec::with_capacity(max.min(size as usize));
        (&file)
            .take(max as u64 + 1)
            .read_to_end(&mut data)
            .map_err(|e| io_code(&e))?;
        if data.len() > max {
            return Ok(Value::TooLarge);
        }
        Ok(Value::Data(data))
    }

    fn stored(value: &Value) -> Stored<'_> {
        match value {
            Value::Absent => Stored::Absent,
            Value::TooLarge => Stored::TooLarge,
            Value::OtherType => Stored::OtherType,
            Value::Data(data) => Stored::Bytes(data),
        }
    }

    /// `<slot>.tmp` (a leftover one removed first), flushed, then renamed over the slot, which
    /// flushes the folder. Not confirmed before [`SlotBackend::flush_slots`].
    fn write(&self, slot: SlotName, data: &[u8]) -> Result<(), u32> {
        self.gone()?;
        let tmp = tmp_name(slot);
        match self.dir.remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.is_not_found() => {}
            Err(e) => return Err(os_code(&e)),
        }
        let mut f = self.dir.create_file(&tmp).map_err(|e| os_code(&e))?;
        f.write_all(data)
            .and_then(|()| f.sync_all())
            .map_err(|e| io_code(&e))?;
        drop(f);
        self.dir
            .rename_replace(&tmp, &self.dir, slot_name(slot))
            .map_err(|e| os_code(&e))
    }

    fn remove(&self, slot: SlotName) -> Result<(), u32> {
        self.gone()?;
        match self.dir.remove_file(slot_name(slot)) {
            Ok(()) => Ok(()),
            Err(e) if e.is_not_found() => Ok(()),
            Err(e) => Err(os_code(&e)),
        }
    }

    /// Nothing but the slots and the leftovers of their writes.
    fn holds_only_slots(&self) -> Result<bool, u32> {
        self.gone()?;
        let names = self.dir.entries().map_err(|e| os_code(&e))?;
        Ok(names.iter().all(|n| is_known(n)))
    }
}

#[cfg(test)]
#[path = "files_tests.rs"]
mod tests;
