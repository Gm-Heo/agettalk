//! Linux and macOS: what `agettalk-admin` remembers between its runs about network saves and
//! `room.create` changes whose result it could not confirm (design unix-bridge.md S8).
//!
//! The GUI keeps this in memory (`apps/desktop` `Model::unclear`): after an unclear result
//! (`configSaveUnknown`, or no answer), the disk may hold other values than the running Bridge
//! shows, so a change that **loosens** the same setting (same-network access on, `room.create`
//! given) is refused until a later save of it is confirmed, or the Bridge restarts; one that only
//! tightens may be sent again. Every run of the CLI is a new process, so the CLI keeps the same
//! facts in a small file instead, next to the admin socket:
//! `<runtime folder>/agettalk/cli-unclear-<dev>-<ino>` (the admin socket's name without `admin-`
//! and `.sock`). The folder is checked exactly as for the socket (private to this account, walked
//! from `/` without links); the file must be a regular file of this account with mode 0600 and
//! one link, and is replaced atomically (written to `.tmp`, flushed, renamed).
//!
//! Every change of the note is made under an exclusive `flock` on `cli-unclear-<dev>-<ino>.lock`
//! in the same folder ([`lock`], [`NoteLock`]): two CLI runs never read-modify-write it at once
//! (and never share the `.tmp`). The CLI holds it from the last check before a transmission until
//! the note says what that transmission means, so a check and its mark can't interleave with
//! another run's. The lock file stays (removing it would let two runs lock two files); the kernel
//! releases the lock when the process ends in any way.
//!
//! Its content names the daemon run it is about. A note of another run means nothing for the
//! current one (a restart reads what is on disk) and is replaced by the next mark. A file that
//! can't be read or isn't in this form is **not** ignored: [`read`] fails, the CLI refuses every
//! loosening and names the file, and only the owner removes it.
//!
//! On a reboot the runtime folder is emptied, together with the Bridge's own run. Same-account
//! code can change the file, as everything else of this account (design R11).

use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use bridge_os::dir::{Dir, Error as DirError, LockError, LockFile};
use bridge_os::meta::{self, Meta};

use crate::proto::{DeviceId, InstanceId};
use crate::transport::unix::{FOLDER, open_folder, os_code};
use crate::transport::{AdminTarget, FolderProblem};

/// The first word of the file.
const MAGIC: &str = "AGTUNC01";
/// Far more than any real note.
const MAX_BYTES: u64 = 64 * 1024;

/// A setting whose newest change has an unclear result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setting {
    Network,
    /// `room.create` of this device.
    Permission(DeviceId),
}

#[derive(Debug, thiserror::Error)]
pub enum NoteError {
    #[error("the runtime folder can't be used: {0}")]
    Folder(FolderProblem),
    #[error("the note can't be read or written (error {0})")]
    Io(u32),
    /// Not a private regular file of this account, too large, or not in the note's form.
    #[error("the note is not in its expected form or not private to this account")]
    Damaged,
    /// Another run holds the note's lock, still after the time given to [`lock`].
    #[error("another agettalk-admin run is changing the note")]
    Busy,
}

/// How often [`lock`] tries again while another run holds the lock.
const LOCK_RETRY: Duration = Duration::from_millis(100);

impl From<DirError> for NoteError {
    fn from(e: DirError) -> Self {
        match e {
            DirError::NotFlushed(e) | DirError::Io(e) => NoteError::Io(os_code(&e)),
            _ => NoteError::Damaged,
        }
    }
}

impl From<std::io::Error> for NoteError {
    fn from(e: std::io::Error) -> Self {
        NoteError::Io(os_code(&e))
    }
}

fn note_name(target: &AdminTarget) -> OsString {
    let socket = target.name.to_string_lossy();
    let core = socket
        .strip_prefix("admin-")
        .and_then(|s| s.strip_suffix(".sock"))
        .unwrap_or(&socket);
    format!("cli-unclear-{core}").into()
}

/// Where the note is, for the owner.
pub fn note_path(target: &AdminTarget) -> PathBuf {
    target.base.join(FOLDER).join(note_name(target))
}

fn folder(target: &AdminTarget) -> Result<Dir, NoteError> {
    open_folder(&target.base, target.uid, false).map_err(NoteError::Folder)
}

/// The settings of run `run` whose newest change has an unclear result. Empty if there is no
/// note, or one of another run.
pub fn read(target: &AdminTarget, run: InstanceId) -> Result<Vec<Setting>, NoteError> {
    let folder = folder(target)?;
    Ok(read_in(&folder, &note_name(target), target.uid)?
        .filter(|(of, _)| *of == run)
        .map(|(_, list)| list)
        .unwrap_or_default())
}

/// The note, locked against every other run's change until this is dropped.
#[derive(Debug)]
pub struct NoteLock {
    folder: Dir,
    name: OsString,
    uid: u32,
    _lock: LockFile,
}

/// Takes the note's lock, trying again for up to `wait` while another run holds it
/// ([`NoteError::Busy`] after that). The lock file must be a private regular file of this account
/// ([`NoteError::Damaged`] otherwise; it is kept for the owner).
pub fn lock(target: &AdminTarget, wait: Duration) -> Result<NoteLock, NoteError> {
    let folder = folder(target)?;
    let name = note_name(target);
    let mut lock_name = name.clone();
    lock_name.push(".lock");
    let end = Instant::now() + wait;
    let lock = loop {
        match folder.lock_file(&lock_name) {
            Ok(lock) => break lock,
            // Held by another run, or replaced while it was being locked: try again.
            Err(LockError::InUse | LockError::Replaced) if Instant::now() < end => {
                std::thread::sleep(LOCK_RETRY);
            }
            Err(LockError::InUse | LockError::Replaced) => return Err(NoteError::Busy),
            Err(LockError::Other(e)) => return Err(e.into()),
        }
    };
    let m = Meta::of(lock.file())?;
    if meta::check_private_file(&m, target.uid).is_err() {
        return Err(NoteError::Damaged);
    }
    Ok(NoteLock {
        folder,
        name,
        uid: target.uid,
        _lock: lock,
    })
}

impl NoteLock {
    /// As [`read`], under this lock.
    pub fn read(&self, run: InstanceId) -> Result<Vec<Setting>, NoteError> {
        Ok(read_in(&self.folder, &self.name, self.uid)?
            .filter(|(of, _)| *of == run)
            .map(|(_, list)| list)
            .unwrap_or_default())
    }

    /// Records that the newest change of `setting`, sent to `run`, has (or may get) an unclear
    /// result. Returns whether it was already recorded for `run` (then nothing is written).
    pub fn mark(&self, run: InstanceId, setting: Setting) -> Result<bool, NoteError> {
        let mut list = match read_in(&self.folder, &self.name, self.uid)? {
            Some((of, list)) if of == run => list,
            // Another run's: nothing of it counts now.
            _ => Vec::new(),
        };
        if list.contains(&setting) {
            return Ok(true);
        }
        list.push(setting);
        write_in(&self.folder, &self.name, run, &list)?;
        Ok(false)
    }

    /// Records that a save of `setting`, sent to `run`, was confirmed (or, for a mark made
    /// before a transmission that then was not sent, takes that mark back).
    pub fn clear(&self, run: InstanceId, setting: Setting) -> Result<(), NoteError> {
        match read_in(&self.folder, &self.name, self.uid)? {
            Some((of, mut list)) if of == run && list.contains(&setting) => {
                list.retain(|s| *s != setting);
                write_in(&self.folder, &self.name, run, &list)
            }
            _ => Ok(()),
        }
    }
}

/// How long the one-call [`mark`] and [`clear`] wait for the lock.
const CALL_WAIT: Duration = Duration::from_secs(5);

/// [`NoteLock::mark`] under a lock of its own.
pub fn mark(target: &AdminTarget, run: InstanceId, setting: Setting) -> Result<bool, NoteError> {
    lock(target, CALL_WAIT)?.mark(run, setting)
}

/// [`NoteLock::clear`] under a lock of its own.
pub fn clear(target: &AdminTarget, run: InstanceId, setting: Setting) -> Result<(), NoteError> {
    lock(target, CALL_WAIT)?.clear(run, setting)
}

/// The note's run and settings, `None` if there is none.
fn read_in(
    folder: &Dir,
    name: &OsString,
    uid: u32,
) -> Result<Option<(InstanceId, Vec<Setting>)>, NoteError> {
    let mut file = match folder.open_file(name, false) {
        Ok(file) => file,
        Err(e) if e.is_not_found() => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let m = Meta::of(&file)?;
    if meta::check_private_file(&m, uid).is_err() || m.size > MAX_BYTES {
        return Err(NoteError::Damaged);
    }
    let mut text = String::new();
    (&mut file)
        .take(MAX_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|_| NoteError::Damaged)?;
    parse(&text).map(Some).ok_or(NoteError::Damaged)
}

fn parse(text: &str) -> Option<(InstanceId, Vec<Setting>)> {
    let mut lines = text.lines();
    let run = lines.next()?.strip_prefix(MAGIC)?.strip_prefix(' ')?;
    let run = InstanceId::parse(run).ok()?;
    let mut list = Vec::new();
    for line in lines {
        let setting = match line.split_once(' ') {
            None if line == "network" => Setting::Network,
            Some(("permission", id)) => Setting::Permission(DeviceId::parse(id).ok()?),
            _ => return None,
        };
        if !list.contains(&setting) {
            list.push(setting);
        }
    }
    Some((run, list))
}

fn format(run: InstanceId, list: &[Setting]) -> String {
    let mut text = format!("{MAGIC} {run}\n");
    for s in list {
        match s {
            Setting::Network => text.push_str("network\n"),
            Setting::Permission(id) => text.push_str(&format!("permission {id}\n")),
        }
    }
    text
}

/// Replaces the note atomically, or removes it when `list` is empty. The folder is flushed.
fn write_in(
    folder: &Dir,
    name: &OsString,
    run: InstanceId,
    list: &[Setting],
) -> Result<(), NoteError> {
    if list.is_empty() {
        match folder.remove_file(name) {
            Ok(()) => folder.sync()?,
            Err(e) if e.is_not_found() => {}
            Err(e) => return Err(e.into()),
        }
        return Ok(());
    }
    let mut tmp = name.clone();
    tmp.push(".tmp");
    // A leftover of a run that ended halfway.
    match folder.remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.is_not_found() => {}
        Err(e) => return Err(e.into()),
    }
    let mut file = folder.create_file(&tmp)?;
    let written = file
        .write_all(format(run, list).as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = written {
        let _ = folder.remove_file(&tmp);
        return Err(e.into());
    }
    folder.rename_replace(&tmp, folder, name)?;
    Ok(())
}

#[cfg(test)]
#[path = "unclear_tests.rs"]
mod tests;
