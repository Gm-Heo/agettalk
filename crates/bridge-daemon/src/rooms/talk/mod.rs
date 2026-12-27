//! AI talk group (PROTOCOL §12, design `ai-talk-group.md`): the parts that need no `Live`.
//!
//! * [`TalkStore`]: what the group reads and writes through the Bridge's store (participants,
//!   the PC's root folder, agent metadata, icons) and the root folder itself (`chat_root`).
//! * Wire decoding of the group commands (strict, `deny_unknown_fields`).
//! * [`route_kind`]: a [`RouteError`] as `message.route_error{kind}`.
//! * [`order::FolderOrder`]: same-folder delivery one at a time (SEC-TALK-09).
//! * [`state::LaneTrack`]: a lane's estimated activity (`running`, `idle`, `no_reply`,
//!   `limited?`, `login_needed?`), never "done"; with a tied session log, its turn ends.
//! * [`relay`]: 이어 답하기 (design §6.1): the room's transcript in memory, the text a lane
//!   gets (the owner's message with the chain's earlier replies and what it has not seen),
//!   the shuffle of an un-addressed message's targets.
//! * [`exchange`]: 에이전트끼리 대화 (design §6.2): MCP `say_to`'s count, open asks and hint.
//! * [`IconLimit`]: `agent.icon` requests per device.
//!
//! The glue (commands, fan-out, events) is `live::ai_rooms::group`.

pub(crate) mod attach;
pub(crate) mod exchange;
pub(crate) mod image;
pub(crate) mod order;
pub(crate) mod relay;
pub(crate) mod state;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use bridge_rooms::talk::RouteError;
use bridge_storage::AuditNote;
use bridge_storage::ai_group::{AiSettings, LaneSessionRecord, LaneSessions, ParticipantRecord};
use bridge_storage::exec_profiles::FileIdRecord;
use bridge_storage::rooms::ChatFolderRecord;
use serde::Deserialize;

use crate::desktop::{ExchangeFault, VM_EXCHANGE_DIR};
pub(crate) use crate::rooms::ai::CwdIdentity;
use crate::rooms::live::BoxFut;

/// The capability `hello` announces once the group is wired (PROTOCOL §12.1).
pub(crate) const GROUP_CAPABILITY: &str = "ai.group.v1";
/// `participant.next{groupMessageId}`: one waiting owner message goes now (PROTOCOL §12.2,
/// 2026-12-17). Announced with [`GROUP_CAPABILITY`]: an older Bridge refuses the field.
pub(crate) const SEND_NOW_CAPABILITY: &str = "ai.sendnow.v1";
/// Running lanes of the group at once (on top of the AI rooms' own process limits).
pub(crate) const MAX_RUNNING_LANES: usize = 10;
/// `participant.state.excerpt`, in bytes.
pub(crate) const MAX_EXCERPT_BYTES: usize = 200;
/// `agent.icon` requests per device and minute.
pub(crate) const ICONS_PER_MINUTE: usize = 30;
/// `image.get` requests (one part each) per device and minute: a few full 5 MiB images
/// (36 parts each) and many thumbnails.
pub(crate) const IMAGE_PARTS_PER_MINUTE: usize = 240;
/// Longest `participant.limited{until}` from now.
pub(crate) const MAX_LIMITED_FOR: Duration = Duration::from_secs(30 * 24 * 3600);
/// A same-folder holder that has not gone idle lets the next one go after this.
pub(crate) const SAME_FOLDER_WAIT: Duration = Duration::from_secs(10 * 60);

/// One agent as the registry has it now (an execution profile with agent metadata, G5's
/// `ExecProfileView`). Display and routing only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AgentMeta {
    pub(crate) profile_id: String,
    pub(crate) name: String,
    pub(crate) handle: Option<String>,
    pub(crate) adapter_kind: String,
    /// `preset:<id>` or `custom:<sha256>`.
    pub(crate) icon: Option<String>,
    /// `cwdPolicy=root`: the only policy a group lane runs with.
    pub(crate) root_policy: bool,
    /// Approved now (not disabled, not `needs_reapproval`).
    pub(crate) approved: bool,
    pub(crate) disabled: bool,
}

impl AgentMeta {
    pub(crate) fn of(v: &crate::rooms::exec::ExecProfileView<'_>) -> Self {
        use bridge_rooms::exec_profile::{CwdPolicy, ExecProfileState};
        let a = v.agent();
        Self {
            profile_id: v.id().to_owned(),
            name: v.spec().name.clone(),
            handle: a.handle.clone(),
            adapter_kind: a.adapter_kind.clone(),
            icon: a.icon.clone(),
            root_policy: v.content().cwd_policy == CwdPolicy::Root,
            approved: matches!(v.state(), ExecProfileState::Approved),
            disabled: matches!(v.state(), ExecProfileState::Disabled),
        }
    }

    /// The icon id the phone may ask bytes for (`custom:` only; presets are built in).
    pub(crate) fn custom_icon(&self) -> Option<&str> {
        self.icon
            .as_deref()
            .and_then(bridge_storage::ai_group::custom_icon)
    }
}

/// Why a store call failed, as the phone sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StoreFail {
    /// `group.limit` (participants).
    Limit,
    NotFound,
    Internal,
}

/// What the group needs from the Bridge's store and the PC's root folder. Implemented in
/// `bridge.rs` over the store and `bridge_os::chat_root`; tests use a fake.
pub(crate) trait TalkStore: Send + Sync {
    fn participants(&self) -> BoxFut<Result<Vec<ParticipantRecord>, StoreFail>>;
    /// One commit with its audit entry (`aiGroupParticipantChanged`).
    fn put_participant(
        &self,
        record: ParticipantRecord,
        note: AuditNote,
    ) -> BoxFut<Result<(), StoreFail>>;
    fn remove_participant(&self, row_id: String, note: AuditNote) -> BoxFut<Result<(), StoreFail>>;
    fn settings(&self) -> BoxFut<Result<Option<AiSettings>, StoreFail>>;
    /// The bytes of a stored custom icon.
    fn icon(&self, id: String) -> BoxFut<Result<Option<Vec<u8>>, StoreFail>>;
    /// Make a new room folder directly below the saved root (blocking: called off the
    /// runtime's workers; owner decision 2026-12-10). `Err`: a `RootError::code()`
    /// (`root_changed`, `root_forbidden`, `root_unavailable`, ...).
    fn create_folder(&self, root: &AiSettings) -> Result<ChatFolderRecord, String>;
    /// Remove a room folder made by [`Self::create_folder`] again, only while it is empty and
    /// still that folder (the roll-back of a refused `group.create`; blocking, best effort).
    fn remove_empty_folder(&self, root: &AiSettings, folder: &ChatFolderRecord) -> bool;
    /// A room's folder for a lane start, checked now (blocking): directly below the saved root,
    /// the same object as when it was made, not a link, not a forbidden place. With the identity
    /// the launcher compares when it opens the folder right before the spawn (`launch.rs`,
    /// [`CwdIdentity`]). `Err`: `folder_missing` (gone, replaced or a link: never made again by
    /// itself) or a root's `RootError::code()`.
    fn resolve_folder(
        &self,
        root: &AiSettings,
        folder: &ChatFolderRecord,
    ) -> Result<ResolvedCwd, String>;
    /// Every lane's remembered CLI conversation (`ai_lane_sessions`).
    fn lane_sessions(&self) -> BoxFut<Result<LaneSessions, StoreFail>>;
    /// Remember (or forget) one lane's CLI conversation: no audit entry.
    fn set_lane_session(
        &self,
        room_id: String,
        record: Option<LaneSessionRecord>,
    ) -> BoxFut<Result<(), StoreFail>>;
    /// The folder for phone uploads not sent yet (`<data dir>/attach-staging`, design
    /// `attachments.md` §1.3), made private if missing and **emptied** (a restart clears
    /// staging). Blocking. `None`: attachments can't work on this Bridge.
    fn attach_staging(&self) -> Option<PathBuf> {
        None
    }
    /// Write staged uploads as new files in the room folder's `uploads/`, in order (blocking;
    /// SEC-ATT-01): the room's measured `uploads/` and the volume's free space checked first,
    /// names made from [`attach::candidates`]. All or nothing: a failure removes what this
    /// call wrote. `Err`: an `attach.*` code (`attach.folder`, `attach.quota`, `attach.disk`,
    /// `attach.write`).
    fn place_uploads(
        &self,
        _root: &AiSettings,
        _folder: &ChatFolderRecord,
        _files: &[UploadFile],
    ) -> Result<Vec<PlacedUpload>, &'static str> {
        Err("attach.folder")
    }
    /// Remove files [`Self::place_uploads`] wrote (a message refused after the write; blocking,
    /// best effort, each only while it is still that file).
    fn remove_uploads(&self, _root: &AiSettings, _folder: &ChatFolderRecord, _p: &[PlacedUpload]) {}
    /// A range of a placed file (`attach.get`, blocking): the bytes, the file's size and ID.
    /// `Err`: `attach.changed` (missing, replaced, a link, a hard link) or `attach.folder`.
    fn read_upload(
        &self,
        _root: &AiSettings,
        _folder: &ChatFolderRecord,
        _rel: &str,
        _offset: u64,
        _len: usize,
        _max_total: u64,
    ) -> Result<(Vec<u8>, u64, FileIdRecord), &'static str> {
        Err("attach.changed")
    }
    /// One audit entry on its own (`attachPlaced`). Default: nothing is recorded.
    fn record_audit(&self, _note: AuditNote) -> BoxFut<Result<(), StoreFail>> {
        Box::pin(async { Ok(()) })
    }
    /// The desktop VM's file transfer (`crate::desktop::VmExchange`, blocking): a range of the
    /// room folder's `vm-exchange/<name>` with the `read_room_file` rules, its size and ID.
    fn exchange_read(
        &self,
        _root: &AiSettings,
        _folder: &ChatFolderRecord,
        _name: &str,
        _offset: u64,
        _len: usize,
        _max_total: u64,
    ) -> Result<(Vec<u8>, u64, FileIdRecord), ExchangeFault> {
        Err(ExchangeFault::NoFolder)
    }
    /// Nothing is at `vm-exchange/<name>` yet (blocking).
    fn exchange_free(
        &self,
        _root: &AiSettings,
        _folder: &ChatFolderRecord,
        _name: &str,
    ) -> Result<(), ExchangeFault> {
        Err(ExchangeFault::NoFolder)
    }
    /// A new `vm-exchange/<name>` with `bytes` (`create_room_file`), marked as downloaded from
    /// the Internet; a file that can't be marked is removed again (blocking).
    fn exchange_place(
        &self,
        _root: &AiSettings,
        _folder: &ChatFolderRecord,
        _name: &str,
        _bytes: &[u8],
    ) -> Result<u64, ExchangeFault> {
        Err(ExchangeFault::NoFolder)
    }
}

/// [`TalkStore::exchange_read`] over `chat_root`.
pub(crate) fn chat_folder_exchange_read(
    root: &AiSettings,
    ctx: &bridge_os::chat_root::RootContext,
    folder: &ChatFolderRecord,
    name: &str,
    offset: u64,
    len: usize,
    max_total: u64,
) -> Result<(Vec<u8>, u64, FileIdRecord), ExchangeFault> {
    use bridge_os::chat_root::{self, RoomFileError};
    let room = exchange_room(root, ctx, folder)?;
    let rel = format!("{VM_EXCHANGE_DIR}/{name}");
    match chat_root::read_room_file_part(&room.path, &rel, offset, len, max_total) {
        Ok((data, seen)) => Ok((data, seen.size, file_id_record(seen.file_id))),
        Err(RoomFileError::TooLarge) => Err(ExchangeFault::TooLarge),
        Err(RoomFileError::Changed) => Err(ExchangeFault::Changed),
        Err(RoomFileError::Unreadable) if exchange_missing(&room.path, name) => {
            Err(ExchangeFault::NotFound)
        }
        Err(_) => Err(ExchangeFault::Refused),
    }
}

/// [`TalkStore::exchange_free`] over `chat_root`.
pub(crate) fn chat_folder_exchange_free(
    root: &AiSettings,
    ctx: &bridge_os::chat_root::RootContext,
    folder: &ChatFolderRecord,
    name: &str,
) -> Result<(), ExchangeFault> {
    let room = exchange_room(root, ctx, folder)?;
    let dir = room.path.join(VM_EXCHANGE_DIR);
    match std::fs::symlink_metadata(&dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
        _ => return Err(ExchangeFault::Refused),
    }
    match std::fs::symlink_metadata(dir.join(name)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(ExchangeFault::Exists),
        Err(_) => Err(ExchangeFault::Refused),
    }
}

/// [`TalkStore::exchange_place`] over `chat_root`: the volume keeps [`attach::MIN_FREE_BYTES`]
/// free.
pub(crate) fn chat_folder_exchange_place(
    root: &AiSettings,
    ctx: &bridge_os::chat_root::RootContext,
    folder: &ChatFolderRecord,
    name: &str,
    bytes: &[u8],
) -> Result<u64, ExchangeFault> {
    use bridge_os::chat_root::{self, PlaceError};
    let room = exchange_room(root, ctx, folder)?;
    let free = chat_root::free_space(&room.path).map_err(|_| ExchangeFault::Disk)?;
    if free.saturating_sub(bytes.len() as u64) < attach::MIN_FREE_BYTES {
        return Err(ExchangeFault::Disk);
    }
    let placed = chat_root::create_room_file(&room, VM_EXCHANGE_DIR, name, &mut &bytes[..])
        .map_err(|e| match e {
            PlaceError::Exists => ExchangeFault::Exists,
            PlaceError::Refused | PlaceError::Folder => ExchangeFault::Refused,
            PlaceError::Write => ExchangeFault::Write,
            PlaceError::NotRemoved => {
                tracing::warn!("a partly written VM transfer could not be removed");
                ExchangeFault::Write
            }
        })?;
    let rel = format!("{VM_EXCHANGE_DIR}/{name}");
    if placed.bytes != bytes.len() as u64
        || !chat_root::mark_room_file_from_internet(&room.path, &rel, placed.file_id)
    {
        if !chat_root::remove_room_file(&room.path, &rel, placed.file_id) {
            tracing::warn!("an unmarked VM transfer could not be removed");
        }
        return Err(ExchangeFault::Write);
    }
    Ok(placed.bytes)
}

/// The room folder for a transfer (opened as for a lane start).
fn exchange_room(
    root: &AiSettings,
    ctx: &bridge_os::chat_root::RootContext,
    folder: &ChatFolderRecord,
) -> Result<bridge_os::chat_root::ResolvedProject, ExchangeFault> {
    use bridge_os::chat_root;
    let h = chat_root::open_root_checked(&saved_root(root)).map_err(|_| ExchangeFault::NoFolder)?;
    chat_root::open_chat_folder(&h, ctx, &folder.name, file_id_of(folder.file_id))
        .map_err(|_| ExchangeFault::NoFolder)
}

/// `vm-exchange/<name>` is not there (only for telling "not found" from a refusal).
fn exchange_missing(room: &std::path::Path, name: &str) -> bool {
    matches!(
        std::fs::symlink_metadata(room.join(VM_EXCHANGE_DIR).join(name)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    )
}

/// A staged upload to place ([`TalkStore::place_uploads`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UploadFile {
    pub(crate) staging: PathBuf,
    /// [`attach::time_prefix`] of the message.
    pub(crate) prefix: String,
    /// [`attach::stem`] of the phone's name.
    pub(crate) stem: String,
    /// The detected type's extension.
    pub(crate) ext: &'static str,
    pub(crate) bytes: u64,
}

/// A file [`TalkStore::place_uploads`] wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PlacedUpload {
    /// `uploads/<name>`.
    pub(crate) rel_path: String,
    pub(crate) file_id: FileIdRecord,
    pub(crate) bytes: u64,
}

/// [`TalkStore::place_uploads`] over `chat_root`.
pub(crate) fn chat_folder_place(
    root: &AiSettings,
    ctx: &bridge_os::chat_root::RootContext,
    folder: &ChatFolderRecord,
    files: &[UploadFile],
) -> Result<Vec<PlacedUpload>, &'static str> {
    use bridge_os::chat_root::{self, PlaceError, UPLOADS_DIR};
    use std::io::{Seek, SeekFrom};
    let h = chat_root::open_root_checked(&saved_root(root)).map_err(|_| "attach.folder")?;
    let room = chat_root::open_chat_folder(&h, ctx, &folder.name, file_id_of(folder.file_id))
        .map_err(|_| "attach.folder")?;
    let total: u64 = files.iter().map(|f| f.bytes).sum();
    let used = chat_root::measure_room_subdir(&room.path, UPLOADS_DIR, attach::MAX_ROOM_UPLOAD_ENTRIES)
        .map_err(|_| "attach.folder")?;
    if used.over || used.bytes.saturating_add(total) > attach::MAX_ROOM_UPLOAD_BYTES {
        return Err("attach.quota");
    }
    let free = chat_root::free_space(&room.path).map_err(|_| "attach.disk")?;
    if free.saturating_sub(total) < attach::MIN_FREE_BYTES {
        return Err("attach.disk");
    }
    let mut placed: Vec<PlacedUpload> = Vec::new();
    let undo = |placed: &[PlacedUpload]| {
        for p in placed {
            if !chat_root::remove_room_file(&room.path, &p.rel_path, file_id_of(p.file_id)) {
                tracing::warn!("an attachment of a refused send could not be removed");
            }
        }
    };
    for f in files {
        let mut src = match std::fs::File::open(&f.staging) {
            Ok(s) => s,
            Err(_) => {
                undo(&placed);
                return Err("attach.write");
            }
        };
        let mut done = None;
        for name in attach::candidates(&f.prefix, &f.stem, f.ext, random_suffix) {
            if src.seek(SeekFrom::Start(0)).is_err() {
                break;
            }
            match chat_root::create_room_file(&room, UPLOADS_DIR, &name, &mut src) {
                Ok(p) => {
                    done = Some(Ok(PlacedUpload {
                        rel_path: format!("{UPLOADS_DIR}/{name}"),
                        file_id: file_id_record(p.file_id),
                        bytes: p.bytes,
                    }));
                    break;
                }
                Err(PlaceError::Exists) => continue,
                Err(PlaceError::Folder) => {
                    done = Some(Err("attach.folder"));
                    break;
                }
                Err(PlaceError::Refused | PlaceError::Write) => {
                    done = Some(Err("attach.write"));
                    break;
                }
                Err(PlaceError::NotRemoved) => {
                    tracing::warn!("a partly written attachment could not be removed");
                    done = Some(Err("attach.write"));
                    break;
                }
            }
        }
        match done {
            Some(Ok(p)) if p.bytes == f.bytes => placed.push(p),
            Some(Ok(p)) => {
                // The staged file changed size under us: not what was checked.
                placed.push(p);
                undo(&placed);
                return Err("attach.write");
            }
            Some(Err(code)) => {
                undo(&placed);
                return Err(code);
            }
            None => {
                undo(&placed);
                return Err("attach.write");
            }
        }
    }
    Ok(placed)
}

/// [`TalkStore::remove_uploads`] over `chat_root`.
pub(crate) fn chat_folder_unplace(
    root: &AiSettings,
    ctx: &bridge_os::chat_root::RootContext,
    folder: &ChatFolderRecord,
    placed: &[PlacedUpload],
) {
    use bridge_os::chat_root;
    let Ok(h) = chat_root::open_root_checked(&saved_root(root)) else {
        return;
    };
    let Ok(room) = chat_root::open_chat_folder(&h, ctx, &folder.name, file_id_of(folder.file_id))
    else {
        return;
    };
    for p in placed {
        chat_root::remove_room_file(&room.path, &p.rel_path, file_id_of(p.file_id));
    }
}

/// [`TalkStore::read_upload`] over `chat_root` (`read_room_file_part`: the `read_room_file`
/// rules).
pub(crate) fn chat_folder_read_upload(
    root: &AiSettings,
    ctx: &bridge_os::chat_root::RootContext,
    folder: &ChatFolderRecord,
    rel: &str,
    offset: u64,
    len: usize,
    max_total: u64,
) -> Result<(Vec<u8>, u64, FileIdRecord), &'static str> {
    use bridge_os::chat_root;
    let h = chat_root::open_root_checked(&saved_root(root)).map_err(|_| "attach.folder")?;
    let room = chat_root::open_chat_folder(&h, ctx, &folder.name, file_id_of(folder.file_id))
        .map_err(|_| "attach.folder")?;
    let (data, seen) = chat_root::read_room_file_part(&room.path, rel, offset, len, max_total)
        .map_err(|_| "attach.changed")?;
    Ok((data, seen.size, file_id_record(seen.file_id)))
}

/// Six random base32 characters (a name collision's last resort).
fn random_suffix() -> Option<String> {
    const B32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

    let b = bridge_security::rng::random_bytes::<6>().ok()?;
    Some(b.iter().map(|x| char::from(B32[usize::from(x & 31)])).collect())
}

/// [`TalkStore::attach_staging`] for the Bridge: `<data dir>/attach-staging`, made with the
/// data folder's privacy (Unix 0700; Windows inherits the data folder's ACL), emptied.
pub(crate) fn attach_staging_in(data_dir: &std::path::Path) -> Option<PathBuf> {
    let dir = data_dir.join(bridge_storage::ATTACH_STAGING_DIR);
    match std::fs::symlink_metadata(&dir) {
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {
            // A restart clears staging (design §1.3): every file in it goes.
            for e in std::fs::read_dir(&dir).ok()?.flatten() {
                let p = e.path();
                if e.file_type().is_ok_and(|t| t.is_file() || t.is_symlink()) {
                    let _ = std::fs::remove_file(&p);
                }
            }
        }
        Ok(_) => return None,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut b = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                b.mode(0o700);
            }
            b.create(&dir).ok()?;
        }
        Err(_) => return None,
    }
    Some(dir)
}

/// The code of a room folder that is gone, replaced, or a link (`ai.folder_missing`).
pub(crate) const FOLDER_MISSING: &str = "folder_missing";

/// A lane's folder as [`TalkStore::resolve_folder`] found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedCwd {
    /// The **canonical** folder (Windows: the verbatim `\\?\` form). It is what a lane stores
    /// and compares, and what the launcher reopens right before the spawn
    /// (`HeldDir::open_cwd`); the child itself is given its `chat_root::cli_path` form
    /// (launch.rs).
    pub(crate) path: String,
    /// The folder's identity and the root it is in, as checked; `None`: not known (a fake).
    pub(crate) identity: Option<CwdIdentity>,
}

/// [`TalkStore::create_folder`] over `chat_root` (the Bridge's implementation). `ctx`: the
/// Bridge's forbidden places (`bridge::ai_admin::root_context`).
pub(crate) fn chat_folder_create(
    root: &AiSettings,
    ctx: &bridge_os::chat_root::RootContext,
) -> Result<ChatFolderRecord, String> {
    use bridge_os::chat_root;
    let h = chat_root::open_root_checked(&saved_root(root)).map_err(|e| e.code().to_owned())?;
    let made = chat_root::create_chat_folder(&h, ctx).map_err(|e| e.code().to_owned())?;
    Ok(ChatFolderRecord {
        name: made.name,
        file_id: file_id_record(made.file_id),
    })
}

/// [`TalkStore::remove_empty_folder`] over `chat_root`.
pub(crate) fn chat_folder_remove(root: &AiSettings, folder: &ChatFolderRecord) -> bool {
    use bridge_os::chat_root;
    let Ok(h) = chat_root::open_root_checked(&saved_root(root)) else {
        return false;
    };
    chat_root::remove_empty_chat_folder(&h, &folder.name, file_id_of(folder.file_id))
        .unwrap_or(false)
}

/// [`TalkStore::resolve_folder`] over `chat_root`: the folder's canonical path and the
/// identity of what was checked (its file ID, the root's canonical path and file ID). The
/// launcher refuses the start when the folder it opens right before the spawn is not that
/// object directly in that root (a folder swapped in after this check).
pub(crate) fn chat_folder_resolve(
    root: &AiSettings,
    ctx: &bridge_os::chat_root::RootContext,
    folder: &ChatFolderRecord,
) -> Result<ResolvedCwd, String> {
    use bridge_os::chat_root::{self, RootError};
    let h = chat_root::open_root_checked(&saved_root(root)).map_err(|e| e.code().to_owned())?;
    let p = chat_root::open_chat_folder(&h, ctx, &folder.name, file_id_of(folder.file_id))
        .map_err(|e| match e {
            RootError::UnknownProject | RootError::ProjectEscapes => FOLDER_MISSING.to_owned(),
            other => other.code().to_owned(),
        })?;
    let identity = CwdIdentity {
        file_id: p.file_id,
        root: h.canonical_path().to_path_buf(),
        root_id: h.file_id(),
    };
    let path = p
        .path
        .clone()
        .into_os_string()
        .into_string()
        .map_err(|_| FOLDER_MISSING.to_owned())?;
    Ok(ResolvedCwd {
        path,
        identity: Some(identity),
    })
}

fn file_id_of(r: FileIdRecord) -> bridge_os::exe_identity::FileId {
    use bridge_os::exe_identity::FileId;
    match r {
        FileIdRecord::Windows {
            volume_serial,
            file_id,
        } => FileId::Windows {
            volume_serial,
            file_id,
        },
        FileIdRecord::Unix { dev, ino } => FileId::Unix { dev, ino },
    }
}

fn file_id_record(id: bridge_os::exe_identity::FileId) -> FileIdRecord {
    use bridge_os::exe_identity::FileId;
    match id {
        FileId::Windows {
            volume_serial,
            file_id,
        } => FileIdRecord::Windows {
            volume_serial,
            file_id,
        },
        FileId::Unix { dev, ino } => FileIdRecord::Unix { dev, ino },
    }
}

fn saved_root(s: &AiSettings) -> bridge_os::chat_root::SavedRoot {
    bridge_os::chat_root::SavedRoot {
        canonical: std::path::PathBuf::from(&s.root_canonical),
        file_id: file_id_of(s.root_file_id),
    }
}

/// A stable text of a room folder's file ID (the orchestrator's `ProjectInfo::file_id`, which
/// approvals bind: a folder replaced under the same name is another project).
pub(crate) fn folder_file_id_text(f: &ChatFolderRecord) -> String {
    match f.file_id {
        FileIdRecord::Windows {
            volume_serial,
            file_id,
        } => {
            let hex: String = file_id.iter().map(|b| format!("{b:02x}")).collect();
            format!("win:{volume_serial:016x}:{hex}")
        }
        FileIdRecord::Unix { dev, ino } => format!("unix:{dev:x}:{ino:x}"),
    }
}

/// The project a lane runs in, from its folder and the root: `None` for the root itself (and
/// for a folder that is not directly below it).
pub(crate) fn project_of(cwd: &str, root: &str) -> Option<String> {
    if cwd == root {
        return None;
    }
    let p = std::path::Path::new(cwd);
    (p.parent()? == std::path::Path::new(root))
        .then(|| p.file_name()?.to_str().map(str::to_owned))
        .flatten()
}

// ------------------------------------------------------------------------------------ wire

/// `group.create{name}`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GroupCreate {
    pub(crate) name: String,
}

/// `group.invite{roomId, profileId}`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct GroupInvite {
    pub(crate) room_id: String,
    pub(crate) profile_id: String,
}

/// `group.remove{roomId, agentId}`, `agent`-only commands.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct AgentRef {
    pub(crate) room_id: String,
    pub(crate) agent_id: String,
}

/// `participant.start` / `participant.stop` / `participant.next {roomId, agentId, project?}`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct ParticipantLane {
    pub(crate) room_id: String,
    pub(crate) agent_id: String,
    #[serde(default)]
    pub(crate) project: Option<String>,
}

/// `participant.next {roomId, agentId, project?, groupMessageId?}`. `groupMessageId`
/// (2026-12-17, `ai.sendnow.v1`): that owner message, waiting in its folder for `agentId`, goes
/// to it now ("바로 전달"); without it, the folder's holder lets go as before.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct ParticipantNext {
    pub(crate) room_id: String,
    pub(crate) agent_id: String,
    #[serde(default)]
    pub(crate) project: Option<String>,
    #[serde(default)]
    pub(crate) group_message_id: Option<String>,
}

/// `participant.limited{roomId, agentId, on, until?}` (`until`: RFC 3339).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct ParticipantLimited {
    pub(crate) room_id: String,
    pub(crate) agent_id: String,
    pub(crate) on: bool,
    #[serde(default)]
    pub(crate) until: Option<String>,
}

/// An RFC 3339 time as Unix seconds (at most 64 bytes).
pub(crate) fn parse_until(s: &str) -> Option<i64> {
    if s.len() > 64 {
        return None;
    }
    time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
        .ok()
        .map(time::OffsetDateTime::unix_timestamp)
}

/// `ai.projects.list{roomId}`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct ProjectsList {
    pub(crate) room_id: String,
}

/// `talk.stop_exchange{roomId}` (design §6.2): the agents' talk of the room's current message
/// stops.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct StopExchange {
    pub(crate) room_id: String,
}

/// `activity.watch{roomId}` (PROTOCOL §12.2, `ai.activity.v1`): this device gets the room's
/// `participant.activity` from now on (until its last WebSocket closes).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct ActivityWatch {
    pub(crate) room_id: String,
    /// Also the agents' `browser.state` (sent only by a phone that saw `browser.view.v1`).
    #[serde(default)]
    pub(crate) browser: Option<bool>,
}

/// `agent.icon{roomId, agentId, iconId}`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct AgentIcon {
    pub(crate) room_id: String,
    pub(crate) agent_id: String,
    pub(crate) icon_id: String,
}

/// `image.get{roomId, imageId, part?}` (PROTOCOL §12.2): one part of an image an agent posted.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct ImageGet {
    pub(crate) room_id: String,
    pub(crate) image_id: String,
    #[serde(default)]
    pub(crate) part: u32,
}

/// A project name as the phone may send it (`ProjectName`), or none.
pub(crate) fn project_ok(p: Option<&str>) -> bool {
    p.is_none_or(|p| bridge_rooms::talk::ProjectName::new(p).is_some())
}

/// `participant.limited{until}` checked against now (Unix seconds): in the future and at most
/// [`MAX_LIMITED_FOR`] away. `None` (until lifted) is fine.
pub(crate) fn until_ok(until: Option<i64>, now: i64) -> bool {
    until.is_none_or(|u| {
        u > now && u - now <= i64::try_from(MAX_LIMITED_FOR.as_secs()).unwrap_or(i64::MAX)
    })
}

/// Whether a stored manual limit holds at `now` (Unix seconds).
pub(crate) fn manual_limited(r: &ParticipantRecord, now: i64) -> bool {
    r.manual_limited
        .is_some_and(|m| m.until.is_none_or(|u| u > now))
}

// ------------------------------------------------------------------------------- routing

/// `message.route_error{token, kind, choices}` (PROTOCOL §12.3) of a [`RouteError`].
pub(crate) fn route_kind(e: &RouteError) -> (&'static str, Option<String>, Vec<String>) {
    match e {
        RouteError::UnknownAgent { token, choices } => {
            ("unknown", Some(token.clone()), choices.clone())
        }
        RouteError::UnknownProject { token, choices } => {
            ("project_not_allowed", Some(token.clone()), choices.clone())
        }
        RouteError::MultipleProjects => ("multiple_projects", None, Vec::new()),
        RouteError::NotActive { token } => ("not_invited", Some(token.clone()), Vec::new()),
        RouteError::NoTargets => ("no_targets", None, Vec::new()),
        RouteError::TooManyTargets | RouteError::TooManyTokens => ("too_many", None, Vec::new()),
        RouteError::EmptyBody => ("empty_body", None, Vec::new()),
    }
}

/// Characters that change how text is shown without being seen (T68): bidi embeddings,
/// overrides and isolates, zero-width characters, marks, the BOM, line/paragraph separators,
/// and other format characters of the ranges below.
pub(crate) fn invisible(c: char) -> bool {
    matches!(c,
        '\u{00AD}'                  // soft hyphen
        | '\u{061C}'                // Arabic letter mark
        | '\u{115F}' | '\u{1160}'   // Hangul fillers
        | '\u{180E}'                // Mongolian vowel separator
        | '\u{200B}'..='\u{200F}'   // zero width space/non-joiner/joiner, LRM, RLM
        | '\u{2028}' | '\u{2029}'   // line/paragraph separator
        | '\u{202A}'..='\u{202E}'   // bidi embeddings and overrides
        | '\u{2060}'..='\u{206F}'   // word joiner, invisible operators, bidi isolates (2066-2069)
        | '\u{3164}'                // Hangul filler
        | '\u{FE00}'..='\u{FE0F}'   // variation selectors
        | '\u{FEFF}'                // BOM / zero width no-break space
        | '\u{FFA0}'                // halfwidth Hangul filler
        | '\u{FFF9}'..='\u{FFFB}'   // interlinear annotations
        | '\u{E0000}'..='\u{E007F}' // tags
    )
}

/// `text` cut to at most `max` bytes on a character boundary: ANSI escape sequences (CSI,
/// OSC, two-character escapes, C1 CSI), control characters and invisible format characters
/// ([`invisible`]) removed. Data only: never a link or a command (T68).
pub(crate) fn excerpt(text: &str, max: usize) -> String {
    let mut out = String::new();
    let mut it = text.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\u{1b}' => match it.next() {
                // CSI: parameters and intermediates, up to a final byte 0x40..=0x7E.
                Some('[') => {
                    for x in it.by_ref() {
                        if ('\u{40}'..='\u{7e}').contains(&x) {
                            break;
                        }
                    }
                }
                // OSC (and DCS, SOS, PM, APC): up to BEL or ST (ESC \).
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    while let Some(x) = it.next() {
                        if x == '\u{7}' || x == '\u{9c}' {
                            break;
                        }
                        if x == '\u{1b}' {
                            if it.peek() == Some(&'\\') {
                                it.next();
                            }
                            break;
                        }
                    }
                }
                // A two-character escape: both go.
                _ => {}
            },
            // C1 CSI.
            '\u{9b}' => {
                for x in it.by_ref() {
                    if ('\u{40}'..='\u{7e}').contains(&x) {
                        break;
                    }
                }
            }
            c if c.is_control() || invisible(c) => {}
            c => {
                if out.len() + c.len_utf8() > max {
                    break;
                }
                out.push(c);
            }
        }
    }
    out
}

// --------------------------------------------------------------------------- deliveries

/// Why the group did not hand a message to one agent: `message.delivery{state:"failed",
/// reason}` under the group (PROTOCOL §12.3). The lane's own §11 reasons
/// ([`crate::rooms::ai::FailReason`]) come through too; all are in [`DELIVERY_REASONS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GroupFail {
    /// No running (active) lane for that agent in that folder (a message never starts one).
    NotRunning,
    /// The lane's queue is full.
    Busy,
    /// The sender does not hold (and could not take) the lane's lease.
    Lease,
    /// The lane's input is locked (history, an earlier write).
    InputLocked,
    EmergencyLocked,
    /// The sender's device was revoked before the message reached the lane.
    Revoked,
    TooLarge,
    /// The lane refused the input as invalid.
    Invalid,
    /// The root folder changed while it waited.
    RootChanged,
    /// The sender lost `room.write` or the group's `exec`, or the agent is no longer an
    /// enabled participant, before the message reached the lane.
    Perm,
    /// The group's history does not record (fail closed: nothing more reaches an agent).
    HistoryUnavailable,
    /// A newer message to the room came before this relay step's turn (design §6.1): the step
    /// is cancelled; the agent sees that content as unseen context next time.
    Superseded,
}

impl GroupFail {
    #[cfg(test)]
    pub(crate) const ALL: [GroupFail; 12] = [
        GroupFail::NotRunning,
        GroupFail::Busy,
        GroupFail::Lease,
        GroupFail::InputLocked,
        GroupFail::EmergencyLocked,
        GroupFail::Revoked,
        GroupFail::TooLarge,
        GroupFail::Invalid,
        GroupFail::RootChanged,
        GroupFail::Perm,
        GroupFail::HistoryUnavailable,
        GroupFail::Superseded,
    ];

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            GroupFail::NotRunning => "not_running",
            GroupFail::Busy => "busy",
            GroupFail::Lease => "lease",
            GroupFail::InputLocked => "input_locked",
            GroupFail::EmergencyLocked => "emergency_locked",
            GroupFail::Revoked => "revoked",
            GroupFail::TooLarge => "too_large",
            GroupFail::Invalid => "invalid",
            GroupFail::RootChanged => "root_changed",
            GroupFail::Perm => "perm",
            GroupFail::HistoryUnavailable => "history_unavailable",
            GroupFail::Superseded => "superseded",
        }
    }
}

/// Every `reason` a group `message.delivery{state:"failed"}` can carry: the group's own
/// ([`GroupFail`]) and the lane's §11 ones (`FailReason`). PROTOCOL §12.3 and the phone's
/// `talkDeliveryReasons` mirror this list exactly (a test checks the daemon side).
#[cfg(test)]
pub(crate) const DELIVERY_REASONS: &[&str] = &[
    // GroupFail
    "not_running",
    "busy",
    "lease",
    "input_locked",
    "emergency_locked",
    "revoked",
    "too_large",
    "invalid",
    "root_changed",
    "perm",
    "history_unavailable",
    "superseded",
    // FailReason (§11)
    "exited",
    "emergency",
    "input_blocked",
    "lease_lost",
    "stale",
    "interaction_pending",
];

// ---------------------------------------------------------------------------------- icons

/// `agent.icon` requests per device: at most [`ICONS_PER_MINUTE`] in any minute.
#[derive(Debug, Default)]
pub(crate) struct IconLimit {
    seen: HashMap<String, VecDeque<Instant>>,
}

impl IconLimit {
    pub(crate) fn allow(&mut self, device: &str, now: Instant) -> bool {
        self.allow_up_to(device, now, ICONS_PER_MINUTE)
    }

    /// The same window with another limit (`image.get`: [`IMAGE_PARTS_PER_MINUTE`]).
    pub(crate) fn allow_up_to(&mut self, device: &str, now: Instant, max: usize) -> bool {
        let q = self.seen.entry(device.to_owned()).or_default();
        while q
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= Duration::from_secs(60))
        {
            q.pop_front();
        }
        if q.len() >= max {
            return false;
        }
        q.push_back(now);
        true
    }
}
