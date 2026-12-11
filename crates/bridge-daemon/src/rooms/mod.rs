//! The daemon's SSH/DB room state (design `ssh-db-rooms-and-mobile.md` S5, slice S5-1): the
//! PC-registered connection profiles, trusted and pending SSH host keys, imported encrypted SSH
//! keys, approval keys, rooms with their ACL, and the outstanding approval challenges.
//!
//! # Where it lives
//! [`Rooms`] is owned by the bridge's operations (`bridge.rs`). [`RoomsState`] is behind one
//! `std` mutex, held only for short in-memory steps, and never taken while another mutex is
//! held. Inside it, only reads of the device registry and of the emergency-lock state happen
//! (`device_active`, `emergency_locked`: planning a change, `room.connect`, the session ticker);
//! neither of those ever takes this mutex, so the order is always rooms first. Changes from the
//! PC are serialised by an async mutex ([`Rooms::changes`]) that is held across the store write.
//!
//! # Order of a change (PC only, `BridgeHandle::config_change`)
//! Under [`Rooms::changes`]: read any file the owner named, then plan the change from the
//! current state (every check, nothing changed yet), then write it to the store, and only then
//! put it in memory. So a refusal changes nothing, a loosening change (a new profile, a trusted
//! host key, an approved key) never takes effect before it is on disk, and a write whose outcome
//! is unknown leaves only tightening changes (disable, remove, forget, revoke, and a profile
//! update that only narrows it) in effect.
//!
//! # What revokes what
//! - A device revocation ([`Rooms::device_cut`]) drops its approval keys from memory at once and
//!   invalidates its challenges; the store's revocation commit removes the keys from disk in
//!   the same commit as the revocation.
//! - The emergency lock ([`Rooms::emergency_locked`]) invalidates every challenge.
//! - A profile update or disable invalidates the challenges bound to it.
//! - Each of these also ends the remote sessions concerned: see [`RoomsState::stop_sessions`],
//!   the hook that slice S5-2 fills in.
//!
//! Nothing here holds a password, passphrase or decrypted key. The SSH key blobs are the
//! encrypted files as imported.

pub mod ai;
pub mod backup;
pub mod exec;
pub(crate) mod files;
pub mod harden;
pub(crate) mod live;
/// AI talk group (PROTOCOL §12, design `ai-talk-group.md`): the pure parts (wire decoding,
/// participant states, same-folder order). The glue is `live::ai_rooms::group`.
pub(crate) mod talk;
#[cfg(all(test, windows))]
pub(crate) mod test_keys;
#[cfg(all(test, windows))]
pub(crate) mod tests;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

use bridge_admin::proto::Sas;
use bridge_remote::RemoteError;
use bridge_remote::hostkey::{HostKey, HostKeyStore, HostKeyVerdict, MAX_PENDING_HOST_KEYS};
use bridge_remote::secret::{EncryptedKey, MAX_KEY_FILE_BYTES};
use bridge_rooms::RoomError;
use bridge_rooms::acl::{RoomAcl, RoomPermission};
use bridge_rooms::challenge::{
    ApprovalKeyStatus, ApprovalPublicKey, ChallengeBook, enrollment_code, verify_enrollment,
};
use bridge_rooms::clock::SystemClock;
use bridge_rooms::profile::{
    ConnectionProfile, DbChannelBinding, DbDialect, DbTlsTrust, MAX_TLS_ANCHOR_BYTES,
    ProfileRegistry, ProfileSpec, profile_digest_full,
};
use bridge_rooms::room::{AuthMethod, Endpoint, EnvLabel, Room, RoomKind, RoomTarget, Tunnel};
use bridge_security::registry::DeviceRecord;
use bridge_security::rng::{b64std_decode, random_bytes, sha256};
use bridge_storage::rooms::{
    ApprovalKeyRecord, ApprovalKeyState, DbTlsRecord, HostKeyRecord, ProfileRecord, RoomRecord,
    RoomsKind, RoomsOp, RoomsRecord, RoomsRecords, SshKeyRecord, TunnelRecord,
};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// Imported SSH keys kept at most.
pub const MAX_SSH_KEYS: usize = 64;
/// Trusted host keys kept at most (all endpoints together).
pub const MAX_TRUSTED_HOST_KEYS: usize = 256;
/// Approval keys of one device (pending and approved together).
pub const MAX_APPROVAL_KEYS_PER_DEVICE: usize = 4;
/// Approval keys of all devices.
pub const MAX_APPROVAL_KEYS: usize = 256;
/// Rooms of all devices.
pub const MAX_ROOMS: usize = 256;
/// Rooms that one device may have made (and not deleted). With [`MAX_ROOMS`] for all of them,
/// one phone can't take every room slot.
pub const MAX_ROOMS_PER_DEVICE: usize = 16;
/// Stored lanes of one AI chat room (one per agent in the room's folder; older stores may have
/// more). Past it a new lane is `room.limit`. With the room itself that is the history's
/// `MAX_ROOM_SET` (64), so one room's page reads every lane. The store has the same cap
/// (`ai_group::MAX_LANES_PER_GROUP`).
pub const MAX_LANES: usize = bridge_storage::ai_group::MAX_LANES_PER_GROUP;
/// Wrong six-digit approval-key codes accepted per pending key before it must be enrolled again.
pub const MAX_CODE_FAILURES: u32 = 5;
/// A pending host key of an endpoint is replaced at most this often (rotation throttle).
pub const PENDING_ROTATION_HOLD: std::time::Duration = std::time::Duration::from_secs(60);
/// A pending approval key that the owner has not approved within this time is dropped: at load,
/// on the PC's list and before every change; its row is removed from disk with the next change
/// ([`RoomsOp::Purge`]). The phone enrolls again for a new code.
pub const PENDING_APPROVAL_TTL: time::Duration = time::Duration::hours(24);

/// A change that the PC owner asked for over the admin channel. Nothing here comes from a phone.
#[derive(Debug, Clone)]
pub enum ChangeRequest {
    ProfileCreate(ProfileInput),
    ProfileUpdate(String, ProfileInput),
    ProfileDisable(String),
    SshKeyImport {
        name: String,
        path: PathBuf,
    },
    /// Refused while an **enabled** profile names the key. A disabled profile may keep naming
    /// a removed key (it can never be enabled again). Any session of a profile naming the key
    /// ends (L4).
    SshKeyRemove(String),
    /// Replace the encrypted file of a key under the same `key_id` (L4: a new key, or the same
    /// key with a new passphrase). Same checks as an import. Every session and tunnel of a
    /// profile naming the key ends, and its pending approvals are void; the public fingerprint
    /// that approvals bind (L3) changes with the key, so no approval of the old key is ever
    /// taken for the new one. Outcome: [`ChangeOutcome::SshKeyImported`] with the new metadata.
    SshKeyReplace {
        key_id: String,
        path: PathBuf,
    },
    HostKeyApprove {
        host: String,
        port: u16,
        fingerprint: String,
    },
    HostKeyForget {
        host: String,
        port: u16,
    },
    ApprovalKeyApprove {
        device_id: String,
        key_fingerprint: String,
        /// Typed by the owner from the phone's screen. Compared in constant time.
        code: Sas,
    },
    ApprovalKeyRevoke {
        device_id: String,
        key_fingerprint: String,
    },
    /// `approvalKey.enroll` from a paired device (S5-2 calls this from its WebSocket handler):
    /// stored as pending until the owner compares the code on the PC.
    ApprovalKeyEnroll {
        device_id: String,
        spki_der: Vec<u8>,
        pop_signature: Vec<u8>,
    },
    /// `room.create` from a paired device (S5-2): a room on an enabled profile, usable only by
    /// that device. Written with a `roomCreated` audit entry in the same commit.
    RoomCreate {
        device_id: String,
        room_id: String,
        spec: bridge_rooms::room::RoomSpec,
    },
    /// Delete a room: `room.delete` from its creator (`device_id`), or the PC owner (`None`,
    /// admin `roomRemove`). Its session ends; the record goes with a `roomDeleted` audit entry
    /// in the same commit.
    RoomDelete {
        device_id: Option<String>,
        room_id: String,
    },
    /// An AI room that became `active` for the first time (S6b, design §4.1): stored only now,
    /// usable only by its creator, with an `aiRoomCreated` audit entry in the same commit. The
    /// folder is taken from the execution profile by index, never from the request.
    AiRoomCreate {
        device_id: String,
        room_id: String,
        name: String,
        profile_id: String,
        cwd_index: u8,
    },
    /// `group.create` (AI chat room, PROTOCOL §12.2): an `ai_group` room with the folder the
    /// Bridge just made for it below the PC's root (owner decision 2026-12-10: any number of
    /// rooms, one folder each); its creator gets every right. Audit `aiRoomCreated` with
    /// `kind=ai_group` and the folder's name (never a path) in the same commit.
    AiGroupCreate {
        device_id: String,
        room_id: String,
        name: String,
        folder: bridge_storage::rooms::ChatFolderRecord,
    },
    /// A hidden lane of the group (`kind="ai"`, `groupId`, **no ACL of its own**: the group's is
    /// read every time, TG-D2), stored before its first start. `cwd` is the canonical folder the
    /// daemon resolved from the PC's root (never from the phone); it is resolved again before
    /// every start.
    AiLaneCreate {
        device_id: String,
        room_id: String,
        group_id: String,
        profile_id: String,
        cwd: String,
    },
    /// Replace the sensitive column patterns of an enabled DB profile (L8). Canonical patterns
    /// (`bridge_rooms::sensitive::check_patterns`); empty removes them. Only adding patterns is
    /// a tightening. Outcome: [`ChangeOutcome::ProfileUpdated`].
    ProfileSensitiveSet(String, Vec<String>),
    /// Take what an encrypted backup holds (L5, `backup`): the enabled profiles and every SSH
    /// key, as stored. Writes nothing but its audit entry. Refused during the emergency lock.
    BackupCreate,
    /// Add what a decrypted backup holds (L5, `backup`). Only adds: a profile or key that is
    /// already here with the same content is skipped, one with other content refuses the whole
    /// restore (`AlreadyExists`). Never touches devices, rooms, host keys or approval keys.
    BackupRestore(Box<bridge_storage::backup::BackupContents>),
}

impl ChangeRequest {
    /// The audit entry written in the same commit as the change: printable ASCII ids and fixed
    /// words only (never a path, host name or key).
    pub(crate) fn audit(&self) -> (bridge_storage::AuditEvent, Option<String>, String) {
        use bridge_storage::AuditEvent::{ConfigChanged, RoomCreated, RoomDeleted};
        match self {
            Self::ProfileCreate(_) => (ConfigChanged, None, "profileCreate".into()),
            Self::ProfileUpdate(id, _) => (ConfigChanged, None, format!("profileUpdate {id}")),
            Self::ProfileDisable(id) => (ConfigChanged, None, format!("profileDisable {id}")),
            Self::SshKeyImport { .. } => (ConfigChanged, None, "sshKeyImport".into()),
            Self::SshKeyRemove(id) => (ConfigChanged, None, format!("sshKeyRemove {id}")),
            Self::SshKeyReplace { key_id, .. } => {
                (ConfigChanged, None, format!("sshKeyReplace {key_id}"))
            }
            Self::HostKeyApprove { port, .. } => {
                (ConfigChanged, None, format!("hostKeyApprove port={port}"))
            }
            Self::HostKeyForget { port, .. } => {
                (ConfigChanged, None, format!("hostKeyForget port={port}"))
            }
            Self::ApprovalKeyApprove { device_id, .. } => (
                ConfigChanged,
                Some(device_id.clone()),
                "approvalKeyApprove".into(),
            ),
            Self::ApprovalKeyRevoke { device_id, .. } => (
                ConfigChanged,
                Some(device_id.clone()),
                "approvalKeyRevoke".into(),
            ),
            Self::ApprovalKeyEnroll { device_id, .. } => (
                ConfigChanged,
                Some(device_id.clone()),
                "approvalKeyEnroll".into(),
            ),
            Self::RoomCreate {
                device_id,
                room_id,
                spec,
            } => (
                RoomCreated,
                Some(device_id.clone()),
                format!("room={room_id} profile={}", spec.profile_id),
            ),
            Self::RoomDelete { device_id, room_id } => (
                RoomDeleted,
                device_id.clone(),
                match device_id {
                    Some(_) => format!("room={room_id}"),
                    None => format!("room={room_id} by=pc"),
                },
            ),
            // `key=value` with ids and a number only (store grammar of the AI events).
            Self::AiRoomCreate {
                device_id,
                room_id,
                profile_id,
                cwd_index,
                ..
            } => (
                bridge_storage::AuditEvent::AiRoomCreated,
                Some(device_id.clone()),
                format!("room={room_id} profile={profile_id} cwd={cwd_index}"),
            ),
            Self::AiGroupCreate {
                device_id,
                room_id,
                folder,
                ..
            } => (
                bridge_storage::AuditEvent::AiRoomCreated,
                Some(device_id.clone()),
                format!("room={room_id} kind=ai_group folder={}", folder.name),
            ),
            // Never the folder (it holds the user name).
            Self::AiLaneCreate {
                device_id,
                room_id,
                group_id,
                profile_id,
                ..
            } => (
                bridge_storage::AuditEvent::AiRoomCreated,
                Some(device_id.clone()),
                format!("room={room_id} profile={profile_id} group={group_id}"),
            ),
            Self::ProfileSensitiveSet(id, patterns) => (
                ConfigChanged,
                None,
                format!("profileSensitiveSet {id} n={}", patterns.len()),
            ),
            Self::BackupCreate => (ConfigChanged, None, "backupCreate".into()),
            Self::BackupRestore(c) => (
                ConfigChanged,
                None,
                format!(
                    "backupRestore profiles={} keys={}",
                    c.profiles.len(),
                    c.ssh_keys.len()
                ),
            ),
        }
    }
}

/// A stored AI room (S6b): its record as on disk and its ACL. What runs is in `live::ai_rooms`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiRoomEntry {
    pub record: RoomRecord,
    pub acl: RoomAcl,
}

impl AiRoomEntry {
    pub fn creator(&self) -> &str {
        &self.record.creator_device_id
    }
}

/// A stored AI room rebuilt at start or after its commit: ids, name, folder fields and ACL are
/// checked like any room's. The execution profile is **not** required: a room whose profile is
/// gone or needs the PC loads anyway (as `interrupted`) and only its start is refused.
///
/// A lane (`group_id` set, AI talk group) has no ACL of its own (empty: the group's applies,
/// [`RoomsState::ai_acl`]) and may have no `cwd_index` (`cwdPolicy=root`). The group itself
/// (`kind="ai_group"`, [`restore_ai_group`]) has no profile and no folder.
fn restore_ai_room(r: &RoomRecord) -> Result<AiRoomEntry, RoomError> {
    use bridge_protocol::validate::check_id;
    let lane = r.group_id.is_some();
    let ok = r.kind == bridge_storage::rooms::ROOM_KIND_AI
        && check_id(&r.room_id).is_ok()
        && check_id(&r.creator_device_id).is_ok()
        && check_id(&r.profile_id).is_ok()
        && r.name.len() <= bridge_rooms::room::MAX_NAME_BYTES
        && bridge_protocol::text::is_valid_name(&r.name)
        && !r.strict
        && (r.cwd_index.is_some() || lane)
        && r.cwd_canonical.is_some()
        && r.group_id.as_deref().is_none_or(|g| check_id(g).is_ok())
        && (!lane || r.acl.is_empty());
    if !ok {
        return Err(RoomError::Invalid);
    }
    restore_entry(r)
}

/// An AI chat room (`kind="ai_group"`): ids, name and ACL checked like any room's; its folder,
/// when it has one, by name. One without a folder (an older store) loads, and can't start a lane
/// (`ai.folder_missing`) until the owner deletes it.
fn restore_ai_group(r: &RoomRecord) -> Result<AiRoomEntry, RoomError> {
    use bridge_protocol::validate::check_id;
    let ok = r.kind == bridge_storage::rooms::ROOM_KIND_AI_GROUP
        && r
            .folder
            .as_ref()
            .is_none_or(|f| bridge_storage::rooms::chat_folder_name_ok(&f.name))
        && check_id(&r.room_id).is_ok()
        && check_id(&r.creator_device_id).is_ok()
        && r.profile_id.is_empty()
        && r.name.len() <= bridge_rooms::room::MAX_NAME_BYTES
        && bridge_protocol::text::is_valid_name(&r.name)
        && !r.strict
        && r.cwd_index.is_none()
        && r.cwd_canonical.is_none()
        && r.group_id.is_none();
    if !ok {
        return Err(RoomError::Invalid);
    }
    restore_entry(r)
}

fn restore_entry(r: &RoomRecord) -> Result<AiRoomEntry, RoomError> {
    let mut grants = Vec::new();
    for (device, perms) in &r.acl {
        let perms = perms
            .iter()
            .map(|p| RoomPermission::parse(p))
            .collect::<Result<Vec<_>, _>>()?;
        grants.push((device.as_str(), perms));
    }
    let acl = RoomAcl::restore(&r.room_id, grants.iter().map(|(d, p)| (*d, p.as_slice())))?;
    Ok(AiRoomEntry {
        record: r.clone(),
        acl,
    })
}

/// A profile as the owner registers it. `spec.db_tls` is ignored: the trust comes from `tls`.
#[derive(Debug, Clone)]
pub struct ProfileInput {
    pub spec: ProfileSpec,
    /// `Some` exactly for DB profiles.
    pub dialect: Option<DbDialect>,
    pub tls: TlsInput,
    pub tls_server_name: Option<String>,
}

/// The DB TLS trust anchor of a profile change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsInput {
    None,
    /// Update only: the anchor registered now.
    Keep,
    /// A DER or PEM certificate file on this PC.
    File(PathBuf),
}

/// What a change did. It is in effect and on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeOutcome {
    ProfileCreated(String),
    ProfileUpdated(String),
    ProfileDisabled(String),
    /// Also after [`ChangeRequest::SshKeyReplace`] (the same key id, the new file's metadata).
    SshKeyImported(SshKeyMeta),
    SshKeyRemoved(String),
    HostKeyApproved(HostKeyRecord),
    HostKeyForgotten {
        host: String,
        port: u16,
    },
    ApprovalKeyApproved {
        device_id: String,
        key_fingerprint: String,
    },
    ApprovalKeyRevoked {
        device_id: String,
        key_fingerprint: String,
    },
    /// The six-digit code that the phone must show, for the owner to compare.
    ApprovalKeyEnrolled {
        key_fingerprint: String,
        code: String,
    },
    /// A phone made a room (S5-2).
    RoomCreated(String),
    /// A room was deleted (by its creator or on the PC); its session has ended.
    RoomDeleted(String),
    /// What a new backup holds ([`ChangeRequest::BackupCreate`]); the caller encrypts it.
    BackupSnapshot(Box<bridge_storage::backup::BackupContents>),
    /// What a restore added and skipped (the same content was already here).
    BackupRestored {
        profiles: u32,
        ssh_keys: u32,
        skipped: u32,
    },
}

/// A change that is in effect and on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeDone {
    pub outcome: ChangeOutcome,
    /// Saved, but the rollback protection is one generation behind.
    pub protection_behind: bool,
}

/// Why a change didn't happen. Every variant but [`ChangeError::SaveUnknown`] changed nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChangeError {
    /// Network settings that this build does not accept. Nothing was written.
    #[error("the network settings break a rule")]
    InvalidSetting,
    #[error("the profile breaks a rule")]
    InvalidProfile,
    #[error("link-local and cloud metadata targets are never registered")]
    ForbiddenTarget,
    #[error("no such item")]
    NotFound,
    #[error("the file can't be read")]
    FileUnreadable,
    #[error("the key is not encrypted")]
    KeyNotEncrypted,
    #[error("the key is not a supported encrypted OpenSSH key")]
    KeyUnsupported,
    #[error("an enabled profile uses the key")]
    KeyInUse,
    #[error("the same key is already imported")]
    AlreadyExists,
    #[error("too many")]
    TooMany,
    #[error("no pending host key for that endpoint")]
    NotPending,
    #[error("the pending host key has another fingerprint")]
    FingerprintMismatch,
    #[error("the code does not match")]
    CodeMismatch,
    /// The emergency lock is on, and this change doesn't only tighten (a new profile, an
    /// update that isn't only narrowing, a trusted host key, an approved or enrolled approval
    /// key, an imported SSH key, a new room). Nothing was written. Disabling, removing,
    /// forgetting and revoking are still allowed.
    #[error("refused during the emergency lock: it would loosen the configuration")]
    Locked,
    /// Admission: the bridge is shutting down.
    #[error("the bridge is shutting down")]
    ShuttingDown,
    /// Admission: too many changes or approvals are running.
    #[error("too many operations are running")]
    Busy,
    /// Nothing was written, and nothing is in effect.
    #[error("not saved: {0}")]
    NotSaved(String),
    /// It isn't known whether it was written. A tightening change is in effect anyway.
    #[error("it is unknown whether this was saved: {0}")]
    SaveUnknown(String),
    /// The state's mutex was poisoned: nothing is changed on it any more.
    #[error("internal error")]
    Internal,
}

/// Metadata of an imported SSH key, without its blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshKeyMeta {
    pub key_id: String,
    pub name: String,
    pub algorithm: String,
    pub fingerprint: String,
    pub cipher: String,
    pub imported_at: Option<OffsetDateTime>,
    /// An enabled profile uses it.
    pub in_use: bool,
    /// What removing or replacing it touches (L4): the enabled profiles that name it...
    pub profiles: Vec<String>,
    /// ...and the remote sessions (open or opening) of profiles that name it, which end.
    pub active_sessions: usize,
}

/// Which remote sessions to end (see [`RoomsState::stop_sessions`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionScope<'a> {
    Device(&'a str),
    Profile(&'a str),
    /// The session of one room (the room is being deleted).
    Room(&'a str),
    All,
}

/// Everything in memory. See the module docs for the mutex rules.
pub struct RoomsState {
    /// The store's own bridge ID, which approval-key codes and proofs bind.
    bridge_id: String,
    /// The store's records, as on disk (minus the ones that didn't load). Changes are applied
    /// to it only after they are on disk.
    records: RoomsRecords,
    profiles: ProfileRegistry,
    rooms: BTreeMap<String, (Room, RoomAcl)>,
    challenges: ChallengeBook,
    /// Live remote sessions by room id (S5-2). See `live.rs`.
    pub(crate) sessions: BTreeMap<String, live::LiveSession>,
    /// Row ids of pending host keys that are in memory but not (yet) on disk. A change never
    /// plans the removal of such a row: the store would refuse it (no such record).
    unsaved_pending: std::collections::BTreeSet<String>,
    /// When each endpoint last got a new pending key (rotation throttle, see `note_pending`).
    pending_seen: std::collections::HashMap<(String, u16), std::time::Instant>,
    /// Pending rows whose memory content still has to be written.
    needs_save: std::collections::BTreeSet<String>,
    /// Approval-key rows on disk that are no longer used: of a device that is revoked or unknown,
    /// or pending past [`PENDING_APPROVAL_TTL`]. The next change removes them ([`Rooms::plan`]).
    stale_approval_rows: std::collections::BTreeSet<String>,
    /// The bridge is shutting down ([`Rooms::shutdown_sessions`]): no session starts any more.
    /// Checked by `room.connect` in the same critical section as its insert.
    pub(crate) closed: bool,
    /// The execution profiles of AI rooms (S5a). Loaded by [`RoomsState::with_exec_profiles`].
    pub(crate) exec: exec::ExecBook,
    /// The stored AI rooms (S6b), by room id. Their records are also in `records.rooms`.
    pub(crate) ai_rooms: BTreeMap<String, AiRoomEntry>,
    /// The AI chat rooms (`kind="ai_group"`, any number since 2026-12-10, each with its own
    /// folder), by room id. Their lanes are in `ai_rooms` (with `record.group_id`) and have no
    /// ACL of their own: [`RoomsState::ai_acl`] reads their room's every time (TG-D2,
    /// SEC-TALK-04).
    pub(crate) ai_groups: BTreeMap<String, AiRoomEntry>,
    /// Room ids (and row ids) of records that are on disk but did not load at start (S8 item 0:
    /// their history is never taken for an orphan's).
    pub(crate) unloaded_rooms: std::collections::BTreeSet<String>,
    /// The AI chat rooms' participants as `(room id, profile id)`, as the rooms last read them
    /// from the store (`live::ai_rooms::group`); `None` before that. A lane is made only for one
    /// of its room (the store's rule, `ai_group::settle`); fail closed while unknown.
    ai_participants: Option<std::collections::BTreeSet<(String, String)>>,
    /// Built by [`RoomsState::load`] from the store's complete record set.
    loaded_from_store: bool,
}

impl std::fmt::Debug for RoomsState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoomsState")
            .field("profiles", &self.records.profiles.len())
            .field("host_keys", &self.records.host_keys.len())
            .field("ssh_keys", &self.records.ssh_keys.len())
            .field("approval_keys", &self.records.approval_keys.len())
            .field("rooms", &self.rooms.len())
            .finish_non_exhaustive()
    }
}

/// The room state and the lock that orders the PC's changes.
pub struct Rooms {
    state: Mutex<RoomsState>,
    /// Held across a whole change: plan, store write, memory. Only PC changes and saves of
    /// pending host keys take it; locks and revocations never wait for it.
    pub(crate) changes: tokio::sync::Mutex<()>,
    /// Wrong six-digit codes per pending approval key (`device fingerprint`). A leaf mutex.
    code_failures: Mutex<std::collections::HashMap<String, u32>>,
}

fn now_text() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `sha256:` and lowercase hex.
pub fn sha256_text(data: &[u8]) -> String {
    format!("sha256:{}", hex(&sha256(data)))
}

fn endpoint_of(user: &str, host: &str, port: u16) -> Result<Endpoint, RoomError> {
    Endpoint::new(user, host, port)
}

/// A stored profile as `bridge-rooms` types.
fn spec_of(r: &ProfileRecord) -> Result<(ProfileSpec, Option<DbDialect>), RoomError> {
    let kind = RoomKind::parse(&r.kind)?;
    let endpoint = endpoint_of(&r.user, &r.host, r.port)?;
    let target = match kind {
        RoomKind::Ssh => RoomTarget::Ssh(endpoint),
        RoomKind::Db => RoomTarget::Db {
            endpoint,
            database: r.database.clone().ok_or(RoomError::Invalid)?,
            tunnel: match &r.tunnel {
                None => None,
                Some(t) => Some(Tunnel {
                    endpoint: endpoint_of(&t.user, &t.host, t.port)?,
                    auth_method: AuthMethod::parse(&t.auth_method)?,
                    key_id: t.key_id.clone(),
                }),
            },
        },
        RoomKind::Ai => return Err(RoomError::NotImplemented),
    };
    let dialect = match &r.dialect {
        None => None,
        Some(d) => Some(DbDialect::parse(d).ok_or(RoomError::Invalid)?),
    };
    let spec = ProfileSpec {
        kind,
        env_label: EnvLabel::parse(&r.env_label)?,
        target,
        auth_method: AuthMethod::parse(&r.auth_method)?,
        key_id: r.key_id.clone(),
        read_only: r.read_only,
        registered_logs: r.registered_logs.clone(),
        db_channel_binding: match r.db_channel_binding.as_deref() {
            None => DbChannelBinding::Required,
            // The default is never written; a stored `required` is not a record this wrote.
            Some(c) => match DbChannelBinding::parse(c) {
                Some(DbChannelBinding::IfOffered) => DbChannelBinding::IfOffered,
                _ => return Err(RoomError::Invalid),
            },
        },
        db_tls: r.db_tls.as_ref().map(|t| DbTlsTrust {
            anchor_der: t.anchor_der.clone(),
            server_name: t.server_name.clone(),
        }),
    };
    Ok((spec, dialect))
}

/// A registered profile as a store record.
pub(crate) fn record_of(p: &ConnectionProfile) -> ProfileRecord {
    let spec = p.spec();
    let (endpoint, database, tunnel) = match &spec.target {
        RoomTarget::Ssh(e) => (e, None, None),
        RoomTarget::Db {
            endpoint,
            database,
            tunnel,
        } => (endpoint, Some(database.clone()), tunnel.as_ref()),
    };
    ProfileRecord {
        profile_id: p.id().to_owned(),
        kind: spec.kind.as_str().to_owned(),
        env_label: spec.env_label.as_str().to_owned(),
        user: endpoint.user().to_owned(),
        host: endpoint.host().to_owned(),
        port: endpoint.port(),
        database,
        tunnel: tunnel.map(|t| TunnelRecord {
            user: t.endpoint.user().to_owned(),
            host: t.endpoint.host().to_owned(),
            port: t.endpoint.port(),
            auth_method: t.auth_method.as_str().to_owned(),
            key_id: t.key_id.clone(),
        }),
        auth_method: spec.auth_method.as_str().to_owned(),
        key_id: spec.key_id.clone(),
        read_only: spec.read_only,
        registered_logs: spec.registered_logs.clone(),
        db_tls: spec.db_tls.as_ref().map(|t| DbTlsRecord {
            anchor_der: t.anchor_der.clone(),
            server_name: t.server_name.clone(),
        }),
        dialect: p.db_dialect().map(|d| d.as_str().to_owned()),
        sensitive_columns: (!p.sensitive_columns().is_empty())
            .then(|| p.sensitive_columns().to_vec()),
        db_channel_binding: (spec.db_channel_binding != DbChannelBinding::Required)
            .then(|| spec.db_channel_binding.as_str().to_owned()),
        enabled: p.is_enabled(),
        digest: p.digest(),
    }
}

/// Every SSH key a profile names, for itself or its tunnel.
fn key_ids(spec: &ProfileSpec) -> Vec<&str> {
    let mut ids: Vec<&str> = spec.key_id.as_deref().into_iter().collect();
    if let RoomTarget::Db {
        tunnel: Some(t), ..
    } = &spec.target
        && let Some(k) = t.key_id.as_deref()
    {
        ids.push(k);
    }
    ids
}

/// A pending approval key enrolled more than [`PENDING_APPROVAL_TTL`] ago (or at a time that
/// can't be read). Approved keys never expire here.
fn pending_expired(k: &ApprovalKeyRecord, now: OffsetDateTime) -> bool {
    k.state == ApprovalKeyState::Pending
        && OffsetDateTime::parse(&k.enrolled_at, &Rfc3339)
            .map_or(true, |at| now - at > PENDING_APPROVAL_TTL)
}

/// An update that only narrows what the profile allows: everything as before except that the
/// account becomes read-only, logs are dropped, or channel binding goes back to `required`. It
/// is a tightening change (kept in effect if its write's outcome is unknown, and allowed during
/// the emergency lock). The rule is `bridge_rooms::profile::loosenings`, which the PC tools
/// also use to show what an update loosens.
fn narrows(
    old: &ProfileSpec,
    old_dialect: Option<DbDialect>,
    new: &ProfileSpec,
    new_dialect: Option<DbDialect>,
) -> bool {
    bridge_rooms::profile::loosenings(old, old_dialect, new, new_dialect).is_empty()
}

fn room_error(e: RoomError) -> ChangeError {
    match e {
        RoomError::ProfileForbiddenTarget => ChangeError::ForbiddenTarget,
        RoomError::ProfileNotFound | RoomError::NotFound => ChangeError::NotFound,
        RoomError::RateLimited => ChangeError::TooMany,
        _ => ChangeError::InvalidProfile,
    }
}

/// A DER certificate, or the one `CERTIFICATE` block of a PEM file, checked by the DB adapter's
/// own parser.
fn tls_anchor(file: &[u8]) -> Result<Vec<u8>, ChangeError> {
    let der = if file.first() == Some(&0x30) {
        file.to_vec()
    } else {
        let text = std::str::from_utf8(file).map_err(|_| ChangeError::InvalidProfile)?;
        let begin = "-----BEGIN CERTIFICATE-----";
        let end = "-----END CERTIFICATE-----";
        let start = text.find(begin).ok_or(ChangeError::InvalidProfile)? + begin.len();
        let stop = text[start..].find(end).ok_or(ChangeError::InvalidProfile)? + start;
        if text[stop + end.len()..].contains("-----BEGIN") {
            return Err(ChangeError::InvalidProfile);
        }
        let body: String = text[start..stop].split_whitespace().collect();
        b64std_decode(&body).ok_or(ChangeError::InvalidProfile)?
    };
    if der.len() > MAX_TLS_ANCHOR_BYTES {
        return Err(ChangeError::InvalidProfile);
    }
    bridge_remote::db::check_trust_anchor(&der).map_err(|_| ChangeError::InvalidProfile)?;
    Ok(der)
}

/// A key file checked like at connection time: only encrypted OpenSSH ed25519/ecdsa keys.
fn check_key(key_id: &str, blob: &[u8]) -> Result<EncryptedKey, ChangeError> {
    EncryptedKey::from_openssh(key_id, blob).map_err(|e| match e {
        RemoteError::KeyNotEncrypted => ChangeError::KeyNotEncrypted,
        _ => ChangeError::KeyUnsupported,
    })
}

/// What a file-reading change needs before it can be planned. Read without any lock held.
pub(crate) enum FileInput {
    None,
    Key(Vec<u8>),
    Anchor(Vec<u8>),
}

impl Drop for FileInput {
    fn drop(&mut self) {
        // A refused key file may have been plaintext.
        if let FileInput::Key(b) = self {
            files::wipe(b);
        }
    }
}

/// Reads the file that `request` names, if any. Blocking: call it on a blocking thread.
pub(crate) fn read_input(request: &ChangeRequest) -> Result<FileInput, ChangeError> {
    let read = |path: &PathBuf, max| {
        files::read_owner_file(path, max).map_err(|_| ChangeError::FileUnreadable)
    };
    match request {
        ChangeRequest::SshKeyImport { path, .. } | ChangeRequest::SshKeyReplace { path, .. } => {
            Ok(FileInput::Key(read(path, MAX_KEY_FILE_BYTES)?))
        }
        ChangeRequest::ProfileCreate(input) | ChangeRequest::ProfileUpdate(_, input) => {
            match &input.tls {
                // PEM is larger than its DER.
                TlsInput::File(path) => {
                    Ok(FileInput::Anchor(read(path, 2 * MAX_TLS_ANCHOR_BYTES)?))
                }
                TlsInput::None | TlsInput::Keep => Ok(FileInput::None),
            }
        }
        _ => Ok(FileInput::None),
    }
}

/// A change, checked and ready to write. Nothing has changed yet.
pub(crate) struct Plan {
    pub(crate) ops: Vec<RoomsOp>,
    /// Replaces the registry once the ops are on disk.
    profiles: Option<ProfileRegistry>,
    pub(crate) outcome: ChangeOutcome,
    /// Removes or disables something, so it is kept in effect even if the write's outcome is
    /// unknown. Only these are allowed during the emergency lock (`ChangeError::Locked`).
    pub(crate) tightening: bool,
    invalidate: Invalidate,
    /// Unsaved pending host-key rows to drop from memory only.
    forget: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Invalidate {
    Nothing,
    Profile(String),
    /// Every profile that names this SSH key (L4).
    Key(String),
    Device(String),
    /// The room is gone: drop it from memory and end its session.
    Room(String),
}

impl RoomsState {
    /// From the store at start. A record that doesn't load (a rule got stricter, a digest or key
    /// doesn't match) is left on disk but not used, and logged. Approval keys of devices that
    /// are revoked or unknown are not used either.
    pub fn load(mut records: RoomsRecords, devices: &[DeviceRecord], bridge_id: &str) -> Self {
        records.ssh_keys.retain(|id, k| {
            let ok =
                check_key(id, &k.blob).is_ok_and(|e| e.metadata().fingerprint == k.fingerprint);
            if !ok {
                tracing::error!(key = %id, "a stored SSH key does not load; it is not used");
            }
            ok
        });
        let mut profiles = ProfileRegistry::new();
        let ssh_keys = &records.ssh_keys;
        records.profiles.retain(|id, r| {
            // The digest that was stored must be the one of the content: approval challenges
            // bind it, so a profile that reads back differently is not used. Every SSH key an
            // enabled profile names must be loaded too. A disabled one may name a key that was
            // removed after it was disabled (L4): it is never enabled again.
            let sensitive = r.sensitive_columns.clone().unwrap_or_default();
            let ok = spec_of(r).is_ok_and(|(spec, dialect)| {
                profile_digest_full(id, &spec, dialect, &sensitive) == Ok(r.digest)
                    && (!r.enabled || key_ids(&spec).iter().all(|k| ssh_keys.contains_key(*k)))
                    && profiles
                        .restore_full(id, spec, dialect, r.enabled, sensitive)
                        .is_ok()
            });
            if !ok {
                tracing::error!(profile = %id, "a stored connection profile does not load; it is not used");
            }
            ok
        });
        let active = |id: &str| {
            devices
                .iter()
                .any(|d| d.device_id == id && d.revoked_at.is_none())
        };
        // Keys of revoked or unknown devices, and pending keys past their time, are not used, and
        // their rows go with the next change. A key that doesn't parse is left on disk, unused.
        let now = OffsetDateTime::now_utc();
        let mut stale_approval_rows = std::collections::BTreeSet::new();
        records.approval_keys.retain(|id, k| {
            if !active(&k.device_id) || pending_expired(k, now) {
                stale_approval_rows.insert(id.clone());
                return false;
            }
            ApprovalPublicKey::from_spki_der(&k.spki).is_ok()
        });
        let mut rooms = BTreeMap::new();
        let mut ai_rooms = BTreeMap::new();
        let mut ai_groups = BTreeMap::new();
        let mut unloaded_rooms = std::collections::BTreeSet::new();
        records.rooms.retain(|id, r| {
            // AI rooms (S6b) have their own map; the daemon restores them as `interrupted`.
            // Lanes too (never started at load, design §4.4); the group has its own slot.
            let loaded = if r.kind == bridge_storage::rooms::ROOM_KIND_AI {
                restore_ai_room(r).map(|e| {
                    ai_rooms.insert(r.room_id.clone(), e);
                })
            } else if r.kind == bridge_storage::rooms::ROOM_KIND_AI_GROUP {
                restore_ai_group(r).map(|e| {
                    ai_groups.insert(r.room_id.clone(), e);
                })
            } else {
                restore_room(r).map(|room| {
                    rooms.insert(id.clone(), room);
                })
            };
            if loaded.is_err() {
                tracing::error!(room = %id, "a stored room does not load; it is not used");
                // Still on disk: nothing of it (its history included) may be taken for gone.
                unloaded_rooms.insert(id.clone());
                unloaded_rooms.insert(r.room_id.clone());
            }
            loaded.is_ok()
        });
        Self {
            bridge_id: bridge_id.to_owned(),
            records,
            profiles,
            rooms,
            challenges: ChallengeBook::new(Arc::new(SystemClock)),
            sessions: BTreeMap::new(),
            unsaved_pending: Default::default(),
            pending_seen: Default::default(),
            needs_save: Default::default(),
            stale_approval_rows,
            closed: false,
            exec: exec::ExecBook::default(),
            ai_rooms,
            ai_groups,
            unloaded_rooms,
            ai_participants: None,
            loaded_from_store: true,
        }
    }

    /// The ACL that applies to a stored AI room now: a lane's is its group's, read now and
    /// never copied (TG-D2, SEC-TALK-04, T70); `None` (no access, fail closed) for a lane whose
    /// group is not here and for an unknown room. The group's own id gives the group's ACL.
    pub(crate) fn ai_acl(&self, room: &str) -> Option<&RoomAcl> {
        if let Some(g) = self.ai_groups.get(room) {
            return Some(&g.acl);
        }
        let e = self.ai_rooms.get(room)?;
        match &e.record.group_id {
            None => Some(&e.acl),
            Some(gid) => self.ai_groups.get(gid).map(|g| &g.acl),
        }
    }

    /// The AI chat room `id`.
    pub(crate) fn ai_group(&self, id: &str) -> Option<&AiRoomEntry> {
        self.ai_groups.get(id)
    }

    /// Every AI chat room, by room id.
    pub(crate) fn ai_groups(&self) -> impl Iterator<Item = &AiRoomEntry> {
        self.ai_groups.values()
    }

    /// The chat room whose folder is `name` (orchestrator projects are room folders).
    pub(crate) fn group_of_folder(&self, name: &str) -> Option<&AiRoomEntry> {
        self.ai_groups
            .values()
            .find(|g| g.record.folder.as_ref().is_some_and(|f| f.name == name))
    }

    /// The chat room of the lane `lane`.
    pub(crate) fn group_of_lane(&self, lane: &str) -> Option<&AiRoomEntry> {
        let gid = self.ai_rooms.get(lane)?.record.group_id.as_deref()?;
        self.ai_groups.get(gid)
    }

    /// The stored lanes of the chat room `group`.
    pub(crate) fn lanes_of(&self, group: &str) -> impl Iterator<Item = &AiRoomEntry> {
        self.ai_rooms
            .values()
            .filter(move |e| e.record.group_id.as_deref() == Some(group))
    }

    /// Whether `room` is a hidden lane of the AI talk group.
    pub(crate) fn is_lane(&self, room: &str) -> bool {
        self.ai_rooms
            .get(room)
            .is_some_and(|e| e.record.group_id.is_some())
    }

    /// The stored lanes of the group.
    pub(crate) fn lanes(&self) -> impl Iterator<Item = &AiRoomEntry> {
        self.ai_rooms
            .values()
            .filter(|e| e.record.group_id.is_some())
    }

    /// Lanes the store already removed with their participant (storage `ai_group::settle`: a
    /// participant removed, or its exec profile disabled, takes its lanes in the same commit):
    /// the mirror drops them too and their sessions stop. Only lanes are touched. The AI
    /// process itself is ended by `live::ai_rooms` (`stop_for_delete`, then `reconcile`).
    pub(crate) fn forget_lanes(&mut self, ids: &[String]) {
        for id in ids {
            let Some(row) = self
                .ai_rooms
                .get(id)
                .filter(|e| e.record.group_id.is_some())
                .map(|e| e.record.row_id())
            else {
                continue;
            };
            self.records.rooms.remove(&row);
            self.ai_rooms.remove(id);
            self.stop_sessions(SessionScope::Room(id));
        }
    }

    /// Every chat room's current participants `(room id, profile id)`, as just read from the
    /// store.
    pub(crate) fn set_ai_participants(
        &mut self,
        ids: std::collections::BTreeSet<(String, String)>,
    ) {
        self.ai_participants = Some(ids);
    }

    /// **Tests only**: change a chat room's ACL the way a PC grant would (SEC-TALK-04).
    #[cfg(test)]
    pub(crate) fn group_acl_for_test(&mut self, group: &str) -> Option<&mut RoomAcl> {
        self.ai_groups.get_mut(group).map(|g| &mut g.acl)
    }

    /// Whether `room` may have a room record on disk: one in memory (any kind), one that did not
    /// load at start, or one whose row id it is. The history of such a room is never deleted as
    /// an orphan (S8 item 0).
    pub(crate) fn may_be_stored(&self, room: &str) -> bool {
        self.ai_rooms.contains_key(room)
            || self.ai_groups.contains_key(room)
            || self.unloaded_rooms.contains(room)
            || self.records.rooms.contains_key(room)
            || self.records.rooms.values().any(|r| r.room_id == room)
    }

    /// The room records were read from the store in full and every one of them loaded: only
    /// then can a room be known to be gone (S8 item 0).
    pub(crate) fn rooms_known_in_full(&self) -> bool {
        self.loaded_from_store && self.unloaded_rooms.is_empty() && !self.closed
    }

    pub fn profiles(&self) -> &ProfileRegistry {
        &self.profiles
    }

    /// The execution profiles from the store at start (S5a), after [`RoomsState::load`]: their IDs
    /// share one space with the connection profiles. See `exec.rs`; nothing here stops a start.
    pub fn with_exec_profiles(
        mut self,
        records: bridge_storage::exec_profiles::ExecProfiles,
    ) -> Self {
        // The same question as `RoomsState::id_in_use`, which can't be asked here: the book is
        // not in place yet.
        let profiles = &self.profiles;
        let stored = &self.records.profiles;
        let rooms = &self.rooms;
        let stored_rooms = &self.records.rooms;
        // An AI room names an execution profile: that is not a clash (S6b).
        let in_use = |id: &str| {
            profiles.get(id).is_some()
                || stored.contains_key(id)
                || rooms.values().any(|(r, _)| r.profile_id() == id)
                || stored_rooms
                    .values()
                    .any(|r| r.profile_id == id && r.kind != bridge_storage::rooms::ROOM_KIND_AI)
        };
        self.exec = exec::ExecBook::load(records, &in_use);
        self
    }

    /// The execution profiles in memory.
    pub fn exec(&self) -> &exec::ExecBook {
        &self.exec
    }

    /// Whether `id` is taken outside the execution profiles: a connection profile (loaded or
    /// not), or the profile a room names.
    fn id_in_use(&self, id: &str) -> bool {
        self.profiles.get(id).is_some()
            || self.records.profiles.contains_key(id)
            || self.rooms.values().any(|(r, _)| r.profile_id() == id)
            || self
                .records
                .rooms
                .values()
                .any(|r| r.profile_id == id && r.kind != bridge_storage::rooms::ROOM_KIND_AI)
    }

    /// The stored AI rooms (S6b).
    pub fn ai_rooms(&self) -> &BTreeMap<String, AiRoomEntry> {
        &self.ai_rooms
    }

    /// Stored rooms of every kind, all and of `device` (the room limits of AI rooms and chat
    /// rooms). A chat room counts like any room (any number since 2026-12-10); its lanes do not
    /// (their own cap, [`MAX_LANES`] per chat room).
    pub(crate) fn room_counts(&self, device: &str) -> (usize, usize) {
        let ai = || {
            self.ai_rooms
                .values()
                .filter(|e| e.record.group_id.is_none())
                .chain(self.ai_groups.values())
        };
        let mine = self
            .rooms
            .values()
            .filter(|(r, _)| r.creator_device_id() == device)
            .count()
            + ai().filter(|e| e.creator() == device).count();
        (self.rooms.len() + ai().count(), mine)
    }

    /// **Test only** (`test-hooks`): run the approval challenges on another clock (expiry).
    #[cfg(feature = "test-hooks")]
    pub fn set_challenge_clock_for_test(&mut self, clock: Arc<dyn bridge_rooms::clock::Clock>) {
        self.challenges = ChallengeBook::new(clock);
    }

    /// **Test only** (`test-hooks`): give `device` every right in `room` (the PC grant that is
    /// not wired yet), to show what a device with rights but not the session's owner can do.
    #[cfg(feature = "test-hooks")]
    pub fn grant_for_test(&mut self, room: &str, device: &str) {
        if let Some((_, acl)) = self.rooms.get_mut(room) {
            for p in RoomPermission::ALL {
                let _ = acl.grant(device, p);
            }
        }
    }

    /// Remote sessions that are open or opening.
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn challenges(&mut self) -> &mut ChallengeBook {
        &mut self.challenges
    }

    pub fn rooms(&self) -> &BTreeMap<String, (Room, RoomAcl)> {
        &self.rooms
    }

    /// The store's records as they are in effect now.
    pub fn records(&self) -> &RoomsRecords {
        &self.records
    }

    /// Imported keys, without their blobs.
    pub fn ssh_keys(&self) -> Vec<SshKeyMeta> {
        self.records
            .ssh_keys
            .values()
            .map(|k| SshKeyMeta {
                key_id: k.key_id.clone(),
                name: k.name.clone(),
                algorithm: k.algorithm.clone(),
                fingerprint: k.fingerprint.clone(),
                cipher: k.cipher.clone(),
                imported_at: OffsetDateTime::parse(&k.imported_at, &Rfc3339).ok(),
                in_use: self.key_in_use(&k.key_id),
                profiles: self.key_profiles(&k.key_id),
                active_sessions: self.key_sessions(&k.key_id),
            })
            .collect()
    }

    /// The enabled profiles that name the key.
    fn key_profiles(&self, key_id: &str) -> Vec<String> {
        self.profiles
            .iter()
            .filter(|p| p.is_enabled() && key_ids(p.spec()).contains(&key_id))
            .map(|p| p.id().to_owned())
            .collect()
    }

    /// Every profile (enabled or not) that names the key.
    fn key_profiles_all(&self, key_id: &str) -> Vec<String> {
        self.profiles
            .iter()
            .filter(|p| key_ids(p.spec()).contains(&key_id))
            .map(|p| p.id().to_owned())
            .collect()
    }

    /// Remote sessions, open or opening, of a profile that names the key.
    fn key_sessions(&self, key_id: &str) -> usize {
        let profiles = self.key_profiles_all(key_id);
        self.sessions
            .values()
            .filter(|s| profiles.contains(&s.profile_id))
            .count()
    }

    fn key_in_use(&self, key_id: &str) -> bool {
        self.profiles
            .iter()
            .filter(|p| p.is_enabled())
            .any(|p| key_ids(p.spec()).contains(&key_id))
    }

    /// Drop pending approval keys past [`PENDING_APPROVAL_TTL`] from memory; their rows go with
    /// the next change. Called on the PC's list and before every change.
    pub(crate) fn purge_expired_pending(&mut self, now: OffsetDateTime) {
        let stale = &mut self.stale_approval_rows;
        self.records.approval_keys.retain(|id, k| {
            let expired = pending_expired(k, now);
            if expired {
                stale.insert(id.clone());
            }
            !expired
        });
    }

    /// What the PC holds for `device_id`'s key with `key_fingerprint` (`approvalKey.check`):
    /// only that device's own records are looked at. A pending key past
    /// [`PENDING_APPROVAL_TTL`] is `None`, as if already purged.
    pub fn approval_key_status(
        &self,
        device_id: &str,
        key_fingerprint: &str,
        now: OffsetDateTime,
    ) -> bridge_rooms::wire::ApprovalKeyStatusKind {
        use bridge_rooms::wire::ApprovalKeyStatusKind as S;
        match self.find_approval_key(device_id, key_fingerprint) {
            Some((_, k)) if k.state == ApprovalKeyState::Approved => S::Approved,
            Some((_, k)) if k.state == ApprovalKeyState::Pending && !pending_expired(k, now) => {
                S::Pending
            }
            _ => S::None,
        }
    }

    /// The approved key of a device, as challenge verification wants it (S5-2).
    pub fn approval_key(
        &self,
        device_id: &str,
    ) -> Option<bridge_rooms::challenge::ApprovalKeyRecord> {
        self.records
            .approval_keys
            .values()
            .filter(|k| k.device_id == device_id && k.state == ApprovalKeyState::Approved)
            .find_map(|k| {
                Some(bridge_rooms::challenge::ApprovalKeyRecord {
                    device_id: k.device_id.clone(),
                    key: ApprovalPublicKey::from_spki_der(&k.spki).ok()?,
                    status: ApprovalKeyStatus::Approved,
                })
            })
    }

    /// End the remote sessions in `scope` (design §3.2): its challenges are void, no new command
    /// starts, the running one is asked to cancel, and the session task is told to close the
    /// SSH/DB connection. Runs with this mutex held, from a lock, a revocation or a profile change:
    /// it never awaits and never blocks; it only **signals** (see `live::LiveSession::stop`).
    /// Remote processes may survive (detached, `nohup`, ignored signals).
    pub fn stop_sessions(&mut self, scope: SessionScope<'_>) {
        let reason = match scope {
            SessionScope::Device(id) => {
                self.challenges.invalidate_device(id);
                bridge_rooms::lifecycle::EndReason::Revoked
            }
            SessionScope::Profile(id) => {
                self.challenges.invalidate_profile(id);
                bridge_rooms::lifecycle::EndReason::Revoked
            }
            SessionScope::Room(id) => {
                self.challenges.invalidate_room(id);
                bridge_rooms::lifecycle::EndReason::Revoked
            }
            SessionScope::All => {
                self.challenges.invalidate_all();
                bridge_rooms::lifecycle::EndReason::Revoked
            }
        };
        let doomed: Vec<String> = self
            .sessions
            .iter()
            .filter(|(room, s)| match scope {
                SessionScope::Device(id) => s.owner == id,
                SessionScope::Profile(id) => s.profile_id == id,
                SessionScope::Room(id) => *room == id,
                SessionScope::All => true,
            })
            .map(|(room, _)| room.clone())
            .collect();
        for room in doomed {
            if let Some(mut s) = self.sessions.remove(&room) {
                self.challenges.invalidate_room(&room);
                s.stop(reason);
            }
        }
    }

    // ------------------------------------------------------------- planning

    fn plan(
        &self,
        request: ChangeRequest,
        file: &FileInput,
        is_active_device: &dyn Fn(&str) -> bool,
    ) -> Result<Plan, ChangeError> {
        match request {
            ChangeRequest::ProfileCreate(input) => self.plan_profile(None, input, file),
            ChangeRequest::ProfileUpdate(id, input) => self.plan_profile(Some(id), input, file),
            ChangeRequest::ProfileDisable(id) => {
                self.profiles.active(&id).map_err(room_error)?;
                let mut next = self.profiles.clone();
                next.disable(&id).map_err(room_error)?;
                let record = record_of(next.get(&id).ok_or(ChangeError::NotFound)?);
                Ok(Plan {
                    ops: vec![RoomsOp::Put(RoomsRecord::Profile(record))],
                    profiles: Some(next),
                    outcome: ChangeOutcome::ProfileDisabled(id.clone()),
                    tightening: true,
                    invalidate: Invalidate::Profile(id),
                    forget: Vec::new(),
                })
            }
            ChangeRequest::SshKeyImport { name, .. } => {
                let FileInput::Key(blob) = file else {
                    return Err(ChangeError::FileUnreadable);
                };
                let key_id = new_key_id()?;
                let key = check_key(&key_id, blob)?;
                let meta = key.metadata();
                if self
                    .records
                    .ssh_keys
                    .values()
                    .any(|k| k.fingerprint == meta.fingerprint)
                {
                    return Err(ChangeError::AlreadyExists);
                }
                if self.records.ssh_keys.len() >= MAX_SSH_KEYS {
                    return Err(ChangeError::TooMany);
                }
                let record = SshKeyRecord {
                    key_id: key_id.clone(),
                    name: name.clone(),
                    algorithm: meta.algorithm.clone(),
                    fingerprint: meta.fingerprint.clone(),
                    cipher: meta.cipher.clone(),
                    imported_at: now_text(),
                    blob: blob.clone(),
                };
                let outcome = ChangeOutcome::SshKeyImported(SshKeyMeta {
                    key_id,
                    name,
                    algorithm: record.algorithm.clone(),
                    fingerprint: record.fingerprint.clone(),
                    cipher: record.cipher.clone(),
                    imported_at: OffsetDateTime::parse(&record.imported_at, &Rfc3339).ok(),
                    in_use: false,
                    profiles: Vec::new(),
                    active_sessions: 0,
                });
                Ok(Plan {
                    ops: vec![RoomsOp::Put(RoomsRecord::SshKey(record))],
                    profiles: None,
                    outcome,
                    tightening: false,
                    invalidate: Invalidate::Nothing,
                    forget: Vec::new(),
                })
            }
            ChangeRequest::SshKeyRemove(key_id) => {
                if !self.records.ssh_keys.contains_key(&key_id) {
                    return Err(ChangeError::NotFound);
                }
                // Not while an enabled profile names it: disable that profile first (which
                // ends its sessions). A disabled profile may keep naming it (`load` allows that).
                if self.key_in_use(&key_id) {
                    return Err(ChangeError::KeyInUse);
                }
                Ok(Plan {
                    ops: vec![RoomsOp::Remove(RoomsKind::SshKey, key_id.clone())],
                    profiles: None,
                    outcome: ChangeOutcome::SshKeyRemoved(key_id.clone()),
                    tightening: true,
                    // No session should use it any more; end any that does.
                    invalidate: Invalidate::Key(key_id),
                    forget: Vec::new(),
                })
            }
            ChangeRequest::SshKeyReplace { key_id, .. } => {
                let FileInput::Key(blob) = file else {
                    return Err(ChangeError::FileUnreadable);
                };
                let old = self
                    .records
                    .ssh_keys
                    .get(&key_id)
                    .ok_or(ChangeError::NotFound)?;
                let key = check_key(&key_id, blob)?;
                let meta = key.metadata();
                // The same public key as another imported key would be two ids for one key.
                if self
                    .records
                    .ssh_keys
                    .values()
                    .any(|k| k.key_id != key_id && k.fingerprint == meta.fingerprint)
                {
                    return Err(ChangeError::AlreadyExists);
                }
                let record = SshKeyRecord {
                    key_id: key_id.clone(),
                    name: old.name.clone(),
                    algorithm: meta.algorithm.clone(),
                    fingerprint: meta.fingerprint.clone(),
                    cipher: meta.cipher.clone(),
                    imported_at: now_text(),
                    blob: blob.clone(),
                };
                let outcome = ChangeOutcome::SshKeyImported(SshKeyMeta {
                    key_id: key_id.clone(),
                    name: record.name.clone(),
                    algorithm: record.algorithm.clone(),
                    fingerprint: record.fingerprint.clone(),
                    cipher: record.cipher.clone(),
                    imported_at: OffsetDateTime::parse(&record.imported_at, &Rfc3339).ok(),
                    in_use: self.key_in_use(&key_id),
                    profiles: self.key_profiles(&key_id),
                    // They end with this change.
                    active_sessions: 0,
                });
                Ok(Plan {
                    ops: vec![RoomsOp::Put(RoomsRecord::SshKey(record))],
                    profiles: None,
                    outcome,
                    // A new key is never only a tightening (refused during the emergency lock).
                    tightening: false,
                    invalidate: Invalidate::Key(key_id),
                    forget: Vec::new(),
                })
            }
            ChangeRequest::HostKeyApprove {
                host,
                port,
                fingerprint,
            } => {
                let host = host.to_ascii_lowercase();
                let pending_id = HostKeyRecord::pending_row_id(&host, port);
                let pending = self
                    .records
                    .host_keys
                    .get(&pending_id)
                    .filter(|k| !k.trusted)
                    .ok_or(ChangeError::NotPending)?;
                // The full fingerprint, exactly as shown. Nothing shorter is ever accepted.
                if pending.fingerprint != fingerprint {
                    return Err(ChangeError::FingerprintMismatch);
                }
                let trusted = HostKeyRecord {
                    trusted: true,
                    ..pending.clone()
                };
                let already = self.records.host_keys.contains_key(&trusted.row_id());
                let count = self
                    .records
                    .host_keys
                    .values()
                    .filter(|k| k.trusted)
                    .count();
                if !already && count >= MAX_TRUSTED_HOST_KEYS {
                    return Err(ChangeError::TooMany);
                }
                // A pending row that never reached the disk is only dropped from memory.
                let mut ops = Vec::new();
                let mut forget = Vec::new();
                if self.unsaved_pending.contains(&pending_id) {
                    forget.push(pending_id);
                } else {
                    ops.push(RoomsOp::Remove(RoomsKind::HostKey, pending_id));
                }
                ops.push(RoomsOp::Put(RoomsRecord::HostKey(trusted.clone())));
                Ok(Plan {
                    ops,
                    profiles: None,
                    outcome: ChangeOutcome::HostKeyApproved(trusted),
                    tightening: false,
                    invalidate: Invalidate::Nothing,
                    forget,
                })
            }
            ChangeRequest::HostKeyForget { host, port } => {
                let host = host.to_ascii_lowercase();
                let rows: Vec<String> = self
                    .records
                    .host_keys
                    .iter()
                    .filter(|(_, k)| k.host == host && k.port == port)
                    .map(|(id, _)| id.clone())
                    .collect();
                if rows.is_empty() {
                    return Err(ChangeError::NotFound);
                }
                // Rows only in memory (an unsaved pending key) are not removed on disk.
                let (forget, on_disk): (Vec<String>, Vec<String>) = rows
                    .into_iter()
                    .partition(|id| self.unsaved_pending.contains(id));
                Ok(Plan {
                    ops: on_disk
                        .into_iter()
                        .map(|id| RoomsOp::Remove(RoomsKind::HostKey, id))
                        .collect(),
                    profiles: None,
                    outcome: ChangeOutcome::HostKeyForgotten { host, port },
                    tightening: true,
                    invalidate: Invalidate::Nothing,
                    forget,
                })
            }
            ChangeRequest::ApprovalKeyApprove {
                device_id,
                key_fingerprint,
                code,
            } => {
                let (id, key) = self
                    .find_approval_key(&device_id, &key_fingerprint)
                    .filter(|(_, k)| k.state == ApprovalKeyState::Pending)
                    .ok_or(ChangeError::NotFound)?;
                if !is_active_device(&device_id) {
                    return Err(ChangeError::NotFound);
                }
                let expected =
                    enrollment_code(&self.bridge_id, &device_id, &key.spki, &key.code_nonce)
                        .map_err(|_| ChangeError::Internal)?;
                let expected = Sas::new(&expected).map_err(|_| ChangeError::Internal)?;
                // `Sas` compares in constant time.
                if expected != code {
                    return Err(ChangeError::CodeMismatch);
                }
                // One approved key per device: approving a new one replaces the old one.
                let mut ops: Vec<RoomsOp> = self
                    .records
                    .approval_keys
                    .iter()
                    .filter(|(other, k)| {
                        **other != id
                            && k.device_id == device_id
                            && k.state == ApprovalKeyState::Approved
                    })
                    .map(|(other, _)| RoomsOp::Remove(RoomsKind::ApprovalKey, other.clone()))
                    .collect();
                ops.push(RoomsOp::Put(RoomsRecord::ApprovalKey(ApprovalKeyRecord {
                    state: ApprovalKeyState::Approved,
                    ..key.clone()
                })));
                Ok(Plan {
                    ops,
                    profiles: None,
                    outcome: ChangeOutcome::ApprovalKeyApproved {
                        device_id: device_id.clone(),
                        key_fingerprint,
                    },
                    tightening: false,
                    invalidate: Invalidate::Device(device_id),
                    forget: Vec::new(),
                })
            }
            ChangeRequest::ApprovalKeyRevoke {
                device_id,
                key_fingerprint,
            } => {
                let (id, _) = self
                    .find_approval_key(&device_id, &key_fingerprint)
                    .ok_or(ChangeError::NotFound)?;
                Ok(Plan {
                    ops: vec![RoomsOp::Remove(RoomsKind::ApprovalKey, id)],
                    profiles: None,
                    outcome: ChangeOutcome::ApprovalKeyRevoked {
                        device_id: device_id.clone(),
                        key_fingerprint,
                    },
                    tightening: true,
                    invalidate: Invalidate::Device(device_id),
                    forget: Vec::new(),
                })
            }
            ChangeRequest::ApprovalKeyEnroll {
                device_id,
                spki_der,
                pop_signature,
            } => {
                if !is_active_device(&device_id) {
                    return Err(ChangeError::NotFound);
                }
                let bridge_id = &self.bridge_id;
                let checked = verify_enrollment(bridge_id, &device_id, &spki_der, &pop_signature)
                    .map_err(|_| ChangeError::KeyUnsupported)?;
                let key_fingerprint = checked.key.fingerprint();
                let mine = |k: &&ApprovalKeyRecord| k.device_id == device_id;
                // A new enrollment replaces this device's earlier pending one.
                let mut ops: Vec<RoomsOp> = self
                    .records
                    .approval_keys
                    .iter()
                    .filter(|(_, k)| mine(k) && k.state == ApprovalKeyState::Pending)
                    .map(|(id, _)| RoomsOp::Remove(RoomsKind::ApprovalKey, id.clone()))
                    .collect();
                let kept = self.records.approval_keys.values().filter(mine).count() - ops.len();
                if kept >= MAX_APPROVAL_KEYS_PER_DEVICE
                    || self.records.approval_keys.len() - ops.len() >= MAX_APPROVAL_KEYS
                {
                    return Err(ChangeError::TooMany);
                }
                if self
                    .find_approval_key(&device_id, &key_fingerprint)
                    .is_some_and(|(_, k)| k.state == ApprovalKeyState::Approved)
                {
                    return Err(ChangeError::AlreadyExists);
                }
                // Made by the bridge after it has the key, so no key can be ground for a code.
                let nonce = random_bytes::<32>().map_err(|_| ChangeError::Internal)?;
                let code = enrollment_code(bridge_id, &device_id, &spki_der, &nonce)
                    .map_err(|_| ChangeError::Internal)?;
                ops.push(RoomsOp::Put(RoomsRecord::ApprovalKey(ApprovalKeyRecord {
                    device_id,
                    spki: spki_der,
                    state: ApprovalKeyState::Pending,
                    code_nonce: nonce,
                    enrolled_at: now_text(),
                })));
                Ok(Plan {
                    ops,
                    profiles: None,
                    outcome: ChangeOutcome::ApprovalKeyEnrolled {
                        key_fingerprint,
                        code,
                    },
                    tightening: false,
                    invalidate: Invalidate::Nothing,
                    forget: Vec::new(),
                })
            }
            ChangeRequest::RoomCreate {
                device_id,
                room_id,
                spec,
            } => {
                if !is_active_device(&device_id) {
                    return Err(ChangeError::NotFound);
                }
                // AI rooms count too: one cap for every kind.
                let (all, mine) = self.room_counts(&device_id);
                if all >= MAX_ROOMS || mine >= MAX_ROOMS_PER_DEVICE {
                    return Err(ChangeError::TooMany);
                }
                if self.rooms.contains_key(&room_id) || self.ai_rooms.contains_key(&room_id) {
                    return Err(ChangeError::AlreadyExists);
                }
                // The profile must exist and be enabled; only the creator gets rights.
                let (room, acl) =
                    Room::create(&room_id, &device_id, spec, &self.profiles).map_err(room_error)?;
                Ok(Plan {
                    ops: vec![RoomsOp::Put(RoomsRecord::Room(room_record(&room, &acl)))],
                    profiles: None,
                    outcome: ChangeOutcome::RoomCreated(room_id),
                    tightening: false,
                    invalidate: Invalidate::Nothing,
                    forget: Vec::new(),
                })
            }
            ChangeRequest::AiRoomCreate {
                device_id,
                room_id,
                name,
                profile_id,
                cwd_index,
            } => {
                if !is_active_device(&device_id) {
                    return Err(ChangeError::NotFound);
                }
                let (all, mine) = self.room_counts(&device_id);
                if all >= MAX_ROOMS || mine >= MAX_ROOMS_PER_DEVICE {
                    return Err(ChangeError::TooMany);
                }
                if self.rooms.contains_key(&room_id) || self.ai_rooms.contains_key(&room_id) {
                    return Err(ChangeError::AlreadyExists);
                }
                // The profile as it is now (the room checked it right before), and the folder by
                // index from it: the request never names a path.
                let profile = self
                    .exec
                    .registry()
                    .startable(&profile_id)
                    .map_err(|_| ChangeError::NotFound)?;
                let cwd = profile
                    .spec()
                    .cwd_choices
                    .get(usize::from(cwd_index))
                    .cloned()
                    .ok_or(ChangeError::InvalidProfile)?;
                let acl = RoomAcl::for_creator(&room_id, &device_id).map_err(room_error)?;
                let record = RoomRecord {
                    room_id: room_id.clone(),
                    profile_id,
                    kind: bridge_storage::rooms::ROOM_KIND_AI.to_owned(),
                    creator_device_id: device_id,
                    name,
                    strict: false,
                    acl: acl
                        .grants()
                        .map(|(d, p)| {
                            (
                                d.to_owned(),
                                p.iter().map(|x| x.as_str().to_owned()).collect(),
                            )
                        })
                        .collect(),
                    cwd_index: Some(cwd_index),
                    cwd_canonical: Some(cwd),
                    group_id: None,
                    folder: None,
                };
                restore_ai_room(&record).map_err(room_error)?;
                Ok(Plan {
                    ops: vec![RoomsOp::Put(RoomsRecord::Room(record))],
                    profiles: None,
                    outcome: ChangeOutcome::RoomCreated(room_id),
                    tightening: false,
                    invalidate: Invalidate::Nothing,
                    forget: Vec::new(),
                })
            }
            ChangeRequest::AiGroupCreate {
                device_id,
                room_id,
                name,
                folder,
            } => {
                if !is_active_device(&device_id) {
                    return Err(ChangeError::NotFound);
                }
                // A chat room counts like any room (owner decision 2026-12-10).
                let (all, mine) = self.room_counts(&device_id);
                if all >= MAX_ROOMS || mine >= MAX_ROOMS_PER_DEVICE {
                    return Err(ChangeError::TooMany);
                }
                if self.rooms.contains_key(&room_id)
                    || self.ai_rooms.contains_key(&room_id)
                    || self.ai_groups.contains_key(&room_id)
                    || self.group_of_folder(&folder.name).is_some()
                {
                    return Err(ChangeError::AlreadyExists);
                }
                let acl = RoomAcl::for_creator(&room_id, &device_id).map_err(room_error)?;
                let record = RoomRecord {
                    room_id: room_id.clone(),
                    profile_id: String::new(),
                    kind: bridge_storage::rooms::ROOM_KIND_AI_GROUP.to_owned(),
                    creator_device_id: device_id,
                    name,
                    strict: false,
                    acl: acl
                        .grants()
                        .map(|(d, p)| {
                            (
                                d.to_owned(),
                                p.iter().map(|x| x.as_str().to_owned()).collect(),
                            )
                        })
                        .collect(),
                    cwd_index: None,
                    cwd_canonical: None,
                    group_id: None,
                    folder: Some(folder),
                };
                restore_ai_group(&record).map_err(room_error)?;
                Ok(Plan {
                    ops: vec![RoomsOp::Put(RoomsRecord::Room(record))],
                    profiles: None,
                    outcome: ChangeOutcome::RoomCreated(room_id),
                    tightening: false,
                    invalidate: Invalidate::Nothing,
                    forget: Vec::new(),
                })
            }
            ChangeRequest::AiLaneCreate {
                device_id,
                room_id,
                group_id,
                profile_id,
                cwd,
            } => {
                if !is_active_device(&device_id) {
                    return Err(ChangeError::NotFound);
                }
                if !self.ai_groups.contains_key(&group_id) {
                    return Err(ChangeError::NotFound);
                }
                // Per chat room (the store's `MAX_LANES_PER_GROUP`).
                if self.lanes_of(&group_id).count() >= MAX_LANES {
                    return Err(ChangeError::TooMany);
                }
                if self.rooms.contains_key(&room_id) || self.ai_rooms.contains_key(&room_id) {
                    return Err(ChangeError::AlreadyExists);
                }
                // The profile as it is now: approved (the start checks it again).
                self.exec
                    .registry()
                    .startable(&profile_id)
                    .map_err(|_| ChangeError::NotFound)?;
                // A current participant of that room only (the store's rule: every lane names
                // one).
                if !self
                    .ai_participants
                    .as_ref()
                    .is_some_and(|p| p.contains(&(group_id.clone(), profile_id.clone())))
                {
                    return Err(ChangeError::NotFound);
                }
                let record = RoomRecord {
                    room_id: room_id.clone(),
                    profile_id,
                    kind: bridge_storage::rooms::ROOM_KIND_AI.to_owned(),
                    creator_device_id: device_id,
                    // A fixed word: the lane is shown by its agent and project, never by name.
                    name: "lane".to_owned(),
                    strict: false,
                    // Empty: the group's ACL applies (never a copy).
                    acl: BTreeMap::new(),
                    cwd_index: None,
                    cwd_canonical: Some(cwd),
                    group_id: Some(group_id),
                    folder: None,
                };
                restore_ai_room(&record).map_err(room_error)?;
                Ok(Plan {
                    ops: vec![RoomsOp::Put(RoomsRecord::Room(record))],
                    profiles: None,
                    outcome: ChangeOutcome::RoomCreated(room_id),
                    tightening: false,
                    invalidate: Invalidate::Nothing,
                    forget: Vec::new(),
                })
            }
            ChangeRequest::RoomDelete { device_id, room_id } => {
                // The group: its lanes go first, by explicit removals in the same commit (the
                // in-memory mirror follows the ops; design §1.1 "lanes end and go first").
                if let Some(g) = self.ai_groups.get(&room_id) {
                    if let Some(d) = &device_id
                        && (g.creator() != d || !is_active_device(d))
                    {
                        return Err(ChangeError::NotFound);
                    }
                    let mut ops: Vec<RoomsOp> = self
                        .lanes_of(&room_id)
                        .map(|e| RoomsOp::Remove(RoomsKind::Room, e.record.row_id()))
                        .collect();
                    ops.push(RoomsOp::Remove(RoomsKind::Room, g.record.row_id()));
                    return Ok(Plan {
                        ops,
                        profiles: None,
                        outcome: ChangeOutcome::RoomDeleted(room_id.clone()),
                        tightening: true,
                        invalidate: Invalidate::Room(room_id),
                        forget: Vec::new(),
                    });
                }
                // A lane is never deleted from a phone (it is not a room the phone knows,
                // T70); the PC may.
                if device_id.is_some() && self.is_lane(&room_id) {
                    return Err(ChangeError::NotFound);
                }
                let creator = match self.rooms.get(&room_id) {
                    Some((room, _)) => room.creator_device_id(),
                    None => self
                        .ai_rooms
                        .get(&room_id)
                        .map(AiRoomEntry::creator)
                        .ok_or(ChangeError::NotFound)?,
                };
                // A phone deletes only a room it made (and is still active); the PC any room.
                // Someone else's room looks like no room at all.
                if let Some(d) = &device_id
                    && (creator != d || !is_active_device(d))
                {
                    return Err(ChangeError::NotFound);
                }
                let row = self
                    .records
                    .rooms
                    .values()
                    .find(|r| r.room_id == room_id)
                    .map(RoomRecord::row_id)
                    .ok_or(ChangeError::NotFound)?;
                Ok(Plan {
                    ops: vec![RoomsOp::Remove(RoomsKind::Room, row)],
                    profiles: None,
                    outcome: ChangeOutcome::RoomDeleted(room_id.clone()),
                    // A removal: kept in effect even if the write's outcome is unknown.
                    tightening: true,
                    invalidate: Invalidate::Room(room_id),
                    forget: Vec::new(),
                })
            }
            ChangeRequest::ProfileSensitiveSet(id, patterns) => {
                let old = self.profiles.active(&id).map_err(room_error)?;
                // Only adding patterns narrows what a phone sees.
                let tightening = old.sensitive_columns().iter().all(|p| patterns.contains(p));
                let mut next = self.profiles.clone();
                next.set_sensitive_columns(&id, patterns)
                    .map_err(|_| ChangeError::InvalidProfile)?;
                let record = record_of(next.get(&id).ok_or(ChangeError::Internal)?);
                Ok(Plan {
                    ops: vec![RoomsOp::Put(RoomsRecord::Profile(record))],
                    profiles: Some(next),
                    outcome: ChangeOutcome::ProfileUpdated(id.clone()),
                    tightening,
                    // Its digest changed: pending approvals are void, sessions end (as for any
                    // profile update).
                    invalidate: Invalidate::Profile(id),
                    forget: Vec::new(),
                })
            }
            ChangeRequest::BackupCreate => Ok(Plan {
                ops: Vec::new(),
                profiles: None,
                outcome: ChangeOutcome::BackupSnapshot(Box::new(self.backup_contents())),
                // It takes keys out of the Bridge (encrypted): not during the emergency lock.
                tightening: false,
                invalidate: Invalidate::Nothing,
                forget: Vec::new(),
            }),
            ChangeRequest::BackupRestore(contents) => self.plan_restore(*contents),
        }
    }

    /// The enabled profiles and every imported SSH key, as stored (L5).
    fn backup_contents(&self) -> bridge_storage::backup::BackupContents {
        bridge_storage::backup::BackupContents {
            format: u32::from(bridge_storage::backup::FORMAT),
            created_at: now_text(),
            bridge_id: self.bridge_id.clone(),
            profiles: self
                .records
                .profiles
                .values()
                .filter(|p| p.enabled)
                .cloned()
                .collect(),
            ssh_keys: self.records.ssh_keys.values().cloned().collect(),
        }
    }

    /// Add what a backup holds (L5). Every record is checked as at start (`load`) and as a new
    /// one would be: a key must be an encrypted OpenSSH key with the fingerprint it says, a
    /// profile's digest must be the one of its content, every key it names must be here or in
    /// the backup, its target and TLS anchor must pass today's rules. All or nothing.
    fn plan_restore(
        &self,
        contents: bridge_storage::backup::BackupContents,
    ) -> Result<Plan, ChangeError> {
        contents.check().map_err(|_| ChangeError::InvalidProfile)?;
        let mut ops = Vec::new();
        let mut skipped = 0u32;
        let mut added_keys = 0u32;
        let mut keys: BTreeMap<String, String> = self
            .records
            .ssh_keys
            .iter()
            .map(|(id, k)| (id.clone(), k.fingerprint.clone()))
            .collect();
        for k in contents.ssh_keys {
            if let Some(have) = self.records.ssh_keys.get(&k.row_id()) {
                if *have == k {
                    skipped += 1;
                    continue;
                }
                return Err(ChangeError::AlreadyExists);
            }
            let key = check_key(&k.key_id, &k.blob)?;
            let meta = key.metadata();
            if meta.fingerprint != k.fingerprint
                || meta.algorithm != k.algorithm
                || meta.cipher != k.cipher
            {
                return Err(ChangeError::InvalidProfile);
            }
            // One public key under two ids would be two names for one key.
            if keys.values().any(|f| *f == k.fingerprint) {
                return Err(ChangeError::AlreadyExists);
            }
            if keys.len() >= MAX_SSH_KEYS {
                return Err(ChangeError::TooMany);
            }
            keys.insert(k.key_id.clone(), k.fingerprint.clone());
            added_keys += 1;
            ops.push(RoomsOp::Put(RoomsRecord::SshKey(k)));
        }
        let mut next = self.profiles.clone();
        let mut added_profiles = 0u32;
        for r in contents.profiles {
            if !r.enabled {
                return Err(ChangeError::InvalidProfile);
            }
            if let Some(have) = self.records.profiles.get(&r.row_id()) {
                if *have == r {
                    skipped += 1;
                    continue;
                }
                return Err(ChangeError::AlreadyExists);
            }
            let (spec, dialect) = spec_of(&r).map_err(|_| ChangeError::InvalidProfile)?;
            let sensitive = r.sensitive_columns.clone().unwrap_or_default();
            if profile_digest_full(&r.profile_id, &spec, dialect, &sensitive) != Ok(r.digest) {
                return Err(ChangeError::InvalidProfile);
            }
            if key_ids(&spec).iter().any(|k| !keys.contains_key(*k)) {
                return Err(ChangeError::NotFound);
            }
            if let Some(t) = &spec.db_tls {
                if t.anchor_der.len() > MAX_TLS_ANCHOR_BYTES {
                    return Err(ChangeError::InvalidProfile);
                }
                bridge_remote::db::check_trust_anchor(&t.anchor_der)
                    .map_err(|_| ChangeError::InvalidProfile)?;
            }
            next.restore_full(&r.profile_id, spec, dialect, true, sensitive)
                .map_err(|e| match e {
                    // An id that is here already (disabled) is someone else's profile.
                    RoomError::Invalid if self.profiles.get(&r.profile_id).is_some() => {
                        ChangeError::AlreadyExists
                    }
                    e => room_error(e),
                })?;
            // What the registry built must be what the backup says, byte for byte.
            let built = record_of(next.get(&r.profile_id).ok_or(ChangeError::Internal)?);
            if built != r {
                return Err(ChangeError::InvalidProfile);
            }
            added_profiles += 1;
            ops.push(RoomsOp::Put(RoomsRecord::Profile(r)));
        }
        Ok(Plan {
            ops,
            profiles: Some(next),
            outcome: ChangeOutcome::BackupRestored {
                profiles: added_profiles,
                ssh_keys: added_keys,
                skipped,
            },
            // It adds targets and keys: never during the emergency lock.
            tightening: false,
            invalidate: Invalidate::Nothing,
            forget: Vec::new(),
        })
    }

    fn find_approval_key(
        &self,
        device_id: &str,
        key_fingerprint: &str,
    ) -> Option<(String, &ApprovalKeyRecord)> {
        self.records.approval_keys.iter().find_map(|(id, k)| {
            let fingerprint = ApprovalPublicKey::from_spki_der(&k.spki)
                .ok()?
                .fingerprint();
            (k.device_id == device_id && fingerprint == key_fingerprint).then(|| (id.clone(), k))
        })
    }

    fn plan_profile(
        &self,
        id: Option<String>,
        input: ProfileInput,
        file: &FileInput,
    ) -> Result<Plan, ChangeError> {
        let ProfileInput {
            mut spec,
            dialect,
            tls,
            tls_server_name,
        } = input;
        spec.db_tls = match tls {
            TlsInput::None => {
                if tls_server_name.is_some() {
                    return Err(ChangeError::InvalidProfile);
                }
                None
            }
            TlsInput::Keep => {
                let id = id.as_deref().ok_or(ChangeError::InvalidProfile)?;
                let old = self.profiles.active(id).map_err(room_error)?;
                match old.db_tls() {
                    Some(t) => Some(DbTlsTrust {
                        anchor_der: t.anchor_der.clone(),
                        server_name: tls_server_name,
                    }),
                    None => return Err(ChangeError::InvalidProfile),
                }
            }
            TlsInput::File(_) => {
                let FileInput::Anchor(bytes) = file else {
                    return Err(ChangeError::FileUnreadable);
                };
                Some(DbTlsTrust {
                    anchor_der: tls_anchor(bytes)?,
                    server_name: tls_server_name,
                })
            }
        };
        // Only keys that are imported.
        for key in key_ids(&spec) {
            if !self.records.ssh_keys.contains_key(key) {
                return Err(ChangeError::NotFound);
            }
        }
        let narrowing = match &id {
            Some(id) => {
                let old = self.profiles.active(id).map_err(room_error)?;
                narrows(old.spec(), old.db_dialect(), &spec, dialect)
            }
            None => false,
        };
        let mut next = self.profiles.clone();
        let (id, outcome) = match id {
            None => {
                let id = next
                    .create_with_dialect(spec, dialect)
                    .map_err(room_error)?;
                (id.clone(), ChangeOutcome::ProfileCreated(id))
            }
            Some(id) => {
                next.update_with_dialect(&id, spec, dialect)
                    .map_err(room_error)?;
                (id.clone(), ChangeOutcome::ProfileUpdated(id))
            }
        };
        let record = record_of(next.get(&id).ok_or(ChangeError::Internal)?);
        let update = matches!(outcome, ChangeOutcome::ProfileUpdated(_));
        Ok(Plan {
            ops: vec![RoomsOp::Put(RoomsRecord::Profile(record))],
            profiles: Some(next),
            outcome,
            // An update that only narrows stays in effect if the write's outcome is unknown;
            // anything that may loosen never does.
            tightening: narrowing,
            invalidate: if update {
                Invalidate::Profile(id)
            } else {
                Invalidate::Nothing
            },
            forget: Vec::new(),
        })
    }

    // ------------------------------------------------------------- applying

    /// Put a planned change in effect, after its write. Removals of records that are already
    /// gone (a revocation got there first) are skipped, and so are approval keys of a device
    /// that is no longer active.
    fn apply(&mut self, plan: Plan, is_active_device: &dyn Fn(&str) -> bool) {
        let Plan {
            ops,
            profiles,
            invalidate,
            forget,
            ..
        } = plan;
        for id in forget {
            self.unsaved_pending.remove(&id);
            self.needs_save.remove(&id);
            self.records.host_keys.remove(&id);
        }
        for op in ops {
            let r = &mut self.records;
            match op {
                RoomsOp::Put(RoomsRecord::Profile(p)) => drop(r.profiles.insert(p.row_id(), p)),
                RoomsOp::Put(RoomsRecord::HostKey(k)) => drop(r.host_keys.insert(k.row_id(), k)),
                RoomsOp::Put(RoomsRecord::SshKey(k)) => drop(r.ssh_keys.insert(k.row_id(), k)),
                RoomsOp::Put(RoomsRecord::ApprovalKey(k)) => {
                    if is_active_device(&k.device_id) {
                        r.approval_keys.insert(k.row_id(), k);
                    }
                }
                RoomsOp::Put(RoomsRecord::Room(room)) => {
                    if room.kind == bridge_storage::rooms::ROOM_KIND_AI {
                        if let Ok(entry) = restore_ai_room(&room) {
                            self.ai_rooms.insert(room.room_id.clone(), entry);
                        }
                    } else if room.kind == bridge_storage::rooms::ROOM_KIND_AI_GROUP {
                        if let Ok(entry) = restore_ai_group(&room) {
                            self.ai_groups.insert(room.room_id.clone(), entry);
                        }
                    } else if let Ok(live) = restore_room(&room) {
                        self.rooms.insert(room.room_id.clone(), live);
                    }
                    r.rooms.insert(room.row_id(), room);
                }
                RoomsOp::Purge(kind, id) => {
                    if kind == RoomsKind::ApprovalKey {
                        self.stale_approval_rows.remove(&id);
                        r.approval_keys.remove(&id);
                    }
                }
                RoomsOp::Remove(kind, id) => {
                    let _ = match kind {
                        RoomsKind::Profile => r.profiles.remove(&id).is_some(),
                        RoomsKind::HostKey => r.host_keys.remove(&id).is_some(),
                        RoomsKind::SshKey => r.ssh_keys.remove(&id).is_some(),
                        RoomsKind::ApprovalKey => r.approval_keys.remove(&id).is_some(),
                        // The mirror follows every removal: the lanes of a removed group are
                        // removed by their own ops (design §1.1), never left behind.
                        RoomsKind::Room => match r.rooms.remove(&id) {
                            Some(gone) => {
                                if gone.group_id.is_some() {
                                    self.ai_rooms.remove(&gone.room_id);
                                }
                                self.ai_groups.remove(&gone.room_id);
                                true
                            }
                            None => false,
                        },
                    };
                    if kind == RoomsKind::HostKey {
                        self.unsaved_pending.remove(&id);
                        self.needs_save.remove(&id);
                    }
                }
            }
        }
        if let Some(next) = profiles {
            self.profiles = next;
        }
        match invalidate {
            Invalidate::Nothing => {}
            Invalidate::Profile(id) => self.stop_sessions(SessionScope::Profile(&id)),
            Invalidate::Key(id) => {
                for p in self.key_profiles_all(&id) {
                    self.stop_sessions(SessionScope::Profile(&p));
                }
            }
            Invalidate::Device(id) => self.stop_sessions(SessionScope::Device(&id)),
            Invalidate::Room(id) => {
                self.rooms.remove(&id);
                // An AI room's process is ended by `live::ai_rooms` when it sees the room gone.
                self.ai_rooms.remove(&id);
                if self.ai_groups.remove(&id).is_some() {
                    // Lanes left without their group (a partial write) have no ACL any more
                    // (`ai_acl` fails closed); drop them from the mirror too.
                    self.ai_rooms
                        .retain(|_, e| e.record.group_id.as_deref() != Some(id.as_str()));
                }
                self.stop_sessions(SessionScope::Room(&id));
            }
        }
    }
}

fn restore_room(r: &RoomRecord) -> Result<(Room, RoomAcl), RoomError> {
    let room = Room::restore(
        &r.room_id,
        &r.creator_device_id,
        &r.profile_id,
        RoomKind::parse(&r.kind)?,
        &r.name,
        r.strict,
    )?;
    let mut grants = Vec::new();
    for (device, perms) in &r.acl {
        let perms = perms
            .iter()
            .map(|p| RoomPermission::parse(p))
            .collect::<Result<Vec<_>, _>>()?;
        grants.push((device.as_str(), perms));
    }
    let acl = RoomAcl::restore(&r.room_id, grants.iter().map(|(d, p)| (*d, p.as_slice())))?;
    Ok((room, acl))
}

/// A room and its ACL as a store record (S5-2 writes them when a phone makes a room).
pub fn room_record(room: &Room, acl: &RoomAcl) -> RoomRecord {
    RoomRecord {
        room_id: room.id().to_owned(),
        profile_id: room.profile_id().to_owned(),
        kind: room.kind().as_str().to_owned(),
        creator_device_id: room.creator_device_id().to_owned(),
        name: room.name().to_owned(),
        strict: room.strict(),
        acl: acl
            .grants()
            .map(|(d, p)| {
                (
                    d.to_owned(),
                    p.iter().map(|x| x.as_str().to_owned()).collect(),
                )
            })
            .collect(),
        // SSH/DB rooms have no working folder; AI rooms (S6) set both.
        cwd_index: None,
        cwd_canonical: None,
        group_id: None,
        folder: None,
    }
}

fn new_key_id() -> Result<String, ChangeError> {
    let b = random_bytes::<16>().map_err(|_| ChangeError::Internal)?;
    Ok(format!("key-{}", hex(&b)))
}

impl Rooms {
    pub fn new(state: RoomsState) -> Self {
        Self {
            state: Mutex::new(state),
            changes: tokio::sync::Mutex::new(()),
            code_failures: Mutex::new(Default::default()),
        }
    }

    /// `None` if the mutex is poisoned: then nothing reads or changes the state any more.
    pub fn lock(&self) -> Option<MutexGuard<'_, RoomsState>> {
        self.state.lock().ok()
    }

    /// A device was revoked (in memory, right now). Its approval keys stop counting at once,
    /// its challenges are void and its sessions end. Never waits.
    pub(crate) fn device_cut(&self, device_id: &str) {
        let mut g = match self.state.lock() {
            Ok(g) => g,
            // Poisoned: verification refuses everything anyway (`lock` gives `None`).
            Err(p) => p.into_inner(),
        };
        g.records
            .approval_keys
            .retain(|_, k| k.device_id != device_id);
        g.stop_sessions(SessionScope::Device(device_id));
    }

    /// The bridge is shutting down: every remote session ends (`session.ended` `shutdown`).
    pub(crate) fn shutdown_sessions(&self) {
        let mut g = match self.state.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        // Checked by `room.connect` under this mutex: nothing starts after this.
        g.closed = true;
        g.challenges.invalidate_all();
        let rooms: Vec<String> = g.sessions.keys().cloned().collect();
        for room in rooms {
            if let Some(mut s) = g.sessions.remove(&room) {
                s.stop(bridge_rooms::lifecycle::EndReason::Shutdown);
            }
        }
    }

    /// Wrong approval-key codes: after [`MAX_CODE_FAILURES`] for one pending key, it can only be
    /// approved after a new enrollment from the phone (a new nonce, a new code).
    pub(crate) fn code_blocked(&self, device_id: &str, fingerprint: &str) -> bool {
        let g = self.code_failures.lock().unwrap_or_else(|p| p.into_inner());
        g.get(&format!("{device_id} {fingerprint}"))
            .is_some_and(|n| *n >= MAX_CODE_FAILURES)
    }

    pub(crate) fn code_failed(&self, device_id: &str, fingerprint: &str) {
        let mut g = self.code_failures.lock().unwrap_or_else(|p| p.into_inner());
        if g.len() >= MAX_APPROVAL_KEYS {
            g.clear();
        }
        *g.entry(format!("{device_id} {fingerprint}")).or_default() += 1;
    }

    /// A new enrollment (new code) or an approval: the count starts again.
    pub(crate) fn code_reset(&self, device_id: &str) {
        let prefix = format!("{device_id} ");
        self.code_failures
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|k, _| !k.starts_with(&prefix));
    }

    /// The emergency lock is on (right now): every challenge is void and every session ends.
    pub(crate) fn emergency_locked(&self) {
        let mut g = match self.state.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        g.stop_sessions(SessionScope::All);
    }

    /// Plan `request` against the current state. Call with [`Rooms::changes`] held.
    pub(crate) fn plan(
        &self,
        request: ChangeRequest,
        file: &FileInput,
        is_active_device: &dyn Fn(&str) -> bool,
    ) -> Result<Plan, ChangeError> {
        let mut g = self.lock().ok_or(ChangeError::Internal)?;
        g.purge_expired_pending(OffsetDateTime::now_utc());
        let plan = g.plan(request, file, is_active_device)?;
        // Rows no longer used go with this commit, first, so that a key enrolled again under the
        // same row id is put back by the plan's own ops.
        let mut ops: Vec<RoomsOp> = g
            .stale_approval_rows
            .iter()
            .map(|id| RoomsOp::Purge(RoomsKind::ApprovalKey, id.clone()))
            .collect();
        ops.extend(plan.ops);
        Ok(Plan { ops, ..plan })
    }

    /// Put a planned change in effect. Call with [`Rooms::changes`] held, after its write.
    pub(crate) fn apply(&self, plan: Plan, is_active_device: &dyn Fn(&str) -> bool) {
        let mut g = match self.state.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        g.apply(plan, is_active_device);
    }

    /// Plan an execution-profile change against the current state (S5a). Nothing changes.
    pub(crate) fn exec_plan(
        &self,
        change: &exec::ExecChange,
    ) -> Result<exec::ExecPlan, ChangeError> {
        let g = self.lock().ok_or(ChangeError::Internal)?;
        let in_use = |id: &str| g.id_in_use(id);
        g.exec.plan(change, &in_use)
    }

    /// The default agent metadata of the CLI profiles that have none (see
    /// `ExecBook::default_agent_changes`). Nothing changes.
    pub(crate) fn exec_default_agent_changes(&self) -> Vec<(String, exec::ExecChange)> {
        self.lock()
            .map(|g| g.exec.default_agent_changes())
            .unwrap_or_default()
    }

    /// Put a planned execution-profile change in effect. Call with [`Rooms::changes`] held,
    /// after its write. Its approval challenges are void, unless only the folder labels changed
    /// (they are outside the digest).
    pub(crate) fn exec_apply(&self, write: exec::ExecWrite) {
        let mut g = match self.state.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if write.changes_content() {
            g.challenges.invalidate_profile(write.profile_id());
        }
        g.exec.apply(write);
    }

    /// The spec of an execution profile that is not disabled.
    pub(crate) fn exec_spec(
        &self,
        id: &str,
    ) -> Option<bridge_rooms::exec_profile::ExecProfileSpec> {
        self.lock()?.exec.active_spec(id)
    }

    /// The spec and state of an execution profile that is not disabled (the vendor-update check,
    /// SEC-PROF-11).
    pub(crate) fn exec_spec_state(
        &self,
        id: &str,
    ) -> Option<(
        bridge_rooms::exec_profile::ExecProfileSpec,
        bridge_rooms::exec_profile::ExecProfileState,
    )> {
        let g = self.lock()?;
        let p = g.exec.registry().get(id)?;
        (*p.state() != bridge_rooms::exec_profile::ExecProfileState::Disabled)
            .then(|| (p.spec().clone(), p.state().clone()))
    }

    /// The IDs of the CLI execution profiles that are not disabled.
    pub(crate) fn exec_cli_ids(&self) -> Vec<String> {
        use bridge_rooms::exec_profile::{ExecClass, ExecProfileState};
        self.lock()
            .map(|g| {
                g.exec
                    .registry()
                    .iter()
                    .filter(|p| {
                        p.class() == ExecClass::Cli && *p.state() != ExecProfileState::Disabled
                    })
                    .map(|p| p.id().to_owned())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The digest of the content of an execution profile that is not disabled: what an identity
    /// check compares to know that the profile is still the one it looked at.
    pub(crate) fn exec_digest(&self, id: &str) -> Option<[u8; 32]> {
        let g = self.lock()?;
        let p = g.exec.registry().get(id)?;
        (*p.state() != bridge_rooms::exec_profile::ExecProfileState::Disabled).then(|| p.digest())
    }

    /// The identity check found `reasons`: the profile needs the PC again, in memory now, and its
    /// challenges are void. Returns what to save (see [`exec::ExecBook::mark_needs_reapproval`]).
    pub(crate) fn exec_mark(
        &self,
        id: &str,
        reasons: &[bridge_rooms::exec_profile::ReapprovalReason],
    ) -> Option<(
        [u8; 32],
        bridge_storage::exec_profiles::ExecStateRecord,
        Vec<String>,
    )> {
        let mut g = match self.state.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        g.challenges.invalidate_profile(id);
        g.exec.mark_needs_reapproval(id, reasons)
    }

    /// Remember a host key that a connection saw, for the owner's approval. Memory first; the
    /// caller saves it. `false`: the queue is full and it wasn't kept. `Ok(None)`: nothing to
    /// save (the endpoint has trusted keys, so a different key is a mismatch, never pending).
    fn note_pending(
        &self,
        host: &str,
        port: u16,
        key: &HostKey,
    ) -> Result<Option<HostKeyRecord>, ()> {
        let mut guard = self.lock().ok_or(())?;
        let g = &mut *guard;
        let host = host.to_ascii_lowercase();
        let r = &mut g.records.host_keys;
        if r.values()
            .any(|k| k.trusted && k.host == host && k.port == port)
        {
            return Ok(None);
        }
        let record = HostKeyRecord {
            host,
            port,
            algorithm: key.algorithm.clone(),
            fingerprint: key.fingerprint.clone(),
            trusted: false,
        };
        let id = record.row_id();
        let pending = r.values().filter(|k| !k.trusted).count();
        if pending >= MAX_PENDING_HOST_KEYS && !r.contains_key(&id) {
            return Err(());
        }
        if r.get(&id) == Some(&record) {
            return Ok(None);
        }
        // Rotation throttle: a server (or a man in the middle) that shows another key on every
        // connection does not replace the pending key more than once per `PENDING_ROTATION_HOLD`.
        let endpoint = (record.host.clone(), port);
        let now = std::time::Instant::now();
        if r.contains_key(&id)
            && g.pending_seen
                .get(&endpoint)
                .is_some_and(|t| now.duration_since(*t) < PENDING_ROTATION_HOLD)
        {
            return Err(());
        }
        if g.pending_seen.len() >= 4 * MAX_PENDING_HOST_KEYS {
            g.pending_seen
                .retain(|_, t| now.duration_since(*t) < PENDING_ROTATION_HOLD);
        }
        g.pending_seen.insert(endpoint, now);
        if r.insert(id.clone(), record.clone()).is_none() {
            g.unsaved_pending.insert(id.clone());
        }
        g.needs_save.insert(id);
        Ok(Some(record))
    }

    /// Pending host keys whose memory content is not on disk yet (for the coalesced saver).
    pub(crate) fn pending_to_save(&self) -> Vec<HostKeyRecord> {
        let Some(g) = self.lock() else {
            return Vec::new();
        };
        g.needs_save
            .iter()
            .filter_map(|id| g.records.host_keys.get(id))
            .filter(|k| !k.trusted)
            .cloned()
            .collect()
    }

    /// These pending rows are on disk now, with exactly this content.
    pub(crate) fn pending_saved(&self, saved: &[HostKeyRecord]) {
        let Some(mut guard) = self.lock() else {
            return;
        };
        let g = &mut *guard;
        for k in saved {
            let id = k.row_id();
            if g.records.host_keys.get(&id) == Some(k) {
                g.needs_save.remove(&id);
            }
            g.unsaved_pending.remove(&id);
        }
        g.needs_save
            .retain(|id| g.records.host_keys.get(id).is_some_and(|k| !k.trusted));
    }
}

/// The execution profiles as the AI rooms read them (S6b): one short read under the rooms mutex.
/// The AI rooms never call it with a lock of their own held, and nothing here calls them back.
impl ai::ProfileSource for Rooms {
    fn startable(&self, profile_id: &str) -> Result<ai::StartProfile, RoomError> {
        let g = self.lock().ok_or(RoomError::Internal)?;
        g.exec
            .registry()
            .startable(profile_id)
            .map(|p| ai::StartProfile {
                spec: p.spec().clone(),
                digest: p.digest(),
                content: p.content().clone(),
                // Unknown text (cannot happen: stored ones are checked): generic, the screen.
                adapter_kind: bridge_rooms::talk::AdapterKind::parse(&p.agent().adapter_kind)
                    .unwrap_or_default(),
            })
    }
}

/// Saves a pending host key that [`DaemonHostKeys`] noted. Implemented by the bridge, which owns
/// the store.
pub(crate) trait PendingSaver: Send + Sync {
    fn save_pending(&self, record: HostKeyRecord);
}

/// The persistent host-key trust store for `bridge-remote`'s SSH adapter (design §3.3, T36).
/// Fail-closed: a poisoned state is `Mismatch` and keeps nothing.
pub struct DaemonHostKeys {
    rooms: Arc<Rooms>,
    saver: Arc<dyn PendingSaver>,
}

impl DaemonHostKeys {
    pub(crate) fn new(rooms: Arc<Rooms>, saver: Arc<dyn PendingSaver>) -> Self {
        Self { rooms, saver }
    }
}

impl HostKeyStore for DaemonHostKeys {
    fn check(&self, host: &str, port: u16, key: &HostKey) -> HostKeyVerdict {
        let Some(g) = self.rooms.lock() else {
            return HostKeyVerdict::Mismatch;
        };
        let host = host.to_ascii_lowercase();
        let mut trusted = g
            .records
            .host_keys
            .values()
            .filter(|k| k.trusted && k.host == host && k.port == port)
            .peekable();
        if trusted.peek().is_none() {
            return HostKeyVerdict::Unknown;
        }
        if trusted.any(|k| k.algorithm == key.algorithm && k.fingerprint == key.fingerprint) {
            HostKeyVerdict::Trusted
        } else {
            HostKeyVerdict::Mismatch
        }
    }

    fn record_pending(&self, host: &str, port: u16, key: &HostKey) -> bool {
        match self.rooms.note_pending(host, port, key) {
            Ok(Some(record)) => {
                self.saver.save_pending(record);
                true
            }
            Ok(None) => true,
            Err(()) => false,
        }
    }

    fn trusted(&self, host: &str, port: u16) -> Vec<HostKey> {
        let Some(g) = self.rooms.lock() else {
            return Vec::new();
        };
        let host = host.to_ascii_lowercase();
        g.records
            .host_keys
            .values()
            .filter(|k| k.trusted && k.host == host && k.port == port)
            .map(|k| HostKey {
                algorithm: k.algorithm.clone(),
                fingerprint: k.fingerprint.clone(),
            })
            .collect()
    }
}
