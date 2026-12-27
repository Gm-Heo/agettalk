//! Schema, sealed rows, and the authenticated index over all of them.
//!
//! The file is an SQLCipher database (every page encrypted and authenticated). That alone does
//! not detect an older, still valid page or file being put back, so every `body` column also
//! holds a separately sealed record (see `seal.rs`) and each
//! commit also replaces the sealed `manifest` row, which holds
//! * `generation`: +1 per commit,
//! * `root`: a hash over every device/state row and the audit chain, and
//! * `prev_root`: the root of the previous generation.
//!
//! So adding, deleting, swapping or replaying single rows (for example putting back the
//! not-yet-revoked body of a revoked device) no longer matches `root`. Replacing the whole
//! database with an older copy is consistent in itself; the anchor file in `store.rs` catches
//! that.
//!
//! The next root is always computed from the verified in-memory index, never from rows read
//! back, so a file modified while the daemon runs is not blessed by the next commit.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

use bridge_security::registry::{CertGrace, DeviceRecord};
use bridge_security::rng::{b64std, b64std_decode, sha256};
use bridge_security::update::{UpdateState, Version};
use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use zeroize::{Zeroize, Zeroizing};

use crate::ai_group::{AgentIconRecord, AiGroupRecords, AiSettings, ParticipantRecord};
use crate::browser::{BrowserApprovalRecord, BrowserRecords, BrowserSiteRecord};
use crate::desktop_vm::DesktopVmSettings;
use crate::exec_profiles::{ExecProfileRecord, ExecProfiles};
use crate::history::{HistoryCheckpoint, HistoryCheckpointRow};
use crate::network::NetworkSettings;
use crate::orchestration::{
    AiFeatures, CliVerifiedVersionRecord, McpRegistrationRecord, McpSettings, OrchRecords,
    ScheduleRecord, StandingApprovalRecord,
};
use crate::retention::{LastSeen, Retention, last_seen_well_formed};
use crate::rooms::{
    ApprovalKeyRecord, HostKeyRecord, ProfileRecord, RoomRecord, RoomRowV3, RoomsRecords,
    SshKeyRecord,
};
use crate::seal::{KEY_LEN, SealError, Sealer};

pub(crate) type Hash = [u8; 32];

/// Audit entries kept; the oldest are pruned (inside the same authenticated commit).
pub(crate) const AUDIT_MAX_ROWS: usize = if cfg!(test) { 8 } else { 10_000 };

/// The newest audit entries a retention pass never deletes (H4, review B5), whatever the period:
/// a very short one cannot empty the log.
pub(crate) const AUDIT_KEEP_NEWEST: usize = if cfg!(test) { 3 } else { 200 };

/// When the [`AUDIT_KEEP_NEWEST`] floor, not the age, limits a retention pass, it deletes only
/// once it can delete this many: each pass that deletes writes a `retention_pruned` entry, which
/// must not replace the kept entries one by one, pass after pass.
pub(crate) const AUDIT_FLOOR_BATCH: usize = if cfg!(test) { 2 } else { 50 };

/// Tables added by one schema version, as `(name, exact SQL)`. Schema version = number of steps.
/// Upgrading runs the new step and re-seals every record under the new version, in one
/// transaction, because the version is part of each record's associated data. A step may add
/// no table and only change what the sealed records hold (see [`V2`]): the re-sealing writes
/// every record in the new form.
pub(crate) type Step = &'static [(&'static str, &'static str)];

pub(crate) const V1: Step = &[
    (
        "audit",
        "CREATE TABLE audit (seq INTEGER PRIMARY KEY NOT NULL, body BLOB NOT NULL)",
    ),
    (
        "device",
        "CREATE TABLE device (id TEXT PRIMARY KEY NOT NULL, body BLOB NOT NULL)",
    ),
    (
        "manifest",
        "CREATE TABLE manifest (id INTEGER PRIMARY KEY NOT NULL CHECK (id = 1), body BLOB NOT NULL)",
    ),
    (
        "state",
        "CREATE TABLE state (id TEXT PRIMARY KEY NOT NULL, body BLOB NOT NULL)",
    ),
];

/// Schema 2: every device record has `device_spki_fingerprint`, the fingerprint of the approved
/// device key, which may be `null` (admin-gui.md 3.3). It lives in the sealed record, like every
/// other field of it, so the root covers it: a plain SQL column would not be authenticated. No
/// table changes; the migration re-seals every record, and so writes the field as `null` for
/// every device that was registered before. A schema 1 build refuses a schema 2 store
/// (`Newer`) instead of reading the new field as damage.
pub(crate) const V2: Step = &[];

/// Schema 3: the SSH/DB room configuration (`rooms.rs`): connection profiles, SSH host keys,
/// encrypted SSH keys, approval keys and rooms, each as sealed records in a table of its own,
/// covered by the root like devices. No column is plain. The migration creates the tables and
/// re-seals every record; a schema 2 store has none of these records. A schema 2 build refuses a
/// schema 3 store (`Newer`).
pub(crate) const V3: Step = &[
    (
        "approval_key",
        "CREATE TABLE approval_key (id TEXT PRIMARY KEY NOT NULL, body BLOB NOT NULL)",
    ),
    (
        "host_key",
        "CREATE TABLE host_key (id TEXT PRIMARY KEY NOT NULL, body BLOB NOT NULL)",
    ),
    (
        "profile",
        "CREATE TABLE profile (id TEXT PRIMARY KEY NOT NULL, body BLOB NOT NULL)",
    ),
    (
        "room",
        "CREATE TABLE room (id TEXT PRIMARY KEY NOT NULL, body BLOB NOT NULL)",
    ),
    (
        "ssh_key",
        "CREATE TABLE ssh_key (id TEXT PRIMARY KEY NOT NULL, body BLOB NOT NULL)",
    ),
];

/// Schema 4: the network settings (`network.rs`) as one more required state record. No table
/// changes; the migration re-seals every record and writes the default settings (same-network
/// access off), so an upgraded store never opens to more than it did before. A schema 3 build
/// refuses a schema 4 store (`Newer`).
pub(crate) const V4: Step = &[];

/// Schema 5: AI CLI rooms (`ai-cli-rooms.md` §5.1). The execution profiles
/// (`exec_profiles.rs`), as sealed records in a table of their own, covered by the root like
/// connection profiles; and every room record has `cwd_index` and `cwd_canonical` (values for an
/// AI room, `null` for any other). The migration creates the table and re-seals every record, so
/// it writes both fields as `null` for every room made before. A schema 4 build refuses a
/// schema 5 store (`Newer`); this can't be undone, so a downgrade needs the release note.
///
/// Edited in place for the AI talk group (`ai-talk-group.md` §1, owner decision 2026-12-08: no
/// new version, no migration; a schema 5 store made before has neither table and is refused as
/// an unexpected schema): `ai_participant` (the invited agents) and `agent_icon` (custom agent
/// icons), sealed and covered by the root like every other table.
///
/// Edited in place again for the AI talk orchestration (`ai-talk-orchestration.md` §2.1, same
/// rule: no migration, a schema 5 store made before is refused): `schedule`,
/// `standing_approval`, `mcp_registration` and `cli_verified_version`
/// (`orchestration.rs`), plus the optional state rows `ai_features` and `mcp_settings`.
pub(crate) const V5: Step = &[
    (
        "agent_icon",
        "CREATE TABLE agent_icon (id TEXT PRIMARY KEY NOT NULL, body BLOB NOT NULL)",
    ),
    (
        "ai_participant",
        "CREATE TABLE ai_participant (id TEXT PRIMARY KEY NOT NULL, body BLOB NOT NULL)",
    ),
    (
        "cli_verified_version",
        "CREATE TABLE cli_verified_version (id TEXT PRIMARY KEY NOT NULL, body BLOB NOT NULL)",
    ),
    (
        "exec_profile",
        "CREATE TABLE exec_profile (id TEXT PRIMARY KEY NOT NULL, body BLOB NOT NULL)",
    ),
    (
        "mcp_registration",
        "CREATE TABLE mcp_registration (id TEXT PRIMARY KEY NOT NULL, body BLOB NOT NULL)",
    ),
    (
        "schedule",
        "CREATE TABLE schedule (id TEXT PRIMARY KEY NOT NULL, body BLOB NOT NULL)",
    ),
    (
        "standing_approval",
        "CREATE TABLE standing_approval (id TEXT PRIMARY KEY NOT NULL, body BLOB NOT NULL)",
    ),
];

/// Schema 6: the agent browser's saved logins (`browser.rs`, design `agent-browser.md` step 5):
/// `browser_site` and `browser_approval`, sealed and covered by the root like every other
/// table. A real migration (the owner's schema 5 stores keep their data): it creates the two
/// tables and re-seals every record under schema 6. A schema 5 build refuses a schema 6 store
/// (`Newer`); this can't be undone, so a downgrade needs the release note.
pub(crate) const V6: Step = &[
    (
        "browser_approval",
        "CREATE TABLE browser_approval (id TEXT PRIMARY KEY NOT NULL, body BLOB NOT NULL)",
    ),
    (
        "browser_site",
        "CREATE TABLE browser_site (id TEXT PRIMARY KEY NOT NULL, body BLOB NOT NULL)",
    ),
];

pub(crate) const SCHEMA: &[Step] = &[V1, V2, V3, V4, V5, V6];

/// The first schema version whose device records have `device_spki_fingerprint`.
const DEVICE_FINGERPRINT_SINCE: u32 = 2;
/// The first schema version with the room tables.
const ROOMS_SINCE: u32 = 3;
/// The first schema version with the network settings record.
const NETWORK_SINCE: u32 = 4;
/// The first schema version with execution profiles and AI rooms.
pub(crate) const AI_ROOMS_SINCE: u32 = 5;
/// The first schema version with the agent browser's saved logins.
pub(crate) const BROWSER_SINCE: u32 = 6;
/// The optional state row of the `history.db` checkpoint (schema 5).
const HISTORY_ROW: &str = "history";
/// Optional state rows of schema 5 (J1, H4): absent until first set, so older stores encode
/// exactly as before.
const LAST_SEEN_ROW: &str = "last_seen";
const RETENTION_ROW: &str = "retention";
/// Optional state row of schema 5: the owner's desktop VM setting (`desktop_vm`), absent while
/// it is the default (an hour), so older stores encode exactly as before.
const DESKTOP_VM_ROW: &str = "desktop_vm";
/// Optional state row of schema 5: a server key or Device CA change in progress.
const KEY_CHANGE_ROW: &str = "key_change";
/// Optional state row of schema 5: the AI group's root folder (`ai_group::AiSettings`). Never
/// removed once set.
const AI_SETTINGS_ROW: &str = "ai_settings";
/// Optional state rows of schema 5: the owner's feature switches and the MCP port
/// (`orchestration::{AiFeatures, McpSettings}`). Never removed once set.
const AI_FEATURES_ROW: &str = "ai_features";
const MCP_SETTINGS_ROW: &str = "mcp_settings";
/// Optional state row of schema 5: the lanes' remembered CLI conversations
/// (`ai_group::LaneSessionRecord`, by lane room id). Present means at least one entry; a store
/// without it encodes exactly as before.
const AI_LANE_SESSIONS_ROW: &str = "ai_lane_sessions";

#[derive(Debug, thiserror::Error)]
pub(crate) enum DbError {
    #[error("{0}")]
    Corrupt(String),
    #[error("schema version {found} is newer than the supported version {supported}")]
    Newer { found: u32, supported: u32 },
    #[error("database error: {0}")]
    Sqlite(rusqlite::Error),
    #[error("{0}")]
    Encode(&'static str),
    /// A counter has reached its largest value, so nothing can ever be written again.
    #[error("{0}")]
    Exhausted(&'static str),
    /// Applying the SQLCipher key failed. Carries nothing on purpose: the statement text holds
    /// the key, and a `rusqlite::Error` can contain that text (see [`key_error`]).
    #[error("the database key could not be applied")]
    KeyRejected,
}

impl From<rusqlite::Error> for DbError {
    fn from(e: rusqlite::Error) -> Self {
        match e.sqlite_error_code() {
            Some(ErrorCode::NotADatabase | ErrorCode::DatabaseCorrupt) => {
                Self::Corrupt(e.to_string())
            }
            _ => match e {
                rusqlite::Error::InvalidColumnType(..)
                | rusqlite::Error::QueryReturnedNoRows
                | rusqlite::Error::IntegralValueOutOfRange(..) => Self::Corrupt(e.to_string()),
                e => Self::Sqlite(e),
            },
        }
    }
}

impl From<SealError> for DbError {
    fn from(_: SealError) -> Self {
        Self::Encode("sealing failed")
    }
}

fn corrupt(what: impl Into<String>) -> DbError {
    DbError::Corrupt(what.into())
}

// ------------------------------------------------------------------ decoded state

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IdentityRow {
    pub bridge_id: String,
    /// SPKI fingerprints tie the separately protected key files to this database.
    pub server_spki: String,
    pub device_ca_spki: String,
    pub device_ca_cert: String,
}

/// A server key or Device CA change in progress (SEC-KEY-*, PROTOCOL.md §1.4). An optional state
/// row of schema 5: absent while nothing is in progress, so other stores encode as before. A
/// store that has it can't be opened by a build that does not know it (it is an unexpected
/// state record there): **a downgrade during a key change is refused, not guessed**.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KeyChange {
    /// The announced next server key, until the switch or a cancel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<NextKeyRow>,
    /// Key files that a committed change still has to write. The identity row already names the
    /// new keys; the files are replaced from these, and then this is cleared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged: Option<StagedKeys>,
}

impl KeyChange {
    pub fn is_empty(&self) -> bool {
        self.next.is_none() && self.staged.is_none()
    }

    fn well_formed(&self) -> bool {
        let key_ok = |k: &str| !k.is_empty() && k.len() <= 8192;
        self.next.as_ref().is_none_or(|n| {
            n.spki.starts_with("sha256:")
                && n.spki.len() <= 64
                && key_ok(&n.key)
                && n.until > n.prepared_at
                && n.acked.len() <= 4096
        }) && self.staged.as_ref().is_none_or(|s| {
            (s.server.is_some() || s.device_ca.is_some())
                && s.server.as_deref().is_none_or(key_ok)
                && s.device_ca.as_deref().is_none_or(key_ok)
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NextKeyRow {
    /// Its fingerprint (`sha256:` + base64url of the SHA-256 of its SPKI).
    pub spki: String,
    /// The key file's bytes (protected by the OS key store like `server-tls.key`), base64.
    pub key: String,
    /// Unix seconds.
    pub prepared_at: i64,
    /// Unix seconds: phones keep the next pin until then.
    pub until: i64,
    /// Devices that confirmed that they keep the next pin.
    #[serde(default)]
    pub acked: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StagedKeys {
    /// The new `server-tls.key` file, base64.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// The new `device-ca.key` file, base64.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_ca: Option<String>,
}

/// Everything persisted except the audit log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct State {
    pub identity: IdentityRow,
    pub devices: BTreeMap<String, DeviceRecord>,
    pub emergency_locked: bool,
    pub update: UpdateState,
    /// Empty before schema 3.
    pub rooms: RoomsRecords,
    /// The defaults before schema 4.
    pub network: NetworkSettings,
    /// Empty before schema 5.
    pub exec_profiles: ExecProfiles,
    /// The last saved `history.db` checkpoint (`ai-cli-rooms.md` §5.3). `None` before schema 5
    /// and until the first one is saved. An optional state row of schema 5.
    pub history: Option<HistoryCheckpoint>,
    /// The certificate from before a device's last renewal, while it is not confirmed
    /// (PROTOCOL.md §1.3). Stored inside that device's record. Only for devices in `devices`.
    pub cert_grace: BTreeMap<String, CertGrace>,
    /// When each device was last seen connected (J1). Empty before schema 5 and until the first
    /// save. An optional state row of schema 5.
    pub last_seen: LastSeen,
    /// The owner's retention periods (H4). The default before schema 5 and until first set. An
    /// optional state row of schema 5.
    pub retention: Retention,
    /// The owner's desktop VM setting. The default before schema 5 and until first set. An
    /// optional state row of schema 5.
    pub desktop_vm: DesktopVmSettings,
    /// A server key or Device CA change in progress (SEC-KEY-*). Empty when none.
    pub key_change: KeyChange,
    /// The AI group's participants, root folder and custom icons (schema 5). Empty until set.
    pub ai: AiGroupRecords,
    /// Schedules, standing approvals, MCP registrations, verified CLI versions, feature switches
    /// and MCP settings (schema 5). Empty until set.
    pub orch: OrchRecords,
    /// The agent browser's saved logins and remembered approvals (schema 6). Empty until set.
    pub browser: BrowserRecords,
}

/// A device record of schema 1, which has no key fingerprint.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceRowV1 {
    device_id: String,
    name: String,
    platform: String,
    cert_serial_hex: String,
    not_after: String,
    registered_at: String,
    revoked_at: Option<String>,
    permissions: Vec<String>,
}

/// A device record from schema 2 on: the same, and `device_spki_fingerprint`, which must be
/// there, as a string or `null` (unknown: registered before schema 2).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceRow {
    device_id: String,
    name: String,
    platform: String,
    cert_serial_hex: String,
    not_after: String,
    registered_at: String,
    revoked_at: Option<String>,
    permissions: Vec<String>,
    #[serde(deserialize_with = "present")]
    device_spki_fingerprint: Option<String>,
    /// The certificate from before the last renewal, while it is not confirmed (PROTOCOL.md
    /// §1.3, device certificate renewal, 2026-12-08). Written only when there is one, so every
    /// other record is the same bytes as before the field existed. A build without the field
    /// refuses a record that has it (fail closed: it can't tell which serials are valid).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cert_grace: Option<GraceRow>,
}

/// [`CertGrace`] in a device record.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GraceRow {
    serial_hex: String,
    not_after: String,
}

/// A serial as the device CA writes it: 1 to 64 lowercase hex digits, an even number.
fn serial_is_well_formed(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.len().is_multiple_of(2)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A nullable field that must be present: with `deserialize_with`, serde refuses a missing one
/// instead of reading it as `null`.
fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Option::deserialize(d)
}

/// `sha256:` and the 43 unpadded base64url characters of a SHA-256 digest.
fn fingerprint_is_well_formed(f: &str) -> bool {
    f.strip_prefix("sha256:").is_some_and(|d| {
        d.len() == 43
            && d.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

impl DeviceRow {
    #[cfg(test)]
    fn of(d: &DeviceRecord) -> Result<Self, DbError> {
        Self::with_grace(d, None)
    }

    fn with_grace(d: &DeviceRecord, grace: Option<&CertGrace>) -> Result<Self, DbError> {
        let cert_grace = match grace {
            Some(g)
                if serial_is_well_formed(&g.serial_hex) && g.serial_hex != d.cert_serial_hex =>
            {
                Some(GraceRow {
                    serial_hex: g.serial_hex.clone(),
                    not_after: fmt_time(g.not_after)?,
                })
            }
            Some(_) => return Err(DbError::Encode("a malformed grace certificate")),
            None => None,
        };
        Ok(DeviceRow {
            device_id: d.device_id.clone(),
            name: d.name.clone(),
            platform: d.platform.clone(),
            cert_serial_hex: d.cert_serial_hex.clone(),
            not_after: fmt_time(d.not_after)?,
            registered_at: fmt_time(d.registered_at)?,
            revoked_at: d.revoked_at.map(fmt_time).transpose()?,
            permissions: d.permissions.iter().cloned().collect(),
            device_spki_fingerprint: d.device_spki_fingerprint.clone(),
            cert_grace,
        })
    }

    /// Its form in a store of `version`. Schema 1 has no place for a fingerprint, so one that
    /// is known can't be written there (it would be lost without a word).
    fn encode(self, version: u32) -> Result<Zeroizing<Vec<u8>>, DbError> {
        if self
            .device_spki_fingerprint
            .as_deref()
            .is_some_and(|f| !fingerprint_is_well_formed(f))
        {
            return Err(DbError::Encode("a malformed device key fingerprint"));
        }
        if version >= DEVICE_FINGERPRINT_SINCE {
            return to_json(&self);
        }
        if self.device_spki_fingerprint.is_some() {
            return Err(DbError::Encode("a device key fingerprint needs schema 2"));
        }
        if self.cert_grace.is_some() {
            return Err(DbError::Encode("a grace certificate needs schema 2"));
        }
        to_json(&DeviceRowV1 {
            device_id: self.device_id,
            name: self.name,
            platform: self.platform,
            cert_serial_hex: self.cert_serial_hex,
            not_after: self.not_after,
            registered_at: self.registered_at,
            revoked_at: self.revoked_at,
            permissions: self.permissions,
        })
    }

    /// A record of a store of `version`, strictly in that version's form.
    fn decode(body: &[u8], version: u32) -> Result<Self, DbError> {
        if version >= DEVICE_FINGERPRINT_SINCE {
            let r: DeviceRow = from_json(body, "device")?;
            if r.device_spki_fingerprint
                .as_deref()
                .is_some_and(|f| !fingerprint_is_well_formed(f))
            {
                return Err(corrupt("a device record has a malformed key fingerprint"));
            }
            if r.cert_grace.as_ref().is_some_and(|g| {
                !serial_is_well_formed(&g.serial_hex) || g.serial_hex == r.cert_serial_hex
            }) {
                return Err(corrupt("a device record has a malformed grace certificate"));
            }
            return Ok(r);
        }
        let r: DeviceRowV1 = from_json(body, "device")?;
        Ok(DeviceRow {
            device_id: r.device_id,
            name: r.name,
            platform: r.platform,
            cert_serial_hex: r.cert_serial_hex,
            not_after: r.not_after,
            registered_at: r.registered_at,
            revoked_at: r.revoked_at,
            permissions: r.permissions,
            device_spki_fingerprint: None,
            cert_grace: None,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmergencyRow {
    locked: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateRow {
    installed: [u64; 3],
    highest_counter: u64,
    floor: [u64; 3],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestRow {
    generation: u64,
    root: Hash,
    prev_root: Hash,
    audit_first: u64,
    audit_len: u64,
    audit_base: Hash,
}

/// What happened. Never holds names, tokens, keys or message text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditEvent {
    PairApproved,
    PairRejected,
    DeviceRevoked,
    EmergencyLocked,
    EmergencyUnlocked,
    /// The PC owner changed the SSH/DB configuration (S5-2). `detail`: what kind of change.
    ConfigChanged,
    /// A phone made an SSH/DB room. `detail`: room and profile id.
    RoomCreated,
    /// A remote SSH/DB session was opened or failed to open. `detail`: room, outcome code.
    RemoteConnect,
    /// A remote command is about to run (written **before** it starts). `detail`: room,
    /// request id, kind, policy (`auto_readonly`/`approved`) and, for an allow-listed shell
    /// command, its name only. Never the command or SQL text, nor a digest of it.
    RemoteCommand,
    /// A remote request was refused (bad signature, wrong device, policy). `detail`: code, and
    /// how many more of the same kind from that device were left out since the last entry
    /// (`more=N`, at most one entry per device and kind every 10 s).
    RemoteDenied,
    /// An SSH/DB room was deleted, by its creator (`room.delete`) or on the PC. `detail`: room
    /// id, and `by=pc` for the PC. Written in the same commit as the removal.
    RoomDeleted,
    // AI CLI rooms (schema 5, `ai-cli-rooms.md` §5.1). Never a message, an output, a path, an
    // argument, an environment value, nor a digest of any of them: ids, codes and fixed words.
    /// The PC owner registered an execution profile. `detail`: profile id, class.
    ExecProfileCreated,
    /// The PC owner changed an execution profile. `detail`: profile id, and the confirmed
    /// loosening codes (`bridge_rooms::exec_profile::ExecLoosening::as_str`).
    ExecProfileUpdated,
    /// The PC owner approved an execution profile again. `detail`: profile id.
    ExecProfileApproved,
    /// The PC owner disabled an execution profile. `detail`: profile id.
    ExecProfileDisabled,
    /// The identity check before or after a start found a difference: the profile needs the PC
    /// again, and a started process was killed before any input. `detail`: profile id, room id
    /// if any, and the reason codes (`ReapprovalReason::as_str`).
    ExecIdentityMismatch,
    /// A phone made an AI room (written in the commit of the room record). `detail`: room id,
    /// profile id, `cwd=<index>`.
    AiRoomCreated,
    /// An AI room's process started. `detail`: room id, generation, `resume=0|1`.
    AiRoomStarted,
    /// An AI room's process ended. `detail`: room id, generation, reason code, exit code if any.
    AiRoomEnded,
    /// A device took the control lease of an AI room from another one. `detail`: room id and
    /// the previous holder's device id.
    LeaseTakeover,
    /// An answer to a CLI prompt of an AI room. `detail`: [`ai_approval_detail`] only.
    AiApproval,
    /// The conversation history of a room that no stored room record names any more was
    /// deleted (S8: only after the store was read in full, and after a grace period). `detail`:
    /// `room=<id>` only, never a path or any content.
    HistoryOrphanCleared,
    /// A device renewed its certificate over its authenticated connection (PROTOCOL.md §1.3).
    /// `detail`: `serial=<new serial hex> previous=<serial it connected with>`. Written in the
    /// commit that makes the new certificate valid.
    DeviceCertRenewed,
    /// A connection to the service port was refused before it was a paired device's (J2): a TLS
    /// handshake that failed, no or an unknown client certificate, a revoked device. `detail`:
    /// `reason=<code> source=<address> more=<N>`; at most one entry per reason and source every
    /// 10 minutes, `more` counting the ones left out. Never a token, a certificate or a name.
    ConnectionRefused,
    /// The PC owner cleared the conversation history of one AI room (H4). `detail`:
    /// `room=<id> by=pc`.
    HistoryCleared,
    /// The PC owner ended every AI CLI process at once (J4), apart from the emergency lock.
    /// `detail`: `count=<N> by=pc`.
    CliSessionsEnded,
    // Server key and Device CA changes (SEC-KEY-*, PROTOCOL.md §1.4). Fingerprints only, never
    // a key or a certificate.
    /// The server certificate was renewed with the same key. `detail`:
    /// `notAfter=<unix seconds> by=pc|auto`.
    ServerCertRenewed,
    /// The PC owner made a next server key, announced to phones from now on. `detail`:
    /// `next=<fingerprint> until=<unix seconds>`.
    ServerKeyPrepared,
    /// The announced next server key was dropped before the switch. `detail`:
    /// `next=<fingerprint>`.
    ServerKeyCancelled,
    /// The server switched to the announced key. `detail`:
    /// `previous=<fingerprint> new=<fingerprint> acked=<N>`.
    ServerKeyReplaced,
    /// The CA-lost procedure: a new Device CA and server key, every device revoked in the same
    /// commit (each with its own `device_revoked` entry). `detail`:
    /// `revoked=<N> server=<new fingerprint>`.
    DeviceCaReplaced,
    /// A retention pass deleted audit entries older than the owner's period (H4, review B5).
    /// Written in the same commit as the deletion. `detail`: `count=<N> cutoff=<unix seconds>`.
    RetentionPruned,
    // AI talk group (`ai-talk-group.md`). Ids, handles and fixed words only, never a path.
    /// An agent was invited to, removed from, enabled, disabled or manually limited in the AI
    /// group (design §1.3, `aiGroupParticipantChanged`). `detail`: e.g. `group=<id> profile=<id>
    /// change=invited|removed|enabled|disabled|limited|unlimited`.
    AiGroupParticipantChanged,
    /// The PC owner set the AI group's root folder (design §1.4). `detail`: `revision=<N>
    /// changed=0|1 by=pc`. Never the path.
    AiSettingsChanged,
    // MCP registration on the PC (P3g2, `admin/mcp_reg`). `key=value` details only (see
    // [`check_event_detail`]): ids, adapters, versions, revisions; never a path or a token.
    /// The owner's feature switches were set. `detail`: e.g. `revision=<N> on=<names>`.
    McpFeatureChanged,
    /// The MCP port was set. `detail`: e.g. `revision=<N> port=<N>`.
    McpSettingsChanged,
    /// A CLI version was marked verified or the mark was taken away. `detail`: e.g.
    /// `adapter=<id> version=<v> change=added|removed`.
    CliVerifiedChanged,
    /// An agent's MCP registration was written, replaced or removed. `detail`: e.g.
    /// `profile=<id> adapter=<id> change=...`.
    McpRegistrationChanged,
    /// An agent's static read-only token was issued or revoked (only its hash is stored).
    /// `detail`: e.g. `profile=<id> change=issued|revoked`.
    McpStaticTokenChanged,
    /// The PC owner paused, resumed or deleted an AI talk group schedule (P4e, PROTOCOL §13.6
    /// "admin side"). `detail`: `schedule=<id> change=paused|resumed|deleted by=pc`. Never the
    /// instruction. Also the Bridge binding a schedule to its agent profile's new digest after a
    /// vendor auto-approval (SEC-PROF-11): `schedule=<id> change=vendor_followed profile=<id>
    /// from=<hex> to=<hex> defFrom=<hex> defTo=<hex> by=bridge` (profile, then definition digests).
    ScheduleChanged,
    /// A phone attachment was written to a chat room's folder (design `attachments.md` §5.2).
    /// `detail`: `room=<id> kind=<kind> bytes=<N> sha256=<hex>`. Never a name or a path.
    AttachPlaced,
    /// The Bridge typed (or refused to type) a saved login into an agent's browser (design
    /// `agent-browser.md` step 5). `detail`: `site=<id> field=username|password agent=<id>
    /// scheme=<s> host=<h> port=<n> ok=1` or `... result=<code>`. Never a value.
    BrowserCredentialFill,
    /// A saved-login approval was granted on the phone, revoked, or a request refused.
    /// `detail`: `site=<id> agent=<id> approval=<id> scope=<s> change=granted|revoked|rejected
    /// by=phone|pc`.
    BrowserCredentialApproval,
    /// The owner took or gave back remote control of an agent browser from the phone (design
    /// `agent-browser.md` step 6, PROTOCOL §13.10). `detail`: `room=<id> agent=<id>
    /// change=started|ended [reason=<word>]`, the device's id. Never an input.
    BrowserRemoteControl,
}

/// Longest audit `detail` (printable ASCII only, see [`check_audit_detail`]).
pub const MAX_AUDIT_DETAIL: usize = 512;

/// A `detail` is short, printable ASCII: ids, codes and fixed words. Never free text.
pub fn check_audit_detail(detail: &str) -> bool {
    detail.len() <= MAX_AUDIT_DETAIL && detail.bytes().all(|b| (0x20..0x7f).contains(&b))
}

/// Longest value in [`ai_approval_detail`] and in the `key=value` details of the AI events.
const MAX_AI_APPROVAL_VALUE: usize = 128;
/// Longest key of a `key=value` detail.
const MAX_AI_DETAIL_KEY: usize = 32;

/// 1 to 128 of `A-Z a-z 0-9 . _ : -`: an id or a fixed word. No space, quote or path separator.
fn ai_detail_value_ok(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= MAX_AI_APPROVAL_VALUE
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// `[a-z][a-zA-Z0-9]{0,31}`.
fn ai_detail_key_ok(k: &str) -> bool {
    let b = k.as_bytes();
    (1..=MAX_AI_DETAIL_KEY).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter().all(u8::is_ascii_alphanumeric)
}

/// The `detail` of [`AuditEvent::AiApproval`]: `request=<requestId> option=<optionId>
/// result=<state>`. Each value is an id or a fixed word: 1 to 128 of `A-Z a-z 0-9 . _ : -`, so no
/// prompt text, typed text or output can get in, and no value can look like another key. `None`
/// for anything else; the caller must not write the entry with other text instead.
pub fn ai_approval_detail(request_id: &str, option: &str, result: &str) -> Option<String> {
    [request_id, option, result]
        .into_iter()
        .all(ai_detail_value_ok)
        .then(|| format!("request={request_id} option={option} result={result}"))
}

/// Whether `detail` is allowed for `event` when the store writes the entry. Only the AI events
/// (schema 5) are bound by a grammar; the earlier events are judged by [`check_audit_detail`]
/// alone.
///
/// * [`AuditEvent::AiApproval`]: exactly what [`ai_approval_detail`] makes, and nothing else.
///   No detail is refused.
/// * The other AI events: a list of `key=value` pairs separated by one space (a key is
///   `[a-z][a-zA-Z0-9]{0,31}`, a value 1 to 128 of `A-Z a-z 0-9 . _ : -`), so a command line, a
///   path, quoted or free text cannot be put in. A key may repeat (`reason=a reason=b`). No detail
///   is allowed.
pub fn check_event_detail(event: AuditEvent, detail: Option<&str>) -> bool {
    use AuditEvent::{
        AiApproval, AiGroupParticipantChanged, AiRoomCreated, AiRoomEnded, AiRoomStarted,
        AiSettingsChanged, CliSessionsEnded, CliVerifiedChanged, ConnectionRefused,
        DeviceCaReplaced, ExecIdentityMismatch, ExecProfileApproved, ExecProfileCreated,
        ExecProfileDisabled, ExecProfileUpdated, HistoryCleared, HistoryOrphanCleared,
        LeaseTakeover, McpFeatureChanged, McpRegistrationChanged, McpSettingsChanged,
        McpStaticTokenChanged, RetentionPruned, ScheduleChanged, ServerCertRenewed, AttachPlaced,
        ServerKeyCancelled, ServerKeyPrepared, ServerKeyReplaced, BrowserCredentialFill,
        BrowserCredentialApproval, BrowserRemoteControl,
    };
    match event {
        AiApproval => detail.is_some_and(|d| {
            let mut parts = d.split(' ');
            let mut value = |key: &str| {
                parts
                    .next()
                    .and_then(|p| p.strip_prefix(key))
                    .and_then(|p| p.strip_prefix('='))
                    .filter(|v| ai_detail_value_ok(v))
            };
            let (Some(_), Some(_), Some(_)) = (value("request"), value("option"), value("result"))
            else {
                return false;
            };
            parts.next().is_none()
        }),
        ExecProfileCreated
        | ExecProfileUpdated
        | ExecProfileApproved
        | ExecProfileDisabled
        | ExecIdentityMismatch
        | AiRoomCreated
        | AiRoomStarted
        | AiRoomEnded
        | LeaseTakeover
        | HistoryOrphanCleared
        | ConnectionRefused
        | HistoryCleared
        | CliSessionsEnded
        | ServerCertRenewed
        | ServerKeyPrepared
        | ServerKeyCancelled
        | ServerKeyReplaced
        | DeviceCaReplaced
        | RetentionPruned
        | AiGroupParticipantChanged
        | AiSettingsChanged
        | McpFeatureChanged
        | McpSettingsChanged
        | CliVerifiedChanged
        | McpRegistrationChanged
        | McpStaticTokenChanged
        | ScheduleChanged
        | AttachPlaced
        | BrowserCredentialFill
        | BrowserCredentialApproval
        | BrowserRemoteControl => detail.is_none_or(|d| {
            !d.is_empty()
                && d.split(' ').all(|pair| {
                    pair.split_once('=')
                        .is_some_and(|(k, v)| ai_detail_key_ok(k) && ai_detail_value_ok(v))
                })
        }),
        _ => true,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub at: OffsetDateTime,
    pub event: AuditEvent,
    pub device_id: Option<String>,
    /// Remote-room events only (S5-2). See [`AuditEvent`].
    pub detail: Option<String>,
}

/// An audit entry to write (S5-2). `detail` must pass [`check_audit_detail`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditNote {
    pub at: OffsetDateTime,
    pub event: AuditEvent,
    pub device_id: Option<String>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditRow {
    at: String,
    event: AuditEvent,
    device_id: Option<String>,
    /// Absent in every entry written before S5-2, and in the entries that have none, so those
    /// encode exactly as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
}

pub(crate) fn encode_audit(
    at: OffsetDateTime,
    event: AuditEvent,
    device_id: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>, DbError> {
    encode_audit_detail(at, event, device_id, None)
}

pub(crate) fn encode_audit_detail(
    at: OffsetDateTime,
    event: AuditEvent,
    device_id: Option<&str>,
    detail: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>, DbError> {
    if detail.is_some_and(|d| !check_audit_detail(d)) {
        return Err(DbError::Encode("audit detail is not short printable ASCII"));
    }
    to_json(&AuditRow {
        at: fmt_time(at)?,
        event,
        device_id: device_id.map(Into::into),
        detail: detail.map(Into::into),
    })
}

fn to_json<T: Serialize>(v: &T) -> Result<Zeroizing<Vec<u8>>, DbError> {
    serde_json::to_vec(v)
        .map(Zeroizing::new)
        .map_err(|_| DbError::Encode("record cannot be encoded"))
}

fn from_json<T: DeserializeOwned>(b: &[u8], what: &str) -> Result<T, DbError> {
    // The parser's message could quote decrypted content, so it is dropped.
    serde_json::from_slice(b).map_err(|_| corrupt(format!("unreadable {what} record")))
}

fn fmt_time(t: OffsetDateTime) -> Result<String, DbError> {
    t.format(&Rfc3339)
        .map_err(|_| DbError::Encode("timestamp cannot be encoded"))
}

fn parse_time(s: &str) -> Result<OffsetDateTime, DbError> {
    OffsetDateTime::parse(s, &Rfc3339).map_err(|_| corrupt("bad timestamp"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Table {
    Device,
    State,
    Profile,
    HostKey,
    SshKey,
    ApprovalKey,
    Room,
    ExecProfile,
    AiParticipant,
    AgentIcon,
    Schedule,
    StandingApproval,
    McpRegistration,
    CliVerifiedVersion,
    BrowserSite,
    BrowserApproval,
}

impl Table {
    const ALL: [Table; 16] = [
        Table::Device,
        Table::State,
        Table::Profile,
        Table::HostKey,
        Table::SshKey,
        Table::ApprovalKey,
        Table::Room,
        Table::ExecProfile,
        Table::AiParticipant,
        Table::AgentIcon,
        Table::Schedule,
        Table::StandingApproval,
        Table::McpRegistration,
        Table::CliVerifiedVersion,
        Table::BrowserSite,
        Table::BrowserApproval,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Device => "device",
            Self::State => "state",
            Self::Profile => "profile",
            Self::HostKey => "host_key",
            Self::SshKey => "ssh_key",
            Self::ApprovalKey => "approval_key",
            Self::Room => "room",
            Self::ExecProfile => "exec_profile",
            Self::AiParticipant => "ai_participant",
            Self::AgentIcon => "agent_icon",
            Self::Schedule => "schedule",
            Self::StandingApproval => "standing_approval",
            Self::McpRegistration => "mcp_registration",
            Self::CliVerifiedVersion => "cli_verified_version",
            Self::BrowserSite => "browser_site",
            Self::BrowserApproval => "browser_approval",
        }
    }

    /// The schema version that added the table.
    fn since(self) -> u32 {
        match self {
            Self::Device | Self::State => 1,
            Self::Profile | Self::HostKey | Self::SshKey | Self::ApprovalKey | Self::Room => {
                ROOMS_SINCE
            }
            Self::ExecProfile
            | Self::AiParticipant
            | Self::AgentIcon
            | Self::Schedule
            | Self::StandingApproval
            | Self::McpRegistration
            | Self::CliVerifiedVersion => AI_ROOMS_SINCE,
            Self::BrowserSite | Self::BrowserApproval => BROWSER_SINCE,
        }
    }

    /// Its tag in the root. Never reuse one.
    fn tag(self) -> u8 {
        match self {
            Self::Device => 1,
            Self::State => 2,
            Self::Profile => 3,
            Self::HostKey => 4,
            Self::SshKey => 5,
            Self::ApprovalKey => 6,
            Self::Room => 7,
            Self::ExecProfile => 8,
            Self::AiParticipant => 9,
            Self::AgentIcon => 10,
            Self::Schedule => 11,
            Self::StandingApproval => 12,
            Self::McpRegistration => 13,
            Self::CliVerifiedVersion => 14,
            Self::BrowserSite => 15,
            Self::BrowserApproval => 16,
        }
    }

    /// Records of these may be removed in a commit. Devices are revoked, never deleted, and every
    /// state row is required. Execution profiles are disabled, never deleted, so an id is never
    /// used again. Participants and icons go when they are removed or no longer used; drafts and
    /// ended schedules, used-up or revoked standing approvals, registrations and verified
    /// versions when they are removed.
    fn removable(self) -> bool {
        match self {
            Self::Device | Self::State | Self::ExecProfile => false,
            Self::Profile
            | Self::HostKey
            | Self::SshKey
            | Self::ApprovalKey
            | Self::Room
            | Self::AiParticipant
            | Self::AgentIcon
            | Self::Schedule
            | Self::StandingApproval
            | Self::McpRegistration
            | Self::CliVerifiedVersion
            | Self::BrowserSite
            | Self::BrowserApproval => true,
        }
    }

    /// The tables of a store of `version`.
    fn of_version(version: u32) -> impl Iterator<Item = Table> {
        Self::ALL.into_iter().filter(move |t| t.since() <= version)
    }
}

/// Encode one room record of schema 3 or later.
fn room_row<T: Serialize>(version: u32, v: &T) -> Result<Zeroizing<Vec<u8>>, DbError> {
    if version < ROOMS_SINCE {
        return Err(DbError::Encode("room records need schema 3"));
    }
    to_json(v)
}

/// Decode one room record and check that it is stored under the id its content gives.
fn room_record<T: DeserializeOwned>(
    body: &[u8],
    id: &str,
    what: &str,
    row_id: impl FnOnce(&T) -> String,
    well_formed: impl FnOnce(&T) -> bool,
) -> Result<T, DbError> {
    let r: T = from_json(body, what)?;
    room_record_checked(r, id, what, row_id, well_formed)
}

/// Check that a decoded record is stored under the id its content gives, and well formed.
fn room_record_checked<T>(
    r: T,
    id: &str,
    what: &str,
    row_id: impl FnOnce(&T) -> String,
    well_formed: impl FnOnce(&T) -> bool,
) -> Result<T, DbError> {
    if row_id(&r) != id {
        return Err(corrupt(format!(
            "a {what} record is stored under another id"
        )));
    }
    if !well_formed(&r) {
        return Err(corrupt(format!("a {what} record is malformed")));
    }
    Ok(r)
}

type PlainRows = BTreeMap<(Table, String), Zeroizing<Vec<u8>>>;

impl State {
    /// Every record, in the form of schema `version`.
    fn rows(&self, version: u32) -> Result<PlainRows, DbError> {
        let mut out = PlainRows::new();
        for (id, d) in &self.devices {
            let row = DeviceRow::with_grace(d, self.cert_grace.get(id))?.encode(version)?;
            out.insert((Table::Device, id.clone()), row);
        }
        let v = |v: Version| [v.0, v.1, v.2];
        let mut state = |name: &str, body| out.insert((Table::State, name.to_string()), body);
        state("identity", to_json(&self.identity)?);
        state(
            "emergency",
            to_json(&EmergencyRow {
                locked: self.emergency_locked,
            })?,
        );
        state(
            "update",
            to_json(&UpdateRow {
                installed: v(self.update.installed_version),
                highest_counter: self.update.highest_counter,
                floor: v(self.update.floor_version),
            })?,
        );
        if version >= NETWORK_SINCE {
            if !self.network.well_formed() {
                return Err(DbError::Encode("malformed network settings"));
            }
            state("network", to_json(&self.network)?);
        } else if self.network != NetworkSettings::default() {
            return Err(DbError::Encode("network settings need schema 4"));
        }
        if let Some(cp) = &self.history {
            if version < AI_ROOMS_SINCE {
                return Err(DbError::Encode("a history checkpoint needs schema 5"));
            }
            state(HISTORY_ROW, to_json(&HistoryCheckpointRow::of(cp))?);
        }
        if !self.last_seen.is_empty() {
            if version < AI_ROOMS_SINCE {
                return Err(DbError::Encode("last-seen times need schema 5"));
            }
            if !last_seen_well_formed(&self.last_seen) {
                return Err(DbError::Encode("malformed last-seen times"));
            }
            state(LAST_SEEN_ROW, to_json(&self.last_seen)?);
        }
        if !self.retention.is_default() {
            if version < AI_ROOMS_SINCE {
                return Err(DbError::Encode("retention settings need schema 5"));
            }
            if !self.retention.well_formed() {
                return Err(DbError::Encode("malformed retention settings"));
            }
            state(RETENTION_ROW, to_json(&self.retention)?);
        }
        if !self.desktop_vm.is_default() {
            if version < AI_ROOMS_SINCE {
                return Err(DbError::Encode("the desktop VM setting needs schema 5"));
            }
            if !self.desktop_vm.well_formed() {
                return Err(DbError::Encode("malformed desktop VM setting"));
            }
            state(DESKTOP_VM_ROW, to_json(&self.desktop_vm)?);
        }
        if !self.key_change.is_empty() {
            if version < AI_ROOMS_SINCE {
                return Err(DbError::Encode("a key change needs schema 5"));
            }
            if !self.key_change.well_formed() {
                return Err(DbError::Encode("malformed key change"));
            }
            state(KEY_CHANGE_ROW, to_json(&self.key_change)?);
        }
        let r = &self.rooms;
        for (id, p) in &r.profiles {
            out.insert((Table::Profile, id.clone()), room_row(version, p)?);
        }
        for (id, k) in &r.host_keys {
            out.insert((Table::HostKey, id.clone()), room_row(version, k)?);
        }
        for (id, k) in &r.ssh_keys {
            out.insert((Table::SshKey, id.clone()), room_row(version, k)?);
        }
        for (id, k) in &r.approval_keys {
            out.insert((Table::ApprovalKey, id.clone()), room_row(version, k)?);
        }
        for (id, room) in &r.rooms {
            let body = if version >= AI_ROOMS_SINCE {
                room_row(version, room)?
            } else {
                // A schema 3/4 store has no place for an AI room: refused, never dropped.
                let old = room
                    .before_ai()
                    .ok_or(DbError::Encode("an AI room needs schema 5"))?;
                room_row(version, &old)?
            };
            out.insert((Table::Room, id.clone()), body);
        }
        if version >= AI_ROOMS_SINCE {
            for (id, p) in &self.exec_profiles {
                out.insert((Table::ExecProfile, id.clone()), to_json(p)?);
            }
        } else if !self.exec_profiles.is_empty() {
            return Err(DbError::Encode("execution profiles need schema 5"));
        }
        if version >= AI_ROOMS_SINCE {
            if let Some(s) = &self.ai.settings {
                if !s.well_formed() {
                    return Err(DbError::Encode("malformed AI settings"));
                }
                out.insert((Table::State, AI_SETTINGS_ROW.to_string()), to_json(s)?);
            }
            for (id, p) in &self.ai.participants {
                out.insert((Table::AiParticipant, id.clone()), to_json(p)?);
            }
            for (id, i) in &self.ai.icons {
                out.insert((Table::AgentIcon, id.clone()), to_json(i)?);
            }
            if !self.ai.lane_sessions.is_empty() {
                if !crate::ai_group::lane_sessions_well_formed(&self.ai.lane_sessions) {
                    return Err(DbError::Encode("malformed AI lane sessions"));
                }
                out.insert(
                    (Table::State, AI_LANE_SESSIONS_ROW.to_string()),
                    to_json(&self.ai.lane_sessions)?,
                );
            }
        } else if !self.ai.is_empty() {
            return Err(DbError::Encode("AI group records need schema 5"));
        }
        let o = &self.orch;
        if version >= AI_ROOMS_SINCE {
            if let Some(f) = &o.features {
                if !f.well_formed() {
                    return Err(DbError::Encode("malformed AI feature switches"));
                }
                out.insert((Table::State, AI_FEATURES_ROW.to_string()), to_json(f)?);
            }
            if let Some(m) = &o.mcp {
                if !m.well_formed() {
                    return Err(DbError::Encode("malformed MCP settings"));
                }
                out.insert((Table::State, MCP_SETTINGS_ROW.to_string()), to_json(m)?);
            }
            for (id, r) in &o.schedules {
                out.insert((Table::Schedule, id.clone()), to_json(r)?);
            }
            for (id, r) in &o.standing {
                out.insert((Table::StandingApproval, id.clone()), to_json(r)?);
            }
            for (id, r) in &o.registrations {
                out.insert((Table::McpRegistration, id.clone()), to_json(r)?);
            }
            for (id, r) in &o.verified {
                out.insert((Table::CliVerifiedVersion, id.clone()), to_json(r)?);
            }
        } else if !o.is_empty() {
            return Err(DbError::Encode("orchestration records need schema 5"));
        }
        let b = &self.browser;
        if version >= BROWSER_SINCE {
            // Writes were checked with the stricter rule (`store/browser.rs`).
            crate::browser::check(b, true).map_err(DbError::Encode)?;
            for (id, r) in &b.sites {
                out.insert((Table::BrowserSite, id.clone()), to_json(r)?);
            }
            for (id, r) in &b.approvals {
                out.insert((Table::BrowserApproval, id.clone()), to_json(r)?);
            }
        } else if !b.is_empty() {
            return Err(DbError::Encode("browser records need schema 6"));
        }
        Ok(out)
    }

    /// Every state row is required and nothing else is allowed, so a missing emergency row can
    /// never be read as "not locked".
    fn from_rows(mut rows: PlainRows, version: u32) -> Result<Self, DbError> {
        let mut take = |name: &str| {
            rows.remove(&(Table::State, name.to_string()))
                .ok_or_else(|| corrupt(format!("{name} record is missing")))
        };
        let identity: IdentityRow = from_json(&take("identity")?, "identity")?;
        let emergency: EmergencyRow = from_json(&take("emergency")?, "emergency")?;
        let update: UpdateRow = from_json(&take("update")?, "update")?;
        // Fail closed: a record that can't be read refuses the start; it is never read as "off".
        let network = if version >= NETWORK_SINCE {
            let n: NetworkSettings = from_json(&take("network")?, "network")?;
            if !n.well_formed() {
                return Err(corrupt("the network settings record is malformed"));
            }
            n
        } else {
            NetworkSettings::default()
        };
        // Optional, and only from schema 5 on: in an older store this row is an unexpected state
        // record below.
        let history = if version >= AI_ROOMS_SINCE {
            rows.remove(&(Table::State, HISTORY_ROW.to_string()))
                .map(|body| {
                    let row: HistoryCheckpointRow = from_json(&body, "history checkpoint")?;
                    row.checkpoint()
                        .ok_or_else(|| corrupt("the history checkpoint record is malformed"))
                })
                .transpose()?
        } else {
            None
        };
        // Optional rows of schema 5, like the history checkpoint (J1, H4). Present means set:
        // an empty or default one is damage, never read as "nothing".
        let (last_seen, retention) = if version >= AI_ROOMS_SINCE {
            let last_seen = rows
                .remove(&(Table::State, LAST_SEEN_ROW.to_string()))
                .map(|body| {
                    let seen: LastSeen = from_json(&body, "last-seen")?;
                    if seen.is_empty() || !last_seen_well_formed(&seen) {
                        return Err(corrupt("the last-seen record is malformed"));
                    }
                    Ok(seen)
                })
                .transpose()?
                .unwrap_or_default();
            let retention = rows
                .remove(&(Table::State, RETENTION_ROW.to_string()))
                .map(|body| {
                    let r: Retention = from_json(&body, "retention")?;
                    if r.is_default() || !r.well_formed() {
                        return Err(corrupt("the retention record is malformed"));
                    }
                    Ok(r)
                })
                .transpose()?
                .unwrap_or_default();
            (last_seen, retention)
        } else {
            (LastSeen::new(), Retention::default())
        };
        // Optional row of schema 5, like the retention row: present means set, so a default one
        // is damage.
        let desktop_vm = if version >= AI_ROOMS_SINCE {
            rows.remove(&(Table::State, DESKTOP_VM_ROW.to_string()))
                .map(|body| {
                    let d: DesktopVmSettings = from_json(&body, "desktop VM")?;
                    if d.is_default() || !d.well_formed() {
                        return Err(corrupt("the desktop VM record is malformed"));
                    }
                    Ok(d)
                })
                .transpose()?
                .unwrap_or_default()
        } else {
            DesktopVmSettings::default()
        };
        // Optional row of schema 5 (SEC-KEY-*). Present means a change is in progress: an empty
        // one is damage.
        let key_change = if version >= AI_ROOMS_SINCE {
            rows.remove(&(Table::State, KEY_CHANGE_ROW.to_string()))
                .map(|body| {
                    let k: KeyChange = from_json(&body, "key change")?;
                    if k.is_empty() || !k.well_formed() {
                        return Err(corrupt("the key change record is malformed"));
                    }
                    Ok(k)
                })
                .transpose()?
                .unwrap_or_default()
        } else {
            KeyChange::default()
        };
        // Optional row of schema 5 (the AI group's root folder). Present means set.
        let ai_settings = if version >= AI_ROOMS_SINCE {
            rows.remove(&(Table::State, AI_SETTINGS_ROW.to_string()))
                .map(|body| {
                    let s: AiSettings = from_json(&body, "AI settings")?;
                    if !s.well_formed() {
                        return Err(corrupt("the AI settings record is malformed"));
                    }
                    Ok(s)
                })
                .transpose()?
        } else {
            None
        };
        // Optional row of schema 5 (the lanes' CLI conversations). Present means non-empty.
        let lane_sessions = if version >= AI_ROOMS_SINCE {
            rows.remove(&(Table::State, AI_LANE_SESSIONS_ROW.to_string()))
                .map(|body| {
                    let s: crate::ai_group::LaneSessions = from_json(&body, "AI lane sessions")?;
                    if !crate::ai_group::lane_sessions_well_formed(&s) {
                        return Err(corrupt("the AI lane sessions record is malformed"));
                    }
                    Ok(s)
                })
                .transpose()?
                .unwrap_or_default()
        } else {
            Default::default()
        };
        let mut ai = AiGroupRecords {
            settings: ai_settings,
            lane_sessions,
            ..AiGroupRecords::default()
        };
        // Optional rows of schema 5 (the owner's feature switches, the MCP port). Present means
        // set.
        let (features, mcp) = if version >= AI_ROOMS_SINCE {
            let features = rows
                .remove(&(Table::State, AI_FEATURES_ROW.to_string()))
                .map(|body| {
                    let f: AiFeatures = from_json(&body, "AI feature switches")?;
                    if !f.well_formed() {
                        return Err(corrupt("the AI feature switch record is malformed"));
                    }
                    Ok(f)
                })
                .transpose()?;
            let mcp = rows
                .remove(&(Table::State, MCP_SETTINGS_ROW.to_string()))
                .map(|body| {
                    let m: McpSettings = from_json(&body, "MCP settings")?;
                    if !m.well_formed() {
                        return Err(corrupt("the MCP settings record is malformed"));
                    }
                    Ok(m)
                })
                .transpose()?;
            (features, mcp)
        } else {
            (None, None)
        };
        let mut orch = OrchRecords {
            features,
            mcp,
            ..OrchRecords::default()
        };
        let mut devices = BTreeMap::new();
        let mut cert_grace = BTreeMap::new();
        let mut rooms = RoomsRecords::default();
        let mut exec_profiles = ExecProfiles::new();
        let mut browser = BrowserRecords::default();
        for ((table, id), body) in rows {
            match table {
                Table::Device => {}
                Table::State => return Err(corrupt("unexpected state record")),
                // `load` reads these tables only from schema 3 on.
                Table::Profile => {
                    let r = room_record(&body, &id, "profile", ProfileRecord::row_id, |r| {
                        r.well_formed()
                    })?;
                    rooms.profiles.insert(id, r);
                    continue;
                }
                Table::HostKey => {
                    let r = room_record(&body, &id, "host key", HostKeyRecord::row_id, |r| {
                        r.well_formed()
                    })?;
                    rooms.host_keys.insert(id, r);
                    continue;
                }
                Table::SshKey => {
                    let r = room_record(&body, &id, "SSH key", SshKeyRecord::row_id, |r| {
                        r.well_formed()
                    })?;
                    rooms.ssh_keys.insert(id, r);
                    continue;
                }
                Table::ApprovalKey => {
                    let r =
                        room_record(&body, &id, "approval key", ApprovalKeyRecord::row_id, |r| {
                            r.well_formed()
                        })?;
                    rooms.approval_keys.insert(id, r);
                    continue;
                }
                Table::Room => {
                    // Strictly in the form of the store's schema: a schema 5 record must have
                    // both AI room fields, an older one must have neither.
                    let r = if version >= AI_ROOMS_SINCE {
                        room_record(&body, &id, "room", RoomRecord::row_id, |r| r.well_formed())?
                    } else {
                        let old: RoomRowV3 = from_json(&body, "room")?;
                        let r = old.into_record();
                        room_record_checked(r, &id, "room", RoomRecord::row_id, |r| {
                            r.well_formed()
                        })?
                    };
                    rooms.rooms.insert(id, r);
                    continue;
                }
                // `load` reads this table only from schema 5 on.
                Table::ExecProfile => {
                    let r = room_record(
                        &body,
                        &id,
                        "execution profile",
                        ExecProfileRecord::row_id,
                        |r| r.well_formed(),
                    )?;
                    exec_profiles.insert(id, r);
                    continue;
                }
                // `load` reads these tables only from schema 5 on.
                Table::AiParticipant => {
                    let r = room_record(
                        &body,
                        &id,
                        "AI participant",
                        ParticipantRecord::row_id,
                        |r| r.well_formed(),
                    )?;
                    ai.participants.insert(id, r);
                    continue;
                }
                Table::AgentIcon => {
                    let r = room_record(&body, &id, "agent icon", AgentIconRecord::row_id, |r| {
                        r.well_formed()
                    })?;
                    ai.icons.insert(id, r);
                    continue;
                }
                // `load` reads these tables only from schema 5 on.
                Table::Schedule => {
                    let r = room_record(&body, &id, "schedule", ScheduleRecord::row_id, |r| {
                        r.well_formed()
                    })?;
                    orch.schedules.insert(id, r);
                    continue;
                }
                Table::StandingApproval => {
                    let r = room_record(
                        &body,
                        &id,
                        "standing approval",
                        StandingApprovalRecord::row_id,
                        |r| r.well_formed(),
                    )?;
                    orch.standing.insert(id, r);
                    continue;
                }
                Table::McpRegistration => {
                    let r = room_record(
                        &body,
                        &id,
                        "MCP registration",
                        McpRegistrationRecord::row_id,
                        |r| r.well_formed(),
                    )?;
                    orch.registrations.insert(id, r);
                    continue;
                }
                Table::CliVerifiedVersion => {
                    let r = room_record(
                        &body,
                        &id,
                        "verified CLI version",
                        CliVerifiedVersionRecord::row_id,
                        |r| r.well_formed(),
                    )?;
                    orch.verified.insert(id, r);
                    continue;
                }
                // `load` reads these tables only from schema 6 on. The rules across them are
                // checked below; the shape there too (with the loading text rule).
                Table::BrowserSite => {
                    let r: BrowserSiteRecord = from_json(&body, "browser site")?;
                    browser.sites.insert(id, r);
                    continue;
                }
                Table::BrowserApproval => {
                    let r: BrowserApprovalRecord = from_json(&body, "browser approval")?;
                    browser.approvals.insert(id, r);
                    continue;
                }
            }
            let r = DeviceRow::decode(&body, version)?;
            if r.device_id != id {
                return Err(corrupt("device record stored under another id"));
            }
            if let Some(g) = &r.cert_grace {
                cert_grace.insert(
                    id.clone(),
                    CertGrace {
                        serial_hex: g.serial_hex.clone(),
                        not_after: parse_time(&g.not_after)?,
                    },
                );
            }
            devices.insert(
                id,
                DeviceRecord {
                    device_id: r.device_id,
                    name: r.name,
                    platform: r.platform,
                    cert_serial_hex: r.cert_serial_hex,
                    not_after: parse_time(&r.not_after)?,
                    registered_at: parse_time(&r.registered_at)?,
                    revoked_at: r.revoked_at.as_deref().map(parse_time).transpose()?,
                    permissions: r.permissions.into_iter().collect(),
                    device_spki_fingerprint: r.device_spki_fingerprint,
                },
            );
        }
        // One id names one kind of profile: a room's `profile_id` must never be able to mean both.
        if exec_profiles
            .keys()
            .any(|id| rooms.profiles.contains_key(id))
        {
            return Err(corrupt(
                "a profile id is both an execution profile and a connection profile",
            ));
        }
        let v = |v: [u64; 3]| Version(v[0], v[1], v[2]);
        let state = Self {
            identity,
            devices,
            emergency_locked: emergency.locked,
            update: UpdateState {
                installed_version: v(update.installed),
                highest_counter: update.highest_counter,
                floor_version: v(update.floor),
            },
            rooms,
            network,
            exec_profiles,
            history,
            cert_grace,
            last_seen,
            retention,
            desktop_vm,
            key_change,
            ai,
            orch,
            browser,
        };
        crate::browser::check(&state.browser, true)
            .map_err(|e| corrupt(format!("browser records: {e}")))?;
        // The rules across the AI group's records hold in every commit (`ai_group::settle`), so a
        // store where they don't was changed by something else.
        crate::ai_group::check(&state).map_err(|e| corrupt(format!("AI group records: {e}")))?;
        // The same for the orchestration records (`orchestration::check`).
        crate::orchestration::check(&state)
            .map_err(|e| corrupt(format!("orchestration records: {e}")))?;
        Ok(state)
    }
}

pub(crate) fn identity_cert(row: &IdentityRow) -> Result<Vec<u8>, DbError> {
    b64std_decode(&row.device_ca_cert).ok_or_else(|| corrupt("device CA certificate unreadable"))
}

pub(crate) fn encode_cert(der: &[u8]) -> String {
    b64std(der)
}

// ------------------------------------------------------------------ authenticated index

/// Hashes of every sealed row. `root()` commits to all of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Index {
    pub generation: u64,
    pub prev_root: Hash,
    rows: BTreeMap<(Table, String), Hash>,
    /// Sequence number of the oldest retained audit entry.
    audit_first: u64,
    /// Chain value just before the oldest retained entry.
    audit_base: Hash,
    /// One chain value per retained entry.
    audit_chain: VecDeque<Hash>,
}

impl Index {
    /// The index before the very first commit.
    fn empty() -> Self {
        Self {
            generation: 0,
            prev_root: [0; 32],
            rows: BTreeMap::new(),
            audit_first: 1,
            audit_base: [0; 32],
            audit_chain: VecDeque::new(),
        }
    }

    fn audit_head(&self) -> Hash {
        self.audit_chain.back().copied().unwrap_or(self.audit_base)
    }

    fn push_audit(&mut self, sealed: &[u8]) {
        let seq = self.audit_first + self.audit_chain.len() as u64;
        let mut b = b"agettalk-audit-v1\0".to_vec();
        b.extend_from_slice(&self.audit_head());
        b.extend_from_slice(&seq.to_be_bytes());
        b.extend_from_slice(&sha256(sealed));
        self.audit_chain.push_back(sha256(&b));
    }

    pub fn root(&self) -> Hash {
        let mut b = b"agettalk-root-v1\0".to_vec();
        b.extend_from_slice(&self.generation.to_be_bytes());
        b.extend_from_slice(&self.prev_root);
        b.extend_from_slice(&(self.rows.len() as u64).to_be_bytes());
        for ((table, key), digest) in &self.rows {
            b.push(table.tag());
            b.extend_from_slice(&(key.len() as u64).to_be_bytes());
            b.extend_from_slice(key.as_bytes());
            b.extend_from_slice(digest);
        }
        b.extend_from_slice(&self.audit_first.to_be_bytes());
        b.extend_from_slice(&(self.audit_chain.len() as u64).to_be_bytes());
        b.extend_from_slice(&self.audit_base);
        b.extend_from_slice(&self.audit_head());
        sha256(&b)
    }
}

/// Decoded state plus the index that authenticates it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Snapshot {
    pub state: State,
    pub index: Index,
}

/// A fully sealed commit, ready to be written.
pub(crate) struct Change {
    rows: Vec<(Table, String, Vec<u8>)>,
    /// Rows to delete, only ever of [`Table::removable`] tables.
    deletes: Vec<(Table, String)>,
    audit: Vec<(u64, Vec<u8>)>,
    audit_first: u64,
    manifest: Vec<u8>,
}

/// Seal the difference between `old` and `next` (plus new audit entries) as one new generation on
/// top of `base`. Nothing is written yet.
#[allow(clippy::too_many_arguments)] // one commit's inputs; split, they could disagree
fn prepare(
    sealer: &Sealer,
    version: u32,
    base: Index,
    prev_root: Hash,
    old: &PlainRows,
    next: State,
    audit: &[Zeroizing<Vec<u8>>],
    prune: usize,
) -> Result<(Snapshot, Change), DbError> {
    let mut index = base;
    index.generation = index
        .generation
        .checked_add(1)
        .ok_or(DbError::Exhausted("generation overflow"))?;
    index.prev_root = prev_root;
    let new_rows = next.rows(version)?;
    let mut deletes = Vec::new();
    for (table, key) in old.keys() {
        if new_rows.contains_key(&(*table, key.clone())) {
            continue;
        }
        // Devices are revoked, never deleted, and every state row is required, except exactly
        // four optional ones: the key change row, which goes away once the change is over
        // (cancelled, switched, finished), the retention row, which goes away when the
        // owner sets the periods back to the default (no age limit), the desktop VM row, which
        // goes away when the owner sets the default time again (an hour), and the lanes'
        // sessions row, which goes away with its last entry (its lanes gone). No other row.
        let optional_over = *table == Table::State
            && (key == KEY_CHANGE_ROW
                || key == RETENTION_ROW
                || key == DESKTOP_VM_ROW
                || key == AI_LANE_SESSIONS_ROW);
        if !table.removable() && !optional_over {
            return Err(DbError::Encode("records must not be removed"));
        }
        index.rows.remove(&(*table, key.clone()));
        deletes.push((*table, key.clone()));
    }
    let mut rows = Vec::new();
    for ((table, key), plain) in new_rows {
        if old.get(&(table, key.clone())).is_some_and(|o| *o == plain) {
            continue;
        }
        let body = sealer.seal(version, table.name(), &key, &plain)?;
        index.rows.insert((table, key.clone()), sha256(&body));
        rows.push((table, key, body));
    }
    let mut audit_rows = Vec::new();
    for plain in audit {
        let seq = index.audit_first + index.audit_chain.len() as u64;
        let body = sealer.seal(version, "audit", &seq.to_string(), plain)?;
        index.push_audit(&body);
        audit_rows.push((seq, body));
    }
    // The owner's retention period (H4) first: the oldest `prune` entries that were there
    // before this commit (never one that it adds, nor one of the newest `AUDIT_KEEP_NEWEST`),
    // then the row limit.
    let before = index.audit_chain.len() - audit_rows.len();
    for _ in 0..prune.min(before.saturating_sub(AUDIT_KEEP_NEWEST)) {
        if let Some(v) = index.audit_chain.pop_front() {
            index.audit_base = v;
            index.audit_first += 1;
        }
    }
    while index.audit_chain.len() > AUDIT_MAX_ROWS
        && let Some(v) = index.audit_chain.pop_front()
    {
        index.audit_base = v;
        index.audit_first += 1;
    }
    let manifest = to_json(&ManifestRow {
        generation: index.generation,
        root: index.root(),
        prev_root: index.prev_root,
        audit_first: index.audit_first,
        audit_len: index.audit_chain.len() as u64,
        audit_base: index.audit_base,
    })?;
    let change = Change {
        rows,
        deletes,
        audit: audit_rows,
        audit_first: index.audit_first,
        manifest: sealer.seal(version, "manifest", "1", &manifest)?,
    };
    Ok((Snapshot { state: next, index }, change))
}

#[cfg(all(test, windows))]
pub(crate) fn prepare_next(
    sealer: &Sealer,
    version: u32,
    current: &Snapshot,
    next: State,
    audit: &[Zeroizing<Vec<u8>>],
) -> Result<(Snapshot, Change), DbError> {
    prepare_pruned(sealer, version, current, next, audit, 0)
}

/// `prepare_next`, and the oldest `prune` audit entries of `current` go too (H4).
pub(crate) fn prepare_pruned(
    sealer: &Sealer,
    version: u32,
    current: &Snapshot,
    next: State,
    audit: &[Zeroizing<Vec<u8>>],
    prune: usize,
) -> Result<(Snapshot, Change), DbError> {
    prepare(
        sealer,
        version,
        current.index.clone(),
        current.index.root(),
        &current.state.rows(version)?,
        next,
        audit,
        prune,
    )
}

fn seq_i64(seq: u64) -> Result<i64, DbError> {
    i64::try_from(seq).map_err(|_| DbError::Exhausted("audit sequence overflow"))
}

impl Change {
    fn apply(&self, c: &Connection) -> Result<(), DbError> {
        for (table, key, body) in &self.rows {
            c.execute(
                &format!(
                    "INSERT INTO {} (id, body) VALUES (?1, ?2) \
                     ON CONFLICT (id) DO UPDATE SET body = excluded.body",
                    table.name()
                ),
                params![key, body],
            )?;
        }
        for (table, key) in &self.deletes {
            let n = c.execute(
                &format!("DELETE FROM {} WHERE id = ?1", table.name()),
                params![key],
            )?;
            if n != 1 {
                // The verified index said it was there.
                return Err(corrupt("a record to remove was not in the database"));
            }
        }
        for (seq, body) in &self.audit {
            c.execute(
                "INSERT INTO audit (seq, body) VALUES (?1, ?2)",
                params![seq_i64(*seq)?, body],
            )?;
        }
        c.execute(
            "DELETE FROM audit WHERE seq < ?1",
            params![seq_i64(self.audit_first)?],
        )?;
        c.execute(
            "INSERT INTO manifest (id, body) VALUES (1, ?1) \
             ON CONFLICT (id) DO UPDATE SET body = excluded.body",
            params![self.manifest],
        )?;
        Ok(())
    }
}

/// Write `change` in one transaction. `before_commit` is a fault-injection point. After any
/// error the outcome is ambiguous: the caller must drop the connection, reopen and [`load`].
pub(crate) fn write(
    conn: &mut Connection,
    change: &Change,
    before_commit: impl FnOnce() -> std::io::Result<()>,
) -> Result<(), DbError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    change.apply(&tx)?;
    before_commit().map_err(|_| DbError::Encode("write failed"))?;
    tx.commit()?;
    Ok(())
}

// ------------------------------------------------------------------ open, verify, migrate

/// SQLCipher 4.20.0's defaults, pinned explicitly so that a different build default (or a
/// different `cipher_default_*` in this process) can never change the storage format. Applied
/// after the key and before the first read, in this order: the later settings are validated
/// against the page and reserve size the earlier ones produce.
///
/// The key is a raw 256-bit key (`x'..'`), which SQLCipher uses as is: the passphrase KDF and
/// its `kdf_iter` iterations do not run on it, so they add no protection to this key (its
/// strength comes from being random). `kdf_iter` is still pinned and checked as part of the
/// format. What does matter for a raw key: `cipher_kdf_algorithm` (it also derives the page
/// HMAC key from the raw key, with `fast_kdf_iter` = 2 rounds), the HMAC settings, the page
/// size and the plaintext header size (sqlcipher.c, `sqlcipher_cipher_ctx_key_derive`).
const CIPHER_SETTINGS: [(&str, &str); 6] = [
    ("cipher_use_hmac", "1"),
    ("cipher_hmac_algorithm", "HMAC_SHA512"),
    ("cipher_kdf_algorithm", "PBKDF2_HMAC_SHA512"),
    ("kdf_iter", "256000"),
    ("cipher_page_size", "4096"),
    ("cipher_plaintext_header_size", "0"),
];

/// Further format settings that SQLCipher 4.20.0 lets us only read (their setters are
/// deprecated). Checked, not set.
const CIPHER_READ_ONLY: [(&str, &str); 3] = [
    ("fast_kdf_iter", "2"),
    ("cipher_hmac_pgno", "le"),
    ("cipher_hmac_salt_mask", "3a"),
];

/// Turn any failure of the key statement into a fixed error. `rusqlite::Error::SqlInputError`
/// prints the whole statement, which contains the key, and other variants can carry SQLite's
/// message text too. Nothing of the original error is kept; the statement copy it holds is
/// wiped before it is dropped (best effort).
fn key_error(e: rusqlite::Error) -> DbError {
    if let rusqlite::Error::SqlInputError {
        mut sql, mut msg, ..
    } = e
    {
        sql.zeroize();
        msg.zeroize();
    }
    DbError::KeyRejected
}

/// Unlock `conn` with a raw 256-bit SQLCipher key (no passphrase derivation).
///
/// Plain SQLite silently ignores `PRAGMA key` and would write everything in plaintext. So if
/// SQLCipher is not really linked, this fails before anything is read or written.
///
/// Order: `cipher_memory_security` first. It is a process-wide switch that needs no codec
/// context (sqlcipher.c: its pragma branch has no `ctx` check), so it is valid before the key,
/// and the allocations that hold the key statement are then already covered. Then the key, then
/// the format settings (they need the codec context the key creates, and SQLite refuses a page
/// size change after the first page was read), then a read-back of every setting.
///
/// The temporary key string here is wiped; the copies made by rusqlite and SQLCipher are not
/// under our control.
pub(crate) fn unlock(conn: &Connection, key: &[u8; KEY_LEN]) -> Result<(), DbError> {
    let version: Option<String> = conn
        .query_row("PRAGMA cipher_version", [], |r| r.get(0))
        .optional()?;
    if version.is_none_or(|v| v.is_empty()) {
        return Err(DbError::Encode(
            "this build has no SQLCipher; refusing to use an unencrypted database",
        ));
    }
    conn.execute_batch("PRAGMA cipher_memory_security = ON;")?;
    let mut sql = Zeroizing::new(String::with_capacity(96));
    sql.push_str("PRAGMA key = \"x'");
    for b in key {
        for nibble in [b >> 4, b & 15] {
            sql.push(char::from(b"0123456789abcdef"[usize::from(nibble)]));
        }
    }
    sql.push_str("'\";");
    conn.execute_batch(&sql).map_err(key_error)?;
    drop(sql);
    for (name, value) in CIPHER_SETTINGS {
        conn.execute_batch(&format!("PRAGMA {name} = {value};"))?;
    }
    verify_cipher_settings(conn)
}

/// Read back every pinned setting. A pragma that returns no row (no codec context, wrong
/// moment) or a different value refuses the store; an empty answer never passes.
fn verify_cipher_settings(conn: &Connection) -> Result<(), DbError> {
    for (name, want) in CIPHER_SETTINGS.into_iter().chain(CIPHER_READ_ONLY) {
        let got: Option<String> = conn
            .query_row(&format!("PRAGMA {name}"), [], |r| r.get(0))
            .optional()?;
        if got.as_deref() != Some(want) {
            return Err(corrupt(format!(
                "SQLCipher setting {name} is {got:?}, expected {want:?}"
            )));
        }
    }
    Ok(())
}

/// Open and unlock the database file. Never creates one unless `create` is set.
pub(crate) fn connect(
    path: &Path,
    key: &[u8; KEY_LEN],
    create: bool,
) -> Result<Connection, DbError> {
    // We never use WAL. A log next to the database was put there by something else, and SQLite
    // would parse it before any of our checks run (see RUSTSEC-2026-0459).
    for suffix in ["-wal", "-shm"] {
        let mut side = path.as_os_str().to_owned();
        side.push(suffix);
        match crate::fsutil::exists(Path::new(&side)) {
            Ok(false) => {}
            Ok(true) => return Err(corrupt(format!("unexpected database{suffix} file"))),
            Err(_) => return Err(corrupt(format!("cannot check for a database{suffix} file"))),
        }
    }
    let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    if create {
        flags |= OpenFlags::SQLITE_OPEN_CREATE;
    }
    let conn = Connection::open_with_flags(path, flags)?;
    unlock(&conn, key)?;
    // A rollback journal (not WAL) keeps all committed data in one file. EXTRA also makes the
    // journal deletion, which is the commit point, durable.
    conn.execute_batch(
        "PRAGMA locking_mode = EXCLUSIVE;
         PRAGMA trusted_schema = OFF;
         PRAGMA temp_store = MEMORY;
         PRAGMA mmap_size = 0;
         PRAGMA synchronous = EXTRA;
         PRAGMA secure_delete = ON;",
    )?;
    let mode: String = conn.query_row("PRAGMA journal_mode = DELETE", [], |r| r.get(0))?;
    if mode != "delete" {
        return Err(corrupt("rollback journal mode is not available"));
    }
    Ok(conn)
}

/// Schema version of an existing database. Zero (also what an empty or truncated file reports)
/// is corrupt, not new.
pub(crate) fn schema_version(conn: &Connection, schema: &[Step]) -> Result<u32, DbError> {
    let found: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    let supported = schema.len() as u32;
    if found > supported {
        return Err(DbError::Newer { found, supported });
    }
    if found == 0 {
        return Err(corrupt("the database has no schema"));
    }
    Ok(found)
}

/// Create the schema and generation 1 in an empty database.
pub(crate) fn initialize(
    conn: &mut Connection,
    sealer: &Sealer,
    schema: &[Step],
    state: State,
) -> Result<Snapshot, DbError> {
    let version = schema.len() as u32;
    let base = Index::empty();
    let root = base.root();
    let (snap, change) = prepare(
        sealer,
        version,
        base,
        root,
        &PlainRows::new(),
        state,
        &[],
        0,
    )?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    for (_, sql) in schema.iter().copied().flatten() {
        tx.execute_batch(sql)?;
    }
    tx.pragma_update(None, "user_version", version)?;
    change.apply(&tx)?;
    tx.commit()?;
    Ok(snap)
}

/// Upgrade by exactly one version. The caller must bring the anchor up to date after each step.
pub(crate) fn migrate_one(
    conn: &mut Connection,
    sealer: &Sealer,
    schema: &[Step],
    from: u32,
    current: &Snapshot,
) -> Result<Snapshot, DbError> {
    let to = from + 1;
    let mut audit = Vec::new();
    for (seq, body) in audit_bodies(conn)? {
        audit.push(open_audit(sealer, from, seq, &body)?);
    }
    let base = Index {
        generation: current.index.generation,
        audit_first: current.index.audit_first,
        ..Index::empty()
    };
    let (snap, change) = prepare(
        sealer,
        to,
        base,
        current.index.root(),
        &PlainRows::new(),
        current.state.clone(),
        &audit,
        0,
    )?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    for (_, sql) in schema[from as usize] {
        tx.execute_batch(sql)?;
    }
    tx.execute_batch("DELETE FROM audit")?;
    tx.pragma_update(None, "user_version", to)?;
    change.apply(&tx)?;
    tx.commit()?;
    Ok(snap)
}

/// The schema must be exactly ours: an added trigger or view could change what writes do.
pub(crate) fn check_objects(conn: &Connection, steps: &[Step]) -> Result<(), DbError> {
    let mut want: Vec<(String, String)> = steps
        .iter()
        .copied()
        .flatten()
        .map(|(n, s)| (n.to_string(), s.to_string()))
        .collect();
    want.sort();
    let mut q =
        conn.prepare("SELECT name, sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY name")?;
    let have: Vec<(String, String)> = q
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    if have != want {
        return Err(corrupt("unexpected database schema"));
    }
    Ok(())
}

fn audit_bodies(conn: &Connection) -> Result<Vec<(u64, Vec<u8>)>, DbError> {
    let mut q = conn.prepare("SELECT seq, body FROM audit ORDER BY seq")?;
    let rows: Vec<(i64, Vec<u8>)> = q
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    rows.into_iter()
        .map(|(s, b)| {
            u64::try_from(s)
                .map(|s| (s, b))
                .map_err(|_| corrupt("bad audit sequence"))
        })
        .collect()
}

fn open_audit(
    sealer: &Sealer,
    version: u32,
    seq: u64,
    body: &[u8],
) -> Result<Zeroizing<Vec<u8>>, DbError> {
    sealer
        .open(version, "audit", &seq.to_string(), body)
        .map_err(|_| corrupt("an audit record cannot be decrypted"))
}

/// Read and fully verify the database: structure, schema, every record, and the root.
pub(crate) fn load(
    conn: &Connection,
    sealer: &Sealer,
    schema: &[Step],
) -> Result<(u32, Snapshot), DbError> {
    let version = schema_version(conn, schema)?;
    let check: String = conn.query_row("PRAGMA integrity_check(1)", [], |r| r.get(0))?;
    if check != "ok" {
        return Err(corrupt("SQLite integrity check failed"));
    }
    check_objects(conn, &schema[..version as usize])?;

    let sealed: Vec<u8> =
        conn.query_row("SELECT body FROM manifest WHERE id = 1", [], |r| r.get(0))?;
    let plain = sealer
        .open(version, "manifest", "1", &sealed)
        .map_err(|_| corrupt("the manifest cannot be decrypted (wrong key or modified data)"))?;
    let m: ManifestRow = from_json(&plain, "manifest")?;

    let mut index = Index {
        generation: m.generation,
        prev_root: m.prev_root,
        audit_first: m.audit_first,
        audit_base: m.audit_base,
        ..Index::empty()
    };
    let mut rows = PlainRows::new();
    for table in Table::of_version(version) {
        let mut q = conn.prepare(&format!("SELECT id, body FROM {}", table.name()))?;
        let found: Vec<(String, Vec<u8>)> = q
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?;
        for (id, body) in found {
            let plain = sealer
                .open(version, table.name(), &id, &body)
                .map_err(|_| corrupt(format!("a {} record cannot be decrypted", table.name())))?;
            index.rows.insert((table, id.clone()), sha256(&body));
            rows.insert((table, id), plain);
        }
    }
    for (n, (seq, body)) in audit_bodies(conn)?.iter().enumerate() {
        if *seq != m.audit_first + n as u64 {
            return Err(corrupt("the audit log has a gap"));
        }
        index.push_audit(body);
    }
    if index.audit_chain.len() as u64 != m.audit_len || index.root() != m.root {
        return Err(corrupt(
            "records were removed, replaced or rolled back (root mismatch)",
        ));
    }
    let state = State::from_rows(rows, version)?;
    Ok((version, Snapshot { state, index }))
}

/// The newest `limit` audit entries, oldest first, each checked against the in-memory chain.
pub(crate) fn read_audit(
    conn: &Connection,
    sealer: &Sealer,
    version: u32,
    index: &Index,
    limit: usize,
) -> Result<Vec<AuditEntry>, DbError> {
    let mut check = Index {
        audit_first: index.audit_first,
        audit_base: index.audit_base,
        ..Index::empty()
    };
    let bodies = audit_bodies(conn)?;
    for (n, (seq, body)) in bodies.iter().enumerate() {
        if *seq != index.audit_first + n as u64 {
            return Err(corrupt("the audit log has a gap"));
        }
        check.push_audit(body);
    }
    if check.audit_chain != index.audit_chain {
        return Err(corrupt("the audit log was modified"));
    }
    let skip = bodies.len().saturating_sub(limit);
    bodies[skip..]
        .iter()
        .map(|(seq, body)| {
            let row: AuditRow = from_json(&open_audit(sealer, version, *seq, body)?, "audit")?;
            Ok(AuditEntry {
                seq: *seq,
                at: parse_time(&row.at)?,
                event: row.event,
                device_id: row.device_id,
                detail: row.detail,
            })
        })
        .collect()
}

/// How many of the oldest audit entries a retention pass deletes (H4): those older than `cutoff`,
/// counted from the oldest and stopping at the first one that is not, so a clock that went
/// backwards keeps entries rather than dropping newer ones. At most `max`, and never one of the
/// newest [`AUDIT_KEEP_NEWEST`]; when that floor is what limits it, 0 unless at least
/// [`AUDIT_FLOOR_BATCH`] can go. The log is checked against `index` like a read.
pub(crate) fn audit_older_than(
    conn: &Connection,
    sealer: &Sealer,
    version: u32,
    index: &Index,
    cutoff: OffsetDateTime,
    max: usize,
) -> Result<usize, DbError> {
    let mut check = Index {
        audit_first: index.audit_first,
        audit_base: index.audit_base,
        ..Index::empty()
    };
    let bodies = audit_bodies(conn)?;
    for (n, (seq, body)) in bodies.iter().enumerate() {
        if *seq != index.audit_first + n as u64 {
            return Err(corrupt("the audit log has a gap"));
        }
        check.push_audit(body);
    }
    if check.audit_chain != index.audit_chain {
        return Err(corrupt("the audit log was modified"));
    }
    let room = bodies.len().saturating_sub(AUDIT_KEEP_NEWEST);
    let mut n = 0;
    // One more than may go: whether the floor (not the age) is the limit.
    for (seq, body) in bodies.iter().take(max.min(room.saturating_add(1))) {
        let row: AuditRow = from_json(&open_audit(sealer, version, *seq, body)?, "audit")?;
        if parse_time(&row.at)? >= cutoff {
            break;
        }
        n += 1;
    }
    if n > room {
        // Held back by the floor: only a batch at a time.
        return Ok(if room >= AUDIT_FLOOR_BATCH { room } else { 0 });
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::process::Command;

    use super::*;
    use crate::store::OpenError;
    #[cfg(windows)]
    use crate::test_support::TestRoot;

    /// Unix stand-in until the Unix `test_support` lands (docs/design/unix-bridge.md S5): a new
    /// 0700 folder below `AGETTALK_TEST_ROOT` (no default; scripts/linux-check.sh sets it),
    /// deleted on drop. These tests use SQLCipher directly and need no checked data folder.
    #[cfg(unix)]
    #[derive(Debug)]
    struct TestRoot(PathBuf);

    #[cfg(unix)]
    impl TestRoot {
        fn new() -> Self {
            use std::os::unix::fs::DirBuilderExt;
            let base = std::env::var_os("AGETTALK_TEST_ROOT")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .expect("AGETTALK_TEST_ROOT must name an absolute folder; there is no default");
            let name = format!("db-test-{}", uuid::Uuid::new_v4().simple());
            let dir = base.join(name);
            std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            Self(dir)
        }

        fn join(&self, rel: &str) -> PathBuf {
            self.0.join(rel)
        }
    }

    #[cfg(unix)]
    impl Drop for TestRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const KEY: [u8; KEY_LEN] = [0x5a; KEY_LEN];
    const MARKER: &str = "ZQXKEYMARK-5a5a5a5a-9c41";

    /// No part of `e`'s `Display`, `Debug` (plain and pretty) or `source()` chain may contain
    /// the marker.
    fn assert_clean(e: &(dyn std::error::Error + 'static)) {
        let mut cur = Some(e);
        while let Some(x) = cur {
            for text in [x.to_string(), format!("{x:?}"), format!("{x:#?}")] {
                assert!(!text.contains(MARKER), "key text leaked: {text}");
            }
            cur = x.source();
        }
    }

    #[test]
    fn key_statement_errors_carry_no_key_text() {
        let sql = format!("PRAGMA key = \"x'{MARKER}'\";");
        let input = rusqlite::Error::SqlInputError {
            error: rusqlite::ffi::Error::new(1),
            msg: format!("near \"{MARKER}\": syntax error"),
            sql,
            offset: 14,
        };
        // The control: rusqlite itself does print the statement.
        assert!(input.to_string().contains(MARKER));
        assert!(format!("{input:?}").contains(MARKER));
        let failure = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(1),
            Some(format!("near \"{MARKER}\": syntax error")),
        );
        assert!(failure.to_string().contains(MARKER));

        for e in [input, failure] {
            let d = key_error(e);
            assert_clean(&d);
            assert!(matches!(d, DbError::KeyRejected));
            let o = OpenError::from(d);
            assert!(matches!(o, OpenError::Database(_)));
            assert_clean(&o);
        }
    }

    struct Tmp(
        PathBuf,
        #[expect(dead_code, reason = "deletes it")] TestRoot,
    );

    impl Tmp {
        fn new() -> Self {
            let root = TestRoot::new();
            Self(root.join("test.db"), root)
        }
    }

    fn hex_key(salt: &str) -> String {
        let key: String = KEY.iter().map(|b| format!("{b:02x}")).collect();
        key + salt
    }

    /// A database made directly with SQLCipher, not through `unlock`. `pragmas` are applied
    /// after the key.
    fn raw_create(path: &Path, salt: &str, pragmas: &str) {
        let c = Connection::open(path).unwrap();
        c.execute_batch(&format!("PRAGMA key = \"x'{}'\"; {pragmas}", hex_key(salt)))
            .unwrap();
        c.execute_batch("CREATE TABLE t (x INTEGER); INSERT INTO t VALUES (7);")
            .unwrap();
        c.close().map_err(|(_, e)| e).unwrap();
    }

    fn raw_read(path: &Path, salt: &str, pragmas: &str) -> rusqlite::Result<i64> {
        let c = Connection::open(path)?;
        c.execute_batch(&format!("PRAGMA key = \"x'{}'\"; {pragmas}", hex_key(salt)))?;
        c.query_row("SELECT x FROM t", [], |r| r.get(0))
    }

    /// Open the way the store does, and read the table.
    fn ours(path: &Path) -> Result<i64, DbError> {
        let c = connect(path, &KEY, false)?;
        Ok(c.query_row("SELECT x FROM t", [], |r| r.get(0))?)
    }

    #[test]
    fn a_default_format_database_still_opens() {
        let t = Tmp::new();
        raw_create(&t.0, "", "");
        assert_eq!(ours(&t.0).unwrap(), 7);
    }

    /// `-DSQLITE_DEFAULT_FILE_PERMISSIONS=0600` from `third_party/libsqlite3-sys/build.rs`: the
    /// file is private even under the usual umask 022, which alone would give 0644.
    #[cfg(unix)]
    #[test]
    fn a_new_database_is_private_to_its_owner() {
        use std::os::unix::fs::PermissionsExt;
        let t = Tmp::new();
        raw_create(&t.0, "", "");
        let mode = std::fs::metadata(&t.0).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "mode {mode:o}");
    }

    #[test]
    fn a_new_database_has_the_default_format() {
        let t = Tmp::new();
        let c = connect(&t.0, &KEY, true).unwrap();
        c.execute_batch("CREATE TABLE t (x INTEGER); INSERT INTO t VALUES (7);")
            .unwrap();
        c.close().map_err(|(_, e)| e).unwrap();
        let bytes = std::fs::read(&t.0).unwrap();
        assert!(!bytes.is_empty() && bytes.len().is_multiple_of(4096));
        assert_ne!(&bytes[..15], b"SQLite format 3");
        // Readable with SQLCipher's own defaults, nothing set.
        assert_eq!(raw_read(&t.0, "", "").unwrap(), 7);
    }

    #[test]
    fn a_different_format_is_refused() {
        const SALT: &str = "00112233445566778899aabbccddeeff";
        for (salt, pragmas) in [
            ("", "PRAGMA cipher_page_size = 8192;"),
            ("", "PRAGMA cipher_page_size = 1024;"),
            ("", "PRAGMA cipher_use_hmac = OFF;"),
            ("", "PRAGMA cipher_hmac_algorithm = HMAC_SHA256;"),
            ("", "PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA256;"),
            // A plaintext header needs the salt to come with the key.
            (SALT, "PRAGMA cipher_plaintext_header_size = 32;"),
        ] {
            let t = Tmp::new();
            raw_create(&t.0, salt, pragmas);
            // Control: this really is a database in that other format.
            assert_eq!(
                raw_read(&t.0, salt, pragmas).unwrap_or_else(|e| panic!("{pragmas}: {e}")),
                7,
                "{pragmas}"
            );
            assert!(
                raw_read(&t.0, "", "").is_err(),
                "{pragmas}: default read worked"
            );
            assert!(ours(&t.0).is_err(), "{pragmas}: the store opened it");
        }
    }

    #[test]
    fn an_empty_answer_never_passes() {
        // No key: no codec context, so SQLCipher returns no row for these pragmas.
        let c = Connection::open_in_memory().unwrap();
        let no_row: Option<String> = c
            .query_row("PRAGMA cipher_page_size", [], |r| r.get(0))
            .optional()
            .unwrap();
        assert!(no_row.is_none(), "the control premise changed");
        assert!(verify_cipher_settings(&c).is_err());
    }

    #[test]
    fn a_changed_setting_fails_the_read_back() {
        let t = Tmp::new();
        let c = Connection::open(&t.0).unwrap();
        unlock(&c, &KEY).unwrap();
        c.execute_batch("PRAGMA cipher_page_size = 8192;").unwrap();
        assert!(verify_cipher_settings(&c).is_err());
        c.execute_batch("PRAGMA cipher_page_size = 4096; PRAGMA kdf_iter = 1000;")
            .unwrap();
        assert!(verify_cipher_settings(&c).is_err());
    }

    const CHILD_ENV: &str = "AGETTALK_TEST_CIPHER_DEFAULTS_CHILD";
    const OTHER_DEFAULTS: &str = "PRAGMA cipher_default_page_size = 8192;
        PRAGMA cipher_default_use_hmac = OFF;
        PRAGMA cipher_default_hmac_algorithm = HMAC_SHA256;
        PRAGMA cipher_default_kdf_algorithm = PBKDF2_HMAC_SHA256;
        PRAGMA cipher_default_kdf_iter = 1000;
        PRAGMA cipher_default_plaintext_header_size = 32;";
    const STANDARD_DEFAULTS: &str = "PRAGMA cipher_default_page_size = 4096;
        PRAGMA cipher_default_use_hmac = ON;
        PRAGMA cipher_default_hmac_algorithm = HMAC_SHA512;
        PRAGMA cipher_default_kdf_algorithm = PBKDF2_HMAC_SHA512;
        PRAGMA cipher_default_kdf_iter = 256000;
        PRAGMA cipher_default_plaintext_header_size = 0;";

    /// SQLCipher's `cipher_default_*` settings are process-wide, so this changes them only in a
    /// child process (this test binary, run for just this test).
    #[test]
    fn pins_override_the_process_defaults() {
        if let Ok(path) = std::env::var(CHILD_ENV) {
            let path = PathBuf::from(path);
            let c = Connection::open_in_memory().unwrap();
            c.execute_batch(OTHER_DEFAULTS).unwrap();
            // The control: with these defaults a plain keyed connection is not in our format.
            let other = Connection::open(&path).unwrap();
            other
                .execute_batch(&format!("PRAGMA key = \"x'{}'\";", hex_key("")))
                .unwrap();
            let size: String = other
                .query_row("PRAGMA cipher_page_size", [], |r| r.get(0))
                .unwrap();
            assert_eq!(size, "8192");
            drop(other);
            let _ = std::fs::remove_file(&path);

            let conn = connect(&path, &KEY, true).unwrap();
            conn.execute_batch("CREATE TABLE t (x INTEGER); INSERT INTO t VALUES (7);")
                .unwrap();
            conn.close().map_err(|(_, e)| e).unwrap();
            c.execute_batch(STANDARD_DEFAULTS).unwrap();
            println!("child-ran-ok");
            return;
        }
        let t = Tmp::new();
        let out = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "db::tests::pins_override_the_process_defaults",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, &t.0)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("child-ran-ok"),
            "child failed:\n{stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(raw_read(&t.0, "", "").unwrap(), 7);
        assert_eq!(ours(&t.0).unwrap(), 7);
    }
    /// A33: a device record has exactly the form of its schema. Schema 1 has no fingerprint and
    /// refuses one; schema 2 always has the field, as a string or `null`, and refuses a
    /// record without it. A known fingerprint is never written where it would be lost.
    #[test]
    fn grace_certificates_are_written_only_when_present_and_checked_when_read() {
        let at = OffsetDateTime::UNIX_EPOCH;
        let record = DeviceRecord {
            device_id: "dev-a".into(),
            name: "phone".into(),
            platform: "android".into(),
            cert_serial_hex: "0b".into(),
            not_after: at,
            registered_at: at,
            revoked_at: None,
            permissions: Default::default(),
            device_spki_fingerprint: None,
        };
        let grace = |s: &str| CertGrace {
            serial_hex: s.into(),
            not_after: at,
        };
        // Without one: exactly the earlier form.
        let plain = DeviceRow::of(&record).unwrap().encode(5).unwrap();
        assert!(!String::from_utf8_lossy(&plain).contains("cert_grace"));
        let with = DeviceRow::with_grace(&record, Some(&grace("0a")))
            .unwrap()
            .encode(5)
            .unwrap();
        let row = DeviceRow::decode(&with, 5).unwrap();
        assert_eq!(row.cert_grace.unwrap().serial_hex, "0a");
        // Malformed, or the same serial as the current one: refused both ways.
        for bad in ["", "0B", "abc", "0b", "zz"] {
            assert!(
                matches!(
                    DeviceRow::with_grace(&record, Some(&grace(bad))),
                    Err(DbError::Encode(_))
                ),
                "{bad}"
            );
            let body = String::from_utf8(with.to_vec())
                .unwrap()
                .replace(r#""serial_hex":"0a""#, &format!(r#""serial_hex":"{bad}""#));
            assert!(DeviceRow::decode(body.as_bytes(), 5).is_err(), "{bad}");
        }
        // Not in the schema 1 form.
        assert!(matches!(
            DeviceRow::with_grace(&record, Some(&grace("0a")))
                .unwrap()
                .encode(1),
            Err(DbError::Encode(_))
        ));
    }

    #[test]
    fn device_records_have_the_form_of_their_schema() {
        let at = OffsetDateTime::UNIX_EPOCH;
        let record = |fingerprint: Option<&str>| DeviceRecord {
            device_id: "dev-a".into(),
            name: "phone".into(),
            platform: "android".into(),
            cert_serial_hex: "0a".into(),
            not_after: at,
            registered_at: at,
            revoked_at: None,
            permissions: Default::default(),
            device_spki_fingerprint: fingerprint.map(Into::into),
        };
        let fp_text = format!("sha256:{}", "A".repeat(43));
        let fp = fp_text.as_str();
        let encode = |r: &DeviceRecord, v| DeviceRow::of(r).and_then(|row| row.encode(v));
        let v1 = encode(&record(None), 1).unwrap();
        let v2 = encode(&record(None), 2).unwrap();
        let known = encode(&record(Some(fp)), 2).unwrap();
        assert!(!String::from_utf8_lossy(&v1).contains("device_spki_fingerprint"));
        assert!(String::from_utf8_lossy(&v2).contains(r#""device_spki_fingerprint":null"#));
        assert!(matches!(
            encode(&record(Some(fp)), 1),
            Err(DbError::Encode(_))
        ));
        let decoded =
            |body: &[u8], v| DeviceRow::decode(body, v).map(|r| r.device_spki_fingerprint);
        assert_eq!(decoded(&v1, 1).unwrap(), None);
        assert_eq!(decoded(&v2, 2).unwrap(), None);
        assert_eq!(decoded(&known, 3).unwrap().as_deref(), Some(fp));
        // A malformed fingerprint is refused when written and when read, never passed on.
        let long = format!("sha256:{}", "A".repeat(44));
        let bad = [
            "sha256:AAAA",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            long.as_str(),
            "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA+",
            "",
        ];
        for b in bad {
            assert!(
                matches!(encode(&record(Some(b)), 2), Err(DbError::Encode(_))),
                "{b}"
            );
            let body = String::from_utf8(known.to_vec())
                .unwrap()
                .replace(fp, b)
                .into_bytes();
            assert!(matches!(decoded(&body, 2), Err(DbError::Corrupt(_))), "{b}");
        }
        // The other schema's form is damage.
        assert!(matches!(decoded(&v1, 2), Err(DbError::Corrupt(_))));
        assert!(matches!(decoded(&v2, 1), Err(DbError::Corrupt(_))));
        // The whole state, through `rows` and `from_rows`.
        let state = |fingerprint| State {
            identity: IdentityRow {
                bridge_id: "b".into(),
                server_spki: "s".into(),
                device_ca_spki: "c".into(),
                device_ca_cert: "x".into(),
            },
            devices: [("dev-a".to_string(), record(fingerprint))].into(),
            emergency_locked: false,
            update: UpdateState {
                installed_version: Version(0, 1, 0),
                highest_counter: 0,
                floor_version: Version(0, 1, 0),
            },
            rooms: RoomsRecords::default(),
            network: NetworkSettings::default(),
            exec_profiles: ExecProfiles::new(),
            history: None,
            cert_grace: Default::default(),
            last_seen: Default::default(),
            retention: Default::default(),
            desktop_vm: Default::default(),
            key_change: Default::default(),
            ai: Default::default(),
            orch: Default::default(),
            browser: Default::default(),
        };
        for v in [2, 3, 4, 5, 6] {
            let rows = state(Some(fp)).rows(v).unwrap();
            assert_eq!(State::from_rows(rows, v).unwrap(), state(Some(fp)), "{v}");
        }
        // Schema 4 needs its network record, and an older schema has no place for settings.
        let mut rows = state(Some(fp)).rows(4).unwrap();
        rows.remove(&(Table::State, "network".to_string()));
        assert!(matches!(
            State::from_rows(rows, 4),
            Err(DbError::Corrupt(_))
        ));
        let mut lan = state(Some(fp));
        lan.network.lan_access = true;
        lan.network.lan_address = Some("192.168.0.10".into());
        assert!(lan.rows(3).is_err());
        let rows = lan.rows(4).unwrap();
        assert_eq!(State::from_rows(rows, 4).unwrap(), lan);
        // A malformed record (LAN on without an address) is damage, never "off".
        let mut rows = state(Some(fp)).rows(4).unwrap();
        rows.insert(
            (Table::State, "network".to_string()),
            Zeroizing::new(
                br#"{"serverName":null,"lanAccess":true,"lanAddress":null,"servicePort":1,"pairingPort":2}"#
                    .to_vec(),
            ),
        );
        assert!(matches!(
            State::from_rows(rows, 4),
            Err(DbError::Corrupt(_))
        ));
        let rows = state(None).rows(1).unwrap();
        assert_eq!(State::from_rows(rows, 1).unwrap(), state(None));
    }

    fn base_state() -> State {
        State {
            identity: IdentityRow {
                bridge_id: "b".into(),
                server_spki: "s".into(),
                device_ca_spki: "c".into(),
                device_ca_cert: "x".into(),
            },
            devices: BTreeMap::new(),
            emergency_locked: false,
            update: UpdateState {
                installed_version: Version(0, 1, 0),
                highest_counter: 0,
                floor_version: Version(0, 1, 0),
            },
            rooms: RoomsRecords::default(),
            network: NetworkSettings::default(),
            exec_profiles: ExecProfiles::new(),
            history: None,
            cert_grace: Default::default(),
            last_seen: Default::default(),
            retention: Default::default(),
            desktop_vm: Default::default(),
            key_change: Default::default(),
            ai: Default::default(),
            orch: Default::default(),
            browser: Default::default(),
        }
    }

    fn ssh_room(id: &str) -> RoomRecord {
        RoomRecord {
            room_id: id.into(),
            profile_id: "prof-1".into(),
            kind: "ssh".into(),
            creator_device_id: "dev-a".into(),
            name: "ops".into(),
            strict: true,
            acl: BTreeMap::new(),
            cwd_index: None,
            cwd_canonical: None,
            group_id: None,
            folder: None,
        }
    }

    fn ai_room(id: &str) -> RoomRecord {
        RoomRecord {
            profile_id: "exec-1".into(),
            kind: crate::rooms::ROOM_KIND_AI.into(),
            strict: false,
            cwd_index: Some(1),
            cwd_canonical: Some(r"D:\work\lib".into()),
            ..ssh_room(id)
        }
    }

    /// The desktop VM row: absent while it is the default (an hour), so a store that never set
    /// it encodes as before; written from schema 5 on only; a default or malformed row is damage.
    #[test]
    fn the_desktop_vm_row_is_written_only_when_set() {
        let key = (Table::State, DESKTOP_VM_ROW.to_string());
        assert!(!base_state().rows(5).unwrap().contains_key(&key));
        assert_eq!(
            State::from_rows(base_state().rows(5).unwrap(), 5).unwrap(),
            base_state()
        );
        for minutes in [None, Some(15), Some(120)] {
            let mut set = base_state();
            set.desktop_vm = DesktopVmSettings {
                idle_off_minutes: minutes,
            };
            let rows = set.rows(5).unwrap();
            assert!(rows.contains_key(&key), "{minutes:?}");
            assert_eq!(State::from_rows(rows, 5).unwrap(), set, "{minutes:?}");
            assert!(matches!(set.rows(4), Err(DbError::Encode(_))));
        }
        let mut bad = base_state();
        bad.desktop_vm.idle_off_minutes = Some(45);
        assert!(matches!(bad.rows(5), Err(DbError::Encode(_))));
        let with = |body: &str| {
            let mut rows = base_state().rows(5).unwrap();
            rows.insert(key.clone(), Zeroizing::new(body.as_bytes().to_vec()));
            State::from_rows(rows, 5)
        };
        assert!(matches!(
            with(r#"{"idleOffMinutes":60}"#),
            Err(DbError::Corrupt(_))
        ));
        assert!(matches!(
            with(r#"{"idleOffMinutes":7}"#),
            Err(DbError::Corrupt(_))
        ));
        assert!(with(r#"{"idleOffMinutes":30}"#).is_ok());
    }

    /// S4a: a room record has exactly the form of its schema. Schema 3/4 has no AI room fields
    /// and refuses an AI room; schema 5 always has both fields, as values or `null`, and refuses
    /// a record without them. Execution profiles exist only from schema 5 on.
    #[test]
    fn room_records_and_exec_profiles_have_the_form_of_their_schema() {
        let room_body =
            |state: &State, v| state.rows(v).unwrap()[&(Table::Room, "r1".into())].clone();
        let mut state = base_state();
        state.rooms.rooms.insert("r1".into(), ssh_room("r1"));
        let v4 = room_body(&state, 4);
        let v5 = room_body(&state, 5);
        assert!(!String::from_utf8_lossy(&v4).contains("cwd_"));
        assert!(String::from_utf8_lossy(&v5).contains(r#""cwd_index":null,"cwd_canonical":null"#));
        for v in [3, 4, 5] {
            let rows = state.rows(v).unwrap();
            assert_eq!(State::from_rows(rows, v).unwrap(), state, "{v}");
        }
        // The other schema's form is damage.
        let with = |body: &Zeroizing<Vec<u8>>, v| {
            let mut rows = base_state().rows(v).unwrap();
            rows.insert((Table::Room, "r1".into()), body.clone());
            State::from_rows(rows, v)
        };
        assert!(matches!(with(&v4, 5), Err(DbError::Corrupt(_))));
        assert!(matches!(with(&v5, 4), Err(DbError::Corrupt(_))));
        // An AI room and an execution profile can't be written before schema 5: refused, not
        // dropped.
        let mut ai = base_state();
        ai.rooms.rooms.insert("r2".into(), ai_room("r2"));
        assert!(matches!(ai.rows(4), Err(DbError::Encode(_))));
        let mut exec = base_state();
        let p = crate::exec_profiles::tests::exec_profile("exec-1");
        exec.exec_profiles.insert("exec-1".into(), p.clone());
        assert!(matches!(exec.rows(4), Err(DbError::Encode(_))));
        // Both round-trip in schema 5.
        let mut both = base_state();
        both.rooms.rooms.insert("r2".into(), ai_room("r2"));
        both.exec_profiles.insert("exec-1".into(), p.clone());
        let rows = both.rows(5).unwrap();
        assert_eq!(State::from_rows(rows, 5).unwrap(), both);
        // An AI room record whose folder fields were taken away, a profile under another id,
        // and a malformed profile are damage.
        let mut rows = both.rows(5).unwrap();
        let body = String::from_utf8(rows[&(Table::Room, "r2".into())].to_vec())
            .unwrap()
            .replace(r#""cwd_index":1"#, r#""cwd_index":null"#);
        rows.insert(
            (Table::Room, "r2".into()),
            Zeroizing::new(body.into_bytes()),
        );
        assert!(matches!(
            State::from_rows(rows, 5),
            Err(DbError::Corrupt(_))
        ));
        let mut rows = both.rows(5).unwrap();
        let body = rows.remove(&(Table::ExecProfile, "exec-1".into())).unwrap();
        rows.insert((Table::ExecProfile, "exec-2".into()), body);
        assert!(matches!(
            State::from_rows(rows, 5),
            Err(DbError::Corrupt(_))
        ));
        let mut rows = both.rows(5).unwrap();
        let malformed = crate::exec_profiles::ExecProfileRecord {
            cwd_choices: vec![String::new()],
            ..p
        };
        rows.insert(
            (Table::ExecProfile, "exec-1".into()),
            to_json(&malformed).unwrap(),
        );
        assert!(matches!(
            State::from_rows(rows, 5),
            Err(DbError::Corrupt(_))
        ));
    }

    /// L9: one id is never both a connection profile and an execution profile, also not in a
    /// store whose rows were edited behind the daemon's back.
    #[test]
    fn a_profile_id_in_both_kinds_of_profile_is_damage() {
        let conn = crate::rooms::ProfileRecord {
            profile_id: "exec-1".into(),
            kind: "ssh".into(),
            env_label: "dev".into(),
            user: "u".into(),
            host: "h".into(),
            port: 22,
            database: None,
            tunnel: None,
            auth_method: "key".into(),
            key_id: None,
            read_only: false,
            registered_logs: vec![],
            db_tls: None,
            db_channel_binding: None,
            sensitive_columns: None,
            dialect: None,
            enabled: true,
            digest: [0; 32],
        };
        let mut state = base_state();
        state.rooms.profiles.insert("exec-1".into(), conn.clone());
        let rows = state.rows(5).unwrap();
        assert_eq!(State::from_rows(rows, 5).unwrap(), state, "alone: fine");
        state.exec_profiles.insert(
            "exec-1".into(),
            crate::exec_profiles::tests::exec_profile("exec-1"),
        );
        let rows = state.rows(5).unwrap();
        assert!(matches!(
            State::from_rows(rows, 5),
            Err(DbError::Corrupt(_))
        ));
    }

    /// A state with the AI group, a lane, an agent profile with a custom icon, one participant
    /// and the root folder.
    fn ai_group_state() -> State {
        use crate::ai_group::{AiSettings, ParticipantRecord};
        let mut s = base_state();
        let icon = AgentIconRecord::new(crate::ai_group::tests::png(64, 64, 100)).unwrap();
        let profile = ExecProfileRecord {
            handle: Some("codex".into()),
            icon: Some(format!("custom:{}", icon.sha256)),
            ..crate::exec_profiles::tests::exec_profile("exec-1")
        };
        s.exec_profiles.insert("exec-1".into(), profile);
        s.ai.icons.insert(icon.row_id(), icon);
        s.rooms.rooms.insert(
            "room-g".into(),
            RoomRecord {
                profile_id: String::new(),
                kind: crate::rooms::ROOM_KIND_AI_GROUP.into(),
                strict: false,
                folder: Some(crate::rooms::ChatFolderRecord {
                    name: "chat-aaaaabbbbb".into(),
                    file_id: crate::exec_profiles::FileIdRecord::Unix { dev: 1, ino: 9 },
                }),
                ..ssh_room("room-g")
            },
        );
        s.rooms.rooms.insert(
            "lane-1".into(),
            RoomRecord {
                group_id: Some("room-g".into()),
                ..ai_room("lane-1")
            },
        );
        let p = ParticipantRecord {
            group_id: "room-g".into(),
            profile_id: "exec-1".into(),
            invited_by: "dev-a".into(),
            invited_at: 1,
            enabled: true,
            manual_limited: None,
        };
        s.ai.participants.insert(p.row_id(), p);
        s.ai.settings = Some(AiSettings {
            root_canonical: r"D:\agents".into(),
            root_file_id: crate::exec_profiles::FileIdRecord::Unix { dev: 1, ino: 2 },
            revision: 3,
        });
        s
    }

    /// The AI group records exist only from schema 5 on, round-trip there, and a store that
    /// breaks a rule across them (a lane or participant without its group, a second group, a
    /// missing icon, a malformed row) is damage, never a guess. Absent, they are simply empty.
    #[test]
    fn ai_group_records_round_trip_and_their_rules_hold_at_load() {
        let empty = base_state();
        let rows = empty.rows(5).unwrap();
        assert!(!rows.keys().any(
            |(t, k)| matches!(t, Table::AiParticipant | Table::AgentIcon)
                || (*t == Table::State && k == AI_SETTINGS_ROW)
        ));
        assert_eq!(State::from_rows(rows, 5).unwrap(), empty, "absent: empty");

        let s = ai_group_state();
        assert!(matches!(s.rows(4), Err(DbError::Encode(_))));
        let rows = s.rows(5).unwrap();
        assert_eq!(State::from_rows(rows, 5).unwrap(), s);

        let damaged = |f: &dyn Fn(&mut PlainRows)| {
            let mut rows = s.rows(5).unwrap();
            f(&mut rows);
            State::from_rows(rows, 5)
        };
        #[allow(clippy::type_complexity)]
        let corrupt_cases: [(&str, Box<dyn Fn(&mut PlainRows)>); 8] = [
            (
                "participant removed, its lane left",
                Box::new(|r: &mut PlainRows| {
                    drop(r.remove(&(Table::AiParticipant, "room-g:exec-1".into())))
                }),
            ),
            (
                "lane names no execution profile",
                Box::new(|r: &mut PlainRows| {
                    let k = (Table::Room, "lane-1".to_string());
                    let b = String::from_utf8(r[&k].to_vec())
                        .unwrap()
                        .replace(r#""exec-1""#, r#""exec-9""#);
                    r.insert(k, Zeroizing::new(b.into_bytes()));
                }),
            ),
            (
                "group removed, lane left",
                Box::new(|r: &mut PlainRows| drop(r.remove(&(Table::Room, "room-g".into())))),
            ),
            (
                "second group in the same folder",
                Box::new(|r: &mut PlainRows| {
                    let g = r[&(Table::Room, "room-g".into())].clone();
                    let g = String::from_utf8(g.to_vec())
                        .unwrap()
                        .replace("room-g", "room-h");
                    r.insert(
                        (Table::Room, "room-h".into()),
                        Zeroizing::new(g.into_bytes()),
                    );
                }),
            ),
            (
                "icon removed",
                Box::new(|r: &mut PlainRows| {
                    let k = r
                        .keys()
                        .find(|(t, _)| *t == Table::AgentIcon)
                        .unwrap()
                        .clone();
                    r.remove(&k);
                }),
            ),
            (
                "participant under another id",
                Box::new(|r: &mut PlainRows| {
                    let b = r
                        .remove(&(Table::AiParticipant, "room-g:exec-1".into()))
                        .unwrap();
                    r.insert((Table::AiParticipant, "room-g:exec-2".into()), b);
                }),
            ),
            (
                "settings revision 0",
                Box::new(|r: &mut PlainRows| {
                    let k = (Table::State, AI_SETTINGS_ROW.to_string());
                    let b = String::from_utf8(r[&k].to_vec())
                        .unwrap()
                        .replace(r#""revision":3"#, r#""revision":0"#);
                    r.insert(k, Zeroizing::new(b.into_bytes()));
                }),
            ),
            (
                "profile of a participant without handle",
                Box::new(|r: &mut PlainRows| {
                    let k = (Table::ExecProfile, "exec-1".to_string());
                    let b = String::from_utf8(r[&k].to_vec())
                        .unwrap()
                        .replace(r#""handle":"codex","#, "");
                    r.insert(k, Zeroizing::new(b.into_bytes()));
                }),
            ),
        ];
        for (what, f) in corrupt_cases {
            assert!(matches!(damaged(&*f), Err(DbError::Corrupt(_))), "{what}");
        }
        // Without the participant and its lane (removed with their rows) it is still a valid
        // store.
        let mut alone = s.clone();
        alone.ai.participants.clear();
        alone.rooms.rooms.remove("lane-1");
        let rows = damaged(&|r: &mut PlainRows| {
            drop(r.remove(&(Table::AiParticipant, "room-g:exec-1".into())));
            drop(r.remove(&(Table::Room, "lane-1".into())));
        });
        assert_eq!(rows.unwrap(), alone);
    }

    /// A state with one of every orchestration record: a draft and an active (fired) schedule,
    /// a standing approval, an MCP registration, a verified version, feature switches and the
    /// MCP port.
    fn orch_state() -> State {
        use crate::orchestration::{self as o, tests as t};
        let mut s = base_state();
        s.exec_profiles.insert(
            "exec-1".into(),
            crate::exec_profiles::tests::exec_profile("exec-1"),
        );
        let mut schedules = o::Schedules::new();
        o::create_schedule(&mut schedules, t::draft("sch-d"), t::T0).unwrap();
        let other = o::ScheduleRecord {
            draft_owner: Some("run-2".into()),
            ..t::draft("sch-a")
        };
        o::create_schedule(&mut schedules, other, t::T0).unwrap();
        o::apply_schedule(
            &mut schedules,
            "sch-a",
            o::ScheduleState::Draft,
            t::approve(t::T0 + 10),
            t::T0,
        )
        .unwrap();
        o::advance_cursor(
            &mut schedules,
            "sch-a",
            None,
            "k1",
            t::T0 + 10,
            Some(t::T0 + 20),
        )
        .unwrap();
        s.orch.schedules = schedules;
        s.orch.standing.insert("sa-1".into(), t::standing("sa-1"));
        s.orch
            .registrations
            .insert("exec-1".into(), t::registration("exec-1"));
        let v = o::CliVerifiedVersionRecord {
            adapter: "codex".into(),
            version: "0.46.0".into(),
            marked_at_ms: t::T0,
        };
        s.orch.verified.insert(v.row_id(), v);
        s.orch.features = Some(o::AiFeatures {
            owner_toggles: [("scheduler".to_string(), true)].into(),
            revision: 2,
        });
        s.orch.mcp = Some(o::McpSettings {
            port: 47_831,
            revision: 1,
        });
        s
    }

    /// The orchestration records are absent in a new store, round-trip in schema 5, and a store
    /// with a malformed one, one under another id, or one that breaks a rule across records is
    /// damage, never a guess. Tampering with a sealed row is covered by the store tests.
    #[test]
    fn orchestration_records_round_trip_and_their_rules_hold_at_load() {
        use crate::orchestration::tests::T0;
        let empty = base_state();
        let rows = empty.rows(5).unwrap();
        assert!(!rows.keys().any(|(t, k)| {
            matches!(
                t,
                Table::Schedule
                    | Table::StandingApproval
                    | Table::McpRegistration
                    | Table::CliVerifiedVersion
            ) || (*t == Table::State && (k == AI_FEATURES_ROW || k == MCP_SETTINGS_ROW))
        }));

        let s = orch_state();
        assert!(matches!(s.rows(4), Err(DbError::Encode(_))));
        let rows = s.rows(5).unwrap();
        assert_eq!(
            rows.keys().filter(|(t, _)| *t == Table::Schedule).count(),
            2
        );
        assert_eq!(State::from_rows(rows, 5).unwrap(), s);

        let damaged = |f: &dyn Fn(&mut PlainRows)| {
            let mut rows = s.rows(5).unwrap();
            f(&mut rows);
            State::from_rows(rows, 5)
        };
        fn edit(r: &mut PlainRows, k: (Table, &str), from: &str, to: &str) {
            let k = (k.0, k.1.to_string());
            let b = String::from_utf8(r[&k].to_vec()).unwrap();
            assert!(b.contains(from), "{from} in {b}");
            r.insert(k, Zeroizing::new(b.replacen(from, to, 1).into_bytes()));
        }
        let too_late = format!(r#""expiresAtMs":{}"#, T0 + 31 * 86_400_000);
        let expires = format!(r#""expiresAtMs":{}"#, T0 + 86_400_000);
        #[allow(clippy::type_complexity)]
        let corrupt_cases: Vec<(&str, Box<dyn Fn(&mut PlainRows)>)> = vec![
            (
                "schedule under another id",
                Box::new(|r: &mut PlainRows| {
                    let b = r.remove(&(Table::Schedule, "sch-a".into())).unwrap();
                    r.insert((Table::Schedule, "sch-b".into()), b);
                }),
            ),
            (
                "schedule with an unknown field",
                Box::new(|r: &mut PlainRows| {
                    edit(r, (Table::Schedule, "sch-a"), "{", r#"{"x":1,"#)
                }),
            ),
            (
                "schedule of an unknown profile",
                Box::new(|r: &mut PlainRows| {
                    edit(
                        r,
                        (Table::Schedule, "sch-a"),
                        r#""agentProfileId":"exec-1""#,
                        r#""agentProfileId":"exec-9""#,
                    )
                }),
            ),
            (
                "schedule with a 60 s interval",
                Box::new(|r: &mut PlainRows| {
                    edit(
                        r,
                        (Table::Schedule, "sch-a"),
                        r#""intentJson":"{\"kind\":\"daily\",\"localTime\":\"03:00\"}""#,
                        r#""intentJson":"{\"kind\":\"interval\",\"everySec\":60}""#,
                    )
                }),
            ),
            (
                "active schedule without a next fire time",
                Box::new(|r: &mut PlainRows| {
                    edit(
                        r,
                        (Table::Schedule, "sch-a"),
                        &format!(r#""nextDueUtcMs":{}"#, T0 + 20),
                        r#""nextDueUtcMs":null"#,
                    )
                }),
            ),
            (
                "standing approval for more than 30 days",
                Box::new(move |r: &mut PlainRows| {
                    edit(r, (Table::StandingApproval, "sa-1"), &expires, &too_late)
                }),
            ),
            (
                "registration with a full path",
                Box::new(|r: &mut PlainRows| {
                    edit(
                        r,
                        (Table::McpRegistration, "exec-1"),
                        "~/.codex/config.toml",
                        "/home/me/.codex/config.toml",
                    )
                }),
            ),
            (
                "verified version under another id",
                Box::new(|r: &mut PlainRows| {
                    let b = r
                        .remove(&(Table::CliVerifiedVersion, "codex@0.46.0".into()))
                        .unwrap();
                    r.insert((Table::CliVerifiedVersion, "codex@0.47.0".into()), b);
                }),
            ),
            (
                "unknown feature name",
                Box::new(|r: &mut PlainRows| {
                    edit(
                        r,
                        (Table::State, AI_FEATURES_ROW),
                        r#""scheduler""#,
                        r#""rm_rf""#,
                    )
                }),
            ),
            (
                "feature stored as off",
                Box::new(|r: &mut PlainRows| {
                    edit(
                        r,
                        (Table::State, AI_FEATURES_ROW),
                        r#""scheduler":true"#,
                        r#""scheduler":false"#,
                    )
                }),
            ),
            (
                "MCP port 0",
                Box::new(|r: &mut PlainRows| {
                    edit(
                        r,
                        (Table::State, MCP_SETTINGS_ROW),
                        r#""port":47831"#,
                        r#""port":0"#,
                    )
                }),
            ),
        ];
        for (what, f) in corrupt_cases {
            assert!(matches!(damaged(&*f), Err(DbError::Corrupt(_))), "{what}");
        }
        // A rule across records: four open drafts of one run.
        let mut many = orch_state();
        for i in 0..3 {
            let d = crate::orchestration::tests::draft(&format!("sch-m{i}"));
            many.orch.schedules.insert(d.row_id(), d);
        }
        assert!(matches!(
            State::from_rows(many.rows(5).unwrap(), 5),
            Err(DbError::Corrupt(_))
        ));
    }

    /// M1: the AI events have a grammar for their `detail`; the earlier events keep theirs.
    #[test]
    fn the_details_of_ai_events_follow_a_grammar() {
        use AuditEvent::*;
        let others = [
            ExecProfileCreated,
            ExecProfileUpdated,
            ExecProfileApproved,
            ExecProfileDisabled,
            ExecIdentityMismatch,
            AiRoomCreated,
            AiRoomStarted,
            AiRoomEnded,
            LeaseTakeover,
            HistoryOrphanCleared,
        ];
        let good = [
            "profile=exec-1",
            "room=room-ai profile=exec-1 cwd=1",
            "profile=exec-2 reason=file_hash reason=canonical_path",
            "room=r1 generation=3 resume=0",
            "a=b.c_d:e-F",
        ];
        let long_key = format!("a{}=1", "b".repeat(31));
        let long_value = format!("k={}", "v".repeat(128));
        let bad = [
            "",
            " ",
            "profile=",
            "=x",
            "profile",
            "profile=exec-1 ",
            " profile=exec-1",
            "profile=exec-1  room=r",
            "Profile=x",
            "1a=x",
            "pro_file=x",
            "profile=a,b",
            "profile=a=b",
            "profile=a b",
            "profile='x'",
            "profile=\"x\"",
            "path=C:\\Tools\\codex.exe",
            "path=/usr/bin/codex",
            "path=a/b",
            "allow rm -rf /x",
            "profile=exec-1\n",
            "profile=허용",
            &format!("a{}=1", "b".repeat(32)),
            &format!("k={}", "v".repeat(129)),
        ];
        for event in others {
            for d in good {
                assert!(check_event_detail(event, Some(d)), "{event:?} {d}");
            }
            for d in [long_key.as_str(), long_value.as_str()] {
                assert!(check_event_detail(event, Some(d)), "{event:?} {d}");
            }
            for d in bad {
                assert!(!check_event_detail(event, Some(d)), "{event:?} {d:?}");
            }
        }
        // AiApproval: exactly the three pairs, in order.
        let ok = "request=req-1 option=opt_2 result=sent";
        assert!(check_event_detail(AiApproval, Some(ok)));
        for d in [
            "",
            "profile=exec-1",
            "request=r option=o",
            "option=o request=r result=s",
            "request=r option=o result=s extra=1",
            "request=r option=o result=s ",
            "request=r  option=o result=s",
            "request=r option=Yes,allow result=s",
            "request=r option=o result=s/t",
            "allow rm -rf /x",
            "request=r option=allow rm -rf /x result=s",
            "request=r option=o result=",
            "requestx=r option=o result=s",
        ] {
            assert!(!check_event_detail(AiApproval, Some(d)), "{d:?}");
        }
        assert!(!check_event_detail(AiApproval, None));
        // Made by the helper means accepted.
        let made = ai_approval_detail("req-01AB", "opt_2", "sent").unwrap();
        assert!(check_event_detail(AiApproval, Some(&made)));
        // Earlier events: only the general rule of `check_audit_detail`.
        for e in [ConfigChanged, RemoteCommand, RoomCreated] {
            assert!(check_event_detail(e, Some("network lan=on 'x' /a/b")));
        }
    }

    /// The stored names of the audit events are part of the format: never renamed.
    #[test]
    fn audit_event_names_are_stable() {
        let names = [
            (AuditEvent::RoomDeleted, "room_deleted"),
            (AuditEvent::ExecProfileCreated, "exec_profile_created"),
            (AuditEvent::ExecProfileUpdated, "exec_profile_updated"),
            (AuditEvent::ExecProfileApproved, "exec_profile_approved"),
            (AuditEvent::ExecProfileDisabled, "exec_profile_disabled"),
            (AuditEvent::ExecIdentityMismatch, "exec_identity_mismatch"),
            (AuditEvent::AiRoomCreated, "ai_room_created"),
            (AuditEvent::AiRoomStarted, "ai_room_started"),
            (AuditEvent::AiRoomEnded, "ai_room_ended"),
            (AuditEvent::LeaseTakeover, "lease_takeover"),
            (AuditEvent::AiApproval, "ai_approval"),
            (AuditEvent::HistoryOrphanCleared, "history_orphan_cleared"),
            (AuditEvent::DeviceCertRenewed, "device_cert_renewed"),
            (AuditEvent::ConnectionRefused, "connection_refused"),
            (AuditEvent::HistoryCleared, "history_cleared"),
            (AuditEvent::CliSessionsEnded, "cli_sessions_ended"),
            (AuditEvent::ServerCertRenewed, "server_cert_renewed"),
            (AuditEvent::ServerKeyPrepared, "server_key_prepared"),
            (AuditEvent::ServerKeyCancelled, "server_key_cancelled"),
            (AuditEvent::ServerKeyReplaced, "server_key_replaced"),
            (AuditEvent::DeviceCaReplaced, "device_ca_replaced"),
            (AuditEvent::RetentionPruned, "retention_pruned"),
            (
                AuditEvent::AiGroupParticipantChanged,
                "ai_group_participant_changed",
            ),
            (AuditEvent::AiSettingsChanged, "ai_settings_changed"),
            (AuditEvent::McpFeatureChanged, "mcp_feature_changed"),
            (AuditEvent::McpSettingsChanged, "mcp_settings_changed"),
            (AuditEvent::CliVerifiedChanged, "cli_verified_changed"),
            (
                AuditEvent::McpRegistrationChanged,
                "mcp_registration_changed",
            ),
            (
                AuditEvent::McpStaticTokenChanged,
                "mcp_static_token_changed",
            ),
            (AuditEvent::ScheduleChanged, "schedule_changed"),
            (AuditEvent::AttachPlaced, "attach_placed"),
            (
                AuditEvent::BrowserCredentialFill,
                "browser_credential_fill",
            ),
            (
                AuditEvent::BrowserCredentialApproval,
                "browser_credential_approval",
            ),
            (AuditEvent::BrowserRemoteControl, "browser_remote_control"),
        ];
        for (event, name) in names {
            assert_eq!(
                serde_json::to_string(&event).unwrap(),
                format!("\"{name}\"")
            );
            let body =
                encode_audit_detail(OffsetDateTime::UNIX_EPOCH, event, None, Some("x=1")).unwrap();
            let row: AuditRow = from_json(&body, "audit").unwrap();
            assert_eq!(row.event, event);
        }
    }

    /// `aiApproval` holds ids and fixed words only: never prompt, typed or output text.
    #[test]
    fn an_ai_approval_detail_holds_ids_only() {
        let d = ai_approval_detail("req-01AB", "opt_2", "sent").unwrap();
        assert_eq!(d, "request=req-01AB option=opt_2 result=sent");
        assert!(check_audit_detail(&d));
        let long = "a".repeat(MAX_AI_APPROVAL_VALUE + 1);
        for (r, o, s) in [
            ("", "o", "sent"),
            ("r", "o", ""),
            ("r x", "o", "sent"),
            ("r", "o result=handled", "sent"),
            ("r", "o=1", "sent"),
            ("r", "Yes, allow rm -rf", "sent"),
            ("r", "o", "sent\n"),
            ("r", "허용", "sent"),
            (long.as_str(), "o", "sent"),
        ] {
            assert_eq!(ai_approval_detail(r, o, s), None, "{r:?} {o:?} {s:?}");
        }
        let max = "a".repeat(MAX_AI_APPROVAL_VALUE);
        let d = ai_approval_detail(&max, &max, &max).unwrap();
        assert!(check_audit_detail(&d), "fits the audit limit");
    }
}
