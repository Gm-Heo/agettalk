//! SSH/DB room configuration records (schema 3, design `ssh-db-rooms-and-mobile.md` S5).
//!
//! Every record here is a **sealed record**, exactly like a device: one row per record in a table
//! of its own, sealed under the store, schema, table and row id, and covered by the root hash
//! (`db.rs`). Nothing is a plain SQL column, so editing, swapping, removing or replaying a row is
//! detected like for devices.
//!
//! This crate only keeps the data. It never interprets a profile, never decrypts an SSH key and
//! never checks a signature: the daemon validates everything with `bridge-rooms` and
//! `bridge-remote` before it writes, and again when it loads. What is checked here is the shape:
//! every field present (`null` where it may be empty), nothing unknown, sizes bounded, and a row
//! stored under the id that its content gives.
//!
//! Row ids are derived from the content where the content is the identity (host keys, approval
//! keys), so the same key can only ever be stored once, and the row id never shows a host name.
//!
//! Unlike devices, these records **may be removed** (a forgotten host key, a removed SSH key, a
//! revoked approval key). A removal is part of one commit and changes the root like any change.

use std::collections::BTreeMap;

use bridge_security::rng::sha256;
use serde::{Deserialize, Deserializer, Serialize};

/// Largest encrypted OpenSSH private key file (as `bridge_remote::secret::MAX_KEY_FILE_BYTES`).
pub const MAX_SSH_KEY_BLOB: usize = 16 * 1024;
/// Largest DB TLS trust anchor (as `bridge_rooms::profile::MAX_TLS_ANCHOR_BYTES`).
pub const MAX_TLS_ANCHOR: usize = 16 * 1024;
/// A P-256 SubjectPublicKeyInfo is exactly 91 bytes; anything up to this is kept as is.
pub const MAX_SPKI: usize = 256;
/// Any one text field (host names, paths, ids, names).
const MAX_TEXT: usize = 2048;
/// Registered log paths of one profile.
const MAX_LOGS: usize = 64;
/// Devices with grants in one room.
const MAX_GRANTS: usize = 64;

/// A nullable field that must be present (serde would read a missing one as `null`).
pub(crate) fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    Option::deserialize(d)
}

/// Bytes as standard base64 text.
mod b64 {
    use bridge_security::rng::{b64std, b64std_decode};
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&b64std(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        b64std_decode(&text).ok_or_else(|| D::Error::custom("bad base64"))
    }
}

/// 32 bytes as lowercase hex.
mod hex32 {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::hex(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(d)?;
        super::unhex32(&text).ok_or_else(|| D::Error::custom("bad hex"))
    }
}

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (i, pair) in b.chunks(2).enumerate() {
        out[i] = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
}

/// A row id from a domain and length-prefixed parts: 32 lowercase hex characters.
fn derived_id(domain: &str, parts: &[&[u8]]) -> String {
    let mut b = Vec::with_capacity(128);
    for part in std::iter::once(domain.as_bytes()).chain(parts.iter().copied()) {
        b.extend_from_slice(&(part.len() as u64).to_be_bytes());
        b.extend_from_slice(part);
    }
    hex(&sha256(&b)[..16])
}

/// Characters that are invisible or change the direction or look of text around them: every
/// Unicode `Cf` (format) character (soft hyphen, Arabic/Syriac marks, the Mongolian vowel
/// separator, zero-width space/joiners, LRM/RLM, bidi embeddings, overrides and isolates, word
/// joiner, invisible operators, BOM, interlinear annotation, shorthand and musical format
/// controls, tag characters), the combining grapheme joiner and the line/paragraph separators.
/// A host, path or name holding one can look like another on the PC's screen.
fn is_invisible_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

/// Text that may be **written**: non-empty, bounded, no control and no invisible or
/// direction-changing character ([`is_invisible_char`]).
pub(crate) fn text_ok(s: &str) -> bool {
    text_loadable(s) && !s.chars().any(is_invisible_char)
}

/// Text that is **read back**: the rule before invisible characters were refused. Loading keeps
/// it, so that a record written under it can never make the store fail to open; the daemon
/// checks every loaded value again with its own, stricter rules before it uses it.
pub(crate) fn text_loadable(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_TEXT && !s.chars().any(char::is_control)
}

fn opt_ok(s: &Option<String>, text_ok: fn(&str) -> bool) -> bool {
    s.as_deref().is_none_or(text_ok)
}

/// The SSH hop of a tunnelled DB profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelRecord {
    pub user: String,
    pub host: String,
    pub port: u16,
    pub auth_method: String,
    #[serde(deserialize_with = "present")]
    pub key_id: Option<String>,
}

/// The PC-registered TLS trust of a DB profile: one DER certificate and an optional name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbTlsRecord {
    #[serde(with = "b64")]
    pub anchor_der: Vec<u8>,
    #[serde(deserialize_with = "present")]
    pub server_name: Option<String>,
}

/// Every field of a connection profile (`bridge_rooms::profile::ProfileSpec`), its dialect,
/// whether it is enabled, and its digest. No secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileRecord {
    pub profile_id: String,
    /// `ssh` or `db`.
    pub kind: String,
    /// `prod` or `dev`.
    pub env_label: String,
    pub user: String,
    pub host: String,
    pub port: u16,
    /// DB only.
    #[serde(deserialize_with = "present")]
    pub database: Option<String>,
    #[serde(deserialize_with = "present")]
    pub tunnel: Option<TunnelRecord>,
    pub auth_method: String,
    #[serde(deserialize_with = "present")]
    pub key_id: Option<String>,
    pub read_only: bool,
    pub registered_logs: Vec<String>,
    #[serde(deserialize_with = "present")]
    pub db_tls: Option<DbTlsRecord>,
    /// PostgreSQL only: SCRAM channel binding, `ifOffered` when relaxed. Absent (and never
    /// written) for the default (`required`), so records written before it existed, and their
    /// seals, are unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db_channel_binding: Option<String>,
    /// DB only: `mysql`, `mariadb`, `postgres` or `oracle`.
    #[serde(deserialize_with = "present")]
    pub dialect: Option<String>,
    pub enabled: bool,
    /// `profile_digest` of the content, as it was when it was written. The daemon recomputes it
    /// at load and refuses a profile whose digest differs.
    #[serde(with = "hex32")]
    pub digest: [u8; 32],
}

impl ProfileRecord {
    pub fn row_id(&self) -> String {
        self.profile_id.clone()
    }

    /// As read from the store (the older, more lenient text rule: see [`text_loadable`]).
    pub(crate) fn well_formed(&self) -> bool {
        self.checked(text_loadable)
    }

    /// As it may be written now ([`text_ok`]).
    pub(crate) fn well_formed_strict(&self) -> bool {
        self.checked(text_ok)
    }

    fn checked(&self, text_ok: fn(&str) -> bool) -> bool {
        let tunnel_ok = self.tunnel.as_ref().is_none_or(|t| {
            text_ok(&t.user)
                && text_ok(&t.host)
                && text_ok(&t.auth_method)
                && opt_ok(&t.key_id, text_ok)
        });
        let tls_ok = self.db_tls.as_ref().is_none_or(|t| {
            !t.anchor_der.is_empty()
                && t.anchor_der.len() <= MAX_TLS_ANCHOR
                && opt_ok(&t.server_name, text_ok)
        });
        [
            &self.profile_id,
            &self.kind,
            &self.env_label,
            &self.user,
            &self.host,
            &self.auth_method,
        ]
        .into_iter()
        .all(|s| text_ok(s))
            && opt_ok(&self.database, text_ok)
            && opt_ok(&self.key_id, text_ok)
            && opt_ok(&self.dialect, text_ok)
            && opt_ok(&self.db_channel_binding, text_ok)
            && tunnel_ok
            && tls_ok
            && self.registered_logs.len() <= MAX_LOGS
            && self.registered_logs.iter().all(|l| text_ok(l))
    }
}

/// A host key of one SSH endpoint (`host` as registered in a profile, lowercase, and `port`):
/// trusted by the PC owner, or pending, waiting for the owner's approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostKeyRecord {
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    /// OpenSSH form, `SHA256:...`.
    pub fingerprint: String,
    /// `false`: pending. There is at most one pending key per endpoint.
    pub trusted: bool,
}

impl HostKeyRecord {
    /// Trusted keys: one row per endpoint and fingerprint. Pending: one row per endpoint.
    pub fn row_id(&self) -> String {
        let port = self.port.to_be_bytes();
        if self.trusted {
            derived_id(
                "agettalk-hostkey-trusted-v1",
                &[self.host.as_bytes(), &port, self.fingerprint.as_bytes()],
            )
        } else {
            Self::pending_row_id(&self.host, self.port)
        }
    }

    /// The row of the pending key of an endpoint, whatever its fingerprint.
    pub fn pending_row_id(host: &str, port: u16) -> String {
        derived_id(
            "agettalk-hostkey-pending-v1",
            &[host.as_bytes(), &port.to_be_bytes()],
        )
    }

    /// As read from the store (the older, more lenient text rule: see [`text_loadable`]).
    pub(crate) fn well_formed(&self) -> bool {
        self.checked(text_loadable)
    }

    /// As it may be written now ([`text_ok`]).
    pub(crate) fn well_formed_strict(&self) -> bool {
        self.checked(text_ok)
    }

    fn checked(&self, text_ok: fn(&str) -> bool) -> bool {
        text_ok(&self.host)
            && text_ok(&self.algorithm)
            && text_ok(&self.fingerprint)
            && self.host == self.host.to_ascii_lowercase()
    }
}

/// An encrypted OpenSSH private key, imported on the PC. `blob` is the file exactly as it was
/// checked at import: still encrypted. Nothing here or in the daemon ever decrypts it for
/// storing; it is decrypted only in memory for one connection (`bridge-remote`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshKeyRecord {
    pub key_id: String,
    /// The owner's name for it.
    pub name: String,
    pub algorithm: String,
    /// Of the public key, `SHA256:...`.
    pub fingerprint: String,
    /// The cipher of the file (`aes256-ctr` or `aes256-gcm@openssh.com`).
    pub cipher: String,
    /// RFC 3339.
    pub imported_at: String,
    #[serde(with = "b64")]
    pub blob: Vec<u8>,
}

impl std::fmt::Debug for SshKeyRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshKeyRecord")
            .field("key_id", &self.key_id)
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl SshKeyRecord {
    pub fn row_id(&self) -> String {
        self.key_id.clone()
    }

    /// As read from the store (the older, more lenient text rule: see [`text_loadable`]).
    pub(crate) fn well_formed(&self) -> bool {
        self.checked(text_loadable)
    }

    /// As it may be written now ([`text_ok`]).
    pub(crate) fn well_formed_strict(&self) -> bool {
        self.checked(text_ok)
    }

    fn checked(&self, text_ok: fn(&str) -> bool) -> bool {
        [
            &self.key_id,
            &self.name,
            &self.algorithm,
            &self.fingerprint,
            &self.cipher,
            &self.imported_at,
        ]
        .into_iter()
        .all(|s| text_ok(s))
            && !self.blob.is_empty()
            && self.blob.len() <= MAX_SSH_KEY_BLOB
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalKeyState {
    /// Enrolled from the phone; the PC owner has not compared the code yet.
    Pending,
    /// The PC owner compared the six-digit code and approved it.
    Approved,
}

/// A device's approval public key (P-256 SPKI), and the server nonce of its six-digit code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalKeyRecord {
    pub device_id: String,
    #[serde(with = "b64")]
    pub spki: Vec<u8>,
    pub state: ApprovalKeyState,
    /// The nonce that the code was made with (`bridge_rooms::challenge::enrollment_code`).
    #[serde(with = "hex32")]
    pub code_nonce: [u8; 32],
    /// RFC 3339.
    pub enrolled_at: String,
}

impl ApprovalKeyRecord {
    pub fn row_id(&self) -> String {
        Self::row_id_of(&self.device_id, &self.spki)
    }

    pub fn row_id_of(device_id: &str, spki: &[u8]) -> String {
        derived_id("agettalk-approvalkey-v1", &[device_id.as_bytes(), spki])
    }

    /// As read from the store (the older, more lenient text rule: see [`text_loadable`]).
    pub(crate) fn well_formed(&self) -> bool {
        self.checked(text_loadable)
    }

    /// As it may be written now ([`text_ok`]).
    pub(crate) fn well_formed_strict(&self) -> bool {
        self.checked(text_ok)
    }

    fn checked(&self, text_ok: fn(&str) -> bool) -> bool {
        text_ok(&self.device_id)
            && text_ok(&self.enrolled_at)
            && !self.spki.is_empty()
            && self.spki.len() <= MAX_SPKI
    }
}

/// The room kind of an AI CLI room (schema 5, design `ai-cli-rooms.md` §5.1).
pub const ROOM_KIND_AI: &str = "ai";

/// A room: its profile, the device that made it, and its ACL (device id → permission names).
///
/// From schema 5 on the record always has `cwd_index` and `cwd_canonical`, as values or `null`
/// (`present`): both are set for an AI room and `null` for every other room, including every
/// room that was made before schema 5. A schema 3 or 4 record has neither field
/// ([`RoomRowV3`]), and an AI room can't be written there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoomRecord {
    pub room_id: String,
    /// A connection profile (`ssh`, `db`) or an execution profile ([`ROOM_KIND_AI`]).
    pub profile_id: String,
    /// `ssh`, `db` or `ai`, copied from the profile when the room was made.
    pub kind: String,
    pub creator_device_id: String,
    pub name: String,
    /// Always `false` for an AI room.
    pub strict: bool,
    pub acl: BTreeMap<String, Vec<String>>,
    /// AI rooms only: the index into the execution profile's `cwdChoices` that the room was
    /// made with.
    #[serde(deserialize_with = "present")]
    pub cwd_index: Option<u8>,
    /// AI rooms only: the canonical folder at `cwd_index` when the room was made. Kept so the
    /// room still says which folder it was for after the PC owner removed or reordered the
    /// choices of the profile. The daemon compares it with the profile's current choice before
    /// a start; it never runs in a folder taken only from here.
    #[serde(deserialize_with = "present")]
    pub cwd_canonical: Option<String>,
}

/// A room record of schema 3 and 4: the same without the AI room fields.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RoomRowV3 {
    room_id: String,
    profile_id: String,
    kind: String,
    creator_device_id: String,
    name: String,
    strict: bool,
    acl: BTreeMap<String, Vec<String>>,
}

impl RoomRowV3 {
    pub(crate) fn into_record(self) -> RoomRecord {
        RoomRecord {
            room_id: self.room_id,
            profile_id: self.profile_id,
            kind: self.kind,
            creator_device_id: self.creator_device_id,
            name: self.name,
            strict: self.strict,
            acl: self.acl,
            cwd_index: None,
            cwd_canonical: None,
        }
    }
}

impl RoomRecord {
    pub fn row_id(&self) -> String {
        self.room_id.clone()
    }

    /// Its form in a schema 3 or 4 store. `None` for an AI room, or for anything else that has
    /// a value only schema 5 can hold: it would be lost without a word.
    pub(crate) fn before_ai(&self) -> Option<RoomRowV3> {
        if self.kind == ROOM_KIND_AI || self.cwd_index.is_some() || self.cwd_canonical.is_some() {
            return None;
        }
        Some(RoomRowV3 {
            room_id: self.room_id.clone(),
            profile_id: self.profile_id.clone(),
            kind: self.kind.clone(),
            creator_device_id: self.creator_device_id.clone(),
            name: self.name.clone(),
            strict: self.strict,
            acl: self.acl.clone(),
        })
    }

    /// As read from the store (the older, more lenient text rule: see [`text_loadable`]).
    pub(crate) fn well_formed(&self) -> bool {
        self.checked(text_loadable)
    }

    /// As it may be written now ([`text_ok`]).
    pub(crate) fn well_formed_strict(&self) -> bool {
        self.checked(text_ok)
    }

    fn checked(&self, text_ok: fn(&str) -> bool) -> bool {
        // An AI room has both folder fields and is never strict; any other room has neither.
        let ai = self.kind == ROOM_KIND_AI;
        let cwd_ok = match (self.cwd_index, &self.cwd_canonical) {
            (None, None) => !ai,
            (Some(i), Some(folder)) => {
                ai && !self.strict
                    && usize::from(i) < crate::exec_profiles::MAX_CWD_CHOICES
                    && crate::exec_profiles::path_ok(folder)
            }
            _ => false,
        };
        [
            &self.room_id,
            &self.profile_id,
            &self.kind,
            &self.creator_device_id,
            &self.name,
        ]
        .into_iter()
        .all(|s| text_ok(s))
            && cwd_ok
            && self.acl.len() <= MAX_GRANTS
            && self
                .acl
                .iter()
                .all(|(d, p)| text_ok(d) && p.len() <= 8 && p.iter().all(|x| text_ok(x)))
    }
}

/// Which kind of room record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoomsKind {
    Profile,
    HostKey,
    SshKey,
    ApprovalKey,
    Room,
}

/// One record of any kind.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // a few per commit; boxing would leak into every caller
pub enum RoomsRecord {
    Profile(ProfileRecord),
    HostKey(HostKeyRecord),
    SshKey(SshKeyRecord),
    ApprovalKey(ApprovalKeyRecord),
    Room(RoomRecord),
}

/// One change, applied in order with the others of the same commit.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // a few per commit
pub enum RoomsOp {
    /// Insert or replace the record under its row id.
    Put(RoomsRecord),
    /// Remove the record with this row id. Refused if there is none.
    Remove(RoomsKind, String),
    /// Remove the record with this row id if there is one (clean-up of rows the daemon stopped
    /// using at load, such as expired or orphaned approval keys: idempotent, so a write whose
    /// outcome was unknown can simply be planned again).
    Purge(RoomsKind, String),
}

/// Every room record of the store, by row id.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoomsRecords {
    pub profiles: BTreeMap<String, ProfileRecord>,
    pub host_keys: BTreeMap<String, HostKeyRecord>,
    pub ssh_keys: BTreeMap<String, SshKeyRecord>,
    pub approval_keys: BTreeMap<String, ApprovalKeyRecord>,
    pub rooms: BTreeMap<String, RoomRecord>,
}

impl RoomsRecords {
    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty()
            && self.host_keys.is_empty()
            && self.ssh_keys.is_empty()
            && self.approval_keys.is_empty()
            && self.rooms.is_empty()
    }

    /// Remove one record; `false` if there was none.
    fn remove(&mut self, kind: RoomsKind, id: &str) -> bool {
        match kind {
            RoomsKind::Profile => self.profiles.remove(id).is_some(),
            RoomsKind::HostKey => self.host_keys.remove(id).is_some(),
            RoomsKind::SshKey => self.ssh_keys.remove(id).is_some(),
            RoomsKind::ApprovalKey => self.approval_keys.remove(id).is_some(),
            RoomsKind::Room => self.rooms.remove(id).is_some(),
        }
    }

    /// Apply `ops` in order. `Err` (nothing applied to `self`) for a malformed record or a
    /// removal ([`RoomsOp::Remove`]) of a record that does not exist.
    pub(crate) fn apply(&mut self, ops: Vec<RoomsOp>) -> Result<(), &'static str> {
        let mut next = self.clone();
        for op in ops {
            match op {
                RoomsOp::Put(record) => {
                    if !record.well_formed() {
                        return Err("a room record is malformed");
                    }
                    match record {
                        RoomsRecord::Profile(r) => drop(next.profiles.insert(r.row_id(), r)),
                        RoomsRecord::HostKey(r) => drop(next.host_keys.insert(r.row_id(), r)),
                        RoomsRecord::SshKey(r) => drop(next.ssh_keys.insert(r.row_id(), r)),
                        RoomsRecord::ApprovalKey(r) => {
                            drop(next.approval_keys.insert(r.row_id(), r))
                        }
                        RoomsRecord::Room(r) => drop(next.rooms.insert(r.row_id(), r)),
                    }
                }
                RoomsOp::Purge(kind, id) => {
                    let _ = next.remove(kind, &id);
                }
                RoomsOp::Remove(kind, id) => {
                    if !next.remove(kind, &id) {
                        return Err("no such room record");
                    }
                }
            }
        }
        *self = next;
        Ok(())
    }
}

impl RoomsRecord {
    /// Whether it may be written (the strict text rule, [`text_ok`]).
    pub(crate) fn well_formed(&self) -> bool {
        match self {
            Self::Profile(r) => r.well_formed_strict(),
            Self::HostKey(r) => r.well_formed_strict(),
            Self::SshKey(r) => r.well_formed_strict(),
            Self::ApprovalKey(r) => r.well_formed_strict(),
            Self::Room(r) => r.well_formed_strict(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn room(name: &str) -> RoomRecord {
        RoomRecord {
            room_id: "room-1".into(),
            profile_id: "prof-1".into(),
            kind: "ssh".into(),
            creator_device_id: "dev-a".into(),
            name: name.into(),
            strict: false,
            acl: BTreeMap::new(),
            cwd_index: None,
            cwd_canonical: None,
        }
    }

    /// An AI room has both folder fields and is not strict; no other room has either field.
    #[test]
    fn only_an_ai_room_has_a_folder() {
        let ai = RoomRecord {
            kind: ROOM_KIND_AI.into(),
            cwd_index: Some(3),
            cwd_canonical: Some(r"D:\work\app".into()),
            ..room("ai room")
        };
        assert!(ai.well_formed_strict());
        assert!(ai.before_ai().is_none(), "no schema 3/4 form");
        for bad in [
            RoomRecord {
                cwd_index: None,
                ..ai.clone()
            },
            RoomRecord {
                cwd_canonical: None,
                ..ai.clone()
            },
            RoomRecord {
                cwd_index: None,
                cwd_canonical: None,
                ..ai.clone()
            },
            RoomRecord {
                strict: true,
                ..ai.clone()
            },
            RoomRecord {
                cwd_index: Some(16),
                ..ai.clone()
            },
            RoomRecord {
                cwd_canonical: Some(String::new()),
                ..ai.clone()
            },
            RoomRecord {
                cwd_canonical: Some("D:\\a\u{0}b".into()),
                ..ai.clone()
            },
            RoomRecord {
                kind: "ssh".into(),
                ..ai.clone()
            },
        ] {
            assert!(!bad.well_formed(), "{bad:?}");
        }
        let ssh = room("ssh room");
        assert!(ssh.well_formed_strict());
        assert!(ssh.before_ai().is_some());
    }

    /// Bidi controls, zero-width and other format characters are never written; a record that
    /// already holds one still loads (the daemon re-checks it), so the store keeps opening.
    #[test]
    fn invisible_and_bidi_characters_are_never_written() {
        let mut records = RoomsRecords::default();
        for bad in [
            "ops\u{202E}gol",
            "a\u{2066}b",
            "a\u{200B}b",
            "a\u{200D}b",
            "a\u{FEFF}b",
            "a\u{00AD}b",
            "a\u{061C}b",
            "a\u{2028}b",
            "a\u{E0041}b",
            "a\u{180E}b",
        ] {
            let put = RoomsOp::Put(RoomsRecord::Room(room(bad)));
            assert_eq!(
                records.apply(vec![put]),
                Err("a room record is malformed"),
                "{bad:?}"
            );
            assert!(room(bad).well_formed(), "still loads: {bad:?}");
        }
        assert!(records.is_empty());
        let put = RoomsOp::Put(RoomsRecord::Room(room("운영 서버 1")));
        records.apply(vec![put]).unwrap();
        // `Purge` is idempotent; `Remove` of a missing row is refused.
        let purge = || RoomsOp::Purge(RoomsKind::Room, "room-1".into());
        records.apply(vec![purge(), purge()]).unwrap();
        assert!(records.is_empty());
        assert!(
            records
                .apply(vec![RoomsOp::Remove(RoomsKind::Room, "room-1".into())])
                .is_err()
        );
    }
}
