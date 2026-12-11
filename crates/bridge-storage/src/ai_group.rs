//! The single AI talk group (design `ai-talk-group.md` §1, store schema 5, edited in place: no
//! migration, owner decision 2026-12-08).
//!
//! * The group itself is a [`crate::rooms::RoomRecord`] of kind [`crate::rooms::ROOM_KIND_AI_GROUP`],
//!   its hidden lanes are AI rooms (`kind="ai"`) with a `group_id`. The room invariants (at most
//!   one group, no lane without its group, a group's lanes go with it) are kept by
//!   [`crate::rooms::RoomsRecords`] and checked again here for the whole state.
//! * [`ParticipantRecord`]: one sealed row per invited agent in the `ai_participant` table.
//! * [`AiSettings`]: the optional state row `ai_settings` (the PC owner's root folder).
//! * [`AgentIconRecord`]: one sealed row per custom agent icon (PNG bytes) in the `agent_icon`
//!   table, keyed by the SHA-256 of the bytes.
//!
//! Like the rest of this crate, this keeps data and its shape. It does not depend on
//! `bridge-rooms`: the handle rule below is a copy of `bridge_rooms::talk::AgentHandle::new` and
//! the adapter kinds are `bridge_rooms::talk::AdapterKind::as_str`; the caller validates with
//! `bridge-rooms` too. The rules that span records ([`check`]) are enforced in every write path
//! of the store ([`settle`]) and again when the store loads (damage, not a guess).

use std::collections::{BTreeMap, BTreeSet};

use bridge_security::rng::sha256;
use serde::{Deserialize, Serialize};

use crate::db::State;
use crate::exec_profiles::{ExecProfiles, ExecStateRecord, FileIdRecord, path_ok};
use crate::rooms::{ROOM_KIND_AI_GROUP, hex, present, text_loadable, text_ok};

/// Agents in the group (design §8, SEC-TALK-11).
pub const MAX_PARTICIPANTS: usize = 6;
/// Stored lanes of one chat room (with the room itself the history's room set of 64, so one
/// room's page reads every lane). Per room since 2026-12-10 (any number of rooms).
pub const MAX_LANES_PER_GROUP: usize = 63;
/// Custom icons in the store, referenced or not (design §1.5).
pub const MAX_CUSTOM_ICONS: usize = 24;
/// Largest custom icon file.
pub const MAX_ICON_BYTES: usize = 32 * 1024;
/// Smallest and largest side of a (square) custom icon, in pixels.
pub const MIN_ICON_SIDE: u32 = 32;
pub const MAX_ICON_SIDE: u32 = 256;

/// Longest agent handle (as `bridge_rooms::talk::MAX_HANDLE_BYTES`).
pub const MAX_HANDLE_BYTES: usize = 32;
/// The handle that means every agent: never a profile's handle.
pub const RESERVED_HANDLE: &str = "all";
/// Handles no profile may have: [`RESERVED_HANDLE`] and the labels the Bridge shows as a sender
/// or actor (as `bridge_rooms::talk::AgentHandle::new`).
pub const RESERVED_HANDLES: [&str; 5] = [RESERVED_HANDLE, "owner", "schedule", "system", "bridge"];
/// `bridge_rooms::talk::AdapterKind::as_str`, the default first.
pub const ADAPTER_KINDS: [&str; 4] = ["generic", "claude", "codex", "gemini"];
pub const ADAPTER_GENERIC: &str = "generic";
/// `cwdPolicy`: the profile's own folder list (the default), or the PC's root folder and its
/// direct subfolders. Inside the digest (changing it needs the owner's approval again).
pub const CWD_POLICY_CHOICES: &str = "choices";
pub const CWD_POLICY_ROOT: &str = "root";
/// The prefixes of an icon reference.
pub const ICON_PRESET: &str = "preset:";
pub const ICON_CUSTOM: &str = "custom:";
const MAX_PRESET_ID: usize = 32;

const PNG_MAGIC: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];

// ------------------------------------------------------------------ profile metadata rules

/// `[a-z][a-z0-9_-]{0,31}` and not one of [`RESERVED_HANDLES`]: exactly
/// `bridge_rooms::talk::AgentHandle::new`.
pub fn handle_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_HANDLE_BYTES
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
        && !RESERVED_HANDLES.contains(&s)
}

pub fn adapter_kind_ok(s: &str) -> bool {
    ADAPTER_KINDS.contains(&s)
}

pub fn cwd_policy_ok(s: &str) -> bool {
    s == CWD_POLICY_CHOICES || s == CWD_POLICY_ROOT
}

/// `preset:<id>` (`[a-z0-9][a-z0-9_-]{0,31}`; which ids exist is the apps' fixed list) or
/// `custom:<64 lowercase hex>` (the SHA-256 of an [`AgentIconRecord`]).
pub fn icon_ref_ok(s: &str) -> bool {
    if let Some(id) = s.strip_prefix(ICON_PRESET) {
        let b = id.as_bytes();
        return !b.is_empty()
            && b.len() <= MAX_PRESET_ID
            && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
            && b.iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-');
    }
    custom_icon(s).is_some()
}

/// The icon id (SHA-256 hex) of a `custom:` reference, if it is one and well formed.
pub fn custom_icon(s: &str) -> Option<&str> {
    let id = s.strip_prefix(ICON_CUSTOM)?;
    sha_hex_ok(id).then_some(id)
}

fn sha_hex_ok(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

// ------------------------------------------------------------------ icons

/// Why a custom icon is refused. Nothing is decoded: the chunk structure is walked and checked,
/// the image data is not decompressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IconError {
    #[error("the icon is larger than 32 KiB")]
    TooLarge,
    /// No PNG signature, or a chunk that is cut, has a wrong CRC, is not allowed (text,
    /// metadata, ICC profile, any unknown type), no `IDAT`, or anything after `IEND`.
    #[error("the icon is not a PNG file")]
    NotPng,
    #[error("the icon has no valid PNG header (IHDR)")]
    NoHeader,
    #[error("the icon is not square")]
    NotSquare,
    #[error("the icon must be 32 to 256 pixels wide")]
    BadSize,
}

/// The CRC-32 of PNG chunks (ISO 3309, polynomial `0xedb88320`), by a table made at compile
/// time (no dependency).
const CRC_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut n = 0;
    while n < 256 {
        let mut c = n as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[n] = c;
        n += 1;
    }
    table
};

/// CRC-32 over `parts` one after the other.
pub(crate) fn crc32(parts: &[&[u8]]) -> u32 {
    let mut c = 0xffff_ffff_u32;
    for part in parts {
        for &b in *part {
            c = CRC_TABLE[((c ^ u32::from(b)) & 0xff) as usize] ^ (c >> 8);
        }
    }
    c ^ 0xffff_ffff
}

/// The chunk types an icon may have: the critical ones and three harmless ancillary ones.
/// Everything else (`iCCP`, `zTXt`, `tEXt`, `iTXt`, `eXIf`, any unknown type) is refused, so no
/// text, metadata or profile parser on the phone ever sees attacker bytes (T71).
const ICON_CHUNKS: [&[u8; 4]; 8] = [
    b"IHDR", b"PLTE", b"tRNS", b"IDAT", b"IEND", b"gAMA", b"sRGB", b"pHYs",
];

/// One chunk at the start of `b`: its type, its data and the bytes after it. `None` when it is
/// cut (its length is more than the bytes left) or its CRC (over type and data) is wrong.
fn next_chunk(b: &[u8]) -> Option<([u8; 4], &[u8], &[u8])> {
    let len = usize::try_from(u32::from_be_bytes(b.get(0..4)?.try_into().ok()?)).ok()?;
    let kind: [u8; 4] = b.get(4..8)?.try_into().ok()?;
    let end = 8_usize.checked_add(len)?;
    let data = b.get(8..end)?;
    let crc_end = end.checked_add(4)?;
    let crc = u32::from_be_bytes(b.get(end..crc_end)?.try_into().ok()?);
    (crc32(&[kind.as_slice(), data]) == crc).then_some((kind, data, &b[crc_end..]))
}

/// The bit depths a colour type allows (PNG 11.2.2), compression and filter 0, interlace 0 or 1.
fn ihdr_fields_ok(depth: u8, colour: u8, compression: u8, filter: u8, interlace: u8) -> bool {
    let depth_ok = match colour {
        0 => matches!(depth, 1 | 2 | 4 | 8 | 16),
        3 => matches!(depth, 1 | 2 | 4 | 8),
        2 | 4 | 6 => matches!(depth, 8 | 16),
        _ => false,
    };
    depth_ok && compression == 0 && filter == 0 && matches!(interlace, 0 | 1)
}

/// Check a custom icon without decoding it (design §1.5, SEC-TALK-13): at most
/// [`MAX_ICON_BYTES`]; the PNG signature; the first chunk a 13-byte `IHDR` with a valid colour
/// type and bit depth, compression and filter 0 and interlace 0 or 1, whose width equals its
/// height, in [`MIN_ICON_SIDE`]`..=`[`MAX_ICON_SIDE`]; then every chunk whole, with a correct
/// CRC, of an allowed type ([`ICON_CHUNKS`]), at least one `IDAT`, and `IEND` (empty) last with
/// nothing after it. Order: each chunk other than `IDAT` at most once and before the first
/// `IDAT`; the `IDAT`s one run; a `PLTE` (1 to 256 three-byte entries, never for greyscale) is
/// required for a paletted image and precedes its `tRNS`. Returns the side. The image data is not decompressed: the phone's decoder
/// reads it (T71), and a decode error there falls back to a preset.
pub fn check_icon_png(png: &[u8]) -> Result<u32, IconError> {
    if png.len() > MAX_ICON_BYTES {
        return Err(IconError::TooLarge);
    }
    let rest = png
        .strip_prefix(PNG_MAGIC.as_slice())
        .ok_or(IconError::NotPng)?;
    let (kind, ihdr, mut rest) = next_chunk(rest).ok_or(IconError::NoHeader)?;
    if &kind != b"IHDR" || ihdr.len() != 13 {
        return Err(IconError::NoHeader);
    }
    let be = |at: usize| u32::from_be_bytes([ihdr[at], ihdr[at + 1], ihdr[at + 2], ihdr[at + 3]]);
    let (width, height) = (be(0), be(4));
    if !ihdr_fields_ok(ihdr[8], ihdr[9], ihdr[10], ihdr[11], ihdr[12]) {
        return Err(IconError::NoHeader);
    }
    if width != height {
        return Err(IconError::NotSquare);
    }
    if !(MIN_ICON_SIDE..=MAX_ICON_SIDE).contains(&width) {
        return Err(IconError::BadSize);
    }
    let colour = ihdr[9];
    let mut idat = false;
    let mut plte = false;
    // The chunks other than IDAT seen so far: each at most once.
    let mut seen: Vec<[u8; 4]> = Vec::new();
    loop {
        let (kind, data, after) = next_chunk(rest).ok_or(IconError::NotPng)?;
        if !ICON_CHUNKS.contains(&&kind) || &kind == b"IHDR" {
            return Err(IconError::NotPng);
        }
        if &kind == b"IEND" {
            return if idat && data.is_empty() && after.is_empty() {
                Ok(width)
            } else {
                Err(IconError::NotPng)
            };
        }
        if &kind == b"IDAT" {
            // A paletted image needs its palette before the data.
            if colour == 3 && !plte {
                return Err(IconError::NotPng);
            }
            idat = true;
            rest = after;
            continue;
        }
        // The IDATs are one run, and every other allowed chunk comes before it: after an IDAT
        // only IDAT or IEND.
        if idat || seen.contains(&kind) {
            return Err(IconError::NotPng);
        }
        seen.push(kind);
        if &kind == b"PLTE" {
            if !plte_ok(colour, data.len()) {
                return Err(IconError::NotPng);
            }
            plte = true;
        }
        // A paletted image's transparency follows its palette.
        if &kind == b"tRNS" && colour == 3 && !plte {
            return Err(IconError::NotPng);
        }
        rest = after;
    }
}

/// A `PLTE` of `len` bytes for colour type `colour` (PNG 11.2.3): 1 to 256 entries of 3 bytes,
/// never for greyscale (0, 4).
fn plte_ok(colour: u8, len: usize) -> bool {
    !matches!(colour, 0 | 4) && len > 0 && len.is_multiple_of(3) && len <= 768
}

/// The icon id of these bytes: their SHA-256 as lowercase hex.
pub fn icon_id(png: &[u8]) -> String {
    hex(&sha256(png))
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

/// One custom agent icon: the PNG bytes as the PC owner gave them, never a path. Stored under
/// its id ([`icon_id`]), so one image is kept once.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentIconRecord {
    /// [`icon_id`] of `png`.
    pub sha256: String,
    #[serde(with = "b64")]
    pub png: Vec<u8>,
}

impl std::fmt::Debug for AgentIconRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentIconRecord")
            .field("sha256", &self.sha256)
            .field("len", &self.png.len())
            .finish_non_exhaustive()
    }
}

impl AgentIconRecord {
    /// A checked icon ([`check_icon_png`]).
    pub fn new(png: Vec<u8>) -> Result<Self, IconError> {
        check_icon_png(&png)?;
        Ok(Self {
            sha256: icon_id(&png),
            png,
        })
    }

    pub fn row_id(&self) -> String {
        self.sha256.clone()
    }

    pub(crate) fn well_formed(&self) -> bool {
        sha_hex_ok(&self.sha256)
            && self.sha256 == icon_id(&self.png)
            && check_icon_png(&self.png).is_ok()
    }
}

// ------------------------------------------------------------------ participants

/// A participant that the user took out of untargeted routing (design §5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManualLimit {
    /// Unix seconds; `null`: until the user lifts it.
    #[serde(deserialize_with = "present")]
    pub until: Option<i64>,
}

/// One agent invited to the group (design §1.3). Stored under `<groupId>:<profileId>`, so one
/// profile is in a group once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ParticipantRecord {
    /// The room id of the [`crate::rooms::ROOM_KIND_AI_GROUP`] room. No `:`.
    pub group_id: String,
    /// An execution profile that is not disabled and has a handle.
    pub profile_id: String,
    /// The device id that invited it, or a fixed word such as `pc`.
    pub invited_by: String,
    /// Unix seconds.
    pub invited_at: i64,
    /// `false`: not routed to, but still a participant.
    pub enabled: bool,
    #[serde(deserialize_with = "present")]
    pub manual_limited: Option<ManualLimit>,
}

impl ParticipantRecord {
    pub fn row_id(&self) -> String {
        Self::row_id_of(&self.group_id, &self.profile_id)
    }

    pub fn row_id_of(group_id: &str, profile_id: &str) -> String {
        format!("{group_id}:{profile_id}")
    }

    pub(crate) fn well_formed(&self) -> bool {
        self.checked(text_loadable)
    }

    pub(crate) fn well_formed_strict(&self) -> bool {
        self.checked(text_ok)
    }

    fn checked(&self, text_ok: fn(&str) -> bool) -> bool {
        [&self.group_id, &self.profile_id, &self.invited_by]
            .into_iter()
            .all(|s| text_ok(s))
            && !self.group_id.contains(':')
            && self.invited_at >= 0
            && self
                .manual_limited
                .is_none_or(|m| m.until.is_none_or(|u| u >= 0))
    }
}

/// Every participant, by row id.
pub type Participants = BTreeMap<String, ParticipantRecord>;

// ------------------------------------------------------------------ settings

/// The PC owner's root folder (design §1.4). Only the PC admin channel sets it
/// (`aiSettingsSet`, with `expectedRevision`); the phone never sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AiSettings {
    /// The canonical absolute folder, as `bridge-os` gave it.
    pub root_canonical: String,
    /// Its identity when it was set: compared again before every lane starts (T67).
    pub root_file_id: FileIdRecord,
    /// 1 for the first root, then +1 for every new root. Never goes down.
    pub revision: u64,
}

impl AiSettings {
    pub(crate) fn well_formed(&self) -> bool {
        path_ok(&self.root_canonical) && self.revision >= 1
    }
}

/// What [`crate::StoreHandle::set_ai_settings`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiSettingsChange {
    pub previous: Option<AiSettings>,
    pub current: AiSettings,
    /// The root (folder or its identity) is another one now, and `current.revision` went up.
    /// Every running lane must end (`root_changed`, design §1.4 step 5).
    pub root_changed: bool,
}

// ------------------------------------------------------------------ lane sessions

/// Lanes with a remembered CLI conversation, in the whole store.
pub const MAX_LANE_SESSIONS: usize = 4096;
/// Longest [`LaneSessionRecord::log`].
pub const MAX_LANE_LOG_BYTES: usize = 200;

/// What a lane's CLI conversation was the last time it ran (design `ai-cli-rooms.md` §6.1a,
/// "이어가기"): the lane started at least once, and the session its replies were read from. Kept
/// in the optional state row `ai_lane_sessions`, keyed by the lane's room id; a lane that goes
/// takes its entry with it ([`settle`]). Written by the Bridge only, from the session it gave
/// the CLI or the log file it tied (never from the phone). No secret: a session id names a
/// conversation the CLI keeps in the owner's own folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct LaneSessionRecord {
    /// The agent's adapter kind when it was written ([`ADAPTER_KINDS`]).
    pub adapter_kind: String,
    /// The CLI's session id (a lowercase hyphenated UUID); `None`: none to continue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// The session's log file, relative to the CLI's log folder (`/` separated, names of
    /// `[A-Za-z0-9._-]` only, no `..`), when it is not derived from the id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log: Option<String>,
}

/// A lowercase hyphenated UUID (`8-4-4-4-12` hex digits).
pub fn session_id_ok(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        })
}

/// A relative log path as [`LaneSessionRecord::log`] allows.
pub fn lane_log_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_LANE_LOG_BYTES
        && s.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

impl LaneSessionRecord {
    pub fn well_formed(&self) -> bool {
        adapter_kind_ok(&self.adapter_kind)
            && self.session.as_deref().is_none_or(session_id_ok)
            && self.log.as_deref().is_none_or(lane_log_ok)
            && (self.log.is_none() || self.session.is_some())
    }
}

/// Every remembered lane session, by the lane's room id.
pub type LaneSessions = BTreeMap<String, LaneSessionRecord>;

/// The row as stored: present means at least one entry.
pub(crate) fn lane_sessions_well_formed(s: &LaneSessions) -> bool {
    !s.is_empty()
        && s.len() <= MAX_LANE_SESSIONS
        && s.iter()
            .all(|(id, r)| text_ok(id) && id.len() <= 128 && r.well_formed())
}

// ------------------------------------------------------------------ all of it

/// Every AI group record that is not a room or a profile. Empty in a new store.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AiGroupRecords {
    pub participants: Participants,
    /// `None` until the PC owner sets a root.
    pub settings: Option<AiSettings>,
    /// Custom icons, by icon id.
    pub icons: BTreeMap<String, AgentIconRecord>,
    /// The lanes' remembered CLI conversations ([`LaneSessionRecord`]).
    pub lane_sessions: LaneSessions,
}

impl AiGroupRecords {
    pub fn is_empty(&self) -> bool {
        self.participants.is_empty()
            && self.settings.is_none()
            && self.icons.is_empty()
            && self.lane_sessions.is_empty()
    }
}

fn active(
    profiles: &ExecProfiles,
) -> impl Iterator<Item = &crate::exec_profiles::ExecProfileRecord> {
    profiles
        .values()
        .filter(|p| p.state != ExecStateRecord::Disabled)
}

/// The custom icons that profiles which are not disabled show.
fn referenced_icons(profiles: &ExecProfiles) -> BTreeSet<String> {
    active(profiles)
        .filter_map(|p| p.icon.as_deref().and_then(custom_icon))
        .map(str::to_owned)
        .collect()
}

/// The rules across records. Each `Err` names the rule.
///
/// * Every lane names an existing group (also [`crate::rooms::RoomsRecords`]); at most
///   [`MAX_LANES_PER_GROUP`] lanes per group; no two groups name one folder.
/// * Every participant belongs to the group, and its profile exists, is not disabled and has a
///   handle; at most [`MAX_PARTICIPANTS`] per group.
/// * The handles of the profiles that are not disabled are distinct.
/// * Every `custom:` icon of a profile that is not disabled is stored; at most
///   [`MAX_CUSTOM_ICONS`] are stored.
pub(crate) fn check(state: &State) -> Result<(), &'static str> {
    let rooms = &state.rooms;
    let groups: Vec<&str> = rooms
        .rooms
        .values()
        .filter(|r| r.kind == ROOM_KIND_AI_GROUP)
        .map(|r| r.room_id.as_str())
        .collect();
    if !crate::rooms::folders_unique(rooms.rooms.values()) {
        return Err("an AI chat folder is already used");
    }
    let mut lanes_per_group: BTreeMap<&str, usize> = BTreeMap::new();
    for g in rooms.rooms.values().filter_map(|r| r.group_id.as_deref()) {
        let n = lanes_per_group.entry(g).or_default();
        *n += 1;
        if *n > MAX_LANES_PER_GROUP {
            return Err("too many AI lanes");
        }
    }
    if rooms
        .rooms
        .values()
        .filter_map(|r| r.group_id.as_deref())
        .any(|g| !groups.contains(&g))
    {
        return Err("an AI lane names no AI group");
    }
    for lane in rooms.rooms.values().filter(|r| r.is_lane()) {
        if !state.exec_profiles.contains_key(&lane.profile_id) {
            return Err("an AI lane names no execution profile");
        }
        let group = lane.group_id.as_deref().unwrap_or_default();
        let row = ParticipantRecord::row_id_of(group, &lane.profile_id);
        if !state.ai.participants.contains_key(&row) {
            return Err("an AI lane's agent is not a participant");
        }
    }
    let mut per_group: BTreeMap<&str, usize> = BTreeMap::new();
    for p in state.ai.participants.values() {
        if !groups.contains(&p.group_id.as_str()) {
            return Err("an AI participant names no AI group");
        }
        let Some(profile) = state.exec_profiles.get(&p.profile_id) else {
            return Err("an AI participant names no execution profile");
        };
        if profile.state == ExecStateRecord::Disabled {
            return Err("an AI participant's profile is disabled");
        }
        if profile.handle.is_none() {
            return Err("an AI participant's profile has no handle");
        }
        let n = per_group.entry(p.group_id.as_str()).or_default();
        *n += 1;
        if *n > MAX_PARTICIPANTS {
            return Err("too many AI participants");
        }
    }
    let mut handles = BTreeSet::new();
    for p in active(&state.exec_profiles) {
        if let Some(h) = &p.handle
            && !handles.insert(h.as_str())
        {
            return Err("the agent handle is already in use");
        }
    }
    if referenced_icons(&state.exec_profiles)
        .iter()
        .any(|id| !state.ai.icons.contains_key(id))
    {
        return Err("no such agent icon");
    }
    if state.ai.icons.len() > MAX_CUSTOM_ICONS {
        return Err("too many agent icons");
    }
    Ok(())
}

/// What every write that can touch the group does to `next` (derived from `before`) before it
/// is committed, so the rules hold in the same commit:
///
/// * participants whose group was removed, or whose profile is gone or disabled, go;
/// * remembered lane sessions of lanes that are gone go;
/// * custom icons that a profile showed in `before` and none shows in `next` go (an icon that was
///   only put and not yet used stays: [`crate::StoreHandle::gc_agent_icons`] removes those);
/// * then [`check`].
pub(crate) fn settle(before: &State, next: &mut State) -> Result<(), &'static str> {
    let groups: BTreeSet<String> = next
        .rooms
        .rooms
        .values()
        .filter(|r| r.kind == ROOM_KIND_AI_GROUP)
        .map(|r| r.room_id.clone())
        .collect();
    let profiles = &next.exec_profiles;
    next.ai.participants.retain(|_, p| {
        groups.contains(&p.group_id)
            && profiles
                .get(&p.profile_id)
                .is_some_and(|r| r.state != ExecStateRecord::Disabled)
    });
    // The lanes of a participant that went (removed, its profile disabled) go with it. A lane
    // whose participant was never there is not dropped: `check` refuses it.
    let participants = &next.ai.participants;
    next.rooms.rooms.retain(|_, r| {
        let Some(group) = r.group_id.as_deref().filter(|_| r.is_lane()) else {
            return true;
        };
        let row = ParticipantRecord::row_id_of(group, &r.profile_id);
        participants.contains_key(&row) || !before.ai.participants.contains_key(&row)
    });
    // A lane that went takes its remembered conversation along (never another lane's later).
    let rooms = &next.rooms.rooms;
    next.ai
        .lane_sessions
        .retain(|id, _| rooms.get(id).is_some_and(|r| r.is_lane()));
    let now = referenced_icons(&next.exec_profiles);
    for gone in referenced_icons(&before.exec_profiles).difference(&now) {
        next.ai.icons.remove(gone);
    }
    check(next)
}

/// Remove every stored icon that no profile which is not disabled shows. Returns how many went.
pub(crate) fn collect_icons(state: &mut State) -> usize {
    let used = referenced_icons(&state.exec_profiles);
    let before = state.ai.icons.len();
    state.ai.icons.retain(|id, _| used.contains(id));
    before - state.ai.icons.len()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// One PNG chunk with its correct CRC.
    pub(crate) fn chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut c = u32::try_from(data.len()).unwrap().to_be_bytes().to_vec();
        c.extend_from_slice(kind);
        c.extend_from_slice(data);
        c.extend_from_slice(&crc32(&[kind.as_slice(), data]).to_be_bytes());
        c
    }

    /// IHDR data of `w` x `h`, 8-bit RGBA, no interlace.
    pub(crate) fn ihdr(w: u32, h: u32) -> Vec<u8> {
        let mut d = w.to_be_bytes().to_vec();
        d.extend_from_slice(&h.to_be_bytes());
        d.extend_from_slice(&[8, 6, 0, 0, 0]);
        d
    }

    /// The signature followed by `chunks` as they are.
    pub(crate) fn png_chunks(chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut b = PNG_MAGIC.to_vec();
        for c in chunks {
            b.extend_from_slice(c);
        }
        b
    }

    /// A valid minimal PNG of `w` x `h`: IHDR, one IDAT holding `idat` (not decompressed by the
    /// check), IEND, all with correct CRCs.
    pub(crate) fn png_data(w: u32, h: u32, idat: &[u8]) -> Vec<u8> {
        png_chunks(&[
            chunk(b"IHDR", &ihdr(w, h)),
            chunk(b"IDAT", idat),
            chunk(b"IEND", &[]),
        ])
    }

    /// The bytes of [`png_data`] around an empty IDAT: signature 8, IHDR 25, IDAT 12, IEND 12.
    pub(crate) const MIN_PNG: usize = 8 + 25 + 12 + 12;

    /// A valid minimal PNG of `w` x `h` that is exactly `len` bytes (at least [`MIN_PNG`]): the
    /// IDAT is padded.
    pub(crate) fn png(w: u32, h: u32, len: usize) -> Vec<u8> {
        assert!(len >= MIN_PNG);
        let b = png_data(w, h, &vec![0; len - MIN_PNG]);
        assert_eq!(b.len(), len);
        b
    }

    #[test]
    fn crc32_is_the_png_crc() {
        assert_eq!(crc32(&[b"123456789".as_slice()]), 0xcbf4_3926);
        assert_eq!(
            crc32(&[b"1234".as_slice(), b"56789".as_slice()]),
            0xcbf4_3926
        );
        // The IEND chunk of every PNG file.
        assert_eq!(chunk(b"IEND", &[])[8..], [0xae, 0x42, 0x60, 0x82]);
    }

    /// SEC-TALK-13, the chunk walk: every chunk whole with a correct CRC, IHDR first and valid,
    /// at least one IDAT, IEND last with nothing after it, only allowed chunk types.
    #[test]
    fn sec_talk_13_png_chunks_are_walked_and_checked() {
        let head = chunk(b"IHDR", &ihdr(64, 64));
        let idat = chunk(b"IDAT", &[1, 2, 3]);
        let iend = chunk(b"IEND", &[]);
        let with = |middle: &[Vec<u8>]| {
            let mut all = vec![head.clone()];
            all.extend_from_slice(middle);
            all.push(iend.clone());
            png_chunks(&all)
        };
        // Allowed ancillary chunks, several IDATs, the minimal file.
        let ok = with(&[
            chunk(b"gAMA", &45_455u32.to_be_bytes()),
            chunk(b"sRGB", &[0]),
            chunk(b"pHYs", &[0, 0, 11, 19, 0, 0, 11, 19, 1]),
            chunk(b"tRNS", &[0, 0]),
            idat.clone(),
            chunk(b"IDAT", &[4]),
        ]);
        assert_eq!(check_icon_png(&ok), Ok(64));
        assert_eq!(check_icon_png(&png(64, 64, MIN_PNG)), Ok(64));
        let paletted = png_chunks(&[
            chunk(b"IHDR", &[0, 0, 0, 32, 0, 0, 0, 32, 4, 3, 0, 0, 1]),
            chunk(b"PLTE", &[0, 0, 0, 255, 255, 255]),
            idat.clone(),
            iend.clone(),
        ]);
        assert_eq!(check_icon_png(&paletted), Ok(32));

        // A wrong CRC, in the header or in any later chunk.
        let mut bad_crc = with(std::slice::from_ref(&idat));
        let at = 8 + head.len() + idat.len() - 1;
        bad_crc[at] ^= 1;
        assert_eq!(check_icon_png(&bad_crc), Err(IconError::NotPng));
        let mut bad_head_crc = with(std::slice::from_ref(&idat));
        bad_head_crc[8 + head.len() - 1] ^= 1;
        assert_eq!(check_icon_png(&bad_head_crc), Err(IconError::NoHeader));
        // Anything after IEND, a missing IEND, IEND with data, a cut chunk.
        let mut trailing = with(std::slice::from_ref(&idat));
        trailing.push(0);
        assert_eq!(check_icon_png(&trailing), Err(IconError::NotPng));
        let mut two_files = with(std::slice::from_ref(&idat));
        two_files.extend_from_slice(&iend);
        assert_eq!(check_icon_png(&two_files), Err(IconError::NotPng));
        let no_end = png_chunks(&[head.clone(), idat.clone()]);
        assert_eq!(check_icon_png(&no_end), Err(IconError::NotPng));
        let full_end = png_chunks(&[head.clone(), idat.clone(), chunk(b"IEND", &[0])]);
        assert_eq!(check_icon_png(&full_end), Err(IconError::NotPng));
        let mut cut = with(std::slice::from_ref(&idat));
        cut.truncate(cut.len() - 1);
        assert_eq!(check_icon_png(&cut), Err(IconError::NotPng));
        let mut long_len = with(std::slice::from_ref(&idat));
        long_len[8 + head.len()..8 + head.len() + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(check_icon_png(&long_len), Err(IconError::NotPng));
        // No IDAT.
        assert_eq!(check_icon_png(&with(&[])), Err(IconError::NotPng));
        assert_eq!(
            check_icon_png(&with(&[chunk(b"gAMA", &[0, 0, 177, 143])])),
            Err(IconError::NotPng)
        );
        // Forbidden and unknown chunk types, a second IHDR.
        let second_head = ihdr(64, 64);
        for kind in [
            b"iCCP", b"zTXt", b"tEXt", b"iTXt", b"eXIf", b"acTL", b"zzZz", b"IHDR",
        ] {
            let data: &[u8] = if kind == b"IHDR" {
                &second_head
            } else {
                b"x\0y"
            };
            let bad = with(&[chunk(kind, data), idat.clone()]);
            assert_eq!(check_icon_png(&bad), Err(IconError::NotPng), "{kind:?}");
        }
        // A bad IHDR: not first, wrong length, bad colour type, bit depth, compression,
        // filter or interlace.
        assert_eq!(
            check_icon_png(&png_chunks(&[idat.clone(), head.clone(), iend.clone()])),
            Err(IconError::NoHeader)
        );
        let mut long_ihdr = ihdr(64, 64);
        long_ihdr.push(0);
        assert_eq!(
            check_icon_png(&png_chunks(&[
                chunk(b"IHDR", &long_ihdr),
                idat.clone(),
                iend.clone()
            ])),
            Err(IconError::NoHeader)
        );
        for (at, value) in [
            (8, 7),
            (9, 1),
            (9, 5),
            (9, 7),
            (8, 16),
            (10, 1),
            (11, 1),
            (12, 2),
        ] {
            let mut fields = ihdr(64, 64);
            fields[at] = value;
            if at == 8 && value == 16 {
                // 16-bit RGBA is valid; 16-bit paletted is not.
                fields[9] = 3;
            }
            let bad = png_chunks(&[chunk(b"IHDR", &fields), idat.clone(), iend.clone()]);
            assert_eq!(check_icon_png(&bad), Err(IconError::NoHeader), "{fields:?}");
        }
        let mut interlaced = ihdr(64, 64);
        interlaced[12] = 1;
        let ok = png_chunks(&[chunk(b"IHDR", &interlaced), idat.clone(), iend.clone()]);
        assert_eq!(check_icon_png(&ok), Ok(64));
    }

    /// SEC-TALK-13, the chunk order: `PLTE` before the image data (and required for a paletted
    /// image), each of IHDR/PLTE/gAMA/sRGB/pHYs/tRNS at most once, the IDATs one run with every
    /// other chunk before it, and a `PLTE` of 1 to 256 three-byte entries.
    #[test]
    fn sec_talk_13_png_chunk_order() {
        // 32 x 32, 4-bit paletted.
        let pal_head = chunk(b"IHDR", &[0, 0, 0, 32, 0, 0, 0, 32, 4, 3, 0, 0, 0]);
        let rgba_head = chunk(b"IHDR", &ihdr(32, 32));
        let mut grey = ihdr(32, 32);
        grey[9] = 0;
        let grey_head = chunk(b"IHDR", &grey);
        let plte = |n: usize| chunk(b"PLTE", &vec![7; n]);
        let idat = chunk(b"IDAT", &[1, 2, 3]);
        let iend = chunk(b"IEND", &[]);
        let gama = chunk(b"gAMA", &45_455u32.to_be_bytes());
        let trns = chunk(b"tRNS", &[0]);
        let file = |head: &Vec<u8>, middle: &[Vec<u8>]| {
            let mut all = vec![head.clone()];
            all.extend_from_slice(middle);
            all.push(iend.clone());
            png_chunks(&all)
        };
        // Allowed: palette first; the largest palette; a split but contiguous IDAT run;
        // a palette for a true-colour image (a suggested palette).
        for ok in [
            file(
                &pal_head,
                &[gama.clone(), plte(6), trns.clone(), idat.clone()],
            ),
            file(&pal_head, &[plte(768), idat.clone(), idat.clone()]),
            file(&pal_head, &[plte(3), idat.clone()]),
            file(&rgba_head, &[plte(30), idat.clone()]),
        ] {
            assert_eq!(check_icon_png(&ok), Ok(32));
        }
        let refused = [
            // The palette after the image data, or missing for a paletted image.
            file(&pal_head, &[idat.clone(), plte(6)]),
            file(&pal_head, std::slice::from_ref(&idat)),
            // Its transparency before it.
            file(&pal_head, &[trns.clone(), plte(6), idat.clone()]),
            // A palette of a wrong size, or for a greyscale image.
            file(&pal_head, &[plte(0), idat.clone()]),
            file(&pal_head, &[plte(4), idat.clone()]),
            file(&pal_head, &[plte(771), idat.clone()]),
            file(&grey_head, &[plte(6), idat.clone()]),
            // A singleton twice.
            file(&pal_head, &[plte(6), plte(6), idat.clone()]),
            file(&rgba_head, &[gama.clone(), gama.clone(), idat.clone()]),
            file(&rgba_head, &[trns.clone(), trns.clone(), idat.clone()]),
            file(
                &rgba_head,
                &[chunk(b"sRGB", &[0]), chunk(b"sRGB", &[0]), idat.clone()],
            ),
            file(
                &rgba_head,
                &[
                    chunk(b"pHYs", &[0, 0, 11, 19, 0, 0, 11, 19, 1]),
                    chunk(b"pHYs", &[0, 0, 11, 19, 0, 0, 11, 19, 1]),
                    idat.clone(),
                ],
            ),
            // The IDATs split by another chunk, or any chunk after them.
            file(&rgba_head, &[idat.clone(), gama.clone(), idat.clone()]),
            file(&rgba_head, &[idat.clone(), gama.clone()]),
        ];
        for (i, bad) in refused.iter().enumerate() {
            assert_eq!(check_icon_png(bad), Err(IconError::NotPng), "case {i}");
        }
        assert!(plte_ok(3, 3) && plte_ok(2, 768) && plte_ok(6, 9));
        assert!(!plte_ok(3, 0) && !plte_ok(3, 769) && !plte_ok(0, 3) && !plte_ok(4, 3));
    }

    /// SEC-TALK-13: magic, IHDR, square, 32..=256, at most 32 KiB.
    #[test]
    fn sec_talk_13_png_validation() {
        assert_eq!(check_icon_png(&png(32, 32, MIN_PNG)), Ok(32));
        assert_eq!(check_icon_png(&png(256, 256, MAX_ICON_BYTES)), Ok(256));
        assert_eq!(check_icon_png(&png(64, 64, 200)), Ok(64));
        assert_eq!(
            check_icon_png(&png(64, 64, MAX_ICON_BYTES + 1)),
            Err(IconError::TooLarge)
        );
        let mut bad_magic = png(64, 64, 100);
        bad_magic[1] = b'J';
        assert_eq!(check_icon_png(&bad_magic), Err(IconError::NotPng));
        assert_eq!(check_icon_png(b"GIF89a"), Err(IconError::NotPng));
        assert_eq!(check_icon_png(&[]), Err(IconError::NotPng));
        assert_eq!(check_icon_png(&PNG_MAGIC), Err(IconError::NoHeader));
        let mut not_ihdr = png(64, 64, 100);
        not_ihdr[12..16].copy_from_slice(b"IDAT");
        assert_eq!(check_icon_png(&not_ihdr), Err(IconError::NoHeader));
        let mut bad_len = png(64, 64, 100);
        bad_len[8..12].copy_from_slice(&14u32.to_be_bytes());
        assert_eq!(check_icon_png(&bad_len), Err(IconError::NoHeader));
        assert_eq!(check_icon_png(&png(64, 48, 100)), Err(IconError::NotSquare));
        assert_eq!(check_icon_png(&png(31, 31, 100)), Err(IconError::BadSize));
        assert_eq!(check_icon_png(&png(257, 257, 100)), Err(IconError::BadSize));
        assert_eq!(check_icon_png(&png(0, 0, 100)), Err(IconError::BadSize));
        // A record is stored under the hash of its bytes, and only valid bytes are a record.
        let r = AgentIconRecord::new(png(48, 48, 120)).unwrap();
        assert!(r.well_formed());
        assert_eq!(r.row_id(), icon_id(&r.png));
        assert!(!format!("{r:?}").contains("png: ["), "no bytes in Debug");
        let swapped = AgentIconRecord {
            png: png(64, 64, 120),
            ..r.clone()
        };
        assert!(!swapped.well_formed());
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(serde_json::from_str::<AgentIconRecord>(&json).unwrap(), r);
        assert!(
            serde_json::from_str::<AgentIconRecord>(&json.replacen('{', r#"{"x":1,"#, 1)).is_err()
        );
    }

    /// SEC-TALK-12: the handle rule is `bridge_rooms::talk::AgentHandle`'s, and `all` is
    /// reserved. Adapter kinds, policies and icon references have one spelling each.
    #[test]
    fn sec_talk_12_handle_rules() {
        let longest = format!("a{}", "b".repeat(31));
        let too_long = format!("a{}", "b".repeat(32));
        for ok in [
            "a",
            "claude",
            "codex-2",
            "g_1",
            "owners",
            "all2",
            "bridge-1",
            longest.as_str(),
        ] {
            assert!(handle_ok(ok), "{ok}");
        }
        for bad in [
            "",
            "all",
            "owner",
            "schedule",
            "system",
            "bridge",
            "All",
            "Claude",
            "1abc",
            "-a",
            "_a",
            "a b",
            "a.b",
            "@a",
            "ä",
            too_long.as_str(),
        ] {
            assert!(!handle_ok(bad), "{bad}");
        }
        for k in ADAPTER_KINDS {
            assert!(adapter_kind_ok(k));
        }
        for bad in ["", "Generic", "gpt", "claude "] {
            assert!(!adapter_kind_ok(bad), "{bad}");
        }
        assert!(cwd_policy_ok("choices") && cwd_policy_ok("root"));
        assert!(!cwd_policy_ok("Root") && !cwd_policy_ok(""));
        let sha = "ab".repeat(32);
        for ok in [
            "preset:claude".to_string(),
            "preset:0".into(),
            "preset:robot_2-b".into(),
            format!("custom:{sha}"),
        ] {
            assert!(icon_ref_ok(&ok), "{ok}");
        }
        for bad in [
            "".to_string(),
            "preset:".into(),
            "preset:Claude".into(),
            "preset:-a".into(),
            format!("preset:{}", "a".repeat(33)),
            format!("custom:{}", "AB".repeat(32)),
            format!("custom:{}", "ab".repeat(31)),
            "custom:".into(),
            r"C:\Users\me\icon.png".into(),
            sha.clone(),
        ] {
            assert!(!icon_ref_ok(&bad), "{bad}");
        }
        assert_eq!(custom_icon(&format!("custom:{sha}")), Some(sha.as_str()));
        assert_eq!(custom_icon("preset:claude"), None);
    }

    fn participant() -> ParticipantRecord {
        ParticipantRecord {
            group_id: "room-g".into(),
            profile_id: "exec-1".into(),
            invited_by: "dev-a".into(),
            invited_at: 1_700_000_000,
            enabled: true,
            manual_limited: None,
        }
    }

    #[test]
    fn participant_and_settings_records_have_one_strict_form() {
        let p = participant();
        assert_eq!(p.row_id(), "room-g:exec-1");
        let json = serde_json::to_string(&p).unwrap();
        assert_eq!(
            json,
            r#"{"groupId":"room-g","profileId":"exec-1","invitedBy":"dev-a","invitedAt":1700000000,"enabled":true,"manualLimited":null}"#
        );
        assert_eq!(serde_json::from_str::<ParticipantRecord>(&json).unwrap(), p);
        let limited = ParticipantRecord {
            manual_limited: Some(ManualLimit { until: Some(5) }),
            ..p.clone()
        };
        let json = serde_json::to_string(&limited).unwrap();
        assert!(json.ends_with(r#""manualLimited":{"until":5}}"#), "{json}");
        assert_eq!(
            serde_json::from_str::<ParticipantRecord>(&json).unwrap(),
            limited
        );
        for bad in [
            json.replace(r#","manualLimited":{"until":5}"#, ""),
            json.replace(r#"{"until":5}"#, "{}"),
            json.replacen('{', r#"{"x":1,"#, 1),
        ] {
            assert!(
                serde_json::from_str::<ParticipantRecord>(&bad).is_err(),
                "{bad}"
            );
        }
        assert!(p.well_formed_strict());
        for bad in [
            ParticipantRecord {
                group_id: "a:b".into(),
                ..p.clone()
            },
            ParticipantRecord {
                profile_id: String::new(),
                ..p.clone()
            },
            ParticipantRecord {
                invited_at: -1,
                ..p.clone()
            },
            ParticipantRecord {
                manual_limited: Some(ManualLimit { until: Some(-1) }),
                ..p.clone()
            },
            ParticipantRecord {
                invited_by: "a\u{202E}b".into(),
                ..p.clone()
            },
        ] {
            assert!(!bad.well_formed_strict(), "{bad:?}");
        }

        let s = AiSettings {
            root_canonical: r"D:\agents".into(),
            root_file_id: FileIdRecord::Unix { dev: 1, ino: 2 },
            revision: 1,
        };
        assert!(s.well_formed());
        let json = serde_json::to_string(&s).unwrap();
        assert_eq!(
            json,
            r#"{"rootCanonical":"D:\\agents","rootFileId":{"unix":{"dev":1,"ino":2}},"revision":1}"#
        );
        assert_eq!(serde_json::from_str::<AiSettings>(&json).unwrap(), s);
        assert!(
            !AiSettings {
                revision: 0,
                ..s.clone()
            }
            .well_formed()
        );
        assert!(
            !AiSettings {
                root_canonical: String::new(),
                ..s
            }
            .well_formed()
        );
    }
}
