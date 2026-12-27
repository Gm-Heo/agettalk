//! Owner intent and permissions of the AI talk orchestration (design `ai-talk-orchestration.md`
//! §2.1, store schema 5 edited in place: no migration, legacy data is ignored).
//!
//! * [`ScheduleRecord`]: one sealed row per schedule in the `schedule` table. Its state machine
//!   ([`apply_schedule`]) and its fire cursor ([`advance_cursor`], compare and set) live here, so
//!   a fire can never be repeated even if `history.db` is put back to an older copy (T81, design
//!   §11.3 step 1).
//! * [`StandingApprovalRecord`]: one row per standing approval in `standing_approval`, used up
//!   by [`consume_standing`] (compare and set on `used`).
//! * [`McpRegistrationRecord`]: one row per agent profile in `mcp_registration`.
//! * [`CliVerifiedVersionRecord`]: one row per (adapter, version) the owner marked verified, in
//!   `cli_verified_version`.
//! * [`AiFeatures`] and [`McpSettings`]: the optional state rows `ai_features` and
//!   `mcp_settings`, set by compare and set on their revision.
//!
//! Like the rest of this crate this keeps data and its shape, and does not depend on
//! `bridge-rooms`. The rules below are local copies (the feature names are
//! `bridge_rooms::features::Feature::as_str`, the adapters `bridge_rooms::mcp_reg::AdapterId::as_str`,
//! the project name rule a looser copy of `bridge_rooms::talk::ProjectName`); the caller validates
//! with `bridge-rooms` too. Every time is a plain UTC unix millisecond value that the caller
//! passes in (no clock is read here). The rules across records ([`check`]) hold in every write
//! of these records and again when the store loads (damage, never a guess).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::db::State;
use crate::exec_profiles::hex_bytes;
use crate::rooms::{present, text_loadable, text_ok};

// ------------------------------------------------------------------ limits

/// Approved schedules that are not ended (`active`, `paused`, `needs_reapproval`).
pub const MAX_ACTIVE_SCHEDULES: usize = 32;
/// Drafts of one `draftOwner` (one agent run) at a time. Expired drafts are removed first.
pub const MAX_DRAFTS_PER_OWNER: usize = 3;
/// Drafts in all.
pub const MAX_DRAFTS: usize = 64;
/// Schedule records in all, ended ones included (they go with [`remove_schedule`]).
pub const MAX_SCHEDULE_RECORDS: usize = 256;
/// A draft made before 2026-12-14 expired this long after it was made (design §11.1); still a
/// valid stored value.
pub const DRAFT_TTL_MS: i64 = 30 * 60 * 1000;
/// `draftExpiresAtMs` of a draft that waits for its owner's signature without a time limit
/// (2026-12-14, owner decision: what waits for the owner is kept until the owner answers).
/// 9999-12-31T23:59:59Z, no schema change: a draft still goes on the owner's reject, its
/// approval, the emergency lock (`purge_drafts` at `i64::MAX`), and the count limits hold.
pub const DRAFT_NEVER_EXPIRES_MS: i64 = 253_402_300_799_000;
/// Shortest interval (design §11.4).
pub const MIN_INTERVAL_SEC: u64 = 900;
/// Longest interval.
pub const MAX_INTERVAL_SEC: u64 = 366 * 86_400;
/// Longest schedule instruction (as `bridge_rooms::tasks::Limits::max_instruction_bytes`).
pub const MAX_INSTRUCTION_BYTES: usize = 16 * 1024;
/// Longest `intentJson`.
pub const MAX_INTENT_BYTES: usize = 2 * 1024;
/// Longest IANA time zone name.
pub const MAX_TZ_BYTES: usize = 64;
/// Longest tzdb version (`2025b`).
pub const MAX_TZDB_VERSION_BYTES: usize = 16;
/// Retries of a fire that failed before its input was written (design §11.4).
pub const MAX_RETRIES: u8 = 3;
/// Longest wait before one retry.
pub const MAX_RETRY_BACKOFF_SEC: u32 = 86_400;
/// Largest `maxRuntimeSec` of one fire. Since 2026-12-14 (owner decision: development tasks run
/// for hours) the whole `u32` range: `u32::MAX` is "no time limit" (the daemon's default for a new
/// draft). The field and its wire shape stay (it is inside the signed schedule text).
pub const MAX_RUNTIME_SEC: u32 = u32::MAX;
/// Monitor limits (design §11.4).
pub const MIN_MONITOR_INTERVAL_SEC: u32 = 300;
pub const MAX_MONITOR_DURATION_SEC: u32 = 604_800;
pub const MAX_MONITOR_COUNT: u32 = 200;
pub const MAX_CONDITION_VALUE_BYTES: usize = 256;
/// Longest occurrence key (`YYYY-MM-DDTHH:MM@<tz>` or a decimal number).
pub const MAX_OCCURRENCE_KEY_BYTES: usize = 96;
/// Fired occurrences one schedule follows at once ([`ScheduleRecord::retries`]): a running one,
/// one queued (`overlap: queue`) and their retries waiting.
pub const MAX_SCHEDULE_RETRY_RECORDS: usize = 4;
/// Longest task id kept in a [`ScheduleRetryRecord`].
pub const MAX_TASK_ID_BYTES: usize = 128;
/// Longest id made by the Bridge (schedule, standing approval, backup).
pub const MAX_ID_BYTES: usize = 128;
/// As `bridge_rooms::talk::MAX_PROJECT_NAME_BYTES`.
pub const MAX_PROJECT_NAME_BYTES: usize = 128;
/// Standing approvals in all.
pub const MAX_STANDING_APPROVALS: usize = 64;
/// Uses of one standing approval.
pub const MAX_STANDING_USES: u32 = 100;
/// A standing approval expires at most this long after it was made (design §10).
pub const MAX_STANDING_TTL_MS: i64 = 30 * 86_400 * 1000;
/// As `bridge_rooms::mcp_reg::MAX_BACKUP_GENERATIONS`.
pub const MAX_BACKUP_IDS: usize = 5;
/// MCP registrations in all (one per execution profile).
pub const MAX_REGISTRATIONS: usize = 512;
/// As `bridge_rooms::mcp_reg::MAX_VERSION_TEXT_BYTES`.
pub const MAX_VERSION_BYTES: usize = 64;
/// Versions the owner marked verified.
pub const MAX_VERIFIED_VERSIONS: usize = 64;
/// Longest target file label.
pub const MAX_LABEL_BYTES: usize = 128;

/// The owner switch "휴대폰 첨부" stored inverted: present (`true`) means **off**. Not a build
/// feature of `bridge_rooms::features`.
pub const PHONE_ATTACH_OFF: &str = "phone_attach_off";

/// The one reading of the "휴대폰 첨부" switch from stored toggles: on unless
/// [`PHONE_ATTACH_OFF`] is stored as `true` (no entry, or a `false`, is on). Every reader (the
/// admin view, the start, a saved change) uses this.
pub fn phone_attach_on(toggles: &BTreeMap<String, bool>) -> bool {
    !toggles.get(PHONE_ATTACH_OFF).copied().unwrap_or(false)
}

/// `bridge_rooms::features::Feature::as_str`, in its order, then [`PHONE_ATTACH_OFF`]. Only these
/// names can be toggled.
/// `delegation_write` is kept only so a row stored before 2026-12-10 stays well formed: the
/// delegation switches were merged into `delegation_read` (the read-only mode is gone) and the
/// Bridge ignores `delegation_write`.
pub const FEATURE_NAMES: [&str; 18] = [
    "mcp_server",
    "mcp_read",
    "mcp_post",
    "delegation_read",
    "delegation_write",
    "mcp_schedule_draft",
    "scheduler",
    "scheduler_monitor",
    "mcp_approval_request",
    "standing_approvals",
    "cli_reg_auto_apply",
    // The agent browser's switches (`docs/design/agent-browser.md`).
    "mcp_browser",
    "browser_credentials",
    "browser_live_view",
    "browser_remote_control",
    // The agent desktop VM's switches (`docs/design/agent-desktop-vm.md`).
    "mcp_desktop",
    "desktop_live_view",
    // Inverted: the phone attachments (design `attachments.md` §12 item 1) are on unless the
    // owner turned them off, and only `true` is ever stored.
    PHONE_ATTACH_OFF,
];

/// `bridge_rooms::mcp_reg::AdapterId::as_str`.
pub const MCP_ADAPTERS: [&str; 3] = ["claude", "codex", "gemini"];

// ------------------------------------------------------------------ small rules

/// An id the Bridge made: 1 to 128 of `A-Z a-z 0-9 . _ : -`.
pub fn id_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_ID_BYTES
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// A profile id, device id or similar name as stored elsewhere in the store: text, bounded.
fn name_ok(s: &str, text: fn(&str) -> bool) -> bool {
    text(s) && s.len() <= MAX_ID_BYTES
}

/// A looser copy of `bridge_rooms::talk::ProjectName::new`: text, at most 128 bytes, never a
/// path (no `/ \ : * ? " < > | # @`).
pub fn project_name_ok(s: &str) -> bool {
    text_loadable(s)
        && s.len() <= MAX_PROJECT_NAME_BYTES
        && !s.chars().any(|c| "/\\:*?\"<>|#@".contains(c))
}

/// An IANA zone name: `UTC` or `Area/Location[/More]`, 1 to 64 of `A-Z a-z 0-9 _ + - /`, no
/// empty, `.` or `..` part.
pub fn tz_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_TZ_BYTES
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-' | b'/'))
        && s.split('/').all(|p| !p.is_empty())
}

/// `2025b`: 1 to 16 lowercase letters and digits.
pub fn tzdb_version_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_TZDB_VERSION_BYTES
        && s.bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
}

/// An occurrence key (design §11.2): 1 to 96 of `A-Z a-z 0-9 : @ _ + - / T .`.
pub fn occurrence_key_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_OCCURRENCE_KEY_BYTES
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b':' | b'@' | b'_' | b'+' | b'-' | b'/' | b'.')
        })
}

/// A version text: 1 to 64 of `A-Z a-z 0-9 . + -` (the form `bridge_rooms::mcp_reg::Version`
/// prints).
pub fn version_text_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_VERSION_BYTES
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'))
}

/// The adapter-defined label or relative path of a CLI config file, never a full path: not
/// absolute (`/x`, `\x`, `C:x`), no `..` part, no control character. A `~/` prefix stands for
/// the home folder without naming it.
pub fn target_label_ok(s: &str) -> bool {
    let b = s.as_bytes();
    text_ok(s)
        && s.len() <= MAX_LABEL_BYTES
        && !matches!(b.first(), Some(b'/' | b'\\'))
        && !(b.len() >= 2 && b[1] == b':')
        && !s.contains(':')
        && s.split(['/', '\\']).all(|p| p != "..")
        && (!s.starts_with('~') || s.starts_with("~/"))
}

fn instruction_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_INSTRUCTION_BYTES && !s.contains('\0')
}

/// `HH:MM`, 00:00 to 23:59.
fn local_time_ok(s: &str) -> bool {
    let b = s.as_bytes();
    let two = |i: usize| -> Option<u32> {
        let (h, l) = (b.get(i)?, b.get(i + 1)?);
        (h.is_ascii_digit() && l.is_ascii_digit())
            .then(|| u32::from(h - b'0') * 10 + u32::from(l - b'0'))
    };
    b.len() == 5 && b[2] == b':' && two(0).is_some_and(|h| h < 24) && two(3).is_some_and(|m| m < 60)
}

/// `YYYY-MM-DDTHH:MM`, year 2000 to 9999, month 1 to 12, day 1 to 31 (the month's length is the
/// time functions' check).
fn local_date_time_ok(s: &str) -> bool {
    let b = s.as_bytes();
    let num = |r: std::ops::Range<usize>| -> Option<u32> {
        let part = s.get(r)?;
        (part.bytes().all(|c| c.is_ascii_digit())).then(|| part.parse().ok())?
    };
    b.len() == 16
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && num(0..4).is_some_and(|y| (2000..=9999).contains(&y))
        && num(5..7).is_some_and(|m| (1..=12).contains(&m))
        && num(8..10).is_some_and(|d| (1..=31).contains(&d))
        && s.get(11..).is_some_and(local_time_ok)
}

/// Fixed-size bytes or `null` as lowercase hex. The field must be present.
mod opt_hex32 {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(v: &Option<[u8; 32]>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(b) => s.serialize_str(&crate::rooms::hex(b)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 32]>, D::Error> {
        let text: Option<String> = Option::deserialize(d)?;
        text.map(|t| {
            crate::exec_profiles::unhex::<32>(&t).ok_or_else(|| D::Error::custom("bad hex"))
        })
        .transpose()
    }
}

// ------------------------------------------------------------------ schedules

/// The recurrence as the agent or the owner asked for it (design §11.2), stored as canonical
/// JSON text in [`ScheduleRecord::intent_json`]. The time functions (P4a) compute the UTC times
/// from it; this only keeps its shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ScheduleIntent {
    /// Once, at a wall-clock time of the schedule's zone.
    Once {
        #[serde(rename = "localDateTime")]
        local_date_time: String,
    },
    /// Every `everySec` seconds of UTC, from the anchor ([`MIN_INTERVAL_SEC`] at least).
    Interval {
        #[serde(rename = "everySec")]
        every_sec: u64,
    },
    /// Every day at `localTime` of the schedule's zone.
    Daily {
        #[serde(rename = "localTime")]
        local_time: String,
    },
    /// On `weekdays` (ISO, 1 = Monday, ascending, no duplicate) at `localTime`.
    Weekly {
        #[serde(rename = "localTime")]
        local_time: String,
        weekdays: Vec<u8>,
    },
}

impl ScheduleIntent {
    pub fn well_formed(&self) -> bool {
        match self {
            Self::Once { local_date_time } => local_date_time_ok(local_date_time),
            Self::Interval { every_sec } => {
                (MIN_INTERVAL_SEC..=MAX_INTERVAL_SEC).contains(every_sec)
            }
            Self::Daily { local_time } => local_time_ok(local_time),
            Self::Weekly {
                local_time,
                weekdays,
            } => {
                local_time_ok(local_time)
                    && !weekdays.is_empty()
                    && weekdays.iter().all(|d| (1..=7).contains(d))
                    && weekdays.windows(2).all(|w| w[0] < w[1])
            }
        }
    }

    /// The one text form stored in a record.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// The intent of a stored text, only if it is well formed **and** exactly in the one form
    /// [`Self::to_json`] writes (so one intent has one text and one digest).
    pub fn from_json(text: &str) -> Option<Self> {
        if text.len() > MAX_INTENT_BYTES {
            return None;
        }
        let intent: Self = serde_json::from_str(text).ok()?;
        (intent.well_formed() && intent.to_json() == text).then_some(intent)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleState {
    /// Made by an agent's `schedule_task` (or a form), not approved. Never fires.
    Draft,
    Active,
    Paused,
    /// The profile digest or the project folder changed: paused until approved again.
    NeedsReapproval,
    /// Final: never fires again. The record goes only with [`remove_schedule`].
    Ended,
}

impl ScheduleState {
    /// Counted against [`MAX_ACTIVE_SCHEDULES`].
    fn counts_as_active(self) -> bool {
        matches!(self, Self::Active | Self::Paused | Self::NeedsReapproval)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Overlap {
    Skip,
    Queue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Missed {
    Skip,
    OnceOnReturn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnPrompt {
    Wait,
    Fail,
}

/// `bridge_rooms::tasks::Mode::as_str`. The Bridge writes only `Rw` since 2026-12-10 (the
/// read-only mode is gone); `Ro` stays readable for records from before and means the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModeRecord {
    Ro,
    Rw,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConditionKind {
    /// The run said so (`send_message{conditionMet:true}` by its own token).
    ConditionMet,
    /// The run's output holds the owner's fixed text. No shell condition exists.
    TextEquals,
}

/// A monitor schedule's limits (design §11.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MonitorRecord {
    pub min_interval_sec: u32,
    pub max_duration_sec: u32,
    pub max_count: u32,
    pub condition_kind: ConditionKind,
    /// The fixed text of [`ConditionKind::TextEquals`]; `null` for the other kind.
    #[serde(deserialize_with = "present")]
    pub condition_value: Option<String>,
}

impl MonitorRecord {
    fn well_formed(&self) -> bool {
        self.min_interval_sec >= MIN_MONITOR_INTERVAL_SEC
            && (1..=MAX_MONITOR_DURATION_SEC).contains(&self.max_duration_sec)
            && (1..=MAX_MONITOR_COUNT).contains(&self.max_count)
            && match self.condition_kind {
                ConditionKind::ConditionMet => self.condition_value.is_none(),
                ConditionKind::TextEquals => self.condition_value.as_deref().is_some_and(|v| {
                    !v.is_empty() && v.len() <= MAX_CONDITION_VALUE_BYTES && !v.contains('\0')
                }),
            }
    }
}

/// One fired occurrence a schedule still follows (design §11.4 retries): which attempt it is,
/// the task of that attempt, and when the next attempt may go (set only while a retry waits).
/// Kept in the store with its schedule so a Bridge restart neither resets the retry count nor
/// loses a waiting retry. The attempt's idempotency key is the occurrence key (attempt 0) or
/// `<occurrenceKey>/r<attempt>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ScheduleRetryRecord {
    /// [`occurrence_key_ok`]: the occurrence (not the attempt's key).
    pub occurrence_key: String,
    /// When the occurrence was due (UTC ms).
    pub due_utc_ms: i64,
    /// Its intended wall-clock time `YYYY-MM-DDTHH:MM` (daily/weekly only).
    #[serde(deserialize_with = "present")]
    pub nominal_local: Option<String>,
    /// 0 for the first attempt, at most [`MAX_RETRIES`].
    pub attempt: u8,
    /// Set exactly while a retry waits (UTC ms).
    #[serde(deserialize_with = "present")]
    pub retry_at_ms: Option<i64>,
    /// The task of the current attempt; `null` while no attempt was accepted.
    #[serde(deserialize_with = "present")]
    pub task_id: Option<String>,
}

impl ScheduleRetryRecord {
    fn checked(&self, text: fn(&str) -> bool) -> bool {
        occurrence_key_ok(&self.occurrence_key)
            && self.due_utc_ms >= 0
            && self
                .nominal_local
                .as_deref()
                .is_none_or(|n| text(n) && n.len() <= 32)
            && self.attempt <= MAX_RETRIES
            && self.retry_at_ms.is_none_or(|t| t >= 0)
            && self
                .task_id
                .as_deref()
                .is_none_or(|t| text(t) && t.len() <= MAX_TASK_ID_BYTES)
    }
}

/// One schedule (design §11). Stored under its `id`. Every field present (`null` where it may
/// be empty), nothing unknown. The definition (agent, project, instruction, intent, zone and
/// policies) never changes after it was made: an edit is a new record (end the old one).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ScheduleRecord {
    /// [`id_ok`].
    pub id: String,
    /// An execution profile of this store (never removed, so the reference always holds).
    pub agent_profile_id: String,
    /// The profile's digest the approval covered.
    #[serde(with = "hex_bytes")]
    pub profile_digest: [u8; 32],
    /// [`project_name_ok`]: a name, never a path.
    pub project_name: String,
    /// The project folder's identity the approval covered (opaque text of the caller).
    pub project_file_id: String,
    /// What every fire sends, at most [`MAX_INSTRUCTION_BYTES`].
    pub instruction: String,
    /// [`ScheduleIntent::to_json`].
    pub intent_json: String,
    /// IANA zone ([`tz_ok`]) and the tzdb version the times were computed with.
    pub tz: String,
    pub tzdb_version: String,
    /// Unix ms (UTC): where an interval counts from.
    pub anchor_utc_ms: i64,
    /// Unix ms (UTC) of the next fire. Set exactly while `active`.
    #[serde(deserialize_with = "present")]
    pub next_due_utc_ms: Option<i64>,
    pub overlap: Overlap,
    /// At most [`MAX_RETRIES`]; `retryBackoffsSec` has one wait per retry.
    pub retry_max: u8,
    pub retry_backoffs_sec: Vec<u32>,
    /// 1 to [`MAX_RUNTIME_SEC`].
    pub max_runtime_sec: u32,
    #[serde(deserialize_with = "present")]
    pub end_until_utc_ms: Option<i64>,
    /// The schedule ends after this many fires ([`advance_cursor`] ends it).
    #[serde(deserialize_with = "present")]
    pub end_count: Option<u32>,
    pub missed: Missed,
    pub on_prompt: OnPrompt,
    #[serde(deserialize_with = "present")]
    pub monitor: Option<MonitorRecord>,
    pub mode: ModeRecord,
    pub state: ScheduleState,
    /// The digest the owner signed (`schedule.approve`) or confirmed on the PC, by whom
    /// (device id or `pc`) and when. All three or none.
    #[serde(with = "opt_hex32")]
    pub approved_digest: Option<[u8; 32]>,
    #[serde(deserialize_with = "present")]
    pub approved_by: Option<String>,
    #[serde(deserialize_with = "present")]
    pub approved_at_ms: Option<i64>,
    /// The fire cursor: the last occurrence that was fired, and when. Both or none. Changed
    /// only by [`advance_cursor`] (compare and set).
    #[serde(deserialize_with = "present")]
    pub cursor_last_occurrence_key: Option<String>,
    #[serde(deserialize_with = "present")]
    pub cursor_fired_at_ms: Option<i64>,
    /// Fires so far (for `endCount`).
    pub fired_count: u64,
    /// The group message the draft was made for (its card).
    #[serde(deserialize_with = "present")]
    pub origin_group_message_id: Option<String>,
    /// The run (or form) whose drafts are counted together ([`MAX_DRAFTS_PER_OWNER`]). Set
    /// exactly while `draft`.
    #[serde(deserialize_with = "present")]
    pub draft_owner: Option<String>,
    /// Device id, `pc`, or a run id.
    pub created_by: String,
    pub created_at_ms: i64,
    /// Set exactly while `draft`: [`DRAFT_NEVER_EXPIRES_MS`], or (an older draft) at most
    /// [`DRAFT_TTL_MS`] after `createdAtMs`.
    #[serde(deserialize_with = "present")]
    pub draft_expires_at_ms: Option<i64>,
    /// Fired occurrences still followed (outcome, retries before the input was written), at most
    /// [`MAX_SCHEDULE_RETRY_RECORDS`], one per occurrence key; empty for a draft. Changed only by
    /// [`set_retry`] (the scheduler), never by the owner's changes.
    pub retries: Vec<ScheduleRetryRecord>,
}

impl ScheduleRecord {
    pub fn row_id(&self) -> String {
        self.id.clone()
    }

    /// The parsed recurrence. `None` only for a malformed record.
    pub fn intent(&self) -> Option<ScheduleIntent> {
        ScheduleIntent::from_json(&self.intent_json)
    }

    pub(crate) fn well_formed(&self) -> bool {
        self.checked(text_loadable)
    }

    pub(crate) fn well_formed_strict(&self) -> bool {
        self.checked(text_ok)
    }

    fn checked(&self, text: fn(&str) -> bool) -> bool {
        let non_neg = |v: Option<i64>| v.is_none_or(|v| v >= 0);
        let approved = [
            self.approved_digest.is_some(),
            self.approved_by.is_some(),
            self.approved_at_ms.is_some(),
        ];
        let draft = self.state == ScheduleState::Draft;
        id_ok(&self.id)
            && name_ok(&self.agent_profile_id, text)
            && project_name_ok(&self.project_name)
            && text(&self.project_file_id)
            && self.project_file_id.len() <= 256
            && instruction_ok(&self.instruction)
            && self.intent().is_some()
            && tz_ok(&self.tz)
            && tzdb_version_ok(&self.tzdb_version)
            && self.anchor_utc_ms >= 0
            && non_neg(self.next_due_utc_ms)
            && self.retry_max <= MAX_RETRIES
            && self.retry_backoffs_sec.len() == usize::from(self.retry_max)
            && self
                .retry_backoffs_sec
                .iter()
                .all(|s| (1..=MAX_RETRY_BACKOFF_SEC).contains(s))
            && (1..=MAX_RUNTIME_SEC).contains(&self.max_runtime_sec)
            && non_neg(self.end_until_utc_ms)
            && self.end_count.is_none_or(|c| c >= 1)
            && self.monitor.as_ref().is_none_or(MonitorRecord::well_formed)
            && (approved.iter().all(|a| *a) || approved.iter().all(|a| !*a))
            && self.approved_by.as_deref().is_none_or(|b| name_ok(b, text))
            && non_neg(self.approved_at_ms)
            && self.cursor_last_occurrence_key.is_some() == self.cursor_fired_at_ms.is_some()
            && self
                .cursor_last_occurrence_key
                .as_deref()
                .is_none_or(occurrence_key_ok)
            && non_neg(self.cursor_fired_at_ms)
            && self.origin_group_message_id.as_deref().is_none_or(id_ok)
            && name_ok(&self.created_by, text)
            && self.created_at_ms >= 0
            // Draft: no approval, no fire, an owner and an expiry within the TTL.
            && draft == self.draft_owner.is_some()
            && draft == self.draft_expires_at_ms.is_some()
            && self.draft_owner.as_deref().is_none_or(|o| name_ok(o, text))
            && self.draft_expires_at_ms.is_none_or(|e| {
                e > self.created_at_ms
                    && (e == DRAFT_NEVER_EXPIRES_MS || e - self.created_at_ms <= DRAFT_TTL_MS)
            })
            && (!draft
                || (!approved[0] && self.cursor_last_occurrence_key.is_none() && self.fired_count == 0))
            // Active and paused are approved; only active has a next fire time.
            && (!matches!(self.state, ScheduleState::Active | ScheduleState::Paused) || approved[0])
            && (self.state == ScheduleState::Active) == self.next_due_utc_ms.is_some()
            // Followed fires: bounded, one per occurrence, none for a draft.
            && self.retries.len() <= MAX_SCHEDULE_RETRY_RECORDS
            && (!draft || self.retries.is_empty())
            && self.retries.iter().all(|r| r.checked(text))
            && self
                .retries
                .iter()
                .map(|r| r.occurrence_key.as_str())
                .collect::<BTreeSet<_>>()
                .len()
                == self.retries.len()
    }
}

/// Every schedule, by id.
pub type Schedules = BTreeMap<String, ScheduleRecord>;

/// [`ScheduleOp::FollowVendor`] refused because the agent profile's digest is not the one the
/// caller gave (it changed since the caller read it): try again with the profile as it is.
pub const FOLLOW_PROFILE_MOVED: &str = "the agent profile has changed";
/// [`ScheduleOp::FollowVendor`] refused because the agent profile is not approved right now (an
/// identity mark before its re-approval): try again later; nothing runs meanwhile.
pub const FOLLOW_PROFILE_NOT_APPROVED: &str = "the agent profile is not approved";

/// A change of a schedule's state ([`apply_schedule`]). Every change names the state the caller
/// saw; another one is `"the schedule has changed"` (compare and set).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduleOp {
    /// `draft` (not expired) or `needs_reapproval` -> `active`. The caller has checked the
    /// owner's signature over the normalized schedule JSON whose digest is `approved_digest`
    /// (an agent can never approve its own draft). `profile_digest` and `project_file_id` are
    /// the values that approval covered.
    Approve {
        approved_digest: [u8; 32],
        approved_by: String,
        approved_at_ms: i64,
        profile_digest: [u8; 32],
        project_file_id: String,
        next_due_utc_ms: i64,
    },
    /// `active` -> `paused`.
    Pause,
    /// `paused` -> `active`, without a new signature only under the digest it was approved with.
    Resume {
        approved_digest: [u8; 32],
        next_due_utc_ms: i64,
    },
    /// `active` or `paused` -> `needs_reapproval` (the profile digest or the project folder
    /// changed, design §11.1).
    RequireReapproval,
    /// `active` or `paused` stays as it is, bound to the agent profile's new digest
    /// `profile_digest`, with `approved_digest` the digest of the same definition under it
    /// (SEC-PROF-11: the profile only changed by vendor auto-approvals). Who approved it and
    /// when stay. The store checks in the same commit that the agent profile has the digest
    /// `profile_digest` and may be followed from the schedule's digest
    /// (`ExecProfileRecord::vendor_followable`), and that the schedule's approval covered the
    /// definition as it is (the caller gives `was`, its approved digest).
    FollowVendor {
        was: [u8; 32],
        profile_digest: [u8; 32],
        approved_digest: [u8; 32],
    },
    /// `active` stays `active` with a new next fire time (missed fires, a clock jump).
    Reschedule { next_due_utc_ms: i64 },
    /// Any state but `ended` -> `ended` (final).
    End,
}

fn draft_expired(r: &ScheduleRecord, now_ms: i64) -> bool {
    r.state == ScheduleState::Draft && r.draft_expires_at_ms.is_none_or(|e| e <= now_ms)
}

/// Remove every draft that expired at `now_ms`. Returns their ids.
pub(crate) fn purge_drafts(schedules: &mut Schedules, now_ms: i64) -> Vec<String> {
    let gone: Vec<String> = schedules
        .values()
        .filter(|r| draft_expired(r, now_ms))
        .map(|r| r.id.clone())
        .collect();
    for id in &gone {
        schedules.remove(id);
    }
    gone
}

/// Add a new schedule: a `draft` (from `schedule_task` or a form; it expires) or an `active` one
/// (made and approved on the PC in one step). Expired drafts go first, in the same change, and
/// are returned. Refused (nothing changed) for a malformed record, an id in use, a draft that
/// is already expired or made in the future, a fourth open draft of its owner, or any limit of
/// [`check`] (the store checks those in the same commit).
pub(crate) fn create_schedule(
    schedules: &mut Schedules,
    record: ScheduleRecord,
    now_ms: i64,
) -> Result<Vec<String>, &'static str> {
    if !record.well_formed_strict() {
        return Err("a schedule record is malformed");
    }
    match record.state {
        ScheduleState::Draft => {
            if record.created_at_ms > now_ms || draft_expired(&record, now_ms) {
                return Err("the schedule draft has expired");
            }
        }
        ScheduleState::Active => {
            if record.cursor_last_occurrence_key.is_some()
                || record.fired_count != 0
                || !record.retries.is_empty()
            {
                return Err("a schedule record is malformed");
            }
        }
        _ => return Err("a new schedule is a draft or active"),
    }
    if schedules.contains_key(&record.id) {
        return Err("the schedule id is already in use");
    }
    let gone = purge_drafts(schedules, now_ms);
    if let Some(owner) = &record.draft_owner {
        let open = schedules
            .values()
            .filter(|r| r.draft_owner.as_ref() == Some(owner))
            .count();
        if open >= MAX_DRAFTS_PER_OWNER {
            return Err("too many open schedule drafts");
        }
    }
    schedules.insert(record.row_id(), record);
    Ok(gone)
}

/// Apply `op` to the schedule `id` if it is still in `expected` (compare and set). Returns the
/// new record. Refused (nothing changed) for another state, an op that does not fit the state,
/// an expired draft, a resume under another digest, or a malformed result.
pub(crate) fn apply_schedule(
    schedules: &mut Schedules,
    id: &str,
    expected: ScheduleState,
    op: ScheduleOp,
    now_ms: i64,
) -> Result<ScheduleRecord, &'static str> {
    use ScheduleState as S;
    let r = schedules.get(id).ok_or("no such schedule")?;
    if r.state != expected {
        return Err("the schedule has changed");
    }
    let mut next = r.clone();
    match (r.state, op) {
        (
            S::Draft | S::NeedsReapproval,
            ScheduleOp::Approve {
                approved_digest,
                approved_by,
                approved_at_ms,
                profile_digest,
                project_file_id,
                next_due_utc_ms,
            },
        ) => {
            if draft_expired(r, now_ms) {
                return Err("the schedule draft has expired");
            }
            next.state = S::Active;
            next.approved_digest = Some(approved_digest);
            next.approved_by = Some(approved_by);
            next.approved_at_ms = Some(approved_at_ms);
            next.profile_digest = profile_digest;
            next.project_file_id = project_file_id;
            next.next_due_utc_ms = Some(next_due_utc_ms);
            next.draft_owner = None;
            next.draft_expires_at_ms = None;
        }
        (S::Active, ScheduleOp::Pause) => {
            next.state = S::Paused;
            next.next_due_utc_ms = None;
        }
        (
            S::Paused,
            ScheduleOp::Resume {
                approved_digest,
                next_due_utc_ms,
            },
        ) => {
            if r.approved_digest != Some(approved_digest) {
                return Err("the schedule needs a new approval");
            }
            next.state = S::Active;
            next.next_due_utc_ms = Some(next_due_utc_ms);
        }
        (S::Active | S::Paused, ScheduleOp::RequireReapproval) => {
            next.state = S::NeedsReapproval;
            next.next_due_utc_ms = None;
        }
        (
            S::Active | S::Paused,
            ScheduleOp::FollowVendor {
                was,
                profile_digest,
                approved_digest,
            },
        ) => {
            if r.approved_digest != Some(was) {
                return Err("the schedule has changed");
            }
            next.profile_digest = profile_digest;
            next.approved_digest = Some(approved_digest);
        }
        (S::Active, ScheduleOp::Reschedule { next_due_utc_ms }) => {
            next.next_due_utc_ms = Some(next_due_utc_ms);
        }
        (S::Draft | S::Active | S::Paused | S::NeedsReapproval, ScheduleOp::End) => {
            next.state = S::Ended;
            next.next_due_utc_ms = None;
            next.draft_owner = None;
            next.draft_expires_at_ms = None;
        }
        _ => return Err("the schedule cannot change that way"),
    }
    if !next.well_formed_strict() {
        return Err("a schedule record is malformed");
    }
    schedules.insert(id.to_owned(), next.clone());
    Ok(next)
}

/// Remove a schedule that is a draft or ended (a cancelled or expired draft, an old ended
/// schedule). An approved one must be ended first, so it can't vanish without a trace.
pub(crate) fn remove_schedule(schedules: &mut Schedules, id: &str) -> Result<(), &'static str> {
    let r = schedules.get(id).ok_or("no such schedule")?;
    if !matches!(r.state, ScheduleState::Draft | ScheduleState::Ended) {
        return Err("only a draft or an ended schedule can be removed");
    }
    schedules.remove(id);
    Ok(())
}

/// What [`advance_cursor`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CursorAdvance {
    /// The cursor moved: this fire is the only one of `new_key`. `ended`: that was the last
    /// fire (no next one, or `endCount` reached) and the schedule is `ended` now.
    Advanced { fired_count: u64, ended: bool },
    /// The cursor is not where the caller expected: someone fired already (or the caller's
    /// view is old). Nothing changed. **Do not fire.**
    Conflict { current: Option<String> },
}

/// The fire fence (design §11.3 step 1): move the cursor of the `active` schedule `id` from
/// `expected_last_key` to `new_key` (compare and set) and set the next fire time, in one change.
/// `next_due_utc_ms: None` (no next occurrence) or reaching `endCount` ends the schedule in the
/// same change. Because the cursor lives in the store, a fire can't happen twice even when
/// `history.db` was put back to an older copy (T81).
///
/// `Ok(Conflict)` writes nothing. Refused for a schedule that is not active, a malformed key, a
/// key equal to the current one, or a fire time before the last one.
pub(crate) fn advance_cursor(
    schedules: &mut Schedules,
    id: &str,
    expected_last_key: Option<&str>,
    new_key: &str,
    fired_at_ms: i64,
    next_due_utc_ms: Option<i64>,
) -> Result<CursorAdvance, &'static str> {
    let r = schedules.get(id).ok_or("no such schedule")?;
    if r.state != ScheduleState::Active {
        return Err("the schedule is not active");
    }
    if r.cursor_last_occurrence_key.as_deref() != expected_last_key {
        return Ok(CursorAdvance::Conflict {
            current: r.cursor_last_occurrence_key.clone(),
        });
    }
    if !occurrence_key_ok(new_key) || Some(new_key) == expected_last_key {
        return Err("a malformed occurrence key");
    }
    if fired_at_ms < 0 || r.cursor_fired_at_ms.is_some_and(|t| fired_at_ms < t) {
        return Err("the fire time went backwards");
    }
    let fired_count = r
        .fired_count
        .checked_add(1)
        .ok_or("the schedule fire count is exhausted")?;
    let mut next = r.clone();
    next.cursor_last_occurrence_key = Some(new_key.to_owned());
    next.cursor_fired_at_ms = Some(fired_at_ms);
    next.fired_count = fired_count;
    let count_reached = r.end_count.is_some_and(|c| fired_count >= u64::from(c));
    let ended = next_due_utc_ms.is_none() || count_reached;
    if ended {
        next.state = ScheduleState::Ended;
        next.next_due_utc_ms = None;
    } else {
        next.next_due_utc_ms = next_due_utc_ms;
    }
    if !next.well_formed_strict() {
        return Err("a schedule record is malformed");
    }
    schedules.insert(id.to_owned(), next);
    Ok(CursorAdvance::Advanced { fired_count, ended })
}

/// Put (`Some`, added or replaced by its occurrence key) or drop (`None`) the followed fire
/// `occurrence_key` of schedule `id`, in any state but `draft` (an ended or paused schedule's
/// fire is still followed to its outcome). Returns whether anything changed (dropping one that
/// is not there changes nothing). Refused (nothing changed) for an unknown schedule, a draft, a
/// record under another key, a malformed record, a retry count that went down for the same
/// occurrence (a restart never resets it), or past [`MAX_SCHEDULE_RETRY_RECORDS`].
pub(crate) fn set_retry(
    schedules: &mut Schedules,
    id: &str,
    occurrence_key: &str,
    record: Option<ScheduleRetryRecord>,
) -> Result<bool, &'static str> {
    let r = schedules.get(id).ok_or("no such schedule")?;
    if r.state == ScheduleState::Draft {
        return Err("a draft has no fires");
    }
    let at = r
        .retries
        .iter()
        .position(|x| x.occurrence_key == occurrence_key);
    let mut next = r.clone();
    match (record, at) {
        (None, None) => return Ok(false),
        (None, Some(i)) => {
            next.retries.remove(i);
        }
        (Some(rec), at) => {
            if rec.occurrence_key != occurrence_key {
                return Err("a malformed schedule retry record");
            }
            match at {
                Some(i) => {
                    if rec.attempt < next.retries[i].attempt {
                        return Err("the schedule retry count went down");
                    }
                    if next.retries[i] == rec {
                        return Ok(false);
                    }
                    next.retries[i] = rec;
                }
                None => {
                    if next.retries.len() >= MAX_SCHEDULE_RETRY_RECORDS {
                        return Err("too many followed schedule fires");
                    }
                    next.retries.push(rec);
                }
            }
        }
    }
    if !next.well_formed_strict() {
        return Err("a schedule record is malformed");
    }
    schedules.insert(id.to_owned(), next);
    Ok(true)
}

// ------------------------------------------------------------------ standing approvals

/// What a standing approval allows (design §10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StandingAction {
    #[serde(rename = "delegate.read")]
    DelegateRead,
    #[serde(rename = "delegate.write")]
    DelegateWrite,
    #[serde(rename = "schedule.fire")]
    ScheduleFire,
}

/// A pre-given, scoped, expiring and counted approval (design §10, `standing_approvals`).
/// Stored under its `id`. Revoked (removed) by an emergency lock and by revoking the device
/// that signed it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct StandingApprovalRecord {
    pub id: String,
    pub action: StandingAction,
    /// The delegating agent (profile id); `null`: any.
    #[serde(deserialize_with = "present")]
    pub from_agent: Option<String>,
    pub to_agent_profile_id: String,
    #[serde(with = "hex_bytes")]
    pub to_profile_digest: [u8; 32],
    pub project_name: String,
    pub max_uses: u32,
    pub used: u32,
    /// At most [`MAX_STANDING_TTL_MS`] after `createdAtMs`.
    pub expires_at_ms: i64,
    pub created_at_ms: i64,
    /// The device id that signed it.
    pub signed_by: String,
}

impl StandingApprovalRecord {
    pub fn row_id(&self) -> String {
        self.id.clone()
    }

    pub(crate) fn well_formed(&self) -> bool {
        self.checked(text_loadable)
    }

    fn checked(&self, text: fn(&str) -> bool) -> bool {
        id_ok(&self.id)
            && self.from_agent.as_deref().is_none_or(|a| name_ok(a, text))
            && name_ok(&self.to_agent_profile_id, text)
            && project_name_ok(&self.project_name)
            && (1..=MAX_STANDING_USES).contains(&self.max_uses)
            && self.used <= self.max_uses
            && self.created_at_ms >= 0
            && self.expires_at_ms > self.created_at_ms
            && self.expires_at_ms - self.created_at_ms <= MAX_STANDING_TTL_MS
            && name_ok(&self.signed_by, text)
    }
}

pub type StandingApprovals = BTreeMap<String, StandingApprovalRecord>;

/// The action a standing approval is asked to cover.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandingUse {
    pub action: StandingAction,
    pub from_agent: Option<String>,
    pub to_agent_profile_id: String,
    pub to_profile_digest: [u8; 32],
    pub project_name: String,
}

/// What [`consume_standing`] did. Only `Consumed` changes anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandingConsume {
    Consumed {
        remaining: u32,
    },
    NotFound,
    Expired,
    UsedUp,
    /// It exists but does not cover this action (another target, digest, project, action or
    /// delegating agent).
    OutOfScope,
}

/// Add a standing approval made at `now_ms`: unused, `createdAtMs <= now < expiresAtMs <= now +
/// 30 days`. Refused (nothing changed) otherwise, for an id in use, or past
/// [`MAX_STANDING_APPROVALS`].
pub(crate) fn create_standing(
    all: &mut StandingApprovals,
    record: StandingApprovalRecord,
    now_ms: i64,
) -> Result<(), &'static str> {
    if !record.checked(text_ok) || record.used != 0 {
        return Err("a standing approval record is malformed");
    }
    if record.created_at_ms > now_ms
        || record.expires_at_ms <= now_ms
        || record.expires_at_ms > now_ms.saturating_add(MAX_STANDING_TTL_MS)
    {
        return Err("a standing approval must expire within 30 days");
    }
    if all.contains_key(&record.id) {
        return Err("the standing approval id is already in use");
    }
    if all.len() >= MAX_STANDING_APPROVALS {
        return Err("too many standing approvals");
    }
    all.insert(record.row_id(), record);
    Ok(())
}

/// Use one of the uses of `id` for `use_` at `now_ms` (compare and set on `used`: of two racing
/// uses of the last one, the first wins and the second gets `UsedUp`).
pub(crate) fn consume_standing(
    all: &mut StandingApprovals,
    id: &str,
    use_: &StandingUse,
    now_ms: i64,
) -> StandingConsume {
    let Some(a) = all.get_mut(id) else {
        return StandingConsume::NotFound;
    };
    if now_ms >= a.expires_at_ms {
        return StandingConsume::Expired;
    }
    if !covers(a, use_) {
        return StandingConsume::OutOfScope;
    }
    if a.used >= a.max_uses {
        return StandingConsume::UsedUp;
    }
    a.used += 1;
    StandingConsume::Consumed {
        remaining: a.max_uses - a.used,
    }
}

/// Whether `a`'s scope covers `use_` (action, target, its digest, project, and the delegating
/// agent when `a` names one). Expiry and uses are not looked at.
fn covers(a: &StandingApprovalRecord, use_: &StandingUse) -> bool {
    a.action == use_.action
        && a.to_agent_profile_id == use_.to_agent_profile_id
        && a.to_profile_digest == use_.to_profile_digest
        && a.project_name == use_.project_name
        && a.from_agent
            .as_ref()
            .is_none_or(|f| use_.from_agent.as_ref() == Some(f))
}

/// Use one use of **a** standing approval that covers `use_` at `now_ms` (the orchestrator does
/// not know the id): among those in scope, not expired and with uses left, the one that
/// expires first (then the smallest id). Its id and the uses left; `None` (nothing changed)
/// when none covers it.
pub(crate) fn consume_matching_standing(
    all: &mut StandingApprovals,
    use_: &StandingUse,
    now_ms: i64,
) -> Option<(String, u32)> {
    let id = all
        .values()
        .filter(|a| now_ms < a.expires_at_ms && a.used < a.max_uses && covers(a, use_))
        .min_by(|a, b| (a.expires_at_ms, &a.id).cmp(&(b.expires_at_ms, &b.id)))
        .map(|a| a.id.clone())?;
    match consume_standing(all, &id, use_, now_ms) {
        StandingConsume::Consumed { remaining } => Some((id, remaining)),
        _ => None,
    }
}

/// Give one use of standing approval `id` back: the orchestrator used it for a task that it
/// then could not store (nothing was approved by it). `false`, nothing changed, when there is no
/// such approval or none of its uses is taken.
pub(crate) fn restore_standing(all: &mut StandingApprovals, id: &str) -> bool {
    match all.get_mut(id) {
        Some(a) if a.used > 0 => {
            a.used -= 1;
            true
        }
        _ => false,
    }
}

/// Remove every standing approval that is expired or used up at `now_ms`. Returns how many.
pub(crate) fn purge_standing(all: &mut StandingApprovals, now_ms: i64) -> usize {
    let before = all.len();
    all.retain(|_, a| now_ms < a.expires_at_ms && a.used < a.max_uses);
    before - all.len()
}

// ------------------------------------------------------------------ MCP registrations

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpRegMode {
    /// The Bridge wrote the entry (verified version, owner's confirmation).
    Auto,
    /// The owner added it by hand from the guide.
    Manual,
    /// A static read-only token (the CLI can't refer to a variable); only its hash is kept.
    StaticRo,
}

/// Where the detected version came from (`bridge_rooms::mcp_reg::DetectSource`), or `manual`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionSource {
    PackageJson,
    VersionInfo,
    FolderName,
    Manual,
}

/// The CLI registration of one agent profile (design §9). Stored under `agentProfileId`. Never a
/// token, never a full path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct McpRegistrationRecord {
    pub agent_profile_id: String,
    /// One of [`MCP_ADAPTERS`].
    pub adapter: String,
    /// [`version_text_ok`], with its source; both or none.
    #[serde(deserialize_with = "present")]
    pub detected_version: Option<String>,
    #[serde(deserialize_with = "present")]
    pub version_source: Option<VersionSource>,
    pub mode: McpRegMode,
    /// [`target_label_ok`]: the adapter's label or a relative path, never a home path.
    pub target_file_label: String,
    /// The fingerprint of the entry the Bridge wants (`bridge_rooms::mcp_reg::Fingerprint`).
    #[serde(with = "hex_bytes")]
    pub fingerprint: [u8; 32],
    /// The file's hash right after the Bridge wrote it (restore needs it unchanged). Set for
    /// `auto`.
    #[serde(with = "opt_hex32")]
    pub hash_after_write: Option<[u8; 32]>,
    /// The backups, oldest first, at most [`MAX_BACKUP_IDS`].
    pub backup_ids: Vec<String>,
    /// SHA-256 of the static token; only for `static_ro` (`null` once it was revoked).
    #[serde(with = "opt_hex32")]
    pub static_token_hash: Option<[u8; 32]>,
    pub updated_at_ms: i64,
}

impl McpRegistrationRecord {
    pub fn row_id(&self) -> String {
        self.agent_profile_id.clone()
    }

    pub(crate) fn well_formed(&self) -> bool {
        self.checked(text_loadable)
    }

    pub(crate) fn well_formed_strict(&self) -> bool {
        self.checked(text_ok)
    }

    fn checked(&self, text: fn(&str) -> bool) -> bool {
        let ids: BTreeSet<&String> = self.backup_ids.iter().collect();
        name_ok(&self.agent_profile_id, text)
            && MCP_ADAPTERS.contains(&self.adapter.as_str())
            && self.detected_version.is_some() == self.version_source.is_some()
            && self.detected_version.as_deref().is_none_or(version_text_ok)
            && target_label_ok(&self.target_file_label)
            && self.backup_ids.len() <= MAX_BACKUP_IDS
            && ids.len() == self.backup_ids.len()
            && self.backup_ids.iter().all(|b| id_ok(b))
            && (self.static_token_hash.is_none() || self.mode == McpRegMode::StaticRo)
            // `auto` needs the hash it wrote. The version may be unknown (owner decision
            // 2026-12-10: a CLI without a static version source may be written too).
            && (self.mode != McpRegMode::Auto || self.hash_after_write.is_some())
            && self.updated_at_ms >= 0
    }
}

pub type McpRegistrations = BTreeMap<String, McpRegistrationRecord>;

// ------------------------------------------------------------------ verified CLI versions

/// A version the owner marked verified on the PC after the real checklist
/// (`bridge_rooms::mcp_reg::VerifiedVersion`). Stored under `<adapter>@<version>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CliVerifiedVersionRecord {
    pub adapter: String,
    pub version: String,
    pub marked_at_ms: i64,
}

impl CliVerifiedVersionRecord {
    pub fn row_id(&self) -> String {
        Self::row_id_of(&self.adapter, &self.version)
    }

    pub fn row_id_of(adapter: &str, version: &str) -> String {
        format!("{adapter}@{version}")
    }

    pub(crate) fn well_formed(&self) -> bool {
        MCP_ADAPTERS.contains(&self.adapter.as_str())
            && version_text_ok(&self.version)
            && self.marked_at_ms >= 0
    }
}

pub type VerifiedVersions = BTreeMap<String, CliVerifiedVersionRecord>;

// ------------------------------------------------------------------ state rows

/// The owner's runtime switches (design §13): the names that are on. Only names of
/// [`FEATURE_NAMES`]; a feature that is off is left out (one form: every stored value is
/// `true`). Both this and the build constant must be on for a feature to work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AiFeatures {
    pub owner_toggles: BTreeMap<String, bool>,
    /// 1 for the first set, then +1 for every set. Never goes down.
    pub revision: u64,
}

impl AiFeatures {
    pub(crate) fn well_formed(&self) -> bool {
        self.revision >= 1
            && self
                .owner_toggles
                .iter()
                .all(|(k, on)| *on && FEATURE_NAMES.contains(&k.as_str()))
    }

    pub fn is_on(&self, name: &str) -> bool {
        self.owner_toggles.get(name).copied().unwrap_or(false)
    }

    /// See [`phone_attach_on`].
    pub fn phone_attach_on(&self) -> bool {
        phone_attach_on(&self.owner_toggles)
    }
}

/// The fixed loopback port of the MCP endpoint (design §7: no fallback port).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct McpSettings {
    pub port: u16,
    pub revision: u64,
}

impl McpSettings {
    pub(crate) fn well_formed(&self) -> bool {
        self.port != 0 && self.revision >= 1
    }
}

/// The toggles to store for `requested`: only `true` entries are kept. `None` for an unknown
/// feature name (refused, never dropped).
pub(crate) fn normalize_toggles(
    requested: &BTreeMap<String, bool>,
) -> Option<BTreeMap<String, bool>> {
    if requested
        .keys()
        .any(|k| !FEATURE_NAMES.contains(&k.as_str()))
    {
        return None;
    }
    Some(
        requested
            .iter()
            .filter(|(_, on)| **on)
            .map(|(k, _)| (k.clone(), true))
            .collect(),
    )
}

// ------------------------------------------------------------------ all of it

/// Every orchestration record of the store. Empty in a new store.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OrchRecords {
    pub schedules: Schedules,
    pub standing: StandingApprovals,
    pub registrations: McpRegistrations,
    pub verified: VerifiedVersions,
    /// `None` until the owner first sets a toggle: every feature off.
    pub features: Option<AiFeatures>,
    /// `None` until the PC owner sets the port: no MCP endpoint.
    pub mcp: Option<McpSettings>,
}

impl OrchRecords {
    pub fn is_empty(&self) -> bool {
        self.schedules.is_empty()
            && self.standing.is_empty()
            && self.registrations.is_empty()
            && self.verified.is_empty()
            && self.features.is_none()
            && self.mcp.is_none()
    }
}

/// The rules across records, checked in every write of these records and when the store loads.
/// Each `Err` names the rule.
///
/// * At most [`MAX_ACTIVE_SCHEDULES`] approved schedules that are not ended, [`MAX_DRAFTS`]
///   drafts, [`MAX_DRAFTS_PER_OWNER`] per draft owner, [`MAX_SCHEDULE_RECORDS`] in all.
/// * Every schedule, standing approval and registration names an execution profile of the store
///   (profiles are never removed, so no other write can break this).
/// * At most [`MAX_STANDING_APPROVALS`], [`MAX_REGISTRATIONS`], [`MAX_VERIFIED_VERSIONS`].
pub(crate) fn check(state: &State) -> Result<(), &'static str> {
    let o = &state.orch;
    let profiles = &state.exec_profiles;
    if o.schedules.len() > MAX_SCHEDULE_RECORDS {
        return Err("too many schedules");
    }
    let active = o
        .schedules
        .values()
        .filter(|r| r.state.counts_as_active())
        .count();
    if active > MAX_ACTIVE_SCHEDULES {
        return Err("too many active schedules");
    }
    let mut per_owner: BTreeMap<&str, usize> = BTreeMap::new();
    for r in o.schedules.values() {
        if let Some(owner) = &r.draft_owner {
            *per_owner.entry(owner.as_str()).or_default() += 1;
        }
    }
    if per_owner.values().sum::<usize>() > MAX_DRAFTS {
        return Err("too many schedule drafts");
    }
    if per_owner.values().any(|n| *n > MAX_DRAFTS_PER_OWNER) {
        return Err("too many open schedule drafts");
    }
    if o.schedules
        .values()
        .any(|r| !profiles.contains_key(&r.agent_profile_id))
    {
        return Err("a schedule names no execution profile");
    }
    if o.standing.len() > MAX_STANDING_APPROVALS {
        return Err("too many standing approvals");
    }
    if o.standing
        .values()
        .any(|a| !profiles.contains_key(&a.to_agent_profile_id))
    {
        return Err("a standing approval names no execution profile");
    }
    if o.registrations.len() > MAX_REGISTRATIONS {
        return Err("too many MCP registrations");
    }
    if o.registrations
        .values()
        .any(|r| !profiles.contains_key(&r.agent_profile_id))
    {
        return Err("an MCP registration names no execution profile");
    }
    if o.verified.len() > MAX_VERIFIED_VERSIONS {
        return Err("too many verified CLI versions");
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const T0: i64 = 1_765_000_000_000;

    /// The owner's "휴대폰 첨부" switch reads the same from every place (design `attachments.md`
    /// §12 item 1): no entry or a stored `false` is on, a stored `true` is off.
    #[test]
    fn phone_attach_reads_one_way() {
        let mut t = BTreeMap::new();
        assert!(phone_attach_on(&t));
        t.insert(PHONE_ATTACH_OFF.to_owned(), false);
        assert!(phone_attach_on(&t));
        let f = AiFeatures {
            owner_toggles: t.clone(),
            revision: 1,
        };
        assert_eq!(f.phone_attach_on(), phone_attach_on(&t));
        assert_eq!(!f.is_on(PHONE_ATTACH_OFF), phone_attach_on(&t));
        t.insert(PHONE_ATTACH_OFF.to_owned(), true);
        assert!(!phone_attach_on(&t));
        let f = AiFeatures {
            owner_toggles: t.clone(),
            revision: 1,
        };
        assert!(!f.phone_attach_on());
    }

    /// A valid draft of `exec-1`, made at [`T0`] by run `run-1`.
    pub(crate) fn draft(id: &str) -> ScheduleRecord {
        ScheduleRecord {
            id: id.into(),
            agent_profile_id: "exec-1".into(),
            profile_digest: [0x11; 32],
            project_name: "왔다감".into(),
            project_file_id: "win:7:0101".into(),
            instruction: "run the tests".into(),
            intent_json: ScheduleIntent::Daily {
                local_time: "03:00".into(),
            }
            .to_json(),
            tz: "Asia/Seoul".into(),
            tzdb_version: "2025b".into(),
            anchor_utc_ms: T0,
            next_due_utc_ms: None,
            overlap: Overlap::Skip,
            retry_max: 3,
            retry_backoffs_sec: vec![60, 300, 900],
            max_runtime_sec: 1800,
            end_until_utc_ms: None,
            end_count: None,
            missed: Missed::Skip,
            on_prompt: OnPrompt::Wait,
            monitor: None,
            mode: ModeRecord::Ro,
            state: ScheduleState::Draft,
            approved_digest: None,
            approved_by: None,
            approved_at_ms: None,
            cursor_last_occurrence_key: None,
            cursor_fired_at_ms: None,
            fired_count: 0,
            origin_group_message_id: Some("msg-1".into()),
            draft_owner: Some("run-1".into()),
            created_by: "run-1".into(),
            created_at_ms: T0,
            draft_expires_at_ms: Some(T0 + DRAFT_TTL_MS),
            retries: Vec::new(),
        }
    }

    pub(crate) fn approve(due: i64) -> ScheduleOp {
        ScheduleOp::Approve {
            approved_digest: [0xaa; 32],
            approved_by: "dev-a".into(),
            approved_at_ms: T0 + 1,
            profile_digest: [0x11; 32],
            project_file_id: "win:7:0101".into(),
            next_due_utc_ms: due,
        }
    }

    pub(crate) fn standing(id: &str) -> StandingApprovalRecord {
        StandingApprovalRecord {
            id: id.into(),
            action: StandingAction::DelegateRead,
            from_agent: Some("exec-2".into()),
            to_agent_profile_id: "exec-1".into(),
            to_profile_digest: [0x11; 32],
            project_name: "app".into(),
            max_uses: 2,
            used: 0,
            expires_at_ms: T0 + 86_400_000,
            created_at_ms: T0,
            signed_by: "dev-a".into(),
        }
    }

    pub(crate) fn standing_use() -> StandingUse {
        StandingUse {
            action: StandingAction::DelegateRead,
            from_agent: Some("exec-2".into()),
            to_agent_profile_id: "exec-1".into(),
            to_profile_digest: [0x11; 32],
            project_name: "app".into(),
        }
    }

    pub(crate) fn registration(profile: &str) -> McpRegistrationRecord {
        McpRegistrationRecord {
            agent_profile_id: profile.into(),
            adapter: "codex".into(),
            detected_version: Some("0.46.0".into()),
            version_source: Some(VersionSource::PackageJson),
            mode: McpRegMode::Auto,
            target_file_label: "~/.codex/config.toml".into(),
            fingerprint: [0x22; 32],
            hash_after_write: Some([0x33; 32]),
            backup_ids: vec!["bk-1".into(), "bk-2".into()],
            static_token_hash: None,
            updated_at_ms: T0,
        }
    }

    #[test]
    fn intents_have_one_form_and_intervals_are_at_least_15_minutes() {
        let cases = [
            ScheduleIntent::Once {
                local_date_time: "2026-12-31T23:59".into(),
            },
            ScheduleIntent::Interval { every_sec: 900 },
            ScheduleIntent::Daily {
                local_time: "03:00".into(),
            },
            ScheduleIntent::Weekly {
                local_time: "00:30".into(),
                weekdays: vec![1, 3, 7],
            },
        ];
        for i in &cases {
            assert!(i.well_formed(), "{i:?}");
            assert_eq!(ScheduleIntent::from_json(&i.to_json()).as_ref(), Some(i));
        }
        assert_eq!(
            ScheduleIntent::Interval { every_sec: 900 }.to_json(),
            r#"{"kind":"interval","everySec":900}"#
        );
        for bad in [
            r#"{"kind":"interval","everySec":899}"#,
            r#"{"kind":"interval","everySec":0}"#,
            r#"{"kind":"interval","everySec":900,"x":1}"#,
            r#"{"everySec":900,"kind":"interval"}"#,
            r#"{"kind":"interval", "everySec":900}"#,
            r#"{"kind":"daily","localTime":"24:00"}"#,
            r#"{"kind":"daily","localTime":"3:00"}"#,
            r#"{"kind":"weekly","localTime":"03:00","weekdays":[]}"#,
            r#"{"kind":"weekly","localTime":"03:00","weekdays":[3,1]}"#,
            r#"{"kind":"weekly","localTime":"03:00","weekdays":[1,1]}"#,
            r#"{"kind":"weekly","localTime":"03:00","weekdays":[0]}"#,
            r#"{"kind":"once","localDateTime":"2026-13-01T00:00"}"#,
            r#"{"kind":"once","localDateTime":"1999-01-01T00:00"}"#,
            r#"{"kind":"cron","expr":"* * * * *"}"#,
            "",
        ] {
            assert_eq!(ScheduleIntent::from_json(bad), None, "{bad}");
        }
        let long = format!(
            r#"{{"kind":"weekly","localTime":"03:00","weekdays":[1{}]}}"#,
            " ".repeat(MAX_INTENT_BYTES)
        );
        assert_eq!(ScheduleIntent::from_json(&long), None);
    }

    #[test]
    fn small_rules_never_let_a_path_or_free_text_in() {
        for ok in [
            "UTC",
            "Asia/Seoul",
            "America/Argentina/Buenos_Aires",
            "Etc/GMT+9",
        ] {
            assert!(tz_ok(ok), "{ok}");
        }
        for bad in [
            "",
            "/Asia",
            "Asia/",
            "Asia//Seoul",
            "Asia/Seoul\n",
            "Asia/Seo ul",
            "../x",
        ] {
            assert!(!tz_ok(bad), "{bad}");
        }
        for ok in [
            "~/.codex/config.toml",
            ".claude.json",
            "settings.json",
            "gemini/settings.json",
        ] {
            assert!(target_label_ok(ok), "{ok}");
        }
        for bad in [
            "",
            r"C:\Users\me\.codex\config.toml",
            "/home/me/.codex/config.toml",
            r"\\server\share\x",
            "~me/.codex",
            "a/../b",
            "D:rel",
            "a\nb",
        ] {
            assert!(!target_label_ok(bad), "{bad}");
        }
        for ok in ["12", "2026-12-08T03:00@Asia/Seoul"] {
            assert!(occurrence_key_ok(ok), "{ok}");
        }
        let long_key = "k".repeat(MAX_OCCURRENCE_KEY_BYTES + 1);
        for bad in ["", "a b", "k\n", long_key.as_str()] {
            assert!(!occurrence_key_ok(bad), "{bad}");
        }
        assert!(project_name_ok("왔다감") && !project_name_ok("a/b") && !project_name_ok(r"C:\x"));
        assert!(version_text_ok("1.2.3-beta.1") && !version_text_ok("1.2 3"));
    }

    #[test]
    fn a_schedule_record_has_one_strict_form() {
        let d = draft("sch-1");
        assert!(d.well_formed_strict());
        let json = serde_json::to_string(&d).unwrap();
        assert!(json.contains(r#""state":"draft""#), "{json}");
        assert!(json.contains(r#""approvedDigest":null"#), "{json}");
        assert!(json.contains(&format!(r#""profileDigest":"{}""#, "11".repeat(32))));
        assert_eq!(serde_json::from_str::<ScheduleRecord>(&json).unwrap(), d);
        for bad in [
            json.replacen('{', r#"{"x":1,"#, 1),
            json.replace(r#""approvedDigest":null,"#, ""),
            json.replace(r#""monitor":null,"#, ""),
            json.replace(r#""state":"draft""#, r#""state":"enabled""#),
            json.replace(&"11".repeat(32), &"11".repeat(31)),
        ] {
            assert!(
                serde_json::from_str::<ScheduleRecord>(&bad).is_err(),
                "{bad}"
            );
        }
        let with = |f: fn(&mut ScheduleRecord)| {
            let mut r = draft("sch-1");
            f(&mut r);
            r
        };
        for r in [
            with(|r| r.id = "a b".into()),
            with(|r| r.instruction = String::new()),
            with(|r| r.instruction = "x".repeat(MAX_INSTRUCTION_BYTES + 1)),
            with(|r| r.intent_json = r#"{"kind":"interval","everySec":60}"#.into()),
            with(|r| r.tz = "Mars/Base".repeat(10)),
            with(|r| r.retry_max = 4),
            with(|r| r.retry_backoffs_sec = vec![60]),
            with(|r| r.max_runtime_sec = 0),
            with(|r| r.end_count = Some(0)),
            with(|r| r.project_name = r"D:\work".into()),
            with(|r| r.draft_owner = None),
            with(|r| r.draft_expires_at_ms = Some(T0 + DRAFT_TTL_MS + 1)),
            with(|r| r.approved_digest = Some([1; 32])),
            with(|r| r.next_due_utc_ms = Some(T0)),
            with(|r| {
                r.monitor = Some(MonitorRecord {
                    min_interval_sec: 299,
                    max_duration_sec: 3600,
                    max_count: 10,
                    condition_kind: ConditionKind::ConditionMet,
                    condition_value: None,
                })
            }),
            with(|r| {
                r.monitor = Some(MonitorRecord {
                    min_interval_sec: 300,
                    max_duration_sec: MAX_MONITOR_DURATION_SEC + 1,
                    max_count: 10,
                    condition_kind: ConditionKind::ConditionMet,
                    condition_value: None,
                })
            }),
            with(|r| {
                r.monitor = Some(MonitorRecord {
                    min_interval_sec: 300,
                    max_duration_sec: 3600,
                    max_count: MAX_MONITOR_COUNT + 1,
                    condition_kind: ConditionKind::TextEquals,
                    condition_value: Some("done".into()),
                })
            }),
            with(|r| {
                r.monitor = Some(MonitorRecord {
                    min_interval_sec: 300,
                    max_duration_sec: 3600,
                    max_count: 10,
                    condition_kind: ConditionKind::TextEquals,
                    condition_value: None,
                })
            }),
        ] {
            assert!(!r.well_formed_strict(), "{r:?}");
        }
        let monitored = with(|r| {
            r.monitor = Some(MonitorRecord {
                min_interval_sec: 300,
                max_duration_sec: MAX_MONITOR_DURATION_SEC,
                max_count: MAX_MONITOR_COUNT,
                condition_kind: ConditionKind::TextEquals,
                condition_value: Some("ALL PASSED".into()),
            })
        });
        assert!(monitored.well_formed_strict());
    }

    #[test]
    fn schedule_state_changes_are_validated_in_one_place() {
        let mut all = Schedules::new();
        create_schedule(&mut all, draft("sch-1"), T0).unwrap();
        // The state the caller saw, or nothing.
        assert_eq!(
            apply_schedule(
                &mut all,
                "sch-1",
                ScheduleState::Active,
                ScheduleOp::Pause,
                T0
            ),
            Err("the schedule has changed")
        );
        for op in [
            ScheduleOp::Pause,
            ScheduleOp::Reschedule {
                next_due_utc_ms: T0,
            },
            ScheduleOp::RequireReapproval,
            ScheduleOp::Resume {
                approved_digest: [0xaa; 32],
                next_due_utc_ms: T0,
            },
        ] {
            assert_eq!(
                apply_schedule(&mut all, "sch-1", ScheduleState::Draft, op, T0),
                Err("the schedule cannot change that way")
            );
        }
        // An expired draft can't be approved.
        assert_eq!(
            apply_schedule(
                &mut all,
                "sch-1",
                ScheduleState::Draft,
                approve(T0 + 10),
                T0 + DRAFT_TTL_MS
            ),
            Err("the schedule draft has expired")
        );
        let a = apply_schedule(
            &mut all,
            "sch-1",
            ScheduleState::Draft,
            approve(T0 + 10),
            T0 + 5,
        )
        .unwrap();
        assert_eq!(a.state, ScheduleState::Active);
        assert_eq!((a.draft_owner, a.draft_expires_at_ms), (None, None));
        apply_schedule(
            &mut all,
            "sch-1",
            ScheduleState::Active,
            ScheduleOp::Pause,
            T0,
        )
        .unwrap();
        assert_eq!(
            apply_schedule(
                &mut all,
                "sch-1",
                ScheduleState::Paused,
                ScheduleOp::Resume {
                    approved_digest: [0xbb; 32],
                    next_due_utc_ms: T0
                },
                T0
            ),
            Err("the schedule needs a new approval")
        );
        apply_schedule(
            &mut all,
            "sch-1",
            ScheduleState::Paused,
            ScheduleOp::Resume {
                approved_digest: [0xaa; 32],
                next_due_utc_ms: T0 + 20,
            },
            T0,
        )
        .unwrap();
        let r = apply_schedule(
            &mut all,
            "sch-1",
            ScheduleState::Active,
            ScheduleOp::RequireReapproval,
            T0,
        )
        .unwrap();
        assert_eq!(
            (r.state, r.next_due_utc_ms),
            (ScheduleState::NeedsReapproval, None)
        );
        assert_eq!(
            remove_schedule(&mut all, "sch-1"),
            Err("only a draft or an ended schedule can be removed")
        );
        apply_schedule(
            &mut all,
            "sch-1",
            ScheduleState::NeedsReapproval,
            ScheduleOp::End,
            T0,
        )
        .unwrap();
        // Ended is final.
        for op in [ScheduleOp::End, approve(T0), ScheduleOp::Pause] {
            assert_eq!(
                apply_schedule(&mut all, "sch-1", ScheduleState::Ended, op, T0),
                Err("the schedule cannot change that way")
            );
        }
        remove_schedule(&mut all, "sch-1").unwrap();
        assert!(all.is_empty());
    }

    #[test]
    fn drafts_are_bounded_per_owner_and_expire() {
        let mut all = Schedules::new();
        for i in 0..MAX_DRAFTS_PER_OWNER {
            create_schedule(&mut all, draft(&format!("sch-{i}")), T0).unwrap();
        }
        assert_eq!(
            create_schedule(&mut all, draft("sch-x"), T0),
            Err("too many open schedule drafts")
        );
        // Another run has its own three.
        let other = ScheduleRecord {
            draft_owner: Some("run-2".into()),
            ..draft("sch-o")
        };
        create_schedule(&mut all, other, T0).unwrap();
        // Once they expired, the same run can draft again; the expired ones go in that change.
        let later = T0 + DRAFT_TTL_MS;
        let fresh = ScheduleRecord {
            created_at_ms: later,
            draft_expires_at_ms: Some(later + DRAFT_TTL_MS),
            ..draft("sch-y")
        };
        let gone = create_schedule(&mut all, fresh, later).unwrap();
        assert_eq!(gone.len(), MAX_DRAFTS_PER_OWNER + 1);
        assert_eq!(all.keys().collect::<Vec<_>>(), ["sch-y"]);
        // A draft that is already expired or made in the future is refused.
        assert_eq!(
            create_schedule(&mut all, draft("sch-z"), later + 1),
            Err("the schedule draft has expired")
        );
        assert_eq!(
            create_schedule(&mut all, draft("sch-z"), T0 - 1),
            Err("the schedule draft has expired")
        );
        let again = ScheduleRecord {
            created_at_ms: later,
            draft_expires_at_ms: Some(later + DRAFT_TTL_MS),
            draft_owner: Some("run-3".into()),
            ..draft("sch-y")
        };
        assert_eq!(
            create_schedule(&mut all, again, later),
            Err("the schedule id is already in use")
        );
        let paused = ScheduleRecord {
            state: ScheduleState::Paused,
            ..draft("sch-p")
        };
        assert!(create_schedule(&mut all, paused, later).is_err());
    }

    /// 2026-12-14: a draft made with [`DRAFT_NEVER_EXPIRES_MS`] waits for its owner however
    /// long (a purge years later keeps it); the per-owner cap still holds; a purge at `i64::MAX`
    /// (the emergency lock) removes it. Any other expiry still has to be within the old TTL.
    #[test]
    fn a_never_expiring_draft_waits_until_purged_on_purpose() {
        let mut all = Schedules::new();
        let keep = |id: &str| ScheduleRecord {
            draft_expires_at_ms: Some(DRAFT_NEVER_EXPIRES_MS),
            ..draft(id)
        };
        assert!(keep("sch-a").well_formed_strict());
        for i in 0..MAX_DRAFTS_PER_OWNER {
            create_schedule(&mut all, keep(&format!("sch-{i}")), T0).unwrap();
        }
        let years = T0 + 10 * 365 * 86_400_000;
        assert!(purge_drafts(&mut all, years).is_empty());
        assert_eq!(
            create_schedule(&mut all, keep("sch-x"), years),
            Err("too many open schedule drafts")
        );
        assert_eq!(purge_drafts(&mut all, i64::MAX).len(), MAX_DRAFTS_PER_OWNER);
        assert!(all.is_empty());
        let odd = ScheduleRecord {
            draft_expires_at_ms: Some(DRAFT_NEVER_EXPIRES_MS - 1),
            ..draft("sch-b")
        };
        assert!(!odd.well_formed_strict());
    }

    #[test]
    fn the_cursor_moves_only_from_where_the_caller_saw_it() {
        let mut all = Schedules::new();
        create_schedule(&mut all, draft("sch-1"), T0).unwrap();
        assert_eq!(
            advance_cursor(&mut all, "sch-1", None, "k1", T0, Some(T0 + 1)),
            Err("the schedule is not active")
        );
        apply_schedule(
            &mut all,
            "sch-1",
            ScheduleState::Draft,
            approve(T0 + 10),
            T0,
        )
        .unwrap();
        assert_eq!(
            advance_cursor(&mut all, "sch-1", None, "k1", T0 + 10, Some(T0 + 20)),
            Ok(CursorAdvance::Advanced {
                fired_count: 1,
                ended: false
            })
        );
        // The same fire again (a duplicate tick, a restart): conflict, nothing changes.
        let before = all.clone();
        assert_eq!(
            advance_cursor(&mut all, "sch-1", None, "k1", T0 + 10, Some(T0 + 20)),
            Ok(CursorAdvance::Conflict {
                current: Some("k1".into())
            })
        );
        assert_eq!(all, before);
        assert_eq!(
            advance_cursor(&mut all, "sch-1", Some("k1"), "k1", T0 + 11, Some(T0 + 20)),
            Err("a malformed occurrence key")
        );
        assert_eq!(
            advance_cursor(&mut all, "sch-1", Some("k1"), "k2", T0 + 9, Some(T0 + 20)),
            Err("the fire time went backwards")
        );
        assert_eq!(
            advance_cursor(&mut all, "sch-1", Some("k1"), "k 2", T0 + 20, Some(T0 + 30)),
            Err("a malformed occurrence key")
        );
        assert_eq!(all, before, "refusals change nothing");
        // No next occurrence: the schedule ends in the same change.
        assert_eq!(
            advance_cursor(&mut all, "sch-1", Some("k1"), "k2", T0 + 20, None),
            Ok(CursorAdvance::Advanced {
                fired_count: 2,
                ended: true
            })
        );
        assert_eq!(all["sch-1"].state, ScheduleState::Ended);
        // `endCount` ends it too.
        let counted = ScheduleRecord {
            end_count: Some(1),
            ..draft("sch-2")
        };
        create_schedule(&mut all, counted, T0).unwrap();
        apply_schedule(
            &mut all,
            "sch-2",
            ScheduleState::Draft,
            approve(T0 + 10),
            T0,
        )
        .unwrap();
        assert_eq!(
            advance_cursor(&mut all, "sch-2", None, "k1", T0 + 10, Some(T0 + 20)),
            Ok(CursorAdvance::Advanced {
                fired_count: 1,
                ended: true
            })
        );
    }

    #[test]
    fn standing_approvals_are_scoped_counted_and_expire() {
        let mut all = StandingApprovals::new();
        let long = StandingApprovalRecord {
            expires_at_ms: T0 + MAX_STANDING_TTL_MS + 1,
            ..standing("sa-1")
        };
        assert_eq!(
            create_standing(&mut all, long, T0),
            Err("a standing approval record is malformed")
        );
        // At creation time: within 30 days of now, not only of `createdAtMs`.
        let old = StandingApprovalRecord {
            created_at_ms: T0 - 1000,
            expires_at_ms: T0 + MAX_STANDING_TTL_MS - 1000,
            ..standing("sa-1")
        };
        create_standing(&mut all, old, T0).unwrap();
        let used = StandingApprovalRecord {
            used: 1,
            ..standing("sa-2")
        };
        assert!(create_standing(&mut all, used, T0).is_err());
        assert_eq!(
            create_standing(&mut all, standing("sa-1"), T0),
            Err("the standing approval id is already in use")
        );
        assert_eq!(
            create_standing(&mut all, standing("sa-3"), T0 + 86_400_000),
            Err("a standing approval must expire within 30 days")
        );
        create_standing(&mut all, standing("sa-2"), T0).unwrap();
        let u = standing_use();
        let other_target = StandingUse {
            to_agent_profile_id: "exec-9".into(),
            ..u.clone()
        };
        let other_digest = StandingUse {
            to_profile_digest: [0x12; 32],
            ..u.clone()
        };
        let write = StandingUse {
            action: StandingAction::DelegateWrite,
            ..u.clone()
        };
        let other_from = StandingUse {
            from_agent: Some("exec-3".into()),
            ..u.clone()
        };
        for out in [other_target, other_digest, write, other_from] {
            assert_eq!(
                consume_standing(&mut all, "sa-2", &out, T0),
                StandingConsume::OutOfScope
            );
        }
        assert_eq!(
            consume_standing(&mut all, "sa-2", &u, T0),
            StandingConsume::Consumed { remaining: 1 }
        );
        assert_eq!(
            consume_standing(&mut all, "sa-2", &u, T0),
            StandingConsume::Consumed { remaining: 0 }
        );
        assert_eq!(
            consume_standing(&mut all, "sa-2", &u, T0),
            StandingConsume::UsedUp
        );
        assert_eq!(
            consume_standing(&mut all, "sa-2", &u, T0 + 86_400_000),
            StandingConsume::Expired
        );
        assert_eq!(
            consume_standing(&mut all, "sa-x", &u, T0),
            StandingConsume::NotFound
        );
        assert_eq!(purge_standing(&mut all, T0), 1, "the used-up one");
        assert_eq!(
            purge_standing(&mut all, T0 + MAX_STANDING_TTL_MS),
            1,
            "the expired one"
        );
        assert!(all.is_empty());
    }

    #[test]
    fn registrations_verified_versions_and_toggles_have_one_form() {
        let r = registration("exec-1");
        assert!(r.checked(text_ok));
        let json = serde_json::to_string(&r).unwrap();
        assert_eq!(
            serde_json::from_str::<McpRegistrationRecord>(&json).unwrap(),
            r
        );
        assert!(json.contains(r#""mode":"auto""#) && json.contains(r#""staticTokenHash":null"#));
        let with = |f: fn(&mut McpRegistrationRecord)| {
            let mut r = registration("exec-1");
            f(&mut r);
            r
        };
        for bad in [
            with(|r| r.adapter = "gpt".into()),
            with(|r| r.target_file_label = r"C:\Users\me\.codex\config.toml".into()),
            with(|r| r.backup_ids = (0..6).map(|i| format!("bk-{i}")).collect()),
            with(|r| r.backup_ids = vec!["bk-1".into(), "bk-1".into()]),
            with(|r| r.static_token_hash = Some([1; 32])),
            with(|r| r.hash_after_write = None),
            with(|r| r.version_source = None),
            with(|r| r.detected_version = Some("1.0 beta".into())),
        ] {
            assert!(!bad.checked(text_ok), "{bad:?}");
        }
        let manual = with(|r| {
            r.mode = McpRegMode::StaticRo;
            r.hash_after_write = None;
            r.detected_version = None;
            r.version_source = None;
            r.static_token_hash = Some([9; 32]);
        });
        assert!(manual.checked(text_ok));
        // `auto` with an unknown version (no static source): allowed, with the hash it wrote.
        let unknown = with(|r| {
            r.detected_version = None;
            r.version_source = None;
        });
        assert!(unknown.checked(text_ok));

        let v = CliVerifiedVersionRecord {
            adapter: "claude".into(),
            version: "2.0.1".into(),
            marked_at_ms: T0,
        };
        assert!(v.well_formed());
        assert_eq!(v.row_id(), "claude@2.0.1");
        assert!(
            !CliVerifiedVersionRecord {
                adapter: "other".into(),
                ..v.clone()
            }
            .well_formed()
        );

        let mut asked = BTreeMap::new();
        asked.insert("scheduler".to_string(), true);
        asked.insert("mcp_server".to_string(), false);
        let kept = normalize_toggles(&asked).unwrap();
        assert_eq!(kept.keys().collect::<Vec<_>>(), ["scheduler"]);
        asked.insert("rm_rf".to_string(), true);
        assert_eq!(normalize_toggles(&asked), None);
        let f = AiFeatures {
            owner_toggles: kept,
            revision: 1,
        };
        assert!(f.well_formed() && f.is_on("scheduler") && !f.is_on("mcp_server"));
        let json = serde_json::to_string(&f).unwrap();
        assert_eq!(json, r#"{"ownerToggles":{"scheduler":true},"revision":1}"#);
        for bad in [
            AiFeatures {
                owner_toggles: [("scheduler".to_string(), false)].into(),
                revision: 1,
            },
            AiFeatures {
                owner_toggles: [("unknown".to_string(), true)].into(),
                revision: 1,
            },
            AiFeatures {
                owner_toggles: BTreeMap::new(),
                revision: 0,
            },
        ] {
            assert!(!bad.well_formed(), "{bad:?}");
        }
        assert!(
            !McpSettings {
                port: 0,
                revision: 1
            }
            .well_formed()
        );
        assert!(
            McpSettings {
                port: 47_831,
                revision: 1
            }
            .well_formed()
        );
    }
}
