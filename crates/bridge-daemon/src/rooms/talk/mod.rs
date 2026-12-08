//! AI talk group (PROTOCOL §12, design `ai-talk-group.md`): the parts that need no `Live`.
//!
//! * [`TalkStore`]: what the group reads and writes through the Bridge's store (participants,
//!   the PC's root folder, agent metadata, icons) and the root folder itself (`chat_root`).
//! * Wire decoding of the group commands (strict, `deny_unknown_fields`).
//! * [`route_kind`]: a [`RouteError`] as `message.route_error{kind}`.
//! * [`order::FolderOrder`]: same-folder delivery one at a time (SEC-TALK-09).
//! * [`state::LaneTrack`]: a lane's estimated activity (`running`, `idle`, `no_reply`,
//!   `limited?`, `login_needed?`), never "done".
//! * [`IconLimit`]: `agent.icon` requests per device.
//!
//! The glue (commands, fan-out, events) is `live::ai_rooms::group`.

pub(crate) mod order;
pub(crate) mod state;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use bridge_rooms::talk::RouteError;
use bridge_storage::AuditNote;
use bridge_storage::ai_group::{AiSettings, ParticipantRecord};
use serde::Deserialize;

pub(crate) use crate::rooms::ai::CwdIdentity;
use crate::rooms::live::BoxFut;

/// The capability `hello` announces once the group is wired (PROTOCOL §12.1).
pub(crate) const GROUP_CAPABILITY: &str = "ai.group.v1";
/// Running lanes of the group at once (on top of the AI rooms' own process limits).
pub(crate) const MAX_RUNNING_LANES: usize = 8;
/// `participant.state.excerpt`, in bytes.
pub(crate) const MAX_EXCERPT_BYTES: usize = 200;
/// `agent.icon` requests per device and minute.
pub(crate) const ICONS_PER_MINUTE: usize = 30;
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

/// The project folders below the root, names only.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Projects {
    pub(crate) names: Vec<String>,
    pub(crate) truncated: bool,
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
    /// The project folders below the saved root (blocking: called off the runtime's workers).
    /// `Err`: a `RootError::code()` (`root_changed`, ...).
    fn list_projects(&self, root: &AiSettings) -> Result<Projects, String>;
    /// The canonical folder for a start: the root (`None`) or one project below it, checked
    /// now (blocking). `Err`: a `RootError::code()`.
    fn resolve_cwd(&self, root: &AiSettings, project: Option<&str>) -> Result<String, String>;
    /// [`Self::resolve_cwd`] for a lane start, with the identity the launcher compares when it
    /// opens the folder right before the spawn (`launch.rs`, [`CwdIdentity`]). The default has
    /// none (a fake store); the Bridge's implementation is [`chat_root_resolve`].
    fn resolve_lane_cwd(
        &self,
        root: &AiSettings,
        project: Option<&str>,
    ) -> Result<ResolvedCwd, String> {
        self.resolve_cwd(root, project).map(|path| ResolvedCwd {
            path,
            identity: None,
        })
    }
}

/// A lane's folder as [`TalkStore::resolve_lane_cwd`] found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedCwd {
    /// The canonical folder (as [`TalkStore::resolve_cwd`]).
    pub(crate) path: String,
    /// The folder's identity and the root it is in, as checked; `None`: not known (a fake).
    pub(crate) identity: Option<CwdIdentity>,
}

/// [`TalkStore::list_projects`] over `chat_root` (the Bridge's implementation).
/// `ctx`: the Bridge's forbidden places (`bridge::ai_admin::root_context`); a root that is one
/// now is `root_forbidden`, a project that is one is left out.
pub(crate) fn chat_root_projects(
    root: &AiSettings,
    ctx: &bridge_os::chat_root::RootContext,
) -> Result<Projects, String> {
    use bridge_os::chat_root;
    let h = chat_root::open_root_checked(&saved_root(root)).map_err(|e| e.code().to_owned())?;
    let list = chat_root::list_projects(&h, ctx, |n| {
        bridge_rooms::talk::ProjectName::new(n).is_some()
    })
    .map_err(|e| e.code().to_owned())?;
    Ok(Projects {
        names: list.entries.into_iter().map(|e| e.name).collect(),
        truncated: list.truncated,
    })
}

/// [`TalkStore::resolve_cwd`] over `chat_root`: the **canonical** folder (Windows: the verbatim
/// `\\?\` form). It is what a lane stores and compares, and what the launcher reopens right
/// before the spawn (`HeldDir::open_cwd`); the child itself is given its `chat_root::cli_path`
/// form (launch.rs). `ctx`: the Bridge's forbidden places — the root and the project are
/// checked against them now (`root_forbidden`).
pub(crate) fn chat_root_cwd(
    root: &AiSettings,
    ctx: &bridge_os::chat_root::RootContext,
    project: Option<&str>,
) -> Result<String, String> {
    chat_root_resolve(root, ctx, project).map(|r| r.path)
}

/// [`chat_root_cwd`] with the identity of what was checked: the folder's file ID (the root's
/// own for the root), and the root's canonical path and file ID. The launcher refuses the start
/// when the folder it opens right before the spawn is not that object directly in that root
/// (a folder swapped in after this check).
pub(crate) fn chat_root_resolve(
    root: &AiSettings,
    ctx: &bridge_os::chat_root::RootContext,
    project: Option<&str>,
) -> Result<ResolvedCwd, String> {
    use bridge_os::chat_root;
    let h = chat_root::open_root_checked(&saved_root(root)).map_err(|e| e.code().to_owned())?;
    let accept = |n: &str| bridge_rooms::talk::ProjectName::new(n).is_some();
    let (path, file_id) = match project {
        None => {
            // The root's own forbidden-place check (`list_projects` does it first; no name
            // is accepted, so nothing below is looked at closely).
            chat_root::list_projects(&h, ctx, |_| false).map_err(|e| e.code().to_owned())?;
            (h.canonical_path().to_path_buf(), h.file_id())
        }
        Some(name) => {
            let p = chat_root::resolve_project(&h, ctx, name, accept)
                .map_err(|e| e.code().to_owned())?;
            (p.path.clone(), p.file_id)
        }
    };
    let identity = CwdIdentity {
        file_id,
        root: h.canonical_path().to_path_buf(),
        root_id: h.file_id(),
    };
    let path = path
        .into_os_string()
        .into_string()
        .map_err(|_| "root_not_directory".to_owned())?;
    Ok(ResolvedCwd {
        path,
        identity: Some(identity),
    })
}

fn saved_root(s: &AiSettings) -> bridge_os::chat_root::SavedRoot {
    use bridge_os::exe_identity::FileId;
    use bridge_storage::exec_profiles::FileIdRecord;
    bridge_os::chat_root::SavedRoot {
        canonical: std::path::PathBuf::from(&s.root_canonical),
        file_id: match s.root_file_id {
            FileIdRecord::Windows {
                volume_serial,
                file_id,
            } => FileId::Windows {
                volume_serial,
                file_id,
            },
            FileIdRecord::Unix { dev, ino } => FileId::Unix { dev, ino },
        },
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

/// `agent.icon{roomId, agentId, iconId}`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct AgentIcon {
    pub(crate) room_id: String,
    pub(crate) agent_id: String,
    pub(crate) icon_id: String,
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
fn invisible(c: char) -> bool {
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
}

impl GroupFail {
    #[cfg(test)]
    pub(crate) const ALL: [GroupFail; 11] = [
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
    // FailReason (§11)
    "exited",
    "emergency",
    "input_blocked",
    "lease_lost",
    "stale",
];

// ---------------------------------------------------------------------------------- icons

/// `agent.icon` requests per device: at most [`ICONS_PER_MINUTE`] in any minute.
#[derive(Debug, Default)]
pub(crate) struct IconLimit {
    seen: HashMap<String, VecDeque<Instant>>,
}

impl IconLimit {
    pub(crate) fn allow(&mut self, device: &str, now: Instant) -> bool {
        let q = self.seen.entry(device.to_owned()).or_default();
        while q
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= Duration::from_secs(60))
        {
            q.pop_front();
        }
        if q.len() >= ICONS_PER_MINUTE {
            return false;
        }
        q.push_back(now);
        true
    }
}
