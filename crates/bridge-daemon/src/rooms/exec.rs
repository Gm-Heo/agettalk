//! Execution profiles of AI CLI rooms on the daemon (S5a, design `ai-cli-rooms.md` §0 AI-D1,
//! §3): what the PC owner registers, measured by the daemon, kept in memory and in the store.
//!
//! # Order of a change (PC only, admin channel)
//! 1. **Measure** ([`measure`], on a blocking thread, no mutex held): the executable, every entry
//!    file and every working folder are opened with `bridge_os::exe_identity` and measured
//!    (canonical path, size, file ID, SHA-256). The owner's input never carries a hash. An argument
//!    that is exactly an entry file as typed becomes its canonical path, so that the interpreter
//!    rule (`classify`) compares the stored values.
//! 2. **Plan** ([`ExecBook::plan`], under the rooms mutex, nothing changed): every rule of
//!    `bridge_rooms::exec_profile` on a copy of the registry. A change that needs the owner's
//!    word (a shell, a reapproval, an update that loosens) and doesn't carry the very review that
//!    the daemon makes now is answered with that review ([`ExecPlan::Review`]): nothing changes.
//! 3. Admission (`Work::Config`), then again under `Rooms::changes`: plan, emergency-lock check,
//!    one store commit with its audit entry, and only then memory ([`ExecBook::apply`]). A write
//!    whose outcome is unknown leaves only a disable or an update that only narrows in effect.
//!
//! # At start
//! [`ExecBook::load`] restores every stored profile. A profile whose stored digest is not the one
//! of its content is kept, but needs the PC again ([`ReapprovalReason::StoredDigestMismatch`]);
//! one that no longer loads at all is left on disk, unused, and its ID is never given again.
//! Neither stops the start; the reason is logged with the profile ID only, never audited.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use bridge_admin::proto::{EXEC_REAPPROVE_WORD, EXEC_SHELL_WORD};
use bridge_os::exe_identity::{self, ExeSnapshot, HeldDir, IdentityError};
use bridge_rooms::RoomError;
use bridge_rooms::talk::{AdapterKind, AgentHandle, handle_from_name};
use bridge_rooms::exec_profile::{
    ApprovalPolicy, Converter, CwdPolicy, Detectors, EntryFile, EnvVar, ExecAccess,
    ExecAgentContent, ExecClass, ExecLoosening, ExecProfile, ExecProfileRegistry, ExecProfileSpec,
    ExecProfileState, FileId, McpAccess, PtySize, Readiness, ReapprovalReason, check_agent_content,
    check_dir_path, check_executable_path, classify, effective_argv, exec_loosenings,
    exec_profile_digest_ext, mcp_within, mcp_word, validate_exec_spec, vendor_update_check,
};
use bridge_security::rng::sha256;
use bridge_storage::exec_profiles::{
    ApprovalPolicyRecord, EntryFileRecord, EnvVarRecord, ExecAgentRecord, ExecProfileRecord,
    ExecProfiles, ExecStateRecord, FileIdRecord, MAX_VENDOR_FROM, McpAccessRecord, PtySizeRecord,
};
use bridge_storage::{AuditEvent, AuditNote};
use time::OffsetDateTime;

use super::ChangeError;

/// How long the measurement of one change may take (hashing a large executable on a slow disk).
/// It runs before admission: when it is over, nothing has started (`fileUnreadable`).
pub const MEASURE_LIMIT: std::time::Duration = std::time::Duration::from_secs(60);

/// How many measurements may run at the same time (each one hashes files on a blocking thread
/// that a timeout can't stop). More are refused at once, before anything is read.
pub const MEASURE_SLOTS: usize = 2;

/// The largest file that is measured. The hash loop of `bridge_os` can't be interrupted, so a
/// bigger file (checked by its size before it is opened) is `fileUnreadable`: with it, a
/// measurement that outlives its timeout still ends soon, and a cancelled measurement stops
/// before the next file.
pub const MEASURE_FILE_MAX: u64 = 512 * 1024 * 1024;

/// What the owner typed for an execution profile. No hash, size or file ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecInput {
    pub name: String,
    /// The executable as typed (absolute).
    pub path: String,
    /// Register it as a shell even if its name doesn't say so.
    pub shell: bool,
    /// Interpreter entry files as typed (absolute).
    pub entry_files: Vec<String>,
    pub args: Vec<String>,
    pub resume_args: Option<Vec<String>>,
    /// Working folders as typed (absolute, existing).
    pub cwd_choices: Vec<String>,
    pub env_set: Vec<EnvVar>,
    pub env_pass: Vec<String>,
    pub approval: ApprovalPolicy,
    pub readiness: Readiness,
    pub pty_default: PtySize,
}

/// The owner's answer to an [`ExecReview`]: the word as typed and the review's digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecConfirm {
    pub word: String,
    pub review: [u8; 32],
}

/// A change of the execution profiles that the PC owner asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecRequest {
    Create {
        input: ExecInput,
        confirm: Option<ExecConfirm>,
    },
    Update {
        id: String,
        input: ExecInput,
        confirm: Option<ExecConfirm>,
    },
    /// Measure the stored paths again and approve what is found.
    Reapprove {
        id: String,
        confirm: Option<ExecConfirm>,
    },
    Disable {
        id: String,
    },
    /// Replace the working folders' display labels (by index, `""`: none). Display only: no
    /// file is measured, no word is needed, the digest and the state stay. `expected_digest`:
    /// the profile's digest as the owner's list showed it; the labels go by folder position,
    /// so they are refused (`NotFound`, nothing written) for a profile that changed since.
    CwdLabels {
        id: String,
        labels: Vec<String>,
        expected_digest: [u8; 32],
    },
}

/// A request with its files measured: what [`ExecBook::plan`] takes. Only [`measure`] makes one.
#[derive(Debug, Clone)]
pub struct ExecChange {
    kind: Kind,
    confirm: Option<ExecConfirm>,
    /// `None` exactly for a disable.
    spec: Option<ExecProfileSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    Create,
    Update(String),
    Reapprove(String),
    Disable(String),
    /// ID, labels, the expected digest.
    CwdLabels(String, Vec<String>, [u8; 32]),
    /// ID, the new agent content (`cwdPolicy`, `model`, `modelArgs`), the expected digest, and
    /// what else the review binds (`ExecChange::with_review_extra`).
    Content(String, ExecAgentContent, [u8; 32], Option<[u8; 32]>),
    /// ID, the new agent metadata (handle, adapter kind, icon), the expected digest.
    Agent(String, ExecAgentRecord, [u8; 32]),
    /// ID, the new icon (`None`: cleared), the expected digest. Merged into the metadata as it
    /// is when the change is planned (under the book's lock), so a concurrent handle or kind
    /// change is never undone by an icon change that read the metadata earlier.
    Icon(String, Option<String>, [u8; 32]),
    /// ID, the owner's home folder (canonical): a reapproval measured from the stored paths,
    /// approved **without the owner's word** only while [`vendor_update_check`] holds against the
    /// profile as it is when planned (SEC-PROF-11). Anything else: refused, nothing changes.
    VendorUpdate(String, String),
}

impl ExecChange {
    /// `execProfileModelSet` (ai-talk-group.md §1.2): nothing to measure. `expected_digest`: the
    /// profile's digest as the owner's list showed it (`NotFound` if it changed since).
    pub fn content(
        id: String,
        content: ExecAgentContent,
        expected_digest: [u8; 32],
        confirm: Option<ExecConfirm>,
    ) -> Self {
        Self {
            kind: Kind::Content(id, content, expected_digest, None),
            confirm,
            spec: None,
        }
    }

    /// A content change whose review also binds `extra` (the caller's digest of what the
    /// confirmed change does besides the profile: the owner switches the agent browser turns
    /// on, with their revision, `admin/ai.rs`). A different `extra` at the confirmation is a
    /// different review: nothing is written and the owner sees the new one. With it the change is
    /// always reviewed, even when it keeps the content. No effect on another
    /// kind of change.
    pub fn with_review_extra(mut self, extra: [u8; 32]) -> Self {
        if let Kind::Content(_, _, _, e) = &mut self.kind {
            *e = Some(extra);
        }
        self
    }

    /// **Tests only**: the extra a content change's review binds.
    #[cfg(test)]
    pub(crate) fn review_extra_for_test(&self) -> Option<[u8; 32]> {
        match &self.kind {
            Kind::Content(_, _, _, e) => *e,
            _ => None,
        }
    }

    /// `execProfileAgentSet`, `aiAgentIconSet`, `aiAgentIconClear`: nothing to measure, no
    /// word. `meta` is checked by the store (handle rule and uniqueness, kind, icon).
    pub fn agent(id: String, meta: ExecAgentRecord, expected_digest: [u8; 32]) -> Self {
        Self {
            kind: Kind::Agent(id, meta, expected_digest),
            confirm: None,
            spec: None,
        }
    }

    /// `aiAgentIconSet`, `aiAgentIconClear`: only the icon. The rest of the metadata is taken
    /// as it is when the change runs (not as the caller read it earlier).
    pub fn icon(id: String, icon: Option<String>, expected_digest: [u8; 32]) -> Self {
        Self {
            kind: Kind::Icon(id, icon, expected_digest),
            confirm: None,
            spec: None,
        }
    }

    /// A measured reapproval ([`ExecRequest::Reapprove`]) as a vendor update (SEC-PROF-11):
    /// [`ExecBook::plan`] approves it without a word only if [`vendor_update_check`] holds with
    /// `home`. `None` for any other change.
    pub(crate) fn into_vendor_update(self, home: String) -> Option<Self> {
        match self.kind {
            Kind::Reapprove(id) => Some(Self {
                kind: Kind::VendorUpdate(id, home),
                confirm: None,
                spec: self.spec,
            }),
            _ => None,
        }
    }

    /// What was measured (`None` for a change that measures nothing).
    pub(crate) fn measured(&self) -> Option<&ExecProfileSpec> {
        self.spec.as_ref()
    }

    /// The profile of a vendor-update approval ([`Self::into_vendor_update`]), else `None`.
    pub(crate) fn vendor_update_of(&self) -> Option<&str> {
        match &self.kind {
            Kind::VendorUpdate(id, _) => Some(id),
            _ => None,
        }
    }
}

/// The icon in an audit entry: `none`, the preset ID, or `custom:` with the first 12 hex
/// digits of the stored icon's SHA-256 (never a path; enough to tell icons apart).
fn audit_icon(icon: Option<&str>) -> String {
    let custom = bridge_storage::ai_group::ICON_CUSTOM;
    match icon {
        None => "none".to_owned(),
        Some(i) => match i.strip_prefix(custom) {
            Some(hash) => format!("{custom}{}", hash.get(..12).unwrap_or(hash)),
            None if i.starts_with("preset:") => i.to_owned(),
            None => "other".to_owned(),
        },
    }
}

/// What a change of the agent content would change (shown in its review).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentChange {
    pub old: ExecAgentContent,
    pub new: ExecAgentContent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewAction {
    Create,
    Update,
    Reapprove,
}

impl ReviewAction {
    fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update",
            Self::Reapprove => "reapprove",
        }
    }
}

/// **Nothing was changed**: what the change would do, and the word the owner must type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecReview {
    pub action: ReviewAction,
    /// `None` exactly for a new profile.
    pub profile_id: Option<String>,
    /// As it would be stored (measured now).
    pub spec: ExecProfileSpec,
    /// The approved canonical path and SHA-256 before the change; `None` for a new profile.
    pub old: Option<(String, [u8; 32])>,
    pub loosenings: Vec<ExecLoosening>,
    /// Why the profile needs the PC now (empty unless it does).
    pub reasons: Vec<ReapprovalReason>,
    /// `Some` exactly for a change of the agent content (`execProfileModelSet`): then `spec` is
    /// the profile's as it is, and this is what changes.
    pub agent: Option<AgentChange>,
    pub word: &'static str,
    /// What the owner sends back ([`ExecConfirm::review`]).
    pub review: [u8; 32],
}

/// What a change did. It is in effect and on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecOutcome {
    Created(String),
    Updated(String),
    Reapproved(String),
    Disabled(String),
    /// Only the folder labels changed.
    CwdLabelsSet(String),
    /// The agent content changed (a new digest).
    ContentSet(String),
    /// Only the agent metadata changed (digest and state as before).
    AgentSet(String),
}

/// The answer to an execution-profile change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecDone {
    /// Nothing changed: the owner must confirm this.
    Review(Box<ExecReview>),
    Changed {
        outcome: ExecOutcome,
        /// Saved, but the rollback protection is one generation behind.
        protection_behind: bool,
    },
}

/// A checked change.
pub(crate) enum ExecPlan {
    Review(Box<ExecReview>),
    Write(Box<ExecWrite>),
}

/// The store call of a checked change.
#[derive(Debug, Clone)]
pub(crate) enum StoreOp {
    Create(ExecProfileRecord),
    /// Content and state; `expected` is the stored digest.
    Update {
        expected: [u8; 32],
        record: ExecProfileRecord,
    },
    Disable {
        id: String,
        expected: [u8; 32],
    },
    /// The agent metadata only (`Store::set_exec_profile_agent`): digest and state stay.
    Agent {
        id: String,
        expected: [u8; 32],
        agent: ExecAgentRecord,
    },
}

/// A change ready to write. Nothing has changed yet.
pub(crate) struct ExecWrite {
    pub(crate) op: StoreOp,
    pub(crate) note: AuditNote,
    /// A disable, or an update that only narrows: allowed during the emergency lock, and kept
    /// in effect when the write's outcome is unknown.
    pub(crate) tightening: bool,
    pub(crate) outcome: ExecOutcome,
    /// Replaces the registry once the op is on disk.
    registry: ExecRegistry,
    /// The profile's record as it will be on disk.
    record: ExecProfileRecord,
    /// `false` only for a change of the folder labels: the spec, digest and state stay, so the
    /// approval challenges stay valid and the running AI sessions go on.
    content: bool,
}

impl ExecWrite {
    /// The profile whose approval challenges become stale.
    pub(crate) fn profile_id(&self) -> &str {
        &self.record.profile_id
    }

    /// Whether the profile itself changes (anything but its folder labels): then its approval
    /// challenges become stale and its AI sessions end.
    pub(crate) fn changes_content(&self) -> bool {
        self.content
    }
}

// ------------------------------------------------------------------------------------ measure

fn room_error(e: RoomError) -> ChangeError {
    match e {
        RoomError::ProfileForbiddenTarget => ChangeError::ForbiddenTarget,
        RoomError::RateLimited => ChangeError::TooMany,
        RoomError::ProfileNotFound => ChangeError::NotFound,
        _ => ChangeError::InvalidProfile,
    }
}

/// An identity error at registration. The path's form is the owner's mistake; a setuid file or
/// one that others may write (Unix) is never registered; anything else is a file that can't be
/// opened and measured now.
fn identity_error(e: &IdentityError) -> ChangeError {
    match e {
        IdentityError::NotAbsolute => ChangeError::InvalidProfile,
        IdentityError::SetId { .. } | IdentityError::Mode { .. } | IdentityError::Owner { .. } => {
            ChangeError::ForbiddenTarget
        }
        _ => ChangeError::FileUnreadable,
    }
}

fn text(p: &Path) -> Result<String, ChangeError> {
    p.to_str()
        .map(str::to_owned)
        .ok_or(ChangeError::InvalidProfile)
}

fn file_id(id: exe_identity::FileId) -> FileId {
    match id {
        exe_identity::FileId::Windows {
            volume_serial,
            file_id,
        } => FileId::Windows {
            volume_serial,
            file_id,
        },
        exe_identity::FileId::Unix { dev, ino } => FileId::Unix { dev, ino },
    }
}

fn snapshot_of(spec: &ExecProfileSpec) -> ExeSnapshot {
    ExeSnapshot {
        canonical_path: PathBuf::from(&spec.canonical_path),
        file_id: match spec.file_id {
            FileId::Windows {
                volume_serial,
                file_id,
            } => exe_identity::FileId::Windows {
                volume_serial,
                file_id,
            },
            FileId::Unix { dev, ino } => exe_identity::FileId::Unix { dev, ino },
        },
        size: spec.file_size,
        sha256: spec.file_sha256,
    }
}

/// Stops a measurement that was given up (timeout, caller gone) before it reads the next file.
fn check_cancel(cancel: &AtomicBool) -> Result<(), ChangeError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(ChangeError::FileUnreadable);
    }
    Ok(())
}

/// A file over [`MEASURE_FILE_MAX`] is not measured. A file that can't be looked at is left to
/// the measurement, which reports why.
fn check_file_size(path: &Path) -> Result<(), ChangeError> {
    check_file_size_max(path, MEASURE_FILE_MAX)
}

fn check_file_size_max(path: &Path, max: u64) -> Result<(), ChangeError> {
    match std::fs::metadata(path) {
        Ok(m) if m.len() > max => Err(ChangeError::FileUnreadable),
        _ => Ok(()),
    }
}

/// Open and measure what `input` names, and make the spec that would be stored. The handles are
/// closed again before this returns. `shell`: at least `shell` whatever the name says.
fn measure_input(
    input: &ExecInput,
    shell: bool,
    cancel: &AtomicBool,
) -> Result<ExecProfileSpec, ChangeError> {
    // The path rules first (`.exe` only on Windows, no device names, ...): nothing is opened for
    // a path that can never be registered.
    check_executable_path(&input.path).map_err(room_error)?;
    for c in &input.cwd_choices {
        check_dir_path(c).map_err(room_error)?;
    }
    check_cancel(cancel)?;
    check_file_size(Path::new(&input.path))?;
    let exe = exe_identity::measure(Path::new(&input.path)).map_err(|e| identity_error(&e))?;
    let snap = exe.snapshot().clone();
    drop(exe);
    let mut entry_files = Vec::with_capacity(input.entry_files.len());
    let mut canonical_of = BTreeMap::new();
    for typed in &input.entry_files {
        check_cancel(cancel)?;
        check_file_size(Path::new(typed))?;
        let held = exe_identity::measure(Path::new(typed)).map_err(|e| identity_error(&e))?;
        let path = text(held.canonical_path())?;
        canonical_of.insert(typed.clone(), path.clone());
        entry_files.push(EntryFile {
            path,
            sha256: held.snapshot().sha256,
        });
    }
    let argv = |a: &[String]| {
        a.iter()
            .map(|s| canonical_of.get(s).cloned().unwrap_or_else(|| s.clone()))
            .collect::<Vec<_>>()
    };
    let mut cwd_choices = Vec::with_capacity(input.cwd_choices.len());
    for c in &input.cwd_choices {
        check_cancel(cancel)?;
        let held = HeldDir::open(Path::new(c)).map_err(|e| identity_error(&e))?;
        cwd_choices.push(text(held.canonical_path())?);
    }
    let mut spec = ExecProfileSpec {
        name: input.name.clone(),
        class: ExecClass::Cli,
        requested_path: input.path.clone(),
        canonical_path: text(&snap.canonical_path)?,
        file_sha256: snap.sha256,
        file_size: snap.size,
        file_id: file_id(snap.file_id),
        entry_files,
        args: argv(&input.args),
        resume_args: input.resume_args.as_deref().map(argv),
        cwd_choices,
        env_set: input.env_set.clone(),
        env_pass: input.env_pass.clone(),
        access: ExecAccess::Workdir,
        converter: Converter::Universal,
        approval: input.approval,
        readiness: input.readiness,
        pty_default: input.pty_default,
    };
    if shell || input.shell || classify(&spec).map_err(room_error)? == ExecClass::Shell {
        spec.class = ExecClass::Shell;
    }
    validate_exec_spec(&spec).map_err(room_error)?;
    Ok(spec)
}

/// What the owner registered, as input again: for a reapproval, which measures the stored
/// (canonical) paths once more.
fn input_of(spec: &ExecProfileSpec) -> ExecInput {
    ExecInput {
        name: spec.name.clone(),
        path: spec.requested_path.clone(),
        shell: spec.class == ExecClass::Shell,
        entry_files: spec.entry_files.iter().map(|e| e.path.clone()).collect(),
        args: spec.args.clone(),
        resume_args: spec.resume_args.clone(),
        cwd_choices: spec.cwd_choices.clone(),
        env_set: spec.env_set.clone(),
        env_pass: spec.env_pass.clone(),
        approval: spec.approval,
        readiness: spec.readiness,
        pty_default: spec.pty_default,
    }
}

/// Step 1 of a change, on a blocking thread. `stored`: for a reapproval, the profile's spec as
/// it is in memory now (`None`: no such profile, or disabled). `cancel` is set when nobody waits
/// for the result any more.
pub(crate) fn measure(
    request: ExecRequest,
    stored: Option<ExecProfileSpec>,
    cancel: &AtomicBool,
) -> Result<ExecChange, ChangeError> {
    Ok(match request {
        ExecRequest::Create { input, confirm } => ExecChange {
            kind: Kind::Create,
            confirm,
            spec: Some(measure_input(&input, false, cancel)?),
        },
        ExecRequest::Update { id, input, confirm } => ExecChange {
            kind: Kind::Update(id),
            confirm,
            spec: Some(measure_input(&input, false, cancel)?),
        },
        ExecRequest::Reapprove { id, confirm } => {
            let old = stored.ok_or(ChangeError::NotFound)?;
            let shell = old.class == ExecClass::Shell;
            ExecChange {
                kind: Kind::Reapprove(id),
                confirm,
                spec: Some(measure_input(&input_of(&old), shell, cancel)?),
            }
        }
        ExecRequest::Disable { id } => ExecChange {
            kind: Kind::Disable(id),
            confirm: None,
            spec: None,
        },
        // Nothing to open: labels name no file.
        ExecRequest::CwdLabels {
            id,
            labels,
            expected_digest,
        } => ExecChange {
            kind: Kind::CwdLabels(id, labels, expected_digest),
            confirm: None,
            spec: None,
        },
    })
}

/// The identity check of a profile against its files now (design §3.3, §3.5): the reasons it
/// needs the PC again, empty if everything is as approved. `Err`: a file can't be opened now
/// (that alone is no reason; a start would fail closed on it).
pub(crate) fn identity_reasons(
    spec: &ExecProfileSpec,
) -> Result<Vec<ReapprovalReason>, ChangeError> {
    let mut reasons = BTreeSet::new();
    match exe_identity::open_and_hash(Path::new(&spec.requested_path), &snapshot_of(spec)) {
        Ok(_held) => {}
        Err(IdentityError::PathMismatch { .. }) => {
            reasons.insert(ReapprovalReason::CanonicalPathChanged);
        }
        Err(IdentityError::FileIdMismatch { .. }) => {
            reasons.insert(ReapprovalReason::FileIdChanged);
        }
        Err(IdentityError::SizeMismatch { .. } | IdentityError::HashMismatch { .. }) => {
            reasons.insert(ReapprovalReason::FileHashMismatch);
        }
        Err(IdentityError::SetId { .. }) => {
            reasons.insert(ReapprovalReason::SetIdBit);
        }
        Err(_) => return Err(ChangeError::FileUnreadable),
    }
    for e in &spec.entry_files {
        match exe_identity::open_entry_file(Path::new(&e.path), &e.sha256) {
            Ok(_held) => {}
            Err(IdentityError::HashMismatch { .. }) => {
                reasons.insert(ReapprovalReason::EntryFileHashMismatch);
            }
            Err(IdentityError::PathMismatch { .. }) => {
                reasons.insert(ReapprovalReason::CanonicalPathChanged);
            }
            Err(_) => return Err(ChangeError::FileUnreadable),
        }
    }
    Ok(reasons.into_iter().collect())
}

// ------------------------------------------------------------------------------------ records

fn state_record(state: &ExecProfileState) -> (ExecStateRecord, Vec<String>) {
    match state {
        ExecProfileState::Approved => (ExecStateRecord::Approved, vec![]),
        ExecProfileState::NeedsReapproval(r) => (
            ExecStateRecord::NeedsReapproval,
            r.iter().map(|x| x.as_str().to_owned()).collect(),
        ),
        ExecProfileState::Disabled => (ExecStateRecord::Disabled, vec![]),
    }
}

/// A profile of the daemon's registry as its store record: [`record_of`] with the agent part
/// (`cwdPolicy`, `model`, `modelArgs` inside the digest; handle, adapter kind and icon outside)
/// and the digest over all of it ([`exec_profile_digest_ext`]).
pub(crate) fn record_with(p: &ExecProfileView<'_>) -> ExecProfileRecord {
    let a = p.agent_entry();
    ExecProfileRecord {
        digest: p.digest(),
        handle: a.meta.handle.clone(),
        adapter_kind: a.meta.adapter_kind.clone(),
        icon: a.meta.icon.clone(),
        cwd_policy: a.content.cwd_policy.as_str().to_owned(),
        model: a.content.model.clone(),
        model_args: a.content.model_args.clone(),
        mcp: a.content.mcp.map(|m| McpAccessRecord {
            on: m.on,
            rw: m.rw,
            browser: m.browser,
            desktop: m.desktop,
        }),
        ..record_of(p.profile())
    }
}

/// A profile of a bare `bridge-rooms` registry as its store record, with the default agent part
/// (its digest is then the plain one, which equals [`exec_profile_digest_ext`] of the default
/// content). The daemon's own book uses [`record_with`]; this one is for fixtures.
pub(crate) fn record_of(p: &ExecProfile) -> ExecProfileRecord {
    let s = p.spec();
    let (state, reapproval_reasons) = state_record(p.state());
    ExecProfileRecord {
        profile_id: p.id().to_owned(),
        name: s.name.clone(),
        class: s.class.as_str().to_owned(),
        requested_path: s.requested_path.clone(),
        canonical_path: s.canonical_path.clone(),
        file_sha256: s.file_sha256,
        file_size: s.file_size,
        file_id: match s.file_id {
            FileId::Windows {
                volume_serial,
                file_id,
            } => FileIdRecord::Windows {
                volume_serial,
                file_id,
            },
            FileId::Unix { dev, ino } => FileIdRecord::Unix { dev, ino },
        },
        entry_files: s
            .entry_files
            .iter()
            .map(|e| EntryFileRecord {
                path: e.path.clone(),
                sha256: e.sha256,
            })
            .collect(),
        args: s.args.clone(),
        resume_args: s.resume_args.clone(),
        cwd_choices: s.cwd_choices.clone(),
        cwd_labels: p.cwd_labels().to_vec(),
        env_set: s
            .env_set
            .iter()
            .map(|v| EnvVarRecord {
                name: v.name.clone(),
                value: v.value.clone(),
            })
            .collect(),
        env_pass: s.env_pass.clone(),
        access: s.access.as_str().to_owned(),
        converter: s.converter.as_str().to_owned(),
        approval: ApprovalPolicyRecord {
            sign_allow: s.approval.sign_allow,
            detectors: s.approval.detectors.as_str().to_owned(),
            interaction_ttl_sec: s.approval.interaction_ttl_sec,
        },
        readiness: s.readiness.as_str().to_owned(),
        pty_default: PtySizeRecord {
            rows: s.pty_default.rows,
            cols: s.pty_default.cols,
        },
        state,
        reapproval_reasons,
        digest: p.digest(),
        // AI group fields (ai-talk-group.md §1.2): the defaults. [`record_with`] fills them from
        // the daemon's registry, with the digest over them.
        handle: None,
        adapter_kind: "generic".to_owned(),
        icon: None,
        cwd_policy: "choices".to_owned(),
        model: None,
        model_args: None,
        mcp: None,
        // SEC-PROF-11: none (an owner's write). Only the vendor re-approval sets it.
        vendor_from: vec![],
    }
}

/// SEC-PROF-11: the profile's vendor digests after a vendor re-approval from `old` (its digest
/// before) to `new`: `old` added last, `new` taken out (a CLI put back as it was), the oldest
/// dropped past [`MAX_VENDOR_FROM`].
fn vendor_lineage(before: &[[u8; 32]], old: [u8; 32], new: [u8; 32]) -> Vec<[u8; 32]> {
    let mut v: Vec<[u8; 32]> = before
        .iter()
        .copied()
        .filter(|d| *d != old && *d != new)
        .collect();
    if old != new {
        v.push(old);
    }
    let over = v.len().saturating_sub(MAX_VENDOR_FROM);
    v.drain(..over);
    v
}

/// A stored profile as `bridge-rooms` types.
fn spec_of(r: &ExecProfileRecord) -> Result<(ExecProfileSpec, ExecProfileState), RoomError> {
    let spec = ExecProfileSpec {
        name: r.name.clone(),
        class: ExecClass::parse(&r.class)?,
        requested_path: r.requested_path.clone(),
        canonical_path: r.canonical_path.clone(),
        file_sha256: r.file_sha256,
        file_size: r.file_size,
        file_id: match r.file_id {
            FileIdRecord::Windows {
                volume_serial,
                file_id,
            } => FileId::Windows {
                volume_serial,
                file_id,
            },
            FileIdRecord::Unix { dev, ino } => FileId::Unix { dev, ino },
        },
        entry_files: r
            .entry_files
            .iter()
            .map(|e| EntryFile {
                path: e.path.clone(),
                sha256: e.sha256,
            })
            .collect(),
        args: r.args.clone(),
        resume_args: r.resume_args.clone(),
        cwd_choices: r.cwd_choices.clone(),
        env_set: r
            .env_set
            .iter()
            .map(|v| EnvVar {
                name: v.name.clone(),
                value: v.value.clone(),
            })
            .collect(),
        env_pass: r.env_pass.clone(),
        access: ExecAccess::parse(&r.access)?,
        converter: Converter::parse(&r.converter)?,
        approval: ApprovalPolicy {
            sign_allow: r.approval.sign_allow,
            detectors: Detectors::parse(&r.approval.detectors)?,
            interaction_ttl_sec: r.approval.interaction_ttl_sec,
        },
        readiness: Readiness::parse(&r.readiness)?,
        pty_default: PtySize {
            rows: r.pty_default.rows,
            cols: r.pty_default.cols,
        },
    };
    let reasons = r
        .reapproval_reasons
        .iter()
        .map(|s| ReapprovalReason::parse(s))
        .collect::<Result<Vec<_>, _>>()?;
    let state = match r.state {
        ExecStateRecord::Approved => "approved",
        ExecStateRecord::NeedsReapproval => "needs_reapproval",
        ExecStateRecord::Disabled => "disabled",
    };
    Ok((spec, ExecProfileState::parse(state, &reasons)?))
}

/// The agent part of a stored profile. `Err` for content that breaks a rule (the store checks
/// it too): the profile then does not load.
fn agent_of(r: &ExecProfileRecord) -> Result<AgentEntry, RoomError> {
    let content = ExecAgentContent {
        cwd_policy: CwdPolicy::parse(&r.cwd_policy)?,
        model: r.model.clone(),
        model_args: r.model_args.clone(),
        mcp: r.mcp.map(|m| McpAccess {
            on: m.on,
            rw: m.rw,
            browser: m.browser,
            desktop: m.desktop,
        }),
    };
    check_agent_content(&content)?;
    Ok(AgentEntry {
        content,
        meta: ExecAgentRecord {
            handle: r.handle.clone(),
            adapter_kind: r.adapter_kind.clone(),
            icon: r.icon.clone(),
        },
    })
}

/// The adapter kinds a file name can name. `generic` is what is left.
const NAMED_KINDS: [AdapterKind; 3] = [AdapterKind::Claude, AdapterKind::Codex, AdapterKind::Gemini];

/// The file name of `path` (either separator) without its extensions, lowercase.
fn file_stem(path: &str) -> String {
    let file = path.rsplit(['\\', '/']).next().unwrap_or(path);
    let stem = file.split_once('.').map_or(file, |(s, _)| s);
    stem.to_ascii_lowercase()
}

/// The adapter kind that the profile's file names say: the executable as typed, as resolved, the
/// entry files, then the entry files' folders (`claude-code\cli.js`). A name says a kind when it
/// is the kind's word, alone or followed by a non-alphanumeric character (`claude`, `codex-x86_64-
/// pc-windows-msvc`, `gemini-cli`); `claudette` does not. Anything else is `generic`.
fn kind_from_files(spec: &ExecProfileSpec) -> AdapterKind {
    let entries = spec.entry_files.iter().map(|e| e.path.as_str());
    let folders = entries
        .clone()
        .filter_map(|p| p.rsplit(['\\', '/']).nth(1))
        .map(str::to_ascii_lowercase);
    let names = [spec.requested_path.as_str(), spec.canonical_path.as_str()]
        .into_iter()
        .chain(entries)
        .map(file_stem)
        .chain(folders);
    let says = |name: &str, kind: AdapterKind| {
        name.strip_prefix(kind.as_str())
            .is_some_and(|rest| !rest.starts_with(|c: char| c.is_ascii_alphanumeric()))
    };
    for name in names {
        if let Some(kind) = NAMED_KINDS.into_iter().find(|k| says(&name, *k)) {
            return kind;
        }
    }
    AdapterKind::Generic
}

/// `base`, or (taken) `base2`, `base3`, ... cut so that it stays a valid handle. `None` when
/// none of them up to 99 is free.
fn free_handle(base: &str, taken: &dyn Fn(&str) -> bool) -> Option<String> {
    if !taken(base) {
        return Some(base.to_owned());
    }
    (2..100u32).find_map(|n| {
        let n = n.to_string();
        // ASCII only (a valid handle), so any index is a char boundary.
        let cut = &base[..base.len().min(bridge_rooms::talk::MAX_HANDLE_BYTES - n.len())];
        let h = format!("{cut}{n}");
        (AgentHandle::new(&h).is_some() && !taken(&h)).then_some(h)
    })
}

/// The agent metadata that a CLI profile gets when nobody has set any (a new profile, or one
/// registered before this existed, see [`ExecBook::default_agent_changes`]): the kind its file
/// names say ([`kind_from_files`]), and a handle that no other profile has: the kind's word
/// (`claude`, `codex`, `gemini`), else a slug of the profile's name, else of the executable's
/// name, with a number added when taken (`claude2`). No icon (the apps show the kind's). A shell
/// gets none of it: it is not an agent, and without a handle it is never offered as one.
/// Outside the digest: no approval, no signature changes.
pub(crate) fn default_agent(
    spec: &ExecProfileSpec,
    taken: &dyn Fn(&str) -> bool,
) -> ExecAgentRecord {
    if spec.class != ExecClass::Cli {
        return ExecAgentRecord::default();
    }
    let kind = kind_from_files(spec);
    let base = match kind {
        AdapterKind::Generic => handle_from_name(&spec.name)
            .or_else(|| handle_from_name(&file_stem(&spec.requested_path))),
        named => AgentHandle::new(named.as_str()),
    };
    ExecAgentRecord {
        handle: base.and_then(|b| free_handle(b.as_str(), taken)),
        adapter_kind: kind.as_str().to_owned(),
        icon: None,
    }
}

/// The agent content a new profile is created with: a CLI gets MCP on ([`McpAccess::RW`], the
/// form the Bridge writes; owner decision 2026-12-10), a shell the default (MCP off). Inside the
/// digest: it is set before the first digest is made, so it never needs an approval of its own.
pub(crate) fn default_content(class: ExecClass) -> ExecAgentContent {
    ExecAgentContent {
        mcp: (class == ExecClass::Cli).then_some(McpAccess::RW),
        ..ExecAgentContent::default()
    }
}

/// `state` with `reason` added (a disabled profile stays disabled).
fn with_reason(state: ExecProfileState, reason: ReapprovalReason) -> ExecProfileState {
    match state {
        ExecProfileState::Disabled => ExecProfileState::Disabled,
        ExecProfileState::Approved => ExecProfileState::NeedsReapproval(vec![reason]),
        ExecProfileState::NeedsReapproval(r) => {
            let all: BTreeSet<_> = r.into_iter().chain([reason]).collect();
            ExecProfileState::NeedsReapproval(all.into_iter().collect())
        }
    }
}

// ------------------------------------------------------------------------------------ review

fn push_lp(out: &mut Vec<u8>, b: &[u8]) {
    // Every value here is far below 4 GiB (bounded by the wire and the rules).
    out.extend_from_slice(&u32::try_from(b.len()).unwrap_or(u32::MAX).to_be_bytes());
    out.extend_from_slice(b);
}

/// What the owner confirms: every value of the review, bound together. Not stored; the daemon
/// makes it again for the confirmed request and applies it only if it is the same. `agent`: the
/// agent content the profile will have (inside the content digest, so a change of `cwdPolicy`,
/// `model` or `modelArgs` is another review).
#[allow(clippy::too_many_arguments)]
fn review_digest(
    action: ReviewAction,
    id: Option<&str>,
    old_digest: Option<[u8; 32]>,
    spec: &ExecProfileSpec,
    agent: &ExecAgentContent,
    loosenings: &[ExecLoosening],
    reasons: &[ReapprovalReason],
    word: &str,
) -> Result<[u8; 32], ChangeError> {
    let content = exec_profile_digest_ext(id.unwrap_or(""), spec, agent).map_err(room_error)?;
    let mut out = Vec::with_capacity(512);
    push_lp(&mut out, b"agettalk-exec-review-v1");
    push_lp(&mut out, action.as_str().as_bytes());
    push_lp(&mut out, id.unwrap_or("").as_bytes());
    push_lp(&mut out, &old_digest.unwrap_or_default());
    push_lp(&mut out, &content);
    // What the digest leaves out but the review shows.
    push_lp(&mut out, spec.name.as_bytes());
    push_lp(&mut out, spec.requested_path.as_bytes());
    push_lp(&mut out, &spec.file_size.to_be_bytes());
    match spec.file_id {
        FileId::Windows {
            volume_serial,
            file_id,
        } => {
            push_lp(&mut out, b"windows");
            push_lp(&mut out, &volume_serial.to_be_bytes());
            push_lp(&mut out, &file_id);
        }
        FileId::Unix { dev, ino } => {
            push_lp(&mut out, b"unix");
            push_lp(&mut out, &dev.to_be_bytes());
            push_lp(&mut out, &ino.to_be_bytes());
        }
    }
    push_lp(&mut out, &spec.pty_default.rows.to_be_bytes());
    push_lp(&mut out, &spec.pty_default.cols.to_be_bytes());
    push_lp(&mut out, &(loosenings.len() as u32).to_be_bytes());
    for l in loosenings {
        push_lp(&mut out, l.as_str().as_bytes());
    }
    push_lp(&mut out, &(reasons.len() as u32).to_be_bytes());
    for r in reasons {
        push_lp(&mut out, r.as_str().as_bytes());
    }
    push_lp(&mut out, word.as_bytes());
    Ok(sha256(&out))
}

/// The review of an agent content change: the update review's digest in a domain of its own, so
/// that it never confirms a spec update (or the other way round).
/// `extra` (see `ExecChange::with_review_extra`) is appended only when given, so every other
/// review keeps its digest.
fn agent_review_digest(update_review: &[u8; 32], extra: Option<&[u8; 32]>) -> [u8; 32] {
    let mut out = Vec::with_capacity(128);
    push_lp(&mut out, b"agettalk-exec-agent-review-v1");
    push_lp(&mut out, update_review);
    if let Some(e) = extra {
        push_lp(&mut out, b"extra");
        push_lp(&mut out, e);
    }
    sha256(&out)
}

// ------------------------------------------------------------------------------------ registry

/// The agent part of a profile (ai-talk-group.md §1.2) as the daemon keeps it. `content` is
/// inside the digest ([`exec_profile_digest_ext`]); `meta` (handle, adapter kind, icon) is
/// display and routing only.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AgentEntry {
    pub content: ExecAgentContent,
    pub meta: ExecAgentRecord,
}

/// The execution profiles with their agent part: the `bridge-rooms` registry (spec, state,
/// labels) and, by profile ID, what it does not hold. **Every digest the daemon shows, binds or
/// compares comes from here** ([`ExecProfileView::digest`], [`Self::current_digest`]): the
/// extended digest over the spec and the agent content. For a profile with the default content
/// it is exactly the plain digest, so profiles stored before the AI group keep their digest.
#[derive(Debug, Clone, Default)]
pub struct ExecRegistry {
    inner: ExecProfileRegistry,
    /// One entry for every profile of `inner`.
    agents: BTreeMap<String, AgentEntry>,
}

/// One profile of an [`ExecRegistry`], with its agent part and its extended digest. The same
/// reading methods as `bridge_rooms::exec_profile::ExecProfile`, with references that live as
/// long as the registry.
#[derive(Debug, Clone, Copy)]
pub struct ExecProfileView<'a> {
    profile: &'a ExecProfile,
    agent: &'a AgentEntry,
    digest: [u8; 32],
}

impl<'a> ExecProfileView<'a> {
    /// The `bridge-rooms` profile. **Its own `digest()` is the plain one**: use [`Self::digest`].
    pub fn profile(&self) -> &'a ExecProfile {
        self.profile
    }
    pub fn id(&self) -> &'a str {
        self.profile.id()
    }
    pub fn spec(&self) -> &'a ExecProfileSpec {
        self.profile.spec()
    }
    pub fn class(&self) -> ExecClass {
        self.profile.class()
    }
    pub fn is_shell(&self) -> bool {
        self.profile.is_shell()
    }
    pub fn partial_check(&self) -> bool {
        self.profile.partial_check()
    }
    /// The extended digest: spec and agent content ([`exec_profile_digest_ext`]).
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
    pub fn state(&self) -> &'a ExecProfileState {
        self.profile.state()
    }
    pub fn cwd_labels(&self) -> &'a [String] {
        self.profile.cwd_labels()
    }
    pub fn cwd_label(&self, index: usize) -> Option<&'a str> {
        self.profile.cwd_label(index)
    }
    /// `cwdPolicy`, `model`, `modelArgs`, `mcp`: inside the digest.
    pub fn content(&self) -> &'a ExecAgentContent {
        &self.agent.content
    }
    /// The MCP permission (inside the digest); `None`: off. Whether it is **in effect** also
    /// depends on the state: see `rooms::ai::mcp_profiles` (only an approved profile).
    pub fn mcp(&self) -> Option<McpAccess> {
        self.agent.content.mcp
    }
    /// Handle, adapter kind and icon: outside the digest.
    pub fn agent(&self) -> &'a ExecAgentRecord {
        &self.agent.meta
    }
    fn agent_entry(&self) -> &'a AgentEntry {
        self.agent
    }
}

/// The argv that a (new) start of `p` passes to its executable, after the executable itself: the
/// profile's `args`, then the agent's `modelArgs` template with the model put in
/// ([`effective_argv`]). Pure: reads nothing else.
///
/// **For G7:** the AI rooms' launch plan must build the argv with this (or
/// [`launch_argv_of`]) instead of the spec's `args` alone, so that what runs is what the digest
/// bound. `None`: no argv may be built (a model is set and the base args contain `--`, or the
/// content breaks the model rules): the start is refused, never run without the model.
pub fn launch_argv(p: &ExecProfileView<'_>) -> Option<Vec<String>> {
    effective_argv(&p.spec().args, p.content()).ok()
}

/// [`launch_argv`] from a spec and its agent content (what a start copies out of the registry).
/// `resume`: the `resumeArgs` instead of `args`; `None` for a profile without them, exactly like
/// `rooms::ai::launch::argv`, and `None` when [`effective_argv`] refuses.
pub fn launch_argv_of(
    spec: &ExecProfileSpec,
    content: &ExecAgentContent,
    resume: bool,
) -> Option<Vec<String>> {
    let base = if resume {
        spec.resume_args.as_deref()?
    } else {
        spec.args.as_slice()
    };
    effective_argv(base, content).ok()
}

impl ExecRegistry {
    /// `None` for a profile without its agent part, or whose content breaks a rule: then it is
    /// not shown or used (fail closed). Neither happens for what [`ExecBook`] built.
    fn view<'a>(&'a self, p: &'a ExecProfile) -> Option<ExecProfileView<'a>> {
        let agent = self.agents.get(p.id())?;
        let digest = exec_profile_digest_ext(p.id(), p.spec(), &agent.content).ok()?;
        Some(ExecProfileView {
            profile: p,
            agent,
            digest,
        })
    }

    /// Any profile, in any state (PC listing).
    pub fn get(&self, id: &str) -> Option<ExecProfileView<'_>> {
        self.view(self.inner.get(id)?)
    }

    pub fn contains(&self, id: &str) -> bool {
        self.inner.contains(id)
    }

    /// A profile that may start a process (`approved`); see
    /// `bridge_rooms::exec_profile::ExecProfileRegistry::startable`.
    pub fn startable(&self, id: &str) -> Result<ExecProfileView<'_>, RoomError> {
        let p = self.inner.startable(id)?;
        self.view(p).ok_or(RoomError::ProfileNotFound)
    }

    /// The extended digest of an approved profile; `None` when missing, disabled or needing
    /// reapproval, so every challenge bound to it is stale.
    pub fn current_digest(&self, id: &str) -> Option<[u8; 32]> {
        self.startable(id).ok().map(|p| p.digest())
    }

    pub fn iter(&self) -> impl Iterator<Item = ExecProfileView<'_>> {
        self.inner.iter().filter_map(|p| self.view(p))
    }

    /// The bare `bridge-rooms` registry. **Its digests are the plain ones**: never show, bind or
    /// compare them.
    pub fn inner(&self) -> &ExecProfileRegistry {
        &self.inner
    }
}

/// The approval challenges bind the extended digest.
impl bridge_rooms::challenge::ProfileDigests for ExecRegistry {
    fn current_digest(&self, profile_id: &str) -> Option<[u8; 32]> {
        ExecRegistry::current_digest(self, profile_id)
    }
}

// ------------------------------------------------------------------------------------ book

/// The execution profiles in memory. Behind the rooms mutex (`RoomsState::exec`).
#[derive(Debug, Default)]
pub struct ExecBook {
    registry: ExecRegistry,
    /// The records as on disk, of the profiles in the registry: a write expects their digest.
    records: ExecProfiles,
    /// Stored profiles that did not load: never used, and their IDs are never given again.
    omitted: BTreeSet<String>,
}

impl ExecBook {
    /// From the store at start. `id_in_use`: a connection profile or a room has that ID. Never
    /// fails; see the module docs.
    ///
    /// **S6 required:** (a) `exec_apply` must end running AI sessions on disable, update,
    /// reapprove and mark; (b) a restored `Approved` profile must still be checked right before
    /// the start (`open_and_hash`, `open_entry_file`, `snapshot_of`: size and file ID); passing
    /// `startable` alone is never enough to run it.
    pub(crate) fn load(records: ExecProfiles, id_in_use: &dyn Fn(&str) -> bool) -> Self {
        let mut book = Self::default();
        for (id, mut r) in records {
            let restored = spec_of(&r).and_then(|(spec, state)| {
                let agent = agent_of(&r)?;
                // The extended digest: the agent content is inside it (the plain one for the
                // default content).
                let state = if exec_profile_digest_ext(&id, &spec, &agent.content) == Ok(r.digest)
                {
                    state
                } else {
                    tracing::error!(profile = %id, "a stored execution profile does not match its digest; it needs the PC's approval again");
                    with_reason(state, ReapprovalReason::StoredDigestMismatch)
                };
                book.registry.inner.restore(&id, spec, state, id_in_use)?;
                book.registry.agents.insert(id.clone(), agent);
                Ok(())
            });
            // Display only: labels that no longer pass the rule are dropped (logged), never the
            // profile; the record in memory drops them too, so that what is kept, shown and
            // written next agree. A disabled profile keeps them on disk; nothing shows them.
            let disabled = r.state == ExecStateRecord::Disabled;
            if restored.is_ok()
                && !disabled
                && !r.cwd_labels.is_empty()
                && book
                    .registry
                    .inner
                    .set_cwd_labels(&id, r.cwd_labels.clone())
                    .is_err()
            {
                tracing::warn!(profile = %id, "the stored folder labels of an execution profile break a rule; they are not shown");
                r.cwd_labels.clear();
            }
            match restored {
                Ok(()) => {
                    book.records.insert(id, r);
                }
                Err(_) => {
                    tracing::error!(profile = %id, "a stored execution profile does not load; it is not used");
                    book.omitted.insert(id);
                }
            }
        }
        book
    }

    /// The profiles with their extended digests (see [`ExecRegistry`]).
    pub fn registry(&self) -> &ExecRegistry {
        &self.registry
    }

    /// SEC-PROF-11: the digests the approved profile `id` had before vendor auto-approvals
    /// since the owner last wrote it (`ExecProfileRecord::vendor_from`). Empty for any other
    /// profile, and when the stored record is not for the profile's current digest.
    pub(crate) fn vendor_from(&self, id: &str) -> Vec<[u8; 32]> {
        match (self.records.get(id), self.registry.current_digest(id)) {
            (Some(r), Some(d)) if r.digest == d && r.state == ExecStateRecord::Approved => {
                r.vendor_from.clone()
            }
            _ => vec![],
        }
    }

    /// The phone's `exec.profile.list.result` (S6b) with the **extended** digests: built from
    /// the bare registry by `bridge-rooms`, then each `profileDigest` replaced by the one the
    /// challenges bind. A profile whose digest can't be made is left out (fail closed).
    pub(crate) fn phone_list(
        &self,
        with_digest: bool,
    ) -> bridge_rooms::wire::ExecProfileListResult {
        let mut list = bridge_rooms::wire::ExecProfileListResult::from_registry(
            &self.registry.inner,
            with_digest,
        );
        list.items.retain_mut(|item| {
            let Some(p) = self.registry.get(&item.profile_id) else {
                return false;
            };
            if item.profile_digest.is_some() {
                item.profile_digest = Some(bridge_rooms::challenge::text_digest_hex(&p.digest()));
            }
            // The agent part (outside the digest): without a handle the phone can't offer the
            // profile for a new chat.
            let agent = p.agent();
            item.handle = agent.handle.clone();
            item.adapter_kind = Some(agent.adapter_kind.clone());
            true
        });
        list
    }

    /// Stored profiles that did not load at the start.
    pub fn omitted(&self) -> usize {
        self.omitted.len()
    }

    /// The spec of a profile that is not disabled.
    pub(crate) fn active_spec(&self, id: &str) -> Option<ExecProfileSpec> {
        self.registry
            .get(id)
            .filter(|p| *p.state() != ExecProfileState::Disabled)
            .map(|p| p.spec().clone())
    }

    fn known(&self, id: &str) -> bool {
        self.registry.contains(id) || self.records.contains_key(id) || self.omitted.contains(id)
    }

    /// Whether a profile (stored in any state, or in memory) has the handle `h`. Wider than the
    /// store's rule (active profiles only), so a default never takes a disabled one's handle.
    fn handle_taken(&self, h: &str) -> bool {
        self.records.values().any(|r| r.handle.as_deref() == Some(h))
            || self
                .registry
                .agents
                .values()
                .any(|a| a.meta.handle.as_deref() == Some(h))
    }

    /// At start: the agent metadata ([`default_agent`]) for every CLI profile that is not
    /// disabled and whose metadata nobody has set (no handle, `generic`, no icon), as
    /// `execProfileAgentSet` changes under each profile's current digest. Handles are unique
    /// among them too. Profiles stored before defaults existed get theirs this way once.
    ///
    /// The store can't tell "never set" from an owner's `--no-handle` on a `generic` profile
    /// without an icon: such a profile gets its default again at the next start. Every other
    /// choice (any handle, another kind, an icon) is never touched.
    pub(crate) fn default_agent_changes(&self) -> Vec<(String, ExecChange)> {
        let mut given: BTreeSet<String> = BTreeSet::new();
        let mut changes = Vec::new();
        for p in self.registry.iter() {
            if *p.state() == ExecProfileState::Disabled || *p.agent() != ExecAgentRecord::default()
            {
                continue;
            }
            let meta = default_agent(p.spec(), &|h| self.handle_taken(h) || given.contains(h));
            if meta == ExecAgentRecord::default() {
                continue;
            }
            given.extend(meta.handle.clone());
            let id = p.id().to_owned();
            changes.push((id.clone(), ExecChange::agent(id, meta, p.digest())));
        }
        changes
    }

    fn active(&self, id: &str) -> Result<ExecProfileView<'_>, ChangeError> {
        self.registry
            .get(id)
            .filter(|p| *p.state() != ExecProfileState::Disabled)
            .ok_or(ChangeError::NotFound)
    }

    fn stored_digest(&self, id: &str) -> Result<[u8; 32], ChangeError> {
        self.records
            .get(id)
            .map(|r| r.digest)
            .ok_or(ChangeError::Internal)
    }

    /// Step 2 of a change. Nothing is changed.
    pub(crate) fn plan(
        &self,
        change: &ExecChange,
        id_in_use: &dyn Fn(&str) -> bool,
    ) -> Result<ExecPlan, ChangeError> {
        let confirmed = |word: &str, review: &[u8; 32]| {
            change
                .confirm
                .as_ref()
                .is_some_and(|c| c.word == word && c.review == *review)
        };
        let note = |event, detail: String| AuditNote {
            at: OffsetDateTime::now_utc(),
            event,
            device_id: None,
            detail: Some(detail),
        };
        let mut next = self.registry.clone();
        let spec = change.spec.clone();
        match &change.kind {
            Kind::Create => {
                let spec = spec.ok_or(ChangeError::Internal)?;
                if spec.class == ExecClass::Shell {
                    let word = EXEC_SHELL_WORD;
                    let review = review_digest(
                        ReviewAction::Create,
                        None,
                        None,
                        &spec,
                        &ExecAgentContent::default(),
                        &[],
                        &[],
                        word,
                    )?;
                    if !confirmed(word, &review) {
                        return Ok(ExecPlan::Review(Box::new(ExecReview {
                            action: ReviewAction::Create,
                            profile_id: None,
                            spec,
                            old: None,
                            loosenings: vec![],
                            reasons: vec![],
                            agent: None,
                            word,
                            review,
                        })));
                    }
                }
                let class = spec.class;
                // A new CLI profile gets the default handle and kind of its files, so that it is
                // offered as an agent at once (outside the digest), and MCP on (owner decision
                // 2026-12-10; inside the digest, so it is part of what is created and approved
                // here, never a later change). The rest is the default (no icon, `choices`, no
                // model). A shell gets neither.
                let meta = default_agent(&spec, &|h| self.handle_taken(h));
                let content = default_content(class);
                let id = next
                    .inner
                    .create(spec, |id| id_in_use(id) || self.known(id))
                    .map_err(room_error)?;
                next.agents.insert(id.clone(), AgentEntry { content, meta });
                let record = record_with(&next.get(&id).ok_or(ChangeError::Internal)?);
                Ok(ExecPlan::Write(Box::new(ExecWrite {
                    op: StoreOp::Create(record.clone()),
                    note: note(
                        AuditEvent::ExecProfileCreated,
                        format!("profile={id} class={}", class.as_str()),
                    ),
                    tightening: false,
                    outcome: ExecOutcome::Created(id),
                    registry: next,
                    record,
                    content: true,
                })))
            }
            Kind::Update(id) | Kind::Reapprove(id) => {
                let spec = spec.ok_or(ChangeError::Internal)?;
                let reapprove = matches!(change.kind, Kind::Reapprove(_));
                let old = self.active(id)?;
                let loosenings = exec_loosenings(old.spec(), &spec);
                let reasons = match old.state() {
                    ExecProfileState::NeedsReapproval(r) => r.clone(),
                    _ => vec![],
                };
                let word = if spec.class == ExecClass::Shell && old.class() != ExecClass::Shell {
                    Some(EXEC_SHELL_WORD)
                } else if reapprove || !loosenings.is_empty() {
                    Some(EXEC_REAPPROVE_WORD)
                } else {
                    None
                };
                if let Some(word) = word {
                    let action = if reapprove {
                        ReviewAction::Reapprove
                    } else {
                        ReviewAction::Update
                    };
                    let review = review_digest(
                        action,
                        Some(id),
                        Some(old.digest()),
                        &spec,
                        // The agent content stays as it is (`execProfileModelSet` changes it).
                        old.content(),
                        &loosenings,
                        &reasons,
                        word,
                    )?;
                    if !confirmed(word, &review) {
                        let o = old.spec();
                        return Ok(ExecPlan::Review(Box::new(ExecReview {
                            action,
                            profile_id: Some(id.clone()),
                            spec,
                            old: Some((o.canonical_path.clone(), o.file_sha256)),
                            loosenings,
                            reasons,
                            agent: None,
                            word,
                            review,
                        })));
                    }
                }
                let expected = self.stored_digest(id)?;
                let (event, detail) = if reapprove {
                    next.inner.reapprove(id, spec).map_err(room_error)?;
                    (AuditEvent::ExecProfileApproved, format!("profile={id}"))
                } else {
                    next.inner
                        .update(id, spec, &loosenings)
                        .map_err(room_error)?;
                    let mut detail = format!("profile={id}");
                    for l in &loosenings {
                        detail.push_str(" loosening=");
                        detail.push_str(l.as_str());
                    }
                    (AuditEvent::ExecProfileUpdated, detail)
                };
                let record = record_with(&next.get(id).ok_or(ChangeError::Internal)?);
                Ok(ExecPlan::Write(Box::new(ExecWrite {
                    op: StoreOp::Update {
                        expected,
                        record: record.clone(),
                    },
                    note: note(event, detail),
                    tightening: !reapprove && loosenings.is_empty(),
                    outcome: if reapprove {
                        ExecOutcome::Reapproved(id.clone())
                    } else {
                        ExecOutcome::Updated(id.clone())
                    },
                    registry: next,
                    record,
                    content: true,
                })))
            }
            Kind::VendorUpdate(id, home) => {
                // SEC-PROF-11: checked here, under the book's lock, against the profile as it is
                // now (an owner's change in between makes the measured spec differ: refused).
                let spec = spec.ok_or(ChangeError::Internal)?;
                let old = self.active(id)?;
                if let Err(why) = vendor_update_check(old.spec(), old.state(), &spec, home) {
                    tracing::debug!(profile = %id, refusal = ?why, "not a vendor update");
                    return Err(ChangeError::InvalidProfile);
                }
                // Approved and measured the same: nothing to approve, no write, no audit entry.
                if *old.state() == ExecProfileState::Approved && *old.spec() == spec {
                    return Err(ChangeError::AlreadyExists);
                }
                let expected = self.stored_digest(id)?;
                // The agent content (MCP, model, folder policy) stays as it is.
                next.inner.reapprove(id, spec).map_err(room_error)?;
                let mut record = record_with(&next.get(id).ok_or(ChangeError::Internal)?);
                // The digest it had before goes on the list a schedule may follow from.
                let before = &self.records.get(id).ok_or(ChangeError::Internal)?.vendor_from;
                record.vendor_from = vendor_lineage(before, expected, record.digest);
                Ok(ExecPlan::Write(Box::new(ExecWrite {
                    op: StoreOp::Update {
                        expected,
                        record: record.clone(),
                    },
                    note: note(
                        AuditEvent::ExecProfileApproved,
                        format!("profile={id} change=auto_reapprove reason=vendor_update"),
                    ),
                    // Like a reapproval: refused during the emergency lock.
                    tightening: false,
                    outcome: ExecOutcome::Reapproved(id.clone()),
                    registry: next,
                    record,
                    content: true,
                })))
            }
            Kind::Disable(id) => {
                self.active(id)?;
                let expected = self.stored_digest(id)?;
                next.inner.disable(id).map_err(room_error)?;
                let record = ExecProfileRecord {
                    state: ExecStateRecord::Disabled,
                    reapproval_reasons: vec![],
                    ..self.records.get(id).ok_or(ChangeError::Internal)?.clone()
                };
                Ok(ExecPlan::Write(Box::new(ExecWrite {
                    op: StoreOp::Disable {
                        id: id.clone(),
                        expected,
                    },
                    note: note(AuditEvent::ExecProfileDisabled, format!("profile={id}")),
                    tightening: true,
                    outcome: ExecOutcome::Disabled(id.clone()),
                    registry: next,
                    record,
                    content: true,
                })))
            }
            Kind::CwdLabels(id, labels, seen) => {
                // The digest the owner's list showed (the content's, whatever the state; a
                // mark needing the PC again leaves it). Labels go by position, and the digest
                // covers the folders and their order: a profile changed since it was read gets
                // no labels for its old order. Checked again under `changes` (`run_exec`).
                if self.active(id)?.digest() != *seen {
                    return Err(ChangeError::NotFound);
                }
                let expected = self.stored_digest(id)?;
                next.inner
                    .set_cwd_labels(id, labels.clone())
                    .map_err(room_error)?;
                let p = next.get(id).ok_or(ChangeError::Internal)?;
                let count = p.cwd_labels().iter().filter(|l| !l.is_empty()).count();
                // The stored record with only its labels replaced: its digest and state stay.
                let record = ExecProfileRecord {
                    cwd_labels: p.cwd_labels().to_vec(),
                    ..self.records.get(id).ok_or(ChangeError::Internal)?.clone()
                };
                Ok(ExecPlan::Write(Box::new(ExecWrite {
                    op: StoreOp::Update {
                        expected,
                        record: record.clone(),
                    },
                    // How many labels, never what they say.
                    note: note(
                        AuditEvent::ExecProfileUpdated,
                        format!("profile={id} cwdLabels={count}"),
                    ),
                    // Not a tightening: refused during the emergency lock, and not in effect
                    // while it is unknown whether it was saved.
                    tightening: false,
                    outcome: ExecOutcome::CwdLabelsSet(id.clone()),
                    registry: next,
                    record,
                    content: false,
                })))
            }
            Kind::Content(id, content, seen, extra) => {
                // `cwdPolicy`, `model`, `modelArgs`, `mcp` (ai-talk-group.md §1.2): inside the
                // digest, so the profile gets a new one. Only narrowing needs no word: the same
                // model and template, the policy kept or back to `choices`, and MCP kept or
                // lowered (rw → ro → off). Anything else (a model change, `root`, MCP switched
                // on, rw allowed) needs the word, like a loosening update.
                let old = self.active(id)?;
                if old.digest() != *seen {
                    return Err(ChangeError::NotFound);
                }
                check_agent_content(content).map_err(room_error)?;
                let before = old.content().clone();
                // A change that also turns switches on (`extra`) is always reviewed, even when
                // the content is kept (owner decision 2026-12-17: saving again offers them).
                let tightening = extra.is_none()
                    && (*content == before
                    || ((content.cwd_policy == CwdPolicy::Choices
                        || content.cwd_policy == before.cwd_policy)
                        && content.model == before.model
                        && content.model_args == before.model_args
                        && mcp_within(content.mcp, before.mcp)));
                if !tightening {
                    let word = EXEC_REAPPROVE_WORD;
                    let reasons = match old.state() {
                        ExecProfileState::NeedsReapproval(r) => r.clone(),
                        _ => vec![],
                    };
                    let review = agent_review_digest(&review_digest(
                        ReviewAction::Update,
                        Some(id),
                        Some(old.digest()),
                        old.spec(),
                        content,
                        &[],
                        &reasons,
                        word,
                    )?, extra.as_ref());
                    if !confirmed(word, &review) {
                        let o = old.spec();
                        return Ok(ExecPlan::Review(Box::new(ExecReview {
                            action: ReviewAction::Update,
                            profile_id: Some(id.clone()),
                            spec: o.clone(),
                            old: Some((o.canonical_path.clone(), o.file_sha256)),
                            loosenings: vec![],
                            reasons,
                            agent: Some(AgentChange {
                                old: before,
                                new: content.clone(),
                            }),
                            word,
                            review,
                        })));
                    }
                }
                let expected = self.stored_digest(id)?;
                let changed = *content != before;
                next.agents
                    .get_mut(id)
                    .ok_or(ChangeError::Internal)?
                    .content = content.clone();
                let mut record = record_with(&next.get(id).ok_or(ChangeError::Internal)?);
                // The owner saved the same content (the same digest): the vendor digests stay.
                // A changed one is the owner's new content: a schedule needs the owner again.
                if !changed {
                    record
                        .vendor_from
                        .clone_from(&self.records.get(id).ok_or(ChangeError::Internal)?.vendor_from);
                }
                // Never the model name or the template: whether there is one, the policy, and
                // the MCP permission.
                let detail = format!(
                    "profile={id} cwdPolicy={} model={} mcp={}",
                    content.cwd_policy.as_str(),
                    if content.model.is_some() {
                        "set"
                    } else {
                        "none"
                    },
                    mcp_word(content.mcp),
                );
                Ok(ExecPlan::Write(Box::new(ExecWrite {
                    op: StoreOp::Update {
                        expected,
                        record: record.clone(),
                    },
                    note: note(AuditEvent::ExecProfileUpdated, detail),
                    tightening,
                    outcome: ExecOutcome::ContentSet(id.clone()),
                    registry: next,
                    record,
                    // A new digest: the challenges become stale and the AI sessions end.
                    content: changed,
                })))
            }
            Kind::Agent(id, _, seen) | Kind::Icon(id, _, seen) => {
                // Handle, adapter kind, icon: outside the digest. No word, no new approval.
                let old = self.active(id)?;
                if old.digest() != *seen {
                    return Err(ChangeError::NotFound);
                }
                let meta = match &change.kind {
                    Kind::Icon(_, icon, _) => ExecAgentRecord {
                        icon: icon.clone(),
                        ..old.agent().clone()
                    },
                    Kind::Agent(_, meta, _) => meta.clone(),
                    _ => return Err(ChangeError::Internal),
                };
                let meta = &meta;
                let expected = self.stored_digest(id)?;
                next.agents.get_mut(id).ok_or(ChangeError::Internal)?.meta = meta.clone();
                let mut record = record_with(&next.get(id).ok_or(ChangeError::Internal)?);
                // Outside the digest: the vendor digests stay (the store keeps them too).
                record
                    .vendor_from
                    .clone_from(&self.records.get(id).ok_or(ChangeError::Internal)?.vendor_from);
                // Whether the handle is set (never the handle), the kind, and the icon by its
                // preset ID or hash prefix (never a path). Only `key=value` pairs: the store
                // refuses any other form for this event (`check_event_detail`), and then nothing
                // is saved.
                let detail = format!(
                    "profile={id} change=agent handle={} kind={} icon={}",
                    if meta.handle.is_some() { "set" } else { "none" },
                    meta.adapter_kind,
                    audit_icon(meta.icon.as_deref()),
                );
                Ok(ExecPlan::Write(Box::new(ExecWrite {
                    op: StoreOp::Agent {
                        id: id.clone(),
                        expected,
                        agent: meta.clone(),
                    },
                    note: note(AuditEvent::ExecProfileUpdated, detail),
                    // Not a tightening: refused during the emergency lock.
                    tightening: false,
                    outcome: ExecOutcome::AgentSet(id.clone()),
                    registry: next,
                    record,
                    content: false,
                })))
            }
        }
    }

    /// Step 3, once the write is on disk (or, for a tightening change, may be).
    pub(crate) fn apply(&mut self, write: ExecWrite) {
        self.registry = write.registry;
        self.records
            .insert(write.record.profile_id.clone(), write.record);
    }

    /// The identity check found `reasons` (not empty): the profile needs the PC again, in memory
    /// at once. Returns what to save: the stored digest that the write expects, and the state
    /// with all its reasons (`None`: no such active profile).
    pub(crate) fn mark_needs_reapproval(
        &mut self,
        id: &str,
        reasons: &[ReapprovalReason],
    ) -> Option<([u8; 32], ExecStateRecord, Vec<String>)> {
        let expected = self.records.get(id)?.digest;
        self.registry
            .inner
            .mark_needs_reapproval(id, reasons)
            .ok()?;
        let (state, reasons) = state_record(self.registry.inner.get(id)?.state());
        if let Some(r) = self.records.get_mut(id) {
            r.state = state;
            r.reapproval_reasons = reasons.clone();
        }
        Some((expected, state, reasons))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> ExecProfileSpec {
        ExecProfileSpec {
            name: "AI".into(),
            class: ExecClass::Cli,
            requested_path: r"D:\t\tool.exe".into(),
            canonical_path: r"\\?\D:\t\tool.exe".into(),
            file_sha256: [1; 32],
            file_size: 10,
            file_id: FileId::Windows {
                volume_serial: 1,
                file_id: [2; 16],
            },
            entry_files: vec![],
            args: vec![],
            resume_args: None,
            cwd_choices: vec![r"\\?\D:\w".into(), r"\\?\D:\x".into()],
            env_set: vec![],
            env_pass: vec!["A".into()],
            access: ExecAccess::Workdir,
            converter: Converter::Universal,
            approval: ApprovalPolicy::default(),
            readiness: Readiness::UserConfirm,
            pty_default: PtySize::default(),
        }
    }

    fn book_with(spec: ExecProfileSpec) -> (ExecBook, String) {
        let mut registry = ExecProfileRegistry::new();
        let id = registry.create(spec, |_| false).unwrap();
        let record = record_of(registry.get(&id).unwrap());
        let records = ExecProfiles::from([(id.clone(), record)]);
        (ExecBook::load(records, &|_| false), id)
    }

    fn change(
        kind: Kind,
        spec: Option<ExecProfileSpec>,
        confirm: Option<ExecConfirm>,
    ) -> ExecChange {
        ExecChange {
            kind,
            confirm,
            spec,
        }
    }

    fn review(plan: ExecPlan) -> ExecReview {
        match plan {
            ExecPlan::Review(r) => *r,
            ExecPlan::Write(_) => panic!("written without a review"),
        }
    }

    fn write(plan: ExecPlan) -> ExecWrite {
        match plan {
            ExecPlan::Write(w) => *w,
            ExecPlan::Review(r) => panic!("{r:?}"),
        }
    }

    /// The record round-trips, and a stored record whose digest is off needs the PC again.
    #[test]
    fn a_record_round_trips_and_a_wrong_digest_needs_the_pc() {
        let (book, id) = book_with(spec());
        let p = book.registry().get(&id).unwrap();
        assert_eq!(*p.state(), ExecProfileState::Approved);
        let mut r = record_with(&p);
        // The default agent part: the plain digest, as stored before the AI group.
        assert_eq!(r, record_of(p.profile()));
        assert_eq!(spec_of(&r).unwrap().0, *p.spec());
        r.digest = [9; 32];
        let book = ExecBook::load(ExecProfiles::from([(id.clone(), r.clone())]), &|_| false);
        assert_eq!(
            *book.registry().get(&id).unwrap().state(),
            ExecProfileState::NeedsReapproval(vec![ReapprovalReason::StoredDigestMismatch])
        );
        // One that doesn't parse is left out, and its ID stays taken.
        r.class = "weird".into();
        let book = ExecBook::load(ExecProfiles::from([(id.clone(), r)]), &|_| false);
        assert_eq!((book.registry().iter().count(), book.omitted()), (0, 1));
        assert!(book.known(&id));
        // An ID that a connection profile has is not loaded.
        let (book2, id2) = book_with(spec());
        let r2 = book2.records[&id2].clone();
        let book = ExecBook::load(ExecProfiles::from([(id2.clone(), r2)]), &|x| x == id2);
        assert_eq!(book.omitted(), 1);
    }

    /// SEC-PROF-11: a measured reapproval that is only a vendor's update is approved without a
    /// word, audited `change=auto_reapprove reason=vendor_update` (a detail the store accepts),
    /// with the agent content kept; anything else is refused and nothing changes.
    #[test]
    fn a_vendor_update_is_approved_and_anything_else_is_refused() {
        let home = r"\\?\C:\Users\me";
        let release =
            |v: &str| format!(r"{home}\.codex\packages\standalone\releases\{v}\bin\codex.exe");
        let old = ExecProfileSpec {
            requested_path: r"C:\Users\me\AppData\Local\Programs\OpenAI\Codex\bin\codex.exe"
                .into(),
            canonical_path: release("0.153.4-x86_64-pc-windows-msvc"),
            ..spec()
        };
        let (mut book, id) = book_with(old.clone());
        book.mark_needs_reapproval(&id, &[ReapprovalReason::CanonicalPathChanged])
            .unwrap();
        let before = book.registry().get(&id).unwrap().content().clone();
        let new = ExecProfileSpec {
            canonical_path: release("0.175.0-x86_64-pc-windows-msvc"),
            file_sha256: [7; 32],
            file_size: 99,
            ..old.clone()
        };
        let vendor = |s: ExecProfileSpec| {
            change(Kind::Reapprove(id.clone()), Some(s), None)
                .into_vendor_update(home.to_owned())
                .unwrap()
        };
        // Refused: another argument, outside the home folder, another release root, a shell.
        for s in [
            ExecProfileSpec {
                args: vec!["--dangerous".into()],
                ..new.clone()
            },
            ExecProfileSpec {
                canonical_path: r"\\?\C:\Tools\codex.exe".into(),
                ..new.clone()
            },
            ExecProfileSpec {
                canonical_path: format!(r"{home}\Downloads\0.175.0\bin\codex.exe"),
                ..new.clone()
            },
            ExecProfileSpec {
                class: ExecClass::Shell,
                ..new.clone()
            },
        ] {
            assert_eq!(
                book.plan(&vendor(s.clone()), &|_| false).err(),
                Some(ChangeError::InvalidProfile),
                "{s:?}"
            );
        }
        // Another home folder: refused too.
        let elsewhere = change(Kind::Reapprove(id.clone()), Some(new.clone()), None)
            .into_vendor_update(r"\\?\C:\Users\other".to_owned())
            .unwrap();
        assert!(book.plan(&elsewhere, &|_| false).is_err());
        assert!(matches!(
            book.registry().get(&id).unwrap().state(),
            ExecProfileState::NeedsReapproval(_)
        ));
        // Only another kind of change can be turned into one.
        assert!(
            change(Kind::Disable(id.clone()), None, None)
                .into_vendor_update(home.to_owned())
                .is_none()
        );
        // The update: approved, no word, audited, content kept.
        let w = write(book.plan(&vendor(new.clone()), &|_| false).unwrap());
        assert_eq!(w.outcome, ExecOutcome::Reapproved(id.clone()));
        assert_eq!(w.note.event, AuditEvent::ExecProfileApproved);
        let detail = format!("profile={id} change=auto_reapprove reason=vendor_update");
        assert_eq!(w.note.detail.as_deref(), Some(detail.as_str()));
        assert!(bridge_storage::check_event_detail(
            w.note.event,
            w.note.detail.as_deref()
        ));
        assert!(!w.tightening, "refused during the emergency lock");
        assert!(w.changes_content());
        book.apply(w);
        let p = book.registry().get(&id).unwrap();
        assert_eq!(*p.state(), ExecProfileState::Approved);
        assert_eq!(p.spec(), &new);
        assert_eq!(p.content(), &before);
        assert_eq!(book.records[&id].state, ExecStateRecord::Approved);
        // Approved and measured the same again: no write, no audit entry.
        assert_eq!(
            book.plan(&vendor(new.clone()), &|_| false).err(),
            Some(ChangeError::AlreadyExists)
        );
        // The vendor-update profile is told apart (its approval leaves the sessions running).
        assert_eq!(vendor(new.clone()).vendor_update_of(), Some(id.as_str()));
        assert_eq!(
            change(Kind::Reapprove(id.clone()), Some(new), None).vendor_update_of(),
            None
        );
    }

    /// SEC-PROF-11 (schedules follow, 2026-12-27): each vendor re-approval puts the digest the
    /// profile had before on its record's vendor digests (two in a row here); an agent change
    /// outside the digest keeps them; an owner's reapproval empties them.
    #[test]
    fn vendor_digests_grow_with_vendor_updates_and_reset_on_an_owner_write() {
        let home = r"\\?\C:\Users\me";
        let release =
            |v: &str| format!(r"{home}\.codex\packages\standalone\releases\{v}\bin\codex.exe");
        let v1 = ExecProfileSpec {
            requested_path: r"C:\Users\me\AppData\Local\Programs\OpenAI\Codex\bin\codex.exe"
                .into(),
            canonical_path: release("0.1.0-x86_64-pc-windows-msvc"),
            ..spec()
        };
        let (mut book, id) = book_with(v1.clone());
        let d0 = book.records[&id].digest;
        assert!(book.records[&id].vendor_from.is_empty());
        let vendor = |s: ExecProfileSpec| {
            change(Kind::Reapprove(id.clone()), Some(s), None)
                .into_vendor_update(home.to_owned())
                .unwrap()
        };
        let v2 = ExecProfileSpec {
            canonical_path: release("0.2.0-x86_64-pc-windows-msvc"),
            file_sha256: [7; 32],
            ..v1.clone()
        };
        let w = write(book.plan(&vendor(v2.clone()), &|_| false).unwrap());
        assert!(matches!(&w.op, StoreOp::Update { record, .. } if record.vendor_from == vec![d0]));
        book.apply(w);
        let d1 = book.records[&id].digest;
        assert_ne!(d0, d1);
        assert_eq!(book.vendor_from(&id), vec![d0]);
        let v3 = ExecProfileSpec {
            canonical_path: release("0.3.0-x86_64-pc-windows-msvc"),
            file_sha256: [8; 32],
            ..v1.clone()
        };
        book.apply(write(book.plan(&vendor(v3.clone()), &|_| false).unwrap()));
        let d2 = book.records[&id].digest;
        assert_eq!(book.vendor_from(&id), vec![d0, d1]);
        // Agent metadata (outside the digest): kept, in memory as in the store.
        let w = write(
            book.plan(&ExecChange::icon(id.clone(), None, d2), &|_| false)
                .unwrap(),
        );
        assert!(matches!(w.op, StoreOp::Agent { .. }));
        book.apply(w);
        assert_eq!(book.vendor_from(&id), vec![d0, d1]);
        // The same agent content saved again (same digest): kept.
        let same = book.registry().get(&id).unwrap().content().clone();
        let w = write(
            book.plan(&ExecChange::content(id.clone(), same, d2, None), &|_| false)
                .unwrap(),
        );
        assert!(matches!(&w.op, StoreOp::Update { record, .. } if record.vendor_from == vec![d0, d1]));
        book.apply(w);
        assert_eq!(book.vendor_from(&id), vec![d0, d1]);
        // The owner's changed content (confirmed with the word): emptied.
        let plan = |c| book.plan(&ExecChange::content(id.clone(), with_model("m-1"), d2, c), &|_| false);
        let r = review(plan(None).unwrap());
        let w = write(
            plan(Some(ExecConfirm {
                word: r.word.into(),
                review: r.review,
            }))
            .unwrap(),
        );
        assert!(matches!(&w.op, StoreOp::Update { record, .. } if record.vendor_from.is_empty()));
        book.apply(w);
        assert!(book.vendor_from(&id).is_empty());
        // Followed again by a vendor update, then marked: none offered while it needs the PC
        // (the stored list stays for after its approval).
        let d3 = book.records[&id].digest;
        let v4 = ExecProfileSpec {
            canonical_path: release("0.4.0-x86_64-pc-windows-msvc"),
            file_sha256: [9; 32],
            ..v1.clone()
        };
        book.apply(write(book.plan(&vendor(v4), &|_| false).unwrap()));
        assert_eq!(book.vendor_from(&id), vec![d3]);
        book.mark_needs_reapproval(&id, &[ReapprovalReason::FileHashMismatch])
            .unwrap();
        assert!(book.vendor_from(&id).is_empty());
        assert_eq!(book.records[&id].vendor_from, vec![d3]);
        // The owner's reapproval: empty.
        let r = review(
            book.plan(&change(Kind::Reapprove(id.clone()), Some(v3.clone()), None), &|_| false)
                .unwrap(),
        );
        let ok = change(
            Kind::Reapprove(id.clone()),
            Some(v3),
            Some(ExecConfirm {
                word: r.word.into(),
                review: r.review,
            }),
        );
        let w = write(book.plan(&ok, &|_| false).unwrap());
        assert!(matches!(&w.op, StoreOp::Update { record, .. } if record.vendor_from.is_empty()));
        book.apply(w);
        assert!(book.vendor_from(&id).is_empty());
    }

    #[test]
    fn vendor_lineage_is_bounded_and_drops_the_oldest() {
        let mut v: Vec<[u8; 32]> = vec![];
        for i in 0..(MAX_VENDOR_FROM as u8 + 3) {
            v = vendor_lineage(&v, [i; 32], [i + 1; 32]);
        }
        assert_eq!(v.len(), MAX_VENDOR_FROM);
        assert_eq!(v.first(), Some(&[3; 32]));
        assert_eq!(v.last(), Some(&[MAX_VENDOR_FROM as u8 + 2; 32]));
        assert_eq!(vendor_lineage(&[[1; 32]], [2; 32], [2; 32]), vec![[1; 32]]);
        // A CLI put back as it was: its own digest leaves the list, no duplicate.
        assert_eq!(
            vendor_lineage(&[[1; 32], [2; 32]], [3; 32], [2; 32]),
            vec![[1; 32], [3; 32]]
        );
    }

    /// A measurement that was given up stops before it reads anything, and a file over the size
    /// limit is not measured. Execution IDs never start like connection profile IDs.
    #[test]
    fn a_given_up_measurement_stops_and_a_big_file_is_refused() {
        let cancel = AtomicBool::new(true);
        let request = ExecRequest::Create {
            input: input_of(&spec()),
            confirm: None,
        };
        assert_eq!(
            measure(request.clone(), None, &cancel).unwrap_err(),
            ChangeError::FileUnreadable
        );
        // Not given up: the next step is the files, which do not exist here.
        let live = AtomicBool::new(false);
        assert!(measure(request, None, &live).is_err());
        // The size limit: this very file is far over 10 bytes and far under the limit.
        let here = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        assert_eq!(
            check_file_size_max(&here, 10).unwrap_err(),
            ChangeError::FileUnreadable
        );
        assert!(check_file_size_max(&here, MEASURE_FILE_MAX).is_ok());
        // What can't be looked at is left to the measurement, which says why.
        assert!(check_file_size_max(&here.join("nowhere"), 10).is_ok());
        assert_eq!(MEASURE_SLOTS, 2);
        let (_, id) = book_with(spec());
        assert!(id.starts_with("exec-") && !id.starts_with("prof-"));
    }

    /// A shell is reviewed with its word, and only that review with that word registers it.
    #[test]
    fn a_shell_needs_its_word_and_the_same_review() {
        let book = ExecBook::default();
        let mut shell = spec();
        shell.class = ExecClass::Shell;
        let first = review(
            book.plan(&change(Kind::Create, Some(shell.clone()), None), &|_| false)
                .unwrap(),
        );
        assert_eq!(
            (first.word, first.action),
            (EXEC_SHELL_WORD, ReviewAction::Create)
        );
        let confirm = |word: &str, review| {
            Some(ExecConfirm {
                word: word.into(),
                review,
            })
        };
        for wrong in [
            confirm(EXEC_REAPPROVE_WORD, first.review),
            confirm("셸실행", first.review),
            confirm(EXEC_SHELL_WORD, [0; 32]),
        ] {
            let again = book.plan(&change(Kind::Create, Some(shell.clone()), wrong), &|_| {
                false
            });
            assert_eq!(review(again.unwrap()), first);
        }
        // The file changed after the review: a new review, not the old confirmation.
        let mut other = shell.clone();
        other.file_sha256 = [7; 32];
        let ok = confirm(EXEC_SHELL_WORD, first.review);
        let again = book.plan(&change(Kind::Create, Some(other), ok.clone()), &|_| false);
        assert_ne!(review(again.unwrap()).review, first.review);
        let w = write(
            book.plan(&change(Kind::Create, Some(shell), ok), &|_| false)
                .unwrap(),
        );
        assert!(!w.tightening);
        assert!(w.note.detail.as_deref().unwrap().ends_with("class=shell"));
    }

    /// Narrowing needs no word; loosening is reviewed with every item; a disabled profile is gone.
    #[test]
    fn narrowing_is_applied_and_loosening_is_reviewed() {
        let (mut book, id) = book_with(spec());
        let mut narrow = spec();
        narrow.cwd_choices.pop();
        narrow.env_pass.clear();
        let w = write(
            book.plan(
                &change(Kind::Update(id.clone()), Some(narrow), None),
                &|_| false,
            )
            .unwrap(),
        );
        assert!(w.tightening);
        assert_eq!(
            w.note.detail.as_deref(),
            Some(format!("profile={id}").as_str())
        );
        let mut loose = spec();
        loose.args = vec!["--yolo".into()];
        loose.approval.sign_allow = false;
        let r = review(
            book.plan(
                &change(Kind::Update(id.clone()), Some(loose.clone()), None),
                &|_| false,
            )
            .unwrap(),
        );
        assert_eq!(r.word, EXEC_REAPPROVE_WORD);
        assert_eq!(
            r.loosenings,
            vec![ExecLoosening::ArgsChanged, ExecLoosening::SignAllowOff]
        );
        let ok = Some(ExecConfirm {
            word: EXEC_REAPPROVE_WORD.into(),
            review: r.review,
        });
        let w = write(
            book.plan(&change(Kind::Update(id.clone()), Some(loose), ok), &|_| {
                false
            })
            .unwrap(),
        );
        assert!(!w.tightening);
        assert!(
            w.note
                .detail
                .as_deref()
                .unwrap()
                .contains("loosening=sign_allow_off")
        );
        // Disabled: no update, reapproval or second disable.
        let d = write(
            book.plan(&change(Kind::Disable(id.clone()), None, None), &|_| false)
                .unwrap(),
        );
        assert!(d.tightening);
        book.apply(d);
        for kind in [Kind::Update(id.clone()), Kind::Reapprove(id.clone())] {
            let c = change(kind, Some(spec()), None);
            assert_eq!(book.plan(&c, &|_| false).err(), Some(ChangeError::NotFound));
        }
        let c = change(Kind::Disable(id.clone()), None, None);
        assert_eq!(book.plan(&c, &|_| false).err(), Some(ChangeError::NotFound));
    }

    /// Folder labels: no word, no review, no file; the stored record keeps its digest and state
    /// (also when it needs the PC again), only its labels change; the audit entry has the count,
    /// never the text. Bad labels or too many are refused. They survive a load.
    #[test]
    fn folder_labels_need_no_approval_and_keep_the_digest() {
        let (mut book, id) = book_with(spec());
        let labels = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        let seen = book.registry().get(&id).unwrap().digest();
        // Measuring a label change opens nothing (the folders here do not exist).
        let measured = measure(
            ExecRequest::CwdLabels {
                id: id.clone(),
                labels: labels(&["앱", "비밀 아님"]),
                expected_digest: seen,
            },
            None,
            &AtomicBool::new(false),
        )
        .unwrap();
        let before = book.records[&id].clone();
        let w = write(book.plan(&measured, &|_| false).unwrap());
        assert!(!w.changes_content());
        assert!(!w.tightening);
        assert_eq!(w.outcome, ExecOutcome::CwdLabelsSet(id.clone()));
        assert_eq!(
            w.note.detail.as_deref(),
            Some(format!("profile={id} cwdLabels=2").as_str())
        );
        assert_eq!(w.note.event, AuditEvent::ExecProfileUpdated);
        match &w.op {
            StoreOp::Update { expected, record } => {
                assert_eq!(*expected, before.digest);
                assert_eq!(record.digest, before.digest);
                assert_eq!(record.cwd_labels, labels(&["앱", "비밀 아님"]));
                assert_eq!(
                    ExecProfileRecord {
                        cwd_labels: vec![],
                        ..record.clone()
                    },
                    before
                );
            }
            other => panic!("{other:?}"),
        }
        book.apply(w);
        let p = book.registry().get(&id).unwrap();
        assert_eq!(p.cwd_label(1), Some("비밀 아님"));
        assert_eq!(*p.state(), ExecProfileState::Approved);
        assert_eq!(p.digest(), before.digest);

        // Refused: more labels than folders (two), a path-like label, one label on two folders.
        for bad in [
            labels(&["a", "b", "c"]),
            labels(&[r"D:\work"]),
            labels(&["같음", "같음"]),
        ] {
            let c = change(Kind::CwdLabels(id.clone(), bad, seen), None, None);
            assert_eq!(
                book.plan(&c, &|_| false).err(),
                Some(ChangeError::InvalidProfile)
            );
        }

        // A profile that needs the PC again keeps that state on disk too; its digest (what the
        // list shows) is the same as before the mark.
        book.mark_needs_reapproval(&id, &[ReapprovalReason::FileHashMismatch])
            .unwrap();
        assert_eq!(book.registry().get(&id).unwrap().digest(), seen);
        let c = change(
            Kind::CwdLabels(id.clone(), labels(&["", "x"]), seen),
            None,
            None,
        );
        let w = write(book.plan(&c, &|_| false).unwrap());
        let StoreOp::Update { record, .. } = &w.op else {
            panic!("an update");
        };
        assert_eq!(record.state, ExecStateRecord::NeedsReapproval);
        assert_eq!(record.reapproval_reasons, vec!["file_hash".to_string()]);
        assert_eq!(
            w.note.detail.as_deref(),
            Some(format!("profile={id} cwdLabels=1").as_str())
        );
        book.apply(w);

        // Stored labels come back at the next start; ones that break the rule are dropped, the
        // profile is not.
        let stored = book.records[&id].clone();
        let again = ExecBook::load(ExecProfiles::from([(id.clone(), stored.clone())]), &|_| {
            false
        });
        assert_eq!(
            again.registry().get(&id).unwrap().cwd_labels(),
            labels(&["", "x"]).as_slice()
        );
        // Dropped from the record in memory too (L4): a later write or disable starts from what
        // is shown. A label on two folders (stored before that rule) is dropped the same way.
        for bad in [labels(&["a/b"]), labels(&["같음", "같음"])] {
            let broken = ExecProfileRecord {
                cwd_labels: bad.clone(),
                ..stored.clone()
            };
            let again = ExecBook::load(ExecProfiles::from([(id.clone(), broken)]), &|_| false);
            assert_eq!(again.omitted(), 0);
            assert!(again.registry().get(&id).unwrap().cwd_labels().is_empty());
            assert!(again.records[&id].cwd_labels.is_empty(), "{bad:?}");
        }
        // A disabled profile's record is left as it is (nothing shows it).
        let off = ExecProfileRecord {
            cwd_labels: labels(&["a/b"]),
            state: ExecStateRecord::Disabled,
            reapproval_reasons: vec![],
            ..stored
        };
        let again = ExecBook::load(ExecProfiles::from([(id.clone(), off)]), &|_| false);
        assert_eq!(again.records[&id].cwd_labels, labels(&["a/b"]));

        // An update keeps the record's labels with their folders; a disabled profile takes none.
        let (mut book, id) = book_with(spec());
        let seen = book.registry().get(&id).unwrap().digest();
        let c = change(
            Kind::CwdLabels(id.clone(), labels(&["W", "X"]), seen),
            None,
            None,
        );
        let w = write(book.plan(&c, &|_| false).unwrap());
        book.apply(w);
        let mut narrow = spec();
        narrow.cwd_choices.pop();
        let w = write(
            book.plan(
                &change(Kind::Update(id.clone()), Some(narrow), None),
                &|_| false,
            )
            .unwrap(),
        );
        assert!(w.changes_content());
        let StoreOp::Update { record, .. } = &w.op else {
            panic!("an update");
        };
        assert_eq!(record.cwd_labels, labels(&["W"]));
        book.apply(w);
        let d = write(
            book.plan(&change(Kind::Disable(id.clone()), None, None), &|_| false)
                .unwrap(),
        );
        book.apply(d);
        let c = change(
            Kind::CwdLabels(id.clone(), labels(&["Y"]), seen),
            None,
            None,
        );
        assert_eq!(book.plan(&c, &|_| false).err(), Some(ChangeError::NotFound));
    }

    /// M1: labels go by folder position, so they carry the digest the owner's list showed. A
    /// profile whose folders were reordered (or changed at all) since then refuses them
    /// (`NotFound`, nothing planned); the digest read again is accepted. A profile that needs
    /// the PC again is checked against the digest of its content as well, and one whose stored
    /// digest was off at load against the digest the list shows (the recomputed one).
    #[test]
    fn folder_labels_need_the_digest_that_was_read() {
        let labels = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        let (mut book, id) = book_with(spec());
        let old = book.registry().get(&id).unwrap().digest();

        // The owner swaps the two folders (reviewed: the indexes move).
        let mut swapped = spec();
        swapped.cwd_choices.reverse();
        let r = review(
            book.plan(
                &change(Kind::Update(id.clone()), Some(swapped.clone()), None),
                &|_| false,
            )
            .unwrap(),
        );
        assert!(r.loosenings.contains(&ExecLoosening::CwdReordered));
        let ok = Some(ExecConfirm {
            word: r.word.into(),
            review: r.review,
        });
        let w = write(
            book.plan(
                &change(Kind::Update(id.clone()), Some(swapped), ok),
                &|_| false,
            )
            .unwrap(),
        );
        book.apply(w);
        let new = book.registry().get(&id).unwrap().digest();
        assert_ne!(new, old, "the order of the folders is in the digest");

        // Labels typed for the old order: refused, nothing changes.
        let stale = change(
            Kind::CwdLabels(id.clone(), labels(&["앱", "문서"]), old),
            None,
            None,
        );
        assert_eq!(
            book.plan(&stale, &|_| false).err(),
            Some(ChangeError::NotFound)
        );
        assert!(book.registry().get(&id).unwrap().cwd_labels().is_empty());
        // Read again: accepted.
        let fresh = change(
            Kind::CwdLabels(id.clone(), labels(&["문서", "앱"]), new),
            None,
            None,
        );
        let w = write(book.plan(&fresh, &|_| false).unwrap());
        book.apply(w);
        assert_eq!(
            book.registry().get(&id).unwrap().cwd_labels(),
            labels(&["문서", "앱"]).as_slice()
        );
        // Any other digest, also a zero one: refused.
        let zero = change(Kind::CwdLabels(id.clone(), vec![], [0; 32]), None, None);
        assert_eq!(
            book.plan(&zero, &|_| false).err(),
            Some(ChangeError::NotFound)
        );

        // Needs the PC again (a mark): the content's digest is unchanged, so the list's digest
        // still works; a stale one still does not.
        book.mark_needs_reapproval(&id, &[ReapprovalReason::FileIdChanged])
            .unwrap();
        let c = change(Kind::CwdLabels(id.clone(), vec![], new), None, None);
        assert!(matches!(book.plan(&c, &|_| false), Ok(ExecPlan::Write(_))));
        let c = change(Kind::CwdLabels(id.clone(), vec![], old), None, None);
        assert_eq!(book.plan(&c, &|_| false).err(), Some(ChangeError::NotFound));

        // A stored digest that was off at load: the list shows the recomputed digest, and that
        // is the one to send; the write still expects the stored one on disk.
        let (book2, id2) = book_with(spec());
        let shown = book2.registry().get(&id2).unwrap().digest();
        let mut r = book2.records[&id2].clone();
        r.digest = [9; 32];
        let book2 = ExecBook::load(ExecProfiles::from([(id2.clone(), r)]), &|_| false);
        let p = book2.registry().get(&id2).unwrap();
        assert!(matches!(p.state(), ExecProfileState::NeedsReapproval(_)));
        assert_eq!(p.digest(), shown);
        let c = change(
            Kind::CwdLabels(id2.clone(), labels(&["앱"]), shown),
            None,
            None,
        );
        match write(book2.plan(&c, &|_| false).unwrap()).op {
            StoreOp::Update { expected, record } => {
                assert_eq!(expected, [9; 32]);
                assert_eq!(record.digest, [9; 32]);
            }
            other => panic!("{other:?}"),
        }
        let c = change(Kind::CwdLabels(id2.clone(), vec![], [9; 32]), None, None);
        assert_eq!(
            book2.plan(&c, &|_| false).err(),
            Some(ChangeError::NotFound)
        );
    }

    /// Decided: labels that only look like paths (full-width separators, `..`, a drive letter
    /// without an ASCII colon) are accepted as typed; the rule is not widened.
    #[test]
    fn folder_labels_that_only_look_like_paths_are_allowed() {
        let (book, id) = book_with(spec());
        let seen = book.registry().get(&id).unwrap().digest();
        for ok in [["a／b", "C："], ["..", "D 드라이브"], ["a＼b", "..."]] {
            let c = change(
                Kind::CwdLabels(
                    id.clone(),
                    ok.iter().map(|x| (*x).to_owned()).collect(),
                    seen,
                ),
                None,
                None,
            );
            assert!(
                matches!(book.plan(&c, &|_| false), Ok(ExecPlan::Write(_))),
                "{ok:?}"
            );
        }
    }

    fn with_model(model: &str) -> ExecAgentContent {
        ExecAgentContent {
            cwd_policy: CwdPolicy::Root,
            model: Some(model.to_owned()),
            model_args: Some(vec!["--model".into(), "{model}".into()]),
            mcp: None,
        }
    }

    /// G5: a stored profile with agent content loads with the **extended** digest (not as a
    /// mismatch), the record round-trips with it, and every digest the daemon shows, binds or
    /// compares is that one.
    #[test]
    fn stored_agent_content_loads_with_the_extended_digest() {
        let (book, id) = book_with(spec());
        let mut r = book.records[&id].clone();
        let content = with_model("m-1");
        r.cwd_policy = "root".into();
        r.model = content.model.clone();
        r.model_args = content.model_args.clone();
        r.handle = Some("coder".into());
        r.adapter_kind = "claude".into();
        r.icon = Some("preset:claude".into());
        let ext = exec_profile_digest_ext(&id, &spec_of(&r).unwrap().0, &content).unwrap();
        assert_ne!(ext, r.digest, "the agent content is inside the digest");
        r.digest = ext;
        let book = ExecBook::load(ExecProfiles::from([(id.clone(), r.clone())]), &|_| false);
        let p = book.registry().get(&id).unwrap();
        assert_eq!(*p.state(), ExecProfileState::Approved);
        assert_eq!((p.digest(), p.content()), (ext, &content));
        assert_eq!(p.agent().handle.as_deref(), Some("coder"));
        assert_eq!(record_with(&p), r);
        assert_eq!(book.registry().current_digest(&id), Some(ext));
        assert_eq!(
            bridge_rooms::challenge::ProfileDigests::current_digest(book.registry(), &id),
            Some(ext)
        );
        // The bare registry's digest is the plain one: never shown.
        assert_ne!(p.profile().digest(), ext);
        // The phone's list carries the extended one.
        let list = book.phone_list(true);
        assert_eq!(
            list.items[0].profile_digest.as_deref(),
            Some(bridge_rooms::challenge::text_digest_hex(&ext).as_str())
        );
        assert_eq!(book.phone_list(false).items[0].profile_digest, None);
        // The plain digest stored for that content is a mismatch: it needs the PC again.
        r.digest = p.profile().digest();
        let book = ExecBook::load(ExecProfiles::from([(id.clone(), r.clone())]), &|_| false);
        assert_eq!(
            *book.registry().get(&id).unwrap().state(),
            ExecProfileState::NeedsReapproval(vec![ReapprovalReason::StoredDigestMismatch])
        );
        // Content that breaks a rule (a model without a template) does not load at all.
        r.model_args = None;
        let book = ExecBook::load(ExecProfiles::from([(id.clone(), r)]), &|_| false);
        assert_eq!(book.omitted(), 1);
    }

    /// G5: a change of `model` or `cwdPolicy` is reviewed with the word, gives a new digest and
    /// ends the sessions; going back from `root` to `choices` narrows (no word); a handle or
    /// icon change keeps the digest and ends nothing.
    #[test]
    fn model_and_cwd_policy_change_the_digest_and_handle_and_icon_do_not() {
        let (book, id) = book_with(spec());
        let seen = book.registry().get(&id).unwrap().digest();
        // A stale digest is refused before anything else.
        let stale = ExecChange::content(id.clone(), with_model("m-1"), [9; 32], None);
        assert_eq!(
            book.plan(&stale, &|_| false).err(),
            Some(ChangeError::NotFound)
        );
        // A model without its template breaks the rule.
        let broken = ExecAgentContent {
            model_args: None,
            ..with_model("m-1")
        };
        let c = ExecChange::content(id.clone(), broken, seen, None);
        assert_eq!(
            book.plan(&c, &|_| false).err(),
            Some(ChangeError::InvalidProfile)
        );
        // Loosening: reviewed first, with what changes; nothing written.
        let c = ExecChange::content(id.clone(), with_model("m-1"), seen, None);
        let r = review(book.plan(&c, &|_| false).unwrap());
        assert_eq!(r.word, EXEC_REAPPROVE_WORD);
        let shown = r.agent.clone().unwrap();
        assert_eq!(
            (shown.old, shown.new),
            (ExecAgentContent::default(), with_model("m-1"))
        );
        // The update review of the same profile never confirms it (another domain).
        let wrong = ExecChange::content(
            id.clone(),
            with_model("m-1"),
            seen,
            Some(ExecConfirm {
                word: EXEC_REAPPROVE_WORD.into(),
                review: [0; 32],
            }),
        );
        assert!(matches!(
            book.plan(&wrong, &|_| false),
            Ok(ExecPlan::Review(_))
        ));
        let confirmed = ExecChange::content(
            id.clone(),
            with_model("m-1"),
            seen,
            Some(ExecConfirm {
                word: r.word.into(),
                review: r.review,
            }),
        );
        let w = write(book.plan(&confirmed, &|_| false).unwrap());
        assert!(w.changes_content() && !w.tightening);
        assert_eq!(w.outcome, ExecOutcome::ContentSet(id.clone()));
        // Never the model name in the audit entry.
        assert!(!w.note.detail.as_deref().unwrap().contains("m-1"));
        let mut book = book;
        book.apply(w);
        let p = book.registry().get(&id).unwrap();
        let new = p.digest();
        assert_ne!(new, seen);
        assert_eq!(book.records[&id].digest, new);
        assert_eq!(book.records[&id].model.as_deref(), Some("m-1"));
        // Another model is another digest and another review.
        let c = ExecChange::content(id.clone(), with_model("m-2"), new, None);
        let r2 = review(book.plan(&c, &|_| false).unwrap());
        assert_ne!(r2.review, r.review);
        // `choices` with the same model: narrowing, written at once.
        let back = ExecAgentContent {
            cwd_policy: CwdPolicy::Choices,
            ..with_model("m-1")
        };
        let w = write(
            book.plan(&ExecChange::content(id.clone(), back, new, None), &|_| {
                false
            })
            .unwrap(),
        );
        assert!(w.tightening && w.changes_content());
        book.apply(w);
        let narrowed = book.registry().get(&id).unwrap().digest();
        assert_ne!(narrowed, new);

        // Handle and icon: same digest, no word, nothing ends.
        let meta = ExecAgentRecord {
            handle: Some("coder".into()),
            adapter_kind: "codex".into(),
            icon: Some("preset:3".into()),
        };
        let w = write(
            book.plan(
                &ExecChange::agent(id.clone(), meta.clone(), narrowed),
                &|_| false,
            )
            .unwrap(),
        );
        assert!(!w.changes_content() && !w.tightening);
        assert_eq!(w.outcome, ExecOutcome::AgentSet(id.clone()));
        assert!(matches!(&w.op, StoreOp::Agent { agent, .. } if *agent == meta));
        assert!(!w.note.detail.as_deref().unwrap().contains("coder"));
        // The store takes the entry (it refused a detail outside the `key=value` form, and then
        // nothing was saved: "저장하지 못해 적용하지 않았습니다").
        assert!(bridge_storage::check_event_detail(
            w.note.event,
            w.note.detail.as_deref()
        ));
        book.apply(w);
        let p = book.registry().get(&id).unwrap();
        assert_eq!(p.digest(), narrowed);
        assert_eq!(p.agent(), &meta);
        assert_eq!(book.records[&id].digest, narrowed);
        // A stale digest is refused for the metadata too.
        assert_eq!(
            book.plan(&ExecChange::agent(id.clone(), meta, new), &|_| false)
                .err(),
            Some(ChangeError::NotFound)
        );
    }

    /// The MCP permission is agent content: switching it on is reviewed with the word and gives a
    /// new digest; `rw` has no effect (no read-only mode since 2026-12-10), so a legacy
    /// `rw: false` is no widening or narrowing; off narrows and is written at once; `rw` without
    /// `on` is refused; the record and a reload carry it.
    #[test]
    fn mcp_changes_are_reviewed_unless_they_narrow() {
        let (book, id) = book_with(spec());
        let mut book = book;
        let content = |mcp| ExecAgentContent {
            mcp,
            ..ExecAgentContent::default()
        };
        let confirm_of = |book: &ExecBook, c: &ExecAgentContent, seen| {
            let r = review(
                book.plan(
                    &ExecChange::content(id.clone(), c.clone(), seen, None),
                    &|_| false,
                )
                .unwrap(),
            );
            assert_eq!(r.word, EXEC_REAPPROVE_WORD);
            let shown = r.agent.clone().unwrap();
            assert_eq!(shown.new, *c);
            ExecChange::content(
                id.clone(),
                c.clone(),
                seen,
                Some(ExecConfirm {
                    word: r.word.into(),
                    review: r.review,
                }),
            )
        };
        let plain = book.registry().get(&id).unwrap().digest();
        // rw without on: refused, nothing reviewed.
        let bad = content(Some(McpAccess {
            on: false,
            rw: true,
            browser: false,
            desktop: false,
        }));
        assert_eq!(
            book.plan(&ExecChange::content(id.clone(), bad, plain, None), &|_| {
                false
            })
            .err(),
            Some(ChangeError::InvalidProfile)
        );
        // Off → on: the word. The Bridge writes `rw: true` with every `on`.
        let on = content(Some(McpAccess::RW));
        let w = write(
            book.plan(&confirm_of(&book, &on, plain), &|_| false)
                .unwrap(),
        );
        assert!(w.changes_content() && !w.tightening);
        assert_eq!(
            w.record.mcp,
            Some(McpAccessRecord {
                on: true,
                rw: true,
                browser: false,
                desktop: false,
            })
        );
        assert!(w.note.detail.as_deref().unwrap().ends_with("mcp=on"));
        book.apply(w);
        let d_on = book.registry().get(&id).unwrap().digest();
        assert_ne!(d_on, plain);
        // A reload of the stored record keeps it, approved, with the same digest.
        let again = ExecBook::load(book.records.clone(), &|_| false);
        let p = again.registry().get(&id).unwrap();
        assert_eq!((p.mcp(), p.digest()), (Some(McpAccess::RW), d_on));
        assert_eq!(*p.state(), ExecProfileState::Approved);
        // On → the browser tools: the word again, a new digest; back to plain on: no word.
        let br = content(Some(McpAccess::RW_BROWSER));
        let w = write(
            book.plan(&confirm_of(&book, &br, d_on), &|_| false)
                .unwrap(),
        );
        assert!(!w.tightening);
        assert!(w.record.mcp.as_ref().is_some_and(|m| m.browser));
        assert!(w.note.detail.as_deref().unwrap().ends_with("mcp=browser"));
        book.apply(w);
        let d_br = book.registry().get(&id).unwrap().digest();
        assert_ne!(d_br, d_on);
        let w = write(
            book.plan(
                &ExecChange::content(id.clone(), on.clone(), d_br, None),
                &|_| false,
            )
            .unwrap(),
        );
        assert!(w.tightening);
        book.apply(w);
        assert_eq!(book.registry().get(&id).unwrap().digest(), d_on);
        // A legacy `rw: false` (stored before 2026-12-10) is the same permission: no word,
        // its own digest; then off narrows. Both are written at once.
        let legacy = content(Some(McpAccess {
            on: true,
            rw: false,
            browser: false,
            desktop: false,
        }));
        for (lower, level) in [(legacy, "on"), (content(None), "off")] {
            let seen = book.registry().get(&id).unwrap().digest();
            let w = write(
                book.plan(&ExecChange::content(id.clone(), lower, seen, None), &|_| {
                    false
                })
                .unwrap(),
            );
            assert!(w.tightening && w.changes_content(), "{level}");
            assert!(
                w.note
                    .detail
                    .as_deref()
                    .unwrap()
                    .ends_with(&format!("mcp={level}"))
            );
            book.apply(w);
        }
        // Off again: the plain digest, and the record has no `mcp`.
        assert_eq!(book.registry().get(&id).unwrap().digest(), plain);
        assert_eq!(book.records[&id].mcp, None);
    }

    /// Owner decision 2026-12-17: a change that also turns the browser's switches on (`extra`)
    /// is always reviewed, even when it keeps the content (browser already on); the review is
    /// bound to `extra`, so another `extra` at the confirmation is a new review, never a write.
    #[test]
    fn a_review_extra_is_always_reviewed_and_bound() {
        let (book, id) = book_with(spec());
        let mut book = book;
        let br = ExecAgentContent {
            mcp: Some(McpAccess::RW_BROWSER),
            ..ExecAgentContent::default()
        };
        let plain = book.registry().get(&id).unwrap().digest();
        let first = review(
            book.plan(
                &ExecChange::content(id.clone(), br.clone(), plain, None),
                &|_| false,
            )
            .unwrap(),
        );
        let confirmed = ExecChange::content(
            id.clone(),
            br.clone(),
            plain,
            Some(ExecConfirm {
                word: first.word.into(),
                review: first.review,
            }),
        );
        book.apply(write(book.plan(&confirmed, &|_| false).unwrap()));
        let seen = book.registry().get(&id).unwrap().digest();
        // Kept content, no extra: written at once (nothing to confirm).
        let same = ExecChange::content(id.clone(), br.clone(), seen, None);
        assert!(write(book.plan(&same, &|_| false).unwrap()).tightening);
        // Kept content with an extra: the word.
        let a = [1u8; 32];
        let b = [2u8; 32];
        let r = review(
            book.plan(&same.clone().with_review_extra(a), &|_| false)
                .unwrap(),
        );
        assert_eq!(r.word, EXEC_REAPPROVE_WORD);
        let confirm = |extra| {
            ExecChange::content(
                id.clone(),
                br.clone(),
                seen,
                Some(ExecConfirm {
                    word: r.word.into(),
                    review: r.review,
                }),
            )
            .with_review_extra(extra)
        };
        // Another extra (a switch changed in between): a new review, nothing written.
        let again = review(book.plan(&confirm(b), &|_| false).unwrap());
        assert_ne!(again.review, r.review);
        // The same extra: written, the content (and the digest) as it was.
        let w = write(book.plan(&confirm(a), &|_| false).unwrap());
        assert!(!w.changes_content());
        book.apply(w);
        assert_eq!(book.registry().get(&id).unwrap().digest(), seen);
    }

    /// G5: an update or reapproval of a profile with agent content keeps the content, and its
    /// review and stored digest are the extended ones.
    #[test]
    fn an_update_keeps_the_agent_content() {
        let (book, id) = book_with(spec());
        let seen = book.registry().get(&id).unwrap().digest();
        let c = ExecChange::content(id.clone(), with_model("m-1"), seen, None);
        let r = review(book.plan(&c, &|_| false).unwrap());
        let c = ExecChange::content(
            id.clone(),
            with_model("m-1"),
            seen,
            Some(ExecConfirm {
                word: r.word.into(),
                review: r.review,
            }),
        );
        let mut book = book;
        let w = write(book.plan(&c, &|_| false).unwrap());
        book.apply(w);
        // Narrow the spec: drop the second folder.
        let mut narrow = spec();
        narrow.cwd_choices.truncate(1);
        let w = write(
            book.plan(
                &change(Kind::Update(id.clone()), Some(narrow), None),
                &|_| false,
            )
            .unwrap(),
        );
        assert!(w.tightening);
        assert_eq!(w.record.model.as_deref(), Some("m-1"));
        assert_eq!(w.record.cwd_policy, "root");
        book.apply(w);
        let p = book.registry().get(&id).unwrap();
        assert_eq!(p.content(), &with_model("m-1"));
        assert_eq!(
            book.records[&id].digest,
            exec_profile_digest_ext(&id, p.spec(), &with_model("m-1")).unwrap()
        );
    }

    /// G5: the launch argv is the base argv, then the model template with the model put in.
    #[test]
    fn the_launch_argv_appends_the_model_template() {
        let mut s = spec();
        s.args = vec!["--a".into()];
        assert_eq!(
            launch_argv_of(&s, &ExecAgentContent::default(), false),
            Some(vec!["--a".to_owned()])
        );
        assert_eq!(
            launch_argv_of(&s, &with_model("m-1"), false),
            Some(vec!["--a".to_owned(), "--model".into(), "m-1".into()])
        );
        // No resume arguments: no resume, as before.
        assert_eq!(launch_argv_of(&s, &with_model("m-1"), true), None);
        s.resume_args = Some(vec!["--resume".into()]);
        assert_eq!(
            launch_argv_of(&s, &with_model("m-1"), true),
            Some(vec!["--resume".to_owned(), "--model".into(), "m-1".into()])
        );
        // B4: a `--` in the base args with a model set: refused, never run without the model.
        s.args = vec!["--a".into(), "--".into(), "x".into()];
        assert_eq!(launch_argv_of(&s, &with_model("m-1"), false), None);
        assert_eq!(
            launch_argv_of(&s, &ExecAgentContent::default(), false),
            Some(vec!["--a".to_owned(), "--".into(), "x".into()])
        );
        s.args = vec!["--a".into()];
        let (book, id) = book_with(s);
        let p = book.registry().get(&id).unwrap();
        assert_eq!(launch_argv(&p), Some(vec!["--a".to_owned()]));
    }

    /// The default agent metadata: the kind from the file names, the handle from the kind (else
    /// the name), a number when taken; a shell gets none.
    #[test]
    fn a_cli_profile_gets_a_default_handle_and_kind_from_its_files() {
        let at = |requested: &str, entries: &[&str], name: &str| ExecProfileSpec {
            name: name.into(),
            requested_path: requested.into(),
            canonical_path: requested.into(),
            entry_files: entries
                .iter()
                .map(|p| EntryFile {
                    path: (*p).into(),
                    sha256: [3; 32],
                })
                .collect(),
            ..spec()
        };
        let free = |_: &str| false;
        let meta = |s: &ExecProfileSpec, taken: &dyn Fn(&str) -> bool| {
            let m = default_agent(s, taken);
            (m.handle, m.adapter_kind, m.icon)
        };
        let want = |h: &str, k: &str| (Some(h.to_owned()), k.to_owned(), None);
        let cases = [
            (at(r"C:\u\.local\bin\claude.exe", &[], "클로드"), want("claude", "claude")),
            (
                at(r"C:\x\codex-x86_64-pc-windows-msvc.exe", &[], "Codex"),
                want("codex", "codex"),
            ),
            (
                at(r"C:\n\node.exe", &[r"C:\m\@anthropic-ai\claude-code\cli.js"], "x"),
                want("claude", "claude"),
            ),
            (at("/usr/local/bin/gemini", &[], "g"), want("gemini", "gemini")),
            // Not a kind's word: generic, the handle from the profile name.
            (at(r"C:\t\claudette.exe", &[], "My Helper"), want("my-helper", "generic")),
            // A name without ASCII letters: from the executable's name.
            (at(r"C:\t\aider.exe", &[], "도우미"), want("aider", "generic")),
        ];
        for (s, expected) in cases {
            assert_eq!(meta(&s, &free), expected, "{}", s.requested_path);
        }
        // Taken: a number is added, the next free one.
        let claude = at(r"C:\b\claude.exe", &[], "c");
        let taken = |h: &str| h == "claude" || h == "claude2";
        assert_eq!(meta(&claude, &taken), want("claude3", "claude"));
        // Cut to stay a valid handle (32 bytes with the number).
        let long = at(r"C:\t\x.exe", &[], &"a".repeat(40));
        let (h, _, _) = meta(&long, &|h: &str| h == "a".repeat(32));
        assert_eq!(h, Some(format!("{}2", "a".repeat(31))));
        // Nothing to make a handle of: the kind only, no handle.
        assert_eq!(
            meta(&at(r"C:\t\123.exe", &[], "도우미"), &free),
            (None, "generic".to_owned(), None)
        );
        // A shell is not an agent.
        let shell = ExecProfileSpec {
            class: ExecClass::Shell,
            ..at(r"C:\w\claude.exe", &[], "c")
        };
        assert_eq!(default_agent(&shell, &free), ExecAgentRecord::default());
    }

    /// A new CLI profile is created with its default metadata (outside the digest); at start,
    /// only the profiles whose metadata nobody has set get theirs, with unique handles, and a
    /// change of each one passes the store's audit rule.
    #[test]
    fn defaults_go_to_new_profiles_and_to_unset_ones_at_start() {
        let claude = ExecProfileSpec {
            requested_path: r"C:\b\claude.exe".into(),
            canonical_path: r"C:\b\claude.exe".into(),
            ..spec()
        };
        let (mut book, first) = book_with(claude.clone());
        // Stored before defaults existed: nothing set.
        assert_eq!(
            *book.registry().get(&first).unwrap().agent(),
            ExecAgentRecord::default()
        );
        // A new one is created with `claude` (free in memory: the first has no handle yet).
        let w = write(
            book.plan(&change(Kind::Create, Some(claude.clone()), None), &|_| false)
                .unwrap(),
        );
        let StoreOp::Create(record) = &w.op else {
            panic!("not a create")
        };
        assert_eq!(
            (record.handle.as_deref(), record.adapter_kind.as_str()),
            (Some("claude"), "claude")
        );
        // MCP on from the start (owner decision 2026-12-10), inside the first digest.
        assert_eq!(record.mcp, Some(McpAccessRecord {
                on: true,
                rw: true,
                browser: false,
                desktop: false,
            }));
        let (second, digest) = (record.profile_id.clone(), record.digest);
        book.apply(w);
        // The digest does not bind the metadata: the one of the default agent content of a CLI
        // (MCP on), so the new profile is approved as it is, with no second approval for MCP.
        let p = book.registry().get(&second).unwrap();
        assert_eq!(*p.state(), ExecProfileState::Approved);
        assert_eq!(p.mcp(), Some(McpAccess::RW));
        assert_eq!(
            Ok(digest),
            exec_profile_digest_ext(&second, p.spec(), &default_content(ExecClass::Cli))
        );
        assert_eq!(p.digest(), digest);
        assert_eq!(default_content(ExecClass::Shell), ExecAgentContent::default());

        // At start: only the first one, with the next free handle.
        let changes = book.default_agent_changes();
        assert_eq!(changes.len(), 1);
        let (id, c) = &changes[0];
        assert_eq!(*id, first);
        let w = write(book.plan(c, &|_| false).unwrap());
        assert!(bridge_storage::check_event_detail(
            w.note.event,
            w.note.detail.as_deref()
        ));
        assert!(!w.note.detail.as_deref().unwrap().contains("claude2"));
        book.apply(w);
        let agent = |id: &str| book.registry().get(id).unwrap().agent().clone();
        assert_eq!(agent(&first).handle.as_deref(), Some("claude2"));
        assert_eq!(agent(&second).handle.as_deref(), Some("claude"));
        // The phone's list carries the handle and kind: without them it offers no agent.
        let list = book.phone_list(false);
        let item = list.items.iter().find(|i| i.profile_id == second).unwrap();
        assert_eq!(item.handle.as_deref(), Some("claude"));
        assert_eq!(item.adapter_kind.as_deref(), Some("claude"));
        let json = serde_json::to_string(item).unwrap();
        assert!(json.contains(r#""handle":"claude""#) && json.contains(r#""adapterKind":"claude""#));
        // Nothing left to do; an owner's choice is never touched.
        assert!(book.default_agent_changes().is_empty());
        let seen = book.registry().get(&first).unwrap().digest();
        let kept = ExecAgentRecord {
            handle: None,
            adapter_kind: "claude".into(),
            icon: None,
        };
        let w = write(
            book.plan(&ExecChange::agent(first.clone(), kept, seen), &|_| false)
                .unwrap(),
        );
        book.apply(w);
        assert!(book.default_agent_changes().is_empty());
    }

    /// B9: an icon change merges only the icon into the metadata as it is when planned, so a
    /// handle or kind set in between is kept; the audit has the icon's hash prefix, no path.
    #[test]
    fn an_icon_change_keeps_a_concurrent_agent_change() {
        let (book, id) = book_with(spec());
        let seen = book.registry().get(&id).unwrap().digest();
        let mut book = book;
        // The icon change was prepared first, the handle change lands first.
        let hash = "ab".repeat(32);
        let icon = format!("{}{hash}", bridge_storage::ai_group::ICON_CUSTOM);
        let icon_change = ExecChange::icon(id.clone(), Some(icon.clone()), seen);
        let meta = ExecAgentRecord {
            handle: Some("coder".into()),
            adapter_kind: "codex".into(),
            icon: None,
        };
        let w = write(
            book.plan(&ExecChange::agent(id.clone(), meta, seen), &|_| false)
                .unwrap(),
        );
        book.apply(w);
        let w = write(book.plan(&icon_change, &|_| false).unwrap());
        let detail = w.note.detail.clone().unwrap();
        assert!(
            detail.contains(&format!("icon=custom:{}", &hash[..12])),
            "{detail}"
        );
        assert!(!detail.contains(&hash), "{detail}");
        assert!(!detail.contains("coder"), "{detail}");
        assert!(bridge_storage::check_event_detail(w.note.event, Some(&detail)), "{detail}");
        book.apply(w);
        let p = book.registry().get(&id).unwrap();
        assert_eq!(p.agent().handle.as_deref(), Some("coder"));
        assert_eq!(p.agent().adapter_kind, "codex");
        assert_eq!(p.agent().icon.as_deref(), Some(icon.as_str()));
        assert_eq!(p.digest(), seen);
        // Clearing keeps them too.
        let w = write(
            book.plan(&ExecChange::icon(id.clone(), None, seen), &|_| false)
                .unwrap(),
        );
        assert!(w.note.detail.as_deref().unwrap().ends_with("icon=none"));
        book.apply(w);
        let p = book.registry().get(&id).unwrap();
        assert_eq!(p.agent().handle.as_deref(), Some("coder"));
        assert_eq!(p.agent().icon, None);
        // A stale digest is refused.
        assert_eq!(
            book.plan(&ExecChange::icon(id.clone(), None, [9; 32]), &|_| false)
                .err(),
            Some(ChangeError::NotFound)
        );
        assert_eq!(audit_icon(Some("preset:3")), "preset:3");
        assert_eq!(audit_icon(Some(r"C:\x.png")), "other");
    }
}
