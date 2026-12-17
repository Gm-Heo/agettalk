//! The MCP registration commands themselves, apart from the [`crate::bridge::BridgeHandle`]:
//! everything they use comes in as a [`McpRegEnv`] (store, token issuer, folders, build gates)
//! and a [`World`] (the agents, the running lanes, the emergency lock), so the tests drive them
//! with a fake home folder and a fake store.
//!
//! # The gates of a write (design §9.2, SEC-REG-01..08)
//! `mcpApply` writes only when **all** hold, checked in this order, each answered by
//! `mcpManual{reason}` with the guide (nothing written) when it does not:
//! 0. The CLI does not get the server per lane ([`lane_config`]): `laneConfig` otherwise, with
//!    the guide to remove an old entry. Removing and restoring stay as they are.
//! 1. `cli_reg_auto_apply` is in effect (its build constant, the owner's toggle, and
//!    `mcp_server`'s): `featureNotBuilt` / `featureOff`. Built in since 2026-12-10; the owner's
//!    toggle is off by default.
//! 2. Not during the emergency lock (`configLocked`, an error code).
//! 3. The profile is approved (`profileNotApproved`) and its files are the approved ones
//!    (`profileChanged`); the CLI can refer to a variable (`manualOnly`: a known version below
//!    every compatibility row). **Not gates any more** (owner decision 2026-12-10): an unknown
//!    version (the CLI's current form is assumed) and a version the owner did not verify; both
//!    are answered as a warning (`reason: versionUnknown|notVerified` with `autoApply: true`).
//! 4. No lane of that CLI runs (`laneRunning`).
//! 5. The file can be used (`fileRefused`, `fileCorrupt`, `unsupported`), it is the one the
//!    owner reviewed (`changedSinceReview`), and an `agettalk` entry in it is the Bridge's own
//!    (`collision`).
//! 6. The typed word matches the reviewed plan (else the preview again, nothing written).
//! 7. A backup was written (`backupFailed`).
//!
//! Then: the file is checked again right before the write, written whole and atomically, read
//! back and compared, and only then recorded in the store (with the audit entry). If the store
//! refuses, the file is put back.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bridge_admin::proto::{
    Bounded, CLI_VERIFIED_WORD, CliVerifiedRemove, CliVerifiedSaved, CliVerifiedSet, Command,
    CommandResult, ConfigDone, ConfigSave, ConfigSaved, ConfirmText, DisplayName, ErrorCode,
    ExecConfirm, ExecProfileId, ExecProfileRef, MCP_AGENTS_MAX, MCP_APPLY_WORD, MCP_DEFAULT_PORT,
    MCP_FEATURE_WORD, MCP_GUIDE_STEPS_MAX, MCP_RESTORE_WORD, MCP_STATIC_TOKEN_WORD, MCP_TEXT_MAX,
    MCP_VERIFIED_MAX, McpAdapter, McpAgentView, McpApply, McpBackupId, McpChange, McpConnection,
    McpDetectSource, McpDetectedView, McpFeature, McpFeatureSaved, McpFeatureSet, McpFeatureView,
    McpGuide, McpGuideStep, McpLine, McpManualView, McpPlan, McpPortSaved, McpPortSet,
    McpPreviewView, McpReason, McpRefusedView, McpRestore, McpReviewAction, McpReviewView,
    McpStaticTokenIssue, McpStaticTokenIssued, McpStatusView, McpText, McpVerifiedView,
    McpVersionText, McpWritten, NotStarted, NotStartedReason, OkResult, SafeU64,
};
use bridge_rooms::exec_profile::ExecProfileSpec;
use bridge_rooms::features::{Feature, OwnerToggles};
use bridge_rooms::mcp_reg::{
    self as reg, AdapterId, AuthMode, DEFAULT_TOKEN_VAR, DetectSource, DetectedVersion,
    Fingerprint, ManualGuide, RegError, RemoveOutcome, ServerEntry, VerifiedVersion, Version,
    content_hash, scan,
};
use bridge_security::rng::sha256;
use bridge_storage::orchestration::{
    CliVerifiedVersionRecord, McpRegMode, McpRegistrationRecord, PHONE_ATTACH_OFF, VersionSource,
};

use super::detect;
use super::files::{self, Backups, FileRefusal, WriteError};
use super::store::{
    McpAudit, McpAuditEvent, McpRegSnapshot, McpRegStore, Saved, StaticTokenIssuer, StoreError,
};
use crate::admin::config::{sha_bytes, sha_text};
use crate::admin::map::{error, internal};

/// What the commands use besides the daemon's state. Built by `bridge.rs`.
#[derive(Clone)]
pub(crate) struct McpRegEnv {
    pub(crate) store: Arc<dyn McpRegStore>,
    pub(crate) tokens: Arc<dyn StaticTokenIssuer>,
    /// The data directory: backups go to `<data_dir>/mcp-backups/`.
    pub(crate) data_dir: PathBuf,
    /// The owner's home folder (`USERPROFILE`, `HOME`): the CLIs' config files are below it.
    /// `None`: not known, so nothing is read or written (`fileRefused`, the guide only).
    pub(crate) home: Option<PathBuf>,
    /// The build gates: `bridge_rooms::features::build_enabled` (a test passes its own).
    pub(crate) build: fn(Feature) -> bool,
    /// The CLIs whose lanes get the server on their own command line ([`lane_config`]; a test
    /// passes its own): nothing is written to their config file any more.
    pub(crate) lane_config: fn(AdapterId) -> bool,
}

/// Lanes of this CLI get the `agettalk` server at their launch, for that process only
/// (`rooms::ai::mcp_cred`, 2026-12-11: Claude Code and Codex on the command line, Gemini CLI
/// through a project settings file in the lane's room folder). An entry in its user config is
/// not needed, and is harmful: every other session of the CLI on this PC (the owner's own
/// included) tries the endpoint without a token and gets HTTP 401. So `mcpApply` writes nothing
/// for it (`laneConfig`), and the status and the guide offer the removal of an old entry.
pub(crate) fn lane_config(adapter: AdapterId) -> bool {
    crate::rooms::ai::mcp_cred::LaneCli::of_kind(adapter.as_str()).is_some()
}

/// The home folder of this account, as the CLIs find it. Never a guess: `None` if unset.
pub(crate) fn default_home() -> Option<PathBuf> {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

/// One agent (an execution profile that is not disabled).
#[derive(Debug, Clone)]
pub(crate) struct Agent {
    pub(crate) id: String,
    pub(crate) name: String,
    /// `None`: its kind has no registration adapter (`generic`).
    pub(crate) adapter: Option<AdapterId>,
    pub(crate) approved: bool,
    pub(crate) spec: ExecProfileSpec,
}

/// The emergency lock and the CLIs with a running lane, as they are at one moment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Live {
    pub(crate) locked: bool,
    pub(crate) running: BTreeSet<AdapterId>,
}

/// Reads [`Live`] again from the daemon (blocking; a short lock). `None`: it can't be told (the
/// rooms' state is poisoned), which refuses the write.
pub(crate) type LiveProbe = Arc<dyn Fn() -> Option<Live> + Send + Sync>;

/// The daemon's state the commands look at, taken at once before they run.
#[derive(Clone, Default)]
pub(crate) struct World {
    pub(crate) agents: Vec<Agent>,
    /// Profiles with a running lane (validating, starting, awaiting ready, active).
    pub(crate) running: BTreeSet<String>,
    pub(crate) locked: bool,
    /// The lock and the lanes read again right before a config file is replaced and before a
    /// token is recorded ([`World::live_now`]): detection and the owner's review take time, and
    /// a lock set or a lane started meanwhile must still stop the write. `None`: the snapshot
    /// above stands (tests).
    pub(crate) live: Option<LiveProbe>,
}

impl std::fmt::Debug for World {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("World")
            .field("agents", &self.agents)
            .field("running", &self.running)
            .field("locked", &self.locked)
            .field("live", &self.live.is_some())
            .finish()
    }
}

impl World {
    fn agent(&self, id: &str) -> Option<&Agent> {
        self.agents.iter().find(|a| a.id == id)
    }

    /// A lane of this CLI runs (any agent of the adapter: they share the config file).
    fn lane_running(&self, adapter: AdapterId) -> bool {
        self.agents
            .iter()
            .any(|a| a.adapter == Some(adapter) && self.running.contains(&a.id))
    }

    /// The lock and the running CLIs now: from the probe, else from the snapshot.
    fn live_now(&self) -> Option<Live> {
        match &self.live {
            Some(probe) => probe(),
            None => Some(Live {
                locked: self.locked,
                running: self
                    .agents
                    .iter()
                    .filter(|a| self.running.contains(&a.id))
                    .filter_map(|a| a.adapter)
                    .collect(),
            }),
        }
    }

    /// Right before a write: `lock_stops` (an apply, a token) and the lock is set now, or a lane
    /// of `adapter` runs now (`None`: no file is written), or neither can be told.
    fn stopped_now(&self, adapter: Option<AdapterId>, lock_stops: bool) -> Option<Stop> {
        let Some(now) = self.live_now() else {
            return Some(Stop::Internal);
        };
        if lock_stops && now.locked {
            return Some(Stop::Locked);
        }
        adapter
            .filter(|a| now.running.contains(a))
            .map(|_| Stop::Manual(McpReason::LaneRunning))
    }
}

/// Why a write stopped right before it happened. Nothing was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    /// `mcpManual{reason}` with the guide.
    Manual(McpReason),
    /// The emergency lock was set meanwhile: `configLocked`.
    Locked,
    /// The daemon's state could not be read: `internal`.
    Internal,
}

impl From<McpReason> for Stop {
    fn from(r: McpReason) -> Self {
        Stop::Manual(r)
    }
}

// ------------------------------------------------------------------ conversions

pub(crate) fn adapter_of_kind(kind: &str) -> Option<AdapterId> {
    match kind {
        "claude" => Some(AdapterId::Claude),
        "codex" => Some(AdapterId::Codex),
        "gemini" => Some(AdapterId::Gemini),
        _ => None,
    }
}

fn wire_adapter(a: AdapterId) -> McpAdapter {
    match a {
        AdapterId::Claude => McpAdapter::Claude,
        AdapterId::Codex => McpAdapter::Codex,
        AdapterId::Gemini => McpAdapter::Gemini,
    }
}

fn adapter_of(a: McpAdapter) -> AdapterId {
    match a {
        McpAdapter::Claude => AdapterId::Claude,
        McpAdapter::Codex => AdapterId::Codex,
        McpAdapter::Gemini => AdapterId::Gemini,
    }
}

/// `None`: the owner switch "휴대폰 첨부" ([`McpFeature::PhoneAttach`]), not a build feature.
fn feature_of(f: McpFeature) -> Option<Feature> {
    Some(match f {
        McpFeature::McpServer => Feature::McpServer,
        McpFeature::McpRead => Feature::McpRead,
        McpFeature::McpPost => Feature::McpPost,
        McpFeature::Delegation => Feature::Delegation,
        McpFeature::McpScheduleDraft => Feature::McpScheduleDraft,
        McpFeature::Scheduler => Feature::Scheduler,
        McpFeature::SchedulerMonitor => Feature::SchedulerMonitor,
        McpFeature::McpApprovalRequest => Feature::McpApprovalRequest,
        McpFeature::StandingApprovals => Feature::StandingApprovals,
        McpFeature::CliRegAutoApply => Feature::CliRegAutoApply,
        McpFeature::McpBrowser => Feature::McpBrowser,
        McpFeature::BrowserCredentials => Feature::BrowserCredentials,
        McpFeature::BrowserLiveView => Feature::BrowserLiveView,
        McpFeature::BrowserRemoteControl => Feature::BrowserRemoteControl,
        McpFeature::McpDesktop => Feature::McpDesktop,
        McpFeature::DesktopLiveView => Feature::DesktopLiveView,
        McpFeature::PhoneAttach => return None,
    })
}

/// The owner switch "휴대폰 첨부" (design `attachments.md` §12 item 1): on unless
/// [`PHONE_ATTACH_OFF`] is stored.
fn phone_attach_on(snap: &McpRegSnapshot) -> bool {
    snap.features
        .as_ref()
        .is_none_or(bridge_storage::orchestration::AiFeatures::phone_attach_on)
}

/// `mcpFeatureSet` of [`McpFeature::PhoneAttach`]: no confirm word either way (the owner's
/// default is on); turning it on again is refused during the lock like every loosening.
async fn phone_attach_set(env: &McpRegEnv, world: &World, s: &McpFeatureSet) -> CommandResult {
    if s.on && world.locked {
        return error(ErrorCode::ConfigLocked);
    }
    let Ok(snap) = env.store.snapshot().await else {
        return internal();
    };
    let revision = features_revision(&snap);
    if s.expected_revision.get() != revision {
        return error(ErrorCode::ItemNotFound);
    }
    let mut on: BTreeMap<String, bool> = snap
        .features
        .as_ref()
        .map(|f| {
            f.owner_toggles
                .iter()
                .filter(|(_, v)| **v)
                .map(|(k, _)| (k.clone(), true))
                .collect()
        })
        .unwrap_or_default();
    if s.on {
        on.remove(PHONE_ATTACH_OFF);
    } else {
        on.insert(PHONE_ATTACH_OFF.to_owned(), true);
    }
    let audit = McpAudit {
        event: McpAuditEvent::FeatureChanged,
        detail: format!("feature=phone_attach on={}", u8::from(s.on)),
    };
    match env.store.features_set(revision, on, audit).await {
        Ok(Saved { value, behind }) => saved(
            behind,
            ConfigDone::McpFeatureSaved(McpFeatureSaved {
                feature: s.feature,
                on: s.on,
                revision: SafeU64::saturating(value),
            }),
        ),
        Err(e) => store_error(e),
    }
}

fn wire_feature(f: Feature) -> McpFeature {
    match f {
        Feature::McpServer => McpFeature::McpServer,
        Feature::McpRead => McpFeature::McpRead,
        Feature::McpPost => McpFeature::McpPost,
        Feature::Delegation => McpFeature::Delegation,
        Feature::McpScheduleDraft => McpFeature::McpScheduleDraft,
        Feature::Scheduler => McpFeature::Scheduler,
        Feature::SchedulerMonitor => McpFeature::SchedulerMonitor,
        Feature::McpApprovalRequest => McpFeature::McpApprovalRequest,
        Feature::StandingApprovals => McpFeature::StandingApprovals,
        Feature::CliRegAutoApply => McpFeature::CliRegAutoApply,
        Feature::McpBrowser => McpFeature::McpBrowser,
        Feature::BrowserCredentials => McpFeature::BrowserCredentials,
        Feature::BrowserLiveView => McpFeature::BrowserLiveView,
        Feature::BrowserRemoteControl => McpFeature::BrowserRemoteControl,
        Feature::McpDesktop => McpFeature::McpDesktop,
        Feature::DesktopLiveView => McpFeature::DesktopLiveView,
    }
}

fn wire_source(s: DetectSource) -> McpDetectSource {
    match s {
        DetectSource::PackageJson => McpDetectSource::PackageJson,
        DetectSource::VersionInfo => McpDetectSource::VersionInfo,
        DetectSource::FolderName => McpDetectSource::FolderName,
    }
}

fn stored_source(s: DetectSource) -> VersionSource {
    match s {
        DetectSource::PackageJson => VersionSource::PackageJson,
        DetectSource::VersionInfo => VersionSource::VersionInfo,
        DetectSource::FolderName => VersionSource::FolderName,
    }
}

fn wire_change(c: scan::Change) -> McpChange {
    match c {
        scan::Change::Added => McpChange::Added,
        scan::Change::Replaced => McpChange::Replaced,
        scan::Change::Unchanged => McpChange::Unchanged,
    }
}

/// Every refusal of the pure logic, as the reason shown with the guide.
fn reason_of(e: RegError) -> McpReason {
    match e {
        RegError::TooLarge => McpReason::FileRefused,
        RegError::TooDeep | RegError::Corrupt => McpReason::FileCorrupt,
        RegError::Unsupported | RegError::Invalid => McpReason::Unsupported,
        RegError::Changed => McpReason::ChangedSinceReview,
        RegError::Collision => McpReason::Collision,
        RegError::ManualOnly => McpReason::ManualOnly,
        RegError::VerifyFailed => McpReason::VerifyFailed,
    }
}

/// One display line: control characters become spaces, at most 256 bytes.
fn line(s: &str) -> Option<McpLine> {
    let mut out: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    cut(&mut out, 256);
    McpLine::new(out).ok()
}

/// Display text: `\r\n` becomes `\n`, other control characters spaces, at most 4 KiB.
fn text(s: &str) -> McpText {
    let mut out: String = s
        .replace("\r\n", "\n")
        .chars()
        .map(|c| if c.is_control() && c != '\n' { ' ' } else { c })
        .collect();
    cut(&mut out, MCP_TEXT_MAX);
    McpText::new(out).unwrap_or_else(|_| McpText::new(String::new()).expect("empty text"))
}

fn cut(s: &mut String, max: usize) {
    if s.len() > max {
        let mut at = max;
        while !s.is_char_boundary(at) {
            at -= 1;
        }
        s.truncate(at);
    }
}

fn wire_guide(g: &ManualGuide) -> Option<McpGuide> {
    let steps = g
        .steps
        .iter()
        .take(MCP_GUIDE_STEPS_MAX)
        .map(|s| {
            Some(McpGuideStep {
                title: line(&s.title)?,
                snippet: text(&s.snippet),
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Some(McpGuide {
        adapter: wire_adapter(g.adapter),
        label: line(&format!("UNVERIFIED: {}", g.label))?,
        steps: Bounded::new(steps).ok()?,
    })
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// A review digest over length-prefixed parts: what the owner saw, nothing else.
fn digest(parts: &[&[u8]]) -> [u8; 32] {
    let mut v = Vec::new();
    for p in parts {
        v.extend_from_slice(&(p.len() as u64).to_be_bytes());
        v.extend_from_slice(p);
    }
    sha256(&v)
}

fn confirmed(c: &Option<ExecConfirm>, word: &str, review: &[u8; 32]) -> bool {
    c.as_ref()
        .is_some_and(|c| c.word.as_str() == word && sha_text(review).is_some_and(|r| r == c.review))
}

fn hash_text(h: &[u8; 32]) -> String {
    sha_text(h).map_or_else(String::new, |s| s.as_str().to_owned())
}

fn ok(r: OkResult) -> CommandResult {
    CommandResult::Ok(r)
}

fn saved(behind: bool, change: ConfigDone) -> CommandResult {
    let save = if behind {
        ConfigSave::SavedRollbackProtectionBehind
    } else {
        ConfigSave::Saved
    };
    ok(OkResult::ConfigSaved(ConfigSaved { change, save }))
}

pub(crate) fn store_error(e: StoreError) -> CommandResult {
    match e {
        StoreError::Conflict | StoreError::NotFound => error(ErrorCode::ItemNotFound),
        StoreError::AlreadyExists => error(ErrorCode::AlreadyExists),
        StoreError::TooMany => error(ErrorCode::TooMany),
        StoreError::NotSaved => error(ErrorCode::ConfigNotSaved),
        StoreError::SaveUnknown => error(ErrorCode::ConfigSaveUnknown),
        StoreError::ShuttingDown => error(ErrorCode::ShuttingDown),
        StoreError::Busy => CommandResult::NotStarted(NotStarted {
            reason: NotStartedReason::TooManyOperations,
        }),
        StoreError::Internal => internal(),
    }
}

/// A store error after the file was written: was the write surely not kept?
fn surely_not_saved(e: StoreError) -> bool {
    !matches!(e, StoreError::SaveUnknown | StoreError::Internal)
}

fn profile_id(id: &str) -> Option<ExecProfileId> {
    ExecProfileId::new(id.to_owned()).ok()
}

// ------------------------------------------------------------------ features, port, verified

fn toggles(snap: &McpRegSnapshot) -> OwnerToggles {
    let mut t = OwnerToggles::new();
    if let Some(f) = &snap.features {
        for feature in Feature::ALL {
            t.set(feature, f.is_on(feature.as_str()));
        }
    }
    t
}

fn features_revision(snap: &McpRegSnapshot) -> u64 {
    snap.features.as_ref().map_or(0, |f| f.revision)
}

/// `feature` and every feature it needs, itself first (bounded: the chain is acyclic).
fn chain(feature: Feature) -> Vec<Feature> {
    let mut out = vec![feature];
    while let Some(next) = out.last().and_then(|f| f.requires()) {
        if out.contains(&next) || out.len() > Feature::ALL.len() {
            break;
        }
        out.push(next);
    }
    out
}

/// Why `feature` is not in effect: a build constant first, then an owner toggle. `None`: it is.
fn feature_gate(
    feature: Feature,
    t: &OwnerToggles,
    build: fn(Feature) -> bool,
) -> Option<McpReason> {
    let chain = chain(feature);
    if chain.iter().any(|f| !build(*f)) {
        return Some(McpReason::FeatureNotBuilt);
    }
    if chain.iter().any(|f| !t.is_on(*f)) {
        return Some(McpReason::FeatureOff);
    }
    None
}

fn port_of(snap: &McpRegSnapshot) -> (u16, bool, u64) {
    match &snap.mcp {
        Some(m) => (m.port, true, m.revision),
        None => (MCP_DEFAULT_PORT, false, 0),
    }
}

fn url_of(port: u16) -> String {
    format!("http://127.0.0.1:{port}/mcp")
}

fn verified_list(snap: &McpRegSnapshot) -> Vec<VerifiedVersion> {
    snap.verified
        .iter()
        .filter_map(|r| {
            Some(VerifiedVersion {
                adapter: adapter_of_kind(&r.adapter)?,
                version: Version::parse(&r.version)?,
            })
        })
        .collect()
}

/// A revision for the verified list, which the store keeps as rows without one: the first 48
/// bits of a digest of the sorted `<adapter>@<version>` names (0 for an empty list). Equal
/// lists have equal revisions, so a stale screen is told apart from the list it showed.
fn list_revision<'a>(names: impl Iterator<Item = (&'a str, &'a str)>) -> u64 {
    let mut all: Vec<String> = names.map(|(a, v)| format!("{a}@{v}")).collect();
    if all.is_empty() {
        return 0;
    }
    all.sort();
    let d = sha256(all.join("\n").as_bytes());
    u64::from_be_bytes([0, 0, d[0], d[1], d[2], d[3], d[4], d[5]]).max(1)
}

fn verified_revision(snap: &McpRegSnapshot) -> u64 {
    list_revision(
        snap.verified
            .iter()
            .map(|r| (r.adapter.as_str(), r.version.as_str())),
    )
}

// ------------------------------------------------------------------ targets and connections

/// The adapter's config file relative to home (`.claude.json`, `.codex/config.toml`).
fn target_rel(adapter: AdapterId) -> Option<PathBuf> {
    reg::adapter(adapter)
        .target_files(Path::new(""))
        .into_iter()
        .next()
        .map(|t| t.path)
}

/// `~/.claude.json`: the home folder is never named.
fn target_label(adapter: AdapterId) -> String {
    let rel = target_rel(adapter).unwrap_or_default();
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    format!("~/{}", parts.join("/"))
}

fn target_path(env: &McpRegEnv, adapter: AdapterId) -> Option<(PathBuf, PathBuf)> {
    let home = env.home.clone()?;
    let path = home.join(target_rel(adapter)?);
    Some((home, path))
}

type Current = Result<Option<Vec<u8>>, FileRefusal>;

fn read_current(env: &McpRegEnv, adapter: AdapterId) -> Current {
    match target_path(env, adapter) {
        Some((home, path)) => files::read_target(&home, &path),
        None => Err(FileRefusal::NotFile),
    }
}

/// The entry the Bridge would write: the endpoint and the token's variable.
fn env_entry(port: u16) -> ServerEntry {
    ServerEntry::new(
        &url_of(port),
        AuthMode::EnvRef {
            var_name: DEFAULT_TOKEN_VAR.to_owned(),
        },
    )
}

fn recorded(snap: &McpRegSnapshot, id: &str) -> Option<McpRegistrationRecord> {
    snap.registrations
        .iter()
        .find(|r| r.agent_profile_id == id)
        .cloned()
}

/// How the CLI's file shows the connection now (read only). `token_live`: the agent's static
/// token works now ([`StaticTokenIssuer::is_live`]); a stored hash without it is expired.
fn connection(
    adapter: AdapterId,
    current: &Current,
    record: Option<&McpRegistrationRecord>,
    token_live: bool,
) -> McpConnection {
    if record.is_some_and(|r| r.static_token_hash.is_some()) {
        return if token_live {
            McpConnection::StaticRo
        } else {
            McpConnection::StaticExpired
        };
    }
    let bytes = match current {
        Err(_) => return McpConnection::Unknown,
        Ok(None) => return McpConnection::None,
        Ok(Some(b)) => b,
    };
    let a = reg::adapter(adapter);
    let ours = record
        .filter(|r| r.mode == McpRegMode::Auto)
        .map(|r| Fingerprint(r.fingerprint));
    match a.remove_owned(bytes, &ours.unwrap_or(Fingerprint([0; 32]))) {
        Ok(RemoveOutcome::Absent) => McpConnection::None,
        Ok(RemoveOutcome::Removed { .. }) if ours.is_some() => McpConnection::Auto,
        Ok(_) => McpConnection::Manual,
        Err(_) => McpConnection::Unknown,
    }
}

/// Whether the `agettalk` entry in `bytes` may be replaced: there is none, it is exactly the
/// wanted one, or it is the one the Bridge recorded as written. Anything else is someone's.
fn replaceable(
    adapter: AdapterId,
    bytes: Option<&[u8]>,
    record: Option<&McpRegistrationRecord>,
    wanted: Fingerprint,
) -> Result<bool, RegError> {
    let Some(bytes) = bytes else { return Ok(true) };
    let a = reg::adapter(adapter);
    match a.remove_owned(bytes, &wanted)? {
        RemoveOutcome::Absent | RemoveOutcome::Removed { .. } => Ok(true),
        RemoveOutcome::Foreign => match record.filter(|r| r.mode == McpRegMode::Auto) {
            Some(r) => Ok(matches!(
                a.remove_owned(bytes, &Fingerprint(r.fingerprint))?,
                RemoveOutcome::Removed { .. }
            )),
            None => Ok(false),
        },
    }
}

// ------------------------------------------------------------------ status

async fn status(env: &McpRegEnv, world: &World) -> CommandResult {
    let Ok(snap) = env.store.snapshot().await else {
        return internal();
    };
    let t = toggles(&snap);
    let mut features: Vec<McpFeatureView> = Feature::ALL
        .iter()
        .map(|&f| McpFeatureView {
            feature: wire_feature(f),
            built: (env.build)(f),
            owner_on: t.is_on(f),
            effective: feature_gate(f, &t, env.build).is_none(),
        })
        .collect();
    let attach = phone_attach_on(&snap);
    features.push(McpFeatureView {
        feature: McpFeature::PhoneAttach,
        built: true,
        owner_on: attach,
        effective: attach,
    });
    let (port, port_saved, settings_revision) = port_of(&snap);
    let list = verified_list(&snap);
    let verified: Vec<McpVerifiedView> = list
        .iter()
        .filter_map(|v| {
            Some(McpVerifiedView {
                adapter: wire_adapter(v.adapter),
                version: McpVersionText::new(v.version.to_string()).ok()?,
            })
        })
        .take(MCP_VERIFIED_MAX)
        .collect();
    // Each CLI's file once.
    let mut by_adapter: BTreeMap<AdapterId, Current> = BTreeMap::new();
    let mut agents = Vec::new();
    let mut omitted = 0u32;
    for a in &world.agents {
        let Some(adapter) = a.adapter else { continue };
        let current = by_adapter
            .entry(adapter)
            .or_insert_with(|| read_current(env, adapter));
        let record = recorded(&snap, &a.id);
        let token_live = env.tokens.is_live(&a.id);
        let view = (|| -> Option<McpAgentView> {
            let version = record
                .as_ref()
                .and_then(|r| r.detected_version.as_deref())
                .and_then(Version::parse);
            Some(McpAgentView {
                profile_id: profile_id(&a.id)?,
                name: DisplayName::new(a.name.clone()).ok()?,
                adapter: wire_adapter(adapter),
                connection: connection(adapter, current, record.as_ref(), token_live),
                detected_version: match &version {
                    None => None,
                    Some(v) => Some(McpVersionText::new(v.to_string()).ok()?),
                },
                verified: version
                    .as_ref()
                    .is_some_and(|v| list.iter().any(|o| o.adapter == adapter && o.version == *v)),
                // Only a token that works: an expired one may be issued again.
                static_token: token_live
                    && record
                        .as_ref()
                        .is_some_and(|r| r.static_token_hash.is_some()),
                lane_running: world.lane_running(adapter),
                lane_config: (env.lane_config)(adapter),
                target_file: line(&target_label(adapter))?,
            })
        })();
        match view {
            Some(v) if agents.len() < MCP_AGENTS_MAX => agents.push(v),
            _ => omitted = omitted.saturating_add(1),
        }
    }
    let view = (|| -> Option<McpStatusView> {
        Some(McpStatusView {
            features: Bounded::new(features).ok()?,
            features_revision: SafeU64::new(features_revision(&snap)).ok()?,
            port,
            port_saved,
            settings_revision: SafeU64::new(settings_revision).ok()?,
            verified: Bounded::new(verified).ok()?,
            verified_revision: SafeU64::new(verified_revision(&snap)).ok()?,
            agents: Bounded::new(agents).ok()?,
            omitted,
        })
    })();
    view.map_or_else(internal, |v| ok(OkResult::McpStatus(v)))
}

// ------------------------------------------------------------------ feature, port, verified

fn review(
    action: McpReviewAction,
    profile: Option<&str>,
    detail: &str,
    word: &str,
    digest: &[u8; 32],
) -> CommandResult {
    let view = (|| -> Option<McpReviewView> {
        Some(McpReviewView {
            action,
            profile_id: match profile {
                None => None,
                Some(p) => Some(profile_id(p)?),
            },
            detail: text(detail),
            word: ConfirmText::new(word).ok()?,
            review: sha_text(digest)?,
        })
    })();
    view.map_or_else(internal, |v| ok(OkResult::McpReview(v)))
}

fn refused(reason: McpReason) -> CommandResult {
    ok(OkResult::McpRefused(McpRefusedView { reason }))
}

async fn feature_set(env: &McpRegEnv, world: &World, s: &McpFeatureSet) -> CommandResult {
    let Some(feature) = feature_of(s.feature) else {
        return phone_attach_set(env, world, s).await;
    };
    if s.on && !(env.build)(feature) {
        return refused(McpReason::FeatureNotBuilt);
    }
    if s.on && world.locked {
        return error(ErrorCode::ConfigLocked);
    }
    let Ok(snap) = env.store.snapshot().await else {
        return internal();
    };
    let revision = features_revision(&snap);
    if s.expected_revision.get() != revision {
        return error(ErrorCode::ItemNotFound);
    }
    if s.on {
        let d = digest(&[
            b"mcpFeatureSet",
            feature.as_str().as_bytes(),
            revision.to_string().as_bytes(),
        ]);
        if !confirmed(&s.confirm, MCP_FEATURE_WORD, &d) {
            let t = toggles(&snap);
            let needs: Vec<String> = chain(feature)
                .into_iter()
                .skip(1)
                .map(|f| {
                    let state = if t.is_on(f) { "on" } else { "off" };
                    format!("{} ({state})", f.as_str())
                })
                .collect();
            let mut detail = format!("feature: {}", feature.as_str());
            if !needs.is_empty() {
                detail.push_str(&format!("\nneeds: {}", needs.join(", ")));
            }
            return review(
                McpReviewAction::FeatureOn,
                None,
                &detail,
                MCP_FEATURE_WORD,
                &d,
            );
        }
    }
    let mut on: BTreeMap<String, bool> = snap
        .features
        .as_ref()
        .map(|f| {
            f.owner_toggles
                .iter()
                .filter(|(_, v)| **v)
                .map(|(k, _)| (k.clone(), true))
                .collect()
        })
        .unwrap_or_default();
    if s.on {
        on.insert(feature.as_str().to_owned(), true);
    } else {
        on.remove(feature.as_str());
    }
    let audit = McpAudit {
        event: McpAuditEvent::FeatureChanged,
        detail: format!("feature={} on={}", feature.as_str(), u8::from(s.on)),
    };
    match env.store.features_set(revision, on, audit).await {
        Ok(Saved { value, behind }) => saved(
            behind,
            ConfigDone::McpFeatureSaved(McpFeatureSaved {
                feature: s.feature,
                on: s.on,
                revision: SafeU64::saturating(value),
            }),
        ),
        Err(e) => store_error(e),
    }
}

/// The owner switches an agent with the browser needs (owner decision 2026-12-17: turning the
/// browser on for an agent is one action). Never `browser_remote_control`.
pub(crate) const BROWSER_SWITCHES: [Feature; 4] = [
    Feature::McpServer,
    Feature::McpBrowser,
    Feature::BrowserCredentials,
    Feature::BrowserLiveView,
];

/// The owner switches an agent with the desktop VM tools needs (owner decision 2026-12-17: one
/// action, like the browser; the live view and remote control are part of it).
pub(crate) const DESKTOP_SWITCHES: [Feature; 3] =
    [Feature::McpServer, Feature::McpDesktop, Feature::DesktopLiveView];

/// The switches an agent content needs: the browser's and/or the desktop's, each once, in
/// that order.
pub(crate) fn needed_switches(browser: bool, desktop: bool) -> Vec<Feature> {
    let mut out: Vec<Feature> = Vec::new();
    let lists: [(bool, &[Feature]); 2] = [(browser, &BROWSER_SWITCHES), (desktop, &DESKTOP_SWITCHES)];
    for (on, list) in lists {
        for f in list.iter().filter(|_| on) {
            if !out.contains(f) {
                out.push(*f);
            }
        }
    }
    out
}

/// Those of [`BROWSER_SWITCHES`] that are built and off now, in that order, with the switches'
/// revision (what the profile review binds).
#[cfg(test)]
pub(crate) async fn browser_switches_off(
    env: &McpRegEnv,
) -> Result<(u64, Vec<Feature>), StoreError> {
    switches_off(env, &BROWSER_SWITCHES).await
}

/// Those of `wanted` that are built and off now, in that order, with the switches' revision.
pub(crate) async fn switches_off(
    env: &McpRegEnv,
    wanted: &[Feature],
) -> Result<(u64, Vec<Feature>), StoreError> {
    let snap = env.store.snapshot().await?;
    let t = toggles(&snap);
    let off = wanted
        .iter()
        .copied()
        .filter(|f| (env.build)(*f) && !t.is_on(*f))
        .collect();
    Ok((features_revision(&snap), off))
}

/// The digest of [`browser_switches_off`]'s answer that a profile review binds.
pub(crate) fn browser_switches_digest(revision: u64, off: &[Feature]) -> [u8; 32] {
    let mut parts: Vec<&[u8]> = vec![b"browserSwitches"];
    let rev = revision.to_string();
    parts.push(rev.as_bytes());
    parts.extend(off.iter().map(|f| f.as_str().as_bytes()));
    digest(&parts)
}

/// Turn `wanted` on in one write with one audit entry (`feature=… on=1 profile=<id>`), the
/// other switches as stored then. Only switches the owner confirmed are added; a switch changed
/// meanwhile by another write is read again (one retry on a stale revision). The store applies
/// the result to the live gate and the MCP listener (`OpsMcpRegStore::features_set`). Nothing to
/// do: `Ok(false)`.
pub(crate) async fn browser_switches_on(
    env: &McpRegEnv,
    wanted: &[Feature],
    profile_id: &str,
) -> Result<bool, StoreError> {
    if wanted.is_empty() {
        return Ok(false);
    }
    for _ in 0..2 {
        let snap = env.store.snapshot().await?;
        let revision = features_revision(&snap);
        let mut on: BTreeMap<String, bool> = snap
            .features
            .as_ref()
            .map(|f| {
                f.owner_toggles
                    .iter()
                    .filter(|(_, v)| **v)
                    .map(|(k, _)| (k.clone(), true))
                    .collect()
            })
            .unwrap_or_default();
        let missing: Vec<Feature> = wanted
            .iter()
            .copied()
            .filter(|f| (env.build)(*f) && !on.contains_key(f.as_str()))
            .collect();
        if missing.is_empty() {
            return Ok(false);
        }
        let mut detail = String::new();
        for f in &missing {
            on.insert(f.as_str().to_owned(), true);
            detail.push_str(&format!("feature={} ", f.as_str()));
        }
        detail.push_str(&format!("on=1 profile={profile_id}"));
        let audit = McpAudit {
            event: McpAuditEvent::FeatureChanged,
            detail,
        };
        match env.store.features_set(revision, on, audit).await {
            Ok(_) => return Ok(true),
            Err(StoreError::Conflict) => continue,
            Err(e) => return Err(e),
        }
    }
    Err(StoreError::Conflict)
}

/// The lowest port the endpoint may use (as the network settings).
const MIN_PORT: u16 = 1024;

async fn port_set(env: &McpRegEnv, world: &World, s: &McpPortSet) -> CommandResult {
    if s.port < MIN_PORT {
        return error(ErrorCode::InvalidSetting);
    }
    if world.locked {
        return error(ErrorCode::ConfigLocked);
    }
    let Ok(snap) = env.store.snapshot().await else {
        return internal();
    };
    let (_, _, revision) = port_of(&snap);
    if s.expected_revision.get() != revision {
        return error(ErrorCode::ItemNotFound);
    }
    let audit = McpAudit {
        event: McpAuditEvent::SettingsChanged,
        detail: format!("port={}", s.port),
    };
    match env.store.mcp_port_set(revision, s.port, audit).await {
        Ok(Saved { value, behind }) => saved(
            behind,
            ConfigDone::McpPortSaved(McpPortSaved {
                port: s.port,
                revision: SafeU64::saturating(value),
            }),
        ),
        Err(e) => store_error(e),
    }
}

async fn verified_set(env: &McpRegEnv, world: &World, s: &CliVerifiedSet) -> CommandResult {
    let adapter = adapter_of(s.adapter);
    let Some(version) = Version::parse(s.version.as_str()) else {
        return error(ErrorCode::InvalidSetting);
    };
    // The canonical text (build metadata dropped), which is also what the audit can hold.
    let canonical = version.to_string();
    let Ok(wire_version) = McpVersionText::new(canonical.clone()) else {
        return error(ErrorCode::InvalidSetting);
    };
    if world.locked {
        return error(ErrorCode::ConfigLocked);
    }
    let Ok(snap) = env.store.snapshot().await else {
        return internal();
    };
    let revision = verified_revision(&snap);
    if s.expected_revision.get() != revision {
        return error(ErrorCode::ItemNotFound);
    }
    if verified_list(&snap)
        .iter()
        .any(|v| v.adapter == adapter && v.version == version)
    {
        return error(ErrorCode::AlreadyExists);
    }
    if snap.verified.len() >= MCP_VERIFIED_MAX {
        return error(ErrorCode::TooMany);
    }
    let d = digest(&[
        b"cliVerifiedSet",
        adapter.as_str().as_bytes(),
        canonical.as_bytes(),
        revision.to_string().as_bytes(),
    ]);
    if !confirmed(&s.confirm, CLI_VERIFIED_WORD, &d) {
        let detail = format!(
            "{} {canonical}\nMark it only after the real checklist on this PC: the Bridge then \
             may edit this CLI's config file (when the feature is on).",
            adapter.as_str()
        );
        return review(
            McpReviewAction::CliVerified,
            None,
            &detail,
            CLI_VERIFIED_WORD,
            &d,
        );
    }
    let record = CliVerifiedVersionRecord {
        adapter: adapter.as_str().to_owned(),
        version: canonical.clone(),
        marked_at_ms: now_ms(),
    };
    let audit = McpAudit {
        event: McpAuditEvent::CliVerifiedChanged,
        detail: format!("adapter={} version={canonical} on=1", adapter.as_str()),
    };
    let after = list_revision(
        snap.verified
            .iter()
            .map(|r| (r.adapter.as_str(), r.version.as_str()))
            .chain(std::iter::once((adapter.as_str(), canonical.as_str()))),
    );
    match env.store.verified_add(record, audit).await {
        Ok(Saved { behind, .. }) => saved(
            behind,
            ConfigDone::CliVerifiedSaved(CliVerifiedSaved {
                adapter: s.adapter,
                version: wire_version,
                revision: SafeU64::saturating(after),
            }),
        ),
        Err(e) => store_error(e),
    }
}

async fn verified_remove(env: &McpRegEnv, s: &CliVerifiedRemove) -> CommandResult {
    let adapter = adapter_of(s.adapter);
    let wanted = Version::parse(s.version.as_str());
    let Ok(snap) = env.store.snapshot().await else {
        return internal();
    };
    let revision = verified_revision(&snap);
    if s.expected_revision.get() != revision {
        return error(ErrorCode::ItemNotFound);
    }
    let Some(found) = snap.verified.iter().find(|r| {
        r.adapter == adapter.as_str()
            && (r.version == s.version.as_str()
                || (wanted.is_some() && Version::parse(&r.version) == wanted))
    }) else {
        return error(ErrorCode::ItemNotFound);
    };
    let version = found.version.clone();
    let Ok(wire_version) = McpVersionText::new(version.clone()) else {
        return internal();
    };
    let after = list_revision(
        snap.verified
            .iter()
            .filter(|r| !(r.adapter == adapter.as_str() && r.version == version))
            .map(|r| (r.adapter.as_str(), r.version.as_str())),
    );
    let audit = McpAudit {
        event: McpAuditEvent::CliVerifiedChanged,
        detail: format!("adapter={} version={version} on=0", adapter.as_str()),
    };
    match env
        .store
        .verified_remove(adapter.as_str().to_owned(), version, audit)
        .await
    {
        Ok(Saved { behind, .. }) => saved(
            behind,
            ConfigDone::CliVerifiedRemoved(CliVerifiedSaved {
                adapter: s.adapter,
                version: wire_version,
                revision: SafeU64::saturating(after),
            }),
        ),
        Err(e) => store_error(e),
    }
}

// ------------------------------------------------------------------ detect and plan

/// Static detection on a blocking thread (it hashes the approved executable).
async fn run_detect(adapter: AdapterId, spec: &ExecProfileSpec) -> Result<DetectedVersion, ()> {
    let spec = spec.clone();
    match tokio::task::spawn_blocking(move || detect::detect(adapter, &spec)).await {
        Ok(Ok(d)) => Ok(d),
        _ => Err(()),
    }
}

/// Everything a preview, an apply and a detection share.
struct Prepared {
    id: String,
    adapter: AdapterId,
    snap: McpRegSnapshot,
    record: Option<McpRegistrationRecord>,
    detected: DetectedVersion,
    /// `profileNotApproved` or `profileChanged`.
    profile_reason: Option<McpReason>,
    /// The owner's list holds this version. Shown as a warning only (owner decision 2026-12-10:
    /// an unverified version no longer blocks a write).
    verified: bool,
    desired: ServerEntry,
    wanted: Fingerprint,
    label: String,
    current: Current,
    guide: Option<McpGuide>,
}

impl Prepared {
    /// The first gate that does not hold, in the order of the module docs (the file's own
    /// state and the typed word apart).
    fn gate(&self, env: &McpRegEnv, world: &World) -> Option<McpReason> {
        if (env.lane_config)(self.adapter) {
            return Some(McpReason::LaneConfig);
        }
        let t = toggles(&self.snap);
        feature_gate(Feature::CliRegAutoApply, &t, env.build)
            .or(self.profile_reason)
            .or_else(|| {
                matches!(self.desired.auth, AuthMode::StaticReadOnly)
                    .then_some(McpReason::ManualOnly)
            })
            .or_else(|| {
                self.record
                    .as_ref()
                    .is_some_and(|r| r.static_token_hash.is_some())
                    .then_some(McpReason::ManualOnly)
            })
            .or_else(|| {
                world
                    .lane_running(self.adapter)
                    .then_some(McpReason::LaneRunning)
            })
            .or_else(|| self.current.is_err().then_some(McpReason::FileRefused))
    }

    fn manual(&self, reason: McpReason, written: bool) -> CommandResult {
        manual_answer(&self.id, self.adapter, reason, written, self.guide.clone())
    }

    /// Not a gate: why the version is not one the owner verified (`versionUnknown`,
    /// `notVerified`), shown as a warning next to `autoApply: true`.
    fn warning(&self) -> Option<McpReason> {
        if self.detected.version().is_none() {
            Some(McpReason::VersionUnknown)
        } else if !self.verified {
            Some(McpReason::NotVerified)
        } else {
            None
        }
    }

    fn apply_digest(&self, p: &reg::Preview) -> [u8; 32] {
        let var = match &self.desired.auth {
            AuthMode::EnvRef { var_name } => var_name.as_str(),
            AuthMode::StaticReadOnly => "",
        };
        digest(&[
            b"mcpApply",
            self.id.as_bytes(),
            self.adapter.as_str().as_bytes(),
            self.label.as_bytes(),
            &p.before_hash,
            &p.after_hash,
            &self.wanted.0,
            self.desired.url.as_bytes(),
            var.as_bytes(),
        ])
    }

    /// The plan of this file, or why there is none.
    fn plan(&self) -> Result<(reg::Preview, McpPlan), McpReason> {
        if matches!(self.desired.auth, AuthMode::StaticReadOnly) {
            return Err(McpReason::ManualOnly);
        }
        let bytes = self.current.as_ref().map_err(|_| McpReason::FileRefused)?;
        if !replaceable(
            self.adapter,
            bytes.as_deref(),
            self.record.as_ref(),
            self.wanted,
        )
        .map_err(reason_of)?
        {
            return Err(McpReason::Collision);
        }
        let p = reg::adapter(self.adapter)
            .preview(bytes.as_deref(), &self.desired)
            .map_err(reason_of)?;
        let d = self.apply_digest(&p);
        let plan = (|| -> Option<McpPlan> {
            Some(McpPlan {
                before_hash: sha_text(&p.before_hash)?,
                after_hash: sha_text(&p.after_hash)?,
                change: wire_change(p.change),
                // First, so a long diff cut at the end keeps it.
                diff_text: text(&format!(
                    "Close every {} window before you type the word: a running CLI may rewrite \
                     this file, and a file that changed after this preview is not replaced.\n\n{}",
                    self.adapter.as_str(),
                    p.diff_text
                )),
                word: ConfirmText::new(MCP_APPLY_WORD).ok()?,
                review: sha_text(&d)?,
            })
        })()
        .ok_or(McpReason::Unsupported)?;
        Ok((p, plan))
    }

    fn preview_answer(&self, env: &McpRegEnv, world: &World) -> CommandResult {
        let gate = self.gate(env, world);
        // A per-lane CLI: no entry to write, so no plan (nothing to confirm).
        let (plan, plan_reason) = match self.plan() {
            _ if gate == Some(McpReason::LaneConfig) => (None, None),
            Ok((_, plan)) => (Some(plan), None),
            Err(r) => (None, Some(r)),
        };
        let view = (|| -> Option<McpPreviewView> {
            Some(McpPreviewView {
                profile_id: profile_id(&self.id)?,
                adapter: wire_adapter(self.adapter),
                target_file: line(&self.label)?,
                connection: connection(
                    self.adapter,
                    &self.current,
                    self.record.as_ref(),
                    env.tokens.is_live(&self.id),
                ),
                auto_apply: gate.is_none() && plan.is_some(),
                plan,
                guide: self.guide.clone()?,
                // With every gate holding, an unverified or unknown version is the warning.
                reason: gate.or(plan_reason).or_else(|| self.warning()),
            })
        })();
        view.map_or_else(internal, |v| ok(OkResult::McpPreview(v)))
    }
}

fn manual_answer(
    id: &str,
    adapter: AdapterId,
    reason: McpReason,
    written: bool,
    guide: Option<McpGuide>,
) -> CommandResult {
    let view = (|| -> Option<McpManualView> {
        Some(McpManualView {
            profile_id: profile_id(id)?,
            adapter: wire_adapter(adapter),
            reason,
            written,
            guide: guide?,
        })
    })();
    view.map_or_else(internal, |v| ok(OkResult::McpManual(v)))
}

/// The guide of a [`lane_config`] CLI: nothing to add; how to take an old `agettalk` entry out of
/// its user config by hand (the "제거" button does it for an entry the Bridge wrote). Commands
/// checked with each CLI's `mcp remove --help` (Gemini CLI: its documentation, `gemini mcp
/// remove <name> -s user`; the CLI is not installed on this PC); the Bridge never runs them.
fn removal_guide(adapter: AdapterId) -> Option<McpGuide> {
    let (remove, how) = match adapter {
        AdapterId::Claude => (
            "claude mcp remove agettalk --scope user",
            "The Bridge passes the server on the lane's own command line",
        ),
        AdapterId::Codex => (
            "codex mcp remove agettalk",
            "The Bridge passes the server on the lane's own command line",
        ),
        AdapterId::Gemini => (
            "gemini mcp remove agettalk --scope user\n(or delete \"agettalk\" under \
             \"mcpServers\" in ~/.gemini/settings.json by hand)",
            "The Bridge writes .gemini/settings.json (the server's URL and the token variable's \
             name, no token) into the lane's own room folder before the start and removes it at \
             the end",
        ),
    };
    let mut steps = vec![
        McpGuideStep {
            title: line("Nothing to add: AI room lanes get agettalk when the Bridge starts them")?,
            snippet: text(&format!(
                "{how}, with the token in the lane's environment only. Other sessions of this \
                 CLI do not see it."
            )),
        },
        McpGuideStep {
            title: line(
                "Remove an old user-scope agettalk entry (it fails with HTTP 401 outside lanes)",
            )?,
            snippet: text(remove),
        },
    ];
    if adapter == AdapterId::Gemini {
        // The CLI reads a project settings file only in a trusted folder; the Bridge does not
        // trust one on the owner's behalf.
        steps.push(McpGuideStep {
            title: line("Trust the AI room folders once (Gemini CLI reads them only if trusted)")?,
            snippet: text(
                "In the first Gemini lane, answer the CLI's folder trust prompt with \"Trust \
                 parent folder\": that trusts the AI root and every room folder below it. \
                 Untrusted: the lane starts without agettalk.",
            ),
        });
    }
    Some(McpGuide {
        adapter: wire_adapter(adapter),
        label: line(&format!(
            "UNVERIFIED: {} — per-lane MCP config; not run by the Bridge",
            adapter.as_str()
        ))?,
        steps: Bounded::new(steps).ok()?,
    })
}

/// The guide for an agent whose version is not known (the manual path is always there), or the
/// [`removal_guide`] of a [`lane_config`] CLI.
fn plain_guide(env: &McpRegEnv, adapter: AdapterId, port: u16) -> Option<McpGuide> {
    if (env.lane_config)(adapter) {
        return removal_guide(adapter);
    }
    let caps = reg::capabilities_for(adapter, &DetectedVersion::Unknown);
    let desired = ServerEntry::new(&url_of(port), reg::choose_auth(&caps, DEFAULT_TOKEN_VAR));
    wire_guide(&reg::adapter(adapter).manual_guide(&desired, &caps))
}

/// The agent and its adapter, or `itemNotFound`.
fn agent_of<'w>(world: &'w World, id: &str) -> Result<(&'w Agent, AdapterId), Box<CommandResult>> {
    let agent = world
        .agent(id)
        .ok_or_else(|| Box::new(error(ErrorCode::ItemNotFound)))?;
    let adapter = agent
        .adapter
        .ok_or_else(|| Box::new(error(ErrorCode::ItemNotFound)))?;
    Ok((agent, adapter))
}

async fn prepare(
    env: &McpRegEnv,
    agent: &Agent,
    adapter: AdapterId,
    snap: McpRegSnapshot,
) -> Prepared {
    let (detected, profile_reason) = if !agent.approved {
        (
            DetectedVersion::Unknown,
            Some(McpReason::ProfileNotApproved),
        )
    } else {
        match run_detect(adapter, &agent.spec).await {
            Ok(d) => (d, None),
            Err(()) => (DetectedVersion::Unknown, Some(McpReason::ProfileChanged)),
        }
    };
    let verified = profile_reason.is_none()
        && reg::is_owner_verified(adapter, &detected, &verified_list(&snap));
    let (port, _, _) = port_of(&snap);
    let caps = reg::capabilities_for(adapter, &detected);
    let desired = ServerEntry::new(&url_of(port), reg::choose_auth(&caps, DEFAULT_TOKEN_VAR));
    let a = reg::adapter(adapter);
    let wanted = a
        .fingerprint(&env_entry(port))
        .unwrap_or(Fingerprint([0; 32]));
    let guide = if (env.lane_config)(adapter) {
        removal_guide(adapter)
    } else {
        wire_guide(&a.manual_guide(&desired, &caps))
    };
    Prepared {
        id: agent.id.clone(),
        adapter,
        record: recorded(&snap, &agent.id),
        snap,
        detected,
        profile_reason,
        verified,
        desired,
        wanted,
        label: target_label(adapter),
        current: read_current_now(env, adapter).await,
        guide,
    }
}

/// [`read_current`] on a blocking thread.
async fn read_current_now(env: &McpRegEnv, adapter: AdapterId) -> Current {
    let env = env.clone();
    off_thread(move || read_current(&env, adapter))
        .await
        .unwrap_or(Err(FileRefusal::Unreadable))
}

async fn detect_cmd(env: &McpRegEnv, world: &World, r: &ExecProfileRef) -> CommandResult {
    let (agent, adapter) = match agent_of(world, r.profile_id.as_str()) {
        Ok(a) => a,
        Err(e) => return *e,
    };
    let Ok(snap) = env.store.snapshot().await else {
        return internal();
    };
    let (detected, profile_reason) = if !agent.approved {
        (
            DetectedVersion::Unknown,
            Some(McpReason::ProfileNotApproved),
        )
    } else {
        match run_detect(adapter, &agent.spec).await {
            Ok(d) => (d, None),
            Err(()) => (DetectedVersion::Unknown, Some(McpReason::ProfileChanged)),
        }
    };
    let list = verified_list(&snap);
    let version = detected.version();
    let compat_known = version.is_some_and(|v| reg::compat_row(adapter, v).is_some());
    let verified = reg::is_owner_verified(adapter, &detected, &list);
    let allowed = profile_reason.is_none() && reg::is_auto_apply_allowed(adapter, &detected);
    // A per-lane CLI first: nothing is ever written for it.
    let gate = (env.lane_config)(adapter)
        .then_some(McpReason::LaneConfig)
        .or_else(|| feature_gate(Feature::CliRegAutoApply, &toggles(&snap), env.build));
    // The first blocking reason; with none, an unknown or unverified version is the warning
    // (`autoApply: true`, owner decision 2026-12-10).
    let reason = (gate == Some(McpReason::LaneConfig))
        .then_some(McpReason::LaneConfig)
        .or(profile_reason)
        .or_else(|| (!allowed).then_some(McpReason::ManualOnly))
        .or(gate)
        .or_else(|| version.is_none().then_some(McpReason::VersionUnknown))
        .or_else(|| (!verified).then_some(McpReason::NotVerified));
    let sources: Vec<McpDetectSource> = match &detected {
        DetectedVersion::Known { sources, .. } => {
            sources.iter().copied().map(wire_source).collect()
        }
        DetectedVersion::Unknown => Vec::new(),
    };
    let view = (|| -> Option<McpDetectedView> {
        Some(McpDetectedView {
            profile_id: profile_id(&agent.id)?,
            adapter: wire_adapter(adapter),
            version: match version {
                None => None,
                Some(v) => Some(McpVersionText::new(v.to_string()).ok()?),
            },
            sources: Bounded::new(sources).ok()?,
            compat_known,
            capabilities_verified: false,
            verified,
            auto_apply: allowed && gate.is_none(),
            reason,
        })
    })();
    view.map_or_else(internal, |v| ok(OkResult::McpDetected(v)))
}

async fn preview_cmd(env: &McpRegEnv, world: &World, r: &ExecProfileRef) -> CommandResult {
    let (agent, adapter) = match agent_of(world, r.profile_id.as_str()) {
        Ok(a) => a,
        Err(e) => return *e,
    };
    let Ok(snap) = env.store.snapshot().await else {
        return internal();
    };
    prepare(env, agent, adapter, snap)
        .await
        .preview_answer(env, world)
}

// ------------------------------------------------------------------ writes

fn written(
    id: &str,
    adapter: AdapterId,
    changed: bool,
    after: &[u8; 32],
    backup: Option<&str>,
) -> Option<McpWritten> {
    Some(McpWritten {
        profile_id: profile_id(id)?,
        adapter: wire_adapter(adapter),
        changed,
        after_hash: sha_text(after)?,
        backup: match backup {
            None => None,
            Some(b) => Some(McpBackupId::new(b.to_owned()).ok()?),
        },
    })
}

/// Put `before` back (`None`: delete) if the file is still exactly `ours`. Whether it is back.
fn put_back(env: &McpRegEnv, adapter: AdapterId, ours: &[u8; 32], before: Option<&[u8]>) -> bool {
    let Some((home, path)) = target_path(env, adapter) else {
        return false;
    };
    match files::read_target(&home, &path) {
        Ok(now) if content_hash(now.as_deref()) == *ours => {}
        _ => return false,
    }
    match before {
        Some(b) => files::write_target(&home, &path, b).is_ok(),
        None => files::remove_target(&home, &path).is_ok(),
    }
}

/// After the file was written and the store refused: put the file back where the store surely
/// kept nothing, delete the backup this command wrote (`backup`: nothing names it, and the file
/// is as it was), and answer the store's code; else `configSaveUnknown`, and the backup stays
/// (a record may name it, or the file is not back: it holds what was there before).
async fn undo(
    env: &McpRegEnv,
    adapter: AdapterId,
    ours: &[u8; 32],
    before: Option<&[u8]>,
    backup: (&Backups, &str),
    e: StoreError,
) -> CommandResult {
    if !surely_not_saved(e) {
        return error(ErrorCode::ConfigSaveUnknown);
    }
    let (env, ours, before) = (env.clone(), *ours, before.map(<[u8]>::to_vec));
    let back = off_thread(move || put_back(&env, adapter, &ours, before.as_deref())).await;
    if back == Some(true) {
        let (backups, id) = (backup.0.clone(), backup.1.to_owned());
        let _ = off_thread(move || backups.discard(&id)).await;
        store_error(e)
    } else {
        error(ErrorCode::ConfigSaveUnknown)
    }
}

/// Write `bytes` (`None`: delete) after checking that the file is still `expected`; then read
/// it back. `Err`: nothing was written (and no temporary file is left). `Ok(false)`: written,
/// but not read back as written. Blocking: see [`write_checked_now`].
///
/// The order keeps the window between the last look and the replace as short as it can be (a
/// CLI may write its own file at any time; the preview asks the owner to close it):
/// 1. the new bytes go to a temporary file next to the target, written and flushed;
/// 2. the emergency lock (`lock_stops`) and the lanes of this CLI are read again, live;
/// 3. the target is read and compared with `expected`, and renamed over (or deleted) right
///    after, with nothing slow in between.
fn write_checked(
    env: &McpRegEnv,
    world: &World,
    adapter: AdapterId,
    expected: &[u8; 32],
    bytes: Option<&[u8]>,
    lock_stops: bool,
) -> Result<bool, Stop> {
    let (home, path) = target_path(env, adapter).ok_or(McpReason::FileRefused)?;
    let staged = match bytes {
        Some(b) => Some(files::stage_target(&home, &path, b).map_err(|_| McpReason::FileRefused)?),
        None => None,
    };
    // A refusal from here on drops `staged`, which removes the temporary file.
    if let Some(stop) = world.stopped_now(Some(adapter), lock_stops) {
        return Err(stop);
    }
    match files::read_target(&home, &path) {
        Ok(now) if content_hash(now.as_deref()) == *expected => {}
        Ok(_) => return Err(McpReason::ChangedSinceReview.into()),
        Err(_) => return Err(McpReason::FileRefused.into()),
    }
    let done = match staged {
        Some(s) => s.commit(),
        None => files::remove_target(&home, &path),
    };
    match done {
        Ok(()) => {}
        Err(WriteError::Refused(_) | WriteError::Io) => return Err(McpReason::FileRefused.into()),
    }
    Ok(matches!(files::read_target(&home, &path), Ok(now) if now.as_deref() == bytes))
}

/// [`write_checked`] on a blocking thread (file I/O and the live probe's lock).
async fn write_checked_now(
    env: &McpRegEnv,
    world: &World,
    adapter: AdapterId,
    expected: [u8; 32],
    bytes: Option<Vec<u8>>,
    lock_stops: bool,
) -> Result<bool, Stop> {
    let (env, world) = (env.clone(), world.clone());
    tokio::task::spawn_blocking(move || {
        write_checked(
            &env,
            &world,
            adapter,
            &expected,
            bytes.as_deref(),
            lock_stops,
        )
    })
    .await
    .unwrap_or(Err(Stop::Internal))
}

/// A blocking file step (backups, reading or putting back a config file) on a blocking thread.
/// `None`: the thread failed (as if the step failed).
async fn off_thread<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    tokio::task::spawn_blocking(f).await.ok()
}

/// A [`Stop`] as the answer, with `manual` for a reason.
fn stop_answer(stop: Stop, manual: impl FnOnce(McpReason) -> CommandResult) -> CommandResult {
    match stop {
        Stop::Manual(r) => manual(r),
        Stop::Locked => error(ErrorCode::ConfigLocked),
        Stop::Internal => internal(),
    }
}

async fn apply_cmd(env: &McpRegEnv, world: &World, a: &McpApply) -> CommandResult {
    let (agent, adapter) = match agent_of(world, a.profile_id.as_str()) {
        Ok(x) => x,
        Err(e) => return *e,
    };
    let Ok(snap) = env.store.snapshot().await else {
        return internal();
    };
    // Gate 1 before anything is read: with the feature off nothing but the store was looked at.
    let (port, _, _) = port_of(&snap);
    // Gate 0: a per-lane CLI gets no user-config entry (it would make every other session of it
    // fail with HTTP 401).
    if (env.lane_config)(adapter) {
        let guide = plain_guide(env, adapter, port);
        return manual_answer(&agent.id, adapter, McpReason::LaneConfig, false, guide);
    }
    if let Some(r) = feature_gate(Feature::CliRegAutoApply, &toggles(&snap), env.build) {
        return manual_answer(
            &agent.id,
            adapter,
            r,
            false,
            plain_guide(env, adapter, port),
        );
    }
    if world.locked {
        return error(ErrorCode::ConfigLocked);
    }
    let Ok(expected) = sha_bytes(&a.expected_before_hash) else {
        return internal();
    };
    let p = prepare(env, agent, adapter, snap).await;
    if let Some(r) = p.gate(env, world) {
        return p.manual(r, false);
    }
    let Ok(current) = p.current.as_ref() else {
        return p.manual(McpReason::FileRefused, false);
    };
    let before = current.as_deref();
    let before_hash = content_hash(before);
    if before_hash != expected {
        return p.manual(McpReason::ChangedSinceReview, false);
    }
    let (preview, _) = match p.plan() {
        Ok(x) => x,
        Err(r) => return p.manual(r, false),
    };
    if !confirmed(&a.confirm, MCP_APPLY_WORD, &p.apply_digest(&preview)) {
        return p.preview_answer(env, world);
    }
    // An unknown version is written too (owner decision 2026-12-10); the record then has none.
    let version = p.detected.version().map(ToString::to_string);
    let source = match &p.detected {
        DetectedVersion::Known { sources, .. } => sources.first().copied().map(stored_source),
        DetectedVersion::Unknown => None,
    };
    let record = |hash_after: [u8; 32], backups: Vec<String>| McpRegistrationRecord {
        agent_profile_id: p.id.clone(),
        adapter: adapter.as_str().to_owned(),
        version_source: version
            .as_ref()
            .map(|_| source.unwrap_or(VersionSource::Manual)),
        detected_version: version.clone(),
        mode: McpRegMode::Auto,
        target_file_label: p.label.clone(),
        fingerprint: p.wanted.0,
        hash_after_write: Some(hash_after),
        backup_ids: backups,
        static_token_hash: None,
        updated_at_ms: now_ms(),
    };
    let audit = |change: &str| McpAudit {
        event: McpAuditEvent::RegistrationChanged,
        detail: format!(
            "profile={} adapter={} action=apply change={change}",
            p.id,
            adapter.as_str()
        ),
    };
    // SEC-REG-04: already as wanted. Nothing is written; the record says so.
    if preview.change == scan::Change::Unchanged {
        let old_backups = p
            .record
            .as_ref()
            .map(|r| r.backup_ids.clone())
            .unwrap_or_default();
        let up_to_date = p.record.as_ref().is_some_and(|r| {
            r.mode == McpRegMode::Auto
                && r.hash_after_write == Some(before_hash)
                && r.fingerprint == p.wanted.0
        });
        let behind = if up_to_date {
            false
        } else {
            match env
                .store
                .registration_put(record(before_hash, old_backups), audit("unchanged"))
                .await
            {
                Ok(s) => s.behind,
                Err(e) => return store_error(e),
            }
        };
        return match written(&p.id, adapter, false, &before_hash, None) {
            Some(w) => saved(behind, ConfigDone::McpApplied(w)),
            None => internal(),
        };
    }
    let new_bytes = match reg::adapter(adapter).apply_bytes(before, &expected, &p.desired) {
        Ok(b) => b,
        Err(e) => return p.manual(reason_of(e), false),
    };
    let after_hash = sha256(&new_bytes);
    let Some((backups, backup_id)) = backup_now(env, adapter, before.map(<[u8]>::to_vec)).await
    else {
        return p.manual(McpReason::BackupFailed, false);
    };
    let read_back =
        match write_checked_now(env, world, adapter, expected, Some(new_bytes.clone()), true).await
        {
            Ok(r) => r,
            Err(stop) => {
                backups.discard(&backup_id);
                return stop_answer(stop, |r| p.manual(r, false));
            }
        };
    let semantic = reg::adapter(adapter)
        .verify(before, &new_bytes, &p.desired)
        .is_ok();
    // The generations to keep go into the record; the older ones are deleted only once the
    // record is stored (a refused record leaves every backup there).
    let kept = backups.newest(adapter);
    let change = match preview.change {
        scan::Change::Added => "added",
        scan::Change::Replaced => "replaced",
        scan::Change::Unchanged => "unchanged",
    };
    match env
        .store
        .registration_put(record(after_hash, kept.clone()), audit(change))
        .await
    {
        Ok(s) => {
            prune_now(env, &backups, adapter, kept).await;
            if read_back && semantic {
                match written(&p.id, adapter, true, &after_hash, Some(&backup_id)) {
                    Some(w) => saved(s.behind, ConfigDone::McpApplied(w)),
                    None => internal(),
                }
            } else {
                // Recorded, so `mcpRestore` can put the backup back.
                p.manual(McpReason::VerifyFailed, true)
            }
        }
        Err(e) => undo(env, adapter, &after_hash, before, (&backups, &backup_id), e).await,
    }
}

/// A new backup of the file as it is (`None`: there is none), on a blocking thread. `None`:
/// it could not be written.
async fn backup_now(
    env: &McpRegEnv,
    adapter: AdapterId,
    before: Option<Vec<u8>>,
) -> Option<(Backups, String)> {
    let data_dir = env.data_dir.clone();
    off_thread(move || {
        let backups = Backups::open(&data_dir).ok()?;
        let ms = u64::try_from(now_ms()).unwrap_or(0);
        let id = backups.write(adapter, before.as_deref(), ms).ok()?;
        Some((backups, id))
    })
    .await
    .flatten()
}

/// After the store took the record: delete the generations older than `kept` (best effort),
/// but never one that any stored record names (read again now: the records of the other
/// agents of this CLI). Nothing is deleted if the records can't be read.
async fn prune_now(env: &McpRegEnv, backups: &Backups, adapter: AdapterId, kept: Vec<String>) {
    let Ok(snap) = env.store.snapshot().await else {
        return;
    };
    let named: BTreeSet<String> = snap
        .registrations
        .into_iter()
        .flat_map(|r| r.backup_ids)
        .collect();
    let backups = backups.clone();
    let _ = off_thread(move || backups.prune_to(adapter, &kept, &named)).await;
}

/// Another agent of the same CLI has a written registration: the `agettalk` entry in the shared
/// config file is its too (one entry per file, the same for every agent of that CLI).
fn entry_shared(snap: &McpRegSnapshot, id: &str, adapter: AdapterId) -> bool {
    snap.registrations.iter().any(|r| {
        r.agent_profile_id != id && r.adapter == adapter.as_str() && r.mode == McpRegMode::Auto
    })
}

async fn remove_cmd(env: &McpRegEnv, world: &World, r: &ExecProfileRef) -> CommandResult {
    let (agent, adapter) = match agent_of(world, r.profile_id.as_str()) {
        Ok(x) => x,
        Err(e) => return *e,
    };
    let Ok(snap) = env.store.snapshot().await else {
        return internal();
    };
    let (port, _, _) = port_of(&snap);
    let guide = plain_guide(env, adapter, port);
    let manual = |reason, w| manual_answer(&agent.id, adapter, reason, w, guide.clone());
    // SEC-REG-05: only an entry the Bridge recorded as written is ever removed.
    let Some(record) = recorded(&snap, &agent.id).filter(|r| r.mode == McpRegMode::Auto) else {
        return manual(McpReason::NothingRecorded, false);
    };
    if world.lane_running(adapter) {
        return manual(McpReason::LaneRunning, false);
    }
    let current = match read_current_now(env, adapter).await {
        Ok(c) => c,
        Err(_) => return manual(McpReason::FileRefused, false),
    };
    let before_hash = content_hash(current.as_deref());
    let audit = |changed: bool| McpAudit {
        event: McpAuditEvent::RegistrationChanged,
        detail: format!(
            "profile={} adapter={} action=remove changed={}",
            agent.id,
            adapter.as_str(),
            u8::from(changed)
        ),
    };
    // The entry is another agent's too: only this agent's record goes, the file stays.
    let shared = entry_shared(&snap, &agent.id, adapter);
    let outcome = match current.as_deref() {
        None => RemoveOutcome::Absent,
        Some(_) if shared => RemoveOutcome::Absent,
        Some(b) => match reg::adapter(adapter).remove_owned(b, &Fingerprint(record.fingerprint)) {
            Ok(o) => o,
            Err(e) => return manual(reason_of(e), false),
        },
    };
    match outcome {
        RemoveOutcome::Foreign => manual(McpReason::NotOwned, false),
        // Not there any more (removed by hand), or still used by another agent of this CLI:
        // only the record goes.
        RemoveOutcome::Absent => {
            match env
                .store
                .registration_remove(agent.id.clone(), audit(false))
                .await
            {
                Ok(s) => match written(&agent.id, adapter, false, &before_hash, None) {
                    Some(w) => saved(s.behind, ConfigDone::McpRemoved(w)),
                    None => internal(),
                },
                Err(e) => store_error(e),
            }
        }
        RemoveOutcome::Removed { bytes } => {
            let Some((backups, backup_id)) = backup_now(env, adapter, current.clone()).await else {
                return manual(McpReason::BackupFailed, false);
            };
            let after_hash = sha256(&bytes);
            let read_back =
                match write_checked_now(env, world, adapter, before_hash, Some(bytes), false).await
                {
                    Ok(r) => r,
                    Err(stop) => {
                        backups.discard(&backup_id);
                        return stop_answer(stop, |r| manual(r, false));
                    }
                };
            let kept = backups.newest(adapter);
            match env
                .store
                .registration_remove(agent.id.clone(), audit(true))
                .await
            {
                Ok(s) => {
                    prune_now(env, &backups, adapter, kept).await;
                    if read_back {
                        match written(&agent.id, adapter, true, &after_hash, Some(&backup_id)) {
                            Some(w) => saved(s.behind, ConfigDone::McpRemoved(w)),
                            None => internal(),
                        }
                    } else {
                        manual(McpReason::VerifyFailed, true)
                    }
                }
                Err(e) => {
                    undo(
                        env,
                        adapter,
                        &after_hash,
                        current.as_deref(),
                        (&backups, &backup_id),
                        e,
                    )
                    .await
                }
            }
        }
    }
}

/// What a restore over a changed file is about: hashes, sizes and (JSON) the keys that differ,
/// never a value.
fn restore_detail(
    adapter: AdapterId,
    now: Option<&[u8]>,
    written: &[u8; 32],
    back: Option<&[u8]>,
) -> String {
    let size =
        |b: Option<&[u8]>| b.map_or_else(|| "no file".to_owned(), |b| format!("{} bytes", b.len()));
    let mut out = format!(
        "The file changed since the Bridge wrote it.\nnow: {} ({})\nas the Bridge wrote it: {}\nput back: {} ({})",
        hash_text(&content_hash(now)),
        size(now),
        hash_text(written),
        hash_text(&content_hash(back)),
        size(back),
    );
    if adapter != AdapterId::Codex {
        let value = |b: Option<&[u8]>| scan::document_value(b.unwrap_or(b"")).ok();
        if let (Some(a), Some(b)) = (value(now), value(back)) {
            let paths = scan::diff_paths(&scan::semantic_diff(&a, &b));
            if !paths.is_empty() {
                out.push_str("\nkeys that differ:");
                for p in paths.iter().take(20) {
                    let mut p = p.clone();
                    cut(&mut p, 120);
                    out.push_str("\n- ");
                    out.push_str(&p);
                }
                if paths.len() > 20 {
                    out.push_str(&format!("\n... and {} more", paths.len() - 20));
                }
            }
        }
    }
    out
}

async fn restore_cmd(env: &McpRegEnv, world: &World, r: &McpRestore) -> CommandResult {
    let (agent, adapter) = match agent_of(world, r.profile_id.as_str()) {
        Ok(x) => x,
        Err(e) => return *e,
    };
    let Ok(snap) = env.store.snapshot().await else {
        return internal();
    };
    let (port, _, _) = port_of(&snap);
    let guide = plain_guide(env, adapter, port);
    let manual = |reason, w| manual_answer(&agent.id, adapter, reason, w, guide.clone());
    let Some(record) = recorded(&snap, &agent.id).filter(|r| r.mode == McpRegMode::Auto) else {
        return manual(McpReason::NothingRecorded, false);
    };
    let (Some(ours), Some(last)) = (record.hash_after_write, record.backup_ids.last().cloned())
    else {
        return manual(McpReason::NothingRecorded, false);
    };
    if world.lane_running(adapter) {
        return manual(McpReason::LaneRunning, false);
    }
    // Another agent of this CLI has a written registration: putting an older file back would
    // take the shared entry from it too. Refused; remove that agent's registration first.
    if entry_shared(&snap, &agent.id, adapter) {
        return manual(McpReason::NotOwned, false);
    }
    let data_dir = env.data_dir.clone();
    let opened = off_thread(move || {
        let backups = Backups::open(&data_dir).ok()?;
        let original = backups.read(&last).ok()?;
        Some((backups, original, last))
    })
    .await
    .flatten();
    let Some((backups, original, last)) = opened else {
        return manual(McpReason::BackupFailed, false);
    };
    let current = match read_current_now(env, adapter).await {
        Ok(c) => c,
        Err(_) => return manual(McpReason::FileRefused, false),
    };
    let now_hash = content_hash(current.as_deref());
    // SEC-REG-03: without a word only when the file is still exactly what the Bridge wrote.
    if reg::restore_decision(&now_hash, &ours) == reg::RestoreDecision::NeedsDiffConfirm {
        let d = digest(&[
            b"mcpRestore",
            agent.id.as_bytes(),
            target_label(adapter).as_bytes(),
            &now_hash,
            &ours,
            last.as_bytes(),
        ]);
        if !confirmed(&r.confirm, MCP_RESTORE_WORD, &d) {
            let detail = restore_detail(adapter, current.as_deref(), &ours, original.as_deref());
            return review(
                McpReviewAction::Restore,
                Some(&agent.id),
                &detail,
                MCP_RESTORE_WORD,
                &d,
            );
        }
    }
    let audit = |changed: bool| McpAudit {
        event: McpAuditEvent::RegistrationChanged,
        detail: format!(
            "profile={} adapter={} action=restore changed={}",
            agent.id,
            adapter.as_str(),
            u8::from(changed)
        ),
    };
    let back_hash = content_hash(original.as_deref());
    let same = current.is_none() == original.is_none() && now_hash == back_hash;
    if same {
        return match env
            .store
            .registration_remove(agent.id.clone(), audit(false))
            .await
        {
            Ok(s) => match written(&agent.id, adapter, false, &now_hash, None) {
                Some(w) => saved(s.behind, ConfigDone::McpRestored(w)),
                None => internal(),
            },
            Err(e) => store_error(e),
        };
    }
    // The file as it is now is kept too, so a restore can be undone by hand.
    drop(backups);
    let Some((backups, safety)) = backup_now(env, adapter, current.clone()).await else {
        return manual(McpReason::BackupFailed, false);
    };
    let read_back =
        match write_checked_now(env, world, adapter, now_hash, original.clone(), false).await {
            Ok(r) => r,
            Err(stop) => {
                backups.discard(&safety);
                return stop_answer(stop, |r| manual(r, false));
            }
        };
    let kept = backups.newest(adapter);
    match env
        .store
        .registration_remove(agent.id.clone(), audit(true))
        .await
    {
        Ok(s) => {
            prune_now(env, &backups, adapter, kept).await;
            if read_back {
                match written(&agent.id, adapter, true, &back_hash, Some(&safety)) {
                    Some(w) => saved(s.behind, ConfigDone::McpRestored(w)),
                    None => internal(),
                }
            } else {
                manual(McpReason::VerifyFailed, true)
            }
        }
        Err(e) => {
            undo(
                env,
                adapter,
                &back_hash,
                current.as_deref(),
                (&backups, &safety),
                e,
            )
            .await
        }
    }
}

// ------------------------------------------------------------------ static read-only token

async fn token_issue(env: &McpRegEnv, world: &World, i: &McpStaticTokenIssue) -> CommandResult {
    let (agent, adapter) = match agent_of(world, i.profile_id.as_str()) {
        Ok(x) => x,
        Err(e) => return *e,
    };
    let Ok(snap) = env.store.snapshot().await else {
        return internal();
    };
    if let Some(r) = feature_gate(Feature::McpServer, &toggles(&snap), env.build) {
        return refused(r);
    }
    if !agent.approved {
        return refused(McpReason::ProfileNotApproved);
    }
    if world.locked {
        return error(ErrorCode::ConfigLocked);
    }
    // A live token is revoked first; an expired one (its hash stored, the token gone with a
    // restart or the lock) is replaced by the new record below.
    if already_issued(env, &snap, &agent.id) {
        return error(ErrorCode::AlreadyExists);
    }
    let d = digest(&[
        b"mcpStaticTokenIssue",
        agent.id.as_bytes(),
        adapter.as_str().as_bytes(),
    ]);
    if !confirmed(&i.confirm, MCP_STATIC_TOKEN_WORD, &d) {
        let detail = format!(
            "A read-only token for {} ({}). It allows the read tools only, is shown once and \
             is not kept by the Bridge: enter it in the CLI by hand. Revoke it here at any time.",
            agent.name,
            adapter.as_str()
        );
        return review(
            McpReviewAction::StaticToken,
            Some(&agent.id),
            &detail,
            MCP_STATIC_TOKEN_WORD,
            &d,
        );
    }
    // One issue of this agent at a time, from the check below to the record (or the revoke):
    // two at once would both pass the check, and the second would end the first one's token.
    let one = issue_lock(&agent.id);
    let _one = one.lock().await;
    // Read again under it: another issue may have finished while this one waited.
    let Ok(snap) = env.store.snapshot().await else {
        return internal();
    };
    if already_issued(env, &snap, &agent.id) {
        return error(ErrorCode::AlreadyExists);
    }
    // The lock again, live: the owner's review took time (nothing is issued during a lock).
    let w = world.clone();
    match off_thread(move || w.stopped_now(None, true)).await {
        Some(None) => {}
        Some(Some(stop)) => return stop_answer(stop, refused),
        None => return internal(),
    }
    let Ok(issued) = env.tokens.issue(&agent.id) else {
        return internal();
    };
    let (port, _, _) = port_of(&snap);
    let record = McpRegistrationRecord {
        agent_profile_id: agent.id.clone(),
        adapter: adapter.as_str().to_owned(),
        detected_version: None,
        version_source: None,
        mode: McpRegMode::StaticRo,
        target_file_label: target_label(adapter),
        fingerprint: reg::adapter(adapter)
            .fingerprint(&env_entry(port))
            .map_or([0; 32], |f| f.0),
        hash_after_write: None,
        backup_ids: Vec::new(),
        static_token_hash: Some(issued.hash),
        updated_at_ms: now_ms(),
    };
    let audit = McpAudit {
        event: McpAuditEvent::StaticTokenChanged,
        detail: format!(
            "profile={} adapter={} action=issue",
            agent.id,
            adapter.as_str()
        ),
    };
    match env.store.registration_put(record, audit).await {
        Ok(s) => match profile_id(&agent.id) {
            Some(profile_id) => saved(
                s.behind,
                ConfigDone::McpStaticTokenIssued(McpStaticTokenIssued {
                    profile_id,
                    token: issued.token,
                }),
            ),
            None => {
                env.tokens.revoke_issued(&issued.token);
                internal()
            }
        },
        // Not kept: not shown, and not live. Only this token ends (never another one).
        Err(e) => {
            env.tokens.revoke_issued(&issued.token);
            store_error(e)
        }
    }
}

/// The agent has a static token that works now, or a written registration: no token is issued.
/// (An expired one, its hash stored and the token gone with a restart or the lock, is replaced.)
fn already_issued(env: &McpRegEnv, snap: &McpRegSnapshot, id: &str) -> bool {
    recorded(snap, id).is_some_and(|r| {
        (r.static_token_hash.is_some() && env.tokens.is_live(id)) || r.mode == McpRegMode::Auto
    })
}

/// The lock that makes the static token issues of one agent (and the take-back of an answer
/// nobody got, [`token_not_delivered`]) one at a time. Kept only while someone holds it.
fn issue_lock(profile_id: &str) -> Arc<tokio::sync::Mutex<()>> {
    type Locks = std::sync::Mutex<BTreeMap<String, std::sync::Weak<tokio::sync::Mutex<()>>>>;
    static LOCKS: std::sync::OnceLock<Locks> = std::sync::OnceLock::new();
    let mut locks = LOCKS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    locks.retain(|_, l| l.strong_count() > 0);
    if let Some(l) = locks.get(profile_id).and_then(std::sync::Weak::upgrade) {
        return l;
    }
    let l = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(profile_id.to_owned(), Arc::downgrade(&l));
    l
}

/// A token was issued and recorded, but its answer reached nobody (the admin pipe's time limit
/// dropped the request): its text, shown only there, is lost. So it ends now, and the record
/// goes if it still names that token: no live token the owner never saw, and the agent may be
/// issued one again. Under the agent's [`issue_lock`].
async fn token_not_delivered(env: &McpRegEnv, t: &McpStaticTokenIssued) {
    let id = t.profile_id.as_str();
    let one = issue_lock(id);
    let _one = one.lock().await;
    env.tokens.revoke_issued(&t.token);
    let hash = sha256(t.token.expose().as_bytes());
    let record = match env.store.snapshot().await {
        Ok(snap) => recorded(&snap, id).filter(|r| r.static_token_hash == Some(hash)),
        Err(_) => None,
    };
    let Some(record) = record else {
        return;
    };
    let audit = McpAudit {
        event: McpAuditEvent::StaticTokenChanged,
        detail: format!("profile={id} adapter={} action=undelivered", record.adapter),
    };
    if env
        .store
        .registration_remove(id.to_owned(), audit)
        .await
        .is_err()
    {
        // The record names a token that is gone: shown as expired, and issued again on request.
        tracing::warn!("a static token's record could not be removed after its answer was lost");
    }
}

/// Works for a disabled profile too: its record is enough.
async fn token_revoke(env: &McpRegEnv, r: &ExecProfileRef) -> CommandResult {
    let id = r.profile_id.as_str();
    let Ok(snap) = env.store.snapshot().await else {
        return internal();
    };
    let Some(record) = recorded(&snap, id).filter(|r| r.static_token_hash.is_some()) else {
        return error(ErrorCode::ItemNotFound);
    };
    // In effect at once; the record follows.
    env.tokens.revoke(id);
    let audit = McpAudit {
        event: McpAuditEvent::StaticTokenChanged,
        detail: format!("profile={id} adapter={} action=revoke", record.adapter),
    };
    match env.store.registration_remove(id.to_owned(), audit).await {
        Ok(s) => saved(
            s.behind,
            ConfigDone::McpStaticTokenRevoked(ExecProfileRef {
                profile_id: r.profile_id.clone(),
            }),
        ),
        Err(e) => store_error(e),
    }
}

// ------------------------------------------------------------------ dispatch

/// The answer to an MCP registration command; `None` for any other command.
pub(crate) async fn run(env: &McpRegEnv, world: &World, cmd: &Command) -> Option<CommandResult> {
    Some(match cmd {
        Command::McpStatus(_) => status(env, world).await,
        Command::McpFeatureSet(s) => feature_set(env, world, s).await,
        Command::McpPortSet(s) => port_set(env, world, s).await,
        Command::CliVerifiedSet(s) => verified_set(env, world, s).await,
        Command::CliVerifiedRemove(s) => verified_remove(env, s).await,
        Command::McpDetect(r) => detect_cmd(env, world, r).await,
        Command::McpPreview(r) => preview_cmd(env, world, r).await,
        Command::McpApply(a) => apply_cmd(env, world, a).await,
        Command::McpRemove(r) => remove_cmd(env, world, r).await,
        Command::McpRestore(r) => restore_cmd(env, world, r).await,
        Command::McpStaticTokenIssue(i) => token_issue(env, world, i).await,
        Command::McpStaticTokenRevoke(r) => token_revoke(env, r).await,
        _ => return None,
    })
}

/// The commands that write a CLI's config file, a backup, or a token: [`run_detached`].
pub(crate) fn writes_files(cmd: &Command) -> bool {
    matches!(
        cmd,
        Command::McpApply(_)
            | Command::McpRemove(_)
            | Command::McpRestore(_)
            | Command::McpStaticTokenIssue(_)
    )
}

/// [`run`] on its own task, holding `permit` (the daemon's `Work::Config` admission) until it
/// ends. Dropping the returned future (the admin pipe's time limit, a closed connection) does
/// not stop it half-way: the file, its backup, the record and the audit entry end up as one
/// finished command would leave them; only the answer is lost. The one answer that carries
/// something found nowhere else, a static token's text, is taken back on that same task when
/// nobody is there to get it ([`token_not_delivered`]): the token ends and its record goes.
pub(crate) fn run_detached<P: Send + 'static>(
    env: McpRegEnv,
    world: World,
    cmd: Command,
    permit: P,
) -> impl std::future::Future<Output = Option<CommandResult>> + Send + 'static {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let _permit = permit;
        let answer = run(&env, &world, &cmd).await;
        if let Err(Some(CommandResult::Ok(OkResult::ConfigSaved(ConfigSaved {
            change: ConfigDone::McpStaticTokenIssued(t),
            ..
        })))) = tx.send(answer)
        {
            token_not_delivered(&env, &t).await;
        }
    });
    async move {
        match rx.await {
            Ok(r) => r,
            // The task ended without an answer: it panicked, or the runtime shuts down.
            Err(_) => match task.await {
                Err(e) => match e.try_into_panic() {
                    Ok(p) => std::panic::resume_unwind(p),
                    Err(_) => Some(internal()),
                },
                Ok(()) => Some(internal()),
            },
        }
    }
}
