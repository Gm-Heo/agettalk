//! SEC-REG-01..08 at the daemon level (docs/security/SECURITY_REQUIREMENTS.md), with a fake home
//! folder and a fake data folder below `AGETTALK_TEST_ROOT`, a fake store and a fake token
//! registry. The CLIs' config files are real files; nothing is ever run.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bridge_admin::proto::{
    CliVerifiedRemove, CliVerifiedSet, Command, CommandResult, ConfigDone, ConfirmText, Empty,
    ErrorCode, ExecConfirm, ExecProfileId, ExecProfileRef, McpAdapter, McpApply, McpChange,
    McpConnection, McpFeature, McpFeatureSet, McpManualView, McpPortSet, McpPreviewView, McpReason,
    McpRestore, McpReviewAction, McpReviewView, McpStaticToken, McpStaticTokenIssue,
    McpVersionText, OkResult, SafeU64,
};
use bridge_os::exe_identity;
use bridge_rooms::exec_profile::{
    ApprovalPolicy, Converter, EntryFile, ExecAccess, ExecClass, ExecProfileSpec, FileId, PtySize,
    Readiness,
};
use bridge_rooms::features::Feature;
use bridge_rooms::mcp_reg::{AdapterId, scan};
use bridge_security::rng::sha256;
use bridge_storage::orchestration::{AiFeatures, CliVerifiedVersionRecord, McpSettings};
use bridge_storage::test_support::TestRoot;

use super::files::Backups;
use super::logic::{Agent, Live, LiveProbe, McpRegEnv, World, run, run_detached};
use super::store::{
    IssueFailed, IssuedToken, McpAudit, McpRegSnapshot, McpRegStore, Saved, StaticTokenIssuer,
    StoreError, StoreFut,
};

const ID: &str = "exec-0123456789abcdef0123456789abcdef";
const OTHER_ID: &str = "exec-ffffffffffffffffffffffffffffffff";

// ------------------------------------------------------------------ fakes

#[derive(Default)]
struct FakeStore {
    state: Mutex<McpRegSnapshot>,
    audits: Mutex<Vec<McpAudit>>,
    /// The next write fails with this.
    fail_next: Mutex<Option<StoreError>>,
    writes: AtomicUsize,
    /// The next `registration_put` says it was entered, then waits to be let go before it
    /// writes (a request dropped in the middle of a command).
    hold: Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
}

impl FakeStore {
    fn write<T>(
        &self,
        audit: McpAudit,
        f: impl FnOnce(&mut McpRegSnapshot) -> Result<T, StoreError>,
    ) -> Result<Saved<T>, StoreError> {
        if let Some(e) = self.fail_next.lock().unwrap().take() {
            return Err(e);
        }
        let mut s = self.state.lock().unwrap();
        let value = f(&mut s)?;
        self.audits.lock().unwrap().push(audit);
        self.writes.fetch_add(1, Ordering::SeqCst);
        Ok(Saved {
            value,
            behind: false,
        })
    }
}

impl McpRegStore for FakeStore {
    fn snapshot(&self) -> StoreFut<'_, McpRegSnapshot> {
        let s = self.state.lock().unwrap().clone();
        Box::pin(async move { Ok(s) })
    }

    fn features_set(
        &self,
        expected_revision: u64,
        toggles: BTreeMap<String, bool>,
        audit: McpAudit,
    ) -> StoreFut<'_, Saved<u64>> {
        let r = self.write(audit, |s| {
            let rev = s.features.as_ref().map_or(0, |f| f.revision);
            if rev != expected_revision {
                return Err(StoreError::Conflict);
            }
            s.features = Some(AiFeatures {
                owner_toggles: toggles,
                revision: rev + 1,
            });
            Ok(rev + 1)
        });
        Box::pin(async move { r })
    }

    fn mcp_port_set(
        &self,
        expected_revision: u64,
        port: u16,
        audit: McpAudit,
    ) -> StoreFut<'_, Saved<u64>> {
        let r = self.write(audit, |s| {
            let rev = s.mcp.as_ref().map_or(0, |m| m.revision);
            if rev != expected_revision {
                return Err(StoreError::Conflict);
            }
            s.mcp = Some(McpSettings {
                port,
                revision: rev + 1,
            });
            Ok(rev + 1)
        });
        Box::pin(async move { r })
    }

    fn verified_add(
        &self,
        record: CliVerifiedVersionRecord,
        audit: McpAudit,
    ) -> StoreFut<'_, Saved<()>> {
        let r = self.write(audit, |s| {
            if s.verified.iter().any(|v| v.row_id() == record.row_id()) {
                return Err(StoreError::AlreadyExists);
            }
            s.verified.push(record);
            Ok(())
        });
        Box::pin(async move { r })
    }

    fn verified_remove(
        &self,
        adapter: String,
        version: String,
        audit: McpAudit,
    ) -> StoreFut<'_, Saved<()>> {
        let r = self.write(audit, |s| {
            let before = s.verified.len();
            s.verified
                .retain(|v| !(v.adapter == adapter && v.version == version));
            if s.verified.len() == before {
                return Err(StoreError::NotFound);
            }
            Ok(())
        });
        Box::pin(async move { r })
    }

    fn registration_put(
        &self,
        record: bridge_storage::orchestration::McpRegistrationRecord,
        audit: McpAudit,
    ) -> StoreFut<'_, Saved<()>> {
        let hold = self.hold.lock().unwrap().take();
        Box::pin(async move {
            if let Some((entered, release)) = hold {
                entered.notify_one();
                release.notified().await;
            }
            self.write(audit, |s| {
                s.registrations
                    .retain(|r| r.agent_profile_id != record.agent_profile_id);
                s.registrations.push(record);
                Ok(())
            })
        })
    }

    fn registration_remove(&self, profile_id: String, audit: McpAudit) -> StoreFut<'_, Saved<()>> {
        let r = self.write(audit, |s| {
            let before = s.registrations.len();
            s.registrations.retain(|r| r.agent_profile_id != profile_id);
            if s.registrations.len() == before {
                return Err(StoreError::NotFound);
            }
            Ok(())
        });
        Box::pin(async move { r })
    }
}

#[derive(Default)]
struct FakeTokens {
    live: Mutex<BTreeMap<String, [u8; 32]>>,
    issued: Mutex<Vec<String>>,
}

impl StaticTokenIssuer for FakeTokens {
    fn issue(&self, profile_id: &str) -> Result<IssuedToken, IssueFailed> {
        let n = self.issued.lock().unwrap().len();
        let text = format!("agt_ro_{n:04}_{}", "Zz9".repeat(10));
        let token = McpStaticToken::new(&text).map_err(|_| IssueFailed)?;
        let hash = sha256(text.as_bytes());
        self.live
            .lock()
            .unwrap()
            .insert(profile_id.to_owned(), hash);
        self.issued.lock().unwrap().push(text);
        Ok(IssuedToken { token, hash })
    }

    fn revoke(&self, profile_id: &str) -> bool {
        self.live.lock().unwrap().remove(profile_id).is_some()
    }

    fn is_live(&self, profile_id: &str) -> bool {
        self.live.lock().unwrap().contains_key(profile_id)
    }

    fn revoke_issued(&self, token: &McpStaticToken) -> bool {
        let hash = sha256(token.expose().as_bytes());
        let mut live = self.live.lock().unwrap();
        let before = live.len();
        live.retain(|_, h| *h != hash);
        live.len() != before
    }
}

// ------------------------------------------------------------------ the rig

fn all_built(_: Feature) -> bool {
    true
}

struct Rig {
    root: TestRoot,
    home: PathBuf,
    data: PathBuf,
    store: Arc<FakeStore>,
    tokens: Arc<FakeTokens>,
    env: McpRegEnv,
    world: World,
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

/// A profile as the PC registers it: measured executable, measured entry file.
fn spec_of(exe: &Path, entry: Option<&Path>) -> ExecProfileSpec {
    let snap = exe_identity::measure(exe).unwrap().snapshot().clone();
    let entry_files = entry
        .map(|e| {
            let s = exe_identity::measure(e).unwrap().snapshot().clone();
            vec![EntryFile {
                path: s.canonical_path.to_string_lossy().into_owned(),
                sha256: s.sha256,
            }]
        })
        .unwrap_or_default();
    ExecProfileSpec {
        name: "Claude".into(),
        class: ExecClass::Cli,
        requested_path: exe.to_string_lossy().into_owned(),
        canonical_path: snap.canonical_path.to_string_lossy().into_owned(),
        file_sha256: snap.sha256,
        file_size: snap.size,
        file_id: file_id(snap.file_id),
        entry_files,
        args: vec![],
        resume_args: None,
        cwd_choices: vec![],
        env_set: vec![],
        env_pass: vec![],
        access: ExecAccess::Workdir,
        converter: Converter::Universal,
        approval: ApprovalPolicy::default(),
        readiness: Readiness::FirstOutput,
        pty_default: PtySize::default(),
    }
}

impl Rig {
    /// Claude Code 1.0.50 as an interpreter's entry file with its `package.json`; every build
    /// gate on (the build constants are replaced; the real ones are off), the owner's toggles
    /// on, the version verified. Each test takes away what it is about.
    fn new() -> Self {
        let root = TestRoot::new();
        let home = root.path().join("home");
        let data = root.path().join("data");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let cli = root.path().join("cli").join("claude-code");
        std::fs::create_dir_all(&cli).unwrap();
        std::fs::write(cli.join("cli.js"), b"console.log('hi');\n").unwrap();
        std::fs::write(
            cli.join("package.json"),
            br#"{"name":"@anthropic-ai/claude-code","version":"1.0.50"}"#,
        )
        .unwrap();
        let spec = spec_of(&cli.join("cli.js"), Some(&cli.join("cli.js")));
        let store = Arc::new(FakeStore::default());
        {
            let mut s = store.state.lock().unwrap();
            s.features = Some(AiFeatures {
                owner_toggles: [("mcp_server", true), ("cli_reg_auto_apply", true)]
                    .into_iter()
                    .map(|(k, v)| (k.to_owned(), v))
                    .collect(),
                revision: 1,
            });
            s.verified.push(CliVerifiedVersionRecord {
                adapter: "claude".into(),
                version: "1.0.50".into(),
                marked_at_ms: 1,
            });
        }
        let tokens = Arc::new(FakeTokens::default());
        let env = McpRegEnv {
            store: store.clone(),
            tokens: tokens.clone(),
            data_dir: data.clone(),
            home: Some(home.clone()),
            build: all_built,
            // The writing paths below are the ones of a CLI without a per-lane option.
            lane_config: |_| false,
        };
        let world = World {
            agents: vec![Agent {
                id: ID.into(),
                name: "Claude".into(),
                adapter: Some(AdapterId::Claude),
                approved: true,
                spec,
            }],
            running: BTreeSet::new(),
            locked: false,
            live: None,
        };
        Rig {
            root,
            home,
            data,
            store,
            tokens,
            env,
            world,
        }
    }

    fn target(&self) -> PathBuf {
        self.home.join(".claude.json")
    }

    fn write_target(&self, bytes: &[u8]) {
        std::fs::write(self.target(), bytes).unwrap();
    }

    fn target_bytes(&self) -> Option<Vec<u8>> {
        std::fs::read(self.target()).ok()
    }

    async fn run(&self, cmd: Command) -> CommandResult {
        run(&self.env, &self.world, &cmd)
            .await
            .expect("an MCP command")
    }

    async fn preview(&self) -> McpPreviewView {
        match self.run(Command::McpPreview(profile_ref(ID))).await {
            CommandResult::Ok(OkResult::McpPreview(v)) => v,
            other => panic!("{other:?}"),
        }
    }

    /// `mcpApply` with the plan of a fresh preview (the owner typed the word).
    async fn apply_reviewed(&self) -> CommandResult {
        let plan = self.preview().await.plan.expect("a plan");
        self.run(Command::McpApply(McpApply {
            profile_id: pid(ID),
            expected_before_hash: plan.before_hash.clone(),
            confirm: Some(ExecConfirm {
                word: plan.word.clone(),
                review: plan.review.clone(),
            }),
        }))
        .await
    }

    fn backups(&self) -> Vec<String> {
        Backups::open(&self.data).unwrap().list(AdapterId::Claude)
    }

    fn audits(&self) -> Vec<McpAudit> {
        self.store.audits.lock().unwrap().clone()
    }
}

fn pid(id: &str) -> ExecProfileId {
    ExecProfileId::new(id.to_owned()).unwrap()
}

fn profile_ref(id: &str) -> ExecProfileRef {
    ExecProfileRef {
        profile_id: pid(id),
    }
}

fn manual_of(r: CommandResult) -> McpManualView {
    match r {
        CommandResult::Ok(OkResult::McpManual(m)) => m,
        other => panic!("{other:?}"),
    }
}

fn review_of(r: CommandResult) -> McpReviewView {
    match r {
        CommandResult::Ok(OkResult::McpReview(v)) => v,
        other => panic!("{other:?}"),
    }
}

fn done_of(r: CommandResult) -> ConfigDone {
    match r {
        CommandResult::Ok(OkResult::ConfigSaved(s)) => s.change,
        other => panic!("{other:?}"),
    }
}

fn code_of(r: CommandResult) -> ErrorCode {
    match r {
        CommandResult::Error(e) => e.code,
        other => panic!("{other:?}"),
    }
}

fn confirm_of(v: &McpReviewView) -> Option<ExecConfirm> {
    Some(ExecConfirm {
        word: v.word.clone(),
        review: v.review.clone(),
    })
}

/// Every file below `dir` with its bytes.
fn tree(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.insert(p.clone(), std::fs::read(&p).unwrap_or_default());
            }
        }
    }
    out
}

fn value(bytes: &[u8]) -> serde_json::Value {
    scan::document_value(bytes).unwrap()
}

const OTHER_SERVERS: &[u8] =
    br#"{"theme":"dark","mcpServers":{"other":{"command":"x","env":{"SECRET":"s3cr3t"}}}}"#;

// ------------------------------------------------------------------ SEC-REG-01

/// SEC-REG-01 (owner decision 2026-12-10): a version the owner did not verify is written once
/// the preview was reviewed and the word typed, with `notVerified` as the warning; without the
/// word nothing is written.
#[tokio::test]
async fn sec_reg_01_unverified_version_written_with_warning() {
    let rig = Rig::new();
    rig.store.state.lock().unwrap().verified.clear();
    rig.write_target(OTHER_SERVERS);
    let (home, data) = (tree(&rig.home), tree(&rig.data));
    let p = rig.preview().await;
    assert_eq!(p.reason, Some(McpReason::NotVerified));
    assert!(p.auto_apply);
    let plan = p.plan.clone().expect("the diff is shown");
    // No word: the preview again, zero writes.
    let again = rig
        .run(Command::McpApply(McpApply {
            profile_id: pid(ID),
            expected_before_hash: plan.before_hash.clone(),
            confirm: None,
        }))
        .await;
    assert!(matches!(again, CommandResult::Ok(OkResult::McpPreview(_))));
    assert_eq!(tree(&rig.home), home);
    assert_eq!(tree(&rig.data), data);
    assert_eq!(rig.store.writes.load(Ordering::SeqCst), 0);
    // The word: written, backed up, recorded.
    let r = rig
        .run(Command::McpApply(McpApply {
            profile_id: pid(ID),
            expected_before_hash: plan.before_hash,
            confirm: Some(ExecConfirm {
                word: plan.word,
                review: plan.review,
            }),
        }))
        .await;
    assert!(matches!(r, CommandResult::Ok(OkResult::ConfigSaved(_))), "{r:?}");
    let after = value(&rig.target_bytes().unwrap());
    assert!(after["mcpServers"]["agettalk"].is_object());
    assert_eq!(rig.backups().len(), 1);
    assert_eq!(rig.store.writes.load(Ordering::SeqCst), 1);
}

/// The real build (every gate built in since 2026-12-10) with the owner's switches at their
/// default (off): `mcpApply` is the guide and writes nothing; turning the switch on asks for the
/// typed confirmation first and saves nothing without it.
#[tokio::test]
async fn sec_reg_01_the_real_build_never_writes() {
    let mut rig = Rig::new();
    rig.env.build = bridge_rooms::features::build_enabled;
    rig.store.state.lock().unwrap().features = None;
    let before = tree(&rig.home);
    let m = manual_of(
        rig.run(Command::McpApply(McpApply {
            profile_id: pid(ID),
            expected_before_hash: bridge_admin::proto::Sha256Hex::new(format!(
                "sha256:{}",
                "0".repeat(64)
            ))
            .unwrap(),
            confirm: None,
        }))
        .await,
    );
    assert_eq!(m.reason, McpReason::FeatureOff);
    assert_eq!(tree(&rig.home), before);
    assert!(!rig.data.join("mcp-backups").exists());
    // The owner's switch: a review first (the typed word), nothing saved.
    let writes = rig.store.writes.load(Ordering::SeqCst);
    let r = rig
        .run(Command::McpFeatureSet(McpFeatureSet {
            feature: McpFeature::CliRegAutoApply,
            on: true,
            expected_revision: SafeU64::new(0).unwrap(),
            confirm: None,
        }))
        .await;
    assert!(matches!(
        r,
        CommandResult::Ok(OkResult::McpReview(ref v)) if v.action == McpReviewAction::FeatureOn
    ));
    assert_eq!(rig.store.writes.load(Ordering::SeqCst), writes);
    assert!(rig.store.state.lock().unwrap().features.is_none());
}

/// The phone attachment switch (design `attachments.md` §12 item 1): on with no stored row, off
/// and on again with no confirm word, stored inverted; turning it on is refused in the lock.
#[tokio::test]
async fn the_phone_attach_switch_needs_no_word() {
    let rig = Rig::new();
    rig.store.state.lock().unwrap().features = None;
    let set = |on: bool, rev: u64| {
        Command::McpFeatureSet(McpFeatureSet {
            feature: McpFeature::PhoneAttach,
            on,
            expected_revision: SafeU64::new(rev).unwrap(),
            confirm: None,
        })
    };
    let r = rig.run(set(false, 0)).await;
    assert!(matches!(done_of(r), ConfigDone::McpFeatureSaved(_)));
    let stored = rig.store.state.lock().unwrap().features.clone().unwrap();
    assert!(stored.is_on(bridge_storage::orchestration::PHONE_ATTACH_OFF));
    let r = rig.run(set(true, 1)).await;
    assert!(matches!(done_of(r), ConfigDone::McpFeatureSaved(_)));
    let stored = rig.store.state.lock().unwrap().features.clone().unwrap();
    assert!(stored.owner_toggles.is_empty());
    assert_eq!(stored.revision, 2);
}

#[tokio::test]
async fn the_owner_toggle_off_is_the_guide() {
    let rig = Rig::new();
    rig.store.state.lock().unwrap().features = None;
    let m = manual_of(rig.apply_reviewed().await);
    assert_eq!(m.reason, McpReason::FeatureOff);
    assert_eq!(rig.target_bytes(), None);
}

// ------------------------------------------------------------------ SEC-REG-02

#[tokio::test]
async fn sec_reg_02_cas_conflict_refused() {
    let rig = Rig::new();
    rig.write_target(OTHER_SERVERS);
    let plan = rig.preview().await.plan.unwrap();
    // The CLI (or the owner) changes the file after the preview.
    let changed = br#"{"theme":"light","mcpServers":{}}"#;
    rig.write_target(changed);
    let m = manual_of(
        rig.run(Command::McpApply(McpApply {
            profile_id: pid(ID),
            expected_before_hash: plan.before_hash,
            confirm: Some(ExecConfirm {
                word: plan.word,
                review: plan.review,
            }),
        }))
        .await,
    );
    assert_eq!(m.reason, McpReason::ChangedSinceReview);
    assert_eq!(rig.target_bytes().as_deref(), Some(changed.as_slice()));
    assert!(rig.backups().is_empty());
    assert_eq!(rig.store.writes.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_wrong_word_is_the_preview_again() {
    let rig = Rig::new();
    let plan = rig.preview().await.plan.unwrap();
    for confirm in [
        None,
        Some(ExecConfirm {
            word: ConfirmText::new("설정 수정").unwrap(),
            review: plan.review.clone(),
        }),
        Some(ExecConfirm {
            word: plan.word.clone(),
            review: plan.before_hash.clone(),
        }),
    ] {
        let r = rig
            .run(Command::McpApply(McpApply {
                profile_id: pid(ID),
                expected_before_hash: plan.before_hash.clone(),
                confirm,
            }))
            .await;
        assert!(
            matches!(r, CommandResult::Ok(OkResult::McpPreview(_))),
            "{r:?}"
        );
    }
    assert_eq!(rig.target_bytes(), None);
    assert_eq!(plan.word.as_str(), "설정 파일 수정");
}

#[tokio::test]
async fn a_running_lane_of_the_cli_is_the_guide() {
    let mut rig = Rig::new();
    rig.world.running.insert(ID.into());
    let m = manual_of(rig.apply_reviewed().await);
    assert_eq!(m.reason, McpReason::LaneRunning);
    assert_eq!(rig.target_bytes(), None);
}

#[tokio::test]
async fn the_emergency_lock_refuses_widening_only() {
    let mut rig = Rig::new();
    rig.apply_reviewed().await;
    rig.world.locked = true;
    let plan = rig.preview().await.plan.unwrap();
    let r = rig
        .run(Command::McpApply(McpApply {
            profile_id: pid(ID),
            expected_before_hash: plan.before_hash,
            confirm: None,
        }))
        .await;
    assert_eq!(code_of(r), ErrorCode::ConfigLocked);
    let r = rig
        .run(Command::McpStaticTokenIssue(McpStaticTokenIssue {
            profile_id: pid(ID),
            confirm: None,
        }))
        .await;
    assert_eq!(code_of(r), ErrorCode::ConfigLocked);
    // Removing the Bridge's entry narrows: allowed.
    let done = done_of(rig.run(Command::McpRemove(profile_ref(ID))).await);
    assert!(matches!(done, ConfigDone::McpRemoved(ref w) if w.changed));
}

// ------------------------------------------------------------------ SEC-REG-03

#[tokio::test]
async fn sec_reg_03_backup_restore_round_trip() {
    let rig = Rig::new();
    rig.write_target(OTHER_SERVERS);
    let done = done_of(rig.apply_reviewed().await);
    let ConfigDone::McpApplied(w) = done else {
        panic!("{done:?}")
    };
    assert!(w.changed);
    let backup = w.backup.expect("a backup").as_str().to_owned();
    assert_eq!(rig.backups(), std::slice::from_ref(&backup));
    // The name holds no secret and no path.
    assert!(backup.starts_with("claude-") && !backup.contains(['\\', '/', '.']));
    assert_ne!(rig.target_bytes().as_deref(), Some(OTHER_SERVERS));
    // Still exactly what the Bridge wrote: no word needed.
    let done = done_of(
        rig.run(Command::McpRestore(McpRestore {
            profile_id: pid(ID),
            confirm: None,
        }))
        .await,
    );
    assert!(matches!(done, ConfigDone::McpRestored(ref w) if w.changed));
    assert_eq!(rig.target_bytes().as_deref(), Some(OTHER_SERVERS));
    assert!(rig.store.state.lock().unwrap().registrations.is_empty());
}

#[tokio::test]
async fn sec_reg_03_restore_only_if_hash_matches() {
    let rig = Rig::new();
    rig.write_target(OTHER_SERVERS);
    done_of(rig.apply_reviewed().await);
    // The CLI adds something after the Bridge wrote.
    let mut v = value(&rig.target_bytes().unwrap());
    v["theme"] = serde_json::json!("light");
    let edited = serde_json::to_vec(&v).unwrap();
    rig.write_target(&edited);
    let review = review_of(
        rig.run(Command::McpRestore(McpRestore {
            profile_id: pid(ID),
            confirm: None,
        }))
        .await,
    );
    assert_eq!(review.action, McpReviewAction::Restore);
    assert_eq!(review.word.as_str(), "설정 복원");
    assert!(
        review
            .detail
            .as_str()
            .contains("changed since the Bridge wrote it")
    );
    assert!(review.detail.as_str().contains("theme"));
    // Keys only, never a value.
    assert!(!review.detail.as_str().contains("s3cr3t"));
    assert!(!review.detail.as_str().contains("light"));
    assert_eq!(rig.target_bytes().as_deref(), Some(edited.as_slice()));
    let done = done_of(
        rig.run(Command::McpRestore(McpRestore {
            profile_id: pid(ID),
            confirm: confirm_of(&review),
        }))
        .await,
    );
    let ConfigDone::McpRestored(w) = done else {
        panic!("{done:?}")
    };
    assert_eq!(rig.target_bytes().as_deref(), Some(OTHER_SERVERS));
    // The edited file was kept too.
    let safety = w.backup.unwrap();
    assert_eq!(
        Backups::open(&rig.data)
            .unwrap()
            .read(safety.as_str())
            .unwrap(),
        Some(edited)
    );
}

#[tokio::test]
async fn at_most_five_backups_are_kept() {
    let rig = Rig::new();
    for i in 0..7 {
        rig.write_target(format!(r#"{{"n":{i}}}"#).as_bytes());
        done_of(rig.apply_reviewed().await);
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    assert_eq!(rig.backups().len(), 5);
    let record = rig.store.state.lock().unwrap().registrations[0].clone();
    assert_eq!(record.backup_ids, rig.backups());
}

// ------------------------------------------------------------------ SEC-REG-04

#[tokio::test]
async fn sec_reg_04_apply_idempotent() {
    let rig = Rig::new();
    rig.write_target(OTHER_SERVERS);
    done_of(rig.apply_reviewed().await);
    let first = rig.target_bytes();
    let p = rig.preview().await;
    assert_eq!(p.plan.as_ref().unwrap().change, McpChange::Unchanged);
    assert_eq!(p.connection, McpConnection::Auto);
    let done = done_of(rig.apply_reviewed().await);
    assert!(matches!(done, ConfigDone::McpApplied(ref w) if !w.changed && w.backup.is_none()));
    assert_eq!(rig.target_bytes(), first);
    assert_eq!(rig.backups().len(), 1);
}

// ------------------------------------------------------------------ SEC-REG-05

#[tokio::test]
async fn sec_reg_05_owned_only_removal() {
    let rig = Rig::new();
    rig.write_target(OTHER_SERVERS);
    done_of(rig.apply_reviewed().await);
    let done = done_of(rig.run(Command::McpRemove(profile_ref(ID))).await);
    assert!(matches!(done, ConfigDone::McpRemoved(ref w) if w.changed && w.backup.is_some()));
    assert_eq!(value(&rig.target_bytes().unwrap()), value(OTHER_SERVERS));
    // Again: nothing recorded any more.
    let m = manual_of(rig.run(Command::McpRemove(profile_ref(ID))).await);
    assert_eq!(m.reason, McpReason::NothingRecorded);
}

#[tokio::test]
async fn sec_reg_05_foreign_entry_manual_guide() {
    let rig = Rig::new();
    let foreign = br#"{"mcpServers":{"agettalk":{"command":"someone-else"}}}"#;
    rig.write_target(foreign);
    let p = rig.preview().await;
    assert_eq!(
        (p.plan.is_none(), p.reason),
        (true, Some(McpReason::Collision))
    );
    let m = manual_of(
        rig.run(Command::McpApply(McpApply {
            profile_id: pid(ID),
            expected_before_hash: bridge_admin::proto::Sha256Hex::new(format!(
                "sha256:{}",
                hex(&sha256(foreign))
            ))
            .unwrap(),
            confirm: None,
        }))
        .await,
    );
    assert_eq!(m.reason, McpReason::Collision);
    let m = manual_of(rig.run(Command::McpRemove(profile_ref(ID))).await);
    assert_eq!(m.reason, McpReason::NothingRecorded);
    assert_eq!(rig.target_bytes().as_deref(), Some(foreign.as_slice()));
    // Written by the Bridge, then replaced by hand: not the Bridge's any more.
    rig.write_target(b"{}");
    done_of(rig.apply_reviewed().await);
    rig.write_target(foreign);
    let m = manual_of(rig.run(Command::McpRemove(profile_ref(ID))).await);
    assert_eq!(m.reason, McpReason::NotOwned);
    assert_eq!(rig.target_bytes().as_deref(), Some(foreign.as_slice()));
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ------------------------------------------------------------------ SEC-REG-06

/// A CLI that would leave a marker file if anything ran it.
fn marker_cli(dir: &Path, marker: &Path) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    #[cfg(windows)]
    let (exe, body) = (
        dir.join("claude.cmd"),
        format!("@echo off\r\necho ran> \"{}\"\r\n", marker.display()),
    );
    #[cfg(not(windows))]
    let (exe, body) = (
        dir.join("claude"),
        format!("#!/bin/sh\necho ran > '{}'\n", marker.display()),
    );
    std::fs::write(&exe, body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    exe
}

#[tokio::test]
async fn sec_reg_06_detect_executes_nothing() {
    let mut rig = Rig::new();
    let marker = rig.root.path().join("ran.txt");
    let exe = marker_cli(&rig.root.path().join("cli").join("claude-1.0.50"), &marker);
    rig.world.agents[0].spec = spec_of(&exe, None);
    let r = rig.run(Command::McpDetect(profile_ref(ID))).await;
    let CommandResult::Ok(OkResult::McpDetected(d)) = r else {
        panic!("{r:?}")
    };
    // The folder name alone (`claude-1.0.50`) is not a version: the script has no version
    // resource and no `package.json`.
    assert_eq!(
        (d.version, d.reason),
        (None, Some(McpReason::VersionUnknown))
    );
    assert!(d.sources.as_slice().is_empty());
    assert!(!d.capabilities_verified);
    // An unknown version is no longer a gate (owner decision 2026-12-10): the CLI's current
    // form is assumed, and `versionUnknown` is the warning.
    assert!(!d.verified && d.auto_apply);
    // Preview and apply detect too (still without running anything).
    let p = rig.preview().await;
    assert_eq!(p.reason, Some(McpReason::VersionUnknown));
    assert!(p.auto_apply);
    assert!(matches!(
        rig.apply_reviewed().await,
        CommandResult::Ok(OkResult::ConfigSaved(_))
    ));
    assert!(rig.target_bytes().is_some());
    // The record has no version (none was found).
    let rec = rig.store.state.lock().unwrap().registrations[0].clone();
    assert_eq!((rec.detected_version, rec.version_source), (None, None));
    assert!(!marker.exists(), "something ran the CLI");
}

/// The version resource of a Windows executable is read as data.
#[tokio::test]
async fn sec_reg_06_version_resource_is_read_as_data() {
    let mut rig = Rig::new();
    let dir = rig.root.path().join("cli").join("claude-1.0.50");
    std::fs::create_dir_all(&dir).unwrap();
    let exe = dir.join("claude.exe");
    std::fs::write(&exe, super::pe_version::fake_pe([1, 0, 50, 0])).unwrap();
    rig.world.agents[0].spec = spec_of(&exe, None);
    let r = rig.run(Command::McpDetect(profile_ref(ID))).await;
    let CommandResult::Ok(OkResult::McpDetected(d)) = r else {
        panic!("{r:?}")
    };
    assert_eq!(
        d.version.as_ref().map(McpVersionText::as_str),
        Some("1.0.50")
    );
    assert_eq!(d.sources.as_slice().len(), 2);
    // Sources that disagree: unknown.
    let other = rig.root.path().join("cli").join("claude-2.0.0");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(
        other.join("claude.exe"),
        super::pe_version::fake_pe([1, 0, 50, 0]),
    )
    .unwrap();
    rig.world.agents[0].spec = spec_of(&other.join("claude.exe"), None);
    let r = rig.run(Command::McpDetect(profile_ref(ID))).await;
    let CommandResult::Ok(OkResult::McpDetected(d)) = r else {
        panic!("{r:?}")
    };
    assert_eq!(
        (d.version, d.reason),
        (None, Some(McpReason::VersionUnknown))
    );
}

#[tokio::test]
async fn sec_reg_06_reads_only_approved_files() {
    let rig = Rig::new();
    // The approved entry file changes after approval: nothing of it or next to it is used.
    let entry = PathBuf::from(&rig.world.agents[0].spec.entry_files[0].path);
    std::fs::write(&entry, b"console.log('changed');\n").unwrap();
    let r = rig.run(Command::McpDetect(profile_ref(ID))).await;
    let CommandResult::Ok(OkResult::McpDetected(d)) = r else {
        panic!("{r:?}")
    };
    assert_eq!(
        (d.version, d.reason),
        (None, Some(McpReason::ProfileChanged))
    );
    let m = manual_of(rig.apply_reviewed_or_manual().await);
    assert_eq!(m.reason, McpReason::ProfileChanged);
    assert_eq!(rig.target_bytes(), None);
}

impl Rig {
    /// `mcpApply` without a plan (one can't be made): the manual answer.
    async fn apply_reviewed_or_manual(&self) -> CommandResult {
        let p = self.preview().await;
        match p.plan {
            Some(_) => self.apply_reviewed().await,
            None => {
                self.run(Command::McpApply(McpApply {
                    profile_id: pid(ID),
                    expected_before_hash: bridge_admin::proto::Sha256Hex::new(format!(
                        "sha256:{}",
                        hex(&sha256(b""))
                    ))
                    .unwrap(),
                    confirm: None,
                }))
                .await
            }
        }
    }
}

#[tokio::test]
async fn an_unapproved_profile_is_not_read() {
    let mut rig = Rig::new();
    rig.world.agents[0].approved = false;
    let r = rig.run(Command::McpDetect(profile_ref(ID))).await;
    let CommandResult::Ok(OkResult::McpDetected(d)) = r else {
        panic!("{r:?}")
    };
    assert_eq!(d.reason, Some(McpReason::ProfileNotApproved));
    // An unknown or generic agent is not found.
    let r = rig.run(Command::McpDetect(profile_ref(OTHER_ID))).await;
    assert_eq!(code_of(r), ErrorCode::ItemNotFound);
    rig.world.agents[0].adapter = None;
    let r = rig.run(Command::McpPreview(profile_ref(ID))).await;
    assert_eq!(code_of(r), ErrorCode::ItemNotFound);
}

// ------------------------------------------------------------------ SEC-REG-07

#[tokio::test]
async fn sec_reg_07_link_refused() {
    let rig = Rig::new();
    let elsewhere = rig.root.path().join("elsewhere.json");
    std::fs::write(&elsewhere, b"{}").unwrap();
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(&elsewhere, rig.target());
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_file(&elsewhere, rig.target());
    if made.is_err() {
        // Creating a link needs a privilege this account may not have (Windows).
        eprintln!("skipped: no symbolic link could be made");
        return;
    }
    let p = rig.preview().await;
    assert_eq!(
        (p.plan.is_none(), p.reason),
        (true, Some(McpReason::FileRefused))
    );
    assert_eq!(p.connection, McpConnection::Unknown);
    let m = manual_of(rig.apply_reviewed_or_manual().await);
    assert_eq!(m.reason, McpReason::FileRefused);
    assert_eq!(std::fs::read(&elsewhere).unwrap(), b"{}");
}

#[tokio::test]
async fn sec_reg_07_size_limit() {
    let rig = Rig::new();
    let mut big = b"{\"a\":\"".to_vec();
    big.resize(scan::MAX_CONFIG_BYTES, b'x');
    big.extend_from_slice(b"\"}");
    rig.write_target(&big);
    let p = rig.preview().await;
    assert_eq!(p.reason, Some(McpReason::FileRefused));
    let m = manual_of(rig.apply_reviewed_or_manual().await);
    assert_eq!(m.reason, McpReason::FileRefused);
    assert_eq!(rig.target_bytes().map(|b| b.len()), Some(big.len()));
    assert!(rig.backups().is_empty());
}

#[tokio::test]
async fn sec_reg_07_corrupt_refused() {
    let rig = Rig::new();
    for bad in [&b"{\"a\": "[..], b"[1,2]", b"{\"a\":1,\"a\":2}"] {
        rig.write_target(bad);
        let p = rig.preview().await;
        assert!(p.plan.is_none(), "{bad:?}");
        assert!(
            matches!(
                p.reason,
                Some(McpReason::FileCorrupt | McpReason::Unsupported)
            ),
            "{bad:?} {:?}",
            p.reason
        );
        manual_of(rig.apply_reviewed_or_manual().await);
        assert_eq!(rig.target_bytes().as_deref(), Some(bad));
    }
    assert!(rig.backups().is_empty());
}

// ------------------------------------------------------------------ SEC-REG-08

#[tokio::test]
async fn sec_reg_08_semantic_diff_only_our_key() {
    let rig = Rig::new();
    rig.write_target(OTHER_SERVERS);
    done_of(rig.apply_reviewed().await);
    let after = rig.target_bytes().unwrap();
    let paths = scan::diff_paths(&scan::semantic_diff(&value(OTHER_SERVERS), &value(&after)));
    assert_eq!(paths, ["mcpServers.agettalk"]);
}

#[tokio::test]
async fn sec_reg_08_bom_crlf_preserved() {
    let rig = Rig::new();
    let original = "\u{feff}{\r\n  \"theme\": \"dark\",\r\n  \"mcpServers\": {\r\n    \"other\": {\"command\": \"x\"}\r\n  }\r\n}\r\n";
    rig.write_target(original.as_bytes());
    done_of(rig.apply_reviewed().await);
    let after = String::from_utf8(rig.target_bytes().unwrap()).unwrap();
    assert!(after.starts_with('\u{feff}'));
    assert!(after.contains("\r\n"));
    assert!(!after.replace("\r\n", "").contains('\n'), "{after:?}");
}

#[tokio::test]
async fn sec_reg_08_no_token_in_config() {
    let rig = Rig::new();
    done_of(rig.apply_reviewed().await);
    let text = String::from_utf8(rig.target_bytes().unwrap()).unwrap();
    assert!(text.contains("${AGETTALK_MCP_TOKEN}"), "{text}");
    assert!(text.contains("http://127.0.0.1:47123/mcp"));
    // A static token, issued after: never in the file, the store, the audit or `Debug`.
    rig.store.state.lock().unwrap().registrations.clear();
    let review = review_of(
        rig.run(Command::McpStaticTokenIssue(McpStaticTokenIssue {
            profile_id: pid(ID),
            confirm: None,
        }))
        .await,
    );
    assert_eq!(review.word.as_str(), "읽기 토큰 발급");
    let r = rig
        .run(Command::McpStaticTokenIssue(McpStaticTokenIssue {
            profile_id: pid(ID),
            confirm: confirm_of(&review),
        }))
        .await;
    let shown = format!("{r:?}");
    let ConfigDone::McpStaticTokenIssued(issued) = done_of(r) else {
        panic!()
    };
    let token = issued.token.expose().to_owned();
    assert!(!shown.contains(&token), "{shown}");
    assert!(!String::from_utf8_lossy(&rig.target_bytes().unwrap()).contains(&token));
    let record = rig.store.state.lock().unwrap().registrations[0].clone();
    assert_eq!(record.static_token_hash, Some(sha256(token.as_bytes())));
    assert!(!format!("{record:?}").contains(&token));
    for a in rig.audits() {
        assert!(!a.detail.contains(&token), "{a:?}");
    }
    assert!(rig.tokens.live.lock().unwrap().contains_key(ID));
    // Once per agent; revoked at once.
    let r = rig
        .run(Command::McpStaticTokenIssue(McpStaticTokenIssue {
            profile_id: pid(ID),
            confirm: confirm_of(&review),
        }))
        .await;
    assert_eq!(code_of(r), ErrorCode::AlreadyExists);
    let done = done_of(
        rig.run(Command::McpStaticTokenRevoke(profile_ref(ID)))
            .await,
    );
    assert!(matches!(done, ConfigDone::McpStaticTokenRevoked(_)));
    assert!(rig.tokens.live.lock().unwrap().is_empty());
    assert!(rig.store.state.lock().unwrap().registrations.is_empty());
}

#[tokio::test]
async fn a_token_the_store_did_not_keep_is_not_live() {
    let rig = Rig::new();
    let review = review_of(
        rig.run(Command::McpStaticTokenIssue(McpStaticTokenIssue {
            profile_id: pid(ID),
            confirm: None,
        }))
        .await,
    );
    *rig.store.fail_next.lock().unwrap() = Some(StoreError::NotSaved);
    let r = rig
        .run(Command::McpStaticTokenIssue(McpStaticTokenIssue {
            profile_id: pid(ID),
            confirm: confirm_of(&review),
        }))
        .await;
    assert_eq!(code_of(r), ErrorCode::ConfigNotSaved);
    assert!(rig.tokens.live.lock().unwrap().is_empty());
}

fn token_issue(confirm: Option<ExecConfirm>) -> Command {
    Command::McpStaticTokenIssue(McpStaticTokenIssue {
        profile_id: pid(ID),
        confirm,
    })
}

/// Two issues of one agent at once (both reviewed): one at a time. The second waits for the
/// first's record, then sees its live token (`alreadyExists`): it never issues a token of its
/// own that would end the first one's, nor revokes it.
#[tokio::test]
async fn two_issues_at_once_go_one_after_the_other() {
    let rig = Rig::new();
    let review = review_of(rig.run(token_issue(None)).await);
    let (entered, release) = (
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(tokio::sync::Notify::new()),
    );
    *rig.store.hold.lock().unwrap() = Some((entered.clone(), release.clone()));
    let first = rig.run(token_issue(confirm_of(&review)));
    let second = async {
        entered.notified().await;
        let second = rig.run(token_issue(confirm_of(&review)));
        tokio::pin!(second);
        // It can't get past the first, which is in the middle of its record.
        let early = tokio::time::timeout(std::time::Duration::from_millis(200), &mut second).await;
        assert!(early.is_err(), "the second issue did not wait");
        assert_eq!(rig.tokens.issued.lock().unwrap().len(), 1);
        release.notify_one();
        second.await
    };
    let (first, second) = tokio::join!(first, second);
    let ConfigDone::McpStaticTokenIssued(issued) = done_of(first) else {
        panic!()
    };
    assert_eq!(code_of(second), ErrorCode::AlreadyExists);
    assert_eq!(rig.tokens.issued.lock().unwrap().len(), 1);
    let hash = sha256(issued.token.expose().as_bytes());
    assert_eq!(rig.tokens.live.lock().unwrap().get(ID), Some(&hash));
    let s = rig.store.state.lock().unwrap().clone();
    assert_eq!(s.registrations.len(), 1);
    assert_eq!(s.registrations[0].static_token_hash, Some(hash));
}

/// A refused record ends only the token that issue made: one issued for the agent after it
/// (here: by hand, as a later issue would) stays live.
#[tokio::test]
async fn a_refused_issue_revokes_only_its_own_token() {
    let rig = Rig::new();
    let review = review_of(rig.run(token_issue(None)).await);
    let (entered, release) = (
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(tokio::sync::Notify::new()),
    );
    *rig.store.hold.lock().unwrap() = Some((entered.clone(), release.clone()));
    let issue = rig.run(token_issue(confirm_of(&review)));
    let other = async {
        entered.notified().await;
        // Another token of this agent becomes live meanwhile; then the store refuses.
        let later = sha256(b"a later token");
        rig.tokens.live.lock().unwrap().insert(ID.to_owned(), later);
        *rig.store.fail_next.lock().unwrap() = Some(StoreError::NotSaved);
        release.notify_one();
        later
    };
    let (r, later) = tokio::join!(issue, other);
    assert_eq!(code_of(r), ErrorCode::ConfigNotSaved);
    assert_eq!(rig.tokens.live.lock().unwrap().get(ID), Some(&later));
}

/// The answer of an issue reaches nobody (the admin pipe's time limit dropped the request after
/// the token was issued): the token, shown nowhere else, ends and its record goes; the agent
/// may be issued one again.
#[tokio::test]
async fn an_issue_whose_answer_is_lost_is_taken_back() {
    let rig = Rig::new();
    let review = review_of(rig.run(token_issue(None)).await);
    let (entered, release) = (
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(tokio::sync::Notify::new()),
    );
    *rig.store.hold.lock().unwrap() = Some((entered.clone(), release.clone()));
    let answer = run_detached(
        rig.env.clone(),
        rig.world.clone(),
        token_issue(confirm_of(&review)),
        (),
    );
    entered.notified().await;
    drop(answer);
    release.notify_one();
    for _ in 0..2000 {
        if rig.audits().len() == 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let audits = rig.audits();
    assert_eq!(audits.len(), 2, "{audits:?}");
    assert!(
        audits[1].detail.ends_with("action=undelivered"),
        "{audits:?}"
    );
    assert!(rig.tokens.live.lock().unwrap().is_empty());
    assert!(rig.store.state.lock().unwrap().registrations.is_empty());
    // Issued again, delivered this time.
    let done = done_of(rig.run(token_issue(confirm_of(&review))).await);
    assert!(matches!(done, ConfigDone::McpStaticTokenIssued(_)));
    assert_eq!(rig.tokens.live.lock().unwrap().len(), 1);
}

/// A stored hash whose token died with a restart (or the lock) is shown as expired and may be
/// issued again; the new hash replaces the old record.
#[tokio::test]
async fn an_expired_token_is_shown_and_issued_again() {
    let rig = Rig::new();
    let status = |r: CommandResult| match r {
        CommandResult::Ok(OkResult::McpStatus(s)) => s,
        other => panic!("{other:?}"),
    };
    let issue = |confirm| {
        Command::McpStaticTokenIssue(McpStaticTokenIssue {
            profile_id: pid(ID),
            confirm,
        })
    };
    let review = review_of(rig.run(issue(None)).await);
    let ConfigDone::McpStaticTokenIssued(first) =
        done_of(rig.run(issue(confirm_of(&review))).await)
    else {
        panic!()
    };
    let s = status(rig.run(Command::McpStatus(Empty {})).await);
    let a = &s.agents.as_slice()[0];
    assert_eq!(
        (a.connection, a.static_token),
        (McpConnection::StaticRo, true)
    );
    // The Bridge restarts: the hash stays stored, the token is gone.
    rig.tokens.live.lock().unwrap().clear();
    let s = status(rig.run(Command::McpStatus(Empty {})).await);
    let a = &s.agents.as_slice()[0];
    assert_eq!(
        (a.connection, a.static_token),
        (McpConnection::StaticExpired, false)
    );
    // Issued again (not `alreadyExists`): the record holds the new hash only.
    let review = review_of(rig.run(issue(None)).await);
    let ConfigDone::McpStaticTokenIssued(second) =
        done_of(rig.run(issue(confirm_of(&review))).await)
    else {
        panic!()
    };
    assert_ne!(first.token.expose(), second.token.expose());
    let records = rig.store.state.lock().unwrap().registrations.clone();
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0].static_token_hash,
        Some(sha256(second.token.expose().as_bytes()))
    );
    let s = status(rig.run(Command::McpStatus(Empty {})).await);
    let a = &s.agents.as_slice()[0];
    assert_eq!(
        (a.connection, a.static_token),
        (McpConnection::StaticRo, true)
    );
    // Live again: a third issue is refused until revoked.
    let r = rig.run(issue(confirm_of(&review))).await;
    assert_eq!(code_of(r), ErrorCode::AlreadyExists);
}

// ------------------------------------------------------------------ the store refuses

#[tokio::test]
async fn a_refused_record_puts_the_file_back() {
    let rig = Rig::new();
    rig.write_target(OTHER_SERVERS);
    let plan = rig.preview().await.plan.unwrap();
    *rig.store.fail_next.lock().unwrap() = Some(StoreError::NotSaved);
    let r = rig
        .run(Command::McpApply(McpApply {
            profile_id: pid(ID),
            expected_before_hash: plan.before_hash,
            confirm: Some(ExecConfirm {
                word: plan.word,
                review: plan.review,
            }),
        }))
        .await;
    assert_eq!(code_of(r), ErrorCode::ConfigNotSaved);
    assert_eq!(rig.target_bytes().as_deref(), Some(OTHER_SERVERS));
    // Put back: the backup it wrote is gone too (no record names it).
    assert!(rig.backups().is_empty());
    // Unknown: the file stays as written, and the answer says so.
    let plan = rig.preview().await.plan.unwrap();
    *rig.store.fail_next.lock().unwrap() = Some(StoreError::SaveUnknown);
    let r = rig
        .run(Command::McpApply(McpApply {
            profile_id: pid(ID),
            expected_before_hash: plan.before_hash,
            confirm: Some(ExecConfirm {
                word: plan.word,
                review: plan.review,
            }),
        }))
        .await;
    assert_eq!(code_of(r), ErrorCode::ConfigSaveUnknown);
    // A record may name its backup: it stays.
    assert_eq!(rig.backups().len(), 1);
}

// ------------------------------------------------------------------ the owner's records

#[tokio::test]
async fn a_feature_is_turned_on_after_its_word() {
    let rig = Rig::new();
    let set = |on: bool, rev: u64, confirm| {
        Command::McpFeatureSet(McpFeatureSet {
            feature: McpFeature::Delegation,
            on,
            expected_revision: SafeU64::new(rev).unwrap(),
            confirm,
        })
    };
    // A stale screen.
    assert_eq!(
        code_of(rig.run(set(true, 0, None)).await),
        ErrorCode::ItemNotFound
    );
    let review = review_of(rig.run(set(true, 1, None)).await);
    assert_eq!(
        (review.action, review.word.as_str()),
        (McpReviewAction::FeatureOn, "기능 켜기")
    );
    assert!(review.detail.as_str().contains("mcp_read (off)"));
    assert_eq!(rig.store.writes.load(Ordering::SeqCst), 0);
    let done = done_of(rig.run(set(true, 1, confirm_of(&review))).await);
    assert!(matches!(done, ConfigDone::McpFeatureSaved(ref s) if s.on && s.revision.get() == 2));
    // Off needs no word.
    let done = done_of(rig.run(set(false, 2, None)).await);
    assert!(matches!(done, ConfigDone::McpFeatureSaved(ref s) if !s.on));
    let a = rig.audits();
    assert_eq!(a[0].detail, "feature=delegation_read on=1");
    assert_eq!(a[1].detail, "feature=delegation_read on=0");
}

/// Turning the browser on for an agent (owner decision 2026-12-17): the four switches it needs,
/// never remote control; the review digest moves with the switches; one write, one plain audit
/// entry, other switches kept; nothing to do when they are on already.
#[tokio::test]
async fn the_browser_switches_are_turned_on_with_the_profile() {
    use super::logic::{browser_switches_digest, browser_switches_off, browser_switches_on};
    let rig = Rig::new();
    rig.store.state.lock().unwrap().features = Some(AiFeatures {
        owner_toggles: BTreeMap::from([
            (Feature::McpServer.as_str().to_owned(), true),
            (Feature::McpPost.as_str().to_owned(), true),
        ]),
        revision: 3,
    });
    let (rev, off) = browser_switches_off(&rig.env).await.unwrap();
    assert_eq!(rev, 3);
    assert_eq!(
        off,
        vec![
            Feature::McpBrowser,
            Feature::BrowserCredentials,
            Feature::BrowserLiveView
        ]
    );
    let d = browser_switches_digest(rev, &off);
    assert_ne!(d, browser_switches_digest(rev + 1, &off));
    assert_ne!(d, browser_switches_digest(rev, &off[..2]));

    assert!(browser_switches_on(&rig.env, &off, ID).await.unwrap());
    let toggles = rig.store.state.lock().unwrap().features.clone().unwrap();
    assert_eq!(toggles.revision, 4);
    for f in [
        Feature::McpServer,
        Feature::McpPost,
        Feature::McpBrowser,
        Feature::BrowserCredentials,
        Feature::BrowserLiveView,
    ] {
        assert_eq!(toggles.owner_toggles.get(f.as_str()), Some(&true), "{f:?}");
    }
    assert!(
        !toggles
            .owner_toggles
            .contains_key(Feature::BrowserRemoteControl.as_str())
    );
    let a = rig.audits();
    assert_eq!(a.len(), 1);
    assert_eq!(
        a[0].detail,
        format!(
            "feature={} feature={} feature={} on=1 profile={ID}",
            Feature::McpBrowser.as_str(),
            Feature::BrowserCredentials.as_str(),
            Feature::BrowserLiveView.as_str()
        )
    );
    // On already: nothing written.
    let (_, off) = browser_switches_off(&rig.env).await.unwrap();
    assert!(off.is_empty());
    assert!(!browser_switches_on(&rig.env, &BROWSER, ID).await.unwrap());
    assert_eq!(rig.audits().len(), 1);
}

const BROWSER: [Feature; 4] = super::logic::BROWSER_SWITCHES;

#[tokio::test]
async fn the_port_and_the_verified_versions() {
    let rig = Rig::new();
    let port = |p: u16, rev: u64| {
        Command::McpPortSet(McpPortSet {
            port: p,
            expected_revision: SafeU64::new(rev).unwrap(),
        })
    };
    assert_eq!(
        code_of(rig.run(port(80, 0)).await),
        ErrorCode::InvalidSetting
    );
    let done = done_of(rig.run(port(47200, 0)).await);
    assert!(matches!(done, ConfigDone::McpPortSaved(ref s) if s.port == 47200));
    // The preview uses it.
    let p = rig.preview().await;
    assert!(p.plan.unwrap().diff_text.as_str().contains("47200"));

    let status = |r: CommandResult| match r {
        CommandResult::Ok(OkResult::McpStatus(s)) => s,
        other => panic!("{other:?}"),
    };
    let s = status(rig.run(Command::McpStatus(Empty {})).await);
    assert_eq!((s.port, s.port_saved), (47200, true));
    let rev = s.verified_revision.get();
    let set = |v: &str, rev: u64, confirm| {
        Command::CliVerifiedSet(CliVerifiedSet {
            adapter: McpAdapter::Codex,
            version: McpVersionText::new(v.to_owned()).unwrap(),
            expected_revision: SafeU64::new(rev).unwrap(),
            confirm,
        })
    };
    assert_eq!(
        code_of(rig.run(set("1.0", rev, None)).await),
        ErrorCode::InvalidSetting
    );
    assert_eq!(
        code_of(rig.run(set("0.46.0", rev + 1, None)).await),
        ErrorCode::ItemNotFound
    );
    let review = review_of(rig.run(set("0.46.0", rev, None)).await);
    assert_eq!(review.word.as_str(), "실제 확인 완료");
    let done = done_of(rig.run(set("0.46.0", rev, confirm_of(&review))).await);
    let ConfigDone::CliVerifiedSaved(saved) = done else {
        panic!("{done:?}")
    };
    let s = status(rig.run(Command::McpStatus(Empty {})).await);
    assert_eq!(s.verified_revision, saved.revision);
    assert_eq!(s.verified.as_slice().len(), 2);
    // Listed already: refused before any review.
    let r = rig.run(set("0.46.0", saved.revision.get(), None)).await;
    assert_eq!(code_of(r), ErrorCode::AlreadyExists);
    let done = done_of(
        rig.run(Command::CliVerifiedRemove(CliVerifiedRemove {
            adapter: McpAdapter::Codex,
            version: McpVersionText::new("0.46.0".to_owned()).unwrap(),
            expected_revision: saved.revision,
        }))
        .await,
    );
    assert!(matches!(done, ConfigDone::CliVerifiedRemoved(ref r) if r.revision.get() == rev));
}

#[tokio::test]
async fn the_status_shows_each_connection() {
    let rig = Rig::new();
    let status = |r: CommandResult| match r {
        CommandResult::Ok(OkResult::McpStatus(s)) => s,
        other => panic!("{other:?}"),
    };
    let s = status(rig.run(Command::McpStatus(Empty {})).await);
    assert_eq!(s.features.as_slice().len(), 17);
    // The phone attachment switch is on by default (design `attachments.md` §12 item 1).
    let attach = s.features.as_slice()[16];
    assert_eq!(attach.feature, McpFeature::PhoneAttach);
    assert!(attach.built && attach.owner_on && attach.effective);
    assert_eq!((s.port, s.port_saved), (47123, false));
    let a = &s.agents.as_slice()[0];
    assert_eq!(
        (
            a.connection,
            a.target_file.as_str(),
            a.detected_version.clone()
        ),
        (McpConnection::None, "~/.claude.json", None)
    );
    done_of(rig.apply_reviewed().await);
    let s = status(rig.run(Command::McpStatus(Empty {})).await);
    let a = &s.agents.as_slice()[0];
    assert_eq!(a.connection, McpConnection::Auto);
    assert_eq!(
        a.detected_version.as_ref().map(McpVersionText::as_str),
        Some("1.0.50")
    );
    assert!(a.verified && !a.lane_running && !a.static_token);
    // Pasted by hand from the guide (no record): manual.
    rig.store.state.lock().unwrap().registrations.clear();
    let s = status(rig.run(Command::McpStatus(Empty {})).await);
    assert_eq!(s.agents.as_slice()[0].connection, McpConnection::Manual);
}

/// Every audit detail is `key=value` of the allowed characters: no path, no token.
#[tokio::test]
async fn every_audit_detail_is_plain() {
    let rig = Rig::new();
    rig.write_target(OTHER_SERVERS);
    done_of(rig.apply_reviewed().await);
    done_of(rig.run(Command::McpRemove(profile_ref(ID))).await);
    done_of(rig.apply_reviewed().await);
    done_of(
        rig.run(Command::McpRestore(McpRestore {
            profile_id: pid(ID),
            confirm: None,
        }))
        .await,
    );
    let home = rig.home.to_string_lossy().into_owned();
    let audits = rig.audits();
    assert_eq!(audits.len(), 4);
    for a in audits {
        assert!(bridge_storage::check_audit_detail(&a.detail), "{a:?}");
        assert!(!a.detail.contains(&home) && !a.detail.contains('\\') && !a.detail.contains('/'));
        for pair in a.detail.split(' ') {
            let (k, v) = pair.split_once('=').expect("key=value");
            assert!(!k.is_empty() && !v.is_empty(), "{pair}");
            assert!(
                v.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-')),
                "{pair}"
            );
        }
    }
}

// ------------------------------------------------------------------ the write itself

/// `mcpApply` of `plan` with the typed word.
fn reviewed_apply(plan: &bridge_admin::proto::McpPlan) -> Command {
    Command::McpApply(McpApply {
        profile_id: pid(ID),
        expected_before_hash: plan.before_hash.clone(),
        confirm: Some(ExecConfirm {
            word: plan.word.clone(),
            review: plan.review.clone(),
        }),
    })
}

fn live_probe(f: impl Fn() -> Option<Live> + Send + Sync + 'static) -> Option<LiveProbe> {
    Some(Arc::new(f))
}

/// The request goes away (the admin pipe's time limit) after the file was written and before
/// the record is: the command still ends as one. File, record, backup and audit agree.
#[tokio::test]
async fn a_dropped_apply_still_finishes_as_one() {
    let rig = Rig::new();
    rig.write_target(OTHER_SERVERS);
    let plan = rig.preview().await.plan.expect("a plan");
    let (entered, release) = (
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(tokio::sync::Notify::new()),
    );
    *rig.store.hold.lock().unwrap() = Some((entered.clone(), release.clone()));
    let answer = run_detached(
        rig.env.clone(),
        rig.world.clone(),
        reviewed_apply(&plan),
        (),
    );
    entered.notified().await;
    drop(answer);
    release.notify_one();
    for _ in 0..2000 {
        if rig.audits().len() == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let s = rig.store.state.lock().unwrap().clone();
    let rec = s
        .registrations
        .iter()
        .find(|r| r.agent_profile_id == ID)
        .expect("recorded although nobody waited");
    let now = rig.target_bytes().expect("written");
    assert_eq!(rec.hash_after_write, Some(sha256(&now)));
    assert!(value(&now)["mcpServers"]["agettalk"].is_object());
    assert_eq!(rig.audits().len(), 1);
    assert_eq!(rec.backup_ids, rig.backups());
    let backup = Backups::open(&rig.data)
        .unwrap()
        .read(rec.backup_ids.last().unwrap())
        .unwrap();
    assert_eq!(backup.as_deref(), Some(OTHER_SERVERS));
}

/// The lock and the lanes are read again right before the rename: a lock set or a lane
/// started after the snapshot (during detection or the review) refuses the write, and no
/// temporary file or backup is left.
#[tokio::test]
async fn a_lock_or_lane_after_the_snapshot_refuses_the_write() {
    let mut rig = Rig::new();
    rig.write_target(OTHER_SERVERS);
    let plan = rig.preview().await.plan.expect("a plan");
    let (home, data) = (tree(&rig.home), tree(&rig.data));
    rig.world.live = live_probe(|| {
        Some(Live {
            locked: true,
            running: BTreeSet::new(),
        })
    });
    assert_eq!(
        code_of(rig.run(reviewed_apply(&plan)).await),
        ErrorCode::ConfigLocked
    );
    assert_eq!(
        (tree(&rig.home), tree(&rig.data)),
        (home.clone(), data.clone())
    );
    rig.world.live = live_probe(|| {
        Some(Live {
            locked: false,
            running: [AdapterId::Claude].into(),
        })
    });
    let m = manual_of(rig.run(reviewed_apply(&plan)).await);
    assert_eq!((m.reason, m.written), (McpReason::LaneRunning, false));
    assert_eq!(
        (tree(&rig.home), tree(&rig.data)),
        (home.clone(), data.clone())
    );
    // The daemon's state can't be read: refused too.
    rig.world.live = live_probe(|| None);
    assert_eq!(
        code_of(rig.run(reviewed_apply(&plan)).await),
        ErrorCode::Internal
    );
    assert_eq!((tree(&rig.home), tree(&rig.data)), (home, data));
    assert_eq!(rig.store.writes.load(Ordering::SeqCst), 0);
    // Another CLI's lane does not matter.
    rig.world.live = live_probe(|| {
        Some(Live {
            locked: false,
            running: [AdapterId::Codex].into(),
        })
    });
    done_of(rig.run(reviewed_apply(&plan)).await);
}

/// The CLI writes its file after the new bytes are staged and before the rename: the compare
/// right before the rename refuses, the CLI's bytes stay, and the temporary file is gone.
#[tokio::test]
async fn a_file_changed_right_before_the_rename_is_not_replaced() {
    let mut rig = Rig::new();
    rig.write_target(OTHER_SERVERS);
    let plan = rig.preview().await.plan.expect("a plan");
    // The preview asks the owner to close the CLI first.
    assert!(
        plan.diff_text
            .as_str()
            .starts_with("Close every claude window before you type the word")
    );
    let target = rig.target();
    let cli: &'static [u8] = br#"{"theme":"light"}"#;
    rig.world.live = live_probe(move || {
        // The staged file is there now, next to the target.
        let dir = target.parent().unwrap();
        let staged = std::fs::read_dir(dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .count();
        assert_eq!(staged, 1);
        std::fs::write(&target, cli).unwrap();
        Some(Live::default())
    });
    let m = manual_of(rig.run(reviewed_apply(&plan)).await);
    assert_eq!(
        (m.reason, m.written),
        (McpReason::ChangedSinceReview, false)
    );
    assert_eq!(rig.target_bytes().as_deref(), Some(cli));
    assert_eq!(
        tree(&rig.home).into_keys().collect::<Vec<_>>(),
        vec![rig.target()]
    );
    assert!(rig.backups().is_empty());
    assert_eq!(rig.store.writes.load(Ordering::SeqCst), 0);
}

/// Two agents of one CLI share its `agettalk` entry: removing one's registration keeps the
/// entry (only the record goes), and a restore that would take it from the other is refused.
#[tokio::test]
async fn a_shared_entry_stays_for_the_other_agent() {
    let mut rig = Rig::new();
    rig.write_target(OTHER_SERVERS);
    done_of(rig.apply_reviewed().await);
    let mut other = rig.world.agents[0].clone();
    other.id = OTHER_ID.into();
    rig.world.agents.push(other);
    {
        let mut s = rig.store.state.lock().unwrap();
        let mut rec = s.registrations[0].clone();
        rec.agent_profile_id = OTHER_ID.into();
        s.registrations.push(rec);
    }
    let written = rig.target_bytes();
    let backups = rig.backups();
    let m = manual_of(
        rig.run(Command::McpRestore(McpRestore {
            profile_id: pid(ID),
            confirm: None,
        }))
        .await,
    );
    assert_eq!((m.reason, m.written), (McpReason::NotOwned, false));
    let done = done_of(rig.run(Command::McpRemove(profile_ref(ID))).await);
    assert!(matches!(done, ConfigDone::McpRemoved(ref w) if !w.changed && w.backup.is_none()));
    assert_eq!(rig.target_bytes(), written);
    assert_eq!(rig.backups(), backups);
    let s = rig.store.state.lock().unwrap().clone();
    assert_eq!(s.registrations.len(), 1);
    assert_eq!(s.registrations[0].agent_profile_id, OTHER_ID);
}

/// A record the store refuses: no backup is deleted (they go only once a record names the
/// ones kept).
#[tokio::test]
async fn backups_are_pruned_only_after_the_record_is_stored() {
    let rig = Rig::new();
    for i in 0..5 {
        rig.write_target(format!(r#"{{"n":{i}}}"#).as_bytes());
        done_of(rig.apply_reviewed().await);
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    let five = rig.backups();
    assert_eq!(five.len(), 5);
    rig.write_target(br#"{"n":9}"#);
    *rig.store.fail_next.lock().unwrap() = Some(StoreError::NotSaved);
    let r = rig.apply_reviewed().await;
    assert_eq!(code_of(r), ErrorCode::ConfigNotSaved);
    // Put back, and all six backups are still there (the five and the new one).
    assert_eq!(rig.target_bytes().as_deref(), Some(&br#"{"n":9}"#[..]));
    // The file is back as it was, and the backup this apply wrote is gone with it (nothing
    // names it); the five are all still there.
    assert_eq!(rig.backups(), five);
}

/// Backups are per CLI, records per agent: pruning never deletes a backup another agent of the
/// same CLI still names (as the one its restore would put back).
#[tokio::test]
async fn a_backup_another_agent_names_is_never_pruned() {
    use bridge_rooms::mcp_reg::MAX_BACKUP_GENERATIONS;
    let rig = Rig::new();
    rig.write_target(br#"{"n":0}"#);
    done_of(rig.apply_reviewed().await);
    // The other agent of this CLI recorded the first backup as its own.
    let first = rig.backups();
    assert_eq!(first.len(), 1);
    {
        let mut s = rig.store.state.lock().unwrap();
        let mut rec = s.registrations[0].clone();
        rec.agent_profile_id = OTHER_ID.into();
        rec.backup_ids = first.clone();
        s.registrations.push(rec);
    }
    for i in 1..=MAX_BACKUP_GENERATIONS + 2 {
        rig.write_target(format!(r#"{{"n":{i}}}"#).as_bytes());
        done_of(rig.apply_reviewed().await);
    }
    let now = rig.backups();
    assert!(now.contains(&first[0]), "{now:?}");
    assert_eq!(now.len(), MAX_BACKUP_GENERATIONS + 1);
    let mine = rig
        .store
        .state
        .lock()
        .unwrap()
        .registrations
        .iter()
        .find(|r| r.agent_profile_id == ID)
        .unwrap()
        .backup_ids
        .clone();
    assert_eq!(mine.len(), MAX_BACKUP_GENERATIONS);
    assert!(mine.iter().all(|b| now.contains(b)));
}

/// Backups written in the same millisecond still sort in the order they were written (a
/// counter, not their random part), so "the newest" is always the last one written.
#[test]
fn backups_in_one_millisecond_keep_their_order() {
    let root = TestRoot::new();
    let data = root.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    let b = Backups::open(&data).unwrap();
    let ids: Vec<String> = (0..20)
        .map(|_| b.write(AdapterId::Codex, Some(b"x"), 1_000).unwrap())
        .collect();
    assert_eq!(b.list(AdapterId::Codex), ids);
    // A clock that goes back does not put a new one first either.
    let late = b.write(AdapterId::Codex, None, 1).unwrap();
    assert_eq!(b.list(AdapterId::Codex).last(), Some(&late));
    assert_eq!(b.newest(AdapterId::Codex).last(), Some(&late));
}

// ------------------------------------------------------------------ per-lane config (2026-12-11)

/// Claude Code and Codex lanes get the server on their own command line: an entry in the user
/// config only makes the owner's other sessions fail with HTTP 401. The migration: an old entry
/// the Bridge wrote (by an earlier build) is shown, nothing new is applied, and "제거" takes it
/// out through the reviewed backup path (a temporary home: never the owner's real file).
#[tokio::test]
async fn a_per_lane_cli_gets_no_entry_and_its_old_one_is_removed() {
    use super::logic::lane_config;
    assert!(
        lane_config(AdapterId::Claude)
            && lane_config(AdapterId::Codex)
            && lane_config(AdapterId::Gemini)
    );

    let mut rig = Rig::new();
    rig.write_target(OTHER_SERVERS);
    // An earlier build wrote the user-scope entry.
    done_of(rig.apply_reviewed().await);
    let written = rig.target_bytes().unwrap();
    assert!(value(&written)["mcpServers"]["agettalk"].is_object());
    rig.env.lane_config = lane_config;

    let status = match rig.run(Command::McpStatus(Empty {})).await {
        CommandResult::Ok(OkResult::McpStatus(s)) => s,
        other => panic!("{other:?}"),
    };
    let a = &status.agents.as_slice()[0];
    assert!(a.lane_config);
    assert_eq!(a.connection, McpConnection::Auto, "the old entry is shown");

    // Nothing to apply: no plan, `laneConfig`, and the guide is the removal one.
    let p = rig.preview().await;
    assert_eq!(
        (p.plan.is_none(), p.auto_apply, p.reason),
        (true, false, Some(McpReason::LaneConfig))
    );
    let snippets: Vec<&str> = p
        .guide
        .steps
        .as_slice()
        .iter()
        .map(|s| s.snippet.as_str())
        .collect();
    assert!(
        snippets.contains(&"claude mcp remove agettalk --scope user"),
        "{snippets:?}"
    );
    assert!(
        !snippets.iter().any(|s| s.contains("mcp add")),
        "{snippets:?}"
    );
    let m = manual_of(
        rig.run(Command::McpApply(McpApply {
            profile_id: pid(ID),
            expected_before_hash: bridge_admin::proto::Sha256Hex::new(format!(
                "sha256:{}",
                hex(&sha256(&written))
            ))
            .unwrap(),
            confirm: None,
        }))
        .await,
    );
    assert_eq!((m.reason, m.written), (McpReason::LaneConfig, false));
    assert_eq!(rig.target_bytes().as_deref(), Some(written.as_slice()));
    let CommandResult::Ok(OkResult::McpDetected(d)) =
        rig.run(Command::McpDetect(profile_ref(ID))).await
    else {
        panic!("detect");
    };
    assert_eq!(
        (d.auto_apply, d.reason),
        (false, Some(McpReason::LaneConfig))
    );

    // "제거": the old entry goes, with a backup; the owner's other servers stay.
    let backups = rig.backups().len();
    let done = done_of(rig.run(Command::McpRemove(profile_ref(ID))).await);
    assert!(matches!(done, ConfigDone::McpRemoved(ref w) if w.changed && w.backup.is_some()));
    assert_eq!(value(&rig.target_bytes().unwrap()), value(OTHER_SERVERS));
    assert_eq!(rig.backups().len(), backups + 1);
    let status = match rig.run(Command::McpStatus(Empty {})).await {
        CommandResult::Ok(OkResult::McpStatus(s)) => s,
        other => panic!("{other:?}"),
    };
    assert_eq!(status.agents.as_slice()[0].connection, McpConnection::None);

    // Pasted by hand (no record): not removed by the Bridge; the guide says how.
    let hand = br#"{"mcpServers":{"agettalk":{"type":"http","url":"http://127.0.0.1:47123/mcp"}}}"#;
    rig.write_target(hand);
    let m = manual_of(rig.run(Command::McpRemove(profile_ref(ID))).await);
    assert_eq!(m.reason, McpReason::NothingRecorded);
    assert!(
        m.guide
            .steps
            .as_slice()
            .iter()
            .any(|s| s.snippet.as_str() == "claude mcp remove agettalk --scope user")
    );
    assert_eq!(rig.target_bytes().as_deref(), Some(hand.as_slice()));
}

/// Gemini CLI lanes get the server per lane too (a project settings file in the lane's room
/// folder): nothing is applied to `~/.gemini/settings.json`, and the guide tells how to remove an
/// old user-scope entry and to trust the room folders.
#[tokio::test]
async fn a_gemini_agent_gets_no_entry_and_the_removal_and_trust_guide() {
    use super::logic::lane_config;
    let mut rig = Rig::new();
    rig.env.lane_config = lane_config;
    rig.world.agents[0].adapter = Some(AdapterId::Gemini);
    let gemini_file = rig.home.join(".gemini").join("settings.json");

    let p = rig.preview().await;
    assert_eq!(
        (p.plan.is_none(), p.auto_apply, p.reason),
        (true, false, Some(McpReason::LaneConfig))
    );
    let steps: Vec<(&str, &str)> = p
        .guide
        .steps
        .as_slice()
        .iter()
        .map(|s| (s.title.as_str(), s.snippet.as_str()))
        .collect();
    assert_eq!(steps.len(), 3, "{steps:?}");
    assert!(steps[0].1.contains(".gemini/settings.json"), "{steps:?}");
    assert!(
        steps[1]
            .1
            .starts_with("gemini mcp remove agettalk --scope user"),
        "{steps:?}"
    );
    assert!(steps[2].1.contains("Trust parent folder"), "{steps:?}");
    assert!(!steps.iter().any(|s| s.1.contains("mcp add")), "{steps:?}");

    let m = manual_of(
        rig.run(Command::McpApply(McpApply {
            profile_id: pid(ID),
            expected_before_hash: bridge_admin::proto::Sha256Hex::new(format!(
                "sha256:{}",
                hex(&sha256(b""))
            ))
            .unwrap(),
            confirm: None,
        }))
        .await,
    );
    assert_eq!((m.reason, m.written), (McpReason::LaneConfig, false));
    assert!(!gemini_file.exists());
}

/// `execProfileModelSet` with the browser on (owner decision 2026-12-17, `admin/ai.rs`
/// `browser_run`): the switches still off are listed (`featuresOn`) and bound to the review,
/// also when the profile already had the browser (the retry); a switch changed in between gives
/// another binding; once saved they are turned on; a switch write that fails, or the lock, is
/// said (`execProfileModelSavedSwitchesOff`), never a plain success; all on: nothing extra.
#[tokio::test]
async fn a_browser_profile_change_offers_and_turns_on_the_switches() {
    use bridge_admin::proto::{ConfigSave, ConfigSaved};
    use bridge_rooms::exec_profile::{ExecAgentContent, McpAccess};
    use crate::admin::ai::browser_run;
    use crate::rooms::exec::ExecChange;

    let rig = Rig::new();
    let content = ExecAgentContent {
        mcp: Some(McpAccess::RW_BROWSER),
        ..ExecAgentContent::default()
    };
    let change = || ExecChange::content(ID.to_owned(), content.clone(), [0; 32], None);
    let saved = || {
        CommandResult::Ok(OkResult::ConfigSaved(ConfigSaved {
            change: ConfigDone::ExecProfileModelSaved(ExecProfileRef { profile_id: pid(ID) }),
            save: ConfigSave::Saved,
        }))
    };
    let unlocked = || false;
    // What the run is given: the switches listed and the extra bound.
    let seen = Arc::new(Mutex::new(Vec::<(Vec<Feature>, Option<[u8; 32]>)>::new()));
    let exec = |answer: CommandResult| {
        let seen = seen.clone();
        move |c: ExecChange, on: Vec<Feature>| {
            seen.lock().unwrap().push((on, c.review_extra_for_test()));
            std::future::ready(answer)
        }
    };
    // Any other answer (a review) is passed on as it is.
    let review = crate::admin::map::internal;

    // All four off: listed and bound; a review changes nothing.
    rig.store.state.lock().unwrap().features = Some(AiFeatures {
        owner_toggles: BTreeMap::new(),
        revision: 1,
    });
    let r = browser_run(Some(&rig.env), &unlocked, change(), ID, exec(review())).await;
    assert_eq!(r, review());
    let (on, first) = seen.lock().unwrap()[0].clone();
    assert_eq!(on, BROWSER.to_vec());
    assert!(first.is_some());
    assert_eq!(rig.store.writes.load(Ordering::SeqCst), 0);
    // A switch changed in between: another binding (the confirmation is a new review).
    rig.store.state.lock().unwrap().features = Some(AiFeatures {
        owner_toggles: BTreeMap::from([(Feature::McpServer.as_str().to_owned(), true)]),
        revision: 2,
    });
    browser_run(Some(&rig.env), &unlocked, change(), ID, exec(review())).await;
    let (on, second) = seen.lock().unwrap()[1].clone();
    assert_eq!(on, BROWSER[1..].to_vec());
    assert_ne!(second, first);

    // The switch write fails after the save: said, with the switches still off.
    *rig.store.fail_next.lock().unwrap() = Some(StoreError::NotSaved);
    let r = browser_run(Some(&rig.env), &unlocked, change(), ID, exec(saved())).await;
    let CommandResult::Ok(OkResult::ConfigSaved(ConfigSaved {
        change: ConfigDone::ExecProfileModelSavedSwitchesOff(off),
        save: ConfigSave::Saved,
    })) = r
    else {
        panic!("{r:?}")
    };
    assert_eq!(off.profile_id, pid(ID));
    assert_eq!(
        off.features_off.as_slice(),
        [
            McpFeature::McpBrowser,
            McpFeature::BrowserCredentials,
            McpFeature::BrowserLiveView
        ]
    );
    // The lock came on before the switches: the same.
    let locked = || true;
    let r = browser_run(Some(&rig.env), &locked, change(), ID, exec(saved())).await;
    assert!(
        matches!(
            &r,
            CommandResult::Ok(OkResult::ConfigSaved(ConfigSaved {
                change: ConfigDone::ExecProfileModelSavedSwitchesOff(_),
                ..
            }))
        ),
        "{r:?}"
    );
    assert_eq!(rig.store.writes.load(Ordering::SeqCst), 0);

    // The retry (profile already with the browser) saved: they are turned on, one write.
    let r = browser_run(Some(&rig.env), &unlocked, change(), ID, exec(saved())).await;
    assert_eq!(r, saved());
    assert_eq!(rig.store.writes.load(Ordering::SeqCst), 1);
    let (_, off) = crate::admin::mcp_reg::browser_switches_off(&rig.env).await.unwrap();
    assert!(off.is_empty());

    // All on: nothing listed, nothing bound, the plain answer.
    let n = seen.lock().unwrap().len();
    let r = browser_run(Some(&rig.env), &unlocked, change(), ID, exec(saved())).await;
    assert_eq!(r, saved());
    assert_eq!(seen.lock().unwrap()[n], (Vec::new(), None));
    assert_eq!(rig.store.writes.load(Ordering::SeqCst), 1);
}
