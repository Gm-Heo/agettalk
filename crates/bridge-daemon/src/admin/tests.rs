//! Short critical tests of the admin server, with real pipes and the real typed client from
//! `bridge_admin`, in this process. The pipes are named after new folders below
//! `AGETTALK_ADMIN_TEST_ROOT` (on D, set by `.work/env.sh`); the stores are below
//! `AGETTALK_TEST_ROOT`. Nothing here can end or abort the process: the injected panics are
//! caught by the daemon (`catch_unwind`), as in its own tests.

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use bridge_admin::process_token::check_current_process;
use bridge_admin::proto::{
    Action, AttemptProblem, ClientKind, Command, DeviceId, DeviceRef, DisplayName, EmergencyUnlock,
    Empty, ErrorCode, ForceRisk, ForceWarningScreen, FrozenPersistence, LockEpoch,
    NotStartedReason, OkResult, OperationHandle, OperationStatus, Outcome, PairingApprove,
    PairingId, ReadResult, Refusal, RefusedCode, RunningOperations, Sas, SavingStopped, SessionId,
    SessionRef, Shown, ShutdownConcerns, ShutdownMeaning, StateLog, UnsavedCounts, UnsavedItem,
    UnsavedObserved, Version, decode_request,
};
use bridge_admin::transport::{
    AdminListener, AdminTarget, ChangeResult, ForceResult, LOCK_NOW_TOTAL, LastAttempt,
    LockNowResult, NothingThisTime, OpenError, Session, StopResult, lock_now, stop_gracefully,
};
use bridge_security::registry::DeviceRecord;
use bridge_storage::FaultPoint;
use bridge_storage::test_support::TestRoot;
use time::OffsetDateTime;

use super::table::{self, EndGuard, First};
use super::{AdminServer, start_in};
use crate::bridge::tests::Phone;
use crate::hooks::HookPoint;
use crate::saves::{SaveState, ShutdownPhase};
use crate::{Bridge, BridgeConfig, BridgeHandle};

const T: Duration = Duration::from_secs(10);

async fn within<F: std::future::Future>(f: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(60), f)
        .await
        .expect("timed out")
}

/// A new folder below `AGETTALK_ADMIN_TEST_ROOT`, deleted at the end. There is no default.
struct PipeDir(PathBuf);

impl PipeDir {
    fn new() -> Self {
        let root = std::env::var_os("AGETTALK_ADMIN_TEST_ROOT")
            .filter(|r| !r.is_empty())
            .expect("AGETTALK_ADMIN_TEST_ROOT is not set (source .work/env.sh)");
        let root = PathBuf::from(root);
        let text = root.to_string_lossy().to_ascii_uppercase();
        assert!(
            root.is_absolute() && !text.starts_with("C:"),
            "AGETTALK_ADMIN_TEST_ROOT must be a full path that isn't on C"
        );
        let dir = root.join(format!("s4-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir(&dir).unwrap();
        PipeDir(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn target(&self) -> AdminTarget {
        AdminTarget::for_existing_dir(&self.0, &check_current_process().unwrap()).unwrap()
    }
}

impl Drop for PipeDir {
    /// The listener's threads close the folder shortly after it was dropped.
    fn drop(&mut self) {
        for _ in 0..100 {
            if std::fs::remove_dir_all(&self.0).is_ok() || !self.0.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn config(root: &TestRoot) -> BridgeConfig {
    BridgeConfig {
        data_dir: Some(root.data()),
        record_root: Some(root.record_root()),
        service_addr: "127.0.0.1:0".parse().unwrap(),
        pairing_addr: "127.0.0.1:0".parse().unwrap(),
        ..BridgeConfig::default()
    }
}

async fn serve(h: &BridgeHandle, pipe: &PipeDir) -> AdminServer {
    let process = check_current_process().unwrap();
    let dir = pipe.path().to_path_buf();
    let listener = tokio::task::spawn_blocking(move || AdminListener::bind(&dir, &process))
        .await
        .unwrap()
        .unwrap();
    AdminServer::start(listener, h.shared(), super::new_instance_id().unwrap())
}

/// A bridge whose next store commit, once armed, blocks until released.
struct Blocking {
    armed: Arc<AtomicBool>,
    blocked: tokio::sync::mpsc::UnboundedReceiver<()>,
    release: mpsc::Sender<()>,
}

async fn blocking_bridge(root: &TestRoot) -> (BridgeHandle, Blocking) {
    let armed = Arc::new(AtomicBool::new(false));
    let (blocked_tx, blocked) = tokio::sync::mpsc::unbounded_channel();
    let (release, release_rx) = mpsc::channel::<()>();
    let release_rx = Mutex::new(release_rx);
    let arm = armed.clone();
    let h = within(Bridge::start_with_store(config(root), |o| {
        o.fault_hook = Some(Arc::new(move |p| {
            if p == FaultPoint::BeforeCommit && arm.swap(false, Ordering::SeqCst) {
                let _ = blocked_tx.send(());
                let _ = release_rx.lock().unwrap().recv();
            }
            Ok(())
        }));
    }))
    .await
    .unwrap();
    let blocking = Blocking {
        armed,
        blocked,
        release,
    };
    (h, blocking)
}

async fn open(pipe: &PipeDir, log: &StateLog) -> Session {
    let client = ClientKind::new("test").unwrap();
    let version = Version::new("0.1.0").unwrap();
    within(Session::open(&pipe.target(), log, client, version, T))
        .await
        .unwrap()
}

async fn read(s: &mut Session, cmd: Command) -> ReadResult {
    within(s.request(cmd).unwrap().send(T))
        .await
        .unwrap()
        .into_result()
}

async fn change(s: &mut Session, cmd: Command) -> (ChangeResult, Option<OperationHandle>) {
    let mut action = Action::new(&cmd);
    let result = match s.change(cmd, &mut action) {
        Ok(prepared) => within(prepared.send(T)).await,
        Err(result) => result,
    };
    (result, action.operations().next())
}

/// The refusal of a change that started nothing.
async fn not_run(s: &mut Session, cmd: Command) -> Refusal {
    match change(s, cmd).await.0 {
        ChangeResult::NotRun(not_run) => not_run.refusal(),
        other => panic!("not refused before acceptance: {other:?}"),
    }
}

async fn answered(s: &mut Session, cmd: Command) -> (OkResult, Option<OperationHandle>) {
    match change(s, cmd).await {
        (ChangeResult::Answered(answer), op) => (answer.into_answer().unwrap(), op),
        (other, _) => panic!("not answered: {other:?}"),
    }
}

async fn done(s: &mut Session, op: &OperationHandle) -> Outcome {
    for _ in 0..600 {
        match within(s.operation(op, T)).await.unwrap() {
            OperationStatus::Done(done) => return done.outcome,
            OperationStatus::Running => tokio::time::sleep(Duration::from_millis(20)).await,
            other => panic!("{other:?}"),
        }
    }
    panic!("the operation did not end");
}

async fn snapshot(s: &mut Session) -> bridge_admin::proto::Snapshot {
    match read(s, Command::Snapshot(Empty {})).await {
        ReadResult::Answered(OkResult::Snapshot(snapshot)) => snapshot,
        other => panic!("{other:?}"),
    }
}

/// Lifecycle, unsaved revision and lock epoch: what no refusal before acceptance may change.
fn unchanged(h: &BridgeHandle) -> (ShutdownPhase, u64, u64) {
    let view = h.shutdown_view();
    (
        view.phase,
        view.unsaved_revision,
        h.lock_view().epoch.to_wire(),
    )
}

fn unlock(epoch: u64) -> Command {
    Command::EmergencyUnlock(EmergencyUnlock {
        expected_lock_epoch: LockEpoch::from_daemon(epoch),
    })
}

async fn finish(h: BridgeHandle, server: AdminServer) {
    server.stop();
    let view = within(h.shutdown()).await;
    assert!(view.phase.is_over(), "{view:?}");
}

/// Hello, then two snapshots, on a bridge started with [`start_in`] (the start order of A30.4).
#[tokio::test]
async fn hello_and_snapshot() {
    let (root, pipe) = (TestRoot::new(), PipeDir::new());
    let (h, server) = within(start_in(config(&root), pipe.path())).await.unwrap();
    let log = StateLog::new();
    let mut s = open(&pipe, &log).await;
    assert_eq!(s.hello().instance_id, server.instance_id());
    let first = snapshot(&mut s).await;
    assert!(!first.lock().locked);
    assert_eq!(first.shutdown_meaning(), ShutdownMeaning::Running);
    assert_eq!(first.unsaved.reported_count(), 0);
    let again = within(s.request(Command::Snapshot(Empty {})).unwrap().send(T))
        .await
        .unwrap();
    assert!(again.seq > s.hello().seq);
    drop(s);
    finish(h, server).await;
}

/// The frozen LockNow locks before it answers, with the lock's own `seq` and epoch.
#[tokio::test]
async fn lock_now_applies_the_lock() {
    let (root, pipe) = (TestRoot::new(), PipeDir::new());
    let h = within(Bridge::start(config(&root))).await.unwrap();
    let server = serve(&h, &pipe).await;
    let LockNowResult::Confirmed(applied) = lock_now(&pipe.target(), LOCK_NOW_TOTAL).await else {
        panic!("not confirmed");
    };
    assert!(h.is_emergency_locked());
    assert_eq!(applied.instance_id, server.instance_id());
    assert_eq!(
        applied.lock_epoch.to_daemon(),
        h.lock_view().epoch.to_wire()
    );
    assert_eq!(applied.persistence, FrozenPersistence::Pending);
    finish(h, server).await;
}

/// Every refusal before acceptance has its wire code, and changes nothing.
#[tokio::test]
async fn refusals_before_acceptance_map_to_their_codes() {
    let (root, pipe) = (TestRoot::new(), PipeDir::new());
    let h = within(Bridge::start(config(&root))).await.unwrap();
    let server = serve(&h, &pipe).await;
    let log = StateLog::new();
    let mut s = open(&pipe, &log).await;
    let error = |code| Refusal::Error(code);
    let random = || uuid::Uuid::new_v4();

    let before = unchanged(&h);
    let epoch = h.lock_view().epoch.to_wire();
    assert_eq!(
        not_run(&mut s, unlock(epoch)).await,
        error(ErrorCode::NotLocked)
    );
    let revoke = Command::DeviceRevoke(DeviceRef {
        device_id: DeviceId::from_uuid(random()),
    });
    assert_eq!(
        not_run(&mut s, revoke).await,
        error(ErrorCode::DeviceNotFound)
    );
    let approve = Command::PairingApprove(PairingApprove {
        shown: Shown {
            session_id: SessionId::from_uuid(random()),
            pairing_id: PairingId::from_uuid(random()),
            sas: Sas::new("123456").unwrap(),
            device_spki_fingerprint: bridge_admin::proto::Fingerprint::new(format!(
                "sha256:{}",
                "A".repeat(43)
            ))
            .unwrap(),
            device_name: DisplayName::new("phone").unwrap(),
            platform: bridge_admin::proto::Platform::Android,
        },
    });
    assert_eq!(
        not_run(&mut s, approve).await,
        error(ErrorCode::PairingChanged)
    );
    let qr = Command::PairingQr(SessionRef {
        session_id: SessionId::from_uuid(random()),
    });
    let stale = AttemptProblem::Refusal(error(ErrorCode::StaleSession));
    assert_eq!(read(&mut s, qr).await, ReadResult::NoAnswer(stale));
    assert_eq!(unchanged(&h), before);

    // Locked: an old epoch, and a start that the lock refuses (which says nothing for sure).
    let LockNowResult::Confirmed(_) = lock_now(&pipe.target(), LOCK_NOW_TOTAL).await else {
        panic!("not locked");
    };
    for _ in 0..500 {
        if h.lock_view().save == Some(SaveState::Saved) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let before = unchanged(&h);
    let old = unlock(before.2 - 1);
    assert_eq!(
        not_run(&mut s, old).await,
        error(ErrorCode::LockEpochMismatch)
    );
    let start = change(&mut s, Command::PairingStart(Empty {})).await.0;
    let locked = AttemptProblem::Refusal(error(ErrorCode::EmergencyLocked));
    assert_eq!(
        start,
        ChangeResult::Unconfirmed(LastAttempt::Unclear(locked))
    );
    assert_eq!(unchanged(&h), before);

    // Shutting down.
    let (state, _) = answered(&mut s, Command::Shutdown(Empty {})).await;
    assert!(matches!(state, OkResult::Shutdown(_)));
    let before = unchanged(&h);
    let current = unlock(before.2);
    assert_eq!(
        not_run(&mut s, current).await,
        error(ErrorCode::ShuttingDown)
    );
    assert_eq!(unchanged(&h).1, before.1);
    drop(s);
    finish(h, server).await;
}

/// An approval binds every field that the owner was shown: one changed field is
/// `pairingChanged`, and only the exact one is accepted and registers the device.
#[tokio::test]
async fn approve_with_a_changed_field_is_pairing_changed() {
    let (root, pipe) = (TestRoot::new(), PipeDir::new());
    let h = within(Bridge::start(config(&root))).await.unwrap();
    let server = serve(&h, &pipe).await;
    let phone = Phone::pending(&h, OffsetDateTime::now_utc()).await;
    let log = StateLog::new();
    let mut s = open(&pipe, &log).await;
    let pairing = snapshot(&mut s).await.pairing.unwrap();
    assert_eq!(pairing.session_id.as_uuid(), phone.session);
    let r = pairing.request.unwrap();
    let shown = Shown {
        session_id: pairing.session_id,
        pairing_id: r.pairing_id,
        sas: r.sas.clone().unwrap(),
        device_spki_fingerprint: r.device_spki_fingerprint.clone(),
        device_name: r.device_name.clone(),
        platform: r.platform,
    };
    let approve = |shown: Shown| Command::PairingApprove(PairingApprove { shown });
    let other_name = Shown {
        device_name: DisplayName::new("other phone").unwrap(),
        ..shown.clone()
    };
    let changed = Refusal::Error(ErrorCode::PairingChanged);
    assert_eq!(not_run(&mut s, approve(other_name)).await, changed);
    let digit = if r.sas.as_ref().unwrap().expose().starts_with('0') {
        "1"
    } else {
        "0"
    };
    let other_sas = Shown {
        sas: Sas::new(&format!("{digit}{}", &r.sas.unwrap().expose()[1..])).unwrap(),
        ..shown.clone()
    };
    assert_eq!(not_run(&mut s, approve(other_sas)).await, changed);
    let (accepted, op) = answered(&mut s, approve(shown)).await;
    assert!(matches!(accepted, OkResult::Accepted(_)));
    let outcome = done(&mut s, &op.unwrap()).await;
    assert!(
        matches!(outcome, Outcome::RegisteredAwaitingCollection(_)),
        "{outcome:?}"
    );
    drop(s);
    finish(h, server).await;
}

/// An unlock that was accepted and then lost to a newer lock is an outcome
/// (`unlockSuperseded`), never a refusal that says "not run".
#[tokio::test]
async fn a_failure_after_acceptance_is_an_outcome() {
    let (root, pipe) = (TestRoot::new(), PipeDir::new());
    let h = within(Bridge::start(config(&root))).await.unwrap();
    let server = serve(&h, &pipe).await;
    let lock = h.lock_now();
    let epoch = lock.epoch.to_wire();
    within(lock.saved()).await.unwrap();
    let log = StateLog::new();
    let mut s = open(&pipe, &log).await;
    let paused = h.hooks().pause_next(HookPoint::Unlock);
    let (accepted, op) = answered(&mut s, unlock(epoch)).await;
    assert!(matches!(accepted, OkResult::Accepted(_)));
    within(paused.reached).await.unwrap();
    let newer = h.lock_now();
    paused.release.send(()).unwrap();
    let outcome = done(&mut s, &op.unwrap()).await;
    assert_eq!(outcome, Outcome::UnlockSuperseded(Empty {}));
    within(newer.saved()).await.unwrap();
    drop(s);
    finish(h, server).await;
}

/// With the table full of operations that may still be repeated, a limited command is
/// `tooManyOperations`, but a lock and a revocation still apply.
/// The `devicesList` page of a session, by device ID.
async fn fingerprints(s: &mut Session) -> Vec<(uuid::Uuid, Option<String>)> {
    let limit = bridge_admin::proto::PageLimit::new(bridge_admin::proto::DEVICES_PAGE_MAX).unwrap();
    let cmd = Command::DevicesList(bridge_admin::proto::DevicesList { after: None, limit });
    let ReadResult::Answered(OkResult::Devices(page)) = read(s, cmd).await else {
        panic!("no device list")
    };
    let mut items: Vec<_> = page
        .items
        .as_slice()
        .iter()
        .map(|d| {
            let fingerprint = d.device_spki_fingerprint.as_ref();
            (
                d.device_id.as_uuid(),
                fingerprint.map(|f| f.as_str().to_owned()),
            )
        })
        .collect();
    items.sort();
    items
}

/// admin-gui.md section 3.3 and A33: every `devicesList` entry carries
/// `deviceSpkiFingerprint`. A device approved over the admin channel has the fingerprint of the
/// key that the owner was shown and approved, stored at registration, so it is still there
/// after a restart (schema 2). A device without one (registered before schema 2) is `null`
/// ("알 수 없음"), never a made-up value.
#[tokio::test]
async fn devices_list_carries_the_fingerprint_field() {
    let (root, pipe) = (TestRoot::new(), PipeDir::new());
    let h = within(Bridge::start(config(&root))).await.unwrap();
    let old = uuid::Uuid::new_v4();
    let now = OffsetDateTime::now_utc();
    within(h.seed_device(DeviceRecord {
        device_id: old.to_string(),
        name: "phone".into(),
        platform: "android".into(),
        cert_serial_hex: "01".into(),
        not_after: now + time::Duration::days(1),
        registered_at: now,
        revoked_at: None,
        permissions: BTreeSet::new(),
        device_spki_fingerprint: None,
    }))
    .await
    .unwrap();
    let server = serve(&h, &pipe).await;
    let _phone = Phone::pending(&h, OffsetDateTime::now_utc()).await;
    let log = StateLog::new();
    let mut s = open(&pipe, &log).await;
    let pairing = snapshot(&mut s).await.pairing.unwrap();
    let r = pairing.request.unwrap();
    let approved = r.device_spki_fingerprint.as_str().to_owned();
    let shown = Shown {
        session_id: pairing.session_id,
        pairing_id: r.pairing_id,
        sas: r.sas.clone().unwrap(),
        device_spki_fingerprint: r.device_spki_fingerprint.clone(),
        device_name: r.device_name.clone(),
        platform: r.platform,
    };
    let approve = Command::PairingApprove(PairingApprove { shown });
    let (_, op) = answered(&mut s, approve).await;
    let outcome = done(&mut s, &op.unwrap()).await;
    let registered = matches!(outcome, Outcome::RegisteredAwaitingCollection(_));
    assert!(registered, "{outcome:?}");
    let listed = fingerprints(&mut s).await;
    assert_eq!(listed.len(), 2, "{listed:?}");
    let new = listed.iter().find(|(id, _)| *id != old).unwrap().0;
    let want = |listed: &[(uuid::Uuid, Option<String>)]| {
        assert!(listed.contains(&(old, None)), "{listed:?}");
        assert!(
            listed.contains(&(new, Some(approved.clone()))),
            "{listed:?}"
        );
    };
    want(&listed);
    drop(s);
    finish(h, server).await;

    // Stored: the same after a restart.
    let h = within(Bridge::start(config(&root))).await.unwrap();
    let server = serve(&h, &pipe).await;
    let mut s = open(&pipe, &log).await;
    want(&fingerprints(&mut s).await);
    drop(s);
    finish(h, server).await;
}

#[tokio::test]
async fn lock_and_revoke_work_with_a_full_table() {
    let (root, pipe) = (TestRoot::new(), PipeDir::new());
    let h = within(Bridge::start(config(&root))).await.unwrap();
    let device = uuid::Uuid::new_v4();
    let now = OffsetDateTime::now_utc();
    within(h.seed_device(DeviceRecord {
        device_id: device.to_string(),
        name: "phone".into(),
        platform: "android".into(),
        cert_serial_hex: "01".into(),
        not_after: now + time::Duration::days(1),
        registered_at: now,
        revoked_at: None,
        permissions: BTreeSet::new(),
        device_spki_fingerprint: None,
    }))
    .await
    .unwrap();
    let lock = h.lock_now();
    let epoch = lock.epoch.to_wire();
    within(lock.saved()).await.unwrap();
    let server = serve(&h, &pipe).await;
    {
        let mut t = table::lock(&server.shared().table);
        let run = server.instance_id().as_uuid();
        for _ in 0..bridge_admin::proto::MAX_STORED_REQUESTS {
            let id = uuid::Uuid::new_v4();
            let text = format!(
                r#"{{"id":"{id}","instanceId":"{run}","cmd":{{"emergencyUnlock":{{"expectedLockEpoch":1}}}}}}"#
            );
            let request = decode_request(text.as_bytes()).unwrap();
            let op = bridge_admin::proto::OperationId::from_uuid(id);
            assert!(t.insert(request, First::Accepted(op), Instant::now()));
        }
    }
    let log = StateLog::new();
    let mut s = open(&pipe, &log).await;
    let full = Refusal::NotStarted(NotStartedReason::TooManyOperations);
    // Refused before the daemon accepted it: the unlock never runs.
    assert_eq!(not_run(&mut s, unlock(epoch)).await, full);
    for _ in 0..500 {
        if h.shutdown_view().running_operations == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        h.is_emergency_locked(),
        "an unlock ran although it was refused"
    );
    assert_eq!(not_run(&mut s, Command::PairingStart(Empty {})).await, full);
    let (applied, _) = answered(&mut s, Command::EmergencyLock(Empty {})).await;
    assert!(matches!(applied, OkResult::LockApplied(_)));
    assert!(h.is_emergency_locked());
    let revoke = Command::DeviceRevoke(DeviceRef {
        device_id: DeviceId::from_uuid(device),
    });
    let (revoked, op) = answered(&mut s, revoke).await;
    assert!(matches!(revoked, OkResult::RevokeApplied(_)));
    assert!(h.devices().iter().all(|d| d.revoked_at.is_some()));
    assert!(matches!(
        done(&mut s, &op.unwrap()).await,
        Outcome::Revoked(_)
    ));
    drop(s);
    finish(h, server).await;
}

/// Shows everything, and accepts.
struct Screen;

impl ForceWarningScreen for Screen {
    type Error = Infallible;
    fn risk(&mut self, _: ForceRisk) -> Result<(), Infallible> {
        Ok(())
    }
    fn counts(&mut self, _: &UnsavedCounts) -> Result<(), Infallible> {
        Ok(())
    }
    fn items(&mut self, _: &[UnsavedItem], _: u64) -> Result<(), Infallible> {
        Ok(())
    }
    fn running(&mut self, _: &[RunningOperations]) -> Result<(), Infallible> {
        Ok(())
    }
    fn saving(&mut self, _: SavingStopped) -> Result<(), Infallible> {
        Ok(())
    }
    fn concerns(&mut self, _: &ShutdownConcerns) -> Result<(), Infallible> {
        Ok(())
    }
    fn observed(&mut self, _: Option<&UnsavedObserved>, _: Instant) -> Result<(), Infallible> {
        Ok(())
    }
}

async fn confirmed(s: &mut Session, log: &StateLog) -> bridge_admin::proto::ForceConfirmation {
    let reply = within(s.request(Command::Snapshot(Empty {})).unwrap().send(T))
        .await
        .unwrap();
    let shown = reply.force_warning().unwrap().show(&mut Screen).unwrap();
    shown.check(log).unwrap().confirm()
}

/// A forced shutdown commits only through the daemon's gate, with exactly what was shown. A
/// concern that changes between the prepared reply and the commit (the shutdown task fails;
/// the revision doesn't cover that) is `unsavedChanged`, and nothing is forced.
#[tokio::test]
async fn forced_shutdown_commits_through_the_gate() {
    let (root, pipe) = (TestRoot::new(), PipeDir::new());
    let (h, mut blocking) = blocking_bridge(&root).await;
    let store = h.untracked_store();
    let server = serve(&h, &pipe).await;
    blocking.armed.store(true, Ordering::SeqCst);
    let LockNowResult::Confirmed(_) = lock_now(&pipe.target(), LOCK_NOW_TOTAL).await else {
        panic!("not locked");
    };
    within(blocking.blocked.recv()).await.unwrap();
    let log = StateLog::new();
    let mut s = open(&pipe, &log).await;
    answered(&mut s, Command::Shutdown(Empty {})).await;

    let confirmation = confirmed(&mut s, &log).await;
    let bridge = h.shared();
    *server.shared().before_commit.lock().unwrap() = Some(Box::new(move || {
        bridge.hooks().call_next(HookPoint::AfterDrain, || {
            panic!("injected: the shutdown task fails after the reply was prepared")
        });
        let _ = bridge.begin_shutdown();
    }));
    let mut action = Action::force_shutdown();
    let refused = within(s.force_shutdown(confirmation, &log, &mut action, T)).await;
    let ForceResult::Refused(not_run) = refused else {
        panic!("not refused: {refused:?}");
    };
    assert_eq!(not_run.refusal(), Refusal::Error(ErrorCode::UnsavedChanged));
    assert!(!h.shutdown_watch().is_forced() && h.force_record().is_none());
    assert!(h.shutdown_view().shutdown_failed);

    let confirmation = confirmed(&mut s, &log).await;
    let mut action = Action::force_shutdown();
    let result = within(s.force_shutdown(confirmation, &log, &mut action, T)).await;
    let ForceResult::Committed(forced) = result else {
        panic!("not committed: {result:?}");
    };
    assert!(forced.concerns().shutdown_failed);
    assert_eq!(forced.abandoned().locks(), 1);
    assert!(h.shutdown_watch().is_forced() && h.force_record().is_some());
    assert_eq!(h.shutdown_view().phase, ShutdownPhase::Forced);
    drop(s);
    server.stop();
    blocking.release.send(()).unwrap();
    drop(h);
    within(store.close()).await.unwrap();
}

/// A stored approval, as the client would send it.
fn approval_request(run: uuid::Uuid) -> bridge_admin::proto::Request {
    let (id, session, pairing) = (
        uuid::Uuid::new_v4(),
        uuid::Uuid::new_v4(),
        uuid::Uuid::new_v4(),
    );
    let fingerprint = format!("sha256:{}", "A".repeat(43));
    let text = format!(
        r#"{{"id":"{id}","instanceId":"{run}","cmd":{{"pairingApprove":{{"shown":{{"sessionId":"{session}","pairingId":"{pairing}","sas":"123456","deviceSpkiFingerprint":"{fingerprint}","deviceName":"phone","platform":"android"}}}}}}}}"#
    );
    decode_request(text.as_bytes()).unwrap()
}

/// The task of an operation that is cancelled (dropped) still ends its entry: the outcome is
/// `internal`, and `ended()` was called, so the code goes after the replay window instead of
/// after `MAX_CODE_AGE`.
#[tokio::test]
async fn a_dropped_operation_still_calls_ended() {
    let shared = Arc::new(Mutex::new(table::Table::new()));
    let request = approval_request(uuid::Uuid::new_v4());
    let id = request.id;
    let t0 = Instant::now();
    let op = bridge_admin::proto::OperationId::from_uuid(id.as_uuid());
    assert!(table::lock(&shared).insert(request, First::Accepted(op), t0));
    let guard = EndGuard::new(shared.clone(), id);
    let task = tokio::spawn(async move {
        let _guard = guard;
        std::future::pending::<()>().await;
    });
    tokio::task::yield_now().await;
    task.abort();
    let _ = task.await;
    let mut t = table::lock(&shared);
    assert_eq!(t.is_done(id), Some(true));
    let later = Instant::now() + bridge_admin::proto::REPLAY_WINDOW + Duration::from_secs(1);
    assert!(
        !t.stored.find(id, later).unwrap().has_code(),
        "ended() was not called"
    );
}

/// The timer wipes an expired code without any request.
#[tokio::test]
async fn the_wipe_timer_runs() {
    let shared = Arc::new(Mutex::new(table::Table::new()));
    let request = approval_request(uuid::Uuid::new_v4());
    let id = request.id;
    let t0 = Instant::now();
    let op = bridge_admin::proto::OperationId::from_uuid(id.as_uuid());
    assert!(table::lock(&shared).insert(request, First::Accepted(op), t0));
    drop(EndGuard::new(shared.clone(), id));
    let later = Instant::now() + bridge_admin::proto::REPLAY_WINDOW + Duration::from_secs(1);
    let stop = tokio_util::sync::CancellationToken::new();
    let timer = tokio::spawn(table::wipe_timer(
        shared.clone(),
        Duration::from_millis(10),
        move || later,
        || {},
        stop.clone(),
    ));
    tokio::time::sleep(Duration::from_millis(200)).await;
    stop.cancel();
    within(timer).await.unwrap();
    // `find` with the old time wipes nothing by itself.
    assert!(!table::lock(&shared).stored.find(id, t0).unwrap().has_code());
}

/// A poisoned state is `internal`, never a state. LockNow still locks.
#[tokio::test]
async fn a_poisoned_state_is_internal() {
    let (root, pipe) = (TestRoot::new(), PipeDir::new());
    let h = within(Bridge::start(config(&root))).await.unwrap();
    let store = h.untracked_store();
    let server = serve(&h, &pipe).await;
    let log = StateLog::new();
    let mut s = open(&pipe, &log).await;
    h.hooks().call_next(HookPoint::InDrain, || {
        panic!("injected panic under the Saves mutex")
    });
    assert!(h.begin_shutdown().poisoned);
    let internal = AttemptProblem::Refusal(Refusal::Error(ErrorCode::Internal));
    assert_eq!(
        read(&mut s, Command::Snapshot(Empty {})).await,
        ReadResult::NoAnswer(internal)
    );
    let LockNowResult::Confirmed(_) = lock_now(&pipe.target(), LOCK_NOW_TOTAL).await else {
        panic!("not locked");
    };
    assert!(h.is_emergency_locked());
    drop(s);
    server.stop();
    drop(h);
    within(store.close()).await.unwrap();
}

// ------------------------------------------------------------------ A32

/// A request of this run, from its JSON command.
fn request(server: &AdminServer, id: uuid::Uuid, cmd: &str) -> bridge_admin::proto::Request {
    let run = server.instance_id().as_uuid();
    let text = format!(r#"{{"id":"{id}","instanceId":"{run}","cmd":{cmd}}}"#);
    decode_request(text.as_bytes()).unwrap()
}

/// Runs a command on its own thread (in this runtime), as a second session would. It stops at
/// `before_table` until `go`.
fn dispatch_paused(
    server: &AdminServer,
    request: bridge_admin::proto::Request,
) -> (
    std::thread::JoinHandle<Option<bridge_admin::proto::CommandResult>>,
    mpsc::Sender<()>,
) {
    let (reached_tx, reached) = mpsc::channel();
    let (go, go_rx) = mpsc::channel::<()>();
    *server.shared().before_table.lock().unwrap() = Some(Box::new(move || {
        let _ = reached_tx.send(());
        let _ = go_rx.recv_timeout(T);
    }));
    let (shared, runtime) = (server.shared().clone(), tokio::runtime::Handle::current());
    let first = std::thread::spawn(move || {
        let _in = runtime.enter();
        super::session::dispatch_now(&shared, &request)
    });
    reached.recv_timeout(T).unwrap();
    (first, go)
}

/// A32: `emergencyLock` and `deviceRevoke` look the ID up and store it in one hold of the table.
/// The same request from two sessions at the same time is applied once, and both get the same
/// first answer (the replay of a stored request). The same ID with another command runs nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_lock_or_revoke_at_once_applies_once() {
    let (root, pipe) = (TestRoot::new(), PipeDir::new());
    let (h, mut blocking) = blocking_bridge(&root).await;
    let now = OffsetDateTime::now_utc();
    let devices = [uuid::Uuid::new_v4(), uuid::Uuid::new_v4()];
    for device in devices {
        within(h.seed_device(DeviceRecord {
            device_id: device.to_string(),
            name: "phone".into(),
            platform: "android".into(),
            cert_serial_hex: "01".into(),
            not_after: now + time::Duration::days(1),
            registered_at: now,
            revoked_at: None,
            permissions: BTreeSet::new(),
            device_spki_fingerprint: None,
        }))
        .await
        .unwrap();
    }
    let server = serve(&h, &pipe).await;
    // No save ends from here on, so only an application changes the revision.
    blocking.armed.store(true, Ordering::SeqCst);
    drop(h.lock_now());
    within(blocking.blocked.recv()).await.unwrap();
    let state = || {
        (
            h.lock_view().epoch.to_wire(),
            h.shutdown_view().unsaved_revision,
        )
    };
    let revoke = |d: uuid::Uuid| format!(r#"{{"deviceRevoke":{{"deviceId":"{d}"}}}}"#);
    let lock = r#"{"emergencyLock":{}}"#.to_string();
    for (once, cmd) in [
        (lock.clone(), lock),
        (revoke(devices[0]), revoke(devices[1])),
    ] {
        // What one application changes.
        let before = state();
        let reference = request(&server, uuid::Uuid::new_v4(), &once);
        super::session::dispatch_now(server.shared(), &reference).unwrap();
        let one = (state().0 - before.0, state().1 - before.1);
        assert!(one.0 + one.1 > 0, "{cmd}");

        let id = uuid::Uuid::new_v4();
        let same = request(&server, id, &cmd);
        let before = state();
        let (first, go) = dispatch_paused(&server, same.clone());
        let second = super::session::dispatch_now(server.shared(), &same).unwrap();
        go.send(()).unwrap();
        let first = first.join().unwrap().unwrap();
        assert!(first == second, "{cmd}: not the same answer");
        // A lock counts by its epoch (its revision also moves with the lock before it), a
        // revocation by the revision.
        let pick = |d: (u64, u64)| {
            if cmd.contains("emergencyLock") {
                d.0
            } else {
                d.1
            }
        };
        let now = (state().0 - before.0, state().1 - before.1);
        assert_eq!(pick(now), pick(one), "{cmd}");
        // The same ID with the other command: `idConflict`, and nothing is applied.
        let other = match cmd.contains("emergencyLock") {
            true => revoke(devices[0]),
            false => r#"{"emergencyLock":{}}"#.to_string(),
        };
        let before = state();
        let other = request(&server, id, &other);
        let conflict = super::session::dispatch_now(server.shared(), &other).unwrap();
        assert!(
            conflict == super::map::error(ErrorCode::IdConflict),
            "{cmd}"
        );
        assert_eq!(state(), before, "{cmd}");
    }
    blocking.release.send(()).unwrap();
    finish(h, server).await;
}

/// A32: a 6th session gets `busy`. A frozen `stopGracefully` for another run is
/// `instanceChanged` and stops nothing; for this run it starts the graceful shutdown.
#[tokio::test]
async fn sessions_are_limited_and_stop_gracefully_checks_the_run() {
    let (root, pipe) = (TestRoot::new(), PipeDir::new());
    let h = within(Bridge::start(config(&root))).await.unwrap();
    let server = serve(&h, &pipe).await;
    let log = StateLog::new();
    let mut sessions = Vec::new();
    for _ in 0..bridge_admin::transport::MAX_CONTROL_CONNECTIONS {
        sessions.push(open(&pipe, &log).await);
    }
    let client = ClientKind::new("test").unwrap();
    let version = Version::new("0.1.0").unwrap();
    let sixth = within(Session::open(&pipe.target(), &log, client, version, T)).await;
    assert!(
        matches!(sixth, Err(OpenError::Refused(RefusedCode::Busy))),
        "{:?}",
        sixth.err()
    );
    drop(sessions);

    let other = bridge_admin::proto::InstanceId::from_uuid(uuid::Uuid::new_v4());
    let refused = within(stop_gracefully(&pipe.target(), other, T)).await;
    let changed = NothingThisTime::Refused(RefusedCode::InstanceChanged);
    assert_eq!(refused, StopResult::NothingThisTime(changed));
    assert_eq!(h.shutdown_view().phase, ShutdownPhase::Running);
    let stopped = within(stop_gracefully(&pipe.target(), server.instance_id(), T)).await;
    assert!(matches!(stopped, StopResult::Accepted(_)), "{stopped:?}");
    assert_ne!(h.shutdown_view().phase, ShutdownPhase::Running);
    finish(h, server).await;
}

/// A32: past its burst, a session gets `rateLimited` for reads, but a lock is exempt.
#[tokio::test]
async fn the_rate_limit_spares_the_lock() {
    let (root, pipe) = (TestRoot::new(), PipeDir::new());
    let h = within(Bridge::start(config(&root))).await.unwrap();
    let server = serve(&h, &pipe).await;
    let log = StateLog::new();
    let mut s = open(&pipe, &log).await;
    let limited = ReadResult::NoAnswer(AttemptProblem::Refusal(Refusal::Error(
        ErrorCode::RateLimited,
    )));
    let mut hit = false;
    for _ in 0..200 {
        if read(&mut s, Command::Snapshot(Empty {})).await == limited {
            hit = true;
            break;
        }
    }
    assert!(hit, "never rate limited");
    let (applied, _) = answered(&mut s, Command::EmergencyLock(Empty {})).await;
    assert!(matches!(applied, OkResult::LockApplied(_)));
    assert!(h.is_emergency_locked());
    drop(s);
    finish(h, server).await;
}

/// A32: if the pipe can't be bound (here its name is taken by another bridge), the store is
/// released at once, and nothing listens for it.
#[tokio::test]
async fn a_bind_failure_releases_the_store() {
    let (first, second, pipe) = (TestRoot::new(), TestRoot::new(), PipeDir::new());
    let (h, server) = within(start_in(config(&first), pipe.path())).await.unwrap();
    let refused = within(start_in(config(&second), pipe.path())).await;
    assert!(
        matches!(refused, Err(crate::StartError::Admin(_))),
        "{:?}",
        refused.err()
    );
    // Released: it opens again at once.
    let again = within(Bridge::start(config(&second))).await.unwrap();
    within(again.shutdown()).await;
    finish(h, server).await;
}

/// A32: the server starts the wipe timer itself. An approval code that is too old goes without
/// any request.
#[tokio::test]
async fn the_server_starts_the_wipe_timer() {
    let (root, pipe) = (TestRoot::new(), PipeDir::new());
    let h = within(Bridge::start(config(&root))).await.unwrap();
    let server = serve(&h, &pipe).await;
    let request = approval_request(server.instance_id().as_uuid());
    let id = request.id;
    let age = bridge_admin::proto::MAX_CODE_AGE + Duration::from_secs(1);
    let stored = Instant::now().checked_sub(age).unwrap();
    let op = bridge_admin::proto::OperationId::from_uuid(id.as_uuid());
    let table = &server.shared().table;
    assert!(table::lock(table).insert(request, First::Accepted(op), stored));
    let has_code = || {
        let mut t = table::lock(table);
        t.stored.find(id, stored).is_some_and(|r| r.has_code())
    };
    assert!(has_code());
    let start = Instant::now();
    while has_code() {
        assert!(start.elapsed() < table::WIPE_EVERY * 3, "never wiped");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    finish(h, server).await;
}

/// A32: two sessions confirm the same forced shutdown at once. Only one commits through the gate;
/// the other gets that commit replayed (its confirmation is the same), and nothing is committed
/// twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_sessions_forcing_at_once_commit_once() {
    let (root, pipe) = (TestRoot::new(), PipeDir::new());
    let (h, mut blocking) = blocking_bridge(&root).await;
    let store = h.untracked_store();
    let server = serve(&h, &pipe).await;
    blocking.armed.store(true, Ordering::SeqCst);
    drop(h.lock_now());
    within(blocking.blocked.recv()).await.unwrap();
    let (log_a, log_b) = (StateLog::new(), StateLog::new());
    let (mut a, mut b) = (open(&pipe, &log_a).await, open(&pipe, &log_b).await);
    answered(&mut a, Command::Shutdown(Empty {})).await;
    let confirm_a = confirmed(&mut a, &log_a).await;
    let confirm_b = confirmed(&mut b, &log_b).await;
    let (reached_tx, reached) = mpsc::channel();
    let (go, go_rx) = mpsc::channel::<()>();
    *server.shared().before_commit.lock().unwrap() = Some(Box::new(move || {
        let _ = reached_tx.send(());
        let _ = go_rx.recv_timeout(T);
    }));
    let first = tokio::spawn(async move {
        let mut action = Action::force_shutdown();
        let result = a.force_shutdown(confirm_a, &log_a, &mut action, T).await;
        matches!(result, ForceResult::Committed(_))
    });
    let waited = tokio::task::spawn_blocking(move || reached.recv_timeout(T));
    within(waited).await.unwrap().unwrap();
    let mut action = Action::force_shutdown();
    let second = within(b.force_shutdown(confirm_b, &log_b, &mut action, T)).await;
    assert!(matches!(second, ForceResult::Committed(_)), "{second:?}");
    let committed = format!("{:?}", h.force_record());
    go.send(()).unwrap();
    // The later one is refused by the gate, and gets the commit replayed: the same confirmation.
    assert!(within(first).await.unwrap(), "not replayed");
    assert_eq!(
        format!("{:?}", h.force_record()),
        committed,
        "committed twice"
    );
    assert!(h.shutdown_watch().is_forced());
    drop(b);
    server.stop();
    blocking.release.send(()).unwrap();
    drop(h);
    within(store.close()).await.unwrap();
}

/// Shows everything of an abandon warning.
struct AbandonScreen;

impl bridge_admin::proto::AbandonWarningScreen for AbandonScreen {
    type Error = Infallible;
    fn risk(&mut self, _: bridge_admin::proto::AbandonRisk) -> Result<(), Infallible> {
        Ok(())
    }
    fn why(&mut self, _: bridge_admin::proto::AbandonWhy) -> Result<(), Infallible> {
        Ok(())
    }
    fn observed(&mut self, _: Option<&UnsavedObserved>, _: Instant) -> Result<(), Infallible> {
        Ok(())
    }
}

/// A state read, and the abandon that it offers, if any.
async fn abandon_offer(
    s: &mut Session,
) -> Result<bridge_admin::proto::AbandonWarning, bridge_admin::proto::NoAbandon> {
    let request = s.request(Command::Snapshot(Empty {})).unwrap();
    within(request.send(T)).await.unwrap().abandon_warning()
}

/// A33 over the admin channel. A store close that has not lasted 30 s yet is offered no
/// abandon, and the state says how long is left. Once the daemon's clock has passed 30 s, two
/// sessions confirm the same abandon at once: one commits through the gate, the other gets that
/// commit replayed, and nothing is committed twice. After that, the committed request's ID with
/// another command is `idConflict`, another confirmation is `shutdownFinished`, and a new ID
/// with the same confirmation is the replay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn abandon_waits_30_s_then_commits_once_and_replays() {
    use bridge_admin::proto::{NoAbandon, STORE_CLOSE_STUCK_AFTER};
    use bridge_admin::transport::AbandonResult;
    let (root, pipe) = (TestRoot::new(), PipeDir::new());
    let (h, mut blocking) = blocking_bridge(&root).await;
    let store = h.untracked_store();
    let server = serve(&h, &pipe).await;
    // A write that the bridge does not track holds the store, so its close never ends, with
    // nothing unsaved.
    blocking.armed.store(true, Ordering::SeqCst);
    let held = h.untracked_store();
    let write = tokio::spawn(async move {
        let _ = held
            .record_pairing_rejected(OffsetDateTime::now_utc())
            .await;
    });
    within(blocking.blocked.recv()).await.unwrap();
    let (log_a, log_b) = (StateLog::new(), StateLog::new());
    let (mut a, mut b) = (open(&pipe, &log_a).await, open(&pipe, &log_b).await);
    answered(&mut a, Command::Shutdown(Empty {})).await;
    within(async {
        while h.shutdown_view().phase != ShutdownPhase::Closing {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    match abandon_offer(&mut a).await {
        Err(NoAbandon::NotStuckYet(left)) => {
            assert!(left <= STORE_CLOSE_STUCK_AFTER, "{left:?}");
            assert!(left > STORE_CLOSE_STUCK_AFTER - T, "{left:?}");
        }
        other => panic!("offered before 30 s: {other:?}"),
    }
    let snap = snapshot(&mut a).await;
    let observed = snap.unsaved.observed().unwrap();
    assert!(observed.stuck_after().is_some_and(|left| !left.is_zero()));

    h.advance_clock_for_test(STORE_CLOSE_STUCK_AFTER);
    let confirm = |w: bridge_admin::proto::AbandonWarning, log: &StateLog| {
        let shown = w.show(&mut AbandonScreen).unwrap();
        shown.check(log).unwrap().confirm()
    };
    let confirm_a = confirm(abandon_offer(&mut a).await.unwrap(), &log_a);
    let confirm_b = confirm(abandon_offer(&mut b).await.unwrap(), &log_b);
    let (reached_tx, reached) = mpsc::channel();
    let (go, go_rx) = mpsc::channel::<()>();
    *server.shared().before_commit.lock().unwrap() = Some(Box::new(move || {
        let _ = reached_tx.send(());
        let _ = go_rx.recv_timeout(T);
    }));
    let first = tokio::spawn(async move {
        let mut action = Action::abandon_shutdown();
        let result = a.abandon_shutdown(confirm_a, &log_a, &mut action, T).await;
        matches!(result, AbandonResult::Committed(_))
    });
    let waited = tokio::task::spawn_blocking(move || reached.recv_timeout(T));
    within(waited).await.unwrap().unwrap();
    let mut action = Action::abandon_shutdown();
    let second = within(b.abandon_shutdown(confirm_b, &log_b, &mut action, T)).await;
    let AbandonResult::Committed(abandoned) = second else {
        panic!("not committed: {second:?}");
    };
    let committed = format!("{:?}", h.abandon_record());
    go.send(()).unwrap();
    // The later one is refused by the gate, and gets the commit replayed.
    assert!(within(first).await.unwrap(), "not replayed");
    assert_eq!(
        format!("{:?}", h.abandon_record()),
        committed,
        "committed twice"
    );
    assert!(h.shutdown_watch().is_abandoned() && !h.shutdown_watch().is_forced());
    assert_eq!(h.shutdown_view().phase, ShutdownPhase::Abandoned);

    // Repeats, as the server answers them before anything runs.
    let record = h.abandon_record().unwrap();
    let id = record.request_id_for_test().as_uuid();
    let shown = serde_json::to_string(&abandoned.shown()).unwrap();
    let abandon = format!(r#"{{"shutdownAbandon":{{"shown":{shown}}}}}"#);
    let lock = r#"{"emergencyLock":{}}"#;
    let repeat =
        |id, cmd: &str| super::session::end_repeat(server.shared(), &request(&server, id, cmd));
    use super::session::EndRepeat;
    assert!(matches!(
        repeat(id, lock),
        Some(EndRepeat::Refused(ErrorCode::IdConflict))
    ));
    assert!(matches!(
        repeat(id, &abandon),
        Some(EndRepeat::Abandoned(_))
    ));
    let new_id = uuid::Uuid::new_v4();
    assert!(matches!(
        repeat(new_id, &abandon),
        Some(EndRepeat::Abandoned(_))
    ));
    let other = r#"{"shutdownAbandon":{"shown":null}}"#;
    assert!(matches!(
        repeat(new_id, other),
        Some(EndRepeat::Refused(ErrorCode::ShutdownFinished))
    ));
    assert!(repeat(new_id, lock).is_none());
    assert!(!h.is_emergency_locked(), "a repeat ran something");
    server.stop();
    blocking.release.send(()).unwrap();
    within(write).await.unwrap();
    drop(h);
    within(store.close()).await.unwrap();
}

/// A32: every state reply carries the server's own report on its channel, never a default.
#[tokio::test]
async fn state_replies_carry_the_admin_channel_report() {
    use bridge_admin::proto::{AdminChannel, AdminChannelProblem, CommandResult, SafeU64};
    let (root, pipe) = (TestRoot::new(), PipeDir::new());
    let h = within(Bridge::start(config(&root))).await.unwrap();
    let server = serve(&h, &pipe).await;
    let report = super::ChannelReport {
        problem: Some(super::ChannelProblem::Proven { lost_instances: 3 }),
        restart_advised: true,
    };
    let wanted = AdminChannel {
        problem: AdminChannelProblem::Proven,
        restart_advised: true,
        lost_instances: SafeU64::new(3).unwrap(),
    };
    let channel_of = |result: Option<CommandResult>| match result {
        Some(CommandResult::Ok(OkResult::Snapshot(s))) => s.admin_channel,
        Some(CommandResult::Ok(OkResult::SnapshotMinimal(s))) => s.admin_channel,
        Some(CommandResult::Ok(OkResult::Shutdown(s))) => s.admin_channel,
        _ => panic!("not a state reply"),
    };
    // The health check may write its own report in between: then try again.
    for cmd in [r#"{"snapshot":{}}"#, r#"{"shutdown":{}}"#] {
        let mut seen = None;
        for _ in 0..20 {
            *super::health::lock(&server.shared().channel) = report;
            let request = request(&server, uuid::Uuid::new_v4(), cmd);
            let got = channel_of(super::session::dispatch_now(server.shared(), &request));
            seen = Some(got);
            if got == wanted {
                break;
            }
        }
        assert_eq!(seen, Some(wanted), "{cmd}");
    }
    finish(h, server).await;
}

/// A26 and A32: the rules of the health check, without pipes.
#[test]
fn the_health_rules() {
    use super::ChannelProblem::{None as NoProblem, Proven, Uncertain};
    use bridge_admin::transport::{Health, ThreadHealth, WorkerHealth};
    let health = |io: ThreadHealth, broken: usize| Health {
        io_thread: io,
        workers: vec![WorkerHealth::Idle; 16],
        listening: 16 - broken,
        in_use: 0,
        cleaning: 0,
        retrying: 0,
        stuck: 0,
        broken,
        closed: 0,
        last_retry_error: None,
    };
    let ok = health(ThreadHealth::Responsive, 0);
    let stuck = health(ThreadHealth::Stuck(Duration::from_secs(3)), 0);
    let beat = Duration::ZERO;
    let t0 = Instant::now();
    let at = |s: u64| t0 + Duration::from_secs(s);

    // Uncertain only after two checks in a row; a good check clears it.
    let mut w = super::health::Watch::default();
    let mut check = |h: Option<&Health>, s| w.observe(h, beat, false, at(s)).problem;
    assert_eq!(check(Some(&ok), 0), Some(NoProblem));
    assert_eq!(check(Some(&stuck), 1), Some(NoProblem));
    assert_eq!(check(Some(&stuck), 2), Some(Uncertain));
    // A check that didn't run is "not confirmed", but keeps a problem that was shown.
    assert_eq!(check(None, 3), Some(Uncertain));
    assert_eq!(check(Some(&ok), 4), Some(NoProblem));
    assert_eq!(check(None, 5), None);

    // Proven at once, without advice.
    let lost = health(ThreadHealth::Responsive, 2);
    let r = super::health::Watch::default().observe(Some(&lost), beat, false, at(0));
    assert_eq!(r.problem, Some(Proven { lost_instances: 2 }));
    assert!(!r.restart_advised);
    // And for good: a later count of 0, or a smaller one, never takes it back (slice 5 review).
    let mut w = super::health::Watch::default();
    let fewer = health(ThreadHealth::Responsive, 1);
    let mut check = |h: &Health, s| w.observe(Some(h), beat, false, at(s)).problem;
    assert_eq!(check(&lost, 0), Some(Proven { lost_instances: 2 }));
    assert_eq!(check(&ok, 1), Some(Proven { lost_instances: 2 }));
    assert_eq!(check(&fewer, 2), Some(Proven { lost_instances: 2 }));
    let more = health(ThreadHealth::Responsive, 3);
    assert_eq!(check(&more, 3), Some(Proven { lost_instances: 3 }));

    // An `AcceptError` advises a restart at once (A32).
    let r = super::health::Watch::default().observe(Some(&ok), beat, true, at(0));
    assert!(matches!(r.problem, Some(Proven { .. })) && r.restart_advised);

    // The 5-minute rule goes on across a check that didn't run (A32); a good check resets it.
    let mut w = super::health::Watch::default();
    let mut advised = |h: Option<&Health>, s| w.observe(h, beat, false, at(s)).restart_advised;
    assert!(!advised(Some(&stuck), 0));
    assert!(!advised(None, 120));
    assert!(!advised(Some(&stuck), 299));
    assert!(advised(Some(&stuck), 300));
    assert!(!advised(Some(&ok), 301));
    assert!(!advised(Some(&stuck), 400));
}

// ------------------------------------------------------------------ SSH/DB configuration (S5-1)

mod config {
    use bridge_admin::proto::{
        AuthMethod, Bounded, ConfigDone, ConfigSave, ConfigSaved, EndpointRef, EnvLabel,
        HostKeyApprove, PageLimit, PcPath, ProfileKind, ProfileRef, ProfileSpec, ProfileUpdate,
        ProfilesList, RemoteHost, RemoteUser, SshFingerprint, SshKeyId, SshKeyImport, TlsAnchor,
    };
    use bridge_remote::hostkey::HostKey;

    use super::*;
    use crate::rooms::test_keys::{ENCRYPTED_ED25519, PLAIN_ED25519};

    /// S5-2 review #3: the PC lists the rooms that phones made, and removes one only with an
    /// `Action`; the answer is the change's own `configSaved` (`roomRemoved`), and a repeat finds
    /// nothing.
    #[tokio::test]
    async fn rooms_are_listed_and_removed_on_the_pc() {
        let (root, pipe) = (TestRoot::new(), PipeDir::new());
        let h = within(Bridge::start(config(&root))).await.unwrap();
        let device = uuid::Uuid::new_v4().to_string();
        let now = OffsetDateTime::now_utc();
        within(h.seed_device(DeviceRecord {
            device_id: device.clone(),
            name: "phone".into(),
            platform: "android".into(),
            cert_serial_hex: "01".into(),
            not_after: now + time::Duration::days(1),
            registered_at: now,
            revoked_at: None,
            permissions: BTreeSet::new(),
            device_spki_fingerprint: None,
        }))
        .await
        .unwrap();
        let _server = serve(&h, &pipe).await;
        let log = StateLog::new();
        let mut s = open(&pipe, &log).await;
        let profile = match saved(
            answered(&mut s, Command::ProfileCreate(ssh_spec("host.example")))
                .await
                .0,
        ) {
            ConfigDone::ProfileCreated(p) => p.profile_id.as_str().to_owned(),
            other => panic!("{other:?}"),
        };
        let room = format!("room-{}", "1".repeat(32));
        within(h.config_change(crate::rooms::ChangeRequest::RoomCreate {
            device_id: device.clone(),
            room_id: room.clone(),
            spec: bridge_rooms::room::RoomSpec {
                profile_id: profile,
                name: "app server".into(),
                strict: false,
            },
        }))
        .await
        .unwrap();
        let rooms = match read(&mut s, Command::RoomsList(Empty {})).await {
            ReadResult::Answered(OkResult::Rooms(page)) => page.items.into_vec(),
            other => panic!("{other:?}"),
        };
        assert_eq!(rooms.len(), 1);
        assert_eq!(rooms[0].room_id.as_str(), room);
        assert_eq!(rooms[0].creator_device_id.to_string(), device);
        assert!(!rooms[0].session);

        let remove = Command::RoomRemove(bridge_admin::proto::RoomRef {
            room_id: bridge_admin::proto::RoomId::new(room.clone()).unwrap(),
        });
        match saved(answered(&mut s, remove.clone()).await.0) {
            ConfigDone::RoomRemoved(r) => assert_eq!(r.room_id.as_str(), room),
            other => panic!("{other:?}"),
        }
        assert!(h.rooms().lock().unwrap().rooms().is_empty());
        assert_eq!(
            not_run(&mut s, remove).await,
            Refusal::Error(ErrorCode::ItemNotFound)
        );
        within(h.shutdown()).await;
    }

    /// L8, L5 over the admin channel: sensitive column patterns (adding is allowed during the
    /// emergency lock, dropping is not), and the encrypted backup (create, look, restore only
    /// with the file hash that was shown; a wrong passphrase changes nothing; the lock refuses
    /// a new backup and a restore but not the look). The passphrase is never in a reply.
    #[tokio::test]
    async fn sensitive_patterns_and_the_backup_work_on_the_pc() {
        use bridge_admin::proto::{
            BackupFileRef, BackupPassphrase, BackupRestore, ProfileSensitiveSet, SensitivePattern,
        };

        const PASS: &str = "correct horse battery staple";
        let (root, pipe, files) = (TestRoot::new(), PipeDir::new(), TestRoot::new());
        let h = within(Bridge::start(config(&root))).await.unwrap();
        let _server = serve(&h, &pipe).await;
        let log = StateLog::new();
        let mut s = open(&pipe, &log).await;

        let mut db = ssh_spec("db.example");
        db.kind = ProfileKind::Db;
        db.port = 3306;
        db.user = RemoteUser::new("reader").unwrap();
        db.database = Some(bridge_admin::proto::DbName::new("shop").unwrap());
        db.dialect = Some(bridge_admin::proto::DbDialect::Mysql);
        db.read_only = true;
        let id = match saved(answered(&mut s, Command::ProfileCreate(db)).await.0) {
            ConfigDone::ProfileCreated(p) => p.profile_id,
            other => panic!("{other:?}"),
        };
        let ssh_id = match saved(
            answered(&mut s, Command::ProfileCreate(ssh_spec("ssh.example")))
                .await
                .0,
        ) {
            ConfigDone::ProfileCreated(p) => p.profile_id,
            other => panic!("{other:?}"),
        };
        let set = |id: &bridge_admin::proto::ProfileId, patterns: &[&str]| {
            Command::ProfileSensitiveSet(ProfileSensitiveSet {
                profile_id: id.clone(),
                patterns: Bounded::new(
                    patterns
                        .iter()
                        .map(|p| SensitivePattern::new(*p).unwrap())
                        .collect(),
                )
                .unwrap(),
            })
        };
        match saved(answered(&mut s, set(&id, &["token*", "password"])).await.0) {
            ConfigDone::ProfileSensitiveSaved(p) => assert_eq!(p.profile_id, id),
            other => panic!("{other:?}"),
        }
        // Only an enabled DB profile: an SSH profile is not one, an unknown one is not there.
        assert_eq!(
            not_run(&mut s, set(&ssh_id, &["password"])).await,
            Refusal::Error(ErrorCode::InvalidProfile)
        );
        let other =
            bridge_admin::proto::ProfileId::new(format!("prof-{}", "0".repeat(32))).unwrap();
        assert_eq!(
            not_run(&mut s, set(&other, &["password"])).await,
            Refusal::Error(ErrorCode::ItemNotFound)
        );

        let path = files.path().join("backup.agtbak");
        let file = |pass: &str| BackupFileRef {
            path: PcPath::new(path.to_str().unwrap()).unwrap(),
            passphrase: BackupPassphrase::new(pass).unwrap(),
        };
        let view = match saved(answered(&mut s, Command::BackupCreate(file(PASS))).await.0) {
            ConfigDone::BackupCreated(v) => v,
            other => panic!("{other:?}"),
        };
        // The one enabled DB profile and the SSH one; no key was imported.
        assert_eq!(view.profiles.as_slice().len(), 2);
        assert!(view.ssh_keys.as_slice().is_empty());
        assert!(path.exists());
        // The file exists now.
        assert_eq!(
            not_run(&mut s, Command::BackupCreate(file(PASS))).await,
            Refusal::Error(ErrorCode::AlreadyExists)
        );
        // The look: the same summary and hash; a wrong passphrase changes nothing and says so.
        match saved(answered(&mut s, Command::BackupInspect(file(PASS))).await.0) {
            ConfigDone::BackupInspected(v) => assert_eq!(v, view),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            not_run(&mut s, Command::BackupInspect(file("another passphrase"))).await,
            Refusal::Error(ErrorCode::WrongPassphrase)
        );
        assert_eq!(
            not_run(
                &mut s,
                Command::BackupInspect(BackupFileRef {
                    path: PcPath::new(files.path().join("missing").to_str().unwrap()).unwrap(),
                    passphrase: BackupPassphrase::new(PASS).unwrap(),
                })
            )
            .await,
            Refusal::Error(ErrorCode::FileUnreadable)
        );
        let restore = |pass: &str, sha: &bridge_admin::proto::Sha256Hex| {
            Command::BackupRestore(BackupRestore {
                path: PcPath::new(path.to_str().unwrap()).unwrap(),
                passphrase: BackupPassphrase::new(pass).unwrap(),
                sha256_confirm: sha.clone(),
            })
        };
        let wrong_hash =
            bridge_admin::proto::Sha256Hex::new(format!("sha256:{}", "00".repeat(32))).unwrap();
        let before = records(&h);
        assert_eq!(
            not_run(&mut s, restore(PASS, &wrong_hash)).await,
            Refusal::Error(ErrorCode::FingerprintMismatch)
        );
        assert_eq!(
            not_run(&mut s, restore("another passphrase", &view.sha256)).await,
            Refusal::Error(ErrorCode::WrongPassphrase)
        );
        assert_eq!(records(&h), before);
        // Everything in it is here already with the same content: nothing is added.
        match saved(answered(&mut s, restore(PASS, &view.sha256)).await.0) {
            ConfigDone::BackupRestored(r) => {
                assert_eq!((r.profiles, r.ssh_keys, r.skipped), (0, 0, 2));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(records(&h), before);

        // The emergency lock: adding a pattern is allowed, dropping one is not; a new backup and
        // a restore are refused; looking at a file is not.
        within(h.emergency_lock()).await.unwrap();
        let second = BackupFileRef {
            path: PcPath::new(files.path().join("second.agtbak").to_str().unwrap()).unwrap(),
            passphrase: BackupPassphrase::new(PASS).unwrap(),
        };
        assert_eq!(
            not_run(&mut s, Command::BackupCreate(second)).await,
            Refusal::Error(ErrorCode::ConfigLocked)
        );
        assert!(!files.path().join("second.agtbak").exists());
        assert_eq!(
            not_run(&mut s, restore(PASS, &view.sha256)).await,
            Refusal::Error(ErrorCode::ConfigLocked)
        );
        match saved(answered(&mut s, Command::BackupInspect(file(PASS))).await.0) {
            ConfigDone::BackupInspected(v) => assert_eq!(v.sha256, view.sha256),
            other => panic!("{other:?}"),
        }
        match saved(
            answered(&mut s, set(&id, &["password", "secret", "token*"]))
                .await
                .0,
        ) {
            ConfigDone::ProfileSensitiveSaved(_) => {}
            other => panic!("{other:?}"),
        }
        assert_eq!(
            not_run(&mut s, set(&id, &["password", "secret"])).await,
            Refusal::Error(ErrorCode::ConfigLocked)
        );
        within(h.shutdown()).await;
    }

    /// J2, J3, J4, B5, H4: the activity view is read from memory; the retention periods are
    /// saved and read back; ending every CLI writes its entry and answers with a count; a
    /// history clear of a room that is not an AI room is `itemNotFound`.
    #[tokio::test]
    async fn activity_retention_and_ending_the_clis_on_the_pc() {
        use bridge_admin::proto::{RetentionSpec, RoomId, RoomRef};

        let (root, pipe) = (TestRoot::new(), PipeDir::new());
        let h = within(Bridge::start(config(&root))).await.unwrap();
        let _server = serve(&h, &pipe).await;
        let log = StateLog::new();
        let mut s = open(&pipe, &log).await;

        match read(&mut s, Command::PcActivity(Empty {})).await {
            ReadResult::Answered(OkResult::PcActivity(a)) => {
                assert!(a.ai_rooms.as_slice().is_empty());
                assert_eq!(a.ai_omitted, 0);
                assert_eq!(a.failure_totals.tls.get(), 0);
            }
            other => panic!("{other:?}"),
        }
        let none = RetentionSpec {
            history_days: None,
            audit_days: None,
        };
        match read(&mut s, Command::RetentionGet(Empty {})).await {
            ReadResult::Answered(OkResult::Retention(r)) => assert_eq!(r, none),
            other => panic!("{other:?}"),
        }
        let set = RetentionSpec {
            history_days: Some(30),
            audit_days: Some(365),
        };
        match saved(answered(&mut s, Command::RetentionSet(set)).await.0) {
            ConfigDone::RetentionSaved(r) => assert_eq!(r, set),
            other => panic!("{other:?}"),
        }
        match read(&mut s, Command::RetentionGet(Empty {})).await {
            ReadResult::Answered(OkResult::Retention(r)) => assert_eq!(r, set),
            other => panic!("{other:?}"),
        }
        match saved(
            answered(&mut s, Command::CliSessionsEndAll(Empty {}))
                .await
                .0,
        ) {
            ConfigDone::CliSessionsEnded(c) => assert_eq!(c.count, 0),
            other => panic!("{other:?}"),
        }
        let clear = Command::HistoryClear(RoomRef {
            room_id: RoomId::new("room-0123456789abcdef0123456789abcdef").unwrap(),
        });
        assert_eq!(
            not_run(&mut s, clear).await,
            Refusal::Error(ErrorCode::ItemNotFound)
        );
        // Ending the CLIs is allowed during the lock (it only stops things).
        within(h.emergency_lock()).await.unwrap();
        match saved(
            answered(&mut s, Command::CliSessionsEndAll(Empty {}))
                .await
                .0,
        ) {
            ConfigDone::CliSessionsEnded(c) => assert_eq!(c.count, 0),
            other => panic!("{other:?}"),
        }
        within(h.shutdown()).await;
    }

    /// The desktop VM's idle time: an hour until set; saved, in effect at once (the running
    /// Bridge's value), kept over a restart; allowed during the emergency lock.
    #[tokio::test]
    async fn the_desktop_vm_idle_time_is_saved_and_in_effect() {
        use bridge_admin::proto::DesktopVmSpec;

        let (root, pipe) = (TestRoot::new(), PipeDir::new());
        let h = within(Bridge::start(config(&root))).await.unwrap();
        let server = serve(&h, &pipe).await;
        let log = StateLog::new();
        let mut s = open(&pipe, &log).await;
        let spec = |m| DesktopVmSpec {
            idle_off_minutes: m,
        };
        match read(&mut s, Command::DesktopVmGet(Empty {})).await {
            ReadResult::Answered(OkResult::DesktopVm(d)) => assert_eq!(d, spec(Some(60))),
            other => panic!("{other:?}"),
        }
        match saved(answered(&mut s, Command::DesktopVmSet(spec(None))).await.0) {
            ConfigDone::DesktopVmSaved(d) => assert_eq!(d, spec(None)),
            other => panic!("{other:?}"),
        }
        assert_eq!(h.desktop_vm().idle_off_minutes, None);
        match read(&mut s, Command::DesktopVmGet(Empty {})).await {
            ReadResult::Answered(OkResult::DesktopVm(d)) => assert_eq!(d, spec(None)),
            other => panic!("{other:?}"),
        }
        // It changes no access: allowed during the lock.
        within(h.emergency_lock()).await.unwrap();
        match saved(
            answered(&mut s, Command::DesktopVmSet(spec(Some(15))))
                .await
                .0,
        ) {
            ConfigDone::DesktopVmSaved(d) => assert_eq!(d, spec(Some(15))),
            other => panic!("{other:?}"),
        }
        drop(s);
        drop(server);
        within(h.shutdown()).await;
        // Kept over a restart.
        let h = within(Bridge::start(config(&root))).await.unwrap();
        assert_eq!(h.desktop_vm().idle_off_minutes, Some(15));
        within(h.shutdown()).await;
    }

    /// Gap audit P0 #1 and #2: the network settings are read and saved only through the admin
    /// channel (checked as at the start, applied at the next start), and `room.create` is given
    /// and taken per device, at once for the running Bridge; giving is refused during the lock.
    #[tokio::test]
    async fn network_settings_and_room_create_are_changed_on_the_pc() {
        use bridge_admin::proto::{
            DevicePermissionSet, GrantablePermission, NetworkRunning, NetworkSpec,
        };
        use bridge_security::registry::perm::ROOM_CREATE;

        let (root, pipe) = (TestRoot::new(), PipeDir::new());
        let h = within(Bridge::start(config(&root))).await.unwrap();
        let device = uuid::Uuid::new_v4().to_string();
        let now = OffsetDateTime::now_utc();
        within(h.seed_device(DeviceRecord {
            device_id: device.clone(),
            name: "phone".into(),
            platform: "android".into(),
            cert_serial_hex: "01".into(),
            not_after: now + time::Duration::days(1),
            registered_at: now,
            revoked_at: None,
            permissions: BTreeSet::new(),
            device_spki_fingerprint: None,
        }))
        .await
        .unwrap();
        let _server = serve(&h, &pipe).await;
        let log = StateLog::new();
        let mut s = open(&pipe, &log).await;

        // The test start names its addresses: the saved settings are not used.
        let view = match read(&mut s, Command::NetworkGet(Empty {})).await {
            ReadResult::Answered(OkResult::Network(v)) => v,
            other => panic!("{other:?}"),
        };
        assert!(matches!(view.running, NetworkRunning::NotUsed(_)));
        assert!(!view.saved.lan_access);
        assert!(view.saved.lan_address.is_none());
        assert!(!view.restart_needed);

        let spec = |lan_access: bool, address: Option<&str>, service_port: u16| NetworkSpec {
            server_name: Some(DisplayName::new("거실 PC").unwrap()),
            lan_access,
            lan_address: address.map(|a| bridge_admin::proto::LanAddress::new(a).unwrap()),
            service_port,
            pairing_port: 28444,
            external_access: false,
            external_host: None,
        };
        let internet = |host: Option<&str>| NetworkSpec {
            external_access: true,
            external_host: host.map(|h| RemoteHost::new(h).unwrap()),
            ..spec(false, None, 28443)
        };
        // Internet access (owner decision 2026-12-08): saved like the rest; needs a host the
        // phones accept.
        let on = internet(Some("home.example.net"));
        match saved(answered(&mut s, Command::NetworkSet(on.clone())).await.0) {
            ConfigDone::NetworkSaved(n) => assert_eq!(n, on),
            other => panic!("{other:?}"),
        }
        match read(&mut s, Command::NetworkGet(Empty {})).await {
            ReadResult::Answered(OkResult::Network(v)) => assert_eq!(v.saved, on),
            other => panic!("{other:?}"),
        }
        for bad in [None, Some("127.0.0.1"), Some("0.0.0.0"), Some("home.1x")] {
            assert_eq!(
                not_run(&mut s, Command::NetworkSet(internet(bad))).await,
                Refusal::Error(ErrorCode::InvalidSetting),
                "{bad:?}"
            );
        }
        let off = spec(false, None, 28443);
        match saved(answered(&mut s, Command::NetworkSet(off.clone())).await.0) {
            ConfigDone::NetworkSaved(n) => assert_eq!(n, off),
            other => panic!("{other:?}"),
        }
        match read(&mut s, Command::NetworkGet(Empty {})).await {
            ReadResult::Answered(OkResult::Network(v)) => assert_eq!(v.saved, off),
            other => panic!("{other:?}"),
        }
        // Not the daemon's rules: a low port, or on without an address of this PC (a
        // documentation address, which no adapter has).
        assert_eq!(
            not_run(&mut s, Command::NetworkSet(spec(false, None, 80))).await,
            Refusal::Error(ErrorCode::InvalidSetting)
        );
        assert_eq!(
            not_run(
                &mut s,
                Command::NetworkSet(spec(true, Some("192.168.255.254"), 28443))
            )
            .await,
            Refusal::Error(ErrorCode::InvalidSetting)
        );

        let set = |granted| {
            Command::DevicePermissionSet(DevicePermissionSet {
                device_id: bridge_admin::proto::DeviceId::parse(&device).unwrap(),
                permission: GrantablePermission::RoomCreate,
                granted,
            })
        };
        let has = |h: &BridgeHandle| {
            h.devices()
                .iter()
                .any(|d| d.device_id == device && d.permissions.contains(ROOM_CREATE))
        };
        match saved(answered(&mut s, set(true)).await.0) {
            ConfigDone::DevicePermissionSet(p) => assert!(p.granted),
            other => panic!("{other:?}"),
        }
        assert!(has(&h), "in effect for the running Bridge");
        match saved(answered(&mut s, set(false)).await.0) {
            ConfigDone::DevicePermissionSet(p) => assert!(!p.granted),
            other => panic!("{other:?}"),
        }
        assert!(!has(&h));
        // An unknown device.
        let unknown = Command::DevicePermissionSet(DevicePermissionSet {
            device_id: bridge_admin::proto::DeviceId::parse(&uuid::Uuid::new_v4().to_string())
                .unwrap(),
            permission: GrantablePermission::RoomCreate,
            granted: true,
        });
        assert_eq!(
            not_run(&mut s, unknown).await,
            Refusal::Error(ErrorCode::ItemNotFound)
        );
        // During the lock: giving is refused, taking still works.
        within(h.lock_now().saved()).await.unwrap();
        assert_eq!(
            not_run(&mut s, set(true)).await,
            Refusal::Error(ErrorCode::ConfigLocked)
        );
        // Internet access is not switched on during the lock either.
        assert_eq!(
            not_run(
                &mut s,
                Command::NetworkSet(internet(Some("home.example.net")))
            )
            .await,
            Refusal::Error(ErrorCode::ConfigLocked)
        );
        assert!(!has(&h));
        match saved(answered(&mut s, set(false)).await.0) {
            ConfigDone::DevicePermissionSet(p) => assert!(!p.granted),
            other => panic!("{other:?}"),
        }
        within(h.shutdown()).await;
    }

    const FP: &str = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";

    fn ssh_spec(host: &str) -> ProfileSpec {
        ProfileSpec {
            kind: ProfileKind::Ssh,
            env_label: EnvLabel::Prod,
            user: RemoteUser::new("support").unwrap(),
            host: RemoteHost::new(host).unwrap(),
            port: 22,
            database: None,
            dialect: None,
            auth_method: AuthMethod::Password,
            key_id: None,
            read_only: false,
            tunnel: None,
            logs: Bounded::new(vec![]).unwrap(),
            tls_anchor: TlsAnchor::None(Empty {}),
            tls_server_name: None,
            channel_binding: None,
        }
    }

    async fn profiles(s: &mut Session) -> Vec<bridge_admin::proto::ProfileView> {
        let list = ProfilesList {
            after: None,
            limit: PageLimit::new(20).unwrap(),
        };
        match read(s, Command::ProfilesList(list)).await {
            ReadResult::Answered(OkResult::Profiles(page)) => page.items.into_vec(),
            other => panic!("{other:?}"),
        }
    }

    async fn host_keys(s: &mut Session) -> (usize, usize) {
        match read(s, Command::HostKeysList(Empty {})).await {
            ReadResult::Answered(OkResult::HostKeys(page)) => {
                (page.trusted.as_slice().len(), page.pending.as_slice().len())
            }
            other => panic!("{other:?}"),
        }
    }

    fn saved(ok: OkResult) -> ConfigDone {
        match ok {
            OkResult::ConfigSaved(ConfigSaved {
                change,
                save: ConfigSave::Saved,
            }) => change,
            other => panic!("{other:?}"),
        }
    }

    fn records(h: &BridgeHandle) -> bridge_storage::rooms::RoomsRecords {
        h.rooms().lock().unwrap().records().clone()
    }

    fn import(path: &Path) -> Command {
        Command::SshKeyImport(SshKeyImport {
            name: DisplayName::new("ops key").unwrap(),
            path: PcPath::new(path.to_string_lossy()).unwrap(),
        })
    }

    fn approve(fingerprint: &str) -> Command {
        Command::HostKeyApprove(HostKeyApprove {
            host: RemoteHost::new("host.example").unwrap(),
            port: 22,
            fingerprint: SshFingerprint::new(fingerprint).unwrap(),
        })
    }

    fn forget() -> Command {
        Command::HostKeyForget(EndpointRef {
            host: RemoteHost::new("host.example").unwrap(),
            port: 22,
        })
    }

    /// Every refusal over the pipe starts nothing and changes nothing; a profile, a host key and
    /// an SSH key go in and out, and each answer is the change's own `configSaved`.
    #[tokio::test]
    async fn config_refusals_change_nothing_and_changes_round_trip() {
        let (root, pipe, files) = (TestRoot::new(), PipeDir::new(), TestRoot::new());
        let h = within(Bridge::start(config(&root))).await.unwrap();
        let _server = serve(&h, &pipe).await;
        let log = StateLog::new();
        let mut s = open(&pipe, &log).await;
        assert!(profiles(&mut s).await.is_empty());

        // Refusals: each one is "not run", and nothing changed.
        let before = (records(&h), unchanged(&h));
        let mut db_on_ssh = ssh_spec("host.example");
        db_on_ssh.database = Some(bridge_admin::proto::DbName::new("shop").unwrap());
        let mut unknown_key = ssh_spec("host.example");
        unknown_key.auth_method = AuthMethod::Key;
        unknown_key.key_id = Some(SshKeyId::new(format!("key-{}", "0".repeat(32))).unwrap());
        let plain = files.path().join("plain");
        std::fs::write(&plain, PLAIN_ED25519).unwrap();
        for (cmd, code) in [
            (
                Command::ProfileCreate(ssh_spec("169.254.169.254")),
                ErrorCode::ForbiddenTarget,
            ),
            (
                Command::ProfileCreate(ssh_spec("metadata.google.internal")),
                ErrorCode::ForbiddenTarget,
            ),
            (Command::ProfileCreate(db_on_ssh), ErrorCode::InvalidProfile),
            (Command::ProfileCreate(unknown_key), ErrorCode::ItemNotFound),
            (import(&plain), ErrorCode::KeyNotEncrypted),
            (
                import(&files.path().join("missing")),
                ErrorCode::FileUnreadable,
            ),
            (approve(FP), ErrorCode::NotPending),
            (forget(), ErrorCode::ItemNotFound),
        ] {
            let name = cmd.wire_name();
            assert_eq!(not_run(&mut s, cmd).await, Refusal::Error(code), "{name}");
        }
        assert_eq!((records(&h), unchanged(&h)), before);

        // A profile: create, read back, disable; a disabled one can't be updated.
        let created = answered(&mut s, Command::ProfileCreate(ssh_spec("Host.Example"))).await;
        let ConfigDone::ProfileCreated(ProfileRef { profile_id }) = saved(created.0) else {
            panic!("not created");
        };
        let listed = profiles(&mut s).await;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].profile_id, profile_id);
        assert_eq!(listed[0].host.as_str(), "host.example");
        assert!(listed[0].enabled);
        let disable = Command::ProfileDisable(ProfileRef {
            profile_id: profile_id.clone(),
        });
        assert!(matches!(
            saved(answered(&mut s, disable).await.0),
            ConfigDone::ProfileDisabled(_)
        ));
        let update = Command::ProfileUpdate(ProfileUpdate {
            profile_id: profile_id.clone(),
            spec: ssh_spec("other.example"),
        });
        assert_eq!(
            not_run(&mut s, update).await,
            Refusal::Error(ErrorCode::ItemNotFound)
        );
        assert!(!profiles(&mut s).await[0].enabled);

        // A host key: pending, a wrong fingerprint changes nothing, the right one trusts it,
        // forget removes it.
        let key = HostKey {
            algorithm: "ssh-ed25519".into(),
            fingerprint: FP.into(),
        };
        assert!(h.host_key_store().record_pending("host.example", 22, &key));
        assert_eq!(host_keys(&mut s).await, (0, 1));
        let wrong = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(
            not_run(&mut s, approve(wrong)).await,
            Refusal::Error(ErrorCode::FingerprintMismatch)
        );
        assert_eq!(host_keys(&mut s).await, (0, 1));
        assert!(matches!(
            saved(answered(&mut s, approve(FP)).await.0),
            ConfigDone::HostKeyApproved(_)
        ));
        assert_eq!(host_keys(&mut s).await, (1, 0));
        assert!(matches!(
            saved(answered(&mut s, forget()).await.0),
            ConfigDone::HostKeyForgotten(_)
        ));
        assert_eq!(host_keys(&mut s).await, (0, 0));

        // An encrypted key is imported and listed by its metadata only.
        let encrypted = files.path().join("ops");
        std::fs::write(&encrypted, ENCRYPTED_ED25519).unwrap();
        assert!(matches!(
            saved(answered(&mut s, import(&encrypted)).await.0),
            ConfigDone::SshKeyImported(_)
        ));
        match read(&mut s, Command::SshKeysList(Empty {})).await {
            ReadResult::Answered(OkResult::SshKeys(page)) => {
                assert_eq!(page.items.as_slice().len(), 1);
            }
            other => panic!("{other:?}"),
        }
        within(h.shutdown()).await;
    }

    // ------------------------------------------------------------ execution profiles (S5a)

    mod exec {
        use bridge_admin::proto::{
            ConfirmText, EXEC_ACCESS_LABEL, EXEC_REAPPROVE_WORD, EXEC_SHELL_WORD, EnvName,
            EnvValue, ExecAccess, ExecApproval, ExecClass, ExecConfirm, ExecDetectors, ExecEnvVar,
            ExecLooseningCode, ExecPath, ExecProfileCreate, ExecProfileId, ExecProfileReapprove,
            ExecProfileRef, ExecProfileReview, ExecProfileSpec, ExecProfileUpdate, ExecProfileView,
            ExecProfilesList, ExecPty, ExecReadiness, ExecReviewAction, ExecState, ReapprovalCode,
        };
        use bridge_rooms::exec_profile::ReapprovalReason;
        use bridge_storage::AuditEvent;

        use super::*;

        /// A small real executable on D: a copy of this PC's `cmd.exe` (read only from C).
        fn copy_exe(dir: &Path, name: &str) -> PathBuf {
            let system = std::env::var_os("SystemRoot").expect("SystemRoot");
            let source = Path::new(&system).join("System32").join("cmd.exe");
            let to = dir.join(name);
            std::fs::copy(source, &to).unwrap();
            to
        }

        fn path(p: &Path) -> ExecPath {
            ExecPath::new(p.to_str().unwrap()).unwrap()
        }

        fn spec(exe: &Path, cwd: &[&Path]) -> ExecProfileSpec {
            ExecProfileSpec {
                name: DisplayName::new("Claude").unwrap(),
                path: path(exe),
                shell: false,
                entry_files: Bounded::new(vec![]).unwrap(),
                args: Bounded::new(vec![]).unwrap(),
                resume_args: None,
                cwd_choices: Bounded::new(cwd.iter().map(|c| path(c)).collect()).unwrap(),
                env_set: Bounded::new(vec![ExecEnvVar {
                    name: EnvName::new("LANG").unwrap(),
                    value: EnvValue::new("ko_KR.UTF-8").unwrap(),
                }])
                .unwrap(),
                env_pass: Bounded::new(vec![EnvName::new("OPENAI_API_KEY").unwrap()]).unwrap(),
                approval: ExecApproval {
                    sign_allow: true,
                    detectors: ExecDetectors::Basic,
                    interaction_ttl_sec: 300,
                },
                readiness: ExecReadiness::UserConfirm,
                pty_default: ExecPty {
                    rows: 40,
                    cols: 100,
                },
            }
        }

        fn confirm(word: &str, review: &ExecProfileReview) -> Option<ExecConfirm> {
            Some(ExecConfirm {
                word: ConfirmText::new(word).unwrap(),
                review: review.review.clone(),
            })
        }

        fn create(spec: ExecProfileSpec, confirm: Option<ExecConfirm>) -> Command {
            Command::ExecProfileCreate(ExecProfileCreate { spec, confirm })
        }

        fn update(id: &ExecProfileId, spec: ExecProfileSpec, c: Option<ExecConfirm>) -> Command {
            Command::ExecProfileUpdate(ExecProfileUpdate {
                profile_id: id.clone(),
                spec,
                confirm: c,
            })
        }

        fn reapprove(id: &ExecProfileId, c: Option<ExecConfirm>) -> Command {
            Command::ExecProfileReapprove(ExecProfileReapprove {
                profile_id: id.clone(),
                confirm: c,
            })
        }

        fn disable(id: &ExecProfileId) -> Command {
            Command::ExecProfileDisable(ExecProfileRef {
                profile_id: id.clone(),
            })
        }

        async fn review(s: &mut Session, cmd: Command) -> ExecProfileReview {
            match answered(s, cmd).await.0 {
                OkResult::ExecProfileReview(r) => r,
                other => panic!("not a review: {other:?}"),
            }
        }

        async fn listed(s: &mut Session) -> Vec<ExecProfileView> {
            let list = ExecProfilesList {
                after: None,
                limit: PageLimit::new(8).unwrap(),
            };
            match read(s, Command::ExecProfilesList(list)).await {
                ReadResult::Answered(OkResult::ExecProfiles(page)) => {
                    assert_eq!(page.omitted, 0);
                    page.items.into_vec()
                }
                other => panic!("{other:?}"),
            }
        }

        fn one(list: &[ExecProfileView], id: &ExecProfileId) -> ExecProfileView {
            list.iter().find(|v| v.profile_id == *id).unwrap().clone()
        }

        fn prefix(file: &Path) -> String {
            let hash = bridge_security::rng::sha256(&std::fs::read(file).unwrap());
            hash[..6].iter().map(|b| format!("{b:02x}")).collect()
        }

        fn created(ok: OkResult) -> ExecProfileId {
            match saved(ok) {
                ConfigDone::ExecProfileCreated(r) => r.profile_id,
                other => panic!("{other:?}"),
            }
        }

        /// S5a: the daemon measures what the owner typed; a shell is registered only with its
        /// word and the review it answers; a narrowing update needs nothing, a loosening one the
        /// word; a changed file needs the PC again and is approved only with the word; a
        /// disabled profile can't come back; the lock refuses everything that loosens. The
        /// profiles come back after a restart, and the audit holds IDs and codes only.
        #[tokio::test]
        async fn exec_profiles_are_measured_reviewed_and_reapproved() {
            let (root, pipe, files) = (TestRoot::new(), PipeDir::new(), TestRoot::new());
            let tool = copy_exe(&files.path(), "tool.exe");
            let shell = copy_exe(&files.path(), "cmd.exe");
            let (w1, w2) = (files.path().join("w1"), files.path().join("w2"));
            std::fs::create_dir(&w1).unwrap();
            std::fs::create_dir(&w2).unwrap();
            let h = within(Bridge::start(config(&root))).await.unwrap();
            let server = serve(&h, &pipe).await;
            let log = StateLog::new();
            let mut s = open(&pipe, &log).await;
            assert!(listed(&mut s).await.is_empty());

            // Refusals before anything is measured or written.
            let before = unchanged(&h);
            let missing = files.path().join("missing.exe");
            let script = files.path().join("tool.cmd");
            std::fs::write(&script, "@echo off").unwrap();
            for (cmd, code) in [
                (
                    create(spec(&missing, &[&w1]), None),
                    ErrorCode::FileUnreadable,
                ),
                // N2: only `.exe` on Windows.
                (
                    create(spec(&script, &[&w1]), None),
                    ErrorCode::ForbiddenTarget,
                ),
                (
                    create(spec(&tool, &[&files.path().join("nowhere")]), None),
                    ErrorCode::FileUnreadable,
                ),
                (
                    create(spec(&tool, &[&w1, &w1]), None),
                    ErrorCode::InvalidProfile,
                ),
            ] {
                assert_eq!(not_run(&mut s, cmd).await, Refusal::Error(code));
            }
            assert!(listed(&mut s).await.is_empty());
            assert_eq!(unchanged(&h), before);

            // A CLI: no word. The daemon measured the file and canonicalised the folders.
            let cli = created(
                answered(&mut s, create(spec(&tool, &[&w1, &w2]), None))
                    .await
                    .0,
            );
            let v = one(&listed(&mut s).await, &cli);
            assert_eq!((v.class, v.state), (ExecClass::Cli, ExecState::Approved));
            assert!(v.canonical_path.as_str().starts_with(r"\\?\"), "{v:?}");
            assert_eq!(v.file_sha256_prefix.as_str(), prefix(&tool));
            assert_eq!(v.cwd_choices.as_slice().len(), 2);
            assert!(v.cwd_choices.as_slice()[0].as_str().starts_with(r"\\?\"));
            assert_eq!(v.env_set.as_slice()[0].value.as_str(), "ko_KR.UTF-8");
            assert_eq!(v.env_pass.as_slice()[0].as_str(), "OPENAI_API_KEY");
            assert_eq!(v.access, ExecAccess::Workdir);
            assert_eq!(v.access.label(), EXEC_ACCESS_LABEL);
            assert!(!v.partial_check);

            // A shell: reviewed first; another word, or no word, changes nothing.
            let first = review(&mut s, create(spec(&shell, &[&w1]), None)).await;
            assert_eq!(first.action, ExecReviewAction::Create);
            assert_eq!(
                (first.class, first.word.as_str()),
                (ExecClass::Shell, EXEC_SHELL_WORD)
            );
            // The review shows what would be stored besides the files.
            assert!(first.args.as_slice().is_empty() && first.resume_args.is_none());
            assert_eq!(first.env_set.as_slice()[0].name.as_str(), "LANG");
            assert_eq!(first.env_set.as_slice()[0].value.as_str(), "ko_KR.UTF-8");
            assert_eq!(first.env_pass.as_slice()[0].as_str(), "OPENAI_API_KEY");
            assert_eq!(
                (
                    first.approval.sign_allow,
                    first.approval.interaction_ttl_sec
                ),
                (true, 300)
            );
            assert_eq!(first.readiness, ExecReadiness::UserConfirm);
            assert_eq!((first.pty_default.rows, first.pty_default.cols), (40, 100));
            assert!(!first.truncated);
            let wrong = review(
                &mut s,
                create(spec(&shell, &[&w1]), confirm(EXEC_REAPPROVE_WORD, &first)),
            )
            .await;
            assert_eq!(wrong, first);
            assert_eq!(listed(&mut s).await.len(), 1);
            let sh = created(
                answered(
                    &mut s,
                    create(spec(&shell, &[&w1]), confirm(EXEC_SHELL_WORD, &first)),
                )
                .await
                .0,
            );
            assert_eq!(one(&listed(&mut s).await, &sh).class, ExecClass::Shell);

            // Narrowing (the last folder and a passed name removed): applied at once.
            let mut narrow = spec(&tool, &[&w1]);
            narrow.env_pass = Bounded::new(vec![]).unwrap();
            assert!(matches!(
                saved(answered(&mut s, update(&cli, narrow.clone(), None)).await.0),
                ConfigDone::ExecProfileUpdated(_)
            ));
            assert_eq!(
                one(&listed(&mut s).await, &cli)
                    .cwd_choices
                    .as_slice()
                    .len(),
                1
            );
            // Loosening: every item is shown, nothing changes without the word.
            let mut loose = narrow.clone();
            loose.args = Bounded::new(vec![
                bridge_admin::proto::ExecArg::new("--verbose").unwrap(),
            ])
            .unwrap();
            let r = review(&mut s, update(&cli, loose.clone(), None)).await;
            assert_eq!(r.word.as_str(), EXEC_REAPPROVE_WORD);
            assert_eq!(r.loosenings.as_slice(), &[ExecLooseningCode::ArgsChanged]);
            assert!(one(&listed(&mut s).await, &cli).args.as_slice().is_empty());
            assert!(matches!(
                saved(
                    answered(
                        &mut s,
                        update(&cli, loose, confirm(EXEC_REAPPROVE_WORD, &r))
                    )
                    .await
                    .0
                ),
                ConfigDone::ExecProfileUpdated(_)
            ));
            assert_eq!(one(&listed(&mut s).await, &cli).args.as_slice().len(), 1);

            // The file changed: the identity check marks it, the list shows why.
            let old_prefix = prefix(&tool);
            {
                use std::io::Write;
                let mut f = std::fs::OpenOptions::new()
                    .append(true)
                    .open(&tool)
                    .unwrap();
                f.write_all(&[0]).unwrap();
            }
            assert_eq!(
                within(h.exec_identity_check(cli.as_str())).await.unwrap(),
                vec![ReapprovalReason::FileHashMismatch]
            );
            let v = one(&listed(&mut s).await, &cli);
            assert_eq!(v.state, ExecState::NeedsReapproval);
            assert_eq!(v.reapproval_reasons.as_slice(), &[ReapprovalCode::FileHash]);
            assert_eq!(v.file_sha256_prefix.as_str(), old_prefix);
            // Reapproval: reviewed, refused without the word or with another one.
            let r = review(&mut s, reapprove(&cli, None)).await;
            assert_eq!(r.action, ExecReviewAction::Reapprove);
            assert_eq!(r.word.as_str(), EXEC_REAPPROVE_WORD);
            assert_eq!(r.reapproval_reasons.as_slice(), &[ReapprovalCode::FileHash]);
            assert!(
                r.loosenings
                    .as_slice()
                    .contains(&ExecLooseningCode::FileChanged)
            );
            assert!(
                r.file_sha256
                    .as_str()
                    .starts_with(&format!("sha256:{}", prefix(&tool)))
            );
            assert_ne!(r.old_file_sha256, Some(r.file_sha256.clone()));
            let again = review(&mut s, reapprove(&cli, confirm(EXEC_SHELL_WORD, &r))).await;
            assert_eq!(again, r);
            assert_eq!(
                one(&listed(&mut s).await, &cli).state,
                ExecState::NeedsReapproval
            );
            assert!(matches!(
                saved(
                    answered(&mut s, reapprove(&cli, confirm(EXEC_REAPPROVE_WORD, &r)))
                        .await
                        .0
                ),
                ConfigDone::ExecProfileReapproved(_)
            ));
            let v = one(&listed(&mut s).await, &cli);
            assert_eq!(v.state, ExecState::Approved);
            assert!(v.reapproval_reasons.as_slice().is_empty());
            assert_eq!(v.file_sha256_prefix.as_str(), prefix(&tool));
            assert!(
                within(h.exec_identity_check(cli.as_str()))
                    .await
                    .unwrap()
                    .is_empty()
            );

            // During the emergency lock: nothing that loosens, not even a review.
            within(h.lock_now().saved()).await.unwrap();
            let mut looser = narrow.clone();
            looser.approval.sign_allow = false;
            for cmd in [
                create(spec(&tool, &[&w1]), None),
                create(spec(&shell, &[&w2]), None),
                update(&cli, looser, None),
                reapprove(&sh, None),
            ] {
                let name = cmd.wire_name();
                assert_eq!(
                    not_run(&mut s, cmd).await,
                    Refusal::Error(ErrorCode::ConfigLocked),
                    "{name}"
                );
            }
            // Narrowing and disabling still work.
            let mut narrower = narrow.clone();
            narrower.approval.detectors = ExecDetectors::Off;
            narrower.args = one(&listed(&mut s).await, &cli).args;
            assert!(matches!(
                saved(answered(&mut s, update(&cli, narrower, None)).await.0),
                ConfigDone::ExecProfileUpdated(_)
            ));
            assert!(matches!(
                saved(answered(&mut s, disable(&sh)).await.0),
                ConfigDone::ExecProfileDisabled(_)
            ));
            // Disabled is final.
            for cmd in [
                disable(&sh),
                reapprove(&sh, None),
                update(&sh, spec(&shell, &[&w1]), None),
            ] {
                let name = cmd.wire_name();
                assert_eq!(
                    not_run(&mut s, cmd).await,
                    Refusal::Error(ErrorCode::ItemNotFound),
                    "{name}"
                );
            }

            // The audit: IDs and codes, never a path, an argument or an environment value.
            let entries = within(h.audit_log(100)).await.unwrap();
            let exec: Vec<_> = entries
                .iter()
                .filter(|e| {
                    matches!(
                        e.event,
                        AuditEvent::ExecProfileCreated
                            | AuditEvent::ExecProfileUpdated
                            | AuditEvent::ExecProfileApproved
                            | AuditEvent::ExecProfileDisabled
                            | AuditEvent::ExecIdentityMismatch
                    )
                })
                .map(|e| (e.event, e.detail.clone().unwrap_or_default()))
                .collect();
            let events: Vec<_> = exec.iter().map(|e| e.0).collect();
            assert_eq!(
                events,
                [
                    AuditEvent::ExecProfileCreated,
                    AuditEvent::ExecProfileCreated,
                    AuditEvent::ExecProfileUpdated,
                    AuditEvent::ExecProfileUpdated,
                    AuditEvent::ExecIdentityMismatch,
                    AuditEvent::ExecProfileApproved,
                    AuditEvent::ExecProfileUpdated,
                    AuditEvent::ExecProfileDisabled,
                ]
            );
            assert_eq!(exec[1].1, format!("profile={} class=shell", sh.as_str()));
            assert_eq!(
                exec[3].1,
                format!("profile={} loosening=args_changed", cli.as_str())
            );
            assert_eq!(
                exec[4].1,
                format!("profile={} reason=file_hash", cli.as_str())
            );
            for (_, detail) in &exec {
                assert!(
                    !detail.contains('\\') && !detail.contains("verbose"),
                    "{detail}"
                );
            }

            // A restart restores both, in their states.
            server.stop();
            drop(s);
            within(h.shutdown()).await;
            let h = within(Bridge::start(config(&root))).await.unwrap();
            let pipe2 = PipeDir::new();
            let _server = serve(&h, &pipe2).await;
            let mut s = open(&pipe2, &StateLog::new()).await;
            let list = listed(&mut s).await;
            assert_eq!(list.len(), 2);
            assert_eq!(one(&list, &cli).state, ExecState::Approved);
            assert_eq!(one(&list, &cli).approval.detectors, ExecDetectors::Off);
            assert_eq!(one(&list, &sh).state, ExecState::Disabled);
            within(h.shutdown()).await;
        }
    }

    // ------------------------------------------------------------- server keys (SEC-KEY-*)

    fn keys_view(r: ReadResult) -> bridge_admin::proto::ServerKeysView {
        match r {
            ReadResult::Answered(OkResult::ServerKeys(v)) => v,
            other => panic!("{other:?}"),
        }
    }

    async fn seed_active(h: &BridgeHandle) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        let now = OffsetDateTime::now_utc();
        within(h.seed_device(DeviceRecord {
            device_id: id.clone(),
            name: "phone".into(),
            platform: "android".into(),
            cert_serial_hex: "01".into(),
            not_after: now + time::Duration::days(30),
            registered_at: now,
            revoked_at: None,
            permissions: BTreeSet::new(),
            device_spki_fingerprint: None,
        }))
        .await
        .unwrap();
        id
    }

    /// SEC-KEY-02..08 through the owner's channel, on a temporary store: renewing keeps the pin;
    /// a prepared key is announced signed by the current one, an ack is counted, a switch needs
    /// the shown key and survives a restart; the CA reset revokes every device, replaces the CA
    /// and the server key (also during the lock) and survives a restart. Audit entries for each.
    #[tokio::test]
    async fn server_keys_are_renewed_switched_and_reset_on_the_pc() {
        use base64::Engine as _;
        use bridge_admin::proto::{Fingerprint, ServerKeyRef};
        use bridge_security::fingerprint::spki_fingerprint;
        use bridge_security::identity::{server_key_handover_input, verify_p256_signature};
        use bridge_storage::AuditEvent;

        let unb64 = |v: &serde_json::Value| {
            base64::engine::general_purpose::STANDARD
                .decode(v.as_str().unwrap())
                .unwrap()
        };
        let (root, pipe) = (TestRoot::new(), PipeDir::new());
        let h = within(Bridge::start(config(&root))).await.unwrap();
        let first = seed_active(&h).await;
        let _second = seed_active(&h).await;
        let server = serve(&h, &pipe).await;
        let log = StateLog::new();
        let mut s = open(&pipe, &log).await;
        let old_fp = h.state().identity.server_fingerprint();
        let old_spki = h.state().identity.server_spki_der();

        let v = keys_view(read(&mut s, Command::ServerKeysGet(Empty {})).await);
        assert_eq!(v.fingerprint.as_str(), old_fp);
        assert!(v.next.is_none());
        assert!(v.cert.days_left > 800 && !v.cert.renew_due, "{:?}", v.cert);
        let cert = snapshot(&mut s).await.server_cert.expect("network started");
        assert!(!cert.renew_due && !cert.key_change_pending);

        // Renewal: same key, same pin.
        match saved(answered(&mut s, Command::ServerCertRenew(Empty {})).await.0) {
            ConfigDone::ServerCertRenewed(_) => {}
            other => panic!("{other:?}"),
        }
        assert_eq!(h.state().identity.server_fingerprint(), old_fp);
        assert!(crate::keys::current_notice(&h.state().server_key_next).is_none());

        // Prepare: announced, signed by the current key over exactly the sent bytes.
        let next = match saved(
            answered(&mut s, Command::ServerKeyPrepare(Empty {}))
                .await
                .0,
        ) {
            ConfigDone::ServerKeyPrepared(n) => n,
            other => panic!("{other:?}"),
        };
        assert_eq!((next.acked_devices, next.active_devices), (0, 2));
        assert_eq!(
            not_run(&mut s, Command::ServerKeyPrepare(Empty {})).await,
            Refusal::Error(ErrorCode::AlreadyExists)
        );
        let notice = crate::keys::current_notice(&h.state().server_key_next).expect("announced");
        assert_eq!(notice.fingerprint, next.fingerprint.as_str());
        let field = notice
            .hello_field(OffsetDateTime::now_utc())
            .expect("inside the window")
            .clone();
        let (next_spki, current_spki) = (unb64(&field["spkiDer"]), unb64(&field["currentSpkiDer"]));
        assert_eq!(current_spki, old_spki);
        assert_eq!(spki_fingerprint(&next_spki), next.fingerprint.as_str());
        let input = server_key_handover_input(
            h.bridge_id(),
            &current_spki,
            &next_spki,
            field["until"].as_str().unwrap(),
        );
        assert!(verify_p256_signature(
            &old_spki,
            &input,
            &unb64(&field["signature"])
        ));
        // Another bridge id or another until does not verify.
        let other = server_key_handover_input(
            &uuid::Uuid::new_v4().to_string(),
            &current_spki,
            &next_spki,
            field["until"].as_str().unwrap(),
        );
        assert!(!verify_p256_signature(
            &old_spki,
            &other,
            &unb64(&field["signature"])
        ));
        assert!(
            snapshot(&mut s)
                .await
                .server_cert
                .unwrap()
                .key_change_pending
        );

        // An ack for the announced key is counted once; another key is ignored.
        let acks = h.state().key_acks.get().expect("set at the start").clone();
        acks.ack(&first, &old_fp);
        acks.ack(&first, next.fingerprint.as_str());
        acks.ack(&first, next.fingerprint.as_str());
        let mut counted = 0;
        for _ in 0..250 {
            let v = keys_view(read(&mut s, Command::ServerKeysGet(Empty {})).await);
            counted = v.next.unwrap().acked_devices;
            if counted == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(counted, 1);

        // The switch needs the shown key.
        let wrong = ServerKeyRef {
            fingerprint: Fingerprint::new(old_fp.clone()).unwrap(),
        };
        assert_eq!(
            not_run(&mut s, Command::ServerKeyActivate(wrong)).await,
            Refusal::Error(ErrorCode::FingerprintMismatch)
        );
        assert_eq!(h.state().identity.server_fingerprint(), old_fp);
        let right = ServerKeyRef {
            fingerprint: next.fingerprint.clone(),
        };
        match saved(
            answered(&mut s, Command::ServerKeyActivate(right.clone()))
                .await
                .0,
        ) {
            ConfigDone::ServerKeyActivated(r) => assert_eq!(r, right),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            h.state().identity.server_fingerprint(),
            next.fingerprint.as_str()
        );
        assert!(crate::keys::current_notice(&h.state().server_key_next).is_none());
        assert!(
            keys_view(read(&mut s, Command::ServerKeysGet(Empty {})).await)
                .next
                .is_none()
        );
        assert_eq!(
            not_run(&mut s, Command::ServerKeyActivate(right)).await,
            Refusal::Error(ErrorCode::NotPending)
        );
        // Devices are untouched by a key switch.
        assert!(h.devices().iter().all(|d| d.revoked_at.is_none()));
        drop(s);
        server.stop();
        within(h.shutdown()).await;
        drop(h);

        // After a restart: the new key.
        let h = within(Bridge::start(config(&root))).await.unwrap();
        assert_eq!(
            h.state().identity.server_fingerprint(),
            next.fingerprint.as_str()
        );
        let pipe2 = PipeDir::new();
        let server = serve(&h, &pipe2).await;
        let mut s = open(&pipe2, &StateLog::new()).await;
        let old_ca = h.state().identity.device_ca().cert_der().to_vec();
        // The CA reset works during the lock.
        within(h.emergency_lock()).await.unwrap();
        let replaced = match saved(answered(&mut s, Command::DeviceCaReset(Empty {})).await.0) {
            ConfigDone::DeviceCaReplaced(r) => r,
            other => panic!("{other:?}"),
        };
        let reset_fp = h.state().identity.server_fingerprint();
        assert_eq!(replaced.fingerprint.as_str(), reset_fp);
        assert_ne!(reset_fp, next.fingerprint.as_str());
        assert_ne!(h.state().identity.device_ca().cert_der().to_vec(), old_ca);
        assert!(h.devices().iter().all(|d| d.revoked_at.is_some()));
        drop(s);
        server.stop();
        within(h.shutdown()).await;
        drop(h);

        let h = within(Bridge::start(config(&root))).await.unwrap();
        assert_eq!(h.state().identity.server_fingerprint(), reset_fp);
        assert_ne!(h.state().identity.device_ca().cert_der().to_vec(), old_ca);
        assert!(h.devices().iter().all(|d| d.revoked_at.is_some()));
        let events: Vec<AuditEvent> = within(h.audit_log(500))
            .await
            .unwrap()
            .into_iter()
            .map(|e| e.event)
            .collect();
        for kind in [
            AuditEvent::ServerCertRenewed,
            AuditEvent::ServerKeyPrepared,
            AuditEvent::ServerKeyReplaced,
            AuditEvent::DeviceCaReplaced,
        ] {
            assert_eq!(events.iter().filter(|e| **e == kind).count(), 1, "{kind:?}");
        }
        assert_eq!(
            events
                .iter()
                .filter(|e| **e == AuditEvent::DeviceRevoked)
                .count(),
            2
        );
        within(h.shutdown()).await;
    }
}
