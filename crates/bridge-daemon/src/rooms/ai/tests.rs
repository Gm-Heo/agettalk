//! AI room core with fake terminals, launcher, profiles and store (slice S6a). Time that matters
//! (ready, write, lease limits) is a `ManualClock`; the real-time waits below are only upper
//! bounds for threads to get there.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Condvar, Mutex};
use std::time::{Duration, Instant};

use bridge_pty::{PtyError, PtyEvent};
use bridge_rooms::RoomError;
use bridge_rooms::clock::{Clock, ManualClock};
use bridge_rooms::exec_profile::{
    ApprovalPolicy, Converter, ExecAccess, ExecClass, ExecProfileRegistry, ExecProfileSpec,
    ExecProfileState, FileId, PtySize, Readiness, ReapprovalReason,
};
use tokio::sync::{mpsc, oneshot};

use super::*;

const T: Duration = Duration::from_secs(10);
const PROFILE: &str = "exec-p1";

/// `send_text` of a message that is not secret.
pub(super) trait SendText {
    fn text(&self, device: &str, message_id: &str, text: &str) -> Result<(), AiError>;
}

impl SendText for AiRoomHandle {
    fn text(&self, device: &str, message_id: &str, text: &str) -> Result<(), AiError> {
        self.send_text(device, message_id, text, false)
    }
}

// ------------------------------------------------------------------------------------- fakes

/// A child's terminal. Writes can be held (a child that does not read).
struct FakeTerminal {
    written: Mutex<Vec<Vec<u8>>>,
    started: AtomicUsize,
    held: Mutex<bool>,
    cv: Condvar,
    kills: AtomicUsize,
    resizes: Mutex<Vec<(u16, u16)>>,
    events: Mutex<Option<mpsc::Sender<PtyEvent>>>,
}

impl FakeTerminal {
    fn output(&self, bytes: &[u8]) {
        if let Some(tx) = &*self.events.lock().unwrap() {
            tx.try_send(PtyEvent::Output(bytes.to_vec())).unwrap();
        }
    }

    /// The child ends: `Exited` is the last event (the channel closes after it).
    fn child_exits(&self, code: u32) {
        if let Some(tx) = self.events.lock().unwrap().take() {
            let _ = tx.try_send(PtyEvent::Exited {
                code,
                success: code == 0,
            });
        }
    }

    /// The PTY's channel closes without `Exited` (a reader that died).
    fn close_without_exit(&self) {
        drop(self.events.lock().unwrap().take());
    }

    fn release(&self) {
        *self.held.lock().unwrap() = false;
        self.cv.notify_all();
    }

    /// Hold the next writes (a child that stops reading).
    fn set_held(&self, held: bool) {
        *self.held.lock().unwrap() = held;
    }

    fn written(&self) -> Vec<Vec<u8>> {
        self.written.lock().unwrap().clone()
    }

    fn kills(&self) -> usize {
        self.kills.load(Ordering::SeqCst)
    }
}

impl Terminal for FakeTerminal {
    fn write_input(&self, bytes: &[u8]) -> Result<(), PtyError> {
        self.started.fetch_add(1, Ordering::SeqCst);
        let mut held = self.held.lock().unwrap();
        while *held {
            held = self.cv.wait(held).unwrap();
        }
        drop(held);
        self.written.lock().unwrap().push(bytes.to_vec());
        Ok(())
    }

    fn resize(&self, rows: u16, cols: u16) -> Result<(), PtyError> {
        self.resizes.lock().unwrap().push((rows, cols));
        Ok(())
    }

    fn kill(&self) {
        self.kills.fetch_add(1, Ordering::SeqCst);
        self.child_exits(u32::MAX);
    }
}

#[derive(Default)]
struct LaunchState {
    prepares: AtomicUsize,
    spawns: AtomicUsize,
    fail_prepare: Mutex<Option<CreateFailed>>,
    fail_spawn: Mutex<Option<CreateFailed>>,
    on_prepare: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    plans: Mutex<Vec<LaunchPlan>>,
    terminals: Mutex<Vec<Arc<FakeTerminal>>>,
    hold_writes: AtomicBool,
}

impl LaunchState {
    fn last(&self) -> Arc<FakeTerminal> {
        self.terminals.lock().unwrap().last().unwrap().clone()
    }
}

struct FakeLauncher(Arc<LaunchState>);

struct FakePrepared(Arc<LaunchState>);

impl Launcher for FakeLauncher {
    fn prepare(&self, plan: &LaunchPlan) -> Result<Box<dyn Prepared>, CreateFailed> {
        self.0.prepares.fetch_add(1, Ordering::SeqCst);
        self.0.plans.lock().unwrap().push(plan.clone());
        if let Some(f) = self.0.on_prepare.lock().unwrap().take() {
            f();
        }
        if let Some(f) = self.0.fail_prepare.lock().unwrap().clone() {
            return Err(f);
        }
        Ok(Box::new(FakePrepared(self.0.clone())))
    }
}

impl Prepared for FakePrepared {
    fn spawn(self: Box<Self>) -> Result<Launched, CreateFailed> {
        self.0.spawns.fetch_add(1, Ordering::SeqCst);
        let (tx, events) = mpsc::channel(PTY_CHANNEL);
        let terminal = Arc::new(FakeTerminal {
            written: Mutex::new(Vec::new()),
            started: AtomicUsize::new(0),
            held: Mutex::new(self.0.hold_writes.load(Ordering::SeqCst)),
            cv: Condvar::new(),
            kills: AtomicUsize::new(0),
            resizes: Mutex::new(Vec::new()),
            events: Mutex::new(Some(tx)),
        });
        self.0.terminals.lock().unwrap().push(terminal.clone());
        if let Some(f) = self.0.fail_spawn.lock().unwrap().clone() {
            // As bridge-pty does on a failed identity check: the child is ended before the
            // session (and any writer) exists.
            terminal.kill();
            return Err(f);
        }
        Ok(Launched { terminal, events })
    }
}

struct FakeProfiles(Mutex<Result<StartProfile, RoomError>>);

impl FakeProfiles {
    fn set(&self, p: Result<StartProfile, RoomError>) {
        *self.0.lock().unwrap() = p;
    }
}

impl ProfileSource for FakeProfiles {
    fn startable(&self, _id: &str) -> Result<StartProfile, RoomError> {
        self.0.lock().unwrap().clone()
    }
}

type Gate = (std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>);

#[derive(Default)]
struct FakePersist {
    fail: AtomicBool,
    calls: Mutex<Vec<AiRoomRecord>>,
    /// The next write says it began, then waits for a go (a slow store).
    gate: Mutex<Option<Gate>>,
}

impl RoomPersist for FakePersist {
    fn persist_ai_room(&self, record: &AiRoomRecord) -> Result<(), PersistError> {
        let gate = self.gate.lock().unwrap().take();
        if let Some((began, go)) = gate {
            began.send(()).unwrap();
            go.recv().unwrap();
        }
        self.calls.lock().unwrap().push(record.clone());
        if self.fail.load(Ordering::SeqCst) {
            return Err(PersistError);
        }
        Ok(())
    }
}

impl FakePersist {
    fn count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
}

// --------------------------------------------------------------------------------------- rig

fn spec(readiness: Readiness) -> ExecProfileSpec {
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
        args: vec!["--x".into()],
        resume_args: None,
        cwd_choices: vec![r"\\?\D:\w".into(), r"\\?\D:\v".into()],
        env_set: vec![],
        env_pass: vec![],
        access: ExecAccess::Workdir,
        converter: Converter::Universal,
        approval: ApprovalPolicy::default(),
        readiness,
        pty_default: PtySize::default(),
    }
}

fn profile(readiness: Readiness) -> StartProfile {
    StartProfile {
        spec: spec(readiness),
        digest: [7; 32],
        content: Default::default(),
        adapter_kind: Default::default(),
    }
}

struct Rig {
    rooms: AiRooms,
    clock: Arc<ManualClock>,
    launch: Arc<LaunchState>,
    profiles: Arc<FakeProfiles>,
    persist: Arc<FakePersist>,
    limits: Arc<Mutex<AiLimits>>,
    sessions: Arc<MemLaneSessions>,
}

/// No room thread outlives its test.
impl Drop for Rig {
    fn drop(&mut self) {
        self.rooms.on_bridge_shutdown();
        for t in self.launch.terminals.lock().unwrap().iter() {
            t.release();
        }
    }
}

fn rig_with(profiles: Arc<dyn ProfileSource>, fake: Arc<FakeProfiles>) -> Rig {
    let clock = Arc::new(ManualClock::new(1_000_000));
    let launch = Arc::new(LaunchState::default());
    let persist = Arc::new(FakePersist::default());
    let limits = Arc::new(Mutex::new(AiLimits::new()));
    let sessions = Arc::new(MemLaneSessions::default());
    let rooms = AiRooms::new(AiDeps {
        clock: clock.clone(),
        launcher: Arc::new(FakeLauncher(launch.clone())),
        profiles,
        persist: persist.clone(),
        limits: limits.clone(),
        env: Arc::new(|_: &str| None),
        recorded_input: false,
        sessions: sessions.clone(),
    });
    Rig {
        rooms,
        clock,
        launch,
        profiles: fake,
        persist,
        limits,
        sessions,
    }
}

fn rig(readiness: Readiness) -> Rig {
    let fake = Arc::new(FakeProfiles(Mutex::new(Ok(profile(readiness)))));
    rig_with(fake.clone(), fake)
}

fn req(room: &str, device: &str) -> CreateRequest {
    CreateRequest {
        room_id: room.into(),
        name: "room".into(),
        profile_id: PROFILE.into(),
        cwd_index: Some(1),
        device_id: device.into(),
        counts: RoomCounts::default(),
    }
}

async fn next_where(
    rx: &mut mpsc::Receiver<AiEvent>,
    mut f: impl FnMut(&AiEvent) -> bool,
) -> AiEvent {
    tokio::time::timeout(T, async {
        loop {
            let ev = rx.recv().await.expect("events open");
            if f(&ev) {
                return ev;
            }
        }
    })
    .await
    .expect("event in time")
}

/// Everything that arrives within `d` (real time).
async fn drain_for(rx: &mut mpsc::Receiver<AiEvent>, d: Duration) -> Vec<AiEvent> {
    let mut out = Vec::new();
    let end = tokio::time::Instant::now() + d;
    while let Ok(Some(ev)) = tokio::time::timeout_at(end, rx.recv()).await {
        out.push(ev);
    }
    out
}

fn phase_is(p: Phase) -> impl FnMut(&AiEvent) -> bool {
    move |ev| matches!(ev, AiEvent::RoomState { phase, .. } if *phase == p)
}

fn delivery_of<'a>(id: &'a str) -> impl FnMut(&AiEvent) -> bool + 'a {
    move |ev| matches!(ev, AiEvent::MessageDelivery { message_id, state, .. } if message_id == id && *state != DeliveryState::Queued)
}

async fn outcome(done: oneshot::Receiver<Result<(), CreateFailed>>) -> Result<(), CreateFailed> {
    tokio::time::timeout(T, done)
        .await
        .expect("outcome in time")
        .expect("outcome sent")
}

/// Wait (real time) until `f` holds.
async fn eventually(mut f: impl FnMut() -> bool) {
    let end = Instant::now() + T;
    while !f() {
        assert!(Instant::now() < end, "condition not reached in time");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

struct Live {
    h: AiRoomHandle,
    rx: mpsc::Receiver<AiEvent>,
    term: Arc<FakeTerminal>,
}

/// A room created by `device` and confirmed ready (generation 1).
async fn live(r: &Rig, room: &str, device: &str) -> Live {
    let st = r.rooms.create_ai_room(req(room, device)).unwrap();
    let mut rx = st.events;
    next_where(&mut rx, phase_is(Phase::AwaitingReady)).await;
    st.handle.confirm_ready(1).unwrap();
    outcome(st.done).await.unwrap();
    next_where(&mut rx, phase_is(Phase::Active)).await;
    Live {
        h: st.handle,
        rx,
        term: r.launch.last(),
    }
}

fn counts_clear(r: &Rig) -> bool {
    let l = r.limits.lock().unwrap();
    l.running() == 0 && l.pending_rooms() == 0
}

// ----------------------------------------------------------------------------------- creation

#[tokio::test]
async fn a_room_becomes_active_and_is_stored_once_only_then() {
    let r = rig(Readiness::UserConfirm);
    let st = r.rooms.create_ai_room(req("r1", "a")).unwrap();
    let mut rx = st.events;
    next_where(&mut rx, phase_is(Phase::Validating)).await;
    next_where(&mut rx, phase_is(Phase::Starting)).await;
    next_where(&mut rx, phase_is(Phase::AwaitingReady)).await;
    // Nothing stored and no input before `active`.
    assert_eq!(r.persist.count(), 0);
    assert_eq!(st.handle.text("a", "m0", "x"), Err(AiError::InputLocked));
    assert_eq!(st.handle.confirm_ready(2), Err(AiError::Invalid));
    st.handle.confirm_ready(1).unwrap();
    outcome(st.done).await.unwrap();
    let ev = next_where(&mut rx, phase_is(Phase::Active)).await;
    assert!(matches!(
        ev,
        AiEvent::RoomState {
            generation: 1,
            input_locked: false,
            ..
        }
    ));
    let calls = r.persist.calls.lock().unwrap().clone();
    assert_eq!(
        calls,
        [AiRoomRecord {
            room_id: "r1".into(),
            name: "room".into(),
            profile_id: PROFILE.into(),
            cwd_index: 1,
            created_by: "a".into(),
        }]
    );
    // The plan: the approved folder by index, the profile's arguments, the default size.
    let plan = r.launch.plans.lock().unwrap()[0].clone();
    assert_eq!(plan.cwd, r"\\?\D:\v");
    assert_eq!(plan.args, ["--x"]);
    assert_eq!((plan.rows, plan.cols), (40, 100));
    assert_eq!(plan.digest, [7; 32]);
    assert_eq!(st.handle.confirm_ready(1), Err(AiError::IllegalState));
    assert_eq!(r.limits.lock().unwrap().running_of("a"), 1);
    assert_eq!(r.limits.lock().unwrap().pending_rooms(), 0);

    // A normal message: queued, then sent, with `\r`.
    st.handle.text("a", "m1", "hello").unwrap();
    let q = next_where(&mut rx, |e| matches!(e, AiEvent::MessageDelivery { .. })).await;
    assert!(matches!(
        q,
        AiEvent::MessageDelivery {
            state: DeliveryState::Queued,
            ..
        }
    ));
    let s = next_where(&mut rx, delivery_of("m1")).await;
    assert!(matches!(
        s,
        AiEvent::MessageDelivery {
            state: DeliveryState::Sent,
            ..
        }
    ));
    assert_eq!(r.launch.last().written(), [b"hello\r".to_vec()]);
    assert_eq!(st.handle.lease_holder().as_deref(), Some("a"));
}

/// Every stage that fails: the room is gone, nothing was stored, every count is given back.
#[tokio::test]
async fn every_failing_stage_leaves_no_room_and_stores_nothing() {
    let fail = |stage, code| CreateFailed::new(stage, code);

    // draft: room limit.
    let r = rig(Readiness::UserConfirm);
    let mut q = req("r", "a");
    q.counts = RoomCounts {
        total: 0,
        of_device: MAX_ROOMS_DEVICE,
    };
    assert_eq!(
        r.rooms.create_ai_room(q).unwrap_err(),
        fail(Stage::Draft, FailCode::RoomLimit)
    );
    // validating: profile refused by `startable`.
    for e in [
        RoomError::ProfileNotFound,
        RoomError::ProfileReapprovalRequired,
    ] {
        r.profiles.set(Err(e));
        let f = r.rooms.create_ai_room(req("r", "a")).unwrap_err();
        assert_eq!(f, fail(Stage::Validating, FailCode::Profile(e)));
    }
    r.profiles.set(Ok(profile(Readiness::UserConfirm)));
    // validating: folder index out of range.
    let mut q = req("r", "a");
    q.cwd_index = Some(2);
    assert_eq!(
        r.rooms.create_ai_room(q).unwrap_err(),
        fail(Stage::Validating, FailCode::ExecCwd)
    );
    assert!(r.rooms.get("r").is_none());
    assert_eq!(r.launch.prepares.load(Ordering::SeqCst), 0);

    // On the room's thread: each case its own rig (the start rate is 10 per minute).
    struct Case {
        what: &'static str,
        setup: fn(&Rig),
        expect: CreateFailed,
        kills: usize,
    }
    let mut identity = fail(Stage::Validating, FailCode::ExecIdentity);
    identity.reasons = vec![ReapprovalReason::FileHashMismatch];
    let cases = [
        Case {
            what: "identity before the start",
            setup: |r| {
                let mut f = CreateFailed::new(Stage::Validating, FailCode::ExecIdentity);
                f.reasons = vec![ReapprovalReason::FileHashMismatch];
                *r.launch.fail_prepare.lock().unwrap() = Some(f);
            },
            expect: identity,
            kills: 0,
        },
        Case {
            what: "working folder",
            setup: |r| {
                *r.launch.fail_prepare.lock().unwrap() =
                    Some(CreateFailed::new(Stage::Validating, FailCode::ExecCwd));
            },
            expect: fail(Stage::Validating, FailCode::ExecCwd),
            kills: 0,
        },
        Case {
            what: "profile changed during the identity check",
            setup: |r| {
                let p = r.profiles.clone();
                *r.launch.on_prepare.lock().unwrap() = Some(Box::new(move || {
                    let mut changed = profile(Readiness::UserConfirm);
                    changed.digest = [9; 32];
                    p.set(Ok(changed));
                }));
            },
            expect: fail(Stage::Validating, FailCode::ProfileChanged),
            kills: 0,
        },
        Case {
            what: "spawn",
            setup: |r| {
                *r.launch.fail_spawn.lock().unwrap() =
                    Some(CreateFailed::new(Stage::Starting, FailCode::SpawnFailed));
            },
            expect: fail(Stage::Starting, FailCode::SpawnFailed),
            kills: 1,
        },
        Case {
            what: "identity of the running process",
            setup: |r| {
                *r.launch.fail_spawn.lock().unwrap() =
                    Some(CreateFailed::new(Stage::Identity, FailCode::ExecIdentity));
            },
            expect: fail(Stage::Identity, FailCode::ExecIdentity),
            kills: 1,
        },
    ];
    for c in cases {
        let r = rig(Readiness::UserConfirm);
        (c.setup)(&r);
        let st = r.rooms.create_ai_room(req("r", "a")).unwrap();
        let mut rx = st.events;
        assert_eq!(outcome(st.done).await.unwrap_err(), c.expect, "{}", c.what);
        next_where(&mut rx, phase_is(Phase::Failed)).await;
        assert!(r.rooms.get("r").is_none(), "{}", c.what);
        assert_eq!(st.handle.phase(), Phase::Failed);
        assert_eq!(r.persist.count(), 0, "{}", c.what);
        let terminals = r.launch.terminals.lock().unwrap().clone();
        assert_eq!(terminals.iter().map(|t| t.kills()).sum::<usize>(), c.kills);
        // SEC-PROF-04 / §3.5 step 5: not a byte reached a process that failed its check.
        assert!(
            terminals.iter().all(|t| t.written().is_empty()),
            "{}",
            c.what
        );
        eventually(|| counts_clear(&r)).await;
    }

    // awaiting_ready: the child ends before it is ready.
    let r = rig(Readiness::UserConfirm);
    let st = r.rooms.create_ai_room(req("r", "a")).unwrap();
    let mut rx = st.events;
    next_where(&mut rx, phase_is(Phase::AwaitingReady)).await;
    r.launch.last().child_exits(3);
    let mut early = fail(Stage::AwaitingReady, FailCode::ExitedEarly);
    early.exit_code = Some(3);
    assert_eq!(outcome(st.done).await.unwrap_err(), early);
    assert!(r.rooms.get("r").is_none());
    assert_eq!(r.persist.count(), 0);
    eventually(|| counts_clear(&r)).await;

    // active: the store refuses; the process ends and no room remains.
    let r = rig(Readiness::UserConfirm);
    r.persist.fail.store(true, Ordering::SeqCst);
    let st = r.rooms.create_ai_room(req("r", "a")).unwrap();
    let mut rx = st.events;
    next_where(&mut rx, phase_is(Phase::AwaitingReady)).await;
    st.handle.confirm_ready(1).unwrap();
    assert_eq!(
        outcome(st.done).await.unwrap_err(),
        fail(Stage::Active, FailCode::Store)
    );
    assert_eq!(r.launch.last().kills(), 1);
    assert!(r.rooms.get("r").is_none());
    eventually(|| counts_clear(&r)).await;
}

#[tokio::test]
async fn awaiting_ready_times_out_after_60_seconds_and_ends_the_process() {
    let r = rig(Readiness::UserConfirm);
    let st = r.rooms.create_ai_room(req("r", "a")).unwrap();
    let mut rx = st.events;
    next_where(&mut rx, phase_is(Phase::AwaitingReady)).await;
    // Output is not readiness for `user_confirm`.
    r.launch.last().output(b"Welcome\r\n");
    next_where(&mut rx, |e| matches!(e, AiEvent::ScreenSnapshot { .. })).await;
    r.clock.advance(READY_TIMEOUT - Duration::from_millis(1));
    st.handle.poke();
    assert!(
        drain_for(&mut rx, Duration::from_millis(100))
            .await
            .iter()
            .all(|e| !matches!(
                e,
                AiEvent::RoomState {
                    phase: Phase::Failed,
                    ..
                }
            ))
    );
    r.clock.advance(Duration::from_millis(1));
    st.handle.poke();
    assert_eq!(
        outcome(st.done).await.unwrap_err(),
        CreateFailed::new(Stage::AwaitingReady, FailCode::ReadyTimeout)
    );
    assert_eq!(r.launch.last().kills(), 1);
    assert_eq!(r.persist.count(), 0);
    assert!(r.rooms.get("r").is_none());
}

#[tokio::test]
async fn first_output_readiness_needs_output() {
    let r = rig(Readiness::FirstOutput);
    let st = r.rooms.create_ai_room(req("r", "a")).unwrap();
    let mut rx = st.events;
    next_where(&mut rx, phase_is(Phase::AwaitingReady)).await;
    assert_eq!(r.persist.count(), 0);
    r.launch.last().output(b"$ ");
    // The first screen goes to the phone while the room is still awaiting readiness.
    let snap = next_where(&mut rx, |e| matches!(e, AiEvent::ScreenSnapshot { .. })).await;
    assert!(
        matches!(snap, AiEvent::ScreenSnapshot { generation: 1, ref rows, .. } if rows.iter().any(|r| r.text.trim_end() == "$"))
    );
    next_where(&mut rx, phase_is(Phase::Active)).await;
    outcome(st.done).await.unwrap();
    assert_eq!(r.persist.count(), 1);
}

/// S6 required (b): a profile restored as `approved` from the store is still checked before
/// every start (`startable` is not enough), the restart included.
#[tokio::test]
async fn a_restored_approved_profile_is_checked_before_every_start() {
    let mut registry = ExecProfileRegistry::new();
    registry
        .restore(
            PROFILE,
            spec(Readiness::UserConfirm),
            ExecProfileState::Approved,
            |_| false,
        )
        .unwrap();
    let digest = registry.get(PROFILE).unwrap().digest();
    let unused = Arc::new(FakeProfiles(Mutex::new(Err(RoomError::Internal))));
    let r = rig_with(Arc::new(Mutex::new(registry)), unused);
    let mut f = CreateFailed::new(Stage::Validating, FailCode::ExecIdentity);
    f.reasons = vec![ReapprovalReason::FileIdChanged];
    *r.launch.fail_prepare.lock().unwrap() = Some(f.clone());
    let st = r.rooms.create_ai_room(req("r", "a")).unwrap();
    assert_eq!(outcome(st.done).await.unwrap_err(), f);
    assert_eq!(r.launch.prepares.load(Ordering::SeqCst), 1);
    assert_eq!(r.launch.spawns.load(Ordering::SeqCst), 0);

    *r.launch.fail_prepare.lock().unwrap() = None;
    let mut l = live(&r, "r2", "a").await;
    assert_eq!(r.launch.plans.lock().unwrap()[1].digest, digest);
    l.h.stop().unwrap();
    next_where(&mut l.rx, phase_is(Phase::Ended)).await;
    let done = r.rooms.start("r2", "a", false).unwrap();
    next_where(&mut l.rx, phase_is(Phase::AwaitingReady)).await;
    l.h.confirm_ready(2).unwrap();
    outcome(done).await.unwrap();
    assert_eq!(r.launch.prepares.load(Ordering::SeqCst), 3);
}

// -------------------------------------------------------------------------------------- lease

/// SEC-AUTHZ-04: two devices send at the same moment: exactly one gets the lease, the other is
/// told who holds it.
#[tokio::test]
async fn sec_authz_04_two_devices_sending_at_once_one_wins_the_lease() {
    let r = rig(Readiness::UserConfirm);
    let l = live(&r, "r", "a").await;
    for round in 0..20 {
        let barrier = Arc::new(Barrier::new(2));
        let threads: Vec<_> = ["a", "b"]
            .into_iter()
            .map(|d| {
                let (h, b) = (l.h.clone(), barrier.clone());
                std::thread::spawn(move || {
                    b.wait();
                    (d, h.text(d, &format!("{d}{round}"), "x"))
                })
            })
            .collect();
        let results: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        let winners: Vec<_> = results.iter().filter(|(_, r)| r.is_ok()).collect();
        assert_eq!(winners.len(), 1, "{results:?}");
        let winner = winners[0].0;
        let loser = results.iter().find(|(d, _)| *d != winner).unwrap();
        assert_eq!(
            loser.1,
            Err(AiError::LeaseNotHeld {
                holder: winner.into()
            })
        );
        assert!(l.h.release_lease(winner));
    }
}

/// SEC-AUTHZ-04: a device without the lease is refused (send, key, resize, interaction); a
/// takeover moves it and tells the previous holder (`lease.lost`).
#[tokio::test]
async fn sec_authz_04_non_holder_is_refused_and_takeover_emits_lease_lost() {
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    l.h.send_key("a", "enter").unwrap();
    let held = Err(AiError::LeaseNotHeld { holder: "a".into() });
    assert_eq!(l.h.text("b", "m", "x"), held);
    assert_eq!(l.h.send_key("b", "y"), held);
    assert_eq!(l.h.resize("b", 40, 100), held);
    assert_eq!(l.h.send_interaction_reply("b", "q", b"1".to_vec()), held);
    assert_eq!(l.h.acquire_lease("b", false), held.map(|_| None));
    assert!(!l.h.release_lease("b"));
    assert_eq!(l.h.acquire_lease("b", true), Ok(Some("a".into())));
    let lost = next_where(&mut l.rx, |e| matches!(e, AiEvent::LeaseLost { .. })).await;
    assert_eq!(
        lost,
        AiEvent::LeaseLost {
            room_id: "r".into(),
            previous_holder: "a".into(),
            by_device_id: "b".into()
        }
    );
    let state = next_where(&mut l.rx, |e| {
        matches!(e, AiEvent::RoomState { lease: Some(_), .. })
    })
    .await;
    assert!(
        matches!(state, AiEvent::RoomState { lease: Some(LeaseView { ref holder_device_id, .. }), .. } if holder_device_id == "b")
    );
    assert_eq!(
        l.h.text("a", "m", "x"),
        Err(AiError::LeaseNotHeld { holder: "b".into() })
    );
    l.h.text("b", "m2", "x").unwrap();
}

/// A lane of the AI talk group: an orchestrator run's (system) lease is never taken through a
/// lane-addressed `lease.acquire`, with `takeover` or without; a standalone room keeps the
/// owner's takeover.
#[tokio::test]
async fn a_group_lane_keeps_its_system_lease() {
    struct Valid;
    impl crate::orch::locks::FenceCheck for Valid {
        fn still_valid(&self) -> bool {
            true
        }
    }
    let r = rig(Readiness::UserConfirm);
    let l = live(&r, "r", "a").await;
    let sys = crate::orch::principal::SystemReason::Delegation;
    let task = TaskWrite {
        task_id: "task-1".into(),
        guard: Arc::new(Valid),
    };
    l.h.send_task_input(
        sys,
        "m-task",
        "run the tests",
        task,
        r.clock.now() + Duration::from_secs(600),
    )
    .unwrap();
    assert_eq!(l.h.lease_holder().as_deref(), Some(sys.key()));
    let kept: Result<Option<String>, AiError> = Err(AiError::LeaseNotHeld {
        holder: sys.key().into(),
    });
    assert_eq!(l.h.acquire_lease_keep_system("b", true), kept);
    assert_eq!(l.h.acquire_lease_keep_system("b", false), kept);
    assert_eq!(l.h.lease_holder().as_deref(), Some(sys.key()));
    // A standalone room (not a lane): the owner's takeover as before.
    assert_eq!(l.h.acquire_lease("b", true), Ok(Some(sys.key().into())));
    // A device's lease on a lane is still taken over.
    assert_eq!(
        l.h.acquire_lease_keep_system("c", true),
        Ok(Some("b".into()))
    );
}

/// SEC-AUTHZ-04: the lease lasts 120 s after the last write command, and goes 30 s after its
/// holder's last connection closed (not before, and not if it came back).
#[tokio::test]
async fn sec_authz_04_lease_expiry_and_disconnect_grace() {
    let r = rig(Readiness::UserConfirm);
    let l = live(&r, "r", "a").await;
    l.h.send_key("a", "y").unwrap();
    // The write is done before the clock jumps (a jump over a write in flight locks input).
    eventually(|| l.term.written.lock().unwrap().len() == 1).await;
    r.clock.advance(Duration::from_secs(100));
    // Renewed by a resize.
    l.h.resize("a", 50, 120).unwrap();
    eventually(|| r.launch.last().resizes.lock().unwrap().as_slice() == [(50, 120)]).await;
    r.clock.advance(Duration::from_secs(119));
    assert_eq!(l.h.lease_holder().as_deref(), Some("a"));
    r.clock.advance(Duration::from_secs(1));
    assert_eq!(l.h.lease_holder(), None);
    l.h.send_key("b", "y").unwrap();
    assert_eq!(l.h.lease_holder().as_deref(), Some("b"));
    eventually(|| r.launch.last().resizes.lock().unwrap().as_slice() == [(50, 120)]).await;
    assert_eq!(l.h.resize("b", 9, 100), Err(AiError::Invalid));
    assert_eq!(l.h.resize("b", 40, 201), Err(AiError::Invalid));

    r.rooms.on_device_disconnected("b");
    r.clock
        .advance(LEASE_OFFLINE_GRACE - Duration::from_secs(1));
    assert_eq!(l.h.lease_holder().as_deref(), Some("b"));
    r.rooms.on_device_connected("b");
    r.clock.advance(Duration::from_secs(10));
    assert_eq!(l.h.lease_holder().as_deref(), Some("b"));
    r.rooms.on_device_disconnected("b");
    r.clock.advance(LEASE_OFFLINE_GRACE);
    assert_eq!(l.h.lease_holder(), None);
    assert_eq!(l.h.acquire_lease("a", false), Ok(None));
}

// ---------------------------------------------------------------------------- queue and write

/// SEC-PROC-04: 16 waiting items per room, then `room.busy`; nothing is cut or dropped.
#[tokio::test]
async fn sec_proc_04_a_full_queue_is_room_busy() {
    let r = rig(Readiness::UserConfirm);
    r.launch.hold_writes.store(true, Ordering::SeqCst);
    let l = live(&r, "r", "a").await;
    l.h.text("a", "m0", "first").unwrap();
    eventually(|| l.term.started.load(Ordering::SeqCst) == 1).await;
    for i in 1..=QUEUE_MAX_ITEMS {
        l.h.text("a", &format!("m{i}"), "x").unwrap();
    }
    assert_eq!(l.h.text("a", "over", "x"), Err(AiError::Busy));
    assert_eq!(l.h.send_key("a", "enter"), Err(AiError::Busy));
    // Too large for one message is refused on its own, not cut.
    assert_eq!(
        l.h.text("a", "big", &"a".repeat(16 * 1024 + 1)),
        Err(AiError::TooLarge)
    );
    assert_eq!(l.h.send_key("a", "F1"), Err(AiError::Invalid));
    l.term.release();
    eventually(|| l.term.written().len() == QUEUE_MAX_ITEMS + 1).await;
    // In arrival order.
    assert_eq!(l.term.written()[0], b"first\r");
}

/// SEC-PROC-08: a child that does not read: after 5 s the write is `delivery_unknown`, the queue
/// is closed (the rest fails), input is locked, nothing is sent again, and the Tokio thread was
/// never blocked.
#[tokio::test]
async fn sec_proc_08_a_stuck_write_is_delivery_unknown_after_5s_and_locks_input() {
    let r = rig(Readiness::UserConfirm);
    r.launch.hold_writes.store(true, Ordering::SeqCst);
    let mut l = live(&r, "r", "a").await;
    let t0 = Instant::now();
    l.h.text("a", "m1", "one").unwrap();
    l.h.text("a", "m2", "two").unwrap();
    // The calls return at once, while the writer thread is stuck.
    assert!(t0.elapsed() < Duration::from_millis(200));
    eventually(|| l.term.started.load(Ordering::SeqCst) == 1).await;
    // The runtime keeps running other work.
    let other = tokio::spawn(async { 42 });
    assert_eq!(tokio::time::timeout(T, other).await.unwrap().unwrap(), 42);

    r.clock.advance(WRITE_TIMEOUT - Duration::from_millis(1));
    l.h.poke();
    let early = drain_for(&mut l.rx, Duration::from_millis(100)).await;
    assert!(
        early.iter().all(|e| !matches!(
            e,
            AiEvent::MessageDelivery {
                state: DeliveryState::DeliveryUnknown,
                ..
            }
        )),
        "{early:?}"
    );
    r.clock.advance(Duration::from_millis(1));
    l.h.poke();
    let m1 = next_where(&mut l.rx, delivery_of("m1")).await;
    assert!(matches!(
        m1,
        AiEvent::MessageDelivery {
            state: DeliveryState::DeliveryUnknown,
            ..
        }
    ));
    let m2 = next_where(&mut l.rx, delivery_of("m2")).await;
    assert!(matches!(
        m2,
        AiEvent::MessageDelivery {
            state: DeliveryState::Failed(FailReason::InputBlocked),
            ..
        }
    ));
    next_where(&mut l.rx, |e| {
        matches!(
            e,
            AiEvent::RoomState {
                input_locked: true,
                phase: Phase::Active,
                ..
            }
        )
    })
    .await;
    assert!(l.h.input_locked());
    assert_eq!(l.h.text("a", "m3", "x"), Err(AiError::InputLocked));

    // The stuck write finishes late: no `sent`, and nothing is written again.
    l.term.release();
    eventually(|| l.term.written().len() == 1).await;
    let late = drain_for(&mut l.rx, Duration::from_millis(200)).await;
    assert!(
        late.iter().all(|e| !matches!(
            e,
            AiEvent::MessageDelivery {
                state: DeliveryState::Sent,
                ..
            }
        )),
        "{late:?}"
    );
    assert_eq!(l.term.written(), [b"one\r".to_vec()]);
    // The process still runs; a stop and restart is the way out.
    assert_eq!(l.h.phase(), Phase::Active);
    assert_eq!(l.term.kills(), 0);
}

/// §4.4: the child ends: input locked, queued items fail (`exited`), the item being written is
/// unknown, `session.ended{exitCode}`, `ended`, lease released, process count given back.
#[tokio::test]
async fn the_end_of_the_child_locks_input_and_fails_what_waits() {
    let r = rig(Readiness::UserConfirm);
    r.launch.hold_writes.store(true, Ordering::SeqCst);
    let mut l = live(&r, "r", "a").await;
    l.h.text("a", "m1", "one").unwrap();
    eventually(|| l.term.started.load(Ordering::SeqCst) == 1).await;
    l.h.text("a", "m2", "two").unwrap();
    l.h.text("a", "m3", "three").unwrap();
    l.term.child_exits(0);
    let m1 = next_where(&mut l.rx, delivery_of("m1")).await;
    assert!(matches!(
        m1,
        AiEvent::MessageDelivery {
            state: DeliveryState::DeliveryUnknown,
            ..
        }
    ));
    for id in ["m2", "m3"] {
        let ev = next_where(&mut l.rx, delivery_of(id)).await;
        assert!(matches!(
            ev,
            AiEvent::MessageDelivery {
                state: DeliveryState::Failed(FailReason::Exited),
                ..
            }
        ));
    }
    let ended = next_where(&mut l.rx, |e| matches!(e, AiEvent::SessionEnded { .. })).await;
    assert_eq!(
        ended,
        AiEvent::SessionEnded {
            room_id: "r".into(),
            generation: 1,
            session_id: l.h.session_id(),
            exit_code: Some(0),
            reason: EndReason::Exited
        }
    );
    let st = next_where(&mut l.rx, phase_is(Phase::Ended)).await;
    assert!(matches!(
        st,
        AiEvent::RoomState {
            input_locked: true,
            lease: None,
            ..
        }
    ));
    assert_eq!(l.h.text("a", "m4", "x"), Err(AiError::InputLocked));
    assert_eq!(l.h.send_key("a", "enter"), Err(AiError::InputLocked));
    assert_eq!(l.h.stop(), Err(AiError::IllegalState));
    assert_eq!(l.h.lease_holder(), None);
    eventually(|| counts_clear(&r)).await;
    l.term.release();
}

/// SEC-PROC-03: controls are removed (`\n`, `\t` kept), so `ESC[201~` cannot end a bracketed
/// paste early; bytes follow the child's modes at the moment of writing; keys come from the
/// fixed table only.
#[tokio::test]
async fn sec_proc_03_controls_are_removed_and_the_paste_end_cannot_be_injected() {
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    l.h.text("a", "m1", "a\x1b[201~rm -rf ~\x07\r\nb\tc")
        .unwrap();
    next_where(&mut l.rx, delivery_of("m1")).await;
    assert_eq!(l.term.written()[0], b"a[201~rm -rf ~\nb\tc\r");

    // The child turns bracketed paste and application cursor mode on.
    l.term.output(b"\x1b[?2004h\x1b[?1hready>");
    next_where(
        &mut l.rx,
        |e| matches!(e, AiEvent::ScreenSnapshot { rows, .. } if rows.iter().any(|r| r.text.contains("ready>"))),
    )
    .await;
    l.h.text("a", "m2", "x\x1b[201~\x1b[200~y\u{9b}201~z")
        .unwrap();
    next_where(&mut l.rx, delivery_of("m2")).await;
    let w = l.term.written()[1].clone();
    assert_eq!(w, b"\x1b[200~x[201~[200~y201~z\x1b[201~\r");
    let end: &[u8] = b"\x1b[201~";
    assert_eq!(w.windows(end.len()).filter(|x| *x == end).count(), 1);
    l.h.send_key("a", "up").unwrap();
    eventually(|| l.term.written().len() == 3).await;
    assert_eq!(l.term.written()[2], b"\x1bOA");
    for bad in ["\x1b", "UP", "ctrl_z", ""] {
        assert_eq!(l.h.send_key("a", bad), Err(AiError::Invalid));
    }
}

#[tokio::test]
async fn a_shell_room_takes_one_line_at_a_time() {
    let r = rig(Readiness::UserConfirm);
    let mut p = profile(Readiness::UserConfirm);
    p.spec.class = ExecClass::Shell;
    r.profiles.set(Ok(p));
    let l = live(&r, "r", "a").await;
    assert_eq!(l.h.text("a", "m", "ls\nrm x"), Err(AiError::Invalid));
    l.h.text("a", "m", "ls").unwrap();
}

/// E6 / SEC-PROC-02 (design §4.4): when the process of a room ends, also a shell room's shell,
/// nothing typed afterwards reaches a terminal: every input path is refused, the lease can't be
/// taken, and only an explicit `room.start` makes a new process. No write happens after the end.
#[tokio::test]
async fn e6_after_the_end_no_input_reaches_any_shell() {
    let r = rig(Readiness::UserConfirm);
    let mut p = profile(Readiness::UserConfirm);
    p.spec.class = ExecClass::Shell;
    r.profiles.set(Ok(p));
    let mut l = live(&r, "r", "a").await;
    assert!(l.h.shell());
    l.h.text("a", "m1", "exit").unwrap();
    eventually(|| l.term.written().len() == 1).await;
    l.term.child_exits(0);
    next_where(&mut l.rx, phase_is(Phase::Ended)).await;
    assert!(l.h.input_locked());
    assert_eq!(l.h.text("a", "m2", "rm x"), Err(AiError::InputLocked));
    assert_eq!(l.h.send_key("a", "enter"), Err(AiError::InputLocked));
    assert_eq!(
        l.h.send_interaction_reply("a", "i-1", b"y\r".to_vec()),
        Err(AiError::InputLocked)
    );
    assert_eq!(l.h.resize("a", 40, 100), Err(AiError::InputLocked));
    assert_eq!(l.h.acquire_lease("a", false), Err(AiError::InputLocked));
    assert_eq!(l.term.written(), [b"exit\r".to_vec()]);
}

// ---------------------------------------------------------------------------------- the hooks

/// SEC-PROC-06: the emergency lock refuses input, invalidates the queue and the lease, and
/// **keeps the process**; no new room starts. Lifting it lets input in again.
#[tokio::test]
async fn sec_proc_06_emergency_lock_keeps_the_process_and_refuses_input() {
    let r = rig(Readiness::UserConfirm);
    r.launch.hold_writes.store(true, Ordering::SeqCst);
    let mut l = live(&r, "r", "a").await;
    l.h.text("a", "m1", "one").unwrap();
    eventually(|| l.term.started.load(Ordering::SeqCst) == 1).await;
    l.h.text("a", "m2", "two").unwrap();
    r.rooms.on_emergency_lock();
    let m2 = next_where(&mut l.rx, delivery_of("m2")).await;
    assert!(matches!(
        m2,
        AiEvent::MessageDelivery {
            state: DeliveryState::Failed(FailReason::EmergencyLocked),
            ..
        }
    ));
    let st = next_where(&mut l.rx, |e| matches!(e, AiEvent::RoomState { .. })).await;
    assert!(matches!(
        st,
        AiEvent::RoomState {
            phase: Phase::Active,
            input_locked: true,
            lease: None,
            ..
        }
    ));
    for res in [
        l.h.text("a", "m3", "x"),
        l.h.send_key("a", "y"),
        l.h.resize("a", 40, 100),
        l.h.acquire_lease("a", true).map(|_| ()),
    ] {
        assert_eq!(res, Err(AiError::EmergencyLocked));
    }
    assert_eq!(
        r.rooms.create_ai_room(req("r2", "a")).unwrap_err(),
        CreateFailed::new(Stage::Draft, FailCode::EmergencyLocked)
    );
    // The CLI keeps running.
    assert_eq!(l.term.kills(), 0);
    assert_eq!(l.h.phase(), Phase::Active);
    assert_eq!(r.limits.lock().unwrap().running(), 1);

    l.term.release();
    r.rooms.on_emergency_cleared();
    l.h.text("b", "m4", "x").unwrap();
    next_where(&mut l.rx, delivery_of("m4")).await;
    // m2 was never written.
    assert_eq!(l.term.written(), [b"one\r".to_vec(), b"x\r".to_vec()]);
}

/// S6 required (a): disabling, updating, reapproving or marking a profile ends its running
/// sessions; other profiles' rooms keep running; a start in progress fails.
#[tokio::test]
async fn a_profile_change_ends_its_sessions() {
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    r.rooms.on_profile_changed("exec-other");
    assert_eq!(l.term.kills(), 0);
    r.rooms.on_profile_changed(PROFILE);
    let ended = next_where(&mut l.rx, |e| matches!(e, AiEvent::SessionEnded { .. })).await;
    assert_eq!(
        ended,
        AiEvent::SessionEnded {
            room_id: "r".into(),
            generation: 1,
            session_id: l.h.session_id(),
            exit_code: None,
            reason: EndReason::Identity
        }
    );
    assert_eq!(l.term.kills(), 1);
    next_where(&mut l.rx, phase_is(Phase::Ended)).await;

    let st = r.rooms.create_ai_room(req("r2", "b")).unwrap();
    let mut rx = st.events;
    next_where(&mut rx, phase_is(Phase::AwaitingReady)).await;
    r.rooms.on_profile_changed(PROFILE);
    assert_eq!(
        outcome(st.done).await.unwrap_err(),
        CreateFailed::new(Stage::AwaitingReady, FailCode::ProfileChanged)
    );
    assert!(r.rooms.get("r2").is_none());
    assert_eq!(r.persist.count(), 1);
}

/// SEC-PROF-11 (owner decision 2026-12-27): an approval after the vendor's own update gives the
/// profile a new digest without `on_profile_changed`. An active session goes on (input is
/// written, nothing is killed); a start still in progress, validated with the old digest, fails
/// at its check at `active` (`profile.changed`).
#[tokio::test]
async fn a_vendor_update_leaves_a_running_session_of_the_profile() {
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    let st = r.rooms.create_ai_room(req("r2", "b")).unwrap();
    let mut rx = st.events;
    next_where(&mut rx, phase_is(Phase::AwaitingReady)).await;
    let mut updated = profile(Readiness::UserConfirm);
    updated.digest = [9; 32];
    r.profiles.set(Ok(updated));
    l.h.text("a", "m", "hi").unwrap();
    next_where(&mut l.rx, delivery_of("m")).await;
    assert_eq!(l.term.written(), [b"hi\r".to_vec()]);
    assert_eq!(l.term.kills(), 0);
    assert_eq!(l.h.phase(), Phase::Active);
    st.handle.confirm_ready(1).unwrap();
    assert_eq!(
        outcome(st.done).await.unwrap_err().code,
        FailCode::ProfileChanged
    );
    assert_eq!(l.h.phase(), Phase::Active);
}

#[tokio::test]
async fn a_revoked_device_loses_its_lease_and_the_process_stays() {
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    l.h.send_key("b", "y").unwrap();
    r.rooms.on_device_revoked("b");
    next_where(&mut l.rx, |e| {
        matches!(e, AiEvent::RoomState { lease: None, .. })
    })
    .await;
    assert_eq!(l.h.lease_holder(), None);
    assert_eq!(l.term.kills(), 0);
    assert_eq!(l.h.phase(), Phase::Active);

    // A revoked device's start that is not active yet is cancelled.
    let st = r.rooms.create_ai_room(req("r2", "c")).unwrap();
    let mut rx = st.events;
    next_where(&mut rx, phase_is(Phase::AwaitingReady)).await;
    r.rooms.on_device_revoked("c");
    assert_eq!(
        outcome(st.done).await.unwrap_err().code,
        FailCode::Cancelled
    );
}

#[tokio::test]
async fn bridge_shutdown_ends_every_session_and_starts_nothing() {
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    r.rooms.on_bridge_shutdown();
    let ended = next_where(&mut l.rx, |e| matches!(e, AiEvent::SessionEnded { .. })).await;
    assert!(matches!(
        ended,
        AiEvent::SessionEnded {
            reason: EndReason::BridgeRestart,
            ..
        }
    ));
    assert_eq!(
        r.rooms.create_ai_room(req("r2", "a")).unwrap_err().code,
        FailCode::Cancelled
    );
    assert!(matches!(
        r.rooms.start("r", "a", false),
        Err(StartRefused::Room(AiError::IllegalState))
    ));
}

// ------------------------------------------------------------------------- limits and restart

/// SEC-PROC-05: 10 starts per device per minute (failed ones count), 10 running processes per
/// device and per Bridge.
#[tokio::test]
async fn sec_proc_05_process_limit_and_start_rate() {
    let r = rig(Readiness::UserConfirm);
    *r.launch.fail_prepare.lock().unwrap() =
        Some(CreateFailed::new(Stage::Validating, FailCode::ExecIdentity));
    for i in 0..STARTS_PER_MINUTE {
        let st = r.rooms.create_ai_room(req(&format!("f{i}"), "a")).unwrap();
        outcome(st.done).await.unwrap_err();
    }
    assert_eq!(
        r.rooms.create_ai_room(req("f99", "a")).unwrap_err(),
        CreateFailed::new(Stage::Validating, FailCode::RateLimited)
    );
    *r.launch.fail_prepare.lock().unwrap() = None;

    let mut rooms = Vec::new();
    for d in ["a", "b"] {
        for i in 0..MAX_PROCESSES_BRIDGE / 2 {
            r.clock.advance(Duration::from_secs(60));
            rooms.push(live(&r, &format!("{d}{i}"), d).await);
        }
    }
    r.clock.advance(Duration::from_secs(60));
    assert_eq!(
        r.rooms.create_ai_room(req("a99", "a")).unwrap_err().code,
        FailCode::RateLimited
    );
    assert_eq!(
        r.rooms.create_ai_room(req("c0", "c")).unwrap_err().code,
        FailCode::RateLimited
    );
    assert_eq!(r.limits.lock().unwrap().running(), MAX_PROCESSES_BRIDGE);
    // One ends: a place is free again.
    rooms[0].h.stop().unwrap();
    eventually(|| r.limits.lock().unwrap().running() == MAX_PROCESSES_BRIDGE - 1).await;
    let st = r.rooms.create_ai_room(req("c0", "c")).unwrap();
    st.handle.stop().unwrap();
    assert_eq!(
        outcome(st.done).await.unwrap_err().code,
        FailCode::Cancelled
    );
}

/// A restart is explicit, begins at `validating` and has the next generation; a resume needs
/// `resumeArgs`; a running room cannot be started again; the room is stored only once.
#[tokio::test]
async fn a_restart_has_the_next_generation() {
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    assert!(matches!(
        r.rooms.start("r", "a", false),
        Err(StartRefused::Room(AiError::IllegalState))
    ));
    l.h.stop().unwrap();
    next_where(&mut l.rx, phase_is(Phase::Ended)).await;
    assert!(matches!(
        r.rooms.start("r", "a", true),
        Err(StartRefused::Failed(CreateFailed {
            code: FailCode::ProfileInvalid,
            ..
        }))
    ));
    assert!(matches!(
        r.rooms.start("nope", "a", false),
        Err(StartRefused::Room(AiError::NotFound))
    ));
    let mut p = profile(Readiness::UserConfirm);
    p.spec.resume_args = Some(vec!["--resume".into()]);
    r.profiles.set(Ok(p));
    let done = r.rooms.start("r", "a", true).unwrap();
    let v = next_where(&mut l.rx, phase_is(Phase::Validating)).await;
    assert!(matches!(v, AiEvent::RoomState { generation: 2, .. }));
    next_where(&mut l.rx, phase_is(Phase::AwaitingReady)).await;
    assert_eq!(l.h.confirm_ready(1), Err(AiError::Invalid));
    l.h.confirm_ready(2).unwrap();
    outcome(done).await.unwrap();
    assert_eq!(l.h.generation(), 2);
    assert_eq!(r.launch.plans.lock().unwrap()[1].args, ["--resume"]);
    assert_eq!(r.persist.count(), 1);
    let term = r.launch.last();
    l.h.text("a", "m", "hi").unwrap();
    next_where(&mut l.rx, delivery_of("m")).await;
    assert_eq!(term.written(), [b"hi\r".to_vec()]);
    assert!(l.term.written().is_empty());

    // A restart that fails leaves the stored room `ended`.
    l.h.stop().unwrap();
    next_where(&mut l.rx, phase_is(Phase::Ended)).await;
    *r.launch.fail_prepare.lock().unwrap() =
        Some(CreateFailed::new(Stage::Validating, FailCode::ExecCwd));
    let done = r.rooms.start("r", "a", false).unwrap();
    assert_eq!(outcome(done).await.unwrap_err().code, FailCode::ExecCwd);
    assert_eq!(l.h.phase(), Phase::Ended);
    assert!(r.rooms.get("r").is_some());
    assert_eq!(l.h.generation(), 3);
}

#[tokio::test]
async fn an_interrupted_room_starts_only_when_asked() {
    let r = rig(Readiness::FirstOutput);
    let (h, mut rx) = r
        .rooms
        .register_interrupted(
            AiRoomRecord {
                room_id: "r".into(),
                name: "n".into(),
                profile_id: PROFILE.into(),
                cwd_index: 0,
                created_by: "a".into(),
            },
            0,
        )
        .unwrap();
    assert_eq!(h.phase(), Phase::Interrupted);
    assert!(h.input_locked());
    assert_eq!(r.launch.prepares.load(Ordering::SeqCst), 0);
    let done = r.rooms.start("r", "b", false).unwrap();
    next_where(&mut rx, phase_is(Phase::AwaitingReady)).await;
    r.launch.last().output(b">");
    outcome(done).await.unwrap();
    assert_eq!(r.persist.count(), 0);
    assert_eq!(r.limits.lock().unwrap().running_of("b"), 1);
    assert!(r.rooms.remove_room("r").is_some());
    assert!(r.rooms.get("r").is_none());
    let ended = next_where(&mut rx, |e| matches!(e, AiEvent::SessionEnded { .. })).await;
    assert!(matches!(
        ended,
        AiEvent::SessionEnded {
            reason: EndReason::Killed,
            ..
        }
    ));
}

#[test]
fn codes_are_the_protocol_ones() {
    assert_eq!(AiError::Busy.code(), "room.busy");
    assert_eq!(
        AiError::LeaseNotHeld { holder: "x".into() }.code(),
        "lease.not_held"
    );
    assert_eq!(FailCode::ReadyTimeout.code(), "room.ready_timeout");
    assert_eq!(FailCode::ExitedEarly.code(), "exec.exited_early");
    assert_eq!(
        FailCode::Profile(RoomError::ProfileReapprovalRequired).code(),
        "profile.reapproval_required"
    );
    assert_eq!(Phase::AwaitingReady.as_str(), "awaiting_ready");
    assert_eq!(DeliveryState::DeliveryUnknown.as_str(), "delivery_unknown");
    assert_eq!(Stage::Identity.as_str(), "identity");
    let _ = ManualClock::new(0).now();
}

// ------------------------------------------------------------------- review fixes (S6a review)

fn state_of(ev: &AiEvent) -> Option<DeliveryState> {
    match ev {
        AiEvent::MessageDelivery { state, .. } | AiEvent::InteractionDelivery { state, .. } => {
            Some(*state)
        }
        _ => None,
    }
}

fn reply_of<'a>(id: &'a str) -> impl FnMut(&AiEvent) -> bool + 'a {
    move |ev| matches!(ev, AiEvent::InteractionDelivery { request_id, state, .. } if request_id == id && *state != DeliveryState::Queued)
}

const LEASE_LOST: Option<DeliveryState> = Some(DeliveryState::Failed(FailReason::LeaseLost));

/// Output until the room's event channel is full (droppable `MessageDelta` of the rows that
/// scroll off, nobody reading).
async fn fill(l: &Live) {
    let mut i = 0;
    while l.rx.len() < EVENT_CAPACITY {
        assert!(i < 10_000, "the channel did not fill");
        l.term.output(format!("line {i}\r\n").as_bytes());
        i += 1;
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// Every event until `f` holds (that one included).
async fn until(
    rx: &mut mpsc::Receiver<AiEvent>,
    mut f: impl FnMut(&AiEvent) -> bool,
) -> Vec<AiEvent> {
    let mut seen = Vec::new();
    next_where(rx, |e| {
        seen.push(e.clone());
        f(e)
    })
    .await;
    seen
}

/// Review (1): a takeover fails what the previous holder queued (`lease_lost`, keys included:
/// never written); the item already being written ends as before; only the new holder's items
/// are written.
#[tokio::test]
async fn a_takeover_fails_the_previous_holder_s_waiting_items() {
    let r = rig(Readiness::UserConfirm);
    r.launch.hold_writes.store(true, Ordering::SeqCst);
    let mut l = live(&r, "r", "a").await;
    l.h.text("a", "m1", "one").unwrap();
    eventually(|| l.term.started.load(Ordering::SeqCst) == 1).await;
    l.h.text("a", "m2", "two").unwrap();
    l.h.send_key("a", "y").unwrap();
    l.h.send_interaction_reply("a", "q1", b"1".to_vec())
        .unwrap();
    assert_eq!(l.h.acquire_lease("b", true), Ok(Some("a".into())));
    l.h.text("b", "m4", "four").unwrap();
    let m2 = next_where(&mut l.rx, delivery_of("m2")).await;
    assert_eq!(state_of(&m2), LEASE_LOST);
    let q1 = next_where(&mut l.rx, reply_of("q1")).await;
    assert_eq!(state_of(&q1), LEASE_LOST);
    l.term.release();
    let m1 = next_where(&mut l.rx, delivery_of("m1")).await;
    assert_eq!(state_of(&m1), Some(DeliveryState::Sent));
    let m4 = next_where(&mut l.rx, delivery_of("m4")).await;
    assert_eq!(state_of(&m4), Some(DeliveryState::Sent));
    assert_eq!(l.term.written(), [b"one\r".to_vec(), b"four\r".to_vec()]);
}

/// Review (1): a release fails the holder's waiting items too. (The TTL and the offline grace
/// no longer do since 2026-12-14: see the next test.)
#[tokio::test]
async fn a_release_fails_its_waiting_items() {
    let r = rig(Readiness::UserConfirm);
    r.launch.hold_writes.store(true, Ordering::SeqCst);
    let mut l = live(&r, "r", "a").await;
    l.h.text("a", "m1", "one").unwrap();
    eventually(|| l.term.started.load(Ordering::SeqCst) == 1).await;
    l.h.text("a", "m2", "two").unwrap();
    assert!(l.h.release_lease("a"));
    let m2 = next_where(&mut l.rx, delivery_of("m2")).await;
    assert_eq!(state_of(&m2), LEASE_LOST);
    assert_eq!(l.h.lease_holder(), None);
    l.term.release();
    // The item being written ends as before (`sent`), never `lease_lost`.
    let m1 = next_where(&mut l.rx, delivery_of("m1")).await;
    assert_eq!(state_of(&m1), Some(DeliveryState::Sent));
    eventually(|| l.term.written().len() == 1).await;
    assert_eq!(l.term.written(), [b"one\r".to_vec()]);
}

/// 2026-12-14 (work goes on while the phone is away): a lease that lapses only by time (TTL,
/// the offline grace) while items its device queued still wait is renewed instead, again at
/// each lapse, and the items are written in turn; once nothing waits it lapses as before. A
/// takeover and a revocation still fail them (the tests above).
#[tokio::test]
async fn a_lease_lapsing_by_time_keeps_its_waiting_items() {
    for case in ["ttl", "offline"] {
        // Items wait until the daemon recorded their `message.user` (S7): the clock can run
        // with nothing in flight.
        let r = rig_recorded(Readiness::UserConfirm);
        let mut l = live(&r, "r", "a").await;
        l.h.text("a", "m1", "one").unwrap();
        l.h.text("a", "m2", "two").unwrap();
        if case == "offline" {
            r.rooms.on_device_disconnected("a");
            r.clock.advance(LEASE_OFFLINE_GRACE);
            l.h.poke();
            assert_eq!(l.h.lease_holder().as_deref(), Some("a"), "{case}");
        }
        // Several lapses in a row (the owner is away for a while).
        for _ in 0..3 {
            r.clock.advance(LEASE_TTL);
            l.h.poke();
            assert_eq!(l.h.lease_holder().as_deref(), Some("a"), "{case}");
        }
        // Another device still cannot write meanwhile.
        assert!(
            matches!(l.h.text("b", "m9", "x"), Err(AiError::LeaseNotHeld { .. })),
            "{case}"
        );
        l.h.input_recorded("m1");
        let m1 = next_where(&mut l.rx, delivery_of("m1")).await;
        assert_eq!(state_of(&m1), Some(DeliveryState::Sent), "{case}");
        l.h.input_recorded("m2");
        let m2 = next_where(&mut l.rx, delivery_of("m2")).await;
        assert_eq!(state_of(&m2), Some(DeliveryState::Sent), "{case}");
        eventually(|| l.term.written().len() == 2).await;
        assert_eq!(
            l.term.written(),
            [b"one\r".to_vec(), b"two\r".to_vec()],
            "{case}"
        );
        // Nothing waits any more: the next lapse drops the lease as before.
        r.clock.advance(LEASE_TTL);
        l.h.poke();
        assert_eq!(l.h.lease_holder(), None, "{case}");
    }
}

/// 2026-12-14: the owner's answer to the prompt of a lane whose lease a task run (system)
/// holds is taken and written (the run waits for exactly that answer, possibly for hours); the
/// lease stays the run's. A chat text of a device is still refused under the system lease.
#[tokio::test]
async fn an_answer_is_taken_while_a_task_run_holds_the_lease() {
    struct Valid;
    impl crate::orch::locks::FenceCheck for Valid {
        fn still_valid(&self) -> bool {
            true
        }
    }
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    let sys = crate::orch::principal::SystemReason::OwnerTask;
    l.h.send_task_input(
        sys,
        "m-task",
        "run the tests",
        TaskWrite {
            task_id: "task-1".into(),
            guard: Arc::new(Valid),
        },
        r.clock.now() + Duration::from_secs(3600),
    )
    .unwrap();
    eventually(|| l.term.written().len() == 1).await;
    next_where(&mut l.rx, delivery_of("m-task")).await;
    let (id, _, answers, _) = shown_prompt(&r, &mut l, "Overwrite? [y/N] ").await;
    // A chat text is still refused (the owner's keys and typed answers to a shown prompt go
    // since the 2026-12-14 review: `a_card_less_prompt_holds_a_task_run_and_takes_the_owner`).
    assert!(matches!(
        l.h.text("a", "m-x", "x"),
        Err(AiError::LeaseNotHeld { .. })
    ));
    assert_eq!(
        l.h.answer("a", &id, "yes", |_, _, _| Ok::<_, ()>(Some(
            answers[0].clone()
        ))),
        Ok(true)
    );
    assert_eq!(l.h.lease_holder().as_deref(), Some(sys.key()));
    eventually(|| l.term.written().len() == 2).await;
    assert_eq!(l.term.written()[1], b"y".to_vec());
    l.term.output(b"y");
    until(&mut l.rx, snapshot_with("[y/N] y")).await;
    let seen = settle_answer(&r, &mut l, &id, CONFIRM_WINDOW).await;
    assert!(
        matches!(
            seen.last(),
            Some(AiEvent::InteractionDelivery {
                state: DeliveryState::Sent,
                ..
            })
        ),
        "{seen:?}"
    );
    assert_eq!(l.term.written()[2], b"\r".to_vec(), "its Enter too");
    assert_eq!(l.h.lease_holder().as_deref(), Some(sys.key()));
}

/// 2026-12-14 review: a prompt the server cannot answer (no card: the cursor left the
/// question's row, so no bytes are sure) is still a prompt shown. While it is, a task run's
/// input is never typed into it (`interaction_pending`, nothing written), and the owner answers
/// it by a key or typed text, taken under the run's lease (which stays the run's). With no
/// prompt shown, a device's key is refused under that lease as before; a chat text always is.
#[tokio::test]
async fn a_card_less_prompt_holds_a_task_run_and_takes_the_owner() {
    struct Valid;
    impl crate::orch::locks::FenceCheck for Valid {
        fn still_valid(&self) -> bool {
            true
        }
    }
    let task = |id: &str| TaskWrite {
        task_id: id.into(),
        guard: Arc::new(Valid),
    };
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    let sys = crate::orch::principal::SystemReason::OwnerTask;
    let until = r.clock.now() + Duration::from_secs(3600);
    l.h.send_task_input(sys, "m-task", "run the tests", task("task-1"), until)
        .unwrap();
    eventually(|| l.term.written().len() == 1).await;
    next_where(&mut l.rx, delivery_of("m-task")).await;
    assert!(!l.h.prompt_shown());
    assert!(matches!(
        l.h.send_key("a", "enter"),
        Err(AiError::LeaseNotHeld { .. })
    ));
    let (id, options, answers, _) = shown_prompt(&r, &mut l, "Overwrite? [y/N] \r\n").await;
    assert!(options.is_empty() && answers.is_empty(), "no card");
    assert!(l.h.prompt_shown());
    // The next task's instruction: held back, nothing written.
    l.h.send_task_input(sys, "m-task2", "next task", task("task-2"), until)
        .unwrap();
    let held = next_where(&mut l.rx, delivery_of("m-task2")).await;
    assert!(
        matches!(
            held,
            AiEvent::MessageDelivery {
                state: DeliveryState::Failed(FailReason::InteractionPending),
                ..
            }
        ),
        "{held:?}"
    );
    assert_eq!(l.term.written().len(), 1);
    assert!(matches!(
        l.h.text("a", "m-x", "x"),
        Err(AiError::LeaseNotHeld { .. })
    ));
    // The owner's typed answer goes; the lease stays the run's.
    l.h.send_interaction_reply("a", &id, b"y\r".to_vec())
        .unwrap();
    eventually(|| l.term.written().len() == 2).await;
    assert_eq!(l.term.written()[1], b"y\r".to_vec());
    assert_eq!(l.h.lease_holder().as_deref(), Some(sys.key()));
    // Shown again: the owner's key goes too.
    shown_prompt(&r, &mut l, "\r\nOverwrite b? [y/N] \r\n").await;
    l.h.send_key("a", "y").unwrap();
    eventually(|| l.term.written().len() == 3).await;
    assert_eq!(l.h.lease_holder().as_deref(), Some(sys.key()));
}

/// Review (1), SEC-AUTHZ-04: a revoked device's waiting items fail (`lease_lost`), the item
/// being written stays `delivery_unknown` after its limit, and the device never takes the lease,
/// queues or starts again, even by a command that passed the connection's check just before.
#[tokio::test]
async fn a_revoked_device_s_items_fail_and_it_cannot_take_the_lease_again() {
    let r = rig(Readiness::UserConfirm);
    r.launch.hold_writes.store(true, Ordering::SeqCst);
    let mut l = live(&r, "r", "a").await;
    l.h.text("a", "m1", "one").unwrap();
    eventually(|| l.term.started.load(Ordering::SeqCst) == 1).await;
    l.h.text("a", "m2", "two").unwrap();
    r.rooms.on_device_revoked("a");
    let m2 = next_where(&mut l.rx, delivery_of("m2")).await;
    assert_eq!(state_of(&m2), LEASE_LOST);
    assert_eq!(l.h.text("a", "m3", "x"), Err(AiError::Revoked));
    assert_eq!(l.h.send_key("a", "y"), Err(AiError::Revoked));
    assert_eq!(l.h.resize("a", 40, 100), Err(AiError::Revoked));
    assert_eq!(l.h.acquire_lease("a", true), Err(AiError::Revoked));
    assert_eq!(AiError::Revoked.code(), "perm.denied");
    assert_eq!(l.h.lease_holder(), None);
    assert_eq!(
        r.rooms.create_ai_room(req("r2", "a")).unwrap_err(),
        CreateFailed::new(Stage::Draft, FailCode::Cancelled)
    );
    // The write being made when it was revoked: its limit, then `delivery_unknown`.
    r.clock.advance(WRITE_TIMEOUT);
    l.h.poke();
    let m1 = next_where(&mut l.rx, delivery_of("m1")).await;
    assert_eq!(state_of(&m1), Some(DeliveryState::DeliveryUnknown));
    // Another device goes on; a restart by the revoked one is refused.
    l.h.stop().unwrap();
    next_where(&mut l.rx, phase_is(Phase::Ended)).await;
    assert!(matches!(
        r.rooms.start("r", "a", false),
        Err(StartRefused::Room(AiError::Revoked))
    ));
    // Only the write already under way reaches the child.
    l.term.release();
    eventually(|| l.term.written().len() == 1).await;
    drain_for(&mut l.rx, Duration::from_millis(50)).await;
    assert_eq!(l.term.written(), [b"one\r".to_vec()]);
}

/// Review (2): the emergency lock that comes between taking an item off the queue and handing
/// it to the writer: the item fails (`emergency`) and is never written.
#[tokio::test]
async fn an_emergency_lock_between_pop_and_hand_over_stops_the_item() {
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    let popped = Arc::new(Barrier::new(2));
    let locked = Arc::new(Barrier::new(2));
    let (p, k) = (popped.clone(), locked.clone());
    l.h.set_after_pop(Box::new(move || {
        p.wait();
        k.wait();
    }));
    l.h.text("a", "m1", "one").unwrap();
    // The actor holds m1, off the queue, in the hook.
    popped.wait();
    r.rooms.on_emergency_lock();
    locked.wait();
    let m1 = next_where(&mut l.rx, delivery_of("m1")).await;
    assert_eq!(
        state_of(&m1),
        Some(DeliveryState::Failed(FailReason::EmergencyLocked))
    );
    drain_for(&mut l.rx, Duration::from_millis(100)).await;
    assert!(l.term.written().is_empty());
    assert_eq!(l.term.started.load(Ordering::SeqCst), 0);
    assert_eq!(l.h.phase(), Phase::Active);
}

/// Review (2): no restart while the emergency lock is on (an ended room and an interrupted one).
#[tokio::test]
async fn no_restart_during_the_emergency_lock() {
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    l.h.stop().unwrap();
    next_where(&mut l.rx, phase_is(Phase::Ended)).await;
    r.rooms.on_emergency_lock();
    assert!(matches!(
        r.rooms.start("r", "a", false),
        Err(StartRefused::Room(AiError::EmergencyLocked))
    ));
    let (h, _rx) = r
        .rooms
        .register_interrupted(
            AiRoomRecord {
                room_id: "i".into(),
                name: "n".into(),
                profile_id: PROFILE.into(),
                cwd_index: 0,
                created_by: "a".into(),
            },
            0,
        )
        .unwrap();
    assert!(h.emergency());
    assert!(matches!(
        r.rooms.start("i", "a", false),
        Err(StartRefused::Room(AiError::EmergencyLocked))
    ));
    assert_eq!(r.launch.prepares.load(Ordering::SeqCst), 1);
    r.rooms.on_emergency_cleared();
    let done = r.rooms.start("r", "a", false).unwrap();
    next_where(&mut l.rx, phase_is(Phase::AwaitingReady)).await;
    l.h.confirm_ready(2).unwrap();
    outcome(done).await.unwrap();
}

/// Review (3): a consumer that stops reading: a persistent event waits at most
/// `CONSUMER_STALL` (room clock), then the process is ended, the room is `ended` and its slot is
/// given back. A restart works again.
#[tokio::test]
async fn a_stalled_consumer_ends_the_room_instead_of_blocking_it() {
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    fill(&l).await;
    // `queued` is persistent: the actor waits for a place.
    l.h.text("a", "m1", "one").unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(l.term.kills(), 0);
    eventually(|| {
        r.clock.advance(CONSUMER_STALL);
        l.term.kills() == 1
    })
    .await;
    eventually(|| counts_clear(&r) && l.h.phase() == Phase::Ended).await;
    let seen = drain_for(&mut l.rx, Duration::from_millis(100)).await;
    // `session.ended` was tried; if it found a place, it says why.
    for e in &seen {
        if let AiEvent::SessionEnded { reason, .. } = e {
            assert_eq!(*reason, EndReason::ConsumerStalled);
        }
    }
    assert_eq!(EndReason::ConsumerStalled.as_str(), "consumer_stalled");
    let done = r.rooms.start("r", "a", false).unwrap();
    next_where(&mut l.rx, phase_is(Phase::AwaitingReady)).await;
    l.h.confirm_ready(2).unwrap();
    outcome(done).await.unwrap();
}

/// Review (4): a snapshot dropped on a full channel does not move the diff base: once there is
/// room again the next one has every row and the next `rev`.
#[tokio::test]
async fn a_dropped_snapshot_is_made_good_by_a_full_one() {
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    l.term.output(b"first\r\n");
    let first = next_where(&mut l.rx, |e| matches!(e, AiEvent::ScreenSnapshot { .. })).await;
    let AiEvent::ScreenSnapshot { rev: rev0, .. } = first else {
        unreachable!()
    };
    drain_for(&mut l.rx, Duration::from_millis(50)).await;
    fill(&l).await;
    r.clock.advance(SNAPSHOT_EVERY);
    l.term.output(b"dropped\r\n");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut seen = drain_for(&mut l.rx, Duration::from_millis(100)).await;
    assert!(
        seen.iter()
            .all(|e| !matches!(e, AiEvent::ScreenSnapshot { .. })),
        "the snapshot was dropped"
    );
    r.clock.advance(SNAPSHOT_EVERY);
    l.h.poke();
    seen.extend(until(&mut l.rx, |e| matches!(e, AiEvent::ScreenSnapshot { .. })).await);
    let snap = seen.len() - 1;
    let AiEvent::ScreenSnapshot { rev, rows, .. } = &seen[snap] else {
        unreachable!()
    };
    assert_eq!(*rev, rev0 + 1);
    assert_eq!(rows.len(), 40, "every row");
    assert!(rows.iter().any(|r| r.text.contains("dropped")));
    // Back to diffs.
    l.term.output(b"x");
    r.clock.advance(SNAPSHOT_EVERY);
    l.h.poke();
    let next = next_where(&mut l.rx, |e| matches!(e, AiEvent::ScreenSnapshot { .. })).await;
    assert!(
        matches!(next, AiEvent::ScreenSnapshot { rev, ref rows, .. } if rev == rev0 + 2 && rows.len() < 40)
    );
}

/// Review (3)/(11): a stop and a shutdown while the channel is full: the end still comes, the
/// slot is given back; the shutdown does not wait for a reader.
#[tokio::test]
async fn a_stop_and_a_shutdown_with_a_full_channel() {
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    fill(&l).await;
    l.h.stop().unwrap();
    let ended = next_where(&mut l.rx, |e| matches!(e, AiEvent::SessionEnded { .. })).await;
    assert!(matches!(
        ended,
        AiEvent::SessionEnded {
            reason: EndReason::Killed,
            ..
        }
    ));
    next_where(&mut l.rx, phase_is(Phase::Ended)).await;
    eventually(|| counts_clear(&r)).await;

    let r = rig(Readiness::UserConfirm);
    let l = live(&r, "r", "a").await;
    fill(&l).await;
    let t0 = Instant::now();
    assert!(r.rooms.shutdown_and_wait(T));
    assert!(t0.elapsed() < Duration::from_secs(5));
    assert_eq!(l.term.kills(), 1);
    assert_eq!(l.h.phase(), Phase::Ended);
    assert!(counts_clear(&r));
}

/// Review (5): `shutdown_and_wait` returns once every room ended; dropping the rooms ends their
/// processes too.
#[tokio::test]
async fn shutdown_waits_and_dropping_the_rooms_ends_the_processes() {
    let r = rig(Readiness::UserConfirm);
    let a = live(&r, "r1", "a").await;
    let b = live(&r, "r2", "b").await;
    assert!(r.rooms.shutdown_and_wait(T));
    for l in [&a, &b] {
        assert_eq!(l.h.phase(), Phase::Ended);
        assert_eq!(l.term.kills(), 1);
    }
    assert!(counts_clear(&r));

    let r = rig(Readiness::FirstOutput);
    let other = AiRooms::new(AiDeps {
        clock: r.clock.clone(),
        launcher: Arc::new(FakeLauncher(r.launch.clone())),
        profiles: r.profiles.clone(),
        persist: r.persist.clone(),
        limits: r.limits.clone(),
        env: Arc::new(|_: &str| None),
        recorded_input: false,
        sessions: Arc::new(MemLaneSessions::default()),
    });
    let st = other.create_ai_room(req("x", "a")).unwrap();
    let mut rx = st.events;
    next_where(&mut rx, phase_is(Phase::AwaitingReady)).await;
    r.launch.last().output(b">");
    outcome(st.done).await.unwrap();
    drop(other);
    let ended = next_where(&mut rx, |e| matches!(e, AiEvent::SessionEnded { .. })).await;
    assert!(matches!(
        ended,
        AiEvent::SessionEnded {
            reason: EndReason::BridgeRestart,
            ..
        }
    ));
    assert_eq!(r.launch.last().kills(), 1);
    eventually(|| counts_clear(&r)).await;
}

/// The text of every output block and delta among `seen`.
fn output_texts(seen: &[AiEvent]) -> String {
    seen.iter()
        .filter_map(|e| match e {
            AiEvent::MessageOutput { text, .. } | AiEvent::MessageDelta { text, .. } => {
                Some(text.as_str())
            }
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn output_with(s: &'static str) -> impl FnMut(&AiEvent) -> bool {
    move |e| matches!(e, AiEvent::MessageOutput { text, .. } if text.contains(s))
}

/// A snapshot with a row that shows `s`: the actor has taken the output in (at the room time of
/// then), so the clock may be moved on.
fn snapshot_with(s: &'static str) -> impl FnMut(&AiEvent) -> bool {
    move |e| matches!(e, AiEvent::ScreenSnapshot { rows, .. } if rows.iter().any(|r| r.text.contains(s)))
}

/// Review (6) and S8: a secret is written as is, and the rows the child changes after it are
/// masked (empty) in output blocks, deltas and snapshots, full ones included, until the next
/// Enter. Its echo never reaches an output event.
#[tokio::test]
async fn rows_after_a_secret_are_masked_until_the_next_enter() {
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    l.h.send_text("a", "s1", "hunter2", true).unwrap();
    next_where(&mut l.rx, delivery_of("s1")).await;
    assert_eq!(l.term.written(), [b"hunter2\r".to_vec()]);
    l.term.output(b"pw: hunter2\r\n");
    let snap = next_where(&mut l.rx, |e| matches!(e, AiEvent::ScreenSnapshot { .. })).await;
    let AiEvent::ScreenSnapshot { rows, .. } = &snap else {
        unreachable!()
    };
    assert!(rows.iter().any(|r| r.masked && r.text.is_empty()));
    assert!(rows.iter().all(|r| !r.text.contains("hunter2")));
    l.h.request_snapshot();
    let full = next_where(&mut l.rx, |e| matches!(e, AiEvent::ScreenSnapshot { .. })).await;
    let AiEvent::ScreenSnapshot { rows, .. } = &full else {
        unreachable!()
    };
    assert_eq!(rows.len(), 40);
    assert!(rows.iter().all(|r| !r.text.contains("hunter2")));
    // 1.5 s of quiet closes the block: masked, the secret nowhere.
    r.clock.advance(QUIET_AFTER);
    l.h.poke();
    let seen = until(&mut l.rx, |e| matches!(e, AiEvent::MessageOutput { .. })).await;
    assert!(
        matches!(
            seen.last(),
            Some(AiEvent::MessageOutput { masked: true, .. })
        ),
        "{seen:?}"
    );
    assert!(!output_texts(&seen).contains("hunter2"));
    // The next Enter lets the masking end, once `SECRET_MASK_MIN` passed since the write; the
    // masked row stays masked while it shows the same.
    l.h.send_key("a", "enter").unwrap();
    eventually(|| l.term.written().len() == 2).await;
    r.clock.advance(SECRET_MASK_MIN - QUIET_AFTER);
    l.term.output(b"ok\r\n");
    next_where(&mut l.rx, snapshot_with("ok")).await;
    l.h.request_snapshot();
    let full = next_where(&mut l.rx, |e| matches!(e, AiEvent::ScreenSnapshot { .. })).await;
    let AiEvent::ScreenSnapshot { rows, .. } = &full else {
        unreachable!()
    };
    assert!(rows[0].masked && rows[0].text.is_empty(), "{:?}", rows[0]);
    r.clock.advance(QUIET_AFTER);
    l.h.poke();
    let out = next_where(&mut l.rx, output_with("ok")).await;
    assert!(matches!(out, AiEvent::MessageOutput { masked: false, .. }));
    // A secret with no Enter after it: masked for `SECRET_MASK_FOR` after its write only.
    l.h.send_text("a", "s2", "pw2", true).unwrap();
    next_where(&mut l.rx, delivery_of("s2")).await;
    r.clock.advance(SECRET_MASK_FOR);
    l.term.output(b"later\r\n");
    next_where(&mut l.rx, snapshot_with("later")).await;
    r.clock.advance(QUIET_AFTER);
    l.h.poke();
    let out = next_where(&mut l.rx, output_with("later")).await;
    assert!(matches!(out, AiEvent::MessageOutput { masked: false, .. }));
}

/// M2: a message queued right behind a secret is written at once, but its Enter does not end
/// the masking before `SECRET_MASK_MIN`: the echo the child shows after both is masked.
#[tokio::test]
async fn a_message_right_after_a_secret_does_not_end_the_masking() {
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    l.h.send_text("a", "s1", "hunter2", true).unwrap();
    l.h.text("a", "m2", "next").unwrap();
    next_where(&mut l.rx, delivery_of("m2")).await;
    assert_eq!(
        l.term.written(),
        [b"hunter2\r".to_vec(), b"next\r".to_vec()]
    );
    // The child shows both only now.
    l.term.output(b"hunter2\r\nnext\r\nresult\r\n");
    next_where(&mut l.rx, |e| matches!(e, AiEvent::ScreenSnapshot { .. })).await;
    r.clock.advance(QUIET_AFTER);
    l.h.poke();
    let seen = until(&mut l.rx, |e| matches!(e, AiEvent::MessageOutput { .. })).await;
    assert!(!format!("{seen:?}").contains("hunter2"), "{seen:?}");
    assert!(matches!(
        seen.last(),
        Some(AiEvent::MessageOutput { masked: true, .. })
    ));
    // Past `SECRET_MASK_MIN` the Enter that came counts: the masking ends.
    r.clock.advance(SECRET_MASK_MIN);
    l.h.poke();
    l.term.output(b"after\r\n> ");
    let out = next_where(&mut l.rx, output_with("after")).await;
    assert!(
        matches!(out, AiEvent::MessageOutput { masked: false, .. }),
        "{out:?}"
    );
}

/// M1, M3: the echo of a secret is in no event at all: through more than 256 rows (the echo
/// again among them), a resize, the end of the masking, a would-be prompt, a full-screen view and
/// the end of the process (snapshots, deltas, blocks, the last screen, prompt excerpts).
#[tokio::test]
async fn a_secret_s_echo_is_in_no_event() {
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    l.h.send_text("a", "s1", "hunter2", true).unwrap();
    let mut seen = until(&mut l.rx, delivery_of("s1")).await;
    l.term.output(b"Password: hunter2\r\n");
    seen.extend(until(&mut l.rx, |e| matches!(e, AiEvent::ScreenSnapshot { .. })).await);
    for c in 0..4 {
        let mut b = Vec::new();
        for i in 0..80 {
            b.extend_from_slice(format!("row {c}-{i}\r\n").as_bytes());
        }
        if c == 2 {
            b.extend_from_slice(b"again hunter2\r\n");
        }
        r.clock.advance(SNAPSHOT_EVERY);
        l.term.output(&b);
        seen.extend(until(&mut l.rx, |e| matches!(e, AiEvent::ScreenSnapshot { .. })).await);
    }
    r.clock.advance(SNAPSHOT_EVERY);
    l.term.output(b"pw: hunter2 ok? (y/n) ");
    seen.extend(until(&mut l.rx, |e| matches!(e, AiEvent::ScreenSnapshot { .. })).await);
    r.clock.advance(QUIET_AFTER);
    l.h.poke();
    seen.extend(until(&mut l.rx, |e| matches!(e, AiEvent::MessageOutput { .. })).await);
    // A resize: every row that may show it stays masked (the full snapshot after it).
    l.h.resize("a", 20, 50).unwrap();
    seen.extend(
        until(
            &mut l.rx,
            |e| matches!(e, AiEvent::ScreenSnapshot { rows, .. } if rows.len() == 20),
        )
        .await,
    );
    // The masking ends; a prompt shows up below: its region holds masked rows (no excerpt of
    // them).
    r.clock.advance(SECRET_MASK_FOR);
    l.term.output(b"\r\nContinue? (y/n) ");
    seen.extend(until(&mut l.rx, snapshot_with("Continue")).await);
    r.clock.advance(DETECT_SETTLE);
    l.h.poke();
    seen.extend(drain_for(&mut l.rx, Duration::from_millis(100)).await);
    // A full-screen view of it (while a second secret is answered), then the end.
    l.h.send_text("a", "s2", "hunter2", true).unwrap();
    seen.extend(until(&mut l.rx, delivery_of("s2")).await);
    r.clock.advance(SNAPSHOT_EVERY);
    l.term.output(b"\x1b[?1049h\x1b[Hview: hunter2");
    seen.extend(until(&mut l.rx, |e| matches!(e, AiEvent::ScreenSnapshot { .. })).await);
    l.term.child_exits(0);
    seen.extend(until(&mut l.rx, |e| matches!(e, AiEvent::SessionEnded { .. })).await);
    let all = format!("{seen:?}");
    assert!(!all.contains("hunter2"), "{all}");
    assert!(
        all.contains("Continue? (y/n)"),
        "rows after the masking show"
    );
    assert!(seen.iter().any(|e| matches!(
        e,
        AiEvent::MessageOutput {
            screen: true,
            masked: true,
            ..
        }
    )));
}

/// D3: an input uses the prompt shown up (stale at once); the same prompt asked again is a new
/// request. A prompt that leaves the screen is stale at once, also while a spinner never lets
/// the output be quiet.
#[tokio::test]
async fn prompts_are_used_up_by_input_and_go_stale_at_once() {
    let detected = |e: &AiEvent| matches!(e, AiEvent::InteractionDetected { .. });
    let id_of = |e: AiEvent| match e {
        AiEvent::InteractionDetected { request_id, .. } => request_id,
        _ => unreachable!(),
    };
    let stale_of = |id: String| move |e: &AiEvent| matches!(e, AiEvent::InteractionStale { request_id, .. } if *request_id == id);
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    l.term.output(b"Continue? (y/n) ");
    next_where(&mut l.rx, snapshot_with("Continue")).await;
    r.clock.advance(DETECT_SETTLE);
    l.h.poke();
    let first = id_of(next_where(&mut l.rx, detected).await);
    // A key (a chat text is held back from it, SEC-PROC-12).
    l.h.send_key("a", "enter").unwrap();
    next_where(&mut l.rx, stale_of(first.clone())).await;
    // The very same prompt, on the same row.
    r.clock.advance(SNAPSHOT_EVERY);
    l.term.output(b"\r\x1b[2KContinue? (y/n) ");
    next_where(&mut l.rx, |e| matches!(e, AiEvent::ScreenSnapshot { .. })).await;
    r.clock.advance(DETECT_SETTLE);
    l.h.poke();
    let second = id_of(next_where(&mut l.rx, detected).await);
    assert_ne!(first, second);
    // A spinner replaces it and keeps going (no quiet, the clock does not move): stale anyway.
    l.term.output("\r\x1b[2K⠋ working".as_bytes());
    l.term.output("\r\x1b[2K⠙ working".as_bytes());
    next_where(&mut l.rx, stale_of(second)).await;
    assert_eq!(
        l.term.written(),
        [b"\r".to_vec()],
        "nothing written for a prompt"
    );
}

/// SEC-PROC-12 (2026-12-11, a Codex group lane's update menu): while the CLI shows a prompt the
/// owner answers on its card, no chat text is typed into it (its Enter chose the menu's
/// default, "Update now", which ran a remote install script): a group delivery and a 1:1
/// message both fail `interaction_pending`, with nothing written, also before the prompt
/// settled into a card. Keys and the card's answer still go; once the screen moved on, text
/// goes again. A menu answered by a digit only.
#[tokio::test]
async fn a_chat_text_is_never_typed_into_a_pending_menu() {
    let menu = "\r\n  Update available \u{b7} 0.175.0 \u{2192} 0.177.1\r\n\r\n  Release notes: \
                https://github.com/openai/codex/releases/latest\r\n\r\n\u{203a} 1. Update now \
                (runs `powershell -ExecutionPolicy Bypass -c '$env:CODEX_NON_INTERACTIVE=1; irm\r\n     \
                https://chatgpt.com/codex/install.ps1 | iex'`)\r\n  2. Skip\r\n  3. Skip until next \
                version\r\n\r\n  enter continue \u{b7} esc skip";
    let failed_pending = |id: &'static str| {
        move |e: &AiEvent| {
            matches!(e, AiEvent::MessageDelivery { message_id, state, .. }
                if message_id == id
                    && *state == DeliveryState::Failed(FailReason::InteractionPending))
        }
    };
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    l.term.output(menu.as_bytes());
    next_where(&mut l.rx, snapshot_with("Skip until next")).await;
    // Not settled into a card yet: held back all the same (the screen is looked at now).
    l.h.send_group_message("a", "g0", "hello", false).unwrap();
    next_where(&mut l.rx, failed_pending("g0")).await;
    // The card.
    r.clock.advance(DETECT_SETTLE);
    l.h.poke();
    let det = next_where(&mut l.rx, |e| {
        matches!(e, AiEvent::InteractionDetected { .. })
    })
    .await;
    let AiEvent::InteractionDetected {
        request_id,
        kind,
        options,
        answers,
        ..
    } = det
    else {
        unreachable!()
    };
    assert_eq!(kind, "menu");
    let ids: Vec<&str> = options.iter().map(|o| o.0.as_str()).collect();
    assert_eq!(ids, ["1", "2", "3"]);
    assert_eq!(answers, [b"1".to_vec(), b"2".to_vec(), b"3".to_vec()]);
    // A group delivery, a 1:1 message: refused, nothing written, the card stays.
    l.h.send_group_message("a", "g1", "please continue", false)
        .unwrap();
    next_where(&mut l.rx, failed_pending("g1")).await;
    l.h.text("a", "m1", "go on").unwrap();
    next_where(&mut l.rx, failed_pending("m1")).await;
    let quiet = drain_for(&mut l.rx, Duration::from_millis(100)).await;
    assert!(
        quiet
            .iter()
            .all(|e| !matches!(e, AiEvent::InteractionStale { .. })),
        "{quiet:?}"
    );
    assert!(l.term.written().is_empty(), "{:?}", l.term.written());
    // The owner's answer on the card ("2. Skip"): a digit, no Enter.
    l.h.send_interaction_reply("a", &request_id, b"2".to_vec())
        .unwrap();
    eventually(|| !l.term.written().is_empty()).await;
    assert_eq!(l.term.written(), [b"2".to_vec()]);
    // The CLI goes on: text goes again.
    r.clock.advance(SNAPSHOT_EVERY);
    l.term.output(b"\x1b[2J\x1b[Hskipped\r\n> ");
    next_where(&mut l.rx, snapshot_with("skipped")).await;
    l.h.send_group_message("a", "g2", "hello", false).unwrap();
    let d = next_where(&mut l.rx, delivery_of("g2")).await;
    assert!(
        matches!(&d, AiEvent::MessageDelivery { state: DeliveryState::Sent, .. }),
        "{d:?}"
    );
    assert_eq!(l.term.written()[1], b"hello\r".to_vec());
}

/// D4: a room reports at most `INTERACTIONS_PER_MIN` prompts a minute; past it a prompt is not
/// reported (`InteractionGap`), never stale, never written for.
#[tokio::test]
async fn prompts_over_the_room_s_limit_are_a_gap() {
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    let (mut detected, mut dropped) = (0u64, 0u64);
    let mut ids = std::collections::BTreeSet::new();
    let mut stale = Vec::new();
    for i in 0..16 {
        r.clock.advance(SNAPSHOT_EVERY);
        l.term
            .output(format!("\r\nQuestion {i}? (y/n) ").as_bytes());
        next_where(&mut l.rx, |e| matches!(e, AiEvent::ScreenSnapshot { .. })).await;
        r.clock.advance(DETECT_SETTLE);
        l.h.poke();
        let seen = until(&mut l.rx, |e| {
            matches!(
                e,
                AiEvent::InteractionDetected { .. } | AiEvent::InteractionGap { .. }
            )
        })
        .await;
        for e in &seen {
            match e {
                AiEvent::InteractionDetected { request_id, .. } => {
                    detected += 1;
                    ids.insert(request_id.clone());
                }
                AiEvent::InteractionGap { dropped: n, .. } => dropped += n,
                AiEvent::InteractionStale { request_id, .. } => stale.push(request_id.clone()),
                _ => {}
            }
        }
    }
    assert_eq!(detected + dropped, 16);
    assert!(
        dropped >= 2 && detected >= INTERACTIONS_PER_MIN,
        "{detected} {dropped}"
    );
    // Only reported ones go stale.
    assert!(!stale.is_empty() && stale.iter().all(|s| ids.contains(s)));
    assert!(l.term.written().is_empty());
}

/// S8: output becomes deltas and closed blocks; the echo of a (non-secret) message is left out,
/// what the CLI said before a message is closed before it, and a prompt candidate is reported
/// once (stale when it leaves the screen), never answered.
#[tokio::test]
async fn output_blocks_echo_and_prompt_candidates() {
    // `message.user` exists only when input is recorded (S7): the daemon's way.
    let r = rig_recorded(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    l.term.output(b"intro line\r\n");
    // The actor has the output (its snapshot) before the message comes.
    next_where(&mut l.rx, |e| matches!(e, AiEvent::ScreenSnapshot { .. })).await;
    l.h.text("a", "m1", "hello there").unwrap();
    let seen = until(&mut l.rx, |e| matches!(e, AiEvent::MessageUser { .. })).await;
    // Closed before `message.user` (the last of `seen`).
    assert!(
        seen.iter()
            .any(|e| matches!(e, AiEvent::MessageOutput { text, .. } if text == "intro line")),
        "{seen:?}"
    );
    l.h.input_recorded("m1");
    next_where(&mut l.rx, delivery_of("m1")).await;
    // The child echoes the input, answers and shows a prompt.
    l.term.output(b"> hello there\r\nanswer one\r\n> ");
    let out = next_where(&mut l.rx, |e| matches!(e, AiEvent::MessageOutput { .. })).await;
    let AiEvent::MessageOutput {
        text,
        truncated,
        screen,
        generation,
        ..
    } = &out
    else {
        unreachable!()
    };
    assert_eq!(
        (text.as_str(), *truncated, *screen, *generation),
        ("answer one", false, false, 1)
    );
    // A yes/no prompt, seen after 500 ms of quiet; reported once. (The clock moves past the
    // snapshot throttle first, and the one still held back goes out, so the next snapshot shows
    // when the actor has the output.)
    r.clock.advance(SNAPSHOT_EVERY);
    l.h.poke();
    next_where(&mut l.rx, snapshot_with("answer one")).await;
    r.clock.advance(SNAPSHOT_EVERY);
    l.term.output(b"Overwrite file? [y/N] ");
    next_where(&mut l.rx, snapshot_with("Overwrite")).await;
    r.clock.advance(DETECT_SETTLE);
    l.h.poke();
    let det = next_where(&mut l.rx, |e| {
        matches!(e, AiEvent::InteractionDetected { .. })
    })
    .await;
    let AiEvent::InteractionDetected {
        request_id,
        kind,
        options,
        screen_digest,
        session_id,
        ..
    } = &det
    else {
        unreachable!()
    };
    assert_eq!(*kind, "yes_no");
    assert!(session_id.is_some());
    assert!(screen_digest.starts_with("sha256:"));
    assert_eq!(
        options.iter().map(|o| o.0.as_str()).collect::<Vec<_>>(),
        ["yes", "no"]
    );
    r.clock.advance(DETECT_SETTLE);
    l.h.poke();
    let again = drain_for(&mut l.rx, Duration::from_millis(100)).await;
    assert!(
        again
            .iter()
            .all(|e| !matches!(e, AiEvent::InteractionDetected { .. })),
        "{again:?}"
    );
    // Nothing was written because of it.
    assert_eq!(l.term.written().len(), 1);
    // It leaves the screen: stale at once (D3: no quiet needed, it may come before the
    // snapshot).
    l.term.output(b"\r\x1b[2Kdone\r\n");
    let id = request_id.clone();
    next_where(
        &mut l.rx,
        |e| matches!(e, AiEvent::InteractionStale { request_id, .. } if *request_id == id),
    )
    .await;
}

/// S8: past the room's output limit a block is not stored: `OutputGap` with its bytes, and the
/// next stored block is `truncated`.
#[tokio::test]
async fn output_over_the_limit_is_a_gap() {
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    // Many small blocks at one instant (each closed by a prompt): more than the burst.
    let mut stored = 0;
    let mut dropped = 0;
    for i in 0..(OUTPUTS_BURST + 3) {
        l.term.output(format!("block {i}\r\n> ").as_bytes());
        match next_where(&mut l.rx, |e| {
            matches!(e, AiEvent::MessageOutput { .. } | AiEvent::OutputGap { .. })
        })
        .await
        {
            AiEvent::MessageOutput { .. } => stored += 1,
            AiEvent::OutputGap {
                dropped_bytes,
                message_ids,
                ..
            } => {
                assert!(dropped_bytes > 0);
                // A3: the block not stored is named (its deltas are dropped by the client).
                assert_eq!(message_ids.len(), 1, "{message_ids:?}");
                assert!(message_ids[0].starts_with("out-"));
                dropped += 1;
            }
            _ => unreachable!(),
        }
    }
    assert_eq!((stored, dropped), (OUTPUTS_BURST, 3));
    r.clock.advance(Duration::from_secs(5));
    l.term.output(b"after\r\n> ");
    let out = next_where(&mut l.rx, output_with("after")).await;
    assert!(
        matches!(
            out,
            AiEvent::MessageOutput {
                truncated: true,
                ..
            }
        ),
        "{out:?}"
    );
}

/// Review (7): a first start that fails after its room was deleted and registered again under
/// the same ID leaves the new entry alone.
#[tokio::test]
async fn a_failed_first_start_removes_only_its_own_table_entry() {
    let r = rig(Readiness::UserConfirm);
    let (began_tx, began) = std::sync::mpsc::channel();
    let (go, go_rx) = std::sync::mpsc::channel::<()>();
    *r.launch.on_prepare.lock().unwrap() = Some(Box::new(move || {
        began_tx.send(()).unwrap();
        go_rx.recv().unwrap();
    }));
    *r.launch.fail_prepare.lock().unwrap() =
        Some(CreateFailed::new(Stage::Validating, FailCode::ExecCwd));
    let st = r.rooms.create_ai_room(req("r", "a")).unwrap();
    began.recv_timeout(T).unwrap();
    let old = r.rooms.remove_room("r").unwrap();
    let (fresh, _rx) = r
        .rooms
        .register_interrupted(
            AiRoomRecord {
                room_id: "r".into(),
                name: "n".into(),
                profile_id: PROFILE.into(),
                cwd_index: 0,
                created_by: "a".into(),
            },
            0,
        )
        .unwrap();
    go.send(()).unwrap();
    assert_eq!(outcome(st.done).await.unwrap_err().code, FailCode::ExecCwd);
    assert_eq!(old.phase(), Phase::Failed);
    let now = r.rooms.get("r").expect("the new entry stays");
    assert!(Arc::ptr_eq(&now.0, &fresh.0));
    assert_eq!(now.phase(), Phase::Interrupted);
    eventually(|| counts_clear(&r)).await;
}

/// Review (8): a restart right after the end: every event of the old generation comes before
/// the first of the new one.
#[tokio::test]
async fn a_restart_s_events_follow_the_previous_generation_s() {
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    l.h.stop().unwrap();
    eventually(|| l.h.phase() == Phase::Ended).await;
    let done = r.rooms.start("r", "a", false).unwrap();
    let seen = until(&mut l.rx, |e| {
        matches!(
            e,
            AiEvent::RoomState {
                phase: Phase::Validating,
                generation: 2,
                ..
            }
        )
    })
    .await;
    let ended = seen
        .iter()
        .position(|e| matches!(e, AiEvent::SessionEnded { generation: 1, .. }))
        .expect("session.ended of generation 1");
    let state = seen
        .iter()
        .position(|e| {
            matches!(
                e,
                AiEvent::RoomState {
                    phase: Phase::Ended,
                    generation: 1,
                    ..
                }
            )
        })
        .expect("ended of generation 1");
    assert!(ended < state && state < seen.len() - 1);
    next_where(&mut l.rx, phase_is(Phase::AwaitingReady)).await;
    l.h.confirm_ready(2).unwrap();
    outcome(done).await.unwrap();
}

/// Review (11): a persist that is slow and a stop during it: the room is stored (it cannot be
/// taken back), then ends as stopped; the slot is given back.
#[tokio::test]
async fn a_stop_while_the_room_is_being_stored() {
    let r = rig(Readiness::UserConfirm);
    let (began_tx, began) = std::sync::mpsc::channel();
    let (go, go_rx) = std::sync::mpsc::channel();
    *r.persist.gate.lock().unwrap() = Some((began_tx, go_rx));
    let st = r.rooms.create_ai_room(req("r", "a")).unwrap();
    let mut rx = st.events;
    next_where(&mut rx, phase_is(Phase::AwaitingReady)).await;
    st.handle.confirm_ready(1).unwrap();
    began.recv_timeout(T).unwrap();
    st.handle.stop().unwrap();
    assert_eq!(r.launch.last().kills(), 1);
    go.send(()).unwrap();
    outcome(st.done).await.unwrap();
    let ended = next_where(&mut rx, |e| matches!(e, AiEvent::SessionEnded { .. })).await;
    assert!(matches!(
        ended,
        AiEvent::SessionEnded {
            generation: 1,
            reason: EndReason::Killed,
            ..
        }
    ));
    next_where(&mut rx, phase_is(Phase::Ended)).await;
    assert_eq!(r.persist.count(), 1);
    assert!(r.rooms.get("r").is_some());
    eventually(|| counts_clear(&r)).await;
}

/// Review (11): the PTY's channel closes without `Exited`: the end is still seen.
#[tokio::test]
async fn a_pty_channel_closed_without_exited_still_ends_the_room() {
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    l.term.close_without_exit();
    let ended = next_where(&mut l.rx, |e| matches!(e, AiEvent::SessionEnded { .. })).await;
    assert!(matches!(
        ended,
        AiEvent::SessionEnded {
            exit_code: Some(u32::MAX),
            reason: EndReason::Exited,
            ..
        }
    ));
    eventually(|| counts_clear(&r)).await;
}

/// Review (11): the screen's last change before the end goes out before `session.ended`, even
/// inside the snapshot throttle.
#[tokio::test]
async fn the_last_screen_goes_out_before_session_ended() {
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    l.term.output(b"first\r\n");
    next_where(&mut l.rx, |e| matches!(e, AiEvent::ScreenSnapshot { .. })).await;
    l.term.output(b"last words\r\n");
    l.term.child_exits(0);
    let seen = until(&mut l.rx, |e| matches!(e, AiEvent::SessionEnded { .. })).await;
    assert!(
        seen.iter().any(|e| matches!(e, AiEvent::ScreenSnapshot { rows, .. } if rows.iter().any(|r| r.text.contains("last words")))),
        "{seen:?}"
    );
}

/// Review (11): an actor that stops unexpectedly (a panic) still ends its process, leaves the
/// room `ended` (it was stored) and gives its slot back.
#[tokio::test]
async fn an_actor_that_panics_ends_its_process_and_gives_its_slot_back() {
    let r = rig(Readiness::UserConfirm);
    let l = live(&r, "r", "a").await;
    l.h.set_after_pop(Box::new(|| panic!("injected")));
    l.h.text("a", "m1", "one").unwrap();
    eventually(|| counts_clear(&r)).await;
    assert_eq!(l.term.kills(), 1);
    assert_eq!(l.h.phase(), Phase::Ended);
    assert!(l.h.input_locked());
    assert!(r.rooms.get("r").is_some());
    assert!(l.term.written().is_empty());
}

// ------------------------------------------------------------------------- S7 (history gate)

fn rig_recorded(readiness: Readiness) -> Rig {
    let fake = Arc::new(FakeProfiles(Mutex::new(Ok(profile(readiness)))));
    let mut r = rig_with(fake.clone(), fake.clone());
    r.rooms.on_bridge_shutdown();
    r.rooms = AiRooms::new(AiDeps {
        clock: r.clock.clone(),
        launcher: Arc::new(FakeLauncher(r.launch.clone())),
        profiles: fake,
        persist: r.persist.clone(),
        limits: r.limits.clone(),
        env: Arc::new(|_: &str| None),
        recorded_input: true,
        sessions: Arc::new(MemLaneSessions::default()),
    });
    r
}

/// S7: `room.ready` must name the session of the start; `message.user` comes right before its
/// `queued` (a secret's without text); nothing is written (nor what waits behind it) until the
/// daemon recorded it; `history_failed` fails what waits (`history_unavailable`), locks input
/// once and keeps the process.
#[tokio::test]
async fn a_message_is_written_only_once_recorded() {
    let r = rig_recorded(Readiness::UserConfirm);
    let st = r.rooms.create_ai_room(req("r", "a")).unwrap();
    let mut rx = st.events;
    let waiting = next_where(&mut rx, phase_is(Phase::AwaitingReady)).await;
    let AiEvent::RoomState {
        session_id: Some(ses),
        ..
    } = waiting
    else {
        panic!("{waiting:?}")
    };
    assert_eq!(st.handle.session_id().as_deref(), Some(ses.as_str()));
    assert_eq!(
        st.handle.confirm_ready_session(1, "ses-other"),
        Err(AiError::Invalid)
    );
    assert_eq!(
        st.handle.confirm_ready_session(2, &ses),
        Err(AiError::Invalid)
    );
    st.handle.confirm_ready_session(1, &ses).unwrap();
    outcome(st.done).await.unwrap();
    next_where(&mut rx, phase_is(Phase::Active)).await;
    let (h, term) = (st.handle, r.launch.last());

    h.send_message("a", "m1", Some("c-1"), "one", false)
        .unwrap();
    h.send_key("a", "enter").unwrap();
    let user = next_where(&mut rx, |e| matches!(e, AiEvent::MessageUser { .. })).await;
    assert_eq!(
        user,
        AiEvent::MessageUser {
            room_id: "r".into(),
            message_id: "m1".into(),
            device_id: "a".into(),
            client_request_id: "c-1".into(),
            text: Some("one".into()),
        }
    );
    let queued = tokio::time::timeout(T, rx.recv()).await.unwrap().unwrap();
    assert_eq!(
        queued,
        AiEvent::MessageDelivery {
            room_id: "r".into(),
            message_id: "m1".into(),
            state: DeliveryState::Queued,
        }
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    h.poke();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(term.written().is_empty(), "written before it was recorded");
    h.input_recorded("m-unknown");
    h.input_recorded("m1");
    let sent = next_where(&mut rx, delivery_of("m1")).await;
    assert!(matches!(
        sent,
        AiEvent::MessageDelivery {
            state: DeliveryState::Sent,
            ..
        }
    ));
    eventually(|| term.written().len() == 2).await;

    h.send_message("a", "m2", None, "pw", true).unwrap();
    let user = next_where(&mut rx, |e| matches!(e, AiEvent::MessageUser { .. })).await;
    assert!(matches!(user, AiEvent::MessageUser { text: None, .. }));
    assert!(!format!("{user:?}").contains("pw"));
    assert!(h.history_failed());
    assert!(!h.history_failed());
    let m2 = next_where(&mut rx, delivery_of("m2")).await;
    assert!(matches!(
        m2,
        AiEvent::MessageDelivery {
            state: DeliveryState::Failed(FailReason::HistoryUnavailable),
            ..
        }
    ));
    assert_eq!(
        FailReason::HistoryUnavailable.as_str(),
        "history_unavailable"
    );
    assert!(h.input_locked() && h.history_blocked());
    assert_eq!(h.phase(), Phase::Active);
    assert_eq!(term.kills(), 0);
    assert_eq!(h.text("a", "m3", "x"), Err(AiError::InputLocked));
    assert_eq!(term.written().len(), 2);
}

// ------------------------------------------------------------------------------------- S9

/// A yes/no prompt on the screen and its announcement: `(requestId, options, answers, digest)`.
async fn shown_prompt(
    r: &Rig,
    l: &mut Live,
    text: &'static str,
) -> (String, Vec<String>, Vec<Vec<u8>>, String) {
    r.clock.advance(SNAPSHOT_EVERY);
    l.term.output(text.as_bytes());
    // The actor has the text (its snapshot) before the clock moves.
    let marker = text.trim().lines().last().unwrap_or_default().trim();
    next_where(&mut l.rx, |e| matches!(e, AiEvent::ScreenSnapshot { rows, .. } if rows.iter().any(|r| r.text.contains(marker)))).await;
    r.clock.advance(DETECT_SETTLE);
    l.h.poke();
    let det = next_where(&mut l.rx, |e| {
        matches!(e, AiEvent::InteractionDetected { .. })
    })
    .await;
    let AiEvent::InteractionDetected {
        request_id,
        options,
        answers,
        screen_digest,
        ..
    } = det
    else {
        unreachable!()
    };
    (
        request_id,
        options.into_iter().map(|o| o.0).collect(),
        answers,
        screen_digest,
    )
}

fn answer_of<'a>(id: &'a str) -> impl FnMut(&AiEvent) -> bool + 'a {
    move |ev| matches!(ev, AiEvent::InteractionDelivery { request_id, state, answer: true, .. } if request_id == id && *state != DeliveryState::Queued)
}

/// The second step of a yes/no answer: the room clock moves on by `step` (and again, a few
/// times: the actor may take the letter's write result or the echo a moment after the test sees
/// them) until the answer has its delivery state. Every event up to that one.
async fn settle_answer(r: &Rig, l: &mut Live, id: &str, step: Duration) -> Vec<AiEvent> {
    let mut done = answer_of(id);
    let mut seen = Vec::new();
    for _ in 0..40 {
        r.clock.advance(step);
        l.h.poke();
        let end = tokio::time::Instant::now() + Duration::from_millis(50);
        while let Ok(Some(ev)) = tokio::time::timeout_at(end, l.rx.recv()).await {
            let last = done(&ev);
            seen.push(ev);
            if last {
                return seen;
            }
        }
    }
    panic!("no delivery state for {id}: {seen:?}");
}

/// S9: the handle takes an answer only with the room's checks passed and the check's bytes;
/// the check sees the generation, the session and the digest of the prompt shown. The answer
/// is announced `consumed` first, written once, and its prompt ends without a `stale`; the
/// region changing after it is `handled`.
#[tokio::test]
async fn an_answer_is_written_once_with_the_servers_bytes_and_handled() {
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    let (id, options, answers, digest) = shown_prompt(&r, &mut l, "Overwrite? [y/N] ").await;
    assert_eq!(options, ["yes", "no"]);
    assert_eq!(answers, [b"y\r".to_vec(), b"n\r".to_vec()]);
    // Only checked: nothing is queued.
    let seen = std::sync::Mutex::new(None);
    let checked = l.h.answer("a", &id, "yes", |g, s, screen| {
        *seen.lock().unwrap() = Some((g, s.map(str::to_owned), screen.map(str::to_owned)));
        Ok::<_, ()>(None)
    });
    assert_eq!(checked, Ok(false));
    let (g, s, screen) = seen.into_inner().unwrap().unwrap();
    assert_eq!(
        (g, s, screen.as_deref()),
        (1, l.h.session_id(), Some(digest.as_str()))
    );
    // The check refuses: nothing is queued.
    assert_eq!(
        l.h.answer("a", &id, "yes", |_, _, _| Err("no")),
        Err(AnswerRefused::Check("no"))
    );
    // Another prompt's id: the check sees no screen.
    l.h.answer("a", "int-other", "yes", |_, _, screen| {
        assert_eq!(screen, None);
        Ok::<_, ()>(None)
    })
    .unwrap();
    // Another device holds no lease yet; once "a" answers it holds it.
    assert_eq!(
        l.h.answer("a", &id, "yes", |_, _, _| Ok::<_, ()>(Some(
            answers[0].clone()
        ))),
        Ok(true)
    );
    assert!(matches!(
        l.h.answer("b", &id, "no", |_, _, _| Ok::<_, ()>(Some(b"n\r".to_vec()))),
        Err(AnswerRefused::Room(AiError::LeaseNotHeld { .. }))
    ));
    // S9 review: the letter alone first; nothing is `sent` yet.
    eventually(|| l.term.written() == [b"y".to_vec()]).await;
    // A line read up to Enter: the letter is echoed on the question's row.
    l.term.output(b"y");
    let mut seen = until(&mut l.rx, snapshot_with("[y/N] y")).await;
    assert!(
        !seen.iter().any(answer_of(&id)),
        "not sent before its Enter: {seen:?}"
    );
    seen.extend(settle_answer(&r, &mut l, &id, CONFIRM_WINDOW).await);
    let consumed = seen
        .iter()
        .position(|e| matches!(e, AiEvent::InteractionConsumed { request_id, option_id, device_id, .. } if *request_id == id && option_id == "yes" && device_id == "a"))
        .expect("consumed first");
    assert!(matches!(
        seen.last(),
        Some(AiEvent::InteractionDelivery {
            state: DeliveryState::Sent,
            ..
        })
    ));
    assert!(consumed < seen.len() - 1);
    assert!(
        !seen.iter().any(
            |e| matches!(e, AiEvent::InteractionStale { request_id, .. } if *request_id == id)
        ),
        "an answered prompt is not stale: {seen:?}"
    );
    // Then its Enter, in a second write.
    assert_eq!(l.term.written(), [b"y".to_vec(), b"\r".to_vec()]);
    // The CLI goes on; the region changed (the echo): `handled`.
    l.term.output(b"\r\nwriting a.txt\r\n");
    let out = next_where(&mut l.rx, |e| {
        matches!(e, AiEvent::InteractionOutcome { .. })
    })
    .await;
    assert!(
        matches!(out, AiEvent::InteractionOutcome { handled: true, request_id, .. } if request_id == id)
    );
    // "Already approved" in the output is output: nothing more about it, nothing written.
    l.term.output(b"approved: yes (already approved)\r\n");
    let after = drain_for(&mut l.rx, Duration::from_millis(100)).await;
    assert!(
        after.iter().all(|e| !matches!(
            e,
            AiEvent::InteractionConsumed { .. }
                | AiEvent::InteractionDelivery { .. }
                | AiEvent::InteractionOutcome { .. }
        )),
        "{after:?}"
    );
    assert_eq!(l.term.written().len(), 2);
}

/// S9: an answer waits for its `consumed` to be recorded; if its prompt left the screen
/// meanwhile it is never written (`stale`). Without a change after a write it is `unconfirmed`.
#[tokio::test]
async fn an_answer_is_written_only_while_its_prompt_is_shown_else_stale() {
    let r = rig_recorded(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    let (id, _, answers, _) = shown_prompt(&r, &mut l, "Overwrite? [y/N] ").await;
    assert_eq!(
        l.h.answer("a", &id, "yes", |_, _, _| Ok::<_, ()>(Some(
            answers[0].clone()
        ))),
        Ok(true)
    );
    next_where(&mut l.rx, |e| {
        matches!(e, AiEvent::InteractionConsumed { .. })
    })
    .await;
    // Not recorded yet: not written. The screen changes: the prompt is stale.
    l.term.output(b"\r\x1b[2Kgone\r\n");
    next_where(
        &mut l.rx,
        |e| matches!(e, AiEvent::InteractionStale { request_id, .. } if *request_id == id),
    )
    .await;
    l.h.answer_recorded(&id);
    let ev = next_where(&mut l.rx, answer_of(&id)).await;
    assert!(
        matches!(
            ev,
            AiEvent::InteractionDelivery {
                state: DeliveryState::Failed(FailReason::Stale),
                ..
            }
        ),
        "{ev:?}"
    );
    assert!(
        l.term.written().is_empty(),
        "nothing written for a stale answer"
    );
    // The next prompt, recorded at once: written; no change within 5 s: `unconfirmed`.
    let (id, _, answers, _) = shown_prompt(&r, &mut l, "Continue? (y/n) ").await;
    l.h.answer("a", &id, "no", |_, _, _| {
        Ok::<_, ()>(Some(answers[1].clone()))
    })
    .unwrap();
    next_where(&mut l.rx, |e| {
        matches!(e, AiEvent::InteractionConsumed { .. })
    })
    .await;
    l.h.answer_recorded(&id);
    // S9 review: the letter, and no echo at all: no Enter; `sent` once `CONFIRM_MAX` passed.
    eventually(|| l.term.written() == [b"n".to_vec()]).await;
    let seen = settle_answer(&r, &mut l, &id, CONFIRM_MAX).await;
    assert!(matches!(
        seen.last(),
        Some(AiEvent::InteractionDelivery {
            state: DeliveryState::Sent,
            ..
        })
    ));
    assert_eq!(l.term.written(), [b"n".to_vec()]);
    r.clock.advance(ANSWER_WATCH);
    l.h.poke();
    let out = next_where(&mut l.rx, |e| {
        matches!(e, AiEvent::InteractionOutcome { .. })
    })
    .await;
    assert!(matches!(
        out,
        AiEvent::InteractionOutcome { handled: false, .. }
    ));
}

/// S9, SEC-APPR-10: an answer whose write takes over 5 s is `delivery_unknown`, has no outcome
/// and is never written again.
#[tokio::test]
async fn a_slow_answer_write_is_delivery_unknown_and_never_resent() {
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    let (id, _, answers, _) = shown_prompt(&r, &mut l, "Overwrite? [y/N] ").await;
    l.term.set_held(true);
    l.h.answer("a", &id, "yes", |_, _, _| {
        Ok::<_, ()>(Some(answers[0].clone()))
    })
    .unwrap();
    eventually(|| l.term.started.load(Ordering::SeqCst) == 1).await;
    r.clock.advance(WRITE_TIMEOUT);
    l.h.poke();
    let ev = next_where(&mut l.rx, answer_of(&id)).await;
    assert!(matches!(
        ev,
        AiEvent::InteractionDelivery {
            state: DeliveryState::DeliveryUnknown,
            ..
        }
    ));
    l.term.release();
    eventually(|| l.term.written().len() == 1).await;
    r.clock.advance(ANSWER_WATCH);
    l.h.poke();
    let later = drain_for(&mut l.rx, Duration::from_millis(150)).await;
    assert!(
        later
            .iter()
            .all(|e| !matches!(e, AiEvent::InteractionOutcome { .. })),
        "{later:?}"
    );
    // Its letter, once; never its Enter.
    assert_eq!(l.term.written(), [b"y".to_vec()], "written once");
    assert_eq!(l.term.started.load(Ordering::SeqCst), 1);
}

/// S9: no candidate while a secret is answered; one over the room's limit is never answerable
/// (the check sees no screen); the emergency lock makes the prompt shown stale.
#[tokio::test]
async fn no_answerable_prompt_during_a_secret_over_the_limit_or_under_the_lock() {
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    l.h.send_text("a", "s1", "hunter2", true).unwrap();
    next_where(&mut l.rx, delivery_of("s1")).await;
    r.clock.advance(SNAPSHOT_EVERY);
    l.term.output(b"Password ok. Continue? (y/n) ");
    r.clock.advance(DETECT_SETTLE);
    l.h.poke();
    let seen = drain_for(&mut l.rx, Duration::from_millis(150)).await;
    assert!(
        seen.iter()
            .all(|e| !matches!(e, AiEvent::InteractionDetected { .. })),
        "{seen:?}"
    );
    drop(l);
    drop(r);
    // A room without a secret: prompts up to the limit, then one over it: never announced,
    // never answerable.
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    let mut over = false;
    for i in 0..(INTERACTIONS_PER_MIN + 2) {
        r.clock.advance(SNAPSHOT_EVERY);
        l.term
            .output(format!("\r\nQuestion {i}? (y/n) ").as_bytes());
        next_where(&mut l.rx, |e| matches!(e, AiEvent::ScreenSnapshot { .. })).await;
        r.clock.advance(DETECT_SETTLE);
        l.h.poke();
        let ev = next_where(&mut l.rx, |e| {
            matches!(
                e,
                AiEvent::InteractionDetected { .. } | AiEvent::InteractionGap { .. }
            )
        })
        .await;
        if matches!(ev, AiEvent::InteractionGap { .. }) {
            over = true;
            break;
        }
    }
    assert!(over, "the limit was reached");
    l.h.answer("a", "int-any", "yes", |_, _, screen| {
        assert_eq!(screen, None, "nothing answerable is shown");
        Ok::<_, ()>(None)
    })
    .unwrap();
    // A new minute: one is announced, then the emergency lock makes it stale at once.
    r.clock.advance(Duration::from_secs(60));
    let (id, ..) = shown_prompt(&r, &mut l, "\r\nLast one? (y/n) ").await;
    l.h.emergency_lock();
    next_where(
        &mut l.rx,
        |e| matches!(e, AiEvent::InteractionStale { request_id, .. } if *request_id == id),
    )
    .await;
    assert!(matches!(
        l.h.answer("a", &id, "yes", |_, _, _| Ok::<_, ()>(Some(
            b"y\r".to_vec()
        ))),
        Err(AnswerRefused::Room(AiError::EmergencyLocked))
    ));
    assert!(l.term.written().iter().all(|w| w != b"y\r"));
}

// ------------------------------------------------------------------------- S9 review fixes

/// S9 review [1]: a CLI that reads single keys takes the letter alone and asks its next question
/// at once: no Enter is written (it would answer that question, unsigned). The answer is `sent`
/// (its letter was written) and `handled`; the next question is a new request.
#[tokio::test]
async fn a_raw_cli_gets_the_letter_and_no_enter() {
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    let (id, _, answers, _) = shown_prompt(&r, &mut l, "Overwrite a.txt? [y/N] ").await;
    l.h.answer("a", &id, "yes", |_, _, _| {
        Ok::<_, ()>(Some(answers[0].clone()))
    })
    .unwrap();
    eventually(|| l.term.written() == [b"y".to_vec()]).await;
    // It echoes the key itself, moves on and asks again right away.
    l.term.output(b"y\r\nfirst:y\r\nDelete b.txt? [Y/n] ");
    let seen = settle_answer(&r, &mut l, &id, CONFIRM_WINDOW).await;
    assert!(
        matches!(
            seen.last(),
            Some(AiEvent::InteractionDelivery {
                state: DeliveryState::Sent,
                ..
            })
        ),
        "{seen:?}"
    );
    let out = next_where(&mut l.rx, |e| {
        matches!(e, AiEvent::InteractionOutcome { .. })
    })
    .await;
    assert!(
        matches!(out, AiEvent::InteractionOutcome { handled: true, request_id, .. } if request_id == id)
    );
    assert_eq!(l.term.written(), [b"y".to_vec()], "no Enter");
    // The next question is a request of its own, after the quiet.
    r.clock.advance(DETECT_SETTLE);
    l.h.poke();
    let det = next_where(&mut l.rx, |e| {
        matches!(e, AiEvent::InteractionDetected { .. })
    })
    .await;
    let AiEvent::InteractionDetected {
        request_id, title, ..
    } = det
    else {
        unreachable!()
    };
    assert_ne!(request_id, id);
    assert_eq!(title, "Delete b.txt? [Y/n]");
    assert_eq!(l.term.written().len(), 1);
}

/// A cursor menu without numbers (Claude Code's folder trust question): the selected item is
/// Enter alone, the other one its arrow then, in a second write, the Enter, only once the menu
/// shows its cursor there. A CLI that did not move the cursor gets no Enter.
#[tokio::test]
async fn a_cursor_menu_answer_writes_the_arrow_then_a_checked_enter() {
    const MENU: &str = "Trust?\r\n\u{276f} No, exit\r\n  Yes, I trust this folder\r\n";
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    let (id, options, answers, _) = shown_prompt(&r, &mut l, MENU).await;
    assert_eq!(options, ["1", "2"]);
    assert_eq!(answers, [b"\r".to_vec(), b"\x1b[B\r".to_vec()]);
    l.h.answer("a", &id, "2", |_, _, _| {
        Ok::<_, ()>(Some(answers[1].clone()))
    })
    .unwrap();
    eventually(|| l.term.written() == [b"\x1b[B".to_vec()]).await;
    // The CLI moves its cursor to the second item.
    l.term.output(
        "\x1b[2A\r\x1b[2K  No, exit\r\n\x1b[2K\u{276f} Yes, I trust this folder\r\n".as_bytes(),
    );
    let seen = settle_answer(&r, &mut l, &id, CONFIRM_WINDOW).await;
    assert!(
        matches!(
            seen.last(),
            Some(AiEvent::InteractionDelivery {
                state: DeliveryState::Sent,
                ..
            })
        ),
        "{seen:?}"
    );
    assert_eq!(l.term.written(), [b"\x1b[B".to_vec(), b"\r".to_vec()]);

    // The same menu again, and a CLI that ignores the arrow: no Enter.
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    let (id, _, answers, _) = shown_prompt(&r, &mut l, MENU).await;
    l.h.answer("a", &id, "2", |_, _, _| {
        Ok::<_, ()>(Some(answers[1].clone()))
    })
    .unwrap();
    eventually(|| l.term.written() == [b"\x1b[B".to_vec()]).await;
    let seen = settle_answer(&r, &mut l, &id, CONFIRM_WINDOW).await;
    assert!(
        matches!(
            seen.last(),
            Some(AiEvent::InteractionDelivery {
                state: DeliveryState::Sent,
                ..
            })
        ),
        "{seen:?}"
    );
    assert_eq!(l.term.written(), [b"\x1b[B".to_vec()], "no Enter");
}

/// S9 review [1]: between the letter and its Enter the lease is taken over, or the emergency lock
/// comes: no Enter (the answer is `sent`: its letter was written).
#[tokio::test]
async fn no_enter_after_a_takeover_or_under_the_emergency_lock() {
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    let (id, _, answers, _) = shown_prompt(&r, &mut l, "Overwrite a.txt? [y/N] ").await;
    l.h.answer("a", &id, "yes", |_, _, _| {
        Ok::<_, ()>(Some(answers[0].clone()))
    })
    .unwrap();
    eventually(|| l.term.written() == [b"y".to_vec()]).await;
    l.term.output(b"y");
    next_where(&mut l.rx, snapshot_with("[y/N] y")).await;
    assert_eq!(l.h.acquire_lease("b", true), Ok(Some("a".into())));
    let seen = settle_answer(&r, &mut l, &id, CONFIRM_WINDOW).await;
    assert!(matches!(
        seen.last(),
        Some(AiEvent::InteractionDelivery {
            state: DeliveryState::Sent,
            ..
        })
    ));
    assert_eq!(
        l.term.written(),
        [b"y".to_vec()],
        "no Enter for another holder"
    );
    // The next question, answered by the new holder; the emergency lock before its Enter.
    let (id, _, answers, _) = shown_prompt(&r, &mut l, "\r\nDelete b.txt? [y/N] ").await;
    l.h.answer("b", &id, "yes", |_, _, _| {
        Ok::<_, ()>(Some(answers[0].clone()))
    })
    .unwrap();
    eventually(|| l.term.written().len() == 2).await;
    l.term.output(b"y");
    next_where(&mut l.rx, snapshot_with("b.txt? [y/N] y")).await;
    l.h.emergency_lock();
    let seen = settle_answer(&r, &mut l, &id, CONFIRM_WINDOW).await;
    assert!(matches!(
        seen.last(),
        Some(AiEvent::InteractionDelivery {
            state: DeliveryState::Sent,
            ..
        })
    ));
    assert_eq!(
        l.term.written(),
        [b"y".to_vec(), b"y".to_vec()],
        "no Enter under the emergency lock"
    );
}

/// S9 review [5]: an answer still watched (written, its region unchanged so far) when the next
/// answer is written ends `unconfirmed` then, with its event, never silently.
#[tokio::test]
async fn a_watched_answer_overtaken_by_the_next_ends_unconfirmed() {
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    let (first, options, answers, _) = shown_prompt(&r, &mut l, "Press Enter to continue").await;
    assert_eq!(
        (options, &answers),
        (vec!["enter".to_owned()], &vec![b"\r".to_vec()])
    );
    l.h.answer("a", &first, "enter", |_, _, _| {
        Ok::<_, ()>(Some(answers[0].clone()))
    })
    .unwrap();
    next_where(&mut l.rx, answer_of(&first)).await;
    // The CLI asks the next question below; the first one's row stays as it was.
    let (second, _, answers, _) = shown_prompt(&r, &mut l, "\r\nContinue? (y/n) ").await;
    l.h.answer("a", &second, "no", |_, _, _| {
        Ok::<_, ()>(Some(answers[1].clone()))
    })
    .unwrap();
    let out = next_where(&mut l.rx, |e| {
        matches!(e, AiEvent::InteractionOutcome { .. })
    })
    .await;
    assert!(
        matches!(&out, AiEvent::InteractionOutcome { handled: false, request_id, .. } if *request_id == first),
        "{out:?}"
    );
}

/// S9 review [3]: a shell room (high risk) looks for no prompt: a `(y/n)` a command prints is
/// no request, nothing is answerable, and nothing is written for it.
#[tokio::test]
async fn a_shell_room_offers_no_answer() {
    let mut p = profile(Readiness::UserConfirm);
    p.spec.class = ExecClass::Shell;
    let fake = Arc::new(FakeProfiles(Mutex::new(Ok(p))));
    let r = rig_with(fake.clone(), fake);
    let mut l = live(&r, "r", "a").await;
    assert!(l.h.shell());
    for text in [
        "rm: remove a.txt? (y/n) ",
        "\r\nPick\r\n\u{276f} 1. Yes\r\n  2. No\r\n",
    ] {
        r.clock.advance(SNAPSHOT_EVERY);
        l.term.output(text.as_bytes());
        next_where(&mut l.rx, |e| matches!(e, AiEvent::ScreenSnapshot { .. })).await;
        r.clock.advance(DETECT_SETTLE);
        l.h.poke();
        let seen = drain_for(&mut l.rx, Duration::from_millis(150)).await;
        assert!(
            seen.iter()
                .all(|e| !matches!(e, AiEvent::InteractionDetected { .. })),
            "{seen:?}"
        );
        l.h.answer("a", "int-any", "no", |_, _, screen| {
            assert_eq!(screen, None, "nothing answerable is shown");
            Ok::<_, ()>(None)
        })
        .unwrap();
    }
    assert!(l.term.written().is_empty());
}

/// S9 review [6]: while the history cannot record, an answer is refused before it is checked
/// (nothing consumed); one consumed right before the history fails is never written
/// (`history_unavailable`), also if its record comes late.
#[tokio::test]
async fn an_answer_and_a_history_that_fails() {
    let r = rig_recorded(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    let (id, _, answers, _) = shown_prompt(&r, &mut l, "Overwrite? [y/N] ").await;
    assert!(l.h.history_failed());
    let mut checked = false;
    let refused = l.h.answer("a", &id, "no", |_, _, _| {
        checked = true;
        Ok::<_, ()>(Some(answers[1].clone()))
    });
    assert_eq!(refused, Err(AnswerRefused::Room(AiError::InputLocked)));
    assert!(!checked, "refused before the check");
    assert!(l.h.history_ok());
    assert_eq!(
        l.h.answer("a", &id, "no", |_, _, _| Ok::<_, ()>(Some(
            answers[1].clone()
        ))),
        Ok(true)
    );
    next_where(&mut l.rx, |e| {
        matches!(e, AiEvent::InteractionConsumed { .. })
    })
    .await;
    assert!(l.h.history_failed());
    let ev = next_where(&mut l.rx, answer_of(&id)).await;
    assert!(
        matches!(
            ev,
            AiEvent::InteractionDelivery {
                state: DeliveryState::Failed(FailReason::HistoryUnavailable),
                ..
            }
        ),
        "{ev:?}"
    );
    l.h.answer_recorded(&id);
    l.h.poke();
    let later = drain_for(&mut l.rx, Duration::from_millis(100)).await;
    assert!(
        later
            .iter()
            .all(|e| !matches!(e, AiEvent::InteractionDelivery { .. })),
        "{later:?}"
    );
    assert!(l.term.written().is_empty());
}

// ------------------------------------------------------------------------------ reply source

/// A claude room reads its replies from its own session log (`reply`): exactly the assistant's
/// text, as one normal block (not `screen`); the user's message, thinking and tool calls never.
/// Once the log is tied, the screen's own blocks (the echo, the footer) are not posted.
#[tokio::test]
async fn a_claude_room_posts_only_the_assistant_text_of_its_log() {
    let t = bridge_storage::test_support::TestRoot::new();
    let config = t.path();
    let mut p = profile(Readiness::UserConfirm);
    p.adapter_kind = bridge_rooms::talk::AdapterKind::Claude;
    p.spec.env_set = vec![bridge_rooms::exec_profile::EnvVar {
        name: "CLAUDE_CONFIG_DIR".into(),
        value: config.to_string_lossy().into_owned(),
    }];
    let fake = Arc::new(FakeProfiles(Mutex::new(Ok(p))));
    let r = rig_with(fake.clone(), fake);
    let mut l = live(&r, "r", "a").await;
    // The room's folder as the child gets it (`cwdChoices[1]`), and Claude Code's folder of it.
    let cwd = bridge_os::chat_root::cli_path(std::path::Path::new(r"\\?\D:\v")).unwrap();
    let cwd = cwd.to_str().unwrap().to_owned();
    let dir = config
        .join("projects")
        .join(reply::claude::slug(&cwd).unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    l.h.text("a", "m1", "what is 2+2?").unwrap();
    next_where(&mut l.rx, delivery_of("m1")).await;
    // The screen as the CLI draws it: the echo, the answer, its footer.
    l.term
        .output("> what is 2+2?\r\n\r\n\u{23fa} 4\r\n\r\n? for shortcuts\r\n".as_bytes());
    let rec = |kind: &str, content: serde_json::Value| {
        serde_json::json!({
            "parentUuid": null, "isSidechain": false, "type": kind,
            "message": {"role": kind, "content": content},
            "uuid": "u", "timestamp": "2026-12-11T02:19:04.745Z", "cwd": cwd,
            "sessionId": "s", "version": "2.1.0",
        })
        .to_string()
    };
    let log = [
        rec("user", serde_json::json!("what is 2+2?")),
        rec(
            "assistant",
            serde_json::json!([{"type": "thinking", "thinking": "", "signature": "x"}]),
        ),
        rec("assistant", serde_json::json!([{"type": "text", "text": "4"}])),
        rec(
            "assistant",
            serde_json::json!([{"type": "tool_use", "id": "t", "name": "Bash", "input": {}}]),
        ),
    ]
    .join("\n")
        + "\n";
    // The session id the Bridge gave the process (`--session-id=<uuid>`, first): only that
    // file is the room's; another session of the folder with the same text is not.
    let args = r.launch.plans.lock().unwrap()[0].args.clone();
    let session = args[0]
        .strip_prefix("--session-id=")
        .unwrap_or_else(|| panic!("{args:?}"))
        .to_owned();
    std::fs::write(
        dir.join("00000000-0000-4000-8000-0000000000bb.jsonl"),
        log.replace("\"4\"", "\"not ours\""),
    )
    .unwrap();
    std::fs::write(dir.join(format!("{session}.jsonl")), log).unwrap();
    let out = next_where(&mut l.rx, |e| {
        matches!(e, AiEvent::MessageOutput { .. } | AiEvent::MessageDelta { .. })
    })
    .await;
    let AiEvent::MessageOutput {
        text,
        screen,
        masked,
        truncated,
        ..
    } = &out
    else {
        panic!("{out:?}")
    };
    assert_eq!(
        (text.as_str(), *screen, *masked, *truncated),
        ("4", false, false, false)
    );
    // The screen's blocks never come: closed by the quiet, they are dropped.
    r.clock.advance(QUIET_AFTER * 2);
    l.h.poke();
    let later = drain_for(&mut l.rx, Duration::from_millis(700)).await;
    assert!(
        later.iter().all(|e| !matches!(
            e,
            AiEvent::MessageOutput { .. } | AiEvent::MessageDelta { .. }
        )),
        "{later:?}"
    );
}

/// 2026-12-11, a phone's reply dots: a group lane of Claude Code, as on the owner's PC. Before
/// the first write the start screen's block is not streamed (no deltas); from the write to the
/// log's reply nothing of the screen goes out (the echo of the typed two lines, the spinner,
/// their deltas, the blocks the quiet closes), and the first output after the write is the
/// log's reply. The same for the next message, with the log already tied.
#[tokio::test]
async fn a_claude_lane_sends_nothing_of_the_screen_between_a_write_and_its_log_reply() {
    let t = bridge_storage::test_support::TestRoot::new();
    let config = t.path();
    let mut p = profile(Readiness::UserConfirm);
    p.adapter_kind = bridge_rooms::talk::AdapterKind::Claude;
    p.spec.env_set = vec![bridge_rooms::exec_profile::EnvVar {
        name: "CLAUDE_CONFIG_DIR".into(),
        value: config.to_string_lossy().into_owned(),
    }];
    let fake = Arc::new(FakeProfiles(Mutex::new(Ok(p))));
    let r = rig_with(fake.clone(), fake);
    let mut l = live(&r, "r", "a").await;
    let cwd = bridge_os::chat_root::cli_path(std::path::Path::new(r"\\?\D:\v")).unwrap();
    let cwd = cwd.to_str().unwrap().to_owned();
    let dir = config
        .join("projects")
        .join(reply::claude::slug(&cwd).unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    let args = r.launch.plans.lock().unwrap()[0].args.clone();
    let session = args[0]
        .strip_prefix("--session-id=")
        .unwrap_or_else(|| panic!("{args:?}"))
        .to_owned();
    let file = dir.join(format!("{session}.jsonl"));
    let rec = |kind: &str, content: serde_json::Value| {
        serde_json::json!({
            "parentUuid": null, "isSidechain": false, "type": kind,
            "message": {"role": kind, "content": content},
            "uuid": "u", "timestamp": "2026-12-11T06:01:26.809Z", "cwd": cwd,
            "sessionId": session, "version": "2.1.345",
        })
        .to_string()
            + "\n"
    };
    let append = |line: String| {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&file)
            .unwrap();
        f.write_all(line.as_bytes()).unwrap();
    };
    let is_out = |e: &AiEvent| matches!(e, AiEvent::MessageOutput { .. } | AiEvent::MessageDelta { .. });

    // The start screen, before anything is written: its block may go, never as deltas.
    l.term
        .output("Claude Code v2.1.345\r\n\r\nTips for getting started\r\n".as_bytes());
    let mut before = until(&mut l.rx, |e| {
        matches!(e, AiEvent::ScreenSnapshot { rows, .. } if rows.iter().any(|r| r.text.contains("Tips")))
    })
    .await;
    before.extend(drain_for(&mut l.rx, Duration::from_millis(150)).await);
    assert!(
        before.iter().all(|e| !matches!(e, AiEvent::MessageDelta { .. })),
        "{before:?}"
    );

    for (n, (text, reply)) in [
        ("안녕", "안녕하세요!"),
        (
            "88년 8월 26일 3시 40분 목포태생이야\n서머타임이랑 지역시간보정해서 봐줘",
            "시간을 보정해서 사주를 세워 봤어요.",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let id = format!("m{n}");
        l.h.send_group_message("a", &id, text, false).unwrap();
        let mut between = until(&mut l.rx, delivery_of(&id)).await;
        // Claude Code logs the message as it takes it.
        append(rec("user", serde_json::json!(text)));
        // The echo of the two lines, the spinner going on, closed by the quiet now and then.
        let echo = text.replace('\n', "\r\n  ");
        for i in 0..6 {
            r.clock.advance(Duration::from_millis(400));
            l.term
                .output(format!("\r\n> {echo}\r\n\r\n✻ Thinking… ({i}s)\r\n\r\n❯ \r\n").as_bytes());
            l.h.poke();
            between.extend(drain_for(&mut l.rx, Duration::from_millis(120)).await);
        }
        r.clock.advance(QUIET_AFTER * 2);
        l.h.poke();
        between.extend(drain_for(&mut l.rx, Duration::from_millis(500)).await);
        assert!(between.iter().all(|e| !is_out(e)), "message {n}: {between:?}");
        assert!(
            between
                .iter()
                .all(|e| !matches!(e, AiEvent::InteractionDetected { .. })),
            "message {n}: {between:?}"
        );
        // The reply in the log: the first output after the write.
        append(rec(
            "assistant",
            serde_json::json!([{"type": "thinking", "thinking": "", "signature": "x"}]),
        ));
        append(rec("assistant", serde_json::json!([{"type": "text", "text": reply}])));
        let out = next_where(&mut l.rx, is_out).await;
        let AiEvent::MessageOutput { text: got, screen, .. } = &out else {
            panic!("{out:?}")
        };
        assert_eq!((got.as_str(), *screen), (reply, false), "message {n}");
    }
}

/// Screen output is never thrown away for the reply source (owner, 2026-12-11): a claude room
/// whose log is never tied, with more closed screen blocks than the hold's cap before the wait
/// ends, gets every block out (the held ones at the cap, oldest first; the rest at the end),
/// none lost and no gap.
#[tokio::test]
async fn held_screen_blocks_over_the_cap_all_go_out() {
    let t = bridge_storage::test_support::TestRoot::new();
    let mut p = profile(Readiness::UserConfirm);
    p.adapter_kind = bridge_rooms::talk::AdapterKind::Claude;
    p.spec.env_set = vec![bridge_rooms::exec_profile::EnvVar {
        name: "CLAUDE_CONFIG_DIR".into(),
        value: t.path().to_string_lossy().into_owned(),
    }];
    let fake = Arc::new(FakeProfiles(Mutex::new(Ok(p))));
    let r = rig_with(fake.clone(), fake);
    let mut l = live(&r, "r", "a").await;
    l.h.text("a", "m1", "go").unwrap();
    next_where(&mut l.rx, delivery_of("m1")).await;
    let n = 40;
    let mut seen = Vec::new();
    for i in 0..n {
        // Within the room's own output rate (not this test's subject).
        r.clock.advance(Duration::from_secs(5));
        let line = format!("block {i:02}");
        l.term.output(format!("{line}\r\n> ").as_bytes());
        seen.extend(
            until(&mut l.rx, |e| {
                matches!(e, AiEvent::ScreenSnapshot { rows, .. } if rows.iter().any(|r| r.text.contains(&line)))
            })
            .await,
        );
    }
    seen.extend(drain_for(&mut l.rx, Duration::from_millis(200)).await);
    // The cap let the held blocks go before the wait (20 s) or the end.
    assert!(output_texts(&seen).contains("block 00"), "{seen:?}");
    l.term.child_exits(0);
    seen.extend(drain_for(&mut l.rx, Duration::from_millis(700)).await);
    let all = output_texts(&seen);
    let mut at = 0;
    for i in 0..n {
        let line = format!("block {i:02}");
        let found = all[at..].find(&line).unwrap_or_else(|| panic!("{line} in order: {all}"));
        at += found;
    }
    assert!(
        seen.iter().all(|e| !matches!(e, AiEvent::OutputGap { .. })),
        "{seen:?}"
    );
}

// --------------------------------------------------------------- a lane's conversation goes on

/// The folder every lane test runs in, canonical and as the child gets it.
const LANE_CWD: &str = r"\\?\D:\v";

fn lane_cli_cwd() -> String {
    bridge_os::chat_root::cli_path(std::path::Path::new(LANE_CWD))
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned()
}

/// A stored lane `room` (as after a Bridge restart: `interrupted`) of a profile of `kind` whose
/// CLI keeps its logs in `config` (`var`).
fn lane_rig(
    kind: bridge_rooms::talk::AdapterKind,
    var: &str,
    config: &std::path::Path,
    room: &str,
) -> (Rig, AiRoomHandle, mpsc::Receiver<AiEvent>) {
    let mut p = profile(Readiness::UserConfirm);
    p.adapter_kind = kind;
    p.spec.env_set = vec![bridge_rooms::exec_profile::EnvVar {
        name: var.into(),
        value: config.to_string_lossy().into_owned(),
    }];
    let fake = Arc::new(FakeProfiles(Mutex::new(Ok(p))));
    let r = rig_with(fake.clone(), fake);
    let (h, rx) = r
        .rooms
        .register_interrupted(
            AiRoomRecord {
                room_id: room.into(),
                name: "lane".into(),
                profile_id: PROFILE.into(),
                cwd_index: 0,
                created_by: "a".into(),
            },
            0,
        )
        .unwrap();
    (r, h, rx)
}

/// `participant.start` of the lane, up to `active` (generation `generation`); its terminal.
async fn start_lane_live(
    r: &Rig,
    h: &AiRoomHandle,
    rx: &mut mpsc::Receiver<AiEvent>,
    generation: u32,
) -> Arc<FakeTerminal> {
    let launch = LaneLaunch {
        cwd: LANE_CWD.into(),
        args: vec!["--model".into(), "m".into()],
        cwd_identity: None,
    };
    let done = r.rooms.start_lane(h.room_id(), "a", launch).unwrap();
    next_where(rx, phase_is(Phase::AwaitingReady)).await;
    h.confirm_ready(generation).unwrap();
    outcome(done).await.unwrap();
    next_where(rx, phase_is(Phase::Active)).await;
    r.launch.last()
}

fn is_output(e: &AiEvent) -> bool {
    matches!(
        e,
        AiEvent::MessageOutput { .. } | AiEvent::MessageDelta { .. }
    )
}

/// Until the room's screen shows `text` (the actor took the output before the clock moves).
async fn shown(rx: &mut mpsc::Receiver<AiEvent>, text: &str) -> Vec<AiEvent> {
    until(rx, |e| {
        matches!(e, AiEvent::ScreenSnapshot { rows, .. } if rows.iter().any(|r| r.text.contains(text)))
    })
    .await
}

fn append_line(file: &std::path::Path, line: &str) {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(file)
        .unwrap();
    f.write_all(format!("{line}\n").as_bytes()).unwrap();
}

/// Claude Code's start screen: the banner and the input box's rules.
const CLAUDE_BANNER: &str = "Claude Code v2.1.345\r\nSonnet 5.5 \u{b7} Claude Max\r\n\
    D:\\v\r\n\r\n\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\
    \r\n> \r\n\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\r\n";

/// Owner, 2026-12-11: a lane started again (stop and start, a Bridge restart) continues its
/// CLI conversation. The first start gets a fresh `--session-id` and posts the start banner
/// without its rule lines; once the log is tied the lane remembers that session. The next
/// start gets `--resume=<that id>`, posts no banner, ties the same log from its end (the old
/// reply is never posted again), and the first output after a write is the new reply.
#[tokio::test]
async fn a_restarted_claude_lane_resumes_its_session_without_the_banner() {
    use bridge_rooms::talk::AdapterKind;
    let t = bridge_storage::test_support::TestRoot::new();
    let (r, h, mut rx) = lane_rig(
        AdapterKind::Claude,
        "CLAUDE_CONFIG_DIR",
        &t.path(),
        "lane-cr",
    );
    let cwd = lane_cli_cwd();
    let dir = t
        .path()
        .join("projects")
        .join(reply::claude::slug(&cwd).unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    let rec = |kind: &str, content: serde_json::Value| {
        serde_json::json!({
            "parentUuid": null, "isSidechain": false, "type": kind,
            "message": {"role": kind, "content": content},
            "uuid": "u", "timestamp": "2026-12-11T06:01:26.809Z", "cwd": cwd,
            "sessionId": "s", "version": "2.1.345",
        })
        .to_string()
    };

    // The first start: a fresh session, remembered as started (no conversation yet).
    let term = start_lane_live(&r, &h, &mut rx, 1).await;
    let args = r.launch.plans.lock().unwrap()[0].args.clone();
    let session = args[0]
        .strip_prefix("--session-id=")
        .unwrap_or_else(|| panic!("{args:?}"))
        .to_owned();
    let saved = r.sessions.saved("lane-cr").unwrap();
    assert_eq!(
        (saved.adapter_kind.as_str(), saved.session),
        ("claude", None)
    );
    // Its banner is posted once, without the rule lines.
    term.output(CLAUDE_BANNER.as_bytes());
    shown(&mut rx, "Claude Code").await;
    r.clock.advance(QUIET_AFTER * 2);
    h.poke();
    let out = next_where(&mut rx, |e| matches!(e, AiEvent::MessageOutput { .. })).await;
    let AiEvent::MessageOutput { text, .. } = &out else {
        unreachable!()
    };
    assert!(text.contains("Claude Code v2.1.345"), "{text:?}");
    assert!(!text.contains('\u{2500}'), "{text:?}");
    // A conversation: the log is tied and its session remembered.
    let file = dir.join(format!("{session}.jsonl"));
    h.send_group_message("a", "m1", "hello", false).unwrap();
    next_where(&mut rx, delivery_of("m1")).await;
    append_line(&file, &rec("user", serde_json::json!("hello")));
    append_line(
        &file,
        &rec(
            "assistant",
            serde_json::json!([{"type": "text", "text": "old reply"}]),
        ),
    );
    let out = next_where(&mut rx, is_output).await;
    assert!(
        matches!(&out, AiEvent::MessageOutput { text, .. } if text == "old reply"),
        "{out:?}"
    );
    eventually(|| r.sessions.saved("lane-cr").unwrap().session.as_deref() == Some(&session)).await;
    // The lane stops.
    term.child_exits(0);
    next_where(&mut rx, |e| matches!(e, AiEvent::SessionEnded { .. })).await;

    // The next start continues that session.
    let term = start_lane_live(&r, &h, &mut rx, 2).await;
    let args = r.launch.plans.lock().unwrap()[1].args.clone();
    assert_eq!(args[0], format!("--resume={session}"), "{args:?}");
    assert!(
        !args.iter().any(|a| a.starts_with("--session-id")),
        "{args:?}"
    );
    // No banner this time (it is dropped at the first text).
    term.output(CLAUDE_BANNER.as_bytes());
    shown(&mut rx, "Claude Code").await;
    r.clock.advance(QUIET_AFTER * 2);
    h.poke();
    let quiet = drain_for(&mut rx, Duration::from_millis(500)).await;
    assert!(quiet.iter().all(|e| !is_output(e)), "{quiet:?}");
    h.send_group_message("a", "m2", "again", false).unwrap();
    let mut between = until(&mut rx, delivery_of("m2")).await;
    r.clock.advance(QUIET_AFTER * 2);
    h.poke();
    between.extend(drain_for(&mut rx, Duration::from_millis(500)).await);
    assert!(between.iter().all(|e| !is_output(e)), "{between:?}");
    append_line(&file, &rec("user", serde_json::json!("again")));
    append_line(
        &file,
        &rec(
            "assistant",
            serde_json::json!([{"type": "text", "text": "new reply"}]),
        ),
    );
    let out = next_where(&mut rx, is_output).await;
    assert!(
        matches!(&out, AiEvent::MessageOutput { text, screen: false, .. } if text == "new reply"),
        "{out:?}"
    );
    assert_eq!(
        r.sessions.saved("lane-cr").unwrap().session.as_deref(),
        Some(session.as_str())
    );
}

/// The remembered session's log is gone: a fresh `--session-id`, one notice, and the lane
/// remembers that it has no conversation to continue (no second notice next time).
#[tokio::test]
async fn a_claude_lane_whose_log_is_gone_starts_fresh_with_one_notice() {
    use bridge_rooms::talk::AdapterKind;
    let t = bridge_storage::test_support::TestRoot::new();
    let (r, h, mut rx) = lane_rig(
        AdapterKind::Claude,
        "CLAUDE_CONFIG_DIR",
        &t.path(),
        "lane-cg",
    );
    let gone = "0f8e2c4a-1b2d-4c3e-8f9a-0123456789ab";
    r.sessions.save(
        "lane-cg",
        bridge_storage::ai_group::LaneSessionRecord {
            adapter_kind: "claude".into(),
            session: Some(gone.into()),
            log: None,
        },
    );
    let _term = start_lane_live(&r, &h, &mut rx, 1).await;
    let args = r.launch.plans.lock().unwrap()[0].args.clone();
    let fresh = args[0]
        .strip_prefix("--session-id=")
        .unwrap_or_else(|| panic!("{args:?}"));
    assert_ne!(fresh, gone);
    assert!(!args.iter().any(|a| a.starts_with("--resume")), "{args:?}");
    let out = next_where(&mut rx, is_output).await;
    assert!(
        matches!(&out, AiEvent::MessageOutput { text, .. } if text == NOTICE_LOST),
        "{out:?}"
    );
    let later = drain_for(&mut rx, Duration::from_millis(300)).await;
    assert!(later.iter().all(|e| !is_output(e)), "one notice: {later:?}");
    assert_eq!(r.sessions.saved("lane-cg").unwrap().session, None);
}

/// A continued conversation whose CLI ends by itself at once (before anything was written):
/// what it showed is posted (the failure is seen), the conversation is forgotten with one
/// notice, and the next start is a fresh one. Never restarted by itself.
#[tokio::test]
async fn a_resume_that_fails_at_once_is_forgotten_and_shown() {
    use bridge_rooms::talk::AdapterKind;
    let t = bridge_storage::test_support::TestRoot::new();
    let (r, h, mut rx) = lane_rig(
        AdapterKind::Claude,
        "CLAUDE_CONFIG_DIR",
        &t.path(),
        "lane-cf",
    );
    let dir = t
        .path()
        .join("projects")
        .join(reply::claude::slug(&lane_cli_cwd()).unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    let id = "1f8e2c4a-1b2d-4c3e-8f9a-0123456789ab";
    std::fs::write(dir.join(format!("{id}.jsonl")), "").unwrap();
    r.sessions.save(
        "lane-cf",
        bridge_storage::ai_group::LaneSessionRecord {
            adapter_kind: "claude".into(),
            session: Some(id.into()),
            log: None,
        },
    );
    let term = start_lane_live(&r, &h, &mut rx, 1).await;
    assert_eq!(
        r.launch.plans.lock().unwrap()[0].args[0],
        format!("--resume={id}")
    );
    term.output(b"No conversation found with session ID\r\n");
    shown(&mut rx, "No conversation").await;
    r.clock.advance(QUIET_AFTER * 2);
    h.poke();
    let quiet = drain_for(&mut rx, Duration::from_millis(300)).await;
    assert!(quiet.iter().all(|e| !is_output(e)), "held: {quiet:?}");
    term.child_exits(1);
    let seen = until(&mut rx, |e| matches!(e, AiEvent::SessionEnded { .. })).await;
    let all = output_texts(&seen);
    assert!(all.contains("No conversation found"), "{seen:?}");
    assert!(all.contains(NOTICE_RESUME_FAILED), "{seen:?}");
    assert_eq!(r.sessions.saved("lane-cf").unwrap().session, None);
    assert_eq!(
        r.launch.spawns.load(Ordering::SeqCst),
        1,
        "no restart by itself"
    );
}

/// The owner's PC, 2026-12-11: a group lane of Claude Code that continues its conversation
/// (started when the room was opened, `--resume=<id>`) gets the old turns redrawn by the CLI,
/// the relay frames the Bridge typed included. None of that redraw is posted: not when the
/// start hold ends, not at the first write, not after it. The next turn's reply comes from the
/// log, and nothing of the screen with it.
#[tokio::test]
async fn a_resumed_lane_never_posts_the_redraw_of_its_old_conversation() {
    use bridge_rooms::talk::AdapterKind;
    let t = bridge_storage::test_support::TestRoot::new();
    let (r, h, mut rx) = lane_rig(
        AdapterKind::Claude,
        "CLAUDE_CONFIG_DIR",
        &t.path(),
        "lane-redraw",
    );
    let cwd = lane_cli_cwd();
    let dir = t
        .path()
        .join("projects")
        .join(reply::claude::slug(&cwd).unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    let id = "4a68b7c8-7ea5-4119-b53e-e1c600849da9";
    let file = dir.join(format!("{id}.jsonl"));
    let rec = |kind: &str, content: serde_json::Value| {
        serde_json::json!({
            "parentUuid": null, "isSidechain": false, "type": kind,
            "message": {"role": kind, "content": content, "stop_reason": "end_turn"},
            "uuid": "u", "timestamp": "2026-12-11T13:18:02.632Z", "cwd": cwd,
            "sessionId": id, "version": "2.1.345",
        })
        .to_string()
    };
    append_line(&file, &rec("user", serde_json::json!("old frame")));
    append_line(
        &file,
        &rec(
            "assistant",
            serde_json::json!([{"type": "text", "text": "old reply"}]),
        ),
    );
    r.sessions.save(
        "lane-redraw",
        bridge_storage::ai_group::LaneSessionRecord {
            adapter_kind: "claude".into(),
            session: Some(id.into()),
            log: None,
        },
    );
    let term = start_lane_live(&r, &h, &mut rx, 1).await;
    assert_eq!(
        r.launch.plans.lock().unwrap()[0].args[0],
        format!("--resume={id}")
    );
    // The CLI's start: the banner, then the old conversation as it shows it.
    let redraw = "\u{25cf} old reply\r\n\r\n\
        > [agettalk group 2/2 E4XPHL3S]\r\n  <<E4XPHL3S earlier talk>>\r\n\
        \x20 [Codex] hello\r\n  <<E4XPHL3S end>>\r\n\r\n\
        \u{25cf} an old answer in a few lines\r\n  and a second line\r\n  and a third\r\n  \
        and a fourth\r\n\r\n";
    // One output: the next snapshot would wait for the room's clock.
    term.output(format!("{CLAUDE_BANNER}{redraw}").as_bytes());
    let mut seen = shown(&mut rx, "E4XPHL3S").await;
    r.clock.advance(QUIET_AFTER * 2);
    h.poke();
    seen.extend(drain_for(&mut rx, Duration::from_millis(400)).await);
    // The start hold ends without an input.
    r.clock.advance(super::actor::START_HOLD);
    h.poke();
    seen.extend(drain_for(&mut rx, Duration::from_millis(400)).await);
    // Review: a key first (a trust or update question answered), then the CLI draws more of
    // it (a resize, a late line): still the redraw.
    h.send_key("a", "enter").unwrap();
    eventually(|| !term.written().is_empty()).await;
    term.output(b"  <<E4XPHL3S end>> late\r\n\r\n");
    r.clock.advance(QUIET_AFTER * 2);
    h.poke();
    seen.extend(drain_for(&mut rx, Duration::from_millis(400)).await);
    assert!(seen.iter().all(|e| !is_output(e)), "{seen:?}");
    // The first relay step.
    h.send_group_message("a", "m1", "new frame text", false)
        .unwrap();
    let mut between = until(&mut rx, delivery_of("m1")).await;
    term.output(b"> new frame text\r\n");
    r.clock.advance(QUIET_AFTER * 2);
    h.poke();
    between.extend(drain_for(&mut rx, Duration::from_millis(400)).await);
    assert!(between.iter().all(|e| !is_output(e)), "{between:?}");
    append_line(&file, &rec("user", serde_json::json!("new frame text")));
    append_line(
        &file,
        &rec(
            "assistant",
            serde_json::json!([{"type": "text", "text": "new reply"}]),
        ),
    );
    let out = next_where(&mut rx, is_output).await;
    assert!(
        matches!(&out, AiEvent::MessageOutput { text, screen: false, .. } if text == "new reply"),
        "{out:?}"
    );
    r.clock.advance(QUIET_AFTER * 2);
    h.poke();
    let later = drain_for(&mut rx, Duration::from_millis(400)).await;
    assert!(later.iter().all(|e| !is_output(e)), "{later:?}");
}

/// Review: a continued conversation whose CLI shows an error right below its redraw (one block)
/// and keeps running past [`super::actor::START_HOLD`]: the error lines are posted, the redraw
/// is not. When the CLI then ends by itself before anything was written, the last of the
/// redraw that was dropped is posted too (a failed resume must be seen).
#[tokio::test]
async fn a_resume_that_fails_after_the_start_hold_is_shown() {
    use bridge_rooms::talk::AdapterKind;
    let t = bridge_storage::test_support::TestRoot::new();
    let (r, h, mut rx) = lane_rig(
        AdapterKind::Claude,
        "CLAUDE_CONFIG_DIR",
        &t.path(),
        "lane-late-fail",
    );
    let dir = t
        .path()
        .join("projects")
        .join(reply::claude::slug(&lane_cli_cwd()).unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    let id = "5a68b7c8-7ea5-4119-b53e-e1c600849da9";
    std::fs::write(dir.join(format!("{id}.jsonl")), "").unwrap();
    r.sessions.save(
        "lane-late-fail",
        bridge_storage::ai_group::LaneSessionRecord {
            adapter_kind: "claude".into(),
            session: Some(id.into()),
            log: None,
        },
    );
    let term = start_lane_live(&r, &h, &mut rx, 1).await;
    let redraw = "\u{25cf} old reply\r\n\r\n> old question\r\n\r\n\u{25cf} an old answer\r\n  \
        in a few lines\r\nError: failed to load the session\r\n\r\n";
    term.output(format!("{CLAUDE_BANNER}{redraw}").as_bytes());
    let mut seen = shown(&mut rx, "failed to load").await;
    r.clock.advance(QUIET_AFTER * 2);
    h.poke();
    seen.extend(drain_for(&mut rx, Duration::from_millis(400)).await);
    r.clock.advance(super::actor::START_HOLD);
    h.poke();
    seen.extend(drain_for(&mut rx, Duration::from_millis(400)).await);
    let posted = output_texts(&seen);
    assert!(
        posted.contains("Error: failed to load the session"),
        "{seen:?}"
    );
    assert!(!posted.contains("old"), "{seen:?}");
    // More of the redraw after the hold: dropped, kept in the tail.
    term.output(b"  more of the old talk\r\n\r\n");
    r.clock.advance(QUIET_AFTER * 2);
    h.poke();
    let later = drain_for(&mut rx, Duration::from_millis(400)).await;
    assert!(later.iter().all(|e| !is_output(e)), "{later:?}");
    term.child_exits(1);
    let end = until(&mut rx, |e| matches!(e, AiEvent::SessionEnded { .. })).await;
    let all = output_texts(&end);
    assert!(all.contains("more of the old talk"), "{end:?}");
    assert!(all.contains(NOTICE_RESUME_FAILED), "{end:?}");
}

/// Codex: a lane that remembers a rollout continues it with `codex resume <id>` (before the
/// profile's arguments) and ties that rollout from its end: the old reply is never posted
/// again, the new one is.
#[tokio::test]
async fn a_restarted_codex_lane_resumes_its_rollout() {
    use bridge_rooms::talk::AdapterKind;
    let t = bridge_storage::test_support::TestRoot::new();
    let (r, h, mut rx) = lane_rig(AdapterKind::Codex, "CODEX_HOME", &t.path(), "lane-cx");
    let id = "019fc52c-0339-74e3-bb4c-661755caeb54";
    let log = format!("2026/12/10/rollout-2026-12-10T10-10-23-{id}.jsonl");
    let file = t.path().join("sessions").join(&log);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    let cwd = lane_cli_cwd();
    let line = |kind: &str, payload: serde_json::Value| {
        serde_json::json!({"timestamp": "2026-12-10T02:19:04.745Z", "type": kind, "payload": payload})
            .to_string()
    };
    let msg = |role: &str, kind: &str, text: &str| {
        line(
            "response_item",
            serde_json::json!({"type": "message", "role": role, "content": [{"type": kind, "text": text}]}),
        )
    };
    append_line(
        &file,
        &line("session_meta", serde_json::json!({"id": id, "cwd": cwd})),
    );
    append_line(&file, &msg("user", "input_text", "first"));
    append_line(&file, &msg("assistant", "output_text", "old reply"));
    r.sessions.save(
        "lane-cx",
        bridge_storage::ai_group::LaneSessionRecord {
            adapter_kind: "codex".into(),
            session: Some(id.into()),
            log: Some(log.clone()),
        },
    );
    let _term = start_lane_live(&r, &h, &mut rx, 1).await;
    let args = r.launch.plans.lock().unwrap()[0].args.clone();
    // The subcommand leads; the update check is off (SEC-PROC-11) before the profile's own.
    assert_eq!(
        args[..6],
        [
            "resume",
            id,
            "-c",
            "check_for_update_on_startup=false",
            "--model",
            "m"
        ],
        "{args:?}"
    );
    h.send_group_message("a", "m1", "second", false).unwrap();
    next_where(&mut rx, delivery_of("m1")).await;
    append_line(
        &file,
        &line("turn_context", serde_json::json!({"cwd": cwd})),
    );
    append_line(&file, &msg("user", "input_text", "second"));
    append_line(&file, &msg("assistant", "output_text", "new reply"));
    let out = next_where(&mut rx, is_output).await;
    assert!(
        matches!(&out, AiEvent::MessageOutput { text, .. } if text == "new reply"),
        "{out:?}"
    );
    let saved = r.sessions.saved("lane-cx").unwrap();
    assert_eq!(
        (saved.session.as_deref(), saved.log.as_deref()),
        (Some(id), Some(log.as_str()))
    );
}

/// SEC-PROC-11: every Codex room and lane starts with its startup update check off (`-c
/// check_for_update_on_startup=false`, before the profile's arguments); a profile that names the
/// key keeps its own value, never doubled; other CLIs get no such argument (Claude Code gets
/// `DISABLE_AUTOUPDATER=1` in its environment instead).
#[tokio::test]
async fn codex_starts_with_its_update_check_off() {
    use bridge_rooms::talk::AdapterKind;
    let flag = ["-c", "check_for_update_on_startup=false"];
    // A fresh lane.
    let t = bridge_storage::test_support::TestRoot::new();
    let (r, h, mut rx) = lane_rig(AdapterKind::Codex, "CODEX_HOME", &t.path(), "lane-up");
    let _term = start_lane_live(&r, &h, &mut rx, 1).await;
    let plan = r.launch.plans.lock().unwrap()[0].clone();
    assert_eq!(plan.args, [flag[0], flag[1], "--model", "m"]);
    assert!(
        plan.env
            .iter()
            .any(|(k, v)| k == "DISABLE_AUTOUPDATER" && v == "1")
    );
    drop(r);
    // The owner's profile already sets it: theirs only.
    let t = bridge_storage::test_support::TestRoot::new();
    let (r, h, mut rx) = lane_rig(AdapterKind::Codex, "CODEX_HOME", &t.path(), "lane-own");
    let own = LaneLaunch {
        cwd: LANE_CWD.into(),
        args: vec!["-c".into(), "check_for_update_on_startup=true".into()],
        cwd_identity: None,
    };
    let done = r.rooms.start_lane(h.room_id(), "a", own).unwrap();
    next_where(&mut rx, phase_is(Phase::AwaitingReady)).await;
    h.confirm_ready(1).unwrap();
    outcome(done).await.unwrap();
    let args = r.launch.plans.lock().unwrap()[0].args.clone();
    assert_eq!(args, ["-c", "check_for_update_on_startup=true"]);
    drop(r);
    // A 1:1 room of a Codex profile.
    let mut p = profile(Readiness::UserConfirm);
    p.adapter_kind = AdapterKind::Codex;
    let fake = Arc::new(FakeProfiles(Mutex::new(Ok(p))));
    let r = rig_with(fake.clone(), fake);
    let _l = live(&r, "r-up", "a").await;
    let args = r.launch.plans.lock().unwrap()[0].args.clone();
    assert_eq!(args, [flag[0], flag[1], "--x"]);
    drop(r);
    // Claude Code and a generic CLI: no Codex argument.
    for kind in [AdapterKind::Claude, AdapterKind::Generic] {
        let t = bridge_storage::test_support::TestRoot::new();
        let (r, h, mut rx) = lane_rig(kind, "CLAUDE_CONFIG_DIR", &t.path(), "lane-cl");
        let _term = start_lane_live(&r, &h, &mut rx, 1).await;
        let args = r.launch.plans.lock().unwrap()[0].args.clone();
        assert!(
            !args.iter().any(|a| a.contains("check_for_update")),
            "{kind:?}: {args:?}"
        );
    }
}

/// Review M1: a room without a reply source streams its start screen. A block of rules only
/// whose deltas went out is still closed (as it is): no bubble on the phone stays open.
#[tokio::test]
async fn a_streamed_rule_only_start_block_is_still_closed() {
    use bridge_pty::assemble::{LINE_SETTLE, QUIET_CLOSE};
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    l.term
        .output("\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\u{2500}\r\n".as_bytes());
    let mut seen = until(&mut l.rx, snapshot_with("\u{2500}\u{2500}\u{2500}")).await;
    r.clock.advance(LINE_SETTLE * 2);
    l.h.poke();
    seen.extend(drain_for(&mut l.rx, Duration::from_millis(300)).await);
    r.clock.advance(QUIET_CLOSE * 2);
    l.h.poke();
    seen.extend(drain_for(&mut l.rx, Duration::from_millis(500)).await);
    let streamed: Vec<&String> = seen
        .iter()
        .filter_map(|e| match e {
            AiEvent::MessageDelta { message_id, .. } => Some(message_id),
            _ => None,
        })
        .collect();
    assert!(!streamed.is_empty(), "the block streamed: {seen:?}");
    for id in streamed {
        assert!(
            seen.iter().any(
                |e| matches!(e, AiEvent::MessageOutput { message_id, .. } if message_id == id)
            ),
            "{id} closed: {seen:?}"
        );
    }
}

/// Review M2: a lane that started before holds its start screen, but a CLI that shows an error
/// and keeps running gets it posted: after [`super::actor::START_HOLD`] without input, and at
/// the first text. The banner itself is never posted either way.
#[tokio::test]
async fn a_quiet_lane_posts_a_start_error_but_not_its_banner() {
    use bridge_rooms::talk::AdapterKind;
    for case in ["timeout", "text"] {
        let t = bridge_storage::test_support::TestRoot::new();
        let room = format!("lane-m2-{case}");
        let (r, h, mut rx) = lane_rig(AdapterKind::Claude, "CLAUDE_CONFIG_DIR", &t.path(), &room);
        // It started before (no conversation to continue): quiet, a fresh session.
        r.sessions.save(
            &room,
            bridge_storage::ai_group::LaneSessionRecord {
                adapter_kind: "claude".into(),
                session: None,
                log: None,
            },
        );
        let term = start_lane_live(&r, &h, &mut rx, 1).await;
        let mut seen = Vec::new();
        for (screen, mark) in [
            ("Claude Code v2.1.345\r\nSonnet 5.5 \u{b7} Claude Max\r\nD:\\v\r\n", "Claude Code"),
            ("Invalid API key \u{b7} Please run /login\r\n", "Invalid API"),
        ] {
            term.output(screen.as_bytes());
            seen.extend(shown(&mut rx, mark).await);
            r.clock.advance(QUIET_AFTER * 2);
            h.poke();
            seen.extend(drain_for(&mut rx, Duration::from_millis(400)).await);
        }
        assert!(seen.iter().all(|e| !is_output(e)), "{case}: held: {seen:?}");
        match case {
            "timeout" => {
                r.clock.advance(super::actor::START_HOLD);
                h.poke();
            }
            _ => {
                h.send_group_message("a", "m1", "hello", false).unwrap();
            }
        }
        let out = next_where(&mut rx, is_output).await;
        let later = drain_for(&mut rx, Duration::from_millis(400)).await;
        let all = output_texts(&[vec![out], later].concat());
        assert!(all.contains("Invalid API key"), "{case}: {all:?}");
        assert!(!all.contains("Claude Code v"), "{case}: {all:?}");
    }
}

/// Output that never pauses (a CLI's spinner) is reported again every `ACTIVITY_REPEAT`: a group
/// lane's "no output" fallback must not take a working CLI for a silent one.
#[tokio::test]
async fn continuous_output_is_reported_again_without_a_quiet() {
    let r = rig(Readiness::UserConfirm);
    let mut l = live(&r, "r", "a").await;
    let mut outputs = 0;
    for i in 0..25 {
        l.term.output(format!("tick {i}\r\n").as_bytes());
        let seen = until(&mut l.rx, |e| {
            matches!(e, AiEvent::ScreenSnapshot { rows, .. }
                if rows.iter().any(|r| r.text.contains(&format!("tick {i}"))))
        })
        .await;
        for e in &seen {
            if let AiEvent::RoomActivity { state, .. } = e {
                assert_eq!(*state, ActivityState::Output, "no quiet in between");
                outputs += 1;
            }
        }
        r.clock.advance(Duration::from_secs(1));
    }
    assert_eq!(outputs, 3, "at 0 s, 10 s and 20 s");
}

/// Owner decision 2026-12-17: a Claude lane whose token has the browser tools gets
/// `--no-chrome` with its MCP arguments, first, then the session's `--resume=<id>`; the CLI
/// reads them all as options (`--mcp-config=` is one element), and the resume is still found.
#[test]
fn no_chrome_comes_first_and_the_resume_still_follows() {
    use bridge_rooms::talk::AdapterKind;
    let t = bridge_storage::test_support::TestRoot::new();
    let cwd = lane_cli_cwd();
    let dir = t
        .path()
        .join("projects")
        .join(reply::claude::slug(&cwd).unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    let id = "0b7f1c2a-3d4e-4f50-8a6b-7c8d9e0f1a2b";
    std::fs::write(dir.join(format!("{id}.jsonl")), "").unwrap();
    let mut p = profile(Readiness::UserConfirm);
    p.adapter_kind = AdapterKind::Claude;
    let mut plan = LaunchPlan {
        profile_id: "p".into(),
        spec: p.spec.clone(),
        digest: p.digest,
        cwd: cwd.clone(),
        args: vec!["--model=x".into()],
        env: vec![("CLAUDE_CONFIG_DIR".into(), t.path().into_os_string())],
        mcp_env: None,
        cwd_identity: None,
        rows: 24,
        cols: 80,
    };
    let mcp: Vec<String> = mcp_cred::lane_browser_args(mcp_cred::LaneCli::Claude)
        .into_iter()
        .chain(mcp_cred::lane_mcp_args(
            mcp_cred::LaneCli::Claude,
            "http://127.0.0.1:47100/mcp",
        ))
        .collect();
    let remembered = reply::Remembered {
        id: id.to_owned(),
        log: None,
    };
    let (session, _) = with_bridge_args(&mut plan, &p, &mcp, Some(&remembered), "room");
    assert!(session.resumed, "{:?}", plan.args);
    assert_eq!(plan.args[0], "--no-chrome", "{:?}", plan.args);
    assert!(plan.args[1].starts_with("--mcp-config="), "{:?}", plan.args);
    assert_eq!(plan.args[2], format!("--resume={id}"), "{:?}", plan.args);
    assert_eq!(plan.args[3], "--model=x", "{:?}", plan.args);
    assert_eq!(
        plan.args.iter().filter(|a| *a == "--no-chrome").count(),
        1
    );
}
