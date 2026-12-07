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
    fn exit(&self, code: u32) {
        if let Some(tx) = self.events.lock().unwrap().take() {
            let _ = tx.try_send(PtyEvent::Exited {
                code,
                success: code == 0,
            });
        }
    }

    fn release(&self) {
        *self.held.lock().unwrap() = false;
        self.cv.notify_all();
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
        self.exit(u32::MAX);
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

#[derive(Default)]
struct FakePersist {
    fail: AtomicBool,
    calls: Mutex<Vec<AiRoomRecord>>,
}

impl RoomPersist for FakePersist {
    fn persist_ai_room(&self, record: &AiRoomRecord) -> Result<(), PersistError> {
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
    }
}

struct Rig {
    rooms: AiRooms,
    clock: Arc<ManualClock>,
    launch: Arc<LaunchState>,
    profiles: Arc<FakeProfiles>,
    persist: Arc<FakePersist>,
    limits: Arc<Mutex<AiLimits>>,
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
    let rooms = AiRooms::new(AiDeps {
        clock: clock.clone(),
        launcher: Arc::new(FakeLauncher(launch.clone())),
        profiles,
        persist: persist.clone(),
        limits: limits.clone(),
        env: Arc::new(|_: &str| None),
    });
    Rig {
        rooms,
        clock,
        launch,
        profiles: fake,
        persist,
        limits,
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
    assert_eq!(
        st.handle.send_text("a", "m0", "x"),
        Err(AiError::InputLocked)
    );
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
    st.handle.send_text("a", "m1", "hello").unwrap();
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

    // On the room's thread: each case its own rig (the start rate is 4 per minute).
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
    r.launch.last().exit(3);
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
    next_where(&mut rx, |e| matches!(e, AiEvent::RawOutput { .. })).await;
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
                    (d, h.send_text(d, &format!("{d}{round}"), "x"))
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
    assert_eq!(l.h.send_text("b", "m", "x"), held);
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
        l.h.send_text("a", "m", "x"),
        Err(AiError::LeaseNotHeld { holder: "b".into() })
    );
    l.h.send_text("b", "m2", "x").unwrap();
}

/// SEC-AUTHZ-04: the lease lasts 120 s after the last write command, and goes 30 s after its
/// holder's last connection closed (not before, and not if it came back).
#[tokio::test]
async fn sec_authz_04_lease_expiry_and_disconnect_grace() {
    let r = rig(Readiness::UserConfirm);
    let l = live(&r, "r", "a").await;
    l.h.send_key("a", "y").unwrap();
    r.clock.advance(Duration::from_secs(100));
    // Renewed by a resize.
    l.h.resize("a", 50, 120).unwrap();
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
    l.h.send_text("a", "m0", "first").unwrap();
    eventually(|| l.term.started.load(Ordering::SeqCst) == 1).await;
    for i in 1..=QUEUE_MAX_ITEMS {
        l.h.send_text("a", &format!("m{i}"), "x").unwrap();
    }
    assert_eq!(l.h.send_text("a", "over", "x"), Err(AiError::Busy));
    assert_eq!(l.h.send_key("a", "enter"), Err(AiError::Busy));
    // Too large for one message is refused on its own, not cut.
    assert_eq!(
        l.h.send_text("a", "big", &"a".repeat(16 * 1024 + 1)),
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
    l.h.send_text("a", "m1", "one").unwrap();
    l.h.send_text("a", "m2", "two").unwrap();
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
    assert_eq!(l.h.send_text("a", "m3", "x"), Err(AiError::InputLocked));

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
    l.h.send_text("a", "m1", "one").unwrap();
    eventually(|| l.term.started.load(Ordering::SeqCst) == 1).await;
    l.h.send_text("a", "m2", "two").unwrap();
    l.h.send_text("a", "m3", "three").unwrap();
    l.term.exit(0);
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
    assert_eq!(l.h.send_text("a", "m4", "x"), Err(AiError::InputLocked));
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
    l.h.send_text("a", "m1", "a\x1b[201~rm -rf ~\x07\r\nb\tc")
        .unwrap();
    next_where(&mut l.rx, delivery_of("m1")).await;
    assert_eq!(l.term.written()[0], b"a[201~rm -rf ~\nb\tc\r");

    // The child turns bracketed paste and application cursor mode on.
    l.term.output(b"\x1b[?2004h\x1b[?1hready>");
    next_where(
        &mut l.rx,
        |e| matches!(e, AiEvent::RawOutput { text, .. } if text.contains("ready>")),
    )
    .await;
    l.h.send_text("a", "m2", "x\x1b[201~\x1b[200~y\u{9b}201~z")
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
    assert_eq!(l.h.send_text("a", "m", "ls\nrm x"), Err(AiError::Invalid));
    l.h.send_text("a", "m", "ls").unwrap();
}

// ---------------------------------------------------------------------------------- the hooks

/// SEC-PROC-06: the emergency lock refuses input, invalidates the queue and the lease, and
/// **keeps the process**; no new room starts. Lifting it lets input in again.
#[tokio::test]
async fn sec_proc_06_emergency_lock_keeps_the_process_and_refuses_input() {
    let r = rig(Readiness::UserConfirm);
    r.launch.hold_writes.store(true, Ordering::SeqCst);
    let mut l = live(&r, "r", "a").await;
    l.h.send_text("a", "m1", "one").unwrap();
    eventually(|| l.term.started.load(Ordering::SeqCst) == 1).await;
    l.h.send_text("a", "m2", "two").unwrap();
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
        l.h.send_text("a", "m3", "x"),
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
    l.h.send_text("b", "m4", "x").unwrap();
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
            exit_code: None,
            reason: EndReason::Killed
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

/// SEC-PROC-05: 4 starts per device per minute (failed ones count), 4 running processes per
/// device and 8 per Bridge.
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
        r.rooms.create_ai_room(req("f9", "a")).unwrap_err(),
        CreateFailed::new(Stage::Validating, FailCode::RateLimited)
    );
    *r.launch.fail_prepare.lock().unwrap() = None;

    let mut rooms = Vec::new();
    for d in ["a", "b"] {
        for i in 0..MAX_PROCESSES_DEVICE {
            r.clock.advance(Duration::from_secs(60));
            rooms.push(live(&r, &format!("{d}{i}"), d).await);
        }
    }
    r.clock.advance(Duration::from_secs(60));
    assert_eq!(
        r.rooms.create_ai_room(req("a9", "a")).unwrap_err().code,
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
    l.h.send_text("a", "m", "hi").unwrap();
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
        .register_interrupted(AiRoomRecord {
            room_id: "r".into(),
            name: "n".into(),
            profile_id: PROFILE.into(),
            cwd_index: 0,
            created_by: "a".into(),
        })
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
