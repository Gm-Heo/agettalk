//! Worker tests with a fake [`AdminPort`] (design sections 2, 4 and 10).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use admin_view::actions::Link;
use admin_view::app::LockResultView;
use admin_view::convert::{AbandonOutcome, ChangeOutcome, ForceOutcome, LockOutcome};
use admin_view::intent::ChangeIntent;
use bridge_admin::proto::{
    AbandonConfirmation, Action, AttemptProblem, Command, ForceConfirmation, FrozenPersistence,
    InstanceId, Lifecycle, LockAppliedFrame, LockEpoch, OperationHandle, OperationStatus,
    ReadResult, RequestId, SafeU64, StateLog,
};
use bridge_admin::transport::{
    ConnectError, LastAttempt, LockNowResult, NotSentReason, OpenError, RequestError, StopResult,
    Unconfirmed,
};

use super::control::{self, ActionId, ChangeReport, ControlCmd, ControlEvent, WorkerRefusal};
use super::port::{AdminPort, ReadReply, SessionPort};
use super::{ConnCounter, Event, EventSink, Workers};
use crate::model::{Dispatch, Model};
use crate::test_support::{inst, ok_snapshot, uuid};

/// How long a test waits for a worker on a real thread.
const WAIT: Duration = Duration::from_secs(5);

/// What every call to the fake did. Changes, forced shutdowns, stops and locks are the
/// counts that must stay 0 while nobody clicks.
#[derive(Debug, Default)]
struct Counts {
    opens: AtomicUsize,
    snapshots: AtomicUsize,
    changes: AtomicUsize,
    forces: AtomicUsize,
    stops: AtomicUsize,
    locks: AtomicUsize,
    /// Changes that the fake had already been sent once: must stay 0.
    resends: AtomicUsize,
}

impl Counts {
    fn get(c: &AtomicUsize) -> usize {
        c.load(Ordering::SeqCst)
    }

    fn bump(c: &AtomicUsize) -> usize {
        c.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Everything that could change something in the daemon.
    fn sent_changes(&self) -> usize {
        Self::get(&self.changes)
            + Self::get(&self.forces)
            + Self::get(&self.stops)
            + Self::get(&self.resends)
    }
}

enum ReadStep {
    Answer {
        seq: u64,
    },
    /// No answer to this read; the session stays open.
    NoAnswer,
    /// The reply is unconfirmed: the session closes.
    Close,
    /// Blocks the worker's thread until the gate opens (or [`WAIT`] passes).
    Block,
}

type OpenPlan = Box<dyn Fn(usize) -> Result<u64, OpenError> + Send + Sync>;
type ReadPlan = Box<dyn Fn(usize) -> ReadStep + Send + Sync>;
type Clock = Box<dyn Fn() -> Instant + Send + Sync>;

struct Shared {
    counts: Counts,
    open_plan: OpenPlan,
    read_plan: ReadPlan,
    clock: Clock,
    /// `Block` reads say that they have started, then wait for the gate.
    read_entered: Mutex<Option<mpsc::Sender<()>>>,
    read_gate: Mutex<Option<mpsc::Receiver<()>>>,
    /// If set, each `lock_now` waits for one message.
    lock_gate: Mutex<Option<mpsc::Receiver<()>>>,
    /// This many of the next `lock_now` calls panic.
    lock_panics: AtomicUsize,
    /// Every change command sent, to catch one sent twice.
    sent: Mutex<Vec<String>>,
}

#[derive(Clone)]
struct FakePort(Arc<Shared>);

struct FakeSession {
    shared: Arc<Shared>,
    instance: InstanceId,
    open: bool,
}

impl FakePort {
    fn new(open_plan: OpenPlan, read_plan: ReadPlan, clock: Clock) -> Self {
        FakePort(Arc::new(Shared {
            counts: Counts::default(),
            open_plan,
            read_plan,
            clock,
            read_entered: Mutex::new(None),
            read_gate: Mutex::new(None),
            lock_gate: Mutex::new(None),
            lock_panics: AtomicUsize::new(0),
            sent: Mutex::new(Vec::new()),
        }))
    }

    fn counts(&self) -> &Counts {
        &self.0.counts
    }
}

fn unconfirmed() -> RequestError {
    RequestError::Unconfirmed(Unconfirmed::TimedOut)
}

impl AdminPort for FakePort {
    type Session = FakeSession;

    async fn open(&self, _log: &StateLog) -> Result<FakeSession, OpenError> {
        let n = Counts::bump(&self.0.counts.opens);
        let instance = (self.0.open_plan)(n)?;
        Ok(FakeSession {
            shared: Arc::clone(&self.0),
            instance: inst(instance),
            open: true,
        })
    }

    async fn lock_now(&self) -> LockNowResult {
        Counts::bump(&self.0.counts.locks);
        let panics = &self.0.lock_panics;
        // Only the safety worker calls it, one call at a time.
        if panics.load(Ordering::SeqCst) > 0 {
            panics.fetch_sub(1, Ordering::SeqCst);
            panic!("test: lock_now panics");
        }
        let gate = self.0.lock_gate.lock().expect("lock gate");
        if let Some(gate) = gate.as_ref() {
            let _ = gate.recv_timeout(WAIT);
        }
        LockNowResult::Unconfirmed(Unconfirmed::TimedOut)
    }

    async fn stop_gracefully(&self, _instance: InstanceId) -> StopResult {
        Counts::bump(&self.0.counts.stops);
        StopResult::Unconfirmed(Unconfirmed::TimedOut)
    }
}

impl SessionPort for FakeSession {
    fn instance_id(&self) -> InstanceId {
        self.instance
    }

    fn is_open(&self) -> bool {
        self.open
    }

    async fn read(&mut self, cmd: Command) -> Result<ReadReply, RequestError> {
        if !matches!(cmd, Command::Snapshot(_)) {
            return Err(RequestError::NotSent(NotSentReason::WrongCall));
        }
        let n = Counts::bump(&self.shared.counts.snapshots);
        let seq = match (self.shared.read_plan)(n) {
            ReadStep::Answer { seq } => seq,
            ReadStep::NoAnswer => {
                return Ok(ReadReply {
                    instance_id: self.instance,
                    seq: n as u64,
                    read_at: (self.shared.clock)(),
                    result: ReadResult::NoAnswer(AttemptProblem::WrongAnswer),
                    force_warning: None,
                    abandon_warning: None,
                });
            }
            ReadStep::Close => {
                self.open = false;
                return Err(unconfirmed());
            }
            ReadStep::Block => {
                if let Some(entered) = self.shared.read_entered.lock().expect("entered").take() {
                    let _ = entered.send(());
                }
                let gate = self.shared.read_gate.lock().expect("gate").take();
                if let Some(gate) = gate {
                    let _ = gate.recv_timeout(WAIT);
                }
                self.open = false;
                return Err(unconfirmed());
            }
        };
        Ok(ReadReply {
            instance_id: self.instance,
            seq,
            read_at: (self.shared.clock)(),
            result: ReadResult::Answered(ok_snapshot(Lifecycle::Running, false)),
            force_warning: None,
            abandon_warning: None,
        })
    }

    /// Counts every transmission. A command it was already sent counts as a resend, which no
    /// test allows: each test sends distinct commands.
    async fn change(&mut self, cmd: Command, _action: &mut Action) -> ChangeOutcome {
        Counts::bump(&self.shared.counts.changes);
        let key = format!("{cmd:?}");
        let mut sent = self.shared.sent.lock().expect("sent");
        if sent.contains(&key) {
            Counts::bump(&self.shared.counts.resends);
        }
        sent.push(key);
        ChangeOutcome::Unconfirmed(LastAttempt::NoReply(Unconfirmed::TimedOut))
    }

    async fn operation(
        &mut self,
        _operation: OperationHandle,
    ) -> Result<OperationStatus, RequestError> {
        Ok(OperationStatus::Unknown)
    }

    async fn force(
        &mut self,
        _confirmation: ForceConfirmation,
        _log: &StateLog,
        _action: &mut Action,
    ) -> ForceOutcome {
        Counts::bump(&self.shared.counts.forces);
        ForceOutcome::NotSent(NotSentReason::DeadlinePassed)
    }

    async fn abandon(
        &mut self,
        _confirmation: AbandonConfirmation,
        _log: &StateLog,
        _action: &mut Action,
    ) -> AbandonOutcome {
        Counts::bump(&self.shared.counts.forces);
        AbandonOutcome::NotSent(NotSentReason::DeadlinePassed)
    }
}

/// Records what the view-model dispatched, and forwards it like the real workers would.
struct Recorder {
    control: tokio::sync::mpsc::UnboundedSender<ControlCmd>,
    changes: AtomicUsize,
    locks: AtomicUsize,
}

impl Dispatch for Recorder {
    fn press_lock(&self) {
        self.locks.fetch_add(1, Ordering::SeqCst);
    }

    fn send(&self, cmd: ControlCmd) {
        if matches!(cmd, ControlCmd::Change { .. }) {
            self.changes.fetch_add(1, Ordering::SeqCst);
        }
        let _ = self.control.send(cmd);
    }
}

/// Ten minutes of polling with everything that can happen without a click: disconnects,
/// unanswered and stale replies, a refused Hello, a version mismatch, a new daemon run, a
/// minimised window, and the view-model's own timers. **Not one change may be sent.**
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn polling_never_sends_a_change() {
    let std_base = Instant::now();
    let tokio_base = tokio::time::Instant::now();
    let sim_now = move || std_base + (tokio::time::Instant::now() - tokio_base);
    let port = FakePort::new(
        Box::new(|n| match n {
            1 => Ok(1),
            2 => Err(OpenError::NotSent(NotSentReason::Connect(
                ConnectError::Unreachable(2),
            ))),
            3 => Err(OpenError::NoReply(Unconfirmed::NoReply)),
            // A new daemon run from here on.
            _ => Ok(2),
        }),
        Box::new(|n| match n {
            n if n % 97 == 0 => ReadStep::Close,
            n if n % 7 == 0 => ReadStep::NoAnswer,
            // Old replies: the view-model must drop them.
            n if n % 13 == 0 => ReadStep::Answer { seq: 1 },
            n => ReadStep::Answer { seq: n as u64 },
        }),
        Box::new(sim_now),
    );
    let log = StateLog::new();
    let (tx, events) = mpsc::channel();
    let (control_tx, control_rx) = tokio::sync::mpsc::unbounded_channel();
    let recorder = Recorder {
        control: control_tx,
        changes: AtomicUsize::new(0),
        locks: AtomicUsize::new(0),
    };
    let mut model = Model::new(log.clone());
    let worker = control::run(
        Arc::new(port.clone()),
        log,
        ConnCounter::default(),
        control_rx,
        EventSink::new(tx, Arc::new(|| {})),
    );
    let driver = async {
        let end = tokio::time::Instant::now() + Duration::from_secs(600);
        let mut frame = 0u64;
        while tokio::time::Instant::now() < end {
            tokio::time::sleep(Duration::from_millis(100)).await;
            frame += 1;
            let now = sim_now();
            for event in events.try_iter() {
                model.apply(event, now);
            }
            // Minimised for a while, as the app reports it.
            if frame == 1000 || frame == 2000 {
                let minimized = frame == 1000;
                model.vm.on_minimized(minimized, now);
                recorder.send(ControlCmd::Minimized(minimized));
            }
            model.tick(now, &recorder);
        }
    };
    tokio::select! {
        () = worker => panic!("the worker ended by itself"),
        () = driver => {}
    }
    let counts = port.counts();
    assert_eq!(
        counts.sent_changes(),
        0,
        "a change was sent without a click"
    );
    assert_eq!(
        Counts::get(&counts.locks),
        0,
        "a lock was sent without a click"
    );
    assert_eq!(recorder.changes.load(Ordering::SeqCst), 0);
    assert_eq!(recorder.locks.load(Ordering::SeqCst), 0);
    // It did poll, reconnect, and see the new daemon run.
    assert!(Counts::get(&counts.snapshots) > 300, "too few polls");
    assert!(Counts::get(&counts.opens) >= 4, "no reconnect");
    assert!(model.dropped > 0, "no old reply was dropped");
    assert_eq!(model.vm.last_state().map(|l| l.instance_id), Some(inst(2)));
}

/// Waits for the first event that `pick` accepts.
fn wait_for<T>(workers: &Workers, mut pick: impl FnMut(Event) -> Option<T>) -> Option<T> {
    let end = Instant::now() + WAIT;
    while Instant::now() < end {
        for event in workers.drain() {
            if let Some(found) = pick(event) {
                return Some(found);
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    None
}

/// The control worker is stuck in a read (a hung session). The lock, pressed the way the UI
/// presses it, must still be sent and answered.
#[test]
fn a_lock_reaches_the_safety_worker_while_the_control_worker_is_blocked() {
    let port = FakePort::new(
        Box::new(|_| Ok(1)),
        Box::new(|_| ReadStep::Block),
        Box::new(Instant::now),
    );
    let (entered_tx, entered_rx) = mpsc::channel();
    let (gate_tx, gate_rx) = mpsc::channel();
    *port.0.read_entered.lock().unwrap() = Some(entered_tx);
    *port.0.read_gate.lock().unwrap() = Some(gate_rx);

    let log = StateLog::new();
    let workers =
        Workers::start(Arc::new(port.clone()), log.clone(), Arc::new(|| {})).expect("start");
    let mut model = Model::new(log);
    entered_rx
        .recv_timeout(WAIT)
        .expect("the control worker never started its read");

    model.press_lock(Instant::now(), &workers);
    let result = wait_for(&workers, |event| match event {
        Event::Lock(result) => Some(result),
        Event::Control(_) => None,
    });
    let _ = gate_tx.send(());
    let result = result.expect("no lock result while the control worker was blocked");
    model.apply(Event::Lock(result), Instant::now());
    assert_eq!(Counts::get(&port.counts().locks), 1);
    assert!(matches!(
        model.vm.lock_result(Instant::now()),
        LockResultView::Outcome(LockOutcome::NotConfirmed(_))
    ));
}

/// Presses while a lock is on its way merge into one more lock, not one each.
#[test]
fn presses_merge_into_one_slot() {
    let port = FakePort::new(
        Box::new(|_| {
            Err(OpenError::NotSent(NotSentReason::Connect(
                ConnectError::Unreachable(2),
            )))
        }),
        Box::new(|_| ReadStep::NoAnswer),
        Box::new(Instant::now),
    );
    let (lock_tx, lock_rx) = mpsc::channel();
    *port.0.lock_gate.lock().unwrap() = Some(lock_rx);
    let workers =
        Workers::start(Arc::new(port.clone()), StateLog::new(), Arc::new(|| {})).expect("start");
    workers.press_lock();
    // Wait until the first lock is on its way, then press five more times.
    let end = Instant::now() + WAIT;
    while Counts::get(&port.counts().locks) == 0 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(5));
    }
    for _ in 0..5 {
        workers.press_lock();
    }
    let _ = lock_tx.send(());
    let _ = lock_tx.send(());
    let mut results = 0;
    let end = Instant::now() + WAIT;
    while results < 2 && Instant::now() < end {
        results += workers
            .drain()
            .into_iter()
            .filter(|e| matches!(e, Event::Lock(_)))
            .count();
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(results, 2);
    assert_eq!(Counts::get(&port.counts().locks), 2, "presses didn't merge");
}

/// Stale replies (old connection, old `seq`, another daemon run on the same connection) are
/// dropped, and a lock confirmed by an old daemon run says so.
#[test]
fn stale_and_old_instance_replies_are_dropped() {
    use crate::test_support::{full, last};
    let now = Instant::now();
    let mut model = Model::new(StateLog::new());
    let state = |instance, conn_no, seq| {
        Event::Control(ControlEvent::State {
            state: last(full(Lifecycle::Running, false), instance, conn_no, seq, now),
            force_warning: None,
            abandon_warning: None,
        })
    };
    model.apply(
        Event::Control(ControlEvent::Link(Link::Connected {
            instance_id: inst(1),
            conn_no: 2,
        })),
        now,
    );
    model.apply(state(1, 2, 5), now);
    assert_eq!(model.dropped, 0);
    model.apply(state(1, 2, 5), now); // same seq
    model.apply(state(1, 2, 4), now); // older seq
    model.apply(state(1, 1, 9), now); // older connection
    model.apply(state(9, 2, 9), now); // another daemon run on the same connection
    assert_eq!(model.dropped, 4);
    let shown = model.vm.last_state().expect("a state");
    assert_eq!((shown.instance_id, shown.seq), (inst(1), 5));

    // A lock confirmed by the daemon run before this one.
    let frame = LockAppliedFrame {
        request_id: RequestId::parse(&uuid(0xabc)).unwrap(),
        instance_id: inst(7),
        seq: SafeU64::new(3).unwrap(),
        lock_epoch: LockEpoch::from_daemon(4),
        connections_cut: 0,
        persistence: FrozenPersistence::Pending,
    };
    model.apply(Event::Lock(LockNowResult::Confirmed(frame)), now);
    let view = model.vm.lock_result(now);
    assert!(matches!(
        view,
        LockResultView::Outcome(LockOutcome::ConfirmedOtherRun { .. })
    ));
    let LockResultView::Outcome(outcome) = view else {
        unreachable!()
    };
    assert!(admin_view::text::lock_outcome(&outcome).contains("이전 Bridge에서 확인됨"));
}

/// Waits until `cond` holds, [`WAIT`] at most.
fn wait_until(mut cond: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + WAIT;
    while Instant::now() < end {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    cond()
}

fn unreachable_port() -> FakePort {
    FakePort::new(
        Box::new(|_| {
            Err(OpenError::NotSent(NotSentReason::Connect(
                ConnectError::Unreachable(2),
            )))
        }),
        Box::new(|_| ReadStep::NoAnswer),
        Box::new(Instant::now),
    )
}

fn next_lock(workers: &Workers) -> LockNowResult {
    wait_for(workers, |event| match event {
        Event::Lock(result) => Some(result),
        Event::Control(_) => None,
    })
    .expect("no lock result")
}

/// A panic inside one `lock_now` is reported as unconfirmed, and the worker goes on: the next
/// press is sent.
#[test]
fn a_panic_in_a_lock_is_unconfirmed_and_the_next_press_is_sent() {
    let port = unreachable_port();
    port.0.lock_panics.store(1, Ordering::SeqCst);
    let workers =
        Workers::start(Arc::new(port.clone()), StateLog::new(), Arc::new(|| {})).expect("start");
    workers.press_lock();
    assert!(matches!(next_lock(&workers), LockNowResult::Unconfirmed(_)));
    assert!(workers.safety.is_alive(), "the panic ended the worker");
    workers.press_lock();
    assert!(matches!(next_lock(&workers), LockNowResult::Unconfirmed(_)));
    assert_eq!(Counts::get(&port.counts().locks), 2);
}

/// If the safety thread dies anyway (here: in the wake-up after a result), the next press
/// starts a new one, and that press is sent.
#[test]
fn a_dead_safety_thread_is_restarted_by_the_next_press() {
    use std::sync::atomic::AtomicBool;

    let port = unreachable_port();
    let fired = Arc::new(AtomicBool::new(false));
    let once = Arc::clone(&fired);
    let wake: super::Wake = Arc::new(move || {
        if std::thread::current().name() == Some("agettalk-safety")
            && !once.swap(true, Ordering::SeqCst)
        {
            panic!("test: the safety thread dies");
        }
    });
    let workers = Workers::start(Arc::new(port.clone()), StateLog::new(), wake).expect("start");
    workers.press_lock();
    let _ = next_lock(&workers);
    assert!(
        wait_until(|| !workers.safety.is_alive()),
        "the thread didn't die"
    );
    workers.press_lock();
    let _ = next_lock(&workers);
    assert_eq!(Counts::get(&port.counts().locks), 2, "the press was lost");
    assert!(fired.load(Ordering::SeqCst));
}

/// A press that is still waiting when the window closes gets one last attempt, and closing
/// waits for it.
#[test]
fn a_press_waiting_at_close_is_still_attempted() {
    let port = unreachable_port();
    let (lock_tx, lock_rx) = mpsc::channel();
    *port.0.lock_gate.lock().unwrap() = Some(lock_rx);
    let workers =
        Workers::start(Arc::new(port.clone()), StateLog::new(), Arc::new(|| {})).expect("start");
    workers.press_lock();
    assert!(wait_until(|| Counts::get(&port.counts().locks) == 1));
    // A second press while the first is on its way, then the window closes.
    workers.press_lock();
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        let _ = lock_tx.send(());
        let _ = lock_tx.send(());
    });
    let closing = Instant::now();
    drop(workers);
    release.join().expect("release");
    assert_eq!(
        Counts::get(&port.counts().locks),
        2,
        "the waiting press was lost on close"
    );
    assert!(closing.elapsed() < super::safety::CLOSE_WAIT + Duration::from_secs(1));
}

/// The control worker alone, on paused time: `script` is `(ms, command)`, sent in order.
async fn run_control(port: &FakePort, script: Vec<(u64, ControlCmd)>, total_ms: u64) -> Vec<Event> {
    let (tx, events) = mpsc::channel();
    let (control_tx, control_rx) = tokio::sync::mpsc::unbounded_channel();
    let worker = control::run(
        Arc::new(port.clone()),
        StateLog::new(),
        ConnCounter::default(),
        control_rx,
        EventSink::new(tx, Arc::new(|| {})),
    );
    let driver = async {
        let start = tokio::time::Instant::now();
        for (at, cmd) in script {
            tokio::time::sleep_until(start + Duration::from_millis(at)).await;
            let _ = control_tx.send(cmd);
        }
        tokio::time::sleep_until(start + Duration::from_millis(total_ms)).await;
    };
    tokio::select! {
        () = worker => panic!("the worker ended by itself"),
        () = driver => {}
    }
    events.try_iter().collect()
}

fn reports(events: Vec<Event>) -> Vec<(ActionId, ChangeReport)> {
    events
        .into_iter()
        .filter_map(|e| match e {
            Event::Control(ControlEvent::Change { id, report }) => Some((id, report)),
            Event::Control(_) | Event::Lock(_) => None,
        })
        .collect()
}

fn unlock(instance: u64, epoch: u64) -> ChangeIntent {
    ChangeIntent::Unlock {
        instance_id: inst(instance),
        expected_epoch: LockEpoch::from_daemon(epoch),
    }
}

/// With a version mismatch there is no session: the owner's graceful shutdown goes through
/// `stop_gracefully`, once, and only for the run that the mismatch named.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn version_mismatch_stops_gracefully_once() {
    use bridge_admin::proto::{HelloMismatch, ProtocolVersion, SupportedVersions, Version};

    let port = FakePort::new(
        Box::new(|_| {
            Err(OpenError::Mismatch(HelloMismatch {
                supported: SupportedVersions::new(vec![ProtocolVersion::V1]).unwrap(),
                daemon_version: Version::new("9.9.9").unwrap(),
                instance_id: inst(1),
            }))
        }),
        Box::new(|_| ReadStep::NoAnswer),
        Box::new(Instant::now),
    );
    let shutdown = |id, instance| ControlCmd::Change {
        id: ActionId(id),
        intent: ChangeIntent::Shutdown {
            instance_id: inst(instance),
        },
    };
    let events = run_control(
        &port,
        vec![(1_000, shutdown(1, 1)), (2_000, shutdown(2, 9))],
        20_000,
    )
    .await;
    let reports = reports(events);
    assert_eq!(reports.len(), 2);
    assert!(matches!(
        &reports[0],
        (ActionId(1), ChangeReport::Stop(StopResult::Unconfirmed(_)))
    ));
    assert!(matches!(
        &reports[1],
        (ActionId(2), ChangeReport::NotSent(WorkerRefusal::NoSession))
    ));
    let counts = port.counts();
    assert_eq!(Counts::get(&counts.stops), 1, "stopped again by itself");
    assert_eq!(Counts::get(&counts.changes), 0);
}

/// A change for another daemon run than the session's is not sent.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_change_for_another_run_is_not_sent() {
    let port = FakePort::new(
        Box::new(|_| Ok(1)),
        Box::new(|n| ReadStep::Answer { seq: n as u64 }),
        Box::new(Instant::now),
    );
    let cmd = ControlCmd::Change {
        id: ActionId(1),
        intent: unlock(2, 3),
    };
    let reports = reports(run_control(&port, vec![(1_000, cmd)], 5_000).await);
    assert!(matches!(
        reports.as_slice(),
        [(ActionId(1), ChangeReport::NotSent(WorkerRefusal::OtherRun))]
    ));
    assert_eq!(port.counts().sent_changes(), 0);
}

/// An unconfirmed change is sent once. Polls, closed sessions, reconnects and a new daemon
/// run follow; nothing is sent again.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn an_unconfirmed_change_is_never_sent_again() {
    let port = FakePort::new(
        Box::new(|n| Ok(if n < 3 { 1 } else { 2 })),
        Box::new(|n| match n {
            n if n % 11 == 0 => ReadStep::Close,
            n => ReadStep::Answer { seq: n as u64 },
        }),
        Box::new(Instant::now),
    );
    let cmd = ControlCmd::Change {
        id: ActionId(1),
        intent: unlock(1, 3),
    };
    let reports = reports(run_control(&port, vec![(1_000, cmd)], 120_000).await);
    assert!(matches!(
        reports.as_slice(),
        [(
            ActionId(1),
            ChangeReport::Change(ChangeOutcome::Unconfirmed(_), _)
        )]
    ));
    let counts = port.counts();
    assert!(Counts::get(&counts.opens) >= 3, "no reconnect happened");
    assert_eq!(Counts::get(&counts.changes), 1, "sent again");
    assert_eq!(Counts::get(&counts.resends), 0, "sent again");
}

/// An unconfirmed result is never lost when a newer action of its kind follows, and a late
/// result of a replaced action still arrives and is kept. A final result that has been drawn
/// may go.
#[test]
fn an_unconfirmed_result_survives_a_newer_action_of_its_kind() {
    use bridge_admin::proto::ActionState;

    use crate::model::ActionKind;
    use crate::test_support::Sent;

    let sent = Sent::default();
    let now = Instant::now();
    let mut model = Model::new(StateLog::new());
    let change = |model: &mut Model, epoch| {
        model
            .dispatch(admin_view::intent::Intent::Change(unlock(1, epoch)), &sent)
            .expect("an action id")
    };
    let report = |id, unconfirmed: bool| {
        let report = if unconfirmed {
            ChangeReport::Change(
                ChangeOutcome::Unconfirmed(LastAttempt::NoReply(Unconfirmed::TimedOut)),
                ActionState::Unconfirmed,
            )
        } else {
            ChangeReport::NotSent(WorkerRefusal::NoSession)
        };
        Event::Control(ControlEvent::Change { id, report })
    };
    let ids = |model: &Model| {
        let mut ids: Vec<ActionId> = model.earlier(ActionKind::Unlock).map(|r| r.id).collect();
        ids.reverse();
        ids.extend(model.action(ActionKind::Unlock).map(|r| r.id));
        ids
    };

    // A: unconfirmed, drawn. B follows: A stays.
    let a = change(&mut model, 1);
    model.apply(report(a, true), now);
    model.results_drawn(&[ActionKind::Unlock]);
    let b = change(&mut model, 2);
    assert_eq!(
        ids(&model),
        vec![a, b],
        "the unconfirmed result was dropped"
    );

    // C follows B before B has a result; B's result comes late and is kept with it.
    let c = change(&mut model, 3);
    assert_eq!(ids(&model), vec![a, b, c]);
    model.apply(report(b, true), now);
    let late = model.earlier(ActionKind::Unlock).find(|r| r.id == b);
    assert!(
        late.is_some_and(|r| r.report.is_some()),
        "B's late result was dropped"
    );

    // C: a final result, drawn. D follows: C may go, A and B never.
    model.apply(report(c, false), now);
    model.results_drawn(&[ActionKind::Unlock]);
    let d = change(&mut model, 4);
    assert_eq!(ids(&model), vec![a, b, d]);

    // D: final but not drawn yet when E follows: D stays until drawn.
    model.apply(report(d, false), now);
    let e = change(&mut model, 5);
    assert_eq!(ids(&model), vec![a, b, d, e]);
    assert_eq!(sent.changes(), 5);
}

/// A `devicesList` reply from another daemon run than the shown state's is dropped.
#[test]
fn a_devices_reply_from_another_run_is_dropped() {
    use bridge_admin::proto::{DEVICES_PAGE_MAX, DeviceInput, DevicesPage, OkResult, PageLimit};

    use crate::test_support::{Sent, full, last};
    use crate::worker::control::ReadKind;

    let now = Instant::now();
    let sent = Sent::default();
    let mut model = Model::new(StateLog::new());
    model.apply(
        Event::Control(ControlEvent::State {
            state: last(full(Lifecycle::Running, false), 1, 1, 1, now),
            force_warning: None,
            abandon_warning: None,
        }),
        now,
    );
    let id = uuid(0xde01);
    let page = |instance| {
        let records = [DeviceInput {
            device_id: &id,
            name: "Pixel",
            platform: "android",
            serial: "0a",
            device_spki_fingerprint: None,
            registered_at: 0,
            expires_at: 0,
            revoked: None,
            permissions: vec!["room.read"],
            connection_count: 0,
            last_seen: None,
        }];
        let limit = PageLimit::<DEVICES_PAGE_MAX>::new(50).unwrap();
        Event::Control(ControlEvent::Read {
            kind: ReadKind::Devices,
            conn_no: 1,
            result: Ok(ReadReply {
                instance_id: inst(instance),
                seq: 2,
                read_at: now,
                result: ReadResult::Answered(OkResult::Devices(DevicesPage::build(
                    1, records, None, limit,
                ))),
                force_warning: None,
                abandon_warning: None,
            }),
        })
    };
    model.reads(true, false, now, &sent);
    model.apply(page(2), now);
    assert!(
        model.devices.items.is_empty(),
        "another run's devices shown"
    );
    assert_eq!(model.devices.revision, None);
    model.reads(true, false, now, &sent);
    model.apply(page(1), now);
    assert_eq!(model.devices.items.len(), 1);
    assert_eq!(model.devices.instance, Some(inst(1)));
}

/// After the owner's stop, only a Hello that found no admin endpoint at all counts as the
/// process being gone: no pipe (Windows error 2), no socket (ENOENT = 2), nothing listening
/// (ECONNREFUSED). Code 0, busy, a deadline, an untrusted server, a refusal or no reply never do.
#[test]
fn only_a_missing_admin_endpoint_counts_as_gone() {
    use bridge_admin::proto::RefusedCode;
    use bridge_admin::transport::UntrustedReason;

    let unreachable =
        |code: u32| OpenError::NotSent(NotSentReason::Connect(ConnectError::Unreachable(code)));
    assert!(control::endpoint_absent(&unreachable(2)));
    #[cfg(target_os = "linux")]
    assert!(control::endpoint_absent(&unreachable(111)));
    #[cfg(target_os = "macos")]
    assert!(control::endpoint_absent(&unreachable(61)));
    // Windows: ERROR_ACCESS_DENIED, ERROR_PIPE_BUSY; and the target that couldn't be built.
    for code in [0, 5, 231] {
        assert!(!control::endpoint_absent(&unreachable(code)), "{code}");
    }
    for e in [
        OpenError::NotSent(NotSentReason::Connect(ConnectError::Busy)),
        OpenError::NotSent(NotSentReason::Connect(ConnectError::DeadlinePassed)),
        OpenError::NotSent(NotSentReason::Connect(ConnectError::UntrustedServer(
            UntrustedReason::WrongOwner,
        ))),
        OpenError::NotSent(NotSentReason::DeadlinePassed),
        OpenError::Refused(RefusedCode::Internal),
        OpenError::NoReply(Unconfirmed::NoReply),
    ] {
        assert!(!control::endpoint_absent(&e), "{e:?}");
    }
}

/// The model hands the failed connects to the view-model: after the owner's stop, "종료 중"
/// until no endpoint was found twice in a row, then "꺼짐".
#[test]
fn failed_connects_after_the_owners_stop_end_in_stopped() {
    use admin_view::actions::ConnState;

    use crate::test_support::{full, last};
    let now = Instant::now();
    let mut model = Model::new(StateLog::new());
    model.apply(
        Event::Control(ControlEvent::Link(Link::Connected {
            instance_id: inst(1),
            conn_no: 1,
        })),
        now,
    );
    model.apply(
        Event::Control(ControlEvent::State {
            state: last(full(Lifecycle::Running, false), 1, 1, 1, now),
            force_warning: None,
            abandon_warning: None,
        }),
        now,
    );
    assert!(model.vm.shutdown(now).is_some());
    model.apply(Event::Control(ControlEvent::Link(Link::NotConnected)), now);
    let failed = |absent| {
        Event::Control(ControlEvent::ConnectFailed {
            endpoint_absent: absent,
        })
    };
    model.apply(failed(true), now);
    model.apply(failed(false), now);
    model.apply(failed(true), now);
    assert_eq!(model.vm.conn_state(now), ConnState::Stopping);
    model.apply(failed(true), now);
    assert_eq!(model.vm.conn_state(now), ConnState::Stopped);
}
