//! Cleanup, retries, health and the connect step, on real pipes. Windows calls are only blocked
//! or made to fail through [`Calls`] (and [`OpenPipe`]), which has no switch outside tests.
//! Each test has its own switches, because tests run in parallel.
//!
//! **A hook blocks a thread before the Windows call, so the kernel isn't in it.** These tests
//! show what our threads, queues and locks do while one of them doesn't go on. They are no
//! evidence about a call that is really stuck in the kernel, or about locks inside Windows
//! that several instances share.

use windows_sys::Win32::Foundation::ERROR_NOT_ENOUGH_QUOTA;
use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Threading::GetProcessHandleCount;

use super::ops::{accept_one, allocated, leaked, one_request_works, with_calls};
use super::threads::raw_pipe;
use super::*;
use crate::transport::{LOCK_NOW_TOTAL, LockNowResult, lock_now, stop_gracefully};

/// Blocks every thread that passes while it is closed (but not forever, if a test fails).
pub(super) struct Gate {
    closed: AtomicBool,
    entered: AtomicUsize,
}

/// Opens the gate when dropped, so a failed test doesn't leave a blocked thread behind.
pub(super) struct OpenOnDrop(&'static Gate);

impl Drop for OpenOnDrop {
    fn drop(&mut self) {
        self.0.open();
    }
}

impl Gate {
    pub(super) const fn new() -> Self {
        Gate {
            closed: AtomicBool::new(false),
            entered: AtomicUsize::new(0),
        }
    }

    pub(super) fn close(&'static self) -> OpenOnDrop {
        self.entered.store(0, Ordering::SeqCst);
        self.closed.store(true, Ordering::SeqCst);
        OpenOnDrop(self)
    }

    pub(super) fn open(&self) {
        self.closed.store(false, Ordering::SeqCst);
    }

    /// Threads that have arrived since it was closed.
    pub(super) fn entered(&self) -> usize {
        self.entered.load(Ordering::SeqCst)
    }

    pub(super) fn pass(&self) {
        if self.closed.load(Ordering::SeqCst) {
            self.entered.fetch_add(1, Ordering::SeqCst);
        }
        let end = std::time::Instant::now() + Duration::from_secs(25);
        while self.closed.load(Ordering::SeqCst) && std::time::Instant::now() < end {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

/// Far more than a call that never waits needs, and far less than any wait in the code (2 s).
pub(super) const AT_ONCE: Duration = Duration::from_millis(500);

/// Runs this, which must not wait for anything.
pub(super) fn at_once<T>(what: &str, f: impl FnOnce() -> T) -> T {
    let start = std::time::Instant::now();
    let value = f();
    let took = start.elapsed();
    assert!(took < AT_ONCE, "{what} took {took:?}");
    value
}

pub(super) fn count(listener: &AdminListener, phase: Phase) -> usize {
    in_phase(&listener.shared.workers, phase)
}

pub(super) fn in_phase(workers: &Workers, phase: Phase) -> usize {
    let desk = workers.desk();
    desk.phases.iter().filter(|p| **p == phase).count()
}

/// Every thread has ended.
pub(super) fn all_ended(monitor: &HealthMonitor) -> bool {
    monitor.io_pulse.is_dead() && monitor.workers.pulses.iter().all(|p| p.is_dead())
}

/// On one thread, anything that waits would hold up everything else. Then on a multi-thread
/// runtime, and there on a runtime thread too, not only on the test's own one.
pub(super) fn on_every_kind_of_runtime<F>(test: fn() -> F)
where
    F: Future<Output = ()> + Send + 'static,
{
    run(test());
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    run_on(runtime, async move { tokio::spawn(test()).await.unwrap() });
}

pub(super) fn target(name: &str) -> AdminTarget {
    AdminTarget {
        name: name.to_owned(),
        user: me(),
    }
}

/// As the admin server does it: one task accepts, and each connection has its own. It only
/// answers LockNow. It returns the listener after `clients` connections.
pub(super) async fn serve_locks(mut listener: AdminListener, clients: usize) -> AdminListener {
    let mut tasks = Vec::new();
    for _ in 0..clients {
        let pending = listener.accept().await.unwrap();
        tasks.push(tokio::spawn(async move {
            let request = pending.verify_after_first_read().await.unwrap();
            let reply = lock_reply(&request); // the lock would be applied here
            request.reply_as(server_run(), &reply).await.unwrap();
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    listener
}

// ---------------------------------------------------------------------------
// Cleanup is stuck
// ---------------------------------------------------------------------------

static DISCONNECT: Gate = Gate::new();
/// The thread and the pipe of each disconnect.
static DISCONNECTS: Mutex<Vec<(String, usize)>> = Mutex::new(Vec::new());

fn gated_disconnect(pipe: BorrowedHandle<'_>) -> Result<(), u32> {
    let thread = std::thread::current();
    let name = thread.name().unwrap_or("no name").to_owned();
    let raw = pipe.as_raw_handle().addr();
    DISCONNECTS.lock().unwrap().push((name, raw));
    DISCONNECT.pass();
    system_disconnect(pipe)
}

/// Several cleanups are stuck **at the same time**, more than the runtime has threads. None of
/// them waits for another one. Every drop and poll still returns at once, whichever thread runs
/// it. Other instances accept, verify and answer a real `lock_now`. The stuck instances aren't
/// used before their cleanup has finished, and all of them come back afterwards.
async fn lock_now_works_while_cleanups_are_stuck() {
    const STUCK: usize = 5;
    const LOCKS: usize = 4;
    DISCONNECTS.lock().unwrap().clear();
    let calls = Calls {
        disconnect: gated_disconnect,
        ..SYSTEM_CALLS
    };
    let (name, mut listener) = with_calls(calls);
    let mut held = Vec::new();
    for i in 0..STUCK {
        let (mut client, mut pending) = accept_one(&name, &mut listener).await;
        // Some have a read that has to be ended first, and one is checked already.
        if i % 2 == 0 {
            let read = pending
                .io
                .read(Direction::Request, ReadDeadline::Until(soon()));
            assert!(timeout(Duration::from_millis(20), read).await.is_err());
        }
        if i == 1 {
            client.write_all(&wire(b"checked")).unwrap();
            let (conn, _, _) = pending.verify_raw().await.unwrap();
            held.push((client, Box::new(conn) as Box<dyn std::any::Any + Send>));
        } else {
            held.push((client, Box::new(pending) as Box<dyn std::any::Any + Send>));
        }
    }

    let _open = DISCONNECT.close();
    let mut clients = Vec::new();
    let mut drops = Vec::new();
    for (client, conn) in held {
        clients.push(client);
        // On a worker, where a drop that waits would hold up other tasks.
        drops.push(tokio::spawn(async move {
            at_once("dropping a connection", move || drop(conn));
        }));
    }
    for dropped in drops {
        dropped.await.unwrap();
    }
    eventually("all of them are stuck, each on its own worker", || {
        DISCONNECT.entered() == STUCK
    })
    .await;
    assert_eq!(count(&listener, Phase::Cleaning), STUCK);
    at_once("polling accept", || {
        let mut cx = Context::from_waker(Waker::noop());
        assert!(listener.poll_accept(&mut cx).is_pending());
    });

    // The real client and typed server, several at once.
    let monitor = listener.monitor();
    let server = tokio::spawn(serve_locks(listener, LOCKS));
    let start = std::time::Instant::now();
    let mut locks = Vec::new();
    for _ in 0..LOCKS {
        let target = target(&name);
        locks.push(tokio::spawn(async move {
            lock_now(&target, LOCK_NOW_TOTAL).await
        }));
    }
    for lock in locks {
        let result = lock.await.unwrap();
        assert!(matches!(result, LockNowResult::Confirmed(_)), "{result:?}");
    }
    let listener = server.await.unwrap();
    println!(
        "{LOCKS} locks while {STUCK} cleanups are stuck: {:?}",
        start.elapsed()
    );
    // Not a speed limit: it proves that no LockNow waited for a stuck cleanup's limited steps
    // (each up to 2 s, `START_WAIT` and `END_WAIT`), which the 5 s of `LOCK_NOW_TOTAL` would hide.
    assert!(start.elapsed() < START_WAIT);
    // Their own cleanups are now stuck as well.
    let waiting = STUCK + LOCKS;
    eventually("these too", || DISCONNECT.entered() == waiting).await;

    // The health shows every one of them, but doesn't say that nobody can be served.
    let health = monitor.health().await;
    assert_eq!(health.io_thread, ThreadHealth::Responsive, "{health:?}");
    let slow = |w: &&WorkerHealth| matches!(w, WorkerHealth::Slow(_));
    assert_eq!(health.workers.iter().filter(slow).count(), waiting);
    assert_eq!(health.cleaning, waiting, "{health:?}");
    assert_eq!(health.recovery(), Recovery::MayRecover);
    assert!(!health.cannot_serve_new_clients() && !health.is_healthy());

    // None of the used instances listens: only the rest takes clients, and then no one can.
    assert_eq!(count(&listener, Phase::Cleaning), waiting);
    let free = PIPE_INSTANCES - waiting;
    let fill: Vec<_> = (0..free).map(|_| identified(&name)).collect();
    let e = raw_client(&name, SECURITY_IDENTIFICATION).unwrap_err();
    assert_eq!(os_code(&e), ERROR_PIPE_BUSY, "a stuck instance was reused");
    drop(fill);

    // They all come back, and none was leaked. Each instance was disconnected only on its own
    // worker, and no worker touched another instance.
    DISCONNECT.open();
    let mut listener = listener;
    for _ in 0..free {
        let pending = timeout(Duration::from_secs(5), listener.accept()).await;
        drop(pending.unwrap().unwrap());
    }
    for client in &mut clients {
        cut_off(client);
    }
    none_lost(&listener).await;
    assert_eq!(leaked(&listener), 0);
    one_request_works(&name, &mut listener).await;
    let disconnects = DISCONNECTS.lock().unwrap().clone();
    assert!(disconnects.len() >= waiting, "{disconnects:?}");
    for (thread, pipe) in &disconnects {
        let number = thread.strip_prefix("agettalk-admin-");
        assert!(number.is_some_and(|n| n.parse::<usize>().is_ok()));
        for (other_thread, other_pipe) in &disconnects {
            let same = (thread == other_thread, pipe == other_pipe);
            assert_eq!(same.0, same.1, "{disconnects:?}");
        }
    }

    // Dropping the listener doesn't wait for a stuck cleanup either.
    none_lost(&listener).await;
    let _open = DISCONNECT.close();
    let (_client, pending) = accept_one(&name, &mut listener).await;
    drop(pending);
    eventually("one cleanup is stuck", || DISCONNECT.entered() == 1).await;
    at_once("dropping the listener", || drop(listener));
    let e = try_extra_instance(&name).unwrap_err();
    assert_eq!(os_code(&e), ERROR_PIPE_BUSY, "no slot may be free yet");
    DISCONNECT.open();
    eventually("every instance is closed", || {
        try_extra_instance(&name).is_ok()
    })
    .await;
}

#[test]
fn lock_now_works_while_cleanups_are_stuck_on_every_kind_of_runtime() {
    on_every_kind_of_runtime(lock_now_works_while_cleanups_are_stuck);
}

/// There is no queue that can be full any more. (The test for that was replaced by this one.)
/// Each instance has one place, and one owner, so this can't happen: if a second task came for
/// the same instance, it would be refused and lost, and other instances wouldn't notice.
#[test]
fn a_second_task_for_one_instance_is_refused() {
    // Nobody runs these workers, but none is dead.
    let (workers, _beats) = Workers::new(2);
    let job = |index| Job {
        instance: Instance::new(index, raw_pipe(&unique_pipe())),
        ops: [None, None],
        failed: None,
    };
    let seats = || [0, 1].map(|i| workers.desk().seats[i].task.is_some());
    workers.clean(job(0));
    assert_eq!(seats(), [true, false]);
    workers.clean(job(0));
    assert_eq!(workers.desk().phases, [Phase::Broken, Phase::Listening]);
    workers.clean(job(1));
    assert_eq!(seats(), [true, true], "the other one isn't affected");
    assert_eq!(workers.desk().phases, [Phase::Broken, Phase::Cleaning]);
}

/// Every cleanup makes its worker panic. Each one loses exactly its own instance. Nothing else
/// stops, the health shows each of them, no slot becomes free, and at the end `accept` says
/// so. (There used to be one thread. After it died, every later connection lost its instance.)
#[test]
fn a_dead_worker_loses_only_its_instance_and_is_visible() {
    static PANIC: AtomicBool = AtomicBool::new(false);
    fn disconnect(pipe: BorrowedHandle<'_>) -> Result<(), u32> {
        assert!(!PANIC.load(Ordering::SeqCst), "expected by this test");
        system_disconnect(pipe)
    }
    run(async {
        let calls = Calls {
            disconnect,
            ..SYSTEM_CALLS
        };
        let (name, mut listener) = with_calls(calls);
        let monitor = listener.monitor();
        assert!(monitor.health().await.is_healthy());
        // One that works as before while all the others die.
        let mut session = accept_one(&name, &mut listener).await;
        session.0.write_all(&wire(b"first")).unwrap();
        let (mut conn, _, _) = session.1.verify_raw().await.unwrap();
        PANIC.store(true, Ordering::SeqCst);
        for lost in 1..PIPE_INSTANCES {
            let target = target(&name);
            let (result, back) =
                tokio::join!(lock_now(&target, LOCK_NOW_TOTAL), serve_locks(listener, 1));
            assert!(matches!(result, LockNowResult::Confirmed(_)), "{result:?}");
            listener = back;
            let usable = PIPE_INSTANCES - lost;
            eventually("its worker ends", || listener.usable_instances() == usable).await;
            let health = monitor.health().await;
            let dead = health.workers.iter().filter(|w| **w == WorkerHealth::Dead);
            assert_eq!((dead.count(), health.broken), (lost, lost), "{health:?}");
            assert_eq!(health.lost_for_good(), lost);
            assert_eq!(health.recovery(), Recovery::OnlyRestart);
            assert_eq!(health.io_thread, ThreadHealth::Responsive);
            assert_eq!((health.in_use, health.listening), (1, usable - 1));
            assert_eq!(health.is_capacity_low(), usable - 1 < LOW_LISTENING);
            assert_eq!(health.cannot_serve_new_clients(), usable == 1);
            assert!(!health.is_healthy());
        }
        conn.write_reply(&frame(b"still works")).await.unwrap();
        drop((conn, session.0));
        let end = timeout(Duration::from_secs(5), listener.accept()).await;
        assert_eq!(end.unwrap().err(), Some(AcceptError::AllInstancesBroken));
        at_once("dropping the listener", || drop(listener));
        let e = try_extra_instance(&name).unwrap_err();
        assert_eq!(os_code(&e), ERROR_PIPE_BUSY, "every slot stays taken");
    });
}

// ---------------------------------------------------------------------------
// Slow, stuck and dead threads
// ---------------------------------------------------------------------------

#[test]
fn slow_and_stuck_have_exact_limits() {
    let just_under = STUCK_AFTER - Duration::from_millis(1);
    for (waited, expected) in [
        (Duration::ZERO, ThreadHealth::Slow(Duration::ZERO)),
        (just_under, ThreadHealth::Slow(just_under)),
        (STUCK_AFTER, ThreadHealth::Stuck(STUCK_AFTER)),
    ] {
        assert_eq!(judge_wait(waited), expected);
    }
    let just_slow = SLOW_AFTER - Duration::from_millis(1);
    for (waited, expected) in [
        (Duration::ZERO, WorkerHealth::Working),
        (just_slow, WorkerHealth::Working),
        (SLOW_AFTER, WorkerHealth::Slow(SLOW_AFTER)),
        (just_under, WorkerHealth::Slow(just_under)),
        (STUCK_AFTER, WorkerHealth::Stuck(STUCK_AFTER)),
    ] {
        assert_eq!(judge_worker(judge_wait(waited), false), expected);
        // Being idle before the question says nothing about now.
        assert_eq!(judge_worker(judge_wait(waited), true), expected);
    }
    // Any step that has a limit ends well before that, so it is never taken for stuck.
    const { assert!(START_WAIT.as_millis() * 2 < STUCK_AFTER.as_millis()) };
    const { assert!(END_WAIT.as_millis() * 2 < STUCK_AFTER.as_millis()) };
    const { assert!(SLOW_AFTER.as_millis() < STUCK_AFTER.as_millis()) };
}

/// Only an answer after the question counts. A thread that has been stuck for longer than
/// anyone has asked is reported as stuck at once.
#[test]
fn only_a_new_answer_shows_that_a_thread_runs() {
    let (pulse, beat) = Pulse::new();
    beat.step();
    let first = pulse.ask();
    assert!(matches!(pulse.health(first), ThreadHealth::Slow(_)));
    assert_eq!(pulse.ask(), first, "one open question at a time");
    beat.step();
    assert_eq!(pulse.worker(first), WorkerHealth::Working);
    beat.idle();
    assert_eq!(pulse.health(first), ThreadHealth::Responsive);
    assert_eq!(pulse.worker(first), WorkerHealth::Idle);
    let second = pulse.ask();
    assert_ne!(second, first);
    assert!(matches!(pulse.health(second), ThreadHealth::Slow(_)));
    drop(beat);
    assert_eq!(pulse.health(first), ThreadHealth::Dead);
    assert_eq!(pulse.worker(first), WorkerHealth::Dead);

    let old = StdInstant::now().checked_sub(STUCK_AFTER * 2).unwrap();
    let pulse = Pulse {
        start: old,
        asked: AtomicU64::new(0),
        answered: AtomicU64::new(0),
        asked_at: Mutex::new(old),
        busy_since: AtomicU64::new(0),
        dead: AtomicBool::new(false),
    };
    let question = pulse.ask();
    assert!(matches!(pulse.health(question), ThreadHealth::Stuck(_)));
    assert!(matches!(pulse.worker(question), WorkerHealth::Stuck(_)));
}

/// Every phase with every kind of worker. No dead or stuck worker can hide behind a phase.
#[test]
fn a_stuck_or_dead_worker_counts_more_than_its_instances_phase() {
    use Phase::*;
    let some = Duration::from_secs(1);
    for (phase, normal) in [
        (Listening, Counted::Listening),
        (InUse, Counted::InUse),
        (Cleaning, Counted::Cleaning),
        (Retrying, Counted::Retrying),
        (Broken, Counted::Broken),
        (Closed, Counted::Closed),
    ] {
        let stuck = match phase {
            Broken => Counted::Broken,
            _ => Counted::Stuck,
        };
        let dead = match phase {
            Closed => Counted::Closed,
            _ => Counted::Broken,
        };
        for (worker, expected) in [
            (WorkerHealth::Idle, normal),
            (WorkerHealth::Working, normal),
            (WorkerHealth::Slow(some), normal),
            (WorkerHealth::Stuck(some), stuck),
            (WorkerHealth::Dead, dead),
        ] {
            assert_eq!(counts_as(phase, worker), expected, "{phase:?}, {worker:?}");
        }
    }
}

/// Each problem on its own changes the answers that it should, and only those.
#[test]
fn the_health_says_which_kind_of_problem_it_is() {
    let some = Duration::from_secs(6);
    let good = Health {
        io_thread: ThreadHealth::Responsive,
        workers: vec![WorkerHealth::Idle; PIPE_INSTANCES],
        listening: PIPE_INSTANCES,
        in_use: 0,
        cleaning: 0,
        retrying: 0,
        stuck: 0,
        broken: 0,
        closed: 0,
        last_retry_error: None,
    };
    let with = |change: fn(&mut Health)| {
        let mut health = good.clone();
        change(&mut health);
        let answers = (
            health.cannot_serve_new_clients(),
            health.is_capacity_low(),
            health.lost_for_good(),
            health.recovery(),
            health.is_healthy(),
        );
        println!("{answers:?}");
        answers
    };
    use Recovery::*;
    assert_eq!(with(|_| {}), (false, false, 0, NotNeeded, true));
    let working = with(|h| h.workers[3] = WorkerHealth::Working);
    assert_eq!(working, (false, false, 0, NotNeeded, true));
    let in_use = with(|h| (h.listening, h.in_use) = (LOW_LISTENING, 12));
    assert_eq!(in_use, (false, false, 0, NotNeeded, true));
    let low = with(|h| (h.listening, h.in_use) = (LOW_LISTENING - 1, 13));
    assert_eq!(low, (false, true, 0, NotNeeded, false));
    let none = with(|h| (h.listening, h.in_use) = (0, 16));
    assert_eq!(none, (true, true, 0, NotNeeded, false));
    let retrying = with(|h| (h.listening, h.retrying) = (15, 1));
    assert_eq!(retrying, (false, false, 0, MayRecover, false));
    let stuck = with(|h| (h.listening, h.stuck) = (15, 1));
    assert_eq!(stuck, (false, false, 0, MayRecover, false));
    let broken = with(|h| (h.listening, h.broken) = (14, 2));
    assert_eq!(broken, (false, false, 2, OnlyRestart, false));
    let both = with(|h| (h.listening, h.stuck, h.broken) = (14, 1, 1));
    assert_eq!(both, (false, false, 1, OnlyRestart, false));
    let slow = with(|h| h.workers[0] = WorkerHealth::Slow(Duration::from_secs(1)));
    assert_eq!(slow, (false, false, 0, MayRecover, false));
    let slow_io = with(|h| h.io_thread = ThreadHealth::Slow(Duration::ZERO));
    assert_eq!(slow_io, (true, false, 0, MayRecover, false));
    let dead_io = with(|h| h.io_thread = ThreadHealth::Dead);
    assert_eq!(dead_io, (true, false, PIPE_INSTANCES, OnlyRestart, false));
    let stuck_io = Health {
        io_thread: ThreadHealth::Stuck(some),
        ..good
    };
    assert!(stuck_io.cannot_serve_new_clients());
    assert_eq!(stuck_io.recovery(), MayRecover);
}

/// Asks until this thread is stuck. It must be slow before, and the other threads must be fine
/// every time, so none can answer for another. Many questions at once count as one.
async fn becomes_stuck(
    monitor: &HealthMonitor,
    blocked: std::time::Instant,
    stuck: impl Fn(&Health) -> ThreadHealth,
    others_are_fine: impl Fn(&Health) -> bool,
) {
    let mut slow = 0;
    loop {
        let asked = std::time::Instant::now();
        let (health, second, third) =
            tokio::join!(monitor.health(), monitor.health(), monitor.health());
        // It waits for the answer, but no longer than its limit.
        assert!(asked.elapsed() < SLOW_AFTER + AT_ONCE);
        let mut seen = None;
        for health in [health, second, third] {
            assert!(others_are_fine(&health), "{health:?}");
            assert!(!health.is_healthy());
            assert_ne!(health.recovery(), Recovery::NotNeeded);
            seen = Some(stuck(&health));
        }
        match seen.unwrap() {
            ThreadHealth::Slow(waited) => {
                assert!(waited < STUCK_AFTER);
                slow += 1;
            }
            ThreadHealth::Stuck(waited) => {
                assert!(waited >= STUCK_AFTER && blocked.elapsed() >= STUCK_AFTER);
                break;
            }
            other => panic!("{other:?}"),
        }
        assert!(blocked.elapsed() < STUCK_AFTER + Duration::from_secs(3));
    }
    assert!(slow > 0, "it was slow first");
    for pulse in monitor.workers.pulses.iter().chain([&monitor.io_pulse]) {
        let open = pulse.asked.load(Ordering::SeqCst) - pulse.answered.load(Ordering::SeqCst);
        assert!(open <= 1, "{open} open questions");
    }
}

/// Finds an alive but stuck I/O thread. Questions don't use its queue. Once it goes on, it
/// counts as healthy again, nothing that was abandoned starts late, and the instance whose start
/// it was stuck in comes back too: it was never lost, only not usable while it waited.
#[test]
fn a_stuck_io_thread_is_found_and_can_recover() {
    static GATE: Gate = Gate::new();
    static CONNECTS: AtomicUsize = AtomicUsize::new(0);
    unsafe fn start(state: *mut OpState, kind: OpKind) -> Result<bool, u32> {
        GATE.pass();
        if kind == OpKind::Connect {
            CONNECTS.fetch_add(1, Ordering::SeqCst);
        }
        // SAFETY: as in `system_start`.
        unsafe { system_start(state, kind) }
    }
    run(async {
        let calls = Calls {
            start,
            ..SYSTEM_CALLS
        };
        let (name, mut listener) = with_calls(calls);
        let monitor = listener.monitor();
        assert!(monitor.health().await.is_healthy());
        let (first, first_conn) = accept_one(&name, &mut listener).await;
        let (second, second_conn) = accept_one(&name, &mut listener).await;
        assert_eq!(CONNECTS.load(Ordering::SeqCst), PIPE_INSTANCES);

        let _open = GATE.close();
        let blocked = std::time::Instant::now();
        // The I/O thread takes this one's connect and gets stuck in it, so after the limit, it
        // may still start. This instance waits for the answer, but isn't lost.
        at_once("dropping a connection", || drop(first_conn));
        eventually("it is claimed", || GATE.entered() == 1).await;
        eventually("it waits", || count(&listener, Phase::Unanswered) == 1).await;
        // This one is never taken. So it certainly doesn't start, and can be tried again.
        at_once("dropping a connection", || drop(second_conn));
        eventually("it is tried again", || {
            count(&listener, Phase::Retrying) == 1
        })
        .await;
        assert_eq!(
            leaked(&listener),
            0,
            "the one that may start is kept, not leaked"
        );
        assert_eq!(count(&listener, Phase::Broken), 0);
        // It isn't usable now, and isn't lost.
        assert_eq!(listener.usable_instances(), PIPE_INSTANCES - 1);
        at_once("polling accept", || {
            let mut cx = Context::from_waker(Waker::noop());
            assert!(listener.poll_accept(&mut cx).is_pending());
        });
        becomes_stuck(
            &monitor,
            blocked,
            |h| h.io_thread,
            // One worker is busy with retries that each wait up to 2 s, so it may be slow.
            |h| {
                let bad = |w: &WorkerHealth| matches!(w, WorkerHealth::Stuck(_));
                !h.workers.iter().any(|w| bad(w) || *w == WorkerHealth::Dead)
            },
        )
        .await;
        let health = monitor.health().await;
        assert!(health.cannot_serve_new_clients() && health.listening > 0);
        // The instance that waits counts as stuck, not as lost.
        assert_eq!((health.stuck, health.lost_for_good()), (1, 0), "{health:?}");
        assert_eq!(health.recovery(), Recovery::MayRecover);

        GATE.open();
        eventually("both instances recover", || {
            count(&listener, Phase::Listening) == PIPE_INSTANCES
        })
        .await;
        // The late connect, its replacement once it had ended, and the second one's attempt
        // after the I/O thread recovered. No abandoned one.
        assert_eq!(CONNECTS.load(Ordering::SeqCst), PIPE_INSTANCES + 3);
        let health = monitor.health().await;
        assert_eq!(health.io_thread, ThreadHealth::Responsive);
        assert!(health.is_healthy(), "{health:?}");
        assert_eq!((health.broken, health.stuck), (0, 0));
        assert_eq!(
            (leaked(&listener), listener.usable_instances()),
            (0, PIPE_INSTANCES)
        );
        sleep(Duration::from_millis(300)).await;
        assert_eq!(CONNECTS.load(Ordering::SeqCst), PIPE_INSTANCES + 3);

        // Every instance takes a client, the one that waited too. Nobody is left unserved.
        drop((first, second));
        let clients: Vec<_> = (0..PIPE_INSTANCES).map(|_| identified(&name)).collect();
        let e = raw_client(&name, SECURITY_IDENTIFICATION).unwrap_err();
        assert_eq!(os_code(&e), ERROR_PIPE_BUSY);
        for _ in &clients {
            let pending = timeout(Duration::from_secs(5), listener.accept()).await;
            drop(pending.unwrap().unwrap());
        }
    });
}

/// Only the stuck worker's own instance counts as stuck. Asking uses no place for a task or an
/// operation, and nothing is done to the instance before the worker goes on.
#[test]
fn a_stuck_worker_is_found_and_can_recover() {
    static GATE: Gate = Gate::new();
    fn disconnect(pipe: BorrowedHandle<'_>) -> Result<(), u32> {
        GATE.pass();
        system_disconnect(pipe)
    }
    run(async {
        let calls = Calls {
            disconnect,
            ..SYSTEM_CALLS
        };
        let (name, mut listener) = with_calls(calls);
        let monitor = listener.monitor();
        let (_client, pending) = accept_one(&name, &mut listener).await;
        let _open = GATE.close();
        let blocked = std::time::Instant::now();
        at_once("dropping a connection", || drop(pending));
        eventually("it is stuck", || GATE.entered() == 1).await;
        let begun = || listener.shared.io.begun.load(Ordering::SeqCst);
        let before = begun();
        let index = {
            let phases = &listener.shared.workers.desk().phases;
            phases.iter().position(|p| *p == Phase::Cleaning).unwrap()
        };
        becomes_stuck(
            &monitor,
            blocked,
            |h| match h.workers[index] {
                WorkerHealth::Slow(waited) => ThreadHealth::Slow(waited),
                WorkerHealth::Stuck(waited) => ThreadHealth::Stuck(waited),
                other => panic!("{other:?}"),
            },
            |h| {
                let idle = h.workers.iter().filter(|w| **w == WorkerHealth::Idle);
                h.io_thread == ThreadHealth::Responsive && idle.count() == PIPE_INSTANCES - 1
            },
        )
        .await;
        let health = monitor.health().await;
        assert!(!health.cannot_serve_new_clients() && !health.is_capacity_low());
        assert_eq!((health.stuck, health.cleaning), (1, 0), "{health:?}");
        assert_eq!(health.listening, PIPE_INSTANCES - 1);
        assert_eq!(begun(), before, "asking started something");
        let tasks = |desk: &Desk| desk.seats.iter().filter(|s| s.task.is_some()).count();
        assert_eq!(tasks(&listener.shared.workers.desk()), 0);
        assert_eq!(
            listener.usable_instances(),
            PIPE_INSTANCES,
            "which hides it"
        );
        one_request_works(&name, &mut listener).await;

        GATE.open();
        none_lost(&listener).await;
        let health = monitor.health().await;
        assert!(health.is_healthy(), "{health:?}");
    });
}

/// All threads end with the last connection, not with the listener. The monitor neither keeps
/// them alive nor takes a missing thread for a healthy one.
#[test]
fn every_thread_ends_with_the_last_connection() {
    run(async {
        let (name, mut listener) = with_calls(SYSTEM_CALLS);
        let (_client, pending) = accept_one(&name, &mut listener).await;
        let monitor = listener.monitor();
        drop(listener);
        sleep(Duration::from_millis(100)).await;
        let health = monitor.health().await;
        assert_eq!(health.io_thread, ThreadHealth::Responsive);
        let idle = health.workers.iter().all(|w| *w == WorkerHealth::Idle);
        assert!(idle, "every instance still has its worker: {health:?}");
        assert_eq!((health.in_use, health.closed), (1, PIPE_INSTANCES - 1));
        assert!(health.cannot_serve_new_clients() && !health.is_healthy());
        drop(pending);
        eventually("every thread ends", || all_ended(&monitor)).await;
        let health = monitor.health().await;
        assert_eq!(health.io_thread, ThreadHealth::Dead);
        assert!(health.workers.iter().all(|w| *w == WorkerHealth::Dead));
        assert_eq!((health.closed, health.broken), (PIPE_INSTANCES, 0));
        assert!(health.cannot_serve_new_clients() && !health.is_healthy());
        drop(try_extra_instance(&name).unwrap());
    });
}

// ---------------------------------------------------------------------------
// Temporary failures
// ---------------------------------------------------------------------------

#[test]
fn retry_pauses_grow_up_to_a_limit_and_are_never_zero() {
    let pauses: Vec<_> = (1..=9).map(|n| retry_delay(n).as_millis()).collect();
    assert_eq!(pauses, [50, 100, 200, 400, 800, 1600, 3200, 5000, 5000]);
    for failures in [0, 31, 32, 33, 64, u32::MAX] {
        let delay = retry_delay(failures);
        assert!(delay >= RETRY_FIRST && delay <= RETRY_MAX, "{failures}");
    }
}

/// While an instance is tried again: the failure is visible, no client gets in, and its slot
/// isn't free. `code` is the error of its attempts.
async fn is_retrying(name: &str, listener: &AdminListener, code: u32) {
    eventually("it is tried again", || {
        count(listener, Phase::Retrying) == 1
    })
    .await;
    let health = listener.monitor().health().await;
    assert_eq!((health.retrying, health.broken), (1, 0), "{health:?}");
    assert_eq!(health.last_retry_error, Some(code));
    assert!(!health.is_healthy() && !health.cannot_serve_new_clients());
    assert_eq!(health.recovery(), Recovery::MayRecover);
    assert_eq!(listener.usable_instances(), PIPE_INSTANCES);
    let e = try_extra_instance(name).unwrap_err();
    assert_eq!(os_code(&e), ERROR_PIPE_BUSY);
}

/// Windows refuses to listen several times (too few resources). Each pause is longer than the
/// last, and then the instance is back, with its failures forgotten after the next client.
#[test]
fn an_instance_recovers_after_several_failed_starts() {
    static REFUSALS: AtomicUsize = AtomicUsize::new(0);
    static ATTEMPTS: Mutex<Vec<StdInstant>> = Mutex::new(Vec::new());
    unsafe fn start(state: *mut OpState, kind: OpKind) -> Result<bool, u32> {
        if kind == OpKind::Connect {
            ATTEMPTS.lock().unwrap().push(StdInstant::now());
            // Only the I/O thread takes one off.
            let left = REFUSALS.load(Ordering::SeqCst);
            if left > 0 {
                REFUSALS.store(left - 1, Ordering::SeqCst);
                return Err(ERROR_NOT_ENOUGH_QUOTA);
            }
        }
        // SAFETY: as in `system_start`.
        unsafe { system_start(state, kind) }
    }
    run(async {
        let calls = Calls {
            start,
            ..SYSTEM_CALLS
        };
        let (name, mut listener) = with_calls(calls);
        for failures in [5, 1] {
            let (mut client, pending) = accept_one(&name, &mut listener).await;
            ATTEMPTS.lock().unwrap().clear();
            REFUSALS.store(failures, Ordering::SeqCst);
            drop(pending);
            if failures > 1 {
                is_retrying(&name, &listener, ERROR_NOT_ENOUGH_QUOTA).await;
            }
            cut_off(&mut client);
            none_lost(&listener).await;
            let times = ATTEMPTS.lock().unwrap().clone();
            assert_eq!(times.len(), failures + 1, "one more than failed");
            // The rule is the least pause, so that a failure that comes back at once can't make
            // this loop. How much later an attempt comes is only the PC's speed (A23: not
            // checked). That it comes at all is checked by `none_lost` above.
            for (i, pair) in times.windows(2).enumerate() {
                let pause = pair[1].duration_since(pair[0]);
                let least = retry_delay(i as u32 + 1);
                println!("attempt {}: after {pause:?}", i + 2);
                assert!(pause >= least, "attempt {}: {pause:?}", i + 2);
            }
            assert_eq!(leaked(&listener), 0);
            // All of them, so also the one that recovered, take clients.
            for _ in 0..PIPE_INSTANCES {
                one_request_works(&name, &mut listener).await;
            }
            none_lost(&listener).await;
            assert!(listener.monitor().health().await.is_healthy());
        }
    });
}

/// A connect that really fails after it started: something else cancels it. It has certainly
/// ended, so its instance comes back, after a pause. (If it listened again at once, an error
/// that always comes back would make this loop without a pause.)
#[test]
fn a_failed_pending_accept_recovers_after_a_pause() {
    static STARTS: Mutex<Vec<StdInstant>> = Mutex::new(Vec::new());
    unsafe fn start(state: *mut OpState, kind: OpKind) -> Result<bool, u32> {
        if kind == OpKind::Connect {
            STARTS.lock().unwrap().push(StdInstant::now());
        }
        // SAFETY: as in `system_start`.
        unsafe { system_start(state, kind) }
    }
    run(async {
        let calls = Calls {
            start,
            ..SYSTEM_CALLS
        };
        let (name, mut listener) = with_calls(calls);
        for failure in 1..=3u32 {
            // Collects the instances that came back. The one that failed is always last.
            let mut cx = Context::from_waker(Waker::noop());
            assert!(listener.poll_accept(&mut cx).is_pending());
            STARTS.lock().unwrap().clear();
            listener.shared.workers.desk().last_error = None;
            let waiting = if failure == 1 {
                listener.idle.first()
            } else {
                listener.idle.last()
            };
            let waiting = waiting.unwrap();
            assert_eq!(waiting.instance.failures, failure - 1, "the same one");
            let pipe = waiting.instance.pipe.as_raw_handle();
            let cancelled = StdInstant::now();
            // SAFETY: the listener keeps the pipe open. Null means all its operations.
            assert_ne!(unsafe { CancelIoEx(pipe, null()) }, 0, "{}", last_error());
            // The first pause is only 50 ms, so this only checks what is still true after it.
            // (How a retry looks while it lasts is tested above and below, where the test
            // decides when it ends.)
            eventually("it listens again", || {
                assert!(
                    listener.poll_accept(&mut cx).is_pending(),
                    "nobody connected"
                );
                !STARTS.lock().unwrap().is_empty()
            })
            .await;
            none_lost(&listener).await;
            let error = listener.shared.workers.desk().last_error;
            assert_eq!(error, Some(ERROR_OPERATION_ABORTED), "{failure}");
            let starts = STARTS.lock().unwrap().clone();
            assert_eq!(starts.len(), 1);
            let pause = starts[0].duration_since(cancelled);
            assert!(pause >= retry_delay(failure), "{failure}: {pause:?}");
        }
        assert_eq!(leaked(&listener), 0);
        for _ in 0..PIPE_INSTANCES {
            one_request_works(&name, &mut listener).await;
        }
        none_lost(&listener).await;
        assert_eq!(allocated(&listener.shared.io), PIPE_INSTANCES);
    });
}

/// Disconnecting fails for a while. Its client may still be connected until it works, so the
/// instance doesn't listen before that.
#[test]
fn an_instance_recovers_after_failed_disconnects_and_never_listens_before() {
    static FAILS: AtomicBool = AtomicBool::new(false);
    static DISCONNECTED: AtomicBool = AtomicBool::new(true);
    fn disconnect(pipe: BorrowedHandle<'_>) -> Result<(), u32> {
        if FAILS.load(Ordering::SeqCst) {
            return Err(ERROR_INVALID_PARAMETER);
        }
        DISCONNECTED.store(true, Ordering::SeqCst);
        system_disconnect(pipe)
    }
    unsafe fn start(state: *mut OpState, kind: OpKind) -> Result<bool, u32> {
        if kind == OpKind::Connect {
            assert!(
                DISCONNECTED.load(Ordering::SeqCst),
                "it listens without a disconnect"
            );
        }
        // SAFETY: as in `system_start`.
        unsafe { system_start(state, kind) }
    }
    run(async {
        let calls = Calls {
            disconnect,
            start,
            ..SYSTEM_CALLS
        };
        let (name, mut listener) = with_calls(calls);
        let (mut client, pending) = accept_one(&name, &mut listener).await;
        FAILS.store(true, Ordering::SeqCst);
        DISCONNECTED.store(false, Ordering::SeqCst);
        drop(pending);
        is_retrying(&name, &listener, ERROR_INVALID_PARAMETER).await;
        sleep(Duration::from_millis(300)).await;
        client.write_all(b"still connected").unwrap();
        FAILS.store(false, Ordering::SeqCst);
        none_lost(&listener).await;
        cut_off(&mut client);
        // Its old bytes don't reach anyone.
        for _ in 0..PIPE_INSTANCES {
            one_request_works(&name, &mut listener).await;
        }
    });
}

/// Without a listener there is nothing to retry. The attempts stop at once, also during a long
/// pause, everything is closed, and every thread ends.
#[test]
fn retries_stop_when_the_listener_is_dropped() {
    static REFUSE: AtomicBool = AtomicBool::new(false);
    static ATTEMPTS: AtomicUsize = AtomicUsize::new(0);
    unsafe fn start(state: *mut OpState, kind: OpKind) -> Result<bool, u32> {
        if kind == OpKind::Connect && REFUSE.load(Ordering::SeqCst) {
            ATTEMPTS.fetch_add(1, Ordering::SeqCst);
            return Err(ERROR_INVALID_HANDLE_FOR_TEST);
        }
        // SAFETY: as in `system_start`.
        unsafe { system_start(state, kind) }
    }
    const ERROR_INVALID_HANDLE_FOR_TEST: u32 = 6;
    run(async {
        let calls = Calls {
            start,
            ..SYSTEM_CALLS
        };
        let (name, mut listener) = with_calls(calls);
        let monitor = listener.monitor();
        let mut held = Vec::new();
        for _ in 0..3 {
            held.push(accept_one(&name, &mut listener).await);
        }
        REFUSE.store(true, Ordering::SeqCst);
        let (clients, conns): (Vec<_>, Vec<_>) = held.into_iter().unzip();
        drop(conns);
        // By now, the pauses are 400 ms or more.
        eventually("several attempts failed", || {
            ATTEMPTS.load(Ordering::SeqCst) >= 3 * 4
        })
        .await;
        let start = StdInstant::now();
        at_once("dropping the listener", || drop(listener));
        eventually("every thread ends", || all_ended(&monitor)).await;
        assert!(start.elapsed() < Duration::from_millis(400), "it waited");
        drop(try_extra_instance(&name).unwrap());
        let attempts = ATTEMPTS.load(Ordering::SeqCst);
        sleep(Duration::from_millis(600)).await;
        assert_eq!(ATTEMPTS.load(Ordering::SeqCst), attempts);
        drop(clients);

        // While binding, a refused start fails the whole bind, and nothing stays open.
        let other = unique_pipe();
        assert_eq!(
            listening_with(&other, &pipe_sddl(&me()), calls).err(),
            Some(BindError::Instance {
                index: 0,
                code: ERROR_INVALID_HANDLE_FOR_TEST
            })
        );
        drop(try_extra_instance(&other).unwrap());
    });
}

// ---------------------------------------------------------------------------
// The client's connect step
// ---------------------------------------------------------------------------

/// Opening the pipe blocks, as Windows could. The call still ends at its deadline, and other
/// tasks on the same thread keep running. When it finally opens, the pipe is closed unused.
/// Stuck attempts are limited, separately for each kind.
#[test]
fn connecting_really_ends_at_its_deadline() {
    static GATE: Gate = Gate::new();
    static LIMIT: OpenLimit = OpenLimit::new(2);
    fn open(name: &str) -> io::Result<UnverifiedPipe> {
        GATE.pass();
        UnverifiedPipe::open(name)
    }
    run(async {
        let name = unique_pipe();
        let mut server = raw_server(&name);
        let me = me();
        let _open = GATE.close();
        let mut ticks = 0;
        for _ in 0..LIMIT.limit {
            let start = Instant::now();
            let wait = Duration::from_millis(300);
            let connect = super::super::connect_to(&name, &me, &LIMIT, start + wait, open);
            let mut connect = std::pin::pin!(connect);
            let result = loop {
                tokio::select! {
                    result = &mut connect => break result,
                    () = sleep(Duration::from_millis(20)) => ticks += 1,
                }
            };
            assert_eq!(result.err(), Some(ConnectError::DeadlinePassed));
            let took = start.elapsed();
            assert!(took >= wait && took < wait + AT_ONCE, "{took:?}");
        }
        assert!(ticks > 5, "other tasks ran: {ticks}");
        let full = super::super::connect_to(&name, &me, &LIMIT, soon(), open).await;
        assert_eq!(full.err(), Some(ConnectError::TooManyAttempts));

        // Both threads go on. One gets the only instance. No byte arrives.
        GATE.open();
        let bytes = timeout(Duration::from_secs(5), received(&mut server)).await;
        assert_eq!(bytes.unwrap(), 0);
        eventually("both attempts ended", || {
            LIMIT.opening.load(Ordering::SeqCst) == 0
        })
        .await;
    });
    // LockNow has its own limit, and the most attempts.
    let limits = [Lane::LockNow, Lane::Stop, Lane::Session].map(Lane::limit);
    assert_eq!(limits.map(|l| l.limit), [8, 2, 4]);
    assert!(!std::ptr::eq(limits[0], limits[1]) && !std::ptr::eq(limits[0], limits[2]));
}

/// A cancelled attempt and one that panics both give their place back.
#[test]
fn a_cancelled_or_panicking_connect_gives_its_place_back() {
    static LIMIT: OpenLimit = OpenLimit::new(1);
    fn panics(_: &str) -> io::Result<UnverifiedPipe> {
        panic!("expected by this test");
    }
    fn busy(_: &str) -> io::Result<UnverifiedPipe> {
        Err(io::Error::from_raw_os_error(ERROR_PIPE_BUSY as i32))
    }
    run(async {
        let (name, me) = (unique_pipe(), me());
        let free = || LIMIT.opening.load(Ordering::SeqCst) == 0;
        let result = super::super::connect_to(&name, &me, &LIMIT, soon(), panics).await;
        assert_eq!(result.err(), Some(ConnectError::Thread(0)));
        eventually("the place is free", free).await;

        // It would retry for 5 s, but stops soon after it is cancelled.
        let connect = super::super::connect_to(&name, &me, &LIMIT, soon(), busy);
        assert!(timeout(Duration::from_millis(50), connect).await.is_err());
        let cancelled = StdInstant::now();
        eventually("the place is free", free).await;
        assert!(cancelled.elapsed() < Duration::from_secs(1));
    });
}

// ---------------------------------------------------------------------------
// Both sides together
// ---------------------------------------------------------------------------

/// Hello, requests and a graceful stop over a real pipe, with only the public, typed calls.
#[test]
fn a_session_and_a_stop_work_over_a_real_pipe() {
    use crate::proto::*;
    use crate::transport::{Session, StopResult};
    run(async {
        let (_dir, target, mut listener) = bound();
        let instance = InstanceId::parse("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb").unwrap();
        let hello = HelloOk {
            protocol: ProtocolVersion::V1,
            daemon_version: Version::new("0.1.0").unwrap(),
            instance_id: instance,
            bridge_id: BridgeId::parse("cccccccc-cccc-4ccc-8ccc-cccccccccccc").unwrap(),
            seq: SafeU64::new(1).unwrap(),
        };
        let server = async {
            let pending = listener.accept().await.unwrap();
            let request = pending.verify_after_first_read().await.unwrap();
            assert!(matches!(request.frame(), Ok(FirstFrame::Hello(_))));
            let mut session = request.start_session(hello).await.unwrap();
            for seq in 2..5 {
                let request = session.next_request().await.unwrap().unwrap();
                assert_eq!(request.instance_id, instance);
                let result = CommandResult::Error(ErrorBody {
                    code: ErrorCode::Internal,
                });
                let seq = SafeU64::new(seq).unwrap();
                session.reply(seq, result).await.unwrap();
            }
            assert!(session.next_request().await.unwrap().is_none());

            let pending = listener.accept().await.unwrap();
            let request = pending.verify_after_first_read().await.unwrap();
            let Ok(FirstFrame::StopGracefully(stop)) = request.frame() else {
                panic!("not a stop");
            };
            let reply = FirstReply::StopAccepted(StopAccepted {
                request_id: stop.request_id,
                instance_id: instance,
                seq: SafeU64::new(9).unwrap(),
            });
            request.reply_as(instance, &reply).await.unwrap();
        };
        let client = async {
            let total = Duration::from_secs(5);
            let cli = ClientKind::new("cli").unwrap();
            let version = Version::new("0.1.0").unwrap();
            let states = StateLog::new();
            let open = Session::open(&target, &states, cli, version, total);
            let mut session = open.await.unwrap();
            assert_eq!(session.hello().instance_id, instance);
            for seq in 2..5 {
                let request = session.request(Command::Snapshot(Empty {})).unwrap();
                let id = request.id();
                let reply = request.send(total).await.unwrap();
                assert_eq!((reply.id, reply.seq.get()), (id, seq));
            }
            drop(session);
            let result = stop_gracefully(&target, instance, total).await;
            assert!(matches!(result, StopResult::Accepted(_)), "{result:?}");
        };
        tokio::join!(server, client);
    });
}

/// The largest reply is larger than the pipe's buffer. A client that reads gets all of it. With
/// one that doesn't, the write really ends at its limit, and the connection closes.
#[test]
fn a_large_reply_needs_a_client_that_reads() {
    run(async {
        let (_dir, target, mut listener) = bound();
        let big = frame(&vec![b'x'; crate::frame::MAX_RESPONSE_BYTES]);
        for reads in [true, false] {
            let mut client = identified(&target.name);
            client.write_all(&wire(b"go")).unwrap();
            let pending = listener.accept().await.unwrap();
            let (mut conn, _, _) = pending.verify_raw().await.unwrap();
            let start = Instant::now();
            let limit = Duration::from_millis(500);
            if reads {
                let reader = std::thread::spawn(move || {
                    let mut bytes = vec![0; 4 + crate::frame::MAX_RESPONSE_BYTES];
                    io::Read::read_exact(&mut client, &mut bytes).unwrap();
                    bytes
                });
                let write = conn.write(&big, Direction::Response, start + limit);
                write.await.unwrap();
                println!("wrote {} bytes in {:?}", big.len(), start.elapsed());
                let bytes = reader.join().unwrap();
                assert!(bytes[4..] == *big.as_bytes());
            } else {
                let write = conn.write(&big, Direction::Response, start + limit);
                let late = FrameError::TimedOut(TimeoutKind::Write);
                assert_eq!(write.await, Err(ConnError::Frame(late)));
                let took = start.elapsed();
                assert!(took >= limit && took < limit + AT_ONCE, "{took:?}");
                assert!(!conn.is_open());
                cut_off(&mut client);
            }
        }
        none_lost(&listener).await;
        assert_eq!(leaked(&listener), 0);
    });
}

/// The real source works and fills the whole buffer. **This doesn't show that it is random.**
/// That can't be tested here; the code relies on Windows for it.
#[test]
fn windows_gives_random_bytes() {
    let mut seen = [0u8; 16];
    for _ in 0..20 {
        let mut bytes = [0u8; 16];
        os_random(&mut bytes).unwrap();
        for (seen, byte) in seen.iter_mut().zip(bytes) {
            *seen |= byte;
        }
    }
    assert!(seen.iter().all(|b| *b != 0), "a byte is never written");
}

// ---------------------------------------------------------------------------
// Measurements
// ---------------------------------------------------------------------------

pub(super) fn counters() -> (PROCESS_MEMORY_COUNTERS, u32) {
    let size = size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    let (mut memory, mut handles) = (PROCESS_MEMORY_COUNTERS::default(), 0);
    // SAFETY: this process's pseudo-handle is valid. Both outputs are writable, and `size` is
    // the first one's size.
    unsafe {
        assert_ne!(
            K32GetProcessMemoryInfo(GetCurrentProcess(), &mut memory, size),
            0
        );
        assert_ne!(GetProcessHandleCount(GetCurrentProcess(), &mut handles), 0);
    }
    (memory, handles)
}

/// What instances cost this process, for choosing [`PIPE_INSTANCES`]. Run it on its own, because
/// other tests change the same numbers:
/// `cargo test --lib -- --ignored --exact --nocapture --test-threads=1
/// transport::windows::tests::cleanup::measure_instances`
#[test]
#[ignore = "a measurement, not a test; run it on its own"]
fn measure_instances() {
    run(async {
        let descriptor = build_descriptor(&pipe_sddl(&me())).unwrap();
        for instances in [1, 8, 16] {
            let name = unique_pipe();
            let (before, handles_before) = counters();
            let pipes: Vec<_> = (0..instances)
                .map(|i| create_instance(&name, &descriptor, i == 0).unwrap())
                .collect();
            let (idle, handles) = counters();
            // Every client sends as much as fits, and nobody reads it.
            let mut clients = Vec::new();
            for _ in &pipes {
                let mut client = identified(&name);
                client.write_all(&vec![b'x'; PIPE_BUFFER as usize]).unwrap();
                clients.push(client);
            }
            let (full, _) = counters();
            println!(
                "{instances} instances: {} handles; paged pool {} B, nonpaged pool {} B, private \
                 {} B; with {PIPE_BUFFER} unread bytes in each, and {instances} clients in this \
                 process: paged {} B, nonpaged {} B",
                i64::from(handles) - i64::from(handles_before),
                idle.QuotaPagedPoolUsage as i64 - before.QuotaPagedPoolUsage as i64,
                idle.QuotaNonPagedPoolUsage as i64 - before.QuotaNonPagedPoolUsage as i64,
                idle.PagefileUsage as i64 - before.PagefileUsage as i64,
                full.QuotaPagedPoolUsage as i64 - before.QuotaPagedPoolUsage as i64,
                full.QuotaNonPagedPoolUsage as i64 - before.QuotaNonPagedPoolUsage as i64,
            );
        }
        // The whole listener: threads, events and operations too.
        let (before, handles_before) = counters();
        let (name, mut listener) = with_calls(SYSTEM_CALLS);
        let (after, handles) = counters();
        println!(
            "listener with {PIPE_INSTANCES} instances: {} handles, private {} B, nonpaged {} B",
            i64::from(handles) - i64::from(handles_before),
            after.PagefileUsage as i64 - before.PagefileUsage as i64,
            after.QuotaNonPagedPoolUsage as i64 - before.QuotaNonPagedPoolUsage as i64,
        );

        // How long an instance is away after its connection was dropped, and how long a whole
        // LockNow takes.
        let mut cleanups = Vec::new();
        for _ in 0..500 {
            let (_client, pending) = accept_one(&name, &mut listener).await;
            let start = StdInstant::now();
            drop(pending);
            while count(&listener, Phase::Cleaning) > 0 {
                std::hint::spin_loop();
            }
            cleanups.push(start.elapsed());
        }
        let mut locks = Vec::new();
        for _ in 0..200 {
            let target = target(&name);
            let start = StdInstant::now();
            let (result, back) =
                tokio::join!(lock_now(&target, LOCK_NOW_TOTAL), serve_locks(listener, 1));
            assert!(matches!(result, LockNowResult::Confirmed(_)));
            locks.push(start.elapsed());
            listener = back;
        }
        for (what, mut times) in [("cleanup", cleanups), ("LockNow", locks)] {
            times.sort();
            let at = |percent: usize| times[(times.len() - 1) * percent / 100];
            println!(
                "{what}, {} times: median {:?}, 99% {:?}, longest {:?}",
                times.len(),
                at(50),
                at(99),
                at(100)
            );
        }
    });
}
