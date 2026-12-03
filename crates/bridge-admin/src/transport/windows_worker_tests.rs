//! The workers: peer checks, panics, starting and ending the threads, and LockNow with all 16
//! real connections. **As in `windows_cleanup_tests.rs`, hooks block before the Windows call.
//! They aren't evidence about a call that is stuck in the kernel.**

use windows_sys::Win32::Foundation::ERROR_NOT_ENOUGH_MEMORY;

use super::cleanup::{
    AT_ONCE, Gate, all_ended, at_once, count, in_phase, on_every_kind_of_runtime, serve_locks,
    target,
};
use super::ops::{Pauses, accept_one, allocated, io_thread, leaked, one_request_works, with_calls};
use super::threads::raw_pipe;
use super::*;
use crate::proto::{
    self, BridgeId, ClientKind, CommandResult, Empty, ErrorBody, ErrorCode, HelloOk, InstanceId,
    ProtocolVersion, SafeU64, Version,
};
use crate::transport::{LOCK_NOW_TOTAL, LockNowResult, SessionReadError, lock_now};

/// The deadline, with time for the test's own thread to be late.
const BY_DEADLINE: Duration = FIRST_FRAME_TIMEOUT.saturating_add(AT_ONCE);

async fn lock_now_works(name: &str, listener: AdminListener) -> AdminListener {
    let target = target(name);
    let start = StdInstant::now();
    let (result, listener) =
        tokio::join!(lock_now(&target, LOCK_NOW_TOTAL), serve_locks(listener, 1));
    assert!(matches!(result, LockNowResult::Confirmed(_)), "{result:?}");
    // Not a speed limit: it proves that LockNow didn't wait for a stuck instance's limited steps
    // (2 s each), which the 5 s of `LOCK_NOW_TOTAL` would hide.
    assert!(start.elapsed() < Duration::from_secs(1));
    listener
}

/// Waits until `n` instances are in this phase. It doesn't borrow the listener meanwhile, which
/// a task on a multi-thread runtime couldn't do.
fn reaches(
    workers: &Arc<Workers>,
    n: usize,
    phase: Phase,
) -> impl Future<Output = ()> + Send + use<> {
    let workers = workers.clone();
    async move { eventually(&format!("{n} {phase:?}"), || in_phase(&workers, phase) == n).await }
}

/// Takes one off, unless it is 0.
fn take_one(left: &AtomicUsize) -> bool {
    let mut now = left.load(Ordering::SeqCst);
    while now > 0 {
        match left.compare_exchange(now, now - 1, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return true,
            Err(changed) => now = changed,
        }
    }
    false
}

/// Polls once, with nobody to wake.
fn poll_once<F: Future + Unpin>(future: &mut F) -> Poll<F::Output> {
    Pin::new(future).poll(&mut Context::from_waker(Waker::noop()))
}

// ---------------------------------------------------------------------------
// The check is stuck
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Event {
    Start(OpKind),
    Cancel,
    Disconnect,
    CheckBegins,
    CheckEnds,
}

static EVENTS: Mutex<Vec<(usize, Event)>> = Mutex::new(Vec::new());
static CHECK: Gate = Gate::new();
/// How many checks still have to pass the gate. The others don't.
static CHECKS_TO_BLOCK: AtomicUsize = AtomicUsize::new(0);

fn log(pipe: BorrowedHandle<'_>, event: Event) {
    let pipe = pipe.as_raw_handle().addr();
    EVENTS.lock().unwrap().push((pipe, event));
}

unsafe fn logged_start(state: *mut OpState, kind: OpKind) -> Result<bool, u32> {
    // SAFETY: as in `system_start`. The reference ends before the operation starts.
    unsafe {
        let pipe: &Arc<OwnedHandle> = &(*state).pipe;
        log(pipe.as_handle(), Event::Start(kind));
        system_start(state, kind)
    }
}

unsafe fn logged_cancel(state: *const OpState) {
    // SAFETY: as in `system_cancel`.
    unsafe {
        let pipe: &Arc<OwnedHandle> = &(*state).pipe;
        log(pipe.as_handle(), Event::Cancel);
        system_cancel(state);
    }
}

fn logged_disconnect(pipe: BorrowedHandle<'_>) -> Result<(), u32> {
    log(pipe, Event::Disconnect);
    system_disconnect(pipe)
}

fn gated_check(pipe: BorrowedHandle<'_>, user: &Sid) -> Result<PeerInfo, PeerError> {
    log(pipe, Event::CheckBegins);
    if take_one(&CHECKS_TO_BLOCK) {
        CHECK.pass();
    }
    let result = system_check(pipe, user);
    log(pipe, Event::CheckEnds);
    result
}

/// Several checks are stuck at once, more than the runtime has threads. Each request ends at its
/// deadline. Meanwhile, and afterwards, others still get LockNow answered. Nothing at all
/// is done to a stuck instance before its check has ended. Then its result, a success, is
/// thrown away, and the instance is cleaned up and comes back.
async fn stuck_checks_end_at_their_deadline() {
    const STUCK: usize = 5;
    EVENTS.lock().unwrap().clear();
    let calls = Calls {
        start: logged_start,
        cancel: logged_cancel,
        disconnect: logged_disconnect,
        check: gated_check,
        ..SYSTEM_CALLS
    };
    let (name, mut listener) = with_calls(calls);
    let monitor = listener.monitor();
    let _open = CHECK.close();
    CHECKS_TO_BLOCK.store(STUCK, Ordering::SeqCst);
    let (mut clients, mut requests) = (Vec::new(), Vec::new());
    for _ in 0..STUCK {
        let (mut client, pending) = accept_one(&name, &mut listener).await;
        let accepted = StdInstant::now();
        client.write_all(&wire(LOCK_NOW)).unwrap();
        clients.push(client);
        requests.push(tokio::spawn(async move {
            let result = pending.verify_after_first_read().await;
            (result.err(), accepted.elapsed())
        }));
    }
    eventually("all checks are stuck", || CHECK.entered() == STUCK).await;
    assert_eq!(count(&listener, Phase::InUse), STUCK);

    // While they are stuck, before the deadline.
    for _ in 0..3 {
        listener = lock_now_works(&name, listener).await;
    }
    for request in requests {
        let (error, took) = request.await.unwrap();
        assert_eq!(error, Some(PeerError::CheckTimedOut));
        let earliest = FIRST_FRAME_TIMEOUT - Duration::from_millis(50);
        assert!(took >= earliest && took < BY_DEADLINE, "{took:?}");
    }
    // And after it. The requests have ended, but the instances still belong to their workers.
    assert_eq!(count(&listener, Phase::Cleaning), STUCK);
    listener = lock_now_works(&name, listener).await;
    reaches(
        &listener.shared.workers,
        PIPE_INSTANCES - STUCK,
        Phase::Listening,
    )
    .await;
    let health = monitor.health().await;
    let slow = |w: &&WorkerHealth| matches!(w, WorkerHealth::Slow(_));
    assert_eq!(health.workers.iter().filter(slow).count(), STUCK);
    assert_eq!((health.cleaning, health.broken), (STUCK, 0), "{health:?}");
    let fill: Vec<_> = (STUCK..PIPE_INSTANCES).map(|_| identified(&name)).collect();
    let e = raw_client(&name, SECURITY_IDENTIFICATION).unwrap_err();
    assert_eq!(os_code(&e), ERROR_PIPE_BUSY, "a stuck instance was reused");
    for client in &mut clients {
        // Nobody has disconnected it.
        client.write_all(b"x").unwrap();
    }

    CHECK.open();
    for client in &mut clients {
        cut_off(client);
    }
    for _ in &fill {
        let pending = timeout(Duration::from_secs(5), listener.accept()).await;
        drop(pending.unwrap().unwrap());
    }
    drop(fill);
    // Each check, stuck or not. Since its client connected, only the first frame's three reads
    // were started: 1 and 3 bytes of the header, and the body. (Only starts can be seen here.)
    // So no read was already waiting. The next thing on that pipe is the end of the check.
    let events = EVENTS.lock().unwrap().clone();
    let checks = events.iter().filter(|e| e.1 == Event::CheckBegins);
    assert_eq!(checks.count(), STUCK + 4);
    for (i, (pipe, event)) in events.iter().enumerate() {
        if *event == Event::CheckBegins {
            let same = |e: &&(usize, Event)| e.0 == *pipe;
            let before = events[..i].iter().rev().filter(same).map(|e| e.1);
            let connect = Event::Start(OpKind::Connect);
            let reads: Vec<_> = before.take_while(|e| *e != connect).collect();
            assert_eq!(reads, [Event::Start(OpKind::Read); 3], "before a check");
            let next = events[i + 1..].iter().find(same).unwrap();
            assert_eq!(next.1, Event::CheckEnds, "started during a check");
        }
    }
    none_lost(&listener).await;
    assert_eq!(leaked(&listener), 0);
    one_request_works(&name, &mut listener).await;
}

#[test]
fn stuck_checks_end_at_their_deadline_on_every_kind_of_runtime() {
    on_every_kind_of_runtime(stuck_checks_end_at_their_deadline);
}

/// The check passed in time, but the requester only looks at the result after the deadline. The
/// result is there when it is polled, before any timer. It must still be refused. And a check
/// isn't even started after the deadline.
#[test]
fn a_result_that_is_seen_after_the_deadline_is_never_accepted() {
    static GATE: Gate = Gate::new();
    static CHECKS: AtomicUsize = AtomicUsize::new(0);
    static PASSED: AtomicUsize = AtomicUsize::new(0);
    fn check(pipe: BorrowedHandle<'_>, user: &Sid) -> Result<PeerInfo, PeerError> {
        CHECKS.fetch_add(1, Ordering::SeqCst);
        GATE.pass();
        let result = system_check(pipe, user);
        PASSED.fetch_add(usize::from(result.is_ok()), Ordering::SeqCst);
        result
    }
    run(async {
        let calls = Calls {
            check,
            ..SYSTEM_CALLS
        };
        let (name, mut listener) = with_calls(calls);
        let monitor = listener.monitor();
        // Control: the same, but looked at in time.
        for in_time in [true, false] {
            PASSED.store(0, Ordering::SeqCst);
            let (mut client, pending) = accept_one(&name, &mut listener).await;
            let deadline = pending.deadline;
            client.write_all(&wire(LOCK_NOW)).unwrap();
            let _open = GATE.close();
            let mut verify = Box::pin(pending.verify_raw());
            eventually("the check is running", || {
                assert!(poll_once(&mut verify).is_pending());
                GATE.entered() == 1
            })
            .await;
            GATE.open();
            // Nobody polls it here.
            let idle = || {
                monitor
                    .workers
                    .pulses
                    .iter()
                    .all(|p| p.busy_since.load(Ordering::SeqCst) == IDLE)
            };
            while PASSED.load(Ordering::SeqCst) == 0 || !idle() {
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(
                Instant::now() < deadline,
                "the PC is too slow for this test"
            );
            if in_time {
                let Poll::Ready(result) = poll_once(&mut verify) else {
                    panic!("the result isn't there");
                };
                assert_eq!(result.unwrap().1.as_bytes(), LOCK_NOW);
            } else {
                std::thread::sleep(deadline.duration_since(Instant::now()));
                std::thread::sleep(Duration::from_millis(20));
                let Poll::Ready(result) = poll_once(&mut verify) else {
                    panic!("the result isn't there");
                };
                assert_eq!(result.err(), Some(PeerError::CheckTimedOut));
            }
            drop(verify);
            cut_off(&mut client);
            none_lost(&listener).await;
        }

        let (mut client, mut pending) = accept_one(&name, &mut listener).await;
        client.write_all(b"ab").unwrap();
        let lease = pending.io.stream_mut().unwrap();
        lease.read_exact(&mut [0u8; 2]).await.unwrap();
        let before = CHECKS.load(Ordering::SeqCst);
        let late = lease.check_peer(2, Instant::now()).await;
        assert_eq!(late.err(), Some(PeerError::CheckTimedOut));
        assert!(!lease.checked);
        assert_eq!(CHECKS.load(Ordering::SeqCst), before);
        assert!(lease.check_peer(2, soon()).await.is_ok(), "control");
        assert!(lease.checked);
    });
}

// ---------------------------------------------------------------------------
// The requester is gone
// ---------------------------------------------------------------------------

/// The requester gives up before the worker has taken the task. The worker's real code then
/// doesn't check at all, and only cleans up. The control wants the result. (Nobody runs this
/// worker's thread, so the order is certain.)
#[test]
fn a_check_that_nobody_wants_any_more_never_begins() {
    static CHECKS: AtomicUsize = AtomicUsize::new(0);
    static DISCONNECTS: AtomicUsize = AtomicUsize::new(0);
    fn check(_: BorrowedHandle<'_>, _: &Sid) -> Result<PeerInfo, PeerError> {
        CHECKS.fetch_add(1, Ordering::SeqCst);
        Ok(PeerInfo { session_id: None })
    }
    fn disconnect(pipe: BorrowedHandle<'_>) -> Result<(), u32> {
        DISCONNECTS.fetch_add(1, Ordering::SeqCst);
        system_disconnect(pipe)
    }
    run(async {
        for wanted in [true, false] {
            CHECKS.store(0, Ordering::SeqCst);
            DISCONNECTS.store(0, Ordering::SeqCst);
            let io = io_thread(Calls {
                check,
                disconnect,
                ..SYSTEM_CALLS
            });
            let (workers, beats) = Workers::new(1);
            let mut worker = Worker {
                kept: None,
                retry: None,
                unanswered: None,
                parked: false,
                io: io.clone(),
                workers: workers.clone(),
                end: WorkerEnd {
                    index: 0,
                    beat: beats.into_iter().next().unwrap(),
                    workers: workers.clone(),
                    normal: true,
                },
            };
            workers.desk().running = 1;
            let instance = Instance::new(0, raw_pipe(&unique_pipe()));
            let mut checking = workers.check(instance, me());
            assert!(poll_once(&mut checking).is_pending());
            assert_eq!(workers.desk().phases, [Phase::InUse]);
            let checking = if wanted {
                Some(checking)
            } else {
                drop(checking);
                assert_eq!(workers.desk().phases, [Phase::Cleaning]);
                None
            };
            let Work::Task(Task::Check(task)) = worker.next() else {
                panic!("there is no check");
            };
            worker.check(task);
            assert_eq!(CHECKS.load(Ordering::SeqCst), usize::from(wanted));
            assert_eq!(DISCONNECTS.load(Ordering::SeqCst), usize::from(!wanted));
            if let Some(mut checking) = checking {
                // Passed, but dropped before anyone looked at it.
                assert!(workers.desk().seats[0].task.is_none());
                let passed = matches!(*checking.slot.state(), CheckState::Passed(..));
                assert!(passed && workers.desk().phases == [Phase::InUse]);
                if let Poll::Ready(Ok((instance, _))) = poll_once(&mut checking) {
                    // Asked twice by mistake: no second instance.
                    let again = poll_once(&mut checking);
                    assert!(matches!(again, Poll::Ready(Err(PeerError::Closed))));
                    drop(checking);
                    assert!(workers.desk().seats[0].task.is_none());
                    instance.close();
                } else {
                    panic!("it passed");
                }
            } else {
                assert_eq!(workers.desk().phases, [Phase::Listening]);
            }
        }
    });
}

/// How a request ends early.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Leave {
    /// Dropped during the check.
    DropDuring,
    /// Its task panics during the check.
    PanicDuring,
    /// Its whole runtime is shut down during the check.
    RuntimeDuring,
    /// Dropped when the check has passed, before the requester has seen that.
    DropPassed,
    /// Dropped with the connection that the check returned.
    DropAfter,
}

/// In each case, nothing is done to the instance before the check has ended. Then it comes back
/// exactly once, and its client is cut off. Dropping never waits.
#[test]
fn a_request_can_be_dropped_at_any_point() {
    static GATE: Gate = Gate::new();
    static DISCONNECTS: AtomicUsize = AtomicUsize::new(0);
    static ENDED: AtomicUsize = AtomicUsize::new(0);
    fn check(pipe: BorrowedHandle<'_>, user: &Sid) -> Result<PeerInfo, PeerError> {
        GATE.pass();
        let result = system_check(pipe, user);
        ENDED.fetch_add(1, Ordering::SeqCst);
        result
    }
    fn disconnect(pipe: BorrowedHandle<'_>) -> Result<(), u32> {
        DISCONNECTS.fetch_add(1, Ordering::SeqCst);
        system_disconnect(pipe)
    }
    run(async {
        let calls = Calls {
            check,
            disconnect,
            ..SYSTEM_CALLS
        };
        let (name, mut listener) = with_calls(calls);
        for leave in [
            Leave::DropDuring,
            Leave::PanicDuring,
            Leave::RuntimeDuring,
            Leave::DropPassed,
            Leave::DropAfter,
        ] {
            DISCONNECTS.store(0, Ordering::SeqCst);
            ENDED.store(0, Ordering::SeqCst);
            let (mut client, pending) = accept_one(&name, &mut listener).await;
            client.write_all(&wire(LOCK_NOW)).unwrap();
            let _open = GATE.close();
            let running = || GATE.entered() == 1;
            let what = "the check is running";
            match leave {
                Leave::PanicDuring | Leave::RuntimeDuring => {
                    let runtime = tokio::runtime::Builder::new_multi_thread()
                        .worker_threads(1)
                        .enable_all()
                        .build()
                        .unwrap();
                    let task = runtime.spawn(async move {
                        tokio::select! {
                            biased;
                            _ = pending.verify_raw() => unreachable!("the check is blocked"),
                            () = async {
                                while !running() {
                                    sleep(Duration::from_millis(2)).await;
                                }
                                if leave == Leave::PanicDuring {
                                    panic!("expected by this test");
                                }
                                std::future::pending().await
                            } => {}
                        }
                    });
                    eventually(what, running).await;
                    if leave == Leave::PanicDuring {
                        assert!(task.await.unwrap_err().is_panic());
                    }
                    at_once("shutting down its runtime", || {
                        runtime.shutdown_background()
                    });
                    reaches(&listener.shared.workers, 1, Phase::Cleaning).await;
                }
                Leave::DropDuring | Leave::DropPassed | Leave::DropAfter => {
                    let mut verify = Box::pin(pending.verify_raw());
                    eventually(what, || {
                        assert!(poll_once(&mut verify).is_pending());
                        running()
                    })
                    .await;
                    if leave == Leave::DropDuring {
                        at_once("dropping it", || drop(verify));
                        assert_eq!(count(&listener, Phase::Cleaning), 1);
                    } else {
                        GATE.open();
                        eventually("it has ended", || ENDED.load(Ordering::SeqCst) == 1).await;
                        sleep(Duration::from_millis(30)).await;
                        assert_eq!(count(&listener, Phase::InUse), 1);
                        if leave == Leave::DropAfter {
                            let Poll::Ready(Ok(checked)) = poll_once(&mut verify) else {
                                panic!("it passed");
                            };
                            at_once("dropping the connection", || drop(checked));
                        }
                        at_once("dropping the rest", || drop(verify));
                    }
                }
            }
            if ENDED.load(Ordering::SeqCst) == 0 {
                // Given up, but the check hasn't ended.
                sleep(Duration::from_millis(50)).await;
                assert_eq!(DISCONNECTS.load(Ordering::SeqCst), 0, "{leave:?}");
                client.write_all(b"x").unwrap();
                assert_eq!(count(&listener, Phase::Listening), PIPE_INSTANCES - 1);
                GATE.open();
            }
            cut_off(&mut client);
            reaches(&listener.shared.workers, PIPE_INSTANCES, Phase::Listening).await;
            assert_eq!(DISCONNECTS.load(Ordering::SeqCst), 1, "{leave:?}");
            let desk_returned = listener.shared.workers.desk().returned.len();
            assert_eq!(listener.idle.len() + desk_returned, PIPE_INSTANCES);
        }
        assert_eq!(leaked(&listener), 0);
        for _ in 0..PIPE_INSTANCES {
            one_request_works(&name, &mut listener).await;
        }
        none_lost(&listener).await;
        assert_eq!(allocated(&listener.shared.io), PIPE_INSTANCES);
    });
}

// ---------------------------------------------------------------------------
// A worker dies
// ---------------------------------------------------------------------------

/// A worker panics during its check. The requester is told at once, not at the deadline. Its
/// instance is lost, for good and visibly, and only that one. After the listener is gone, no
/// slot becomes free, and dropping still doesn't wait. (A worker that panics during cleanup is in
/// `a_dead_worker_loses_only_its_instance_and_is_visible`.)
#[test]
fn a_worker_that_panics_during_a_check_is_reported_and_loses_its_instance() {
    static PANIC: AtomicBool = AtomicBool::new(false);
    fn check(pipe: BorrowedHandle<'_>, user: &Sid) -> Result<PeerInfo, PeerError> {
        assert!(
            !PANIC.swap(false, Ordering::SeqCst),
            "expected by this test"
        );
        system_check(pipe, user)
    }
    run(async {
        let calls = Calls {
            check,
            ..SYSTEM_CALLS
        };
        let root = TempDir::new();
        let (dir, moved) = (root.0.join("data"), root.0.join("moved"));
        std::fs::create_dir(&dir).unwrap();
        let name = unique_pipe();
        let pipes = create_instances(&name, &pipe_sddl(&me())).unwrap();
        let pin = Some(open_dir(&dir, true).unwrap());
        let mut listener = AdminListener::listen(pipes, &me(), pin, calls).unwrap();
        let monitor = listener.monitor();
        let (mut client, pending) = accept_one(&name, &mut listener).await;
        client.write_all(&wire(LOCK_NOW)).unwrap();
        PANIC.store(true, Ordering::SeqCst);
        let start = StdInstant::now();
        let result = pending.verify_after_first_read().await;
        assert_eq!(result.err(), Some(PeerError::WorkerGone));
        assert!(start.elapsed() < Duration::from_secs(1));

        reaches(&listener.shared.workers, 1, Phase::Broken).await;
        assert_eq!(listener.usable_instances(), PIPE_INSTANCES - 1);
        let health = monitor.health().await;
        let dead = health.workers.iter().filter(|w| **w == WorkerHealth::Dead);
        assert_eq!((dead.count(), health.broken), (1, 1), "{health:?}");
        assert_eq!(health.lost_for_good(), 1);
        assert_eq!(health.recovery(), Recovery::OnlyRestart);
        assert!(!health.is_healthy() && !health.cannot_serve_new_clients());
        listener = lock_now_works(&name, listener).await;
        let e = try_extra_instance(&name).unwrap_err();
        assert_eq!(os_code(&e), ERROR_PIPE_BUSY);

        at_once("dropping the listener", || drop(listener));
        eventually("the others are parked", || {
            monitor.workers.desk().parked == PIPE_INSTANCES - 1
        })
        .await;
        sleep(Duration::from_millis(100)).await;
        let e = try_extra_instance(&name).unwrap_err();
        assert_eq!(os_code(&e), ERROR_PIPE_BUSY, "its slot stays taken");
        std::fs::rename(&dir, &moved).expect_err("the name still means this directory");
        {
            let desk = monitor.workers.desk();
            assert!(desk.crashed && !desk.leaving && !desk.finished);
        }
        // Waiting for what can't happen returns at once. Only `bind` does that.
        at_once("waiting for the end", || {
            monitor.workers.wait_until_finished(Duration::from_secs(5));
        });
        // For this test's own cleanup only: the handle that the process would close at its end.
        let dir = std::mem::replace(&mut monitor.workers.desk().dir, PinnedDir(None))
            .0
            .take();
        drop(dir);
    });
}

/// However it died: an instance with a dead worker is never accepted, not even if it is
/// listening. An accepted one is refused without a check. The flag is set here by the test
/// because an idle worker has nothing that could panic. The real worker's end sets the same one.
#[test]
fn an_instance_whose_worker_is_dead_is_never_used() {
    static CHECKS: AtomicUsize = AtomicUsize::new(0);
    fn check(pipe: BorrowedHandle<'_>, user: &Sid) -> Result<PeerInfo, PeerError> {
        CHECKS.fetch_add(1, Ordering::SeqCst);
        system_check(pipe, user)
    }
    run(async {
        let calls = Calls {
            check,
            ..SYSTEM_CALLS
        };
        let (name, mut listener) = with_calls(calls);
        let monitor = listener.monitor();
        let (mut client, pending) = accept_one(&name, &mut listener).await;
        client.write_all(&wire(LOCK_NOW)).unwrap();
        let in_use = {
            let phases = &listener.shared.workers.desk().phases;
            phases.iter().position(|p| *p == Phase::InUse).unwrap()
        };
        let die = |i: usize| monitor.workers.pulses[i].dead.store(true, Ordering::SeqCst);
        die(in_use);
        let health = monitor.health().await;
        assert_eq!((health.in_use, health.broken), (0, 1), "{health:?}");
        let result = at_once_async(pending.verify_raw()).await;
        assert_eq!(result.err(), Some(PeerError::WorkerGone));
        assert_eq!(CHECKS.load(Ordering::SeqCst), 0);

        // All but one of the others.
        let alive = (in_use + 1) % PIPE_INSTANCES;
        for i in (0..PIPE_INSTANCES).filter(|i| ![in_use, alive].contains(i)) {
            die(i);
        }
        assert_eq!(listener.usable_instances(), 1);
        let health = monitor.health().await;
        assert_eq!((health.listening, health.broken), (1, PIPE_INSTANCES - 1));
        let clients: Vec<_> = (1..PIPE_INSTANCES).map(|_| identified(&name)).collect();
        let accepted = timeout(Duration::from_secs(5), listener.accept()).await;
        let mut accepted = accepted.unwrap().unwrap();
        let lease = accepted.io.stream_mut().unwrap();
        assert_eq!(lease.instance.as_ref().unwrap().index, alive);
        let more = timeout(Duration::from_millis(100), listener.accept()).await;
        assert!(more.is_err(), "an instance with a dead worker was used");
        assert_eq!(count(&listener, Phase::Broken), PIPE_INSTANCES - 1);
        die(alive);
        let end = timeout(Duration::from_secs(5), listener.accept()).await;
        assert_eq!(end.unwrap().err(), Some(AcceptError::AllInstancesBroken));
        drop(clients);
    });
}

async fn at_once_async<F: Future>(future: F) -> F::Output {
    timeout(AT_ONCE, future).await.expect("it waited")
}

// ---------------------------------------------------------------------------
// Starting and ending the threads
// ---------------------------------------------------------------------------

/// Each thread in turn can't be created: the I/O thread, the first, a middle and the last
/// worker. `bind`'s code returns only once the other threads have ended. Right then, neither the
/// name nor the directory is taken, and nothing has listened. The control creates them all.
#[test]
fn a_thread_that_cannot_be_created_leaves_nothing_behind() {
    thread_local! {
        static LEFT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }
    static ALIVE: AtomicUsize = AtomicUsize::new(0);
    static STARTS: AtomicUsize = AtomicUsize::new(0);
    struct Alive;
    impl Drop for Alive {
        fn drop(&mut self) {
            ALIVE.fetch_sub(1, Ordering::SeqCst);
        }
    }
    fn spawn(name: String, body: ThreadBody) -> io::Result<()> {
        let left = LEFT.get();
        if left == 0 {
            return Err(io::Error::from_raw_os_error(ERROR_NOT_ENOUGH_MEMORY as i32));
        }
        LEFT.set(left - 1);
        ALIVE.fetch_add(1, Ordering::SeqCst);
        let body = Box::new(move || {
            let _alive = Alive;
            body();
        });
        system_spawn(name, body)
    }
    unsafe fn start(state: *mut OpState, kind: OpKind) -> Result<bool, u32> {
        STARTS.fetch_add(1, Ordering::SeqCst);
        // SAFETY: as in `system_start`.
        unsafe { system_start(state, kind) }
    }
    run(async {
        let calls = Calls {
            spawn,
            start,
            ..SYSTEM_CALLS
        };
        let root = TempDir::new();
        let (dir, moved) = (root.0.join("data"), root.0.join("moved"));
        std::fs::create_dir(&dir).unwrap();
        for created in [0, 1, 8, PIPE_INSTANCES, PIPE_INSTANCES + 1] {
            let name = unique_pipe();
            let pipes = create_instances(&name, &pipe_sddl(&me())).unwrap();
            let pin = Some(open_dir(&dir, true).unwrap());
            std::fs::rename(&dir, &moved).expect_err("it is pinned");
            LEFT.set(created);
            let result = AdminListener::listen(pipes, &me(), pin, calls);
            if created == PIPE_INSTANCES + 1 {
                let mut listener = result.unwrap();
                assert_eq!(ALIVE.load(Ordering::SeqCst), PIPE_INSTANCES + 1, "in all");
                one_request_works(&name, &mut listener).await;
                drop(listener);
                eventually("they end", || ALIVE.load(Ordering::SeqCst) == 0).await;
                continue;
            }
            assert_eq!(
                result.err(),
                Some(BindError::Thread(ERROR_NOT_ENOUGH_MEMORY)),
                "{created}"
            );
            // Right away, without waiting. (The pipe doesn't exist, so this creates a new one.)
            drop(try_extra_instance(&name).unwrap());
            let e = raw_client(&name, SECURITY_IDENTIFICATION).unwrap_err();
            assert_eq!(os_code(&e), ERROR_FILE_NOT_FOUND);
            std::fs::rename(&dir, &moved).unwrap();
            std::fs::rename(&moved, &dir).unwrap();
            assert_eq!(STARTS.load(Ordering::SeqCst), 0, "nothing listened");
            // Its last step is after the one that `bind` waits for.
            eventually("they end", || ALIVE.load(Ordering::SeqCst) == 0).await;
        }
    });
}

/// What exists when the listener is dropped, and what goes first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Order {
    /// A check is stuck, its request is dropped first, and then the listener.
    RequestThenListener,
    /// The other way round.
    ListenerThenRequest,
    /// The listener goes first. The check passes, and its connection works until it is dropped.
    ListenerThenPassed,
    /// A cleanup is stuck when the listener is dropped.
    StuckCleanup,
}

/// Every order ends the same way, and no drop ever waits. While anything is stuck or in use, no
/// slot is free and the directory stays. Afterwards, everything is closed, every thread ends,
/// and nothing is leaked.
#[test]
fn every_shutdown_order_closes_everything_only_at_the_end() {
    static GATE: Gate = Gate::new();
    fn check(pipe: BorrowedHandle<'_>, user: &Sid) -> Result<PeerInfo, PeerError> {
        GATE.pass();
        system_check(pipe, user)
    }
    static DISCONNECT: Gate = Gate::new();
    fn disconnect(pipe: BorrowedHandle<'_>) -> Result<(), u32> {
        DISCONNECT.pass();
        system_disconnect(pipe)
    }
    run(async {
        let calls = Calls {
            check,
            disconnect,
            ..SYSTEM_CALLS
        };
        let root = TempDir::new();
        let (dir, moved) = (root.0.join("data"), root.0.join("moved"));
        std::fs::create_dir(&dir).unwrap();
        for order in [
            Order::RequestThenListener,
            Order::ListenerThenRequest,
            Order::ListenerThenPassed,
            Order::StuckCleanup,
        ] {
            let name = unique_pipe();
            let pipes = create_instances(&name, &pipe_sddl(&me())).unwrap();
            let pin = Some(open_dir(&dir, true).unwrap());
            let mut listener = AdminListener::listen(pipes, &me(), pin, calls).unwrap();
            let monitor = listener.monitor();
            let io = Arc::downgrade(&listener.shared.io);
            let (mut client, pending) = accept_one(&name, &mut listener).await;
            client.write_all(&wire(LOCK_NOW)).unwrap();
            let mut verify = Box::pin(pending.verify_raw());
            let is_free = || {
                std::fs::rename(&dir, &moved).is_ok_and(|()| {
                    std::fs::rename(&moved, &dir).unwrap();
                    true
                })
            };
            let still_taken = || {
                let e = try_extra_instance(&name).unwrap_err();
                assert_eq!(os_code(&e), ERROR_PIPE_BUSY, "{order:?}");
                assert!(!is_free(), "{order:?}");
            };
            let _open = (GATE.close(), DISCONNECT.close());
            if order == Order::StuckCleanup {
                at_once("dropping the request", || drop(verify));
                eventually("it is stuck", || DISCONNECT.entered() == 1).await;
                at_once("dropping the listener", || drop(listener));
                eventually("they are all stuck", || {
                    DISCONNECT.entered() == PIPE_INSTANCES
                })
                .await;
                still_taken();
                let running = monitor.workers.desk().running;
                assert_eq!(running, PIPE_INSTANCES, "each has its own");
            } else {
                DISCONNECT.open();
                eventually("the check is running", || {
                    assert!(poll_once(&mut verify).is_pending());
                    GATE.entered() == 1
                })
                .await;
                if order == Order::RequestThenListener {
                    at_once("dropping the request", || drop(verify));
                    at_once("dropping the listener", || drop(listener));
                } else {
                    at_once("dropping the listener", || drop(listener));
                    still_taken();
                    if order == Order::ListenerThenRequest {
                        at_once("dropping the request", || drop(verify));
                    } else {
                        GATE.open();
                        let (mut conn, first, _) = verify.await.unwrap();
                        assert_eq!(first.as_bytes(), LOCK_NOW);
                        conn.write_reply(&frame(b"still served")).await.unwrap();
                        still_taken();
                        at_once("dropping the connection", || drop(conn));
                    }
                }
                if order != Order::ListenerThenPassed {
                    eventually("the others are parked", || {
                        monitor.workers.desk().parked == PIPE_INSTANCES - 1
                    })
                    .await;
                    still_taken();
                    assert_eq!(in_phase(&monitor.workers, Phase::Cleaning), 1);
                }
            }
            GATE.open();
            DISCONNECT.open();
            eventually("every thread ends", || all_ended(&monitor)).await;
            {
                let desk = monitor.workers.desk();
                assert!(desk.finished && !desk.crashed, "{order:?}");
                assert_eq!((desk.gone, desk.running), (PIPE_INSTANCES, 0));
            }
            assert!(io.upgrade().is_none(), "nothing keeps the I/O thread");
            cut_off(&mut client);
            drop(try_extra_instance(&name).unwrap());
            assert!(is_free(), "{order:?}");
            assert_eq!(in_phase(&monitor.workers, Phase::Closed), PIPE_INSTANCES);
        }
    });
}

// ---------------------------------------------------------------------------
// LockNow over real connections
// ---------------------------------------------------------------------------

/// All 16 instances have a real LockNow at once, and all of them are answered.
async fn all_instances_answer_lock_now_at_once() {
    let (name, mut listener) = with_calls(SYSTEM_CALLS);
    let monitor = listener.monitor();
    let (mut locks, mut accepted) = (Vec::new(), Vec::new());
    for _ in 0..PIPE_INSTANCES {
        // One after the other, because the client opens at most 8 at once. Each stays connected.
        let target = target(&name);
        locks.push(tokio::spawn(async move {
            lock_now(&target, LOCK_NOW_TOTAL).await
        }));
        let pending = timeout(Duration::from_secs(5), listener.accept()).await;
        accepted.push(pending.unwrap().unwrap());
    }
    // None has been answered, so all 16 are connected at the same time.
    let health = monitor.health().await;
    assert_eq!((health.in_use, health.listening), (PIPE_INSTANCES, 0));
    assert!(health.cannot_serve_new_clients() && health.is_capacity_low());
    assert_eq!(health.recovery(), Recovery::NotNeeded, "only busy");
    let e = raw_client(&name, SECURITY_IDENTIFICATION).unwrap_err();
    assert_eq!(os_code(&e), ERROR_PIPE_BUSY);

    let mut replies = Vec::new();
    for pending in accepted {
        replies.push(tokio::spawn(async move {
            let request = pending.verify_after_first_read().await.unwrap();
            let reply = lock_reply(&request);
            request.reply_as(server_run(), &reply).await.unwrap();
        }));
    }
    for lock in locks {
        let result = lock.await.unwrap();
        assert!(matches!(result, LockNowResult::Confirmed(_)), "{result:?}");
    }
    for reply in replies {
        reply.await.unwrap();
    }
    none_lost(&listener).await;
    assert!(monitor.health().await.is_healthy());
}

#[test]
fn all_instances_answer_lock_now_at_once_on_every_kind_of_runtime() {
    on_every_kind_of_runtime(all_instances_answer_lock_now_at_once);
}

static SESSION_DISCONNECT: Gate = Gate::new();
/// How many disconnects still have to pass the gate. The others don't.
static DISCONNECTS_TO_BLOCK: AtomicUsize = AtomicUsize::new(0);

fn session_disconnect(pipe: BorrowedHandle<'_>) -> Result<(), u32> {
    if take_one(&DISCONNECTS_TO_BLOCK) {
        SESSION_DISCONNECT.pass();
    }
    system_disconnect(pipe)
}

/// The most sessions, and as many stuck cleanups as leave 4 instances. LockNow still works,
/// every session too, and a session that ends frees its place although others are stuck.
async fn sessions_and_lock_now_work_while_workers_are_stuck() {
    const STUCK: usize = PIPE_INSTANCES - MAX_CONTROL_CONNECTIONS - LOW_LISTENING;
    let calls = Calls {
        disconnect: session_disconnect,
        ..SYSTEM_CALLS
    };
    let (name, mut listener) = with_calls(calls);
    let monitor = listener.monitor();
    let instance = InstanceId::parse("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb").unwrap();
    let hello = HelloOk {
        protocol: ProtocolVersion::V1,
        daemon_version: Version::new("0.1.0").unwrap(),
        instance_id: instance,
        bridge_id: BridgeId::parse("cccccccc-cccc-4ccc-8ccc-cccccccccccc").unwrap(),
        seq: SafeU64::new(1).unwrap(),
    };
    let total = Duration::from_secs(5);
    let states = proto::StateLog::new();
    let mut sessions = Vec::new();
    for _ in 0..MAX_CONTROL_CONNECTIONS {
        let target = target(&name);
        let client = async {
            let cli = ClientKind::new("cli").unwrap();
            let version = Version::new("0.1.0").unwrap();
            let open = Session::open(&target, &states, cli, version, total);
            open.await.unwrap()
        };
        let server = async {
            let pending = listener.accept().await.unwrap();
            let request = pending.verify_after_first_read().await.unwrap();
            request.start_session(hello.clone()).await.unwrap()
        };
        sessions.push(tokio::join!(client, server));
    }
    let _open = SESSION_DISCONNECT.close();
    let mut stuck = Vec::new();
    for _ in 0..STUCK {
        stuck.push(accept_one(&name, &mut listener).await);
    }
    DISCONNECTS_TO_BLOCK.store(STUCK, Ordering::SeqCst);
    let (clients, conns): (Vec<_>, Vec<_>) = stuck.into_iter().unzip();
    drop(conns);
    eventually("they are stuck", || SESSION_DISCONNECT.entered() == STUCK).await;
    reaches(&monitor.workers, MAX_CONTROL_CONNECTIONS, Phase::InUse).await;

    for seq in 2..4 {
        listener = lock_now_works(&name, listener).await;
        for (client, server) in &mut sessions {
            let request = client.request(proto::Command::Snapshot(Empty {})).unwrap();
            let answer = async {
                let request = server.next_request().await?.unwrap();
                assert_eq!(request.instance_id, instance);
                let error = CommandResult::Error(ErrorBody {
                    code: ErrorCode::Internal,
                });
                server
                    .reply(SafeU64::new(seq).unwrap(), error)
                    .await
                    .unwrap();
                Ok::<_, SessionReadError>(())
            };
            let (reply, answered) = tokio::join!(request.send(total), answer);
            answered.unwrap();
            assert_eq!(reply.unwrap().seq.get(), seq);
        }
    }
    let health = monitor.health().await;
    assert_eq!(health.in_use, MAX_CONTROL_CONNECTIONS, "{health:?}");
    assert_eq!(health.cleaning, STUCK, "{health:?}");
    assert_eq!(health.listening, LOW_LISTENING, "{health:?}");
    assert!(!health.cannot_serve_new_clients() && !health.is_capacity_low());
    assert_eq!(health.recovery(), Recovery::MayRecover);

    // A session that ends gives its instance back. The stuck ones don't hold that up.
    let (client, server) = sessions.pop().unwrap();
    drop(client);
    at_once("dropping a session", || drop(server));
    reaches(&monitor.workers, LOW_LISTENING + 1, Phase::Listening).await;
    assert_eq!(in_phase(&monitor.workers, Phase::Cleaning), STUCK);

    SESSION_DISCONNECT.open();
    drop(sessions);
    none_lost(&listener).await;
    reaches(&monitor.workers, PIPE_INSTANCES, Phase::Listening).await;
    drop(clients);
    assert_eq!(leaked(&listener), 0);
}

#[test]
fn sessions_and_lock_now_work_while_workers_are_stuck_on_every_kind_of_runtime() {
    on_every_kind_of_runtime(sessions_and_lock_now_work_while_workers_are_stuck);
}

/// Windows refuses every instance for a while, so none is left. Each is tried again by its own
/// worker, at the same time, and all of them come back. Then LockNow works again.
#[test]
fn lock_now_works_again_after_every_instance_failed_for_a_while() {
    static REFUSE: AtomicBool = AtomicBool::new(false);
    unsafe fn start(state: *mut OpState, kind: OpKind) -> Result<bool, u32> {
        if kind == OpKind::Connect && REFUSE.load(Ordering::SeqCst) {
            return Err(ERROR_NOT_ENOUGH_MEMORY);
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
        let mut held = Vec::new();
        for _ in 0..PIPE_INSTANCES {
            held.push(accept_one(&name, &mut listener).await);
        }
        REFUSE.store(true, Ordering::SeqCst);
        drop(held);
        reaches(&listener.shared.workers, PIPE_INSTANCES, Phase::Retrying).await;
        let health = monitor.health().await;
        assert_eq!((health.retrying, health.broken), (PIPE_INSTANCES, 0));
        assert_eq!(health.last_retry_error, Some(ERROR_NOT_ENOUGH_MEMORY));
        assert!(health.cannot_serve_new_clients() && health.is_capacity_low());
        assert_eq!(health.recovery(), Recovery::MayRecover);
        let waiting = timeout(Duration::from_millis(50), listener.accept()).await;
        assert!(waiting.is_err(), "they can recover, so `accept` goes on");

        REFUSE.store(false, Ordering::SeqCst);
        reaches(&listener.shared.workers, PIPE_INSTANCES, Phase::Listening).await;
        for _ in 0..PIPE_INSTANCES {
            listener = lock_now_works(&name, listener).await;
        }
        none_lost(&listener).await;
        assert!(monitor.health().await.is_healthy());
        assert_eq!(leaked(&listener), 0);
    });
}

// ---------------------------------------------------------------------------
// Starts that the I/O thread answers late
// ---------------------------------------------------------------------------

/// The start limit in these tests. The real one is 2 s; the code is the same.
const LATE_LIMIT: Duration = Duration::from_millis(200);

fn late_calls(at: fn(Step, usize)) -> Calls {
    Calls {
        at,
        start_wait: LATE_LIMIT,
        ..SYSTEM_CALLS
    }
}

fn index_of(pending: &mut PendingConn) -> usize {
    let lease = pending.io.stream_mut().unwrap();
    lease.instance.as_ref().unwrap().index
}

/// How a client that sent a LockNow frame ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientEnd {
    /// It couldn't open the pipe: nothing was listening.
    Busy,
    /// It got a reply.
    Served,
    /// The server disconnected it without a reply.
    CutOff,
}

/// Opens the pipe once. If that works, sends a LockNow and waits up to 5 s for the reply.
/// `Err` if the client is still connected without an answer then: that must never happen.
fn lock_now_once(name: &str) -> Result<ClientEnd, String> {
    let mut client = match raw_client(name, SECURITY_IDENTIFICATION) {
        Ok(client) => client,
        Err(e) if os_code(&e) == ERROR_PIPE_BUSY => return Ok(ClientEnd::Busy),
        Err(e) => return Err(format!("open: {e}")),
    };
    if client.write_all(&wire(LOCK_NOW)).is_err() {
        return Ok(ClientEnd::CutOff);
    }
    let (send, ended) = mpsc::channel();
    // Left behind if it never ends. The pipe's end ends it.
    std::thread::spawn(move || {
        let mut header = [0u8; 4];
        let end = match io::Read::read_exact(&mut client, &mut header) {
            Ok(()) => ClientEnd::Served,
            Err(_) => ClientEnd::CutOff,
        };
        let _ = send.send(end);
    });
    let limit = Duration::from_secs(5);
    let ended = ended.recv_timeout(limit);
    ended.map_err(|_| "connected, but neither served nor cut off within 5 s".to_owned())
}

/// As the admin server does it, until `stop` is set: accepts, and answers every LockNow.
fn serve_until(
    mut listener: AdminListener,
    stop: Arc<AtomicBool>,
) -> tokio::task::JoinHandle<AdminListener> {
    tokio::spawn(async move {
        while !stop.load(Ordering::SeqCst) {
            let Ok(pending) = timeout(Duration::from_millis(20), listener.accept()).await else {
                continue;
            };
            let pending = pending.unwrap();
            tokio::spawn(async move {
                if let Ok(request) = pending.verify_after_first_read().await {
                    let reply = lock_reply(&request);
                    let _ = request.reply_as(server_run(), &reply).await;
                }
            });
        }
        listener
    })
}

/// When clients come, compared with the worker's cleanup, in
/// [`a_connect_that_starts_late_is_ended_and_no_client_is_left_unserved`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientsAt {
    /// One connects after the late start, before the worker cleans up.
    Before,
    /// None until the instance listens again. The cleanup must cancel the connect.
    After,
    /// They try all the time while the worker cleans up.
    During,
}

static LATE_CANCELS: AtomicUsize = AtomicUsize::new(0);

unsafe fn counted_cancel(state: *const OpState) {
    LATE_CANCELS.fetch_add(1, Ordering::SeqCst);
    // SAFETY: as in `system_cancel`.
    unsafe { system_cancel(state) }
}

/// F2 of appendix A23, end to end with the real worker: the real `ConnectNamedPipe` starts only
/// after the start limit, so the instance really listens although its worker gave up waiting.
/// Then the worker is told, and ends it with its real cleanup. Clients connect before, during
/// and after that. Each one is served, or cut off without a reply, or finds nothing listening.
/// **None stays connected unserved**, and the instance comes back. Only the limit is shorter
/// than the real one, and the threads are stopped at exact points. Every Windows call is the
/// real one. (Whether `DisconnectNamedPipe` cancels a pending connect doesn't matter here: the
/// connect is ended and confirmed first. See `disconnecting_a_pending_connect_...` for that.)
#[test]
fn a_connect_that_starts_late_is_ended_and_no_client_is_left_unserved() {
    static PAUSES: Pauses = Pauses::new();
    run(async {
        let calls = Calls {
            cancel: counted_cancel,
            ..late_calls(|s, i| PAUSES.arrive(s, i))
        };
        let (name, mut listener) = with_calls(calls);
        let monitor = listener.monitor();
        let workers = listener.shared.workers.clone();
        // Every other instance is in use, so new clients can only get this one.
        let _held = leave_one_free(&name, &mut listener).await;
        let mut k = None;
        for clients in [ClientsAt::Before, ClientsAt::After, ClientsAt::During] {
            let (_old, mut pending) = accept_one(&name, &mut listener).await;
            let index = *k.get_or_insert(index_of(&mut pending));
            assert_eq!(index_of(&mut pending), index, "only this one is free");
            let parked = PAUSES.passed(Step::Parking, index);
            PAUSES.stop_at(Step::Claimed, index);
            PAUSES.stop_at(Step::Resuming, index);
            // Its worker disconnects, starts listening again, and the I/O thread stops after
            // claiming that.
            drop(pending);
            PAUSES.wait_for(Step::Claimed, index);
            // The worker gives up after the limit, and waits to be told. Nothing listens.
            reaches(&workers, 1, Phase::Unanswered).await;
            let health = monitor.health().await;
            let counts = (health.stuck, health.lost_for_good(), health.listening);
            assert_eq!(counts, (1, 0, 0), "{clients:?}: {health:?}");
            assert_eq!(health.recovery(), Recovery::MayRecover);
            assert_eq!(listener.usable_instances(), PIPE_INSTANCES - 1);
            let name_now = name.clone();
            let before = tokio::task::spawn_blocking(move || lock_now_once(&name_now));
            assert_eq!(
                before.await.unwrap(),
                Ok(ClientEnd::Busy),
                "before the start"
            );

            // The real connect starts now, after the limit. The worker is told, and stops
            // before it looks at the answer. The instance really listens now.
            PAUSES.go(Step::Claimed, index);
            PAUSES.wait_for(Step::Resuming, index);
            let early = (clients == ClientsAt::Before).then(|| {
                let mut early = identified(&name);
                early.write_all(&wire(LOCK_NOW)).unwrap();
                early
            });
            let cancels = LATE_CANCELS.load(Ordering::SeqCst);
            let stop = Arc::new(AtomicBool::new(false));
            let server = serve_until(listener, stop.clone());
            let hammer = |name: String| {
                tokio::task::spawn_blocking(move || {
                    let mut ends = Vec::new();
                    let end = StdInstant::now() + Duration::from_secs(3);
                    while StdInstant::now() < end {
                        let result = lock_now_once(&name);
                        let served = result == Ok(ClientEnd::Served);
                        ends.push(result);
                        if served {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    ends
                })
            };
            let during = (clients == ClientsAt::During).then(|| {
                let hammer = hammer(name.clone());
                // Let it try before the cleanup goes on.
                std::thread::sleep(Duration::from_millis(50));
                hammer
            });
            PAUSES.go(Step::Resuming, index);
            if let Some(mut early) = early {
                cut_off(&mut early);
                let mut got = [0u8; 4];
                let read = io::Read::read(&mut early, &mut got);
                assert!(!matches!(read, Ok(n) if n > 0), "it was served: {read:?}");
            }
            let ends = match during {
                Some(hammer) => hammer.await.unwrap(),
                None => {
                    eventually("it listens again", || {
                        in_phase(&workers, Phase::Listening) == 1
                    })
                    .await;
                    hammer(name.clone()).await.unwrap()
                }
            };
            stop.store(true, Ordering::SeqCst);
            listener = server.await.unwrap();
            let count = |end| ends.iter().filter(|e| **e == Ok(end)).count();
            let (busy, served, cut) = (
                count(ClientEnd::Busy),
                count(ClientEnd::Served),
                count(ClientEnd::CutOff),
            );
            println!("{clients:?}: busy {busy}, served {served}, cut off {cut}");
            assert!(ends.iter().all(Result::is_ok), "{clients:?}: {ends:?}");
            assert_eq!(served, 1, "{clients:?}: it never came back: {ends:?}");
            // A connect that no client ended must be cancelled. One that a client ended may be
            // cancelled too, harmlessly: its event can be set a moment after the client's open
            // has returned (measured on Windows 11 26200: not yet set right after the open in
            // 1956 of 2000 tries). Its end is confirmed by the event either way, and the client is
            // cut off above.
            let cancelled = LATE_CANCELS.load(Ordering::SeqCst) - cancels;
            match clients {
                ClientsAt::After => assert_eq!(cancelled, 1),
                ClientsAt::Before | ClientsAt::During => assert!(cancelled <= 1),
            }
            assert_eq!(PAUSES.passed(Step::Parking, index), parked + 1);
            assert_eq!((leaked(&listener), count_broken(&workers)), (0, 0));
        }
        none_lost(&listener).await;
    });
}

fn count_broken(workers: &Workers) -> usize {
    in_phase(workers, Phase::Broken)
}

/// The same, but cancelling the late connect is never confirmed, so the instance is retired with
/// the connect still pending. Then only its worker's last disconnect stands between a client and
/// an instance that nobody serves. **This relies on what Windows 11 26200 was measured to do**
/// (`disconnecting_a_pending_connect_ends_it_and_stops_listening`): the disconnect ends the
/// pending connect, and nothing listens there afterwards. No client can connect, and the instance
/// is counted as lost for good.
#[test]
fn an_unconfirmed_late_connect_is_retired_and_nobody_can_connect_to_it() {
    static PAUSES: Pauses = Pauses::new();
    static NO_CANCEL: AtomicBool = AtomicBool::new(false);
    unsafe fn cancel(state: *const OpState) {
        if !NO_CANCEL.load(Ordering::SeqCst) {
            // SAFETY: as in `system_cancel`.
            unsafe { system_cancel(state) }
        }
    }
    run(async {
        let calls = Calls {
            cancel,
            ..late_calls(|s, i| PAUSES.arrive(s, i))
        };
        let (name, mut listener) = with_calls(calls);
        let workers = listener.shared.workers.clone();
        let _held = leave_one_free(&name, &mut listener).await;
        let (_old, mut pending) = accept_one(&name, &mut listener).await;
        let k = index_of(&mut pending);
        PAUSES.stop_at(Step::Claimed, k);
        drop(pending);
        PAUSES.wait_for(Step::Claimed, k);
        reaches(&workers, 1, Phase::Unanswered).await;
        NO_CANCEL.store(true, Ordering::SeqCst);
        PAUSES.go(Step::Claimed, k);
        // The worker waits `END_WAIT` for an end that doesn't come, and retires the instance.
        reaches(&workers, 1, Phase::Broken).await;
        NO_CANCEL.store(false, Ordering::SeqCst);
        assert_eq!(leaked(&listener), 1);
        let health = listener.monitor().health().await;
        assert_eq!(
            (health.broken, health.lost_for_good()),
            (1, 1),
            "{health:?}"
        );
        assert_eq!(health.recovery(), Recovery::OnlyRestart);
        for _ in 0..50 {
            let opened = raw_client(&name, SECURITY_IDENTIFICATION);
            let e = opened.expect_err("a client got into a retired instance");
            assert_eq!(os_code(&e), ERROR_PIPE_BUSY);
            std::thread::sleep(Duration::from_millis(2));
        }
    });
}

/// The narrow case of F1: the worker's limit ends while the I/O thread has sent the answer but
/// hasn't changed the claim. The answer is used, the instance listens again at once, and the
/// start counts once. The I/O thread then tells the worker anyway, which does nothing.
#[test]
fn an_answer_that_arrives_while_giving_up_is_used() {
    static PAUSES: Pauses = Pauses::new();
    run(async {
        let (name, mut listener) = with_calls(late_calls(|s, i| PAUSES.arrive(s, i)));
        let workers = listener.shared.workers.clone();
        let (_old, mut pending) = accept_one(&name, &mut listener).await;
        let k = index_of(&mut pending);
        // Its first connect, from `bind`, has passed there too.
        let starts = PAUSES.passed(Step::Started, k);
        PAUSES.stop_at(Step::Started, k);
        PAUSES.stop_at(Step::GivingUp, k);
        PAUSES.stop_at(Step::Sent, k);
        drop(pending);
        // The connect is pending, its answer isn't sent, and the worker's limit has passed.
        PAUSES.wait_for(Step::Started, k);
        PAUSES.wait_for(Step::GivingUp, k);
        PAUSES.go(Step::Started, k);
        PAUSES.wait_for(Step::Sent, k);
        // The answer is in the channel, and the claim is still `CLAIMED`.
        PAUSES.go(Step::GivingUp, k);
        eventually("it listens again", || {
            in_phase(&workers, Phase::Listening) == PIPE_INSTANCES
        })
        .await;
        assert!(PAUSES.is_stopped(Step::Sent, k), "the I/O thread went on");
        PAUSES.go(Step::Sent, k);
        eventually("the worker is told anyway", || {
            PAUSES.passed(Step::Telling, k) == 1
        })
        .await;
        sleep(Duration::from_millis(50)).await;
        assert_eq!(
            PAUSES.passed(Step::Parking, k),
            0,
            "it waited for an answer it had"
        );
        assert_eq!(PAUSES.passed(Step::Resuming, k), 0);
        assert_eq!(PAUSES.passed(Step::Started, k), starts + 1, "started once");
        assert_eq!((leaked(&listener), count_broken(&workers)), (0, 0));
        // All of them serve, this one too.
        for _ in 0..PIPE_INSTANCES {
            one_request_works(&name, &mut listener).await;
        }
        none_lost(&listener).await;
    });
}

/// A read or a write whose start is late. Its client is cut off at once, as before, while the
/// worker waits for the answer. Then the operation is ended, and the instance comes back.
#[test]
fn late_reads_and_writes_cut_off_their_client_and_come_back() {
    static PAUSES: Pauses = Pauses::new();
    run(async {
        let (name, mut listener) = with_calls(late_calls(|s, i| PAUSES.arrive(s, i)));
        let workers = listener.shared.workers.clone();
        for kind in [OpKind::Read, OpKind::Write] {
            let (mut client, mut pending) = accept_one(&name, &mut listener).await;
            let k = index_of(&mut pending);
            let parked = PAUSES.passed(Step::Parking, k);
            if kind == OpKind::Read {
                PAUSES.stop_at(Step::Claimed, k);
                let lease = pending.io.stream_mut().unwrap();
                let mut bytes = [0u8; 4];
                let mut buf = ReadBuf::new(&mut bytes);
                let mut cx = Context::from_waker(Waker::noop());
                assert!(Pin::new(lease).poll_read(&mut cx, &mut buf).is_pending());
                PAUSES.wait_for(Step::Claimed, k);
                drop(pending);
            } else {
                client.write_all(&wire(b"first")).unwrap();
                let (mut conn, _, _) = pending.verify_raw().await.unwrap();
                PAUSES.stop_at(Step::Claimed, k);
                let reply = frame(b"reply");
                {
                    let mut write = Box::pin(conn.write_reply(&reply));
                    assert!(poll_once(&mut write).is_pending());
                    PAUSES.wait_for(Step::Claimed, k);
                    // Cancelled partway, so this drops the connection.
                }
                assert!(!conn.is_open());
                drop(conn);
            }
            reaches(&workers, 1, Phase::Unanswered).await;
            // Cut off while the start is still unanswered.
            cut_off(&mut client);
            assert!(PAUSES.is_stopped(Step::Claimed, k));
            PAUSES.go(Step::Claimed, k);
            none_lost(&listener).await;
            assert_eq!(PAUSES.passed(Step::Parking, k), parked + 1, "{kind:?}");
            assert_eq!(leaked(&listener), 0, "{kind:?}");
        }
        for _ in 0..PIPE_INSTANCES {
            one_request_works(&name, &mut listener).await;
        }
    });
}

/// Appendix A26: a connection's read **and** write are both late, and both answers arrive while
/// the worker's cleanup is still busy with them. The I/O thread answers the read while the worker
/// is between its two operations, then takes the write and is late again. The write's answer
/// arrives after the worker gave up on it, before it decides whether to wait. Neither answer is
/// taken by that decision: the instance waits to be told, ends both operations (event and
/// `GetOverlappedResult`), and comes back. Nothing is leaked or lost. Before the fix, looking at
/// the first operation took its answer, so the pending read was dropped unended, and the instance
/// was lost for good.
///
/// Only the start limit is shorter than the real one, and the threads are stopped at exact
/// points. Every Windows call is the real one.
#[test]
fn late_reads_and_writes_whose_answers_arrive_during_cleanup_come_back() {
    static PAUSES: Pauses = Pauses::new();
    run(async {
        let (name, mut listener) = with_calls(late_calls(|s, i| PAUSES.arrive(s, i)));
        let workers = listener.shared.workers.clone();
        let (mut client, mut pending) = accept_one(&name, &mut listener).await;
        let k = index_of(&mut pending);
        client.write_all(&wire(b"first")).unwrap();
        let (mut conn, _, _) = pending.verify_raw().await.unwrap();
        let (parked, resumed) = (
            PAUSES.passed(Step::Parking, k),
            PAUSES.passed(Step::Resuming, k),
        );
        let told = PAUSES.passed(Step::Telling, k);
        let gave_up = PAUSES.passed(Step::GivingUp, k);

        // The read is claimed, and the I/O thread stops there. The write waits in its place.
        PAUSES.stop_at(Step::Claimed, k);
        let lease = conn.stream_mut().unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        let mut bytes = [0u8; 4];
        let mut buf = ReadBuf::new(&mut bytes);
        assert!(
            Pin::new(&mut *lease)
                .poll_read(&mut cx, &mut buf)
                .is_pending()
        );
        PAUSES.wait_for(Step::Claimed, k);
        let write = Pin::new(&mut *lease).poll_write(&mut cx, b"reply");
        assert!(write.is_pending(), "{write:?}");

        // The worker gives up on the read, and stops before the write.
        PAUSES.stop_at(Step::Ended, k);
        drop(conn);
        PAUSES.wait_for(Step::Ended, k);
        let gave_up_now = PAUSES.passed(Step::GivingUp, k) - gave_up;
        assert_eq!(gave_up_now, 1, "it gave up on the read");

        // The I/O thread answers the read (a real pending `ReadFile`), tells the worker, takes
        // the write and stops after claiming it.
        PAUSES.stop_at(Step::Claimed, k);
        PAUSES.stop_at(Step::Ended, k);
        PAUSES.go(Step::Claimed, k);
        PAUSES.wait_for(Step::Claimed, k);
        assert_eq!(
            PAUSES.passed(Step::Telling, k),
            told + 1,
            "the read was late"
        );

        // The worker gives up on the write too, and stops before it decides.
        PAUSES.go(Step::Ended, k);
        PAUSES.wait_for(Step::Ended, k);
        let gave_up_now = PAUSES.passed(Step::GivingUp, k) - gave_up;
        assert_eq!(gave_up_now, 2, "it gave up on the write");

        // The write's answer arrives now. Both answers are in their channels, untaken.
        PAUSES.go(Step::Claimed, k);
        eventually("the write is answered late", || {
            PAUSES.passed(Step::Telling, k) == told + 2
        })
        .await;
        assert_eq!(in_phase(&workers, Phase::Cleaning), 1);
        PAUSES.go(Step::Ended, k);

        // It waits for the answers that are already there, is told, ends both, and comes back.
        none_lost(&listener).await;
        assert_eq!(
            PAUSES.passed(Step::Parking, k),
            parked + 1,
            "it didn't wait"
        );
        assert!(PAUSES.passed(Step::Resuming, k) > resumed);
        assert_eq!(leaked(&listener), 0, "an operation was dropped unended");
        assert_eq!(listener.usable_instances(), PIPE_INSTANCES);
        cut_off(&mut client);
        for _ in 0..PIPE_INSTANCES {
            one_request_works(&name, &mut listener).await;
        }
        none_lost(&listener).await;
    });
}

/// Appendix A26: `bind` fails because the I/O thread didn't answer an instance's start to listen
/// in time. That is [`BindError::IoThreadSlow`], not `Instance` (the instance was created), and
/// its text says that this process may still hold the name. It really does: binding the same
/// name again fails with `NameInUse`, whose text names that cause too. `bind` still returns
/// within its bounded waits. Once the I/O thread answers, everything is closed.
#[test]
fn a_bind_that_the_io_thread_answers_late_says_so_and_holds_the_name() {
    static PAUSES: Pauses = Pauses::new();
    run(async {
        let name = unique_pipe();
        let sddl = pipe_sddl(&me());
        let k = 3;
        PAUSES.stop_at(Step::Claimed, k);
        let start = StdInstant::now();
        let calls = late_calls(|s, i| PAUSES.arrive(s, i));
        let error = listening_with(&name, &sddl, calls).err();
        let took = start.elapsed();
        assert_eq!(error, Some(BindError::IoThreadSlow { index: k }));
        let bound = LATE_LIMIT + BIND_CLEANUP_WAIT + Duration::from_secs(2);
        assert!(took < bound, "bind's waits aren't bounded: {took:?}");
        let text = error.unwrap().to_string();
        assert!(text.contains("I/O thread didn't answer"), "{text}");
        assert!(text.contains("This process may still hold"), "{text}");
        assert!(!text.contains("couldn't be created"), "{text}");

        // The I/O thread still hasn't answered, so this process still holds the name.
        assert!(
            PAUSES.is_stopped(Step::Claimed, k),
            "the I/O thread went on"
        );
        let e = try_extra_instance(&name).unwrap_err();
        assert_eq!(os_code(&e), ERROR_PIPE_BUSY);
        let again = listening_with(&name, &sddl, SYSTEM_CALLS).err();
        assert_eq!(again, Some(BindError::NameInUse(ERROR_ACCESS_DENIED)));
        let text = again.unwrap().to_string();
        assert!(
            text.contains("an earlier failed attempt of this process"),
            "{text}"
        );

        // Once it answers, the late connect is ended and everything is closed.
        PAUSES.go(Step::Claimed, k);
        // Only a first instance proves that none of the old ones is left.
        let descriptor = build_descriptor(&sddl).unwrap();
        eventually("the name is free again", || {
            create_instance(&name, &descriptor, true).map(drop).is_ok()
        })
        .await;
    });
}

/// What can go wrong at a handover of a late start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Then {
    /// The thread that is there panics.
    Panic,
    /// The listener is dropped while the thread is stopped there.
    DropListener,
}

/// Every point where a late start changes hands, on the I/O thread and on the worker, with a
/// panic there, and with the listener dropped while a thread is stopped there. Nothing that may
/// still be used is freed: only a start whose answer can't come or can't be used anymore is
/// leaked, and then the instance is lost for good and visible. Everything else comes back, or,
/// without a listener, is closed with everything else.
#[test]
fn a_late_start_survives_a_panic_or_a_dropped_listener_at_every_handover() {
    static PAUSES: Pauses = Pauses::new();
    run(async {
        let root = TempDir::new();
        let (dir, moved) = (root.0.join("data"), root.0.join("moved"));
        std::fs::create_dir(&dir).unwrap();
        for step in [
            Step::Claimed,
            Step::Started,
            Step::Sent,
            Step::Telling,
            Step::GivingUp,
            Step::Parking,
            Step::Resuming,
        ] {
            for then in [Then::Panic, Then::DropListener] {
                let what = format!("{step:?}, {then:?}");
                PAUSES.reset();
                let name = unique_pipe();
                let pipes = create_instances(&name, &pipe_sddl(&me())).unwrap();
                // A panicking worker never closes anything, so only the other cases pin it.
                let pin = (then == Then::DropListener).then(|| open_dir(&dir, true).unwrap());
                let calls = late_calls(|s, i| PAUSES.arrive(s, i));
                let mut listener = AdminListener::listen(pipes, &me(), pin, calls).unwrap();
                let monitor = listener.monitor();
                let workers = listener.shared.workers.clone();
                let (_client, mut pending) = accept_one(&name, &mut listener).await;
                let k = index_of(&mut pending);
                let worker_step = matches!(step, Step::GivingUp | Step::Parking | Step::Resuming);
                let panic_claimed = step == Step::Claimed && then == Then::Panic;
                // The connect after this connection is late: the I/O thread stops after
                // claiming it, until the worker has given up.
                if !panic_claimed {
                    PAUSES.stop_at(Step::Claimed, k);
                }
                match then {
                    Then::Panic => PAUSES.panic_at(step, k),
                    Then::DropListener if step != Step::Claimed => PAUSES.stop_at(step, k),
                    Then::DropListener => {}
                }
                drop(pending);
                if !panic_claimed {
                    PAUSES.wait_for(Step::Claimed, k);
                }
                let stopped_early = matches!(step, Step::GivingUp | Step::Parking);
                if stopped_early && then == Then::DropListener {
                    PAUSES.wait_for(step, k);
                } else if stopped_early {
                    eventually("the worker dies", || workers.is_dead(k)).await;
                } else if !panic_claimed {
                    reaches(&workers, 1, Phase::Unanswered).await;
                    if step != Step::Claimed {
                        PAUSES.go(Step::Claimed, k);
                    }
                    if then == Then::DropListener {
                        PAUSES.wait_for(step, k);
                    }
                }

                if then == Then::DropListener {
                    at_once("dropping the listener", || drop(listener));
                    let e = try_extra_instance(&name).unwrap_err();
                    assert_eq!(os_code(&e), ERROR_PIPE_BUSY, "{what}");
                    std::fs::rename(&dir, &moved).expect_err("the directory is pinned");
                    PAUSES.go(Step::Claimed, k);
                    PAUSES.go(step, k);
                    eventually("every thread ends", || all_ended(&monitor)).await;
                    {
                        let desk = workers.desk();
                        assert!(desk.finished && !desk.crashed, "{what}");
                        assert_eq!(desk.gone, PIPE_INSTANCES, "{what}");
                    }
                    assert_eq!(in_phase(&workers, Phase::Closed), PIPE_INSTANCES, "{what}");
                    eventually("the directory is free", || {
                        std::fs::rename(&dir, &moved).is_ok_and(|()| {
                            std::fs::rename(&moved, &dir).unwrap();
                            true
                        })
                    })
                    .await;
                    drop(try_extra_instance(&name).unwrap());
                    continue;
                }

                // A panic.
                let io_died = !worker_step;
                if io_died {
                    let end = timeout(Duration::from_secs(5), listener.accept()).await;
                    assert_eq!(
                        end.unwrap().err(),
                        Some(AcceptError::IoThreadDead),
                        "{what}"
                    );
                    let health = monitor.health().await;
                    assert_eq!(health.io_thread, ThreadHealth::Dead, "{what}");
                    assert_eq!(health.lost_for_good(), PIPE_INSTANCES, "{what}");
                    eventually("its worker finishes", || {
                        in_phase(&workers, Phase::Broken) >= 1
                            && in_phase(&workers, Phase::Unanswered) == 0
                    })
                    .await;
                    // If the answer was sent, it was used. Otherwise it never comes.
                    let answered = matches!(step, Step::Sent | Step::Telling);
                    let lost = usize::from(!answered);
                    assert_eq!(leaked(&listener), lost, "{what}");
                } else {
                    // Only its worker died. Its operation may still be used by Windows, so it is
                    // leaked, and only this instance is lost.
                    eventually("the worker dies", || workers.is_dead(k)).await;
                    PAUSES.go(Step::Claimed, k);
                    assert_eq!(leaked(&listener), 1, "{what}");
                    let health = monitor.health().await;
                    assert_eq!((health.broken, health.lost_for_good()), (1, 1), "{what}");
                    assert_eq!(health.io_thread, ThreadHealth::Responsive, "{what}");
                    assert_eq!(health.recovery(), Recovery::OnlyRestart);
                    listener = lock_now_works(&name, listener).await;
                    assert_eq!(listener.usable_instances(), PIPE_INSTANCES - 1);
                }
                drop(listener);
            }
        }
    });
}

// ---------------------------------------------------------------------------
// Closing
// ---------------------------------------------------------------------------

/// Closing a handle can block (here: a hook that stops a worker **before** the real
/// `CloseHandle`, so this doesn't test a call that is really stuck in the kernel). Closing only
/// happens after the listener and every connection are gone, on the workers. While the listener
/// exists, nothing is ever closed, however connections come and go, so a stuck close can't hold
/// up LockNow there. Once it is gone, a stuck close holds up only the name and the directory,
/// never a Tokio thread or another listener's LockNow.
#[test]
fn a_stuck_close_holds_only_the_name_and_the_directory() {
    static PAUSES: Pauses = Pauses::new();
    static THREADS: Mutex<Vec<String>> = Mutex::new(Vec::new());
    fn at(step: Step, index: usize) {
        if matches!(step, Step::ClosingPipe | Step::ClosingDir) {
            let thread = std::thread::current().name().unwrap_or("").to_owned();
            THREADS.lock().unwrap().push(thread);
        }
        PAUSES.arrive(step, index);
    }
    run(async {
        let root = TempDir::new();
        let (dir, moved) = (root.0.join("data"), root.0.join("moved"));
        std::fs::create_dir(&dir).unwrap();
        let is_pinned = || match std::fs::rename(&dir, &moved) {
            Err(_) => true,
            Ok(()) => {
                std::fs::rename(&moved, &dir).unwrap();
                false
            }
        };
        let name = unique_pipe();
        let pipes = create_instances(&name, &pipe_sddl(&me())).unwrap();
        let pin = Some(open_dir(&dir, true).unwrap());
        let calls = Calls { at, ..SYSTEM_CALLS };
        let mut listener = AdminListener::listen(pipes, &me(), pin, calls).unwrap();
        let monitor = listener.monitor();
        let (other_name, mut other) = with_calls(SYSTEM_CALLS);
        // Every close of this listener would stop. (The last worker closes the directory.)
        for index in 0..PIPE_INSTANCES {
            PAUSES.stop_at(Step::ClosingPipe, index);
            PAUSES.stop_at(Step::ClosingDir, index);
        }
        for _ in 0..20 {
            let (_client, pending) = accept_one(&name, &mut listener).await;
            drop(pending);
            listener = lock_now_works(&name, listener).await;
        }
        let closes = |step| {
            (0..PIPE_INSTANCES)
                .map(|i| PAUSES.passed(step, i))
                .sum::<usize>()
        };
        assert_eq!(
            closes(Step::ClosingPipe),
            0,
            "closed while the listener exists"
        );

        // Instance 0's close is stuck. The others close.
        for index in 1..PIPE_INSTANCES {
            PAUSES.forget(Step::ClosingPipe, index);
        }
        let ticks = Arc::new(AtomicUsize::new(0));
        let ticker = {
            let ticks = ticks.clone();
            tokio::spawn(async move {
                loop {
                    sleep(Duration::from_millis(5)).await;
                    ticks.fetch_add(1, Ordering::SeqCst);
                }
            })
        };
        at_once("dropping the listener", || drop(listener));
        PAUSES.wait_for(Step::ClosingPipe, 0);
        eventually("the others are closed", || {
            closes(Step::ClosingPipe) == PIPE_INSTANCES
        })
        .await;
        // The name stays (instance 0 is open), the directory stays pinned. The runtime runs,
        // and another listener serves LockNow.
        assert!(is_pinned(), "the directory was closed before an instance");
        let opened = raw_client(&name, SECURITY_IDENTIFICATION).unwrap_err();
        assert_eq!(os_code(&opened), ERROR_PIPE_BUSY, "the name is gone");
        let before = ticks.load(Ordering::SeqCst);
        for _ in 0..3 {
            other = lock_now_works(&other_name, other).await;
        }
        // Not how fast: three LockNows can take less than one tick. Only that it goes on.
        eventually("the runtime runs other tasks", || {
            ticks.load(Ordering::SeqCst) > before
        })
        .await;
        let health = monitor.health().await;
        assert_eq!(health.closed, PIPE_INSTANCES, "{health:?}");

        // Now the directory's close is stuck. Every pipe is closed, so the name is gone.
        PAUSES.go(Step::ClosingPipe, 0);
        let stopped = |i: &usize| PAUSES.is_stopped(Step::ClosingDir, *i);
        eventually("the directory's close is stuck", || {
            (0..PIPE_INSTANCES).any(|i| stopped(&i))
        })
        .await;
        let last = (0..PIPE_INSTANCES).find(stopped).unwrap();
        assert_eq!(closes(Step::ClosingDir), 1, "only the last one closes it");
        let opened = raw_client(&name, SECURITY_IDENTIFICATION).unwrap_err();
        assert_eq!(os_code(&opened), ERROR_FILE_NOT_FOUND);
        assert!(is_pinned(), "the directory was closed early");
        other = lock_now_works(&other_name, other).await;
        PAUSES.go(Step::ClosingDir, last);
        eventually("the directory is free", || !is_pinned()).await;
        eventually("every thread ends", || all_ended(&monitor)).await;
        let threads = THREADS.lock().unwrap().clone();
        assert_eq!(threads.len(), PIPE_INSTANCES + 1, "{threads:?}");
        for thread in &threads {
            let number = thread.strip_prefix("agettalk-admin-");
            assert!(
                number.is_some_and(|n| n.parse::<usize>().is_ok()),
                "{thread}"
            );
        }
        ticker.abort();
        drop(other);
    });
}

// ---------------------------------------------------------------------------
// Test directories
// ---------------------------------------------------------------------------

/// The rules for `AGETTALK_ADMIN_TEST_ROOT`, on directories that exist.
#[test]
fn test_directories_need_a_safe_root_on_drive_d() {
    use std::ffi::OsStr;
    let root = TempDir::new();
    let dir = root.0.join("real");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(root.0.join("file"), b"x").unwrap();
    let check = |path: &str| test_dir::check_root(Some(OsStr::new(path)));
    let good = dir.to_str().unwrap().to_owned();
    assert_eq!(check(&good), Ok(dir.clone()));
    assert!(check(&good.replacen("D:", "d:", 1)).is_ok());

    assert!(
        test_dir::check_root(None)
            .unwrap_err()
            .contains("is not set")
    );
    let not_set = check("").unwrap_err();
    assert!(not_set.contains("is not set") && not_set.contains(test_dir::ROOT_VARIABLE));
    for (bad, why) in [
        (r"C:\Windows".to_owned(), "drive D"),
        (good.replacen("D:", "C:", 1), "drive D"),
        (r"D:relative".to_owned(), "drive D"),
        (r"\no\drive".to_owned(), "drive D"),
        ("relative".to_owned(), "drive D"),
        (r"\\server\share\dir".to_owned(), "drive D"),
        (format!(r"\\?\{good}"), "drive D"),
        (r"D:\".to_owned(), "below D:"),
        (format!(r"{good}\."), "below D:"),
        (format!(r"{good}\..\real"), "below D:"),
        (format!(r"{good}\missing"), "does not exist"),
        (
            format!(r"{}\file", root.0.display()),
            "not a plain directory",
        ),
    ] {
        let e = check(&bad).unwrap_err();
        assert!(e.contains(why), "{bad}: {e}");
    }
    // This PC's drive D is a volume of its own, or nothing here would pass.
    let real = test_dir::DriveFacts::read(&dir);
    assert_eq!(test_dir::judge_drive(&real), Ok(()), "{real:?}");
    // Through a junction, also if it isn't the last part.
    let junction = root.0.join("junction");
    let mut mklink = Command::new("cmd");
    mklink
        .args(["/d", "/c", "mklink", "/J"])
        .args([&junction, &root.0]);
    let (code, output) = run_process(&mut mklink);
    if code != Some(0) {
        return skipped(
            "test root, junction",
            &format!("mklink /J: {code:?}, {output}"),
        );
    }
    for path in [junction.clone(), junction.join("real")] {
        let e = check(path.to_str().unwrap()).unwrap_err();
        assert!(e.contains("goes through a link"), "{e}");
    }
    std::fs::remove_dir(&junction).unwrap();
}

/// A drive D that is really something else is refused. **Only the decision is tested, with made-up
/// facts**: making a `subst` or mapped drive would change this PC. Each case changes one fact of
/// a good drive (the control), as Windows reports it for that kind of drive.
#[test]
fn a_drive_d_that_is_really_another_volume_is_refused() {
    use test_dir::{DriveFacts, judge_drive};
    let some = |s: &str| Some(s.to_owned());
    let good = DriveFacts {
        device: some(r"\Device\HarddiskVolume5"),
        drive_type: 3,
        final_root: some(r"\\?\D:\"),
        root_volume: some(r"D:\"),
        volume_d: some(r"\\?\Volume{dddddddd-0000-0000-0000-000000000000}\"),
        volume_c: some(r"\\?\Volume{cccccccc-0000-0000-0000-000000000000}\"),
    };
    assert_eq!(judge_drive(&good), Ok(()), "control");
    let lower = DriveFacts {
        final_root: some(r"\\?\d:\"),
        root_volume: some(r"d:\"),
        ..good.clone()
    };
    assert_eq!(judge_drive(&lower), Ok(()), "letters are case-insensitive");
    let cases = [
        // `subst D: C:\x`: the device is the target path, and D:\ resolves to it.
        (
            "subst",
            DriveFacts {
                device: some(r"\??\C:\x"),
                ..good.clone()
            },
        ),
        (
            "subst, resolved",
            DriveFacts {
                final_root: some(r"\\?\C:\x"),
                ..good.clone()
            },
        ),
        // A mapped network drive.
        (
            "mapped",
            DriveFacts {
                device: some(r"\Device\LanmanRedirector\;D:0000000000012345\server\share"),
                ..good.clone()
            },
        ),
        (
            "remote type",
            DriveFacts {
                drive_type: 4,
                ..good.clone()
            },
        ),
        (
            "resolved to a share",
            DriveFacts {
                final_root: some(r"\\?\UNC\server\share"),
                ..good.clone()
            },
        ),
        // A removable drive, or one that Windows doesn't know.
        (
            "removable",
            DriveFacts {
                drive_type: 2,
                ..good.clone()
            },
        ),
        // D: is a second name for drive C's volume.
        (
            "C's volume",
            DriveFacts {
                volume_d: good.volume_c.clone(),
                ..good.clone()
            },
        ),
        // The root is in a folder where another volume is mounted.
        (
            "mounted folder",
            DriveFacts {
                root_volume: some(r"D:\mnt\other\"),
                ..good.clone()
            },
        ),
    ];
    for (what, facts) in cases {
        assert!(judge_drive(&facts).is_err(), "{what}: {facts:?}");
    }
    // Whatever can't be read is refused too. There is no fallback.
    let missing = [
        DriveFacts {
            device: None,
            ..good.clone()
        },
        DriveFacts {
            final_root: None,
            ..good.clone()
        },
        DriveFacts {
            root_volume: None,
            ..good.clone()
        },
        DriveFacts {
            volume_d: None,
            ..good.clone()
        },
        DriveFacts {
            volume_c: None,
            ..good.clone()
        },
        DriveFacts::default(),
    ];
    for facts in missing {
        assert!(judge_drive(&facts).is_err(), "{facts:?}");
    }
}

/// In a real test process without the variable, a test that needs a directory fails clearly and
/// uses nothing else, although `TEMP` would work. (So this test only lets it see a folder on D.)
#[test]
fn a_test_without_a_root_fails_instead_of_using_another_folder() {
    let temp = TempDir::new();
    for value in [None, Some(r"C:\")] {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["transport::windows::tests::a_second_listener_is_refused"])
            .args(["--exact", "--test-threads=1"]);
        for name in ["TEMP", "TMP", "TMPDIR"] {
            command.env(name, &temp.0);
        }
        match value {
            Some(value) => command.env(test_dir::ROOT_VARIABLE, value),
            None => command.env_remove(test_dir::ROOT_VARIABLE),
        };
        let (code, output) = run_process(&mut command);
        assert!(output.contains("running 1 test"), "{output}");
        assert_ne!(code, Some(0), "it passed without a root: {output}");
        let why = match value {
            Some(_) => "AGETTALK_ADMIN_TEST_ROOT is not a full path on drive D",
            None => "AGETTALK_ADMIN_TEST_ROOT is not set",
        };
        assert!(output.contains(why), "{output}");
        assert_eq!(std::fs::read_dir(&temp.0).unwrap().count(), 0);
    }
}

// ---------------------------------------------------------------------------
// Stacks and panics
// ---------------------------------------------------------------------------

/// `MEMORY_BASIC_INFORMATION` on 64-bit Windows. This crate's `windows-sys` features don't
/// include memory functions, and the tests may not add any.
#[repr(C)]
#[derive(Default)]
struct MemoryInfo {
    base: usize,
    allocation_base: usize,
    allocation_protect: u32,
    partition_id: u16,
    region_size: usize,
    state: u32,
    protect: u32,
    kind: u32,
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn VirtualQuery(address: *const c_void, buffer: *mut MemoryInfo, length: usize) -> usize;
    fn SetErrorMode(mode: u32) -> u32;
}

const MEM_COMMIT: u32 = 0x1000;

/// One thread's stack: its name, and the lowest and highest address that it may use.
static STACKS: Mutex<Vec<(String, usize, usize)>> = Mutex::new(Vec::new());
/// The stack size that `recording_spawn` asks for. 0 means `system_spawn`.
static STACK_SIZE: AtomicUsize = AtomicUsize::new(0);

/// Records each thread's stack limits, from inside the thread.
fn recording_spawn(name: String, body: ThreadBody) -> io::Result<()> {
    let recorded = name.clone();
    let body = Box::new(move || {
        let (mut low, mut high) = (0, 0);
        // SAFETY: both outputs are writable. It only reads this thread's limits.
        unsafe {
            windows_sys::Win32::System::Threading::GetCurrentThreadStackLimits(&mut low, &mut high);
        }
        STACKS.lock().unwrap().push((recorded, low, high));
        body();
    });
    match STACK_SIZE.load(Ordering::SeqCst) {
        0 => system_spawn(name, body),
        size => std::thread::Builder::new()
            .name(name)
            .stack_size(size)
            .spawn(body)
            .map(drop),
    }
}

/// Bytes of `low..high` that are committed now, guard pages included.
fn committed(low: usize, high: usize) -> usize {
    let (mut at, mut total) = (low, 0);
    while at < high {
        let mut info = MemoryInfo::default();
        // SAFETY: `info` is writable and as large as given. Any address may be asked about.
        let n = unsafe { VirtualQuery(at as *const c_void, &mut info, size_of::<MemoryInfo>()) };
        assert_ne!(n, 0, "VirtualQuery: {}", last_error());
        let end = (info.base + info.region_size).min(high);
        if info.state == MEM_COMMIT {
            total += end - at.max(info.base);
        }
        at = end;
    }
    total
}

/// The listener's threads: how much address space each stack reserves, and how much memory it
/// has committed. Waits until all 17 have recorded theirs.
async fn stacks() -> Vec<(String, usize, usize)> {
    eventually("every thread runs", || {
        STACKS.lock().unwrap().len() == PIPE_INSTANCES + 1
    })
    .await;
    let stacks = STACKS.lock().unwrap().clone();
    let measured = stacks
        .iter()
        .map(|(name, low, high)| (name.clone(), high - low, committed(*low, *high)));
    measured.collect()
}

/// Every thread of the listener gets the whole [`THREAD_STACK`] as address space. (How much of
/// it is used is measured by `measure_threads`. Nothing here proves that a stack can't
/// overflow.)
#[test]
fn every_thread_reserves_the_whole_stack() {
    static ONLY_ONE: Mutex<()> = Mutex::new(());
    let _one = ONLY_ONE.lock().unwrap();
    run(async {
        STACKS.lock().unwrap().clear();
        STACK_SIZE.store(0, Ordering::SeqCst);
        let calls = Calls {
            spawn: recording_spawn,
            ..SYSTEM_CALLS
        };
        let (name, mut listener) = with_calls(calls);
        listener = lock_now_works(&name, listener).await;
        for (thread, reserved, used) in stacks().await {
            assert!(reserved >= THREAD_STACK, "{thread}: {reserved}");
            assert!(used < reserved, "{thread}: {used} of {reserved}");
        }
        assert_eq!(THREAD_STACK, 1024 * 1024);
        drop(listener);
    });
}

/// What the threads cost, with the old stack size (256 KiB) and the current one. Run it on its
/// own, as described for `measure_instances`:
/// `transport::windows::tests::workers::measure_threads`
///
/// "Committed" is what `VirtualQuery` reports as `MEM_COMMIT` inside each stack's reservation
/// (`GetCurrentThreadStackLimits`), guard pages included. It is measured after every thread has
/// started, and again after 16 LockNows, a worker's panic with its backtrace, and cleanup.
#[test]
#[ignore = "a measurement, not a test; run it on its own"]
fn measure_threads() {
    static PANIC: AtomicBool = AtomicBool::new(false);
    fn check(pipe: BorrowedHandle<'_>, user: &Sid) -> Result<PeerInfo, PeerError> {
        assert!(
            !PANIC.swap(false, Ordering::SeqCst),
            "expected by this test"
        );
        system_check(pipe, user)
    }
    run(async {
        for size in [256 * 1024, THREAD_STACK] {
            STACKS.lock().unwrap().clear();
            STACK_SIZE.store(size, Ordering::SeqCst);
            let (before, handles_before) = super::cleanup::counters();
            let calls = Calls {
                spawn: recording_spawn,
                check,
                ..SYSTEM_CALLS
            };
            let (name, mut listener) = with_calls(calls);
            let idle = stacks().await;
            let (after, handles) = super::cleanup::counters();
            for _ in 0..PIPE_INSTANCES {
                listener = lock_now_works(&name, listener).await;
            }
            let (mut client, pending) = accept_one(&name, &mut listener).await;
            client.write_all(&wire(LOCK_NOW)).unwrap();
            PANIC.store(true, Ordering::SeqCst);
            let result = pending.verify_after_first_read().await;
            assert_eq!(result.err(), Some(PeerError::WorkerGone));
            none_lost_but_one(&listener).await;
            let worked = stacks().await;
            let sum = |stacks: &[(String, usize, usize)], i: usize| -> usize {
                stacks.iter().map(|s| if i == 1 { s.1 } else { s.2 }).sum()
            };
            let most = |stacks: &[(String, usize, usize)]| stacks.iter().map(|s| s.2).max();
            println!(
                "stack {size} B, {} threads: reserved {} B in all; committed {} B in all (most \
                 {:?}) when idle, {} B (most {:?}) after the work; the listener: {} handles, \
                 private {} B (this counts every thread of the process)",
                idle.len(),
                sum(&idle, 1),
                sum(&idle, 2),
                most(&idle),
                sum(&worked, 2),
                most(&worked),
                i64::from(handles) - i64::from(handles_before),
                after.PagefileUsage as i64 - before.PagefileUsage as i64,
            );
            drop(listener);
        }
        STACK_SIZE.store(0, Ordering::SeqCst);
    });
}

/// Waits until cleanup is done, with exactly one instance lost.
async fn none_lost_but_one(listener: &AdminListener) {
    let workers = listener.shared.workers.clone();
    eventually("cleanup is done", || {
        let desk = workers.desk();
        let busy = [Phase::Cleaning, Phase::Retrying, Phase::Unanswered];
        !desk.phases.iter().any(|p| busy.contains(p)) && workers.lost(&desk) == 1
    })
    .await;
}

const HELPER_PANIC: &str = "AGETTALK_TEST_HELPER_WORKER_PANIC";

/// Not a test: the child process of the test below. A worker panics during a check, with the
/// backtrace that `RUST_BACKTRACE` asks for. Only its instance is lost, and the process goes on.
#[test]
#[ignore = "helper process for another test"]
fn helper_worker_panic() {
    static PANIC: AtomicBool = AtomicBool::new(false);
    fn check(pipe: BorrowedHandle<'_>, user: &Sid) -> Result<PeerInfo, PeerError> {
        assert!(
            !PANIC.swap(false, Ordering::SeqCst),
            "expected by this test"
        );
        system_check(pipe, user)
    }
    if std::env::var_os(HELPER_PANIC).is_none() {
        return;
    }
    // SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX, for this process only, so that a crash
    // doesn't ask Windows Error Reporting for anything. Whether that also stops every dump is
    // not known here. The test expects no crash at all.
    // SAFETY: no preconditions. It changes only this process's error mode.
    unsafe { SetErrorMode(0x1 | 0x2) };
    run(async {
        let calls = Calls {
            check,
            ..SYSTEM_CALLS
        };
        let (name, mut listener) = with_calls(calls);
        let monitor = listener.monitor();
        let (mut client, pending) = accept_one(&name, &mut listener).await;
        client.write_all(&wire(LOCK_NOW)).unwrap();
        PANIC.store(true, Ordering::SeqCst);
        let result = pending.verify_after_first_read().await;
        assert_eq!(result.err(), Some(PeerError::WorkerGone));
        none_lost_but_one(&listener).await;
        for _ in 0..3 {
            listener = lock_now_works(&name, listener).await;
        }
        let health = monitor.health().await;
        let dead = health.workers.iter().filter(|w| **w == WorkerHealth::Dead);
        assert_eq!((dead.count(), health.broken), (1, 1), "{health:?}");
        assert_eq!(listener.usable_instances(), PIPE_INSTANCES - 1);
        println!("\nHELPER DONE");
    });
}

/// A worker's panic, also with `RUST_BACKTRACE=1` and `full`, ends only that worker and loses
/// only its instance. In a child process, so that a crash would show up as one. The child's
/// temporary folders are on drive D, and it may write nothing there. Symbol servers are switched
/// off for it, so printing the backtrace downloads and caches nothing.
#[test]
fn a_worker_panic_with_a_backtrace_ends_only_its_instance() {
    for backtrace in ["1", "full"] {
        let temp = TempDir::new();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["transport::windows::tests::workers::helper_worker_panic"])
            .args(["--exact", "--ignored", "--nocapture", "--test-threads=1"])
            .env(HELPER_PANIC, "1")
            .env("RUST_BACKTRACE", backtrace)
            .env_remove("_NT_SYMBOL_PATH")
            .env_remove("_NT_ALT_SYMBOL_PATH");
        for name in ["TEMP", "TMP", "TMPDIR"] {
            command.env(name, &temp.0);
        }
        let (code, output) = run_process(&mut command);
        let what = format!("RUST_BACKTRACE={backtrace}: {output}");
        assert_eq!(code, Some(0), "{what}");
        assert!(
            output.contains("HELPER DONE") && output.contains("1 passed"),
            "{what}"
        );
        assert!(output.contains("thread 'agettalk-admin-"), "{what}");
        assert!(output.contains("expected by this test"), "{what}");
        assert!(output.contains("stack backtrace:"), "{what}");
        assert_eq!(std::fs::read_dir(&temp.0).unwrap().count(), 0, "{what}");
    }
}
