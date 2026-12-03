//! [`DirectOp`] and [`IoThread`], including failures that real Windows calls rarely cause.
//! Tests replace single functions in [`Calls`]. Each one has its own switches, because tests
//! run in parallel. Cleanup and health are in `windows_cleanup_tests.rs`. Peer checks, worker
//! threads and shutdown are in `windows_worker_tests.rs`.

use windows_sys::Win32::Foundation::ERROR_INVALID_HANDLE;

use super::threads::{attach_port, packet_arrives, raw_pipe};
use super::*;

/// A listener on the real descriptor, with these calls.
pub(super) fn with_calls(calls: Calls) -> (String, AdminListener) {
    let name = unique_pipe();
    let listener = listening_with(&name, &pipe_sddl(&me()), calls).unwrap();
    (name, listener)
}

/// States whose memory hasn't been freed, leaked or not.
pub(super) fn allocated(io: &IoThread) -> usize {
    Arc::strong_count(&io.allocated) - 1
}

pub(super) fn leaked(listener: &AdminListener) -> usize {
    listener.shared.io.leaked.load(Ordering::SeqCst)
}

pub(super) async fn accept_one(name: &str, listener: &mut AdminListener) -> (File, PendingConn) {
    let client = identified(name);
    let pending = timeout(Duration::from_secs(5), listener.accept()).await;
    (client, pending.unwrap().unwrap())
}

pub(super) async fn one_request_works(name: &str, listener: &mut AdminListener) {
    let (mut client, pending) = accept_one(name, listener).await;
    client.write_all(&wire(b"ok")).unwrap();
    let (_conn, got, _) = pending.verify_raw().await.unwrap();
    assert_eq!(got.as_bytes(), b"ok");
}

/// An I/O thread on its own, for two instances and without their workers.
pub(super) fn io_thread(calls: Calls) -> Arc<IoThread> {
    let (workers, _beats) = Workers::new(2);
    IoThread::spawn(calls, workers).unwrap()
}

/// Begins an operation and waits until it has started.
fn started(io: &Arc<IoThread>, instance: &Instance, kind: OpKind) -> DirectOp {
    let len = usize::from(kind == OpKind::Read);
    let mut op = DirectOp::begin(io, instance, kind, vec![0; len]).unwrap();
    op.wait_until_started(START_WAIT).unwrap();
    op.check();
    op
}

/// Polls once, so that the first read is pending.
fn begin_first_read(pending: &mut PendingConn) {
    let lease = pending.io.stream_mut().unwrap();
    let mut bytes = [0u8; 4];
    let mut buf = ReadBuf::new(&mut bytes);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(Pin::new(lease).poll_read(&mut cx, &mut buf).is_pending());
}

// ---------------------------------------------------------------------------
// The low bit of hEvent
// ---------------------------------------------------------------------------

/// The control's only difference: the same operation, but without the low bit.
unsafe fn start_without_low_bit(state: *mut OpState, kind: OpKind) -> Result<bool, u32> {
    // SAFETY: as in `system_start`. Nothing uses `overlapped` before it starts.
    unsafe {
        let overlapped = &raw mut (*state).overlapped;
        (*overlapped).hEvent = (*overlapped).hEvent.map_addr(|a| a & !1);
        system_start(state, kind)
    }
}

const WITHOUT_LOW_BIT: Calls = Calls {
    start: start_without_low_bit,
    ..SYSTEM_CALLS
};

static ENDED_AT_ONCE: AtomicUsize = AtomicUsize::new(0);

unsafe fn counts_immediate_ends(state: *mut OpState, kind: OpKind) -> Result<bool, u32> {
    // SAFETY: as in `system_start`.
    let started = unsafe { system_start(state, kind) };
    if started == Ok(true) {
        ENDED_AT_ONCE.fetch_add(1, Ordering::SeqCst);
    }
    started
}

/// On our own port. (The real server's pipes have none.)
#[test]
fn the_low_bit_keeps_completions_off_the_port() {
    run(async {
        let real = Calls {
            start: counts_immediate_ends,
            ..SYSTEM_CALLS
        };
        for (calls, queued) in [(real, false), (WITHOUT_LOW_BIT, true)] {
            for data_first in [false, true] {
                let io = io_thread(calls);
                let name = unique_pipe();
                let instance = Instance::new(0, raw_pipe(&name));
                let port = attach_port(&instance.pipe);
                let mut client = identified(&name);
                if data_first {
                    client.write_all(b"x").unwrap();
                }
                let before = ENDED_AT_ONCE.load(Ordering::SeqCst);
                let mut op = started(&io, &instance, OpKind::Read);
                if !queued {
                    let at_once = ENDED_AT_ONCE.load(Ordering::SeqCst) - before;
                    assert_eq!(
                        at_once,
                        usize::from(data_first),
                        "sync or async, as intended"
                    );
                }
                if !data_first {
                    assert!(op.result.is_none());
                    client.write_all(b"x").unwrap();
                }
                let end = timeout(
                    Duration::from_secs(5),
                    std::future::poll_fn(|cx| op.poll(cx)),
                );
                assert_eq!(end.await.unwrap(), Ok(1));
                assert_eq!(op.data(), b"x");
                let what = format!("low bit {}, data first {data_first}", !queued);
                assert_eq!(packet_arrives(&port, 300), queued, "{what}");
                drop(op);
                instance.close();
            }
        }
    });
}

/// How a pending operation ends.
#[derive(Debug, Clone, Copy, PartialEq)]
enum End {
    Completes,
    CancelIoEx,
    DisconnectNamedPipe,
}

/// One pending operation on a private port, and how it ended. Also returns whether a packet
/// arrived.
fn ends_on_a_port(calls: Calls, kind: OpKind, end: End) -> (Result<usize, u32>, bool) {
    let io = io_thread(calls);
    let name = unique_pipe();
    let instance = Instance::new(0, raw_pipe(&name));
    let port = attach_port(&instance.pipe);
    let mut client = (kind == OpKind::Read).then(|| identified(&name));
    let mut op = started(&io, &instance, kind);
    assert!(op.result.is_none(), "{kind:?}, {end:?}: it must be pending");
    match end {
        End::Completes => match &mut client {
            Some(client) => client.write_all(b"x").unwrap(),
            none => *none = Some(identified(&name)),
        },
        // SAFETY: it has started, and `state` is valid.
        End::CancelIoEx => unsafe { system_cancel(op.state) },
        End::DisconnectNamedPipe => system_disconnect(instance.pipe.as_handle()).unwrap(),
    }
    // SAFETY: `state` is valid, and nothing writes to `event`.
    let event = unsafe { &(*op.state).event };
    assert_eq!(
        system_wait(event.as_handle(), Duration::from_secs(5)),
        Ok(true)
    );
    op.check();
    let result = op.result.expect("its event is set");
    // Every packet for this operation is queued by the time it has ended.
    let packet = packet_arrives(&port, 300);
    drop((op, client));
    instance.close();
    (result, packet)
}

/// A connect and a read, each ending in three ways. The control is the same operation without
/// the low bit. It must queue a packet, because otherwise the check shows nothing. If it
/// doesn't, this is reported as skipped, not as passed.
#[test]
fn the_low_bit_keeps_every_kind_of_end_off_the_port() {
    run(async {
        for kind in [OpKind::Connect, OpKind::Read] {
            for end in [End::Completes, End::CancelIoEx, End::DisconnectNamedPipe] {
                let what = format!("{kind:?}, {end:?}");
                let (control_result, control) = ends_on_a_port(WITHOUT_LOW_BIT, kind, end);
                let (result, packet) = ends_on_a_port(SYSTEM_CALLS, kind, end);
                println!(
                    "{what}: low bit {result:?}, packet {packet}; \
                     control {control_result:?}, packet {control}"
                );
                assert_eq!(result.is_ok(), end == End::Completes, "{what}");
                if end == End::CancelIoEx {
                    assert_eq!(result, Err(ERROR_OPERATION_ABORTED), "{what}");
                }
                assert_eq!(result, control_result, "{what}: only the low bit differs");
                assert!(!packet, "{what}: a packet was queued");
                if !control {
                    skipped(
                        &format!("low bit, {what}"),
                        "the control queued no packet, so this shows nothing",
                    );
                }
            }
        }
    });
}

// ---------------------------------------------------------------------------
// Operations whose end can't be confirmed
// ---------------------------------------------------------------------------

const REAL: u8 = 0;
/// Cancelling does nothing, so the operation doesn't end.
const NO_CANCEL: u8 = 1;
/// Waiting for the event fails.
const WAIT_FAILS: u8 = 2;
/// The event is set, but the result contradicts it.
const CONTRADICTION: u8 = 3;

static FAULT: AtomicU8 = AtomicU8::new(REAL);

unsafe fn cancel_or_not(state: *const OpState) {
    if FAULT.load(Ordering::SeqCst) != NO_CANCEL {
        // SAFETY: as in `system_cancel`.
        unsafe { system_cancel(state) };
    }
}

fn wait_or_fail(event: BorrowedHandle<'_>, limit: Duration) -> Result<bool, u32> {
    if FAULT.load(Ordering::SeqCst) == WAIT_FAILS {
        return Err(ERROR_INVALID_HANDLE);
    }
    system_wait(event, limit)
}

unsafe fn result_or_contradiction(state: *const OpState) -> Result<usize, u32> {
    if FAULT.load(Ordering::SeqCst) == CONTRADICTION {
        return Err(ERROR_IO_INCOMPLETE);
    }
    // SAFETY: as in `system_result`.
    unsafe { system_result(state) }
}

#[test]
fn memory_is_leaked_and_the_instance_retired_if_the_end_is_not_confirmed() {
    run(async {
        let calls = Calls {
            cancel: cancel_or_not,
            wait: wait_or_fail,
            result: result_or_contradiction,
            ..SYSTEM_CALLS
        };
        for fault in [REAL, NO_CANCEL, WAIT_FAILS, CONTRADICTION] {
            let (name, mut listener) = with_calls(calls);
            let (mut client, mut pending) = accept_one(&name, &mut listener).await;
            begin_first_read(&mut pending);
            eventually("the read starts", || {
                let lease = pending.io.stream_mut().unwrap();
                let op = lease.read.as_mut().unwrap();
                op.check();
                op.starting.is_none()
            })
            .await;
            assert_eq!(allocated(&listener.shared.io), PIPE_INSTANCES);

            FAULT.store(fault, Ordering::SeqCst);
            let start = std::time::Instant::now();
            drop(pending);
            // The drop itself never waits. Only the worker waits out the limit.
            let took = start.elapsed();
            assert!(took < Duration::from_millis(500), "{fault}: {took:?}");
            let phases = || listener.shared.workers.desk().phases.clone();
            let cleaned = || !phases().contains(&Phase::Cleaning);
            eventually("it is cleaned up", cleaned).await;
            let took = start.elapsed();
            FAULT.store(REAL, Ordering::SeqCst);
            if fault == NO_CANCEL {
                assert!(took >= END_WAIT - Duration::from_millis(50), "{took:?}");
            }
            let lost = usize::from(fault != REAL);
            let broken = phases().iter().filter(|p| **p == Phase::Broken).count();
            assert_eq!(broken, lost, "fault {fault}");
            assert_eq!(leaked(&listener), lost, "fault {fault}");
            // The other idle connects, and either the leaked read or the new connect.
            assert_eq!(allocated(&listener.shared.io), PIPE_INSTANCES, "{fault}");
            assert_eq!(listener.usable_instances(), PIPE_INSTANCES - lost);
            // The client is cut off, and the slot isn't free. Other instances still work.
            cut_off(&mut client);
            let e = try_extra_instance(&name).unwrap_err();
            assert_eq!(os_code(&e), ERROR_PIPE_BUSY);
            one_request_works(&name, &mut listener).await;

            // Everything else is freed. Only the leaked memory remains.
            let io = listener.shared.io.clone();
            drop(listener);
            eventually("the rest is freed", || allocated(&io) == lost).await;
        }
    });
}

static WAIT_IS_BROKEN: AtomicBool = AtomicBool::new(false);

fn broken_wait(event: BorrowedHandle<'_>, limit: Duration) -> Result<bool, u32> {
    if WAIT_IS_BROKEN.load(Ordering::SeqCst) {
        return Err(ERROR_INVALID_HANDLE);
    }
    system_wait(event, limit)
}

/// `accept` doesn't hang when the operations' state can't be read: it reports the failure.
#[test]
fn accept_reports_operations_that_can_no_longer_be_checked() {
    run(async {
        let calls = Calls {
            wait: broken_wait,
            ..SYSTEM_CALLS
        };
        let (_name, mut listener) = with_calls(calls);
        WAIT_IS_BROKEN.store(true, Ordering::SeqCst);
        let result = timeout(Duration::from_secs(5), listener.accept()).await;
        assert_eq!(result.unwrap().err(), Some(AcceptError::AllInstancesBroken));
        assert_eq!(leaked(&listener), PIPE_INSTANCES);
        assert_eq!(allocated(&listener.shared.io), PIPE_INSTANCES);
    });
}

/// Directly: the peer check refuses while a read is unfinished, after an end that can't be
/// confirmed, and while a write is unfinished. Its control is the same connection without them.
#[test]
fn check_peer_refuses_unfinished_and_unconfirmed_operations() {
    run(async {
        let (name, mut listener) = with_calls(SYSTEM_CALLS);
        let (mut client, mut pending) = accept_one(&name, &mut listener).await;
        client.write_all(b"ab").unwrap();
        let io = listener.shared.io.clone();
        let lease = pending.io.stream_mut().unwrap();
        let mut got = [0u8; 2];
        lease.read_exact(&mut got).await.unwrap();
        assert!(lease.check_peer(2, soon()).await.is_ok(), "control");
        let refused = Some(PeerError::ReadTooFar);

        // A pending read that has read nothing.
        let mut byte = [0u8; 1];
        let mut buf = ReadBuf::new(&mut byte);
        let mut cx = Context::from_waker(Waker::noop());
        let read = Pin::new(&mut *lease).poll_read(&mut cx, &mut buf);
        assert!(read.is_pending());
        assert_eq!(lease.check_peer(2, soon()).await.err(), refused);
        // Also if it ended meanwhile, but nobody has looked at it.
        client.write_all(b"c").unwrap();
        sleep(Duration::from_millis(100)).await;
        assert_eq!(lease.check_peer(2, soon()).await.err(), refused);
        assert_eq!(lease.check_peer(3, soon()).await.err(), refused);
        // Control: once it is finished, only the number of bytes counts.
        lease.read_exact(&mut byte).await.unwrap();
        assert_eq!(lease.check_peer(2, soon()).await.err(), refused);
        assert!(lease.check_peer(3, soon()).await.is_ok(), "control");

        // An unfinished write, although nothing writes before the check.
        let instance = lease.instance.as_ref().unwrap();
        let write = DirectOp::begin(&io, instance, OpKind::Write, b"x".to_vec());
        lease.write = Some(write.unwrap());
        assert_eq!(lease.check_peer(3, soon()).await.err(), refused);
        let mut write = lease.write.take().unwrap();
        assert!(write.end(|| {}));
        drop(write);
        assert!(lease.check_peer(3, soon()).await.is_ok(), "control");

        // Something that can't be confirmed is never forgotten.
        let instance = lease.instance.as_ref().unwrap();
        instance.unconfirmed.store(true, Ordering::SeqCst);
        assert!(lease.read.is_none() && lease.write.is_none());
        assert_eq!(lease.check_peer(3, soon()).await.err(), refused);
    });
}

#[test]
fn disconnecting_twice_is_not_an_error() {
    run(async {
        let name = unique_pipe();
        let io = io_thread(SYSTEM_CALLS);
        let instance = Instance::new(0, raw_pipe(&name));
        let mut first = identified(&name);
        first.write_all(b"old").unwrap();
        for _ in 0..3 {
            system_disconnect(instance.pipe.as_handle()).unwrap();
        }
        // SAFETY: the pipe is open. This is the raw call, to show what the code relies on.
        let again = unsafe { DisconnectNamedPipe(instance.pipe.as_raw_handle()) };
        assert_eq!((again, last_error()), (0, ERROR_PIPE_NOT_CONNECTED));
        // It isn't listening, and the old bytes are gone once it is.
        let e = raw_client(&name, SECURITY_IDENTIFICATION).unwrap_err();
        assert_eq!(os_code(&e), ERROR_PIPE_BUSY);
        let connect = started(&io, &instance, OpKind::Connect);
        let mut second = identified(&name);
        second.write_all(b"n").unwrap();
        let mut read = started(&io, &instance, OpKind::Read);
        let end = std::future::poll_fn(|cx| read.poll(cx));
        assert_eq!(timeout(Duration::from_secs(5), end).await.unwrap(), Ok(1));
        assert_eq!(read.data(), b"n");
        drop((connect, read));
        instance.close();
        assert!(first.write_all(b"x").is_err());
    });
}

// ---------------------------------------------------------------------------
// Starting
// ---------------------------------------------------------------------------

/// Every state in which a caller can give up. Once the thread has answered, the caller must use
/// that answer. Before, it must wait to be told.
#[test]
fn giving_up_leaves_exactly_one_side_responsible() {
    let (answer, answered) = sync_channel(1);
    let claim = AtomicU8::new(QUEUED);
    assert_eq!(give_up(&claim, &answered), GaveUp::NeverStarts);
    assert!(!change(&claim, QUEUED, CLAIMED), "it can't start any more");

    let claim = AtomicU8::new(CLAIMED);
    assert_eq!(give_up(&claim, &answered), GaveUp::Late);
    assert!(
        !change(&claim, CLAIMED, ANSWERED),
        "the thread must tell the worker"
    );
    // Giving up again changes nothing.
    assert_eq!(give_up(&claim, &answered), GaveUp::Late);
    assert_eq!(claim.load(Ordering::SeqCst), LATE);

    for (before, result) in [
        (ANSWERED, Ok(false)),
        (ANSWERED, Ok(true)),
        (ANSWERED, Err(5)),
    ]
    .into_iter()
    // Sent, but the claim not changed yet: the answer counts, never "late" or "lost".
    .chain([(CLAIMED, Ok(false)), (LATE, Ok(true))])
    {
        answer.try_send(result).unwrap();
        let claim = AtomicU8::new(before);
        assert_eq!(give_up(&claim, &answered), GaveUp::Answered(result));
    }

    // Dropped by the I/O thread without an answer.
    drop(answer);
    let claim = AtomicU8::new(CLAIMED);
    assert_eq!(give_up(&claim, &answered), GaveUp::Lost);
    let claim = AtomicU8::new(QUEUED);
    assert_eq!(give_up(&claim, &answered), GaveUp::NeverStarts);
}

type OnStart = Box<dyn FnMut() -> Result<bool, u32>>;

thread_local! {
    /// What `scripted_start` does on this thread, which the test also calls `IoThread::start` on.
    static ON_START: std::cell::RefCell<Option<OnStart>> = const { std::cell::RefCell::new(None) };
    static STARTS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    static DISCONNECTS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Starts nothing, so the test may free the memory whatever the result says.
unsafe fn scripted_start(_: *mut OpState, _: OpKind) -> Result<bool, u32> {
    STARTS.set(STARTS.get() + 1);
    ON_START.with_borrow_mut(|f| f.as_mut().expect("this test starts nothing")())
}

fn counted_disconnect(pipe: BorrowedHandle<'_>) -> Result<(), u32> {
    DISCONNECTS.set(DISCONNECTS.get() + 1);
    system_disconnect(pipe)
}

const SCRIPTED: Calls = Calls {
    start: scripted_start,
    disconnect: counted_disconnect,
    ..SYSTEM_CALLS
};

/// Stops a thread at chosen [`Step`]s until the test lets it go on, and records every step that
/// was passed. Each test has its own. A thread that nobody lets go on goes on by itself after
/// 25 s, so a failed test leaves nothing blocked.
pub(super) struct Pauses {
    state: Mutex<PauseState>,
    changed: Condvar,
}

struct PauseState {
    /// Where to stop next, once each.
    wanted: Vec<(Step, usize)>,
    /// Stopped here now.
    stopped: Vec<(Step, usize)>,
    passed: Vec<(Step, usize)>,
    /// Panic instead of stopping.
    panic_at: Option<(Step, usize)>,
}

impl Pauses {
    pub(super) const fn new() -> Self {
        Pauses {
            state: Mutex::new(PauseState {
                wanted: Vec::new(),
                stopped: Vec::new(),
                passed: Vec::new(),
                panic_at: None,
            }),
            changed: Condvar::new(),
        }
    }

    fn state(&self) -> MutexGuard<'_, PauseState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Forgets everything from earlier rounds.
    pub(super) fn reset(&self) {
        let mut state = self.state();
        state.wanted.clear();
        state.passed.clear();
        state.panic_at = None;
        state.stopped.clear();
        self.changed.notify_all();
    }

    pub(super) fn stop_at(&self, step: Step, index: usize) {
        self.state().wanted.push((step, index));
    }

    pub(super) fn panic_at(&self, step: Step, index: usize) {
        self.state().panic_at = Some((step, index));
    }

    /// The `Calls::at` of a test calls this.
    pub(super) fn arrive(&self, step: Step, index: usize) {
        let here = (step, index);
        let mut state = self.state();
        state.passed.push(here);
        if state.panic_at.take_if(|at| *at == here).is_some() {
            drop(state);
            panic!("expected by this test: {step:?}");
        }
        let Some(i) = state.wanted.iter().position(|w| *w == here) else {
            return;
        };
        state.wanted.remove(i);
        state.stopped.push(here);
        self.changed.notify_all();
        let end = std::time::Instant::now() + Duration::from_secs(25);
        while state.stopped.contains(&here) && std::time::Instant::now() < end {
            state = self
                .changed
                .wait_timeout(state, Duration::from_millis(50))
                .unwrap()
                .0;
        }
    }

    pub(super) fn is_stopped(&self, step: Step, index: usize) -> bool {
        self.state().stopped.contains(&(step, index))
    }

    /// Waits up to 5 s until a thread stops there.
    pub(super) fn wait_for(&self, step: Step, index: usize) {
        let end = std::time::Instant::now() + Duration::from_secs(5);
        let mut state = self.state();
        while !state.stopped.contains(&(step, index)) {
            assert!(std::time::Instant::now() < end, "never stopped at {step:?}");
            state = self
                .changed
                .wait_timeout(state, Duration::from_millis(50))
                .unwrap()
                .0;
        }
    }

    /// No longer stops there, and lets go if it is stopped there now.
    pub(super) fn forget(&self, step: Step, index: usize) {
        let mut state = self.state();
        state.wanted.retain(|w| *w != (step, index));
        state.stopped.retain(|s| *s != (step, index));
        self.changed.notify_all();
    }

    pub(super) fn go(&self, step: Step, index: usize) {
        let mut state = self.state();
        state.stopped.retain(|s| *s != (step, index));
        self.changed.notify_all();
    }

    pub(super) fn passed(&self, step: Step, index: usize) -> usize {
        let state = self.state();
        state.passed.iter().filter(|p| **p == (step, index)).count()
    }
}

/// A request like the ones `DirectOp::begin` makes, and everything that its caller has. The
/// memory is only freed at the end of the test.
struct Scripted {
    request: Option<StartRequest>,
    claim: Arc<AtomicU8>,
    answered: Receiver<Result<bool, u32>>,
    state: *mut OpState,
}

impl Scripted {
    fn new(pipe: &Arc<OwnedHandle>) -> Self {
        let event = Arc::new(new_event(true).unwrap());
        let state = Box::into_raw(Box::new(OpState {
            overlapped: OVERLAPPED::default(),
            buf: Zeroizing::new(Vec::new()),
            pipe: pipe.clone(),
            event: event.clone(),
            _allocated: Arc::default(),
        }));
        let claim = Arc::new(AtomicU8::new(QUEUED));
        let (answer, answered) = sync_channel(1);
        let request = StartRequest {
            state,
            kind: OpKind::Connect,
            index: 0,
            claim: claim.clone(),
            watch: Some(Watched {
                event,
                waker: Arc::default(),
            }),
            answer: Some(answer),
        };
        Scripted {
            request: Some(request),
            claim,
            answered,
            state,
        }
    }
}

impl Drop for Scripted {
    fn drop(&mut self) {
        // SAFETY: from `Box::into_raw`. Nothing was ever started with it, and the test is done
        // with the request.
        drop(unsafe { Box::from_raw(self.state) });
    }
}

fn empty_list(workers: &Arc<Workers>) -> WatchList {
    WatchList {
        pending: Vec::new(),
        beat: Pulse::new().1,
        starts: Starts::new(workers.pulses.len()),
        accept: Arc::default(),
        workers: workers.clone(),
    }
}

/// The real `IoThread::start`, for every state that a claim can have before or during it.
#[test]
fn the_real_start_handles_every_claim_state() {
    let pipe = Arc::new(raw_pipe(&unique_pipe()));
    // Before, what the caller does during the start, and the result. Then: the state after, and
    // whether it is started, watched, and whether the worker is told. Nothing is ever
    // disconnected on this thread.
    #[rustfmt::skip]
    let cases = [
        (QUEUED,    None,       Ok(false), ANSWERED,  true,  true,  false),
        (QUEUED,    None,       Ok(true),  ANSWERED,  true,  false, false),
        (QUEUED,    None,       Err(5),    ANSWERED,  true,  false, false),
        // The caller stopped waiting: whatever the answer, the worker is told.
        (QUEUED,    Some(LATE), Ok(false), ANSWERED,  true,  true,  true),
        (QUEUED,    Some(LATE), Ok(true),  ANSWERED,  true,  false, true),
        (QUEUED,    Some(LATE), Err(5),    ANSWERED,  true,  false, true),
        // Never started, whatever it was.
        (ABANDONED, None,       Ok(false), ABANDONED, false, false, false),
        (CLAIMED,   None,       Ok(false), CLAIMED,   false, false, false),
        (ANSWERED,  None,       Ok(false), ANSWERED,  false, false, false),
        (LATE,      None,       Ok(false), LATE,      false, false, false),
    ];
    for (n, case) in cases.into_iter().enumerate() {
        let (before, during, result, after, starts, watched, told) = case;
        let (workers, _beats) = Workers::new(1);
        let mut list = empty_list(&workers);
        let mut op = Scripted::new(&pipe);
        op.claim.store(before, Ordering::SeqCst);
        let claim = op.claim.clone();
        ON_START.set(Some(Box::new(move || {
            assert_eq!(claim.load(Ordering::SeqCst), CLAIMED);
            if let Some(to) = during {
                assert!(change(&claim, CLAIMED, to));
            }
            result
        })));
        STARTS.set(0);
        DISCONNECTS.set(0);
        let request = op.request.take().unwrap();
        IoThread::start(request, &mut list, SCRIPTED);
        ON_START.set(None);

        assert_eq!(op.claim.load(Ordering::SeqCst), after, "case {n}");
        assert_eq!(STARTS.get() == 1, starts, "case {n}: started");
        assert_eq!(list.pending.len() == 1, watched, "case {n}: watched");
        assert_eq!(workers.desk().seats[0].late, told, "case {n}: told");
        assert_eq!(DISCONNECTS.get(), 0, "case {n}: disconnected here");
        // The answer is there if it was started, also if nobody will read it.
        let answer = op.answered.try_recv();
        assert_eq!(answer.ok(), starts.then_some(result), "case {n}: answer");
        assert_eq!(op.answered.try_recv(), Err(TryRecvError::Disconnected));
    }
}

/// The real `Starts` and `IoThread::start` on one thread race against the real decision to give
/// up on another. The memory is always given back exactly once: an abandoned request never
/// starts, and a started one has exactly one answer, which reaches the caller either at once or
/// after the worker was told. (The worker can also be told about an answer that the caller
/// already has. That is allowed and counted.)
///
/// **This doesn't test [`Starts::withdraw`]**: the I/O thread empties the place in every round
/// anyway, so it would pass without it. See `withdraw_*` below for that.
#[test]
fn racing_the_real_start_always_leaves_exactly_one_side_responsible() {
    const ROUNDS: u32 = 20_000;
    let pipe = Arc::new(raw_pipe(&unique_pipe()));
    let (workers, _beats) = Workers::new(1);
    let mut list = empty_list(&workers);
    let starts = list.starts.clone();
    let (mut never, mut late, mut answers, mut told_anyway) = (0, 0, 0, 0);
    let (send, rounds) = mpsc::sync_channel::<u32>(0);
    let (done, finished) = mpsc::channel();
    let thread = {
        let starts = starts.clone();
        std::thread::spawn(move || {
            for round in rounds {
                ON_START.set(Some(Box::new(move || {
                    for _ in 0..(round / 64) % 64 {
                        std::hint::spin_loop();
                    }
                    Ok(true)
                })));
                STARTS.set(0);
                for _ in 0..round % 64 {
                    std::hint::spin_loop();
                }
                if let Some(request) = starts.take(0, OpKind::Connect.place()) {
                    IoThread::start(request, &mut list, SCRIPTED);
                }
                done.send(STARTS.get()).unwrap();
            }
        })
    };
    for round in 0..ROUNDS {
        let mut op = Scripted::new(&pipe);
        let added = starts.add(op.request.take().unwrap());
        assert_eq!(added, Ok(()), "round {round}: its place wasn't free");
        send.send(round).unwrap();
        for _ in 0..(round / 7) % 200 {
            std::hint::spin_loop();
        }
        let gave_up = give_up(&op.claim, &op.answered);
        if gave_up == GaveUp::NeverStarts {
            starts.withdraw(0, OpKind::Connect, &op.claim);
        }
        let started = finished.recv_timeout(Duration::from_secs(5)).unwrap() == 1;
        let told = std::mem::take(&mut workers.desk().seats[0].late);
        // Whatever is still in the channel now. The I/O thread has finished this round.
        let rest = op.answered.try_recv().ok();
        match gave_up {
            GaveUp::NeverStarts => {
                assert!(!started && !told, "round {round}: it started after all");
                assert_eq!(rest, None);
                never += 1;
            }
            GaveUp::Late => {
                assert!(started && told, "round {round}: nobody is responsible");
                assert_eq!(rest, Some(Ok(true)), "round {round}: no answer");
                late += 1;
            }
            GaveUp::Answered(answer) => {
                assert!(started, "round {round}");
                assert_eq!(answer, Ok(true));
                assert_eq!(rest, None, "round {round}: two answers");
                answers += 1;
                told_anyway += usize::from(told);
            }
            GaveUp::Lost => panic!("round {round}: this I/O thread never drops a request"),
        }
    }
    drop(send);
    thread.join().unwrap();
    println!(
        "never started {never}, late {late}, answered {answers} (told anyway {told_anyway}) \
         of {ROUNDS}"
    );
    // Each of the three outcomes must really have happened, or a side of the race wasn't tested.
    assert!(never > 0, "it never gave up before the claim");
    assert!(
        late > 0,
        "it never gave up between the claim and the answer"
    );
    assert!(answers > 0, "the answer never came first");
}

/// The order that `withdraw` exists for, with the real I/O thread, the real `DirectOp` and its
/// real drop, step by step: the I/O thread takes R1 and stops before claiming it. R1 is
/// abandoned, R2 is added to the same place and is abandoned too. Right after each drop, the
/// place is empty, so the next request gets it, although the I/O thread hasn't gone on.
/// Withdrawing R1 never removes R2, and nothing that was abandoned ever starts. For a connect
/// (place 0) and a write (place 1).
#[test]
fn withdraw_empties_the_place_at_once_and_only_for_its_own_request() {
    static PAUSES: Pauses = Pauses::new();
    static STARTS: Mutex<Vec<OpKind>> = Mutex::new(Vec::new());
    unsafe fn start(state: *mut OpState, kind: OpKind) -> Result<bool, u32> {
        STARTS.lock().unwrap().push(kind);
        // SAFETY: as in `system_start`.
        unsafe { system_start(state, kind) }
    }
    let io = io_thread(Calls {
        start,
        at: |step, index| PAUSES.arrive(step, index),
        ..SYSTEM_CALLS
    });
    let instance = Instance::new(0, raw_pipe(&unique_pipe()));
    let place = |kind: OpKind| {
        io.starts.places(0).requests[kind.place()]
            .as_ref()
            .map(|r| r.claim.clone())
    };
    for kind in [OpKind::Connect, OpKind::Write] {
        STARTS.lock().unwrap().clear();
        PAUSES.reset();
        let begin = || DirectOp::begin(&io, &instance, kind, vec![1]).unwrap();

        // R1 is taken, and the I/O thread stops before claiming it.
        PAUSES.stop_at(Step::Taken, 0);
        let r1 = begin();
        PAUSES.wait_for(Step::Taken, 0);
        assert!(place(kind).is_none(), "{kind:?}: the I/O thread has R1");
        let r1_claim = r1.starting.as_ref().unwrap().claim.clone();
        drop(r1);
        assert_eq!(r1_claim.load(Ordering::SeqCst), ABANDONED);

        // R2 goes to the same place, and is withdrawn when it is dropped.
        let r2 = begin();
        let r2_claim = r2.starting.as_ref().unwrap().claim.clone();
        assert!(place(kind).is_some_and(|c| Arc::ptr_eq(&c, &r2_claim)));
        // Withdrawing R1 again, as a late caller would, leaves R2 alone.
        io.starts.withdraw(0, kind, &r1_claim);
        assert!(
            place(kind).is_some_and(|c| Arc::ptr_eq(&c, &r2_claim)),
            "R2 was removed"
        );
        drop(r2);
        assert!(place(kind).is_none(), "{kind:?}: R2 is still in its place");
        assert!(PAUSES.is_stopped(Step::Taken, 0), "the I/O thread went on");

        // So R3 gets the place at once.
        let mut r3 = begin();
        PAUSES.go(Step::Taken, 0);
        let started = r3.wait_until_started(START_WAIT);
        // A write on a pipe without a client may be refused. It has still started.
        assert!(
            started.is_ok()
                || matches!(started, Err(StartError::NotStarted(NotStarted::Refused(_)))),
            "{kind:?}: {started:?}"
        );
        assert!(r3.end(|| {}));
        drop(r3);
        assert_eq!(*STARTS.lock().unwrap(), [kind], "only R3 started");
        assert_eq!(PAUSES.passed(Step::Started, 0), 1);
    }

    // R1 is taken. R2 is in the place when R1 is abandoned. R2 stays, and starts.
    STARTS.lock().unwrap().clear();
    PAUSES.reset();
    PAUSES.stop_at(Step::Taken, 0);
    let r1 = DirectOp::begin(&io, &instance, OpKind::Connect, Vec::new()).unwrap();
    PAUSES.wait_for(Step::Taken, 0);
    let mut r2 = DirectOp::begin(&io, &instance, OpKind::Connect, Vec::new()).unwrap();
    drop(r1);
    assert!(
        place(OpKind::Connect).is_some(),
        "withdrawing R1 removed R2"
    );
    PAUSES.go(Step::Taken, 0);
    r2.wait_until_started(START_WAIT).unwrap();
    assert!(r2.end(|| {}));
    drop(r2);
    assert_eq!(
        *STARTS.lock().unwrap(),
        [OpKind::Connect],
        "R2 started, R1 didn't"
    );
    assert_eq!((io.leaked.load(Ordering::SeqCst), allocated(&io)), (0, 0));
    instance.close();
}

/// The same race without any control of the order: the real `DirectOp` is dropped while the
/// real I/O thread may be taking it. Right after each drop, the place is empty. Without
/// `withdraw`, an abandoned request stays there until the I/O thread gets to it, which this
/// catches whenever the drop wins. Both sides must have won in some rounds.
#[test]
fn withdraw_races_the_real_io_thread() {
    static PAUSES: Pauses = Pauses::new();
    let io = io_thread(Calls {
        at: |step, index| PAUSES.arrive(step, index),
        ..SYSTEM_CALLS
    });
    let name = unique_pipe();
    let instance = Instance::new(0, raw_pipe(&name));
    // Connected, so every connect that starts is refused at once, and its memory is free then.
    let _client = identified(&name);
    let (mut abandoned, mut started, mut leaked) = (0, 0, 0);
    for round in 0..20_000u32 {
        let leaked_before = io.leaked.load(Ordering::SeqCst);
        let op = DirectOp::begin(&io, &instance, OpKind::Connect, Vec::new()).unwrap();
        for _ in 0..(round % 400) * 2 {
            std::hint::spin_loop();
        }
        let claim = op.starting.as_ref().unwrap().claim.clone();
        drop(op);
        let request = io.starts.places(0).requests[0]
            .as_ref()
            .map(|r| r.claim.clone());
        assert!(
            request.is_none(),
            "round {round}: an abandoned request kept its place"
        );
        if io.leaked.load(Ordering::SeqCst) > leaked_before {
            // Dropped while the I/O thread was starting it, without an answer: leaked, as any
            // drop then. (Only workers end operations, and they wait for the answer.)
            leaked += 1;
        } else if claim.load(Ordering::SeqCst) == ABANDONED {
            abandoned += 1;
        } else {
            started += 1;
        }
    }
    // The I/O thread is done with all of them once it has answered a new one.
    let mut last = DirectOp::begin(&io, &instance, OpKind::Connect, Vec::new()).unwrap();
    assert!(
        last.wait_until_started(START_WAIT).is_err(),
        "it is connected"
    );
    drop(last);
    println!("abandoned {abandoned}, started {started}, dropped while starting {leaked}");
    assert!(abandoned > 0 && started > 0, "the race didn't happen");
    // Nothing that was abandoned started: every start was one of the others.
    assert_eq!(PAUSES.passed(Step::Started, 0), started + leaked + 1);
    assert_eq!(io.leaked.load(Ordering::SeqCst), leaked);
    assert_eq!(allocated(&io), leaked);
}

/// Why `ending_an_operation_while_it_is_being_taken_never_loses_its_instance` once failed with
/// `QueueFull`. While the I/O thread was paused, abandoned requests stayed in a queue for 32.
/// Here it is paused by a hook, not by chance, for far more than 32 requests. Both ways to
/// abandon one are used. Each place is for one live request, and is separate from all others.
#[test]
fn an_abandoned_request_leaves_its_place_at_once() {
    static GATE: cleanup::Gate = cleanup::Gate::new();
    static STARTS: AtomicUsize = AtomicUsize::new(0);
    unsafe fn start(state: *mut OpState, kind: OpKind) -> Result<bool, u32> {
        STARTS.fetch_add(1, Ordering::SeqCst);
        GATE.pass();
        // SAFETY: as in `system_start`.
        unsafe { system_start(state, kind) }
    }
    run(async {
        let io = io_thread(Calls {
            start,
            ..SYSTEM_CALLS
        });
        let instance = |index| Instance::new(index, raw_pipe(&unique_pipe()));
        let (paused, other, third) = (instance(0), instance(0), instance(1));
        let begin = |instance: &Instance, kind| DirectOp::begin(&io, instance, kind, vec![0]);
        let _open = GATE.close();
        let mut first = begin(&paused, OpKind::Connect).unwrap();
        eventually("the I/O thread is paused", || GATE.entered() == 1).await;

        for round in 0..200 {
            let mut op = begin(&other, OpKind::Connect)
                .unwrap_or_else(|e| panic!("round {round}: abandoned requests fill it: {e:?}"));
            if round % 2 == 0 {
                assert!(op.end(|| {}));
                assert_eq!(op.not_started, Some(NotStarted::TooSlow));
            }
            drop(op);
        }
        assert!(io.starts.take(0, 0).is_none(), "nothing abandoned is left");
        assert_eq!(allocated(&io), 1, "only the first one's memory is left");

        // A live request keeps its place. That never takes another one's.
        let mut live = begin(&other, OpKind::Connect).unwrap();
        let before = allocated(&io);
        let refused = begin(&other, OpKind::Read);
        assert_eq!(refused.err(), Some(NotStarted::PlaceTaken));
        assert_eq!(allocated(&io), before, "its memory was freed");
        assert!(!other.is_unconfirmed());
        let mut write = begin(&other, OpKind::Write).unwrap();
        let mut elsewhere = begin(&third, OpKind::Connect).unwrap();
        // Withdrawing it doesn't take away a live one either.
        io.starts.withdraw(0, OpKind::Connect, &Arc::default());

        GATE.open();
        for op in [&mut live, &mut elsewhere] {
            op.wait_until_started(START_WAIT).unwrap();
        }
        let _ = write.wait_until_started(START_WAIT); // not connected, so Windows may refuse it
        assert_eq!(STARTS.load(Ordering::SeqCst), 4, "no abandoned one started");
        for op in [&mut first, &mut live, &mut write, &mut elsewhere] {
            assert!(op.end(|| {}));
        }
        drop((first, live, write, elsewhere));
        assert_eq!((io.leaked.load(Ordering::SeqCst), allocated(&io)), (0, 0));
        [paused, other, third].into_iter().for_each(Instance::close);
    });
}

/// The same in production: the real listener and workers, dropped connections and retries. Only
/// the start limit is shorter (2 s is real). While the I/O thread is paused, they abandon more
/// requests than the old queue could hold. Then a client connects with a LockNow. Its first
/// read used to fail with `QueueFull`, so the lock was lost. Now it waits, and works once the
/// thread goes on.
#[test]
fn retries_and_dropped_connections_never_make_lock_now_fail() {
    static GATE: cleanup::Gate = cleanup::Gate::new();
    unsafe fn start(state: *mut OpState, kind: OpKind) -> Result<bool, u32> {
        GATE.pass();
        // SAFETY: as in `system_start`.
        unsafe { system_start(state, kind) }
    }
    run(async {
        let calls = Calls {
            start,
            start_wait: Duration::from_millis(20),
            ..SYSTEM_CALLS
        };
        let (name, mut listener) = with_calls(calls);
        let mut held = Vec::new();
        for _ in 0..12 {
            held.push(accept_one(&name, &mut listener).await);
        }
        let _open = GATE.close();
        drop(held.pop());
        eventually("the I/O thread is paused", || GATE.entered() == 1).await;
        let io = listener.shared.io.clone();
        let before = io.begun.load(Ordering::SeqCst);
        for (_, pending) in &mut held {
            begin_first_read(pending);
        }
        drop(held);
        let begun = || io.begun.load(Ordering::SeqCst) - before;
        let last_error = || listener.shared.workers.desk().last_error;
        eventually("many requests were abandoned", || {
            let refused = Some(NotStarted::PlaceTaken.code());
            assert_ne!(last_error(), refused, "an abandoned request kept its place");
            begun() >= 40
        })
        .await;

        let (mut client, pending) = accept_one(&name, &mut listener).await;
        client.write_all(&wire(LOCK_NOW)).unwrap();
        let mut verify = Box::pin(pending.verify_raw());
        let early = timeout(Duration::from_millis(100), &mut verify).await;
        let early = early.map(|result| result.err());
        assert!(early.is_err(), "its read failed at once: {early:?}");
        let last_error = listener.shared.workers.desk().last_error;
        assert_eq!(last_error, Some(NotStarted::TooSlow.code()));
        println!("{} requests while the I/O thread was paused", begun());
        GATE.open();
        let (_conn, first, _) = verify.await.unwrap();
        assert_eq!(first.as_bytes(), LOCK_NOW);
        // The instance whose start was claimed waited for its answer, and came back too, like
        // all others. None was lost or leaked.
        let workers = listener.shared.workers.clone();
        eventually("all others come back", || {
            let phases = workers.desk().phases.clone();
            let count = |phase| phases.iter().filter(|p| **p == phase).count();
            (count(Phase::Broken), count(Phase::InUse)) == (0, 1)
                && count(Phase::Listening) == PIPE_INSTANCES - 1
        })
        .await;
        assert_eq!(leaked(&listener), 0);
    });
}

static SLOW_START_MICROS: AtomicU64 = AtomicU64::new(0);
static STARTED: AtomicUsize = AtomicUsize::new(0);

unsafe fn slow_start(state: *mut OpState, kind: OpKind) -> Result<bool, u32> {
    let end =
        std::time::Instant::now() + Duration::from_micros(SLOW_START_MICROS.load(Ordering::SeqCst));
    while std::time::Instant::now() < end {
        std::hint::spin_loop();
    }
    // SAFETY: as in `system_start`.
    let result = unsafe { system_start(state, kind) };
    if result.is_ok() {
        STARTED.fetch_add(1, Ordering::SeqCst);
    }
    result
}

/// The whole start code around its time limit, with real operations. The limit is a parameter
/// of `Calls`, set to 5 ms here; the code is the same as with the real 2 s. A start takes from
/// 0 to 40 ms, because Windows may end the wait a whole timer tick late (about 16 ms). So it
/// ends on both sides of the limit. Each result must match what happened. A start that came too
/// late is ended exactly as its worker does once it is told: then nothing is leaked or marked.
/// (Nobody else may use these pipes.)
#[test]
fn the_start_limit_is_decided_correctly_on_both_sides() {
    run(async {
        let limit = Duration::from_millis(5);
        let calls = Calls {
            start: slow_start,
            start_wait: limit,
            ..SYSTEM_CALLS
        };
        let (workers, _beats) = Workers::new(2);
        let io = IoThread::spawn(calls, workers.clone()).unwrap();
        let (mut started, mut late) = (0, 0);
        for round in 0..160u64 {
            SLOW_START_MICROS.store(round % 41 * 1000, Ordering::SeqCst);
            let instance = Instance::new(0, raw_pipe(&unique_pipe()));
            let before = STARTED.load(Ordering::SeqCst);
            match Waiting::start(&io, instance) {
                Ok(Waiting {
                    mut connect,
                    instance,
                }) => {
                    started += 1;
                    assert!(!instance.is_unconfirmed(), "round {round}");
                    assert!(connect.end(|| {}), "round {round}");
                    drop(connect);
                    assert!(!instance.is_unconfirmed(), "round {round}");
                    instance.close();
                }
                Err(CannotListen::MayBeRunning(waiting, why)) => {
                    late += 1;
                    assert_eq!(why, MayBeRunning::Unanswered, "round {round}");
                    let Waiting {
                        mut connect,
                        instance,
                    } = *waiting;
                    // It really starts later, and the worker is told. (An earlier round may have
                    // told it about an answer that was already taken, so the flag alone isn't
                    // enough here. `racing_the_real_start...` checks the order.)
                    eventually("it starts late", || STARTED.load(Ordering::SeqCst) > before).await;
                    let mut told = false;
                    eventually("the worker is told", || {
                        told |= std::mem::take(&mut workers.desk().seats[0].late);
                        // As the worker does when it is told: take the answer, then look.
                        if told {
                            connect.check();
                        }
                        told && !connect.is_unanswered()
                    })
                    .await;
                    assert!(connect.end(|| {}), "round {round}: its end isn't confirmed");
                    drop(connect);
                    assert!(!instance.is_unconfirmed(), "round {round}");
                    instance.close();
                }
                Err(CannotListen::NotStarted(instance, reason)) => {
                    panic!("round {round}: {reason:?}, {}", instance.index);
                }
            }
        }
        println!("started in time {started}, late {late} of 160");
        assert!(started > 0 && late > 0, "the limit wasn't crossed");
        assert_eq!(io.leaked.load(Ordering::SeqCst), 0);
        assert_eq!(allocated(&io), 0);
    });
}

/// Ending an operation while the I/O thread is just taking it is normal, for example when a
/// connection is dropped right after a read began. It must never lose its instance. This races
/// `end` against the real I/O thread at different moments, and shows that both results happen:
/// abandoned in the queue, and started and then cancelled.
#[test]
fn ending_an_operation_while_it_is_being_taken_never_loses_its_instance() {
    run(async {
        let io = io_thread(SYSTEM_CALLS);
        {
            let name = unique_pipe();
            let connected = Instance::new(0, raw_pipe(&name));
            let _client = identified(&name);
            let (mut abandoned, mut cancelled) = (0, 0);
            for round in 0..20_000u32 {
                let mut op = DirectOp::begin(&io, &connected, OpKind::Read, vec![0]).unwrap();
                for _ in 0..(round % 500) * 4 {
                    std::hint::spin_loop();
                }
                assert!(op.end(|| {}), "round {round}: its end isn't confirmed");
                assert_eq!(op.lost, None, "round {round}");
                match op.not_started {
                    Some(NotStarted::TooSlow) => abandoned += 1,
                    Some(other) => panic!("round {round}: {other:?}"),
                    None => cancelled += 1,
                }
            }
            println!("abandoned {abandoned}, started and cancelled {cancelled} of 20000");
            assert!(abandoned > 0 && cancelled > 0, "the race didn't happen");
            assert!(!connected.is_unconfirmed());
            connected.close();
        }
        assert_eq!((io.leaked.load(Ordering::SeqCst), allocated(&io)), (0, 0));
    });
}

/// How a start that the I/O thread answers late ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LateEnd {
    /// A read that finds data: the call that starts it succeeds at once.
    AtOnce,
    /// A connect on a pipe that is connected already: Windows refuses it, so it never started.
    Refused,
    /// A read without data: pending until it is cancelled.
    Pending,
    /// A connect: pending, and a client connects before anyone looks at it.
    ClientMeanwhile,
    /// The I/O thread doesn't answer until the operation is dropped.
    Never,
}

/// F1 at the level of one operation, with the real I/O thread and real pipes: the start is
/// claimed, its caller gives up after the limit, and only then does the real start happen. For
/// each way in which it can end, the answer is taken, the end is confirmed by the event and
/// `GetOverlappedResult`, and only then is the memory freed and the instance unmarked. An
/// operation whose answer never comes is leaked and marks its instance.
#[test]
fn a_late_start_is_reclaimed_however_it_ends() {
    static PAUSES: Pauses = Pauses::new();
    run(async {
        let limit = Duration::from_millis(20);
        let calls = Calls {
            at: |s, i| PAUSES.arrive(s, i),
            start_wait: limit,
            ..SYSTEM_CALLS
        };
        let (workers, _beats) = Workers::new(2);
        let io = IoThread::spawn(calls, workers.clone()).unwrap();
        for end in [
            LateEnd::AtOnce,
            LateEnd::Refused,
            LateEnd::Pending,
            LateEnd::ClientMeanwhile,
            LateEnd::Never,
        ] {
            PAUSES.reset();
            workers.desk().seats[0].late = false;
            let name = unique_pipe();
            let instance = Instance::new(0, raw_pipe(&name));
            let mut client = matches!(end, LateEnd::AtOnce | LateEnd::Refused | LateEnd::Pending)
                .then(|| identified(&name));
            if end == LateEnd::AtOnce {
                client.as_mut().unwrap().write_all(b"x").unwrap();
            }
            let kind = match end {
                LateEnd::AtOnce | LateEnd::Pending => OpKind::Read,
                _ => OpKind::Connect,
            };
            PAUSES.stop_at(Step::Claimed, 0);
            let mut op = DirectOp::begin(&io, &instance, kind, vec![0; 1]).unwrap();
            PAUSES.wait_for(Step::Claimed, 0);
            let started = op.wait_until_started(limit);
            let unanswered = Err(StartError::MayBeRunning(MayBeRunning::Unanswered));
            assert_eq!(started, unanswered, "{end:?}");
            assert!(op.is_unanswered(), "{end:?}");
            assert!(!op.end(|| {}), "{end:?}: ended without an answer");
            assert!(op.is_unanswered(), "{end:?}");
            if end == LateEnd::Never {
                drop(op);
                assert!(instance.is_unconfirmed());
                assert_eq!(io.leaked.load(Ordering::SeqCst), 1);
                // It may start now. Its memory is still there.
                PAUSES.go(Step::Claimed, 0);
                continue;
            }
            PAUSES.go(Step::Claimed, 0);
            eventually("the worker is told", || workers.desk().seats[0].late).await;
            if end == LateEnd::ClientMeanwhile {
                client = Some(identified(&name));
            }
            // Looking never takes the answer. Only `check` does.
            assert!(op.is_unanswered(), "{end:?}: looking took the answer");
            op.check();
            assert!(!op.is_unanswered(), "{end:?}");
            assert!(op.end(|| {}), "{end:?}: the end isn't confirmed");
            match end {
                LateEnd::AtOnce => assert_eq!((op.result, op.data()), (Some(Ok(1)), &b"x"[..])),
                LateEnd::Refused => {
                    assert_eq!(
                        op.not_started,
                        Some(NotStarted::Refused(ERROR_PIPE_CONNECTED))
                    );
                }
                LateEnd::Pending => assert_eq!(op.result, Some(Err(ERROR_OPERATION_ABORTED))),
                LateEnd::ClientMeanwhile => assert_eq!(op.result, Some(Ok(0))),
                LateEnd::Never => unreachable!(),
            }
            drop(op);
            assert!(!instance.is_unconfirmed(), "{end:?}");
            assert_eq!(allocated(&io), 0, "{end:?}: it wasn't freed");
            assert_eq!(io.leaked.load(Ordering::SeqCst), 0, "{end:?}");
            drop(client);
            instance.close();
        }
    });
}

/// What Windows does when a pending connect's pipe is disconnected (F2 of appendix A23). **The
/// server never relies on this for safety**: a late connect is ended and confirmed before its
/// instance is disconnected. Only an instance whose end can't be confirmed relies on it, so
/// that no client gets in there (`an_unconfirmed_late_connect_is_retired...`). Microsoft's
/// documentation of `DisconnectNamedPipe` doesn't say what happens to a pending
/// `ConnectNamedPipe`, so this is **measured on this Windows build only**: the connect ends with
/// an error (printed), and nothing listens until the next connect. Racing clients either got in
/// before the disconnect and are cut off, or find nothing listening.
#[test]
fn disconnecting_a_pending_connect_ends_it_and_stops_listening() {
    run(async {
        let io = io_thread(SYSTEM_CALLS);
        let name = unique_pipe();
        let instance = Instance::new(0, raw_pipe(&name));
        let (mut busy, mut cut) = (0, 0);
        let mut codes = Vec::new();
        for round in 0..200u32 {
            let mut connect = started(&io, &instance, OpKind::Connect);
            assert!(
                connect.result.is_none(),
                "round {round}: it must be pending"
            );
            let racer = (round % 2 == 1).then(|| {
                let name = name.clone();
                std::thread::spawn(move || {
                    for _ in 0..(round % 100) * 20 {
                        std::hint::spin_loop();
                    }
                    raw_client(&name, SECURITY_IDENTIFICATION)
                })
            });
            system_disconnect(instance.pipe.as_handle()).unwrap();
            // SAFETY: `state` is valid, and nothing writes to `event`.
            let event = unsafe { &(*connect.state).event };
            let ended = system_wait(event.as_handle(), Duration::from_secs(5));
            assert_eq!(ended, Ok(true), "round {round}: the connect didn't end");
            connect.check();
            let result = connect.result.expect("its event is set");
            // Nothing listens now.
            let after = raw_client(&name, SECURITY_IDENTIFICATION);
            let e = after.expect_err("a client got in after the disconnect");
            assert_eq!(os_code(&e), ERROR_PIPE_BUSY, "round {round}");
            let got_in = match racer.map(|racer| racer.join().unwrap()) {
                Some(Ok(mut client)) => {
                    // It got in before the disconnect, and was cut off by it.
                    assert!(client.write_all(b"x").is_err(), "round {round}");
                    cut += 1;
                    true
                }
                Some(Err(e)) => {
                    assert_eq!(os_code(&e), ERROR_PIPE_BUSY, "round {round}");
                    busy += 1;
                    false
                }
                None => false,
            };
            if got_in {
                assert_eq!(result, Ok(0), "round {round}: the client ended it");
            } else {
                assert!(result.is_err(), "round {round}: {result:?}");
                if !codes.contains(&result) {
                    codes.push(result);
                }
            }
            drop(connect);
        }
        println!(
            "a pending connect ended by a disconnect: {codes:?}; racing clients: cut off \
             {cut}, nothing listening {busy}"
        );
        assert_eq!((io.leaked.load(Ordering::SeqCst), allocated(&io)), (0, 0));
        instance.close();
    });
}

/// Finished operations can't fill the list, however many new requests there are.
#[test]
fn a_full_watch_list_makes_room_by_removing_finished_operations() {
    struct Count(AtomicUsize);
    impl std::task::Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let woken = Arc::new(Count(AtomicUsize::new(0)));
    let mut list = empty_list(&Workers::new(1).0);
    for _ in 0..MAX_WATCHED {
        assert!(list.has_room());
        let waker = Arc::new(WakeSlot::default());
        waker.replace(Some(woken.clone().into()));
        let event = Arc::new(new_event(true).unwrap());
        list.pending.push(Watched { event, waker });
    }
    assert!(!list.has_room(), "none has finished");
    for watched in &list.pending[10..15] {
        set_event(&watched.event);
    }
    assert!(list.has_room());
    assert_eq!(list.pending.len(), MAX_WATCHED - 5);
    assert_eq!(woken.0.load(Ordering::SeqCst), 5);
}

// ---------------------------------------------------------------------------
// The I/O thread ends
// ---------------------------------------------------------------------------

static PANIC: AtomicBool = AtomicBool::new(false);

unsafe fn start_or_panic(state: *mut OpState, kind: OpKind) -> Result<bool, u32> {
    assert!(!PANIC.load(Ordering::SeqCst), "expected by this test");
    // SAFETY: as in `system_start`.
    unsafe { system_start(state, kind) }
}

/// `accept` is already waiting when the I/O thread ends, and must still be woken: with idle
/// instances, and (the harder case) when every instance is in use, so no operation wakes it.
#[test]
fn a_dead_io_thread_is_reported_by_a_waiting_accept() {
    run(async {
        for in_use in [2, PIPE_INSTANCES] {
            PANIC.store(false, Ordering::SeqCst);
            let calls = Calls {
                start: start_or_panic,
                ..SYSTEM_CALLS
            };
            let (name, mut listener) = with_calls(calls);
            let mut held = Vec::new();
            for _ in 0..in_use {
                held.push(accept_one(&name, &mut listener).await);
            }
            let (mut client, pending) = held.pop().unwrap();
            client.write_all(&wire(b"first")).unwrap();
            let (mut conn, _, _) = pending.verify_raw().await.unwrap();
            let monitor = listener.monitor();

            let kill = async {
                sleep(Duration::from_millis(100)).await;
                PANIC.store(true, Ordering::SeqCst);
                // Only this read's start panics.
                let read = conn.read_request(ReadDeadline::idle_from_now());
                let read = timeout(Duration::from_secs(5), read).await;
                assert!(matches!(read, Ok(Err(_))), "{read:?}");
            };
            let wait = timeout(Duration::from_secs(5), listener.accept());
            let (waited, ()) = tokio::join!(wait, kill);
            let dead = Some(AcceptError::IoThreadDead);
            assert_eq!(waited.unwrap().err(), dead, "{in_use} in use");
            let again = timeout(Duration::from_secs(5), listener.accept()).await;
            assert_eq!(again.unwrap().err(), dead);
            let health = monitor.health().await;
            assert_eq!(health.io_thread, ThreadHealth::Dead);
            assert!(health.cannot_serve_new_clients() && !health.is_healthy());
            assert_eq!(health.lost_for_good(), PIPE_INSTANCES);
            assert_eq!(health.recovery(), Recovery::OnlyRestart);

            // Later reads and writes fail too, instead of hanging. Nothing else was leaked.
            let (client, pending) = held.pop().unwrap();
            let read = timeout(Duration::from_secs(5), pending.verify_raw()).await;
            assert!(matches!(read, Ok(Err(PeerError::Frame(_)))));
            assert_eq!(leaked(&listener), 1, "only the start that panicked");
            drop((client, held, conn));
            eventually("everything that could be cleaned up is", || {
                let desk = listener.shared.workers.desk();
                !desk.phases.contains(&Phase::Cleaning)
            })
            .await;
            assert_eq!(leaked(&listener), 1);
        }
    });
}

static PANIC_ALONE: AtomicBool = AtomicBool::new(false);

unsafe fn start_or_panic_alone(state: *mut OpState, kind: OpKind) -> Result<bool, u32> {
    assert!(!PANIC_ALONE.load(Ordering::SeqCst), "expected by this test");
    // SAFETY: as in `system_start`.
    unsafe { system_start(state, kind) }
}

/// Keeps the thread that wakes it alive until the test has polled.
struct Hold {
    woken: mpsc::Sender<()>,
    polled: Mutex<mpsc::Receiver<()>>,
}

impl std::task::Wake for Hold {
    fn wake(self: Arc<Self>) {
        let _ = self.woken.send(());
        let polled = self.polled.lock().unwrap();
        let _ = polled.recv_timeout(Duration::from_secs(10));
    }
}

/// Nothing else can wake this operation. While the waker holds the dying thread, Windows can't
/// have cancelled its I/O, so only the dead flag can make the poll return.
#[test]
fn a_dying_io_thread_wakes_pending_operations_and_polling_reports_it() {
    run(async {
        let calls = Calls {
            start: start_or_panic_alone,
            ..SYSTEM_CALLS
        };
        let io = io_thread(calls);
        let pipe = Instance::new(0, raw_pipe(&unique_pipe()));
        let other = Instance::new(0, raw_pipe(&unique_pipe()));
        let mut op = started(&io, &pipe, OpKind::Connect);
        let (woken, is_woken) = mpsc::channel();
        let (polled, is_polled) = mpsc::channel();
        let waker = Waker::from(Arc::new(Hold {
            woken,
            polled: Mutex::new(is_polled),
        }));
        assert!(op.poll(&mut Context::from_waker(&waker)).is_pending());

        PANIC_ALONE.store(true, Ordering::SeqCst);
        let failed = Waiting::start(&io, other);
        let Err(CannotListen::MayBeRunning(waiting, MayBeRunning::Lost)) = failed else {
            panic!("a start that panicked may have happened, and will never be answered");
        };
        let Waiting {
            connect,
            instance: other,
        } = *waiting;
        drop(connect);

        let woken = is_woken.recv_timeout(Duration::from_secs(5));
        woken.expect("nobody woke the operation");
        assert!(op.result.is_none());
        let result = op.poll(&mut Context::from_waker(Waker::noop()));
        assert!(op.result.is_none(), "Windows hasn't cancelled it yet");
        assert_eq!(result, Poll::Ready(Err(ERROR_OPERATION_ABORTED)));
        polled.send(()).unwrap();

        // The operation itself still ends safely. Only the start that panicked was leaked.
        assert!(op.end(|| {}));
        drop(op);
        assert!(!pipe.is_unconfirmed() && other.is_unconfirmed());
        assert_eq!((io.leaked.load(Ordering::SeqCst), allocated(&io)), (1, 1));
        pipe.close();
    });
}

/// Requests that are still in the queue when the thread dies. Their tasks are woken, and it is
/// certain that they never start.
#[test]
fn queued_requests_of_a_dying_io_thread_are_woken_and_never_start() {
    static BLOCK: cleanup::Gate = cleanup::Gate::new();
    unsafe fn blocks_then_panics(_: *mut OpState, _: OpKind) -> Result<bool, u32> {
        BLOCK.pass();
        panic!("expected by this test");
    }
    struct Flag(AtomicBool);
    impl std::task::Wake for Flag {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    run(async {
        let io = io_thread(Calls {
            start: blocks_then_panics,
            ..SYSTEM_CALLS
        });
        let _open = BLOCK.close();
        let first = Instance::new(0, raw_pipe(&unique_pipe()));
        let second = Instance::new(0, raw_pipe(&unique_pipe()));
        let first_op = DirectOp::begin(&io, &first, OpKind::Connect, Vec::new()).unwrap();
        eventually("the first is claimed", || BLOCK.entered() == 1).await;
        let mut op = DirectOp::begin(&io, &second, OpKind::Connect, Vec::new()).unwrap();
        let woken = Arc::new(Flag(AtomicBool::new(false)));
        let waker = Waker::from(woken.clone());
        assert!(op.poll(&mut Context::from_waker(&waker)).is_pending());

        BLOCK.open();
        eventually("it is woken", || woken.0.load(Ordering::SeqCst)).await;
        let end = op.poll(&mut Context::from_waker(Waker::noop()));
        assert_eq!(end, Poll::Ready(Err(ERROR_OPERATION_ABORTED)));
        assert_eq!(op.not_started, Some(NotStarted::IoThreadDead));
        drop(op);
        assert!(!second.is_unconfirmed());
        second.close();
        // Only the one that panicked can't be confirmed.
        drop(first_op);
        assert!(first.is_unconfirmed());
        assert_eq!((io.leaked.load(Ordering::SeqCst), allocated(&io)), (1, 1));
        let third = Instance::new(0, raw_pipe(&unique_pipe()));
        let refused = DirectOp::begin(&io, &third, OpKind::Connect, Vec::new());
        assert_eq!(refused.err(), Some(NotStarted::IoThreadDead));
        third.close();
    });
}

struct PanickingWaker;

impl std::task::Wake for PanickingWaker {
    fn wake(self: Arc<Self>) {
        panic!("expected by this test");
    }
}

/// It would end either thread: the I/O thread wakes `accept` for a client, and a worker wakes
/// it for a returned instance.
#[test]
fn a_panicking_waker_does_not_end_a_thread() {
    run(async {
        let (name, mut listener) = with_calls(SYSTEM_CALLS);
        let waker = Waker::from(Arc::new(PanickingWaker));
        let mut cx = Context::from_waker(&waker);
        assert!(listener.poll_accept(&mut cx).is_pending());
        let client = identified(&name);
        sleep(Duration::from_millis(100)).await;
        let pending = listener.accept().await.unwrap();
        assert!(listener.poll_accept(&mut cx).is_pending());
        drop((client, pending));
        none_lost(&listener).await;
        one_request_works(&name, &mut listener).await;
        none_lost(&listener).await;
        let health = listener.monitor().health().await;
        assert!(health.is_healthy(), "{health:?}");
    });
}

/// A client gets in after an instance is created, but before `create_instances` disconnects
/// it. It must be cut off, and neither it nor its bytes may ever be accepted.
#[test]
fn a_client_from_before_the_first_disconnect_is_cut_off() {
    run(async {
        let name = unique_pipe();
        let early = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let clients = early.clone();
        CREATED.set(Some(Box::new(move |name| {
            let mut client = identified(name);
            client.write_all(&wire(b"early")).unwrap();
            clients.borrow_mut().push(client);
        })));
        let listener = listening_with(&name, &pipe_sddl(&me()), SYSTEM_CALLS);
        CREATED.set(None);
        let mut listener = listener.unwrap();

        assert_eq!(early.borrow().len(), PIPE_INSTANCES, "the hook really ran");
        let accepted = timeout(Duration::from_millis(200), listener.accept()).await;
        assert!(accepted.is_err(), "an early client was accepted");
        for client in early.borrow_mut().iter_mut() {
            client.write_all(b"x").unwrap_err();
        }
        one_request_works(&name, &mut listener).await;
    });
}
