//! The safety worker (design sections 2 and 3.1): it only ever sends `transport::lock_now`.
//!
//! - Its own thread and its own Tokio runtime, so that nothing the control worker does (a slow
//!   session, a stuck request, a long change) can hold up an emergency lock.
//! - No session, no state, no version: LockNow is the first frame on a connection of its own.
//! - Presses merge into **one slot** (a single `Notify` permit and a `pending` flag): pressing
//!   ten times while a lock is on its way sends one more lock after it, not ten.
//! - A panic inside one attempt is caught and reported as unconfirmed; the loop goes on. If the
//!   thread ends anyway, the next press starts a new one, and that press is still attempted.
//! - On close, a press that no attempt has taken yet gets one last attempt with a short limit
//!   ([`FINAL_LOCK_LIMIT`]), and the closing UI waits for it ([`CLOSE_WAIT`] at most).
//! - Nothing here decides anything. Every result goes to the UI, which shows it.

use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::task::Poll;
use std::time::Duration;

use bridge_admin::transport::{
    ConnectError, LockNowResult, NotSentReason, NothingThisTime, Unconfirmed,
};
use tokio::sync::Notify;

use super::port::AdminPort;
use super::{ConnCounter, Event, EventSink};

/// The last attempt for a press that was still waiting when the window closed.
pub const FINAL_LOCK_LIMIT: Duration = Duration::from_secs(2);
/// How long closing waits for a lock on its way and that last attempt, at most.
pub const CLOSE_WAIT: Duration = Duration::from_secs(3);

type Start = Box<dyn Fn(Arc<Shared>) -> std::io::Result<mpsc::Receiver<()>> + Send + Sync>;

struct Shared {
    slot: Notify,
    closed: AtomicBool,
    /// A press that no attempt has taken yet.
    pending: AtomicBool,
    /// An attempt is on its way.
    busy: AtomicBool,
    /// The worker's thread runs.
    alive: AtomicBool,
    /// Starts the worker's thread. Returns what ends when that thread ends.
    start: Start,
    /// Ends when the current thread ends.
    done: Mutex<Option<mpsc::Receiver<()>>>,
    /// One restart at a time.
    restarting: Mutex<()>,
    sink: EventSink,
}

#[derive(Clone)]
pub struct SafetyHandle {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for SafetyHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SafetyHandle")
            .field("alive", &self.shared.alive.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

impl SafetyHandle {
    /// The lock button or Ctrl+Shift+L. Never blocks on a lock. Presses before the worker gets
    /// to them merge into one. If the worker's thread has ended, a new one takes this press.
    pub fn press(&self) {
        self.shared.pending.store(true, Ordering::SeqCst);
        self.shared.slot.notify_one();
        if !self.shared.alive.load(Ordering::SeqCst) {
            restart(&self.shared);
        }
    }

    #[cfg(test)]
    pub fn is_alive(&self) -> bool {
        self.shared.alive.load(Ordering::SeqCst)
    }

    /// Ends the worker. A lock on its way finishes, and a press that is still waiting gets one
    /// last attempt; this waits for both, [`CLOSE_WAIT`] at most.
    pub fn close(&self) {
        let pending = self.shared.pending.load(Ordering::SeqCst);
        let wait = pending || self.shared.busy.load(Ordering::SeqCst);
        if pending && !self.shared.alive.load(Ordering::SeqCst) {
            restart(&self.shared);
        }
        self.shared.closed.store(true, Ordering::SeqCst);
        self.shared.slot.notify_one();
        if wait {
            let done = self.shared.done.lock().map(|mut d| d.take());
            if let Ok(Some(done)) = done {
                let _ = done.recv_timeout(CLOSE_WAIT);
            }
        }
    }
}

/// Starts a new thread if none runs. A press that is waiting is then taken by the new one.
fn restart(shared: &Arc<Shared>) {
    let Ok(_one) = shared.restarting.lock() else {
        return;
    };
    if shared.alive.load(Ordering::SeqCst) {
        return;
    }
    match (shared.start)(Arc::clone(shared)) {
        Ok(done) => {
            if let Ok(mut slot) = shared.done.lock() {
                *slot = Some(done);
            }
        }
        Err(e) => {
            // Nothing was written: the press can't be attempted. Say so.
            shared.pending.store(false, Ordering::SeqCst);
            let code = e.raw_os_error().and_then(|c| u32::try_from(c).ok());
            shared.sink.send(Event::Lock(LockNowResult::NothingThisTime(
                NothingThisTime::NotSent(NotSentReason::Connect(ConnectError::Thread(
                    code.unwrap_or(0),
                ))),
            )));
        }
    }
}

pub fn spawn<P: AdminPort>(
    port: Arc<P>,
    conns: ConnCounter,
    sink: EventSink,
) -> std::io::Result<SafetyHandle> {
    let start_sink = sink.clone();
    let start: Start = Box::new(move |shared| {
        start_thread(Arc::clone(&port), conns.clone(), start_sink.clone(), shared)
    });
    let shared = Arc::new(Shared {
        slot: Notify::new(),
        closed: AtomicBool::new(false),
        pending: AtomicBool::new(false),
        busy: AtomicBool::new(false),
        alive: AtomicBool::new(false),
        start,
        done: Mutex::new(None),
        restarting: Mutex::new(()),
        sink,
    });
    let done = (shared.start)(Arc::clone(&shared))?;
    if let Ok(mut slot) = shared.done.lock() {
        *slot = Some(done);
    }
    Ok(SafetyHandle { shared })
}

/// Marks the thread as ended, however it ends: normally or by a panic. A press that came in
/// while it was ending, and that no attempt took, starts a new thread at once (otherwise the
/// next press would).
struct Alive {
    shared: Arc<Shared>,
    _done: mpsc::Sender<()>,
}

impl Drop for Alive {
    fn drop(&mut self) {
        self.shared.busy.store(false, Ordering::SeqCst);
        self.shared.alive.store(false, Ordering::SeqCst);
        if self.shared.pending.load(Ordering::SeqCst) && !self.shared.closed.load(Ordering::SeqCst)
        {
            restart(&self.shared);
        }
    }
}

fn start_thread<P: AdminPort>(
    port: Arc<P>,
    conns: ConnCounter,
    sink: EventSink,
    shared: Arc<Shared>,
) -> std::io::Result<mpsc::Receiver<()>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let (done_tx, done_rx) = mpsc::channel();
    shared.alive.store(true, Ordering::SeqCst);
    let worker = Arc::clone(&shared);
    let spawned = std::thread::Builder::new()
        .name("agettalk-safety".into())
        .spawn(move || {
            let runtime = runtime;
            // Declared after the runtime, so that a panic drops it first.
            let _alive = Alive {
                shared: Arc::clone(&worker),
                _done: done_tx,
            };
            runtime.block_on(run(port, conns, worker, sink));
            // A target lookup that is still stuck must not hold this thread.
            runtime.shutdown_background();
        });
    match spawned {
        Ok(_) => Ok(done_rx),
        Err(e) => {
            shared.alive.store(false, Ordering::SeqCst);
            Err(e)
        }
    }
}

async fn run<P: AdminPort>(port: Arc<P>, conns: ConnCounter, shared: Arc<Shared>, sink: EventSink) {
    loop {
        shared.slot.notified().await;
        if shared.closed.load(Ordering::SeqCst) {
            // The last press that nobody has taken yet: one short attempt.
            if shared.pending.swap(false, Ordering::SeqCst) {
                shared.busy.store(true, Ordering::SeqCst);
                let _ = conns.next();
                let result = tokio::time::timeout(FINAL_LOCK_LIMIT, attempt(&*port))
                    .await
                    .unwrap_or(LockNowResult::Unconfirmed(Unconfirmed::TimedOut));
                sink.send(Event::Lock(result));
            }
            return;
        }
        // Busy before the press is taken, so that `close` always sees one of the two.
        shared.busy.store(true, Ordering::SeqCst);
        if !shared.pending.swap(false, Ordering::SeqCst) {
            shared.busy.store(false, Ordering::SeqCst);
            continue;
        }
        // Connection numbers go up across both workers (design section 4).
        let _ = conns.next();
        let result = attempt(&*port).await;
        shared.busy.store(false, Ordering::SeqCst);
        sink.send(Event::Lock(result));
    }
}

/// One `lock_now`. A panic inside it is caught: the lock may have been written, so it is
/// reported as unconfirmed, and the worker goes on.
async fn attempt<P: AdminPort>(port: &P) -> LockNowResult {
    let mut lock = std::pin::pin!(port.lock_now());
    let caught = std::future::poll_fn(|cx| {
        match catch_unwind(AssertUnwindSafe(|| lock.as_mut().poll(cx))) {
            Ok(Poll::Ready(result)) => Poll::Ready(Some(result)),
            Ok(Poll::Pending) => Poll::Pending,
            Err(_) => Poll::Ready(None),
        }
    })
    .await;
    caught.unwrap_or(LockNowResult::Unconfirmed(Unconfirmed::NoReply))
}
