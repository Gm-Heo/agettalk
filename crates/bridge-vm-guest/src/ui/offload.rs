//! UI Automation off the serving thread: the requests run on a worker thread (its own COM
//! apartment, made there), and the serving thread waits for an answer at most [`Offload`]'s
//! `wait`. A worker that does not answer in time (a hung window, a huge tree) is left behind: it
//! ends by itself once its call returns, its answer goes nowhere, and the next request starts a
//! new worker (so the references of the earlier trees are gone). At most `max_threads` workers
//! live at once; past that, requests are refused at once until a stuck one ends.

use std::cell::Cell;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

use bridge_vm::guest_proto::{GuestErrorCode, GuestRequest, GuestResponse};

use crate::sys::Fault;

/// Answers the requests on the worker (made on the worker; it need not be `Send`).
pub type Handler = Box<dyn FnMut(&GuestRequest) -> GuestResponse>;
/// Makes a worker's [`Handler`], on the worker thread.
pub type Start = Arc<dyn Fn() -> Result<Handler, Fault> + Send + Sync>;

struct Job {
    req: GuestRequest,
    reply: mpsc::SyncSender<GuestResponse>,
    /// When the serving thread stops waiting for this job's answer.
    deadline: Instant,
}

thread_local! {
    /// The running job's [`Job::deadline`] (on a worker thread).
    static DEADLINE: Cell<Option<Instant>> = const { Cell::new(None) };
}

/// On a worker: when the serving thread stops waiting for the job that runs now (`None`
/// elsewhere). Work that must not happen after its caller gave up (typing a saved login) checks
/// it right before.
pub fn job_deadline() -> Option<Instant> {
    DEADLINE.with(Cell::get)
}

/// Counts a live worker; given back when the worker ends (also on a panic).
struct Live(Arc<AtomicUsize>);

impl Drop for Live {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

pub const TIMED_OUT: &str = "the window did not answer UI Automation in time (it may be busy or hung); the action may still happen later, and earlier refs are gone: take ui.tree again";
pub const STILL_STUCK: &str = "UI Automation is still stuck on earlier requests to a window that does not answer; try again later";

pub struct Offload {
    start: Start,
    tx: Option<mpsc::Sender<Job>>,
    live: Arc<AtomicUsize>,
    wait: Duration,
    max_threads: usize,
}

impl Offload {
    pub fn new(start: Start, wait: Duration, max_threads: usize) -> Self {
        Offload {
            start,
            tx: None,
            live: Arc::new(AtomicUsize::new(0)),
            wait,
            max_threads: max_threads.max(1),
        }
    }

    /// Workers alive now (the current one and any left behind).
    pub fn live(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }

    /// Runs `req` on the worker; never waits longer than `wait` for it.
    pub fn run(&mut self, req: GuestRequest) -> GuestResponse {
        let tx = match &self.tx {
            Some(tx) => tx.clone(),
            None => match self.spawn() {
                Ok(tx) => tx,
                Err(f) => return f.into_response(),
            },
        };
        let (reply, answer) = mpsc::sync_channel(1);
        let deadline = Instant::now() + self.wait;
        if tx
            .send(Job {
                req,
                reply,
                deadline,
            })
            .is_err()
        {
            self.tx = None;
            return Fault::failed("the UI Automation worker ended; try again").into_response();
        }
        match answer.recv_timeout(self.wait) {
            Ok(r) => r,
            Err(RecvTimeoutError::Timeout) => {
                // Left behind: it ends when its call returns and it finds no more requests.
                self.tx = None;
                Fault::new(GuestErrorCode::Timeout, TIMED_OUT).into_response()
            }
            Err(RecvTimeoutError::Disconnected) => {
                self.tx = None;
                Fault::failed(
                    "the UI Automation worker failed; earlier refs are gone: take ui.tree again",
                )
                .into_response()
            }
        }
    }

    fn spawn(&mut self) -> Result<mpsc::Sender<Job>, Fault> {
        if self.live.load(Ordering::SeqCst) >= self.max_threads {
            return Err(Fault::new(GuestErrorCode::Timeout, STILL_STUCK));
        }
        let (tx, rx) = mpsc::channel::<Job>();
        self.live.fetch_add(1, Ordering::SeqCst);
        let live = Live(self.live.clone());
        let start = self.start.clone();
        let spawned = std::thread::Builder::new()
            .name("ui-automation".into())
            .spawn(move || {
                let _live = live;
                let mut handler = start();
                for job in rx {
                    DEADLINE.with(|d| d.set(Some(job.deadline)));
                    let resp = match &mut handler {
                        Ok(h) => h(&job.req),
                        Err(f) => f.clone().into_response(),
                    };
                    DEADLINE.with(|d| d.set(None));
                    let _ = job.reply.send(resp);
                }
                // The handler (and its COM objects) goes before the thread ends.
                drop(handler);
            });
        // A failed spawn dropped the closure, and `Live` with it.
        spawned.map_err(|e| Fault::failed(format!("the UI Automation worker: {e}")))?;
        self.tx = Some(tx.clone());
        Ok(tx)
    }
}
