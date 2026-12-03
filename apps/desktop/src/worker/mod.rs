//! The two workers of slice G2 (design section 2). The UI thread does no I/O: it sends
//! commands to the workers and drains their events once per frame.
//!
//! ```text
//!  UI thread ──ControlCmd──▶ control worker (sessions, polling, owner's changes)
//!      │                         │
//!      ├──press()──────────▶ safety worker (lock_now only)
//!      │                         │
//!      ◀──────── Event (one std channel, then a repaint request) ─┘
//! ```
//!
//! The lock never goes through the control worker. Both workers number their connections
//! from one [`ConnCounter`], so numbers only go up.

pub mod control;
pub mod port;
pub mod real;
pub mod safety;
#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;

use bridge_admin::proto::StateLog;
use bridge_admin::transport::LockNowResult;

use control::{ControlCmd, ControlEvent, ControlHandle};
use port::AdminPort;
use safety::SafetyHandle;

/// Connection numbers for both workers. They only go up.
#[derive(Debug, Clone, Default)]
pub struct ConnCounter(Arc<AtomicU64>);

impl ConnCounter {
    pub fn next(&self) -> u64 {
        self.0.fetch_add(1, Ordering::SeqCst) + 1
    }
}

/// Asks the UI thread to run again (`egui::Context::request_repaint`). Nothing in tests.
pub type Wake = Arc<dyn Fn() + Send + Sync>;

/// What a worker reports.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // one per reply
pub enum Event {
    Control(ControlEvent),
    /// The result of one `lock_now`, from the safety worker.
    Lock(LockNowResult),
}

#[derive(Clone)]
pub struct EventSink {
    tx: mpsc::Sender<Event>,
    wake: Wake,
}

impl EventSink {
    pub fn new(tx: mpsc::Sender<Event>, wake: Wake) -> Self {
        EventSink { tx, wake }
    }

    /// Never blocks. If the UI has gone, the event is dropped.
    pub fn send(&self, event: Event) {
        let _ = self.tx.send(event);
        (self.wake)();
    }
}

/// Both workers, as the UI thread holds them. Dropping it ends both: the control worker when
/// its channel closes, the safety worker after a lock on its way and one last attempt for a
/// press still waiting. Dropping waits for those, `safety::CLOSE_WAIT` at most.
pub struct Workers {
    control: ControlHandle,
    safety: SafetyHandle,
    events: mpsc::Receiver<Event>,
}

impl Workers {
    /// `log` is the one `StateLog` of this process: the UI keeps a clone for the view-model.
    pub fn start<P: AdminPort>(port: Arc<P>, log: StateLog, wake: Wake) -> std::io::Result<Self> {
        let (tx, events) = mpsc::channel();
        let conns = ConnCounter::default();
        let safety = safety::spawn(
            Arc::clone(&port),
            conns.clone(),
            EventSink::new(tx.clone(), Arc::clone(&wake)),
        )?;
        let control = control::spawn(port, log, conns, EventSink::new(tx, wake))?;
        Ok(Workers {
            control,
            safety,
            events,
        })
    }

    /// The emergency lock: straight to the safety worker.
    pub fn press_lock(&self) {
        self.safety.press();
    }

    pub fn send(&self, cmd: ControlCmd) {
        self.control.send(cmd);
    }

    /// Everything reported since the last call. Never blocks.
    pub fn drain(&self) -> Vec<Event> {
        self.events.try_iter().collect()
    }
}

impl Drop for Workers {
    fn drop(&mut self) {
        self.safety.close();
    }
}
