//! Points where tests can pause the daemon to set up a race without sleeping. Without the
//! `test-hooks` feature, [`Hooks`] is empty and [`Hooks::at`] does nothing.

#[cfg(feature = "test-hooks")]
use std::sync::{Arc, Mutex};

#[cfg(feature = "test-hooks")]
use tokio::sync::oneshot;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookPoint {
    /// An accepted lock save, before it queues for `emergency_writes`.
    LockSave,
    /// An accepted unlock, before it queues for `emergency_writes`.
    Unlock,
    /// A write of the emergency state has started, but has not reached the storage queue.
    EmergencyWrite,
    /// An accepted revocation or withdrawal save, before it reaches the storage queue.
    RevocationSave,
    /// An accepted approval, before anything else.
    Approve,
    /// A pairing status response was built, but not sent.
    StatusBuilt,
    /// An accepted read, before it reaches the storage queue.
    Read,
    /// The audit entry of a rejection, before it reaches the storage queue.
    RejectionRecord,
    /// The store is about to be closed. Pausing here is a close that is stuck.
    StoreClose,
    /// The store has closed, but that has not been recorded yet.
    StoreClosed,
    /// For [`Hooks::sync`]: a WebSocket is about to send its first message.
    WsStart,
    /// For [`Hooks::sync`]: a WebSocket's tick is about to be handled.
    WsTick,
    /// For [`Hooks::sync`]: a WebSocket has received something, but not looked at it.
    WsReceived,
    /// For [`Hooks::sync`]: a WebSocket has handled a message, but not sent the reply.
    WsHandled,
    /// For [`Hooks::sync`]: the response to an HTTP request is ready, but not handed to hyper.
    HttpHandled,
    /// For [`Hooks::sync`]: under the `Saves` mutex, right after the phase changed to draining.
    /// A panic here poisons that mutex.
    InDrain,
    /// For [`Hooks::sync`]: a shutdown has begun to drain, but the network, the connections and
    /// the pairing have not been stopped yet.
    AfterDrain,
}

#[derive(Clone, Default)]
pub struct Hooks {
    #[cfg(feature = "test-hooks")]
    pauses: Arc<Mutex<Vec<Armed>>>,
    #[cfg(feature = "test-hooks")]
    calls: Arc<Mutex<Vec<(HookPoint, Call)>>>,
}

#[cfg(feature = "test-hooks")]
type Call = Box<dyn FnOnce() + Send>;

#[cfg(feature = "test-hooks")]
struct Armed {
    point: HookPoint,
    /// `None` panics instead of pausing.
    pause: Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>,
}

/// One pause. Dropping it, or only `release`, lets the paused task continue.
#[cfg(feature = "test-hooks")]
pub struct Pause {
    pub reached: oneshot::Receiver<()>,
    pub release: oneshot::Sender<()>,
}

impl Hooks {
    #[cfg(feature = "test-hooks")]
    pub async fn at(&self, point: HookPoint) {
        let armed = {
            let mut pauses = self.pauses.lock().unwrap_or_else(|p| p.into_inner());
            let i = pauses.iter().position(|a| a.point == point);
            i.map(|i| pauses.remove(i))
        };
        match armed.map(|a| a.pause) {
            None => {}
            Some(Some((reached, release))) => {
                let _ = reached.send(());
                let _ = release.await;
            }
            Some(None) => panic!("injected panic at {point:?}"),
        }
    }

    #[cfg(not(feature = "test-hooks"))]
    pub async fn at(&self, _point: HookPoint) {}

    /// Like [`Self::at`], but for places where a pause would give way to another task, which is
    /// exactly what must not happen there. Runs what [`Self::call_next`] has set up.
    #[cfg(feature = "test-hooks")]
    pub fn sync(&self, point: HookPoint) {
        let call = {
            let mut calls = self.calls.lock().unwrap_or_else(|p| p.into_inner());
            let i = calls.iter().position(|(p, _)| *p == point);
            i.map(|i| calls.remove(i).1)
        };
        if let Some(call) = call {
            call();
        }
    }

    #[cfg(not(feature = "test-hooks"))]
    pub fn sync(&self, _point: HookPoint) {}

    /// Run `call` in the next task that reaches `point` with [`Self::sync`], once.
    #[cfg(feature = "test-hooks")]
    pub fn call_next(&self, point: HookPoint, call: impl FnOnce() + Send + 'static) {
        let mut calls = self.calls.lock().unwrap_or_else(|p| p.into_inner());
        calls.push((point, Box::new(call)));
    }

    /// Pause the next task that reaches `point` (one task per call).
    #[cfg(feature = "test-hooks")]
    pub fn pause_next(&self, point: HookPoint) -> Pause {
        let (reached_tx, reached) = oneshot::channel();
        let (release, release_rx) = oneshot::channel();
        self.arm(point, Some((reached_tx, release_rx)));
        Pause { reached, release }
    }

    /// Make the next task that reaches `point` panic.
    #[cfg(feature = "test-hooks")]
    pub fn panic_next(&self, point: HookPoint) {
        self.arm(point, None);
    }

    #[cfg(feature = "test-hooks")]
    fn arm(&self, point: HookPoint, pause: Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>) {
        self.pauses
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(Armed { point, pause });
    }
}
