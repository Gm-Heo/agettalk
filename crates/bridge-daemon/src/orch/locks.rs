//! Project write locks of this boot (`bridge_rooms::tasks::ProjectLocks`, design §5) behind one
//! short mutex, and the guard a lane asks right before it writes a task's input.
//!
//! **Limit (stated, T78):** a lock orders only the inputs the Bridge writes. A CLI that is already
//! running can write files by itself; nothing here prevents that (no isolation).
//!
//! # Lock order
//! A lane checks a [`RunGuard`] with its room's `Shared` mutex held, so the order is: room
//! `Shared` → [`LockTable`]. The orchestrator never calls a lane, the store or the group while it
//! holds the [`LockTable`] (every method here takes and releases it at once).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

use bridge_rooms::tasks::{Acquired, Fence, LockError, LockTick, Mode, ProjectLocks, TaskId};

/// Asked under the room lock right before a task's input is written: `false` fails the item
/// (`stale`) and nothing is written.
pub trait FenceCheck: Send + Sync {
    fn still_valid(&self) -> bool;
}

/// [`ProjectLocks`] of this boot behind one mutex.
#[derive(Debug)]
pub struct LockTable {
    inner: Mutex<ProjectLocks>,
}

impl LockTable {
    /// `boot_nonce`: random per boot, so no fence of an earlier boot is ever valid.
    pub fn new(boot_nonce: u64) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(ProjectLocks::new(boot_nonce)),
        })
    }

    fn g(&self) -> MutexGuard<'_, ProjectLocks> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn acquire(
        &self,
        task: &TaskId,
        project: &str,
        mode: Mode,
        ancestors: &[TaskId],
        now_ms: u64,
    ) -> Result<Acquired, LockError> {
        self.g().acquire(task, project, mode, ancestors, now_ms)
    }

    pub fn poll(&self, task: &TaskId, now_ms: u64) -> Result<Option<Fence>, LockError> {
        self.g().poll(task, now_ms)
    }

    pub fn check_fence(&self, task: &TaskId, project: &str, fence: Fence) -> bool {
        self.g().check_fence(task, project, fence)
    }

    pub fn handoff(
        &self,
        parent: &TaskId,
        child: &TaskId,
        project: &str,
    ) -> Result<Fence, LockError> {
        self.g().handoff(parent, child, project)
    }

    pub fn release(&self, task: &TaskId, now_ms: u64) -> Result<LockTick, LockError> {
        self.g().release(task, now_ms)
    }

    pub fn expire(&self, now_ms: u64) -> Result<LockTick, LockError> {
        self.g().expire(now_ms)
    }
}

/// The guard of one run's input: valid while the run is live and (rw) its fence is still the
/// task's current fence of this boot.
#[derive(Debug)]
pub struct RunGuard {
    task: TaskId,
    fence: Mutex<Option<(String, Fence)>>,
    locks: Weak<LockTable>,
    live: AtomicBool,
}

impl RunGuard {
    pub fn new(task: TaskId, fence: Option<(String, Fence)>, locks: &Arc<LockTable>) -> Arc<Self> {
        Arc::new(Self {
            task,
            fence: Mutex::new(fence),
            locks: Arc::downgrade(locks),
            live: AtomicBool::new(true),
        })
    }

    /// The run ended (terminal, cancelled, unknown delivery): nothing more is written for it.
    pub fn end(&self) {
        self.live.store(false, Ordering::SeqCst);
    }

    /// The task got a new fence (a parent back from its handoff).
    pub fn refence(&self, project: &str, fence: Fence) {
        *self.fence.lock().unwrap_or_else(|p| p.into_inner()) = Some((project.to_owned(), fence));
    }

    pub fn fence(&self) -> Option<Fence> {
        self.fence
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(|(_, f)| *f)
    }
}

impl FenceCheck for RunGuard {
    fn still_valid(&self) -> bool {
        if !self.live.load(Ordering::SeqCst) {
            return false;
        }
        let fence = self.fence.lock().unwrap_or_else(|p| p.into_inner()).clone();
        match fence {
            None => true,
            Some((project, f)) => self
                .locks
                .upgrade()
                .is_some_and(|l| l.check_fence(&self.task, &project, f)),
        }
    }
}
