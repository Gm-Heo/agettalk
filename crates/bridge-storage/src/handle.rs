//! Async front end. One dedicated thread owns the store (SQLite connection, keys, directory
//! lock), so no disk or DPAPI call ever runs on the Tokio event loop. The job queue is bounded:
//! when it is full, callers wait without blocking a thread.

use bridge_security::registry::DeviceRecord;
use bridge_security::update::UpdateState;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use time::OffsetDateTime;
use tokio::sync::{mpsc, oneshot, watch};

use crate::db::AuditEntry;
use crate::store::{Loaded, OpenError, RevokeResult, Store, StoreCause, StoreError, StoreOptions};

const QUEUE: usize = 32;

type Job = Box<dyn FnOnce(&mut Store) + Send>;

enum Msg {
    Run(Job),
    Close,
}

/// How the storage worker ended. Known only once its thread has really ended, see [`spawn`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkerEnd {
    /// It dropped the store, which closes the database and then releases the directory. Or it
    /// never had one, because the store did not open.
    Finished,
    /// It panicked. So it is not known whether the database was closed, and nothing can be saved
    /// any more.
    Died,
}

/// Run `worker` on a thread of its own. A second thread only joins it. So the end is reported
/// once **no code of the worker can run any more**, even after a panic: `JoinHandle::join` waits
/// for the thread itself (on Windows with `WaitForSingleObject`). An answer from the worker, or
/// its closed queue, would not prove that. If the worker never ends, this reports nothing.
/// Nothing is polled, and no store call is needed.
fn spawn(worker: impl FnOnce() + Send + 'static) -> io::Result<watch::Receiver<Option<WorkerEnd>>> {
    let (tx, ended) = watch::channel(None);
    std::thread::Builder::new()
        .name("agettalk-store-end".into())
        .spawn(move || {
            let thread = std::thread::Builder::new().name("agettalk-store".into());
            let end = match thread.spawn(worker).map(|worker| worker.join()) {
                Ok(Ok(())) => WorkerEnd::Finished,
                Ok(Err(_panic)) => WorkerEnd::Died,
                // It never started, so it never used anything. Its answer is missing.
                Err(_) => WorkerEnd::Finished,
            };
            tx.send_replace(Some(end));
        })?;
    Ok(ended)
}

/// Waits until the worker's thread has ended. Never returns if that cannot be proven.
async fn wait_for_end(mut ended: watch::Receiver<Option<WorkerEnd>>) -> WorkerEnd {
    if let Ok(end) = ended.wait_for(Option::is_some).await
        && let Some(end) = *end
    {
        return end;
    }
    std::future::pending().await
}

/// Handle to the storage worker. When every clone is gone, the worker finishes the queued jobs
/// and releases the data directory; [`StoreHandle::close`] does the same and waits for it.
///
/// Dropping a call's future does not cancel a job that is already queued.
#[derive(Clone)]
pub struct StoreHandle {
    tx: mpsc::Sender<Msg>,
    /// Set before the worker is asked to stop. If it is gone without this, it died.
    closing: Arc<AtomicBool>,
    /// `None` until the worker's thread has ended.
    ended: watch::Receiver<Option<WorkerEnd>>,
}

impl StoreHandle {
    /// Open the store, or create it if the data directory is empty. See [`OpenError`]. When this
    /// returns an error, the worker's thread has ended.
    pub async fn open(opts: StoreOptions) -> Result<(Self, Loaded), OpenError> {
        let (tx, mut rx) = mpsc::channel::<Msg>(QUEUE);
        let (opened_tx, opened_rx) = oneshot::channel();
        let ended = spawn(move || {
            let mut store = match Store::open(opts) {
                Ok((store, loaded)) => {
                    if opened_tx.send(Ok(loaded)).is_err() {
                        return;
                    }
                    store
                }
                Err(e) => {
                    let _ = opened_tx.send(Err(e));
                    return;
                }
            };
            while let Some(msg) = rx.blocking_recv() {
                match msg {
                    Msg::Run(job) => job(&mut store),
                    // Refuse new jobs, and finish the ones already accepted. Then this loop ends,
                    // and the store is dropped.
                    Msg::Close => rx.close(),
                }
            }
        })
        .map_err(|_| OpenError::Worker)?;
        match opened_rx.await.unwrap_or(Err(OpenError::Worker)) {
            Ok(loaded) => {
                let closing = Arc::default();
                Ok((Self { tx, closing, ended }, loaded))
            }
            Err(e) => {
                wait_for_end(ended).await;
                Err(e)
            }
        }
    }

    /// A worker that died never comes back, so that is permanent. Only a requested close is a
    /// normal `Closed`.
    fn died_cause() -> StoreCause {
        StoreCause::permanent("the storage worker stopped")
    }

    async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Store) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<T, StoreError> {
        let (tx, rx) = oneshot::channel();
        let job: Job = Box::new(move |store| {
            let _ = tx.send(f(store));
        });
        if self.tx.send(Msg::Run(job)).await.is_err() {
            // The job was never accepted, so nothing was written in either case.
            return Err(if self.closing.load(Ordering::SeqCst) {
                StoreError::Closed
            } else {
                StoreError::NotSaved(Self::died_cause())
            });
        }
        // Accepted but never answered: the worker died, possibly mid-write.
        rx.await
            .map_err(|_| StoreError::Unknown(Self::died_cause()))?
    }

    /// Returns `Ok` only once the registration is on disk. Never deliver a certificate before.
    pub async fn register_device(&self, rec: DeviceRecord) -> Result<(), StoreError> {
        self.run(move |s| s.register_device(rec)).await
    }

    /// Idempotent. On any error the device may be active again after a restart: retry.
    pub async fn revoke_device(
        &self,
        device_id: &str,
        at: OffsetDateTime,
    ) -> Result<RevokeResult, StoreError> {
        let id = device_id.to_string();
        self.run(move |s| s.revoke_device(&id, at)).await
    }

    /// Change the room records in one commit. `Ok` only once it is on disk.
    pub async fn save_rooms(&self, ops: Vec<crate::rooms::RoomsOp>) -> Result<(), StoreError> {
        self.run(move |s| s.save_rooms(ops)).await
    }

    /// [`Self::save_rooms`] with one audit entry in the same commit.
    pub async fn save_rooms_audited(
        &self,
        ops: Vec<crate::rooms::RoomsOp>,
        note: crate::db::AuditNote,
    ) -> Result<(), StoreError> {
        self.run(move |s| s.save_rooms_audited(ops, note)).await
    }

    /// A new execution profile with one audit entry, in one commit. `Ok` only once it is on disk.
    pub async fn create_exec_profile(
        &self,
        record: crate::exec_profiles::ExecProfileRecord,
        note: crate::db::AuditNote,
    ) -> Result<(), StoreError> {
        self.run(move |s| s.create_exec_profile(record, note)).await
    }

    /// Replace an execution profile whose digest is still `expected_digest`, with one audit
    /// entry, in one commit.
    pub async fn update_exec_profile(
        &self,
        expected_digest: [u8; 32],
        record: crate::exec_profiles::ExecProfileRecord,
        note: crate::db::AuditNote,
    ) -> Result<(), StoreError> {
        self.run(move |s| s.update_exec_profile(expected_digest, record, note))
            .await
    }

    /// The state of an execution profile whose digest is still `expected_digest`, with one audit
    /// entry, in one commit.
    pub async fn set_exec_profile_state(
        &self,
        id: &str,
        expected_digest: [u8; 32],
        state: crate::exec_profiles::ExecStateRecord,
        reasons: Vec<String>,
        note: crate::db::AuditNote,
    ) -> Result<(), StoreError> {
        let id = id.to_string();
        self.run(move |s| s.set_exec_profile_state(&id, expected_digest, state, reasons, note))
            .await
    }

    /// Every execution profile, as last committed.
    pub async fn exec_profiles(&self) -> Result<crate::exec_profiles::ExecProfiles, StoreError> {
        self.run(|s| Ok(s.exec_profiles())).await
    }

    /// Save the `history.db` checkpoint. `Ok` only once it is on disk. See
    /// [`crate::history::History::checkpoint`] for when to call this. A `Refused` that says the
    /// checkpoint "must not go backwards" means the store already holds a newer value: treat it as
    /// saved.
    pub async fn save_history_checkpoint(
        &self,
        checkpoint: crate::history::HistoryCheckpoint,
    ) -> Result<(), StoreError> {
        self.run(move |s| s.save_history_checkpoint(checkpoint))
            .await
    }

    /// One audit entry. `Ok` only once it is on disk.
    pub async fn record_audit(&self, note: crate::db::AuditNote) -> Result<(), StoreError> {
        self.run(move |s| s.record_audit(note)).await
    }

    /// The network settings with one audit entry, in one commit. `Ok` only once it is on disk.
    pub async fn save_network(
        &self,
        settings: crate::network::NetworkSettings,
        note: crate::db::AuditNote,
    ) -> Result<(), StoreError> {
        self.run(move |s| s.save_network(settings, note)).await
    }

    /// One permission of an active device, with one audit entry, in one commit.
    pub async fn set_device_permission(
        &self,
        device_id: &str,
        permission: &'static str,
        on: bool,
        note: crate::db::AuditNote,
    ) -> Result<(), StoreError> {
        let id = device_id.to_string();
        self.run(move |s| s.set_device_permission(&id, permission, on, note))
            .await
    }

    pub async fn set_emergency(&self, locked: bool, at: OffsetDateTime) -> Result<(), StoreError> {
        self.run(move |s| s.set_emergency(locked, at)).await
    }

    pub async fn record_pairing_rejected(&self, at: OffsetDateTime) -> Result<(), StoreError> {
        self.run(move |s| s.record_pairing_rejected(at)).await
    }

    /// Input for `bridge_security::update::verify_manifest`.
    pub async fn update_state(&self) -> Result<UpdateState, StoreError> {
        self.run(|s| Ok(s.update_state())).await
    }

    pub async fn record_update_state(&self, new: UpdateState) -> Result<(), StoreError> {
        self.run(move |s| s.record_update_state(new)).await
    }

    /// The newest `limit` entries, oldest first.
    pub async fn audit_log(&self, limit: usize) -> Result<Vec<AuditEntry>, StoreError> {
        self.run(move |s| s.audit_log(limit)).await
    }

    /// Waits until the worker has ended. Returns why nothing can be saved any more if it died, and
    /// `None` if it ended normally. This also notices a worker that dies while nobody calls the
    /// store, and makes no store call itself. But it only notices one that has **ended**: a stuck
    /// worker, even one that is stuck while it panics, looks like a working one. This future
    /// holds no handle, so it does not keep the store open.
    pub fn died(&self) -> impl Future<Output = Option<StoreCause>> + Send + use<> {
        let ended = self.ended.clone();
        async move {
            match wait_for_end(ended).await {
                WorkerEnd::Finished => None,
                WorkerEnd::Died => Some(Self::died_cause()),
            }
        }
    }

    /// Finish accepted jobs, close the database and release the data directory. Later calls on
    /// any clone return [`StoreError::Closed`].
    ///
    /// **Returns only once the worker's thread has ended**, even if another call has already
    /// asked for it. From then on, nothing uses SQLCipher any more. It never returns while the
    /// worker is stuck. The error means that the worker died, so it is not known whether it
    /// closed the database.
    pub async fn close(&self) -> Result<(), StoreCause> {
        // Before the message, so no call can see the closed queue without seeing this.
        self.closing.store(true, Ordering::SeqCst);
        // Fails only if the worker is already closing or gone. Both are waited for below.
        let _ = self.tx.send(Msg::Close).await;
        self.died().await.map_or(Ok(()), Err)
    }
}
