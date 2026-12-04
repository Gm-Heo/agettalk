//! The operation table (design appendix A30.4): the accepted requests that start an operation
//! ([`StoredRequests`], which recognises repeats), and next to it what each one answered first and
//! how it ended. Nothing in here is secret except the approval codes that `StoredRequests` keeps
//! and wipes by itself.
//!
//! # Mutex order
//! The table's mutex is the **outermost**: table → admission (`Shared::admission`) → the daemon's
//! own mutexes (`Saves::inner`, `PairingManager::session`). Nothing awaits while holding it, and the
//! daemon never calls back into the server. An [`EndGuard`] takes the table's mutex in `Drop`, so
//! it is never dropped while that mutex is held: the task that owns it is spawned only after the
//! mutex has been released (a runtime that shuts down may drop a task inside `spawn`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use bridge_admin::proto::{
    Accepted, Empty, LockApplied, OkResult, OperationHandle, OperationId, Outcome, Repeat, Request,
    RequestId, RevokeApplied, StoreErrorKind, StoredRequests,
};

/// How often the timer wipes expired approval codes, whether or not any request comes. With
/// [`REPLAY_WINDOW`](bridge_admin::proto::REPLAY_WINDOW) of 60 s, a code is gone at most about
/// 65 s after its operation ended, or about 125 s after it was stored if it never ends. A runtime
/// that stops running tasks keeps it longer (THREAT_MODEL).
pub(super) const WIPE_EVERY: Duration = Duration::from_secs(5);

/// The success that an accepted request got first. A repeat of the same request gets it again,
/// with a new `seq`.
#[derive(Debug, Clone)]
pub(super) enum First {
    Accepted(OperationId),
    Lock(LockApplied),
    Revoke(RevokeApplied),
}

impl First {
    pub(super) fn result(&self) -> OkResult {
        match self {
            First::Accepted(operation_id) => OkResult::Accepted(Accepted {
                operation_id: *operation_id,
            }),
            First::Lock(applied) => OkResult::LockApplied(applied.clone()),
            First::Revoke(applied) => OkResult::RevokeApplied(applied.clone()),
        }
    }
}

struct OpRecord {
    first: First,
    done: Option<(Outcome, StoreErrorKind)>,
}

/// What the table knows about a new request's ID.
pub(super) enum Lookup {
    /// No stored request has this ID: go on.
    NotStored,
    /// The same request again: answer as the first time, and start nothing.
    Same(First),
    /// The same ID with another command, or an approval whose code was wiped: `idConflict`.
    Conflict,
    /// Another daemon run. The server checks the instance first, so this is a bug.
    OtherInstance,
}

pub(super) struct Table {
    pub(super) stored: StoredRequests,
    ops: HashMap<RequestId, OpRecord>,
}

pub(super) type SharedTable = Arc<Mutex<Table>>;

/// A panic elsewhere must not stop locks, revocations and the bookkeeping of ended operations:
/// the table holds no daemon state, only what answers repeats.
pub(super) fn lock(table: &Mutex<Table>) -> MutexGuard<'_, Table> {
    table.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Table {
    pub(super) fn new() -> Self {
        Table {
            stored: StoredRequests::new(),
            ops: HashMap::new(),
        }
    }

    pub(super) fn lookup(&mut self, request: &Request, now: Instant) -> Lookup {
        let Some(stored) = self.stored.find(request.id, now) else {
            return Lookup::NotStored;
        };
        match stored.compare(request) {
            Repeat::OtherId => Lookup::NotStored,
            Repeat::OtherInstance => Lookup::OtherInstance,
            Repeat::Conflict | Repeat::CannotCompare => Lookup::Conflict,
            Repeat::Same => match self.ops.get(&request.id) {
                Some(record) => Lookup::Same(record.first.clone()),
                // Every stored request has its record (both change together). If not, nobody
                // knows what it answered, so it isn't run again either.
                None => Lookup::Conflict,
            },
        }
    }

    /// Stores an accepted request and its first answer. Call it only after `can_insert` said
    /// yes, under the same lock, or for a lock or revocation, which are never refused. An entry
    /// that it evicts is forgotten here too.
    pub(super) fn insert(&mut self, request: Request, first: First, now: Instant) -> bool {
        let id = request.id;
        match self.stored.insert(request, now) {
            Ok(evicted) => {
                if let Some(evicted) = evicted {
                    self.ops.remove(&evicted);
                }
                self.ops.insert(id, OpRecord { first, done: None });
                true
            }
            Err(e) => {
                tracing::error!(error = %e, "an accepted admin request could not be stored");
                false
            }
        }
    }

    /// The operation and its end, if it is stored. `None`: unknown (maybe evicted).
    pub(super) fn operation(
        &mut self,
        id: RequestId,
        now: Instant,
    ) -> Option<(OperationHandle, Option<(Outcome, StoreErrorKind)>)> {
        let handle = self.stored.find(id, now)?.operation()?;
        let record = self.ops.get(&id)?;
        Some((handle, record.done.clone()))
    }

    /// The operation has ended with this result. The first result counts; `ended` is called
    /// whatever happens (also if the entry was evicted, when it changes nothing).
    fn finish(&mut self, id: RequestId, outcome: Outcome, error: StoreErrorKind, now: Instant) {
        if let Some(record) = self.ops.get_mut(&id) {
            record.done.get_or_insert((outcome, error));
        }
        let _ = self.stored.ended(id, now);
    }

    #[cfg(all(test, windows))]
    pub(super) fn is_done(&self, id: RequestId) -> Option<bool> {
        self.ops.get(&id).map(|r| r.done.is_some())
    }
}

/// Belongs to the task of one accepted operation. However that task ends (with its result, an
/// error, a cancellation, a drop of its future, or a panic), dropping this records the end, and
/// calls `StoredRequests::ended`. Without a result, the outcome is `internal` with an `unknown`
/// store error: it isn't known what happened.
#[must_use = "dropping it records the operation as ended"]
pub(super) struct EndGuard {
    table: SharedTable,
    id: RequestId,
    result: Option<(Outcome, StoreErrorKind)>,
}

impl EndGuard {
    pub(super) fn new(table: SharedTable, id: RequestId) -> Self {
        EndGuard {
            table,
            id,
            result: None,
        }
    }

    pub(super) fn finish(mut self, result: (Outcome, StoreErrorKind)) {
        self.result = Some(result);
    }
}

impl Drop for EndGuard {
    fn drop(&mut self) {
        let (outcome, error) = self
            .result
            .take()
            .unwrap_or((Outcome::Internal(Empty {}), StoreErrorKind::Unknown));
        lock(&self.table).finish(self.id, outcome, error, Instant::now());
    }
}

/// Wipes expired approval codes every `every`, also if no request comes (A27, A29), and runs
/// `tick` (the daemon's pairing read, which notices an expired session and wipes its code).
/// `now` is the clock, a parameter only for tests. Ends when `stop` is cancelled.
pub(super) async fn wipe_timer(
    table: SharedTable,
    every: Duration,
    now: impl Fn() -> Instant,
    tick: impl Fn(),
    stop: tokio_util::sync::CancellationToken,
) {
    let mut interval = tokio::time::interval(every);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            _ = interval.tick() => {}
        }
        lock(&table).stored.wipe_expired(now());
        tick();
    }
}
