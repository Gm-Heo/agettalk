//! What the PC's admin screens read and do besides the device and room state:
//!
//! - when each device was last seen (J1),
//! - the audit entries of refused connections (J2, `crate::refusals`),
//! - ending every AI CLI process (J4),
//! - the retention periods and their hourly enforcement, and a PC history clear (H4).
//!
//! Kept on [`Ops`] and driven by one ticker. Last-seen times are saved coalesced, so a phone that
//! stays connected costs one small commit every [`SAVE_EVERY`] at most.
//!
//! Nothing here is a secret: device and room IDs, addresses, codes and times only.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use bridge_storage::StoreError;
use bridge_storage::desktop_vm::DesktopVmSettings;
use bridge_storage::retention::{LastSeen, Retention};
use time::OffsetDateTime;

use super::Ops;
use crate::refusals::RefusedAudit;
use crate::rooms::ChangeError;
use crate::rooms::live::ai_rooms::ClearOutcome;
use crate::saves::{NotAdmitted, Work};

/// How often the connected devices are noted.
pub(super) const NOTE_EVERY: Duration = Duration::from_secs(30);
/// Last-seen times are saved at most this often (and only when one changed).
pub(super) const SAVE_EVERY: Duration = Duration::from_secs(5 * 60);
/// How often the retention periods are enforced (and once soon after the start).
pub(super) const RETAIN_EVERY: Duration = Duration::from_secs(60 * 60);
/// Audit entries deleted by age in one pass (the rest go in the next one).
const AUDIT_PRUNE_MAX: usize = 1024;
/// History events deleted by age in one pass.
const HISTORY_TRIM_MAX: usize = 4096;
/// Refusal audits kept for another try when they could not be written (review B6).
const UNWRITTEN_MAX: usize = 64;

/// When devices were last seen: in memory, and what the store holds.
#[derive(Debug, Default)]
struct SeenBook {
    times: LastSeen,
    saved: LastSeen,
    /// The last save (or failed try). `None`: none in this run.
    saved_at: Option<Instant>,
}

/// The ticker's state on [`Ops`]. Leaf mutexes, never held across an `await`.
#[derive(Debug, Default)]
pub(super) struct PcAdmin {
    seen: Mutex<SeenBook>,
    /// The retention periods in effect (as saved).
    retention: Mutex<Retention>,
    /// The last retention pass. `None`: none in this run.
    retained_at: Mutex<Option<Instant>>,
    /// A retention pass met a history event whose time can't be read (warned once per run).
    unreadable_warned: AtomicBool,
    /// Refusal audits (J2) that could not be written yet, oldest first (review B6).
    unwritten: Mutex<VecDeque<RefusedAudit>>,
    /// The desktop VM idle time in effect (as saved), shared with the desktop manager, which
    /// reads it on every look.
    desktop_idle: Arc<crate::desktop::IdleOff>,
}

impl PcAdmin {
    pub(super) fn new(last_seen: LastSeen, retention: Retention) -> Self {
        PcAdmin {
            seen: Mutex::new(SeenBook {
                times: last_seen.clone(),
                saved: last_seen,
                saved_at: None,
            }),
            retention: Mutex::new(retention),
            retained_at: Mutex::new(None),
            unreadable_warned: AtomicBool::new(false),
            unwritten: Mutex::new(VecDeque::new()),
            desktop_idle: Arc::new(crate::desktop::IdleOff::default()),
        }
    }

    /// With the desktop VM setting as the store holds it.
    pub(super) fn with_desktop_vm(self, d: DesktopVmSettings) -> Self {
        self.desktop_idle.set(d.idle_off_minutes);
        self
    }

    /// The desktop VM idle time, shared with the desktop manager.
    pub(super) fn desktop_idle(&self) -> Arc<crate::desktop::IdleOff> {
        self.desktop_idle.clone()
    }

    /// The desktop VM setting in effect.
    pub(super) fn desktop_vm(&self) -> DesktopVmSettings {
        DesktopVmSettings {
            idle_off_minutes: self.desktop_idle.minutes(),
        }
    }

    fn unwritten(&self) -> MutexGuard<'_, VecDeque<RefusedAudit>> {
        self.unwritten
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The refusal audits kept from an earlier try (and forget them).
    fn take_unwritten(&self) -> Vec<RefusedAudit> {
        self.unwritten().drain(..).collect()
    }

    /// Keep `audits` (oldest first) for the next try, in front of any kept since. At most
    /// [`UNWRITTEN_MAX`]: returns how many of the oldest were left out.
    fn put_back(&self, audits: impl IntoIterator<Item = RefusedAudit>) -> usize {
        let mut g = self.unwritten();
        let mut all: VecDeque<RefusedAudit> = audits.into_iter().collect();
        all.extend(g.drain(..));
        let dropped = all.len().saturating_sub(UNWRITTEN_MAX);
        all.drain(..dropped);
        *g = all;
        dropped
    }

    /// The last-seen times if they changed since their last save, whenever that was.
    fn changed(&self) -> Option<LastSeen> {
        let g = self.seen();
        (g.times != g.saved).then(|| g.times.clone())
    }

    /// Whether this is the first unreadable event time seen in this run (then warn).
    fn first_unreadable_time(&self) -> bool {
        !self.unreadable_warned.swap(true, Ordering::SeqCst)
    }

    fn seen(&self) -> MutexGuard<'_, SeenBook> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Every device in `connected` was seen at `now` (unix seconds). A time never goes back.
    pub(super) fn note_connected<'a>(
        &self,
        connected: impl IntoIterator<Item = &'a str>,
        now: i64,
    ) {
        let mut g = self.seen();
        for id in connected {
            let slot = g.times.entry(id.to_owned()).or_insert(now);
            *slot = (*slot).max(now);
        }
    }

    /// When `device` was last seen, unix seconds; `None`: not in this run nor in the store.
    pub(super) fn last_seen(&self, device: &str) -> Option<i64> {
        self.seen().times.get(device).copied()
    }

    /// What to save now, if anything changed and the last save is [`SAVE_EVERY`] ago.
    fn due(&self, now: Instant) -> Option<LastSeen> {
        let g = self.seen();
        let waited = g
            .saved_at
            .is_none_or(|at| now.saturating_duration_since(at) >= SAVE_EVERY);
        (waited && g.times != g.saved).then(|| g.times.clone())
    }

    /// A save was tried at `at`: `saved` is on disk if it worked.
    fn tried(&self, at: Instant, saved: Option<LastSeen>) {
        let mut g = self.seen();
        g.saved_at = Some(at);
        if let Some(saved) = saved {
            g.saved = saved;
        }
    }

    /// The retention periods in effect.
    pub(super) fn retention(&self) -> Retention {
        *self
            .retention
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn set_retention(&self, r: Retention) {
        *self
            .retention
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = r;
    }

    /// Whether a retention pass is due at `now` (and marks it started).
    fn retain_due(&self, now: Instant) -> bool {
        let mut g = self
            .retained_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let due = g.is_none_or(|at| now.saturating_duration_since(at) >= RETAIN_EVERY);
        if due {
            *g = Some(now);
        }
        due
    }
}

/// The cutoff of a retention period: entries older than `days` before `now`.
fn cutoff(now: OffsetDateTime, days: u32) -> OffsetDateTime {
    now - time::Duration::days(i64::from(days))
}

/// A store write's result as a change's: `Ok(true)` saved with the rollback protection behind.
pub(super) fn saved(result: Result<(), StoreError>, what: &str) -> Result<bool, ChangeError> {
    match result {
        Ok(()) => Ok(false),
        Err(StoreError::AnchorBehind(_)) => Ok(true),
        Err(e) if e.nothing_written() => Err(ChangeError::NotSaved(e.to_string())),
        Err(e) => {
            tracing::error!(error = %e, "it is unknown whether {what} was saved");
            Err(ChangeError::SaveUnknown(e.to_string()))
        }
    }
}

pub(super) fn admitted(ops: &Ops, work: Work) -> Result<crate::saves::Permit, ChangeError> {
    match ops.saves.admit(work) {
        Ok(permit) => Ok(permit),
        Err(NotAdmitted::ShuttingDown) => Err(ChangeError::ShuttingDown),
        Err(NotAdmitted::Busy) => Err(ChangeError::Busy),
    }
}

/// What the PC's `cliSessionsEndAll` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CliEnded {
    pub(crate) count: usize,
    /// The audit entry is on disk but the rollback protection is behind.
    pub(crate) behind: bool,
}

impl Ops {
    /// Starts the ticker. It ends with the network (a shutdown cancels it first, before the store
    /// closes), like the history checkpoint's.
    pub(super) fn spawn_pc_admin(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        let stop = self.network.clone();
        self.runtime.spawn(async move {
            let mut every = tokio::time::interval(NOTE_EVERY);
            loop {
                tokio::select! {
                    biased;
                    _ = stop.cancelled() => return,
                    _ = every.tick() => {}
                }
                let Some(ops) = weak.upgrade() else {
                    return;
                };
                if ops.network.is_cancelled() {
                    return;
                }
                ops.pc_admin_tick().await;
            }
        });
    }

    async fn pc_admin_tick(&self) {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let connected = self.state.conns.connections_by_device();
        self.pc
            .note_connected(connected.keys().map(String::as_str), now);
        let at = Instant::now();
        if let Some(seen) = self.pc.due(at) {
            let result = match self.saves.admit(Work::Remote) {
                Ok(_permit) => self.write(self.store.save_last_seen(seen.clone())).await,
                Err(_) => Err(StoreError::Refused("busy")),
            };
            match result {
                Ok(()) | Err(StoreError::AnchorBehind(_)) => self.pc.tried(at, Some(seen)),
                Err(e) => {
                    tracing::warn!(error = %e, "the last-seen times were not saved");
                    self.pc.tried(at, None);
                }
            }
        }
        // Refused connections (J2), rate limited by `Refusals`.
        self.write_refusal_audits(false).await;
        // SEC-KEY-02: a certificate near its end is renewed by itself.
        self.auto_renew_server_cert().await;
        if self.pc.retain_due(at) {
            self.enforce_retention().await;
        }
    }

    /// Write the refused connections' audit entries (J2): those kept from an earlier try first,
    /// then the new ones, in order. One that certainly was not written (the store busy, a write
    /// that failed with nothing on disk) is kept with all after it for the next tick, at most
    /// [`UNWRITTEN_MAX`] (the oldest go first, with a warning). One whose outcome is unknown, or
    /// that the store refuses as such, is not tried again (a warning says so). `shutting_down`:
    /// from the shutdown, after every operation ended (no permit is asked for).
    async fn write_refusal_audits(&self, shutting_down: bool) {
        let mut queue = self.pc.take_unwritten();
        queue.extend(self.state.refusals.take_audits());
        let mut left = queue.into_iter();
        while let Some(a) = left.next() {
            let note = bridge_storage::AuditNote {
                at: a.at,
                event: bridge_storage::AuditEvent::ConnectionRefused,
                device_id: None,
                detail: Some(a.detail()),
            };
            // `None`: not admitted now (busy, or the shutdown began): nothing written.
            let result = if shutting_down {
                Some(self.write(self.store.record_audit(note)).await)
            } else {
                match self.saves.admit(Work::RemoteAudit) {
                    Ok(_permit) => Some(self.write(self.store.record_audit(note)).await),
                    Err(_) => None,
                }
            };
            let not_written = match result {
                Some(Ok(()) | Err(StoreError::AnchorBehind(_))) => None,
                None => Some("the store is busy".to_owned()),
                Some(Err(e @ (StoreError::NotSaved(_) | StoreError::Closed))) => {
                    Some(e.to_string())
                }
                Some(Err(e)) => {
                    tracing::warn!(error = %e, "a refused connection was not written to the audit log (or it is unknown whether it was)");
                    None
                }
            };
            if let Some(why) = not_written {
                tracing::warn!(error = %why, "a refused connection was not written to the audit log yet; it is tried again");
                let dropped = self.pc.put_back(std::iter::once(a).chain(left));
                if dropped > 0 {
                    tracing::warn!(
                        dropped,
                        "refused connections were left out of the audit log: too many waited to be written"
                    );
                }
                return;
            }
        }
    }

    /// At an orderly shutdown, before the store closes: the last-seen times that changed since
    /// their last save (without waiting for [`SAVE_EVERY`]) and the refusal audits still waiting
    /// (review B6).
    pub(super) async fn flush_pc_admin(&self) {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let connected = self.state.conns.connections_by_device();
        self.pc
            .note_connected(connected.keys().map(String::as_str), now);
        if let Some(seen) = self.pc.changed() {
            match self.write(self.store.save_last_seen(seen.clone())).await {
                Ok(()) | Err(StoreError::AnchorBehind(_)) => {
                    self.pc.tried(Instant::now(), Some(seen));
                }
                Err(e) => {
                    tracing::warn!(error = %e, "the last-seen times were not saved at the shutdown")
                }
            }
        }
        self.write_refusal_audits(true).await;
    }

    /// Delete what is older than the retention periods (H4). Nothing without a period.
    async fn enforce_retention(&self) {
        let r = self.pc.retention();
        let now = OffsetDateTime::now_utc();
        if let Some(days) = r.audit_days {
            let result = match self.saves.admit(Work::Remote) {
                Ok(_permit) => {
                    self.write(
                        self.store
                            .prune_audit_before(cutoff(now, days), AUDIT_PRUNE_MAX),
                    )
                    .await
                }
                Err(_) => Err(StoreError::Refused("busy")),
            };
            match result {
                Ok(0) => {}
                Ok(n) => tracing::info!(count = n, days, "old audit entries were deleted"),
                Err(e) => tracing::warn!(error = %e, "old audit entries were not deleted"),
            }
        }
        if let (Some(days), Some(h)) = (r.history_days, self.history.get()) {
            match h.trim_before(cutoff(now, days), HISTORY_TRIM_MAX).await {
                Ok(t) => {
                    if t.count > 0 {
                        tracing::info!(count = t.count, days, "old AI room history was deleted");
                    }
                    if t.unreadable && self.pc.first_unreadable_time() {
                        tracing::warn!(
                            days,
                            "the AI room history has an event whose time can't be read; it and every later event are kept whatever their age (said once per run)"
                        );
                    }
                }
                Err(e) => tracing::warn!(error = %e, "old AI room history was not deleted"),
            }
        }
    }

    /// Save the retention periods (H4) with a `configChanged` entry in the same commit. They
    /// apply from the next pass. Allowed during the emergency lock (it changes no access).
    pub(super) fn retention_set(
        self: &Arc<Self>,
        r: Retention,
    ) -> impl Future<Output = Result<bool, ChangeError>> + Send + use<> {
        let admitted = if r.well_formed() {
            admitted(self, Work::Config)
        } else {
            Err(ChangeError::InvalidSetting)
        };
        let ops = self.clone();
        async move {
            let permit = admitted?;
            let runtime = ops.runtime.clone();
            super::detached(&runtime, async move {
                let _permit = permit;
                let _order = ops.settings_writes.lock().await;
                let days = |d: Option<u32>| d.map_or_else(|| "-".to_owned(), |d| d.to_string());
                let note = bridge_storage::AuditNote {
                    at: OffsetDateTime::now_utc(),
                    event: bridge_storage::AuditEvent::ConfigChanged,
                    device_id: None,
                    detail: Some(format!(
                        "retention historyDays={} auditDays={}",
                        days(r.history_days),
                        days(r.audit_days)
                    )),
                };
                let result = ops.write(ops.store.save_retention(r, note)).await;
                let behind = saved(result, "the retention setting")?;
                ops.pc.set_retention(r);
                // The next tick applies them.
                *ops.pc
                    .retained_at
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = None;
                Ok(behind)
            })
            .await
        }
    }

    /// Save the desktop VM idle time with a `configChanged` entry in the same commit, then put
    /// it in effect: the desktop manager reads it on its next look (every minute), always
    /// counting from the last use. Allowed during the emergency lock (it changes no access).
    pub(super) fn desktop_vm_set(
        self: &Arc<Self>,
        d: DesktopVmSettings,
    ) -> impl Future<Output = Result<bool, ChangeError>> + Send + use<> {
        let admitted = if d.well_formed() {
            admitted(self, Work::Config)
        } else {
            Err(ChangeError::InvalidSetting)
        };
        let ops = self.clone();
        async move {
            let permit = admitted?;
            let runtime = ops.runtime.clone();
            super::detached(&runtime, async move {
                let _permit = permit;
                let _order = ops.settings_writes.lock().await;
                let note = bridge_storage::AuditNote {
                    at: OffsetDateTime::now_utc(),
                    event: bridge_storage::AuditEvent::ConfigChanged,
                    device_id: None,
                    detail: Some(format!(
                        "desktopVm idleOffMinutes={}",
                        d.idle_off_minutes
                            .map_or_else(|| "-".to_owned(), |m| m.to_string())
                    )),
                };
                let result = ops.write(ops.store.save_desktop_vm(d, note)).await;
                let behind = saved(result, "the desktop VM setting")?;
                ops.pc.desktop_idle.set(d.idle_off_minutes);
                Ok(behind)
            })
            .await
        }
    }

    /// End every AI CLI process (J4). The `cliSessionsEnded` entry is written **first**: if it
    /// certainly was not, nothing ends (`NotSaved`); if that is unknown, they end anyway (the
    /// owner asked to stop them) and the answer says so (`SaveUnknown`). Allowed during the
    /// emergency lock: it only stops things.
    pub(super) fn cli_end_all(
        self: &Arc<Self>,
    ) -> impl Future<Output = Result<CliEnded, ChangeError>> + Send + use<> {
        let admitted = admitted(self, Work::Config);
        let ops = self.clone();
        async move {
            let permit = admitted?;
            let runtime = ops.runtime.clone();
            super::detached(&runtime, async move {
                let _permit = permit;
                let ai = ops.ai().cloned();
                let running = ai.as_ref().map_or(0, |ai| {
                    ai.rooms
                        .handles()
                        .iter()
                        .filter(|h| h.phase().is_running())
                        .count()
                });
                let note = bridge_storage::AuditNote {
                    at: OffsetDateTime::now_utc(),
                    event: bridge_storage::AuditEvent::CliSessionsEnded,
                    device_id: None,
                    detail: Some(format!("count={running} by=pc")),
                };
                let result = ops.write(ops.store.record_audit(note)).await;
                let written = match saved(result, "the end of the CLI sessions") {
                    Err(e @ ChangeError::NotSaved(_)) => return Err(e),
                    other => other,
                };
                let count = ai.map_or(0, |ai| ai.end_all());
                tracing::warn!(count, "every AI CLI process was ended from the PC");
                written.map(|behind| CliEnded { count, behind })
            })
            .await
        }
    }

    /// Delete one AI room's conversation history on the PC (H4). Like `cliSessionsEndAll`, the
    /// `historyCleared` entry is written **first**: if it certainly was not, nothing is deleted
    /// (`NotSaved`); if that is unknown, the deletion goes on (the owner asked for it) and the
    /// answer says so (`SaveUnknown`). Nothing is deleted before the returned future is first
    /// polled, and once it is, the entry and the deletion run to their end even if it is dropped.
    /// `NotFound`: no such stored AI room; `Running`: its process runs (checked again just
    /// before the deletion, in the AI rooms' sequencer).
    pub(super) fn pc_history_clear(
        self: &Arc<Self>,
        room_id: String,
    ) -> impl Future<Output = Result<bool, PcHistoryError>> + Send + use<> {
        let started = (|| {
            let permit = admitted(self, Work::Config).map_err(PcHistoryError::Change)?;
            let live = self.state.live.get().ok_or(PcHistoryError::NotFound)?;
            live.pc_history_clear_check(&room_id).map_err(refused)?;
            Ok(permit)
        })();
        let ops = self.clone();
        async move {
            let permit = started?;
            let runtime = ops.runtime.clone();
            super::detached(&runtime, async move {
                let _permit = permit;
                let note = bridge_storage::AuditNote {
                    at: OffsetDateTime::now_utc(),
                    event: bridge_storage::AuditEvent::HistoryCleared,
                    device_id: None,
                    detail: Some(format!("room={room_id} by=pc")),
                };
                let result = ops.write(ops.store.record_audit(note)).await;
                let written = match saved(result, "the history clear's audit entry") {
                    Err(e @ ChangeError::NotSaved(_)) => return Err(PcHistoryError::Change(e)),
                    other => other,
                };
                let live = ops.state.live.get().ok_or(PcHistoryError::NotFound)?;
                let done = live.pc_history_clear(&room_id).map_err(refused)?;
                // Gone: the sequencer ended without an answer; whether it was done is unknown.
                let outcome = done
                    .await
                    .unwrap_or(ClearOutcome::Failed { unknown: true });
                match outcome {
                    ClearOutcome::Cleared => {
                        tracing::info!(room = %room_id, "an AI room's history was cleared on the PC");
                        written.map_err(PcHistoryError::Change)
                    }
                    ClearOutcome::NotFound => Err(PcHistoryError::NotFound),
                    ClearOutcome::Running => Err(PcHistoryError::Running),
                    ClearOutcome::Failed { unknown: false } => {
                        tracing::error!(room = %room_id, "a history clear on the PC was not done (its audit entry was written first)");
                        Err(PcHistoryError::Change(ChangeError::NotSaved(
                            "the history was not deleted".into(),
                        )))
                    }
                    ClearOutcome::Failed { unknown: true } => {
                        tracing::error!(room = %room_id, "it is unknown whether a history clear on the PC was done");
                        Err(PcHistoryError::Change(ChangeError::SaveUnknown(
                            "it is unknown whether the history was deleted".into(),
                        )))
                    }
                }
            })
            .await
        }
    }
}

fn refused(r: crate::rooms::live::ai_rooms::PcClearRefused) -> PcHistoryError {
    use crate::rooms::live::ai_rooms::PcClearRefused;
    match r {
        PcClearRefused::NotFound => PcHistoryError::NotFound,
        PcClearRefused::Running => PcHistoryError::Running,
    }
}

/// Why a PC history clear did not end well.
#[derive(Debug)]
pub(crate) enum PcHistoryError {
    NotFound,
    Running,
    Change(ChangeError),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_go_forward_and_saves_are_coalesced() {
        let pc = PcAdmin::new(
            LastSeen::from([("a".to_string(), 100)]),
            Retention::default(),
        );
        assert_eq!(pc.last_seen("a"), Some(100));
        assert_eq!(pc.last_seen("b"), None);
        let t0 = Instant::now();
        // Nothing changed: nothing to save.
        assert_eq!(pc.due(t0), None);
        pc.note_connected(["a", "b"], 200);
        pc.note_connected(["a"], 150);
        assert_eq!(pc.last_seen("a"), Some(200));
        let due = pc.due(t0).expect("changed and never saved in this run");
        pc.tried(t0, Some(due));
        pc.note_connected(["b"], 300);
        // Changed, but saved less than five minutes ago.
        assert_eq!(pc.due(t0 + Duration::from_secs(60)), None);
        assert!(pc.due(t0 + SAVE_EVERY).is_some());
        // A failed try waits as long.
        pc.tried(t0 + SAVE_EVERY, None);
        assert_eq!(pc.due(t0 + SAVE_EVERY + Duration::from_secs(1)), None);
        assert!(pc.due(t0 + SAVE_EVERY * 2).is_some());
    }

    /// Review B6: refusal audits that were not written are kept for the next try, in order and
    /// bounded; last-seen times that changed are found for the shutdown's save, whenever the
    /// last save was.
    #[test]
    fn unwritten_refusal_audits_are_kept_bounded_and_changes_are_found() {
        use crate::refusals::RefusedReason;
        let pc = PcAdmin::new(LastSeen::new(), Retention::default());
        let audit = |more: u64| RefusedAudit {
            at: OffsetDateTime::UNIX_EPOCH,
            reason: RefusedReason::ALL[0],
            source: std::net::IpAddr::from([192, 168, 0, 1]),
            more,
        };
        assert!(pc.take_unwritten().is_empty());
        assert_eq!(pc.put_back((0..3).map(audit)), 0);
        let kept: Vec<u64> = pc.take_unwritten().iter().map(|a| a.more).collect();
        assert_eq!(kept, [0, 1, 2]);
        assert!(pc.take_unwritten().is_empty());
        let n = UNWRITTEN_MAX as u64 + 5;
        assert_eq!(pc.put_back((0..n).map(audit)), 5);
        let kept = pc.take_unwritten();
        assert_eq!(kept.len(), UNWRITTEN_MAX);
        assert_eq!(kept[0].more, 5, "the oldest went");
        // Last-seen: a change is found right after a save, without SAVE_EVERY.
        assert_eq!(pc.changed(), None);
        pc.note_connected(["a"], 10);
        let seen = pc.changed().expect("changed");
        pc.tried(Instant::now(), Some(seen));
        assert_eq!(pc.changed(), None);
        pc.note_connected(["a"], 11);
        assert!(pc.changed().is_some());
    }

    #[test]
    fn retention_runs_at_the_start_then_hourly() {
        let pc = PcAdmin::new(LastSeen::new(), Retention::default());
        let t0 = Instant::now();
        assert!(pc.retain_due(t0));
        assert!(!pc.retain_due(t0 + Duration::from_secs(60)));
        assert!(pc.retain_due(t0 + RETAIN_EVERY));
        let now = OffsetDateTime::UNIX_EPOCH + time::Duration::days(100);
        assert_eq!(
            cutoff(now, 30),
            OffsetDateTime::UNIX_EPOCH + time::Duration::days(70)
        );
    }
}
