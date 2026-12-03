//! Watching the admin channel (design appendices A21, A23, A26, A30.4 and "Rules for the admin
//! server" at `bridge_admin::transport::Health`).
//!
//! Once a second, this asks the transport's [`HealthMonitor`] and looks at the accept loop's
//! heartbeat. **It only reports and logs. Nothing here ever locks, unlocks, revokes, restarts or
//! stops anything** (A21), however long a problem lasts.
//! - **Proven** problems (instances lost for good, an `AcceptError`) are reported at once.
//! - **Uncertain** ones (`!is_healthy()` for any reason, a heartbeat older than 5 s) only after
//!   two checks in a row.
//! - A shown problem stays until a later check no longer shows it, and a proven one stays for
//!   good, with the largest count seen (the slice 5 review). A check that didn't run is
//!   "not confirmed", never "healthy". No problem never means healthy.
//! - If every check for 5 minutes shows the I/O thread, or the same instance's worker, stuck,
//!   the report advises a **graceful** restart, after disconnecting the network and checking
//!   what is saved. A check that didn't run doesn't reset that timer (A32).
//! - **An `AcceptError` advises the restart at once** (A32; A30.4 had only the 5-minute rule):
//!   the accept loop never comes back by itself, so waiting 5 minutes would only delay the advice.
//!
//! The report is kept in the server ([`super::AdminServer::channel`]) and sent as `adminChannel`
//! in every state reply (`snapshot`, `snapshotMinimal`, `shutdown`; A32). A report that isn't
//! confirmed is sent as `uncertain`.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use bridge_admin::transport::{Health, HealthMonitor, ThreadHealth, WorkerHealth};

/// A stall must be seen in every check for this long before a restart is advised.
const RESTART_ADVICE_AFTER: Duration = Duration::from_secs(5 * 60);
/// Uncertain problems are reported after this many checks in a row.
const UNCERTAIN_AFTER_CHECKS: u32 = 2;
/// The accept loop beats at least once a second. Older than this is an uncertain problem.
pub(super) const HEARTBEAT_LATE: Duration = Duration::from_secs(5);
/// How often the channel is checked.
pub(super) const CHECK_EVERY: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelProblem {
    /// No known problem. **Not "healthy"**.
    None,
    /// Seen in two checks in a row. It may go away, or last forever.
    Uncertain,
    /// Lost for good: instances, or the accept loop after an `AcceptError` (then all of them).
    /// Only a graceful restart brings it back.
    Proven { lost_instances: usize },
}

/// What is known about the admin channel. `problem: None` is "not confirmed".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelReport {
    pub problem: Option<ChannelProblem>,
    /// The 5-minute rule. Only advice: nothing restarts by itself.
    pub restart_advised: bool,
}

impl ChannelReport {
    pub(super) const UNKNOWN: ChannelReport = ChannelReport {
        problem: None,
        restart_advised: false,
    };
}

#[derive(Default)]
pub(super) struct Watch {
    streak: u32,
    shown: Option<ChannelProblem>,
    io_stuck_since: Option<Instant>,
    worker_stuck_since: Vec<Option<Instant>>,
}

impl Watch {
    /// One check. `health` is `None` if it couldn't be read in time.
    pub(super) fn observe(
        &mut self,
        health: Option<&Health>,
        heartbeat_age: Duration,
        accept_failed: bool,
        now: Instant,
    ) -> ChannelReport {
        if accept_failed {
            let lost = health.map_or(0, |h| h.workers.len()).max(1);
            let problem = ChannelProblem::Proven {
                lost_instances: lost,
            };
            self.shown = Some(problem);
            return ChannelReport {
                problem: Some(problem),
                restart_advised: true,
            };
        }
        let Some(health) = health else {
            // A32: a check that didn't run keeps the 5-minute timers. It neither resets them nor
            // proves that anything recovered, so a stall that was being timed goes on counting.
            let kept = self.shown.filter(|p| *p != ChannelProblem::None);
            return ChannelReport {
                problem: kept,
                restart_advised: self.long_stall(now),
            };
        };
        // Proven is final (A21): the transport documents `lost_for_good` as never going down, but
        // a later count that does (a broken instance that is counted as closed once its phase
        // changes, say) must not turn it into "no known problem". Kept with the largest count.
        let proven_before = match self.shown {
            Some(ChannelProblem::Proven { lost_instances }) => Some(lost_instances),
            Some(ChannelProblem::None | ChannelProblem::Uncertain) | None => None,
        };
        let lost = health.lost_for_good().max(proven_before.unwrap_or(0));
        let uncertain = !health.is_healthy() || heartbeat_age > HEARTBEAT_LATE;
        let problem = if lost > 0 {
            self.streak = self.streak.saturating_add(1);
            ChannelProblem::Proven {
                lost_instances: lost,
            }
        } else if uncertain {
            self.streak = self.streak.saturating_add(1);
            match self.shown {
                Some(shown @ (ChannelProblem::Uncertain | ChannelProblem::Proven { .. })) => shown,
                Some(ChannelProblem::None) | None if self.streak >= UNCERTAIN_AFTER_CHECKS => {
                    ChannelProblem::Uncertain
                }
                Some(ChannelProblem::None) | None => ChannelProblem::None,
            }
        } else {
            self.streak = 0;
            ChannelProblem::None
        };
        self.shown = Some(problem);

        let io_stuck = matches!(health.io_thread, ThreadHealth::Stuck(_));
        self.io_stuck_since = io_stuck.then(|| self.io_stuck_since.unwrap_or(now));
        self.worker_stuck_since.resize(health.workers.len(), None);
        for (since, worker) in self.worker_stuck_since.iter_mut().zip(&health.workers) {
            *since = match worker {
                WorkerHealth::Stuck(_) => Some(since.unwrap_or(now)),
                WorkerHealth::Idle
                | WorkerHealth::Working
                | WorkerHealth::Slow(_)
                | WorkerHealth::Dead => None,
            };
        }
        ChannelReport {
            problem: Some(problem),
            restart_advised: self.long_stall(now),
        }
    }

    /// Whether the I/O thread, or one instance's worker, has been stuck in every check that ran
    /// for at least [`RESTART_ADVICE_AFTER`].
    fn long_stall(&self, now: Instant) -> bool {
        let long = |since: &Option<Instant>| {
            since.is_some_and(|s| now.saturating_duration_since(s) >= RESTART_ADVICE_AFTER)
        };
        long(&self.io_stuck_since) || self.worker_stuck_since.iter().any(long)
    }
}

/// Logs only changes, and never anything secret.
fn log_change(before: ChannelReport, now: ChannelReport) {
    if before == now {
        return;
    }
    match now.problem {
        Some(ChannelProblem::Proven { lost_instances }) => tracing::error!(
            lost_instances,
            restart_advised = now.restart_advised,
            "the admin channel has lost capacity for good. Emergency locks may not arrive through \
             it. Disconnect the network first, check what is saved, then restart the bridge \
             gracefully. Nothing is done automatically"
        ),
        Some(ChannelProblem::Uncertain) => tracing::warn!(
            restart_advised = now.restart_advised,
            "the admin channel may not be able to take new clients (not confirmed). Nothing is \
             done automatically"
        ),
        Some(ChannelProblem::None) => {
            tracing::info!(
                "no known problem with the admin channel any more (not proof that it works)"
            )
        }
        None => tracing::warn!("the admin channel's state could not be checked (not confirmed)"),
    }
}

/// The checking task. Ends when `stop` is cancelled.
pub(super) async fn run(
    monitor: HealthMonitor,
    shared: std::sync::Arc<super::Shared>,
    stop: tokio_util::sync::CancellationToken,
) {
    let mut watch = Watch::default();
    let mut interval = tokio::time::interval(CHECK_EVERY);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            _ = interval.tick() => {}
        }
        // `health` waits at most `SLOW_AFTER` for answers. A limit of its own, in case it
        // doesn't: a check that doesn't finish is "not confirmed".
        let health = tokio::time::timeout(Duration::from_secs(2), monitor.health())
            .await
            .ok();
        let now = Instant::now();
        let report = watch.observe(
            health.as_ref(),
            shared.heartbeat_age(now),
            shared.accept_failed(),
            now,
        );
        let before = std::mem::replace(&mut *lock(&shared.channel), report);
        log_change(before, report);
    }
}

pub(super) fn lock(m: &Mutex<ChannelReport>) -> std::sync::MutexGuard<'_, ChannelReport> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}
