//! Restart recovery (design §6, SEC-DLG-08, SEC-PROC-07).
//!
//! At startup, before the first submit or dispatch, every task that is not terminal goes through
//! `bridge_rooms::tasks::recover`:
//!
//! | state at restart | after |
//! |---|---|
//! | `dispatching`, `running`, `awaiting_approval`, `waiting_child` | `needs_confirmation{bridge_restart}` |
//! | `queued`, `waiting_lock`; `pending_approval` of a delegated task | `held{bridge_restart}` |
//! | everything else | unchanged |
//!
//! **Nothing runs again by itself**: the dispatcher only ever takes `queued` tasks, and after
//! this none is `queued` until the owner decides (`task.resume_held`). Lanes stay `interrupted`
//! (unchanged, SEC-PROC-07). Memory (tokens, locks, fences) is gone: the new boot's lock table
//! has a new nonce, so no earlier fence is valid. Each change is committed with its outbox row;
//! rows left unsent by the previous boot are sent now. Schedule occurrences are the scheduler's
//! (P4b).
//!
//! Fail closed: if any change cannot be committed, recovery stops with an error and the
//! orchestrator stays closed (no submit, no dispatch); it may be tried again.

use bridge_rooms::tasks::{self, Actor, Reason, TaskState};

use super::{OrchError, Orchestrator};

/// What recovery did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    pub needs_confirmation: Vec<String>,
    pub held: Vec<String>,
    pub unchanged: usize,
}

impl Orchestrator {
    /// See the module docs. A second call after success does nothing.
    pub async fn recover(&self) -> Result<RecoveryReport, OrchError> {
        let mut report = RecoveryReport::default();
        if self.is_recovered() {
            return Ok(report);
        }
        let open = self
            .store
            .open_tasks()
            .await
            .map_err(|_| OrchError::Unavailable)?;
        for rec in open {
            if rec.state.is_terminal() {
                continue;
            }
            let to = tasks::recover(rec.state, rec.origin.task_origin());
            if to == rec.state {
                self.st().open.insert(rec.task_id.clone(), rec);
                report.unchanged += 1;
                continue;
            }
            let next = self
                .commit(
                    &rec,
                    to,
                    &Actor::System,
                    Reason::BridgeRestart,
                    "bridge_restart",
                )
                .await?;
            match next.state {
                TaskState::NeedsConfirmation => report.needs_confirmation.push(next.task_id),
                TaskState::Held => report.held.push(next.task_id),
                _ => {}
            }
        }
        self.recovered
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.flush_outbox().await;
        Ok(report)
    }
}
