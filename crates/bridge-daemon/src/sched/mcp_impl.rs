//! The MCP `schedule_task` backend (P3e2's [`ScheduleBackend`]): a thin call into
//! [`Scheduler::create_draft`].
//!
//! The daemon builds the MCP tool backend before it knows whether a scheduler will exist (the
//! orchestrator and the scheduler are built only when their features are in effect), so it
//! passes a [`SchedSlotBackend`] over a [`SchedSlot`]: the scheduler once it is set there,
//! `feature.disabled` (and nothing made) until then — what `NoSchedules` answered.

use std::sync::{Arc, OnceLock};

use crate::mcp::Binding;
use crate::mcp::backend::{DraftAck, PortFuture, ScheduleBackend};
use crate::mcp::tools::ScheduleTaskArgs;

use super::{SchedError, Scheduler};

impl ScheduleBackend for Scheduler {
    fn create_draft<'a>(
        &'a self,
        caller: &'a Binding,
        args: &'a ScheduleTaskArgs,
    ) -> PortFuture<'a, Result<DraftAck, &'static str>> {
        Box::pin(async move {
            Scheduler::create_draft(self, caller, args)
                .await
                .map(|d| DraftAck {
                    draft_id: d.draft_id,
                    expires_at_ms: u64::try_from(d.expires_at_ms).unwrap_or(0),
                })
                .map_err(SchedError::code)
        })
    }
}

/// The scheduler, once it is built (shared by the MCP backend and the group's commands).
pub type SchedSlot = Arc<OnceLock<Arc<Scheduler>>>;

/// MCP `schedule_task` through a [`SchedSlot`]. See the module docs.
pub struct SchedSlotBackend(pub SchedSlot);

impl ScheduleBackend for SchedSlotBackend {
    fn create_draft<'a>(
        &'a self,
        caller: &'a Binding,
        args: &'a ScheduleTaskArgs,
    ) -> PortFuture<'a, Result<DraftAck, &'static str>> {
        match self.0.get() {
            Some(s) => ScheduleBackend::create_draft(&**s, caller, args),
            None => Box::pin(std::future::ready(Err(SchedError::FeatureDisabled.code()))),
        }
    }
}
