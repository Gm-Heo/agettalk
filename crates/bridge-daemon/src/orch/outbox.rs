//! `task.state` events (PROTOCOL §13.1) and the outbox that carries them (design §2.2).
//!
//! Every task state change commits its `task.state` row in the **same** history transaction as
//! the change ([`super::store::TaskStore::transition_task_with_outbox`]). Only after the commit
//! does [`super::Orchestrator::flush_outbox`] hand the rows, in commit order, to the group's
//! sequencer ([`GroupSink`]), which persists each as a group event and sends it; then the row is
//! acknowledged. A crash between the two re-sends the row at the next start (the sink drops a
//! row id it has seen). Nothing in a row is secret: no token, fence, path or instruction text
//! (`project` is a name; T85).

use std::future::Future;
use std::pin::Pin;

use bridge_rooms::clock::format_rfc3339_ms;
use bridge_rooms::tasks::TaskState;
use bridge_rooms::wire;
use serde_json::{Value, json};

use super::store::{NewOutbox, OutboxRow, TaskRecord};

pub const TASK_STATE_KIND: &str = "task.state";

pub type SinkFuture<'a> = Pin<Box<dyn Future<Output = Result<(), SinkError>> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the group sequencer did not take the event")]
pub struct SinkError;

/// The group's sequencer, as the outbox sees it: commit-before-send (it records the event in the
/// group's history, then sends it). Idempotent per [`OutboxRow::id`].
pub trait GroupSink: Send + Sync {
    fn publish<'a>(&'a self, row: &'a OutboxRow) -> SinkFuture<'a>;
}

/// The `task.state` payload of `rec` entering `state`.
pub fn task_state_payload(
    group_id: &str,
    rec: &TaskRecord,
    state: TaskState,
    reason: Option<&str>,
    since_ms: u64,
) -> Value {
    let mut p = json!({
        "v": wire::EVENT_VERSION,
        "roomId": group_id,
        "taskId": rec.task_id,
        "rootTaskId": rec.root_task_id,
        "from": rec.from_label,
        "to": rec.to_handle,
        "project": rec.project,
        "mode": rec.mode.as_str(),
        "state": state.as_str(),
        "depth": rec.depth,
        "since": format_rfc3339_ms(since_ms),
    });
    if let Some(parent) = &rec.parent_task_id {
        p["parentTaskId"] = json!(parent);
    }
    if let Some(r) = reason {
        p["reason"] = json!(r);
    }
    p
}

pub fn task_state_event(
    group_id: &str,
    rec: &TaskRecord,
    state: TaskState,
    reason: Option<&str>,
    since_ms: u64,
) -> NewOutbox {
    NewOutbox {
        room_id: group_id.to_owned(),
        kind: TASK_STATE_KIND.to_owned(),
        payload: task_state_payload(group_id, rec, state, reason, since_ms),
    }
}
