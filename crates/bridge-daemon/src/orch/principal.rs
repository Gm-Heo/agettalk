//! Who acts (design `ai-talk-orchestration.md` §12).
//!
//! * [`Principal`]: who holds an AI lane's lease and queued an input item. A paired phone is a
//!   [`Principal::Device`]; the orchestrator's runs (owner tasks, delegations, reviews, schedule
//!   fires) are [`Principal::System`]. Only a device ever holds a lease *from a phone* (its
//!   `lease.acquire` and write commands); a system principal gets its own lease kind
//!   (`rooms::ai::Lease::acquire_system`): bound to one run's deadline, never taken from a
//!   device, never renewed by a phone's write, no offline grace.
//! * [`Caller`]: who asks [`super::Orchestrator::submit`] for a task. Built only by the
//!   authenticated control paths (a device command after its permission checks, an MCP run
//!   token's binding, the scheduler); there is no `FromStr`, `From<&str>` or `Deserialize`, so
//!   text an agent printed can never become a caller (T66, SEC-DLG-07).

use bridge_rooms::tasks::Mode;

/// Why a system principal acts.
///
/// No `FromStr` / `Deserialize`: never parsed from anything a phone or an agent sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SystemReason {
    /// A task the owner started from a device (dispatched by the orchestrator).
    OwnerTask,
    /// A task another run delegated through MCP.
    Delegation,
    /// A read-only review another run asked for through MCP.
    Review,
    /// A schedule fire (P4b).
    Schedule,
}

impl SystemReason {
    pub const ALL: [SystemReason; 4] = [
        SystemReason::OwnerTask,
        SystemReason::Delegation,
        SystemReason::Review,
        SystemReason::Schedule,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            SystemReason::OwnerTask => "owner_task",
            SystemReason::Delegation => "delegation",
            SystemReason::Review => "review",
            SystemReason::Schedule => "schedule",
        }
    }

    /// The lease and queue key of this principal. It starts with `@`, which no device id can
    /// (`bridge_protocol::validate::check_id` allows `A-Za-z0-9-_.:+/=` only), so a system key
    /// never equals a device id.
    pub fn key(self) -> &'static str {
        match self {
            SystemReason::OwnerTask => "@system:owner_task",
            SystemReason::Delegation => "@system:delegation",
            SystemReason::Review => "@system:review",
            SystemReason::Schedule => "@system:schedule",
        }
    }
}

/// The subject of an AI lane's lease and of each queued input item.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Principal {
    /// A paired device (its TLS principal).
    Device(String),
    /// The orchestrator acting for one task run.
    System(SystemReason),
}

impl Principal {
    pub fn device(id: &str) -> Self {
        Principal::Device(id.to_owned())
    }

    /// The string the lease, the queue and `room.state.lease.holderDeviceId` use: the device id,
    /// or [`SystemReason::key`] (never a valid device id).
    pub fn key(&self) -> &str {
        match self {
            Principal::Device(d) => d,
            Principal::System(r) => r.key(),
        }
    }

    pub fn device_id(&self) -> Option<&str> {
        match self {
            Principal::Device(d) => Some(d),
            Principal::System(_) => None,
        }
    }

    pub fn is_system(&self) -> bool {
        matches!(self, Principal::System(_))
    }
}

/// The run that calls an MCP tool, as its token's binding says (never the tool's arguments).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunIdentity {
    pub lane_room_id: String,
    pub session_id: String,
    pub generation: u64,
    pub agent_id: String,
    /// The project name the run's lane works in.
    pub project: String,
    pub mode: Mode,
    /// The task this run executes; `None` for a lane the owner talks to directly.
    pub task_id: Option<String>,
    pub root_task_id: Option<String>,
    pub depth: u32,
}

impl RunIdentity {
    /// From an MCP token's binding (P3e2's backend calls this; the binding is the only source).
    pub fn from_binding(b: &crate::mcp::Binding) -> Self {
        Self {
            lane_room_id: b.lane_room_id.clone(),
            session_id: b.session_id.clone(),
            generation: b.generation,
            agent_id: b.agent_id.clone(),
            project: b.project_id.clone(),
            mode: match b.mode {
                crate::mcp::Mode::Ro => Mode::Read,
                crate::mcp::Mode::Rw => Mode::ReadWrite,
            },
            task_id: b.current_task_id.clone(),
            root_task_id: b.root_task_id.clone(),
            depth: u32::from(b.depth),
        }
    }

    /// The idempotency scope of this run: `(실행, idempotencyKey)` (design §8).
    pub fn origin_ref(&self) -> String {
        format!(
            "run:{}:{}:{}",
            self.lane_room_id, self.session_id, self.generation
        )
    }
}

/// Who asks for a task. See the module docs: only authenticated control paths build one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caller {
    /// A paired device whose permissions (`room.write` + the group's ACL `exec`) the caller
    /// checked.
    Owner { device_id: String },
    /// An MCP run token.
    Run(RunIdentity),
    /// The scheduler (P4b), firing one occurrence of an approved schedule.
    Scheduler {
        schedule_id: String,
        occurrence_key: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_keys_are_never_device_ids() {
        for r in SystemReason::ALL {
            assert!(
                bridge_protocol::validate::check_id(r.key()).is_err(),
                "{} must not pass as a device id",
                r.key()
            );
            assert_eq!(Principal::System(r).key(), r.key());
            assert!(Principal::System(r).device_id().is_none());
        }
        assert_eq!(Principal::device("dev-1").key(), "dev-1");
        assert_eq!(Principal::device("dev-1").device_id(), Some("dev-1"));
    }
}
