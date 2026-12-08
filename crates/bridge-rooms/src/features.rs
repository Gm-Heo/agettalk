//! Build gates for the orchestration features of the AI talk group (P3/P4, design
//! `docs/design/ai-talk-group.md` §9-§10). Pure logic, no I/O.
//!
//! Every feature here is **off in this build**. A feature is in effect only when all three hold:
//!
//! 1. its build gate below is `true` (a source change, reviewed against the listed gate tests);
//! 2. the owner turned it on ([`OwnerToggles`], default off);
//! 3. every feature it depends on ([`Feature::requires`]) is in effect too.
//!
//! The doc comment of each gate lists the security tests that must exist and pass before the
//! gate may be flipped. The ids are those of the table in
//! `docs/security/SECURITY_REQUIREMENTS.md` (`SEC-MCP-*`, `SEC-DLG-*`, `SEC-SCHED-*`,
//! `SEC-REG-*`, `SEC-TALK-*`, `SEC-PROC-*`); the test names are the table's. Where the table has
//! no row yet, the comment says so (no id is invented here).
//!
//! **`ro` is advisory** (T80/T84, SEC-OPEN-01): a read-only task, token or lane is not enforced by any
//! sandbox; the CLI can still write. Standing approvals and the delegation gates stay off until
//! the owner decides (design `ai-talk-orchestration.md` §2.1).

/// Local MCP server for agent runs (loopback only).
///
/// Gate tests: SEC-MCP-01 (loopback peers only, no fallback port), SEC-MCP-02 (`Host` check,
/// DNS rebinding), SEC-MCP-03 (`Origin`/`Sec-Fetch-*`, content type, `GET` 405), SEC-MCP-04
/// (one `401` for every token failure, revocation, rate and concurrency limits), SEC-MCP-05
/// (body, batch, duplicate keys, depth), SEC-MCP-08 (emergency lock: every token revoked and
/// every tool refused; the environment exception), SEC-TALK-02 (agent output is data).
pub const MCP_SERVER: bool = false;
/// MCP tools that read the group's history and the run's task tree.
///
/// Gate tests: SEC-MCP-06 (no identity field in the arguments; token A never acts as B),
/// SEC-MCP-07 (`tools/list` follows the switches; no raw shell tool), plus every test of
/// [`MCP_SERVER`].
pub const MCP_READ: bool = false;
/// MCP tool that posts a message into the group.
///
/// Gate tests: SEC-DLG-07 (a posted `@x` or `#p` starts, queues or re-targets nothing; the table
/// names `sec_dlg_07_send_message_no_routing`, the test that exists is `posted_text_is_never_routed`
/// in `mcp/backend_tests.rs`; same rule as SEC-TALK-02), plus [`MCP_SERVER`].
pub const MCP_POST: bool = false;
/// Delegation of read-only tasks to another agent (`delegation.approve`, mode `ro`).
///
/// Gate tests: SEC-DLG-01 (self delegation), SEC-DLG-02 (cycles), SEC-DLG-03 (limits),
/// SEC-DLG-04 (project permission on both sides), SEC-DLG-06 (approval digest, expiry, no
/// pre-approved PTY prompt), SEC-DLG-07 (agent text creates no task), SEC-DLG-08 (restart:
/// `needs_confirmation`/`held`, SEC-PROC-07), SEC-DLG-09 (idempotency), plus [`MCP_READ`].
pub const DELEGATION_READ: bool = false;
/// Delegation of tasks that may write the project folder (mode `rw`).
///
/// Gate tests: SEC-DLG-05 (write lock, stale fence refused right before a Bridge write,
/// handoff round trip, ancestor holds, no deadlock), SEC-DLG-06 (rw always signed), SEC-TALK-09
/// (write order), plus [`DELEGATION_READ`].
pub const DELEGATION_WRITE: bool = false;
/// MCP tool that drafts a schedule. A draft never runs without `schedule.approve`.
///
/// Gate tests: SEC-SCHED-09 (an agent's draft is inactive), SEC-SCHED-12 (draft bound to the
/// token's identity), SEC-SCHED-16 (draft flood and expiry), plus [`MCP_SERVER`].
pub const MCP_SCHEDULE_DRAFT: bool = false;
/// The scheduler (runs only while the PC and the Bridge are on; no catch-up burst).
///
/// Gate tests: SEC-SCHED-01 .. SEC-SCHED-08, SEC-SCHED-13, SEC-SCHED-14, SEC-SCHED-15,
/// SEC-SCHED-17, SEC-PROC-07 (no automatic run after a restart).
pub const SCHEDULER: bool = false;
/// Scheduler run history and status shown to the owner.
///
/// Gate tests: SEC-SCHED-10 (monitor limits, no shell condition), plus [`SCHEDULER`].
pub const SCHEDULER_MONITOR: bool = false;
/// MCP tool by which an agent asks the owner to confirm something (`agent.confirm`).
///
/// Gate tests: no row in the table yet (the answer is signed and one of the allowed answers;
/// it grants nothing). Add one before flipping; the missing approve-v1 vectors are SEC-OPEN-05.
/// Plus [`MCP_SERVER`].
pub const MCP_APPROVAL_REQUEST: bool = false;
/// Standing (pre-given, scoped, expiring) approvals instead of one signature per action.
///
/// Gate tests: SEC-DLG-06 (`sec_dlg_06_standing_scope_expiry_uses`: scope, uses, never rw, never
/// a PTY prompt); a row for revocation by the emergency lock and a device revoke is still to be
/// added. **Keep off** while `ro` is advisory (see the module docs). Plus
/// [`MCP_APPROVAL_REQUEST`].
pub const STANDING_APPROVALS: bool = false;
/// Writing the Bridge's MCP entry into a CLI's own config without a manual step.
///
/// Gate tests: SEC-REG-01 .. SEC-REG-08 (PC only, verified versions, CAS, backup and restore,
/// owned entries only, no token in the config), plus [`MCP_SERVER`].
pub const CLI_REG_AUTO_APPLY: bool = false;

/// One gated feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Feature {
    McpServer,
    McpRead,
    McpPost,
    DelegationRead,
    DelegationWrite,
    McpScheduleDraft,
    Scheduler,
    SchedulerMonitor,
    McpApprovalRequest,
    StandingApprovals,
    CliRegAutoApply,
}

impl Feature {
    pub const ALL: [Feature; 11] = [
        Feature::McpServer,
        Feature::McpRead,
        Feature::McpPost,
        Feature::DelegationRead,
        Feature::DelegationWrite,
        Feature::McpScheduleDraft,
        Feature::Scheduler,
        Feature::SchedulerMonitor,
        Feature::McpApprovalRequest,
        Feature::StandingApprovals,
        Feature::CliRegAutoApply,
    ];

    /// Stable name (settings, audit).
    pub fn as_str(self) -> &'static str {
        match self {
            Feature::McpServer => "mcp_server",
            Feature::McpRead => "mcp_read",
            Feature::McpPost => "mcp_post",
            Feature::DelegationRead => "delegation_read",
            Feature::DelegationWrite => "delegation_write",
            Feature::McpScheduleDraft => "mcp_schedule_draft",
            Feature::Scheduler => "scheduler",
            Feature::SchedulerMonitor => "scheduler_monitor",
            Feature::McpApprovalRequest => "mcp_approval_request",
            Feature::StandingApprovals => "standing_approvals",
            Feature::CliRegAutoApply => "cli_reg_auto_apply",
        }
    }

    /// The feature this one needs directly (the chain is followed by [`effective`]).
    pub fn requires(self) -> Option<Feature> {
        match self {
            Feature::McpServer | Feature::Scheduler => None,
            Feature::McpRead
            | Feature::McpPost
            | Feature::McpScheduleDraft
            | Feature::McpApprovalRequest
            | Feature::CliRegAutoApply => Some(Feature::McpServer),
            Feature::DelegationRead => Some(Feature::McpRead),
            Feature::DelegationWrite => Some(Feature::DelegationRead),
            Feature::SchedulerMonitor => Some(Feature::Scheduler),
            Feature::StandingApprovals => Some(Feature::McpApprovalRequest),
        }
    }

    fn index(self) -> usize {
        match self {
            Feature::McpServer => 0,
            Feature::McpRead => 1,
            Feature::McpPost => 2,
            Feature::DelegationRead => 3,
            Feature::DelegationWrite => 4,
            Feature::McpScheduleDraft => 5,
            Feature::Scheduler => 6,
            Feature::SchedulerMonitor => 7,
            Feature::McpApprovalRequest => 8,
            Feature::StandingApprovals => 9,
            Feature::CliRegAutoApply => 10,
        }
    }
}

/// The build gate of `feature`.
pub fn build_enabled(feature: Feature) -> bool {
    match feature {
        Feature::McpServer => MCP_SERVER,
        Feature::McpRead => MCP_READ,
        Feature::McpPost => MCP_POST,
        Feature::DelegationRead => DELEGATION_READ,
        Feature::DelegationWrite => DELEGATION_WRITE,
        Feature::McpScheduleDraft => MCP_SCHEDULE_DRAFT,
        Feature::Scheduler => SCHEDULER,
        Feature::SchedulerMonitor => SCHEDULER_MONITOR,
        Feature::McpApprovalRequest => MCP_APPROVAL_REQUEST,
        Feature::StandingApprovals => STANDING_APPROVALS,
        Feature::CliRegAutoApply => CLI_REG_AUTO_APPLY,
    }
}

/// The owner's on/off choice per feature (PC settings). Default: everything off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OwnerToggles {
    on: [bool; 11],
}

impl OwnerToggles {
    /// Everything off.
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&mut self, feature: Feature, on: bool) {
        self.on[feature.index()] = on;
    }

    pub fn is_on(&self, feature: Feature) -> bool {
        self.on[feature.index()]
    }
}

/// In effect: build gate, owner toggle and every dependency (transitively).
pub fn effective(feature: Feature, owner_toggles: &OwnerToggles) -> bool {
    effective_with(feature, owner_toggles, build_enabled)
}

/// [`effective`] with the build gates supplied, so the dependency logic is testable while every
/// real gate is off. The walk is bounded by the number of features (the chain is acyclic; see
/// the tests), so a mistake there cannot loop.
fn effective_with(feature: Feature, toggles: &OwnerToggles, build: fn(Feature) -> bool) -> bool {
    let mut cur = Some(feature);
    for _ in 0..=Feature::ALL.len() {
        match cur {
            None => return true,
            Some(f) => {
                if !build(f) || !toggles.is_on(f) {
                    return false;
                }
                cur = f.requires();
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_built(_: Feature) -> bool {
        true
    }

    fn all_on() -> OwnerToggles {
        let mut t = OwnerToggles::new();
        for f in Feature::ALL {
            t.set(f, true);
        }
        t
    }

    #[test]
    fn every_gate_is_off_in_this_build() {
        let on = all_on();
        for f in Feature::ALL {
            assert!(!build_enabled(f), "{} must stay off", f.as_str());
            assert!(!effective(f, &on), "{} must not be in effect", f.as_str());
            assert!(!effective(f, &OwnerToggles::new()));
        }
    }

    #[test]
    fn owner_toggles_default_off() {
        let t = OwnerToggles::default();
        for f in Feature::ALL {
            assert!(!t.is_on(f));
            assert!(!effective_with(f, &t, all_built), "{}", f.as_str());
        }
    }

    #[test]
    fn all_list_is_complete_and_indexes_distinct() {
        let mut seen = [false; 11];
        for f in Feature::ALL {
            assert!(!seen[f.index()], "duplicate index for {}", f.as_str());
            seen[f.index()] = true;
        }
        assert!(seen.iter().all(|s| *s));
        // Stops compiling when a feature is added without updating ALL and the gates.
        let _every_feature_listed = |f: Feature| match f {
            Feature::McpServer
            | Feature::McpRead
            | Feature::McpPost
            | Feature::DelegationRead
            | Feature::DelegationWrite
            | Feature::McpScheduleDraft
            | Feature::Scheduler
            | Feature::SchedulerMonitor
            | Feature::McpApprovalRequest
            | Feature::StandingApprovals
            | Feature::CliRegAutoApply => (),
        };
    }

    #[test]
    fn dependency_graph_is_acyclic() {
        for f in Feature::ALL {
            let mut cur = f.requires();
            let mut steps = 0;
            while let Some(d) = cur {
                assert_ne!(d, f, "{} depends on itself", f.as_str());
                steps += 1;
                assert!(steps <= Feature::ALL.len());
                cur = d.requires();
            }
        }
    }

    #[test]
    fn delegation_write_chain() {
        let chain = [
            Feature::McpServer,
            Feature::McpRead,
            Feature::DelegationRead,
            Feature::DelegationWrite,
        ];
        let mut t = OwnerToggles::new();
        for f in chain {
            t.set(f, true);
        }
        assert!(effective_with(Feature::DelegationWrite, &t, all_built));
        // Any link off turns every feature above it off.
        for (i, off) in chain.iter().enumerate() {
            let mut t2 = t;
            t2.set(*off, false);
            for (j, f) in chain.iter().enumerate() {
                assert_eq!(
                    effective_with(*f, &t2, all_built),
                    j < i,
                    "{} with {} off",
                    f.as_str(),
                    off.as_str()
                );
            }
        }
        // A build gate off has the same effect as the owner toggle off.
        let no_read = |f: Feature| f != Feature::McpRead;
        assert!(!effective_with(Feature::DelegationWrite, &t, no_read));
        assert!(!effective_with(Feature::DelegationRead, &t, no_read));
        assert!(effective_with(Feature::McpServer, &t, no_read));
    }

    #[test]
    fn other_dependencies() {
        let mut t = all_on();
        assert!(effective_with(Feature::StandingApprovals, &t, all_built));
        t.set(Feature::McpServer, false);
        for f in [
            Feature::McpRead,
            Feature::McpPost,
            Feature::McpScheduleDraft,
            Feature::McpApprovalRequest,
            Feature::StandingApprovals,
            Feature::CliRegAutoApply,
            Feature::DelegationRead,
            Feature::DelegationWrite,
        ] {
            assert!(!effective_with(f, &t, all_built), "{}", f.as_str());
        }
        // The scheduler itself does not need the MCP server.
        assert!(effective_with(Feature::Scheduler, &t, all_built));
        assert!(effective_with(Feature::SchedulerMonitor, &t, all_built));
        t.set(Feature::Scheduler, false);
        assert!(!effective_with(Feature::SchedulerMonitor, &t, all_built));
    }
}
