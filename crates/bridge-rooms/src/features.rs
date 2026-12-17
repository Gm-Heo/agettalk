//! Build gates for the orchestration features of the AI talk group (P3/P4, design
//! `docs/design/ai-talk-group.md` §9-§10). Pure logic, no I/O.
//!
//! **Every build gate is on in this build** (owner decision 2026-12-10, so the owner can try the
//! features with real CLIs; SEC-OPEN-01..05 in `docs/security/SECURITY_REQUIREMENTS.md` are still
//! undecided), **the agent browser's `MCP_BROWSER`, `BROWSER_CREDENTIALS` and `BROWSER_LIVE_VIEW`
//! are on too** (2026-12-16); only [`BROWSER_REMOTE_CONTROL`] (the owner driving the tab from the
//! phone) stays off because it is not built. Nothing runs by itself: a feature is in effect only when all three hold:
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
//! **No read-only mode** (owner decision 2026-12-10, SEC-OPEN-01 closed): every agent token,
//! lane, delegated task and standing approval may write. Protection is the CLI's own permission
//! prompts, relayed to the phone for the owner's answer; the project write lock (SEC-DLG-05,
//! SEC-TALK-09) only keeps two agents from writing one folder at once. The owner's switches
//! (standing approvals and delegation included) stay off by default, and turning one on needs the
//! PC's typed confirmation (design `ai-talk-orchestration.md` §2.1).

/// Local MCP server for agent runs (loopback only).
///
/// Gate tests: SEC-MCP-01 (loopback peers only, no fallback port), SEC-MCP-02 (`Host` check,
/// DNS rebinding), SEC-MCP-03 (`Origin`/`Sec-Fetch-*`, content type, `GET` 405), SEC-MCP-04
/// (one `401` for every token failure, revocation, rate and concurrency limits), SEC-MCP-05
/// (body, batch, duplicate keys, depth), SEC-MCP-08 (emergency lock: every token revoked and
/// every tool refused; the environment exception), SEC-TALK-02 (agent output is data).
pub const MCP_SERVER: bool = true;
/// MCP tools that read the group's history and the run's task tree.
///
/// Gate tests: SEC-MCP-06 (no identity field in the arguments; token A never acts as B),
/// SEC-MCP-07 (`tools/list` follows the switches; no raw shell tool), plus every test of
/// [`MCP_SERVER`].
pub const MCP_READ: bool = true;
/// MCP tool that posts a message into the group.
///
/// Gate tests: SEC-DLG-07 (a posted `@x` or `#p` starts, queues or re-targets nothing; the table
/// names `sec_dlg_07_send_message_no_routing`, the test that exists is `posted_text_is_never_routed`
/// in `mcp/backend_tests.rs`; same rule as SEC-TALK-02), plus [`MCP_SERVER`].
pub const MCP_POST: bool = true;
/// Delegation of tasks to another agent (`delegation.approve`). Every delegated task may write
/// its project folder (mode `rw`; the read-only mode is gone, owner decision 2026-12-10). One
/// switch since then: the former `delegation_read` and `delegation_write` are this one feature,
/// which keeps the stored name `delegation_read` so the owner's saved switch still applies (a
/// stored `delegation_write` is ignored).
///
/// Gate tests: SEC-DLG-01 (self delegation), SEC-DLG-02 (cycles), SEC-DLG-03 (limits),
/// SEC-DLG-04 (project permission on both sides), SEC-DLG-05 (write lock as conflict prevention,
/// stale fence refused right before a Bridge write, handoff round trip, ancestor holds, no
/// deadlock), SEC-DLG-06 (approval digest, expiry, no pre-approved PTY prompt), SEC-DLG-07
/// (agent text creates no task), SEC-DLG-08 (restart: `needs_confirmation`/`held`,
/// SEC-PROC-07), SEC-DLG-09 (idempotency), SEC-TALK-09 (write order), plus [`MCP_READ`].
pub const DELEGATION: bool = true;
/// MCP tool that drafts a schedule. A draft never runs without `schedule.approve`.
///
/// Gate tests: SEC-SCHED-09 (an agent's draft is inactive), SEC-SCHED-12 (draft bound to the
/// token's identity), SEC-SCHED-16 (draft flood and expiry), plus [`MCP_SERVER`].
pub const MCP_SCHEDULE_DRAFT: bool = true;
/// The scheduler (runs only while the PC and the Bridge are on; no catch-up burst).
///
/// Gate tests: SEC-SCHED-01 .. SEC-SCHED-08, SEC-SCHED-13, SEC-SCHED-14, SEC-SCHED-15,
/// SEC-SCHED-17, SEC-PROC-07 (no automatic run after a restart).
pub const SCHEDULER: bool = true;
/// Scheduler run history and status shown to the owner.
///
/// Gate tests: SEC-SCHED-10 (monitor limits, no shell condition), plus [`SCHEDULER`].
pub const SCHEDULER_MONITOR: bool = true;
/// MCP tools by which an agent asks the owner to confirm something (`request_approval`, read back
/// with `get_approval_result`; the owner's answer is signed as `agent.confirm`).
///
/// Gate tests: SEC-CONFIRM-01..05 (the answer grants nothing and is not a permission; only the
/// asking run reads its card; the signature is bound to the card and the chosen answer; one
/// allowed answer, once, before the 30-minute expiry; cards end with their run and on the
/// emergency lock, bounded to 64). The approve-v1 vectors are `gatedVectors` of
/// `docs/security/approve-v1-vectors.json`. Plus [`MCP_SERVER`].
pub const MCP_APPROVAL_REQUEST: bool = true;
/// Standing (pre-given, scoped, expiring) approvals instead of one signature per action.
///
/// A standing approval stands in for the owner's signature on a delegated task inside its scope
/// (target, project, profile digest, delegating agent, expiry, uses). Since the read-only mode is
/// gone (2026-12-10) such a task may write; it **never** answers a CLI permission prompt (those
/// always go to the phone).
///
/// Gate tests: SEC-DLG-06 (`sec_dlg_06_standing_scope_expiry_uses`: scope, uses, expiry, never
/// a PTY prompt); a row for revocation by the emergency lock and a device revoke is still to be
/// added. The owner's switch stays off by default. Plus [`MCP_APPROVAL_REQUEST`].
pub const STANDING_APPROVALS: bool = true;
/// Writing the Bridge's MCP entry into a CLI's own config without a manual step.
///
/// Gate tests: SEC-REG-01 .. SEC-REG-08 (PC only, verified versions, CAS, backup and restore,
/// owned entries only, no token in the config), plus [`MCP_SERVER`].
pub const CLI_REG_AUTO_APPLY: bool = true;

// The agent browser (docs/design/agent-browser.md, owner approval 2026-12-15). **On in this build
// (owner decision 2026-12-16)** except remote control, which is not built. Owner switches still
// default off.

/// MCP browser tools for agent runs (`browser_*`): a headless system Edge driven over CDP, one
/// in-memory browser context per lane.
///
/// Gate tests: no row in `SECURITY_REQUIREMENTS.md` yet. The design lists what they must cover:
/// the Edge child dies with the Bridge (job object / parent-death signal), the sandbox is never
/// disabled, contexts are per lane and in memory only, idle shutdown. Plus [`MCP_SERVER`].
pub const MCP_BROWSER: bool = true;
/// The `fill_credential` tool: the Bridge types a stored site password into the focused field.
///
/// Gate tests: no row yet. To cover: exact origin match (plus the entry's own wildcard
/// subdomains, never a public suffix), https with a valid certificate, main frame, visible
/// password/text input under a hit test, navigation lock after a fill, redaction of the value in
/// tool results and the clipboard (raw, base64, URL-encoded and trivial forms), the phone approval
/// (remembered up to 30 days). Plus [`MCP_BROWSER`].
pub const BROWSER_CREDENTIALS: bool = true;
/// Live view of an agent's browser tab on the phone (screencast; needs only the room's `view`).
///
/// Gate tests: no row yet. Plus [`MCP_BROWSER`].
pub const BROWSER_LIVE_VIEW: bool = true;
/// The owner's taps and typing in the live view sent to the tab.
///
/// Gate tests: no row yet. Plus [`BROWSER_LIVE_VIEW`].
pub const BROWSER_REMOTE_CONTROL: bool = false;

// The agent desktop VM (docs/design/agent-desktop-vm.md). **On in this build (owner decision
// 2026-12-17: the owner wants to use it)**; owner switches default off, and turning an agent's
// `mcp.desktop` on turns them on in the same confirmed step (like the browser).

/// MCP desktop tools for agent runs (`desktop_*`): screen and input of the one Hyper-V VM that
/// the VM helper service made, through the helper's pipe. One driver at a time.
///
/// Gate tests: no row in `SECURITY_REQUIREMENTS.md` yet. To cover: run tokens of `mcp.desktop`
/// profiles only, the emergency lock refuses every call, one agent at a time (busy for others),
/// the owner's remote control refuses agent calls, closed arguments (no path, program or VM
/// name), non-ASCII text refused (not typed wrongly). Plus [`MCP_SERVER`].
pub const MCP_DESKTOP: bool = true;
/// Live view and remote control of the desktop VM on the phone (frames in memory only).
///
/// Gate tests: no row yet. Plus [`MCP_DESKTOP`].
pub const DESKTOP_LIVE_VIEW: bool = true;

/// One gated feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Feature {
    McpServer,
    McpRead,
    McpPost,
    Delegation,
    McpScheduleDraft,
    Scheduler,
    SchedulerMonitor,
    McpApprovalRequest,
    StandingApprovals,
    CliRegAutoApply,
    McpBrowser,
    BrowserCredentials,
    BrowserLiveView,
    BrowserRemoteControl,
    McpDesktop,
    DesktopLiveView,
}

impl Feature {
    pub const ALL: [Feature; 16] = [
        Feature::McpServer,
        Feature::McpRead,
        Feature::McpPost,
        Feature::Delegation,
        Feature::McpScheduleDraft,
        Feature::Scheduler,
        Feature::SchedulerMonitor,
        Feature::McpApprovalRequest,
        Feature::StandingApprovals,
        Feature::CliRegAutoApply,
        Feature::McpBrowser,
        Feature::BrowserCredentials,
        Feature::BrowserLiveView,
        Feature::BrowserRemoteControl,
        Feature::McpDesktop,
        Feature::DesktopLiveView,
    ];

    /// Stable name (settings, audit).
    pub fn as_str(self) -> &'static str {
        match self {
            Feature::McpServer => "mcp_server",
            Feature::McpRead => "mcp_read",
            Feature::McpPost => "mcp_post",
            // The name from before the merge (see [`DELEGATION`]).
            Feature::Delegation => "delegation_read",
            Feature::McpScheduleDraft => "mcp_schedule_draft",
            Feature::Scheduler => "scheduler",
            Feature::SchedulerMonitor => "scheduler_monitor",
            Feature::McpApprovalRequest => "mcp_approval_request",
            Feature::StandingApprovals => "standing_approvals",
            Feature::CliRegAutoApply => "cli_reg_auto_apply",
            Feature::McpBrowser => "mcp_browser",
            Feature::BrowserCredentials => "browser_credentials",
            Feature::BrowserLiveView => "browser_live_view",
            Feature::BrowserRemoteControl => "browser_remote_control",
            Feature::McpDesktop => "mcp_desktop",
            Feature::DesktopLiveView => "desktop_live_view",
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
            | Feature::CliRegAutoApply
            | Feature::McpBrowser
            | Feature::McpDesktop => Some(Feature::McpServer),
            Feature::DesktopLiveView => Some(Feature::McpDesktop),
            Feature::BrowserCredentials | Feature::BrowserLiveView => Some(Feature::McpBrowser),
            Feature::BrowserRemoteControl => Some(Feature::BrowserLiveView),
            Feature::Delegation => Some(Feature::McpRead),
            Feature::SchedulerMonitor => Some(Feature::Scheduler),
            Feature::StandingApprovals => Some(Feature::McpApprovalRequest),
        }
    }

    fn index(self) -> usize {
        match self {
            Feature::McpServer => 0,
            Feature::McpRead => 1,
            Feature::McpPost => 2,
            Feature::Delegation => 3,
            Feature::McpScheduleDraft => 4,
            Feature::Scheduler => 5,
            Feature::SchedulerMonitor => 6,
            Feature::McpApprovalRequest => 7,
            Feature::StandingApprovals => 8,
            Feature::CliRegAutoApply => 9,
            Feature::McpBrowser => 10,
            Feature::BrowserCredentials => 11,
            Feature::BrowserLiveView => 12,
            Feature::BrowserRemoteControl => 13,
            Feature::McpDesktop => 14,
            Feature::DesktopLiveView => 15,
        }
    }
}

/// The build gate of `feature`.
pub fn build_enabled(feature: Feature) -> bool {
    match feature {
        Feature::McpServer => MCP_SERVER,
        Feature::McpRead => MCP_READ,
        Feature::McpPost => MCP_POST,
        Feature::Delegation => DELEGATION,
        Feature::McpScheduleDraft => MCP_SCHEDULE_DRAFT,
        Feature::Scheduler => SCHEDULER,
        Feature::SchedulerMonitor => SCHEDULER_MONITOR,
        Feature::McpApprovalRequest => MCP_APPROVAL_REQUEST,
        Feature::StandingApprovals => STANDING_APPROVALS,
        Feature::CliRegAutoApply => CLI_REG_AUTO_APPLY,
        Feature::McpBrowser => MCP_BROWSER,
        Feature::BrowserCredentials => BROWSER_CREDENTIALS,
        Feature::BrowserLiveView => BROWSER_LIVE_VIEW,
        Feature::BrowserRemoteControl => BROWSER_REMOTE_CONTROL,
        Feature::McpDesktop => MCP_DESKTOP,
        Feature::DesktopLiveView => DESKTOP_LIVE_VIEW,
    }
}

/// The owner's on/off choice per feature (PC settings). Default: everything off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OwnerToggles {
    on: [bool; Feature::ALL.len()],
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

/// [`effective`] with the build gates supplied, so the dependency logic is testable whatever the
/// real gates are. The walk is bounded by the number of features (the chain is acyclic; see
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

    /// The agent browser gates; remote control alone is off in this build (not built).
    const BROWSER: [Feature; 4] = [
        Feature::McpBrowser,
        Feature::BrowserCredentials,
        Feature::BrowserLiveView,
        Feature::BrowserRemoteControl,
    ];

    /// The desktop VM's gates are on; the live view needs the desktop tools, which need MCP.
    #[test]
    fn desktop_gates_and_chain() {
        assert_eq!(Feature::McpDesktop.as_str(), "mcp_desktop");
        assert_eq!(Feature::DesktopLiveView.as_str(), "desktop_live_view");
        assert!(build_enabled(Feature::McpDesktop) && build_enabled(Feature::DesktopLiveView));
        let chain = [Feature::McpServer, Feature::McpDesktop, Feature::DesktopLiveView];
        let t = all_on();
        for (i, off) in chain.iter().enumerate() {
            let mut t2 = t;
            t2.set(*off, false);
            for (j, f) in chain.iter().enumerate() {
                assert_eq!(effective_with(*f, &t2, all_built), j < i, "{}", f.as_str());
            }
        }
        // Independent of the browser's switches.
        let mut t3 = t;
        t3.set(Feature::McpBrowser, false);
        assert!(effective_with(Feature::DesktopLiveView, &t3, all_built));
    }

    /// Owner decision 2026-12-10: every build gate is on, except browser remote control (below).
    /// The owner's switches still decide: with every switch off (the default) nothing is in
    /// effect; with every switch on, all is.
    #[test]
    fn every_gate_is_on_in_this_build() {
        let on = all_on();
        for f in Feature::ALL {
            if f == Feature::BrowserRemoteControl {
                continue;
            }
            assert!(build_enabled(f), "{} is built in", f.as_str());
            assert!(effective(f, &on), "{} with every switch on", f.as_str());
            assert!(!effective(f, &OwnerToggles::new()), "{}", f.as_str());
            // Only its own switch on: in effect only when it needs nothing else.
            let mut only = OwnerToggles::new();
            only.set(f, true);
            assert_eq!(
                effective(f, &only),
                f.requires().is_none(),
                "{}",
                f.as_str()
            );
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
        let mut seen = [false; Feature::ALL.len()];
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
            | Feature::Delegation
            | Feature::McpScheduleDraft
            | Feature::Scheduler
            | Feature::SchedulerMonitor
            | Feature::McpApprovalRequest
            | Feature::StandingApprovals
            | Feature::CliRegAutoApply
            | Feature::McpBrowser
            | Feature::BrowserCredentials
            | Feature::BrowserLiveView
            | Feature::BrowserRemoteControl
            | Feature::McpDesktop
            | Feature::DesktopLiveView => (),
        };
    }

    /// One delegation switch since the read-only mode is gone (2026-12-10): it keeps the stored
    /// name of the former `delegation_read`; `delegation_write` names nothing any more.
    #[test]
    fn one_delegation_switch_keeps_its_stored_name() {
        assert_eq!(Feature::Delegation.as_str(), "delegation_read");
        assert!(
            Feature::ALL
                .iter()
                .all(|f| f.as_str() != "delegation_write")
        );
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
    fn delegation_chain() {
        let chain = [Feature::McpServer, Feature::McpRead, Feature::Delegation];
        let mut t = OwnerToggles::new();
        for f in chain {
            t.set(f, true);
        }
        assert!(effective_with(Feature::Delegation, &t, all_built));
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
        assert!(!effective_with(Feature::Delegation, &t, no_read));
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
            Feature::Delegation,
        ] {
            assert!(!effective_with(f, &t, all_built), "{}", f.as_str());
        }
        // The scheduler itself does not need the MCP server.
        assert!(effective_with(Feature::Scheduler, &t, all_built));
        assert!(effective_with(Feature::SchedulerMonitor, &t, all_built));
        t.set(Feature::Scheduler, false);
        assert!(!effective_with(Feature::SchedulerMonitor, &t, all_built));
    }

    /// Browser remote control is not built: never in effect, whatever the switches say. The other
    /// three browser gates are on, owner switches default off.
    #[test]
    fn browser_gates_in_this_build() {
        let on = all_on();
        for f in BROWSER {
            let remote = f == Feature::BrowserRemoteControl;
            assert_eq!(build_enabled(f), !remote, "{}", f.as_str());
            assert_eq!(effective(f, &on), !remote, "{}", f.as_str());
            assert!(!effective(f, &OwnerToggles::new()), "{}", f.as_str());
        }
        assert_eq!(
            BROWSER.map(Feature::as_str),
            [
                "mcp_browser",
                "browser_credentials",
                "browser_live_view",
                "browser_remote_control"
            ]
        );
    }

    #[test]
    fn browser_chain() {
        let chain = [
            Feature::McpServer,
            Feature::McpBrowser,
            Feature::BrowserLiveView,
            Feature::BrowserRemoteControl,
        ];
        let t = all_on();
        for f in chain {
            assert!(effective_with(f, &t, all_built), "{}", f.as_str());
        }
        for (i, off) in chain.iter().enumerate() {
            let mut t2 = t;
            t2.set(*off, false);
            for (j, f) in chain.iter().enumerate() {
                assert_eq!(effective_with(*f, &t2, all_built), j < i, "{}", f.as_str());
            }
        }
        // Credentials need the browser, not the live view.
        let mut t3 = t;
        t3.set(Feature::BrowserLiveView, false);
        assert!(effective_with(Feature::BrowserCredentials, &t3, all_built));
        t3.set(Feature::McpBrowser, false);
        assert!(!effective_with(Feature::BrowserCredentials, &t3, all_built));
    }
}
