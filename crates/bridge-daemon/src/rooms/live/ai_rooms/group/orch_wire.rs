//! The orchestrator and the MCP server wired into the AI talk group (P3e2; design
//! `ai-talk-orchestration.md` §3-§8, §13; PROTOCOL §13).
//!
//! **Inert while the owner's switches are off** (the default; the build gates are on since
//! 2026-12-10):
//! [`Live::enable_orchestration`] builds the shared [`TokenRegistry`], the run-token issuer
//! ([`McpCred`], set on the AI rooms) and the MCP state, then asks [`McpRuntime::reconcile`],
//! which binds nothing while `mcp_server` is off; the orchestrator is built only when
//! `delegation_read` or `scheduler` is in effect (at the start or later, when the owner turns one
//! on: [`Live::start_orchestration`]) **and** a task store is given; without it no
//! dispatcher ticks, no outbox is read, no lane signal is forwarded, and every `task.*` command
//! answers `room.not_implemented` (`ai.orch.v1` is not announced).
//!
//! Parts (each is the orchestrator's or the MCP backend's trait over this group):
//! * [`GroupOrchEnv`] ([`OrchEnv`]): participants, profiles, projects, the emergency lock.
//!   Delegation permission is the profile's MCP flag ([`McpProfileFlags::mcp_on`]; every task
//!   may write, there is no read-only mode since 2026-12-10): the profile's stored `mcp` permission, approved profiles
//!   only (`rooms::ai::mcp_profiles::ExecMcpProfiles`, passed by `bridge.rs`); without one
//!   ([`NoMcpProfiles`]) no agent may delegate or be delegated to (fail closed).
//! * [`GroupLanes`] ([`LaneDriver`]): only an **already active** lane of `(agent, project)` takes
//!   a task (a message, a delegation or a schedule never starts a lane, SEC-TALK-03; a schedule's
//!   fresh start is P4b's). Right before a task's input is queued, the lane's MCP token is bound
//!   to the task ([`McpCred::bind_task`]); when the run ends it is cleared.
//! * [`GroupSeqSink`] ([`GroupSink`]): `task.state` rows into the group's sequencer.
//! * [`GroupMcpPort`] ([`GroupPort`]): `list_agents`, `list_projects`, `send_message`
//!   (`message.agent`, never routed), `get_messages`, `request_approval` and
//!   `get_approval_result` (the agents' confirm cards, [`confirm`]: device command
//!   `confirm.answer` → an approve-v1 `agent.confirm` challenge → `approval.sign`; independent of
//!   the orchestrator).
//! * Lane events → [`Orchestrator::on_lane_signal`], in order, for lanes that run a task only.
//! * Device commands `task.get`, `task.cancel`, `task.resume_held`, `task.approve` (an
//!   approve-v1 `delegation.approve` challenge), `task.reject`, and `approval.sign` of such a
//!   challenge.
//!
//! * The scheduler (P4b/P4c, `crate::sched`): built only when `scheduler` is in effect (at the
//!   start or later) **and** the orchestrator and a schedule store exist; fires through it
//!   (`FirePort`), publishes `schedule.*` through [`GroupSchedSink`], and takes a draft's
//!   origin from [`GroupDraftOrigin`]. MCP `schedule_task` reaches it through
//!   [`SchedSlotBackend`] (`feature.disabled` while there is none). Device commands
//!   `schedule.approve` (an approve-v1 `schedule.approve` challenge), `schedule.reject`,
//!   `schedule.pause`, `schedule.resume`, `schedule.delete`, `schedule.list`, and
//!   `approval.sign` of such a challenge. Stopped by the Bridge's shutdown
//!   ([`Live::stop_scheduler`]).
//!
//! `task.state`, `message.agent`, `confirm.card`, `confirm.card.update` and the group's
//! `schedule.*` events are **persistent**
//! (`bridge_storage::history::PERSISTENT_KINDS`, PROTOCOL §13 "Persistence"): stored under the
//! group's id through its sequencer (a sequence number, committed before any device gets it, in
//! `sync.request` replays, snapshots and `history.page`). `schedule.clock` is stored only when
//! its `needsCheck` changes ([`GroupSchedSink`]); `schedule.list.result` is never stored. The
//! schedule store stays the truth of a schedule (`schedule.list` re-reads it).

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering, fence};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use bridge_protocol::ServerEvent;
use bridge_protocol::messages::{HeldChoice, TaskRef, TaskResumeHeld};
use bridge_rooms::RoomError;
use bridge_rooms::challenge::ChallengeBinding;
use bridge_rooms::clock::SystemClock;
use bridge_rooms::features::{Feature, OwnerToggles};
use bridge_rooms::wire::{self, ApprovalChallenge};
use bridge_security::registry::{DeviceRecord, perm};
use serde_json::{Value, json};
use tokio::sync::mpsc;

use super::super::seq::{self, SeqIn};
use super::super::{AiLive, ai_event};
use crate::browser::BrowserManager;
use crate::browser::cdp_engine::CdpEngine;
use crate::mcp::Binding;
use crate::mcp::backend::{
    AgentEntry, AgentPost, GroupMessage, GroupPort, MessagePage, OrchSlot, OrchToolBackend,
    PortFuture,
};
use crate::mcp::gate::OwnerFeatureGate;
use crate::mcp::runtime::McpRuntime;
use crate::mcp::{McpAudit, McpAuditEvent, McpState, TokenRegistry};
use crate::orch::lanes::{Delivery, LaneError, LaneFuture, LaneRef, LaneSignal, TaskInput};
use crate::orch::outbox::{SinkError, SinkFuture, TASK_STATE_KIND, task_state_payload};
use crate::orch::principal::{Principal, SystemReason};
use crate::orch::store::OutboxRow;
use crate::orch::{
    AgentInfo, ApprovalProof, Canceller, GroupSink, HeldDecision, LaneDriver, OrchEnv, OrchError,
    Orchestrator, ProjectInfo, TaskStore, issue_error,
};
use crate::rooms::ai::mcp_cred::{McpCred, McpProfileFlags, NoMcpProfiles};
use crate::rooms::ai::{ActivityState, AiEvent, DeliveryState, Phase, ReplyMark, TaskWrite};
use crate::rooms::live::{Live, error, event};
use crate::rooms::talk::AgentMeta;
use crate::sched::lifecycle::ScheduleApprovalProof;
use crate::sched::ports::{DraftOrigin, FirePort, OriginMessage, SchedSink, SchedStore};
use crate::sched::{SchedDeps, SchedError, SchedSlot, SchedSlotBackend, Scheduler};
use bridge_protocol::schedule_frames::{self, ScheduleCommand};

mod browser_cred;
mod browser_view;
mod confirm;
mod vm_exchange;

pub(crate) use browser_cred::SiteStore;
pub(crate) use browser_view::VIEW_COMMANDS_PER_MINUTE;

/// Lane signals waiting for the orchestrator (a full queue drops the signal; the dispatcher's
/// watchdog then ends the run in `needs_confirmation`, never a second write).
const SIGNAL_QUEUE: usize = 1024;
/// Outstanding `delegation.approve` challenges.
const DELEGATION_SIGNS_MAX: usize = 64;
/// Outbox row ids remembered (the sink drops one it has published).
const SEEN_ROWS_MAX: usize = 4096;
/// A run's post to the group (`send_message`; PROTOCOL §13.1). Never routed.
const AGENT_MESSAGE_KIND: &str = "message.agent";

/// What the daemon passes at startup (read from the store only when a build gate is on).
#[derive(Default)]
pub(crate) struct OrchStartup {
    pub(crate) toggles: OwnerToggles,
    /// `mcp_settings.port`.
    pub(crate) mcp_port: Option<u16>,
    /// The history adapter of [`TaskStore`]; `None`: no orchestrator.
    pub(crate) task_store: Option<Arc<dyn TaskStore>>,
    /// The profiles' MCP flags (the daemon passes `ExecMcpProfiles`); `None`: [`NoMcpProfiles`].
    pub(crate) profiles: Option<Arc<dyn McpProfileFlags>>,
    /// The store's schedule records and `history.db`'s occurrence claim
    /// (`sched::ports::StorageSched`); `None`: no scheduler.
    pub(crate) sched_store: Option<Arc<dyn SchedStore>>,
    /// `<data>/browser`, the agent browser's folder (design `agent-browser.md`); `None`: no
    /// agent browser. Used only while the `mcp_browser` build gate is on.
    pub(crate) browser_dir: Option<std::path::PathBuf>,
    /// The store's saved logins (step 5); `None`: no credential fill.
    pub(crate) browser_store: Option<Arc<dyn SiteStore>>,
    /// The owner's desktop VM idle time, as the PC's admin setting holds it; `None`: the
    /// default (an hour).
    pub(crate) desktop_idle: Option<Arc<crate::desktop::IdleOff>>,
    /// **Tests only**: an agent browser (a fake engine) whatever the build gate.
    #[cfg(test)]
    pub(crate) browser_for_test: Option<Arc<BrowserManager>>,
    /// **Tests only**: a desktop VM (a fake helper) whatever the build gate.
    #[cfg(test)]
    pub(crate) desktop_for_test: Option<Arc<crate::desktop::DesktopManager>>,
}

/// A `delegation.approve` challenge: the task, the device, the binding it was issued for (used
/// for its room id only; `verify_and_consume` gets the binding **rebuilt from live data** at
/// `approval.sign`, `Orchestrator::live_delegation_binding`), and when it is forgotten here.
struct DelegationSign {
    task_id: String,
    device: String,
    binding: ChallengeBinding,
    expires: Instant,
}

/// A `schedule.approve` challenge: the draft (or `needs_reapproval` schedule), the device, the
/// binding it was issued for, and when it is forgotten here. **The binding passed as `current`
/// to `verify_and_consume` is this stored one** (the scheduler's live rebuild is async and the
/// sign path is not), so the book's binding comparison is not a live check here: the book still
/// checks the profile against the live registry, and the scheduler's `approve` then rebuilds the
/// signed text from **live** data and activates only if its digest is the signed one
/// (`approval.stale` otherwise). That second step is the live check.
struct ScheduleSign {
    schedule_id: String,
    device: String,
    binding: ChallengeBinding,
    expires: Instant,
}

/// How long an issued challenge is remembered here: the challenge's own lifetime and some grace
/// (the book refuses it as expired after `CHALLENGE_TTL` anyway).
const SIGN_TTL: Duration =
    Duration::from_secs(bridge_rooms::challenge::CHALLENGE_TTL.as_secs() + 30);

/// Remember a challenge: entries past their time go first; if the map is still full of live
/// ones, the one that expires first goes (never an arbitrary key).
fn remember<T>(
    map: &mut HashMap<String, T>,
    max: usize,
    expires: impl Fn(&T) -> Instant,
    id: String,
    sign: T,
) {
    let now = Instant::now();
    map.retain(|_, s| expires(s) > now);
    while map.len() >= max {
        let Some(oldest) = map
            .iter()
            .min_by_key(|(_, s)| expires(s))
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        map.remove(&oldest);
    }
    map.insert(id, sign);
}

/// Outstanding `schedule.approve` challenges.
const SCHEDULE_SIGNS_MAX: usize = 64;
/// The capability of the orchestrator's `task.*` commands (PROTOCOL §13).
pub(crate) const ORCH_CAPABILITY: &str = "ai.orch.v1";
/// The capability of the `schedule.*` commands and events (PROTOCOL §13, §13.6).
pub(crate) const SCHED_CAPABILITY: &str = "ai.sched.v1";

/// See the module docs. One per Bridge, in [`super::GroupLive`].
pub(crate) struct OrchWire {
    pub(crate) slot: OrchSlot,
    pub(crate) runtime: Arc<McpRuntime>,
    pub(crate) registry: Arc<TokenRegistry>,
    gate: Arc<OwnerFeatureGate>,
    signals: Mutex<Option<mpsc::Sender<(String, LaneSignal)>>>,
    signs: Mutex<HashMap<String, DelegationSign>>,
    /// The scheduler (P4b); empty until `scheduler` is in effect (at the start or after the
    /// owner's switch, [`Live::start_orchestration`]).
    pub(crate) sched: SchedSlot,
    sched_signs: Mutex<HashMap<String, ScheduleSign>>,
    /// The agents' confirm cards (MCP `request_approval`, [`confirm`]).
    cards: Mutex<confirm::ConfirmCards>,
    /// Outstanding `agent.confirm` challenges.
    confirm_signs: Mutex<HashMap<String, confirm::ConfirmSign>>,
    /// What a late start needs (the owner turned `delegation_read` or `scheduler` on while the
    /// Bridge runs): taken once by the start that builds the orchestrator / the scheduler.
    late: Mutex<LateStart>,
    /// The Bridge is shutting down ([`Live::stop_scheduler`]): no orchestrator or scheduler is
    /// built from now on, and a scheduler published while the stop came is stopped.
    stopped: AtomicBool,
    /// The agent browser, when its build gate is on (stopped with the scheduler at exit).
    browser: Option<Arc<BrowserManager>>,
    /// The store's saved logins.
    site_store: Option<Arc<dyn SiteStore>>,
    /// The agent desktop VM, when its build gate is on (Windows only).
    desktop: Option<Arc<crate::desktop::DesktopManager>>,
    /// **Tests only**: the live view counts as in effect (its build gate is off in this build).
    #[cfg(test)]
    live_view_forced: AtomicBool,
}

/// See [`OrchWire::late`]. `None` once used (or never given: no history, so never built).
struct LateStart {
    task_store: Option<Arc<dyn TaskStore>>,
    sched_store: Option<Arc<dyn SchedStore>>,
    profiles: Arc<dyn McpProfileFlags>,
    cred: Arc<McpCred>,
}

impl OrchWire {
    fn signs(&self) -> std::sync::MutexGuard<'_, HashMap<String, DelegationSign>> {
        self.signs.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn sched_signs(&self) -> std::sync::MutexGuard<'_, HashMap<String, ScheduleSign>> {
        self.sched_signs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn gate(&self) -> &Arc<OwnerFeatureGate> {
        &self.gate
    }

    /// Whether the saved-login fill (`browser_credentials`) is in effect.
    pub(crate) fn browser_credentials_on(&self) -> bool {
        self.gate.effective(Feature::BrowserCredentials)
    }

    /// The scheduler, when one was built.
    pub(crate) fn scheduler(&self) -> Option<Arc<Scheduler>> {
        self.sched.get().cloned()
    }

    /// Whether [`Live::stop_scheduler`] ran (the Bridge is shutting down).
    pub(crate) fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// An owner switch changed (the PC's `mcpFeatureSet`): the scheduler looks at once (turned
    /// off: its next tick is inert; on again: it fires what is due). Nothing without one.
    pub(crate) fn wake_scheduler(&self) {
        if let Some(s) = self.sched.get() {
            s.wake();
        }
    }

    /// `hello.capabilities` of the orchestration (PROTOCOL §13): `ai.orch.v1` only while an
    /// orchestrator exists and `delegation_read` or `scheduler` is in effect; `ai.sched.v1` only
    /// while a scheduler exists and `scheduler` is in effect. Nothing otherwise (inert build).
    pub(crate) fn capabilities(&self) -> Vec<&'static str> {
        let mut caps = Vec::new();
        let gates_on =
            self.gate.effective(Feature::Delegation) || self.gate.effective(Feature::Scheduler);
        if self.slot.get().is_some() && gates_on {
            caps.push(ORCH_CAPABILITY);
            if self.sched.get().is_some_and(|s| s.enabled()) {
                caps.push(SCHED_CAPABILITY);
            }
        }
        caps
    }
}

/// The desktop VM's manager while `mcp_desktop` is built in (Windows only: the helper is a
/// Windows service).
#[cfg_attr(test, allow(dead_code))]
fn desktop_manager() -> Option<Arc<crate::desktop::DesktopManager>> {
    if !bridge_rooms::features::build_enabled(Feature::McpDesktop) {
        return None;
    }
    #[cfg(windows)]
    {
        let manager = crate::desktop::DesktopManager::new(Arc::new(crate::desktop::HelperClient));
        manager.watch_idle();
        Some(manager)
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Several hooks told when lane sessions end (the agent browser and the desktop VM).
struct EndedAll(Vec<Arc<dyn crate::rooms::ai::mcp_cred::LaneSessionsEnded>>);

impl crate::rooms::ai::mcp_cred::LaneSessionsEnded for EndedAll {
    fn ended(&self, sessions: &[(String, String)]) {
        for h in &self.0 {
            h.ended(sessions);
        }
    }

    fn ended_all(&self, emergency: bool) {
        for h in &self.0 {
            h.ended_all(emergency);
        }
    }

    fn device_revoked(&self, sessions: &[(String, String)]) {
        for h in &self.0 {
            h.device_revoked(sessions);
        }
    }
}

/// MCP audit entries go to the log (codes, tool and agent id only; no text, no token).
struct LogAudit;

impl McpAudit for LogAudit {
    fn record(&self, event: McpAuditEvent) {
        tracing::info!(detail = %event.detail(), "mcp audit");
    }
}

impl Live {
    /// See the module docs. Once, after `enable_ai` (the group must be wired). `false`: not
    /// wired (no AI group store), or already done.
    pub(crate) async fn enable_orchestration(self: &Arc<Self>, s: OrchStartup) -> bool {
        let Some(ai) = self.ai.get().cloned() else {
            return false;
        };
        if !ai.group_wired() {
            return false;
        }
        let gate = Arc::new(OwnerFeatureGate::new(s.toggles));
        let profiles: Arc<dyn McpProfileFlags> =
            s.profiles.unwrap_or_else(|| Arc::new(NoMcpProfiles));
        let registry = Arc::new(TokenRegistry::new());
        let cred = Arc::new(McpCred::new(
            registry.clone(),
            gate.clone(),
            profiles.clone(),
        ));
        let weak = Arc::downgrade(self);
        // Fail closed: a Bridge that is gone counts as locked.
        let locked: crate::pairing_http::LockProbe = {
            let w = weak.clone();
            Arc::new(move || w.upgrade().is_none_or(|l| l.backend.emergency_locked()))
        };
        let slot: OrchSlot = Arc::default();
        let sched_slot: SchedSlot = Arc::default();
        let backend = Arc::new(
            OrchToolBackend::new(
                slot.clone(),
                Arc::new(GroupMcpPort { live: weak.clone() }),
                // The scheduler once built (P4c); `feature.disabled` until then.
                Arc::new(SchedSlotBackend(sched_slot.clone())),
                gate.clone(),
                locked.clone(),
                Arc::new(SystemClock),
            )
            // Text holding a live token is never posted, passed on or read back.
            .with_tokens(registry.clone()),
        );
        // The agent browser: built only while its build gate is on; then still inert until a
        // run token of a `mcp.browser` profile calls a tool. Its contexts end with their lane
        // session's token (every revocation path, the emergency lock included).
        let browser = s
            .browser_dir
            .filter(|_| bridge_rooms::features::build_enabled(Feature::McpBrowser))
            .map(|dir| {
                BrowserManager::new(
                    Arc::new(CdpEngine::default()),
                    dir,
                    crate::browser::Limits::default(),
                )
            });
        #[cfg(test)]
        let browser = browser.or_else(|| s.browser_for_test.clone());
        let browser = browser.inspect(|m| {
            let c = Arc::downgrade(&cred);
            m.set_live_probe(Arc::new(move |lane: &str, session: &str| {
                c.upgrade().is_some_and(|c| c.is_live(lane, session))
            }));
            // One context per chat room, shared by its agents; kept while a lane of the room
            // whose token has the browser tools is live and the browser switches are on.
            let rooms_of = weak.clone();
            let rooms_live = weak.clone();
            let c = Arc::downgrade(&cred);
            let g = gate.clone();
            m.set_room_probes(
                Arc::new(move |lane: &str| browser_view::group_of_lane(&rooms_of, lane)),
                Arc::new(move |room: &str| {
                    use crate::mcp::tools::{FeatureGate as _, feature};
                    if !(g.enabled(feature::MCP_SERVER) && g.enabled(feature::MCP_BROWSER)) {
                        return false;
                    }
                    let Some(c) = c.upgrade() else {
                        return false;
                    };
                    // The cred's lock is released before the rooms' is taken.
                    let lanes = c.live_browser_lanes();
                    lanes.iter().any(|lane| {
                        browser_view::group_of_lane(&rooms_live, lane).as_deref() == Some(room)
                    })
                }),
            );
            m.set_cred_backend(Arc::new(browser_cred::GroupCred {
                live: weak.clone(),
                profiles: profiles.clone(),
            }));
            // The live view (step 6): the room's ACL, the switch, the outbox.
            m.live_hub().set_port(Arc::new(browser_view::GroupViewPort {
                live: weak.clone(),
            }));
        });
        let mut state = McpState::new(
            registry.clone(),
            gate.clone(),
            backend,
            Arc::new(LogAudit),
            locked.clone(),
        );
        // The agent desktop VM: built only while its build gate is on (Windows: the helper's
        // pipe); inert until a run token of an `mcp.desktop` profile calls a tool.
        // Tests never reach the real helper.
        #[cfg(not(test))]
        let desktop = desktop_manager();
        #[cfg(test)]
        let desktop = s.desktop_for_test.clone();
        if let Some(d) = &desktop {
            d.live_hub().set_port(Arc::new(browser_view::DesktopViewPort {
                live: weak.clone(),
            }));
            // Checked again right before an agent's call reaches the VM.
            d.set_lock_probe(locked.clone());
            if let Some(idle) = &s.desktop_idle {
                d.set_idle_off(idle.clone());
            }
            // `desktop_file_transfer`: the caller's room folder, `vm-exchange` only.
            d.set_exchange(Arc::new(vm_exchange::GroupVmExchange {
                live: weak.clone(),
            }));
            // `desktop_*_credential`: the PC's saved logins, with the desktop's rights.
            d.set_cred_backend(Arc::new(browser_cred::GroupCred {
                live: weak.clone(),
                profiles: profiles.clone(),
            }));
        }
        // Told when lane sessions lose their token: the browser's contexts end with them, the
        // emergency lock ends the VM's jobs.
        let mut ended: Vec<Arc<dyn crate::rooms::ai::mcp_cred::LaneSessionsEnded>> = Vec::new();
        if let Some(m) = &browser {
            ended.push(m.clone());
        }
        if let Some(d) = &desktop {
            ended.push(d.clone());
        }
        match ended.len() {
            0 => {}
            1 => cred.set_sessions_ended(ended.remove(0)),
            _ => cred.set_sessions_ended(Arc::new(EndedAll(ended))),
        }
        if let Some(m) = &browser {
            state = state.with_browser(Arc::new(m.clone()));
        }
        if let Some(d) = &desktop {
            state = state.with_desktop(Arc::new(d.clone()));
        }
        let state = Arc::new(state);
        let Some(runtime) = McpRuntime::new(registry.clone(), gate.clone(), cred.clone(), state)
        else {
            return false;
        };
        let wire = Arc::new(OrchWire {
            slot,
            runtime: Arc::new(runtime),
            registry,
            gate,
            signals: Mutex::new(None),
            signs: Mutex::new(HashMap::new()),
            sched: sched_slot,
            sched_signs: Mutex::new(HashMap::new()),
            cards: Mutex::new(confirm::ConfirmCards::default()),
            confirm_signs: Mutex::new(HashMap::new()),
            late: Mutex::new(LateStart {
                task_store: s.task_store,
                sched_store: s.sched_store,
                profiles,
                cred: cred.clone(),
            }),
            stopped: AtomicBool::new(false),
            browser,
            site_store: s.browser_store,
            desktop,
            #[cfg(test)]
            live_view_forced: AtomicBool::new(false),
        });
        if ai.group.orch.set(wire.clone()).is_err() {
            return false;
        }
        if !ai.rooms.set_mcp_cred(cred) {
            tracing::error!("the MCP run-token issuer was already set");
        }
        // Binds nothing while `mcp_server` is off.
        if let Err(e) = wire.runtime.reconcile(s.mcp_port).await {
            tracing::warn!(error = %e, "MCP is off: its port could not be used");
        }
        self.start_orchestration(&wire).await;
        true
    }

    /// Build the orchestrator once `delegation_read` or `scheduler` is in effect, and the
    /// scheduler once `scheduler` is (with the orchestrator). Called at the start and after every
    /// change of the owner's switches (`bridge/mcp_reg_env.rs`), so a switch turned on takes
    /// effect without a restart. Each is built at most once (its inputs are taken from
    /// [`OrchWire::late`]); a switch turned off later leaves it built but inert (every entry
    /// checks the switches). Without a history (no task store) nothing is ever built.
    ///
    /// Shutting down ([`Self::stop_scheduler`]): nothing is built any more. The stop is looked
    /// at before each build and again once each is ready to run, so a build that raced the stop
    /// never keeps running (a scheduler published after the stop is stopped here).
    pub(crate) async fn start_orchestration(self: &Arc<Self>, wire: &Arc<OrchWire>) {
        let Some(ai) = self.ai.get().cloned() else {
            return;
        };
        if wire.is_stopped() {
            return;
        }
        let gate = wire.gate.clone();
        let weak = Arc::downgrade(self);
        let wanted = gate.effective(Feature::Delegation) || gate.effective(Feature::Scheduler);
        let taken = if wanted && wire.slot.get().is_none() {
            let mut late = wire.late.lock().unwrap_or_else(PoisonError::into_inner);
            late.task_store
                .take()
                .map(|t| (t, late.profiles.clone(), late.cred.clone()))
        } else {
            None
        };
        if let Some((store, profiles, cred)) = taken {
            self.build_orchestrator(&ai, wire, store, profiles, cred)
                .await;
        }
        // The scheduler (P4b): only with `scheduler` in effect now, the orchestrator and a
        // schedule store. Its loop holds it weakly (the wire keeps it) and ends with
        // `stop_scheduler`.
        let Some(o) = wire.slot.get().cloned() else {
            return;
        };
        if wire.sched.get().is_some() || !gate.effective(Feature::Scheduler) || wire.is_stopped() {
            return;
        }
        let (store, profiles) = {
            let mut late = wire.late.lock().unwrap_or_else(PoisonError::into_inner);
            match late.sched_store.take() {
                Some(s) => (s, late.profiles.clone()),
                None => return,
            }
        };
        let fire: Arc<dyn FirePort> = o;
        let sched = Scheduler::new(SchedDeps {
            env: Arc::new(GroupOrchEnv {
                live: weak.clone(),
                gate,
                profiles,
            }),
            store,
            fire,
            sink: Arc::new(GroupSchedSink::new(weak.clone())),
            origin: Arc::new(GroupDraftOrigin { live: weak }),
            clock: Arc::new(SystemClock),
        });
        if wire.sched.set(sched.clone()).is_ok() {
            // Published, then the stop looked at once more (paired with the fence in
            // `stop_scheduler`): either that stop saw this scheduler in the slot, or this sees
            // the stop. A stopped scheduler fires nothing and its loop is never started.
            fence(Ordering::SeqCst);
            if wire.is_stopped() {
                sched.stop();
                return;
            }
            // Already spawned; dropping the handle detaches the loop (`stop_scheduler`).
            drop(sched.spawn());
        }
    }

    /// The orchestrator of [`Self::start_orchestration`]: recovery, the lane-signal forwarder,
    /// the dispatcher, then it is published in the wire's slot.
    async fn build_orchestrator(
        self: &Arc<Self>,
        ai: &Arc<AiLive>,
        wire: &Arc<OrchWire>,
        store: Arc<dyn TaskStore>,
        profiles: Arc<dyn McpProfileFlags>,
        cred: Arc<McpCred>,
    ) {
        let weak = Arc::downgrade(self);
        let env = Arc::new(GroupOrchEnv {
            live: weak.clone(),
            gate: wire.gate.clone(),
            profiles,
        });
        let lanes = Arc::new(GroupLanes {
            live: weak.clone(),
            cred,
        });
        let sink = Arc::new(GroupSeqSink {
            live: weak.clone(),
            seen: Mutex::new((HashSet::new(), VecDeque::new())),
        });
        let o = Orchestrator::new(env, store, lanes, sink, Arc::new(SystemClock));
        if let Err(e) = o.recover().await {
            // Closed: no submit, no dispatch (fail closed); the tools answer its refusals. The
            // task store was taken for this build, so nothing tries again in this run.
            tracing::error!(
                code = e.code(),
                "task recovery failed; orchestration (delegation and schedules) stays off until \
                 the Bridge restarts"
            );
        }
        // The Bridge began to shut down while recovery ran: nothing is started or published
        // (no dispatcher, no signal forwarder; the orchestrator is dropped here).
        if wire.is_stopped() {
            return;
        }
        let (tx, mut rx) = mpsc::channel::<(String, LaneSignal)>(SIGNAL_QUEUE);
        *wire.signals.lock().unwrap_or_else(PoisonError::into_inner) = Some(tx);
        let weak_o = Arc::downgrade(&o);
        ai.runtime.spawn(async move {
            while let Some((room, sig)) = rx.recv().await {
                let Some(o) = weak_o.upgrade() else {
                    return;
                };
                o.on_lane_signal(&room, sig).await;
            }
        });
        // Already spawned on the runtime; the handle is dropped, which detaches the task (it
        // ends when the orchestrator is dropped).
        drop(o.spawn_dispatcher());
        let _ = wire.slot.set(o);
    }

    /// The Bridge is shutting down: the scheduler fires nothing more (see `Scheduler::stop`).
    /// From now on nothing is built either ([`Self::start_orchestration`] looks at the stop
    /// before each build and after publishing one).
    pub(crate) fn stop_scheduler(&self) {
        let Some(w) = self.orch_wire() else {
            return;
        };
        w.stopped.store(true, Ordering::SeqCst);
        // Paired with the fence after `sched.set` in `start_orchestration`.
        fence(Ordering::SeqCst);
        if let Some(s) = w.scheduler() {
            s.stop();
        }
        if let Some(b) = &w.browser {
            b.stop();
        }
    }

    /// The orchestrator wiring (the owner-toggle path sets the gate's toggles).
    pub(crate) fn orch_wire(&self) -> Option<Arc<OrchWire>> {
        self.ai.get()?.group.orch.get().cloned()
    }
}

// ---- Lane signals -----------------------------------------------------------------------------

/// The orchestrator's view of one lane event. Text is never looked at (T66).
pub(super) fn lane_signal(ev: &AiEvent) -> Option<(&str, LaneSignal)> {
    Some(match ev {
        AiEvent::MessageDelivery {
            room_id,
            message_id,
            state,
        } => {
            let state = match state {
                DeliveryState::Queued => return None,
                DeliveryState::Sent => Delivery::Sent,
                DeliveryState::Failed(r) => Delivery::Failed(r.as_str()),
                DeliveryState::DeliveryUnknown => Delivery::Unknown,
            };
            (
                room_id.as_str(),
                LaneSignal::Delivery {
                    message_id: message_id.clone(),
                    state,
                },
            )
        }
        // A whole screen a device asked for is not the lane's output.
        AiEvent::MessageOutput { room_id, .. }
        | AiEvent::MessageDelta { room_id, .. }
        | AiEvent::ScreenSnapshot {
            room_id,
            asked: false,
            ..
        }
        | AiEvent::RoomActivity {
            room_id,
            state: ActivityState::Output,
            ..
        } => (room_id.as_str(), LaneSignal::Output),
        AiEvent::InteractionDetected { room_id, .. } => {
            (room_id.as_str(), LaneSignal::PromptDetected)
        }
        AiEvent::InteractionConsumed { room_id, .. } => {
            (room_id.as_str(), LaneSignal::PromptAnswered)
        }
        // The prompt left the screen (or was used up): a task waiting on it runs again.
        AiEvent::InteractionStale { room_id, .. } => (room_id.as_str(), LaneSignal::PromptCleared),
        AiEvent::ReplyMark {
            room_id,
            mark: ReplyMark::TurnEnd,
            ..
        } => (room_id.as_str(), LaneSignal::TurnEnd),
        AiEvent::SessionEnded { room_id, .. } => (room_id.as_str(), LaneSignal::Exited),
        _ => return None,
    })
}

impl AiLive {
    /// Every room event passes here (from `group_observe`): a lane that runs a task tells the
    /// orchestrator, in order. Nothing without an orchestrator.
    pub(super) fn orch_observe(&self, ev: &AiEvent) {
        let Some(w) = self.group.orch.get() else {
            return;
        };
        // A lane's session ended: its run's pending confirm cards end (with or without an
        // orchestrator).
        self.confirm_observe(ev);
        let Some(o) = w.slot.get() else {
            return;
        };
        let Some((room, sig)) = lane_signal(ev) else {
            return;
        };
        if !o.st().lane_runs.contains_key(room) {
            return;
        }
        let tx = w
            .signals
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(tx) = tx
            && tx.try_send((room.to_owned(), sig)).is_err()
        {
            tracing::warn!(room, "a lane signal for the orchestrator was dropped");
        }
    }
}

// ---- OrchEnv ----------------------------------------------------------------------------------

/// The live world of the orchestrator over this group. See the module docs.
pub(crate) struct GroupOrchEnv {
    live: Weak<Live>,
    gate: Arc<OwnerFeatureGate>,
    profiles: Arc<dyn McpProfileFlags>,
}

fn ctx(live: &Weak<Live>) -> Option<(Arc<Live>, Arc<AiLive>)> {
    let l = live.upgrade()?;
    let ai = l.ai.get()?.clone();
    Some((l, ai))
}

/// The chat room whose folder is `project` (a lane's MCP scope is its room's folder name).
fn room_of_project(live: &Live, project: &str) -> Option<String> {
    live.rooms
        .lock()
        .and_then(|g| g.group_of_folder(project).map(|e| e.record.room_id.clone()))
}

impl GroupOrchEnv {
    /// `active`: an enabled participant of some chat room (each room's own check is
    /// [`OrchEnv::project_allowed`]).
    fn info(&self, live: &Live, ai: &AiLive, agent_id: &str) -> Option<AgentInfo> {
        let enabled = {
            let st = ai.group.st();
            let mut of_agent = st.participants.iter().filter(|p| p.profile_id == agent_id);
            let first = of_agent.next()?;
            first.enabled || of_agent.any(|p| p.enabled)
        };
        let (meta, digest, vendor_from) = live.rooms.lock().and_then(|g| {
            let v = g.exec.registry().get(agent_id)?;
            let meta = AgentMeta::of(&v);
            Some((
                meta,
                g.exec.registry().current_digest(agent_id)?,
                g.exec.vendor_from(agent_id),
            ))
        })?;
        let handle = meta.handle.clone()?;
        let mcp = self.profiles.mcp_on(agent_id);
        Some(AgentInfo {
            agent_id: agent_id.to_owned(),
            handle,
            name: meta.name.clone(),
            profile_id: agent_id.to_owned(),
            profile_digest: digest,
            vendor_from,
            active: enabled && meta.approved && !meta.disabled,
            may_delegate: mcp,
            accepts_delegation: mcp,
        })
    }
}

impl OrchEnv for GroupOrchEnv {
    fn owner_toggles(&self) -> OwnerToggles {
        self.gate.toggles()
    }

    fn emergency_locked(&self) -> bool {
        self.live
            .upgrade()
            .is_none_or(|l| l.backend.emergency_locked())
    }

    fn emergency_lock_seen_on(&self) -> bool {
        self.live
            .upgrade()
            .is_some_and(|l| l.backend.emergency_lock_seen_on())
    }

    fn room_of_project(&self, project: &str) -> Option<String> {
        let live = self.live.upgrade()?;
        room_of_project(&live, project)
    }

    /// Gone only when every stored room loaded (a room that failed to load may be this one).
    fn project_room_known_gone(&self, project: &str) -> bool {
        self.live.upgrade().is_some_and(|live| {
            live.rooms
                .lock()
                .is_some_and(|g| g.rooms_known_in_full() && g.group_of_folder(project).is_none())
        })
    }

    fn agent(&self, agent_id: &str) -> Option<AgentInfo> {
        let (l, ai) = ctx(&self.live)?;
        self.info(&l, &ai, agent_id)
    }

    fn agent_by_handle(&self, handle: &str) -> Option<AgentInfo> {
        let (l, ai) = ctx(&self.live)?;
        let ids: std::collections::BTreeSet<String> = ai
            .group
            .st()
            .participants
            .iter()
            .map(|p| p.profile_id.clone())
            .collect();
        ids.iter()
            .filter_map(|id| self.info(&l, &ai, id))
            .find(|a| a.handle == handle)
    }

    /// The chat room's folder, checked now below the saved root as the same object (a short
    /// blocking folder check, as `participant.start`'s). `file_id`: the folder's own file id
    /// as stored with the room (a folder replaced at the same path does not pass the check).
    fn project(&self, name: &str) -> Option<ProjectInfo> {
        let (l, ai) = ctx(&self.live)?;
        let folder = l.rooms.lock().and_then(|g| {
            g.group_of_folder(name)
                .and_then(|e| e.record.folder.clone())
        })?;
        let store = ai.talk()?;
        let settings = ai.group.st().settings.clone()?;
        store.resolve_folder(&settings, &folder).ok()?;
        Some(ProjectInfo {
            name: name.to_owned(),
            project_id: name.to_owned(),
            file_id: crate::rooms::talk::folder_file_id_text(&folder),
            root_revision: settings.revision,
        })
    }

    /// An enabled participant of the chat room whose folder is `project` (whether it takes
    /// tasks at all is `AgentInfo::accepts_delegation`).
    fn project_allowed(&self, agent_id: &str, project: &str) -> bool {
        let Some((l, ai)) = ctx(&self.live) else {
            return false;
        };
        let Some(gid) = room_of_project(&l, project) else {
            return false;
        };
        ai.member(&gid, agent_id).is_some_and(|p| p.enabled)
    }
}

// ---- LaneDriver -------------------------------------------------------------------------------

/// `orch::lanes::RoomsLaneDriver`'s writes (that one needs an `Arc<AiRooms>`; the group's
/// `AiRooms` lives inline in [`AiLive`]), with only an **already active** lane taking a task
/// (SEC-TALK-03), plus the run token: bound to the task right before its input is queued,
/// cleared when the write is refused or the run ends.
pub(crate) struct GroupLanes {
    live: Weak<Live>,
    cred: Arc<McpCred>,
}

impl GroupLanes {
    /// The active lane of `agent` in the chat room whose folder is `project`.
    fn active_lane(&self, agent_id: &str, project: &str) -> Result<LaneRef, LaneError> {
        let (l, ai) = ctx(&self.live).ok_or(LaneError::NotRunning)?;
        let gid = room_of_project(&l, project).ok_or(LaneError::NotRunning)?;
        let v = ai.view(&l, &gid).ok_or(LaneError::NotRunning)?;
        let lane = AiLive::lanes_of(&v, agent_id).into_iter().find_map(|lane| {
            let h = ai.rooms.get(&lane.id)?;
            (h.phase() == Phase::Active).then(|| LaneRef {
                room_id: lane.id.clone(),
                generation: h.generation(),
            })
        });
        lane.ok_or(LaneError::NotRunning)
    }
}

impl LaneDriver for GroupLanes {
    fn ensure_lane<'a>(
        &'a self,
        agent_id: &'a str,
        project: &'a str,
        _principal: &'a Principal,
        fresh: bool,
    ) -> LaneFuture<'a> {
        // Never a start here (SEC-TALK-03); a schedule's fresh generation is P4b's start path.
        let r = if fresh {
            Err(LaneError::StartFailed)
        } else {
            self.active_lane(agent_id, project)
        };
        Box::pin(std::future::ready(r))
    }

    fn write_input(&self, lane: &LaneRef, input: TaskInput) -> Result<(), LaneError> {
        let (_, ai) = ctx(&self.live).ok_or(LaneError::NotRunning)?;
        let h = ai.rooms.get(&lane.room_id).ok_or(LaneError::NotRunning)?;
        if h.generation() != lane.generation {
            return Err(LaneError::NotRunning);
        }
        // The token acts for the task before its input can reach the CLI.
        let session = self.cred.session_of(&lane.room_id);
        if let Some(s) = &session {
            let depth = u8::try_from(input.depth).unwrap_or(u8::MAX);
            self.cred
                .bind_task(&lane.room_id, s, &input.task_id, &input.root_task_id, depth);
        }
        let r = h
            .send_task_input(
                input.reason,
                &input.message_id,
                &input.text,
                TaskWrite {
                    task_id: input.task_id.clone(),
                    guard: input.guard.clone(),
                },
                input.until,
            )
            .map_err(|e| LaneError::from_ai(&e));
        if r.is_err()
            && let Some(s) = &session
        {
            self.cred.clear_task(&lane.room_id, s);
        }
        r
    }

    fn stop(&self, lane: &LaneRef) {
        if let Some((_, ai)) = ctx(&self.live)
            && let Some(h) = ai.rooms.get(&lane.room_id)
            && h.generation() == lane.generation
        {
            let _ = h.stop();
        }
    }

    /// The process may live on after `stop` (the room's kill wait): its phase stays a running
    /// one until it is gone. A newer generation or a removed room means it is gone.
    fn running(&self, lane: &LaneRef) -> bool {
        ctx(&self.live).is_some_and(|(_, ai)| {
            ai.rooms
                .get(&lane.room_id)
                .is_some_and(|h| h.generation() == lane.generation && h.phase().is_running())
        })
    }

    fn release(&self, lane: &LaneRef, reason: SystemReason) {
        if let Some((_, ai)) = ctx(&self.live) {
            ai.rooms.release_task_lease(&lane.room_id, reason);
        }
        if let Some(s) = self.cred.session_of(&lane.room_id) {
            self.cred.clear_task(&lane.room_id, &s);
        }
    }

    fn extend(&self, lane: &LaneRef, reason: SystemReason, until: Instant) {
        if let Some((_, ai)) = ctx(&self.live) {
            ai.rooms.extend_task_lease(&lane.room_id, reason, until);
        }
    }

    /// What the lane's room shows now: a prompt on its screen (card or not). A newer generation
    /// or a removed room shows none.
    fn prompt_shown(&self, lane: &LaneRef) -> Option<bool> {
        let (_, ai) = ctx(&self.live)?;
        Some(
            ai.rooms
                .get(&lane.room_id)
                .is_some_and(|h| h.generation() == lane.generation && h.prompt_shown()),
        )
    }
}

// ---- GroupSink --------------------------------------------------------------------------------

/// `task.state` rows into the group's sequencer (commit-before-send there). Idempotent per row
/// id (bounded memory).
pub(crate) struct GroupSeqSink {
    live: Weak<Live>,
    seen: Mutex<(HashSet<u64>, VecDeque<u64>)>,
}

fn persistent(kind: &str) -> bool {
    bridge_storage::history::PERSISTENT_KINDS.contains(&kind)
}

impl GroupSink for GroupSeqSink {
    fn publish<'a>(&'a self, row: &'a OutboxRow) -> SinkFuture<'a> {
        Box::pin(async move {
            {
                let s = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
                if s.0.contains(&row.id) {
                    return Ok(());
                }
            }
            let (l, ai) = ctx(&self.live).ok_or(SinkError)?;
            // Another group (deleted meantime) or another kind: nothing to send; acknowledged.
            if row.kind != TASK_STATE_KIND || !ai.is_group_room(&l, &row.room_id) {
                return Ok(());
            }
            if ai.seq_state_blocked(&row.room_id) {
                return Err(SinkError);
            }
            let persist = persistent(TASK_STATE_KIND) && ai.stored().contains(&row.room_id);
            let item = seq::group_item(
                &row.room_id,
                &row.room_id,
                TASK_STATE_KIND,
                row.payload.clone(),
                persist,
                None,
            );
            ai.seq_tx
                .try_send(SeqIn::Items(vec![item]))
                .map_err(|_| SinkError)?;
            if persist {
                // Handled (committed or refused) before the answer; a refusal blocks the room.
                let (tx, rx) = tokio::sync::oneshot::channel();
                ai.seq_tx
                    .send(SeqIn::Flush(tx))
                    .await
                    .map_err(|_| SinkError)?;
                rx.await.map_err(|_| SinkError)?;
                if ai.seq_state_blocked(&row.room_id) {
                    return Err(SinkError);
                }
            }
            let mut s = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
            if s.0.insert(row.id) {
                s.1.push_back(row.id);
                while s.1.len() > SEEN_ROWS_MAX {
                    if let Some(old) = s.1.pop_front() {
                        s.0.remove(&old);
                    }
                }
            }
            Ok(())
        })
    }
}

// ---- SchedSink / DraftOrigin (P4b) ------------------------------------------------------------

/// The largest payload of a stored group event: the history's body limit
/// ([`bridge_storage::history::MAX_EVENT_BODY`]) less room for the sequencer's wrapper
/// (`{"t":"<RFC 3339>","p":…,"l":null}`). A larger one would be refused by the history, which
/// counts as "not recorded" and locks the whole group, so it is never handed to the sequencer.
const MAX_STORED_PAYLOAD: usize = bridge_storage::history::MAX_EVENT_BODY - 1024;

fn payload_len(p: &Value) -> usize {
    serde_json::to_vec(p).map_or(usize::MAX, |b| b.len())
}

/// `payload` as it may be stored, or `None` if it cannot fit. A `schedule.card` (instruction up
/// to 4 KiB from MCP, 16 KiB from the store for a re-approval; original text up to a group
/// message) always fits in practice; only an unusual escape-heavy text could pass the limit, and
/// then its `originalText` (shown for comparison only: not in the digest nor the signed text) is
/// left out (`null`, as for a secret message) before the card is given up.
pub(crate) fn fit_for_history(kind: &str, mut payload: Value) -> Option<Value> {
    if payload_len(&payload) <= MAX_STORED_PAYLOAD {
        return Some(payload);
    }
    if kind == crate::sched::KIND_CARD && payload.get("originalText").is_some_and(|v| !v.is_null())
    {
        payload["originalText"] = Value::Null;
        if payload_len(&payload) <= MAX_STORED_PAYLOAD {
            return Some(payload);
        }
    }
    None
}

/// `schedule.*` group events into the group's sequencer (commit-before-send there). Persistence
/// class (PROTOCOL §13.6): `schedule.card`, `schedule.card.update`, `schedule.state` and
/// `schedule.occurrence` are stored, every one (each is a change: nothing is coalesced);
/// `schedule.clock` is stored only when its `needsCheck` differs from the last one stored by this
/// sink (the first one after a start is stored), otherwise it is sent live with no sequence;
/// `schedule.list.result` never comes here (the asking device's answer only). Best effort for
/// the scheduler: `Err` when the group is gone, another room is named, the payload cannot fit
/// the history, or the group's history is blocked (fail closed: nothing persistent is sent
/// unrecorded).
pub(crate) struct GroupSchedSink {
    live: Weak<Live>,
    /// The `needsCheck` of the last `schedule.clock` stored (`None`: none yet in this run).
    clock: Mutex<Option<bool>>,
}

impl GroupSchedSink {
    pub(crate) fn new(live: Weak<Live>) -> Self {
        Self {
            live,
            clock: Mutex::new(None),
        }
    }

    fn last_clock(&self) -> std::sync::MutexGuard<'_, Option<bool>> {
        self.clock.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether this event of `kind` is stored (before the group's own `stored` check).
    fn stores(&self, kind: &str, payload: &Value) -> bool {
        if !persistent(kind) {
            return false;
        }
        if kind != crate::sched::KIND_CLOCK {
            return true;
        }
        // A clock note without a readable `needsCheck` is not a state change: live only.
        payload
            .get("needsCheck")
            .and_then(Value::as_bool)
            .is_some_and(|n| *self.last_clock() != Some(n))
    }
}

impl SchedSink for GroupSchedSink {
    fn publish<'a>(
        &'a self,
        room_id: &'a str,
        kind: &'static str,
        payload: Value,
    ) -> crate::sched::ports::PortFuture<'a, Result<(), ()>> {
        Box::pin(async move {
            let (l, ai) = ctx(&self.live).ok_or(())?;
            if !ai.is_group_room(&l, room_id) {
                return Err(());
            }
            if ai.seq_state_blocked(room_id) {
                return Err(());
            }
            let persist = self.stores(kind, &payload) && ai.stored().contains(room_id);
            let payload = if persist {
                let Some(p) = fit_for_history(kind, payload) else {
                    tracing::error!(
                        kind,
                        "a schedule event is too large to store; it is not sent"
                    );
                    return Err(());
                };
                p
            } else {
                payload
            };
            let clock_state = if kind == crate::sched::KIND_CLOCK {
                payload.get("needsCheck").and_then(Value::as_bool)
            } else {
                None
            };
            let item = seq::group_item(room_id, room_id, kind, payload, persist, None);
            // The scheduler never runs inside the sequencer: waiting for room in its queue
            // cannot deadlock (bounded by the sequencer's own stall limit).
            ai.seq_tx
                .send(SeqIn::Items(vec![item]))
                .await
                .map_err(|_| ())?;
            if persist {
                let (tx, rx) = tokio::sync::oneshot::channel();
                ai.seq_tx.send(SeqIn::Flush(tx)).await.map_err(|_| ())?;
                rx.await.map_err(|_| ())?;
                if ai.seq_state_blocked(room_id) {
                    return Err(());
                }
                // Stored: the next clock note is stored only if it changes this.
                if let Some(n) = clock_state {
                    *self.last_clock() = Some(n);
                }
            }
            Ok(())
        })
    }
}

/// The group message last handed to the calling run's lane (`turn.groupMessageId`) and its text
/// as delivered (the routing tokens removed), for a draft's `originGroupMessageId` and the
/// card's `originalText`. Only for the caller's own lane of this group, of the caller's agent,
/// and of the caller's generation (a message to an earlier start is not this run's). A secret
/// message has no text here (`None`; its id is still given).
pub(crate) struct GroupDraftOrigin {
    live: Weak<Live>,
}

impl DraftOrigin for GroupDraftOrigin {
    fn origin(&self, caller: &Binding) -> Option<OriginMessage> {
        let (l, ai) = ctx(&self.live)?;
        // The caller's lane is a lane of the room its project is.
        let gid = room_of_project(&l, &caller.project_id)?;
        // The rooms mutex alone, then the group's (never both).
        let lane_ok = l.rooms.lock().is_some_and(|g| {
            g.ai_rooms.get(&caller.lane_room_id).is_some_and(|e| {
                e.record.group_id.as_deref() == Some(gid.as_str())
                    && e.record.profile_id == caller.agent_id
            })
        });
        if !lane_ok {
            return None;
        }
        let st = ai.group.st();
        let t = st.turn_origins.get(&caller.lane_room_id)?;
        (u64::from(t.generation) == caller.generation).then(|| OriginMessage {
            group_message_id: t.group_message_id.clone(),
            text: t.text.clone(),
        })
    }
}

#[cfg(test)]
impl Live {
    /// **Tests only**: [`GroupDraftOrigin`] over this `Live`.
    pub(crate) fn draft_origin_for_test(
        self: &Arc<Self>,
        caller: &Binding,
    ) -> Option<OriginMessage> {
        GroupDraftOrigin {
            live: Arc::downgrade(self),
        }
        .origin(caller)
    }

    /// **Tests only**: [`OrchEnv::agent`] of the [`GroupOrchEnv`] the orchestrator and the
    /// scheduler see (MCP flags off). `None` before `enable_orchestration`.
    pub(crate) fn orch_agent_for_test(
        self: &Arc<Self>,
        agent_id: &str,
    ) -> Option<crate::orch::AgentInfo> {
        struct Off;
        impl McpProfileFlags for Off {
            fn mcp_on(&self, _: &str) -> bool {
                false
            }
        }
        GroupOrchEnv {
            live: Arc::downgrade(self),
            gate: self.orch_wire()?.gate().clone(),
            profiles: Arc::new(Off),
        }
        .agent(agent_id)
    }

    /// **Tests only**: one [`GroupSchedSink`] publish over this `Live`.
    pub(crate) async fn sched_publish_for_test(
        self: &Arc<Self>,
        room_id: &str,
        kind: &'static str,
        payload: Value,
    ) -> Result<(), ()> {
        GroupSchedSink::new(Arc::downgrade(self))
            .publish(room_id, kind, payload)
            .await
    }

    /// **Tests only**: several publishes, in order, through **one** [`GroupSchedSink`] (its
    /// clock memory carries over); each one's result.
    pub(crate) async fn sched_publish_many_for_test(
        self: &Arc<Self>,
        room_id: &str,
        events: Vec<(&'static str, Value)>,
    ) -> Vec<Result<(), ()>> {
        let sink = GroupSchedSink::new(Arc::downgrade(self));
        let mut out = Vec::new();
        for (kind, payload) in events {
            out.push(sink.publish(room_id, kind, payload).await);
        }
        out
    }

    /// **Tests only**: one [`GroupSeqSink`] publish (a `task.state` outbox row); whether it was
    /// handed on.
    pub(crate) async fn task_publish_for_test(self: &Arc<Self>, row: OutboxRow) -> bool {
        GroupSeqSink {
            live: Arc::downgrade(self),
            seen: Mutex::new((HashSet::new(), VecDeque::new())),
        }
        .publish(&row)
        .await
        .is_ok()
    }

    /// **Tests only**: MCP `send_message` through [`GroupMcpPort`].
    pub(crate) async fn agent_post_for_test(
        self: &Arc<Self>,
        caller: &Binding,
        text: &str,
        task_id: Option<&str>,
    ) -> Result<String, &'static str> {
        GroupMcpPort {
            live: Arc::downgrade(self),
        }
        .post(AgentPost {
            caller,
            text,
            task_id,
            is_final: false,
        })
        .await
    }

    /// **Tests only**: MCP `say_to` through [`GroupMcpPort`].
    pub(crate) async fn say_to_for_test(
        self: &Arc<Self>,
        caller: &Binding,
        handle: &str,
        text: &str,
    ) -> Result<crate::mcp::backend::SayAck, &'static str> {
        GroupMcpPort {
            live: Arc::downgrade(self),
        }
        .say_to(caller, handle, text)
        .await
    }

    /// **Tests only**: MCP `send_image` through [`GroupMcpPort`].
    pub(crate) async fn send_image_for_test(
        self: &Arc<Self>,
        caller: &Binding,
        path: &str,
        caption: Option<&str>,
    ) -> Result<crate::mcp::backend::ImageAck, &'static str> {
        GroupMcpPort {
            live: Arc::downgrade(self),
        }
        .send_image(caller, path, caption)
        .await
    }

    /// **Tests only**: MCP `get_messages` through [`GroupMcpPort`].
    pub(crate) async fn group_messages_for_test(
        self: &Arc<Self>,
        caller: &Binding,
        after_seq: u64,
        limit: usize,
    ) -> Result<MessagePage, &'static str> {
        GroupMcpPort {
            live: Arc::downgrade(self),
        }
        .messages(caller, after_seq, limit)
        .await
    }
}

// ---- GroupPort (MCP) --------------------------------------------------------------------------

/// The MCP tools' view of this group. See the module docs.
pub(crate) struct GroupMcpPort {
    live: Weak<Live>,
}

impl GroupMcpPort {
    fn handles(l: &Live, ai: &AiLive, gid: &str) -> HashMap<String, String> {
        let ids: Vec<String> = ai.members(gid).into_iter().map(|p| p.profile_id).collect();
        l.rooms
            .lock()
            .map(|g| {
                ids.iter()
                    .filter_map(|id| {
                        let v = g.exec.registry().get(id)?;
                        Some((id.clone(), AgentMeta::of(&v).handle?))
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}

impl GroupPort for GroupMcpPort {
    fn agents(&self, caller: &Binding) -> Vec<AgentEntry> {
        let Some((l, ai)) = ctx(&self.live) else {
            return Vec::new();
        };
        let Some(v) = room_of_project(&l, &caller.project_id).and_then(|g| ai.view(&l, &g)) else {
            return Vec::new();
        };
        // One entry per agent (its lanes' states follow it; the first is the agent's own).
        let mut seen = HashSet::new();
        ai.all_states(&v)
            .into_iter()
            .filter(|p| {
                p.get("agentId")
                    .and_then(Value::as_str)
                    .is_some_and(|a| seen.insert(a.to_owned()))
            })
            .filter_map(|p| {
                Some(AgentEntry {
                    handle: p.get("handle")?.as_str()?.to_owned(),
                    name: p.get("name")?.as_str()?.to_owned(),
                    state: p.get("state")?.as_str()?.to_owned(),
                })
            })
            .collect()
    }

    /// The caller's own project (its room's folder), while that room is there.
    fn projects(&self, caller: &Binding) -> Vec<String> {
        ctx(&self.live)
            .and_then(|(l, _)| room_of_project(&l, &caller.project_id))
            .map_or_else(Vec::new, |_| vec![caller.project_id.clone()])
    }

    fn post<'a>(&'a self, post: AgentPost<'a>) -> PortFuture<'a, Result<String, &'static str>> {
        let r = (|| {
            let (l, ai) = ctx(&self.live).ok_or("feature.disabled")?;
            // The caller's room: the one whose folder is its project.
            let gid = room_of_project(&l, &post.caller.project_id).ok_or("delegation.denied")?;
            // The caller's lane must be this room's lane of the caller's agent, and the agent an
            // enabled participant.
            let lane_ok = l.rooms.lock().is_some_and(|g| {
                g.ai_rooms.get(&post.caller.lane_room_id).is_some_and(|e| {
                    e.record.group_id.as_deref() == Some(gid.as_str())
                        && e.record.profile_id == post.caller.agent_id
                })
            });
            if !lane_ok
                || !ai
                    .member(&gid, &post.caller.agent_id)
                    .is_some_and(|p| p.enabled)
            {
                return Err("delegation.denied");
            }
            if ai.rooms.emergency() {
                return Err("emergency.locked");
            }
            if ai.seq_state_blocked(&gid) {
                return Err("history.unavailable");
            }
            let mid = crate::rooms::live::new_id("amsg-").ok_or("proto.invalid")?;
            let mut p = json!({
                "v": wire::EVENT_VERSION,
                "roomId": gid,
                "messageId": mid,
                "agentId": post.caller.agent_id,
                "laneId": post.caller.lane_room_id,
                "text": post.text,
            });
            if let Some(t) = post.task_id {
                p["taskId"] = json!(t);
            }
            if post.is_final {
                p["final"] = json!(true);
            }
            let persist = persistent(AGENT_MESSAGE_KIND) && ai.stored().contains(&gid);
            // Never routed: no token of the text is looked at (T66, SEC-DLG-07).
            let item = seq::group_item(&gid, &gid, AGENT_MESSAGE_KIND, p, persist, None);
            ai.seq_tx
                .try_send(SeqIn::Items(vec![item]))
                .map_err(|_| "room.busy")?;
            // The other agents get it with their next turn (the relay, design §6.1).
            ai.relay_post(&gid, &post.caller.agent_id, post.text);
            Ok(mid)
        })();
        Box::pin(std::future::ready(r))
    }

    fn messages<'a>(
        &'a self,
        caller: &'a Binding,
        after_seq: u64,
        limit: usize,
    ) -> PortFuture<'a, Result<MessagePage, &'static str>> {
        Box::pin(async move {
            let (l, ai) = ctx(&self.live).ok_or("feature.disabled")?;
            // The caller's room only (its project is the room's folder).
            let gid = room_of_project(&l, &caller.project_id).ok_or("feature.disabled")?;
            let up_to = ai.log.progress().map_or(0, |p| p.seq);
            let handles = Self::handles(&l, &ai, &gid);
            // The room and its lanes: the agents' replies are their lanes' `message.output`
            // (design §6.1: the relay points here for what an agent has not seen).
            let rooms: HashSet<String> = {
                let mut r: HashSet<String> = l
                    .rooms
                    .lock()
                    .map(|g| g.lanes_of(&gid).map(|e| e.record.room_id.clone()).collect())
                    .unwrap_or_default();
                r.insert(gid.clone());
                r
            };
            let mut out: Vec<GroupMessage> = Vec::new();
            let mut after = after_seq;
            let mut more = false;
            // A few frames at most (each is bounded by the history).
            for _ in 0..4 {
                if after >= up_to {
                    break;
                }
                let rooms = rooms.clone();
                let frame = ai
                    .log
                    .range(after, up_to, rooms)
                    .await
                    .map_err(|_| "history.unavailable")?;
                for e in &frame.events {
                    if out.len() >= limit {
                        more = true;
                        break;
                    }
                    // A stored body is `{"t", "p": <payload>, "l"}` (`seq`): the payload is `p`.
                    let Ok(body) = serde_json::from_slice::<Value>(&e.body) else {
                        continue;
                    };
                    let null = Value::Null;
                    let p = body.get("p").unwrap_or(&null);
                    let mut text = p.get("text").and_then(Value::as_str).map(str::to_owned);
                    let flag = |k: &str| p.get(k).and_then(Value::as_bool) == Some(true);
                    let agent_from = || {
                        let agent = p.get("agentId").and_then(Value::as_str).unwrap_or("");
                        handles.get(agent).cloned().unwrap_or_default()
                    };
                    let (kind, from) = match e.kind.as_str() {
                        "message.user" if e.room_id == gid => ("message.user", "owner".to_owned()),
                        k if k == AGENT_MESSAGE_KIND && e.room_id == gid => {
                            (AGENT_MESSAGE_KIND, agent_from())
                        }
                        // An image post: its id and caption only, never the image.
                        k if k == super::images::IMAGE_KIND && e.room_id == gid => {
                            text = p.get("caption").and_then(Value::as_str).map(str::to_owned);
                            (super::images::IMAGE_KIND, agent_from())
                        }
                        // A lane's reply; never the screen of a full-screen CLI. Only a reply the
                        // group marked readable when it came (an ordinary turn's: never a CLI
                        // command's `/…` `!…`, a secret's, a notice, or one with no turn known;
                        // SEC-TALK-16). Masked: `redacted`, no text.
                        "message.output" if e.room_id != gid => {
                            let readable = body.get(seq::RELAY_KEY).and_then(Value::as_bool)
                                == Some(true);
                            if !readable || flag("screen") {
                                continue;
                            }
                            if flag("masked") {
                                text = None;
                            }
                            ("message.output", agent_from())
                        }
                        _ => continue,
                    };
                    // An agent's ask (`say_to`): whom it asked (a handle, as `from`).
                    let to = (kind == AGENT_MESSAGE_KIND)
                        .then(|| p.get("to").and_then(Value::as_str))
                        .flatten()
                        .and_then(|a| handles.get(a).cloned());
                    let image_id = (kind == super::images::IMAGE_KIND)
                        .then(|| p.get("imageId").and_then(Value::as_str))
                        .flatten()
                        .map(str::to_owned);
                    // Its checked path beside the payload (`seq::IMAGE_PATH_KEY`).
                    let image_path = (kind == super::images::IMAGE_KIND)
                        .then(|| body.get(seq::IMAGE_PATH_KEY).and_then(Value::as_str))
                        .flatten()
                        .map(str::to_owned);
                    // The owner's attachments (paths and types; never with a secret message).
                    let attachments: Vec<crate::mcp::backend::GroupAttachment> = if kind
                        == "message.user"
                        && !e.redacted
                    {
                        p.get("attachments")
                            .and_then(Value::as_array)
                            .map(|a| {
                                a.iter()
                                    .filter_map(|x| {
                                        Some(crate::mcp::backend::GroupAttachment {
                                            path: x.get("path")?.as_str()?.to_owned(),
                                            kind: x.get("kind")?.as_str()?.to_owned(),
                                            mime: x.get("mime")?.as_str()?.to_owned(),
                                            bytes: x.get("bytes")?.as_u64()?,
                                        })
                                    })
                                    .collect()
                            })
                            .unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    // A message of attachments only has no text, and nothing was hidden.
                    let attached_only = !attachments.is_empty();
                    out.push(GroupMessage {
                        seq: e.seq,
                        kind: kind.to_owned(),
                        from,
                        // An image without a caption has no text, and nothing was hidden.
                        redacted: e.redacted
                            || (text.is_none()
                                && kind != super::images::IMAGE_KIND
                                && !attached_only),
                        text: if e.redacted { None } else { text },
                        to,
                        image_id,
                        image_path: if e.redacted { None } else { image_path },
                        attachments,
                    });
                }
                if more || frame.done || frame.scanned_to <= after {
                    more |= !frame.done && out.len() >= limit;
                    break;
                }
                after = frame.scanned_to;
            }
            Ok(MessagePage {
                messages: out,
                more,
            })
        })
    }

    /// `say_to` (design §6.2): the caller's room is the one whose folder is its project, and its
    /// lane must be that room's lane of its agent (a static token names no lane, so it never
    /// gets here: it has no mutating tool either). Never another room.
    fn say_to<'a>(
        &'a self,
        caller: &'a Binding,
        handle: &'a str,
        text: &'a str,
    ) -> PortFuture<'a, Result<crate::mcp::backend::SayAck, &'static str>> {
        let r = (|| {
            let (l, ai) = ctx(&self.live).ok_or("feature.disabled")?;
            let gid = room_of_project(&l, &caller.project_id).ok_or("talk.denied")?;
            let lane_ok = l.rooms.lock().is_some_and(|g| {
                g.ai_rooms.get(&caller.lane_room_id).is_some_and(|e| {
                    e.record.group_id.as_deref() == Some(gid.as_str())
                        && e.record.profile_id == caller.agent_id
                })
            });
            if !lane_ok || !ai.member(&gid, &caller.agent_id).is_some_and(|p| p.enabled) {
                return Err("talk.denied");
            }
            ai.talk_say_to(&l, caller, &gid, handle, text)
        })();
        Box::pin(std::future::ready(r))
    }

    /// `send_image` (design §6.3): the same caller checks as `say_to`; the group reads only its
    /// lane's room folder.
    fn send_image<'a>(
        &'a self,
        caller: &'a Binding,
        path: &'a str,
        caption: Option<&'a str>,
    ) -> PortFuture<'a, Result<crate::mcp::backend::ImageAck, &'static str>> {
        Box::pin(async move {
            let (l, ai) = ctx(&self.live).ok_or("feature.disabled")?;
            let gid = room_of_project(&l, &caller.project_id).ok_or("image.denied")?;
            let lane_ok = l.rooms.lock().is_some_and(|g| {
                g.ai_rooms.get(&caller.lane_room_id).is_some_and(|e| {
                    e.record.group_id.as_deref() == Some(gid.as_str())
                        && e.record.profile_id == caller.agent_id
                })
            });
            if !lane_ok || !ai.member(&gid, &caller.agent_id).is_some_and(|p| p.enabled) {
                return Err("image.denied");
            }
            ai.talk_send_image(&l, caller, &gid, path, caption).await
        })
    }

    fn confirm_card<'a>(
        &'a self,
        caller: &'a Binding,
        args: &'a crate::mcp::tools::RequestApprovalArgs,
    ) -> PortFuture<'a, Result<crate::mcp::backend::ConfirmAck, &'static str>> {
        Box::pin(self.make_card(caller, args))
    }

    fn confirm_result<'a>(
        &'a self,
        caller: &'a Binding,
        card_id: &'a str,
    ) -> PortFuture<'a, Result<crate::mcp::backend::ConfirmStatus, &'static str>> {
        Box::pin(std::future::ready(self.card_result(caller, card_id)))
    }
}

// ---- Device commands --------------------------------------------------------------------------

/// The `task.*` command kinds (PROTOCOL §13.1).
pub(crate) fn is_task_command(kind: &str) -> bool {
    bridge_protocol::messages::TASK_COMMAND_TYPES.contains(&kind)
}

/// The confirm card's answer command (PROTOCOL §13.7).
pub(crate) fn is_confirm_command(kind: &str) -> bool {
    bridge_protocol::messages::CONFIRM_COMMAND_TYPES.contains(&kind)
}

/// The saved-login answers (PROTOCOL §13.9).
pub(crate) fn is_browser_cred_command(kind: &str) -> bool {
    bridge_protocol::messages::BROWSER_CREDENTIAL_COMMAND_TYPES.contains(&kind)
}

fn orch_error(e: OrchError, crid: &str) -> ServerEvent {
    tracing::info!(code = e.code(), detail = e.detail(), "task command refused");
    error(e.code(), Some(crid))
}

impl AiLive {
    fn orchestrator(&self) -> Option<Arc<Orchestrator>> {
        self.group.orch.get()?.slot.get().cloned()
    }

    /// After a sync (`sync.complete`, 2026-12-14): the `task.state` of each open task that waits
    /// for the owner ([`Orchestrator::owner_waits`]: `pending_approval`, `awaiting_approval`,
    /// `needs_confirmation`, `held`), as last committed, **without a `sequence`**, in chat rooms
    /// `device` may view (device permission `room.read`, the room's `view`). The phone keeps the
    /// latest state per `taskId`. Nothing without the orchestrator.
    pub(in crate::rooms::live) fn owner_waits_for(
        &self,
        live: &Live,
        device: &str,
    ) -> Vec<ServerEvent> {
        if !live.backend.device_has(device, perm::ROOM_READ) {
            return Vec::new();
        }
        let Some(o) = self.orchestrator() else {
            return Vec::new();
        };
        o.owner_waits()
            .into_iter()
            .filter(|(gid, _)| {
                self.group_allows(live, gid, device, bridge_rooms::acl::RoomPermission::View)
            })
            .map(|(gid, p)| ai_event(TASK_STATE_KIND, &gid, None, p))
            .collect()
    }

    /// After a sync (2026-12-14): every schedule draft waiting for the owner's signature, as its
    /// `schedule.card` now, without a sequence, for the groups `device` may view.
    pub(in crate::rooms::live) async fn pending_drafts_for(
        &self,
        live: &Live,
        device: &str,
    ) -> Vec<ServerEvent> {
        if !live.backend.device_has(device, perm::ROOM_READ) {
            return Vec::new();
        }
        let Some(s) = self.scheduler() else {
            return Vec::new();
        };
        s.pending_cards()
            .await
            .into_iter()
            .filter(|(gid, _)| {
                !gid.is_empty()
                    && self.group_allows(live, gid, device, bridge_rooms::acl::RoomPermission::View)
            })
            .map(|(gid, p)| ai_event(crate::sched::KIND_CARD, &gid, None, p))
            .collect()
    }

    /// `task.state` of `rec` now, for the requesting device.
    fn task_state_event(gid: &str, rec: &crate::orch::TaskRecord, crid: &str) -> ServerEvent {
        let p = task_state_payload(
            gid,
            rec,
            rec.state,
            rec.reason.as_deref(),
            rec.state_since_ms,
        );
        ai_event(TASK_STATE_KIND, gid, Some(crid), p)
    }

    /// A `task.*` command (the caller checked the device permission, the group and its ACL).
    pub(super) async fn task_command(
        self: &Arc<Self>,
        live: &Arc<Live>,
        device: &str,
        kind: &str,
        payload: Value,
        crid: &str,
    ) -> ServerEvent {
        let c = Some(crid);
        let Some(o) = self.orchestrator() else {
            return error(RoomError::NotImplemented.code(), c);
        };
        // The chat room the command names (checked by the caller: a chat room, with its ACL).
        let Some(gid) = payload
            .get("roomId")
            .and_then(Value::as_str)
            .filter(|r| self.is_group_room(live, r))
            .map(str::to_owned)
        else {
            return error(RoomError::PermDenied.code(), c);
        };
        if kind == "task.resume_held" {
            let Ok(x) = serde_json::from_value::<TaskResumeHeld>(payload) else {
                return error(RoomError::Invalid.code(), c);
            };
            if !Self::task_in_room(&o, live, &gid, &x.task_id).await {
                return error(OrchError::UnknownTask.code(), c);
            }
            if !self.manages(live, &gid, device) {
                return error(RoomError::PermDenied.code(), c);
            }
            let decision = match x.decision {
                HeldChoice::MarkSucceeded => HeldDecision::MarkSucceeded,
                HeldChoice::MarkFailed => HeldDecision::MarkFailed,
                HeldChoice::Rerun => HeldDecision::Rerun,
                HeldChoice::Cancel => HeldDecision::Cancel,
            };
            // A delegated rerun needs a fresh signature: not offered yet (`delegation.denied`).
            return match o.resume_held(&x.task_id, decision, None).await {
                Ok(_) => self.task_reply(&o, &gid, &x.task_id, crid).await,
                Err(e) => orch_error(e, crid),
            };
        }
        let Ok(x) = serde_json::from_value::<TaskRef>(payload) else {
            return error(RoomError::Invalid.code(), c);
        };
        // A task of another chat room is unknown here (as one that does not exist).
        if !Self::task_in_room(&o, live, &gid, &x.task_id).await {
            return error(OrchError::UnknownTask.code(), c);
        }
        match kind {
            "task.get" => self.task_reply(&o, &gid, &x.task_id, crid).await,
            "task.cancel" => {
                if !self.manages(live, &gid, device) {
                    return error(RoomError::PermDenied.code(), c);
                }
                let by = Canceller::Owner {
                    device_id: device.to_owned(),
                };
                match o.cancel(&x.task_id, by).await {
                    Ok(_) => self.task_reply(&o, &gid, &x.task_id, crid).await,
                    Err(e) => orch_error(e, crid),
                }
            }
            "task.reject" => {
                if !self.manages(live, &gid, device)
                    || !live.backend.device_has(device, perm::ROOM_APPROVE)
                {
                    return error(RoomError::PermDenied.code(), c);
                }
                match o.reject(&x.task_id).await {
                    Ok(()) => self.task_reply(&o, &gid, &x.task_id, crid).await,
                    Err(e) => orch_error(e, crid),
                }
            }
            "task.approve" => {
                self.delegation_challenge(live, &o, &gid, device, &x.task_id, crid)
                    .await
            }
            _ => error(RoomError::NotImplemented.code(), c),
        }
    }

    /// Whether `task_id` is a task of the chat room `gid` (its project is the room's folder).
    async fn task_in_room(o: &Orchestrator, live: &Live, gid: &str, task_id: &str) -> bool {
        matches!(
            o.task(task_id).await,
            Ok(Some(rec)) if room_of_project(live, &rec.project).as_deref() == Some(gid)
        )
    }

    async fn task_reply(
        &self,
        o: &Orchestrator,
        gid: &str,
        task_id: &str,
        crid: &str,
    ) -> ServerEvent {
        // Every task of the group is visible to a device with its `view` (checked by the
        // caller); an unknown one and a store failure look as their codes.
        match o.task(task_id).await {
            Ok(Some(rec)) => Self::task_state_event(gid, &rec, crid),
            Ok(None) => error(OrchError::UnknownTask.code(), Some(crid)),
            Err(e) => orch_error(e, crid),
        }
    }

    /// `task.approve`: an approve-v1 `delegation.approve` challenge for a pending task, built
    /// from live data (`feature.disabled` while its kind's build gate is off).
    async fn delegation_challenge(
        &self,
        live: &Arc<Live>,
        o: &Orchestrator,
        gid: &str,
        device: &str,
        task_id: &str,
        crid: &str,
    ) -> ServerEvent {
        let c = Some(crid);
        if !self.manages(live, gid, device) || !live.backend.device_has(device, perm::ROOM_APPROVE)
        {
            return error(RoomError::PermDenied.code(), c);
        }
        let Some(bridge_id) = live.rooms.lock().map(|g| g.bridge_id.clone()) else {
            return error(RoomError::Internal.code(), c);
        };
        let req = match o.approval_challenge(task_id, &bridge_id, device).await {
            Ok(r) => r,
            Err(e) => return orch_error(e, crid),
        };
        let active = live.backend.device_active(device);
        let issued = {
            let Some(mut g) = live.rooms.lock() else {
                return error(RoomError::Internal.code(), c);
            };
            if !active || g.approval_key(device).is_none() {
                return error(RoomError::ApprovalKeyNotEnrolled.code(), c);
            }
            let st = &mut *g;
            match st
                .challenges
                .issue(req.binding.clone(), &req.text, st.exec.registry())
            {
                Ok(i) => i,
                Err(e) => return orch_error(issue_error(e), crid),
            }
        };
        let Some(w) = self.group.orch.get() else {
            return error(RoomError::NotImplemented.code(), c);
        };
        remember(
            &mut *w.signs(),
            DELEGATION_SIGNS_MAX,
            |s: &DelegationSign| s.expires,
            issued.challenge_id.clone(),
            DelegationSign {
                task_id: task_id.to_owned(),
                device: device.to_owned(),
                binding: req.binding.clone(),
                expires: Instant::now() + SIGN_TTL,
            },
        );
        let room = req.binding.room_id.clone();
        event(
            &ApprovalChallenge::new(&req.binding, &issued, &req.text),
            Some(&room),
            c,
        )
        .unwrap_or_else(|| error(RoomError::Internal.code(), c))
    }

    /// Whether `challenge_id` is a `delegation.approve` challenge of this group.
    pub(in crate::rooms::live) fn owns_delegation_challenge(&self, challenge_id: &str) -> bool {
        self.group
            .orch
            .get()
            .is_some_and(|w| w.signs().contains_key(challenge_id))
    }

    /// `approval.sign` of a `delegation.approve` challenge: its own device only, verified once
    /// by the challenge book; then the orchestrator checks the **live** action again
    /// (`approval.stale` when anything changed) and queues the task. The immediate answer is
    /// `approval.resolved{consumed}` for the signature; the task's own change follows as
    /// `task.state` (or an error to this device).
    pub(in crate::rooms::live) fn delegation_sign(
        &self,
        live: &Arc<Live>,
        rec: &DeviceRecord,
        a: wire::ApprovalSign,
        crid: &str,
    ) -> ServerEvent {
        let c = Some(crid);
        let device = rec.device_id.as_str();
        let Some(w) = self.group.orch.get() else {
            return error(RoomError::ApprovalNotFound.code(), c);
        };
        let entry = {
            let mut signs = w.signs();
            match signs.get(&a.challenge_id) {
                Some(e) if e.device == device => signs.remove(&a.challenge_id),
                _ => None,
            }
        };
        let refuse = |code: &'static str| {
            live.denied(device, "approval.sign", code);
            error(code, c)
        };
        let Some(entry) = entry else {
            return refuse(RoomError::ApprovalNotFound.code());
        };
        if !rec.has(perm::ROOM_APPROVE)
            || !rec.has(perm::ROOM_WRITE)
            || !self.manages(live, &entry.binding.room_id, device)
        {
            return refuse(RoomError::PermDenied.code());
        }
        let Some(o) = self.orchestrator() else {
            return refuse(RoomError::NotImplemented.code());
        };
        let Some(bridge_id) = live.rooms.lock().map(|g| g.bridge_id.clone()) else {
            return refuse(RoomError::Internal.code());
        };
        // `current` is rebuilt from live data now (the task still pending, the target agent,
        // its profile digest, the project, the root revision, the text and its digest), not the
        // binding stored at issue: a change since the challenge was issued is `approval.stale`
        // here, before the signature counts. Built before the rooms lock is taken (it reads
        // the live agent through the rooms).
        let current = match o.live_delegation_binding(&entry.task_id, &bridge_id, device) {
            Ok(b) => b,
            Err(e) => return refuse(e.code()),
        };
        let active = live.backend.device_active(device);
        let verified = {
            let Some(mut g) = live.rooms.lock() else {
                return refuse(RoomError::Internal.code());
            };
            let st = &mut *g;
            let key = if active {
                st.approval_key(device)
            } else {
                None
            };
            let Some(acl) = st.ai_acl(&entry.binding.room_id).cloned() else {
                return refuse(RoomError::PermDenied.code());
            };
            st.challenges.verify_and_consume(
                &a.challenge_id,
                device,
                &a.signature_der,
                key.as_ref(),
                &current,
                &acl,
                st.exec.registry(),
            )
        };
        let approved = match verified {
            Ok(x) => x,
            Err(e) => return refuse(e.code()),
        };
        let proof = ApprovalProof::from_challenge(&approved);
        let (live2, device2, crid2) = (live.clone(), device.to_owned(), crid.to_owned());
        self.runtime.spawn(async move {
            if let Err(e) = o.approve(&proof).await {
                live2.outbox.try_send_ai(&device2, &orch_error(e, &crid2));
            }
        });
        let gid = entry.binding.room_id.clone();
        let p = json!({
            "v": wire::EVENT_VERSION,
            "roomId": gid,
            "requestId": entry.task_id,
            "state": "consumed",
        });
        ai_event("approval.resolved", &gid, c, p)
    }
}

// ---- Schedule commands (P4c, PROTOCOL §13.6) --------------------------------------------------

/// The `schedule.*` command kinds a device may send.
pub(crate) fn is_schedule_command(kind: &str) -> bool {
    schedule_frames::SCHEDULE_COMMAND_TYPES.contains(&kind)
}

fn sched_error(e: SchedError, crid: &str) -> ServerEvent {
    tracing::info!(code = e.code(), "schedule command refused");
    error(e.code(), Some(crid))
}

/// A `ChallengeBook::issue` refusal of a `schedule.approve`: the kind's build gate off is
/// `feature.disabled`; the rest keep the book's code.
fn sched_issue_code(e: RoomError) -> &'static str {
    match e {
        RoomError::NotImplemented => SchedError::FeatureDisabled.code(),
        e => e.code(),
    }
}

impl AiLive {
    fn scheduler(&self) -> Option<Arc<Scheduler>> {
        self.group.orch.get()?.scheduler()
    }

    /// See [`OrchWire::capabilities`] (nothing before `enable_orchestration`).
    pub(in crate::rooms::live) fn orch_capabilities(&self) -> Vec<&'static str> {
        self.group
            .orch
            .get()
            .map_or_else(Vec::new, |w| w.capabilities())
    }

    /// A `schedule.*` command. The caller (`group_command`) checked the frame, the device's
    /// permission (`room.read` for `schedule.list`, `room.write` for the others), that the
    /// payload's `roomId` is this Bridge's group and the group's ACL (`view` for the list,
    /// `exec` for the others). Here: no scheduler ⇒ `room.not_implemented`; the payload is
    /// decoded strictly (`proto.invalid`); every change also needs the group's `manage`, an
    /// approval also `room.approve`. The identity is the TLS principal (`device`), never a
    /// payload field. A change (`reject`, `pause`, `resume`, `delete`) answers the asking device
    /// with `schedule.list.result` under its `clientRequestId` (not stored: it ends that
    /// device's request and refreshes its list); every device of the group sees the change
    /// itself as the stored `schedule.card.update` / `schedule.state` from the sink, which is
    /// committed before this answer is made (PROTOCOL §13.6).
    pub(super) async fn schedule_command(
        self: &Arc<Self>,
        live: &Arc<Live>,
        device: &str,
        kind: &str,
        payload: Value,
        crid: &str,
    ) -> ServerEvent {
        let c = Some(crid);
        let Some(s) = self.scheduler() else {
            return error(RoomError::NotImplemented.code(), c);
        };
        let Ok(cmd) = schedule_frames::parse(kind, payload) else {
            return error(RoomError::Invalid.code(), c);
        };
        let gid = cmd.room_id().to_owned();
        if !self.is_group_room(live, &gid) {
            return error(RoomError::PermDenied.code(), c);
        }
        if !matches!(cmd, ScheduleCommand::List(_)) && !self.manages(live, &gid, device) {
            return error(RoomError::PermDenied.code(), c);
        }
        // A schedule of another chat room is unknown here (as one that does not exist).
        let named = match &cmd {
            ScheduleCommand::List(_) => None,
            ScheduleCommand::Approve(x) => Some(x.draft_id.as_str()),
            ScheduleCommand::Reject(x) => Some(x.draft_id.as_str()),
            ScheduleCommand::Pause(x) => Some(x.schedule_id.as_str()),
            ScheduleCommand::Resume(x) => Some(x.schedule_id.as_str()),
            ScheduleCommand::Delete(x) => Some(x.schedule_id.as_str()),
        };
        if let Some(id) = named
            && s.room_of_schedule(id).await != gid
        {
            return sched_error(SchedError::Unknown, crid);
        }
        let r = match cmd {
            ScheduleCommand::List(_) => return Self::schedule_list_reply(&s, &gid, crid).await,
            ScheduleCommand::Approve(x) => {
                return self
                    .schedule_challenge(live, &s, device, &x.draft_id, crid)
                    .await;
            }
            ScheduleCommand::Reject(x) => s.reject(&x.draft_id, device).await,
            ScheduleCommand::Pause(x) => s.pause(&x.schedule_id, device).await.map(|_| ()),
            ScheduleCommand::Resume(x) => s.resume(&x.schedule_id, device).await.map(|_| ()),
            ScheduleCommand::Delete(x) => s.delete(&x.schedule_id, device).await,
        };
        match r {
            Ok(()) => Self::schedule_list_reply(&s, &gid, crid).await,
            Err(e) => sched_error(e, crid),
        }
    }

    /// `schedule.list.result` for the asking device only (not persisted).
    async fn schedule_list_reply(s: &Scheduler, gid: &str, crid: &str) -> ServerEvent {
        match s.list(gid).await {
            Ok(p) => ai_event(schedule_frames::EVENT_LIST_RESULT, gid, Some(crid), p),
            Err(e) => sched_error(e, crid),
        }
    }

    /// `schedule.approve`: an approve-v1 `schedule.approve` challenge for a draft (or a
    /// `needs_reapproval` schedule), built from live data by the scheduler (refused while the
    /// scheduler or the kind's build gate is off: `feature.disabled`).
    async fn schedule_challenge(
        &self,
        live: &Arc<Live>,
        s: &Scheduler,
        device: &str,
        schedule_id: &str,
        crid: &str,
    ) -> ServerEvent {
        let c = Some(crid);
        if !live.backend.device_has(device, perm::ROOM_APPROVE) {
            return error(RoomError::PermDenied.code(), c);
        }
        let Some(bridge_id) = live.rooms.lock().map(|g| g.bridge_id.clone()) else {
            return error(RoomError::Internal.code(), c);
        };
        // The real Bridge id is bound (the signed text itself does not carry it).
        let req = match s.approval_request(schedule_id, &bridge_id, device).await {
            Ok(r) => r,
            Err(e) => return sched_error(e, crid),
        };
        let active = live.backend.device_active(device);
        let issued = {
            let Some(mut g) = live.rooms.lock() else {
                return error(RoomError::Internal.code(), c);
            };
            if !active || g.approval_key(device).is_none() {
                return error(RoomError::ApprovalKeyNotEnrolled.code(), c);
            }
            let st = &mut *g;
            match st
                .challenges
                .issue(req.binding.clone(), &req.text, st.exec.registry())
            {
                Ok(i) => i,
                Err(e) => return error(sched_issue_code(e), c),
            }
        };
        let Some(w) = self.group.orch.get() else {
            return error(RoomError::NotImplemented.code(), c);
        };
        remember(
            &mut *w.sched_signs(),
            SCHEDULE_SIGNS_MAX,
            |s: &ScheduleSign| s.expires,
            issued.challenge_id.clone(),
            ScheduleSign {
                schedule_id: schedule_id.to_owned(),
                device: device.to_owned(),
                binding: req.binding.clone(),
                expires: Instant::now() + SIGN_TTL,
            },
        );
        let room = req.binding.room_id.clone();
        event(
            &ApprovalChallenge::new(&req.binding, &issued, &req.text),
            Some(&room),
            c,
        )
        .unwrap_or_else(|| error(RoomError::Internal.code(), c))
    }

    /// Whether `challenge_id` is a `schedule.approve` challenge of this group.
    pub(in crate::rooms::live) fn owns_schedule_challenge(&self, challenge_id: &str) -> bool {
        self.group
            .orch
            .get()
            .is_some_and(|w| w.sched_signs().contains_key(challenge_id))
    }

    /// `approval.sign` of a `schedule.approve` challenge: its own device only, verified and
    /// consumed once by the challenge book with the binding it was issued for; then the
    /// scheduler rebuilds the signed text from **live** data and activates the schedule only if
    /// its digest is the signed one (`approval.stale` otherwise). The immediate answer is
    /// `approval.resolved{requestId=draftId, consumed}`; the activation follows as
    /// `schedule.card.update{approved}` + `schedule.state` to the group (or an error to this
    /// device).
    pub(in crate::rooms::live) fn schedule_sign(
        &self,
        live: &Arc<Live>,
        rec: &DeviceRecord,
        a: wire::ApprovalSign,
        crid: &str,
    ) -> ServerEvent {
        let c = Some(crid);
        let device = rec.device_id.as_str();
        let Some(w) = self.group.orch.get() else {
            return error(RoomError::ApprovalNotFound.code(), c);
        };
        let entry = {
            let mut signs = w.sched_signs();
            match signs.get(&a.challenge_id) {
                Some(e) if e.device == device => signs.remove(&a.challenge_id),
                _ => None,
            }
        };
        let refuse = |code: &'static str| {
            live.denied(device, "approval.sign", code);
            error(code, c)
        };
        let Some(entry) = entry else {
            return refuse(RoomError::ApprovalNotFound.code());
        };
        if !rec.has(perm::ROOM_APPROVE)
            || !rec.has(perm::ROOM_WRITE)
            || !self.manages(live, &entry.binding.room_id, device)
        {
            return refuse(RoomError::PermDenied.code());
        }
        let Some(s) = self.scheduler() else {
            return refuse(RoomError::NotImplemented.code());
        };
        let active = live.backend.device_active(device);
        let verified = {
            let Some(mut g) = live.rooms.lock() else {
                return refuse(RoomError::Internal.code());
            };
            let st = &mut *g;
            let key = if active {
                st.approval_key(device)
            } else {
                None
            };
            let Some(acl) = st.ai_acl(&entry.binding.room_id).cloned() else {
                return refuse(RoomError::PermDenied.code());
            };
            st.challenges.verify_and_consume(
                &a.challenge_id,
                device,
                &a.signature_der,
                key.as_ref(),
                &entry.binding,
                &acl,
                st.exec.registry(),
            )
        };
        let approved = match verified {
            Ok(x) => x,
            Err(e) => return refuse(e.code()),
        };
        let proof = ScheduleApprovalProof::from_challenge(&approved);
        let (live2, device2, crid2) = (live.clone(), device.to_owned(), crid.to_owned());
        self.runtime.spawn(async move {
            if let Err(e) = s.approve(&proof).await {
                live2.outbox.try_send_ai(&device2, &sched_error(e, &crid2));
            }
        });
        let gid = entry.binding.room_id.clone();
        let p = json!({
            "v": wire::EVENT_VERSION,
            "roomId": gid,
            "requestId": entry.schedule_id,
            "state": "consumed",
        });
        ai_event("approval.resolved", &gid, c, p)
    }
}

#[cfg(test)]
mod sign_map_tests {
    use super::*;

    /// Issued challenges are forgotten by time, not by an arbitrary key: an expired entry goes
    /// first, and a map full of live entries drops the one that expires first; a live entry
    /// issued later is never the one that goes.
    #[test]
    fn sign_maps_expire_by_ttl_not_arbitrary_key() {
        let now = Instant::now();
        let mut m: HashMap<String, Instant> = HashMap::new();
        m.insert(
            "expired".into(),
            now.checked_sub(Duration::from_secs(1)).unwrap_or(now),
        );
        m.insert("soon".into(), now + Duration::from_secs(5));
        m.insert("late".into(), now + Duration::from_secs(50));
        // Room for 3: the expired one is purged, nothing live goes.
        remember(&mut m, 3, |e| *e, "new".into(), now + SIGN_TTL);
        assert!(!m.contains_key("expired"));
        assert!(m.contains_key("soon") && m.contains_key("late") && m.contains_key("new"));
        // Full of live entries: the one that expires first ("soon") goes, never "late"/"new".
        remember(&mut m, 3, |e| *e, "newer".into(), now + SIGN_TTL);
        assert!(!m.contains_key("soon"));
        assert!(m.contains_key("late") && m.contains_key("new") && m.contains_key("newer"));
        assert_eq!(m.len(), 3);
    }
}
