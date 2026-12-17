//! AI CLI rooms: the execution core of each room (design `ai-cli-rooms.md` §4, slice S6a).
//!
//! Separate from the SSH/DB rooms (`live.rs`). What the phone may ask for is a `profileId`, a
//! name and a `cwdIndex`: the executable, arguments, environment and folder all come from the
//! profile the PC owner approved (T47).
//!
//! # Creation (design §4.1)
//! [`AiRooms::create_ai_room`]: `draft` (shutdown, emergency lock, room limits) and the first
//! part of `validating` (`startable`, `cwdIndex`, process limits and start rate, environment) on
//! the caller's thread; then the room's actor thread does the rest of `validating` (§3.5 steps
//! 1-3, on **every** start), `starting` (spawn, check of the running process before any input),
//! `awaiting_ready` (`room.ready{generation}` within 60 s, or the first output) and `active`
//! (profile checked again, then [`RoomPersist`], only here). Every failure ends the process and
//! leaves no room ([`Phase::Failed`], persist never called). The outcome arrives on
//! [`Starting::done`].
//!
//! # Running (design §4.2-§4.4)
//! See `actor.rs`. Input goes through one queue per room (16 items, 256 KiB, `room.busy`), in
//! arrival order, one write at a time on a separate writer thread with a 5 s limit
//! (`delivery_unknown`, input locked, nothing sent again). Every write command needs the lease
//! (`lease.rs`). When the child ends: input locked, the queue fails (`exited`),
//! `session.ended`, phase `ended`. A restart ([`AiRooms::start`]) is explicit only, from
//! `validating` again with generation + 1.
//!
//! # Hooks the daemon calls
//! [`AiRooms::on_profile_changed`] (S6 required (a)), [`AiRooms::on_emergency_lock`] (the
//! process keeps running), [`AiRooms::on_device_revoked`], the connection hooks for the lease,
//! [`AiRooms::on_bridge_shutdown`] and [`AiRooms::shutdown_and_wait`] (also run, without the
//! wait, when the rooms are dropped).
//!
//! Output (S8, `output.rs` and `bridge_pty::{assemble, detect}`): the actor turns the screen into
//! `message.delta` (droppable) and `message.output` blocks (stored, within a per-room limit; past
//! it `stream.gap`), masks what a `secret` made the child echo (by row position, see
//! `bridge_pty::assemble`), and reports prompt candidates (`interaction.detected`, within a
//! per-room limit; `stale` when gone, changed or used up by input). It never writes to the child
//! because of output. A claude or codex room reads its replies from the CLI's own session log
//! instead (`reply`): then the screen's blocks are not posted.
//!
//! Not here: the store and audit (S6b), history and sequence numbers (S7, `rooms/live/ai_rooms/
//! seq.rs`), approvals (S9). What S7 needs of the core: a session ID per
//! start (`room.ready` must name it), the generation to count on from after a restart
//! ([`AiRooms::register_interrupted`]), and with [`AiDeps::recorded_input`] a message waits in
//! the queue until the daemon recorded it ([`AiRoomHandle::input_recorded`]); if it can't,
//! input locks ([`AiRoomHandle::history_failed`]).

mod actor;
mod launch;
mod lease;
mod limits;
pub mod mcp_cred;
pub mod mcp_profiles;
mod output;
mod queue;
pub mod reply;
mod types;

#[cfg(all(test, windows))]
mod pty_tests;
#[cfg(test)]
mod tests;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bridge_rooms::exec_profile::ExecClass;
use tokio::sync::{mpsc, oneshot};

pub use actor::{
    AiDeps, AiRoomHandle, AiRoomRecord, AnswerRefused, CONSUMER_STALL, IDLE_WAKE, LaneSessions,
    MemLaneSessions, NOTICE_LOST, NOTICE_RESUME_FAILED, POLL, PersistError, ProfileSource,
    QUIET_AFTER, READY_TIMEOUT, RESUME_GRACE, RoomPersist, SECRET_MASK_FOR, SECRET_MASK_MIN,
    SNAPSHOT_EVERY, StartProfile, WRITE_TIMEOUT, is_notice_id,
};
pub use launch::{
    CwdIdentity, EnvLookup, LaunchPlan, Launched, Launcher, PTY_CHANNEL, Prepared, PtyLauncher,
    Terminal, approved_snapshot, argv, bridge_environment, checked_size, child_environment,
    pty_size, redacted_spec,
};
pub use lease::{LEASE_OFFLINE_GRACE, LEASE_TTL, Lease};
pub use limits::{
    AiLimits, MAX_PROCESSES_BRIDGE, MAX_PROCESSES_DEVICE, MAX_ROOMS_BRIDGE, MAX_ROOMS_DEVICE,
    RoomCounts, STARTS_PER_MINUTE,
};
pub use output::{
    ANSWER_WATCH, CONFIRM_MAX, CONFIRM_QUIET, CONFIRM_WINDOW, DETECT_SETTLE, GAP_IDS,
    INTERACTIONS_PER_MIN, OUTPUT_BYTES_BURST, OUTPUT_BYTES_PER_SEC, OUTPUTS_BURST, OUTPUTS_PER_SEC,
    echo_shown, region_digest,
};
pub use queue::{InputItem, QUEUE_MAX_BYTES, QUEUE_MAX_ITEMS, TaskWrite};
pub use types::{
    ActivityState, AiError, AiEvent, CreateFailed, DeliveryState, EndReason, FailCode, FailReason,
    LeaseView, Phase, ReplyMark, ScreenRow, Stage,
};

use actor::{Cancel, Hub, RoomCore, Shared, StartJob, spawn_actor};
use limits::{PendingRoom, ProcessSlot};
use mcp_cred::{LaneMcpScope, LaneStart, McpCred};

/// Events buffered per room between its actor and the daemon.
pub const EVENT_CAPACITY: usize = 64;

/// A new session ID for one start (`room.state.sessionId`, `room.ready`; S7). Random, so a
/// `ready` from before a Bridge restart never matches a later start of the same generation.
fn new_session_id() -> String {
    format!("ses-{}", uuid::Uuid::new_v4().simple())
}

/// The arguments the Bridge adds to a start (the "bridge lane args"): the per-lane MCP
/// arguments `mcp` (`mcp_cred::lane_mcp_args`, empty without a token; for a Claude lane whose
/// token has the browser tools `mcp_cred::lane_browser_args`' `--no-chrome` first) and the CLI's session
/// (`reply::plan_session`: a Claude Code session id, MCP or not, or the conversation a lane
/// continues, `remembered`), placed together by `mcp_cred::with_lane_mcp_args` (first, or right
/// after the entry file of a `node cli.js` profile; Codex's `resume <id>` before the MCP ones,
/// a subcommand leads), and Codex's update check turned off ([`no_update_args`], after the
/// session's arguments, before the MCP ones). All follow the agent's `adapterKind` (outside the
/// digest); none holds a secret. Returns the session plan and the reply plan of the start.
fn with_bridge_args(
    plan: &mut LaunchPlan,
    p: &StartProfile,
    mcp: &[String],
    remembered: Option<&reply::Remembered>,
    owner: &str,
) -> (reply::SessionPlan, Option<reply::ReplyPlan>) {
    let kind = p.adapter_kind;
    let base = reply::ReplyPlan::base(kind, &plan.cwd, &plan.env);
    let session = reply::plan_session(kind, &plan.args, remembered, base.as_ref());
    let no_update = no_update_args(kind, &plan.args);
    let extra: Vec<String> = if kind == bridge_rooms::talk::AdapterKind::Codex {
        session
            .args
            .iter()
            .cloned()
            .chain(no_update)
            .chain(mcp.iter().cloned())
            .collect()
    } else {
        mcp.iter().chain(&session.args).cloned().collect()
    };
    if !extra.is_empty() {
        let has_entry = !plan.spec.entry_files.is_empty();
        plan.args = mcp_cred::with_lane_mcp_args(std::mem::take(&mut plan.args), has_entry, &extra);
    }
    let reply =
        reply::ReplyPlan::of(kind, &plan.cwd, &plan.env, session.id.as_deref()).map(|mut r| {
            r.owner = owner.to_owned();
            r.resume.clone_from(&session.resume_log);
            r
        });
    (session, reply)
}

/// Codex's config key for its startup update check (present in codex.exe 0.175).
const CODEX_UPDATE_CHECK_KEY: &str = "check_for_update_on_startup";

/// SEC-PROC-11 (2026-12-11): the arguments that turn a CLI's own startup update check off, for
/// every room and lane the Bridge starts. Codex shows an update menu at its start whose default
/// item ("Update now") runs a remote install script; a chat message's Enter once chose it.
/// Codex only (`-c check_for_update_on_startup=false`); Claude Code gets
/// `bridge_pty::env::NO_AUTOUPDATE` instead, Gemini nothing (see `mcp_cred/gemini.rs`). None
/// when the owner's profile arguments already name the key (their value stands, never doubled).
fn no_update_args(kind: bridge_rooms::talk::AdapterKind, args: &[String]) -> Vec<String> {
    if kind != bridge_rooms::talk::AdapterKind::Codex
        || args.iter().any(|a| a.contains(CODEX_UPDATE_CHECK_KEY))
    {
        return Vec::new();
    }
    vec!["-c".to_owned(), format!("{CODEX_UPDATE_CHECK_KEY}=false")]
}

/// `room.create` as the caller checked it (device permission `room.create`, protocol fields).
#[derive(Debug, Clone)]
pub struct CreateRequest {
    /// A new, unique room ID made by the caller.
    pub room_id: String,
    pub name: String,
    pub profile_id: String,
    pub cwd_index: Option<u8>,
    pub device_id: String,
    /// The rooms in the store now.
    pub counts: RoomCounts,
}

/// A room on its way to `active`.
#[derive(Debug)]
pub struct Starting {
    pub handle: AiRoomHandle,
    /// Every event of the room, for its whole life (restarts included).
    pub events: mpsc::Receiver<AiEvent>,
    /// `Ok` once active and stored; `Err` is `room.create.failed` and the room is gone.
    pub done: oneshot::Receiver<Result<(), CreateFailed>>,
}

/// What an AI talk group lane runs with, decided by the caller right before the start: the
/// canonical folder resolved from the PC's root now, and the argv after the program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaneLaunch {
    pub cwd: String,
    pub args: Vec<String>,
    /// What was checked when `cwd` was resolved: compared by the launcher when it opens the
    /// folder right before the spawn ([`CwdIdentity`]). `None`: not known (a fake store).
    pub cwd_identity: Option<CwdIdentity>,
}

/// Why [`AiRooms::start`] did not start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartRefused {
    Room(AiError),
    Failed(CreateFailed),
}

/// Every AI room of the Bridge.
pub struct AiRooms {
    deps: Arc<AiDeps>,
    hub: Arc<Hub>,
    /// Serializes [`Self::sync_emergency`].
    emergency_sync: Mutex<()>,
    /// MCP run tokens of lanes ([`Self::set_mcp_cred`]); unset: no lane gets one.
    mcp: std::sync::OnceLock<Arc<McpCred>>,
}

impl AiRooms {
    pub fn new(deps: AiDeps) -> Self {
        Self {
            deps: Arc::new(deps),
            hub: Arc::new(Hub::new()),
            emergency_sync: Mutex::new(()),
            mcp: std::sync::OnceLock::new(),
        }
    }

    /// Connect the MCP run tokens (once; `false` if already set). Lanes started with
    /// [`Self::start_lane_mcp`] get a token from then on (see `mcp_cred.rs` for when).
    pub fn set_mcp_cred(&self, cred: Arc<McpCred>) -> bool {
        if self.emergency() {
            cred.on_emergency_lock();
        }
        self.mcp.set(cred).is_ok()
    }

    /// The MCP run tokens, for the orchestrator (`bind_task`, `clear_task`) and the group's
    /// removal hooks.
    pub fn mcp_cred(&self) -> Option<&Arc<McpCred>> {
        self.mcp.get()
    }

    pub fn get(&self, room_id: &str) -> Option<AiRoomHandle> {
        self.hub.table().get(room_id).cloned()
    }

    /// Every room in the table (S6b: `room.list`).
    pub fn handles(&self) -> Vec<AiRoomHandle> {
        self.hub.table().values().cloned().collect()
    }

    /// Validation shared by a creation and a restart: an approved profile, the folder by index,
    /// the argument list, the environment, the size.
    fn plan(
        &self,
        profile_id: &str,
        cwd_index: u8,
        resume: bool,
    ) -> Result<(LaunchPlan, StartProfile), CreateFailed> {
        let p = self
            .deps
            .profiles
            .startable(profile_id)
            .map_err(|e| CreateFailed::new(Stage::Validating, FailCode::Profile(e)))?;
        let cwd = p
            .spec
            .cwd_choices
            .get(usize::from(cwd_index))
            .cloned()
            .ok_or(CreateFailed::new(Stage::Validating, FailCode::ExecCwd))?;
        // G5: the profile's args and its model template, as the digest bound them.
        let args = crate::rooms::exec::launch_argv_of(&p.spec, &p.content, resume).ok_or(
            CreateFailed::new(Stage::Validating, FailCode::ProfileInvalid),
        )?;
        let env = child_environment(&p.spec, &*self.deps.env)?;
        let (rows, cols) = pty_size(&p.spec);
        let plan = LaunchPlan {
            profile_id: profile_id.to_owned(),
            spec: p.spec.clone(),
            digest: p.digest,
            cwd,
            args,
            env,
            mcp_env: None,
            cwd_identity: None,
            rows,
            cols,
        };
        Ok((plan, p))
    }

    /// The plan of an AI chat room lane: the folder is the room's own, checked by the daemon
    /// below the PC's root just now (`chat_root::open_chat_folder`), and the argv the one the
    /// exec profile gives for this agent (`launch_argv`, model included). Everything else as
    /// [`Self::plan`].
    fn lane_plan(
        &self,
        profile_id: &str,
        lane: &LaneLaunch,
    ) -> Result<(LaunchPlan, StartProfile), CreateFailed> {
        let p = self
            .deps
            .profiles
            .startable(profile_id)
            .map_err(|e| CreateFailed::new(Stage::Validating, FailCode::Profile(e)))?;
        // Every lane runs in its chat room's own folder (owner decision 2026-12-10), whatever
        // the profile's folder policy: that policy is a standalone room's.
        let env = child_environment(&p.spec, &*self.deps.env)?;
        let (rows, cols) = pty_size(&p.spec);
        let plan = LaunchPlan {
            profile_id: profile_id.to_owned(),
            spec: p.spec.clone(),
            digest: p.digest,
            cwd: lane.cwd.clone(),
            args: lane.args.clone(),
            env,
            // Set by `start_with` once the session ID is known (`mcp_cred.rs`).
            mcp_env: None,
            cwd_identity: lane.cwd_identity.clone(),
            rows,
            cols,
        };
        Ok((plan, p))
    }

    /// `room.create`. Nothing is stored before `active`; see the module docs.
    pub fn create_ai_room(&self, req: CreateRequest) -> Result<Starting, CreateFailed> {
        let draft = |code| CreateFailed::new(Stage::Draft, code);
        if self.hub.shutting_down.load(Ordering::SeqCst) {
            return Err(draft(FailCode::Cancelled));
        }
        if self.hub.emergency.load(Ordering::SeqCst) {
            return Err(draft(FailCode::EmergencyLocked));
        }
        if self.hub.revoked().contains(&req.device_id) {
            return Err(draft(FailCode::Cancelled));
        }
        if self.hub.table().contains_key(&req.room_id) {
            return Err(draft(FailCode::Invalid));
        }
        let pending =
            PendingRoom::take(&self.deps.limits, &req.device_id, req.counts).map_err(draft)?;
        let cwd_index = req.cwd_index.unwrap_or(0);
        let (mut plan, p) = self.plan(&req.profile_id, cwd_index, false)?;
        let slot = ProcessSlot::take(&self.deps.limits, &req.device_id, self.deps.clock.now())
            .map_err(|c| CreateFailed::new(Stage::Validating, c))?;

        let (tx, events) = mpsc::channel(EVENT_CAPACITY);
        let mut shared = Shared::new(Phase::Validating, 1, Some(new_session_id()), &req.device_id);
        shared.shell = p.spec.class == ExecClass::Shell;
        let core = Arc::new(RoomCore {
            room_id: req.room_id.clone(),
            name: req.name,
            profile_id: req.profile_id,
            cwd_index,
            created_by: req.device_id,
            shared: Mutex::new(shared),
            events: tx,
            deps: self.deps.clone(),
            hub: Arc::downgrade(&self.hub),
            lossy: AtomicBool::new(false),
        });
        let handle = AiRoomHandle(core.clone());
        {
            let mut table = self.hub.table();
            if table.contains_key(&req.room_id) {
                return Err(draft(FailCode::Invalid));
            }
            table.insert(req.room_id.clone(), handle.clone());
        }
        // A revocation that came after the check above: it either sees the room in the table
        // (and cancels its start) or is seen here.
        if self.hub.revoked().contains(&core.created_by) {
            self.hub.remove_if(&req.room_id, &core);
            handle.0.lock().phase = Phase::Failed;
            return Err(draft(FailCode::Cancelled));
        }
        let (_, reply) = with_bridge_args(&mut plan, &p, &[], None, &req.room_id);
        let (done_tx, done) = oneshot::channel();
        let job = StartJob {
            generation: 1,
            plan,
            readiness: p.spec.readiness,
            slot,
            pending_room: Some(pending),
            done: done_tx,
            after: None,
            mcp: None,
            reply,
            lane: None,
        };
        match spawn_actor(core.clone(), job) {
            Ok(thread) => core.lock().actor = Some(thread),
            Err(_) => {
                self.hub.remove_if(&req.room_id, &core);
                handle.0.lock().phase = Phase::Failed;
                return Err(CreateFailed::new(Stage::Starting, FailCode::SpawnFailed));
            }
        }
        Ok(Starting {
            handle,
            events,
            done,
        })
    }

    /// `room.start{resume}` of a room that is `ended` or `interrupted` (the caller checked room
    /// ACL `connect`). From `validating` again, generation + 1; never automatic.
    pub fn start(
        &self,
        room_id: &str,
        device_id: &str,
        resume: bool,
    ) -> Result<oneshot::Receiver<Result<(), CreateFailed>>, StartRefused> {
        self.start_with(room_id, device_id, resume, None, None)
    }

    /// `participant.start` of an AI talk group lane that is `ended` or `interrupted` (the caller
    /// checked the group's ACL and the group limits): like [`Self::start`], with the folder and
    /// argv the caller resolved now. Never automatic (SEC-TALK-03: a message never starts one).
    pub fn start_lane(
        &self,
        room_id: &str,
        device_id: &str,
        lane: LaneLaunch,
    ) -> Result<oneshot::Receiver<Result<(), CreateFailed>>, StartRefused> {
        self.start_with(room_id, device_id, false, Some(lane), None)
    }

    /// [`Self::start_lane`] with the lane's MCP scope (agent, project, mode): when MCP is in
    /// effect, listening and the profile has `mcp:on`, the session gets a run token through the
    /// Bridge-made `AGETTALK_MCP_URL`/`AGETTALK_MCP_TOKEN` (`mcp_cred.rs`); otherwise exactly
    /// [`Self::start_lane`].
    pub fn start_lane_mcp(
        &self,
        room_id: &str,
        device_id: &str,
        lane: LaneLaunch,
        scope: LaneMcpScope,
    ) -> Result<oneshot::Receiver<Result<(), CreateFailed>>, StartRefused> {
        self.start_with(room_id, device_id, false, Some(lane), Some(scope))
    }

    fn start_with(
        &self,
        room_id: &str,
        device_id: &str,
        resume: bool,
        lane: Option<LaneLaunch>,
        mcp_scope: Option<LaneMcpScope>,
    ) -> Result<oneshot::Receiver<Result<(), CreateFailed>>, StartRefused> {
        let handle = self
            .get(room_id)
            .ok_or(StartRefused::Room(AiError::NotFound))?;
        let core = handle.0.clone();
        if self.hub.shutting_down.load(Ordering::SeqCst) {
            return Err(StartRefused::Room(AiError::IllegalState));
        }
        if self.hub.emergency.load(Ordering::SeqCst) {
            return Err(StartRefused::Room(AiError::EmergencyLocked));
        }
        {
            let s = core.lock();
            if !matches!(s.phase, Phase::Ended | Phase::Interrupted) {
                return Err(StartRefused::Room(AiError::IllegalState));
            }
        }
        // No room lock is held while the profile and the limits are read.
        let (mut plan, p) = match &lane {
            Some(lane) => self.lane_plan(&core.profile_id, lane),
            None => self.plan(&core.profile_id, core.cwd_index, resume),
        }
        .map_err(StartRefused::Failed)?;
        let slot = ProcessSlot::take(&self.deps.limits, device_id, self.deps.clock.now())
            .map_err(|c| StartRefused::Failed(CreateFailed::new(Stage::Validating, c)))?;
        let (generation, after, session_id) = {
            let mut s = core.lock();
            // Another start may have won in between.
            if !matches!(s.phase, Phase::Ended | Phase::Interrupted) {
                return Err(StartRefused::Room(AiError::IllegalState));
            }
            if s.emergency {
                return Err(StartRefused::Room(AiError::EmergencyLocked));
            }
            // Under the room lock: a revocation after this sees `started_by` and cancels.
            if core.is_revoked(device_id) {
                return Err(StartRefused::Room(AiError::Revoked));
            }
            s.generation += 1;
            s.session_id = Some(new_session_id());
            s.phase = Phase::Validating;
            s.started_by = device_id.to_owned();
            s.shell = p.spec.class == ExecClass::Shell;
            s.blocked = false;
            s.history_blocked = false;
            s.recorded.clear();
            s.ready = None;
            s.cancel = None;
            s.end_reason = None;
            s.pending.clear();
            s.full_snapshot = false;
            s.resize = None;
            (s.generation, s.actor.take(), s.session_id.clone())
        };
        core.lossy.store(false, Ordering::SeqCst);
        // SEC-MCP-08: a lane session's run token, only through `McpEnv` (never `plan.env`). The
        // guard goes with the job: whatever way the actor ends (or never starts), it revokes.
        let mcp = match (&mcp_scope, self.mcp.get(), &session_id) {
            (Some(scope), Some(cred), Some(session_id)) => cred.issue(
                LaneStart {
                    lane_room_id: room_id,
                    session_id,
                    generation,
                    profile_id: &core.profile_id,
                    started_by: device_id,
                },
                scope,
            ),
            _ => None,
        };
        plan.mcp_env = mcp.as_ref().map(mcp_cred::McpSession::env);
        // The server for this process only (no user-config entry, 2026-12-11): fixed arguments
        // with the URL and the variable's name, never the token.
        let mcp_args = mcp.as_ref().map_or(&[][..], |m| m.launch_args());
        // A lane continues its CLI conversation of the last start (the Bridge's own record,
        // never anything from the phone); a record at all means it started before.
        let saved = lane
            .as_ref()
            .and_then(|_| self.deps.sessions.saved(room_id));
        let kind = p.adapter_kind;
        let remembered = saved
            .as_ref()
            .filter(|r| r.adapter_kind == kind.as_str())
            .and_then(|r| {
                Some(reply::Remembered {
                    id: r.session.clone()?,
                    log: r.log.clone(),
                })
            });
        let (session, reply) =
            with_bridge_args(&mut plan, &p, mcp_args, remembered.as_ref(), room_id);
        let lane_session = lane.as_ref().map(|_| actor::LaneSessionStart {
            kind,
            quiet: saved.is_some(),
            resumed: session.resumed,
            lost: session.lost,
            at_active: bridge_storage::ai_group::LaneSessionRecord {
                adapter_kind: kind.as_str().to_owned(),
                // The id as checked (`plan_session`: a lowercase UUID).
                session: session.id.clone().filter(|_| session.resumed),
                log: remembered
                    .as_ref()
                    .filter(|_| session.resumed)
                    .and_then(|r| r.log.clone()),
            },
        });
        let (done_tx, done) = oneshot::channel();
        let job = StartJob {
            generation,
            plan,
            readiness: p.spec.readiness,
            slot,
            pending_room: None,
            done: done_tx,
            after,
            mcp,
            reply,
            lane: lane_session,
        };
        match spawn_actor(core.clone(), job) {
            Ok(thread) => core.lock().actor = Some(thread),
            Err(_) => {
                core.lock().phase = Phase::Ended;
                return Err(StartRefused::Failed(CreateFailed::new(
                    Stage::Starting,
                    FailCode::SpawnFailed,
                )));
            }
        }
        Ok(done)
    }

    /// A stored AI room loaded after a Bridge restart (S6b): `interrupted`, nothing runs.
    /// `generation` is the last one the history recorded for the room (S7; 0 when none), so the
    /// next start counts on from it.
    pub fn register_interrupted(
        &self,
        record: AiRoomRecord,
        generation: u32,
    ) -> Result<(AiRoomHandle, mpsc::Receiver<AiEvent>), AiError> {
        let (tx, events) = mpsc::channel(EVENT_CAPACITY);
        let core = Arc::new(RoomCore {
            room_id: record.room_id.clone(),
            name: record.name,
            profile_id: record.profile_id,
            cwd_index: record.cwd_index,
            created_by: record.created_by.clone(),
            shared: Mutex::new(Shared::new(
                Phase::Interrupted,
                generation,
                None,
                &record.created_by,
            )),
            events: tx,
            deps: self.deps.clone(),
            hub: Arc::downgrade(&self.hub),
            lossy: AtomicBool::new(false),
        });
        if self.hub.emergency.load(Ordering::SeqCst) {
            core.lock().emergency = true;
        }
        let handle = AiRoomHandle(core);
        let mut table = self.hub.table();
        if table.contains_key(&record.room_id) {
            return Err(AiError::Invalid);
        }
        table.insert(record.room_id, handle.clone());
        Ok((handle, events))
    }

    /// The room was deleted: its process ends, its lease goes, it leaves the table.
    pub fn remove_room(&self, room_id: &str) -> Option<AiRoomHandle> {
        let handle = self.hub.table().remove(room_id)?;
        if let Some(c) = self.mcp.get() {
            c.revoke_rooms(&[room_id.to_owned()]);
        }
        handle.end(Cancel::Stopped, EndReason::Killed);
        handle.0.lock().lease.release();
        Some(handle)
    }

    /// S6 required (a): the profile was disabled, updated, reapproved or marked
    /// `needs_reapproval`. Every session of it ends (`session.ended{killed}`); a start in
    /// progress fails (`profile.changed`).
    pub fn on_profile_changed(&self, profile_id: &str) {
        if let Some(c) = self.mcp.get() {
            c.revoke_profile(profile_id);
        }
        for h in self.handles() {
            if h.profile_id() == profile_id {
                h.end(Cancel::ProfileChanged, EndReason::Identity);
            }
        }
    }

    /// A session of the profile runs (validating, starting, awaiting ready, active): what
    /// [`Self::on_profile_changed`] would end. SEC-PROF-11 approves nothing by itself then.
    pub fn profile_running(&self, profile_id: &str) -> bool {
        self.handles()
            .iter()
            .any(|h| h.profile_id() == profile_id && h.phase().is_running())
    }

    /// The PC owner ends every AI CLI process at once (J4), apart from the emergency lock: each
    /// running room ends as by `room.stop` (`session.ended{killed}`); a start in progress fails.
    /// Rooms stay, and each can be started again. Returns how many were running.
    pub fn end_all(&self) -> usize {
        if let Some(c) = self.mcp.get() {
            c.revoke_all();
        }
        self.handles()
            .into_iter()
            .filter(|h| h.end(Cancel::Stopped, EndReason::Killed))
            .count()
    }

    /// The AI talk group's root folder changed (G5's `AiRootChanged`): the given lanes end
    /// (`session.ended{root_changed}`), a start in progress fails. They stay, and start again
    /// only by hand. Returns how many were running.
    pub fn end_for_root_change(&self, room_ids: &[String]) -> usize {
        if let Some(c) = self.mcp.get() {
            c.revoke_rooms(room_ids);
        }
        self.handles()
            .into_iter()
            .filter(|h| room_ids.iter().any(|r| r == h.room_id()))
            .filter(|h| h.end(Cancel::Stopped, EndReason::RootChanged))
            .count()
    }

    /// The emergency lock: input refused, queues invalidated, leases released. **The CLIs keep
    /// running** (design §4.4, T54); ending them is a separate choice on the PC. Starts in
    /// progress fail before `active`, and no new room or restart begins.
    pub fn on_emergency_lock(&self) {
        // Every MCP token goes (lane tokens ro and rw, and the static ones); the MCP layer
        // refuses every tool while locked (`McpCred::on_emergency_lock`).
        if let Some(c) = self.mcp.get() {
            c.on_emergency_lock();
        }
        self.hub.emergency.store(true, Ordering::SeqCst);
        for h in self.handles() {
            h.emergency_lock();
        }
    }

    /// An orchestrator task run's input to a lane (`crate::orch`, system principal). See
    /// [`AiRoomHandle::send_task_input`]; `room.not_found` for an unknown room.
    pub fn send_task_input(
        &self,
        room_id: &str,
        reason: crate::orch::principal::SystemReason,
        message_id: &str,
        text: &str,
        task: TaskWrite,
        until: Instant,
    ) -> Result<(), AiError> {
        self.get(room_id)
            .ok_or(AiError::NotFound)?
            .send_task_input(reason, message_id, text, task, until)
    }

    /// A task run ended: its system lease on the lane goes. False if the room is unknown or the
    /// lease was not that principal's.
    pub fn release_task_lease(
        &self,
        room_id: &str,
        reason: crate::orch::principal::SystemReason,
    ) -> bool {
        self.get(room_id)
            .is_some_and(|h| h.release_task_lease(reason))
    }

    /// A task run's deadline moved on (it waited for its owner): its system lease on the lane
    /// lasts until `until`. False if the room is unknown or the lease is not that principal's.
    pub fn extend_task_lease(
        &self,
        room_id: &str,
        reason: crate::orch::principal::SystemReason,
        until: Instant,
    ) -> bool {
        self.get(room_id)
            .is_some_and(|h| h.extend_task_lease(reason, until))
    }

    /// The emergency lock as the rooms know it.
    pub fn emergency(&self) -> bool {
        self.hub.emergency.load(Ordering::SeqCst)
    }

    /// Make the rooms agree with the Bridge's lock: `read` is called under a mutex of its own, so
    /// of two racing callers the later one applies what it reads last (a lock and an unlock that
    /// overtake each other can't leave the rooms with the stale one). Returns the state applied.
    pub fn sync_emergency(&self, read: impl Fn() -> bool) -> bool {
        let _one = self
            .emergency_sync
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let locked = read();
        if locked != self.emergency() {
            if locked {
                self.on_emergency_lock();
            } else {
                self.on_emergency_cleared();
            }
        }
        locked
    }

    /// The emergency lock was lifted on the PC.
    pub fn on_emergency_cleared(&self) {
        if let Some(c) = self.mcp.get() {
            c.on_emergency_cleared();
        }
        self.hub.emergency.store(false, Ordering::SeqCst);
        for h in self.handles() {
            h.emergency_cleared();
        }
    }

    /// A revoked device: its leases and what it queued (`lease_lost`) go at once; processes keep
    /// running. Its starts that are not active yet are cancelled. From now on it takes no lease,
    /// queues nothing and starts nothing here, even with a command that passed the connection's
    /// check just before (the set is written before the rooms are visited).
    pub fn on_device_revoked(&self, device_id: &str) {
        self.hub.revoked().insert(device_id.to_owned());
        if let Some(c) = self.mcp.get() {
            c.revoke_device(device_id);
        }
        for h in self.handles() {
            h.device_revoked(device_id);
        }
    }

    /// The device has a connection (again).
    pub fn on_device_connected(&self, device_id: &str) {
        for h in self.handles() {
            h.device_connected(device_id);
        }
    }

    /// The device's last connection closed: its leases go [`LEASE_OFFLINE_GRACE`] later.
    pub fn on_device_disconnected(&self, device_id: &str) {
        for h in self.handles() {
            h.device_disconnected(device_id);
        }
    }

    /// The Bridge stops: every process ends (`session.ended{bridge_restart}`), starts in
    /// progress fail, nothing new starts.
    pub fn on_bridge_shutdown(&self) {
        self.hub.shutting_down.store(true, Ordering::SeqCst);
        if let Some(c) = self.mcp.get() {
            c.revoke_all();
        }
        for h in self.handles() {
            h.end(Cancel::Shutdown, EndReason::BridgeRestart);
        }
    }

    /// [`Self::on_bridge_shutdown`], then wait (blocking, monotonic clock) until every room in
    /// the table is `ended` (or `interrupted`) and its actor is gone (last event emitted, process
    /// slot given back), at most `timeout`. True if all were. Call from a blocking thread.
    pub fn shutdown_and_wait(&self, timeout: Duration) -> bool {
        self.on_bridge_shutdown();
        let deadline = Instant::now() + timeout;
        loop {
            let left: Vec<String> = self
                .handles()
                .into_iter()
                .filter(|h| !h.actor_finished())
                .map(|h| h.room_id().to_owned())
                .collect();
            if left.is_empty() {
                return true;
            }
            if Instant::now() >= deadline {
                tracing::warn!(rooms = ?left, "AI rooms did not end within the shutdown wait");
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// Dropping the rooms ends every process, as a shutdown does (without waiting).
impl Drop for AiRooms {
    fn drop(&mut self) {
        self.on_bridge_shutdown();
    }
}
