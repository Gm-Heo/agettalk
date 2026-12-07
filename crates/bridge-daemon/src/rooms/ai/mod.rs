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
//! because of output.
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
mod output;
mod queue;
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
    AiDeps, AiRoomHandle, AiRoomRecord, AnswerRefused, CONSUMER_STALL, IDLE_WAKE, POLL,
    PersistError, ProfileSource, QUIET_AFTER, READY_TIMEOUT, RoomPersist, SECRET_MASK_FOR,
    SECRET_MASK_MIN, SNAPSHOT_EVERY, StartProfile, WRITE_TIMEOUT,
};
pub use launch::{
    EnvLookup, LaunchPlan, Launched, Launcher, PTY_CHANNEL, Prepared, PtyLauncher, Terminal,
    approved_snapshot, argv, bridge_environment, checked_size, child_environment, pty_size,
    redacted_spec,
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
pub use queue::{InputItem, QUEUE_MAX_BYTES, QUEUE_MAX_ITEMS};
pub use types::{
    ActivityState, AiError, AiEvent, CreateFailed, DeliveryState, EndReason, FailCode, FailReason,
    LeaseView, Phase, ScreenRow, Stage,
};

use actor::{Cancel, Hub, RoomCore, Shared, StartJob, spawn_actor};
use limits::{PendingRoom, ProcessSlot};

/// Events buffered per room between its actor and the daemon.
pub const EVENT_CAPACITY: usize = 64;

/// A new session ID for one start (`room.state.sessionId`, `room.ready`; S7). Random, so a
/// `ready` from before a Bridge restart never matches a later start of the same generation.
fn new_session_id() -> String {
    format!("ses-{}", uuid::Uuid::new_v4().simple())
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
}

impl AiRooms {
    pub fn new(deps: AiDeps) -> Self {
        Self {
            deps: Arc::new(deps),
            hub: Arc::new(Hub::new()),
            emergency_sync: Mutex::new(()),
        }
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
        let args = argv(&p.spec, resume).ok_or(CreateFailed::new(
            Stage::Validating,
            FailCode::ProfileInvalid,
        ))?;
        let env = child_environment(&p.spec, &*self.deps.env)?;
        let (rows, cols) = pty_size(&p.spec);
        let plan = LaunchPlan {
            profile_id: profile_id.to_owned(),
            spec: p.spec.clone(),
            digest: p.digest,
            cwd,
            args,
            env,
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
        let (plan, p) = self.plan(&req.profile_id, cwd_index, false)?;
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
        let (done_tx, done) = oneshot::channel();
        let job = StartJob {
            generation: 1,
            plan,
            readiness: p.spec.readiness,
            slot,
            pending_room: Some(pending),
            done: done_tx,
            after: None,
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
        let (plan, p) = self
            .plan(&core.profile_id, core.cwd_index, resume)
            .map_err(StartRefused::Failed)?;
        let slot = ProcessSlot::take(&self.deps.limits, device_id, self.deps.clock.now())
            .map_err(|c| StartRefused::Failed(CreateFailed::new(Stage::Validating, c)))?;
        let (generation, after) = {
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
            (s.generation, s.actor.take())
        };
        core.lossy.store(false, Ordering::SeqCst);
        let (done_tx, done) = oneshot::channel();
        let job = StartJob {
            generation,
            plan,
            readiness: p.spec.readiness,
            slot,
            pending_room: None,
            done: done_tx,
            after,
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
        handle.end(Cancel::Stopped, EndReason::Killed);
        handle.0.lock().lease.release();
        Some(handle)
    }

    /// S6 required (a): the profile was disabled, updated, reapproved or marked
    /// `needs_reapproval`. Every session of it ends (`session.ended{killed}`); a start in
    /// progress fails (`profile.changed`).
    pub fn on_profile_changed(&self, profile_id: &str) {
        for h in self.handles() {
            if h.profile_id() == profile_id {
                h.end(Cancel::ProfileChanged, EndReason::Identity);
            }
        }
    }

    /// The emergency lock: input refused, queues invalidated, leases released. **The CLIs keep
    /// running** (design §4.4, T54); ending them is a separate choice on the PC. Starts in
    /// progress fail before `active`, and no new room or restart begins.
    pub fn on_emergency_lock(&self) {
        self.hub.emergency.store(true, Ordering::SeqCst);
        for h in self.handles() {
            h.emergency_lock();
        }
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
