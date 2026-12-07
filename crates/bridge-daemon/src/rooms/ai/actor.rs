//! One AI room: its shared state, its handle and its actor thread (design §4.2-§4.4).
//!
//! # Threads of one running generation
//! - **Actor** (`ai-room`, std): starts the process (identity check included), owns the
//!   [`TerminalConverter`], waits for readiness, takes items off the input queue and turns them
//!   into bytes with the terminal modes of that moment, enforces the write time limit and emits
//!   every [`AiEvent`] of the room, in order. It wakes on a message or every [`POLL`].
//! - **Forwarder** (`ai-room-pty`): moves PTY events into the actor's inbox. Output is always
//!   drained, whatever the phones do.
//! - **Writer** (`ai-room-write`): the only caller of [`Terminal::write_input`], which can block
//!   for as long as the child does not read. One item at a time.
//!
//! Nothing here runs on, or blocks, the Tokio runtime: the handle's methods take one short
//! `std` mutex ([`Shared`]) and nudge the actor with a `try_send`; the actor sends events with
//! `blocking_send` from its own thread (only the droppable ones with `try_send`).
//!
//! # Locks
//! The room table ([`Hub::rooms`]) is never held while a room's [`Shared`] is taken. `Shared` is
//! never held while the limits, the profile source or the store is called. Kills
//! ([`Terminal::kill`]) never block and are made after `Shared` is released.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self as smpsc, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use bridge_pty::input::{InputError, InputMode, MAX_TEXT_BYTES, text_to_input};
use bridge_pty::keys::key_bytes;
use bridge_pty::{PtyEvent, TerminalConverter};
use bridge_rooms::RoomError;
use bridge_rooms::clock::Clock;
use bridge_rooms::exec_profile::{ExecProfileRegistry, ExecProfileSpec, Readiness};
use tokio::sync::{mpsc, oneshot};

use super::launch::{EnvLookup, LaunchPlan, Launched, Launcher, Terminal, checked_size};
use super::lease::Lease;
use super::limits::{AiLimits, PendingRoom, ProcessSlot};
use super::queue::{InputItem, InputQueue};
use super::types::{
    ActivityState, AiError, AiEvent, CreateFailed, DeliveryState, EndReason, FailCode, FailReason,
    LeaseView, Phase, ScreenRow, Stage,
};

/// How long one write to the child may take (SEC-PROC-08).
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// `readiness: user_confirm`: how long `room.ready` is awaited.
pub const READY_TIMEOUT: Duration = Duration::from_secs(60);
/// No output for this long: `room.activity{quiet}` (not "done").
pub const QUIET_AFTER: Duration = Duration::from_millis(1500);
/// At most this often a `screen.snapshot` (≤ 4 Hz).
pub const SNAPSHOT_EVERY: Duration = Duration::from_millis(250);
/// The actor looks at the clock at least this often (real time).
pub const POLL: Duration = Duration::from_millis(20);
/// After a kill, how long (real time) the actor waits for the process to be gone.
const KILL_WAIT: Duration = Duration::from_secs(5);
/// The actor's inbox (PTY events, write results, nudges).
const INBOX: usize = 128;

/// An approved profile, as the start sees it.
#[derive(Debug, Clone)]
pub struct StartProfile {
    pub spec: ExecProfileSpec,
    pub digest: [u8; 32],
}

/// Where the rooms read execution profiles. Called without any room lock held.
pub trait ProfileSource: Send + Sync {
    /// `ExecProfileRegistry::startable`: `approved` only.
    fn startable(&self, profile_id: &str) -> Result<StartProfile, RoomError>;
}

impl ProfileSource for Mutex<ExecProfileRegistry> {
    fn startable(&self, profile_id: &str) -> Result<StartProfile, RoomError> {
        let r = self.lock().unwrap_or_else(|e| e.into_inner());
        r.startable(profile_id).map(|p| StartProfile {
            spec: p.spec().clone(),
            digest: p.digest(),
        })
    }
}

/// What is stored when a room becomes `active` for the first time
/// (`RoomRecord{kind:"ai", profileId, cwdIndex}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiRoomRecord {
    pub room_id: String,
    pub name: String,
    pub profile_id: String,
    pub cwd_index: u8,
    pub created_by: String,
}

/// The store write of a new room (S6b connects the store and its audit `aiRoomCreated`).
/// Called on the room's actor thread (it may block), only at the move to `active`, at most once
/// per room. An `Err` ends the process and the room is never created.
pub trait RoomPersist: Send + Sync {
    fn persist_ai_room(&self, record: &AiRoomRecord) -> Result<(), PersistError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the room could not be stored")]
pub struct PersistError;

/// What the rooms need from the daemon.
pub struct AiDeps {
    pub clock: Arc<dyn Clock>,
    pub launcher: Arc<dyn Launcher>,
    pub profiles: Arc<dyn ProfileSource>,
    pub persist: Arc<dyn RoomPersist>,
    pub limits: Arc<Mutex<AiLimits>>,
    pub env: EnvLookup,
}

/// The room table and the Bridge-wide flags.
pub(super) struct Hub {
    pub(super) emergency: AtomicBool,
    pub(super) shutting_down: AtomicBool,
    pub(super) rooms: Mutex<BTreeMap<String, AiRoomHandle>>,
}

impl Hub {
    pub(super) fn new() -> Self {
        Self {
            emergency: AtomicBool::new(false),
            shutting_down: AtomicBool::new(false),
            rooms: Mutex::new(BTreeMap::new()),
        }
    }

    pub(super) fn table(&self) -> MutexGuard<'_, BTreeMap<String, AiRoomHandle>> {
        self.rooms.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Why a start in progress must stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Cancel {
    ProfileChanged,
    Stopped,
    Revoked,
    Shutdown,
}

impl Cancel {
    fn code(self) -> FailCode {
        match self {
            Cancel::ProfileChanged => FailCode::ProfileChanged,
            Cancel::Stopped | Cancel::Revoked | Cancel::Shutdown => FailCode::Cancelled,
        }
    }
}

pub(super) enum Msg {
    Pty(PtyEvent),
    Written { seq: u64, ok: bool },
    Wake,
}

/// The state the handle and the actor share. One short `std` mutex.
pub(super) struct Shared {
    pub(super) phase: Phase,
    pub(super) generation: u32,
    /// The device that started the current generation (its process counts against it).
    pub(super) started_by: String,
    pub(super) shell: bool,
    /// A write timed out or failed: no input until a restart.
    pub(super) blocked: bool,
    pub(super) emergency: bool,
    pub(super) queue: InputQueue,
    pub(super) lease: Lease,
    /// Events made by the handle (queued, lease.lost), emitted by the actor in order.
    pub(super) pending: Vec<AiEvent>,
    pub(super) state_dirty: bool,
    pub(super) ready: Option<u32>,
    pub(super) cancel: Option<Cancel>,
    pub(super) end_reason: Option<EndReason>,
    pub(super) terminal: Option<Arc<dyn Terminal>>,
    pub(super) resize: Option<(u16, u16)>,
    pub(super) size: (u16, u16),
    pub(super) full_snapshot: bool,
    pub(super) inbox: Option<SyncSender<Msg>>,
}

impl Shared {
    pub(super) fn new(phase: Phase, generation: u32, started_by: &str) -> Self {
        Self {
            phase,
            generation,
            started_by: started_by.to_owned(),
            shell: false,
            blocked: false,
            emergency: false,
            queue: InputQueue::default(),
            lease: Lease::default(),
            pending: Vec::new(),
            state_dirty: false,
            ready: None,
            cancel: None,
            end_reason: None,
            terminal: None,
            resize: None,
            size: (0, 0),
            full_snapshot: false,
            inbox: None,
        }
    }

    pub(super) fn input_locked(&self) -> bool {
        self.phase != Phase::Active || self.blocked || self.emergency
    }

    fn wake(&self) {
        if let Some(tx) = &self.inbox {
            // Full: a wake or another message is waiting already, and the actor reads the
            // shared state after every message.
            let _ = tx.try_send(Msg::Wake);
        }
    }

    /// The emergency lock's queue invalidation: everything waiting fails.
    fn fail_queue(&mut self, room_id: &str, reason: FailReason) {
        for item in self.queue.drain() {
            self.pending.extend(delivery_event(
                room_id,
                &item,
                DeliveryState::Failed(reason),
            ));
        }
    }
}

fn delivery_event(room_id: &str, item: &InputItem, state: DeliveryState) -> Option<AiEvent> {
    match item {
        InputItem::UserText { message_id, .. } => Some(AiEvent::MessageDelivery {
            room_id: room_id.to_owned(),
            message_id: message_id.clone(),
            state,
        }),
        InputItem::InteractionReply { request_id, .. } => Some(AiEvent::InteractionDelivery {
            room_id: room_id.to_owned(),
            request_id: request_id.clone(),
            state,
        }),
        InputItem::Key { .. } => None,
    }
}

pub(super) struct RoomCore {
    pub(super) room_id: String,
    pub(super) name: String,
    pub(super) profile_id: String,
    pub(super) cwd_index: u8,
    pub(super) created_by: String,
    pub(super) shared: Mutex<Shared>,
    pub(super) events: mpsc::Sender<AiEvent>,
    pub(super) deps: Arc<AiDeps>,
    pub(super) hub: Weak<Hub>,
}

impl RoomCore {
    pub(super) fn lock(&self) -> MutexGuard<'_, Shared> {
        self.shared.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn now(&self) -> Instant {
        self.deps.clock.now()
    }

    fn hub_flag(&self, f: impl Fn(&Hub) -> bool) -> bool {
        self.hub.upgrade().is_some_and(|h| f(&h))
    }

    fn state_event(&self, s: &mut Shared) -> AiEvent {
        let now = self.now();
        let wall = self.deps.clock.unix_ms();
        let lease = s.lease.holder(now).map(|(device, expires)| LeaseView {
            holder_device_id: device.to_owned(),
            expires_at_ms: wall.saturating_add(
                u64::try_from(expires.saturating_duration_since(now).as_millis())
                    .unwrap_or(u64::MAX),
            ),
        });
        AiEvent::RoomState {
            room_id: self.room_id.clone(),
            phase: s.phase,
            generation: s.generation,
            input_locked: s.input_locked(),
            lease,
        }
    }

    fn emit(&self, ev: AiEvent) {
        // The actor's own thread, never the runtime. A receiver that is gone loses nothing that
        // matters any more.
        let _ = self.events.blocking_send(ev);
    }

    fn emit_droppable(&self, ev: AiEvent) {
        let _ = self.events.try_send(ev);
    }
}

/// A room. Cheap to clone; every method returns at once (none blocks on the child).
#[derive(Clone)]
pub struct AiRoomHandle(pub(super) Arc<RoomCore>);

impl std::fmt::Debug for AiRoomHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AiRoomHandle")
            .field("room_id", &self.0.room_id)
            .finish_non_exhaustive()
    }
}

impl AiRoomHandle {
    pub fn room_id(&self) -> &str {
        &self.0.room_id
    }
    pub fn name(&self) -> &str {
        &self.0.name
    }
    pub fn profile_id(&self) -> &str {
        &self.0.profile_id
    }
    pub fn cwd_index(&self) -> u8 {
        self.0.cwd_index
    }
    pub fn created_by(&self) -> &str {
        &self.0.created_by
    }
    pub fn phase(&self) -> Phase {
        self.0.lock().phase
    }
    pub fn generation(&self) -> u32 {
        self.0.lock().generation
    }
    pub fn input_locked(&self) -> bool {
        self.0.lock().input_locked()
    }
    /// The running (or last) generation is of a shell profile (S6b: the `room.state` badge).
    pub fn shell(&self) -> bool {
        self.0.lock().shell
    }
    /// The terminal's `(rows, cols)` now; `(0, 0)` before the first start (S6b: `room.state`).
    pub fn pty_size(&self) -> (u16, u16) {
        self.0.lock().size
    }
    /// The emergency lock is on for the room (S6b: `room.state`).
    pub fn emergency(&self) -> bool {
        self.0.lock().emergency
    }
    /// The current lease holder (after dropping a lapsed lease).
    pub fn lease_holder(&self) -> Option<String> {
        let now = self.0.now();
        self.0.lock().lease.holder(now).map(|(d, _)| d.to_owned())
    }

    /// The checks of every write command, in this order: emergency lock, phase and input lock,
    /// then the lease. Returns whether `device` held the lease already.
    fn check_write(s: &mut Shared, device: &str, now: Instant) -> Result<bool, AiError> {
        if s.emergency {
            return Err(AiError::EmergencyLocked);
        }
        if s.input_locked() {
            return Err(AiError::InputLocked);
        }
        s.lease
            .check_write(device, now)
            .map_err(|holder| AiError::LeaseNotHeld { holder })?;
        Ok(s.lease.holder(now).is_some_and(|(h, _)| h == device))
    }

    fn enqueue(&self, device: &str, item: InputItem) -> Result<(), AiError> {
        let now = self.0.now();
        let mut s = self.0.lock();
        let held = Self::check_write(&mut s, device, now)?;
        let queued = delivery_event(&self.0.room_id, &item, DeliveryState::Queued);
        s.queue.push(item)?;
        // Taken or renewed only by an accepted command.
        s.lease.touch(device, now);
        s.state_dirty |= !held;
        s.pending.extend(queued);
        s.wake();
        Ok(())
    }

    /// `message.send`: the text is checked now (size, one line in a shell room) and turned into
    /// bytes when it is written (controls removed, bracketed paste if the child asked for it).
    /// `message_id` is the caller's.
    pub fn send_text(&self, device: &str, message_id: &str, text: &str) -> Result<(), AiError> {
        let shell = self.0.lock().shell;
        let mode = InputMode {
            bracketed_paste: false,
            shell,
        };
        text_to_input(text, mode).map_err(|e| match e {
            InputError::TooLarge => AiError::TooLarge,
            InputError::MultiLine => AiError::Invalid,
        })?;
        self.enqueue(
            device,
            InputItem::UserText {
                message_id: message_id.to_owned(),
                text: text.to_owned(),
            },
        )
    }

    /// `message.key`: a name of the fixed table only.
    pub fn send_key(&self, device: &str, name: &str) -> Result<(), AiError> {
        key_bytes(name, false).map_err(|_| AiError::Invalid)?;
        self.enqueue(device, InputItem::Key { name: name.into() })
    }

    /// `interaction.input` / an approval answer (S9): bytes the server mapped, never the phone's.
    pub fn send_interaction_reply(
        &self,
        device: &str,
        request_id: &str,
        bytes: Vec<u8>,
    ) -> Result<(), AiError> {
        if bytes.is_empty() {
            return Err(AiError::Invalid);
        }
        if bytes.len() > MAX_TEXT_BYTES {
            return Err(AiError::TooLarge);
        }
        self.enqueue(
            device,
            InputItem::InteractionReply {
                request_id: request_id.to_owned(),
                bytes,
            },
        )
    }

    /// `room.resize` (40..=200 × 10..=60). Renews the lease. Allowed while input is blocked.
    pub fn resize(&self, device: &str, rows: u16, cols: u16) -> Result<(), AiError> {
        let size = checked_size(rows, cols).ok_or(AiError::Invalid)?;
        let now = self.0.now();
        let mut s = self.0.lock();
        if s.emergency {
            return Err(AiError::EmergencyLocked);
        }
        if s.phase != Phase::Active {
            return Err(AiError::InputLocked);
        }
        s.lease
            .check_write(device, now)
            .map_err(|holder| AiError::LeaseNotHeld { holder })?;
        let held = s.lease.holder(now).is_some_and(|(h, _)| h == device);
        s.lease.touch(device, now);
        s.state_dirty |= !held;
        s.resize = Some(size);
        s.size = size;
        s.wake();
        Ok(())
    }

    /// `lease.acquire`. With `takeover` (the caller checked room ACL `exec`) another device's
    /// lease is taken: `Ok(Some(previous holder))`, for the caller's audit `leaseTakeover`; the
    /// room emits `lease.lost`.
    pub fn acquire_lease(&self, device: &str, takeover: bool) -> Result<Option<String>, AiError> {
        let now = self.0.now();
        let mut s = self.0.lock();
        if s.emergency {
            return Err(AiError::EmergencyLocked);
        }
        if s.phase != Phase::Active {
            return Err(AiError::InputLocked);
        }
        let previous = s
            .lease
            .acquire(device, takeover, now)
            .map_err(|holder| AiError::LeaseNotHeld { holder })?;
        if let Some(p) = &previous {
            s.pending.push(AiEvent::LeaseLost {
                room_id: self.0.room_id.clone(),
                previous_holder: p.clone(),
                by_device_id: device.to_owned(),
            });
        }
        s.state_dirty = true;
        s.wake();
        Ok(previous)
    }

    /// `lease.release`: only the holder's own.
    pub fn release_lease(&self, device: &str) -> bool {
        let mut s = self.0.lock();
        let released = s.lease.release_by(device);
        if released {
            s.state_dirty = true;
            s.wake();
        }
        released
    }

    /// `room.ready{generation}` (`readiness: user_confirm`).
    pub fn confirm_ready(&self, generation: u32) -> Result<(), AiError> {
        let mut s = self.0.lock();
        if s.phase != Phase::AwaitingReady {
            return Err(AiError::IllegalState);
        }
        if s.generation != generation {
            return Err(AiError::Invalid);
        }
        s.ready = Some(generation);
        s.wake();
        Ok(())
    }

    /// `room.stop`: end the process (a start in progress fails, `room.closed`).
    pub fn stop(&self) -> Result<(), AiError> {
        self.end(Cancel::Stopped, EndReason::Killed)
            .then_some(())
            .ok_or(AiError::IllegalState)
    }

    /// Ask for a `screen.snapshot` with every row (a phone that just opened the room).
    pub fn request_snapshot(&self) {
        let mut s = self.0.lock();
        s.full_snapshot = true;
        s.wake();
    }

    /// Make the actor look at its clock now (the daemon's ticker, tests).
    pub fn poke(&self) {
        self.0.lock().wake();
    }

    /// End a running generation: `reason` for an active one, `cancel` for a start in progress.
    /// False if nothing runs.
    pub(super) fn end(&self, cancel: Cancel, reason: EndReason) -> bool {
        let terminal = {
            let mut s = self.0.lock();
            if !s.phase.is_running() {
                return false;
            }
            if s.phase == Phase::Active {
                s.end_reason.get_or_insert(reason);
            } else {
                s.cancel.get_or_insert(cancel);
            }
            s.wake();
            s.terminal.clone()
        };
        if let Some(t) = terminal {
            t.kill();
        }
        true
    }

    /// The emergency lock: input refused, queue invalidated, lease released, pending
    /// interactions stale (S9). **The process keeps running** (T54).
    pub(super) fn emergency_lock(&self) {
        let mut s = self.0.lock();
        s.emergency = true;
        let room_id = self.0.room_id.clone();
        s.fail_queue(&room_id, FailReason::EmergencyLocked);
        s.lease.release();
        // S9: the room's pending interactions and approvals become `stale` here.
        s.state_dirty = true;
        s.wake();
    }

    pub(super) fn emergency_cleared(&self) {
        let mut s = self.0.lock();
        s.emergency = false;
        s.state_dirty = true;
        s.wake();
    }

    /// A revoked device: its lease (and, S9, its right to answer) goes; the process stays. A
    /// start the device made that is not active yet is cancelled.
    pub(super) fn device_revoked(&self, device: &str) {
        let cancel = {
            let mut s = self.0.lock();
            if s.lease.release_by(device) {
                s.state_dirty = true;
            }
            s.wake();
            s.phase.is_running() && s.phase != Phase::Active && s.started_by == device
        };
        if cancel {
            self.end(Cancel::Revoked, EndReason::Killed);
        }
    }

    pub(super) fn device_connected(&self, device: &str) {
        self.0.lock().lease.device_online(device);
    }

    pub(super) fn device_disconnected(&self, device: &str) {
        let now = self.0.now();
        let mut s = self.0.lock();
        s.lease.device_offline(device, now);
        s.wake();
    }
}

/// One start of a room (first creation or restart).
pub(super) struct StartJob {
    pub(super) generation: u32,
    pub(super) plan: LaunchPlan,
    pub(super) readiness: Readiness,
    pub(super) slot: ProcessSlot,
    /// `Some` on the first start: the room is stored when it becomes active.
    pub(super) pending_room: Option<PendingRoom>,
    pub(super) done: oneshot::Sender<Result<(), CreateFailed>>,
}

pub(super) fn spawn_actor(core: Arc<RoomCore>, job: StartJob) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("ai-room".into())
        .spawn(move || run(core, job))
        .map(|_| ())
}

enum Target {
    Message(String),
    Interaction(String),
    Key,
}

struct InFlight {
    seq: u64,
    started: Instant,
    target: Target,
}

struct Actor {
    core: Arc<RoomCore>,
    generation: u32,
    shell: bool,
    conv: TerminalConverter,
    terminal: Arc<dyn Terminal>,
    jobs: Option<SyncSender<(u64, Vec<u8>)>>,
    inbox: smpsc::Receiver<Msg>,
    in_flight: Option<InFlight>,
    next_seq: u64,
    saw_output: bool,
    raw_rows: Vec<String>,
    snap_rows: Vec<String>,
    snapshot_dirty: bool,
    last_snapshot: Option<Instant>,
    rev: u64,
    last_output: Option<Instant>,
    quiet_sent: bool,
    exited: Option<u32>,
}

fn set_phase(core: &RoomCore, phase: Phase) {
    let ev = {
        let mut s = core.lock();
        s.phase = phase;
        core.state_event(&mut s)
    };
    core.emit(ev);
}

/// A start that ends before `active`. The process is gone (or never existed). The first start
/// leaves no room behind; a restart leaves the room `ended`.
fn fail_start(core: &RoomCore, first: bool, failure: CreateFailed, done: StartDone) {
    let ev = {
        let mut s = core.lock();
        s.phase = if first { Phase::Failed } else { Phase::Ended };
        s.terminal = None;
        s.inbox = None;
        s.cancel = None;
        s.ready = None;
        s.lease.release();
        s.pending.clear();
        core.state_event(&mut s)
    };
    if first && let Some(hub) = core.hub.upgrade() {
        hub.table().remove(&core.room_id);
    }
    core.emit(ev);
    let _ = done.send(Err(failure));
}

type StartDone = oneshot::Sender<Result<(), CreateFailed>>;

/// Before the spawn and at `active`: the profile is still the one that was validated, no stop,
/// revocation, shutdown or emergency lock came in between.
fn still_wanted(core: &RoomCore, plan: &LaunchPlan, stage: Stage) -> Result<(), CreateFailed> {
    let (cancel, emergency) = {
        let s = core.lock();
        (s.cancel, s.emergency)
    };
    if let Some(c) = cancel {
        return Err(CreateFailed::new(stage, c.code()));
    }
    if core.hub_flag(|h| h.shutting_down.load(Ordering::SeqCst)) {
        return Err(CreateFailed::new(stage, FailCode::Cancelled));
    }
    if emergency || core.hub_flag(|h| h.emergency.load(Ordering::SeqCst)) {
        return Err(CreateFailed::new(stage, FailCode::EmergencyLocked));
    }
    match core.deps.profiles.startable(&plan.profile_id) {
        Ok(p) if p.digest == plan.digest => Ok(()),
        Ok(_) => Err(CreateFailed::new(stage, FailCode::ProfileChanged)),
        Err(e) => Err(CreateFailed::new(stage, FailCode::Profile(e))),
    }
}

fn run(core: Arc<RoomCore>, job: StartJob) {
    let StartJob {
        generation,
        plan,
        readiness,
        slot,
        pending_room,
        done,
    } = job;
    let first = pending_room.is_some();
    set_phase(&core, Phase::Validating);
    // §3.5 steps 1-3, on every start (S6 required (b)).
    let prepared = match core.deps.launcher.prepare(&plan) {
        Ok(p) => p,
        Err(f) => return fail_start(&core, first, f, done),
    };
    if let Err(f) = still_wanted(&core, &plan, Stage::Validating) {
        return fail_start(&core, first, f, done);
    }
    set_phase(&core, Phase::Starting);
    // §3.5 steps 4-5: nothing is written before the running process was checked.
    let Launched { terminal, events } = match prepared.spawn() {
        Ok(l) => l,
        Err(f) => return fail_start(&core, first, f, done),
    };
    let (inbox_tx, inbox) = smpsc::sync_channel::<Msg>(INBOX);
    let (jobs_tx, jobs_rx) = smpsc::sync_channel::<(u64, Vec<u8>)>(1);
    let threads = start_threads(&terminal, events, &inbox_tx, jobs_rx);
    let mut actor = Actor {
        core: core.clone(),
        generation,
        shell: plan.spec.class == bridge_rooms::exec_profile::ExecClass::Shell,
        conv: TerminalConverter::new(plan.rows, plan.cols),
        terminal: terminal.clone(),
        jobs: Some(jobs_tx),
        inbox,
        in_flight: None,
        next_seq: 0,
        saw_output: false,
        raw_rows: Vec::new(),
        snap_rows: Vec::new(),
        snapshot_dirty: false,
        last_snapshot: None,
        rev: 0,
        last_output: None,
        quiet_sent: false,
        exited: None,
    };
    if threads.is_err() {
        actor.kill_and_wait();
        let f = CreateFailed::new(Stage::Starting, FailCode::SpawnFailed);
        return fail_start(&core, first, f, done);
    }
    {
        let mut s = core.lock();
        s.terminal = Some(terminal);
        s.inbox = Some(inbox_tx);
        s.size = (plan.rows, plan.cols);
    }
    // A stop that came during the spawn found no terminal to kill.
    if let Err(f) = still_wanted(&core, &plan, Stage::Starting) {
        actor.kill_and_wait();
        return fail_start(&core, first, f, done);
    }
    set_phase(&core, Phase::AwaitingReady);
    match actor.await_ready(&plan, readiness, pending_room) {
        Ok(()) => {
            let _ = done.send(Ok(()));
        }
        Err(f) => {
            actor.kill_and_wait();
            return fail_start(&core, first, f, done);
        }
    }
    actor.run_active();
    drop(slot);
}

fn start_threads(
    terminal: &Arc<dyn Terminal>,
    mut events: mpsc::Receiver<PtyEvent>,
    inbox: &SyncSender<Msg>,
    jobs: smpsc::Receiver<(u64, Vec<u8>)>,
) -> std::io::Result<()> {
    let forward = inbox.clone();
    std::thread::Builder::new()
        .name("ai-room-pty".into())
        .spawn(move || {
            while let Some(ev) = events.blocking_recv() {
                if forward.send(Msg::Pty(ev)).is_err() {
                    break;
                }
            }
        })?;
    let results = inbox.clone();
    let terminal = terminal.clone();
    std::thread::Builder::new()
        .name("ai-room-write".into())
        .spawn(move || {
            for (seq, bytes) in jobs {
                let ok = terminal.write_input(&bytes).is_ok();
                if results.send(Msg::Written { seq, ok }).is_err() {
                    break;
                }
            }
        })?;
    Ok(())
}

impl Actor {
    fn now(&self) -> Instant {
        self.core.now()
    }

    /// Wait for one message or [`POLL`], and handle it.
    fn receive(&mut self) {
        match self.inbox.recv_timeout(POLL) {
            Ok(m) => self.handle(m),
            Err(RecvTimeoutError::Timeout) => {}
            // Every sender is gone: the forwarder ended without `Exited`.
            Err(RecvTimeoutError::Disconnected) => {
                self.exited.get_or_insert(u32::MAX);
            }
        }
    }

    fn handle(&mut self, m: Msg) {
        match m {
            Msg::Pty(PtyEvent::Output(bytes)) => self.on_output(&bytes),
            Msg::Pty(PtyEvent::Exited { code, .. }) => self.exited = Some(code),
            Msg::Written { seq, ok } => self.on_written(seq, ok),
            Msg::Wake => {}
        }
    }

    fn kill_and_wait(&mut self) {
        self.terminal.kill();
        let deadline = Instant::now() + KILL_WAIT;
        while self.exited.is_none() && Instant::now() < deadline {
            self.receive();
        }
    }

    fn await_ready(
        &mut self,
        plan: &LaunchPlan,
        readiness: Readiness,
        pending_room: Option<PendingRoom>,
    ) -> Result<(), CreateFailed> {
        let deadline = self.now() + READY_TIMEOUT;
        loop {
            self.receive();
            self.output_step();
            let (cancel, confirmed) = {
                let s = self.core.lock();
                (s.cancel, s.ready == Some(self.generation))
            };
            if let Some(code) = self.exited {
                if let Some(c) = cancel {
                    return Err(CreateFailed::new(Stage::AwaitingReady, c.code()));
                }
                let mut f = CreateFailed::new(Stage::AwaitingReady, FailCode::ExitedEarly);
                f.exit_code = Some(code);
                return Err(f);
            }
            if let Some(c) = cancel {
                return Err(CreateFailed::new(Stage::AwaitingReady, c.code()));
            }
            let ready = match readiness {
                Readiness::UserConfirm => confirmed,
                Readiness::FirstOutput => self.saw_output,
            };
            if ready {
                return self.activate(plan, pending_room);
            }
            if self.now() >= deadline {
                return Err(CreateFailed::new(
                    Stage::AwaitingReady,
                    FailCode::ReadyTimeout,
                ));
            }
        }
    }

    /// The move to `active`: checked again, then (first start only) stored. Only here.
    fn activate(
        &mut self,
        plan: &LaunchPlan,
        pending_room: Option<PendingRoom>,
    ) -> Result<(), CreateFailed> {
        still_wanted(&self.core, plan, Stage::Active)?;
        if pending_room.is_some() {
            let record = AiRoomRecord {
                room_id: self.core.room_id.clone(),
                name: self.core.name.clone(),
                profile_id: self.core.profile_id.clone(),
                cwd_index: self.core.cwd_index,
                created_by: self.core.created_by.clone(),
            };
            self.core
                .deps
                .persist
                .persist_ai_room(&record)
                .map_err(|_| CreateFailed::new(Stage::Active, FailCode::Store))?;
        }
        // The stored room counts in the caller's `RoomCounts` from now on.
        drop(pending_room);
        set_phase(&self.core, Phase::Active);
        Ok(())
    }

    fn run_active(&mut self) {
        loop {
            self.receive();
            if let Some(code) = self.exited {
                // Write results that were already sent still count.
                while let Ok(m) = self.inbox.try_recv() {
                    if let Msg::Written { seq, ok } = m {
                        self.on_written(seq, ok);
                    }
                }
                return self.on_exit(code);
            }
            self.step();
            self.output_step();
        }
    }

    /// Time limits, events made by the handle, the next item.
    fn step(&mut self) {
        let now = self.now();
        let core = self.core.clone();
        let mut out = Vec::new();
        let (next, resize) = {
            let mut s = core.lock();
            // In one step with the pop below: an item's `queued` goes out before its `sent`.
            out.append(&mut s.pending);
            if let Some(f) = &self.in_flight
                && now.saturating_duration_since(f.started) >= WRITE_TIMEOUT
            {
                self.block(&mut s, &mut out);
            }
            if s.lease.expire(now) {
                s.state_dirty = true;
            }
            let next = if self.in_flight.is_none() && !s.input_locked() {
                s.queue.pop()
            } else {
                None
            };
            if s.state_dirty {
                s.state_dirty = false;
                out.push(core.state_event(&mut s));
            }
            (next, s.resize.take())
        };
        for ev in out {
            core.emit(ev);
        }
        if let Some((rows, cols)) = resize {
            // The converter keeps its size until bridge-pty can resize it (S8).
            let _ = self.terminal.resize(rows, cols);
        }
        if let Some(item) = next {
            self.dispatch(&core.room_id, item, now);
        }
    }

    /// Hand one item to the writer, as bytes made with the terminal modes of now.
    fn dispatch(&mut self, room_id: &str, item: InputItem, now: Instant) {
        let (target, bytes) = match &item {
            InputItem::UserText { message_id, text } => {
                let mode = InputMode {
                    bracketed_paste: self.conv.bracketed_paste(),
                    shell: self.shell,
                };
                (
                    Target::Message(message_id.clone()),
                    text_to_input(text, mode).ok(),
                )
            }
            InputItem::Key { name } => (
                Target::Key,
                key_bytes(name, self.conv.application_cursor())
                    .ok()
                    .map(<[u8]>::to_vec),
            ),
            InputItem::InteractionReply { request_id, bytes } => {
                (Target::Interaction(request_id.clone()), Some(bytes.clone()))
            }
        };
        let Some(bytes) = bytes else {
            // Checked when queued; cannot happen. Nothing was written.
            let failed = DeliveryState::Failed(FailReason::InputBlocked);
            if let Some(ev) = delivery_event(room_id, &item, failed) {
                self.core.emit(ev);
            }
            return;
        };
        self.next_seq += 1;
        let seq = self.next_seq;
        self.in_flight = Some(InFlight {
            seq,
            started: now,
            target,
        });
        let handed = self
            .jobs
            .as_ref()
            .is_some_and(|j| j.try_send((seq, bytes)).is_ok());
        if !handed {
            // The writer is gone: nothing more can be written.
            self.block_now();
        }
    }

    fn target_event(&self, target: &Target, state: DeliveryState) -> Option<AiEvent> {
        let room_id = self.core.room_id.clone();
        match target {
            Target::Message(id) => Some(AiEvent::MessageDelivery {
                room_id,
                message_id: id.clone(),
                state,
            }),
            Target::Interaction(id) => Some(AiEvent::InteractionDelivery {
                room_id,
                request_id: id.clone(),
                state,
            }),
            Target::Key => None,
        }
    }

    /// A write timed out or failed: that item is `delivery_unknown`, the queue is closed (what
    /// waits fails), input is locked until a restart. Nothing is sent again.
    fn block(&mut self, s: &mut Shared, out: &mut Vec<AiEvent>) {
        // The handle's events first: an item's `queued` before its `failed`.
        out.append(&mut s.pending);
        if let Some(f) = self.in_flight.take() {
            out.extend(self.target_event(&f.target, DeliveryState::DeliveryUnknown));
        }
        s.blocked = true;
        // A write still running ends on its own; no further one is handed over.
        self.jobs = None;
        for item in s.queue.drain() {
            out.extend(delivery_event(
                &self.core.room_id,
                &item,
                DeliveryState::Failed(FailReason::InputBlocked),
            ));
        }
        s.state_dirty = true;
    }

    fn on_written(&mut self, seq: u64, ok: bool) {
        if self.in_flight.as_ref().is_none_or(|f| f.seq != seq) {
            // Late result of a write already reported as `delivery_unknown`.
            return;
        }
        if ok {
            if let Some(f) = self.in_flight.take()
                && let Some(ev) = self.target_event(&f.target, DeliveryState::Sent)
            {
                self.core.emit(ev);
            }
        } else {
            self.block_now();
        }
    }

    /// [`Actor::block`] and its events, at once.
    fn block_now(&mut self) {
        let core = self.core.clone();
        let mut out = Vec::new();
        {
            let mut s = core.lock();
            self.block(&mut s, &mut out);
            s.state_dirty = false;
            out.push(core.state_event(&mut s));
        }
        for ev in out {
            core.emit(ev);
        }
    }

    fn on_exit(&mut self, code: u32) {
        let core = self.core.clone();
        let mut out = Vec::new();
        {
            let mut s = core.lock();
            s.phase = Phase::Ended;
            s.terminal = None;
            s.inbox = None;
            s.lease.release();
            // The handle's events first: an item's `queued` before its `failed`.
            out.append(&mut s.pending);
            if let Some(f) = self.in_flight.take() {
                out.extend(self.target_event(&f.target, DeliveryState::DeliveryUnknown));
            }
            for item in s.queue.drain() {
                out.extend(delivery_event(
                    &self.core.room_id,
                    &item,
                    DeliveryState::Failed(FailReason::Exited),
                ));
            }
            // S9: the room's pending interactions and approvals become `stale` here.
            // A stop that came while the room was becoming active was left as a cancel.
            let reason = s
                .end_reason
                .take()
                .or(s.cancel.take().map(|c| match c {
                    Cancel::Shutdown => EndReason::BridgeRestart,
                    _ => EndReason::Killed,
                }))
                .unwrap_or(EndReason::Exited);
            s.state_dirty = false;
            out.push(AiEvent::SessionEnded {
                room_id: self.core.room_id.clone(),
                generation: self.generation,
                exit_code: (reason == EndReason::Exited).then_some(code),
                reason,
            });
            out.push(core.state_event(&mut s));
        }
        self.jobs = None;
        for ev in out {
            core.emit(ev);
        }
    }

    fn on_output(&mut self, bytes: &[u8]) {
        self.conv.feed(bytes);
        self.saw_output = true;
        let now = self.now();
        if self.last_output.is_none() || self.quiet_sent {
            self.core.emit_droppable(AiEvent::RoomActivity {
                room_id: self.core.room_id.clone(),
                state: ActivityState::Output,
                since_ms: 0,
            });
        }
        self.last_output = Some(now);
        self.quiet_sent = false;
        let rows = self.conv.row_texts();
        let changed: Vec<&str> = rows
            .iter()
            .enumerate()
            .filter(|(i, r)| self.raw_rows.get(*i) != Some(*r))
            .map(|(_, r)| r.as_str())
            .collect();
        if !changed.is_empty() {
            self.core.emit_droppable(AiEvent::RawOutput {
                room_id: self.core.room_id.clone(),
                generation: self.generation,
                text: changed.join("\n"),
            });
        }
        self.raw_rows = rows;
        self.snapshot_dirty = true;
    }

    /// `room.activity{quiet}` and throttled `screen.snapshot`.
    fn output_step(&mut self) {
        let now = self.now();
        if let Some(t) = self.last_output
            && !self.quiet_sent
            && now.saturating_duration_since(t) >= QUIET_AFTER
        {
            self.quiet_sent = true;
            self.core.emit_droppable(AiEvent::RoomActivity {
                room_id: self.core.room_id.clone(),
                state: ActivityState::Quiet,
                since_ms: u64::try_from(now.saturating_duration_since(t).as_millis())
                    .unwrap_or(u64::MAX),
            });
        }
        let full = std::mem::take(&mut self.core.lock().full_snapshot);
        let due = self.snapshot_dirty
            && self
                .last_snapshot
                .is_none_or(|t| now.saturating_duration_since(t) >= SNAPSHOT_EVERY);
        if !(full || due) {
            return;
        }
        let rows = self.conv.row_texts();
        let changed: Vec<ScreenRow> = rows
            .iter()
            .enumerate()
            .filter(|(i, r)| full || self.snap_rows.get(*i) != Some(*r))
            .map(|(i, r)| ScreenRow {
                i: u16::try_from(i).unwrap_or(u16::MAX),
                text: r.clone(),
            })
            .collect();
        self.snap_rows = rows;
        self.snapshot_dirty = false;
        self.last_snapshot = Some(now);
        self.rev += 1;
        self.core.emit_droppable(AiEvent::ScreenSnapshot {
            room_id: self.core.room_id.clone(),
            generation: self.generation,
            rev: self.rev,
            rows: changed,
            cursor: self.conv.cursor_position(),
            alt: self.conv.alternate_screen(),
        });
    }
}
