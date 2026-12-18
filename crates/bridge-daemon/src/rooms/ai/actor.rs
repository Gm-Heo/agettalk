//! One AI room: its shared state, its handle and its actor thread (design §4.2-§4.4).
//!
//! # Threads of one running generation
//! - **Actor** (`ai-room`, std): starts the process (identity check included), owns the
//!   [`TerminalConverter`], waits for readiness, takes items off the input queue and turns them
//!   into bytes with the terminal modes of that moment, enforces the write time limit and emits
//!   every [`AiEvent`] of the room, in order. It sleeps until a message comes or the next of its
//!   deadlines (write limit, lease, quiet, snapshot, ready, mask), at most [`IDLE_WAKE`].
//! - **Forwarder** (`ai-room-pty`): moves PTY events into the actor's inbox. Output is always
//!   drained, whatever the phones do. If the PTY's channel closes without `Exited`, it reports
//!   `Exited{u32::MAX}` itself, so the actor always learns of the end.
//! - **Writer** (`ai-room-write`): the only caller of [`Terminal::write_input`], which can block
//!   for as long as the child does not read. One item at a time.
//!
//! A restart's actor first waits for the previous generation's actor to be gone (its last event
//! emitted, its process slot given back), so two generations never interleave their events.
//!
//! Nothing here runs on, or blocks, the Tokio runtime: the handle's methods take one short
//! `std` mutex ([`Shared`]) and nudge the actor with a `try_send`. The actor sends events from
//! its own thread: the droppable ones with `try_send`, the others ([`RoomCore::emit`]) by
//! retrying every [`POLL`] for at most [`CONSUMER_STALL`] without a free place, after which the
//! consumer counts as stalled and the room's process is ended (`consumer_stalled`).
//!
//! # Input and the lease
//! Every queued item names the principal that queued it (the lease holder then): a device, or a
//! system principal for one orchestrator task run (`crate::orch`). Whenever the lease leaves a
//! principal (takeover, release, revocation, TTL, offline grace, a run's deadline) its waiting
//! items fail (`lease_lost`). An item is popped under the room lock and handed to the writer under
//! the room lock again, after a check of the emergency lock, the input lock, its principal's
//! lease and (a task run's input) its fence: nothing that the emergency lock, a lease change or a
//! stale fence invalidated is ever written. An item already handed to the writer ends `sent` or
//! `delivery_unknown` as before.
//!
//! # Locks
//! The room table ([`Hub::rooms`]) is never held while a room's [`Shared`] is taken. `Shared` is
//! never held while the limits, the profile source or the store is called; the revoked set
//! ([`Hub::revoked`]) and the orchestrator's lock table (a task input's fence check) may be taken
//! while `Shared` is held, never the other way. Kills ([`Terminal::kill`]) never block and are
//! made after `Shared` is released.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self as smpsc, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use bridge_pty::assemble::{Assembler, Block, MAX_BLOCK_BYTES, Piece};
use bridge_pty::detect;
use bridge_pty::input::{InputError, InputMode, MAX_TEXT_BYTES, text_to_input};
use bridge_pty::keys::key_bytes;
use bridge_pty::{PtyEvent, TerminalConverter};
use bridge_rooms::RoomError;
use bridge_rooms::clock::Clock;
use bridge_rooms::exec_profile::{Detectors, ExecProfileRegistry, ExecProfileSpec, Readiness};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, oneshot};

use crate::orch::principal::{Principal, SystemReason};

use super::launch::{
    EnvLookup, LaunchPlan, Launched, Launcher, Terminal, checked_size, redacted_spec,
};
use super::lease::Lease;
use super::limits::{AiLimits, PendingRoom, ProcessSlot};
use super::output::{
    ANSWER_WATCH, Budget, CONFIRM_MAX, CONFIRM_QUIET, CONFIRM_WINDOW, DETECT_SETTLE, GAP_IDS,
    PromptBudget, Prompts, TwoStep, answer_bytes, arrow_target, echo_shown, region_digest,
    selector_on, trust_highlighted, two_step,
};
use super::queue::{InputItem, InputQueue, TaskWrite};
use super::reply::{Reply, ReplyPlan, ReplySource, ScreenGate, chunks};
use super::types::{
    ActivityState, AiError, AiEvent, CreateFailed, DeliveryState, EndReason, FailCode, FailReason,
    LeaseView, Phase, ReplyMark, ScreenRow, Stage,
};

/// How long one write to the child may take (SEC-PROC-08).
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// `readiness: user_confirm`: how long `room.ready` is awaited.
pub const READY_TIMEOUT: Duration = Duration::from_secs(60);
/// No output for this long: `room.activity{quiet}` (not "done").
pub const QUIET_AFTER: Duration = Duration::from_millis(1500);
/// While output goes on without a quiet, `room.activity{output}` is sent again this often: the
/// group lanes' "no output at all" fallbacks (`talk::state`, 60 s) count from the last one, and a
/// CLI that keeps drawing (a spinner) would otherwise look silent and be marked idle mid-turn.
pub const ACTIVITY_REPEAT: Duration = Duration::from_secs(10);
/// At most this often a `screen.snapshot` (≤ 4 Hz).
pub const SNAPSHOT_EVERY: Duration = Duration::from_millis(250);
/// While the event channel is full, a persistent event is offered again this often (real time).
pub const POLL: Duration = Duration::from_millis(20);
/// The actor sleeps at most this long (real time) when none of its deadlines is nearer.
pub const IDLE_WAKE: Duration = Duration::from_secs(1);
/// How long a persistent event may wait without a free place in the channel (room clock): then
/// the consumer counts as stalled and the room's process is ended (`consumer_stalled`).
pub const CONSUMER_STALL: Duration = Duration::from_secs(30);
/// A `secret` message masks the rows that change (`bridge_pty::assemble`) from when it is handed
/// to the writer until its write is done **and** at least [`SECRET_MASK_MIN`] passed **and**
/// either another Enter was handed over since or `SECRET_MASK_FOR` passed (room clock, counted
/// from the end of its write). Items queued right behind it do not end it early.
pub const SECRET_MASK_FOR: Duration = Duration::from_secs(10);
pub const SECRET_MASK_MIN: Duration = Duration::from_secs(2);
/// A `stream.gap` the channel did not take is offered again after this long (room clock).
const GAP_RETRY: Duration = Duration::from_millis(250);
/// After a kill, how long (real time) the actor waits for the process to be gone.
const KILL_WAIT: Duration = Duration::from_secs(5);
/// The actor's inbox (PTY events, write results, nudges).
const INBOX: usize = 128;

/// An approved profile, as the start sees it. `Debug` shows environment names only.
#[derive(Clone)]
pub struct StartProfile {
    pub spec: ExecProfileSpec,
    pub digest: [u8; 32],
    /// The agent content inside the digest (`cwdPolicy`, `model`, `modelArgs`): the argv is
    /// `exec::launch_argv_of(spec, content)`, so what runs is what the digest bound.
    pub content: bridge_rooms::exec_profile::ExecAgentContent,
    /// The agent's adapter kind (outside the digest: display and routing). It only chooses
    /// where the replies are read ([`super::reply`]); it never changes what runs.
    pub adapter_kind: bridge_rooms::talk::AdapterKind,
}

impl std::fmt::Debug for StartProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StartProfile")
            .field("spec", &redacted_spec(&self.spec))
            .finish_non_exhaustive()
    }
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
            content: Default::default(),
            adapter_kind: Default::default(),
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

/// The AI chat lanes' remembered CLI conversations (design `ai-cli-rooms.md` §6.1a,
/// "이어가기"), by lane room id: what the next start of the same lane continues, and that it
/// started before (its start screen is not posted again). The daemon keeps them in the store
/// (`ai_lane_sessions`); both calls are quick (a cache) and may come from a room's actor
/// thread. Only the Bridge writes them, from the session it gave the CLI or the log a reply
/// source tied: never from the phone.
pub trait LaneSessions: Send + Sync {
    fn saved(&self, room_id: &str) -> Option<bridge_storage::ai_group::LaneSessionRecord>;
    fn save(&self, room_id: &str, record: bridge_storage::ai_group::LaneSessionRecord);
}

/// [`LaneSessions`] in memory only (the core alone, tests).
#[derive(Default)]
pub struct MemLaneSessions(Mutex<BTreeMap<String, bridge_storage::ai_group::LaneSessionRecord>>);

impl LaneSessions for MemLaneSessions {
    fn saved(&self, room_id: &str) -> Option<bridge_storage::ai_group::LaneSessionRecord> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(room_id)
            .cloned()
    }

    fn save(&self, room_id: &str, record: bridge_storage::ai_group::LaneSessionRecord) {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(room_id.to_owned(), record);
    }
}

/// What a lane's start knows of its CLI conversation (`AiRooms::start_with`).
#[derive(Debug, Clone)]
pub(super) struct LaneSessionStart {
    pub(super) kind: bridge_rooms::talk::AdapterKind,
    /// The lane started before (a record exists): the screen's blocks before the first text
    /// written are not posted (the CLI's start banner), unless the process ends first.
    pub(super) quiet: bool,
    /// It continues the remembered conversation (`--resume`, `codex resume`).
    pub(super) resumed: bool,
    /// The remembered conversation's log is gone: a fresh one, and one notice.
    pub(super) lost: bool,
    /// Remembered once the lane is active.
    pub(super) at_active: bridge_storage::ai_group::LaneSessionRecord,
}

/// A continued conversation whose process ends by itself within this (real time) of its
/// spawn, before anything was written, did not continue: it is forgotten, with one notice.
pub const RESUME_GRACE: Duration = Duration::from_secs(30);

/// The notices of a lane's conversation (one block each, never input).
pub const NOTICE_LOST: &str = "(이전 대화 기록을 찾지 못해 새 대화로 시작했습니다.)";
pub const NOTICE_RESUME_FAILED: &str =
    "(이전 대화를 이어가지 못했습니다. 다시 시작하면 새 대화로 시작합니다.)";

/// Whether a `message.output`'s id is a notice's (`<prefix>-n<k>`; replies are `-r<k>`, the
/// assembler's blocks `-<k>`): the Bridge's own words, never an agent's reply.
pub fn is_notice_id(message_id: &str) -> bool {
    message_id.rsplit_once('-').is_some_and(|(_, last)| {
        last.strip_prefix('n')
            .is_some_and(|k| !k.is_empty() && k.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// What the rooms need from the daemon.
pub struct AiDeps {
    pub clock: Arc<dyn Clock>,
    pub launcher: Arc<dyn Launcher>,
    pub profiles: Arc<dyn ProfileSource>,
    pub persist: Arc<dyn RoomPersist>,
    pub limits: Arc<Mutex<AiLimits>>,
    pub env: EnvLookup,
    /// S7 (design §6.3 crash boundary): every `message.send` emits [`AiEvent::MessageUser`]
    /// before its `queued`, and is written to the child only after the daemon recorded both
    /// ([`AiRoomHandle::input_recorded`]). If they can't be recorded, nothing is written
    /// ([`AiRoomHandle::history_failed`]). Off: no `MessageUser`, nothing waits (the core alone).
    pub recorded_input: bool,
    /// The lanes' remembered CLI conversations ([`LaneSessions`]).
    pub sessions: Arc<dyn LaneSessions>,
}

/// The room table and the Bridge-wide flags.
pub(super) struct Hub {
    pub(super) emergency: AtomicBool,
    pub(super) shutting_down: AtomicBool,
    pub(super) rooms: Mutex<BTreeMap<String, AiRoomHandle>>,
    /// Devices revoked while the Bridge runs: they never take a lease, queue input or start a
    /// process again, even with a command that passed the connection's check just before.
    pub(super) revoked: Mutex<BTreeSet<String>>,
}

impl Hub {
    pub(super) fn new() -> Self {
        Self {
            emergency: AtomicBool::new(false),
            shutting_down: AtomicBool::new(false),
            rooms: Mutex::new(BTreeMap::new()),
            revoked: Mutex::new(BTreeSet::new()),
        }
    }

    pub(super) fn table(&self) -> MutexGuard<'_, BTreeMap<String, AiRoomHandle>> {
        self.rooms.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn revoked(&self) -> MutexGuard<'_, BTreeSet<String>> {
        self.revoked.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Remove `room_id` from the table only if it is still `core`'s entry (a room deleted and
    /// registered again under the same ID keeps its new entry).
    pub(super) fn remove_if(&self, room_id: &str, core: &Arc<RoomCore>) {
        let mut table = self.table();
        if table.get(room_id).is_some_and(|h| Arc::ptr_eq(&h.0, core)) {
            table.remove(room_id);
        }
    }
}

/// Why a start in progress must stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Cancel {
    ProfileChanged,
    Stopped,
    Revoked,
    Shutdown,
    /// Nobody read the room's events ([`CONSUMER_STALL`]).
    Stalled,
}

impl Cancel {
    fn code(self) -> FailCode {
        match self {
            Cancel::ProfileChanged => FailCode::ProfileChanged,
            Cancel::Stopped | Cancel::Revoked | Cancel::Shutdown | Cancel::Stalled => {
                FailCode::Cancelled
            }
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
    /// New, random, for every start (`room.state.sessionId`, `room.ready`); `None` before the
    /// first start after a Bridge restart.
    pub(super) session_id: Option<String>,
    /// The history could not record the room's events (S7): no input until the next start or
    /// until it records again ([`AiRoomHandle::history_ok`]).
    pub(super) history_blocked: bool,
    /// Messages whose `message.user` and `queued` are recorded: they may be written
    /// ([`AiDeps::recorded_input`]). Only ids still in the queue are kept.
    pub(super) recorded: BTreeSet<String>,
    /// Answers (S9) whose `interaction.resolved{consumed}` is recorded: they may be written.
    pub(super) answers_recorded: BTreeSet<String>,
    /// "바로 전달" messages (AI talk group, 2026-12-17): never typed into any prompt candidate
    /// on the screen ([`Actor::shows_prompt`], as a task run's input), not only one waiting
    /// on its card. Only ids still in the queue are kept.
    pub(super) strict_text: BTreeSet<String>,
    /// The announced prompt candidate shown now: `(requestId, region digest)` (S9: an answer is
    /// taken only for it). Published by the actor.
    pub(super) prompt: Option<(String, String)>,
    /// The device that started the current generation (its process counts against it).
    pub(super) started_by: String,
    pub(super) shell: bool,
    /// A write timed out or failed: no input until a restart.
    pub(super) blocked: bool,
    pub(super) emergency: bool,
    pub(super) queue: InputQueue,
    pub(super) lease: Lease,
    /// Events made by the handle (queued, lease.lost, lease_lost failures), emitted by the actor
    /// in order.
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
    /// The thread of the latest generation's actor; the next generation waits for it.
    pub(super) actor: Option<JoinHandle<()>>,
    /// The phase that the last `room.state` showed, and since when (unix ms): for the PC's
    /// activity view (B5). Noted when a state event is made.
    pub(super) phase_since: Option<(Phase, u64)>,
    /// Runs on the actor between taking an item off the queue and handing it to the writer.
    #[cfg(test)]
    pub(super) after_pop: Option<Box<dyn FnOnce() + Send>>,
}

impl Shared {
    pub(super) fn new(
        phase: Phase,
        generation: u32,
        session_id: Option<String>,
        started_by: &str,
    ) -> Self {
        Self {
            phase,
            generation,
            session_id,
            history_blocked: false,
            recorded: BTreeSet::new(),
            answers_recorded: BTreeSet::new(),
            strict_text: BTreeSet::new(),
            prompt: None,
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
            actor: None,
            phase_since: None,
            #[cfg(test)]
            after_pop: None,
        }
    }

    pub(super) fn input_locked(&self) -> bool {
        self.phase != Phase::Active || self.blocked || self.emergency || self.history_blocked
    }

    /// Whether the next item may be taken off the queue: a message waits until it is recorded
    /// ([`AiDeps::recorded_input`]), and holds up what came after it (arrival order).
    fn head_ready(&self, recorded_input: bool) -> bool {
        match self.queue.front() {
            Some(InputItem::UserText { message_id, .. }) if recorded_input => {
                self.recorded.contains(message_id)
            }
            Some(InputItem::InteractionReply {
                request_id,
                answer: true,
                ..
            }) if recorded_input => self.answers_recorded.contains(request_id),
            _ => true,
        }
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

    /// The lease left `device`: what it queued fails (`lease_lost`) and is never written for
    /// another holder.
    fn lease_left(&mut self, room_id: &str, device: &str) {
        for item in self.queue.drain_device(device) {
            self.pending.extend(delivery_event(
                room_id,
                &item,
                DeliveryState::Failed(FailReason::LeaseLost),
            ));
        }
    }

    /// Drop a lapsed lease (TTL, offline grace, a system run's deadline) and fail its holder's
    /// items. Every use of the lease goes through here first, so no lapse goes unnoticed.
    ///
    /// **Except** (2026-12-14) a device whose lease lapsed only by time while items it queued
    /// still wait: the owner may send and close the app at once, and what was sent must still be
    /// written in turn. Its lease is renewed instead (as by a write now), again at each lapse,
    /// until nothing of it waits. A release, a takeover, a revocation, the emergency lock and
    /// the end of the process still fail them (they never come here).
    fn expire_lease(&mut self, room_id: &str, now: Instant) {
        if let Some(device) = self.lease.lapsed_device(now)
            && self.queue.has_items_of(&device)
        {
            self.lease.touch(&device, now);
            self.state_dirty = true;
            self.wake();
            return;
        }
        if let Some(device) = self.lease.expire(now) {
            self.lease_left(room_id, &device);
            self.state_dirty = true;
            self.wake();
        }
    }

    /// Whether a **system** principal (an orchestrator task run) holds the lease now. Call
    /// after [`Shared::expire_lease`] (e.g. [`Shared::lease_holder`]) in the same hold.
    fn system_holds(&mut self, now: Instant) -> bool {
        self.lease
            .holder_principal(now)
            .is_some_and(Principal::is_system)
    }

    /// The current holder, after [`Shared::expire_lease`].
    fn lease_holder(&mut self, room_id: &str, now: Instant) -> Option<String> {
        self.expire_lease(room_id, now);
        self.lease.holder(now).map(|(d, _)| d.to_owned())
    }
}

/// A device's answer to a prompt ([`AiRoomHandle::answer`]) taken while a **system** principal
/// (a task run) holds the lease: written while the run still holds it and the device is not
/// revoked. Anything else of a device under a system lease is never written.
fn answer_under_system(s: &mut Shared, core: &RoomCore, item: &InputItem, now: Instant) -> bool {
    let owners = match item {
        InputItem::InteractionReply {
            principal: Principal::Device(device),
            answer: true,
            ..
        } => !core.is_revoked(device),
        // The owner's typed answer or key to the prompt shown now (2026-12-14 review: a prompt
        // with no card is answered this way while a task run waits on it).
        InputItem::InteractionReply {
            principal: Principal::Device(device),
            answer: false,
            request_id,
            ..
        } => !core.is_revoked(device) && prompt_shown_for(s, Some(request_id)),
        InputItem::Key {
            principal: Principal::Device(device),
            ..
        } => !core.is_revoked(device) && prompt_shown_for(s, None),
        _ => false,
    };
    owners && s.system_holds(now)
}

/// A prompt is shown now (`request_id`: that one).
fn prompt_shown_for(s: &Shared, request_id: Option<&str>) -> bool {
    s.prompt
        .as_ref()
        .is_some_and(|(id, _)| request_id.is_none_or(|r| r == id))
}

fn delivery_event(room_id: &str, item: &InputItem, state: DeliveryState) -> Option<AiEvent> {
    match item {
        InputItem::UserText { message_id, .. } => Some(AiEvent::MessageDelivery {
            room_id: room_id.to_owned(),
            message_id: message_id.clone(),
            state,
        }),
        InputItem::InteractionReply {
            request_id, answer, ..
        } => Some(AiEvent::InteractionDelivery {
            room_id: room_id.to_owned(),
            request_id: request_id.clone(),
            state,
            answer: *answer,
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
    /// The consumer stalled or the Bridge stops: persistent events no longer wait (best effort).
    /// Cleared by a restart.
    pub(super) lossy: AtomicBool,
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

    pub(super) fn is_revoked(&self, device: &str) -> bool {
        self.hub_flag(|h| h.revoked().contains(device))
    }

    fn state_event(&self, s: &mut Shared) -> AiEvent {
        let now = self.now();
        let wall = self.deps.clock.unix_ms();
        if s.phase_since.map(|(p, _)| p) != Some(s.phase) {
            s.phase_since = Some((s.phase, wall));
        }
        s.expire_lease(&self.room_id, now);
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
            session_id: s.session_id.clone(),
            input_locked: s.input_locked(),
            lease,
        }
    }

    /// A persistent event, from the actor's own thread (never the runtime). It waits for a free
    /// place, offering it again every [`POLL`], but never longer than [`CONSUMER_STALL`] (room
    /// clock) without one: then the consumer is stalled, the room's process is ended
    /// (`consumer_stalled`, which takes the room to `ended` and gives its slot back) and the rest
    /// of the generation's events are best effort. While the Bridge stops it does not wait at
    /// all. A receiver that is gone loses nothing that matters any more.
    ///
    /// A stop or another cancel does not cut the wait short: the kill was made by the handle
    /// already, and the events of the end (`failed`, `session.ended`) are the ones that matter.
    fn emit(&self, ev: AiEvent) {
        if self.lossy.load(Ordering::SeqCst) {
            let _ = self.events.try_send(ev);
            return;
        }
        let since = self.now();
        let mut ev = ev;
        loop {
            match self.events.try_send(ev) {
                Ok(()) | Err(TrySendError::Closed(_)) => return,
                Err(TrySendError::Full(back)) => ev = back,
            }
            if self.hub_flag(|h| h.shutting_down.load(Ordering::SeqCst)) {
                self.lossy.store(true, Ordering::SeqCst);
                tracing::warn!(room = %self.room_id, "the Bridge is stopping and the AI room's events are not read; the rest are dropped");
                return;
            }
            if self.now().saturating_duration_since(since) >= CONSUMER_STALL {
                self.lossy.store(true, Ordering::SeqCst);
                tracing::error!(room = %self.room_id, "nobody took the AI room's events for 30 s; its process is ended");
                self.end(Cancel::Stalled, EndReason::ConsumerStalled);
                return;
            }
            std::thread::sleep(POLL);
        }
    }

    /// A droppable event. False if it was dropped (the channel is full).
    fn emit_droppable(&self, ev: AiEvent) -> bool {
        !matches!(self.events.try_send(ev), Err(TrySendError::Full(_)))
    }

    /// End a running generation: `reason` for an active one, `cancel` for a start in progress.
    /// False if nothing runs.
    pub(super) fn end(&self, cancel: Cancel, reason: EndReason) -> bool {
        let terminal = {
            let mut s = self.lock();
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
    /// A prompt candidate is shown on the screen now (announced, with or without a card the
    /// server can answer); `false` once it left the screen or the process ended.
    pub fn prompt_shown(&self) -> bool {
        self.0.lock().prompt.is_some()
    }
    /// The phase now and since when (unix ms), if a state event showed this phase already.
    pub fn phase_since(&self) -> (Phase, Option<u64>) {
        let s = self.0.lock();
        let since = s
            .phase_since
            .filter(|(p, _)| *p == s.phase)
            .map(|(_, at)| at);
        (s.phase, since)
    }
    pub fn generation(&self) -> u32 {
        self.0.lock().generation
    }
    /// The current start's session (`room.state.sessionId`); `None` before the first start after
    /// a Bridge restart.
    pub fn session_id(&self) -> Option<String> {
        self.0.lock().session_id.clone()
    }
    /// Events emitted and not yet taken off the room's channel (a shutdown's flush, S7).
    pub fn queued_events(&self) -> usize {
        self.0.events.max_capacity() - self.0.events.capacity()
    }
    /// The history could not record the room's events: input is locked until the next start
    /// or [`Self::history_ok`].
    pub fn history_blocked(&self) -> bool {
        self.0.lock().history_blocked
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
    /// The current lease holder (after dropping a lapsed lease, whose items fail).
    pub fn lease_holder(&self) -> Option<String> {
        let now = self.0.now();
        self.0.lock().lease_holder(&self.0.room_id, now)
    }
    /// The lease as `room.state` shows it: holder and the wall-clock time it runs out.
    pub fn lease_view(&self) -> Option<LeaseView> {
        let now = self.0.now();
        let wall = self.0.deps.clock.unix_ms();
        let mut s = self.0.lock();
        s.lease_holder(&self.0.room_id, now)?;
        let (device, expires) = s.lease.holder(now)?;
        Some(LeaseView {
            holder_device_id: device.to_owned(),
            expires_at_ms: wall.saturating_add(
                u64::try_from(expires.saturating_duration_since(now).as_millis())
                    .unwrap_or(u64::MAX),
            ),
        })
    }

    /// The checks of every write command, in this order: emergency lock, phase and input lock,
    /// a revoked device, then the lease. Returns whether `device` held the lease already.
    fn check_write(&self, s: &mut Shared, device: &str, now: Instant) -> Result<bool, AiError> {
        if s.emergency {
            return Err(AiError::EmergencyLocked);
        }
        if s.input_locked() {
            return Err(AiError::InputLocked);
        }
        if self.0.is_revoked(device) {
            return Err(AiError::Revoked);
        }
        let holder = s.lease_holder(&self.0.room_id, now);
        match holder {
            Some(h) if h != device => Err(AiError::LeaseNotHeld { holder: h }),
            Some(_) => Ok(true),
            None => Ok(false),
        }
    }

    fn enqueue(&self, device: &str, item: InputItem, crid: Option<&str>) -> Result<(), AiError> {
        self.enqueue_as(device, item, crid, false)
    }

    /// A device's typed answer (`interaction.input`) or key (`message.key`) to the prompt
    /// shown now. As [`Self::enqueue`], and also while a **system** principal (a task run that
    /// waits on that prompt) holds the lease (2026-12-14 review): a prompt with no card the
    /// server can answer is answered by the owner this way. Owner-initiated only (a device's
    /// command, never the run's), only while a prompt is shown (`request_id`: that one), and
    /// the lease stays the run's (not touched). Every other check is the same.
    fn enqueue_prompt_input(
        &self,
        device: &str,
        item: InputItem,
        request_id: Option<&str>,
    ) -> Result<(), AiError> {
        let now = self.0.now();
        let mut s = self.0.lock();
        let held = match self.check_write(&mut s, device, now) {
            Ok(held) => Some(held),
            Err(AiError::LeaseNotHeld { .. })
                if s.system_holds(now) && prompt_shown_for(&s, request_id) =>
            {
                None
            }
            Err(e) => return Err(e),
        };
        let queued = delivery_event(&self.0.room_id, &item, DeliveryState::Queued);
        s.queue.push(item)?;
        if let Some(held) = held {
            s.lease.touch(device, now);
            s.state_dirty |= !held;
        }
        s.pending.extend(queued);
        s.wake();
        Ok(())
    }

    /// `group`: an AI talk group delivery. Its `message.user` is the group's, committed before
    /// this call (SEC-TALK-03), so the lane makes none of its own and the item may be written
    /// once its `queued` is out (it is marked recorded at once).
    fn enqueue_as(
        &self,
        device: &str,
        item: InputItem,
        crid: Option<&str>,
        group: bool,
    ) -> Result<(), AiError> {
        debug_assert_eq!(item.holder_key(), device);
        let now = self.0.now();
        let mut s = self.0.lock();
        let held = self.check_write(&mut s, device, now)?;
        let queued = delivery_event(&self.0.room_id, &item, DeliveryState::Queued);
        let recorded_now = match &item {
            InputItem::UserText { message_id, .. } if group => Some(message_id.clone()),
            _ => None,
        };
        // `message.user` right before its `queued`, in the same step: one sequence orders both
        // (S7). A secret's text stays in the item.
        let user = match &item {
            InputItem::UserText {
                message_id,
                text,
                secret,
                ..
            } if self.0.deps.recorded_input && !group => Some(AiEvent::MessageUser {
                room_id: self.0.room_id.clone(),
                message_id: message_id.clone(),
                device_id: device.to_owned(),
                client_request_id: crid.unwrap_or_default().to_owned(),
                text: (!*secret).then(|| text.clone()),
            }),
            _ => None,
        };
        s.queue.push(item)?;
        s.recorded.extend(recorded_now);
        s.pending.extend(user);
        // Taken or renewed only by an accepted command.
        s.lease.touch(device, now);
        s.state_dirty |= !held;
        s.pending.extend(queued);
        s.wake();
        Ok(())
    }

    /// `message.send`: the text is checked now (size, one line in a shell room) and turned into
    /// bytes when it is written (controls removed, bracketed paste if the child asked for it).
    /// `message_id` is the caller's. A `secret` is never shown in `Debug`, and the screen rows
    /// that change while it is answered are masked ([`SECRET_MASK_FOR`]).
    pub fn send_text(
        &self,
        device: &str,
        message_id: &str,
        text: &str,
        secret: bool,
    ) -> Result<(), AiError> {
        self.send_message(device, message_id, None, text, secret)
    }

    /// [`Self::send_text`] with the `clientRequestId` that `message.user` echoes (S7).
    pub fn send_message(
        &self,
        device: &str,
        message_id: &str,
        crid: Option<&str>,
        text: &str,
        secret: bool,
    ) -> Result<(), AiError> {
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
                principal: Principal::device(device),
                message_id: message_id.to_owned(),
                text: text.to_owned(),
                secret,
                task: None,
            },
            crid,
        )
    }

    /// One AI talk group delivery to this lane (design §4.2): the group's `message.user` is
    /// already committed, so only the lane's `message.delivery` events follow. Same checks as
    /// [`Self::send_message`] (emergency, input lock, revoked, lease: auto-acquired), so a
    /// failure here is this agent's only (SEC-TALK-03).
    pub fn send_group_message(
        &self,
        device: &str,
        message_id: &str,
        text: &str,
        secret: bool,
    ) -> Result<(), AiError> {
        let shell = self.0.lock().shell;
        let mode = InputMode {
            bracketed_paste: false,
            shell,
        };
        text_to_input(text, mode).map_err(|e| match e {
            InputError::TooLarge => AiError::TooLarge,
            InputError::MultiLine => AiError::Invalid,
        })?;
        self.enqueue_as(
            device,
            InputItem::UserText {
                principal: Principal::device(device),
                message_id: message_id.to_owned(),
                text: text.to_owned(),
                secret,
                task: None,
            },
            None,
            true,
        )
    }

    /// [`Self::send_group_message`] for the owner's "바로 전달" (2026-12-17): written into the
    /// lane's open turn, so it is held to the strict prompt check of a task run's input (any
    /// prompt candidate on the screen, settled into a card or not, refuses it:
    /// `interaction_pending`, nothing written).
    pub fn send_group_message_now(
        &self,
        device: &str,
        message_id: &str,
        text: &str,
        secret: bool,
    ) -> Result<(), AiError> {
        {
            let mut s = self.0.lock();
            let Shared {
                queue, strict_text, ..
            } = &mut *s;
            // Ids that left the queue without a write (a scrub) are dropped now and then (not
            // each time: one just popped is still on its way to the writer).
            if strict_text.len() >= 16 {
                strict_text.retain(|id| queue.has_message(id));
            }
            strict_text.insert(message_id.to_owned());
        }
        let r = self.send_group_message(device, message_id, text, secret);
        if r.is_err() {
            self.0.lock().strict_text.remove(message_id);
        }
        r
    }

    /// One task run's input (`ai-talk-orchestration.md` §5, §12), queued by the orchestrator for
    /// a **system** principal. Checks, under the room lock: the emergency lock, the input lock,
    /// then the lease: free, lapsed or already this system principal's is taken until `until`
    /// (the run's deadline); a device's lease is never taken (`lease.not_held`). The task's
    /// record and its `task.state` are committed before this call, so the item may be written
    /// once its `queued` is out (marked recorded at once, as a group delivery). Right before the
    /// write, under the room lock again, `task.guard` is asked; a stale fence or a cancelled run
    /// fails the item (`stale`) and nothing is written.
    pub fn send_task_input(
        &self,
        reason: SystemReason,
        message_id: &str,
        text: &str,
        task: TaskWrite,
        until: Instant,
    ) -> Result<(), AiError> {
        let shell = self.0.lock().shell;
        let mode = InputMode {
            bracketed_paste: false,
            shell,
        };
        text_to_input(text, mode).map_err(|e| match e {
            InputError::TooLarge => AiError::TooLarge,
            InputError::MultiLine => AiError::Invalid,
        })?;
        let now = self.0.now();
        let mut s = self.0.lock();
        if s.emergency {
            return Err(AiError::EmergencyLocked);
        }
        if s.input_locked() {
            return Err(AiError::InputLocked);
        }
        let had = s.lease_holder(&self.0.room_id, now).is_some();
        s.lease
            .acquire_system(reason, until, now)
            .map_err(|holder| AiError::LeaseNotHeld { holder })?;
        let item = InputItem::UserText {
            principal: Principal::System(reason),
            message_id: message_id.to_owned(),
            text: text.to_owned(),
            secret: false,
            task: Some(task),
        };
        let queued = delivery_event(&self.0.room_id, &item, DeliveryState::Queued);
        if let Err(e) = s.queue.push(item) {
            if !had {
                s.lease.release_system(reason);
            }
            return Err(e);
        }
        s.recorded.insert(message_id.to_owned());
        s.state_dirty |= !had;
        s.pending.extend(queued);
        s.wake();
        Ok(())
    }

    /// The run of a system principal ended: its lease goes (if it still holds it) and what it
    /// still queued fails (`lease_lost`). True if it held the lease.
    pub fn release_task_lease(&self, reason: SystemReason) -> bool {
        let mut s = self.0.lock();
        let released = s.lease.release_system(reason);
        s.lease_left(&self.0.room_id, reason.key());
        if released {
            s.state_dirty = true;
        }
        s.wake();
        released
    }

    /// The run of a system principal waited for its owner (a prompt), which does not count
    /// against its deadline: its lease lasts until `until` from now on. Nothing if the lease
    /// lapsed or is not this principal's (never taken here). True if it was extended.
    pub fn extend_task_lease(&self, reason: SystemReason, until: Instant) -> bool {
        let now = self.0.now();
        let mut s = self.0.lock();
        s.expire_lease(&self.0.room_id, now);
        let extended = s.lease.extend_system(reason, until, now);
        if extended {
            s.state_dirty = true;
            s.wake();
        }
        extended
    }

    /// `message.key`: a name of the fixed table only.
    pub fn send_key(&self, device: &str, name: &str) -> Result<(), AiError> {
        key_bytes(name, false).map_err(|_| AiError::Invalid)?;
        self.enqueue_prompt_input(
            device,
            InputItem::Key {
                principal: Principal::device(device),
                name: name.into(),
            },
            None,
        )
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
        self.enqueue_prompt_input(
            device,
            InputItem::InteractionReply {
                principal: Principal::device(device),
                request_id: request_id.to_owned(),
                bytes,
                answer: false,
            },
            Some(request_id),
        )
    }

    /// An answer to the prompt candidate `request_id` (S9). Under the room's lock, in this
    /// order: the emergency lock, the input lock (not active, blocked, history), a revoked
    /// device, the lease (another holder: `lease.not_held`; a free lease is taken, as by any
    /// write), room in the queue; then `check` gets the room's generation and session now and
    /// the digest of the prompt shown now if it is `request_id` (else `None`), and returns the
    /// server's bytes when the answer is consumed (`Ok(None)`: only checked, nothing changes
    /// here). Bytes are queued with `interaction.resolved{consumed}` before them, and are
    /// written only once that is recorded and only if the prompt is still the one shown then
    /// (else `stale`, nothing written). `Ok(true)`: queued.
    ///
    /// While a **system** principal (an orchestrator task run of the AI talk group) holds the
    /// lease, the answer is still taken (2026-12-14): the run waits for exactly this answer
    /// (`awaiting_approval`), possibly for hours. The lease stays the run's (not touched), and
    /// the answer is written only while it still is (`Actor::hand_over`); every other check
    /// is the same. Another device's lease still refuses it.
    pub fn answer<E>(
        &self,
        device: &str,
        request_id: &str,
        option_id: &str,
        check: impl FnOnce(u32, Option<&str>, Option<&str>) -> Result<Option<Vec<u8>>, E>,
    ) -> Result<bool, AnswerRefused<E>> {
        let now = self.0.now();
        let mut s = self.0.lock();
        // `None`: a system principal holds the lease and keeps it.
        let held = match self.check_write(&mut s, device, now) {
            Ok(held) => Some(held),
            Err(AiError::LeaseNotHeld { .. }) if s.system_holds(now) => None,
            Err(e) => return Err(AnswerRefused::Room(e)),
        };
        if !s.queue.has_room(MAX_ANSWER_BYTES) {
            return Err(AnswerRefused::Room(AiError::Busy));
        }
        let screen = s
            .prompt
            .as_ref()
            .filter(|(id, _)| id == request_id)
            .map(|(_, d)| d.clone());
        let bytes = check(s.generation, s.session_id.as_deref(), screen.as_deref())
            .map_err(AnswerRefused::Check)?;
        let Some(bytes) = bytes else {
            return Ok(false);
        };
        if bytes.is_empty() || bytes.len() > MAX_ANSWER_BYTES {
            return Err(AnswerRefused::Unqueued(AiError::Invalid));
        }
        s.queue
            .push(InputItem::InteractionReply {
                principal: Principal::device(device),
                request_id: request_id.to_owned(),
                bytes,
                answer: true,
            })
            .map_err(AnswerRefused::Unqueued)?;
        s.pending.push(AiEvent::InteractionConsumed {
            room_id: self.0.room_id.clone(),
            request_id: request_id.to_owned(),
            device_id: device.to_owned(),
            option_id: option_id.to_owned(),
        });
        if let Some(held) = held {
            s.lease.touch(device, now);
            s.state_dirty |= !held;
        }
        s.wake();
        Ok(true)
    }

    /// The daemon recorded this answer's `interaction.resolved{consumed}` (S9): it may be
    /// written. One that is no longer waiting is ignored.
    pub fn answer_recorded(&self, request_id: &str) {
        let mut s = self.0.lock();
        if s.queue.has_answer(request_id) {
            let Shared {
                queue,
                answers_recorded,
                ..
            } = &mut *s;
            answers_recorded.retain(|id| queue.has_answer(id));
            answers_recorded.insert(request_id.to_owned());
            s.wake();
        }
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
        if self.0.is_revoked(device) {
            return Err(AiError::Revoked);
        }
        let holder = s.lease_holder(&self.0.room_id, now);
        if let Some(h) = &holder
            && h != device
        {
            return Err(AiError::LeaseNotHeld { holder: h.clone() });
        }
        s.lease.touch(device, now);
        s.state_dirty |= holder.is_none();
        s.resize = Some(size);
        s.size = size;
        s.wake();
        Ok(())
    }

    /// `lease.acquire`. With `takeover` (the caller checked room ACL `exec`) another device's
    /// lease is taken: `Ok(Some(previous holder))`, for the caller's audit `leaseTakeover`; the
    /// room emits `lease.lost`, and what the previous holder queued fails (`lease_lost`).
    pub fn acquire_lease(&self, device: &str, takeover: bool) -> Result<Option<String>, AiError> {
        self.acquire_lease_as(device, takeover, false)
    }

    /// [`Self::acquire_lease`] on a lane of the AI talk group: a system (orchestrator) holder
    /// is never taken over, `takeover` or not (`lease.not_held` with the system key;
    /// [`super::Lease::acquire_keep_system`]).
    pub fn acquire_lease_keep_system(
        &self,
        device: &str,
        takeover: bool,
    ) -> Result<Option<String>, AiError> {
        self.acquire_lease_as(device, takeover, true)
    }

    fn acquire_lease_as(
        &self,
        device: &str,
        takeover: bool,
        keep_system: bool,
    ) -> Result<Option<String>, AiError> {
        let now = self.0.now();
        let mut s = self.0.lock();
        if s.emergency {
            return Err(AiError::EmergencyLocked);
        }
        if s.phase != Phase::Active {
            return Err(AiError::InputLocked);
        }
        if self.0.is_revoked(device) {
            return Err(AiError::Revoked);
        }
        s.expire_lease(&self.0.room_id, now);
        let taken = if keep_system {
            s.lease.acquire_keep_system(device, takeover, now)
        } else {
            s.lease.acquire(device, takeover, now)
        };
        let previous = taken.map_err(|holder| AiError::LeaseNotHeld { holder })?;
        if let Some(p) = &previous {
            s.pending.push(AiEvent::LeaseLost {
                room_id: self.0.room_id.clone(),
                previous_holder: p.clone(),
                by_device_id: device.to_owned(),
            });
            s.lease_left(&self.0.room_id, p);
        }
        s.state_dirty = true;
        s.wake();
        Ok(previous)
    }

    /// `lease.release`: only the holder's own. What it queued fails (`lease_lost`).
    pub fn release_lease(&self, device: &str) -> bool {
        let now = self.0.now();
        let mut s = self.0.lock();
        s.expire_lease(&self.0.room_id, now);
        let released = s.lease.release_by(device);
        if released {
            s.lease_left(&self.0.room_id, device);
            s.state_dirty = true;
            s.wake();
        }
        released
    }

    /// `room.ready{generation}` (`readiness: user_confirm`) of the core alone. The daemon uses
    /// [`Self::confirm_ready_session`].
    pub fn confirm_ready(&self, generation: u32) -> Result<(), AiError> {
        let session = self.session_id();
        self.confirm_ready_session(generation, session.as_deref().unwrap_or_default())
    }

    /// `room.ready{generation, sessionId}`: both must be those of the start that is waiting
    /// (S7). A `ready` for an earlier start (also one from before a Bridge restart, whose
    /// generation may be the same again) never confirms this one.
    pub fn confirm_ready_session(&self, generation: u32, session_id: &str) -> Result<(), AiError> {
        let mut s = self.0.lock();
        if s.phase != Phase::AwaitingReady {
            return Err(AiError::IllegalState);
        }
        if s.generation != generation || s.session_id.as_deref() != Some(session_id) {
            return Err(AiError::Invalid);
        }
        s.ready = Some(generation);
        s.wake();
        Ok(())
    }

    /// The daemon recorded this message's `message.user` and `queued` (S7): it may be written.
    /// A message that is no longer waiting is ignored.
    pub fn input_recorded(&self, message_id: &str) {
        let mut s = self.0.lock();
        if s.queue.has_message(message_id) {
            // Ids of items that failed meanwhile go: the set stays within the queue's bound.
            let Shared {
                queue, recorded, ..
            } = &mut *s;
            recorded.retain(|id| queue.has_message(id));
            recorded.insert(message_id.to_owned());
            s.wake();
        }
    }

    /// The history could not record one of the room's events (S7, design §5.2 fail closed):
    /// input is locked (until the next start or [`Self::history_ok`]) and what waits fails
    /// (`history_unavailable`); the process keeps running (unlike `consumer_stalled`). True the
    /// first time (until the lock is lifted).
    pub fn history_failed(&self) -> bool {
        let mut s = self.0.lock();
        if s.history_blocked {
            return false;
        }
        s.history_blocked = true;
        let room_id = self.0.room_id.clone();
        s.fail_queue(&room_id, FailReason::HistoryUnavailable);
        s.recorded.clear();
        s.answers_recorded.clear();
        s.state_dirty = true;
        s.wake();
        true
    }

    /// The history records again (S7 review: a later commit or a probe succeeded): the lock of
    /// [`Self::history_failed`] is lifted without a restart. What failed then stays failed;
    /// nothing is written again. True if the room was locked by it. The caller tells the
    /// viewers (`room.state`); the actor is not asked for one.
    pub fn history_ok(&self) -> bool {
        let mut s = self.0.lock();
        if !s.history_blocked {
            return false;
        }
        s.history_blocked = false;
        s.wake();
        true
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

    /// See [`RoomCore::end`].
    pub(super) fn end(&self, cancel: Cancel, reason: EndReason) -> bool {
        self.0.end(cancel, reason)
    }

    /// The emergency lock: input refused, queue invalidated, lease released, pending
    /// interactions stale (S9). **The process keeps running** (T54).
    pub(super) fn emergency_lock(&self) {
        let mut s = self.0.lock();
        s.emergency = true;
        let room_id = self.0.room_id.clone();
        s.fail_queue(&room_id, FailReason::EmergencyLocked);
        s.lease.release();
        // S9: the prompt shown is no longer answerable at once; the actor ends it (`stale`).
        s.prompt = None;
        s.state_dirty = true;
        s.wake();
    }

    pub(super) fn emergency_cleared(&self) {
        let mut s = self.0.lock();
        s.emergency = false;
        s.state_dirty = true;
        s.wake();
    }

    /// A revoked device: its lease and what it queued (`lease_lost`) go (and, S9, its right to
    /// answer); the process stays. A start the device made that is not active yet is cancelled.
    pub(super) fn device_revoked(&self, device: &str) {
        let cancel = {
            let mut s = self.0.lock();
            if s.lease.release_by(device) {
                s.state_dirty = true;
            }
            s.lease_left(&self.0.room_id, device);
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

    /// Test hook: runs on the actor after an item left the queue, before it is handed over.
    #[cfg(test)]
    pub(super) fn set_after_pop(&self, f: Box<dyn FnOnce() + Send>) {
        self.0.lock().after_pop = Some(f);
    }

    /// The actor of the latest generation has ended (its slot is given back).
    pub(super) fn actor_finished(&self) -> bool {
        let s = self.0.lock();
        !s.phase.is_running() && s.actor.as_ref().is_none_or(JoinHandle::is_finished)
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
    /// The previous generation's actor: waited for before anything else.
    pub(super) after: Option<JoinHandle<()>>,
    /// The lane session's MCP run token (`mcp_cred.rs`); revoked when it is dropped, i.e. when
    /// this actor ends, whatever way.
    pub(super) mcp: Option<super::mcp_cred::McpSession>,
    /// Where the replies are read (claude, codex), if anywhere (`reply`).
    pub(super) reply: Option<ReplyPlan>,
    /// An AI chat lane's start: its CLI conversation ([`LaneSessionStart`]).
    pub(super) lane: Option<LaneSessionStart>,
}

pub(super) fn spawn_actor(core: Arc<RoomCore>, job: StartJob) -> std::io::Result<JoinHandle<()>> {
    std::thread::Builder::new()
        .name("ai-room".into())
        .spawn(move || run(core, job))
}

enum Target {
    Message(String),
    /// `(requestId, answer)`.
    Interaction(String, bool),
    Key,
}

/// The most bytes an answer maps to (S9: `y\r`, a menu number, Enter; a cursor menu's arrows,
/// at most seven of three bytes, and Enter).
const MAX_ANSWER_BYTES: usize = 32;

/// Why [`AiRoomHandle::answer`] did not queue an answer.
#[derive(Debug, PartialEq, Eq)]
pub enum AnswerRefused<E> {
    /// The room refused before the answer was checked: nothing changed.
    Room(AiError),
    /// The check refused.
    Check(E),
    /// Consumed by the check but not queued (cannot happen: room was checked first): the caller
    /// ends the request (`stale`), it is never written.
    Unqueued(AiError),
}

/// An answer written (or being written) to the child, and its prompt's region (S9).
struct Watch {
    request_id: String,
    seq: u64,
    rows: (u16, u16),
    texts: Vec<String>,
    /// When its write ended well.
    written: Option<Instant>,
    /// The region showed something else since it was handed over.
    changed: bool,
}

/// A yes/no answer written in two steps (S9 review): its letter went (or goes) to the child
/// first; its Enter follows only if, once the screen settled ([`Confirm::due`]), the question is
/// still shown with the letter echoed right after it and the cursor behind
/// ([`super::output::echo_shown`]: a line read up to Enter). A cursor menu's answer the same
/// way: its arrows first, the Enter only if the menu now shows its cursor on the chosen item
/// ([`super::output::selector_on`]). Otherwise the answer ends without an
/// Enter (a CLI that takes single keys has it already, and a left-over Enter would answer
/// whatever it asks next, unsigned). Both writes are one answer: one `sent` (after the second
/// step), or `delivery_unknown` if either write fails; nothing else is written in between, and
/// nothing is written again.
struct Confirm {
    request_id: String,
    /// The device whose answer it is: the Enter is written only while it holds the lease.
    device: String,
    /// The letter's (arrows') write.
    seq: u64,
    step: TwoStep,
    /// What the first step writes: the letter, or the arrows.
    first: Vec<u8>,
    /// A cursor menu: the item the arrows lead to.
    target: usize,
    /// The question's region, its rows (trimmed) and the cursor when the letter was handed over.
    region: (u16, u16),
    before: Vec<String>,
    cursor: (u16, u16),
    /// When the letter's write ended well (`None` while it runs).
    written: Option<Instant>,
    /// The last output since the letter was handed over.
    output: Option<Instant>,
}

impl Confirm {
    /// When the screen is judged: [`CONFIRM_WINDOW`] after the letter's write and
    /// [`CONFIRM_QUIET`] after the last output, at most [`CONFIRM_MAX`] after the write (no
    /// output at all: at [`CONFIRM_MAX`]). `None` while the letter's write runs.
    fn due(&self) -> Option<Instant> {
        let w = self.written?;
        let cap = w + CONFIRM_MAX;
        let t = match self.output {
            Some(o) => (w + CONFIRM_WINDOW).max(o + CONFIRM_QUIET),
            None => cap,
        };
        Some(t.min(cap))
    }
}

/// A line that is only a horizontal rule: three or more of `─`, `━`, `═`, dashes, `_`, `=` and
/// the like (a CLI's input box border; the phone shows it as a long underline).
fn rule_line(line: &str) -> bool {
    let t = line.trim();
    t.chars().count() >= 3
        && t.chars().all(|c| {
            matches!(
                c,
                '─' | '━'
                    | '═'
                    | '╌'
                    | '╍'
                    | '┄'
                    | '┅'
                    | '┈'
                    | '┉'
                    | '⎯'
                    | '▔'
                    | '▁'
                    | '—'
                    | '–'
                    | '-'
                    | '_'
                    | '='
            )
        })
}

/// `text` without its [`rule_line`]s (unchanged when it has none).
fn without_rule_lines(text: &str) -> String {
    if !text.lines().any(rule_line) {
        return text.to_owned();
    }
    let kept: Vec<&str> = text.lines().filter(|l| !rule_line(l)).collect();
    kept.join("\n").trim_matches('\n').to_owned()
}

/// Text that reads as a CLI's error or warning (a lane's held start screen keeps it; review
/// M2). Wide on purpose: a block kept by mistake is only shown.
fn problem_text(text: &str) -> bool {
    const WORDS: [&str; 30] = [
        "error",
        "fail",
        "invalid",
        "warn",
        "unavailable",
        "not available",
        "not found",
        "no conversation",
        "not exist",
        "denied",
        "unauthori",
        "forbidden",
        "expired",
        "/login",
        "log in",
        "not logged",
        "could not",
        "couldn't",
        "unable",
        "cannot",
        "can't",
        "rate limit",
        "quota",
        "exceeded",
        "fall back",
        "fell back",
        "falling back",
        "\u{26a0}",
        "\u{2717}",
        "\u{2718}",
    ];
    let t = text.to_lowercase();
    WORDS.iter().any(|w| t.contains(w))
}

/// What of a block of a continued conversation's redraw is posted anyway ([`replay_kept`]): at
/// most this much (a turn of the old conversation is longer).
const REPLAY_NOTICE_BYTES: usize = 512;
const REPLAY_NOTICE_LINES: usize = 3;
/// The last blocks of a redraw that were not posted, kept to be posted if the process ends by
/// itself before anything was written (a failed resume must be seen): at most this many and
/// this much, the oldest go first.
const REPLAY_TAIL_BLOCKS: usize = 4;
const REPLAY_TAIL_BYTES: usize = 16 * 1024;

/// What is posted of a block shown before the first text of a continued conversation (the
/// CLI's redraw of the old one): a short block that reads as an error or a warning
/// ([`problem_text`], review M2) as it is; of a longer one only its lines that read so, at
/// most [`REPLAY_NOTICE_LINES`] and [`REPLAY_NOTICE_BYTES`] (an error printed right below the
/// redraw is in the same block); `None`: nothing.
fn replay_kept(b: &Block) -> Option<Block> {
    if b.masked {
        return None;
    }
    let lines = b.text.lines().filter(|l| !l.trim().is_empty()).count();
    if b.text.len() <= REPLAY_NOTICE_BYTES && lines <= REPLAY_NOTICE_LINES {
        return problem_text(&b.text).then(|| b.clone());
    }
    let mut text = String::new();
    for line in b
        .text
        .lines()
        .filter(|l| problem_text(l))
        .take(REPLAY_NOTICE_LINES)
    {
        let line = line.trim_end();
        if text.len() + line.len() + 1 > REPLAY_NOTICE_BYTES {
            break;
        }
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(line);
    }
    (!text.trim().is_empty()).then(|| Block { text, ..b.clone() })
}

/// A CLI's start banner, read conservatively (review M2): every line is empty, a rule, a box
/// border, a logo (no letter or digit), a version (`2.1.345`, `v0.46`, a model's `5.5`), a
/// `model:` / `directory:` / `cwd:` line, a folder, or a start hint (`Welcome …`, `Tips …`,
/// `To get started …` and the lines after it, a `/command` hint). Anything else is not.
fn start_banner(text: &str) -> bool {
    let mut hints = false;
    let mut any = false;
    let all = text.lines().all(|line| {
        let ok = banner_line(line, &mut hints);
        any |= !line.trim().is_empty();
        ok
    });
    all && any
}

fn banner_line(line: &str, hints: &mut bool) -> bool {
    const BORDER: &[char] = &['│', '┃', '║', '|', '╭', '╮', '╰', '╯', '┌', '┐', '└', '┘'];
    let t = line.trim().trim_matches(BORDER).trim();
    if t.is_empty() || rule_line(t) || !t.chars().any(char::is_alphanumeric) {
        return true;
    }
    // Past a logo's marks (`✻ Welcome`, `▘▘ ▝▝  D:\v`, `>_ OpenAI Codex`).
    let t = t.trim_start_matches(|c: char| {
        !(c.is_alphanumeric() || matches!(c, '/' | '\\' | '~' | '.'))
    });
    let lower = t.to_lowercase();
    let b = lower.as_bytes();
    let version = b
        .windows(3)
        .any(|w| w[0].is_ascii_digit() && w[1] == b'.' && w[2].is_ascii_digit());
    let field = ["model:", "directory:", "cwd:", "workdir:", "path:"]
        .iter()
        .any(|f| lower.starts_with(f));
    let folder = t.starts_with(['/', '\\', '~'])
        || (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/'));
    if ["welcome", "tips", "to get started"]
        .iter()
        .any(|h| lower.starts_with(h))
    {
        *hints = true;
    }
    let hint = *hints || t.starts_with('/') || lower.contains(" /help");
    version || field || folder || hint
}

fn region_texts(rows: &[String], r: (u16, u16)) -> Vec<String> {
    let (a, b) = (usize::from(r.0), usize::from(r.1));
    rows.iter()
        .enumerate()
        .filter(|(i, _)| (a..=b).contains(i))
        .map(|(_, t)| t.trim_end().to_owned())
        .collect()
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
    /// Output blocks of this generation (S8), and the masking gate of its rows.
    asm: Assembler,
    /// What this room may store of its output.
    budget: Budget,
    /// Bytes and ids of blocks not stored (over the limit) that no `OutputGap` reported yet.
    gap_bytes: u64,
    gap_ids: Vec<String>,
    /// Prompt candidates not announced (over the limit) that no `InteractionGap` reported yet.
    gap_prompts: u64,
    /// A gap the channel did not take is offered again from then on.
    gap_retry: Option<Instant>,
    /// A block was not stored: the next stored one is `truncated`.
    truncate_next: bool,
    /// The prompt candidate shown now, the room's limit on new ones, and how many inputs were
    /// written (part of a prompt's digest).
    prompts: Prompts,
    prompt_budget: PromptBudget,
    inputs: u64,
    /// The profile's `detectors` is `basic`.
    detectors: bool,
    /// The screen was looked at for a prompt since the last output.
    prompt_checked: bool,
    /// The answer written last, until its outcome is known (S9).
    watch: Option<Watch>,
    /// A yes/no answer between its letter and its Enter (no other item goes meanwhile).
    confirm: Option<Confirm>,
    /// The room is `active` (prompts are looked for only then).
    active: bool,
    /// Pieces made under the room lock, handled once it is released.
    held: Vec<Piece>,
    /// The rows (as shown: masked ones empty, and whether masked) of the last snapshot that was
    /// **delivered** (the base of the next diff).
    snap_rows: Vec<(String, bool)>,
    snapshot_dirty: bool,
    /// A snapshot was dropped: the next one carries every row.
    need_full: bool,
    last_snapshot: Option<Instant>,
    /// `rev` of the last delivered snapshot.
    rev: u64,
    last_output: Option<Instant>,
    /// When `room.activity{output}` was last sent ([`ACTIVITY_REPEAT`]).
    activity_at: Option<Instant>,
    quiet_sent: bool,
    exited: Option<u32>,
    /// A `secret` is being answered: the assembler masks (see [`SECRET_MASK_FOR`]).
    secret: Option<SecretHold>,
    /// The replies of a claude/codex room, from its session log (`reply`). While it has a log
    /// tied (and every write seen in it), the assembler's blocks are not posted (the screen is
    /// the CLI's whole UI); otherwise they pass or are held ([`Self::gate`]).
    reply: Option<ReplySource>,
    /// Message ids of replies: `<prefix>-r<n>` (the assembler's are `<prefix>-<n>`).
    reply_ids: String,
    reply_next: u64,
    /// The assembler's closed blocks held while a log may still be tied (at
    /// [`MAX_HELD_BLOCKS`] / [`MAX_HELD_BYTES`] all of them go, oldest first; none is dropped).
    held_blocks: Vec<Block>,
    held_bytes: usize,
    /// Whether the last [`AiEvent::ReplyMark`] said a log is tied (`Bound`) or not.
    reply_bound: bool,
    /// A lane's tool-call list not handed on yet ([`AiEvent::ToolActivity`] is droppable: a
    /// full channel keeps it here for the next poll; a newer list replaces it).
    tools_unsent: Option<(Vec<super::reply::tools::ToolItem>, u32)>,
    /// An AI chat lane's CLI conversation ([`LaneSessionStart`]).
    lane: Option<LaneSessionStart>,
    /// When the process was spawned (real time).
    spawned: Instant,
    /// An input (a text, a secret, a key or an answer) was handed to the child in this start:
    /// its start screen is over ([`Self::start_filter`]).
    wrote_input: bool,
    /// The screen's closed blocks before the first input of a lane that started before (its
    /// start banner): at the first input or [`START_HOLD`] after `active` only what is not a
    /// banner goes ([`Self::end_start_hold`]); all of them if the process ends first or at
    /// [`MAX_HELD_BLOCKS`] / [`MAX_HELD_BYTES`].
    start_blocks: Vec<Block>,
    start_bytes: usize,
    /// When the hold of `start_blocks` ends without an input (room clock; set at `active`).
    start_hold_until: Option<Instant>,
    /// That hold ended (by time): later blocks pass.
    start_hold_over: bool,
    /// The open block whose deltas went out before the first input: its closed block is
    /// never left out (review M1: the phone's bubble must end).
    start_streamed: Option<String>,
    /// What the first input kept of the held start screen, posted (not gated) once the room
    /// lock is released.
    start_kept: Vec<Piece>,
    /// The last blocks of a continued conversation's redraw of which nothing was posted
    /// ([`Self::drop_replay`]): posted if the process ends by itself before the first text.
    replay_tail: VecDeque<Block>,
    replay_tail_bytes: usize,
    /// Notices posted (`<prefix>-n<n>`).
    notice_next: u64,
    /// The process ended by itself: nothing of its screen is held any more.
    ended_alone: bool,
}

/// A lane's held start screen ([`Actor::start_blocks`]) without any input for this long after
/// `active` (room clock): what is not a banner goes (review M2; as long as the screen hold).
pub const START_HOLD: Duration = Duration::from_secs(20);

/// Assembler blocks held for a room with a reply source: at this many (or bytes) they go out.
const MAX_HELD_BLOCKS: usize = 32;
const MAX_HELD_BYTES: usize = 256 * 1024;

/// The masking of one `secret` (the latest).
struct SecretHold {
    /// The write that carries it.
    seq: u64,
    /// When that write ended (done, failed or given up on); `None` while it runs.
    written: Option<Instant>,
    /// Another Enter was handed to the writer after it.
    enter: bool,
}

impl SecretHold {
    /// When the masking may end, once the write ended.
    fn end(&self) -> Option<Instant> {
        let hold = if self.enter {
            SECRET_MASK_MIN
        } else {
            SECRET_MASK_FOR
        };
        self.written.map(|w| w + hold)
    }
}

fn set_phase(core: &RoomCore, phase: Phase) {
    let ev = {
        let mut s = core.lock();
        s.phase = phase;
        core.state_event(&mut s)
    };
    core.emit(ev);
}

/// The end of an actor, whatever way it ends (a panic included). On a normal end the paths have
/// emitted everything already; then the process slot is given back, and a first start that
/// failed leaves the table (only its own entry). Otherwise the process is killed, the room is
/// marked ended (or failed) and its waiting items are dropped, with a log.
struct Finish {
    core: Arc<RoomCore>,
    generation: u32,
    first: bool,
    slot: Option<ProcessSlot>,
    terminal: Option<Arc<dyn Terminal>>,
    normal: bool,
}

impl Finish {
    fn done(mut self) {
        self.normal = true;
    }
}

impl Drop for Finish {
    fn drop(&mut self) {
        let core = &self.core;
        if !self.normal {
            tracing::error!(room = %core.room_id, generation = self.generation, "an AI room's actor stopped unexpectedly; its process is ended");
            if let Some(t) = &self.terminal {
                t.kill();
            }
        }
        let failed = {
            let mut s = core.lock();
            if s.generation != self.generation {
                false
            } else {
                if !self.normal && s.phase.is_running() {
                    // A first start that never became active was never stored: it goes.
                    s.phase = if self.first && s.phase != Phase::Active {
                        Phase::Failed
                    } else {
                        Phase::Ended
                    };
                    s.terminal = None;
                    s.inbox = None;
                    s.cancel = None;
                    s.ready = None;
                    s.end_reason = None;
                    s.lease.release();
                    let dropped = s.queue.drain().len();
                    if dropped > 0 {
                        tracing::warn!(room = %core.room_id, dropped, "waiting input dropped");
                    }
                    let ev = core.state_event(&mut s);
                    let _ = core.events.try_send(ev);
                }
                s.phase == Phase::Failed
            }
        };
        // Given back only after the last event of the generation.
        drop(self.slot.take());
        if self.first
            && failed
            && let Some(hub) = core.hub.upgrade()
        {
            hub.remove_if(&core.room_id, core);
        }
    }
}

/// A start that ends before `active`. The process is gone (or never existed). The first start
/// leaves no room behind; a restart leaves the room `ended`.
fn fail_start(fin: Finish, failure: CreateFailed, done: StartDone) {
    let core = fin.core.clone();
    let ev = {
        let mut s = core.lock();
        s.phase = if fin.first {
            Phase::Failed
        } else {
            Phase::Ended
        };
        s.terminal = None;
        s.inbox = None;
        s.cancel = None;
        s.ready = None;
        s.lease.release();
        s.pending.clear();
        core.state_event(&mut s)
    };
    core.emit(ev);
    // The slot goes back and the table entry leaves before the caller learns of the failure.
    fin.done();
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
        after,
        mcp,
        reply,
        lane,
    } = job;
    // Lives until this function returns (session end, failed start, panic): then revoked, and
    // a Gemini CLI lane's project settings file removed.
    let mut mcp = mcp;
    if let Some(previous) = after {
        // Its events end before this generation's begin, and its slot is back.
        let _ = previous.join();
    }
    let first = pending_room.is_some();
    let mut fin = Finish {
        core: core.clone(),
        generation,
        first,
        slot: Some(slot),
        terminal: None,
        normal: false,
    };
    set_phase(&core, Phase::Validating);
    // §3.5 steps 1-3, on every start (S6 required (b)).
    let prepared = match core.deps.launcher.prepare(&plan) {
        Ok(p) => p,
        Err(f) => return fail_start(fin, f, done),
    };
    if let Err(f) = still_wanted(&core, &plan, Stage::Validating) {
        return fail_start(fin, f, done);
    }
    // In the folder the launcher holds and checked, after the previous session (joined above)
    // took its own file out: Gemini CLI reads the server from it at its start (`mcp_cred.rs`).
    // Not placed: the lane starts without the server, as before.
    if let Some(m) = mcp.as_mut() {
        m.place_lane_files(std::path::Path::new(&plan.cwd));
    }
    set_phase(&core, Phase::Starting);
    // A log file of this session is created after this (wall clock, as file times are).
    let spawned_at = SystemTime::now();
    // §3.5 steps 4-5: nothing is written before the running process was checked.
    let Launched { terminal, events } = match prepared.spawn() {
        Ok(l) => l,
        Err(f) => return fail_start(fin, f, done),
    };
    fin.terminal = Some(terminal.clone());
    let (inbox_tx, inbox) = smpsc::sync_channel::<Msg>(INBOX);
    let (jobs_tx, jobs_rx) = smpsc::sync_channel::<(u64, Vec<u8>)>(1);
    let threads = start_threads(&terminal, events, &inbox_tx, jobs_rx);
    let now = core.deps.clock.now();
    let conv = TerminalConverter::new(plan.rows, plan.cols);
    let out_prefix = format!("out-{}", uuid::Uuid::new_v4().simple());
    let mut asm = Assembler::new(out_prefix.clone());
    asm.after_resize(&conv, now);
    let shell = plan.spec.class == bridge_rooms::exec_profile::ExecClass::Shell;
    // An agent CLI's screen never posts back the texts written to it (a relay frame included);
    // a shell's output may repeat its command line on purpose (`echo`).
    asm.set_strip_typed(!shell);
    let reply = reply
        .as_ref()
        .and_then(|p| ReplySource::new(p, spawned_at, Instant::now()));
    let mut actor = Actor {
        core: core.clone(),
        generation,
        shell,
        conv,
        terminal: terminal.clone(),
        jobs: Some(jobs_tx),
        inbox,
        in_flight: None,
        next_seq: 0,
        saw_output: false,
        asm,
        budget: Budget::new(now),
        gap_bytes: 0,
        gap_ids: Vec::new(),
        gap_prompts: 0,
        gap_retry: None,
        truncate_next: false,
        prompts: Prompts::default(),
        prompt_budget: PromptBudget::new(now),
        inputs: 0,
        // S9 review: never in a shell room (high risk: whatever a command prints there would
        // be offered as a question, and a `no` needs no signature).
        detectors: plan.spec.approval.detectors == Detectors::Basic
            && plan.spec.class != bridge_rooms::exec_profile::ExecClass::Shell,
        prompt_checked: true,
        watch: None,
        confirm: None,
        active: false,
        held: Vec::new(),
        snap_rows: Vec::new(),
        snapshot_dirty: false,
        need_full: false,
        last_snapshot: None,
        rev: 0,
        last_output: None,
        activity_at: None,
        quiet_sent: false,
        exited: None,
        secret: None,
        reply,
        reply_ids: out_prefix,
        reply_next: 1,
        held_blocks: Vec::new(),
        held_bytes: 0,
        reply_bound: false,
        tools_unsent: None,
        lane,
        spawned: Instant::now(),
        wrote_input: false,
        start_blocks: Vec::new(),
        start_bytes: 0,
        start_hold_until: None,
        start_hold_over: false,
        start_streamed: None,
        start_kept: Vec::new(),
        replay_tail: VecDeque::new(),
        replay_tail_bytes: 0,
        notice_next: 1,
        ended_alone: false,
    };
    if threads.is_err() {
        actor.kill_and_wait();
        let f = CreateFailed::new(Stage::Starting, FailCode::SpawnFailed);
        return fail_start(fin, f, done);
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
        return fail_start(fin, f, done);
    }
    set_phase(&core, Phase::AwaitingReady);
    match actor.await_ready(&plan, readiness, pending_room) {
        Ok(()) => {
            // Remembered as started (and its notice posted) before the caller learns of it.
            actor.lane_active();
            let _ = done.send(Ok(()));
        }
        Err(f) => {
            // A process that ended by itself: what it showed is posted, and a conversation it
            // was to continue is forgotten.
            if f.code == FailCode::ExitedEarly {
                actor.ended_by_itself();
            }
            actor.kill_and_wait();
            return fail_start(fin, f, done);
        }
    }
    actor.run_active();
    fin.done();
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
            let mut exited = false;
            while let Some(ev) = events.blocking_recv() {
                exited |= matches!(ev, PtyEvent::Exited { .. });
                if forward.send(Msg::Pty(ev)).is_err() {
                    return;
                }
            }
            if !exited {
                // The PTY's channel closed without its last event: the end is reported anyway,
                // or the actor (which holds senders of its own inbox) would never see it.
                let _ = forward.send(Msg::Pty(PtyEvent::Exited {
                    code: u32::MAX,
                    success: false,
                }));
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

    /// How long to sleep: until the nearest deadline (room clock), at least 1 ms, at most
    /// [`IDLE_WAKE`]. A message wakes the actor at once.
    fn wait_for(&self, extra: Option<Instant>) -> Duration {
        let now = self.now();
        let lease = self.core.lock().lease.next_deadline();
        let quiet = self
            .last_output
            .filter(|_| !self.quiet_sent)
            .map(|t| t + QUIET_AFTER);
        let snapshot = self
            .snapshot_dirty
            .then(|| self.last_snapshot.map_or(now, |t| t + SNAPSHOT_EVERY));
        let write = self.in_flight.as_ref().map(|f| f.started + WRITE_TIMEOUT);
        // No new prompt is looked for while a secret is answered (its end wakes the actor).
        let detect = (self.active
            && self.detectors
            && !self.prompt_checked
            && !self.asm.masking()
            && self.confirm.is_none())
        .then(|| self.last_output.map(|t| t + DETECT_SETTLE))
        .flatten();
        let confirm = self.confirm.as_ref().and_then(Confirm::due);
        let assembly = self.asm.next_deadline();
        let mask = self.secret.as_ref().and_then(SecretHold::end);
        let watch = self
            .watch
            .as_ref()
            .and_then(|w| w.written)
            .map(|t| t + ANSWER_WATCH);
        // A gap that did not go out has its own retry time (no 1 ms wake-ups meanwhile).
        let gap =
            (self.gap_bytes > 0 || self.gap_prompts > 0).then(|| self.gap_retry.unwrap_or(now));
        let start = self
            .start_hold_until
            .filter(|_| !self.start_blocks.is_empty());
        let room = [
            extra, lease, quiet, snapshot, write, mask, detect, assembly, gap, watch, confirm,
            start,
        ]
        .into_iter()
        .flatten()
        .min()
        .map_or(IDLE_WAKE, |t| t.saturating_duration_since(now));
        // The reply source keeps real time (file times are wall clock).
        let real = Instant::now();
        let reply = self
            .reply_deadline()
            .map_or(IDLE_WAKE, |t| t.saturating_duration_since(real));
        room.min(reply).clamp(Duration::from_millis(1), IDLE_WAKE)
    }

    /// Wait for one message or the next deadline, and handle it.
    fn receive(&mut self, extra: Option<Instant>) {
        let wait = self.wait_for(extra);
        self.receive_for(wait);
    }

    fn receive_for(&mut self, wait: Duration) {
        match self.inbox.recv_timeout(wait) {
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
        while self.exited.is_none() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                tracing::warn!(room = %self.core.room_id, generation = self.generation, "an AI room's process was not seen to end within 5 s of its kill; its process slot is given back anyway");
                return;
            }
            self.receive_for(left.min(POLL));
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
            self.receive(Some(deadline));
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
        self.active = true;
        self.start_hold_until = Some(self.now() + START_HOLD);
        loop {
            self.receive(None);
            if let Some(code) = self.exited {
                // What was already sent still counts: write results, and the screen's last
                // change (before `session.ended`).
                while let Ok(m) = self.inbox.try_recv() {
                    match m {
                        Msg::Written { .. } | Msg::Pty(PtyEvent::Output(_)) => self.handle(m),
                        _ => {}
                    }
                }
                let stopped = {
                    let s = self.core.lock();
                    s.end_reason.is_some() || s.cancel.is_some()
                };
                if !stopped {
                    self.ended_by_itself();
                }
                self.flush_output();
                return self.on_exit(code);
            }
            self.step();
            self.output_step();
        }
    }

    /// Time limits, events made by the handle, the next item.
    fn step(&mut self) {
        let now = self.now();
        self.confirm_step(now);
        let core = self.core.clone();
        let mut out = Vec::new();
        #[cfg(test)]
        let mut hook = None;
        let (next, resize) = {
            let mut s = core.lock();
            s.expire_lease(&core.room_id, now);
            // In one step with the pop below: an item's `queued` goes out before its `sent`.
            out.append(&mut s.pending);
            // The emergency lock: the prompt shown is stale (after what the lock failed).
            if s.emergency
                && let Some(id) = self.prompts.end()
            {
                s.prompt = None;
                out.push(AiEvent::InteractionStale {
                    room_id: core.room_id.clone(),
                    request_id: id,
                });
            }
            if let Some(f) = &self.in_flight
                && now.saturating_duration_since(f.started) >= WRITE_TIMEOUT
            {
                self.block(&mut s, &mut out);
            }
            let next = if self.in_flight.is_none()
                && self.confirm.is_none()
                && !s.input_locked()
                && s.head_ready(core.deps.recorded_input)
            {
                let item = s.queue.pop();
                match &item {
                    Some(InputItem::UserText { message_id, .. }) => {
                        s.recorded.remove(message_id);
                    }
                    Some(InputItem::InteractionReply { request_id, .. }) => {
                        s.answers_recorded.remove(request_id);
                    }
                    _ => {}
                }
                item
            } else {
                None
            };
            #[cfg(test)]
            if next.is_some() {
                hook = s.after_pop.take();
            }
            if s.state_dirty {
                s.state_dirty = false;
                out.push(core.state_event(&mut s));
            }
            (next, s.resize.take())
        };
        #[cfg(test)]
        if let Some(h) = hook {
            h();
        }
        if out.iter().any(|e| matches!(e, AiEvent::MessageUser { .. })) {
            // What the CLI said before the user's message comes before it.
            let pieces = self.asm.close_block(now);
            self.handle_pieces(pieces, now);
        }
        for ev in out {
            core.emit(ev);
        }
        if let Some((rows, cols)) = resize {
            self.resize(now, rows, cols);
        }
        if let Some(item) = next {
            self.hand_over(item);
        }
    }

    /// `room.resize`: the open block is closed first, then the PTY and, if that worked, the
    /// converter (its modes and screen kept) follow; the next snapshot has every row. Masked
    /// rows stay masked (the assembler masks every row then, each until it changes).
    fn resize(&mut self, now: Instant, rows: u16, cols: u16) {
        let pieces = self.asm.before_resize(now);
        self.handle_pieces(pieces, now);
        if self.terminal.resize(rows, cols).is_ok() {
            self.conv.resize(rows, cols);
            self.asm.after_resize(&self.conv, now);
            self.need_full = true;
            self.snapshot_dirty = true;
            self.recheck_prompt();
        }
    }

    /// Hand one popped item to the writer, under the room lock, after checking again what may
    /// have changed since it was popped (the emergency lock, the lease of its device): what was
    /// invalidated in between fails and is never written.
    fn hand_over(&mut self, item: InputItem) {
        let now = self.now();
        let core = self.core.clone();
        let mut out = Vec::new();
        {
            let mut s = core.lock();
            let holder = s.lease_holder(&core.room_id, now);
            // A "바로 전달" message (written into an open turn): the strict prompt check.
            let strict = match &item {
                InputItem::UserText { message_id, .. } => s.strict_text.remove(message_id),
                _ => false,
            };
            let refused = if s.emergency {
                Some(FailReason::EmergencyLocked)
            } else if s.blocked {
                Some(FailReason::InputBlocked)
            } else if s.phase != Phase::Active {
                Some(FailReason::Exited)
            } else if holder.as_deref() != Some(item.holder_key())
                && !answer_under_system(&mut s, &core, &item, now)
            {
                Some(FailReason::LeaseLost)
            } else if let InputItem::UserText { task: Some(t), .. } = &item
                && !t.guard.still_valid()
            {
                // A task run's fence went stale (or its run ended) after it was queued:
                // nothing is written for it (`ai-talk-orchestration.md` §5). Lock order: the
                // room's `Shared`, then the orchestrator's lock table (never the other way).
                Some(FailReason::Stale)
            } else if (strict || matches!(item, InputItem::UserText { task: Some(_), .. }))
                && self.shows_prompt(now)
            {
                // A task run's input (the instruction and its Enter) is never typed into a
                // prompt that is shown, with or without a card (2026-12-14 review): only the
                // owner answers it, on its card or by typed text/keys.
                Some(FailReason::InteractionPending)
            } else if matches!(item, InputItem::UserText { .. }) && self.holds_text(now) {
                // SEC-PROC-12: never typed into a prompt waiting on its card (a group lane's
                // delivery, a 1:1 message, a task run's input alike); keys and answers still go.
                Some(FailReason::InteractionPending)
            } else {
                None
            };
            // What the handle did in between (the emergency lock's failures) goes first.
            out.append(&mut s.pending);
            match refused {
                Some(r) => out.extend(delivery_event(
                    &core.room_id,
                    &item,
                    DeliveryState::Failed(r),
                )),
                None => self.dispatch(&mut s, item, now, &mut out),
            }
            if s.state_dirty {
                s.state_dirty = false;
                out.push(core.state_event(&mut s));
            }
        }
        for ev in out {
            core.emit(ev);
        }
        // What the first input kept of the start screen was shown before it: as it is.
        let kept = std::mem::take(&mut self.start_kept);
        self.emit_pieces(kept, now);
        let held = std::mem::take(&mut self.held);
        self.handle_pieces(held, now);
    }

    /// The second step of a yes/no answer, once due ([`Confirm::due`]): its Enter goes to the
    /// writer only if the screen shows the letter echoed on the question's row with the cursor
    /// right after it, and, under the room lock, input is not locked (emergency, history, a
    /// blocked write, the end), the answering device is not revoked and still holds the lease
    /// (or a system principal does: an answer to a task run's prompt, [`AiRoomHandle::answer`]).
    /// Otherwise the answer ends without an Enter: `sent` (its letter was written) and its region
    /// watched from now on.
    fn confirm_step(&mut self, now: Instant) {
        if self
            .confirm
            .as_ref()
            .and_then(Confirm::due)
            .is_none_or(|t| now < t)
        {
            return;
        }
        let Some(c) = self.confirm.take() else {
            return;
        };
        let echoed = match c.step {
            TwoStep::Letter(letter) => echo_shown(
                &c.before,
                c.region,
                c.cursor,
                letter,
                &self.conv.row_texts(),
                self.conv.cursor_position(),
            ),
            TwoStep::Arrows { .. } => {
                selector_on(&c.before, c.region, c.target, &self.conv.row_texts())
            }
            TwoStep::TrustNumber => trust_highlighted(c.region, &self.conv.row_texts()),
        };
        let core = self.core.clone();
        let target = Target::Interaction(c.request_id.clone(), true);
        let mut out = Vec::new();
        {
            let mut s = core.lock();
            let holder = s.lease_holder(&core.room_id, now);
            let allowed = !s.input_locked()
                && (holder.as_deref() == Some(c.device.as_str()) || s.system_holds(now))
                && !core.is_revoked(&c.device);
            // What the handle did meanwhile goes first.
            out.append(&mut s.pending);
            let handed = if echoed && allowed {
                self.inputs += 1;
                if let Some(id) = self.prompts.consume() {
                    s.prompt = None;
                    out.push(AiEvent::InteractionStale {
                        room_id: core.room_id.clone(),
                        request_id: id,
                    });
                }
                if let Some(h) = &mut self.secret {
                    h.enter = true;
                }
                self.next_seq += 1;
                let seq = self.next_seq;
                if let Some(w) = &mut self.watch
                    && w.request_id == c.request_id
                {
                    w.seq = seq;
                }
                self.in_flight = Some(InFlight {
                    seq,
                    started: now,
                    target,
                });
                let ok = self
                    .jobs
                    .as_ref()
                    .is_some_and(|j| j.try_send((seq, b"\r".to_vec())).is_ok());
                if !ok {
                    // The writer is gone: the answer is `delivery_unknown`.
                    self.block(&mut s, &mut out);
                }
                true
            } else {
                if !echoed {
                    tracing::info!(room = %core.room_id, "a two-step answer's first keys were taken without a line, or the menu's cursor is not on the chosen item (or the screen moved on): no Enter");
                }
                false
            };
            if !handed {
                out.extend(self.target_event(
                    &Target::Interaction(c.request_id.clone(), true),
                    DeliveryState::Sent,
                ));
                if let Some(w) = &mut self.watch
                    && w.request_id == c.request_id
                {
                    w.written = Some(now);
                }
            }
            if s.state_dirty {
                s.state_dirty = false;
                out.push(core.state_event(&mut s));
            }
        }
        for ev in out {
            core.emit(ev);
        }
        self.settle_watch(now);
    }

    /// Hand one item to the writer, as bytes made with the terminal modes of now. Called with
    /// the room lock held; the hand-over itself never blocks.
    fn dispatch(&mut self, s: &mut Shared, item: InputItem, now: Instant, out: &mut Vec<AiEvent>) {
        // An answer (S9) is written only while its prompt is still the one shown (no input
        // since, the region unchanged): it ends without a stale and its region is watched.
        if let InputItem::InteractionReply {
            request_id,
            answer: true,
            ..
        } = &item
        {
            let Some(rows) = self.prompts.answered(request_id) else {
                let failed = DeliveryState::Failed(FailReason::Stale);
                out.extend(delivery_event(&self.core.room_id, &item, failed));
                return;
            };
            s.prompt = None;
            // The answer before it, still watched (written, its region unchanged so far), ends
            // now: `unconfirmed` (S9 review [5]).
            if let Some(old) = self.watch.take()
                && old.written.is_some()
            {
                out.push(AiEvent::InteractionOutcome {
                    room_id: self.core.room_id.clone(),
                    request_id: old.request_id,
                    handled: old.changed,
                });
            }
            let texts = region_texts(&self.conv.row_texts(), rows);
            if let InputItem::InteractionReply { bytes, .. } = &item
                && let Some(step) = two_step(bytes)
            {
                let (first, target) = match step {
                    TwoStep::Letter(letter) => (vec![letter], 0),
                    TwoStep::TrustNumber => (b"1".to_vec(), 0),
                    TwoStep::Arrows { up, count } => {
                        // Where the arrows lead from the menu shown now. None (cannot happen:
                        // the region is the one detected, unchanged): nothing is written.
                        let Some(t) = arrow_target(&texts, up, count) else {
                            self.watch = None;
                            let failed = DeliveryState::Failed(FailReason::Stale);
                            out.extend(delivery_event(&self.core.room_id, &item, failed));
                            return;
                        };
                        (bytes[..bytes.len() - 1].to_vec(), t)
                    }
                };
                self.confirm = Some(Confirm {
                    request_id: request_id.clone(),
                    device: item.holder_key().to_owned(),
                    seq: self.next_seq + 1,
                    step,
                    first,
                    target,
                    region: rows,
                    before: texts.clone(),
                    cursor: self.conv.cursor_position(),
                    written: None,
                    output: None,
                });
            }
            self.watch = Some(Watch {
                request_id: request_id.clone(),
                seq: self.next_seq + 1,
                rows,
                texts,
                written: None,
                changed: false,
            });
        }
        let (target, bytes) = match &item {
            InputItem::UserText {
                message_id, text, ..
            } => {
                let mode = InputMode {
                    bracketed_paste: self.conv.bracketed_paste(),
                    shell: self.shell,
                };
                (
                    Target::Message(message_id.clone()),
                    text_to_input(text, mode).ok(),
                )
            }
            InputItem::Key { name, .. } => (
                Target::Key,
                key_bytes(name, self.conv.application_cursor())
                    .ok()
                    .map(<[u8]>::to_vec),
            ),
            InputItem::InteractionReply {
                request_id,
                bytes,
                answer,
                ..
            } => {
                // A two-step answer: its letter (arrows) alone now (see `Confirm`).
                let first = match &self.confirm {
                    Some(c) if c.seq == self.next_seq + 1 => c.first.clone(),
                    _ => bytes.clone(),
                };
                (
                    Target::Interaction(request_id.clone(), *answer),
                    Some(first),
                )
            }
        };
        let Some(bytes) = bytes else {
            // Checked when queued; cannot happen. Nothing was written.
            let failed = DeliveryState::Failed(FailReason::InputBlocked);
            out.extend(delivery_event(&self.core.room_id, &item, failed));
            return;
        };
        // What the CLI showed before this input is one block; a text's echo is left out of the
        // next (a secret's is masked instead). Handled once the room lock is released.
        // As the child gets it: controls other than `\n` removed (as `text_to_input` does).
        let echo: Option<String> = match &item {
            InputItem::UserText {
                text,
                secret: false,
                ..
            } => Some(
                text.chars()
                    .filter(|c| *c == '\n' || !c.is_control())
                    .collect(),
            ),
            _ => None,
        };
        let pieces = self.asm.user_input(now, echo.as_deref());
        // What it closes was shown before the first input: the start screen's rules go (and a
        // lane that started before holds it); any input then ends the start screen, and of a
        // held one only what is not a banner goes (review M2: keys and answers too).
        let pieces = self.start_filter(pieces, false);
        // What a continued conversation showed before this first input is its CLI's redraw of
        // the old one: not held to be posted after the write.
        let pieces = if self.replaying() {
            self.drop_replay(pieces)
        } else {
            pieces
        };
        self.first_input();
        self.held.extend(pieces);
        // The reply source ties its log by what was written (a secret's replies are masked).
        if let (Some(r), InputItem::UserText { text, secret, .. }) = (&mut self.reply, &item) {
            let t = Instant::now();
            if *secret {
                r.wrote_secret(t);
            } else {
                r.wrote(text, t);
            }
            // The redraw is over: what was dropped of it is not news any more.
            self.replay_tail.clear();
            self.replay_tail_bytes = 0;
        }
        // Whatever the input is, the prompt shown now is used up by it (S9 answers it; the
        // same text asked again is a new request).
        self.inputs += 1;
        if let Some(id) = self.prompts.consume() {
            s.prompt = None;
            out.push(AiEvent::InteractionStale {
                room_id: self.core.room_id.clone(),
                request_id: id,
            });
        }
        self.next_seq += 1;
        let seq = self.next_seq;
        let enter = match &item {
            InputItem::UserText { .. } => true,
            InputItem::Key { name, .. } => name == "enter",
            // What is written now (a two-step answer's Enter counts when it is written).
            InputItem::InteractionReply { .. } => bytes.contains(&b'\r'),
        };
        match &item {
            InputItem::UserText { secret: true, .. } => {
                // Masked from now on (the block before it is closed already).
                self.secret = Some(SecretHold {
                    seq,
                    written: None,
                    enter: false,
                });
                self.asm.set_masking(true, now);
            }
            // An Enter after it lets the masking end, never before SECRET_MASK_MIN.
            _ if enter => {
                if let Some(h) = &mut self.secret {
                    h.enter = true;
                }
            }
            _ => {}
        }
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
            self.block(s, out);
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
            Target::Interaction(id, answer) => Some(AiEvent::InteractionDelivery {
                room_id,
                request_id: id.clone(),
                state,
                answer: *answer,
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
            // An answer whose write did not end well has no outcome but `delivery_unknown`.
            if self.watch.as_ref().is_some_and(|w| w.seq == f.seq) {
                self.watch = None;
            }
            // Nor an Enter after a letter whose write did not end well.
            if self.confirm.as_ref().is_some_and(|c| c.seq == f.seq) {
                self.confirm = None;
            }
            // A secret's write that never ended may have reached the child: its hold starts now.
            let now = self.now();
            if let Some(h) = &mut self.secret
                && h.seq == f.seq
            {
                h.written.get_or_insert(now);
            }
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
        let now = self.now();
        if let Some(h) = &mut self.secret
            && h.seq == seq
        {
            h.written.get_or_insert(now);
        }
        if ok
            && let Some(c) = &mut self.confirm
            && c.seq == seq
            && c.written.is_none()
        {
            // The letter of a two-step answer is written: `sent` once its second step is
            // decided ([`Self::confirm_step`]).
            c.written = Some(now);
            self.in_flight = None;
            return;
        }
        if ok {
            if let Some(f) = self.in_flight.take()
                && let Some(ev) = self.target_event(&f.target, DeliveryState::Sent)
            {
                self.core.emit(ev);
            }
            if let Some(w) = &mut self.watch
                && w.seq == seq
            {
                w.written = Some(now);
            }
            self.settle_watch(now);
        } else {
            self.block_now();
        }
    }

    /// The outcome of the answer written last, once known: its region changed (`handled`), or
    /// [`ANSWER_WATCH`] passed after its write without a change (`unconfirmed`).
    fn settle_watch(&mut self, now: Instant) {
        let Some(w) = &self.watch else {
            return;
        };
        let Some(t) = w.written else {
            return;
        };
        if !(w.changed || now.saturating_duration_since(t) >= ANSWER_WATCH) {
            return;
        }
        if let Some(w) = self.watch.take() {
            self.core.emit(AiEvent::InteractionOutcome {
                room_id: self.core.room_id.clone(),
                request_id: w.request_id,
                handled: w.changed,
            });
        }
    }

    /// The prompt the handle may take an answer for: the one shown now, if announced.
    fn publish_prompt(&self) {
        let p = self.prompts.current();
        self.core.lock().prompt = p;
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
                if self.watch.as_ref().is_some_and(|w| w.seq == f.seq) {
                    self.watch = None;
                }
            }
            // A two-step answer whose letter was written: `sent` without its Enter.
            if let Some(c) = self.confirm.take()
                && c.written.is_some()
            {
                out.extend(self.target_event(
                    &Target::Interaction(c.request_id.clone(), true),
                    DeliveryState::Sent,
                ));
                let now = self.now();
                if let Some(w) = &mut self.watch
                    && w.request_id == c.request_id
                {
                    w.written = Some(now);
                }
            }
            for item in s.queue.drain() {
                out.extend(delivery_event(
                    &self.core.room_id,
                    &item,
                    DeliveryState::Failed(FailReason::Exited),
                ));
            }
            // S9: an answer written before the end has its outcome now; the prompt shown went
            // stale in `flush_output`, and what waited failed above.
            if let Some(w) = self.watch.take()
                && w.written.is_some()
            {
                out.push(AiEvent::InteractionOutcome {
                    room_id: self.core.room_id.clone(),
                    request_id: w.request_id,
                    handled: w.changed,
                });
            }
            s.prompt = None;
            // A stop that came while the room was becoming active was left as a cancel.
            let reason = s
                .end_reason
                .take()
                .or(s.cancel.take().map(|c| match c {
                    Cancel::Shutdown => EndReason::BridgeRestart,
                    Cancel::Stalled => EndReason::ConsumerStalled,
                    Cancel::ProfileChanged => EndReason::Identity,
                    _ => EndReason::Killed,
                }))
                .unwrap_or(EndReason::Exited);
            s.state_dirty = false;
            out.push(AiEvent::SessionEnded {
                room_id: self.core.room_id.clone(),
                generation: self.generation,
                session_id: s.session_id.clone(),
                exit_code: (reason == EndReason::Exited).then_some(code),
                reason,
            });
            out.push(core.state_event(&mut s));
        }
        self.jobs = None;
        // A restart may be accepted from here on; its actor waits until this one is gone.
        for ev in out {
            core.emit(ev);
        }
    }

    /// The secret's masking ends once its hold is over ([`SECRET_MASK_FOR`]); the rows it marked
    /// keep their marks for a while (`bridge_pty::assemble::MARK_TTL`).
    fn expire_mask(&mut self, now: Instant) {
        if self
            .secret
            .as_ref()
            .and_then(SecretHold::end)
            .is_some_and(|t| now >= t)
        {
            self.secret = None;
            self.asm.set_masking(false, now);
        }
    }

    fn on_output(&mut self, bytes: &[u8]) {
        self.conv.feed(bytes);
        self.saw_output = true;
        let now = self.now();
        self.expire_mask(now);
        let repeat = self
            .activity_at
            .is_none_or(|t| now.saturating_duration_since(t) >= ACTIVITY_REPEAT);
        if self.quiet_sent || repeat {
            self.activity_at = Some(now);
            self.core.emit_droppable(AiEvent::RoomActivity {
                room_id: self.core.room_id.clone(),
                state: ActivityState::Output,
                since_ms: 0,
            });
        }
        self.last_output = Some(now);
        self.quiet_sent = false;
        self.snapshot_dirty = true;
        self.prompt_checked = false;
        if let Some(c) = &mut self.confirm {
            c.output = Some(now);
        }
        // The assembler marks the rows a secret made change before it takes any of them.
        let pieces = self.asm.on_output(&mut self.conv, now);
        self.handle_pieces(pieces, now);
        self.recheck_prompt();
        if let Some(w) = &mut self.watch
            && !w.changed
            && region_texts(&self.conv.row_texts(), w.rows) != w.texts
        {
            w.changed = true;
        }
        self.settle_watch(now);
    }

    /// The prompt shown is stale as soon as its region shows something else (no quiet needed).
    fn recheck_prompt(&mut self) {
        if !self.prompts.shown() {
            return;
        }
        let rows = self.conv.row_texts();
        let epoch = self.inputs;
        if let Some(id) = self
            .prompts
            .recheck(|a, b| region_digest(&rows, a, b, epoch))
        {
            self.publish_prompt();
            self.core.emit(AiEvent::InteractionStale {
                room_id: self.core.room_id.clone(),
                request_id: id,
            });
        }
    }

    /// Deltas go out if there is room (a dropped one is sent again from where it started);
    /// closed blocks are stored within the room's limit, past it they are counted for
    /// `OutputGap` and the next stored block is `truncated`.
    fn handle_pieces(&mut self, pieces: Vec<Piece>, now: Instant) {
        let pieces = self.start_filter(pieces, false);
        let pieces = self.gate(pieces, false);
        self.emit_pieces(pieces, now);
    }

    /// The screen's pieces before the first input written in this start (owner, 2026-12-11):
    /// lines that are only a rule (the input box's `────`, shown as a long underline) are
    /// left out of every closed block (a block of rules only is left out, unless its deltas
    /// went out already: then it goes as it is, so the phone's bubble ends; review M1); and on
    /// a lane that started before ([`LaneSessionStart::quiet`]), the closed blocks are held
    /// (the CLI's start banner) and their deltas not sent: at the first input or after
    /// [`START_HOLD`] only what is not a banner goes ([`Self::end_start_hold`]), but if the
    /// process ends first (`release`) or the hold is full all of them are posted, oldest first.
    /// Prompts are not blocks: their cards go as always. After the first input: as they are.
    fn start_filter(&mut self, pieces: Vec<Piece>, release: bool) -> Vec<Piece> {
        if self.wrote_input {
            return pieces;
        }
        let release = release || self.ended_alone;
        let quiet =
            self.lane.as_ref().is_some_and(|l| l.quiet) && !self.start_hold_over && !release;
        let mut out = Vec::new();
        for p in pieces {
            match p {
                Piece::Delta(d) if quiet => {
                    self.asm.delta_lost(&d.message_id, d.replace_from);
                }
                Piece::Delta(d) => out.push(Piece::Delta(d)),
                Piece::Output(mut b) => {
                    let streamed = self.start_streamed.as_deref() == Some(b.message_id.as_str());
                    if streamed {
                        self.start_streamed = None;
                    }
                    if !b.masked {
                        let text = without_rule_lines(&b.text);
                        if text.trim().is_empty() {
                            if !streamed {
                                // Its deltas of this batch do not go either.
                                out.retain(|p| {
                                    !matches!(p, Piece::Delta(d) if d.message_id == b.message_id)
                                });
                                continue;
                            }
                        } else {
                            b.text = text;
                        }
                    }
                    if quiet {
                        self.start_bytes += b.text.len();
                        self.start_blocks.push(b);
                    } else {
                        out.push(Piece::Output(b));
                    }
                }
            }
        }
        if release
            || self.start_blocks.len() >= MAX_HELD_BLOCKS
            || self.start_bytes >= MAX_HELD_BYTES
        {
            self.start_bytes = 0;
            let mut held: Vec<Piece> = self.start_blocks.drain(..).map(Piece::Output).collect();
            held.append(&mut out);
            out = held;
        }
        out
    }

    /// The first input of this start was handed over (a text, a secret, a key or an answer):
    /// of a lane's start screen held so far only what is not a banner goes
    /// ([`Self::start_kept`]).
    fn first_input(&mut self) {
        if !self.wrote_input {
            let replay = self.replaying();
            self.wrote_input = true;
            self.start_streamed = None;
            let mut kept = self.end_start_hold(replay);
            self.start_kept.append(&mut kept);
        }
    }

    /// The hold of a lane's start screen ends (the first input, or [`START_HOLD`] without
    /// one): a block that reads as the CLI's start banner ([`start_banner`]) is dropped unless
    /// it also reads as an error or a warning ([`problem_text`]); the others are returned to be
    /// posted, oldest first (review M2: "Invalid API key", a model that is not there, a resume
    /// that fell back, while the process keeps running). `replay` ([`Self::replaying`]): the
    /// screen is the CLI's redraw of the old conversation ([`Self::drop_replay`]).
    fn end_start_hold(&mut self, replay: bool) -> Vec<Piece> {
        self.start_bytes = 0;
        let blocks: Vec<Block> = self.start_blocks.drain(..).collect();
        if replay {
            return self.drop_replay(blocks.into_iter().map(Piece::Output).collect());
        }
        blocks
            .into_iter()
            .filter(|b| b.masked || problem_text(&b.text) || !start_banner(&b.text))
            .map(Piece::Output)
            .collect()
    }

    /// A lane that continues its remembered conversation, its log tied, before the first text
    /// written in this start ([`ReplySource::redraws_old`]; a key or a card's answer before it
    /// does not end this: the CLI may redraw after a trust or update question): what the screen
    /// shows is the CLI's redraw of the old conversation, which the earlier starts posted from
    /// the log already (the owner's PC, 2026-12-11: `claude --resume` printed its old turns,
    /// the relay frames the Bridge had typed included, and the start hold posted them as new
    /// replies). Not posted again ([`Self::drop_replay`]). Once the process has ended by itself
    /// what it shows goes as at any end, and the redraw's last blocks that were dropped are
    /// posted first ([`Self::replay_tail`]): a failed resume must be seen.
    fn replaying(&self) -> bool {
        !self.ended_alone && self.reply.as_ref().is_some_and(ReplySource::redraws_old)
    }

    /// The pieces of the screen while [`Self::replaying`]: deltas never go (the block is
    /// announced again from its start if it is let through later); of a closed block what reads
    /// as a problem is posted ([`replay_kept`]), and a block of which nothing is posted is kept
    /// in the bounded [`Self::replay_tail`].
    fn drop_replay(&mut self, pieces: Vec<Piece>) -> Vec<Piece> {
        let mut out = Vec::new();
        for p in pieces {
            match p {
                Piece::Delta(d) => self.asm.delta_lost(&d.message_id, d.replace_from),
                Piece::Output(b) => match replay_kept(&b) {
                    Some(k) => out.push(Piece::Output(k)),
                    None => {
                        let mut b = b;
                        if b.text.len() > REPLAY_TAIL_BYTES {
                            // Its end (an error comes last).
                            let mut cut = b.text.len() - REPLAY_TAIL_BYTES;
                            while !b.text.is_char_boundary(cut) {
                                cut += 1;
                            }
                            b.text = b.text[cut..].to_owned();
                            b.truncated = true;
                        }
                        self.replay_tail_bytes += b.text.len();
                        self.replay_tail.push_back(b);
                        while self.replay_tail.len() > REPLAY_TAIL_BLOCKS
                            || self.replay_tail_bytes > REPLAY_TAIL_BYTES
                        {
                            let Some(old) = self.replay_tail.pop_front() else {
                                break;
                            };
                            self.replay_tail_bytes -= old.text.len();
                        }
                    }
                },
            }
        }
        out
    }

    /// Remember the lane's conversation (`AiDeps::sessions`).
    fn remember(&self, record: bridge_storage::ai_group::LaneSessionRecord) {
        self.core.deps.sessions.save(&self.core.room_id, record);
    }

    /// One notice in the room (a block of its own, never input; [`is_notice_id`]).
    fn notice(&mut self, text: &str) {
        let message_id = format!("{}-n{}", self.reply_ids, self.notice_next);
        self.notice_next += 1;
        let now = self.now();
        self.emit_pieces(
            vec![Piece::Output(Block {
                message_id,
                text: text.to_owned(),
                truncated: false,
                masked: false,
                screen: false,
            })],
            now,
        );
    }

    /// The lane became active: it is remembered as started (with the conversation it
    /// continues, or none yet), and a remembered conversation that is gone gets its notice.
    fn lane_active(&mut self) {
        let Some(l) = self.lane.clone() else {
            return;
        };
        self.remember(l.at_active);
        if l.lost {
            self.notice(NOTICE_LOST);
        }
    }

    /// The process ended by itself (not stopped). What a lane held of its start screen is
    /// posted (its failure must be seen); a continued conversation that ended within
    /// [`RESUME_GRACE`] before anything was written did not continue: it is forgotten (the next
    /// start is a fresh one), with one notice. Never a restart by itself.
    fn ended_by_itself(&mut self) {
        self.ended_alone = true;
        let now = self.now();
        // A continued conversation that ended before its first text: the last of its redraw
        // that was dropped goes first (a failed resume printed below it must be seen).
        self.replay_tail_bytes = 0;
        let tail: Vec<Piece> = self.replay_tail.drain(..).map(Piece::Output).collect();
        if self.reply.as_ref().is_some_and(ReplySource::redraws_old) {
            self.emit_pieces(tail, now);
        }
        let held = self.start_filter(Vec::new(), true);
        let held = self.gate(held, true);
        self.emit_pieces(held, now);
        let Some(l) = self.lane.clone() else {
            return;
        };
        if l.resumed && !self.wrote_input && self.spawned.elapsed() < RESUME_GRACE {
            tracing::warn!(room = %self.core.room_id, "an AI lane's remembered conversation did not continue; it is forgotten");
            self.remember(bridge_storage::ai_group::LaneSessionRecord {
                adapter_kind: l.kind.as_str().to_owned(),
                session: None,
                log: None,
            });
            self.notice(NOTICE_RESUME_FAILED);
            // Once.
            if let Some(l) = &mut self.lane {
                l.resumed = false;
            }
        }
    }

    /// The assembler's pieces of a room with a reply source, as [`ReplySource::screen`] says:
    /// passed (with what was held, oldest first), held (at [`MAX_HELD_BLOCKS`] /
    /// [`MAX_HELD_BYTES`] what was held goes as it is: screen output is never thrown away), or
    /// dropped while the tied log has the conversation (its replies replace them; what was held
    /// is dropped too). `release`: the process ended, nothing is held any more. Deltas are never
    /// held (the block's final text is), and before the first write they do not go either
    /// ([`ReplySource::before_first_write`]: only closed blocks pass then). A continued
    /// conversation's redraw before the first input is dropped ([`Self::replaying`]). Other
    /// rooms: as they are.
    fn gate(&mut self, pieces: Vec<Piece>, release: bool) -> Vec<Piece> {
        if self.replaying() {
            // The CLI's redraw of a continued conversation (also at a stop: it is not news).
            return self.drop_replay(pieces);
        }
        let Some(r) = &self.reply else {
            return pieces;
        };
        let unwritten = !release && r.before_first_write();
        let gate = match r.screen(Instant::now()) {
            ScreenGate::Hold(_) if release => ScreenGate::Pass,
            g => g,
        };
        match gate {
            ScreenGate::Pass => {
                self.held_bytes = 0;
                let mut out: Vec<Piece> = self.held_blocks.drain(..).map(Piece::Output).collect();
                for p in pieces {
                    match p {
                        // Announced again from its start if the block is let through later
                        // (it is: as a closed block, or streamed after a fallback).
                        Piece::Delta(d) if unwritten => {
                            self.asm.delta_lost(&d.message_id, d.replace_from);
                        }
                        p => out.push(p),
                    }
                }
                out
            }
            ScreenGate::Drop => {
                self.held_blocks.clear();
                self.held_bytes = 0;
                for p in pieces {
                    if let Piece::Delta(d) = p {
                        self.asm.delta_lost(&d.message_id, d.replace_from);
                    }
                }
                Vec::new()
            }
            ScreenGate::Hold(_) => {
                let mut out = Vec::new();
                for p in pieces {
                    match p {
                        // Announced again from its start if the block is let through later.
                        Piece::Delta(d) => self.asm.delta_lost(&d.message_id, d.replace_from),
                        Piece::Output(b) => {
                            self.held_bytes += b.text.len();
                            self.held_blocks.push(b);
                            // Owner, 2026-12-11: at the cap what was held goes as it is, oldest
                            // first, and holding starts again.
                            if self.held_blocks.len() >= MAX_HELD_BLOCKS
                                || self.held_bytes >= MAX_HELD_BYTES
                            {
                                self.held_bytes = 0;
                                out.extend(self.held_blocks.drain(..).map(Piece::Output));
                            }
                        }
                    }
                }
                out
            }
        }
    }

    /// The nearest time (real) the reply source or the end of the hold has something to do.
    fn reply_deadline(&self) -> Option<Instant> {
        let r = self.reply.as_ref()?;
        let wait = match r.screen(Instant::now()) {
            ScreenGate::Hold(t) if !self.held_blocks.is_empty() => Some(t),
            _ => None,
        };
        [r.next_poll(), wait].into_iter().flatten().min()
    }

    /// Replies read from the session log, as blocks (`now`: all that is there, the process
    /// ended). Held assembler blocks go once the wait is over without a log.
    fn reply_step(&mut self, now: Instant, all: bool) {
        let Some(r) = &mut self.reply else {
            return;
        };
        let real = Instant::now();
        let replies = if all { r.poll_now(real) } else { r.poll(real) };
        let turn_ends = r.take_turn_ends();
        // The activity list: only a lane's (the group shows it), the newest only.
        if let Some(t) = r.take_tools()
            && self.lane.is_some()
        {
            self.tools_unsent = Some(t);
        }
        let bound = r.bound();
        // A background sub-agent still runs: its lane works on, the way output would say it (the
        // fallbacks that let go of a quiet lane wait).
        let agents = r.agents_running();
        // The conversation the lane follows now (a file tied): remembered for its next start.
        let changed = r.take_changed();
        if let (Some(c), Some(l)) = (changed, &self.lane) {
            self.core.deps.sessions.save(
                &self.core.room_id,
                bridge_storage::ai_group::LaneSessionRecord {
                    adapter_kind: l.kind.as_str().to_owned(),
                    session: Some(c.id),
                    log: c.log,
                },
            );
        }
        let mut pieces = Vec::new();
        for reply in replies {
            let texts = match reply {
                Reply::Text(t) => chunks(&t, MAX_BLOCK_BYTES),
                Reply::Masked => vec![String::new()],
            };
            let masked = texts.len() == 1 && texts[0].is_empty();
            for text in texts {
                let message_id = format!("{}-r{}", self.reply_ids, self.reply_next);
                self.reply_next += 1;
                pieces.push(Piece::Output(Block {
                    message_id,
                    text,
                    truncated: false,
                    masked,
                    screen: false,
                }));
            }
        }
        // A log tied now: what was held is dropped; the wait over: it goes.
        let held = self.gate(Vec::new(), false);
        self.emit_pieces(held, now);
        self.emit_pieces(pieces, now);
        if agents
            && self.lane.is_some()
            && self
                .activity_at
                .is_none_or(|t| now.saturating_duration_since(t) >= ACTIVITY_REPEAT)
        {
            self.activity_at = Some(now);
            self.core.emit_droppable(AiEvent::RoomActivity {
                room_id: self.core.room_id.clone(),
                state: ActivityState::Output,
                since_ms: 0,
            });
        }
        // The marks go after this poll's replies (internal: never stored or sent).
        let mut marks = Vec::new();
        if bound != self.reply_bound {
            self.reply_bound = bound;
            marks.push(if bound {
                ReplyMark::Bound
            } else {
                ReplyMark::Unbound
            });
        }
        marks.extend((0..turn_ends).map(|_| ReplyMark::TurnEnd));
        for mark in marks {
            self.core.emit(AiEvent::ReplyMark {
                room_id: self.core.room_id.clone(),
                generation: self.generation,
                mark,
            });
        }
        // Never waits (display only): a full channel keeps it for the next poll.
        if let Some((items, earlier)) = self.tools_unsent.take() {
            let ev = AiEvent::ToolActivity {
                room_id: self.core.room_id.clone(),
                generation: self.generation,
                items,
                earlier,
            };
            if let Err(TrySendError::Full(AiEvent::ToolActivity { items, earlier, .. })) =
                self.core.events.try_send(ev)
            {
                self.tools_unsent = Some((items, earlier));
            }
        }
    }

    /// [`Self::handle_pieces`] without the gate.
    fn emit_pieces(&mut self, pieces: Vec<Piece>, now: Instant) {
        for p in pieces {
            match p {
                Piece::Delta(d) => {
                    let sent = self.core.emit_droppable(AiEvent::MessageDelta {
                        room_id: self.core.room_id.clone(),
                        generation: self.generation,
                        message_id: d.message_id.clone(),
                        text: d.text,
                        replace_from: d.replace_from as u64,
                    });
                    if !sent {
                        self.asm.delta_lost(&d.message_id, d.replace_from);
                    } else if !self.wrote_input {
                        // Its closed block is never left out ([`Self::start_filter`]).
                        self.start_streamed = Some(d.message_id);
                    }
                }
                Piece::Output(b) => {
                    if self.budget.take(now, b.text.len()) {
                        let truncated = b.truncated || std::mem::take(&mut self.truncate_next);
                        self.core.emit(AiEvent::MessageOutput {
                            room_id: self.core.room_id.clone(),
                            generation: self.generation,
                            message_id: b.message_id,
                            text: b.text,
                            truncated,
                            masked: b.masked,
                            screen: b.screen,
                        });
                    } else {
                        tracing::warn!(room = %self.core.room_id, "an AI room's output is over its limit; a block is not stored");
                        self.gap_bytes = self.gap_bytes.saturating_add(b.text.len().max(1) as u64);
                        if self.gap_ids.len() < GAP_IDS {
                            self.gap_ids.push(b.message_id);
                        }
                        self.truncate_next = true;
                    }
                }
            }
        }
        self.send_gap(now);
    }

    /// `stream.gap` for blocks not stored and prompts not announced. While one cannot go out
    /// (full channel) what it misses is counted on and it is offered again after
    /// [`GAP_RETRY`].
    fn send_gap(&mut self, now: Instant) {
        if self.gap_retry.is_some_and(|t| now < t) {
            return;
        }
        self.gap_retry = None;
        if self.gap_bytes > 0 {
            if self.core.emit_droppable(AiEvent::OutputGap {
                room_id: self.core.room_id.clone(),
                generation: self.generation,
                dropped_bytes: self.gap_bytes,
                message_ids: self.gap_ids.clone(),
            }) {
                self.gap_bytes = 0;
                self.gap_ids.clear();
            } else {
                self.gap_retry = Some(now + GAP_RETRY);
            }
        }
        if self.gap_prompts > 0 && self.gap_retry.is_none() {
            if self.core.emit_droppable(AiEvent::InteractionGap {
                room_id: self.core.room_id.clone(),
                generation: self.generation,
                dropped: self.gap_prompts,
            }) {
                self.gap_prompts = 0;
            } else {
                self.gap_retry = Some(now + GAP_RETRY);
            }
        }
    }

    /// Once the output was quiet for [`DETECT_SETTLE`] (active rooms, `detectors: basic`, no
    /// secret being answered): a prompt candidate is reported once, within the room's limit
    /// (past it: `InteractionGap`); one that left the screen is stale. Never input.
    fn look_for_prompt(&mut self, now: Instant) {
        let quiet = self
            .last_output
            .is_some_and(|t| now.saturating_duration_since(t) >= DETECT_SETTLE);
        // Not between a yes/no answer's letter and its Enter: the screen is judged first.
        let looking =
            self.active && self.detectors && !self.asm.masking() && self.confirm.is_none();
        if !(looking && !self.prompt_checked && quiet) {
            return;
        }
        self.prompt_checked = true;
        if self.core.lock().emergency {
            // Nothing is answerable under the emergency lock (S9).
            return;
        }
        let rows = self.conv.row_texts();
        let cursor = self.conv.cursor_position();
        let found = self.prompt_on_screen(&rows, cursor, now);
        let epoch = self.inputs;
        let found = found.map(|c| {
            let digest = region_digest(&rows, c.rows.0, c.rows.1, epoch);
            (c, digest)
        });
        let change = self
            .prompts
            .seen(found, || format!("int-{}", uuid::Uuid::new_v4().simple()));
        if let Some((_, c, _)) = &change.new {
            // SEC-PROC-12: one the server can answer holds chat text back while it is shown.
            let app = self.conv.application_cursor();
            let holds = !answer_bytes(c, &rows, cursor, app).is_empty();
            self.prompts.set_holds_text(holds);
        }
        if change.stale.is_some() || change.new.is_some() {
            if change.new.is_some() && !self.prompt_budget.take(now) {
                self.prompts.unannounced();
                self.publish_prompt();
                if let Some(id) = change.stale {
                    self.core.emit(AiEvent::InteractionStale {
                        room_id: self.core.room_id.clone(),
                        request_id: id,
                    });
                }
                tracing::warn!(room = %self.core.room_id, "an AI room shows prompts faster than its limit; one is not reported");
                self.gap_prompts = self.gap_prompts.saturating_add(1);
                self.send_gap(now);
                return;
            }
            self.publish_prompt();
        }
        if let Some(id) = change.stale {
            self.core.emit(AiEvent::InteractionStale {
                room_id: self.core.room_id.clone(),
                request_id: id,
            });
        }
        if let Some((request_id, c, screen_digest)) = change.new {
            let mapped = answer_bytes(&c, &rows, cursor, self.conv.application_cursor());
            let session_id = self.core.lock().session_id.clone();
            self.core.emit(AiEvent::InteractionDetected {
                room_id: self.core.room_id.clone(),
                generation: self.generation,
                session_id,
                request_id,
                kind: c.kind.as_str(),
                title: c.title,
                excerpt: c.excerpt,
                options: mapped
                    .iter()
                    .map(|(id, label, _)| (id.clone(), label.clone()))
                    .collect(),
                answers: mapped.into_iter().map(|(_, _, b)| b).collect(),
                screen_digest,
            });
        }
    }

    /// The prompt candidate on the screen now (`rows`, `cursor` of it); rows a secret changed
    /// count as masked (nothing is found in a region that has one).
    fn prompt_on_screen(
        &self,
        rows: &[String],
        cursor: (u16, u16),
        now: Instant,
    ) -> Option<detect::Candidate> {
        let masked = self.asm.masked_rows(now);
        detect::detect(rows, cursor, &|i| {
            masked
                .get(i)
                .copied()
                .unwrap_or_else(|| rows.get(i).is_some_and(|r| !r.trim().is_empty()))
        })
    }

    /// SEC-PROC-12 (2026-12-11): a chat text is not typed into a prompt the owner answers on its
    /// card. The prompt detected and shown ([`Prompts::holds_text`]), or one on the screen right
    /// now that has not settled into a card yet ([`DETECT_SETTLE`]): a menu whose default item
    /// an Enter chooses (Codex's update menu ran a remote install script that way). Only where
    /// prompts are detected at all (`detectors: basic`, never a shell room).
    fn holds_text(&self, now: Instant) -> bool {
        if !self.detectors {
            return false;
        }
        if self.prompts.holds_text() {
            return true;
        }
        let rows = self.conv.row_texts();
        let cursor = self.conv.cursor_position();
        self.prompt_on_screen(&rows, cursor, now).is_some_and(|c| {
            !answer_bytes(&c, &rows, cursor, self.conv.application_cursor()).is_empty()
        })
    }

    /// Any prompt candidate shown now: the one detected (announced or not), or one on the
    /// screen right now, whether or not the server can answer it. Only where prompts are
    /// detected at all.
    fn shows_prompt(&self, now: Instant) -> bool {
        if !self.detectors {
            return false;
        }
        if self.prompts.shown() {
            return true;
        }
        let rows = self.conv.row_texts();
        let cursor = self.conv.cursor_position();
        self.prompt_on_screen(&rows, cursor, now).is_some()
    }

    /// `room.activity{quiet}`, output blocks, a pending `OutputGap`, prompts and throttled
    /// `screen.snapshot`.
    fn output_step(&mut self) {
        let now = self.now();
        self.expire_mask(now);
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
        if self.asm.prune_marks(now) {
            // Rows whose marks ran out are shown again.
            self.snapshot_dirty = true;
        }
        let pieces = self.asm.tick(now);
        self.handle_pieces(pieces, now);
        if self.start_hold_until.is_some_and(|t| now >= t) && !self.start_hold_over {
            self.start_hold_over = true;
            let replay = self.replaying();
            let kept = self.end_start_hold(replay);
            self.emit_pieces(kept, now);
        }
        self.reply_step(now, false);
        self.look_for_prompt(now);
        self.settle_watch(now);
        self.snapshot(now, false);
    }

    /// The screen's last change, the last block and a pending gap, right before the end (no
    /// throttle); a prompt still shown is stale.
    fn flush_output(&mut self) {
        let now = self.now();
        self.reply_step(now, true);
        let pieces = self.asm.finish(now);
        // The process ended: what was held goes now (unless the tied log has it; a lane's
        // start screen held before any text: only if it ended by itself, `ended_by_itself`).
        let pieces = self.start_filter(pieces, false);
        let pieces = self.gate(pieces, true);
        self.emit_pieces(pieces, now);
        if let Some(id) = self.prompts.end() {
            self.publish_prompt();
            self.core.emit(AiEvent::InteractionStale {
                room_id: self.core.room_id.clone(),
                request_id: id,
            });
        }
        self.snapshot(now, true);
    }

    /// A `screen.snapshot` when asked for (all rows), or when the screen changed and the
    /// throttle allows (`force`: now). The base of the next diff, `rev` and the dirty flag move
    /// only when it was delivered; a dropped one makes the next one full.
    fn snapshot(&mut self, now: Instant, force: bool) {
        let asked = std::mem::take(&mut self.core.lock().full_snapshot);
        let due = self.snapshot_dirty
            && (force
                || self
                    .last_snapshot
                    .is_none_or(|t| now.saturating_duration_since(t) >= SNAPSHOT_EVERY));
        if !(asked || due) {
            return;
        }
        let full = asked || self.need_full;
        // As shown: through the assembler's masking gate (a row it does not know is masked
        // unless blank, fail closed).
        let masked = self.asm.masked_rows(now);
        let rows: Vec<(String, bool)> = self
            .conv
            .row_texts()
            .into_iter()
            .enumerate()
            .map(|(i, r)| {
                let m = masked
                    .get(i)
                    .copied()
                    .unwrap_or_else(|| !r.trim().is_empty());
                if m { (String::new(), true) } else { (r, false) }
            })
            .collect();
        let changed: Vec<ScreenRow> = rows
            .iter()
            .enumerate()
            .filter(|(i, r)| full || self.snap_rows.get(*i) != Some(*r))
            .map(|(i, (text, masked))| ScreenRow {
                i: u16::try_from(i).unwrap_or(u16::MAX),
                text: text.clone(),
                masked: *masked,
            })
            .collect();
        self.last_snapshot = Some(now);
        let sent = self.core.emit_droppable(AiEvent::ScreenSnapshot {
            room_id: self.core.room_id.clone(),
            generation: self.generation,
            rev: self.rev + 1,
            rows: changed,
            cursor: self.conv.cursor_position(),
            alt: self.conv.alternate_screen(),
            asked: asked && !self.snapshot_dirty,
        });
        if sent {
            self.snap_rows = rows;
            self.snapshot_dirty = false;
            self.need_full = false;
            self.rev += 1;
        } else {
            self.need_full = true;
            self.snapshot_dirty = true;
        }
    }
}
