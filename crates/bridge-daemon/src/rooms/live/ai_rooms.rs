//! AI rooms on the service WebSocket (design `ai-cli-rooms.md` §2.5, §4, §6.2, §6.4; PROTOCOL
//! §11; slice S6b). The room core is `rooms::ai` (S6a); this connects it to the commands, the
//! WebSockets, the store and the audit log.
//!
//! # Order of every command
//! The WebSocket layer has already re-checked the device (revoked, expired, locked), the claimed
//! `deviceId` and the `(deviceId, clientRequestId)` pair. Here: the per-device frame limit, no
//! repeated key in the frame, envelope `roomId` = payload `roomId` (`proto.invalid`), the device
//! permission, then the **room ACL** of the TLS principal (design §6.4), and only then the room.
//! An unknown room and a room without the right look the same (`perm.denied`).
//!
//! | command | device | room ACL |
//! |---|---|---|
//! | `room.create` (execution profile) | `room.create` | — |
//! | `room.ready`, `room.start`, `room.stop` | `room.write` | `connect` |
//! | `message.send`, `message.key`, `room.resize`, `interaction.input` | `room.write` | `exec` + lease |
//! | `lease.acquire` (also `takeover`), `lease.release` | `room.write` | `exec` |
//! | `approval.response`, `approval.sign`, `interaction.input{optionId}` (S9) | `room.write` + `room.approve` | `exec` + lease |
//!
//! A room that is being created (no record, phase `validating` to `awaiting_ready`) has no ACL:
//! only its creator may use it. A room whose id is in the stored table but not in
//! `RoomsState::ai_rooms` (deleted on the PC, not reconciled yet) is closed to everyone
//! (fail-closed), and so is any room that is neither stored nor being created.
//!
//! # Events (S7: `seq`, sent only after the commit)
//! See `seq.rs`. Each room's pump hands its lifecycle events to one sequencer (bounded queue);
//! the sequencer stores the persistent ones in `history.db` (one sequence for all rooms) and
//! only after the commit sends them, with their `sequence`, to every WebSocket of the devices
//! whose ACL has `view` (a room being created: its creator), without waiting (`try_send`): a
//! WebSocket that does not take one is told `sync.gap` and catches up with `sync.request`, so a
//! slow device never holds up the sequencer, another device or a room. Screen and activity
//! (never stored) go straight from the pump, also without waiting. `room.state` is made per
//! device (`lease.mine`, `expiresAt`). `lease.lost` goes to the previous holder only, and only
//! while it still has `view`; `room.create.failed` to the requesting device only. Output (S8):
//! closed blocks are `message.output` (stored, through the sequencer), the open block's growth
//! is `message.delta` and an output-limit gap is `stream.gap` (both never stored, straight from
//! the pump); prompt candidates are `interaction.detected` (stored).
//!
//! # Store and audit
//! A room is stored only when it becomes `active` (`ChangeRequest::AiRoomCreate`, with
//! `aiRoomCreated` in the same commit). If that write fails or its outcome is unknown, the process
//! is ended and the room fails; a record that did reach the disk shows up as `interrupted` (at the
//! next start, or at once if memory learns of it: [`AiLive::reconcile`]). `aiRoomStarted` and
//! `aiRoomEnded` hold ids, the generation and codes only. Message text is never logged, audited or
//! echoed for `secret` input.
//!
//! # Locks
//! The rooms mutex (`RoomsState`) is never held while a room handle is called (the room core
//! reads the profiles under that mutex from its own threads). The outbox mutex may be held while
//! the connection hooks run: outbox first, then the AI rooms, never the other way.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use bridge_protocol::messages::{AiRoomCreate, InteractionInput, MessageSend};
use bridge_protocol::validate::check_id;
use bridge_protocol::{ClientCommand, ServerEvent};
use bridge_pty::input::{InputError, InputMode, text_to_input};
use bridge_rooms::RoomError;
use bridge_rooms::acl::RoomPermission;
use bridge_rooms::clock::Clock;
use bridge_rooms::wire;
use bridge_security::registry::{DeviceRecord, perm};
use bridge_storage::AuditEvent;
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::sync::{Semaphore, mpsc, oneshot};

use super::ai_log::EventLog;
use super::{ChangeDone, ChangeOutcome, ChangeRequest, Live, error, new_id, raw_event};
use crate::rooms::ai::{
    AiDeps, AiError, AiEvent, AiLimits, AiRoomHandle, AiRoomRecord, AiRooms, CreateFailed,
    CreateRequest, DeliveryState, EnvLookup, Launcher, LeaseView, PersistError, Phase, RoomCounts,
    RoomPersist, StartRefused,
};

mod approve;
mod group;
mod seq;

#[cfg(test)]
pub(crate) use approve::SIGN_FAILURES_MAX;

pub(crate) use group::OrchStartup;
#[cfg(test)]
pub(crate) use group::SiteStore;
pub(crate) use seq::AiStream;
pub(crate) use seq::ClearOutcome;
pub(crate) use seq::Times;
use seq::{Book, SeqIn, SeqState};

/// Why the PC's `historyClear` did not start (see `Live::pc_history_clear`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PcClearRefused {
    /// No such stored AI room (or AI rooms are off).
    NotFound,
    /// Its process runs: stop it first.
    Running,
}

/// The capability that `hello` announces once AI rooms are enabled (PROTOCOL §11.1).
pub(crate) const AI_CAPABILITY: &str = "ai.v1";

/// How long a room's actor waits for the store write of its record.
const PERSIST_WAIT: Duration = Duration::from_secs(120);

/// The AI rooms of the bridge, as the WebSockets see them.
pub(crate) struct AiLive {
    pub(crate) rooms: AiRooms,
    /// Rooms whose record is on disk (stored when they became active, or restored at start). One
    /// that leaves `RoomsState::ai_rooms` (deleted, also on the PC) leaves the table.
    stored: Mutex<BTreeSet<String>>,
    runtime: tokio::runtime::Handle,
    /// The conversation history (S7).
    pub(super) log: Arc<dyn EventLog>,
    /// The sequencer's input (bounded: a room's pump waits here, and its actor behind it, at most
    /// `CONSUMER_STALL`).
    seq_tx: mpsc::Sender<SeqIn>,
    /// What the sequencer remembers between batches (last stored phase per room, recorded
    /// `message.user`s).
    seq: Mutex<SeqState>,
    /// `(device, clientRequestId)` of recent `message.send`s and their messages' last state.
    book: Mutex<Book>,
    /// Replays and `history.page` share these (they read on the history's one worker).
    reads: Arc<Semaphore>,
    /// Stored rooms being brought back (their history read), not in the table yet.
    restoring: Mutex<BTreeSet<String>>,
    /// Events a pump took off a room's channel and has not handed on yet (a shutdown's flush).
    pumping: Arc<std::sync::atomic::AtomicUsize>,
    /// The sequencer's and the reads' time limits.
    times: Mutex<Times>,
    /// Restored rooms whose history could not be read (their replay is a snapshot marked
    /// `damaged`; what they waited for is not known).
    unsettled: Mutex<BTreeSet<String>>,
    /// Deleted rooms whose history is still to be cleared: when the last try failed (`None`:
    /// one is under way). Tried again by [`AiLive::reconcile`] every `Times::orphan_retry`.
    orphans: Mutex<BTreeMap<String, Option<Instant>>>,
    /// Rooms that have a history but that no room record names, found at the start, and when
    /// (S8 item 0). Their history is deleted only after `Times::orphan_grace`, if then the store
    /// is still known in full and still names none of them ([`AiLive::sweep_suspects`]).
    suspects: Mutex<BTreeMap<String, Instant>>,
    /// **Tests only**: orphan audit entries whose follow-up (delete or keep) has decided.
    #[cfg(test)]
    orphan_followups: std::sync::atomic::AtomicUsize,
    /// The prompt candidates of every room as approval requests (S9, `approve.rs`).
    approvals: bridge_security::approval::ApprovalEngine,
    /// Outstanding `ai.approve` challenges and the answers they are for.
    signs: Mutex<std::collections::HashMap<String, approve::SignEntry>>,
    /// Invalid signatures per `(request, device)` (that device gets no more challenges for the
    /// request at `approve::SIGN_FAILURES_MAX`).
    sign_failures: Mutex<std::collections::HashMap<(String, String), u32>>,
    /// The AI talk group (PROTOCOL §12, `group.rs`); not wired without the backend's store.
    group: group::GroupLive,
    /// The lanes' remembered CLI conversations (the rooms' `AiDeps::sessions`).
    pub(super) lane_sessions: Arc<StoreLaneSessions>,
}

/// The lanes' remembered CLI conversations over the store (`ai_lane_sessions`, design
/// `ai-cli-rooms.md` §6.1a): a cache read by a lane's start and written by its actor, filled
/// from the store when the group is wired ([`Self::load`]) and written through in order by one
/// task ([`Self::connect`]). Before that (no group store) it remembers in memory, and what was
/// saved meanwhile is written once it connects. A write the store refuses is logged and the
/// entry marked: the lane's next save writes it again even if it is the same (review L4).
#[derive(Default)]
pub(crate) struct StoreLaneSessions {
    cache: Arc<Mutex<LaneCache>>,
    writer: std::sync::OnceLock<
        mpsc::UnboundedSender<(String, bridge_storage::ai_group::LaneSessionRecord)>,
    >,
}

#[derive(Default)]
struct LaneCache {
    map: BTreeMap<String, bridge_storage::ai_group::LaneSessionRecord>,
    /// Lanes whose entry the store may not have (saved before [`StoreLaneSessions::connect`],
    /// or a write that failed).
    unsynced: BTreeSet<String>,
}

impl StoreLaneSessions {
    fn cache(&self) -> std::sync::MutexGuard<'_, LaneCache> {
        self.cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// What the store holds (once, before any lane starts): entries written meanwhile win.
    pub(super) fn load(&self, stored: bridge_storage::ai_group::LaneSessions) {
        let mut c = self.cache();
        for (k, v) in stored {
            c.map.entry(k).or_insert(v);
        }
    }

    /// Write every later change to `store`, in order (one task), starting with what was saved
    /// before.
    pub(super) fn connect(
        &self,
        runtime: &tokio::runtime::Handle,
        store: Arc<dyn crate::rooms::talk::TalkStore>,
    ) {
        let (tx, mut rx) = mpsc::unbounded_channel::<(String, _)>();
        {
            // Under the cache lock: a save meanwhile is either flushed here or sent after.
            let mut c = self.cache();
            if self.writer.set(tx.clone()).is_err() {
                return;
            }
            for room in std::mem::take(&mut c.unsynced) {
                if let Some(r) = c.map.get(&room) {
                    let _ = tx.send((room, r.clone()));
                }
            }
        }
        let cache = Arc::downgrade(&self.cache);
        runtime.spawn(async move {
            while let Some((room, record)) = rx.recv().await {
                if store
                    .set_lane_session(room.clone(), Some(record))
                    .await
                    .is_err()
                {
                    tracing::warn!(
                        "an AI lane's conversation could not be remembered in the store"
                    );
                    if let Some(c) = cache.upgrade() {
                        let mut c = c.lock().unwrap_or_else(|e| e.into_inner());
                        if c.map.contains_key(&room) {
                            c.unsynced.insert(room);
                        }
                    }
                }
            }
        });
    }

    /// A lane that is gone: its entry goes too (the store drops its own with the room).
    pub(super) fn forget(&self, room_id: &str) {
        let mut c = self.cache();
        c.map.remove(room_id);
        c.unsynced.remove(room_id);
    }
}

impl crate::rooms::ai::LaneSessions for StoreLaneSessions {
    fn saved(&self, room_id: &str) -> Option<bridge_storage::ai_group::LaneSessionRecord> {
        self.cache().map.get(room_id).cloned()
    }

    fn save(&self, room_id: &str, record: bridge_storage::ai_group::LaneSessionRecord) {
        let mut c = self.cache();
        if c.map.get(room_id) == Some(&record) && !c.unsynced.contains(room_id) {
            return;
        }
        c.map.insert(room_id.to_owned(), record.clone());
        match self.writer.get() {
            Some(w) => {
                c.unsynced.remove(room_id);
                let _ = w.send((room_id.to_owned(), record));
            }
            None => {
                c.unsynced.insert(room_id.to_owned());
            }
        }
    }
}

/// A room that is being created has no record and no ACL (its creator only).
fn is_creating(phase: Option<Phase>) -> bool {
    matches!(
        phase,
        Some(Phase::Validating | Phase::Starting | Phase::AwaitingReady)
    )
}

/// One AI room as the PC's activity view shows it (J3, B5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AiActivity {
    pub(crate) room_id: String,
    pub(crate) name: String,
    pub(crate) profile_id: String,
    /// `None`: the profile is gone.
    pub(crate) profile_name: Option<String>,
    pub(crate) creator: String,
    pub(crate) phase: Phase,
    /// Unix ms; `None`: not known yet.
    pub(crate) since_ms: Option<u64>,
    pub(crate) pending_approvals: usize,
    pub(crate) lease_holder: Option<String>,
}

/// What `room.state` shows besides the room's own state.
struct Info {
    name: String,
    profile_id: String,
    profile_name: Option<String>,
    shell: bool,
    pty: (u16, u16),
    emergency: bool,
}

fn ai_event(kind: &str, room: &str, crid: Option<&str>, payload: Value) -> ServerEvent {
    let mut ev = raw_event(kind, crid, payload);
    ev.room_id = Some(room.to_owned());
    ev
}

fn rfc3339_ms(ms: u64) -> Option<String> {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .ok()?
        .format(&time::format_description::well_known::Rfc3339)
        .ok()
}

/// `room.create.failed` (also for a failed restart): codes only.
fn failed_event(room: &str, f: &CreateFailed, crid: Option<&str>) -> ServerEvent {
    let mut p = json!({
        "v": wire::EVENT_VERSION,
        "roomId": room,
        "stage": f.stage.as_str(),
        "code": f.code.code(),
    });
    if let Some(c) = f.os_code {
        p["osCode"] = json!(c);
    }
    if let Some(c) = f.exit_code {
        p["exitCode"] = json!(c);
    }
    ai_event("room.create.failed", room, crid, p)
}

fn audit_ok(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 128
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// The store write of a new room, on the room's actor thread (it may block there).
struct StorePersist {
    live: Weak<Live>,
    runtime: tokio::runtime::Handle,
}

impl RoomPersist for StorePersist {
    fn persist_ai_room(&self, record: &AiRoomRecord) -> Result<(), PersistError> {
        let live = self.live.upgrade().ok_or(PersistError)?;
        let request = ChangeRequest::AiRoomCreate {
            device_id: record.created_by.clone(),
            room_id: record.room_id.clone(),
            name: record.name.clone(),
            profile_id: record.profile_id.clone(),
            cwd_index: record.cwd_index,
        };
        let change = live.backend.change(request);
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.runtime.spawn(async move {
            let _ = tx.send(change.await);
        });
        match rx.recv_timeout(PERSIST_WAIT) {
            Ok(Ok(ChangeDone {
                outcome: ChangeOutcome::RoomCreated(id),
                ..
            })) if id == record.room_id => {
                if let Some(ai) = live.ai.get() {
                    ai.stored().insert(id);
                }
                Ok(())
            }
            Ok(Ok(_)) => Err(PersistError),
            Ok(Err(e)) => {
                // `SaveUnknown`: the record may be on disk; it is restored as `interrupted`.
                tracing::error!(room = %record.room_id, error = %e, "an AI room was not stored; its process is ended");
                Err(PersistError)
            }
            Err(_) => {
                tracing::error!(room = %record.room_id, "the store write of an AI room did not finish in time; its process is ended");
                Err(PersistError)
            }
        }
    }
}

impl Live {
    /// Turn the AI rooms on (once): the stored ones come back `interrupted` and nothing runs
    /// (design §4.4), each with the generation its history last recorded, and what was waiting
    /// when the Bridge stopped is recorded `delivery_unknown` (S7). A room whose profile is gone
    /// or needs the PC loads anyway; only its start is refused. Call from the runtime.
    pub(crate) async fn enable_ai(
        self: &Arc<Self>,
        launcher: Arc<dyn Launcher>,
        clock: Arc<dyn Clock>,
        env: EnvLookup,
        log: Arc<dyn EventLog>,
    ) -> bool {
        let runtime = tokio::runtime::Handle::current();
        let persist = Arc::new(StorePersist {
            live: Arc::downgrade(self),
            runtime: runtime.clone(),
        });
        let lane_sessions = Arc::new(StoreLaneSessions::default());
        let rooms = AiRooms::new(AiDeps {
            clock,
            launcher,
            profiles: self.rooms.clone(),
            persist,
            limits: Arc::new(Mutex::new(AiLimits::new())),
            env,
            recorded_input: true,
            sessions: lane_sessions.clone(),
        });
        let (seq_tx, seq_rx) = mpsc::channel(seq::SEQ_QUEUE);
        let ai = Arc::new(AiLive {
            rooms,
            stored: Mutex::new(BTreeSet::new()),
            runtime: runtime.clone(),
            log,
            seq_tx,
            seq: Mutex::new(SeqState::default()),
            book: Mutex::new(Book::default()),
            reads: Arc::new(Semaphore::new(seq::READ_SLOTS)),
            restoring: Mutex::new(BTreeSet::new()),
            pumping: Arc::default(),
            times: Mutex::new(Times::default()),
            unsettled: Mutex::new(BTreeSet::new()),
            orphans: Mutex::new(BTreeMap::new()),
            suspects: Mutex::new(BTreeMap::new()),
            #[cfg(test)]
            orphan_followups: Default::default(),
            approvals: bridge_security::approval::ApprovalEngine::new(),
            signs: Mutex::new(std::collections::HashMap::new()),
            sign_failures: Mutex::new(std::collections::HashMap::new()),
            group: group::GroupLive::default(),
            lane_sessions,
        });
        if self.ai.set(ai.clone()).is_err() {
            return false;
        }
        runtime.spawn(seq::supervise(Arc::downgrade(self), seq_rx));
        // A lock from before the start (or one that came while this ran) holds for every room.
        ai.rooms.sync_emergency(|| self.backend.emergency_locked());
        for r in ai.missing(self) {
            ai.restore(self, r).await;
        }
        ai.rooms.sync_emergency(|| self.backend.emergency_locked());
        ai.find_orphans(self).await;
        // The AI talk group, when the backend gives its store (`ai.group.v1`).
        ai.wire_group(self).await;
        true
    }

    /// An AI room command (PROTOCOL §11.3). `None`: AI rooms are not enabled.
    /// Whether `request_id` is a prompt of an AI room (S9).
    pub(crate) fn ai_knows_request(&self, request_id: &str) -> bool {
        self.ai.get().is_some_and(|ai| ai.knows_request(request_id))
    }

    /// `approval.response` for a prompt of an AI room (S9). `None`: not one (the bridge's own
    /// approvals answer it).
    pub(crate) fn ai_approval_response(
        self: &Arc<Self>,
        rec: &DeviceRecord,
        raw: &[u8],
        p: &bridge_protocol::messages::ApprovalResponse,
        crid: &str,
    ) -> Option<ServerEvent> {
        let ai = self.ai.get()?.clone();
        if !ai.knows_request(&p.request_id) {
            return None;
        }
        Some(ai.approval_response(self, rec, raw, p.clone(), crid))
    }

    pub(crate) fn ai_command(
        self: &Arc<Self>,
        rec: &DeviceRecord,
        raw: &[u8],
        cmd: ClientCommand,
        envelope_room: Option<&str>,
        crid: &str,
    ) -> Option<ServerEvent> {
        let ai = self.ai.get()?.clone();
        Some(ai.command(self, rec, raw, cmd, envelope_room, crid))
    }

    /// `exec.profile.list {}` (PROTOCOL §11.3): the execution profiles a device may create an AI
    /// room with, for a device with `room.create` (as `profile.list`). `None`: AI rooms are not
    /// on (`ai.v1` not announced). Same frame rate limit and strictness as every AI command; no
    /// room may be named. The answer never holds a path (see `ExecProfileListResult`); the
    /// digest goes only to a device that may answer approvals (`room.approve`).
    pub(crate) fn ai_exec_profile_list(
        &self,
        rec: &DeviceRecord,
        raw: &[u8],
        envelope_room: Option<&str>,
        crid: &str,
    ) -> Option<ServerEvent> {
        self.ai.get()?;
        let c = Some(crid);
        let device = rec.device_id.as_str();
        if !self.limiter().may_send_frame(device, Instant::now()) {
            return Some(error(RoomError::RateLimited.code(), c));
        }
        if envelope_room.is_some() || wire::check_unique_keys(raw).is_err() {
            return Some(error(RoomError::Invalid.code(), c));
        }
        if !rec.has(perm::ROOM_CREATE) {
            return Some(error(RoomError::PermDenied.code(), c));
        }
        let Some(g) = self.rooms.lock() else {
            return Some(error(RoomError::Internal.code(), c));
        };
        // The extended digests (G5): the ones the challenges bind.
        let ev = g.exec.phone_list(rec.has(perm::ROOM_APPROVE));
        drop(g);
        Some(super::event(&ev, None, c).unwrap_or_else(|| error(RoomError::Internal.code(), c)))
    }

    /// `hello.capabilities`: the room protocol's, and `ai.v1` once AI rooms are on.
    pub(crate) fn capabilities(&self) -> Vec<&'static str> {
        let mut caps = wire::CAPABILITIES.to_vec();
        if let Some(ai) = self.ai.get() {
            caps.push(AI_CAPABILITY);
            // Only when the group is wired: the backend gives its store (PROTOCOL §12.1).
            if ai.group_wired() {
                caps.push(group::GROUP_CAPABILITY);
                // "바로 전달": `participant.next{groupMessageId}` (2026-12-17).
                caps.push(group::SEND_NOW_CAPABILITY);
                // `participant.activity` to a device that asks (`activity.watch`).
                caps.push(group::ACTIVITY_CAPABILITY);
                // `ai.orch.v1` / `ai.sched.v1` only while the orchestrator / scheduler exists and
                // its gates are in effect (PROTOCOL §13; the owner's switches, default off).
                caps.extend(ai.orch_capabilities());
                // The agent browser's live view and saved logins, while their gates are in
                // effect (design agent-browser.md steps 6 and 7).
                caps.extend(ai.browser_capabilities());
            }
        }
        caps
    }
}

impl AiLive {
    fn stored(&self) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
        self.stored.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn seq_state(&self) -> std::sync::MutexGuard<'_, SeqState> {
        self.seq.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn book(&self) -> std::sync::MutexGuard<'_, Book> {
        self.book.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn unsettled(&self) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
        self.unsettled.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn orphans(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Option<Instant>>> {
        self.orphans.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn suspects(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Instant>> {
        self.suspects.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn times(&self) -> Times {
        *self.times.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// **Tests only**: shorter time limits for the sequencer and the reads.
    #[cfg(test)]
    pub(crate) fn set_times(&self, t: Times) {
        *self.times.lock().unwrap_or_else(|p| p.into_inner()) = t;
    }

    /// **Tests only**: the rooms whose history is noted as possibly orphaned.
    #[cfg(test)]
    pub(crate) fn suspect_ids(&self) -> Vec<String> {
        self.suspects().keys().cloned().collect()
    }

    /// **Tests only**: the deletion of `room`'s history failed and waits to be tried again.
    #[cfg(test)]
    pub(crate) fn clearing_failed(&self, room: &str) -> bool {
        self.orphans().get(room).is_some_and(Option::is_some)
    }

    /// **Tests only**: a deletion of `room`'s history was started in this run (running, or
    /// failed and waiting).
    #[cfg(test)]
    pub(crate) fn deletion_started(&self, room: &str) -> bool {
        self.orphans().contains_key(room)
    }

    // ------------------------------------------------------------------ hooks

    pub(crate) fn device_connected(&self, device: &str) {
        self.rooms.on_device_connected(device);
    }

    pub(crate) fn device_disconnected(&self, device: &str) {
        self.rooms.on_device_disconnected(device);
        // Its `activity.watch` ends with its last WebSocket (a leaf mutex: fine under the
        // outbox's).
        self.activity_device_gone(device);
        // Its live view too (on a task inside: not under the outbox's mutex).
        self.browser_view_device_gone(device);
    }

    pub(crate) fn stop_for_delete(&self, room: &str) {
        if let Some(h) = self.rooms.get(room) {
            let _ = h.stop();
        }
    }

    /// Memory and the table agree: a stored room that is gone (deleted, also on the PC) is
    /// removed, its process ends and its history is deleted; a stored room that the table does
    /// not have (a write that was reported unknown but reached memory) is brought back
    /// `interrupted` by a task of its own ([`Self::restore`]).
    pub(crate) fn reconcile(self: &Arc<Self>, live: &Arc<Live>) {
        for r in self.missing(live) {
            let (ai, live) = (self.clone(), live.clone());
            self.runtime
                .spawn(async move { ai.restore(&live, r).await });
        }
        // The history of deleted rooms whose clearing failed: again, now and then.
        let retry = self.times().orphan_retry;
        let due: Vec<String> = self
            .orphans()
            .iter()
            .filter(|(_, t)| t.is_some_and(|t| t.elapsed() >= retry))
            .map(|(id, _)| id.clone())
            .collect();
        for id in due {
            self.clear_history(id);
        }
        self.sweep_suspects(live);
        self.tick_answers(live);
    }

    /// Whether `room` is known to have no room record at all: `Some(true)` only if the store's
    /// rooms were read in full and all of them loaded, no record (of any kind, loaded or not)
    /// names it, and it is not in use here (running, being created, being restored, or a deletion
    /// of this run being cleared). `None`: it cannot be known now (fail-safe: keep).
    fn known_unstored(&self, live: &Live, room: &str) -> Option<bool> {
        {
            let g = live.rooms.lock()?;
            if !g.rooms_known_in_full() {
                return None;
            }
            if g.may_be_stored(room) {
                return Some(false);
            }
        }
        let restoring = self
            .restoring
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains(room);
        let in_use = restoring
            || self.rooms.get(room).is_some()
            || self.stored().contains(room)
            || self.orphans().contains_key(room);
        Some(!in_use)
    }

    /// At the start, after the stored rooms are back: rooms with a history that no record names
    /// (deleted while a clearing failed, or before the Bridge stopped) are **noted**, not
    /// deleted (S8 item 0). Nothing is noted if the store's rooms are not known in full (a
    /// record that did not load, a closed state) or the history cannot be listed.
    async fn find_orphans(self: &Arc<Self>, live: &Arc<Live>) {
        let each = self.times().read_each;
        let ids = match tokio::time::timeout(each, self.log.room_ids()).await {
            Ok(Ok(ids)) => ids,
            Ok(Err(_)) | Err(_) => return,
        };
        let now = Instant::now();
        for id in ids {
            match self.known_unstored(live, &id) {
                Some(true) => {
                    tracing::warn!(room = %id, "an AI room's history names a room that is not stored; it is kept for now and deleted later if that stays so");
                    self.suspects().entry(id).or_insert(now);
                }
                Some(false) => {}
                None => {
                    tracing::warn!(
                        "the stored rooms are not known in full; no AI room history is taken for an orphan's in this run"
                    );
                    return;
                }
            }
        }
    }

    /// The noted rooms whose grace is over: those still known to have no record are deleted,
    /// each after its audit entry `historyOrphanCleared room=<id>` was written (no entry, no
    /// deletion: it is tried again after another grace). One that a record names again is
    /// forgotten (kept).
    fn sweep_suspects(self: &Arc<Self>, live: &Arc<Live>) {
        let grace = self.times().orphan_grace;
        let due: Vec<String> = self
            .suspects()
            .iter()
            .filter(|(_, t)| t.elapsed() >= grace)
            .map(|(id, _)| id.clone())
            .collect();
        for id in due {
            match self.known_unstored(live, &id) {
                // Not known now: kept, looked at again later.
                None => continue,
                Some(false) => {
                    self.suspects().remove(&id);
                }
                Some(true) => {
                    self.suspects().remove(&id);
                    if !audit_ok(&id) {
                        tracing::error!("an AI room history with an unusual room id is kept");
                        continue;
                    }
                    let note = bridge_storage::AuditNote {
                        at: OffsetDateTime::now_utc(),
                        event: AuditEvent::HistoryOrphanCleared,
                        device_id: None,
                        detail: Some(format!("room={id}")),
                    };
                    let audit = live.backend.audit(note);
                    let ai = Arc::downgrade(self);
                    let weak_live = Arc::downgrade(live);
                    self.runtime.spawn(async move {
                        let written = audit.await.is_ok();
                        if let (Some(ai), Some(live)) = (ai.upgrade(), weak_live.upgrade()) {
                            ai.after_orphan_audit(&live, id, written);
                        }
                    });
                }
            }
        }
    }

    /// The audit entry `historyOrphanCleared` of `id` was written (or not). The deletion follows
    /// only if the room is **still** known to have no record and to be unused (O1: looked at
    /// again here, a record that came back meanwhile keeps the history); an entry that was not
    /// written notes the room again.
    fn after_orphan_audit(self: &Arc<Self>, live: &Arc<Live>, id: String, written: bool) {
        if !written {
            tracing::error!(room = %id, "the audit entry of an orphaned AI room history was not saved; the history is kept");
            self.suspects().insert(id, Instant::now());
        } else if self.known_unstored(live, &id) == Some(true) {
            tracing::warn!(room = %id, "the history of an AI room that is not stored any more is deleted");
            self.clear_history(id);
        } else {
            tracing::warn!(room = %id, "an AI room history noted as orphaned is named again or in use; it is kept");
        }
        #[cfg(test)]
        self.orphan_followups
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// **Tests only**: how many orphan audit entries were followed up.
    #[cfg(test)]
    pub(crate) fn audit_followups_done(&self) -> usize {
        self.orphan_followups
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Delete the history of a deleted room (bridge-storage `clear_room`), in a task; if that
    /// fails, it is tried again later ([`Self::reconcile`]) and at the next start.
    fn clear_history(self: &Arc<Self>, id: String) {
        self.orphans().insert(id.clone(), None);
        let clearing = self.log.clear_room(id.clone());
        let ai = Arc::downgrade(self);
        self.runtime.spawn(async move {
            let r = clearing.await;
            let Some(ai) = ai.upgrade() else {
                return;
            };
            match r {
                Ok(_) => {
                    ai.orphans().remove(&id);
                }
                Err(e) => {
                    tracing::error!(room = %id, error = %e, "the history of a deleted AI room was not deleted; it is tried again");
                    ai.orphans().insert(id, Some(Instant::now()));
                }
            }
        });
    }

    /// Drops what was deleted; returns the stored rooms to bring back (marked as restoring).
    fn missing(self: &Arc<Self>, live: &Arc<Live>) -> Vec<AiRoomRecord> {
        let groups: Vec<String>;
        let entries: Vec<AiRoomRecord> = {
            let Some(g) = live.rooms.lock() else {
                return Vec::new();
            };
            groups = g.ai_groups().map(|e| e.record.room_id.clone()).collect();
            g.ai_rooms
                .values()
                .map(|e| AiRoomRecord {
                    room_id: e.record.room_id.clone(),
                    name: e.record.name.clone(),
                    profile_id: e.record.profile_id.clone(),
                    cwd_index: e.record.cwd_index.unwrap_or(0),
                    created_by: e.record.creator_device_id.clone(),
                })
                .collect()
        };
        let mut now: BTreeSet<&str> = entries.iter().map(|r| r.room_id.as_str()).collect();
        // An AI chat room has no process, but its history is the room's conversation: it is
        // "stored" while its record is (and cleared once it is gone, below).
        for gid in &groups {
            now.insert(gid);
            self.stored().insert(gid.clone());
        }
        let gone: Vec<String> = self
            .stored()
            .iter()
            .filter(|id| !now.contains(id.as_str()))
            .cloned()
            .collect();
        for id in gone {
            self.stored().remove(&id);
            self.seq_state().drop_room(&id);
            self.unsettled().remove(&id);
            self.lane_sessions.forget(&id);
            // A deleted chat room's relay transcript goes with it.
            self.relay_forget(&id);
            if self.rooms.remove_room(&id).is_some() {
                tracing::info!(room = %id, "an AI room was deleted; its process is ended");
            }
            // The history does not follow the room records (bridge-storage `clear_room`).
            self.clear_history(id);
        }
        let mut restoring = self.restoring.lock().unwrap_or_else(|p| p.into_inner());
        entries
            .into_iter()
            .filter(|r| self.rooms.get(&r.room_id).is_none() && restoring.insert(r.room_id.clone()))
            .collect()
    }

    // ------------------------------------------------------------------ events

    /// The room's events, in order (until the room is gone): screen and activity straight to the
    /// viewers, never waiting; everything else to the sequencer, waiting for room in its queue
    /// (the room's actor waits behind this, at most `CONSUMER_STALL`). `creator` is taken now:
    /// the room may be gone from the table when its last events come (a deleted room's
    /// `aiRoomEnded` still names it).
    fn pump(&self, live: &Arc<Live>, mut events: mpsc::Receiver<AiEvent>, creator: String) {
        let weak = Arc::downgrade(live);
        let tx = self.seq_tx.clone();
        let pumping = self.pumping.clone();
        self.runtime.spawn(async move {
            while let Some(ev) = events.recv().await {
                let _busy = seq::Busy::new(&pumping);
                // An AI talk group lane's activity estimate sees every event, in order (and
                // says whether a lane reply may be read by the room's agents).
                let mut relay = None;
                if let Some(live) = weak.upgrade()
                    && let Some(ai) = live.ai.get().cloned()
                {
                    relay = ai.group_observe(&live, &ev);
                }
                if seq::is_droppable(&ev) {
                    let Some(live) = weak.upgrade() else {
                        return;
                    };
                    let Some(ai) = live.ai.get().cloned() else {
                        return;
                    };
                    ai.forward_now(&live, &creator, ev);
                    continue;
                }
                let item = SeqIn::Event {
                    creator: creator.clone(),
                    ev: Box::new(ev),
                    relay,
                };
                if tx.send(item).await.is_err() {
                    return;
                }
            }
        });
    }

    fn info(&self, live: &Live, h: &AiRoomHandle) -> Info {
        let profile_name = live.rooms.lock().and_then(|g| {
            g.exec
                .registry()
                .get(h.profile_id())
                .map(|p| p.spec().name.clone())
        });
        Info {
            name: h.name().to_owned(),
            profile_id: h.profile_id().to_owned(),
            profile_name,
            shell: h.shell(),
            pty: h.pty_size(),
            emergency: h.emergency(),
        }
    }

    /// Devices with ACL `view` on a stored room; a room being created (no record yet, phase
    /// `validating` to `awaiting_ready`): its creator. A room that was stored and is gone from
    /// the rooms (deleted on the PC, not reconciled yet) and any other room: nobody.
    ///
    /// The phase is read before the rooms mutex, the table of stored ids inside it: a record is
    /// added to the rooms (under that mutex) before the room's phase leaves `awaiting_ready` and
    /// before its id is added to the table, so "not in the rooms, but in the table" is a deletion.
    ///
    /// Of those, only devices with device permission `room.read` (as `room.list`, `sync.request`
    /// and `history.page` need it; S7 review), read from the registry after the rooms mutex.
    fn viewers(&self, live: &Live, room: &str, creator: &str) -> Vec<String> {
        let phase = self.rooms.get(room).map(|h| h.phase());
        let list: Vec<String> = {
            let Some(g) = live.rooms.lock() else {
                return Vec::new();
            };
            // A lane's viewers are its group's, read now (SEC-TALK-04); a lane without its
            // group: nobody.
            let known = g.ai_rooms.contains_key(room) || g.ai_group(room).is_some();
            match known.then_some(()) {
                Some(()) => g
                    .ai_acl(room)
                    .map(|acl| {
                        acl.grants()
                            .filter(|(_, p)| p.contains(&RoomPermission::View))
                            .map(|(d, _)| d.to_owned())
                            .collect()
                    })
                    .unwrap_or_default(),
                None if self.stored().contains(room) => Vec::new(),
                None if is_creating(phase) => vec![creator.to_owned()],
                None => Vec::new(),
            }
        };
        list.into_iter()
            .filter(|d| live.backend.device_has(d, perm::ROOM_READ))
            .collect()
    }

    /// May `device` do what needs `perm` in `room`? Stored: its ACL. Being created: its creator.
    /// Stored but gone from the rooms, or not stored and not being created: nobody (fail-closed).
    fn allowed(&self, live: &Live, h: &AiRoomHandle, device: &str, perm: RoomPermission) -> bool {
        let phase = Some(h.phase());
        let Some(g) = live.rooms.lock() else {
            return false;
        };
        match g.ai_rooms.get(h.room_id()) {
            // A lane: the group's ACL, read now (never a copy; SEC-TALK-04).
            Some(_) => g
                .ai_acl(h.room_id())
                .is_some_and(|acl| acl.allows(device, perm)),
            None if self.stored().contains(h.room_id()) => false,
            None => is_creating(phase) && h.created_by() == device,
        }
    }

    fn lease_json(
        live: &Live,
        holder: Option<&str>,
        expires_ms: Option<u64>,
        device: &str,
    ) -> Value {
        let mut v = json!({"mine": holder == Some(device)});
        if let Some(h) = holder
            && h != device
            && let Some(name) = live.backend.device_name(h)
        {
            v["holderName"] = json!(name);
        }
        if holder.is_some()
            && let Some(at) = expires_ms.and_then(rfc3339_ms)
        {
            v["expiresAt"] = json!(at);
        }
        v
    }

    /// `room.state` of an AI room (design §6.2); `lease` is already made for its device.
    #[allow(clippy::too_many_arguments)]
    fn state_payload(
        room: &str,
        info: &Info,
        phase: Phase,
        generation: u32,
        session_id: Option<&str>,
        input_locked: bool,
        lease: Value,
    ) -> Value {
        json!({
            "v": wire::EVENT_VERSION,
            "roomId": room,
            "kind": "ai",
            "name": info.name,
            "profileId": info.profile_id,
            "profileName": info.profile_name,
            "phase": phase.as_str(),
            "generation": generation,
            "sessionId": session_id,
            "inputLocked": input_locked,
            "emergency": info.emergency,
            "lease": lease,
            "pty": {"rows": info.pty.0, "cols": info.pty.1},
            "access": "workdir",
            "shell": info.shell,
        })
    }

    /// `room.state` from the handle as it is now (a reply, `room.list`, a snapshot).
    fn state_now(&self, live: &Live, h: &AiRoomHandle, device: &str) -> Value {
        let info = self.info(live, h);
        let lease = lease_view_json(live, h.lease_view().as_ref(), device);
        let mut p = Self::state_payload(
            h.room_id(),
            &info,
            h.phase(),
            h.generation(),
            h.session_id().as_deref(),
            h.input_locked(),
            lease,
        );
        // Not stored: as it is now (S7 review: a `history.unavailable` that was not taken).
        p["historyUnavailable"] = json!(h.history_blocked());
        p
    }

    fn state_reply(&self, live: &Live, h: &AiRoomHandle, device: &str, crid: &str) -> ServerEvent {
        ai_event(
            "room.state",
            h.room_id(),
            Some(crid),
            self.state_now(live, h, device),
        )
    }

    // ------------------------------------------------------------------ commands

    fn ai_error(live: &Live, e: &AiError, crid: &str) -> ServerEvent {
        match e {
            AiError::LeaseNotHeld { holder } => {
                let mut p = json!({"code": e.code(), "message": e.code()});
                if let Some(name) = live.backend.device_name(holder) {
                    p["holder"] = json!(name);
                }
                raw_event("error", Some(crid), p)
            }
            // An unknown room looks like a room without the right.
            AiError::NotFound => error(RoomError::PermDenied.code(), Some(crid)),
            _ => error(e.code(), Some(crid)),
        }
    }

    /// The identity check found reasons: the profile needs the PC again (S6b item 4).
    fn mismatch(&self, live: &Live, profile: &str, room: &str, f: &CreateFailed) {
        if f.reasons.is_empty() {
            return;
        }
        let fut =
            live.backend
                .exec_mismatch(profile.to_owned(), room.to_owned(), f.reasons.clone());
        self.runtime.spawn(fut);
    }

    /// The end of a start (creation or restart): `aiRoomStarted`, or `room.create.failed` to the
    /// device that asked.
    #[allow(clippy::too_many_arguments)]
    fn watch_start(
        &self,
        live: &Arc<Live>,
        room: &str,
        profile: &str,
        device: &str,
        generation: u32,
        resume: bool,
        done: oneshot::Receiver<Result<(), CreateFailed>>,
        crid: &str,
    ) {
        let weak = Arc::downgrade(live);
        let (room, profile, device, crid) = (
            room.to_owned(),
            profile.to_owned(),
            device.to_owned(),
            crid.to_owned(),
        );
        self.runtime.spawn(async move {
            let Ok(result) = done.await else {
                return;
            };
            let Some(live) = weak.upgrade() else {
                return;
            };
            match result {
                Ok(()) => {
                    if audit_ok(&room) {
                        let detail = format!(
                            "room={room} generation={generation} resume={}",
                            u8::from(resume)
                        );
                        live.audit(AuditEvent::AiRoomStarted, &device, detail);
                    }
                }
                Err(f) => {
                    if let Some(ai) = live.ai.get() {
                        ai.mismatch(&live, &profile, &room, &f);
                    }
                    live.outbox
                        .send(&device, failed_event(&room, &f, Some(&crid)))
                        .await;
                }
            }
        });
    }

    /// `room.create` naming an execution profile.
    pub(crate) fn create(
        &self,
        live: &Arc<Live>,
        rec: &DeviceRecord,
        raw: &[u8],
        payload: Value,
        envelope_room: Option<&str>,
        crid: &str,
    ) -> ServerEvent {
        let c = Some(crid);
        let invalid = || error(RoomError::Invalid.code(), c);
        // `room.create` names no room.
        if envelope_room.is_some() {
            return invalid();
        }
        if !rec.has(perm::ROOM_CREATE) {
            return error(RoomError::PermDenied.code(), c);
        }
        if wire::check_unique_keys(raw).is_err() {
            return invalid();
        }
        // No `strict`, no path, argument, environment or folder: unknown fields are refused.
        let Ok(p) = serde_json::from_value::<AiRoomCreate>(payload) else {
            return invalid();
        };
        if check_id(&p.profile_id).is_err()
            || p.name.len() > bridge_rooms::room::MAX_NAME_BYTES
            || !bridge_protocol::text::is_valid_name(&p.name)
        {
            return invalid();
        }
        let device = rec.device_id.as_str();
        if !live.limiter().may_create_room(device, Instant::now()) {
            return error(RoomError::RateLimited.code(), c);
        }
        let Some(room_id) = new_id("room-") else {
            return error(RoomError::Internal.code(), c);
        };
        let Some((total, of_device)) = live.rooms.lock().map(|g| g.room_counts(device)) else {
            return error(RoomError::Internal.code(), c);
        };
        let request = CreateRequest {
            room_id: room_id.clone(),
            name: p.name,
            profile_id: p.profile_id.clone(),
            cwd_index: p.cwd_index,
            device_id: device.to_owned(),
            counts: RoomCounts { total, of_device },
        };
        match self.rooms.create_ai_room(request) {
            Err(f) => {
                self.mismatch(live, &p.profile_id, &room_id, &f);
                failed_event(&room_id, &f, c)
            }
            Ok(st) => {
                self.pump(live, st.events, device.to_owned());
                self.watch_start(
                    live,
                    &room_id,
                    &p.profile_id,
                    device,
                    1,
                    false,
                    st.done,
                    crid,
                );
                self.state_reply(live, &st.handle, device, crid)
            }
        }
    }

    /// One room command's answer. An answer about an AI talk group lane (`room.ready`,
    /// `message.key`, `interaction.input`, lease, … on the lane id) names its group and agent,
    /// like every lane frame (PROTOCOL §12.3).
    fn command(
        &self,
        live: &Arc<Live>,
        rec: &DeviceRecord,
        raw: &[u8],
        cmd: ClientCommand,
        envelope_room: Option<&str>,
        crid: &str,
    ) -> ServerEvent {
        let mut ev = self.command_inner(live, rec, raw, cmd, envelope_room, crid);
        if let Some(room) = ev.room_id.clone()
            && ev.payload.get("roomId").and_then(Value::as_str) == Some(room.as_str())
        {
            self.tag_lane_payload(live, &room, &mut ev.payload);
        }
        ev
    }

    fn command_inner(
        &self,
        live: &Arc<Live>,
        rec: &DeviceRecord,
        raw: &[u8],
        cmd: ClientCommand,
        envelope_room: Option<&str>,
        crid: &str,
    ) -> ServerEvent {
        let c = Some(crid);
        let device = rec.device_id.as_str();
        if !live.limiter().may_send_frame(device, Instant::now()) {
            return error(RoomError::RateLimited.code(), c);
        }
        if wire::check_unique_keys(raw).is_err() {
            return error(RoomError::Invalid.code(), c);
        }
        // Envelope and payload name the same room (PROTOCOL §11.1).
        let room = match (envelope_room, cmd.payload_room_id()) {
            (Some(e), Some(p)) if e != p => return error(RoomError::Invalid.code(), c),
            (Some(r), _) | (None, Some(r)) => r.to_owned(),
            (None, None) => return error(RoomError::Invalid.code(), c),
        };
        if !rec.has(perm::ROOM_WRITE) {
            return error(RoomError::PermDenied.code(), c);
        }
        // The AI talk group's room: only `message.send` (routed by the server, PROTOCOL §12).
        if self.is_group_room(live, &room) {
            return match cmd {
                ClientCommand::MessageSend(m) => {
                    self.group_message_send(live, rec, &room, m, crid, None)
                }
                ClientCommand::MessageKey(k) => {
                    if !self.group_allows(live, &room, device, RoomPermission::Exec) {
                        return error(RoomError::PermDenied.code(), c);
                    }
                    self.group_key(live, device, &k, crid)
                }
                _ => error(RoomError::Invalid.code(), c),
            };
        }
        // Attachments go to an AI chat room only (a lane id, an old 1:1 room: design
        // `attachments.md` §0).
        if let ClientCommand::MessageSend(m) = &cmd
            && m.attachments.is_some()
        {
            return error("attach.denied", c);
        }
        // `agentId`/`project` name a group agent: only with the group's id.
        if let ClientCommand::MessageKey(k) = &cmd
            && (k.agent_id.is_some() || k.project.is_some())
        {
            return error(RoomError::Invalid.code(), c);
        }
        // A lane is driven through the group: no direct message, start, stop on its id (the
        // agent's own prompts, keys, size and lease work, with the group's ACL).
        if self.is_lane_room(live, &room)
            && matches!(
                cmd,
                ClientCommand::MessageSend(_)
                    | ClientCommand::RoomStart(_)
                    | ClientCommand::RoomStop(_)
            )
        {
            return error(RoomError::PermDenied.code(), c);
        }
        let need = match &cmd {
            ClientCommand::RoomReady(_)
            | ClientCommand::RoomStart(_)
            | ClientCommand::RoomStop(_) => RoomPermission::Connect,
            _ => RoomPermission::Exec,
        };
        let Some(h) = self.rooms.get(&room) else {
            return error(RoomError::PermDenied.code(), c);
        };
        if !self.allowed(live, &h, device, need) {
            return error(RoomError::PermDenied.code(), c);
        }
        let result = match cmd {
            ClientCommand::MessageSend(m) => return self.message_send(live, &h, device, m, crid),
            ClientCommand::InteractionInput(i) => {
                return self.interaction(live, rec, &h, i, crid);
            }
            ClientCommand::RoomStart(s) => return self.start(live, &h, device, s.resume, crid),
            ClientCommand::MessageKey(k) => h.send_key(device, &k.key),
            ClientCommand::RoomResize(r) => h.resize(device, r.rows, r.cols),
            ClientCommand::RoomReady(r) => h.confirm_ready_session(r.generation, &r.session_id),
            ClientCommand::RoomStop(_) => h.stop(),
            // A group lane: an orchestrator run's (system) lease is never taken through the
            // lane's id; the run is ended through the group.
            ClientCommand::LeaseAcquire(l) => (if self.is_lane_room(live, &room) {
                h.acquire_lease_keep_system(device, l.takeover)
            } else {
                h.acquire_lease(device, l.takeover)
            })
            .map(|previous| {
                if let Some(p) = previous
                    && audit_ok(&room)
                    && audit_ok(&p)
                {
                    live.audit(
                        AuditEvent::LeaseTakeover,
                        device,
                        format!("room={room} previous={p}"),
                    );
                }
            }),
            ClientCommand::LeaseRelease(_) => {
                if h.release_lease(device) {
                    Ok(())
                } else {
                    Err(AiError::LeaseNotHeld {
                        holder: h.lease_holder().unwrap_or_default(),
                    })
                }
            }
            _ => return error(RoomError::NotImplemented.code(), c),
        };
        match result {
            Ok(()) => self.state_reply(live, &h, device, crid),
            Err(e) => Self::ai_error(live, &e, crid),
        }
    }

    /// `message.send`: the room checks the text (size, one line in a shell room) and takes the
    /// lease if it is free. The answer is `message.accepted{messageId, state:"accepted"}`;
    /// `message.user` (a secret's text never) and `message.delivery{queued}` follow through the
    /// sequencer, to every viewer, in that order, and only once both are recorded is the text
    /// written to the child (S7).
    fn message_send(
        &self,
        live: &Arc<Live>,
        h: &AiRoomHandle,
        device: &str,
        m: MessageSend,
        crid: &str,
    ) -> ServerEvent {
        let MessageSend { text, secret, .. } = m;
        let Some(message_id) = new_id("msg-") else {
            return error(RoomError::Internal.code(), Some(crid));
        };
        // In the book before the room has it: the sequencer's state updates find it.
        self.book().insert(device, crid, h.room_id(), &message_id);
        let sent = h.send_message(device, &message_id, Some(crid), &text, secret);
        if secret {
            // Best effort: this copy is wiped; the queued one goes when it is written.
            let mut bytes = text.into_bytes();
            bytes.fill(0);
            std::hint::black_box(&bytes);
        }
        if let Err(e) = sent {
            self.book().remove(device, crid);
            return Self::ai_error(live, &e, crid);
        }
        seq::accepted_event(h.room_id(), &message_id, "accepted", None, false, crid)
    }

    /// `interaction.input`: an `optionId` is an answer to a detected prompt (S9, `approve.rs`:
    /// `room.approve`, the server's bytes, a signature for an allow answer); `text` is typed text,
    /// its bytes made here, controls removed like a message's. Exactly one of the two.
    fn interaction(
        &self,
        live: &Arc<Live>,
        rec: &DeviceRecord,
        h: &AiRoomHandle,
        i: InteractionInput,
        crid: &str,
    ) -> ServerEvent {
        let c = Some(crid);
        let device = rec.device_id.as_str();
        let text = match (i.option_id, i.text) {
            (Some(option), None) => {
                return self.interaction_option(live, rec, h, &i.interaction_id, &option, crid);
            }
            (None, Some(text)) => text,
            _ => return error(RoomError::Invalid.code(), c),
        };
        let mode = InputMode {
            bracketed_paste: false,
            shell: h.shell(),
        };
        let bytes = match text_to_input(&text, mode) {
            Ok(b) => b,
            Err(InputError::TooLarge) => return error(AiError::TooLarge.code(), c),
            Err(InputError::MultiLine) => return error(AiError::Invalid.code(), c),
        };
        match h.send_interaction_reply(device, &i.interaction_id, bytes) {
            Ok(()) => self.state_reply(live, h, device, crid),
            Err(e) => Self::ai_error(live, &e, crid),
        }
    }

    /// `room.start{resume}`: explicit only. The folder stored with the room must still be the
    /// profile's choice at its index; it never runs in a folder taken from the record alone.
    fn start(
        &self,
        live: &Arc<Live>,
        h: &AiRoomHandle,
        device: &str,
        resume: bool,
        crid: &str,
    ) -> ServerEvent {
        let c = Some(crid);
        let folder_moved = live.rooms.lock().is_none_or(|g| {
            // No record (deleted on the PC, not reconciled yet): never start from what is left.
            let Some(e) = g.ai_rooms.get(h.room_id()) else {
                return true;
            };
            match g.exec.active_spec(h.profile_id()) {
                // The profile's own refusal follows from the start.
                None => false,
                Some(spec) => {
                    spec.cwd_choices.get(usize::from(h.cwd_index()))
                        != e.record.cwd_canonical.as_ref()
                }
            }
        });
        if folder_moved {
            return error(crate::rooms::ai::FailCode::ExecCwd.code(), c);
        }
        match self.rooms.start(h.room_id(), device, resume) {
            Ok(done) => {
                self.watch_start(
                    live,
                    h.room_id(),
                    h.profile_id(),
                    device,
                    h.generation(),
                    resume,
                    done,
                    crid,
                );
                self.state_reply(live, h, device, crid)
            }
            Err(StartRefused::Room(e)) => Self::ai_error(live, &e, crid),
            Err(StartRefused::Failed(f)) => {
                self.mismatch(live, h.profile_id(), h.room_id(), &f);
                failed_event(h.room_id(), &f, c)
            }
        }
    }

    /// Every AI room for the PC's activity view (J3, B5): ids, names, the phase and since when,
    /// how many approval requests wait. Never a message, an output or a prompt's text.
    pub(crate) fn activity(&self, live: &Live) -> Vec<AiActivity> {
        let pending = self.approvals.pending_by_room(OffsetDateTime::now_utc());
        let handles = self.rooms.handles();
        let names: BTreeMap<String, String> = match live.rooms.lock() {
            Some(g) => handles
                .iter()
                .filter_map(|h| {
                    g.exec
                        .registry()
                        .get(h.profile_id())
                        .map(|p| (h.profile_id().to_owned(), p.spec().name.clone()))
                })
                .collect(),
            None => BTreeMap::new(),
        };
        handles
            .iter()
            .map(|h| {
                let (phase, since_ms) = h.phase_since();
                AiActivity {
                    room_id: h.room_id().to_owned(),
                    name: h.name().to_owned(),
                    profile_id: h.profile_id().to_owned(),
                    profile_name: names.get(h.profile_id()).cloned(),
                    creator: h.created_by().to_owned(),
                    phase,
                    since_ms,
                    pending_approvals: pending.get(h.room_id()).copied().unwrap_or(0),
                    lease_holder: h.lease_holder(),
                }
            })
            .collect()
    }

    /// The PC owner ends every AI CLI process (J4). See `AiRooms::end_all`.
    pub(crate) fn end_all(&self) -> usize {
        self.rooms.end_all()
    }

    /// `room.list` entries: stored rooms with ACL `view`, and rooms `device` is creating.
    pub(crate) fn list(&self, live: &Live, device: &str) -> Vec<Value> {
        // Phases first (see `viewers`), then one look at the rooms and the table of stored ids.
        let handles: Vec<(AiRoomHandle, Phase)> = self
            .rooms
            .handles()
            .into_iter()
            .map(|h| {
                let phase = h.phase();
                (h, phase)
            })
            .collect();
        let shown: Vec<AiRoomHandle> = {
            let Some(g) = live.rooms.lock() else {
                return Vec::new();
            };
            handles
                .into_iter()
                .filter(|(h, phase)| match g.ai_rooms.get(h.room_id()) {
                    // Lanes are never listed: the phone sees them only through the group
                    // (`participant.state.laneId`, lane events; T70).
                    Some(e) if e.record.group_id.is_some() => false,
                    Some(e) => e.acl.allows(device, RoomPermission::View),
                    None if self.stored().contains(h.room_id()) => false,
                    None => is_creating(Some(*phase)) && h.created_by() == device,
                })
                .map(|(h, _)| h)
                .collect()
        };
        let mut out: Vec<Value> = shown
            .iter()
            .map(|h| self.state_now(live, h, device))
            .collect();
        // The AI talk group (kind `ai_group`), with its participants, for a device with `view`.
        out.extend(self.group_list_entry(live, device));
        out
    }
}

fn lease_view_json(live: &Live, lease: Option<&LeaseView>, device: &str) -> Value {
    AiLive::lease_json(
        live,
        lease.map(|l| l.holder_device_id.as_str()),
        lease.map(|l| l.expires_at_ms),
        device,
    )
}

fn delivery_payload(room: &str, key: &str, id: &str, state: DeliveryState) -> Value {
    let mut p = json!({
        "v": wire::EVENT_VERSION,
        "roomId": room,
        key: id,
        "state": state.as_str(),
    });
    if let DeliveryState::Failed(r) = state {
        p["reason"] = json!(r.as_str());
    }
    p
}
