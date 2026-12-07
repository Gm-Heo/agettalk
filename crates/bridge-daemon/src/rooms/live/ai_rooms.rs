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
//!
//! A room that is being created (no record, phase `validating` to `awaiting_ready`) has no ACL:
//! only its creator may use it. A room whose id is in the stored table but not in
//! `RoomsState::ai_rooms` (deleted on the PC, not reconciled yet) is closed to everyone
//! (fail-closed), and so is any room that is neither stored nor being created.
//!
//! # Events (no `seq` until S7)
//! Each room's events go, in order, to the devices whose ACL has `view` (a room being created:
//! its creator). Every device has a delivery task and a bounded queue of its own: one that reads
//! nothing holds up only itself (its queue fills and its events are dropped, logged), never the
//! other viewers or the room's actor. `room.state` is made per device (`lease.mine`,
//! `expiresAt`). `lease.lost` goes to the previous holder only, and only while it still has
//! `view`; `room.create.failed` to the requesting device only. The raw text
//! of an output chunk (`AiEvent::RawOutput`) is not sent: `screen.snapshot` carries the screen
//! until S8 assembles messages.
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

use std::collections::{BTreeSet, HashMap};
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
use tokio::sync::{mpsc, oneshot};

use super::{ChangeDone, ChangeOutcome, ChangeRequest, Live, error, new_id, raw_event};
use crate::rooms::ai::{
    ActivityState, AiDeps, AiError, AiEvent, AiLimits, AiRoomHandle, AiRoomRecord, AiRooms,
    CreateFailed, CreateRequest, DeliveryState, EnvLookup, Launcher, LeaseView, PersistError,
    Phase, RoomCounts, RoomPersist, StartRefused,
};

/// The capability that `hello` announces once AI rooms are enabled (PROTOCOL §11.1).
pub(crate) const AI_CAPABILITY: &str = "ai.v1";

/// How long a room's actor waits for the store write of its record.
const PERSIST_WAIT: Duration = Duration::from_secs(120);

/// What one device's delivery task still has to send.
const DEVICE_QUEUE: usize = 256;

/// A delivery task that had nothing to send for this long ends (a new one starts when needed).
const DEVICE_IDLE: Duration = Duration::from_secs(60);

/// One event for one device.
enum Out {
    /// Lifecycle: waits for the device's WebSockets (up to the outbox's own limit), but only in
    /// the device's own task, so a slow device never holds up another device or the room.
    Wait(ServerEvent),
    /// Screen and activity: never waits; the newest state replaces what was missed.
    Drop(ServerEvent),
}

type DeviceQueues = Arc<Mutex<HashMap<String, mpsc::Sender<Out>>>>;

/// The AI rooms of the bridge, as the WebSockets see them.
pub(crate) struct AiLive {
    pub(crate) rooms: AiRooms,
    /// Rooms whose record is on disk (stored when they became active, or restored at start). One
    /// that leaves `RoomsState::ai_rooms` (deleted, also on the PC) leaves the table.
    stored: Mutex<BTreeSet<String>>,
    /// One delivery task and small bounded queue per device (all rooms of a device share it, so
    /// its events stay in order). A full queue drops the event for that device only (logged).
    devices: DeviceQueues,
    runtime: tokio::runtime::Handle,
}

/// A room that is being created has no record and no ACL (its creator only).
fn is_creating(phase: Option<Phase>) -> bool {
    matches!(
        phase,
        Some(Phase::Validating | Phase::Starting | Phase::AwaitingReady)
    )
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
    /// (design §4.4). A room whose profile is gone or needs the PC loads anyway; only its start
    /// is refused. Call from the runtime.
    pub(crate) fn enable_ai(
        self: &Arc<Self>,
        launcher: Arc<dyn Launcher>,
        clock: Arc<dyn Clock>,
        env: EnvLookup,
    ) -> bool {
        let runtime = tokio::runtime::Handle::current();
        let persist = Arc::new(StorePersist {
            live: Arc::downgrade(self),
            runtime: runtime.clone(),
        });
        let rooms = AiRooms::new(AiDeps {
            clock,
            launcher,
            profiles: self.rooms.clone(),
            persist,
            limits: Arc::new(Mutex::new(AiLimits::new())),
            env,
        });
        let ai = Arc::new(AiLive {
            rooms,
            stored: Mutex::new(BTreeSet::new()),
            devices: Arc::new(Mutex::new(HashMap::new())),
            runtime,
        });
        if self.ai.set(ai.clone()).is_err() {
            return false;
        }
        // A lock from before the start (or one that came while this ran) holds for every room.
        ai.rooms.sync_emergency(|| self.backend.emergency_locked());
        ai.reconcile(self);
        true
    }

    /// An AI room command (PROTOCOL §11.3). `None`: AI rooms are not enabled.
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

    /// `hello.capabilities`: the room protocol's, and `ai.v1` once AI rooms are on.
    pub(crate) fn capabilities(&self) -> Vec<&'static str> {
        let mut caps = wire::CAPABILITIES.to_vec();
        if self.ai.get().is_some() {
            caps.push(AI_CAPABILITY);
        }
        caps
    }
}

impl AiLive {
    fn stored(&self) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
        self.stored.lock().unwrap_or_else(|p| p.into_inner())
    }

    // ------------------------------------------------------------------ hooks

    pub(crate) fn device_connected(&self, device: &str) {
        self.rooms.on_device_connected(device);
    }

    pub(crate) fn device_disconnected(&self, device: &str) {
        self.rooms.on_device_disconnected(device);
    }

    pub(crate) fn stop_for_delete(&self, room: &str) {
        if let Some(h) = self.rooms.get(room) {
            let _ = h.stop();
        }
    }

    /// Memory and the table agree: a stored room that is gone (deleted, also on the PC) is
    /// removed and its process ends; a stored room that the table does not have (restored at
    /// start, or a write that was reported unknown but reached memory) is added `interrupted`.
    pub(crate) fn reconcile(&self, live: &Arc<Live>) {
        let entries: Vec<AiRoomRecord> = {
            let Some(g) = live.rooms.lock() else {
                return;
            };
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
        let now: BTreeSet<&str> = entries.iter().map(|r| r.room_id.as_str()).collect();
        let gone: Vec<String> = self
            .stored()
            .iter()
            .filter(|id| !now.contains(id.as_str()))
            .cloned()
            .collect();
        for id in gone {
            self.stored().remove(&id);
            if self.rooms.remove_room(&id).is_some() {
                tracing::info!(room = %id, "an AI room was deleted; its process is ended");
            }
        }
        for r in entries {
            if self.rooms.get(&r.room_id).is_some() {
                continue;
            }
            let id = r.room_id.clone();
            let creator = r.created_by.clone();
            match self.rooms.register_interrupted(r) {
                Ok((_, events)) => {
                    self.stored().insert(id.clone());
                    self.pump(live, events, creator);
                }
                Err(_) => {
                    tracing::error!(room = %id, "a stored AI room could not be restored");
                }
            }
        }
    }

    // ------------------------------------------------------------------ events

    /// The room's events, in order, to the devices that may see them (until the room is gone).
    /// `creator` is taken now: the room may be gone from the table when its last events come (a
    /// deleted room's `aiRoomEnded` still names it).
    fn pump(&self, live: &Arc<Live>, mut events: mpsc::Receiver<AiEvent>, creator: String) {
        let weak = Arc::downgrade(live);
        self.runtime.spawn(async move {
            while let Some(ev) = events.recv().await {
                let Some(live) = weak.upgrade() else {
                    return;
                };
                let Some(ai) = live.ai.get().cloned() else {
                    return;
                };
                ai.forward(&live, &creator, ev);
            }
        });
    }

    /// Hand `out` to the device's delivery task. Never waits: a full queue drops the event of
    /// this device only (logged). A droppable event is also refused while the queue is half full,
    /// so screens can't crowd out lifecycle events.
    fn deliver(&self, live: &Arc<Live>, device: &str, out: Out) {
        let mut out = out;
        for _ in 0..2 {
            let tx = self.device_queue(live, device);
            if matches!(out, Out::Drop(_)) && tx.capacity() < DEVICE_QUEUE / 2 {
                return;
            }
            match tx.try_send(out) {
                Ok(()) => return,
                Err(mpsc::error::TrySendError::Full(o)) => {
                    let (Out::Wait(ev) | Out::Drop(ev)) = &o;
                    tracing::warn!(device = %device, kind = %ev.kind, "AI room event dropped: the device's queue is full");
                    return;
                }
                // The task ended (idle) just now: a new one on the second round.
                Err(mpsc::error::TrySendError::Closed(o)) => out = o,
            }
        }
    }

    fn device_queue(&self, live: &Arc<Live>, device: &str) -> mpsc::Sender<Out> {
        let mut map = self.devices.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(tx) = map.get(device)
            && !tx.is_closed()
        {
            return tx.clone();
        }
        let (tx, rx) = mpsc::channel(DEVICE_QUEUE);
        map.insert(device.to_owned(), tx.clone());
        let (weak, devices, device, own) = (
            Arc::downgrade(live),
            self.devices.clone(),
            device.to_owned(),
            tx.clone(),
        );
        self.runtime
            .spawn(device_task(weak, devices, device, own, rx));
        tx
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
    fn viewers(&self, live: &Live, room: &str, creator: &str) -> Vec<String> {
        let phase = self.rooms.get(room).map(|h| h.phase());
        let Some(g) = live.rooms.lock() else {
            return Vec::new();
        };
        match g.ai_rooms.get(room) {
            Some(e) => e
                .acl
                .grants()
                .filter(|(_, p)| p.contains(&RoomPermission::View))
                .map(|(d, _)| d.to_owned())
                .collect(),
            None if self.stored().contains(room) => Vec::new(),
            None if is_creating(phase) => vec![creator.to_owned()],
            None => Vec::new(),
        }
    }

    /// May `device` do what needs `perm` in `room`? Stored: its ACL. Being created: its creator.
    /// Stored but gone from the rooms, or not stored and not being created: nobody (fail-closed).
    fn allowed(&self, live: &Live, h: &AiRoomHandle, device: &str, perm: RoomPermission) -> bool {
        let phase = Some(h.phase());
        let Some(g) = live.rooms.lock() else {
            return false;
        };
        match g.ai_rooms.get(h.room_id()) {
            Some(e) => e.acl.allows(device, perm),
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
    fn state_payload(
        room: &str,
        info: &Info,
        phase: Phase,
        generation: u32,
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
            "inputLocked": input_locked,
            "emergency": info.emergency,
            "lease": lease,
            "pty": {"rows": info.pty.0, "cols": info.pty.1},
            "access": "workdir",
            "shell": info.shell,
        })
    }

    /// `room.state` from the handle as it is now (a reply, `room.list`).
    fn state_now(&self, live: &Live, h: &AiRoomHandle, device: &str) -> Value {
        let info = self.info(live, h);
        let lease = lease_view_json(live, h.lease_view().as_ref(), device);
        Self::state_payload(
            h.room_id(),
            &info,
            h.phase(),
            h.generation(),
            h.input_locked(),
            lease,
        )
    }

    fn state_reply(&self, live: &Live, h: &AiRoomHandle, device: &str, crid: &str) -> ServerEvent {
        ai_event(
            "room.state",
            h.room_id(),
            Some(crid),
            self.state_now(live, h, device),
        )
    }

    fn forward(&self, live: &Arc<Live>, creator: &str, ev: AiEvent) {
        match ev {
            AiEvent::RoomState {
                room_id,
                phase,
                generation,
                input_locked,
                lease,
            } => {
                let Some(h) = self.rooms.get(&room_id) else {
                    return;
                };
                let info = self.info(live, &h);
                for d in self.viewers(live, &room_id, creator) {
                    let lease = lease_view_json(live, lease.as_ref(), &d);
                    let p = Self::state_payload(
                        &room_id,
                        &info,
                        phase,
                        generation,
                        input_locked,
                        lease,
                    );
                    self.deliver(
                        live,
                        &d,
                        Out::Wait(ai_event("room.state", &room_id, None, p)),
                    );
                }
            }
            AiEvent::MessageDelivery {
                room_id,
                message_id,
                state,
            } => {
                let p = delivery_payload(&room_id, "messageId", &message_id, state);
                self.to_viewers(live, creator, &room_id, "message.delivery", p);
            }
            // Until S9 maps interaction states: the delivery of a typed answer.
            AiEvent::InteractionDelivery {
                room_id,
                request_id,
                state,
            } => {
                let p = delivery_payload(&room_id, "requestId", &request_id, state);
                self.to_viewers(live, creator, &room_id, "interaction.resolved", p);
            }
            AiEvent::SessionEnded {
                room_id,
                generation,
                exit_code,
                reason,
            } => {
                // Also for a room that is already gone from the table (a deleted one).
                let mut detail = format!(
                    "room={room_id} generation={generation} reason={}",
                    reason.as_str()
                );
                if let Some(c) = exit_code {
                    detail.push_str(&format!(" exit={c}"));
                }
                if audit_ok(&room_id) {
                    live.audit(AuditEvent::AiRoomEnded, creator, detail);
                }
                let mut p = json!({
                    "v": wire::EVENT_VERSION,
                    "roomId": room_id,
                    "generation": generation,
                    "reason": reason.as_str(),
                });
                if let Some(c) = exit_code {
                    p["exitCode"] = json!(c);
                }
                self.to_viewers(live, creator, &room_id, "session.ended", p);
            }
            AiEvent::RoomActivity {
                room_id,
                state,
                since_ms,
            } => {
                let p = json!({
                    "v": wire::EVENT_VERSION,
                    "roomId": room_id,
                    "state": match state {
                        ActivityState::Output => "output",
                        ActivityState::Quiet => "quiet",
                    },
                    "sinceMs": since_ms,
                });
                self.to_viewers_now(live, creator, &room_id, "room.activity", p);
            }
            AiEvent::ScreenSnapshot {
                room_id,
                generation,
                rev,
                rows,
                cursor,
                alt,
            } => {
                let rows: Vec<Value> = rows
                    .into_iter()
                    .map(|r| json!({"i": r.i, "text": r.text}))
                    .collect();
                let p = json!({
                    "v": wire::EVENT_VERSION,
                    "roomId": room_id,
                    "generation": generation,
                    "rev": rev,
                    "rows": rows,
                    "cursor": {"row": cursor.0, "col": cursor.1},
                    "alt": alt,
                });
                self.to_viewers_now(live, creator, &room_id, "screen.snapshot", p);
            }
            // S8 turns output into messages (and reports their gaps as `stream.gap`); the screen
            // goes out as `screen.snapshot`.
            AiEvent::RawOutput { .. } | AiEvent::OutputGap { .. } => {}
            AiEvent::LeaseLost {
                room_id,
                previous_holder,
                by_device_id,
            } => {
                let mut p = json!({"v": wire::EVENT_VERSION, "roomId": room_id});
                if let Some(name) = live.backend.device_name(&by_device_id) {
                    p["byDeviceName"] = json!(name);
                }
                // Only to a device that may still see the room (its view was taken back, or it
                // never had it).
                if self
                    .viewers(live, &room_id, creator)
                    .contains(&previous_holder)
                {
                    self.deliver(
                        live,
                        &previous_holder,
                        Out::Wait(ai_event("lease.lost", &room_id, None, p)),
                    );
                }
            }
        }
    }

    /// Lifecycle events to every viewer: each waits in its own device's queue.
    fn to_viewers(&self, live: &Arc<Live>, creator: &str, room: &str, kind: &str, p: Value) {
        for d in self.viewers(live, room, creator) {
            self.deliver(live, &d, Out::Wait(ai_event(kind, room, None, p.clone())));
        }
    }

    /// Droppable events (screen, activity): never wait for a slow WebSocket.
    fn to_viewers_now(&self, live: &Arc<Live>, creator: &str, room: &str, kind: &str, p: Value) {
        for d in self.viewers(live, room, creator) {
            self.deliver(live, &d, Out::Drop(ai_event(kind, room, None, p.clone())));
        }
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

    fn command(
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
                return self.interaction(live, &h, device, i, crid);
            }
            ClientCommand::RoomStart(s) => return self.start(live, &h, device, s.resume, crid),
            ClientCommand::MessageKey(k) => h.send_key(device, &k.key),
            ClientCommand::RoomResize(r) => h.resize(device, r.rows, r.cols),
            ClientCommand::RoomReady(r) => h.confirm_ready(r.generation),
            ClientCommand::RoomStop(_) => h.stop(),
            ClientCommand::LeaseAcquire(l) => h.acquire_lease(device, l.takeover).map(|previous| {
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
    /// lease if it is free. `message.user` goes to the room's viewers; a secret's text never does.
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
        let sent = h.send_text(device, &message_id, &text, secret);
        let mut p = json!({
            "v": wire::EVENT_VERSION,
            "roomId": h.room_id(),
            "messageId": message_id,
            "deviceId": device,
            "clientRequestId": crid,
        });
        if secret {
            p["redacted"] = json!(true);
            // Best effort: this copy is wiped; the queued one goes when it is written.
            let mut bytes = text.into_bytes();
            bytes.fill(0);
            std::hint::black_box(&bytes);
        } else {
            p["text"] = json!(text);
        }
        if let Err(e) = sent {
            return Self::ai_error(live, &e, crid);
        }
        let room = h.room_id();
        for d in self.viewers(live, room, h.created_by()) {
            if d != device {
                self.deliver(
                    live,
                    &d,
                    Out::Wait(ai_event("message.user", room, None, p.clone())),
                );
            }
        }
        ai_event("message.user", room, Some(crid), p)
    }

    /// `interaction.input`: typed text only until S9 maps options (`optionId` is refused). The
    /// bytes are made here, controls removed like a message's.
    fn interaction(
        &self,
        live: &Live,
        h: &AiRoomHandle,
        device: &str,
        i: InteractionInput,
        crid: &str,
    ) -> ServerEvent {
        let c = Some(crid);
        let Some(text) = i.text else {
            return error(RoomError::NotImplemented.code(), c);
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
                    Some(e) => e.acl.allows(device, RoomPermission::View),
                    None if self.stored().contains(h.room_id()) => false,
                    None => is_creating(Some(*phase)) && h.created_by() == device,
                })
                .map(|(h, _)| h)
                .collect()
        };
        shown
            .iter()
            .map(|h| self.state_now(live, h, device))
            .collect()
    }
}

/// One device's deliveries, in order. Only this task waits for the device's WebSockets.
async fn device_task(
    live: Weak<Live>,
    devices: DeviceQueues,
    device: String,
    own: mpsc::Sender<Out>,
    mut rx: mpsc::Receiver<Out>,
) {
    async fn send(live: &Weak<Live>, device: &str, out: Out) -> bool {
        let Some(live) = live.upgrade() else {
            return false;
        };
        match out {
            Out::Wait(ev) => {
                let sending = live.outbox.send(device, ev);
                drop(live);
                sending.await;
            }
            Out::Drop(ev) => live.outbox.try_send(device, ev),
        }
        true
    }
    let mut alive = true;
    while alive {
        match tokio::time::timeout(DEVICE_IDLE, rx.recv()).await {
            Ok(Some(out)) => alive = send(&live, &device, out).await,
            _ => break,
        }
    }
    // Close first: a producer that still holds the sender gets `Closed` and starts a new task.
    rx.close();
    while alive && let Ok(out) = rx.try_recv() {
        alive = send(&live, &device, out).await;
    }
    let mut map = devices.lock().unwrap_or_else(|p| p.into_inner());
    if map.get(&device).is_some_and(|t| t.same_channel(&own)) {
        map.remove(&device);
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
