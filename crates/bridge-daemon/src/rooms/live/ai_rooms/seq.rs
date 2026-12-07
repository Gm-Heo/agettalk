//! The AI rooms' sequencer, replay and `history.page` (design §5, PROTOCOL §11.2-§11.4; S7).
//!
//! # Sequencer
//! One task for all rooms. Each room's pump hands it the room's lifecycle events in order
//! (bounded queue [`SEQ_QUEUE`]; a pump waits for room there, and the room's actor waits behind
//! the pump, at most `CONSUMER_STALL`: S6a note 1). Per batch (at most [`BATCH`]):
//!
//! 1. Decide what is **persistent**: a stored room's `message.user`, `message.delivery`,
//!    `interaction.resolved`, `session.ended`, and its `room.state` when the phase or the
//!    generation changed. A room being created (not stored) has nothing persistent, nor has
//!    `lease.lost`.
//! 2. `append_many` (one commit for the batch, at most [`COMMIT_WAIT`]).
//! 3. In order: an event that was **not** committed is never sent: the room's input is locked
//!    (`AiRoomHandle::history_failed`, queue failed `history_unavailable`, the process keeps
//!    running: S6a note 2) and its viewers get `history.unavailable` once. Everything else goes
//!    with its `sequence` (`null` if not persistent) to every WebSocket of each viewer, without
//!    waiting ([`super::super::Outbox::try_send_ai`]): one that does not take it is told
//!    `sync.gap` and catches up with `sync.request` (S6a notes 3, 4).
//!
//! `message.user` comes right before its `message.delivery{queued}` (one actor step), so they
//! are ordered by one sequence. The room writes a message to the child only after both were
//! committed (`AiRoomHandle::input_recorded`): what was written is always in the history.
//!
//! # Replay (`sync.request`)
//! W = the last committed sequence when the request is handled (the WebSocket's live queue was
//! registered at `hello`, so nothing after W is missed). No or another epoch, `afterSequence > W`
//! or before the global floor: a `sync.snapshot` for every room the device may `view`. Else
//! rooms whose own floor is above `afterSequence + 1` get a snapshot, the others are replayed
//! (`afterSequence+1..=W`, frames of at most 200 KiB, `view` checked again for every frame: a
//! room whose `view` was taken back is dropped at once). A room with a damaged row is dropped
//! from the replay and gets a snapshot (S4b L3). Then `sync.complete{sequence: W}`; the WebSocket
//! drops live events with a sequence up to W (they were in the replay).
//!
//! # Reads (S4b L4)
//! The history has one worker for reads and writes, and exclusive locking (no second connection
//! can be opened). Reads are bounded instead: replays and `history.page` share [`READ_SLOTS`]
//! (a request that waits longer than [`READ_WAIT`] is `rate.limited`), a page is at most 100
//! events and 200 KiB, a replay frame 200 KiB / 4096 rows.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use bridge_protocol::ServerEvent;
use bridge_protocol::messages::{HistoryPage, SyncRequest};
use bridge_rooms::RoomError;
use bridge_rooms::acl::RoomPermission;
use bridge_rooms::wire;
use bridge_security::registry::{DeviceRecord, perm};
use bridge_storage::AuditEvent;
use bridge_storage::history::{
    GROUP_COMMIT_MAX, HistoryError, HistoryEvent, MAX_FRAME_BYTES, NewEvent,
};
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};

use super::{AiLive, Live, audit_ok, delivery_payload, lease_view_json};
use crate::rooms::ai::{
    ActivityState, AiEvent, AiRoomHandle, AiRoomRecord, DeliveryState, LeaseView, Phase,
};
use crate::rooms::live::{error, now_text, raw_event};

/// The sequencer's input queue.
pub(super) const SEQ_QUEUE: usize = 256;
/// Events per commit.
const BATCH: usize = GROUP_COMMIT_MAX;
/// How long a commit may take before its events count as not stored (input locked). Below the
/// rooms' `CONSUMER_STALL`, so a stuck history locks input rather than ending processes.
const COMMIT_WAIT: Duration = Duration::from_secs(20);
/// Replays and pages at once.
pub(super) const READ_SLOTS: usize = 4;
const READ_WAIT: Duration = Duration::from_secs(2);
/// The newest events of a room in its `sync.snapshot`.
const SNAPSHOT_EVENTS: usize = 50;
/// The most of a snapshot's events (older ones are left out, `more`).
const SNAPSHOT_BYTES: usize = 160 << 10;
/// `(device, clientRequestId)` of `message.send`s remembered for duplicates.
const BOOK_MAX: usize = 4096;
/// How far back a restart looks for inputs without an end state.
const RESTORE_TAIL: usize = 64;
/// Events of one stream (replay, page) waiting for the WebSocket.
const STREAM_QUEUE: usize = 8;
/// How long a shutdown waits for the sequencer.
const FLUSH_WAIT: Duration = Duration::from_secs(5);

const STATE_KINDS: &[&str] = &["room.state", "session.ended"];
const INPUT_KINDS: &[&str] = &["message.user", "message.delivery"];

pub(in crate::rooms::live) enum SeqIn {
    Event {
        creator: String,
        ev: AiEvent,
    },
    /// Answered once everything before it was handled.
    Flush(oneshot::Sender<()>),
}

/// What the sequencer keeps between batches.
#[derive(Default)]
pub(in crate::rooms::live) struct SeqState {
    /// The last stored `room.state` (phase, generation) of each room.
    last: HashMap<String, (Phase, u32)>,
    /// `message.user`s recorded whose `queued` is not handled yet.
    users: HashSet<String>,
}

impl SeqState {
    /// Whether this state is a change to store (and remember it).
    fn changed(&mut self, room: &str, phase: Phase, generation: u32) -> bool {
        self.last.insert(room.to_owned(), (phase, generation)) != Some((phase, generation))
    }

    pub(super) fn forget(&mut self, room: &str) {
        self.last.remove(room);
    }
}

/// Recent `message.send`s: `(device, clientRequestId)` → room and message, and the message's
/// last state, so a duplicate gets the existing message instead of a second one (PROTOCOL §11.1).
#[derive(Default)]
pub(in crate::rooms::live) struct Book {
    ids: HashMap<(String, String), (String, String)>,
    order: VecDeque<(String, String)>,
    states: HashMap<String, (String, Option<String>)>,
}

impl Book {
    pub(super) fn insert(&mut self, device: &str, crid: &str, room: &str, message: &str) {
        while self.order.len() >= BOOK_MAX {
            if let Some(k) = self.order.pop_front()
                && let Some((_, m)) = self.ids.remove(&k)
            {
                self.states.remove(&m);
            }
        }
        let k = (device.to_owned(), crid.to_owned());
        self.order.push_back(k.clone());
        self.ids.insert(k, (room.to_owned(), message.to_owned()));
        self.states
            .insert(message.to_owned(), ("accepted".into(), None));
    }

    pub(super) fn remove(&mut self, device: &str, crid: &str) {
        let k = (device.to_owned(), crid.to_owned());
        if let Some((_, m)) = self.ids.remove(&k) {
            self.states.remove(&m);
        }
        self.order.retain(|x| *x != k);
    }

    fn set_state(&mut self, message: &str, state: DeliveryState) {
        if let Some(s) = self.states.get_mut(message) {
            let reason = match state {
                DeliveryState::Failed(r) => Some(r.as_str().to_owned()),
                _ => None,
            };
            *s = (state.as_str().to_owned(), reason);
        }
    }

    fn lookup(&self, device: &str, crid: &str) -> Option<(String, String, String, Option<String>)> {
        let (room, m) = self.ids.get(&(device.to_owned(), crid.to_owned()))?;
        let (state, reason) = self.states.get(m)?.clone();
        Some((room.clone(), m.clone(), state, reason))
    }
}

/// `message.accepted` (the answer to `message.send`, also to a duplicate of it).
pub(super) fn accepted_event(
    room: &str,
    message: &str,
    state: &str,
    reason: Option<&str>,
    duplicate: bool,
    crid: &str,
) -> ServerEvent {
    let mut p = json!({
        "v": wire::EVENT_VERSION,
        "roomId": room,
        "messageId": message,
        "state": state,
        "duplicate": duplicate,
    });
    if let Some(r) = reason {
        p["reason"] = json!(r);
    }
    super::ai_event("message.accepted", room, Some(crid), p)
}

/// Never stored, never waited for: they go straight from the pump.
pub(super) fn is_droppable(ev: &AiEvent) -> bool {
    matches!(
        ev,
        AiEvent::RoomActivity { .. }
            | AiEvent::ScreenSnapshot { .. }
            | AiEvent::RawOutput { .. }
            | AiEvent::OutputGap { .. }
    )
}

/// One event a pump took and has not handed on yet ([`AiLive::flush`]).
pub(super) struct Busy<'a>(&'a AtomicUsize);

impl<'a> Busy<'a> {
    pub(super) fn new(n: &'a AtomicUsize) -> Self {
        n.fetch_add(1, Ordering::SeqCst);
        Self(n)
    }
}

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A replay or a page: its events, in order, for one WebSocket, which sends them before
/// anything else. A `sync.complete` among them sets the WebSocket's watermark.
pub(crate) struct AiStream {
    pub(crate) events: mpsc::Receiver<ServerEvent>,
}

/// What follows a commit.
enum After {
    None,
    /// A `message.user`: recorded.
    User(String),
    Delivery {
        message: String,
        state: DeliveryState,
    },
    LeaseLost(String),
}

/// One event of a batch.
struct Item {
    creator: String,
    room: String,
    kind: &'static str,
    payload: Value,
    /// `room.state`: made per device when sent.
    lease: Option<LeaseView>,
    is_state: bool,
    persist: bool,
    redacted: bool,
    at: String,
    after: After,
}

impl Item {
    fn body(&self) -> Vec<u8> {
        let l = self
            .lease
            .as_ref()
            .map(|l| json!({"h": l.holder_device_id, "e": l.expires_at_ms}));
        serde_json::to_vec(&json!({"t": self.at, "p": self.payload, "l": l})).unwrap_or_default()
    }
}

/// The sequencer task (see the module docs). Ends with the Bridge.
pub(super) async fn sequencer(live: Weak<Live>, mut rx: mpsc::Receiver<SeqIn>) {
    while let Some(first) = rx.recv().await {
        let mut batch = vec![first];
        while batch.len() < BATCH
            && let Ok(x) = rx.try_recv()
        {
            batch.push(x);
        }
        let Some(live) = live.upgrade() else {
            return;
        };
        let Some(ai) = live.ai.get().cloned() else {
            return;
        };
        ai.commit_batch(&live, batch).await;
    }
}

fn stored_generation(e: &HistoryEvent) -> Option<(u32, String)> {
    let body: Value = serde_json::from_slice(&e.body).ok()?;
    let g = u32::try_from(body["p"]["generation"].as_u64()?).ok()?;
    let phase = match e.kind.as_str() {
        "room.state" => body["p"]["phase"].as_str()?.to_owned(),
        _ => "ended".to_owned(),
    };
    Some((g, phase))
}

/// Messages whose last recorded state is `message.user` or `queued` (oldest first).
fn unfinished(events: &[HistoryEvent]) -> Vec<String> {
    let mut open: Vec<String> = Vec::new();
    for e in events {
        let Ok(body) = serde_json::from_slice::<Value>(&e.body) else {
            continue;
        };
        let Some(id) = body["p"]["messageId"].as_str() else {
            continue;
        };
        open.retain(|x| x != id);
        let done = e.kind == "message.delivery" && body["p"]["state"] != "queued";
        if !done {
            open.push(id.to_owned());
        }
    }
    open
}

impl AiLive {
    // ------------------------------------------------------------------ restart

    /// Bring a stored room back `interrupted` (design §4.4): its generation from the history
    /// (the next start counts on from it, S7), its inputs without an end state recorded
    /// `delivery_unknown` (§11.5), and an `interrupted` `room.state` recorded if that is new.
    pub(super) async fn restore(self: &Arc<Self>, live: &Arc<Live>, r: AiRoomRecord) {
        let id = r.room_id.clone();
        let creator = r.created_by.clone();
        let last = match self.log.room_tail(id.clone(), STATE_KINDS, 1).await {
            Ok(v) => v.last().and_then(stored_generation),
            Err(e) => {
                tracing::error!(room = %id, error = %e, "the history of an AI room could not be read; its generation starts again");
                None
            }
        };
        let open = match self
            .log
            .room_tail(id.clone(), INPUT_KINDS, RESTORE_TAIL)
            .await
        {
            Ok(v) => unfinished(&v),
            Err(_) => Vec::new(),
        };
        let generation = last.as_ref().map_or(0, |(g, _)| *g);
        match self.rooms.register_interrupted(r, generation) {
            Ok((h, events)) => {
                let at = now_text();
                let mut news: Vec<NewEvent> = open
                    .iter()
                    .map(|m| {
                        let p =
                            delivery_payload(&id, "messageId", m, DeliveryState::DeliveryUnknown);
                        let body = json!({"t": at, "p": p, "l": null});
                        NewEvent::new(
                            id.clone(),
                            "message.delivery",
                            serde_json::to_vec(&body).unwrap_or_default(),
                        )
                    })
                    .collect();
                let new_state = last.as_ref().is_none_or(|(_, p)| p != "interrupted");
                if new_state {
                    let info = self.info(live, &h);
                    let p = Self::state_payload(
                        &id,
                        &info,
                        Phase::Interrupted,
                        generation,
                        None,
                        true,
                        Value::Null,
                    );
                    let body = json!({"t": at, "p": p, "l": null});
                    news.push(NewEvent::new(
                        id.clone(),
                        "room.state",
                        serde_json::to_vec(&body).unwrap_or_default(),
                    ));
                }
                let ok = news.is_empty() || {
                    let res = tokio::time::timeout(COMMIT_WAIT, self.log.append_many(news)).await;
                    matches!(res, Ok(v) if v.iter().all(Result::is_ok))
                };
                if ok {
                    self.seq_state()
                        .last
                        .insert(id.clone(), (Phase::Interrupted, generation));
                } else {
                    tracing::error!(room = %id, "the restart of an AI room could not be recorded; its input stays locked");
                    h.history_failed();
                }
                self.stored().insert(id.clone());
                self.pump(live, events, creator);
            }
            Err(_) => tracing::error!(room = %id, "a stored AI room could not be restored"),
        }
        self.restoring
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&id);
    }

    // ------------------------------------------------------------------ sequencer

    /// Screen and activity: to every viewer now, never waiting, never stored.
    pub(super) fn forward_now(&self, live: &Arc<Live>, creator: &str, ev: AiEvent) {
        let (room, kind, p) = match ev {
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
                (room_id, "room.activity", p)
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
                (room_id, "screen.snapshot", p)
            }
            // S8 turns output into messages (and reports their gaps as `stream.gap`).
            _ => return,
        };
        let ev = super::ai_event(kind, &room, None, p);
        for d in self.viewers(live, &room, creator) {
            live.outbox.try_send_ai(&d, &ev);
        }
    }

    /// One lifecycle event, made ready for the commit. `None`: nothing to send.
    fn prepare(&self, live: &Arc<Live>, creator: String, ev: AiEvent) -> Option<Item> {
        let at = now_text();
        let stored = |room: &str| self.stored().contains(room);
        let item = |room: String, kind, payload, persist, after| Item {
            creator: creator.clone(),
            room,
            kind,
            payload,
            lease: None,
            is_state: false,
            persist,
            redacted: false,
            at: at.clone(),
            after,
        };
        Some(match ev {
            AiEvent::RoomState {
                room_id,
                phase,
                generation,
                session_id,
                input_locked,
                lease,
            } => {
                let h = self.rooms.get(&room_id)?;
                let info = self.info(live, &h);
                let p = Self::state_payload(
                    &room_id,
                    &info,
                    phase,
                    generation,
                    session_id.as_deref(),
                    input_locked,
                    Value::Null,
                );
                let persist =
                    stored(&room_id) && self.seq_state().changed(&room_id, phase, generation);
                let mut it = item(room_id, "room.state", p, persist, After::None);
                it.lease = lease;
                it.is_state = true;
                it
            }
            AiEvent::MessageUser {
                room_id,
                message_id,
                device_id,
                client_request_id,
                text,
            } => {
                let mut p = json!({
                    "v": wire::EVENT_VERSION,
                    "roomId": room_id,
                    "messageId": message_id,
                    "deviceId": device_id,
                    "clientRequestId": client_request_id,
                });
                let redacted = text.is_none();
                match text {
                    Some(t) => p["text"] = json!(t),
                    None => p["redacted"] = json!(true),
                }
                let persist = stored(&room_id);
                let mut it = item(room_id, "message.user", p, persist, After::User(message_id));
                it.redacted = redacted;
                it
            }
            AiEvent::MessageDelivery {
                room_id,
                message_id,
                state,
            } => {
                let p = delivery_payload(&room_id, "messageId", &message_id, state);
                let persist = stored(&room_id);
                let after = After::Delivery {
                    message: message_id,
                    state,
                };
                item(room_id, "message.delivery", p, persist, after)
            }
            // Until S9 maps interaction states: the delivery of a typed answer.
            AiEvent::InteractionDelivery {
                room_id,
                request_id,
                state,
            } => {
                let p = delivery_payload(&room_id, "requestId", &request_id, state);
                let persist = stored(&room_id);
                item(room_id, "interaction.resolved", p, persist, After::None)
            }
            AiEvent::SessionEnded {
                room_id,
                generation,
                session_id,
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
                    live.audit(AuditEvent::AiRoomEnded, &creator, detail);
                }
                let mut p = json!({
                    "v": wire::EVENT_VERSION,
                    "roomId": room_id,
                    "generation": generation,
                    "sessionId": session_id,
                    "reason": reason.as_str(),
                });
                if let Some(c) = exit_code {
                    p["exitCode"] = json!(c);
                }
                let persist = stored(&room_id);
                item(room_id, "session.ended", p, persist, After::None)
            }
            AiEvent::LeaseLost {
                room_id,
                previous_holder,
                by_device_id,
            } => {
                let mut p = json!({"v": wire::EVENT_VERSION, "roomId": room_id});
                if let Some(name) = live.backend.device_name(&by_device_id) {
                    p["byDeviceName"] = json!(name);
                }
                item(
                    room_id,
                    "lease.lost",
                    p,
                    false,
                    After::LeaseLost(previous_holder),
                )
            }
            AiEvent::RoomActivity { .. }
            | AiEvent::ScreenSnapshot { .. }
            | AiEvent::RawOutput { .. }
            | AiEvent::OutputGap { .. } => return None,
        })
    }

    /// Commit a batch, then send what was committed (see the module docs).
    async fn commit_batch(&self, live: &Arc<Live>, batch: Vec<SeqIn>) {
        let mut flushes = Vec::new();
        let mut items = Vec::new();
        for x in batch {
            match x {
                SeqIn::Flush(tx) => flushes.push(tx),
                SeqIn::Event { creator, ev } => items.extend(self.prepare(live, creator, ev)),
            }
        }
        let news: Vec<NewEvent> = items
            .iter()
            .filter(|i| i.persist)
            .map(|i| {
                if i.redacted {
                    NewEvent::redacted(i.room.clone(), i.kind, i.body())
                } else {
                    NewEvent::new(i.room.clone(), i.kind, i.body())
                }
            })
            .collect();
        let n = news.len();
        let mut results = if n == 0 {
            Vec::new()
        } else {
            match tokio::time::timeout(COMMIT_WAIT, self.log.append_many(news)).await {
                Ok(r) => r,
                Err(_) => (0..n)
                    .map(|_| Err(HistoryError::Unknown("the commit took too long".into())))
                    .collect(),
            }
        }
        .into_iter();
        for it in items {
            let seq = if it.persist {
                match results.next() {
                    Some(Ok(s)) => Some(s),
                    other => {
                        let why = other.map_or("no answer".to_owned(), |e| {
                            e.err().map(|e| e.to_string()).unwrap_or_default()
                        });
                        tracing::error!(room = %it.room, kind = it.kind, error = %why, "an AI room event was not recorded; it is not sent and the room's input is locked");
                        self.not_recorded(live, &it);
                        continue;
                    }
                }
            } else {
                None
            };
            self.recorded(&it);
            self.send(live, &it, seq);
        }
        for f in flushes {
            let _ = f.send(());
        }
    }

    /// What follows a commit (or an event that is not persistent).
    fn recorded(&self, it: &Item) {
        match &it.after {
            After::User(m) => {
                self.seq_state().users.insert(m.clone());
            }
            After::Delivery { message, state } => {
                self.book().set_state(message, *state);
                if *state == DeliveryState::Queued
                    && self.seq_state().users.remove(message)
                    && let Some(h) = self.rooms.get(&it.room)
                {
                    h.input_recorded(message);
                }
            }
            After::None | After::LeaseLost(_) => {}
        }
    }

    /// Fail closed: the room's input locks; its viewers learn it once (`history.unavailable`).
    fn not_recorded(&self, live: &Arc<Live>, it: &Item) {
        match &it.after {
            After::User(message) => {
                self.seq_state().users.remove(message);
            }
            // The state is real even if not recorded: a duplicate `message.send` shows it.
            After::Delivery { message, state } => {
                self.seq_state().users.remove(message);
                self.book().set_state(message, *state);
            }
            After::None | After::LeaseLost(_) => {}
        }
        let Some(h) = self.rooms.get(&it.room) else {
            return;
        };
        if h.history_failed() {
            let p = json!({
                "v": wire::EVENT_VERSION,
                "roomId": it.room,
                "code": "history.unavailable",
            });
            let ev = super::ai_event("history.unavailable", &it.room, None, p);
            for d in self.viewers(live, &it.room, &it.creator) {
                live.outbox.try_send_ai(&d, &ev);
            }
        }
    }

    fn send(&self, live: &Arc<Live>, it: &Item, seq: Option<u64>) {
        let viewers = self.viewers(live, &it.room, &it.creator);
        let make = |payload: Value| {
            let mut ev = super::ai_event(it.kind, &it.room, None, payload);
            ev.sequence = seq;
            ev.timestamp = it.at.clone();
            ev
        };
        if let After::LeaseLost(previous) = &it.after {
            // Only to a device that may still see the room.
            if viewers.contains(previous) {
                live.outbox.try_send_ai(previous, &make(it.payload.clone()));
            }
            return;
        }
        if it.is_state {
            for d in &viewers {
                let mut p = it.payload.clone();
                p["lease"] = lease_view_json(live, it.lease.as_ref(), d);
                live.outbox.try_send_ai(d, &make(p));
            }
            return;
        }
        let ev = make(it.payload.clone());
        for d in &viewers {
            live.outbox.try_send_ai(d, &ev);
        }
    }

    /// Every event the rooms emitted so far has been handled by the sequencer (a shutdown,
    /// after the rooms' processes ended and before the history closes): the rooms' channels and
    /// the pumps were seen empty, and a flush sent after that came back. At most [`FLUSH_WAIT`].
    pub(crate) async fn flush(&self) {
        let wait = async {
            loop {
                let idle = self.pumping.load(Ordering::SeqCst) == 0
                    && self.rooms.handles().iter().all(|h| h.queued_events() == 0);
                let (tx, rx) = oneshot::channel();
                if self.seq_tx.send(SeqIn::Flush(tx)).await.is_err() || rx.await.is_err() {
                    return;
                }
                // Idle before the flush was sent: everything before it is handled.
                if idle {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        if tokio::time::timeout(FLUSH_WAIT, wait).await.is_err() {
            tracing::warn!("the AI rooms' last events were not all recorded before the shutdown");
        }
    }

    // ------------------------------------------------------------------ reads

    /// Stored rooms `device` may `view` now.
    fn view_rooms(&self, live: &Live, device: &str) -> HashSet<String> {
        let Some(g) = live.rooms.lock() else {
            return HashSet::new();
        };
        let stored = self.stored();
        g.ai_rooms
            .iter()
            .filter(|(id, e)| stored.contains(*id) && e.acl.allows(device, RoomPermission::View))
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// A stored event as `device` sees it: (timestamp, payload).
    fn render(live: &Live, e: &HistoryEvent, device: &str) -> Option<(String, Value)> {
        let body: Value = serde_json::from_slice(&e.body).ok()?;
        let at = body["t"].as_str()?.to_owned();
        let mut p = body.get("p")?.clone();
        if e.kind == "room.state" {
            let l = &body["l"];
            p["lease"] = AiLive::lease_json(live, l["h"].as_str(), l["e"].as_u64(), device);
        }
        Some((at, p))
    }

    /// Page entries, oldest first, at most `max_bytes` (the oldest are left out first).
    fn entries(
        live: &Live,
        events: &[HistoryEvent],
        device: &str,
        max_bytes: usize,
    ) -> (Vec<Value>, bool) {
        let mut out: VecDeque<(usize, Value)> = events
            .iter()
            .filter_map(|e| {
                let (at, p) = Self::render(live, e, device)?;
                let v = json!({"seq": e.seq, "type": e.kind, "timestamp": at, "payload": p});
                let n = serde_json::to_vec(&v).map_or(0, |b| b.len());
                Some((n, v))
            })
            .collect();
        let mut total: usize = out.iter().map(|(n, _)| n).sum();
        let mut cut = false;
        while total > max_bytes
            && let Some((n, _)) = out.pop_front()
        {
            total -= n;
            cut = true;
        }
        (out.into_iter().map(|(_, v)| v).collect(), cut)
    }

    /// `sync.snapshot` of one room: its state now and its newest events up to `w`.
    async fn snapshot(
        &self,
        live: &Live,
        room: &str,
        device: &str,
        w: u64,
        epoch: Option<&str>,
        crid: &str,
    ) -> Option<ServerEvent> {
        let h = self.rooms.get(room)?;
        let state = self.state_now(live, &h, device);
        let mut entry = json!({"roomId": room, "state": state});
        match self
            .log
            .page(room.to_owned(), Some(w.saturating_add(1)), SNAPSHOT_EVENTS)
            .await
        {
            Ok(page) => {
                let (events, cut) = Self::entries(live, &page.events, device, SNAPSHOT_BYTES);
                entry["events"] = json!(events);
                entry["more"] = json!(page.more || cut);
                entry["history"] = json!("ok");
            }
            Err(e) => {
                entry["events"] = json!([]);
                entry["more"] = json!(false);
                let what = if matches!(e, HistoryError::Corrupt(_)) {
                    "damaged"
                } else {
                    "unavailable"
                };
                entry["history"] = json!(what);
            }
        }
        // `view` again after the read.
        if !self.allowed(live, &h, device, RoomPermission::View) {
            return None;
        }
        let p = json!({
            "v": wire::EVENT_VERSION,
            "sequence": w,
            "historyEpoch": epoch,
            "gap": true,
            "rooms": [entry],
        });
        Some(raw_event("sync.snapshot", Some(crid), p))
    }

    /// The replay of one `sync.request` (see the module docs), into `tx`.
    #[allow(clippy::too_many_arguments)]
    async fn sync_run(
        &self,
        live: &Arc<Live>,
        device: &str,
        req: &SyncRequest,
        w: u64,
        epoch: Option<&str>,
        crid: &str,
        tx: &mpsc::Sender<ServerEvent>,
    ) -> bool {
        let after = req.after_sequence;
        let views = self.view_rooms(live, device);
        let mut snap: BTreeSet<String> = BTreeSet::new();
        let mut replay: HashSet<String> = HashSet::new();
        let same_epoch = epoch.is_some() && req.history_epoch.as_deref() == epoch;
        if !same_epoch || after > w || !self.log.replay_complete(after, HashSet::new()).await {
            snap.extend(views);
        } else {
            for r in views {
                let one = HashSet::from([r.clone()]);
                if self.log.replay_complete(after, one).await {
                    replay.insert(r);
                } else {
                    snap.insert(r);
                }
            }
        }
        for r in std::mem::take(&mut snap) {
            if let Some(ev) = self.snapshot(live, &r, device, w, epoch, crid).await
                && tx.send(ev).await.is_err()
            {
                return false;
            }
        }
        let mut cursor = after;
        while !replay.is_empty() && cursor < w {
            let frame = match self.log.range(cursor, w, replay.clone()).await {
                Ok(f) if !f.ahead => f,
                _ => {
                    snap.extend(replay.drain());
                    break;
                }
            };
            // `view` as it is now, for every frame: a room taken back is dropped at once.
            let now = self.view_rooms(live, device);
            replay.retain(|r| now.contains(r));
            for e in &frame.events {
                if !replay.contains(&e.room_id) {
                    continue;
                }
                let Some((at, p)) = Self::render(live, e, device) else {
                    continue;
                };
                let mut ev = super::ai_event(&e.kind, &e.room_id, None, p);
                ev.sequence = Some(e.seq);
                ev.timestamp = at;
                if tx.send(ev).await.is_err() {
                    return false;
                }
            }
            for d in frame.damaged {
                if replay.remove(&d) {
                    snap.insert(d);
                }
            }
            if frame.done {
                break;
            }
            cursor = frame.scanned_to;
        }
        for r in snap {
            if let Some(ev) = self.snapshot(live, &r, device, w, epoch, crid).await
                && tx.send(ev).await.is_err()
            {
                return false;
            }
        }
        true
    }
}

impl Live {
    /// `hello`'s and a plain `sync.complete`'s `{sequence, historyEpoch}` once AI rooms are on:
    /// the history's last committed sequence and its epoch (none: no history).
    pub(crate) fn ai_history_mark(&self) -> Option<(u64, Option<String>)> {
        let ai = self.ai.get()?;
        Some(match ai.log.progress() {
            Some(p) => (p.seq, Some(p.epoch.to_hex())),
            None => (0, None),
        })
    }

    /// `sync.request` with AI rooms on (PROTOCOL §11.4). `None`: AI rooms are off.
    pub(crate) fn ai_sync(
        self: &Arc<Self>,
        rec: &DeviceRecord,
        req: SyncRequest,
        crid: &str,
    ) -> Option<AiStream> {
        let ai = self.ai.get()?.clone();
        let (tx, rx) = mpsc::channel(STREAM_QUEUE);
        // W is fixed now: this WebSocket's live queue (registered at `hello`) has everything after.
        let mark = ai.log.progress();
        let w = mark.map_or(0, |p| p.seq);
        let epoch = mark.map(|p| p.epoch.to_hex());
        let (live, device, crid) = (self.clone(), rec.device_id.clone(), crid.to_owned());
        ai.runtime.clone().spawn(async move {
            let permit = tokio::time::timeout(READ_WAIT, ai.reads.clone().acquire_owned()).await;
            let Ok(Ok(_permit)) = permit else {
                let _ = tx
                    .send(error(RoomError::RateLimited.code(), Some(&crid)))
                    .await;
                return;
            };
            if !ai
                .sync_run(&live, &device, &req, w, epoch.as_deref(), &crid, &tx)
                .await
            {
                return;
            }
            let p = json!({"sequence": w, "historyEpoch": epoch});
            let _ = tx.send(raw_event("sync.complete", Some(&crid), p)).await;
        });
        Some(AiStream { events: rx })
    }

    /// `history.page` (PROTOCOL §11.3): device permission `room.read`, room ACL `view`.
    /// `Err`: the answer now (a refusal; also when AI rooms are off).
    pub(crate) fn ai_history_page(
        self: &Arc<Self>,
        rec: &DeviceRecord,
        raw: &[u8],
        req: HistoryPage,
        envelope_room: Option<&str>,
        crid: &str,
    ) -> Result<AiStream, Box<ServerEvent>> {
        let c = Some(crid);
        let refuse = |code: &str| Err(Box::new(error(code, c)));
        let Some(ai) = self.ai.get().cloned() else {
            return refuse(RoomError::NotImplemented.code());
        };
        let device = rec.device_id.clone();
        if !self
            .limiter()
            .may_send_frame(&device, std::time::Instant::now())
        {
            return refuse(RoomError::RateLimited.code());
        }
        if wire::check_unique_keys(raw).is_err() || envelope_room.is_some_and(|e| e != req.room_id)
        {
            return refuse(RoomError::Invalid.code());
        }
        if !rec.has(perm::ROOM_READ) {
            return refuse(RoomError::PermDenied.code());
        }
        let Some(h) = ai.rooms.get(&req.room_id) else {
            return refuse(RoomError::PermDenied.code());
        };
        if !ai.allowed(self, &h, &device, RoomPermission::View) {
            return refuse(RoomError::PermDenied.code());
        }
        let (tx, rx) = mpsc::channel(1);
        let (live, crid) = (self.clone(), crid.to_owned());
        ai.runtime.clone().spawn(async move {
            let c = Some(crid.as_str());
            let permit = tokio::time::timeout(READ_WAIT, ai.reads.clone().acquire_owned()).await;
            let Ok(Ok(_permit)) = permit else {
                let _ = tx.send(error(RoomError::RateLimited.code(), c)).await;
                return;
            };
            let limit = usize::try_from(req.limit).unwrap_or(1);
            let read = ai
                .log
                .page(req.room_id.clone(), req.before_seq, limit)
                .await;
            // `view` again after the read: one taken back meanwhile gets nothing.
            let ev = if !ai.allowed(&live, &h, &device, RoomPermission::View) {
                error(RoomError::PermDenied.code(), c)
            } else {
                match read {
                    Ok(page) => {
                        let (events, cut) =
                            AiLive::entries(&live, &page.events, &device, MAX_FRAME_BYTES);
                        let p = json!({
                            "v": wire::EVENT_VERSION,
                            "roomId": req.room_id,
                            "events": events,
                            "more": page.more || cut,
                        });
                        super::ai_event("history.page.result", &req.room_id, c, p)
                    }
                    Err(HistoryError::Corrupt(_)) => error("history.damaged", c),
                    Err(_) => error("history.unavailable", c),
                }
            };
            let _ = tx.send(ev).await;
        });
        Ok(AiStream { events: rx })
    }

    /// A `message.send` whose `(deviceId, clientRequestId)` was seen: the message it made and
    /// its state now (PROTOCOL §11.1). `None`: not remembered (any more), or the device may no
    /// longer see the room: the caller answers `proto.duplicate`.
    pub(crate) fn ai_duplicate(&self, rec: &DeviceRecord, crid: &str) -> Option<ServerEvent> {
        let ai = self.ai.get()?;
        let (room, message, state, reason) = ai.book().lookup(&rec.device_id, crid)?;
        let h: AiRoomHandle = ai.rooms.get(&room)?;
        if !ai.allowed(self, &h, &rec.device_id, RoomPermission::View) {
            return None;
        }
        Some(accepted_event(
            &room,
            &message,
            &state,
            reason.as_deref(),
            true,
            crid,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(seq: u64, kind: &str, id: &str, state: Option<&str>) -> HistoryEvent {
        let mut p = json!({"messageId": id});
        if let Some(s) = state {
            p["state"] = json!(s);
        }
        HistoryEvent {
            seq,
            room_id: "r".into(),
            kind: kind.into(),
            redacted: false,
            body: serde_json::to_vec(&json!({"t": "x", "p": p})).unwrap(),
        }
    }

    #[test]
    fn unfinished_inputs_are_those_without_an_end_state() {
        let v = [
            ev(1, "message.user", "a", None),
            ev(2, "message.delivery", "a", Some("queued")),
            ev(3, "message.user", "b", None),
            ev(4, "message.delivery", "b", Some("queued")),
            ev(5, "message.delivery", "a", Some("sent")),
            ev(6, "message.user", "c", None),
        ];
        assert_eq!(unfinished(&v), ["b", "c"]);
    }

    #[test]
    fn the_book_is_bounded_and_keeps_the_last_state() {
        let mut b = Book::default();
        b.insert("d", "c1", "r", "m1");
        b.set_state("m1", DeliveryState::Queued);
        assert_eq!(
            b.lookup("d", "c1"),
            Some(("r".into(), "m1".into(), "queued".into(), None))
        );
        b.set_state(
            "m1",
            DeliveryState::Failed(crate::rooms::ai::FailReason::HistoryUnavailable),
        );
        assert_eq!(
            b.lookup("d", "c1").unwrap().3.as_deref(),
            Some("history_unavailable")
        );
        for i in 0..BOOK_MAX {
            b.insert("d", &format!("x{i}"), "r", &format!("n{i}"));
        }
        assert_eq!(b.lookup("d", "c1"), None);
        assert_eq!(b.ids.len(), BOOK_MAX);
        assert_eq!(b.states.len(), BOOK_MAX);
        b.remove("d", "x5");
        assert_eq!(b.lookup("d", "x5"), None);
    }
}
