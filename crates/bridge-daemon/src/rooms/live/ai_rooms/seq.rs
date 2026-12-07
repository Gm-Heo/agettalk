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
//! 2. `append_many` (one commit for the batch) in a task of its own, whose answer is always
//!    taken: a commit is never given up half way (S7 review: no event committed and never sent).
//! 3. In order: an event that was **not** committed is never sent: the room's input is locked
//!    (`AiRoomHandle::history_failed`, queue failed `history_unavailable`, the process keeps
//!    running: S6a note 2) and its viewers get `history.unavailable` once. Everything else goes
//!    with its `sequence` (`null` if not persistent) to every WebSocket of each viewer (devices
//!    with ACL `view` and device permission `room.read`), without waiting
//!    ([`super::super::Outbox::try_send_ai`]): one that does not take it is told `sync.gap` and
//!    catches up with `sync.request` (S6a notes 3, 4).
//!
//! `message.user` comes right before its `message.delivery{queued}` (one actor step), so they
//! are ordered by one sequence. The room writes a message to the child only after both were
//! committed (`AiRoomHandle::input_recorded`): what was written is always in the history.
//!
//! ## A commit that takes long (S7 review)
//! While a commit is out, no other batch starts (sequence order), but the sequencer keeps taking
//! events in (up to [`HELD_MAX`]), so the rooms' actors do not stall behind it.
//! * After [`Times::commit_wait`] (20 s) its outcome is **unknown**: the rooms of its persistent
//!   events are locked as for a failure (what waits fails, nothing more is written to them), and
//!   the batch keeps waiting.
//! * It ends with success: its events are sent in order (only what was committed is sent, and
//!   nothing was written to a child: the rooms were locked). It ends with a failure: as any
//!   failure.
//! * After [`Times::hard_wait`] (120 s) the sequencer is **unavailable**: every AI room is locked,
//!   later batches are not appended (their persistent events count as not recorded), and the
//!   late batch is still awaited; when it ends, its committed events are sent and the sequencer
//!   appends again.
//!
//! ## Unlocking
//! A room the sequencer locked (a failed write, a commit not answered in time, unavailable) is
//! unlocked, without a restart, by the next write that works: a batch with a committed event
//! (except for the rooms that failed in it), or a probe (`EventLog::probe`, a commit that
//! stores nothing) every [`Times::probe_every`] while such a room exists and nothing else is
//! out. The room's viewers get its `room.state`. A room locked because its history could not be
//! read at a restart stays locked until it is started.
//!
//! ## Supervision
//! If the sequencer panics, every AI room is locked, it is logged, and the sequencer starts again
//! (the queue survives). A commit it was waiting for is still taken by its task: if it was
//! committed, every WebSocket is told `sync.gap` for it.
//!
//! # Replay (`sync.request`)
//! W = the last committed sequence when the request is handled (the WebSocket's live queue was
//! registered at `hello`, so nothing after W is missed). No or another epoch, `afterSequence > W`
//! or before the global floor: a `sync.snapshot` for every room the device may `view`. Else
//! rooms whose own floor is above `afterSequence + 1` get a snapshot, the others are replayed
//! (`afterSequence+1..=W`, frames of at most 200 KiB, `view` checked again for every frame: a
//! room whose `view` was taken back is dropped at once). A room with a damaged row is dropped
//! from the replay and gets a snapshot (S4b L3), so does a room whose floor rose during the
//! replay (checked again after the last frame) and one whose history could not be read at the
//! restart (`history:"damaged"`). Then `sync.complete{sequence: W, historyUnavailable}`; the
//! WebSocket drops live events with a sequence up to W (they were in the replay).
//!
//! # Reads (S4b L4)
//! The history has one worker for reads and writes, and exclusive locking (no second connection
//! can be opened). Reads are bounded instead: replays and `history.page` share [`READ_SLOTS`]
//! (a request that waits longer than [`Times::read_wait`] is `rate.limited`), a page is at most
//! 100 events and 200 KiB, a replay frame 200 KiB / 4096 rows; every read is given
//! [`Times::read_each`], a whole replay [`Times::stream_max`]; past that it ends with
//! `history.unavailable` and its slot is free again.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::future::Future;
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
use tokio::time::Instant;

use super::{AiLive, Live, audit_ok, delivery_payload, lease_view_json};
use crate::rooms::ai::{
    ActivityState, AiEvent, AiRoomHandle, AiRoomRecord, DeliveryState, LeaseView, Phase,
};
use crate::rooms::live::{error, now_text, raw_event};
use bridge_security::approval::ApprovalState;

/// The sequencer's input queue.
pub(super) const SEQ_QUEUE: usize = 256;
/// Events per commit.
const BATCH: usize = GROUP_COMMIT_MAX;
/// Events the sequencer takes in while a commit is out (handled once it ends).
const HELD_MAX: usize = 1024;
/// Replays and pages at once.
pub(super) const READ_SLOTS: usize = 4;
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
/// After a panic of the sequencer, before it starts again.
const RESTART_AFTER: Duration = Duration::from_secs(1);
/// How long the end of a stream that ran out of time waits for the WebSocket's queue.
const END_SEND_WAIT: Duration = Duration::from_secs(1);
/// The largest generation given to a room whose history could not be read (a start adds one).
const GENERATION_CAP: u32 = u32::MAX / 2;

const STATE_KINDS: &[&str] = &["room.state", "session.ended"];
const INPUT_KINDS: &[&str] = &["message.user", "message.delivery"];
const INTERACTION_KINDS: &[&str] = &["interaction.detected", "interaction.resolved"];

/// The sequencer's and the reads' time limits (fixed in the Bridge; shorter in tests).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Times {
    /// A commit not answered by then has an unknown outcome: its rooms are locked. Below the
    /// rooms' `CONSUMER_STALL`.
    pub(crate) commit_wait: Duration,
    /// A commit not answered by then makes the sequencer unavailable (every room locked).
    pub(crate) hard_wait: Duration,
    /// A probe while a room is locked by the sequencer.
    pub(crate) probe_every: Duration,
    /// One read of a replay or a page.
    pub(crate) read_each: Duration,
    /// A whole replay.
    pub(crate) stream_max: Duration,
    /// For a read slot (else `rate.limited`).
    pub(crate) read_wait: Duration,
    /// How often the history of a deleted room is cleared again after a failure.
    pub(crate) orphan_retry: Duration,
    /// How long the history of a room that no record names (found at the start) is kept before
    /// it is deleted (S8 item 0).
    pub(crate) orphan_grace: Duration,
}

impl Default for Times {
    fn default() -> Self {
        Self {
            commit_wait: Duration::from_secs(20),
            hard_wait: Duration::from_secs(120),
            probe_every: Duration::from_secs(10),
            read_each: Duration::from_secs(15),
            stream_max: Duration::from_secs(60),
            read_wait: Duration::from_secs(2),
            orphan_retry: Duration::from_secs(30),
            orphan_grace: Duration::from_secs(24 * 60 * 60),
        }
    }
}

pub(in crate::rooms::live) enum SeqIn {
    Event {
        creator: String,
        /// Boxed: an event is much larger than the other variants.
        ev: Box<AiEvent>,
    },
    /// Events made ready elsewhere, in order (a restored room's `delivery_unknown` and
    /// `interrupted`): committed and sent like the others.
    Items(Vec<Item>),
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
    /// Rooms whose input the sequencer locked (a write failed, its outcome was not known in
    /// time, or the sequencer was unavailable): the next write that works unlocks them.
    write_blocked: BTreeSet<String>,
}

impl SeqState {
    /// Whether this state is a change to store (and remember it; [`Self::forget`] if it is
    /// not committed after all).
    fn changed(&mut self, room: &str, phase: Phase, generation: u32) -> bool {
        self.last.insert(room.to_owned(), (phase, generation)) != Some((phase, generation))
    }

    /// The room's next state is stored again (its last one was not committed).
    fn forget(&mut self, room: &str) {
        self.last.remove(room);
    }

    /// The room is gone.
    pub(super) fn drop_room(&mut self, room: &str) {
        self.last.remove(room);
        self.write_blocked.remove(room);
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
            | AiEvent::MessageDelta { .. }
            | AiEvent::OutputGap { .. }
            | AiEvent::InteractionGap { .. }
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
    /// An answer's `interaction.resolved{consumed}` (S9): recorded, it may be written.
    Answer(String),
}

/// One event of a batch.
pub(in crate::rooms::live) struct Item {
    creator: String,
    room: String,
    kind: &'static str,
    payload: Value,
    /// `room.state`: made per device when sent.
    lease: Option<LeaseView>,
    is_state: bool,
    /// A `room.state`'s (phase, generation): the room's last stored state once committed.
    state: Option<(Phase, u32)>,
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

type Results = Vec<Result<u64, HistoryError>>;

/// What the sequencer waits for.
enum Work {
    Batch {
        items: Vec<Item>,
        flushes: Vec<oneshot::Sender<()>>,
        rx: oneshot::Receiver<Results>,
    },
    Probe(oneshot::Receiver<Result<(), HistoryError>>),
}

/// A commit (or a probe) that is out.
struct Pending {
    work: Work,
    started: Instant,
    /// Past `commit_wait`: its rooms are locked.
    late: bool,
    /// Past `hard_wait`: the sequencer is unavailable; this is still awaited.
    abandoned: bool,
}

enum Got {
    Batch(Results),
    Probe(Result<(), HistoryError>),
}

enum Waited {
    Done(Got),
    Late,
    Hard,
}

async fn wait(p: &mut Pending, t: Times) -> Waited {
    let deadline = if p.abandoned {
        None
    } else if p.late {
        Some(p.started + t.hard_wait)
    } else {
        Some(p.started + t.commit_wait)
    };
    let late = p.late;
    let got =
        async {
            match &mut p.work {
                // A task that ended without an answer: every event counts as not recorded.
                Work::Batch { rx, .. } => Got::Batch(rx.await.unwrap_or_default()),
                Work::Probe(rx) => Got::Probe(rx.await.unwrap_or_else(|_| {
                    Err(HistoryError::Unknown("the probe did not answer".into()))
                })),
            }
        };
    match deadline {
        None => Waited::Done(got.await),
        Some(d) => match tokio::time::timeout_at(d, got).await {
            Ok(g) => Waited::Done(g),
            Err(_) if late => Waited::Hard,
            Err(_) => Waited::Late,
        },
    }
}

async fn wait_opt(p: Option<&mut Pending>, t: Times) -> Waited {
    match p {
        Some(p) => wait(p, t).await,
        None => std::future::pending().await,
    }
}

async fn sleep_opt(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

enum Step {
    Waited(Waited),
    Got(Option<SeqIn>),
    Tick,
}

fn upgrade(live: &Weak<Live>) -> Option<(Arc<Live>, Arc<AiLive>)> {
    let l = live.upgrade()?;
    let ai = l.ai.get()?.clone();
    Some((l, ai))
}

/// Runs [`sequencer`] and starts it again after a panic (see the module docs). Ends with the
/// Bridge.
pub(super) async fn supervise(live: Weak<Live>, rx: mpsc::Receiver<SeqIn>) {
    let rx = Arc::new(tokio::sync::Mutex::new(rx));
    loop {
        let task = tokio::spawn(sequencer(live.clone(), rx.clone()));
        match task.await {
            Ok(()) => return,
            Err(e) if e.is_panic() => {
                tracing::error!(
                    "the AI rooms' sequencer stopped with a panic; every AI room's input is locked and it starts again"
                );
                let Some((l, ai)) = upgrade(&live) else {
                    return;
                };
                ai.lock_all(&l);
                drop((l, ai));
                tokio::time::sleep(RESTART_AFTER).await;
            }
            Err(_) => return,
        }
    }
}

/// The sequencer task (see the module docs). Ends with the Bridge. Holds no `Live` (nor the AI
/// rooms) while it waits, so the Bridge's end closes its queue.
async fn sequencer(live: Weak<Live>, rx: Arc<tokio::sync::Mutex<mpsc::Receiver<SeqIn>>>) {
    let mut rx = rx.lock_owned().await;
    let mut held: VecDeque<SeqIn> = VecDeque::new();
    let mut pending: Option<Pending> = None;
    let mut open = true;
    let mut next_probe: Option<Instant> = None;
    loop {
        let Some((l, ai)) = upgrade(&live) else {
            return;
        };
        let times = ai.times();
        // Unavailable (an abandoned commit): batches go on, without appending.
        let free = pending.as_ref().is_none_or(|p| p.abandoned);
        if free && !held.is_empty() {
            let n = held.len().min(BATCH);
            let batch: Vec<SeqIn> = held.drain(..n).collect();
            if let Some(p) = ai.begin_batch(&l, batch, pending.is_some()) {
                pending = Some(p);
            }
            continue;
        }
        if !open && held.is_empty() && pending.is_none() {
            return;
        }
        if pending.is_none() && ai.write_blocked() {
            let now = Instant::now();
            match next_probe {
                Some(t) if now >= t => {
                    pending = Some(ai.begin_probe());
                    next_probe = None;
                    continue;
                }
                Some(_) => {}
                None => next_probe = Some(now + times.probe_every),
            }
        } else if pending.is_none() {
            next_probe = None;
        }
        drop((l, ai));
        let probe_at = if pending.is_none() { next_probe } else { None };
        let step = tokio::select! {
            biased;
            w = wait_opt(pending.as_mut(), times) => Step::Waited(w),
            x = rx.recv(), if open && held.len() < HELD_MAX => Step::Got(x),
            _ = sleep_opt(probe_at) => Step::Tick,
        };
        match step {
            Step::Got(Some(x)) => {
                held.push_back(x);
                while held.len() < HELD_MAX
                    && let Ok(x) = rx.try_recv()
                {
                    held.push_back(x);
                }
            }
            Step::Got(None) => open = false,
            Step::Tick => {}
            Step::Waited(w) => {
                let Some((l, ai)) = upgrade(&live) else {
                    return;
                };
                let Some(p) = pending.as_mut() else {
                    continue;
                };
                match w {
                    Waited::Late => {
                        if matches!(p.work, Work::Probe(_)) {
                            // A probe that takes this long did not work.
                            pending = None;
                        } else {
                            p.late = true;
                            if let Work::Batch { items, .. } = &p.work {
                                ai.commit_late(&l, items);
                            }
                        }
                    }
                    Waited::Hard => {
                        p.abandoned = true;
                        if let Work::Batch { flushes, .. } = &mut p.work {
                            for f in flushes.drain(..) {
                                let _ = f.send(());
                            }
                        }
                        ai.enter_unavailable(&l);
                    }
                    Waited::Done(got) => {
                        let Some(p) = pending.take() else {
                            continue;
                        };
                        match (p.work, got) {
                            (Work::Batch { items, flushes, .. }, Got::Batch(results)) => {
                                ai.finish_batch(&l, items, results, p.late);
                                for f in flushes {
                                    let _ = f.send(());
                                }
                                if p.abandoned {
                                    tracing::warn!(
                                        "the history answered the late commit; the AI rooms' sequencer appends again"
                                    );
                                }
                            }
                            (Work::Probe(_), Got::Probe(r)) => ai.probed(&l, r),
                            _ => {}
                        }
                    }
                }
            }
        }
    }
}

/// A commit whose sequencer was gone when it ended (a panic): what it committed reached
/// nobody live, so every WebSocket is told the gap.
fn orphaned(live: &Weak<Live>, results: &[Result<u64, HistoryError>]) {
    let seqs = results.iter().filter_map(|r| r.as_ref().ok().copied());
    let (Some(from), Some(to)) = (seqs.clone().min(), seqs.max()) else {
        return;
    };
    tracing::error!(
        from,
        to,
        "AI room events were committed after their sequencer was gone; every WebSocket is told the gap"
    );
    if let Some(l) = live.upgrade() {
        l.outbox.ai_gap_all(from, to);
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

/// Prompts whose last recorded state is not an end state (oldest first), with the state they
/// end in at a restart (S9): `interaction.detected` → `stale`, `consumed` →
/// `delivery_unknown`, `sent` → `unconfirmed`.
fn unended_prompts(events: &[HistoryEvent]) -> Vec<(String, &'static str)> {
    let mut open: Vec<(String, &'static str)> = Vec::new();
    for e in events {
        let Ok(body) = serde_json::from_slice::<Value>(&e.body) else {
            continue;
        };
        let Some(id) = body["p"]["requestId"].as_str() else {
            continue;
        };
        open.retain(|(x, _)| x != id);
        let next = match (e.kind.as_str(), body["p"]["state"].as_str()) {
            ("interaction.detected", _) => Some("stale"),
            (_, Some("consumed")) => Some("delivery_unknown"),
            (_, Some("sent")) => Some("unconfirmed"),
            _ => None,
        };
        if let Some(n) = next {
            open.push((id.to_owned(), n));
        }
    }
    open
}

/// A generation above every one the history can hold for a room whose history could not be
/// read: every generation that is in the history was recorded at a sequence at least as large
/// as itself (a room's first state is generation 1 at sequence 1 or later, and each start
/// adds one to both at least), and the sequence never goes back, so the last sequence + 1 is
/// above all of them. No history: nothing is recorded in this run, any value is new.
fn unknown_generation(last_seq: Option<u64>) -> u32 {
    last_seq.map_or(0, |s| {
        u32::try_from(s.saturating_add(1))
            .unwrap_or(GENERATION_CAP)
            .min(GENERATION_CAP)
    })
}

/// A read that took longer than [`Times::read_each`] (or a stream longer than
/// [`Times::stream_max`]).
struct Slow;

impl AiLive {
    // ------------------------------------------------------------------ restart

    /// Bring a stored room back `interrupted` (design §4.4): its generation from the history
    /// (the next start counts on from it, S7), its inputs without an end state recorded
    /// `delivery_unknown` (§11.5), and an `interrupted` `room.state` recorded if that is new;
    /// both through the sequencer (in order, sent once committed).
    ///
    /// If the room's history can't be read (damaged, failing, or too slow): its input is locked
    /// until it is started (a successful write does not unlock it), its generation is one the
    /// history cannot hold yet ([`unknown_generation`]), and its replay is a snapshot marked
    /// `damaged` (what it waited for is not known).
    pub(super) async fn restore(self: &Arc<Self>, live: &Arc<Live>, r: AiRoomRecord) {
        let id = r.room_id.clone();
        let creator = r.created_by.clone();
        let each = self.times().read_each;
        let tail = |kinds: &'static [&'static str], n: usize| {
            tokio::time::timeout(each, self.log.room_tail(id.clone(), kinds, n))
        };
        let (last, unreadable) = match tail(STATE_KINDS, 1).await {
            Ok(Ok(v)) => (v.last().and_then(stored_generation), false),
            Ok(Err(e)) => {
                tracing::error!(room = %id, error = %e, "the history of an AI room could not be read at its restart");
                (None, true)
            }
            Err(_) => {
                tracing::error!(room = %id, "the history of an AI room did not answer at its restart");
                (None, true)
            }
        };
        let (open, unsettled) = match tail(INPUT_KINDS, RESTORE_TAIL).await {
            Ok(Ok(v)) => (unfinished(&v), false),
            Ok(Err(e)) => {
                tracing::error!(room = %id, error = %e, "the inputs of an AI room could not be read at its restart");
                (Vec::new(), true)
            }
            Err(_) => {
                tracing::error!(room = %id, "the inputs of an AI room could not be read in time at its restart");
                (Vec::new(), true)
            }
        };
        // S9: prompts without an end state: a detected one is stale (the Bridge that showed it
        // is gone), a consumed answer `delivery_unknown`, a sent one `unconfirmed`.
        let (prompts, prompts_unsettled) = match tail(INTERACTION_KINDS, RESTORE_TAIL).await {
            Ok(Ok(v)) => (unended_prompts(&v), false),
            Ok(Err(e)) => {
                tracing::error!(room = %id, error = %e, "the prompts of an AI room could not be read at its restart");
                (Vec::new(), true)
            }
            Err(_) => {
                tracing::error!(room = %id, "the prompts of an AI room could not be read in time at its restart");
                (Vec::new(), true)
            }
        };
        let unsettled = unsettled || prompts_unsettled;
        let generation = if unreadable {
            unknown_generation(self.log.progress().map(|p| p.seq))
        } else {
            last.as_ref().map_or(0, |(g, _)| *g)
        };
        match self.rooms.register_interrupted(r, generation) {
            Ok((h, events)) => {
                let at = now_text();
                let item = |kind: &'static str, payload: Value, state: Option<(Phase, u32)>| Item {
                    creator: creator.clone(),
                    room: id.clone(),
                    kind,
                    payload,
                    lease: None,
                    is_state: state.is_some(),
                    state,
                    persist: true,
                    redacted: false,
                    at: at.clone(),
                    after: After::None,
                };
                let mut items: Vec<Item> = open
                    .iter()
                    .map(|m| {
                        let p =
                            delivery_payload(&id, "messageId", m, DeliveryState::DeliveryUnknown);
                        item("message.delivery", p, None)
                    })
                    .collect();
                items.extend(prompts.iter().map(|(request, state)| {
                    let p = json!({
                        "v": wire::EVENT_VERSION,
                        "roomId": id,
                        "requestId": request,
                        "state": state,
                        "reason": "bridge_restart",
                    });
                    item("interaction.resolved", p, None)
                }));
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
                    items.push(item(
                        "room.state",
                        p,
                        Some((Phase::Interrupted, generation)),
                    ));
                }
                if unreadable || unsettled {
                    tracing::error!(room = %id, generation, "the AI room's input stays locked until it is started; its replay is marked damaged");
                    self.unsettled().insert(id.clone());
                    h.history_failed();
                }
                self.stored().insert(id.clone());
                if !items.is_empty() && self.seq_tx.send(SeqIn::Items(items)).await.is_err() {
                    tracing::error!(room = %id, "the restart of an AI room could not be recorded");
                }
                self.pump(live, events, creator);
            }
            Err(_) => tracing::error!(room = %id, "a stored AI room could not be restored"),
        }
        self.restoring
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&id);
    }

    /// Pending prompts past their `expiresAt` are `expired` (S9), recorded and sent like the
    /// others. From the ticker.
    pub(super) fn expire_answers(&self) {
        let due = self.approvals.expire_due(time::OffsetDateTime::now_utc());
        self.send_resolved(due, "expired", None);
    }

    /// `interaction.resolved{state, reason}` of prompts the engine ended outside the rooms'
    /// actors (expiry, too many refused signatures), recorded and sent like the others.
    pub(super) fn send_resolved(
        &self,
        ended: Vec<(String, String)>,
        state: &'static str,
        reason: Option<&'static str>,
    ) {
        if ended.is_empty() {
            return;
        }
        let at = now_text();
        let items: Vec<Item> = ended
            .into_iter()
            .map(|(room, request)| Item {
                creator: self
                    .rooms
                    .get(&room)
                    .map(|h| h.created_by().to_owned())
                    .unwrap_or_default(),
                payload: {
                    let mut p = json!({
                        "v": wire::EVENT_VERSION,
                        "roomId": room,
                        "requestId": request,
                        "state": state,
                    });
                    if let Some(r) = reason {
                        p["reason"] = json!(r);
                    }
                    p
                },
                persist: self.stored().contains(&room),
                room,
                kind: "interaction.resolved",
                lease: None,
                is_state: false,
                state: None,
                redacted: false,
                at: at.clone(),
                after: After::None,
            })
            .collect();
        let tx = self.seq_tx.clone();
        self.runtime.spawn(async move {
            if tx.send(SeqIn::Items(items)).await.is_err() {
                tracing::error!("the end of AI room prompts could not be recorded");
            }
        });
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
                    .map(|r| {
                        let mut v = json!({"i": r.i, "text": r.text});
                        if r.masked {
                            v["masked"] = json!(true);
                        }
                        v
                    })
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
            AiEvent::MessageDelta {
                room_id,
                generation,
                message_id,
                text,
                replace_from,
            } => {
                let p = json!({
                    "v": wire::EVENT_VERSION,
                    "roomId": room_id,
                    "generation": generation,
                    "messageId": message_id,
                    "text": text,
                    "replaceFrom": replace_from,
                });
                (room_id, "message.delta", p)
            }
            AiEvent::OutputGap {
                room_id,
                generation,
                dropped_bytes,
                message_ids,
            } => {
                let p = json!({
                    "v": wire::EVENT_VERSION,
                    "roomId": room_id,
                    "generation": generation,
                    "reason": "output_limit",
                    "droppedBytes": dropped_bytes,
                    "messageIds": message_ids,
                });
                (room_id, "stream.gap", p)
            }
            AiEvent::InteractionGap {
                room_id,
                generation,
                dropped,
            } => {
                let p = json!({
                    "v": wire::EVENT_VERSION,
                    "roomId": room_id,
                    "generation": generation,
                    "reason": "interaction_limit",
                    "droppedCount": dropped,
                });
                (room_id, "stream.gap", p)
            }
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
            state: None,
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
                it.state = Some((phase, generation));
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
            // Typed text: its delivery as a message's.
            AiEvent::InteractionDelivery {
                room_id,
                request_id,
                state,
                answer: false,
            } => {
                let p = delivery_payload(&room_id, "requestId", &request_id, state);
                let persist = stored(&room_id);
                item(room_id, "interaction.resolved", p, persist, After::None)
            }
            // A verified answer (S9): `sent`, `delivery_unknown` (never sent again), or `stale`
            // when it was never written.
            AiEvent::InteractionDelivery {
                room_id,
                request_id,
                state,
                answer: true,
            } => {
                let (name, reason) = match state {
                    DeliveryState::Queued => return None,
                    DeliveryState::Sent => {
                        self.approvals.mark_delivery(&request_id, true);
                        ("sent", None)
                    }
                    DeliveryState::DeliveryUnknown => {
                        self.approvals.mark_delivery(&request_id, false);
                        ("delivery_unknown", None)
                    }
                    DeliveryState::Failed(r) => {
                        self.approvals.abandon(&request_id);
                        ("stale", Some(r.as_str()))
                    }
                };
                let mut p = json!({
                    "v": wire::EVENT_VERSION,
                    "roomId": room_id,
                    "requestId": request_id,
                    "state": name,
                });
                if let Some(r) = reason {
                    p["reason"] = json!(r);
                }
                let persist = stored(&room_id);
                item(room_id, "interaction.resolved", p, persist, After::None)
            }
            AiEvent::InteractionConsumed {
                room_id,
                request_id,
                device_id,
                option_id,
            } => {
                let p = json!({
                    "v": wire::EVENT_VERSION,
                    "roomId": room_id,
                    "requestId": request_id,
                    "state": "consumed",
                    "deviceId": device_id,
                    "optionId": option_id,
                });
                let persist = stored(&room_id);
                item(
                    room_id,
                    "interaction.resolved",
                    p,
                    persist,
                    After::Answer(request_id),
                )
            }
            AiEvent::InteractionOutcome {
                room_id,
                request_id,
                handled,
            } => {
                if !self.approvals.mark_outcome(&request_id, handled) {
                    return None;
                }
                let p = json!({
                    "v": wire::EVENT_VERSION,
                    "roomId": room_id,
                    "requestId": request_id,
                    "state": if handled { "handled" } else { "unconfirmed" },
                });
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
            AiEvent::MessageOutput {
                room_id,
                generation,
                message_id,
                text,
                truncated,
                masked,
                screen,
            } => {
                let p = json!({
                    "v": wire::EVENT_VERSION,
                    "roomId": room_id,
                    "generation": generation,
                    "messageId": message_id,
                    "origin": "cli",
                    "format": "plain",
                    "text": text,
                    "confidence": if screen { "low" } else { "normal" },
                    "truncated": truncated,
                    "masked": masked,
                    "screen": screen,
                });
                let persist = stored(&room_id);
                item(room_id, "message.output", p, persist, After::None)
            }
            AiEvent::InteractionDetected {
                room_id,
                generation,
                session_id,
                request_id,
                kind,
                title,
                excerpt,
                options,
                answers,
                screen_digest,
            } => {
                // S9: the engine's request; without one (nothing the server can answer, or it
                // could not be made) the phone offers typed text only.
                let made = self.detected(
                    live,
                    &room_id,
                    generation,
                    session_id.as_deref(),
                    &request_id,
                    &title,
                    &excerpt,
                    &options,
                    answers,
                    &screen_digest,
                );
                let options: Vec<Value> = if made.is_some() {
                    options
                        .into_iter()
                        .map(|(id, label)| json!({"id": id, "label": label}))
                        .collect()
                } else {
                    Vec::new()
                };
                let mut p = json!({
                    "v": wire::EVENT_VERSION,
                    "roomId": room_id,
                    "requestId": request_id,
                    "sessionId": session_id,
                    "generation": generation,
                    "source": "pty_detected",
                    "verificationLevel": "detected",
                    "kind": kind,
                    "title": title,
                    "rawExcerpt": excerpt,
                    "options": options,
                    "screenDigest": screen_digest,
                });
                if let Some(d) = made {
                    p["actionDigest"] = json!(d.action_digest);
                    p["expiresAt"] = json!(d.expires_at);
                    p["signOptions"] = json!(d.sign_options);
                }
                let persist = stored(&room_id);
                item(room_id, "interaction.detected", p, persist, After::None)
            }
            AiEvent::InteractionStale {
                room_id,
                request_id,
            } => {
                // Announced once: not for an answer already under way or ended (its own
                // states say what became of it), nor for one that expired.
                match self.approvals.mark_stale(&request_id) {
                    None | Some(ApprovalState::Pending) => {}
                    Some(_) => return None,
                }
                let p = json!({
                    "v": wire::EVENT_VERSION,
                    "roomId": room_id,
                    "requestId": request_id,
                    "state": "stale",
                });
                let persist = stored(&room_id);
                item(room_id, "interaction.resolved", p, persist, After::None)
            }
            AiEvent::RoomActivity { .. }
            | AiEvent::ScreenSnapshot { .. }
            | AiEvent::MessageDelta { .. }
            | AiEvent::OutputGap { .. }
            | AiEvent::InteractionGap { .. } => return None,
        })
    }

    /// Prepare a batch and start its commit. `None`: handled already (nothing persistent, or
    /// the sequencer is `unavailable`: its persistent events count as not recorded).
    fn begin_batch(
        &self,
        live: &Arc<Live>,
        batch: Vec<SeqIn>,
        unavailable: bool,
    ) -> Option<Pending> {
        let mut flushes = Vec::new();
        let mut items = Vec::new();
        for x in batch {
            match x {
                SeqIn::Flush(tx) => flushes.push(tx),
                SeqIn::Event { creator, ev } => items.extend(self.prepare(live, creator, *ev)),
                SeqIn::Items(v) => items.extend(v),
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
        if news.is_empty() || unavailable {
            let results = news
                .iter()
                .map(|_| {
                    Err(HistoryError::Stopped(
                        "the history did not answer a commit in time".into(),
                    ))
                })
                .collect();
            self.finish_batch(live, items, results, false);
            for f in flushes {
                let _ = f.send(());
            }
            return None;
        }
        // In a task of its own, whose answer is always taken (see the module docs).
        let (tx, rx) = oneshot::channel();
        let commit = self.log.append_many(news);
        let weak = Arc::downgrade(live);
        self.runtime.spawn(async move {
            let results = commit.await;
            if let Err(results) = tx.send(results) {
                orphaned(&weak, &results);
            }
        });
        Some(Pending {
            work: Work::Batch { items, flushes, rx },
            started: Instant::now(),
            late: false,
            abandoned: false,
        })
    }

    fn begin_probe(&self) -> Pending {
        let (tx, rx) = oneshot::channel();
        let probe = self.log.probe();
        self.runtime.spawn(async move {
            let _ = tx.send(probe.await);
        });
        Pending {
            work: Work::Probe(rx),
            started: Instant::now(),
            late: false,
            abandoned: false,
        }
    }

    fn probed(&self, live: &Arc<Live>, r: Result<(), HistoryError>) {
        match r {
            Ok(()) => self.history_works(live, &HashSet::new()),
            Err(e) => tracing::debug!(error = %e, "the history still does not take writes"),
        }
    }

    /// Whether a room is locked by the sequencer (a probe is due now and then).
    fn write_blocked(&self) -> bool {
        !self.seq_state().write_blocked.is_empty()
    }

    /// The commit's outcome is unknown after `commit_wait`: its rooms are locked now, as for a
    /// failure (what waits fails, nothing more is written to the child), and it is still
    /// awaited.
    fn commit_late(&self, live: &Arc<Live>, items: &[Item]) {
        let mut seen = HashSet::new();
        for it in items.iter().filter(|i| i.persist) {
            if seen.insert(it.room.as_str()) {
                tracing::error!(room = %it.room, "the history did not answer a commit in time; the AI room's input is locked until it records again");
                self.lock_room(live, &it.room, &it.creator);
            }
        }
    }

    /// A commit is not answered after `hard_wait`: every AI room is locked, and later batches
    /// are not appended until it ends.
    fn enter_unavailable(&self, live: &Arc<Live>) {
        tracing::error!(
            "the history has not answered a commit for too long; every AI room's input is locked and nothing more is recorded until it answers"
        );
        self.lock_all(live);
    }

    /// Lock every AI room's input (as the sequencer does after a failed write).
    pub(super) fn lock_all(&self, live: &Arc<Live>) {
        for h in self.rooms.handles() {
            self.lock_room(live, h.room_id(), h.created_by());
        }
    }

    /// Fail closed: the room's input locks; its viewers learn it once (`history.unavailable`).
    /// The next write that works unlocks it ([`Self::history_works`]).
    fn lock_room(&self, live: &Arc<Live>, room: &str, creator: &str) {
        self.seq_state().write_blocked.insert(room.to_owned());
        let Some(h) = self.rooms.get(room) else {
            return;
        };
        if h.history_failed() {
            let p = json!({
                "v": wire::EVENT_VERSION,
                "roomId": room,
                "code": "history.unavailable",
            });
            let ev = super::ai_event("history.unavailable", room, None, p);
            for d in self.viewers(live, room, creator) {
                live.outbox.try_send_ai(&d, &ev);
            }
        }
    }

    /// A write worked: the rooms the sequencer locked (but those in `except`, which failed in
    /// that very batch) are unlocked, and their viewers get their `room.state`.
    fn history_works(&self, live: &Arc<Live>, except: &HashSet<String>) {
        let rooms: Vec<String> = {
            let mut st = self.seq_state();
            let v: Vec<String> = st
                .write_blocked
                .iter()
                .filter(|r| !except.contains(*r))
                .cloned()
                .collect();
            for r in &v {
                st.write_blocked.remove(r);
            }
            v
        };
        for room in rooms {
            let Some(h) = self.rooms.get(&room) else {
                continue;
            };
            if !h.history_ok() {
                continue;
            }
            tracing::info!(room = %room, "the history records again; the AI room's input is unlocked");
            live.outbox.ai_unavailable_clear(&room);
            for d in self.viewers(live, &room, h.created_by()) {
                let p = self.state_now(live, &h, &d);
                live.outbox
                    .try_send_ai(&d, &super::ai_event("room.state", &room, None, p));
            }
        }
    }

    /// The end of a commit: what was committed is sent, in order, the rest is not (see the
    /// module docs). `late`: the rooms were locked when it was not answered in time, so its
    /// inputs were failed already (their book and recorded state are left as they are now).
    fn finish_batch(&self, live: &Arc<Live>, items: Vec<Item>, results: Results, late: bool) {
        let mut results = results.into_iter();
        let mut failed: HashSet<String> = HashSet::new();
        let mut wrote = false;
        for it in items {
            let seq = if it.persist {
                match results.next() {
                    Some(Ok(s)) => {
                        wrote = true;
                        Some(s)
                    }
                    other => {
                        let why = other.map_or("no answer".to_owned(), |e| {
                            e.err().map(|e| e.to_string()).unwrap_or_default()
                        });
                        tracing::error!(room = %it.room, kind = it.kind, error = %why, "an AI room event was not recorded; it is not sent and the room's input is locked");
                        failed.insert(it.room.clone());
                        self.not_recorded(live, &it, late);
                        continue;
                    }
                }
            } else {
                None
            };
            if seq.is_some()
                && let Some(k) = it.state
            {
                self.seq_state().last.insert(it.room.clone(), k);
            }
            if !(late && it.persist) {
                self.recorded(&it);
            }
            self.send(live, &it, seq);
        }
        if wrote {
            self.history_works(live, &failed);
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
            After::Answer(request) => {
                if let Some(h) = self.rooms.get(&it.room) {
                    h.answer_recorded(request);
                }
            }
            After::None | After::LeaseLost(_) => {}
        }
    }

    /// Not committed: never sent; the room locks ([`Self::lock_room`]).
    fn not_recorded(&self, live: &Arc<Live>, it: &Item, late: bool) {
        if it.is_state {
            self.seq_state().forget(&it.room);
        }
        if !late {
            match &it.after {
                After::User(message) => {
                    self.seq_state().users.remove(message);
                }
                // The state is real even if not recorded: a duplicate `message.send` shows it.
                After::Delivery { message, state } => {
                    self.seq_state().users.remove(message);
                    self.book().set_state(message, *state);
                }
                // Its room locks below: the answer fails there (`stale`), never written.
                After::None | After::LeaseLost(_) | After::Answer(_) => {}
            }
        }
        self.lock_room(live, &it.room, &it.creator);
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
            let blocked = self
                .rooms
                .get(&it.room)
                .is_some_and(|h| h.history_blocked());
            for d in &viewers {
                let mut p = it.payload.clone();
                p["lease"] = lease_view_json(live, it.lease.as_ref(), d);
                p["historyUnavailable"] = json!(blocked);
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
    /// the pumps were seen empty twice in a row, each time before a flush that came back (an
    /// event between a channel and its pump's count is seen the second time). At most
    /// [`FLUSH_WAIT`].
    pub(crate) async fn flush(&self) {
        let wait = async {
            let mut idle_before = false;
            loop {
                let idle = self.pumping.load(Ordering::SeqCst) == 0
                    && self.rooms.handles().iter().all(|h| h.queued_events() == 0);
                let (tx, rx) = oneshot::channel();
                if self.seq_tx.send(SeqIn::Flush(tx)).await.is_err() || rx.await.is_err() {
                    return;
                }
                // Idle twice, each before its flush was sent: everything before it is handled.
                if idle && idle_before {
                    return;
                }
                idle_before = idle;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        if tokio::time::timeout(FLUSH_WAIT, wait).await.is_err() {
            tracing::warn!("the AI rooms' last events were not all recorded before the shutdown");
        }
    }

    // ------------------------------------------------------------------ reads

    /// One read, at most [`Times::read_each`].
    async fn bounded<T>(&self, read: impl Future<Output = T>) -> Result<T, Slow> {
        tokio::time::timeout(self.times().read_each, read)
            .await
            .map_err(|_| Slow)
    }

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

    /// Rooms `device` may `view` whose input is locked because the history does not record
    /// (`sync.complete.historyUnavailable`).
    fn blocked_views(&self, live: &Live, device: &str) -> Vec<String> {
        let mut v: Vec<String> = self
            .view_rooms(live, device)
            .into_iter()
            .filter(|r| self.rooms.get(r).is_some_and(|h| h.history_blocked()))
            .collect();
        v.sort();
        v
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

    /// `sync.snapshot` of one room: its state now and its newest events up to `w`. `damaged`:
    /// its history could not be read at the restart (marked so even if this read works).
    #[allow(clippy::too_many_arguments)]
    async fn snapshot(
        &self,
        live: &Live,
        room: &str,
        device: &str,
        w: u64,
        epoch: Option<&str>,
        crid: &str,
        damaged: bool,
    ) -> Result<Option<ServerEvent>, Slow> {
        let Some(h) = self.rooms.get(room) else {
            return Ok(None);
        };
        let state = self.state_now(live, &h, device);
        let mut entry = json!({"roomId": room, "state": state});
        let read = self
            .bounded(
                self.log
                    .page(room.to_owned(), Some(w.saturating_add(1)), SNAPSHOT_EVENTS),
            )
            .await?;
        match read {
            Ok(page) => {
                let (events, cut) = Self::entries(live, &page.events, device, SNAPSHOT_BYTES);
                entry["events"] = json!(events);
                entry["more"] = json!(page.more || cut);
                entry["history"] = json!(if damaged { "damaged" } else { "ok" });
            }
            Err(e) => {
                entry["events"] = json!([]);
                entry["more"] = json!(false);
                let what = if damaged || matches!(e, HistoryError::Corrupt(_)) {
                    "damaged"
                } else {
                    "unavailable"
                };
                entry["history"] = json!(what);
            }
        }
        // `view` again after the read.
        if !self.allowed(live, &h, device, RoomPermission::View) {
            return Ok(None);
        }
        let p = json!({
            "v": wire::EVENT_VERSION,
            "sequence": w,
            "historyEpoch": epoch,
            "gap": true,
            "rooms": [entry],
        });
        Ok(Some(raw_event("sync.snapshot", Some(crid), p)))
    }

    /// The replay of one `sync.request` (see the module docs), into `tx`. `Ok(false)`: the
    /// WebSocket is gone.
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
    ) -> Result<bool, Slow> {
        let after = req.after_sequence;
        let views = self.view_rooms(live, device);
        let unsettled = self.unsettled().clone();
        let mut snap: BTreeSet<String> = BTreeSet::new();
        let mut replay: HashSet<String> = HashSet::new();
        let same_epoch = epoch.is_some() && req.history_epoch.as_deref() == epoch;
        if !same_epoch
            || after > w
            || !self
                .bounded(self.log.replay_complete(after, HashSet::new()))
                .await?
        {
            snap.extend(views);
        } else {
            for r in views {
                let one = HashSet::from([r.clone()]);
                if !unsettled.contains(&r)
                    && self.bounded(self.log.replay_complete(after, one)).await?
                {
                    replay.insert(r);
                } else {
                    snap.insert(r);
                }
            }
        }
        for r in std::mem::take(&mut snap) {
            let damaged = unsettled.contains(&r);
            if let Some(ev) = self
                .snapshot(live, &r, device, w, epoch, crid, damaged)
                .await?
                && tx.send(ev).await.is_err()
            {
                return Ok(false);
            }
        }
        let mut cursor = after;
        while !replay.is_empty() && cursor < w {
            let frame = match self
                .bounded(self.log.range(cursor, w, replay.clone()))
                .await?
            {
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
                    return Ok(false);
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
        // The floors again: a room trimmed or cleared while it was replayed lost events in
        // between (a range does not tell). Such a room gets a snapshot after its events.
        if !replay.is_empty()
            && !self
                .bounded(self.log.replay_complete(after, replay.clone()))
                .await?
        {
            for r in replay.clone() {
                let one = HashSet::from([r.clone()]);
                if !self.bounded(self.log.replay_complete(after, one)).await? {
                    snap.insert(r);
                }
            }
        }
        for r in snap {
            let damaged = unsettled.contains(&r);
            if let Some(ev) = self
                .snapshot(live, &r, device, w, epoch, crid, damaged)
                .await?
                && tx.send(ev).await.is_err()
            {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// The end of a stream that ran out of time (`history.unavailable`), if its WebSocket takes it
/// soon.
async fn end_slow(tx: &mpsc::Sender<ServerEvent>, crid: &str) {
    let ev = error("history.unavailable", Some(crid));
    let _ = tokio::time::timeout(END_SEND_WAIT, tx.send(ev)).await;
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

    /// `sync.request` with AI rooms on (PROTOCOL §11.4): the per-device frame limit, no
    /// repeated key, device permission `room.read`, then a replay slot. `None`: AI rooms are
    /// off. `Some(Err)`: the answer now (a refusal).
    pub(crate) fn ai_sync(
        self: &Arc<Self>,
        rec: &DeviceRecord,
        raw: &[u8],
        req: SyncRequest,
        crid: &str,
    ) -> Option<Result<AiStream, Box<ServerEvent>>> {
        let ai = self.ai.get()?.clone();
        let refuse = |code: &str| Some(Err(Box::new(error(code, Some(crid)))));
        if !self
            .limiter()
            .may_send_frame(&rec.device_id, std::time::Instant::now())
        {
            return refuse(RoomError::RateLimited.code());
        }
        if wire::check_unique_keys(raw).is_err() {
            return refuse(RoomError::Invalid.code());
        }
        if !rec.has(perm::ROOM_READ) {
            return refuse(RoomError::PermDenied.code());
        }
        let (tx, rx) = mpsc::channel(STREAM_QUEUE);
        // W is fixed now: this WebSocket's live queue (registered at `hello`) has everything after.
        let mark = ai.log.progress();
        let w = mark.map_or(0, |p| p.seq);
        let epoch = mark.map(|p| p.epoch.to_hex());
        let (live, device, crid) = (self.clone(), rec.device_id.clone(), crid.to_owned());
        ai.runtime.clone().spawn(async move {
            let t = ai.times();
            let permit = tokio::time::timeout(t.read_wait, ai.reads.clone().acquire_owned()).await;
            // Given back however this task ends.
            let Ok(Ok(_permit)) = permit else {
                let _ = tx
                    .send(error(RoomError::RateLimited.code(), Some(&crid)))
                    .await;
                return;
            };
            let run = ai.sync_run(&live, &device, &req, w, epoch.as_deref(), &crid, &tx);
            match tokio::time::timeout(t.stream_max, run).await {
                Ok(Ok(true)) => {}
                Ok(Ok(false)) => return,
                Ok(Err(Slow)) | Err(_) => {
                    tracing::warn!(device = %device, "a replay of the AI rooms' history ran out of time");
                    end_slow(&tx, &crid).await;
                    return;
                }
            }
            let blocked = ai.blocked_views(&live, &device);
            let p = json!({"sequence": w, "historyEpoch": epoch, "historyUnavailable": blocked});
            let _ = tx.send(raw_event("sync.complete", Some(&crid), p)).await;
        });
        Some(Ok(AiStream { events: rx }))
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
            let t = ai.times();
            let permit = tokio::time::timeout(t.read_wait, ai.reads.clone().acquire_owned()).await;
            let Ok(Ok(_permit)) = permit else {
                let _ = tx.send(error(RoomError::RateLimited.code(), c)).await;
                return;
            };
            let limit = usize::try_from(req.limit).unwrap_or(1);
            let read = ai
                .bounded(ai.log.page(req.room_id.clone(), req.before_seq, limit))
                .await;
            // `view` again after the read: one taken back meanwhile gets nothing.
            let ev = if !ai.allowed(&live, &h, &device, RoomPermission::View) {
                error(RoomError::PermDenied.code(), c)
            } else {
                match read {
                    Ok(Ok(page)) => {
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
                    Ok(Err(HistoryError::Corrupt(_))) => error("history.damaged", c),
                    Ok(Err(_)) | Err(Slow) => error("history.unavailable", c),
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

    /// S9: at a restart, a prompt without an end state ends: detected → stale, consumed →
    /// delivery_unknown, sent → unconfirmed; ended ones are left.
    #[test]
    fn unended_prompts_end_at_a_restart() {
        let ev = |seq: u64, kind: &str, id: &str, state: Option<&str>| {
            let mut p = json!({"requestId": id});
            if let Some(s) = state {
                p["state"] = json!(s);
            }
            HistoryEvent {
                seq,
                room_id: "r".into(),
                kind: kind.into(),
                body: serde_json::to_vec(&json!({"p": p})).unwrap(),
                redacted: false,
            }
        };
        let v = [
            ev(1, "interaction.detected", "a", None),
            ev(2, "interaction.detected", "b", None),
            ev(3, "interaction.resolved", "b", Some("consumed")),
            ev(4, "interaction.detected", "c", None),
            ev(5, "interaction.resolved", "c", Some("consumed")),
            ev(6, "interaction.resolved", "c", Some("sent")),
            ev(7, "interaction.detected", "d", None),
            ev(8, "interaction.resolved", "d", Some("stale")),
            ev(9, "interaction.detected", "e", None),
            ev(10, "interaction.resolved", "e", Some("consumed")),
            ev(11, "interaction.resolved", "e", Some("sent")),
            ev(12, "interaction.resolved", "e", Some("handled")),
        ];
        assert_eq!(
            unended_prompts(&v),
            [
                ("a".to_string(), "stale"),
                ("b".to_string(), "delivery_unknown"),
                ("c".to_string(), "unconfirmed"),
            ]
        );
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

    /// S7 review: a state that was not committed is forgotten, so the next one is stored again
    /// even with the same phase and generation.
    #[test]
    fn a_state_not_committed_is_stored_again() {
        let mut s = SeqState::default();
        assert!(s.changed("r", Phase::Active, 1));
        assert!(!s.changed("r", Phase::Active, 1));
        s.forget("r");
        assert!(s.changed("r", Phase::Active, 1));
        s.write_blocked.insert("r".into());
        s.drop_room("r");
        assert!(s.write_blocked.is_empty() && s.last.is_empty());
    }

    /// S7 review: a room whose history can't be read gets a generation above any the history
    /// can hold (its last sequence + 1), capped so that starts can still count on.
    #[test]
    fn an_unknown_generation_is_above_every_recorded_one() {
        assert_eq!(unknown_generation(None), 0);
        assert_eq!(unknown_generation(Some(0)), 1);
        assert_eq!(unknown_generation(Some(41)), 42);
        assert_eq!(unknown_generation(Some(u64::MAX)), GENERATION_CAP);
        assert_eq!(
            unknown_generation(Some(u64::from(u32::MAX))),
            GENERATION_CAP
        );
    }
}
