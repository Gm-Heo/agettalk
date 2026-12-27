//! Phone-facing SSH/DB rooms (design `ssh-db-rooms-and-mobile.md` S5, slice S5-2): the room
//! commands of PROTOCOL §10.2 on the service WebSocket, the remote sessions they open, and the
//! events they stream back.
//!
//! # Where things live
//! - [`LiveSession`] (one per room with a session) is part of `RoomsState`, behind the rooms
//!   mutex. Every check-and-transition (ACL, lifecycle, command book, challenge book) happens
//!   in one critical section, and **no await ever runs with that mutex held**.
//! - The SSH/DB connection itself ([`Conn`]) is owned by the session's task (and borrowed by
//!   command tasks through an `Arc`). Revocation, the emergency lock and profile changes reach
//!   it only by **signals** sent under the mutex ([`LiveSession::stop`]): the session's
//!   [`CancellationToken`], the running command's exec/DB cancel handle, and dropping the
//!   pending secrets. The task then closes the connection and sends `session.ended`.
//! - Events go to the WebSockets of one device through [`Outbox`] (never under the rooms
//!   mutex). A challenge and a `secret.request` go only to the session's owner device.
//!
//! # Order of every request
//! The WebSocket layer has already re-checked the device (revoked, expired, locked) and the
//! `clientRequestId`. Here: decode with the raw frame (`parse_room_command`), envelope `roomId`
//! = payload `roomId`, then the **room ACL** of the TLS principal, and only then anything else.
//!
//! # Secrets
//! `secret.submit` values stay inside [`SecretSubmit`] (`Zeroizing`), move once into the
//! connect task, and are wiped by the adapters before any network byte is sent. They are never
//! logged, never stored, and each `(attemptId, field)` is used once.
//!
//! # Honest limits
//! Closing a session or cancelling a command does not guarantee that remote processes end
//! (detached, `nohup`, ignored signals). A command whose result is lost is `unknown` and is
//! never retried.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use bridge_protocol::limits::PROTOCOL_VERSION;
use bridge_protocol::{RoomFrame, ServerEvent};
use bridge_remote::RemoteError;
use bridge_remote::db::oracle::{OraConnector, OraResult, OraSession, OraStatus, OraTarget};
use bridge_remote::db::pg::{PgCell, PgConnector, PgResult, PgSession, PgStatus, PgTarget};
use bridge_remote::db::{
    Cell, DbCancel, DbConnector, DbRequest, DbResult, DbSession, DbStatus, DbTarget, Truncation,
};
use bridge_remote::exec::{
    CancelHandle, CdTarget, ExecEvent, ExecLimits, ExecStatus, OutputStream, parse_managed_cd,
};
use bridge_remote::follow::{
    FollowEnd, FollowIo, FollowItem, LogFollower, LogLine, MAX_FOLLOW, POLL_INTERVAL,
};
use bridge_remote::hostkey::HostKeyStore;
use bridge_remote::secret::EncryptedKey;
use bridge_remote::ssh::{Connector, KbdStep, SshSession};
use bridge_remote::target::SshTarget;
use bridge_rooms::RoomError;
use bridge_rooms::acl::RoomPermission;
use bridge_rooms::challenge::{ChallengeBinding, ChallengeKind, sha256};
use bridge_rooms::clock::{Clock, SystemClock};
use bridge_rooms::command::{CancelOutcome, CommandBook, CommandState, Outcome, Submitted};
use bridge_rooms::lifecycle::{
    EndReason, RemoteSession, SessionEvent, SessionLimits, SessionState, Tick, Transition,
};
use bridge_rooms::profile::{ConnectionProfile, DbDialect};
use bridge_rooms::query::{self, DbQuery, SshQuery};
use bridge_rooms::room::{AuthMethod, RoomKind, RoomTarget};
use bridge_rooms::route::{self, Classification, PlainAction, Routed};
use bridge_rooms::wire::{
    self, ApprovalChallenge, CommandPrepared, CommandStateEvent, ConnectionState, CwdUpdated,
    DbCell, DbColumn, DbResultDone, DbResultRows, DbResultSchema, HostkeyPending, InputMode,
    LogBatch, LogState, OutputChunk, QueryUnsupported, ResultTruncated, RoomCommand, RoomEvent,
    RoomFollow, RoomState, SecretField, SecretRequest, SecretSubmit, SessionEnded, SessionExpiring,
    SftpEntry, SftpList, StreamGap, limits, log_state,
};
use bridge_security::registry::{DeviceRecord, perm};
use bridge_security::rng::{b64url, random_bytes};
use bridge_storage::{AuditEvent, AuditNote};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

use super::{ChangeDone, ChangeError, ChangeOutcome, ChangeRequest, Rooms, RoomsState};

/// Events queued per WebSocket before a sender waits (output) or drops (lifecycle).
pub(crate) const EVENT_QUEUE: usize = 512;
/// How long an async sender waits for one slow WebSocket before it gives up on it.
const SEND_WAIT: Duration = Duration::from_secs(5);
/// Session timers are enforced this often.
const TICK: Duration = Duration::from_secs(1);

/// Secret attempts (design §4 table): per (device, room) 5 failures lock for 15 min, with a
/// delay of 1, 2, 4, 8 s after each failure; at most 30 authentications per hour Bridge-wide.
const MAX_SECRET_FAILURES: u32 = 5;
const SECRET_LOCKOUT: Duration = Duration::from_secs(15 * 60);
const MAX_AUTH_PER_HOUR: usize = 30;
/// One device's share of [`MAX_AUTH_PER_HOUR`]: one hostile phone can't use up everyone's.
const MAX_AUTH_PER_DEVICE_HOUR: usize = 10;
/// A device whose (device, room) attempts were locked this many times within the hour gets no
/// new authentication on any room until the oldest lockout is an hour old (moving between rooms
/// doesn't give it new guesses).
const MAX_LOCKOUTS_PER_DEVICE: usize = 2;
const HOUR: Duration = Duration::from_secs(3600);
/// `approvalKey.enroll`: at most this many per device in [`ENROLL_WINDOW`].
const MAX_ENROLLS: usize = 3;
const ENROLL_WINDOW: Duration = Duration::from_secs(10 * 60);
/// `room.create`: at most this many per device in [`ROOM_CREATE_WINDOW`] (each is a store write).
const MAX_ROOM_CREATES: usize = 8;
const ROOM_CREATE_WINDOW: Duration = Duration::from_secs(10 * 60);
/// Room frames (§10.2 types) per device in [`FRAME_WINDOW`]; more are refused `rate.limited`
/// before they are decoded, and are not audited.
const MAX_ROOM_FRAMES: usize = 100;
const FRAME_WINDOW: Duration = Duration::from_secs(10);
/// `remoteDenied` entries: at most one per (device, kind) in [`DENIED_WINDOW`]; the next one
/// says how many were left out (`more=N`).
const DENIED_WINDOW: Duration = Duration::from_secs(10);
/// (device, kind) pairs remembered for [`DENIED_WINDOW`]; past it the oldest are forgotten.
const MAX_DENIED_KEYS: usize = 1024;
/// Best-effort audit writes (`remoteConnect`, `remoteDenied`) in flight at once; more are
/// dropped and logged. A command's entry is not one of them: it is awaited, and the command
/// does not run without it.
const MAX_AUDIT_TASKS: usize = 16;
/// Remembered challenge uses per session (connect + commands), so a replay is answered. Uses of
/// challenges the book no longer knows are pruned first.
const MAX_USES: usize = 1024;

/// Runs a body on the rooms state if the session of `room` is still `sid`; `None` otherwise.
/// A macro, not a function taking a closure over `&mut RoomsState`: such a higher-ranked
/// closure makes the async callers not `Send`. The guard never lives across an await.
macro_rules! with_session {
    ($live:expr, $room:expr, $sid:expr, |$st:ident| -> $ret:ty { $($body:tt)* }) => {
        with_session!(@go $live, $room, $sid, $st, (|| -> $ret { $($body)* }))
    };
    ($live:expr, $room:expr, $sid:expr, |$st:ident| $body:expr) => {
        with_session!(@go $live, $room, $sid, $st, (|| $body))
    };
    (@go $live:expr, $room:expr, $sid:expr, $st:ident, $f:expr) => {{
        match $live.rooms.lock() {
            Some(mut guard)
                if guard
                    .sessions
                    .get($room)
                    .is_some_and(|s| s.session_id() == $sid) =>
            {
                let $st: &mut RoomsState = &mut guard;
                #[allow(clippy::redundant_closure_call)]
                let out = $f();
                Some(out)
            }
            _ => None,
        }
    }};
}

pub(crate) type BoxFut<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// What the phone-facing side needs from the bridge's operations (implemented in `bridge.rs`).
pub(crate) trait Backend: Send + Sync {
    /// A phone-side change (new room, approval-key enrollment) through the configuration save
    /// path, admitted in the phones' own slot class (`Work::Remote`).
    fn change(&self, request: ChangeRequest) -> BoxFut<Result<ChangeDone, ChangeError>>;
    /// One audit entry, on disk before `Ok`.
    fn audit(&self, note: AuditNote) -> BoxFut<Result<(), ()>>;
    /// Registered and not revoked, as the registry says now.
    fn device_active(&self, device_id: &str) -> bool;
    fn emergency_locked(&self) -> bool;
    /// The emergency lock read as **on** (`false` when it cannot be read, e.g. the Bridge is
    /// going away). Only for what destroys waiting work (purges); every refusal uses
    /// [`Self::emergency_locked`], which fails closed.
    fn emergency_lock_seen_on(&self) -> bool {
        self.emergency_locked()
    }
    /// The name the owner gave a paired device (AI rooms show the lease holder by name).
    fn device_name(&self, _device_id: &str) -> Option<String> {
        None
    }
    /// Registered, not revoked, and holding device permission `permission` now (the registry,
    /// read for each event: AI room events need `room.read`, S7 review). Default: no (fail
    /// closed).
    fn device_has(&self, _device_id: &str, _permission: &str) -> bool {
        false
    }
    /// An AI room's identity check found `reasons` (S6b): mark the execution profile
    /// `needs_reapproval` (in memory at once), save it with an `execIdentityMismatch` entry, and end
    /// the profile's other sessions.
    fn exec_mismatch(
        &self,
        _profile_id: String,
        _room_id: String,
        _reasons: Vec<bridge_rooms::exec_profile::ReapprovalReason>,
    ) -> BoxFut<()> {
        Box::pin(async {})
    }
    /// SEC-PROF-11 for one execution profile right before a phone starts it: if only its
    /// vendor's own updater changed its files, it is approved again before the future ends (so
    /// the start runs the new file). Nothing ends; anything else changes nothing. Default:
    /// nothing.
    fn exec_vendor_update(&self, _profile_id: String) -> BoxFut<()> {
        Box::pin(async {})
    }
    /// The AI talk group's store (participants, root folder, icons; `bridge.rs` over the store).
    /// Default `None`: the group is not wired and `ai.group.v1` is not announced (fail closed).
    fn talk_store(&self) -> Option<Arc<dyn crate::rooms::talk::TalkStore>> {
        None
    }
}

/// AI rooms on the service WebSocket (slice S6b). A child module: it uses the outbox, the limits
/// and the backend of [`Live`].
pub(crate) mod ai_log;
pub(crate) mod ai_rooms;
#[cfg(test)]
mod ai_tests;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn new_id(prefix: &str) -> Option<String> {
    random_bytes::<16>()
        .ok()
        .map(|b| format!("{prefix}{}", hex(&b)))
}

fn now_text() -> String {
    OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

/// A server event of the room protocol.
fn event<E: RoomEvent>(e: &E, room_id: Option<&str>, crid: Option<&str>) -> Option<ServerEvent> {
    Some(ServerEvent {
        protocol_version: PROTOCOL_VERSION,
        event_id: uuid::Uuid::new_v4().to_string(),
        kind: E::TYPE.into(),
        room_id: room_id.map(Into::into),
        session_id: None,
        client_request_id: crid.map(Into::into),
        sequence: None,
        timestamp: now_text(),
        payload: e.to_payload().ok()?,
    })
}

/// `approvalKey.status` (PROTOCOL §10.3): no room.
fn approval_key_status_event(
    fingerprint: String,
    status: wire::ApprovalKeyStatusKind,
    crid: Option<&str>,
) -> Option<ServerEvent> {
    event(
        &wire::ApprovalKeyStatusEvent {
            v: wire::EVENT_VERSION,
            fingerprint,
            status: status.as_str(),
        },
        None,
        crid,
    )
}

fn raw_event(kind: &str, crid: Option<&str>, payload: Value) -> ServerEvent {
    ServerEvent {
        protocol_version: PROTOCOL_VERSION,
        event_id: uuid::Uuid::new_v4().to_string(),
        kind: kind.into(),
        room_id: None,
        session_id: None,
        client_request_id: crid.map(Into::into),
        sequence: None,
        timestamp: now_text(),
        payload,
    }
}

/// `error {code, message}`. The message is a static description, never remote text.
pub(crate) fn error(code: &str, crid: Option<&str>) -> ServerEvent {
    raw_event("error", crid, json!({"code": code, "message": code}))
}

/// `error` with the database's error number (`mysql:<n>`, `sqlstate:<5>`, `ora:<n>`) in
/// `detail`: a code only, never the server's message (PROTOCOL §10.6).
fn error_detail(code: &str, detail: Option<&str>, crid: Option<&str>) -> ServerEvent {
    match detail {
        Some(d) => raw_event(
            "error",
            crid,
            json!({"code": code, "message": code, "detail": d}),
        ),
        None => error(code, crid),
    }
}

fn room_error(e: RoomError, crid: Option<&str>) -> ServerEvent {
    error(e.code(), crid)
}

fn change_code(e: &ChangeError) -> &'static str {
    match e {
        ChangeError::NotFound => RoomError::ProfileNotFound.code(),
        ChangeError::InvalidProfile => RoomError::Invalid.code(),
        ChangeError::Busy | ChangeError::TooMany => RoomError::RateLimited.code(),
        ChangeError::KeyUnsupported => RoomError::Invalid.code(),
        ChangeError::AlreadyExists => "proto.duplicate",
        // Like `room.connect` during the lock.
        ChangeError::Locked => RoomError::PermDenied.code(),
        _ => RoomError::Internal.code(),
    }
}

// ---------------------------------------------------------------- outbox

/// The WebSockets of one device: (registration number, queue).
type DeviceSenders = Vec<(u64, mpsc::Sender<ServerEvent>)>;

/// Pending gaps kept per WebSocket or per device; past this, losses of further streams are
/// folded into an existing entry (the stream is no longer named, the loss still is).
const MAX_GAPS: usize = 64;
/// Devices with pending gaps and no WebSocket; past this a new device's gap is only logged.
const MAX_GAP_DEVICES: usize = 256;

/// One stream whose events may be dropped or coalesced under backpressure: a command's output
/// or DB rows (`request_id`), or a log tail/follow (`subscription_id`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StreamKey {
    room: String,
    request_id: Option<String>,
    subscription_id: Option<String>,
}

impl StreamKey {
    fn request(room: &str, rid: &str) -> Self {
        Self {
            room: room.to_owned(),
            request_id: Some(rid.to_owned()),
            subscription_id: None,
        }
    }

    fn subscription(room: &str, sub: &str) -> Self {
        Self {
            room: room.to_owned(),
            request_id: None,
            subscription_id: Some(sub.to_owned()),
        }
    }
}

/// Events `from..=to` of one stream not delivered and not reported yet.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Gap {
    key: StreamKey,
    from: u64,
    to: u64,
    bytes: u64,
}

fn add_gap(list: &mut Vec<Gap>, g: Gap) {
    if let Some(e) = list.iter_mut().find(|e| e.key == g.key) {
        e.from = e.from.min(g.from);
        e.to = e.to.max(g.to);
        e.bytes = e.bytes.saturating_add(g.bytes);
        return;
    }
    if list.len() < MAX_GAPS {
        list.push(g);
        return;
    }
    let i = list
        .iter()
        .position(|e| e.key.room == g.key.room)
        .unwrap_or(list.len() - 1);
    let e = &mut list[i];
    e.key.request_id = None;
    e.key.subscription_id = None;
    e.from = e.from.min(g.from);
    e.to = e.to.max(g.to);
    e.bytes = e.bytes.saturating_add(g.bytes);
}

fn gap_event(g: &Gap) -> Option<ServerEvent> {
    event(
        &StreamGap {
            v: wire::EVENT_VERSION,
            room_id: g.key.room.clone(),
            request_id: g.key.request_id.clone(),
            subscription_id: g.key.subscription_id.clone(),
            from_seq: g.from,
            to_seq: g.to,
            dropped_bytes: g.bytes,
        },
        Some(&g.key.room),
        None,
    )
}

/// Senders and undelivered-stream records, under one leaf mutex (never with the rooms mutex,
/// never across an await).
#[derive(Default)]
struct OutboxState {
    sockets: HashMap<String, DeviceSenders>,
    /// Per WebSocket (registration number): what it missed, reported before its next event.
    socket_gaps: HashMap<u64, Vec<Gap>>,
    /// What a device missed while it had no WebSocket (or one that closed): handed to its next
    /// WebSocket when it registers.
    device_gaps: HashMap<String, Vec<Gap>>,
    /// Per WebSocket: the AI history events (`sequence` from, to) it did not take (S7). It is
    /// told `sync.gap` before its next AI event, or by the ticker, and catches up with
    /// `sync.request`.
    ai_gaps: HashMap<u64, (u64, u64)>,
    /// Per WebSocket: rooms whose `history.unavailable` (no `sequence`, so no `sync.gap`) it did
    /// not take. Sent again like a gap (S7 review); `room.state.historyUnavailable` and
    /// `sync.complete.historyUnavailable` carry the same state.
    ai_unavailable: HashMap<u64, BTreeSet<String>>,
}

impl OutboxState {
    fn registered(&self, device: &str, id: u64) -> bool {
        self.sockets
            .get(device)
            .is_some_and(|l| l.iter().any(|(i, _)| *i == id))
    }

    /// The WebSocket that is to report a loss of `id` (or of the device, with `None`): `id`
    /// itself while it is registered, else the device's newest one (an overlapping reconnect:
    /// the old socket closes while the new one is up), else none (the device's own record,
    /// handed to its next WebSocket at registration). A gap is never parked on the device
    /// while it has a WebSocket: only socket gaps are flushed by the ticker.
    fn target(&self, device: &str, id: Option<u64>) -> Option<u64> {
        if let Some(id) = id
            && self.registered(device, id)
        {
            return Some(id);
        }
        self.sockets.get(device)?.iter().map(|(i, _)| *i).max()
    }

    /// The device's record of what it missed with no WebSocket (bounded by device count).
    fn device_list(&mut self, device: &str) -> Option<&mut Vec<Gap>> {
        if self.device_gaps.len() >= MAX_GAP_DEVICES && !self.device_gaps.contains_key(device) {
            tracing::error!(device = %device, "an output gap could not be recorded: too many devices");
            return None;
        }
        Some(self.device_gaps.entry(device.to_owned()).or_default())
    }

    /// Record a loss for WebSocket `id` of `device` ([`Self::target`]).
    fn lost(&mut self, device: &str, id: Option<u64>, g: Gap) {
        match self.target(device, id) {
            Some(t) => add_gap(self.socket_gaps.entry(t).or_default(), g),
            None => {
                if let Some(list) = self.device_list(device) {
                    add_gap(list, g);
                }
            }
        }
    }

    /// Gaps of `id` not sent: back in front of any recorded meanwhile, for `id` or (closed
    /// meanwhile) [`Self::target`].
    fn put_back(&mut self, device: &str, id: u64, mut rest: Vec<Gap>) {
        if rest.is_empty() {
            return;
        }
        match self.target(device, Some(id)) {
            Some(t) => {
                for g in self.socket_gaps.remove(&t).unwrap_or_default() {
                    add_gap(&mut rest, g);
                }
                self.socket_gaps.insert(t, rest);
            }
            None => {
                if let Some(list) = self.device_list(device) {
                    for g in std::mem::take(list) {
                        add_gap(&mut rest, g);
                    }
                    *list = rest;
                }
            }
        }
    }
}

/// Gaps taken out to be sent: whatever is still here when it drops (not sent, the queue was
/// full, or the sending future was dropped) goes back ([`OutboxState::put_back`]). The gap
/// being sent stays until its send is done, so a cancelled send never loses it.
struct Unsent<'a> {
    state: &'a Mutex<OutboxState>,
    device: &'a str,
    id: u64,
    gaps: VecDeque<Gap>,
}

impl<'a> Unsent<'a> {
    fn take(state: &'a Mutex<OutboxState>, device: &'a str, id: u64) -> Self {
        let gaps = lock_state(state)
            .socket_gaps
            .remove(&id)
            .unwrap_or_default()
            .into();
        Self {
            state,
            device,
            id,
            gaps,
        }
    }
}

impl Drop for Unsent<'_> {
    fn drop(&mut self) {
        if !self.gaps.is_empty() {
            let rest: Vec<Gap> = self.gaps.drain(..).collect();
            lock_state(self.state).put_back(self.device, self.id, rest);
        }
    }
}

/// Per-device WebSocket senders. A leaf mutex, never taken with the rooms mutex held.
///
/// Output streams (`output.chunk`, `db.result.rows`, `log.batch`) go through
/// [`Outbox::send_stream`]: an event that a WebSocket's queue does not take within
/// [`SEND_WAIT`] (or at once, while that WebSocket already has an unreported gap) is recorded
/// as a gap of its stream, and the gap is sent as `stream.gap` before anything else that
/// WebSocket gets next (or by the ticker). Losses with no WebSocket at all (detached) are kept
/// for the device's next one. The phone never sees a silent loss of output.
pub(crate) struct Outbox {
    inner: Arc<Mutex<OutboxState>>,
    next: AtomicU64,
}

/// Unregisters a WebSocket. When a device's last one goes, its sessions detach.
pub(crate) struct OutboxGuard {
    live: Weak<Live>,
    device: String,
    id: u64,
}

impl Drop for OutboxGuard {
    fn drop(&mut self) {
        if let Some(live) = self.live.upgrade() {
            let last = {
                let mut g = live.outbox.lock();
                let list = g.sockets.entry(self.device.clone()).or_default();
                list.retain(|(id, _)| *id != self.id);
                let empty = list.is_empty();
                if empty {
                    g.sockets.remove(&self.device);
                }
                // What it missed and could not be told goes to the device's next WebSocket.
                for gap in g.socket_gaps.remove(&self.id).unwrap_or_default() {
                    g.lost(&self.device, None, gap);
                }
                g.ai_gaps.remove(&self.id);
                g.ai_unavailable.remove(&self.id);
                // In the same step as the count, so a quick reconnect can't be overtaken.
                // Order: outbox, then the AI rooms (never the other way).
                if empty && let Some(ai) = live.ai.get() {
                    ai.device_disconnected(&self.device);
                }
                empty
            };
            if last {
                // The pair of the server's `device connected` (2026-12-14): its last
                // WebSocket closed (the lease's offline grace starts now).
                tracing::info!(device = %self.device, "device disconnected");
                live.device_detached(&self.device);
            }
        }
    }
}

fn lock_state(m: &Mutex<OutboxState>) -> std::sync::MutexGuard<'_, OutboxState> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Send `id`'s pending gaps without waiting. `false`: some are still pending (queue full).
fn flush_now(
    state: &Mutex<OutboxState>,
    device: &str,
    id: u64,
    s: &mpsc::Sender<ServerEvent>,
) -> bool {
    let mut p = Unsent::take(state, device, id);
    while let Some(g) = p.gaps.front() {
        if let Some(ev) = gap_event(g)
            && s.try_send(ev).is_err()
        {
            return false;
        }
        p.gaps.pop_front();
    }
    true
}

/// Send `id`'s pending gaps, waiting up to [`SEND_WAIT`] for each. `false`: still pending.
/// Cancel-safe: dropped mid-send, the unsent gaps go back.
async fn flush_wait(
    state: &Mutex<OutboxState>,
    device: &str,
    id: u64,
    s: &mpsc::Sender<ServerEvent>,
) -> bool {
    let mut p = Unsent::take(state, device, id);
    while let Some(g) = p.gaps.front() {
        if let Some(ev) = gap_event(g)
            && !matches!(
                tokio::time::timeout(SEND_WAIT, s.send(ev)).await,
                Ok(Ok(()))
            )
        {
            return false;
        }
        p.gaps.pop_front();
    }
    true
}

impl Outbox {
    fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(OutboxState::default())),
            next: AtomicU64::new(1),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, OutboxState> {
        lock_state(&self.inner)
    }

    fn senders(&self, device: &str) -> DeviceSenders {
        self.lock().sockets.get(device).cloned().unwrap_or_default()
    }

    /// `device` has a WebSocket registered now.
    pub(crate) fn has_socket(&self, device: &str) -> bool {
        self.lock().sockets.get(device).is_some_and(|l| !l.is_empty())
    }

    /// Never waits: a full queue drops the event (lifecycle events; the phone re-reads state
    /// with `room.list`). Pending gaps go first, if the queue takes them.
    fn try_send(&self, device: &str, ev: ServerEvent) {
        for (id, s) in self.senders(device) {
            flush_now(&self.inner, device, id, &s);
            if s.try_send(ev.clone()).is_err() {
                tracing::warn!(device = %device, kind = %ev.kind, "room event dropped: websocket queue full");
            }
        }
    }

    /// Waits up to [`SEND_WAIT`] per WebSocket (results keep their order). Pending gaps go
    /// first. (Not an `async fn`: the explicit `Send` future keeps every caller `Send`.)
    /// A lifecycle event that is not taken is dropped (logged): the phone recovers it from
    /// `room.list`/`room.attach` (session and follow state) or keeps the command `unknown`.
    fn send(&self, device: &str, ev: ServerEvent) -> impl Future<Output = ()> + Send + use<> {
        let senders = self.senders(device);
        let state = self.inner.clone();
        let device = device.to_owned();
        async move {
            for (id, s) in senders {
                flush_wait(&state, &device, id, &s).await;
                if !matches!(
                    tokio::time::timeout(SEND_WAIT, s.send(ev.clone())).await,
                    Ok(Ok(()))
                ) {
                    tracing::warn!(device = %device, kind = %ev.kind, "room event dropped: websocket queue full or closed");
                }
            }
        }
    }

    /// A loss known at the source (a follow's skip): recorded for every WebSocket of the
    /// device (or for the device, with none) and sent through the gap path, so it is never
    /// dropped like a lifecycle event (it waits in the record until a queue takes it).
    fn send_gap(&self, device: &str, g: Gap) -> impl Future<Output = ()> + Send + use<> {
        let senders = {
            let mut st = self.lock();
            let senders = st.sockets.get(device).cloned().unwrap_or_default();
            if senders.is_empty() {
                st.lost(device, None, g);
            } else {
                for (id, _) in &senders {
                    st.lost(device, Some(*id), g.clone());
                }
            }
            senders
        };
        let state = self.inner.clone();
        let device = device.to_owned();
        async move {
            for (id, s) in senders {
                flush_wait(&state, &device, id, &s).await;
            }
        }
    }

    /// One event of an output stream (`seq` of `key`, `bytes` of payload). Never silently
    /// lost: what a WebSocket does not take within [`SEND_WAIT`], or at once while it still
    /// owes a gap (coalescing: a stuck WebSocket costs one wait, not one per event), and what
    /// finds no WebSocket, becomes a `stream.gap` of that stream.
    fn send_stream(
        &self,
        device: &str,
        ev: ServerEvent,
        key: StreamKey,
        seq: u64,
        bytes: u64,
    ) -> impl Future<Output = ()> + Send + use<> {
        let senders = self.senders(device);
        let state = self.inner.clone();
        let device = device.to_owned();
        async move {
            let gap = || Gap {
                key: key.clone(),
                from: seq,
                to: seq,
                bytes,
            };
            if senders.is_empty() {
                lock_state(&state).lost(&device, None, gap());
                return;
            }
            for (id, s) in senders {
                if !flush_now(&state, &device, id, &s) {
                    lock_state(&state).lost(&device, Some(id), gap());
                    continue;
                }
                match tokio::time::timeout(SEND_WAIT, s.send(ev.clone())).await {
                    Ok(Ok(())) => {}
                    // Closed (its guard hands its gaps to the device) or full for too long.
                    Ok(Err(_)) => lock_state(&state).lost(&device, None, gap()),
                    Err(_) => lock_state(&state).lost(&device, Some(id), gap()),
                }
            }
        }
    }

    /// The ticker: report pending gaps to every WebSocket whose queue has room now.
    fn flush_pending(&self) {
        let todo: Vec<(String, u64, mpsc::Sender<ServerEvent>)> = {
            let g = self.lock();
            g.sockets
                .iter()
                .flat_map(|(d, l)| {
                    l.iter()
                        .filter(|(id, _)| g.socket_gaps.contains_key(id))
                        .map(|(id, s)| (d.clone(), *id, s.clone()))
                })
                .collect()
        };
        for (d, id, s) in todo {
            flush_now(&self.inner, &d, id, &s);
        }
    }

    /// An AI room event (S7): never waits. One with a `sequence` that a WebSocket does not take
    /// (its queue is full, or it still owes a `sync.gap`) is added to that WebSocket's gap.
    fn try_send_ai(&self, device: &str, ev: &ServerEvent) {
        for (id, s) in self.senders(device) {
            if self.flush_ai_gap(id, &s) && s.try_send(ev.clone()).is_ok() {
                continue;
            }
            let mut g = self.lock();
            if let Some(seq) = ev.sequence {
                let e = g.ai_gaps.entry(id).or_insert((seq, seq));
                e.0 = e.0.min(seq);
                e.1 = e.1.max(seq);
            } else if ev.kind == "history.unavailable"
                && let Some(room) = ev.room_id.clone()
            {
                // Not covered by a `sync.gap`: kept to be sent again (one per room).
                g.ai_unavailable.entry(id).or_default().insert(room);
            }
            drop(g);
            tracing::warn!(device = %device, kind = %ev.kind, "AI room event dropped: websocket queue full");
        }
    }

    /// Every WebSocket is told `sync.gap{from, to}` (events committed that were sent to nobody:
    /// a commit whose sequencer is gone, S7 review). Then the gaps go out where they fit.
    fn ai_gap_all(&self, from: u64, to: u64) {
        {
            let mut g = self.lock();
            let ids: Vec<u64> = g.sockets.values().flatten().map(|(id, _)| *id).collect();
            for id in ids {
                let e = g.ai_gaps.entry(id).or_insert((from, to));
                e.0 = e.0.min(from);
                e.1 = e.1.max(to);
            }
        }
        self.flush_ai_gaps();
    }

    /// A volatile event without a sequence (the agent browser's live view, design step 6):
    /// never waits, never recorded as a gap, not logged when dropped (a frame a second). Each
    /// WebSocket of the device that owes nothing gets it if its queue has room. `true`: at least
    /// one took it.
    pub(crate) fn try_send_volatile(&self, device: &str, ev: &ServerEvent) -> bool {
        debug_assert!(ev.sequence.is_none());
        let mut any = false;
        for (id, s) in self.senders(device) {
            if self.flush_ai_gap(id, &s) && s.try_send(ev.clone()).is_ok() {
                any = true;
            }
        }
        any
    }

    /// `room`'s input is unlocked again: a `history.unavailable` still owed for it is stale.
    fn ai_unavailable_clear(&self, room: &str) {
        let mut g = self.lock();
        g.ai_unavailable.retain(|_, set| {
            set.remove(room);
            !set.is_empty()
        });
    }

    /// Send `id`'s AI gap and its `history.unavailable`s not taken, if it has any. `false`:
    /// something is still owed.
    fn flush_ai_gap(&self, id: u64, s: &mpsc::Sender<ServerEvent>) -> bool {
        let (gap, rooms) = {
            let g = self.lock();
            (
                g.ai_gaps.get(&id).copied(),
                g.ai_unavailable.get(&id).cloned().unwrap_or_default(),
            )
        };
        if let Some(gap) = gap {
            let p = json!({"v": wire::EVENT_VERSION, "fromSequence": gap.0, "toSequence": gap.1});
            if s.try_send(raw_event("sync.gap", None, p)).is_err() {
                return false;
            }
            let mut g = self.lock();
            // Grown meanwhile: the larger one is told again (twice is harmless, never less).
            if g.ai_gaps.get(&id) != Some(&gap) {
                return false;
            }
            g.ai_gaps.remove(&id);
        }
        for room in rooms {
            let p = json!({
                "v": wire::EVENT_VERSION,
                "roomId": room,
                "code": "history.unavailable",
            });
            let mut ev = raw_event("history.unavailable", None, p);
            ev.room_id = Some(room.clone());
            if s.try_send(ev).is_err() {
                return false;
            }
            let mut g = self.lock();
            if let Some(set) = g.ai_unavailable.get_mut(&id) {
                set.remove(&room);
                if set.is_empty() {
                    g.ai_unavailable.remove(&id);
                }
            }
        }
        true
    }

    /// AI gaps owed to a WebSocket that nothing else was sent to since.
    fn flush_ai_gaps(&self) {
        let todo: Vec<(u64, mpsc::Sender<ServerEvent>)> = {
            let g = self.lock();
            g.sockets
                .values()
                .flatten()
                .filter(|(id, _)| g.ai_gaps.contains_key(id) || g.ai_unavailable.contains_key(id))
                .map(|(id, s)| (*id, s.clone()))
                .collect()
        };
        for (id, s) in todo {
            self.flush_ai_gap(id, &s);
        }
    }
}

// ---------------------------------------------------------------- limits

#[derive(Default)]
struct Limiter {
    /// (device, room) → (failures, last failure).
    fails: HashMap<(String, String), (u32, Instant)>,
    /// Authentications in the last hour, Bridge-wide and per device.
    auths: VecDeque<Instant>,
    device_auths: HashMap<String, VecDeque<Instant>>,
    /// (device, room) lockouts per device in the last hour.
    lockouts: HashMap<String, VecDeque<Instant>>,
    enrolls: HashMap<String, VecDeque<Instant>>,
    room_creates: HashMap<String, VecDeque<Instant>>,
    frames: HashMap<String, VecDeque<Instant>>,
    /// (device, kind) → (last entry written, refusals left out since).
    denied: HashMap<(String, &'static str), (Instant, u64)>,
}

fn failure_delay(n: u32) -> Duration {
    Duration::from_secs(1u64 << n.saturating_sub(1).min(3))
}

/// Drops the times older than `window`, and the devices left with none.
fn prune_times(map: &mut HashMap<String, VecDeque<Instant>>, now: Instant, window: Duration) {
    map.retain(|_, v| {
        while v.front().is_some_and(|t| now.duration_since(*t) >= window) {
            v.pop_front();
        }
        !v.is_empty()
    });
}

/// One more event of `device` in `window`, unless it already has `max` there.
fn take_slot(
    map: &mut HashMap<String, VecDeque<Instant>>,
    device: &str,
    now: Instant,
    window: Duration,
    max: usize,
) -> bool {
    prune_times(map, now, window);
    let v = map.entry(device.to_owned()).or_default();
    if v.len() >= max {
        return false;
    }
    v.push_back(now);
    true
}

impl Limiter {
    fn prune(&mut self, now: Instant) {
        while self
            .auths
            .front()
            .is_some_and(|t| now.duration_since(*t) >= HOUR)
        {
            self.auths.pop_front();
        }
        prune_times(&mut self.device_auths, now, HOUR);
        prune_times(&mut self.lockouts, now, HOUR);
        self.fails
            .retain(|_, (_, t)| now.duration_since(*t) < SECRET_LOCKOUT);
        prune_times(&mut self.enrolls, now, ENROLL_WINDOW);
    }

    /// May this device start a connection (which will ask for a secret) to this room now?
    /// Bridge-wide budget, this device's budget, this device's lockouts, then the room's delay.
    fn may_connect(&mut self, device: &str, room: &str, now: Instant) -> bool {
        self.prune(now);
        if self.auths.len() >= MAX_AUTH_PER_HOUR
            || self
                .device_auths
                .get(device)
                .is_some_and(|v| v.len() >= MAX_AUTH_PER_DEVICE_HOUR)
            || self
                .lockouts
                .get(device)
                .is_some_and(|v| v.len() >= MAX_LOCKOUTS_PER_DEVICE)
        {
            return false;
        }
        match self.fails.get(&(device.to_owned(), room.to_owned())) {
            Some((n, _)) if *n >= MAX_SECRET_FAILURES => false,
            Some((n, t)) => now.duration_since(*t) >= failure_delay(*n),
            None => true,
        }
    }

    /// A secret is about to be used: counts against both budgets.
    fn authenticating(&mut self, device: &str, now: Instant) {
        self.auths.push_back(now);
        self.device_auths
            .entry(device.to_owned())
            .or_default()
            .push_back(now);
    }

    fn failed(&mut self, device: &str, room: &str, now: Instant) {
        let e = self
            .fails
            .entry((device.to_owned(), room.to_owned()))
            .or_insert((0, now));
        e.0 = e.0.saturating_add(1);
        e.1 = now;
        if e.0 == MAX_SECRET_FAILURES {
            self.lockouts
                .entry(device.to_owned())
                .or_default()
                .push_back(now);
        }
    }

    fn succeeded(&mut self, device: &str, room: &str) {
        self.fails.remove(&(device.to_owned(), room.to_owned()));
    }

    fn may_enroll(&mut self, device: &str, now: Instant) -> bool {
        self.prune(now);
        take_slot(&mut self.enrolls, device, now, ENROLL_WINDOW, MAX_ENROLLS)
    }

    fn may_create_room(&mut self, device: &str, now: Instant) -> bool {
        take_slot(
            &mut self.room_creates,
            device,
            now,
            ROOM_CREATE_WINDOW,
            MAX_ROOM_CREATES,
        )
    }

    /// One room frame of `device`. Each device has its own window.
    fn may_send_frame(&mut self, device: &str, now: Instant) -> bool {
        take_slot(&mut self.frames, device, now, FRAME_WINDOW, MAX_ROOM_FRAMES)
    }

    /// A refusal of `kind` for `device`: `Some(n)` = write one entry now, saying that `n` more
    /// were left out since the last one; `None` = left out (counted for the next entry).
    fn denied(&mut self, device: &str, kind: &'static str, now: Instant) -> Option<u64> {
        if self.denied.len() >= MAX_DENIED_KEYS {
            self.denied
                .retain(|_, (t, _)| now.duration_since(*t) < DENIED_WINDOW);
        }
        let key = (device.to_owned(), kind);
        if let Some((t, n)) = self.denied.get_mut(&key) {
            if now.duration_since(*t) < DENIED_WINDOW {
                *n = n.saturating_add(1);
                return None;
            }
            let more = std::mem::take(n);
            *t = now;
            return Some(more);
        }
        // Full of recent ones: this refusal goes unrecorded rather than growing the map.
        if self.denied.len() >= MAX_DENIED_KEYS {
            return None;
        }
        self.denied.insert(key, (now, 0));
        Some(0)
    }
}

// ---------------------------------------------------------------- sessions

/// The open SSH/DB connection of a connected session.
// Held behind one `Arc` per session; the size difference does not matter.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Conn {
    Ssh(tokio::sync::Mutex<Option<SshSession>>),
    My {
        db: tokio::sync::Mutex<Option<DbSession>>,
        /// The SSH hop the DB runs over (kept alive with the session).
        ssh: Mutex<Option<Arc<SshSession>>>,
    },
    /// Same shape as MySQL: the adapter's futures run in the session's and commands' tasks.
    Pg {
        db: tokio::sync::Mutex<Option<PgSession>>,
        ssh: Mutex<Option<Arc<SshSession>>>,
    },
    /// Oracle: the driver runs on blocking threads; the adapter's futures are `Send`.
    Ora {
        db: tokio::sync::Mutex<Option<OraSession>>,
        ssh: Mutex<Option<Arc<SshSession>>>,
    },
}

impl Conn {
    /// Close everything. Remote processes may survive.
    async fn close(&self) {
        let hop =
            |m: &Mutex<Option<Arc<SshSession>>>| m.lock().unwrap_or_else(|p| p.into_inner()).take();
        match self {
            Conn::Ssh(m) => {
                if let Some(s) = m.lock().await.take() {
                    s.disconnect().await;
                }
            }
            Conn::My { db, ssh } => {
                if let Some(d) = db.lock().await.take() {
                    d.close().await;
                }
                if let Some(s) = hop(ssh).and_then(|s| Arc::try_unwrap(s).ok()) {
                    s.disconnect().await;
                }
            }
            Conn::Pg { db, ssh } => {
                if let Some(d) = db.lock().await.take() {
                    d.close().await;
                }
                if let Some(s) = hop(ssh).and_then(|s| Arc::try_unwrap(s).ok()) {
                    s.disconnect().await;
                }
            }
            Conn::Ora { db, ssh } => {
                if let Some(d) = db.lock().await.take() {
                    d.close().await;
                }
                if let Some(s) = hop(ssh).and_then(|s| Arc::try_unwrap(s).ok()) {
                    s.disconnect().await;
                }
            }
        }
    }

    /// The connection is known to be gone. Busy (locked by a command) is not closed.
    fn is_closed(&self) -> bool {
        let hop_closed = |m: &Mutex<Option<Arc<SshSession>>>| {
            m.lock()
                .ok()
                .and_then(|g| g.as_ref().map(|s| s.is_closed()))
                .unwrap_or(false)
        };
        match self {
            Conn::Ssh(m) => m
                .try_lock()
                .map(|g| g.as_ref().is_none_or(SshSession::is_closed))
                .unwrap_or(false),
            Conn::My { db, ssh } => {
                hop_closed(ssh)
                    || db
                        .try_lock()
                        .map(|g| g.as_ref().is_none_or(DbSession::is_closed))
                        .unwrap_or(false)
            }
            Conn::Pg { db, ssh } => {
                hop_closed(ssh)
                    || db
                        .try_lock()
                        .map(|g| g.as_ref().is_none_or(PgSession::is_closed))
                        .unwrap_or(false)
            }
            Conn::Ora { db, ssh } => {
                hop_closed(ssh)
                    || db
                        .try_lock()
                        .map(|g| g.as_ref().is_none_or(OraSession::is_closed))
                        .unwrap_or(false)
            }
        }
    }
}

/// Cancels the running command (sync, usable under the rooms mutex).
enum RunCancel {
    Ssh(CancelHandle),
    Db(DbCancel),
}

impl RunCancel {
    fn cancel(&self) {
        match self {
            RunCancel::Ssh(h) => h.cancel(),
            RunCancel::Db(h) => {
                h.cancel();
            }
        }
    }
}

/// What a challenge of this session is for.
enum ChallengeUse {
    /// `ssh.connect` / `db.connect`. `request_id` is the id bound in the challenge.
    Connect { request_id: String },
    /// A direct command. The text is kept in memory only, to run it after the approval.
    /// `export`: a `db.export` (L7): its result is not masked.
    Command {
        request_id: String,
        text: String,
        export: bool,
    },
}

/// The secrets of one connection attempt. Values only inside [`SecretSubmit`] (`Zeroizing`).
struct Attempt {
    id: String,
    device: String,
    fields: Vec<&'static str>,
    got: Vec<SecretSubmit>,
    /// Every field arrived and was handed to the connect task: nothing more is accepted.
    done: bool,
}

/// One room's remote session, under the rooms mutex.
pub(crate) struct LiveSession {
    pub(crate) owner: String,
    pub(crate) profile_id: String,
    life: RemoteSession,
    book: CommandBook,
    kind: RoomKind,
    stop: CancellationToken,
    end: Arc<OnceLock<EndReason>>,
    /// Verified managed cwd (SSH, from `init_shell`/`change_dir`/`refresh_cwd` only).
    cwd: Option<String>,
    posix: bool,
    running: Option<(String, RunCancel)>,
    /// `command.cancel` for this executing request came before its cancel handle was known:
    /// used as soon as the handle is ([`arm_running`]).
    cancel_wanted: Option<String>,
    uses: HashMap<String, ChallengeUse>,
    /// Waits for the connect approval and its secrets.
    connect_fields: Vec<&'static str>,
    attempt: Option<Attempt>,
    secrets_tx: Option<oneshot::Sender<Vec<SecretSubmit>>>,
    conn: Option<Arc<Conn>>,
    /// Fingerprint of the SSH host key that this session verified (the server, or a DB room's
    /// tunnel hop). Bound in every challenge of the session and shown with it.
    host_key: Option<String>,
    /// The live log follow (one per session).
    follow: Option<Follow>,
    /// The last follow of this session that ended, with its reason (`room.state.follow` when
    /// none runs): how a phone that missed `log.state{stopped}` learns it.
    last_follow: Option<RoomFollow>,
}

/// A session's live log follow, under the rooms mutex. Its task holds the SFTP channel.
struct Follow {
    /// `logf-…`: the `subscriptionId` of its events.
    id: String,
    /// The plain query that started it (`q-…`).
    request_id: String,
    /// A child of the session's token: whatever ends the session (revocation, emergency lock,
    /// shutdown, timers, disconnect, deletion, drop) ends the follow.
    stop: CancellationToken,
    /// Set by `log.stop` before `stop` is cancelled.
    reason: Arc<OnceLock<&'static str>>,
}

/// A session dropped without [`LiveSession::stop`] (it must not happen, but a map entry can be
/// replaced or cleared) still tells its task to close the connection: the task would otherwise
/// wait forever with the SSH/DB connection open, outside every cap.
impl Drop for LiveSession {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

impl LiveSession {
    /// The only way a session ends from outside its task. Never waits, never blocks: it closes
    /// the lifecycle, turns running commands into `unknown` and pending ones into `cancelled`,
    /// asks the running command to cancel, drops the pending secrets (wiped on drop) and tells
    /// the session task to close the connection.
    pub(crate) fn stop(&mut self, reason: EndReason) {
        self.life.close(reason);
        let _ = self.book.connection_lost();
        if let Some((_, c)) = self.running.take() {
            c.cancel();
        }
        self.cancel_wanted = None;
        self.attempt = None;
        self.secrets_tx = None;
        self.uses.clear();
        let _ = self.end.set(reason);
        self.stop.cancel();
        // Its token is a child of `stop`: already cancelled.
        self.follow = None;
    }

    fn session_id(&self) -> &str {
        self.life.session_id()
    }
}

/// The cancel handle of the request now executing. If `command.cancel` (or a stop) came first,
/// it is used at once: a DB cancel is then kept for the statement's start, an exec signal is
/// sent to the channel.
fn arm_running(s: &mut LiveSession, rid: &str, cancel: RunCancel) {
    if s.cancel_wanted.as_deref() == Some(rid) {
        s.cancel_wanted = None;
        cancel.cancel();
    }
    s.running = Some((rid.to_owned(), cancel));
}

/// End the session's follow (`log.stop`, `로그 중지`) if there is one and `which` (a
/// `subscriptionId` or the starting `requestId`, when given) names it. Returns its id.
fn stop_follow(s: &mut LiveSession, which: Option<&str>) -> Option<String> {
    let matches = s
        .follow
        .as_ref()
        .is_some_and(|f| which.is_none_or(|w| w == f.id || w == f.request_id));
    if !matches {
        return None;
    }
    let f = s.follow.take()?;
    let _ = f.reason.set(log_state::REASON_USER);
    f.stop.cancel();
    s.last_follow = Some(ended_follow(&f.id, &f.request_id, log_state::REASON_USER));
    Some(f.id)
}

fn ended_follow(sub: &str, rid: &str, reason: &'static str) -> RoomFollow {
    RoomFollow {
        subscription_id: sub.to_owned(),
        request_id: rid.to_owned(),
        state: log_state::STOPPED,
        reason: Some(reason),
    }
}

/// The request is over: its handle goes, and a DB cancel that was kept for it (it came after
/// the statement ended) can't cancel the session's next statement.
fn disarm_running(s: &mut LiveSession, rid: &str) {
    if s.running.as_ref().is_some_and(|(r, _)| r == rid)
        && let Some((_, c)) = s.running.take()
        && let RunCancel::Db(h) = c
    {
        h.disarm();
    }
    if s.cancel_wanted.as_deref() == Some(rid) {
        s.cancel_wanted = None;
    }
}

/// Forget the uses of challenges that the book no longer knows (expired, cancelled, void).
fn prune_uses(st: &mut RoomsState, room: &str) {
    let RoomsState {
        sessions,
        challenges,
        ..
    } = st;
    if let Some(s) = sessions.get_mut(room) {
        s.uses.retain(|id, _| challenges.is_known(id));
    }
}

/// Secret fields of keyboard-interactive rounds: round `r` (0-based, counting every
/// `secret.request` of the attempt) uses `KBD_FIELDS[r]`, one per prompt. Unique across
/// rounds, because the phone never answers a field twice in one attempt (PROTOCOL §10.8).
const KBD_FIELDS: [[&str; 4]; MAX_SECRET_REQUESTS] = [
    ["kbd-1-1", "kbd-1-2", "kbd-1-3", "kbd-1-4"],
    ["kbd-2-1", "kbd-2-2", "kbd-2-3", "kbd-2-4"],
    ["kbd-3-1", "kbd-3-2", "kbd-3-3", "kbd-3-4"],
    ["kbd-4-1", "kbd-4-2", "kbd-4-3", "kbd-4-4"],
];
/// `secret.request`s per connection attempt (the phone takes no more).
const MAX_SECRET_REQUESTS: usize = 4;
/// Longest prompt text sent (the phone takes 256 bytes).
const MAX_KBD_PROMPT_TEXT: usize = 256;

/// A keyboard-interactive prompt as the phone shows it: remote text without escapes or
/// controls, on one line, at most [`MAX_KBD_PROMPT_TEXT`] bytes (cut at a character). An empty
/// one becomes the field name.
fn kbd_prompt_text(prompt: &str, field: &str) -> String {
    let one_line: String = clean_line(prompt)
        .chars()
        .map(|c| if c == '\n' || c == '\t' { ' ' } else { c })
        .collect();
    let t = one_line.trim();
    let mut end = t.len().min(MAX_KBD_PROMPT_TEXT);
    while !t.is_char_boundary(end) {
        end -= 1;
    }
    let t = t[..end].trim_end();
    if t.is_empty() {
        field.to_owned()
    } else {
        t.to_owned()
    }
}

/// Built under the mutex at `room.connect`, used by the connect task.
struct ConnectPlan {
    ssh: Option<(SshTarget, AuthMethod, Option<EncryptedKey>)>,
    db: Option<DbPlan>,
    crid: String,
}

enum DbPlan {
    My(DbTarget),
    Pg(PgTarget),
    Ora(OraTarget),
}

/// How a direct command ended: `command.state` and its result audit entry. Counts and codes
/// only, never text, output or rows.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RunEnd {
    outcome: Outcome,
    exit: Option<i32>,
    /// DB: rows sent to the phone (after the caps).
    rows: Option<u64>,
    /// DB: rows the driver reported as changed.
    affected: Option<u64>,
    /// A coarse error class: a wire code (`remote.failed`, `db.error`...) or a signal name.
    error: Option<&'static str>,
    /// DB: the server's error number ([`RemoteError::db_detail`]).
    detail: Option<String>,
}

impl RunEnd {
    fn of(outcome: Outcome, exit: Option<i32>) -> Self {
        Self {
            outcome,
            exit,
            rows: None,
            affected: None,
            error: None,
            detail: None,
        }
    }

    fn failed(error: &'static str, detail: Option<String>) -> Self {
        Self {
            error: Some(error),
            detail,
            ..Self::of(Outcome::Failed, None)
        }
    }

    /// The result audit entry's tail (design §3.9: exit code, row count, error code).
    fn audit_detail(&self) -> String {
        let outcome = match self.outcome {
            Outcome::Completed => "completed",
            Outcome::Failed => "failed",
            Outcome::Cancelled => "cancelled",
            Outcome::Unknown => "unknown",
        };
        let mut s = format!("outcome={outcome}");
        if let Some(x) = self.exit {
            s.push_str(&format!(" exit={x}"));
        }
        if let Some(n) = self.rows {
            s.push_str(&format!(" rows={n}"));
        }
        if let Some(n) = self.affected {
            s.push_str(&format!(" affected={n}"));
        }
        if let Some(e) = self.error {
            s.push_str(&format!(" error={e}"));
        }
        if let Some(d) = &self.detail {
            s.push_str(&format!(" detail={d}"));
        }
        s
    }
}

/// The error of a DB statement the server refused (`Failed{code}`), as the adapter reports it
/// for plain queries.
fn db_failure(e: RemoteError) -> RunEnd {
    RunEnd::failed(e.code(), e.db_detail())
}

/// Why a connect step stopped: `Some(code)` is reported to the phone; `None` = stopped from
/// outside (already reported by whoever stopped it).
type StepResult<T> = Result<T, Option<&'static str>>;

// ---------------------------------------------------------------- the service

pub struct Live {
    rooms: Arc<Rooms>,
    backend: Arc<dyn Backend>,
    ssh: Connector,
    db: DbConnector,
    pg: PgConnector,
    ora: OraConnector,
    outbox: Outbox,
    limiter: Mutex<Limiter>,
    /// The session timers' clock (a leaf mutex: replaced only by a test hook).
    clock: Mutex<Arc<dyn Clock>>,
    /// Best-effort audit writes in flight ([`MAX_AUDIT_TASKS`]).
    audit_tasks: Arc<std::sync::atomic::AtomicUsize>,
    /// The AI rooms (S6b), once the bridge enabled them ([`Live::enable_ai`]).
    pub(crate) ai: OnceLock<Arc<ai_rooms::AiLive>>,
    /// Test hook: every audit write fails.
    #[cfg(feature = "test-hooks")]
    pub(crate) fail_audits: std::sync::atomic::AtomicBool,
    /// Test hook: the ticker does nothing.
    #[cfg(feature = "test-hooks")]
    pub(crate) pause_ticks: std::sync::atomic::AtomicBool,
}

impl Live {
    pub(crate) fn start(
        rooms: Arc<Rooms>,
        backend: Arc<dyn Backend>,
        host_keys: Arc<dyn HostKeyStore>,
    ) -> Arc<Self> {
        let live = Arc::new(Self {
            rooms,
            backend,
            ssh: Connector::new(host_keys),
            db: DbConnector::new(),
            pg: PgConnector::new(),
            ora: OraConnector::new(),
            outbox: Outbox::new(),
            limiter: Mutex::new(Limiter::default()),
            clock: Mutex::new(Arc::new(SystemClock)),
            audit_tasks: Default::default(),
            ai: OnceLock::new(),
            #[cfg(feature = "test-hooks")]
            fail_audits: Default::default(),
            #[cfg(feature = "test-hooks")]
            pause_ticks: Default::default(),
        });
        let weak = Arc::downgrade(&live);
        tokio::spawn(async move {
            let mut t = tokio::time::interval(TICK);
            t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                t.tick().await;
                let Some(live) = weak.upgrade() else { return };
                #[cfg(feature = "test-hooks")]
                if live.pause_ticks.load(Ordering::SeqCst) {
                    continue;
                }
                live.tick();
            }
        });
        live
    }

    fn clock(&self) -> Arc<dyn Clock> {
        self.clock.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// **Test only** (`test-hooks`): sessions started from now on use `clock`.
    #[cfg(feature = "test-hooks")]
    pub(crate) fn set_clock_for_test(&self, clock: Arc<dyn Clock>) {
        *self.clock.lock().unwrap_or_else(|p| p.into_inner()) = clock;
    }

    /// A WebSocket of `device` receives its room events through the returned queue.
    pub(crate) fn register(
        self: &Arc<Self>,
        device: &str,
    ) -> (OutboxGuard, mpsc::Receiver<ServerEvent>) {
        let (tx, rx) = mpsc::channel(EVENT_QUEUE);
        let id = self.outbox.next.fetch_add(1, Ordering::Relaxed);
        {
            let mut g = self.outbox.lock();
            let list = g.sockets.entry(device.to_owned()).or_default();
            let first = list.is_empty();
            list.push((id, tx));
            // The AI rooms count connections per device (lease, design §4.3).
            if first && let Some(ai) = self.ai.get() {
                ai.device_connected(device);
            }
            // What the device missed with no WebSocket is reported on this one first.
            if let Some(missed) = g.device_gaps.remove(device) {
                g.socket_gaps.insert(id, missed);
            }
        }
        (
            OutboxGuard {
                live: Arc::downgrade(self),
                device: device.to_owned(),
                id,
            },
            rx,
        )
    }

    fn limiter(&self) -> std::sync::MutexGuard<'_, Limiter> {
        self.limiter.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// A best-effort entry (`remoteConnect`, `remoteDenied`), written by a task of its own. At
    /// most [`MAX_AUDIT_TASKS`] run at once; past that the entry is dropped (and logged), so a
    /// flood of refusals can't pile up tasks. A command's own entry never comes here.
    fn audit(self: &Arc<Self>, event: AuditEvent, device: &str, detail: String) {
        if self.audit_tasks.fetch_add(1, Ordering::AcqRel) >= MAX_AUDIT_TASKS {
            self.audit_tasks.fetch_sub(1, Ordering::AcqRel);
            tracing::error!(device = %device, "a remote-room audit entry was dropped: too many being written");
            return;
        }
        let note = AuditNote {
            at: OffsetDateTime::now_utc(),
            event,
            device_id: Some(device.to_owned()),
            detail: Some(detail),
        };
        let backend = self.backend.clone();
        let tasks = self.audit_tasks.clone();
        tokio::spawn(async move {
            if backend.audit(note).await.is_err() {
                tracing::error!("a remote-room audit entry was not saved");
            }
            tasks.fetch_sub(1, Ordering::AcqRel);
        });
    }

    /// A refusal's audit entry, at most one per (device, kind) every [`DENIED_WINDOW`]; the next
    /// one carries the count of those left out.
    fn denied(self: &Arc<Self>, device: &str, kind: &'static str, code: &str) {
        let Some(more) = self.limiter().denied(device, kind, Instant::now()) else {
            return;
        };
        let detail = if more == 0 {
            format!("{kind} code={code}")
        } else {
            format!("{kind} code={code} more={more}")
        };
        self.audit(AuditEvent::RemoteDenied, device, detail);
    }

    // ------------------------------------------------------------ timers

    fn tick(self: &Arc<Self>) {
        let mut out: Vec<(String, ServerEvent)> = Vec::new();
        // Read once, before the rooms mutex (reading it inside would be allowed too).
        let locked = self.backend.emergency_locked();
        {
            let Some(mut g) = self.rooms.lock() else {
                return;
            };
            let st = &mut *g;
            if locked && !st.sessions.is_empty() {
                st.stop_sessions(super::SessionScope::All);
            }
            let mut doomed = Vec::new();
            for (room, s) in st.sessions.iter_mut() {
                for rid in s.book.expire_overdue() {
                    let ev = event(
                        &CommandStateEvent {
                            v: wire::EVENT_VERSION,
                            room_id: room.clone(),
                            request_id: rid,
                            state: CommandState::Expired.as_str(),
                            exit_code: None,
                            error: Some(RoomError::ApprovalExpired.code()),
                            error_detail: None,
                        },
                        Some(room),
                        None,
                    );
                    if let Some(e) = ev {
                        out.push((s.owner.clone(), e));
                    }
                }
                match s.life.tick() {
                    Tick::Running => {}
                    Tick::Expiring { remaining } => {
                        let ev = event(
                            &SessionExpiring {
                                v: wire::EVENT_VERSION,
                                room_id: room.clone(),
                                session_id: s.session_id().to_owned(),
                                remaining_ms: remaining.as_millis() as u64,
                            },
                            Some(room),
                            None,
                        );
                        if let Some(e) = ev {
                            out.push((s.owner.clone(), e));
                        }
                    }
                    Tick::Ended(reason) => doomed.push((room.clone(), reason)),
                }
                if s.conn.as_ref().is_some_and(|c| c.is_closed()) {
                    doomed.push((room.clone(), EndReason::Disconnected));
                }
                // Revoked (or gone) since: a revocation ends its sessions at once, and this
                // catches any that a race let through. Reads the registry under this mutex,
                // which is the allowed order (rooms, then registry; never the other way).
                if !self.backend.device_active(&s.owner) {
                    doomed.push((room.clone(), EndReason::Revoked));
                }
            }
            for (room, reason) in doomed {
                if let Some(mut s) = st.sessions.remove(&room) {
                    st.challenges.invalidate_room(&room);
                    s.stop(reason);
                }
            }
        }
        for (d, e) in out {
            self.outbox.try_send(&d, e);
        }
        // Gaps owed to a WebSocket that nothing else was sent to since.
        self.outbox.flush_pending();
        self.outbox.flush_ai_gaps();
        // AI rooms deleted since (also on the PC): their process ends, they leave the table.
        if let Some(ai) = self.ai.get() {
            ai.reconcile(self);
            // The Bridge's lock and the rooms' flag agree again, whatever raced (bridge.rs).
            ai.rooms.sync_emergency(|| self.backend.emergency_locked());
        }
    }

    /// The device's last WebSocket is gone: its connected sessions wait for `room.attach`.
    fn device_detached(&self, device: &str) {
        let Some(mut g) = self.rooms.lock() else {
            return;
        };
        for s in g.sessions.values_mut() {
            if s.owner == device && s.life.state() == SessionState::Connected {
                let _ = s.life.apply(Transition::Detach);
            }
        }
    }

    // ------------------------------------------------------------ dispatch

    /// `room.list`.
    pub(crate) fn room_list(&self, rec: &DeviceRecord, crid: &str) -> ServerEvent {
        if !rec.has(perm::ROOM_READ) {
            return error(RoomError::PermDenied.code(), Some(crid));
        }
        let Some(g) = self.rooms.lock() else {
            return error(RoomError::Internal.code(), Some(crid));
        };
        let mut rooms: Vec<Value> = g
            .rooms
            .iter()
            .filter(|(_, (_, acl))| acl.allows(&rec.device_id, RoomPermission::View))
            .filter_map(|(id, _)| room_state(&g, id).and_then(|s| s.to_payload().ok()))
            .collect();
        drop(g);
        // AI rooms (S6b), after the rooms mutex is released.
        if let Some(ai) = self.ai.get() {
            rooms.extend(ai.list(self, &rec.device_id));
        }
        raw_event("room.list.result", Some(crid), json!({"rooms": rooms}))
    }

    /// One room command. `raw` is the whole frame (duplicate keys are checked on it).
    /// Returns the immediate reply, if any; later events go through the outbox.
    pub(crate) fn handle(
        self: &Arc<Self>,
        rec: &DeviceRecord,
        raw: &[u8],
        mut frame: RoomFrame,
        envelope_room: Option<&str>,
        crid: &str,
    ) -> Option<ServerEvent> {
        let c = Some(crid);
        // Per device, before anything is decoded (a dropped `secret.submit` frame wipes its
        // value). Not audited: a flood must not become a flood of entries.
        if !self
            .limiter()
            .may_send_frame(&rec.device_id, Instant::now())
        {
            return Some(error(RoomError::RateLimited.code(), c));
        }
        let payload = frame.take_payload();
        // `room.create` naming an execution profile is an AI room (PROTOCOL §11.1): its own
        // strict payload `{profileId, name, cwdIndex?}` (no `strict`).
        if frame.kind == "room.create"
            && let Some(ai) = self.ai.get()
            && self.is_exec_profile(&payload)
        {
            return Some(ai.create(self, rec, raw, payload, envelope_room, crid));
        }
        let cmd = match wire::parse_room_command(raw, &frame.kind, payload) {
            Ok(Some(cmd)) => cmd,
            Ok(None) => return Some(error("proto.unknown_type", c)),
            Err(e) => return Some(error(e.code.as_str(), c)),
        };
        let payload_room = match &cmd {
            RoomCommand::RoomDelete(r)
            | RoomCommand::RoomAttach(r)
            | RoomCommand::RoomDisconnect(r)
            | RoomCommand::RoomConnect(r) => Some(r.room_id.as_str()),
            RoomCommand::InputSubmit(i) => Some(i.room_id.as_str()),
            RoomCommand::CommandCancel(r)
            | RoomCommand::LogStop(r)
            | RoomCommand::SessionKeepalive(r) => Some(r.room_id.as_str()),
            RoomCommand::RoomCreate(_)
            | RoomCommand::SecretSubmit(_)
            | RoomCommand::ApprovalSign(_)
            | RoomCommand::ApprovalKeyEnroll(_)
            | RoomCommand::ApprovalKeyCheck(_)
            | RoomCommand::ProfileList => None,
        };
        // The envelope's roomId, when given, must be the payload's.
        if let Some(env) = envelope_room
            && payload_room != Some(env)
        {
            return Some(error(RoomError::Invalid.code(), c));
        }
        let device = rec.device_id.as_str();
        match cmd {
            RoomCommand::RoomCreate(spec) => self.room_create(rec, spec, crid),
            RoomCommand::RoomDelete(r) => self.room_delete(device, &r.room_id, crid),
            RoomCommand::LogStop(r) => {
                self.log_stop(device, &r.room_id, r.request_id.as_deref(), crid)
            }
            RoomCommand::RoomConnect(r) => self.connect(device, &r.room_id, crid),
            RoomCommand::RoomAttach(r) => self.attach(device, &r.room_id, crid),
            RoomCommand::RoomDisconnect(r) => self.disconnect(device, &r.room_id, crid),
            RoomCommand::SessionKeepalive(r) => self.keepalive(device, &r.room_id, crid),
            RoomCommand::SecretSubmit(s) => self.secret_submit(device, s, crid),
            RoomCommand::InputSubmit(i) => self.input(device, i, crid),
            // An `ai.approve` challenge (S9) is the AI rooms'; the others are SSH/DB rooms'.
            RoomCommand::ApprovalSign(a) => match self.ai.get() {
                Some(ai) if ai.owns_challenge(&a.challenge_id) => {
                    Some(ai.approval_sign(self, rec, a, crid))
                }
                // A `delegation.approve` challenge (P3e2) is the orchestrator's.
                Some(ai) if ai.owns_delegation_challenge(&a.challenge_id) => {
                    Some(ai.delegation_sign(self, rec, a, crid))
                }
                // A `schedule.approve` challenge (P4c) is the scheduler's.
                Some(ai) if ai.owns_schedule_challenge(&a.challenge_id) => {
                    Some(ai.schedule_sign(self, rec, a, crid))
                }
                // An `agent.confirm` challenge is the confirm card's (PROTOCOL §13.7).
                Some(ai) if ai.owns_confirm_challenge(&a.challenge_id) => {
                    Some(ai.confirm_sign(self, rec, a, crid))
                }
                _ => self.approval_sign(device, a, crid),
            },
            RoomCommand::CommandCancel(r) => {
                self.cancel(device, &r.room_id, r.request_id.as_deref(), crid)
            }
            RoomCommand::ApprovalKeyEnroll(e) => self.enroll(device, e, crid),
            RoomCommand::ProfileList => Some(self.profile_list(rec, crid)),
            RoomCommand::ApprovalKeyCheck(fp) => Some(self.approval_key_check(device, fp, crid)),
        }
    }

    /// The payload's `profileId` is an execution profile (any state: its own errors follow).
    fn is_exec_profile(&self, payload: &Value) -> bool {
        let Some(id) = payload.get("profileId").and_then(Value::as_str) else {
            return false;
        };
        self.rooms
            .lock()
            .is_some_and(|g| g.exec.registry().get(id).is_some())
    }

    // ------------------------------------------------------------ rooms

    /// `profile.list`: the enabled profiles, for a device that may create rooms. Same frame
    /// rate limit as every room message (in [`Live::handle`]); the device was rechecked by
    /// the caller. Never carries a secret, key id, TLS anchor, registered log or digest.
    fn profile_list(&self, rec: &DeviceRecord, crid: &str) -> ServerEvent {
        let c = Some(crid);
        if !rec.has(perm::ROOM_CREATE) {
            return error(RoomError::PermDenied.code(), c);
        }
        let Some(g) = self.rooms.lock() else {
            return error(RoomError::Internal.code(), c);
        };
        let ev = wire::ProfileListResult::from_registry(&g.profiles);
        drop(g);
        event(&ev, None, c).unwrap_or_else(|| error(RoomError::Internal.code(), c))
    }

    fn room_create(
        self: &Arc<Self>,
        rec: &DeviceRecord,
        spec: bridge_rooms::room::RoomSpec,
        crid: &str,
    ) -> Option<ServerEvent> {
        if !rec.has(perm::ROOM_CREATE) {
            return Some(error(RoomError::PermDenied.code(), Some(crid)));
        }
        if !self
            .limiter()
            .may_create_room(&rec.device_id, Instant::now())
        {
            return Some(error(RoomError::RateLimited.code(), Some(crid)));
        }
        let Some(room_id) = new_id("room-") else {
            return Some(error(RoomError::Internal.code(), Some(crid)));
        };
        let (live, device, crid) = (self.clone(), rec.device_id.clone(), crid.to_owned());
        tokio::spawn(async move {
            let request = ChangeRequest::RoomCreate {
                device_id: device.clone(),
                room_id: room_id.clone(),
                spec,
            };
            let ev = match live.backend.change(request).await {
                Ok(ChangeDone {
                    outcome: ChangeOutcome::RoomCreated(id),
                    ..
                }) => {
                    let state = live.rooms.lock().and_then(|g| room_state(&g, &id));
                    state.and_then(|s| event(&s, Some(&id), Some(&crid)))
                }
                Ok(_) => Some(error(RoomError::Internal.code(), Some(&crid))),
                Err(e) => Some(error(change_code(&e), Some(&crid))),
            };
            if let Some(ev) = ev {
                live.outbox.send(&device, ev).await;
            }
        });
        None
    }

    /// `room.delete`: only the device that made the room. Its session ends at once (closing is
    /// always safe); the record goes through the configuration save path, with a `roomDeleted`
    /// audit entry in the same commit, and the answer `room.deleted` once it is on disk.
    fn room_delete(self: &Arc<Self>, device: &str, room: &str, crid: &str) -> Option<ServerEvent> {
        let c = Some(crid);
        let ai_room = {
            let mut g = self.rooms.lock()?;
            // Unknown room and someone else's room look the same.
            let mine = g
                .rooms
                .get(room)
                .is_some_and(|(r, _)| r.creator_device_id() == device);
            // A lane is not a room the phone knows (T70): never deleted from a phone.
            let mine_ai = g
                .ai_rooms
                .get(room)
                .is_some_and(|e| e.creator() == device && e.record.group_id.is_none());
            // The AI talk group: its creator deletes it, its lanes with it (design §1.1).
            let group_lanes: Option<Vec<String>> = g
                .ai_group(room)
                .filter(|e| e.creator() == device)
                .map(|_| g.lanes_of(room).map(|e| e.record.room_id.clone()).collect());
            if !mine && !mine_ai && group_lanes.is_none() {
                return Some(room_error(RoomError::PermDenied, c));
            }
            g.stop_sessions(super::SessionScope::Room(room));
            let mut ends: Vec<String> = group_lanes.unwrap_or_default();
            if mine_ai {
                ends.push(room.to_owned());
            }
            ends
        };
        // An AI room's process ends now (closing is always safe); the room leaves the table once
        // its record is gone (`AiLive::reconcile`). A group's lanes end the same way.
        if let Some(ai) = self.ai.get() {
            for r in &ai_room {
                ai.stop_for_delete(r);
            }
        }
        let (live, device, room, crid) = (
            self.clone(),
            device.to_owned(),
            room.to_owned(),
            crid.to_owned(),
        );
        tokio::spawn(async move {
            let request = ChangeRequest::RoomDelete {
                device_id: Some(device.clone()),
                room_id: room.clone(),
            };
            let ev = match live.backend.change(request).await {
                Ok(ChangeDone {
                    outcome: ChangeOutcome::RoomDeleted(id),
                    ..
                }) => {
                    if let Some(ai) = live.ai.get() {
                        ai.reconcile(&live);
                    }
                    raw_event(
                        "room.deleted",
                        Some(&crid),
                        json!({"v": wire::EVENT_VERSION, "roomId": id}),
                    )
                }
                Ok(_) => error(RoomError::Internal.code(), Some(&crid)),
                // Gone meanwhile, or no longer this device's.
                Err(ChangeError::NotFound) => error(RoomError::PermDenied.code(), Some(&crid)),
                Err(e) => error(change_code(&e), Some(&crid)),
            };
            live.outbox.send(&device, ev).await;
        });
        None
    }

    fn attach(&self, device: &str, room: &str, crid: &str) -> Option<ServerEvent> {
        let c = Some(crid);
        let mut g = self.rooms.lock()?;
        if let Err(e) = require(&g, room, device, RoomPermission::Connect) {
            return Some(room_error(e, c));
        }
        let Some(s) = g.sessions.get_mut(room) else {
            return Some(room_error(RoomError::Closed, c));
        };
        if s.life.state() == SessionState::Detached
            && let Err(e) = s.life.reattach(device)
        {
            return Some(room_error(e, c));
        }
        room_state(&g, room).and_then(|s| event(&s, Some(room), c))
    }

    fn disconnect(&self, device: &str, room: &str, crid: &str) -> Option<ServerEvent> {
        let c = Some(crid);
        let mut g = self.rooms.lock()?;
        if let Err(e) = require(&g, room, device, RoomPermission::Connect) {
            return Some(room_error(e, c));
        }
        match g.sessions.get(room) {
            Some(s) if s.owner == device => {}
            Some(_) => return Some(room_error(RoomError::PermDenied, c)),
            None => return Some(room_error(RoomError::Closed, c)),
        }
        if let Some(mut s) = g.sessions.remove(room) {
            g.challenges.invalidate_room(room);
            s.stop(EndReason::Cancelled);
        }
        room_state(&g, room).and_then(|s| event(&s, Some(room), c))
    }

    fn keepalive(&self, device: &str, room: &str, crid: &str) -> Option<ServerEvent> {
        let c = Some(crid);
        let mut g = self.rooms.lock()?;
        if let Err(e) = require(&g, room, device, RoomPermission::View) {
            return Some(room_error(e, c));
        }
        let Some(s) = g.sessions.get_mut(room) else {
            return Some(room_error(RoomError::Closed, c));
        };
        if let Err(e) = s.life.observe(device, SessionEvent::Keepalive) {
            return Some(room_error(e, c));
        }
        room_state(&g, room).and_then(|s| event(&s, Some(room), c))
    }

    /// `log.stop {roomId, requestId?}`: the session owner ends its live log follow. Idempotent:
    /// with no follow (or no session, or a `requestId` naming neither the follow nor the query
    /// that started it) nothing happens and the answer is the same `room.state`. The follow's
    /// task then sends `log.state{stopped, reason:"stopped"}`. Not user activity: it only ends
    /// something (PROTOCOL §10.4 counts `input.submit`, `session.keepalive`, `approval.sign`).
    fn log_stop(
        &self,
        device: &str,
        room: &str,
        request_id: Option<&str>,
        crid: &str,
    ) -> Option<ServerEvent> {
        let c = Some(crid);
        let mut g = self.rooms.lock()?;
        if let Err(e) = require(&g, room, device, RoomPermission::Query) {
            return Some(room_error(e, c));
        }
        if let Some(s) = g.sessions.get_mut(room) {
            if s.owner != device {
                return Some(room_error(RoomError::PermDenied, c));
            }
            stop_follow(s, request_id);
        }
        room_state(&g, room).and_then(|s| event(&s, Some(room), c))
    }

    // ------------------------------------------------------------ connect

    fn connect(self: &Arc<Self>, device: &str, room: &str, crid: &str) -> Option<ServerEvent> {
        let c = Some(crid);
        // Taken before the rooms mutex (a leaf); reported only after the ACL check.
        let may = self.limiter().may_connect(device, room, Instant::now());
        let mut g = self.rooms.lock()?;
        let st = &mut *g;
        if let Err(e) = require(st, room, device, RoomPermission::Connect) {
            return Some(room_error(e, c));
        }
        // Shutdown, the emergency lock and revocation, read in the critical section that inserts
        // the session. Each of them changes its own state first and then takes this mutex to
        // end sessions, so either it finds the session inserted below, or this sees it.
        // (Rooms, then registry and lock state: the allowed order; neither takes this mutex.)
        if st.closed {
            return Some(room_error(RoomError::Closed, c));
        }
        if self.backend.emergency_locked() || !self.backend.device_active(device) {
            return Some(room_error(RoomError::PermDenied, c));
        }
        if !may {
            return Some(room_error(RoomError::RateLimited, c));
        }
        if st
            .sessions
            .get(room)
            .is_some_and(|s| s.life.state() != SessionState::Closed)
        {
            return Some(room_error(RoomError::Busy, c));
        }
        // A session that closed itself (idle, absolute or setup time seen by `apply`/`observe`)
        // waits in the map for the ticker. End it properly now: its task closes the connection
        // and reports `session.ended` with the real reason.
        if let Some(mut old) = st.sessions.remove(room) {
            st.challenges.invalidate_room(room);
            let reason = old.life.end_reason().unwrap_or(EndReason::Failed);
            old.stop(reason);
        }
        let mine = st.sessions.values().filter(|s| s.owner == device).count();
        if st.sessions.len() >= limits::MAX_ACTIVE_SESSIONS_PER_BRIDGE
            || mine >= limits::MAX_ACTIVE_SESSIONS_PER_DEVICE
        {
            return Some(room_error(RoomError::RateLimited, c));
        }
        let plan = match connect_plan(st, room, crid) {
            Ok(p) => p,
            Err(e) => return Some(room_error(e, c)),
        };
        // Keyboard-interactive asks nothing up front: its prompts come from the server, after
        // the connect approval (one `secret.request` per round, [`KBD_FIELDS`]).
        let fields: Vec<&'static str> = plan
            .ssh
            .iter()
            .filter_map(|(_, m, _)| match m {
                AuthMethod::Key => Some("sshPassphrase"),
                AuthMethod::Password => Some("sshPassword"),
                AuthMethod::KeyboardInteractive => None,
            })
            .chain(plan.db.iter().map(|_| "dbPassword"))
            .collect();
        let Some((r, _)) = st.rooms.get_mut(room) else {
            return Some(room_error(RoomError::NotFound, c));
        };
        let (kind, profile_id) = (r.kind(), r.profile_id().to_owned());
        let generation = match r.next_generation() {
            Ok(next) => next,
            Err(e) => return Some(room_error(e, c)),
        };
        let Some(sid) = new_id("sess-") else {
            return Some(room_error(RoomError::Internal, c));
        };
        let clock = self.clock();
        let mut life = match RemoteSession::new(
            clock.clone(),
            room,
            &sid,
            device,
            generation,
            SessionLimits::DEFAULT,
        ) {
            Ok(l) => l,
            Err(e) => return Some(room_error(e, c)),
        };
        if let Err(e) = life.apply(Transition::BeginConnect) {
            return Some(room_error(e, c));
        }
        st.challenges.invalidate_room(room);
        let stop = CancellationToken::new();
        let end = Arc::new(OnceLock::new());
        st.sessions.insert(
            room.to_owned(),
            LiveSession {
                owner: device.to_owned(),
                profile_id,
                life,
                book: CommandBook::new(clock),
                kind,
                stop: stop.clone(),
                end: end.clone(),
                cwd: None,
                posix: false,
                running: None,
                cancel_wanted: None,
                uses: HashMap::new(),
                connect_fields: fields,
                attempt: None,
                secrets_tx: None,
                conn: None,
                host_key: None,
                follow: None,
                last_follow: None,
            },
        );
        let reply = event(
            &ConnectionState {
                v: wire::EVENT_VERSION,
                room_id: room.to_owned(),
                session_id: sid.clone(),
                generation,
                state: SessionState::HostkeyCheck.as_str(),
            },
            Some(room),
            c,
        );
        drop(g);
        tokio::spawn(self.clone().session_task(
            room.to_owned(),
            sid,
            device.to_owned(),
            plan,
            stop,
            end,
        ));
        reply
    }

    async fn session_task(
        self: Arc<Self>,
        room: String,
        sid: String,
        device: String,
        plan: ConnectPlan,
        stop: CancellationToken,
        end: Arc<OnceLock<EndReason>>,
    ) {
        let crid = plan.crid.clone();
        let result = tokio::select! {
            biased;
            _ = stop.cancelled() => Err(None),
            r = self.clone().connect_steps(room.clone(), sid.clone(), device.clone(), plan) => r,
        };
        match result {
            Ok(conn) => {
                self.audit(
                    AuditEvent::RemoteConnect,
                    &device,
                    format!("room={room} session={sid} outcome=connected"),
                );
                stop.cancelled().await;
                conn.close().await;
            }
            Err(code) => {
                if let Some(code) = code {
                    self.audit(
                        AuditEvent::RemoteConnect,
                        &device,
                        format!("room={room} session={sid} outcome={code}"),
                    );
                    self.end_session(&room, &sid, EndReason::Failed);
                    self.outbox.send(&device, error(code, Some(&crid))).await;
                }
            }
        }
        let reason = end.get().copied().unwrap_or(EndReason::Failed);
        let ev = event(
            &SessionEnded {
                v: wire::EVENT_VERSION,
                room_id: room.clone(),
                session_id: sid,
                reason: reason.as_str(),
            },
            Some(&room),
            None,
        );
        if let Some(e) = ev {
            self.outbox.send(&device, e).await;
        }
    }

    /// Remove the session if it is still this one.
    fn end_session(&self, room: &str, sid: &str, reason: EndReason) {
        let Some(mut g) = self.rooms.lock() else {
            return;
        };
        if g.sessions.get(room).is_some_and(|s| s.session_id() == sid)
            && let Some(mut s) = g.sessions.remove(room)
        {
            g.challenges.invalidate_room(room);
            s.stop(reason);
        }
    }

    /// Owned arguments only: a borrowed one would make the spawned session future not `Send`
    /// (rustc cannot prove it for every lifetime of the adapter futures awaited here).
    #[allow(clippy::manual_async_fn)]
    fn connect_steps(
        self: Arc<Self>,
        room: String,
        sid: String,
        device: String,
        plan: ConnectPlan,
    ) -> impl Future<Output = StepResult<Arc<Conn>>> + Send {
        async move {
            let (room, sid, device) = (room.as_str(), sid.as_str(), device.as_str());
            let ConnectPlan { ssh, db, crid } = plan;
            let (ssh_target, ssh_key, kbd) = match ssh {
                Some((t, AuthMethod::Key, k)) => (Some(t), k, false),
                Some((t, AuthMethod::KeyboardInteractive, _)) => (Some(t), None, true),
                Some((t, AuthMethod::Password, _)) => (Some(t), None, false),
                None => (None, None, false),
            };
            // With keyboard-interactive the only field asked up front is a DB password (a DB room
            // through a keyboard-interactive tunnel): it took one of the phone's requests.
            let asked_before = db.is_some();
            // 1. The server's identity, before anything secret exists.
            let mut ssh_conn = None;
            if let Some(target) = &ssh_target {
                match self.ssh.connect(target).await {
                    Ok(c) => ssh_conn = Some(c),
                    Err(RemoteError::HostKeyUnknown(k)) => {
                        let ev = event(
                            &HostkeyPending {
                                v: wire::EVENT_VERSION,
                                room_id: room.to_owned(),
                                algorithm: k.algorithm,
                                fingerprint: k.fingerprint,
                            },
                            Some(room),
                            Some(&crid),
                        );
                        if let Some(e) = ev {
                            self.outbox.send(device, e).await;
                        }
                        return Err(Some("hostkey.unknown"));
                    }
                    // The pending list is full, or the endpoint's key keeps changing.
                    Err(RemoteError::HostKeyPendingFull(_)) => {
                        return Err(Some(RoomError::RateLimited.code()));
                    }
                    Err(e) => return Err(Some(e.code())),
                }
            }
            // 2. The connect approval (`ssh.connect` / `db.connect`), only to the owner device.
            // It binds the host key just verified, which the phone shows.
            let host_key = ssh_conn.as_ref().map(|c| c.host_key().fingerprint.clone());
            let (tx, rx) = oneshot::channel();
            let challenge = with_session!(self, room, sid, |st| -> Result<
                Option<ServerEvent>,
                RoomError,
            > {
                let s = st.sessions.get_mut(room).ok_or(RoomError::Closed)?;
                s.life.apply(Transition::HostkeyTrusted)?;
                s.host_key = host_key.clone();
                let request_id = new_id("conn-").ok_or(RoomError::Internal)?;
                let binding = binding(st, room, "", None, Some(&request_id), false)?;
                let issued = st.challenges.issue(binding.clone(), "", &st.profiles)?;
                let s = st.sessions.get_mut(room).ok_or(RoomError::Closed)?;
                s.uses.insert(
                    issued.challenge_id.clone(),
                    ChallengeUse::Connect { request_id },
                );
                s.secrets_tx = Some(tx);
                Ok(event(
                    &ApprovalChallenge::new(&binding, &issued, ""),
                    Some(room),
                    None,
                ))
            })
            .ok_or(None)?
            .map_err(|e| Some(e.code()))?;
            if let Some(e) = challenge {
                self.outbox.send(device, e).await;
            }
            // 3. The secrets, after the approval (`approval.sign` → `secret.request` → submits).
            let mut secrets = rx.await.map_err(|_| None)?;
            let now = Instant::now();
            self.limiter().authenticating(device, now);
            // 4. Authenticate. The adapters wipe our buffers before sending anything.
            let mut ssh_session = None;
            if let Some(c) = ssh_conn {
                let r = match ssh_key {
                    _ if kbd => {
                        self.clone()
                            .keyboard_interactive(
                                room.to_owned(),
                                sid.to_owned(),
                                device.to_owned(),
                                c,
                                asked_before,
                            )
                            .await?
                    }
                    Some(key) => {
                        let Some(mut s) = take_secret(&mut secrets, "sshPassphrase") else {
                            return Err(Some(RoomError::Invalid.code()));
                        };
                        c.authenticate_key(&key, &mut s.value).await
                    }
                    None => {
                        let Some(mut s) = take_secret(&mut secrets, "sshPassword") else {
                            return Err(Some(RoomError::Invalid.code()));
                        };
                        c.authenticate_password(&mut s.value).await
                    }
                };
                ssh_session = Some(r.map_err(|e| self.auth_error(device, room, e))?);
            }
            let mut posix = false;
            let mut cwd = None;
            let conn = match db {
                None => {
                    let mut ss = ssh_session.ok_or(Some(RoomError::Internal.code()))?;
                    match ss.init_shell().await {
                        Ok(path) => {
                            posix = true;
                            cwd = Some(path);
                        }
                        // Not POSIX: direct commands all need approval; nothing else changes.
                        Err(RemoteError::ShellUnsupported) => {}
                        Err(e) => return Err(Some(e.code())),
                    }
                    Conn::Ssh(tokio::sync::Mutex::new(Some(ss)))
                }
                Some(db) => {
                    let Some(mut pw) = take_secret(&mut secrets, "dbPassword") else {
                        return Err(Some(RoomError::Invalid.code()));
                    };
                    let hop = ssh_session.map(Arc::new);
                    match db {
                        DbPlan::My(t) => {
                            let s = match &hop {
                                Some(h) => boxed::my_tunneled(&self.db, &t, h, &mut pw).await,
                                None => boxed::my_direct(&self.db, &t, &mut pw).await,
                            }
                            .map_err(|e| self.auth_error(device, room, e))?;
                            Conn::My {
                                db: tokio::sync::Mutex::new(Some(s)),
                                ssh: Mutex::new(hop),
                            }
                        }
                        DbPlan::Pg(t) => {
                            let s = match &hop {
                                Some(h) => self.pg.connect_tunneled(&t, h, &mut pw.value).await,
                                None => self.pg.connect_direct(&t, &mut pw.value).await,
                            };
                            drop(pw);
                            let s = s.map_err(|e| self.auth_error(device, room, e))?;
                            Conn::Pg {
                                db: tokio::sync::Mutex::new(Some(s)),
                                ssh: Mutex::new(hop),
                            }
                        }
                        DbPlan::Ora(t) => {
                            let s = match &hop {
                                Some(h) => self.ora.connect_tunneled(&t, h, &mut pw.value).await,
                                None => self.ora.connect_direct(&t, &mut pw.value).await,
                            };
                            drop(pw);
                            let s = s.map_err(|e| self.auth_error(device, room, e))?;
                            Conn::Ora {
                                db: tokio::sync::Mutex::new(Some(s)),
                                ssh: Mutex::new(hop),
                            }
                        }
                    }
                }
            };
            drop(secrets);
            self.limiter().succeeded(device, room);
            let conn = Arc::new(conn);
            // 5. Connected, if the session is still this one (else close what was just opened).
            let done = with_session!(self, room, sid, |st| -> Result<(u64, bool), RoomError> {
                let s = st.sessions.get_mut(room).ok_or(RoomError::Closed)?;
                s.life.apply(Transition::AuthSucceeded)?;
                s.conn = Some(conn.clone());
                s.cwd = cwd.clone();
                s.posix = posix;
                Ok((s.life.generation(), s.kind == RoomKind::Ssh))
            });
            let (generation, is_ssh) = match done {
                Some(Ok(v)) => v,
                other => {
                    conn.close().await;
                    return Err(other.and_then(|r| r.err()).map(|e| e.code()));
                }
            };
            let ev = event(
                &ConnectionState {
                    v: wire::EVENT_VERSION,
                    room_id: room.to_owned(),
                    session_id: sid.to_owned(),
                    generation,
                    state: SessionState::Connected.as_str(),
                },
                Some(room),
                None,
            );
            if let Some(e) = ev {
                self.outbox.send(device, e).await;
            }
            if is_ssh {
                self.send_cwd(device, room, cwd).await;
            }
            Ok(conn)
        }
    }

    /// SSH keyboard-interactive (OTP and the like, request §2 item 4): every prompt round of the
    /// server goes to the owner device as one `secret.request` whose fields are [`KBD_FIELDS`]
    /// and whose `prompt`s are the server's text (cleaned, at most [`MAX_KBD_PROMPT_TEXT`]
    /// bytes). The answers come back as `secret.submit` like any secret: never logged, never
    /// stored, wiped by the adapter before it answers. `Err(None)`: the session was stopped
    /// meanwhile. A round with more prompts than the phone takes, or more rounds than
    /// [`MAX_SECRET_REQUESTS`], is refused (`proto.not_implemented` / `auth.remote_failed`).
    /// `asked_before`: a `secret.request` (a DB password) already went out for this attempt.
    #[allow(clippy::manual_async_fn)]
    fn keyboard_interactive(
        self: Arc<Self>,
        room: String,
        sid: String,
        device: String,
        c: bridge_remote::ssh::SshConnection,
        asked_before: bool,
    ) -> impl Future<Output = StepResult<Result<SshSession, RemoteError>>> + Send {
        async move {
            let mut asked = usize::from(asked_before);
            let mut step = c.start_keyboard_interactive().await;
            loop {
                let (pending, prompts) = match step {
                    Ok(KbdStep::Authenticated(s)) => return Ok(Ok(*s)),
                    Err(e) => return Ok(Err(e)),
                    Ok(KbdStep::Prompts { pending, prompts }) => (pending, prompts),
                };
                // An information round without prompts is answered at once (RFC 4256 §3.4).
                if prompts.is_empty() {
                    step = pending.respond(&mut []).await;
                    continue;
                }
                if prompts.len() > KBD_FIELDS[0].len() {
                    pending.give_up().await;
                    return Err(Some(RoomError::NotImplemented.code()));
                }
                if asked >= MAX_SECRET_REQUESTS {
                    pending.give_up().await;
                    return Ok(Err(RemoteError::AuthFailed));
                }
                let fields = &KBD_FIELDS[asked][..prompts.len()];
                asked += 1;
                let Some((rx, ev)) = self.ask_secrets(&room, &sid, &device, fields, &prompts)
                else {
                    pending.give_up().await;
                    return Err(None);
                };
                self.outbox.send(&device, ev).await;
                let mut got = match rx.await {
                    Ok(v) => v,
                    Err(_) => {
                        pending.give_up().await;
                        return Err(None);
                    }
                };
                let mut answers = Vec::with_capacity(fields.len());
                for f in fields {
                    match take_secret(&mut got, f) {
                        Some(s) => answers.push(s.value),
                        None => {
                            pending.give_up().await;
                            return Err(Some(RoomError::Invalid.code()));
                        }
                    }
                }
                drop(got);
                step = pending.respond(&mut answers).await;
            }
        }
    }

    /// Open a new secret attempt for the server's prompts of one keyboard-interactive round and
    /// send its `secret.request` to the owner device. `None`: the session is gone.
    fn ask_secrets(
        &self,
        room: &str,
        sid: &str,
        device: &str,
        fields: &[&'static str],
        prompts: &[bridge_remote::ssh::KbdPrompt],
    ) -> Option<(oneshot::Receiver<Vec<SecretSubmit>>, ServerEvent)> {
        let (tx, rx) = oneshot::channel();
        let ev = with_session!(self, room, sid, |st| -> Option<ServerEvent> {
            let s = st.sessions.get_mut(room)?;
            let id = new_id("att-")?;
            s.attempt = Some(Attempt {
                id: id.clone(),
                device: device.to_owned(),
                fields: fields.to_vec(),
                got: Vec::new(),
                done: false,
            });
            s.secrets_tx = Some(tx);
            event(
                &SecretRequest {
                    v: wire::EVENT_VERSION,
                    room_id: room.to_owned(),
                    attempt_id: id,
                    fields: fields
                        .iter()
                        .zip(prompts)
                        .map(|(f, p)| SecretField {
                            field: (*f).to_owned(),
                            prompt: kbd_prompt_text(&p.prompt, f),
                            echo: p.echo,
                        })
                        .collect(),
                },
                Some(room),
                None,
            )
        })??;
        Some((rx, ev))
    }

    /// An authentication error: wrong credentials count against the secret-attempt limit.
    fn auth_error(&self, device: &str, room: &str, e: RemoteError) -> Option<&'static str> {
        if e == RemoteError::AuthFailed {
            self.limiter().failed(device, room, Instant::now());
        }
        Some(e.code())
    }

    async fn send_cwd(&self, device: &str, room: &str, cwd: Option<String>) {
        let ev = event(
            &CwdUpdated {
                v: wire::EVENT_VERSION,
                room_id: room.to_owned(),
                verified: cwd.is_some(),
                path: cwd.unwrap_or_default(),
            },
            Some(room),
            None,
        );
        if let Some(e) = ev {
            self.outbox.send(device, e).await;
        }
    }

    fn secret_submit(&self, device: &str, s: SecretSubmit, crid: &str) -> Option<ServerEvent> {
        let c = Some(crid);
        let mut g = self.rooms.lock()?;
        let st = &mut *g;
        // A foreign device learns nothing: unknown attempt and someone else's are the same.
        let Some(room) = st
            .sessions
            .iter()
            .find(|(_, x)| x.attempt.as_ref().is_some_and(|a| a.id == s.attempt_id))
            .map(|(r, _)| r.clone())
        else {
            return Some(room_error(RoomError::PermDenied, c));
        };
        let owner_ok = st.sessions[&room]
            .attempt
            .as_ref()
            .is_some_and(|a| a.device == device);
        if !owner_ok {
            tracing::warn!(device = %device, "secret.submit for another device's attempt refused");
            return Some(room_error(RoomError::PermDenied, c));
        }
        if let Err(e) = require(st, &room, device, RoomPermission::Connect) {
            return Some(room_error(e, c));
        }
        let Some(sess) = st.sessions.get_mut(&room) else {
            return Some(room_error(RoomError::Closed, c));
        };
        let Some(a) = sess.attempt.as_mut() else {
            return Some(room_error(RoomError::Closed, c));
        };
        if a.done || a.got.iter().any(|x| x.field == s.field) {
            return Some(error("proto.duplicate", c));
        }
        if !a.fields.contains(&s.field.as_str()) {
            return Some(room_error(RoomError::Invalid, c));
        }
        a.got.push(s);
        if a.got.len() == a.fields.len() {
            a.done = true;
            let secrets = std::mem::take(&mut a.got);
            // A later keyboard-interactive round comes while already `authenticating`.
            match sess.life.state() {
                SessionState::AwaitingSecret => {
                    if let Err(e) = sess.life.apply(Transition::SecretReceived) {
                        return Some(room_error(e, c));
                    }
                }
                SessionState::Authenticating => {}
                _ => return Some(room_error(RoomError::Closed, c)),
            }
            match sess.secrets_tx.take() {
                Some(tx) => {
                    let _ = tx.send(secrets);
                }
                None => return Some(room_error(RoomError::Closed, c)),
            }
        }
        event(
            &ConnectionState {
                v: wire::EVENT_VERSION,
                room_id: room.clone(),
                session_id: sess.session_id().to_owned(),
                generation: sess.life.generation(),
                state: sess.life.state().as_str(),
            },
            Some(&room),
            c,
        )
    }

    // ------------------------------------------------------------ approvals

    fn approval_sign(
        self: &Arc<Self>,
        device: &str,
        a: wire::ApprovalSign,
        crid: &str,
    ) -> Option<ServerEvent> {
        let c = Some(crid);
        let mut out: Vec<ServerEvent> = Vec::new();
        let mut run: Option<(String, String, String, String, bool)> = None;
        // What this challenge is for, to end it if the signature is refused.
        let target: Option<(String, Option<String>)> = {
            let g = self.rooms.lock()?;
            g.sessions.iter().find_map(|(r, s)| {
                let u = s.uses.get(&a.challenge_id)?;
                (s.owner == device).then(|| match u {
                    ChallengeUse::Connect { .. } => (r.clone(), None),
                    ChallengeUse::Command { request_id, .. } => {
                        (r.clone(), Some(request_id.clone()))
                    }
                })
            })
        };
        // Revocation is re-checked here too, not only at enrollment (read before the mutex).
        let active = self.backend.device_active(device);
        // L7: the export permission too (the PC may have taken it back since the challenge).
        let may_export = self
            .backend
            .device_has(device, bridge_rooms::sensitive::DB_EXPORT_PERMISSION);
        let mut export_use = false;
        let result = {
            let mut g = self.rooms.lock()?;
            let st = &mut *g;
            let room = st
                .sessions
                .iter()
                .find(|(_, s)| s.uses.contains_key(&a.challenge_id))
                .map(|(r, _)| r.clone());
            let key = if active {
                st.approval_key(device)
            } else {
                None
            };
            match room {
                None => Err(RoomError::ApprovalNotFound),
                Some(room) => {
                    let (text, request_id) = match &st.sessions[&room].uses[&a.challenge_id] {
                        ChallengeUse::Connect { request_id } => (None, request_id.clone()),
                        ChallengeUse::Command {
                            request_id,
                            text,
                            export,
                        } => {
                            export_use = *export;
                            (Some(text.clone()), request_id.clone())
                        }
                    };
                    let command_request = text.as_deref().map(|_| request_id.as_str());
                    let current = if export_use && !may_export {
                        Err(RoomError::PermDenied)
                    } else {
                        binding(
                            st,
                            &room,
                            text.as_deref().unwrap_or(""),
                            command_request,
                            Some(&request_id),
                            export_use,
                        )
                    };
                    match current {
                        Err(e) => Err(e),
                        Ok(current) => {
                            let acl = &st.rooms.get(&room).map(|(_, acl)| acl.clone());
                            match acl {
                                None => Err(RoomError::NotFound),
                                Some(acl) => st
                                    .challenges
                                    .verify_and_consume(
                                        &a.challenge_id,
                                        device,
                                        &a.signature_der,
                                        key.as_ref(),
                                        &current,
                                        acl,
                                        &st.profiles,
                                    )
                                    .and_then(|approved| {
                                        let s =
                                            st.sessions.get_mut(&room).ok_or(RoomError::Closed)?;
                                        match text {
                                            None => {
                                                s.life.apply(Transition::ConnectApproved)?;
                                                // Keyboard-interactive only: nothing to ask
                                                // before the server's own prompts.
                                                if s.connect_fields.is_empty() {
                                                    s.life.apply(Transition::SecretReceived)?;
                                                    let tx = s
                                                        .secrets_tx
                                                        .take()
                                                        .ok_or(RoomError::Closed)?;
                                                    let _ = tx.send(Vec::new());
                                                    out.extend(event(
                                                        &ConnectionState {
                                                            v: wire::EVENT_VERSION,
                                                            room_id: room.clone(),
                                                            session_id: s.session_id().to_owned(),
                                                            generation: s.life.generation(),
                                                            state: s.life.state().as_str(),
                                                        },
                                                        Some(&room),
                                                        c,
                                                    ));
                                                    return Ok(());
                                                }
                                                let id =
                                                    new_id("att-").ok_or(RoomError::Internal)?;
                                                let fields = s.connect_fields.clone();
                                                s.attempt = Some(Attempt {
                                                    id: id.clone(),
                                                    device: device.to_owned(),
                                                    fields: fields.clone(),
                                                    got: Vec::new(),
                                                    done: false,
                                                });
                                                out.extend(event(
                                                    &SecretRequest {
                                                        v: wire::EVENT_VERSION,
                                                        room_id: room.clone(),
                                                        attempt_id: id,
                                                        fields: fields
                                                            .iter()
                                                            .map(|f| SecretField {
                                                                field: (*f).to_owned(),
                                                                prompt: (*f).to_owned(),
                                                                echo: false,
                                                            })
                                                            .collect(),
                                                    },
                                                    Some(&room),
                                                    c,
                                                ));
                                            }
                                            Some(text) => {
                                                // A verified approval of the owner is activity
                                                // (a connect approval comes before there is
                                                // a connected session to keep alive).
                                                s.life.observe_approval(&approved)?;
                                                s.book.authorize_signed(&approved)?;
                                                run = Some((
                                                    room.clone(),
                                                    s.session_id().to_owned(),
                                                    request_id.clone(),
                                                    text,
                                                    export_use,
                                                ));
                                            }
                                        }
                                        Ok(())
                                    }),
                            }
                        }
                    }
                }
            }
        };
        match result {
            Ok(()) => {
                if let Some((room, sid, rid, text, export)) = run {
                    tokio::spawn(self.clone().run_command(
                        room,
                        sid,
                        rid,
                        device.to_owned(),
                        text,
                        true,
                        export,
                        crid.to_owned(),
                    ));
                    return None;
                }
                out.into_iter().next()
            }
            Err(e) => {
                self.denied(device, "approval.sign", e.code());
                // A refused signature (not a foreign or unknown challenge) ends what it was for:
                // the command is rejected, a connection attempt ends. Nothing runs.
                if e != RoomError::ApprovalNotFound
                    && let Some((room, request)) = target
                {
                    self.refused(device, &room, request.as_deref(), crid);
                }
                Some(room_error(e, c))
            }
        }
    }

    /// After a refused `approval.sign`: reject the waiting command, or end the connection.
    fn refused(&self, device: &str, room: &str, request: Option<&str>, crid: &str) {
        let ev = {
            let Some(mut g) = self.rooms.lock() else {
                return;
            };
            let st = &mut *g;
            match request {
                Some(rid) => {
                    let Some(s) = st.sessions.get_mut(room) else {
                        return;
                    };
                    if s.book.state(rid) != Some(CommandState::AwaitingAuth) {
                        return;
                    }
                    let _ = s.book.reject(rid);
                    event(
                        &CommandStateEvent {
                            v: wire::EVENT_VERSION,
                            room_id: room.to_owned(),
                            request_id: rid.to_owned(),
                            state: CommandState::Rejected.as_str(),
                            exit_code: None,
                            error: None,
                            error_detail: None,
                        },
                        Some(room),
                        Some(crid),
                    )
                }
                None => {
                    if st
                        .sessions
                        .get(room)
                        .is_some_and(|s| s.life.state() == SessionState::AwaitingApproval)
                        && let Some(mut s) = st.sessions.remove(room)
                    {
                        st.challenges.invalidate_room(room);
                        s.stop(EndReason::Failed);
                    }
                    None
                }
            }
        };
        if let Some(e) = ev {
            self.outbox.try_send(device, e);
        }
    }

    fn enroll(
        self: &Arc<Self>,
        device: &str,
        e: wire::ApprovalKeyEnroll,
        crid: &str,
    ) -> Option<ServerEvent> {
        if !self.limiter().may_enroll(device, Instant::now()) {
            return Some(room_error(RoomError::RateLimited, Some(crid)));
        }
        let (live, device, crid) = (self.clone(), device.to_owned(), crid.to_owned());
        tokio::spawn(async move {
            // Always the TLS principal: a phone can only enroll a key for itself.
            let request = ChangeRequest::ApprovalKeyEnroll {
                device_id: device.clone(),
                spki_der: e.key.spki_der().to_vec(),
                pop_signature: e.pop_signature_der,
            };
            let ev = match live.backend.change(request).await {
                Ok(ChangeDone {
                    outcome:
                        ChangeOutcome::ApprovalKeyEnrolled {
                            key_fingerprint, ..
                        },
                    ..
                }) => {
                    let found = live.rooms.lock().and_then(|g| {
                        g.records.approval_keys.iter().find_map(|(id, k)| {
                            (k.device_id == device
                                && bridge_rooms::challenge::ApprovalPublicKey::from_spki_der(
                                    &k.spki,
                                )
                                .is_ok_and(|p| p.fingerprint() == key_fingerprint))
                            .then(|| (id.clone(), k.code_nonce))
                        })
                    });
                    match found {
                        Some((id, nonce)) => event(
                            &wire::ApprovalKeyPending {
                                v: wire::EVENT_VERSION,
                                enrollment_id: id,
                                server_nonce: b64url(&nonce),
                                fingerprint: key_fingerprint,
                            },
                            None,
                            Some(&crid),
                        ),
                        None => Some(error(RoomError::Internal.code(), Some(&crid))),
                    }
                }
                Ok(_) => Some(error(RoomError::Internal.code(), Some(&crid))),
                Err(e) => Some(error(change_code(&e), Some(&crid))),
            };
            if let Some(ev) = ev {
                live.outbox.send(&device, ev).await;
            }
        });
        None
    }

    /// `approvalKey.check{fingerprint}`: what the PC holds for the sender's own key with that
    /// fingerprint (always the TLS principal; nothing about other devices or other keys).
    fn approval_key_check(&self, device: &str, fingerprint: String, crid: &str) -> ServerEvent {
        let now = time::OffsetDateTime::now_utc();
        let Some(status) = self
            .rooms
            .lock()
            .map(|g| g.approval_key_status(device, &fingerprint, now))
        else {
            return error(RoomError::Internal.code(), Some(crid));
        };
        approval_key_status_event(fingerprint, status, Some(crid))
            .unwrap_or_else(|| error(RoomError::Internal.code(), Some(crid)))
    }

    /// The PC owner approved or removed `device`'s key `fingerprint`: tell that device, on every
    /// connection it has open (best effort; it asks again with `approvalKey.check` on connect).
    pub(crate) fn approval_key_changed(
        &self,
        device: &str,
        fingerprint: &str,
        status: wire::ApprovalKeyStatusKind,
    ) {
        // The owner just removed this device's key on the PC: the phone may enroll again at
        // once (earlier attempts in the window no longer count; only the PC can do this).
        if status == wire::ApprovalKeyStatusKind::Revoked {
            self.limiter().enrolls.remove(device);
        }
        if let Some(ev) = approval_key_status_event(fingerprint.to_owned(), status, None) {
            self.outbox.try_send(device, ev);
        }
    }

    // ------------------------------------------------------------ input

    fn input(
        self: &Arc<Self>,
        device: &str,
        i: wire::InputSubmit,
        crid: &str,
    ) -> Option<ServerEvent> {
        let c = Some(crid);
        let room = i.room_id.clone();
        let need = match i.mode {
            InputMode::Query => RoomPermission::Query,
            InputMode::Direct => RoomPermission::Exec,
        };
        // L7: an export (unmasked result) needs the device permission `db.export`, which no
        // device has by default, a DB room, and a signed `db.export` approval every time (even
        // for an allow-listed statement). Read before the mutex, checked again at approval.
        let export = i.export;
        if export
            && !self
                .backend
                .device_has(device, bridge_rooms::sensitive::DB_EXPORT_PERMISSION)
        {
            return Some(room_error(RoomError::PermDenied, c));
        }
        let mut out: Vec<ServerEvent> = Vec::new();
        let mut spawn_cmd: Option<(String, String, String)> = None;
        let mut spawn_query: Option<(String, PlainAction)> = None;
        {
            let mut g = self.rooms.lock()?;
            let st = &mut *g;
            if let Err(e) = require(st, &room, device, need) {
                return Some(room_error(e, c));
            }
            let policy = match st.rooms.get(&room).map(|(r, _)| r.policy(&st.profiles)) {
                Some(Ok(p)) => p,
                Some(Err(e)) => return Some(room_error(e, c)),
                None => return Some(room_error(RoomError::NotFound, c)),
            };
            prune_uses(st, &room);
            let Some(s) = st.sessions.get_mut(&room) else {
                return Some(room_error(RoomError::Closed, c));
            };
            if s.owner != device {
                return Some(room_error(RoomError::PermDenied, c));
            }
            if s.life.state() != SessionState::Connected || s.conn.is_none() {
                return Some(room_error(RoomError::Closed, c));
            }
            if let Err(e) = s.life.observe(device, SessionEvent::InputSubmit) {
                return Some(room_error(e, c));
            }
            if export && s.kind != RoomKind::Db {
                return Some(room_error(RoomError::Invalid, c));
            }
            let policy = policy.with_posix_verified(s.posix);
            let routed = route::route_in(s.kind, policy, s.cwd.as_deref(), i.mode, &i.text);
            match routed {
                Err(e) => return Some(room_error(e, c)),
                Ok(Routed::Unsupported(u)) => {
                    return event(
                        &QueryUnsupported {
                            v: wire::EVENT_VERSION,
                            room_id: room.clone(),
                            suggestions: u.suggestions.iter().map(|s| (*s).to_owned()).collect(),
                        },
                        Some(&room),
                        c,
                    );
                }
                Ok(Routed::Query(action)) => {
                    // Only a direct statement is exported.
                    if export {
                        return Some(room_error(RoomError::Invalid, c));
                    }
                    spawn_query = Some((s.session_id().to_owned(), action));
                }
                Ok(Routed::Direct { command, class }) => {
                    let command = command.to_owned();
                    let rid = match s.book.prepare(device, crid, sha256(command.as_bytes())) {
                        Err(e) => return Some(room_error(e, c)),
                        Ok(Submitted::Duplicate { request_id, state }) => {
                            return event(
                                &CommandStateEvent {
                                    v: wire::EVENT_VERSION,
                                    room_id: room.clone(),
                                    request_id,
                                    state: state.as_str(),
                                    exit_code: None,
                                    error: None,
                                    error_detail: None,
                                },
                                Some(&room),
                                c,
                            );
                        }
                        Ok(Submitted::New { request_id }) => request_id,
                    };
                    let sid = s.session_id().to_owned();
                    match class {
                        Classification::AutoReadOnly if !export => {
                            if let Err(e) = s.book.auto_authorize(&rid) {
                                return Some(room_error(e, c));
                            }
                            spawn_cmd = Some((sid, rid.clone(), command));
                        }
                        Classification::AutoReadOnly | Classification::NeedsApproval { .. } => {
                            if s.uses.len() >= MAX_USES {
                                let _ = s.book.reject(&rid);
                                return Some(room_error(RoomError::RateLimited, c));
                            }
                            let issued = binding(st, &room, &command, Some(&rid), None, export)
                                .and_then(|b| {
                                    st.challenges
                                        .issue(b.clone(), &command, &st.profiles)
                                        .map(|i| (b, i))
                                });
                            let s = st.sessions.get_mut(&room)?;
                            let (b, issued) = match issued {
                                Ok(v) => v,
                                Err(e) => {
                                    let _ = s.book.reject(&rid);
                                    return Some(room_error(e, c));
                                }
                            };
                            if let Err(e) =
                                s.book
                                    .require_auth(&rid, &issued.challenge_id, issued.deadline)
                            {
                                let _ = s.book.reject(&rid);
                                st.challenges.cancel(&issued.challenge_id);
                                return Some(room_error(e, c));
                            }
                            out.extend(event(
                                &ApprovalChallenge::new(&b, &issued, &command),
                                Some(&room),
                                None,
                            ));
                            s.uses.insert(
                                issued.challenge_id.clone(),
                                ChallengeUse::Command {
                                    request_id: rid.clone(),
                                    text: command,
                                    export,
                                },
                            );
                        }
                    }
                    let reply = event(
                        &CommandPrepared {
                            v: wire::EVENT_VERSION,
                            room_id: room.clone(),
                            request_id: rid,
                            policy: if export {
                                bridge_rooms::command::ExecPolicy::ApprovalRequired.as_str()
                            } else {
                                class.exec_policy().as_str()
                            },
                        },
                        Some(&room),
                        c,
                    );
                    out.insert(0, reply?);
                }
            }
        }
        if let Some((sid, rid, text)) = spawn_cmd {
            tokio::spawn(self.clone().run_command(
                room.clone(),
                sid,
                rid,
                device.to_owned(),
                text,
                false,
                false,
                crid.to_owned(),
            ));
        }
        if let Some((sid, action)) = spawn_query {
            tokio::spawn(self.clone().run_query(
                room,
                sid,
                device.to_owned(),
                action,
                crid.to_owned(),
            ));
            return None;
        }
        // The reply first, then the challenge (to the owner device only, which is this one).
        let mut it = out.into_iter();
        let first = it.next();
        for e in it {
            self.outbox.try_send(device, e);
        }
        first
    }

    fn cancel(
        &self,
        device: &str,
        room: &str,
        request_id: Option<&str>,
        crid: &str,
    ) -> Option<ServerEvent> {
        let c = Some(crid);
        let mut g = self.rooms.lock()?;
        let st = &mut *g;
        if let Err(e) = require(st, room, device, RoomPermission::Exec) {
            return Some(room_error(e, c));
        }
        let Some(s) = st.sessions.get_mut(room) else {
            return Some(room_error(RoomError::Closed, c));
        };
        if s.owner != device {
            return Some(room_error(RoomError::PermDenied, c));
        }
        let Some(rid) = request_id
            .map(str::to_owned)
            .or(s.book.active().map(str::to_owned))
        else {
            return Some(room_error(RoomError::NotFound, c));
        };
        match s.book.request_cancel(&rid) {
            Err(e) => return Some(room_error(e, c)),
            Ok(CancelOutcome::Cancelled) => {
                let ids: Vec<String> = s
                    .uses
                    .iter()
                    .filter(|(_, u)| matches!(u, ChallengeUse::Command { request_id, .. } if *request_id == rid))
                    .map(|(id, _)| id.clone())
                    .collect();
                for id in ids {
                    st.challenges.cancel(&id);
                }
            }
            Ok(CancelOutcome::SignalRemote) => match &s.running {
                Some((r, h)) if *r == rid => h.cancel(),
                // Executing, but its handle isn't known yet: used when it is (`arm_running`).
                _ => s.cancel_wanted = Some(rid.clone()),
            },
        }
        let s = st.sessions.get(room)?;
        event(
            &CommandStateEvent {
                v: wire::EVENT_VERSION,
                room_id: room.to_owned(),
                state: s.book.state(&rid).map_or("unknown", CommandState::as_str),
                request_id: rid,
                exit_code: None,
                error: None,
                error_detail: None,
            },
            Some(room),
            c,
        )
    }

    // ------------------------------------------------------------ execution

    #[allow(clippy::too_many_arguments)]
    async fn send_state(
        &self,
        device: &str,
        room: &str,
        rid: &str,
        state: &'static str,
        exit_code: Option<i32>,
        err: Option<&'static str>,
        detail: Option<String>,
        crid: &str,
    ) {
        let ev = event(
            &CommandStateEvent {
                v: wire::EVENT_VERSION,
                room_id: room.to_owned(),
                request_id: rid.to_owned(),
                state,
                exit_code,
                error: err,
                error_detail: detail,
            },
            Some(room),
            Some(crid),
        );
        if let Some(e) = ev {
            self.outbox.send(device, e).await;
        }
    }

    /// Run an authorized command: audit **first**, then `authorized → executing` (re-checked
    /// with the current rules for auto-allowed ones), then the remote run.
    #[allow(clippy::too_many_arguments)]
    async fn run_command(
        self: Arc<Self>,
        room: String,
        sid: String,
        rid: String,
        device: String,
        text: String,
        approved: bool,
        export: bool,
        crid: String,
    ) {
        let kind =
            with_session!(self, &room, &sid, |st| st.sessions[&room].kind).unwrap_or(RoomKind::Ssh);
        let challenge_kind = match kind {
            RoomKind::Db if export => ChallengeKind::DbExport,
            RoomKind::Db => ChallengeKind::DbQuery,
            _ => ChallengeKind::SshExec,
        };
        // Only an allow-listed shell command's name; never the text, never a digest of it.
        let name = if !approved && kind == RoomKind::Ssh {
            text.split_whitespace()
                .next()
                .filter(|n| n.bytes().all(|b| b.is_ascii_alphanumeric()))
                .map(|n| format!(" cmd={n}"))
                .unwrap_or_default()
        } else {
            String::new()
        };
        let policy = if approved {
            "approved"
        } else {
            "auto_readonly"
        };
        let note = AuditNote {
            at: OffsetDateTime::now_utc(),
            event: AuditEvent::RemoteCommand,
            device_id: Some(device.clone()),
            detail: Some(format!(
                "room={room} session={sid} request={rid} kind={} policy={policy}{name}",
                challenge_kind.as_str()
            )),
        };
        #[cfg(feature = "test-hooks")]
        let note = if self.fail_audits.load(Ordering::SeqCst) {
            AuditNote {
                // Not printable ASCII: the store refuses the entry before writing anything.
                detail: Some("\u{1}".into()),
                ..note
            }
        } else {
            note
        };
        let audit_written = self.backend.audit(note).await.is_ok();
        let locked = self.backend.emergency_locked();
        let started = with_session!(self, &room, &sid, |st| -> Result<
            (Arc<Conn>, Mask),
            RoomError,
        > {
            if locked {
                return Err(RoomError::Closed);
            }
            let r = &st.rooms.get(&room).ok_or(RoomError::NotFound)?.0;
            let policy = r.policy(&st.profiles)?;
            // L8: the profile as it is now (its patterns may have changed since the approval).
            let mask = Mask::command(r.profile(&st.profiles)?, &text, export);
            let s = st.sessions.get_mut(&room).ok_or(RoomError::Closed)?;
            let policy = policy.with_posix_verified(s.posix);
            if approved {
                s.book.start(&rid, sha256(text.as_bytes()), audit_written)?;
            } else {
                route::start_direct(
                    &mut s.book,
                    &rid,
                    s.kind,
                    policy,
                    s.cwd.as_deref(),
                    &text,
                    audit_written,
                )?;
            }
            Ok((s.conn.clone().ok_or(RoomError::Closed)?, mask))
        });
        let (conn, mask) = match started {
            Some(Ok(c)) => c,
            Some(Err(e)) => {
                let state =
                    with_session!(self, &room, &sid, |st| st.sessions[&room].book.state(&rid))
                        .flatten()
                        .map_or("rejected", CommandState::as_str);
                self.audit(
                    AuditEvent::RemoteCommand,
                    &device,
                    format!(
                        "room={room} session={sid} request={rid} kind={} phase=result outcome=not_run state={state} error={}",
                        challenge_kind.as_str(),
                        e.code()
                    ),
                );
                self.send_state(
                    &device,
                    &room,
                    &rid,
                    state,
                    None,
                    Some(e.code()),
                    None,
                    &crid,
                )
                .await;
                return;
            }
            None => {
                self.audit(
                    AuditEvent::RemoteCommand,
                    &device,
                    format!(
                        "room={room} session={sid} request={rid} kind={} phase=result outcome=not_run state=cancelled error={}",
                        challenge_kind.as_str(),
                        RoomError::Closed.code()
                    ),
                );
                self.send_state(
                    &device,
                    &room,
                    &rid,
                    "cancelled",
                    None,
                    Some(RoomError::Closed.code()),
                    None,
                    &crid,
                )
                .await;
                return;
            }
        };
        self.send_state(
            &device,
            &room,
            &rid,
            CommandState::Executing.as_str(),
            None,
            None,
            None,
            &crid,
        )
        .await;
        let end = match &*conn {
            Conn::Ssh(_) => {
                self.clone()
                    .exec_ssh(
                        room.clone(),
                        sid.clone(),
                        rid.clone(),
                        device.clone(),
                        conn.clone(),
                        text.clone(),
                        crid.clone(),
                    )
                    .await
            }
            Conn::My { db, .. } => {
                let g = db.lock().await;
                match g.as_ref() {
                    None => RunEnd::of(Outcome::Unknown, None),
                    // Stopped before the statement could start: it is never sent.
                    Some(d)
                        if !self.set_running(
                            &room,
                            &sid,
                            &rid,
                            RunCancel::Db(d.cancel_handle()),
                        ) =>
                    {
                        RunEnd::of(Outcome::Cancelled, None)
                    }
                    Some(d) => {
                        let r = boxed::my_exec(d, DbRequest::Direct(&text)).await;
                        drop(g);
                        self.send_my(&device, &room, &rid, r, &mask, &crid).await
                    }
                }
            }
            Conn::Pg { db, .. } => {
                let g = db.lock().await;
                match g.as_ref() {
                    None => RunEnd::of(Outcome::Unknown, None),
                    Some(d)
                        if !self.set_running(
                            &room,
                            &sid,
                            &rid,
                            RunCancel::Db(d.cancel_handle()),
                        ) =>
                    {
                        RunEnd::of(Outcome::Cancelled, None)
                    }
                    Some(d) => {
                        let r = d.execute(DbRequest::Direct(&text)).await;
                        drop(g);
                        self.send_pg(&device, &room, &rid, r, &mask, &crid).await
                    }
                }
            }
            Conn::Ora { db, .. } => {
                let g = db.lock().await;
                match g.as_ref() {
                    None => RunEnd::of(Outcome::Unknown, None),
                    Some(d)
                        if !self.set_running(
                            &room,
                            &sid,
                            &rid,
                            RunCancel::Db(d.cancel_handle()),
                        ) =>
                    {
                        RunEnd::of(Outcome::Cancelled, None)
                    }
                    Some(d) => {
                        let r = d.execute(DbRequest::Direct(&text)).await;
                        drop(g);
                        self.send_ora(&device, &room, &rid, r, &mask, &crid).await
                    }
                }
            }
        };
        let state = with_session!(self, &room, &sid, |st| {
            let s = st.sessions.get_mut(&room)?;
            disarm_running(s, &rid);
            let _ = s.book.finish(&rid, end.outcome);
            s.book.state(&rid)
        })
        .flatten()
        // The session ended meanwhile: whatever ran may or may not have finished.
        .map_or("unknown", CommandState::as_str);
        // The result entry (design §3.9, L11): after the run, best effort (the command already
        // ran; its entry before the run is the one that gates execution). Codes and counts only.
        let mut detail = end.audit_detail();
        if state
            != CommandState::as_str(match end.outcome {
                Outcome::Completed => CommandState::Completed,
                Outcome::Failed => CommandState::Failed,
                Outcome::Cancelled => CommandState::Cancelled,
                Outcome::Unknown => CommandState::Unknown,
            })
        {
            detail.push_str(&format!(" state={state}"));
        }
        self.audit(
            AuditEvent::RemoteCommand,
            &device,
            format!(
                "room={room} session={sid} request={rid} kind={} phase=result {detail}",
                challenge_kind.as_str()
            ),
        );
        self.send_state(
            &device,
            &room,
            &rid,
            state,
            end.exit,
            end.error.filter(|_| end.outcome == Outcome::Failed),
            end.detail.clone(),
            &crid,
        )
        .await;
    }

    /// Register the running request's cancel handle. `false`: the session was stopped (or
    /// replaced) before the handle was known, and the request must not start. A cancel that
    /// came first is used at once ([`arm_running`]); a DB cancel is then kept for the
    /// statement's start (`DbCancel` is sticky).
    #[must_use]
    fn set_running(&self, room: &str, sid: &str, rid: &str, cancel: RunCancel) -> bool {
        with_session!(self, room, sid, |st| {
            match st.sessions.get_mut(room) {
                Some(s) => {
                    arm_running(s, rid, cancel);
                    true
                }
                None => false,
            }
        })
        .unwrap_or(false)
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::manual_async_fn)]
    fn exec_ssh(
        self: Arc<Self>,
        room: String,
        sid: String,
        rid: String,
        device: String,
        conn: Arc<Conn>,
        text: String,
        crid: String,
    ) -> impl Future<Output = RunEnd> + Send {
        async move {
            let Conn::Ssh(m) = &*conn else {
                return RunEnd::of(Outcome::Unknown, None);
            };
            let (room, sid, rid, device, text, crid) = (
                room.as_str(),
                sid.as_str(),
                rid.as_str(),
                device.as_str(),
                text.as_str(),
                crid.as_str(),
            );
            if let Some(cd) = parse_managed_cd(text) {
                return match self
                    .clone()
                    .change_dir(
                        room.to_owned(),
                        sid.to_owned(),
                        device.to_owned(),
                        conn.clone(),
                        cd,
                    )
                    .await
                {
                    Ok(()) => RunEnd::of(Outcome::Completed, Some(0)),
                    Err(code) => RunEnd::failed(code, None),
                };
            }
            let rc = {
                let g = m.lock().await;
                match g.as_ref() {
                    None => return RunEnd::of(Outcome::Unknown, None),
                    Some(ss) => ss.exec(text, ExecLimits::default()).await,
                }
            };
            let mut rc = match rc {
                Ok(rc) => rc,
                Err(e) => return RunEnd::failed(e.code(), None),
            };
            let handle = rc.cancel_handle();
            if !self.set_running(room, sid, rid, RunCancel::Ssh(handle.clone())) {
                handle.cancel();
            }
            let mut clean = [Clean::default(), Clean::default()];
            let mut result = RunEnd::of(Outcome::Unknown, None);
            while let Some(ev) = rc.next_event().await {
                match ev {
                    ExecEvent::Output { stream, seq, data } => {
                        let (i, name) = match stream {
                            OutputStream::Stdout => (0, "stdout"),
                            OutputStream::Stderr => (1, "stderr"),
                        };
                        let text = clean[i].feed(&data);
                        if text.is_empty() {
                            continue;
                        }
                        let bytes = text.len() as u64;
                        let ev = event(
                            &OutputChunk {
                                v: wire::EVENT_VERSION,
                                room_id: room.to_owned(),
                                request_id: rid.to_owned(),
                                stream: name,
                                text,
                                seq,
                            },
                            Some(room),
                            Some(crid),
                        );
                        if let Some(e) = ev {
                            self.outbox
                                .send_stream(device, e, StreamKey::request(room, rid), seq, bytes)
                                .await;
                        }
                    }
                    ExecEvent::Truncated { .. } => {
                        self.send_truncated(device, room, rid, "bytes", crid).await;
                    }
                    ExecEvent::Finished(r) => {
                        result = match r.status {
                            ExecStatus::Exited(code) => {
                                RunEnd::of(Outcome::Completed, i32::try_from(code).ok())
                            }
                            ExecStatus::Cancelled => RunEnd::of(Outcome::Cancelled, None),
                            ExecStatus::Signalled(_) | ExecStatus::Refused => {
                                RunEnd::failed("remote.failed", None)
                            }
                            ExecStatus::Unknown => RunEnd::of(Outcome::Unknown, None),
                        };
                    }
                }
            }
            result
        }
    }

    async fn change_dir(
        self: Arc<Self>,
        room: String,
        sid: String,
        device: String,
        conn: Arc<Conn>,
        cd: CdTarget,
    ) -> Result<(), &'static str> {
        let Conn::Ssh(m) = &*conn else {
            return Err(RoomError::Invalid.code());
        };
        let (room, sid, device, cd) = (room.as_str(), sid.as_str(), device.as_str(), &cd);
        let r = {
            let mut g = m.lock().await;
            match g.as_mut() {
                None => return Err(RoomError::Closed.code()),
                Some(ss) => ss.change_dir(cd).await,
            }
        };
        let path = r.map_err(|e| e.code())?;
        with_session!(self, room, sid, |st| {
            if let Some(s) = st.sessions.get_mut(room) {
                s.cwd = Some(path.clone());
            }
        });
        self.send_cwd(device, room, Some(path)).await;
        Ok(())
    }

    async fn send_truncated(
        &self,
        device: &str,
        room: &str,
        rid: &str,
        reason: &'static str,
        crid: &str,
    ) {
        let ev = event(
            &ResultTruncated {
                v: wire::EVENT_VERSION,
                room_id: room.to_owned(),
                request_id: rid.to_owned(),
                reason,
            },
            Some(room),
            Some(crid),
        );
        if let Some(e) = ev {
            self.outbox.send(device, e).await;
        }
    }

    /// `db.result.schema`, rows in batches of 50, `result.truncated`, `db.result.done`.
    #[allow(clippy::too_many_arguments)]
    async fn send_result(
        &self,
        device: &str,
        room: &str,
        rid: &str,
        mut columns: Vec<DbColumn>,
        mut rows: Vec<Vec<DbCell>>,
        truncated: Option<Truncation>,
        affected: Option<u64>,
        elapsed: Duration,
        mask: &Mask,
        crid: &str,
    ) {
        let row_count = rows.len() as u64;
        mask.apply(&mut columns, &mut rows);
        if !columns.is_empty() {
            let e = event(
                &DbResultSchema {
                    v: wire::EVENT_VERSION,
                    room_id: room.to_owned(),
                    request_id: rid.to_owned(),
                    columns,
                    export: mask.export,
                },
                Some(room),
                Some(crid),
            );
            if let Some(e) = e {
                self.outbox.send(device, e).await;
            }
        }
        for (seq, batch) in rows.chunks(limits::DB_ROWS_PER_BATCH).enumerate() {
            let bytes = serde_json::to_vec(batch).map_or(0, |v| v.len() as u64);
            let e = event(
                &DbResultRows {
                    v: wire::EVENT_VERSION,
                    room_id: room.to_owned(),
                    request_id: rid.to_owned(),
                    rows: batch.to_vec(),
                    seq: seq as u64,
                },
                Some(room),
                Some(crid),
            );
            if let Some(e) = e {
                self.outbox
                    .send_stream(device, e, StreamKey::request(room, rid), seq as u64, bytes)
                    .await;
            }
        }
        if let Some(t) = truncated {
            let reason = match t {
                Truncation::Rows => "rows",
                Truncation::Bytes => "bytes",
            };
            self.send_truncated(device, room, rid, reason, crid).await;
        }
        let e = event(
            &DbResultDone {
                v: wire::EVENT_VERSION,
                room_id: room.to_owned(),
                request_id: rid.to_owned(),
                row_count,
                affected,
                elapsed_ms: elapsed.as_millis() as u64,
            },
            Some(room),
            Some(crid),
        );
        if let Some(e) = e {
            self.outbox.send(device, e).await;
        }
    }

    async fn send_my(
        &self,
        device: &str,
        room: &str,
        rid: &str,
        r: Result<DbResult, RemoteError>,
        mask: &Mask,
        crid: &str,
    ) -> RunEnd {
        let r = match r {
            Ok(r) => r,
            Err(e) => return db_failure(e),
        };
        let mut end = match r.status {
            DbStatus::Completed => RunEnd::of(Outcome::Completed, None),
            DbStatus::Cancelled => RunEnd::of(Outcome::Cancelled, None),
            DbStatus::TimedOut => RunEnd::failed("db.timeout", None),
            // `0`: refused by the adapter before anything was sent.
            DbStatus::Failed { code: 0 } => RunEnd::failed(RemoteError::DbUnsupported.code(), None),
            DbStatus::Failed { code } => db_failure(RemoteError::DbServer(code)),
            DbStatus::Unknown => RunEnd::of(Outcome::Unknown, None),
        };
        if end.outcome == Outcome::Completed {
            end.rows = Some(r.rows.len() as u64);
            end.affected = r.affected_rows;
            let columns = r
                .columns
                .iter()
                .map(|c| DbColumn {
                    name: c.name.clone(),
                    column_type: c.type_name.to_owned(),
                    masked: false,
                })
                .collect();
            let rows = r
                .rows
                .iter()
                .map(|row| row.iter().map(my_cell).collect())
                .collect();
            self.send_result(
                device,
                room,
                rid,
                columns,
                rows,
                r.truncated,
                r.affected_rows,
                r.elapsed,
                mask,
                crid,
            )
            .await;
        }
        end
    }

    /// Oracle results use the PostgreSQL cell shapes.
    async fn send_ora(
        &self,
        device: &str,
        room: &str,
        rid: &str,
        r: Result<OraResult, RemoteError>,
        mask: &Mask,
        crid: &str,
    ) -> RunEnd {
        let r = match r {
            Ok(r) => r,
            Err(e) => return db_failure(e),
        };
        let mut end = match r.status {
            OraStatus::Completed => RunEnd::of(Outcome::Completed, None),
            OraStatus::Cancelled => RunEnd::of(Outcome::Cancelled, None),
            OraStatus::TimedOut => RunEnd::failed("db.timeout", None),
            OraStatus::Failed { code } => db_failure(RemoteError::DbOracle(code)),
            OraStatus::Unknown => RunEnd::of(Outcome::Unknown, None),
        };
        if end.outcome == Outcome::Completed {
            end.rows = Some(r.rows.len() as u64);
            end.affected = r.affected_rows;
            let columns = r
                .columns
                .iter()
                .map(|c| DbColumn {
                    name: c.name.clone(),
                    column_type: c.type_name.clone(),
                    masked: false,
                })
                .collect();
            let rows = r
                .rows
                .iter()
                .map(|row| row.iter().map(pg_cell).collect())
                .collect();
            self.send_result(
                device,
                room,
                rid,
                columns,
                rows,
                r.truncated,
                r.affected_rows,
                r.elapsed,
                mask,
                crid,
            )
            .await;
        }
        end
    }

    async fn send_pg(
        &self,
        device: &str,
        room: &str,
        rid: &str,
        r: Result<PgResult, RemoteError>,
        mask: &Mask,
        crid: &str,
    ) -> RunEnd {
        let r = match r {
            Ok(r) => r,
            Err(e) => return db_failure(e),
        };
        let mut end = match r.status {
            PgStatus::Completed => RunEnd::of(Outcome::Completed, None),
            PgStatus::Cancelled => RunEnd::of(Outcome::Cancelled, None),
            PgStatus::TimedOut => RunEnd::failed("db.timeout", None),
            PgStatus::Failed { sqlstate } => db_failure(RemoteError::DbSqlState(sqlstate)),
            PgStatus::Unknown => RunEnd::of(Outcome::Unknown, None),
        };
        if end.outcome == Outcome::Completed {
            end.rows = Some(r.rows.len() as u64);
            end.affected = r.affected_rows;
            let columns = r
                .columns
                .iter()
                .map(|c| DbColumn {
                    name: c.name.clone(),
                    column_type: c.type_name.clone(),
                    masked: false,
                })
                .collect();
            let rows = r
                .rows
                .iter()
                .map(|row| row.iter().map(pg_cell).collect())
                .collect();
            self.send_result(
                device,
                room,
                rid,
                columns,
                rows,
                r.truncated,
                r.affected_rows,
                r.elapsed,
                mask,
                crid,
            )
            .await;
        }
        end
    }

    /// A plain DB query that did not complete: the phone gets an `error` with the safe code
    /// (and the database's error number, PROTOCOL §10.6), never silence.
    async fn plain_failed(&self, device: &str, end: &RunEnd, crid: &str) {
        if end.outcome == Outcome::Completed {
            return;
        }
        let code = end.error.unwrap_or("remote.failed");
        self.outbox
            .send(
                device,
                error_detail(code, end.detail.as_deref(), Some(crid)),
            )
            .await;
    }

    /// A plain query: SFTP or fixed metadata SQL. Not a direct command: no approval, no audit.
    async fn run_query(
        self: Arc<Self>,
        room: String,
        sid: String,
        device: String,
        action: PlainAction,
        crid: String,
    ) {
        let info = with_session!(self, &room, &sid, |st| {
            let s = &st.sessions[&room];
            let profile = st
                .rooms
                .get(&room)
                .and_then(|(r, _)| r.profile(&st.profiles).ok().cloned());
            (s.conn.clone(), s.cwd.clone(), profile)
        });
        let Some((Some(conn), cwd, Some(profile))) = info else {
            self.outbox
                .send(&device, error(RoomError::Closed.code(), Some(&crid)))
                .await;
            return;
        };
        let rid = new_id("q-").unwrap_or_default();
        let mask = match &action {
            PlainAction::Db(q) => Mask::plain(&profile, q),
            PlainAction::Ssh(_) => Mask::default(),
        };
        let r: Result<(), &'static str> = match (action, &*conn) {
            (PlainAction::Ssh(q), Conn::Ssh(_)) => {
                self.clone()
                    .ssh_query(
                        room.clone(),
                        sid.clone(),
                        device.clone(),
                        rid.clone(),
                        q,
                        conn.clone(),
                        cwd,
                        profile.registered_logs().to_vec(),
                        crid.clone(),
                    )
                    .await
            }
            (PlainAction::Db(q), Conn::My { db, .. }) => {
                let g = db.lock().await;
                match g.as_ref() {
                    None => Err(RoomError::Closed.code()),
                    Some(d) => {
                        let st = match db_plain(&profile, &q, boxed::my_tables(d).await) {
                            Ok(st) => st,
                            Err(e) => {
                                drop(g);
                                self.outbox.send(&device, error(e, Some(&crid))).await;
                                return;
                            }
                        };
                        let r = boxed::my_exec(d, DbRequest::Plain(&st)).await;
                        drop(g);
                        let end = self.send_my(&device, &room, &rid, r, &mask, &crid).await;
                        self.plain_failed(&device, &end, &crid).await;
                        Ok(())
                    }
                }
            }
            (PlainAction::Db(q), Conn::Pg { db, .. }) => {
                let g = db.lock().await;
                match g.as_ref() {
                    None => Err(RoomError::Closed.code()),
                    Some(d) => {
                        let tables = match q {
                            DbQuery::ListTables => Ok(Vec::new()),
                            _ => d.list_tables().await,
                        };
                        match db_plain(&profile, &q, tables) {
                            Ok(st) => {
                                let r = d.execute(DbRequest::Plain(&st)).await;
                                drop(g);
                                let end = self.send_pg(&device, &room, &rid, r, &mask, &crid).await;
                                self.plain_failed(&device, &end, &crid).await;
                                Ok(())
                            }
                            Err(e) => Err(e),
                        }
                    }
                }
            }
            (PlainAction::Db(q), Conn::Ora { db, .. }) => {
                let g = db.lock().await;
                match g.as_ref() {
                    None => Err(RoomError::Closed.code()),
                    Some(d) => {
                        let tables = match q {
                            DbQuery::ListTables => Ok(Vec::new()),
                            _ => d.list_tables().await,
                        };
                        match db_plain(&profile, &q, tables) {
                            Ok(st) => {
                                let r = d.execute(DbRequest::Plain(&st)).await;
                                drop(g);
                                let end =
                                    self.send_ora(&device, &room, &rid, r, &mask, &crid).await;
                                self.plain_failed(&device, &end, &crid).await;
                                Ok(())
                            }
                            Err(e) => Err(e),
                        }
                    }
                }
            }
            _ => Err(RoomError::Invalid.code()),
        };
        if let Err(code) = r {
            self.outbox.send(&device, error(code, Some(&crid))).await;
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::manual_async_fn)]
    fn ssh_query(
        self: Arc<Self>,
        room: String,
        sid: String,
        device: String,
        rid: String,
        q: SshQuery,
        conn: Arc<Conn>,
        cwd: Option<String>,
        logs: Vec<String>,
        crid: String,
    ) -> impl Future<Output = Result<(), &'static str>> + Send {
        async move {
            let Conn::Ssh(m) = &*conn else {
                return Err(RoomError::Invalid.code());
            };
            let (room, sid, device, rid, crid) = (
                room.as_str(),
                sid.as_str(),
                device.as_str(),
                rid.as_str(),
                crid.as_str(),
            );
            let closed = RoomError::Closed.code();
            let unknown_cwd = "remote.failed";
            match q {
                SshQuery::ChangeDir { path } => {
                    self.clone()
                        .change_dir(
                            room.to_owned(),
                            sid.to_owned(),
                            device.to_owned(),
                            conn.clone(),
                            CdTarget::Path(path),
                        )
                        .await
                }
                SshQuery::Parent => {
                    self.clone()
                        .change_dir(
                            room.to_owned(),
                            sid.to_owned(),
                            device.to_owned(),
                            conn.clone(),
                            CdTarget::Path("..".into()),
                        )
                        .await
                }
                SshQuery::Pwd => {
                    let r = {
                        let mut g = m.lock().await;
                        match g.as_mut() {
                            None => return Err(closed),
                            Some(ss) => ss.refresh_cwd().await,
                        }
                    };
                    let path = r.map_err(|e| e.code())?;
                    with_session!(self, room, sid, |st| {
                        if let Some(s) = st.sessions.get_mut(room) {
                            s.cwd = Some(path.clone());
                        }
                    });
                    self.send_cwd(device, room, Some(path)).await;
                    Ok(())
                }
                SshQuery::ListDir { path } => {
                    let cwd = cwd.ok_or(unknown_cwd)?;
                    let abs = query::normalize_path(&cwd, &path).map_err(RoomError::code)?;
                    let listing = {
                        let g = m.lock().await;
                        let ss = g.as_ref().ok_or(closed)?;
                        let sftp = ss.sftp().await.map_err(|e| e.code())?;
                        sftp.list_dir(&abs, limits::SFTP_MAX_LIST_ENTRIES)
                            .await
                            .map_err(|e| e.code())?
                    };
                    let entries = listing
                        .entries
                        .into_iter()
                        .map(|e| SftpEntry {
                            name: clean_line(&e.name),
                            kind: e.kind.as_str(),
                            size: e.size,
                            mtime: e.mtime,
                        })
                        .collect();
                    let ev = event(
                        &SftpList {
                            v: wire::EVENT_VERSION,
                            room_id: room.to_owned(),
                            path: listing.path,
                            entries,
                            truncated: listing.truncated,
                        },
                        Some(room),
                        Some(crid),
                    );
                    if let Some(e) = ev {
                        self.outbox.send(device, e).await;
                    }
                    Ok(())
                }
                SshQuery::TailLog { file, lines } => {
                    let cwd = cwd.unwrap_or_else(|| "/".to_owned());
                    let path =
                        query::registered_log(&cwd, &file, &logs).map_err(RoomError::code)?;
                    let tail = {
                        let g = m.lock().await;
                        let ss = g.as_ref().ok_or(closed)?;
                        let sftp = ss.sftp().await.map_err(|e| e.code())?;
                        sftp.tail_log(path, lines as usize, limits::TAIL_MAX_BYTES)
                            .await
                            .map_err(|e| e.code())?
                    };
                    let lines: Vec<LogLine> = tail
                        .lines
                        .iter()
                        .map(|l| LogLine::whole(clean_line(l)))
                        .collect();
                    // The tail's subscription is its query: one card, always answered.
                    let mut seq = 0u64;
                    self.send_lines(device, room, rid, rid, crid, lines, &mut seq, true, None)
                        .await;
                    if tail.truncated {
                        self.send_truncated(device, room, rid, "bytes", crid).await;
                    }
                    Ok(())
                }
                SshQuery::FollowLog { file } => {
                    let cwd = cwd.unwrap_or_else(|| "/".to_owned());
                    // Only a log the PC registered for this profile; nothing is opened (and
                    // nothing reaches the server) for any other path.
                    let path = query::registered_log(&cwd, &file, &logs)
                        .map_err(RoomError::code)?
                        .to_owned();
                    // One follow per session, refused before a channel is opened.
                    match with_session!(self, room, sid, |st| st.sessions[room].follow.is_some()) {
                        None => return Err(closed),
                        Some(true) => return Err(RoomError::Busy.code()),
                        Some(false) => {}
                    }
                    let io = {
                        let g = m.lock().await;
                        let ss = g.as_ref().ok_or(closed)?;
                        let sftp = ss.sftp().await.map_err(|e| e.code())?;
                        sftp.follow_log(&path).await.map_err(|e| e.code())?
                    };
                    self.clone()
                        .start_follow(
                            room.to_owned(),
                            sid.to_owned(),
                            device.to_owned(),
                            rid.to_owned(),
                            crid.to_owned(),
                            Box::new(io),
                        )
                        .await
                }
                SshQuery::StopLog => {
                    // Same as `log.stop` (this is the owner: `input` checked it). Answered
                    // either way, naming the follow it stopped, if any.
                    let stopped = with_session!(self, room, sid, |st| st
                        .sessions
                        .get_mut(room)
                        .and_then(|s| stop_follow(s, None)))
                    .ok_or(closed)?;
                    self.send_log_state(
                        device,
                        room,
                        rid,
                        stopped,
                        log_state::STOPPED,
                        Some(log_state::REASON_USER),
                        crid,
                    )
                    .await;
                    Ok(())
                }
            }
        }
    }

    /// Register the session's follow and spawn its task. `io` is a registered log opened by
    /// the caller. Refused if the session is gone, not connected, not `device`'s, or already
    /// follows a log (`room.busy`). The task sends `log.state{following}` first.
    #[allow(clippy::too_many_arguments)]
    async fn start_follow(
        self: Arc<Self>,
        room: String,
        sid: String,
        device: String,
        rid: String,
        crid: String,
        io: Box<dyn FollowIo>,
    ) -> Result<(), &'static str> {
        let follower = tokio::time::timeout(FOLLOW_POLL_DEADLINE, LogFollower::start(io))
            .await
            .map_err(|_| RemoteError::Unreachable.code())?
            .map_err(|e| e.code())?;
        let sub = new_id("logf-").ok_or(RoomError::Internal.code())?;
        type Registered = (
            CancellationToken,
            Arc<OnceLock<&'static str>>,
            Arc<OnceLock<EndReason>>,
        );
        let reg = with_session!(self, &room, &sid, |st| -> Result<Registered, RoomError> {
            let s = st.sessions.get_mut(&room).ok_or(RoomError::Closed)?;
            if s.owner != device {
                return Err(RoomError::PermDenied);
            }
            if s.life.state() != SessionState::Connected {
                return Err(RoomError::Closed);
            }
            if s.follow.is_some() {
                return Err(RoomError::Busy);
            }
            let stop = s.stop.child_token();
            let reason = Arc::new(OnceLock::new());
            // An older follow's end is no longer the session's news (and an older task that
            // ends late can't record itself over this one: see `follow_task`).
            s.last_follow = None;
            s.follow = Some(Follow {
                id: sub.clone(),
                request_id: rid.clone(),
                stop: stop.clone(),
                reason: reason.clone(),
            });
            Ok((stop, reason, s.end.clone()))
        });
        let (stop, reason, end) = match reg {
            None => return Err(RoomError::Closed.code()),
            Some(Err(e)) => return Err(e.code()),
            Some(Ok(v)) => v,
        };
        tokio::spawn(self.follow_task(
            FollowRun {
                room,
                sid,
                device,
                sub,
                rid,
                crid,
                stop,
                reason,
                end,
            },
            follower,
        ));
        Ok(())
    }

    /// One follow: poll every second for at most 30 minutes; stop on `log.stop`, on anything
    /// that ends the session (its token is the parent), when the session is no longer
    /// connected, or on a read error. Paused while the owner is detached (nothing could reach
    /// it; on reattach the backlog cap reports what was skipped). Log growth is not user
    /// activity: it never moves the session's idle or absolute deadline.
    async fn follow_task(self: Arc<Self>, r: FollowRun, mut f: LogFollower) {
        let (device, room, sub, rid, crid) = (
            r.device.as_str(),
            r.room.as_str(),
            r.sub.as_str(),
            r.rid.as_str(),
            r.crid.as_str(),
        );
        self.send_log_state(
            device,
            room,
            rid,
            Some(sub.to_owned()),
            log_state::FOLLOWING,
            None,
            crid,
        )
        .await;
        let deadline = tokio::time::Instant::now() + MAX_FOLLOW;
        let mut tick =
            tokio::time::interval_at(tokio::time::Instant::now() + POLL_INTERVAL, POLL_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut seq = 0u64;
        let why: &'static str = loop {
            tokio::select! {
                biased;
                _ = r.stop.cancelled() => break r.stopped(None),
                _ = tokio::time::sleep_until(deadline) => break log_state::REASON_MAX_DURATION,
                _ = tick.tick() => {}
            }
            let state = with_session!(self, room, &r.sid, |st| {
                let s = st.sessions.get_mut(room)?;
                if s.follow.as_ref().map(|x| x.id.as_str()) != Some(sub) {
                    return None;
                }
                let owner = s.owner.clone();
                let _ = s.life.observe(&owner, SessionEvent::LogGrowth);
                Some((s.life.state(), s.life.end_reason()))
            })
            .flatten();
            match state {
                Some((SessionState::Connected, _)) => {}
                Some((SessionState::Detached, _)) => continue,
                Some((_, ended)) => break r.stopped(ended),
                None => break r.stopped(None),
            }
            let items = tokio::select! {
                biased;
                _ = r.stop.cancelled() => break r.stopped(None),
                res = tokio::time::timeout(FOLLOW_POLL_DEADLINE, f.poll()) => res,
            };
            let Ok(Ok(items)) = items else {
                break log_state::REASON_FAILED;
            };
            if let Some(why) = self.deliver(&r, items, &mut seq).await {
                break why;
            }
        };
        // Off the session, unless another follow already took its place; remembered as the
        // session's last follow (`room.state.follow`) unless a newer one ran.
        with_session!(self, room, &r.sid, |st| {
            if let Some(s) = st.sessions.get_mut(room) {
                if s.follow.as_ref().is_some_and(|x| x.id == sub) {
                    s.follow = None;
                }
                // Another one recorded: it started after this one (a start clears the record).
                let newer = s
                    .last_follow
                    .as_ref()
                    .is_some_and(|l| l.subscription_id != sub);
                if s.follow.is_none() && !newer {
                    s.last_follow = Some(ended_follow(sub, rid, why));
                }
            }
        });
        r.stop.cancel();
        // Closes the SFTP channel.
        drop(f);
        self.send_log_state(
            device,
            room,
            rid,
            Some(sub.to_owned()),
            log_state::STOPPED,
            Some(why),
            crid,
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_log_state(
        &self,
        device: &str,
        room: &str,
        rid: &str,
        sub: Option<String>,
        state: &'static str,
        reason: Option<&'static str>,
        crid: &str,
    ) {
        let ev = event(
            &LogState {
                v: wire::EVENT_VERSION,
                room_id: room.to_owned(),
                request_id: rid.to_owned(),
                subscription_id: sub,
                state,
                reason,
            },
            Some(room),
            Some(crid),
        );
        if let Some(e) = ev {
            self.outbox.send(device, e).await;
        }
    }

    /// Send one poll's items in order. `Some(reason)`: the follow ends here (stopped meanwhile:
    /// nothing more is sent, or the poll itself ended it after its lines).
    async fn deliver(
        &self,
        r: &FollowRun,
        items: Vec<FollowItem>,
        seq: &mut u64,
    ) -> Option<&'static str> {
        let (device, room, sub, rid, crid) = (
            r.device.as_str(),
            r.room.as_str(),
            r.sub.as_str(),
            r.rid.as_str(),
            r.crid.as_str(),
        );
        for item in items {
            let sent = match item {
                FollowItem::Lines(l) => {
                    let lines = l
                        .into_iter()
                        .map(|x| LogLine {
                            text: clean_line(&x.text),
                            ..x
                        })
                        .collect();
                    self.send_lines(
                        device,
                        room,
                        sub,
                        rid,
                        crid,
                        lines,
                        seq,
                        false,
                        Some(&r.stop),
                    )
                    .await
                }
                FollowItem::Skipped { bytes } => {
                    // Skipped at the source (rate cap): a gap of its own seq, through the gap
                    // path (kept until a queue takes it, never dropped like a state event).
                    let g = Gap {
                        key: StreamKey::subscription(room, sub),
                        from: *seq,
                        to: *seq,
                        bytes,
                    };
                    *seq += 1;
                    unless_stopped(&r.stop, || self.outbox.send_gap(device, g)).await
                }
                FollowItem::Truncated | FollowItem::Rotated => {
                    let state = if item == FollowItem::Truncated {
                        log_state::TRUNCATED
                    } else {
                        log_state::ROTATED
                    };
                    unless_stopped(&r.stop, || {
                        self.send_log_state(
                            device,
                            room,
                            rid,
                            Some(sub.to_owned()),
                            state,
                            None,
                            crid,
                        )
                    })
                    .await
                }
                FollowItem::End(FollowEnd::Failed) => return Some(log_state::REASON_FAILED),
                FollowItem::End(FollowEnd::TooManyRotations) => {
                    return Some(log_state::REASON_ROTATIONS);
                }
            };
            if !sent {
                return Some(r.stopped(None));
            }
        }
        None
    }

    /// `log.batch` events of one subscription: at most 200 lines and 64 KiB each, one line at
    /// most [`MAX_LOG_LINE_BYTES`] (a longer one is cut: marked, and its lost bytes counted).
    /// With `always`, no line still sends one empty batch (a tail always answers its query).
    /// With `stop` (a follow), nothing is sent once it is cancelled. `false`: stopped.
    #[allow(clippy::too_many_arguments)]
    async fn send_lines(
        &self,
        device: &str,
        room: &str,
        sub: &str,
        rid: &str,
        crid: &str,
        lines: Vec<LogLine>,
        seq: &mut u64,
        always: bool,
        stop: Option<&CancellationToken>,
    ) -> bool {
        let mut b = Batch::default();
        for mut l in lines {
            let before = l.text.len();
            cap_line(&mut l.text, MAX_LOG_LINE_BYTES);
            let lost = (before - l.text.len()) as u64;
            if !b.lines.is_empty()
                && (b.lines.len() >= limits::MAX_LOG_BATCH_LINES
                    || b.bytes + l.text.len() > limits::MAX_LOG_BATCH_BYTES)
            {
                let full = std::mem::take(&mut b);
                if !self
                    .send_log(device, room, sub, rid, full, *seq, crid, stop)
                    .await
                {
                    return false;
                }
                *seq += 1;
            }
            let i = b.lines.len() as u32;
            if l.cut || lost > 0 {
                b.cut.push(i);
            }
            if l.cont {
                b.cont.push(i);
            }
            b.cut_bytes += lost;
            b.bytes += l.text.len();
            b.lines.push(l.text);
        }
        if !b.lines.is_empty() || always {
            if !self
                .send_log(device, room, sub, rid, b, *seq, crid, stop)
                .await
            {
                return false;
            }
            *seq += 1;
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_log(
        &self,
        device: &str,
        room: &str,
        sub: &str,
        rid: &str,
        b: Batch,
        seq: u64,
        crid: &str,
        stop: Option<&CancellationToken>,
    ) -> bool {
        let bytes = b.bytes as u64;
        let ev = event(
            &LogBatch {
                v: wire::EVENT_VERSION,
                room_id: room.to_owned(),
                subscription_id: sub.to_owned(),
                request_id: rid.to_owned(),
                lines: b.lines,
                seq,
                cut: b.cut,
                cont: b.cont,
                cut_bytes: b.cut_bytes,
            },
            Some(room),
            Some(crid),
        );
        let Some(e) = ev else { return true };
        let key = StreamKey::subscription(room, sub);
        match stop {
            Some(stop) => {
                unless_stopped(stop, || self.outbox.send_stream(device, e, key, seq, bytes)).await
            }
            None => {
                self.outbox.send_stream(device, e, key, seq, bytes).await;
                true
            }
        }
    }
}

/// One `log.batch` being built.
#[derive(Default)]
struct Batch {
    lines: Vec<String>,
    cut: Vec<u32>,
    cont: Vec<u32>,
    cut_bytes: u64,
    /// Bytes of `lines`.
    bytes: usize,
}

/// Run the send that `send` makes unless the follow is (or gets) stopped: a stopped follow
/// sends nothing more. `false`: stopped (a send in progress is dropped; the outbox's sends are
/// cancel-safe for recorded gaps).
async fn unless_stopped<F: Future<Output = ()>>(
    stop: &CancellationToken,
    send: impl FnOnce() -> F,
) -> bool {
    if stop.is_cancelled() {
        return false;
    }
    tokio::select! {
        biased;
        _ = stop.cancelled() => false,
        _ = send() => true,
    }
}

/// What a follow's task knows about itself (owned: the task is spawned).
struct FollowRun {
    room: String,
    sid: String,
    device: String,
    sub: String,
    rid: String,
    crid: String,
    stop: CancellationToken,
    /// `log.stop`'s reason, set before `stop` is cancelled.
    reason: Arc<OnceLock<&'static str>>,
    /// The session's end reason, set when it is stopped.
    end: Arc<OnceLock<EndReason>>,
}

impl FollowRun {
    /// Why it stopped from outside: `log.stop`, else the session's end (`seen`: a session that
    /// closed itself and is not stopped yet), else `failed`.
    fn stopped(&self, seen: Option<EndReason>) -> &'static str {
        self.reason
            .get()
            .copied()
            .or_else(|| self.end.get().or(seen.as_ref()).map(|e| e.as_str()))
            .unwrap_or(log_state::REASON_FAILED)
    }
}

/// A whole follow poll (stat, stat, reads; each SFTP request also has its own 15 s limit).
const FOLLOW_POLL_DEADLINE: Duration = Duration::from_secs(30);
/// One log line as sent (a `log.batch` holds at most 64 KiB); longer ones are cut.
const MAX_LOG_LINE_BYTES: usize = 16 * 1024;

/// Cut `s` to at most `max` bytes, on a character boundary.
fn cap_line(s: &mut String, max: usize) {
    if s.len() > max {
        let mut end = max;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
}

// ---------------------------------------------------------------- helpers under the mutex

/// The room ACL of `device`, before anything else about the room.
fn require(
    st: &RoomsState,
    room: &str,
    device: &str,
    perm: RoomPermission,
) -> Result<(), RoomError> {
    // Unknown room and no right look the same.
    let (_, acl) = st.rooms.get(room).ok_or(RoomError::PermDenied)?;
    acl.require(device, perm)
}

/// `room.state` from verified sources only: the PC-registered profile's target (server and
/// account) and the session's Bridge-verified cwd.
fn room_state(st: &RoomsState, room_id: &str) -> Option<RoomState> {
    let (room, _) = st.rooms.get(room_id)?;
    let profile = room.profile(&st.profiles).ok();
    let session = st.sessions.get(room_id);
    Some(RoomState {
        v: wire::EVENT_VERSION,
        room_id: room_id.to_owned(),
        kind: room.kind().as_str(),
        name: room.name().to_owned(),
        env_label: profile.map_or("", |p| p.env_label().as_str()),
        profile_id: room.profile_id().to_owned(),
        target: profile.map(|p| p.target().display()).unwrap_or_default(),
        read_only: profile
            .filter(|p| p.kind() == RoomKind::Db)
            .map(|p| p.read_only()),
        state: session.map_or("none", |s| s.life.state().as_str()),
        remaining_ms: session
            .and_then(|s| s.life.remaining())
            .map(|d| d.as_millis() as u64),
        cwd: session.and_then(|s| s.cwd.clone()),
        follow: session.and_then(|s| match &s.follow {
            Some(f) => Some(RoomFollow {
                subscription_id: f.id.clone(),
                request_id: f.request_id.clone(),
                state: log_state::FOLLOWING,
                reason: None,
            }),
            None => s.last_follow.clone(),
        }),
    })
}

/// L8/L7: how one DB result is masked before it leaves the Bridge
/// (`bridge_rooms::sensitive`). Values never reach the phone (or any log) unmasked unless
/// `export` is set, which only an approved `db.export` command does.
#[derive(Debug, Clone, Default)]
struct Mask {
    /// The profile's sensitive column patterns. Empty: nothing is masked.
    patterns: Vec<String>,
    /// The `@c` statement: a pattern it mentions masks every column.
    statement: Option<String>,
    /// An approved export: nothing masked, and the result says so.
    export: bool,
}

impl Mask {
    /// A direct command (`statement`) of a room on `profile`.
    fn command(profile: &ConnectionProfile, statement: &str, export: bool) -> Self {
        Self {
            patterns: profile.sensitive_columns().to_vec(),
            statement: Some(statement.to_owned()),
            export,
        }
    }

    /// A plain query: rows by their labels only; table lists and column descriptions hold no
    /// values and are never masked.
    fn plain(profile: &ConnectionProfile, q: &DbQuery) -> Self {
        match q {
            DbQuery::FirstRows { .. } => Self {
                patterns: profile.sensitive_columns().to_vec(),
                ..Self::default()
            },
            DbQuery::ListTables | DbQuery::DescribeTable { .. } => Self::default(),
        }
    }

    fn apply(&self, columns: &mut [DbColumn], rows: &mut [Vec<DbCell>]) {
        if self.export || self.patterns.is_empty() {
            return;
        }
        let labels: Vec<&str> = columns.iter().map(|c| c.name.as_str()).collect();
        let plan =
            bridge_rooms::sensitive::mask_plan(&self.patterns, &labels, self.statement.as_deref());
        wire::mask_result(columns, rows, &plan);
    }
}

/// The binding of a challenge, rebuilt from the live room, session and profile. `text` is the
/// command (empty for connect). `request` is the command's request id; `connect_request` the
/// connect challenge's.
fn binding(
    st: &RoomsState,
    room_id: &str,
    text: &str,
    request: Option<&str>,
    connect_request: Option<&str>,
    export: bool,
) -> Result<ChallengeBinding, RoomError> {
    let (room, _) = st.rooms.get(room_id).ok_or(RoomError::NotFound)?;
    let profile = room.profile(&st.profiles)?;
    let s = st.sessions.get(room_id).ok_or(RoomError::Closed)?;
    let db = room.kind() == RoomKind::Db;
    let (kind, request_id, cwd, key_id) = match request {
        Some(r) => (
            match (db, export) {
                (true, true) => ChallengeKind::DbExport,
                (true, false) => ChallengeKind::DbQuery,
                // Only a DB room exports (`input` refuses it before).
                (false, true) => return Err(RoomError::Invalid),
                (false, false) => ChallengeKind::SshExec,
            },
            r.to_owned(),
            if db {
                String::new()
            } else {
                s.cwd.clone().unwrap_or_default()
            },
            None,
        ),
        None => {
            let key = match profile.target() {
                RoomTarget::Db {
                    tunnel: Some(t), ..
                } => t.key_id.clone(),
                RoomTarget::Db { .. } => None,
                RoomTarget::Ssh(_) => profile.key_id().map(str::to_owned),
            };
            (
                if db {
                    ChallengeKind::DbConnect
                } else {
                    ChallengeKind::SshConnect
                },
                connect_request.ok_or(RoomError::Internal)?.to_owned(),
                String::new(),
                key,
            )
        }
    };
    Ok(ChallengeBinding {
        bridge_id: st.bridge_id.clone(),
        device_id: s.owner.clone(),
        request_id,
        kind,
        room_id: room_id.to_owned(),
        session_id: s.session_id().to_owned(),
        generation: s.life.generation(),
        target: profile.target().display(),
        profile_id: profile.id().to_owned(),
        profile_digest: profile.digest(),
        cwd,
        // The registered key's public fingerprint (L3). A key id that names no loaded key gets
        // no challenge: the connection would fail anyway.
        key_fingerprint: match &key_id {
            Some(id) => Some(
                st.records
                    .ssh_keys
                    .get(id)
                    .map(|k| k.fingerprint.clone())
                    .ok_or(RoomError::ProfileNotFound)?,
            ),
            None => None,
        },
        key_id,
        host_key: s.host_key.clone(),
        text_digest: sha256(text.as_bytes()),
    })
}

/// Everything the connect task needs, from the PC-registered profile only.
fn connect_plan(st: &RoomsState, room_id: &str, crid: &str) -> Result<ConnectPlan, RoomError> {
    let (room, _) = st.rooms.get(room_id).ok_or(RoomError::NotFound)?;
    let profile = room.profile(&st.profiles)?;
    let key_of = |key_id: Option<&str>| -> Result<Option<EncryptedKey>, RoomError> {
        match key_id {
            None => Ok(None),
            Some(id) => {
                let k = st
                    .records
                    .ssh_keys
                    .get(id)
                    .ok_or(RoomError::ProfileNotFound)?;
                EncryptedKey::from_openssh(id, &k.blob)
                    .map(Some)
                    .map_err(|_| RoomError::ProfileNotFound)
            }
        }
    };
    let ssh_auth = |method: AuthMethod, key: Option<&str>| match method {
        // The server's prompts go to the phone round by round (`Live::kbd_answers`).
        AuthMethod::KeyboardInteractive => Ok((AuthMethod::KeyboardInteractive, None)),
        AuthMethod::Key => Ok((AuthMethod::Key, key_of(key)?)),
        AuthMethod::Password => Ok((AuthMethod::Password, None)),
    };
    let ssh_target = |()| {
        SshTarget::from_registry(&st.profiles, profile.id())
            .map_err(|e| e.room_error().unwrap_or(RoomError::ProfileNotFound))
    };
    let (ssh, db) = match profile.target() {
        RoomTarget::Ssh(_) => {
            let (m, k) = ssh_auth(profile.auth_method(), profile.key_id())?;
            (Some((ssh_target(())?, m, k)), None)
        }
        RoomTarget::Db { tunnel, .. } => {
            let db = match profile.db_dialect() {
                Some(DbDialect::MySql | DbDialect::MariaDb) => DbPlan::My(
                    DbTarget::from_registry(&st.profiles, profile.id())
                        .map_err(|e| e.room_error().unwrap_or(RoomError::ProfileNotFound))?,
                ),
                Some(DbDialect::Postgres) => DbPlan::Pg(
                    PgTarget::from_registry(&st.profiles, profile.id())
                        .map_err(|e| e.room_error().unwrap_or(RoomError::ProfileNotFound))?,
                ),
                Some(DbDialect::Oracle) => DbPlan::Ora(
                    OraTarget::from_registry(&st.profiles, profile.id())
                        .map_err(|e| e.room_error().unwrap_or(RoomError::ProfileNotFound))?,
                ),
                None => return Err(RoomError::NotImplemented),
            };
            let ssh = match tunnel {
                Some(t) => {
                    let (m, k) = ssh_auth(t.auth_method, t.key_id.as_deref())?;
                    Some((ssh_target(())?, m, k))
                }
                None => None,
            };
            (ssh, Some(db))
        }
    };
    Ok(ConnectPlan {
        ssh,
        db,
        crid: crid.to_owned(),
    })
}

/// The fixed statement of a DB plain query (table names only from metadata).
fn db_plain(
    profile: &bridge_rooms::profile::ConnectionProfile,
    q: &DbQuery,
    tables: Result<Vec<String>, RemoteError>,
) -> Result<query::DbStatement, &'static str> {
    let dialect = profile
        .db_dialect()
        .ok_or(RoomError::NotImplemented.code())?;
    let RoomTarget::Db { database, .. } = profile.target() else {
        return Err(RoomError::Invalid.code());
    };
    let tables = match q {
        DbQuery::ListTables => Vec::new(),
        _ => tables.map_err(|e| e.code())?,
    };
    query::db_statement_for(dialect, q, database, &tables).map_err(RoomError::code)
}

fn my_cell(c: &Cell) -> DbCell {
    let (t, v, len, trunc) = match c {
        Cell::Null => ("null", None, None, None),
        Cell::Int(s) => ("int", Some(s.clone()), None, None),
        Cell::Dec(s) => ("dec", Some(s.clone()), None, None),
        Cell::Dt(s) => ("dt", Some(clean_line(s)), None, None),
        Cell::Str { v, len, trunc } => {
            ("str", Some(clean_line(v)), Some(*len as u64), Some(*trunc))
        }
        Cell::Json { v, len, trunc } => {
            ("json", Some(clean_line(v)), Some(*len as u64), Some(*trunc))
        }
        Cell::Bytes { len, .. } => ("bytes", None, Some(*len as u64), None),
    };
    DbCell { t, v, len, trunc }
}

fn pg_cell(c: &PgCell) -> DbCell {
    let (t, v, len, trunc) = match c {
        PgCell::Null => ("null", None, None, None),
        PgCell::Bool(b) => ("bool", Some(b.to_string()), None, None),
        PgCell::Int(s) => ("int", Some(s.clone()), None, None),
        PgCell::Dec(s) => ("dec", Some(s.clone()), None, None),
        PgCell::Dt(s) => ("dt", Some(clean_line(s)), None, None),
        PgCell::Str { v, len, trunc } => {
            ("str", Some(clean_line(v)), Some(*len as u64), Some(*trunc))
        }
        PgCell::Json { v, len, trunc } => {
            ("json", Some(clean_line(v)), Some(*len as u64), Some(*trunc))
        }
        PgCell::Bytes { len } => ("bytes", None, Some(*len as u64), None),
        PgCell::Other { type_name, len } => (
            "other",
            Some(clean_line(type_name)),
            Some(*len as u64),
            None,
        ),
    };
    DbCell { t, v, len, trunc }
}

// ---------------------------------------------------------------- output sanitizing

/// Characters never sent to the phone: C0/C1 controls (except `\n`, `\t`), DEL, and every
/// invisible or direction-changing character: all Unicode `Cf` (format) characters (bidi
/// marks, embeddings, overrides and isolates, zero-width space and joiners, word joiner and
/// invisible operators, BOM, soft hyphen, interlinear annotation, tag characters...), the
/// combining grapheme joiner and the line/paragraph separators. The same list as the store's
/// rule for written text (`bridge_storage::rooms`). Remote text holding one could look like
/// something else on the phone.
fn keep(c: char) -> bool {
    if c == '\n' || c == '\t' {
        return true;
    }
    !c.is_control()
        && !matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{0600}'..='\u{0605}'
                | '\u{061C}'
                | '\u{06DD}'
                | '\u{070F}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08E2}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{110BD}'
                | '\u{110CD}'
                | '\u{13430}'..='\u{1343F}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0001}'
                | '\u{E0020}'..='\u{E007F}'
        )
}

/// Remote text that is not a stream (names, cells, log lines): no escapes, no controls.
fn clean_line(s: &str) -> String {
    let mut c = Clean::default();
    c.feed(s.as_bytes())
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum EscState {
    #[default]
    None,
    Esc,
    Csi,
    /// OSC and string controls (DCS, SOS, PM, APC): until BEL or ESC `\`.
    Str,
    StrEsc,
}

/// Turns remote bytes into display text across chunk boundaries: UTF-8 sequences split
/// between chunks are kept for the next one, and ANSI escape sequences (CSI, OSC 52/8, DCS...)
/// are removed whole, so nothing reaches the phone that a terminal would act on.
#[derive(Default)]
struct Clean {
    carry: Vec<u8>,
    esc: EscState,
}

impl Clean {
    fn feed(&mut self, data: &[u8]) -> String {
        self.carry.extend_from_slice(data);
        let bytes = std::mem::take(&mut self.carry);
        let text = match std::str::from_utf8(&bytes) {
            Ok(s) => s.to_owned(),
            Err(e) if e.error_len().is_none() => {
                let (ok, rest) = bytes.split_at(e.valid_up_to());
                self.carry = rest.to_vec();
                String::from_utf8_lossy(ok).into_owned()
            }
            Err(_) => String::from_utf8_lossy(&bytes).into_owned(),
        };
        let mut out = String::with_capacity(text.len());
        for c in text.chars() {
            self.esc = match (self.esc, c) {
                (EscState::None, '\u{1b}') => EscState::Esc,
                (EscState::None, '\u{9b}') => EscState::Csi,
                (EscState::None, '\u{9d}' | '\u{90}' | '\u{98}' | '\u{9e}' | '\u{9f}') => {
                    EscState::Str
                }
                (EscState::None, c) => {
                    if keep(c) {
                        out.push(c);
                    }
                    EscState::None
                }
                (EscState::Esc, '[') => EscState::Csi,
                (EscState::Esc, ']' | 'P' | 'X' | '^' | '_') => EscState::Str,
                (EscState::Esc, _) => EscState::None,
                (EscState::Csi, c) if ('\u{40}'..='\u{7e}').contains(&c) => EscState::None,
                (EscState::Csi, _) => EscState::Csi,
                (EscState::Str, '\u{7}' | '\u{9c}') => EscState::None,
                (EscState::Str, '\u{1b}') => EscState::StrEsc,
                (EscState::Str, _) => EscState::Str,
                (EscState::StrEsc, '\\') => EscState::None,
                (EscState::StrEsc, _) => EscState::Str,
            };
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// L2: the server's keyboard-interactive question is shown as one clean, bounded line.
    #[test]
    fn kbd_prompts_are_one_clean_bounded_line() {
        assert_eq!(
            kbd_prompt_text("Verification code: ", "kbd-1-1"),
            "Verification code:"
        );
        assert_eq!(
            kbd_prompt_text("\x1b[31mOTP\x1b[0m\r\n\tfor\x07 you", "kbd-1-1"),
            "OTP  for you"
        );
        assert_eq!(kbd_prompt_text(" \x1b]0;x\x07 ", "kbd-2-3"), "kbd-2-3");
        let long = "가".repeat(200);
        let t = kbd_prompt_text(&long, "kbd-1-1");
        assert!(t.len() <= MAX_KBD_PROMPT_TEXT && t.chars().all(|c| c == '가'));
        assert_eq!(KBD_FIELDS[3][3], "kbd-4-4");
    }

    /// L11: the result audit carries numbers and fixed codes only.
    #[test]
    fn the_result_audit_is_numbers_and_codes() {
        let mut end = RunEnd::of(Outcome::Completed, Some(0));
        end.rows = Some(3);
        assert_eq!(end.audit_detail(), "outcome=completed exit=0 rows=3");
        let end = db_failure(RemoteError::DbOracle(942));
        assert_eq!(
            end.audit_detail(),
            "outcome=failed error=db.error detail=ora:942"
        );
    }

    #[test]
    fn escapes_and_controls_are_removed_across_chunks() {
        let mut c = Clean::default();
        let mut s = c.feed(b"a\x1b[31mred\x1b");
        s += &c.feed(b"[0m \x1b]52;c;ZXZpbA==\x07b\x1b]8;;http://x\x1b\\link");
        s += &c.feed(&[0xea, 0xb0]);
        s += &c.feed(&[0x80, b'\r', b'\n', 0x07, b'z']);
        assert_eq!(s, "ared blink가\nz");
    }

    #[test]
    fn failure_delays_grow_and_lock() {
        let mut l = Limiter::default();
        let t = Instant::now();
        assert!(l.may_connect("d", "r", t));
        l.failed("d", "r", t);
        assert!(!l.may_connect("d", "r", t));
        assert!(l.may_connect("d", "r", t + Duration::from_secs(1)));
        for _ in 0..4 {
            l.failed("d", "r", t);
        }
        assert!(!l.may_connect("d", "r", t + Duration::from_secs(60)));
        assert!(l.may_connect("other", "r", t));
    }

    /// Zero-width, format and tag characters never reach the phone (S5-2 review #8).
    #[test]
    fn invisible_and_format_characters_are_removed() {
        let s = "a\u{200B}b\u{2060}c\u{FEFF}d\u{E0041}\u{E007F}e\u{00AD}f\u{200D}g\u{2028}h";
        assert_eq!(clean_line(s), "abcdefgh");
        assert_eq!(clean_line("한글 ok\tx"), "한글 ok\tx");
    }

    /// S5-2 review #2: one device that uses up its own share of authentications (or gets locked
    /// out on two rooms) blocks only itself; the Bridge-wide cap still holds.
    #[test]
    fn one_device_exhausting_its_auth_budget_does_not_block_another() {
        let mut l = Limiter::default();
        let t = Instant::now();
        for _ in 0..MAX_AUTH_PER_DEVICE_HOUR {
            assert!(l.may_connect("hostile", "r1", t));
            l.authenticating("hostile", t);
        }
        assert!(
            !l.may_connect("hostile", "r2", t),
            "its own budget is used up"
        );
        assert!(
            l.may_connect("other", "r1", t),
            "another device is not blocked"
        );
        assert!(l.may_connect("hostile", "r1", t + HOUR), "an hour later");
        // Lockouts count per device: two locked rooms block every room of that device.
        let mut l = Limiter::default();
        for room in ["r1", "r2"] {
            for _ in 0..MAX_SECRET_FAILURES {
                l.failed("guesser", room, t);
            }
        }
        let later = t + SECRET_LOCKOUT / 2;
        assert!(!l.may_connect("guesser", "r3", later));
        assert!(l.may_connect("other", "r3", later));
        // The Bridge-wide cap.
        let mut l = Limiter::default();
        for i in 0..MAX_AUTH_PER_HOUR {
            l.authenticating(&format!("d{}", i % 3), t);
        }
        assert!(!l.may_connect("fresh", "r", t));
    }

    /// S5-2 review #3 and #4: room creation and room frames are limited per device, and a
    /// refusal's audit entry is written at most once per device and kind every 10 s, with the
    /// count of those left out.
    #[test]
    fn creation_frames_and_refusal_entries_are_limited_per_device() {
        let mut l = Limiter::default();
        let t = Instant::now();
        for _ in 0..MAX_ROOM_CREATES {
            assert!(l.may_create_room("a", t));
        }
        assert!(!l.may_create_room("a", t));
        assert!(l.may_create_room("b", t));
        assert!(l.may_create_room("a", t + ROOM_CREATE_WINDOW));

        for _ in 0..MAX_ROOM_FRAMES {
            assert!(l.may_send_frame("a", t));
        }
        assert!(!l.may_send_frame("a", t));
        assert!(
            l.may_send_frame("b", t),
            "another device has its own window"
        );
        assert!(l.may_send_frame("a", t + FRAME_WINDOW));

        assert_eq!(l.denied("a", "approval.sign", t), Some(0));
        for _ in 0..5 {
            assert_eq!(
                l.denied("a", "approval.sign", t + Duration::from_secs(1)),
                None
            );
        }
        assert_eq!(l.denied("a", "other.kind", t), Some(0), "per kind");
        assert_eq!(l.denied("b", "approval.sign", t), Some(0), "per device");
        assert_eq!(l.denied("a", "approval.sign", t + DENIED_WINDOW), Some(5));
    }

    // ------------------------------------------------------------ a Live without a bridge

    #[derive(Default)]
    struct Fake {
        revoked: std::sync::atomic::AtomicBool,
        locked: std::sync::atomic::AtomicBool,
        audits: std::sync::atomic::AtomicUsize,
    }

    struct FakeBackend(Arc<Fake>);

    impl Backend for FakeBackend {
        fn change(&self, _: ChangeRequest) -> BoxFut<Result<ChangeDone, ChangeError>> {
            Box::pin(async { Err(ChangeError::Busy) })
        }
        fn audit(&self, _: AuditNote) -> BoxFut<Result<(), ()>> {
            let f = self.0.clone();
            Box::pin(async move {
                f.audits.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        }
        fn device_active(&self, _: &str) -> bool {
            !self.0.revoked.load(Ordering::SeqCst)
        }
        fn emergency_locked(&self) -> bool {
            self.0.locked.load(Ordering::SeqCst)
        }
    }

    struct NoKeys;

    impl HostKeyStore for NoKeys {
        fn check(
            &self,
            _: &str,
            _: u16,
            _: &bridge_remote::hostkey::HostKey,
        ) -> bridge_remote::hostkey::HostKeyVerdict {
            bridge_remote::hostkey::HostKeyVerdict::Mismatch
        }
        fn record_pending(&self, _: &str, _: u16, _: &bridge_remote::hostkey::HostKey) -> bool {
            false
        }
        fn trusted(&self, _: &str, _: u16) -> Vec<bridge_remote::hostkey::HostKey> {
            Vec::new()
        }
    }

    const DEVICE: &str = "dev-a";
    const ROOM: &str = "room-1";

    /// A Live over a state with one SSH profile (to a closed local port) and one room of
    /// [`DEVICE`]. Its tasks only run when the (current-thread) test awaits.
    fn live() -> (Arc<Live>, Arc<Fake>) {
        let mut st = RoomsState::load(
            Default::default(),
            &[],
            "00000000-0000-4000-8000-000000000001",
        );
        let spec = bridge_rooms::profile::ProfileSpec {
            kind: RoomKind::Ssh,
            env_label: bridge_rooms::room::EnvLabel::Development,
            target: RoomTarget::Ssh(
                bridge_rooms::room::Endpoint::new("u", "127.0.0.1", 9).unwrap(),
            ),
            auth_method: AuthMethod::Password,
            key_id: None,
            read_only: false,
            registered_logs: vec!["/var/log/app.log".into()],
            db_channel_binding: Default::default(),
            db_tls: None,
        };
        let profile = st.profiles.create_with_dialect(spec, None).unwrap();
        let room = bridge_rooms::room::Room::create(
            ROOM,
            DEVICE,
            bridge_rooms::room::RoomSpec {
                profile_id: profile,
                name: "r".into(),
                strict: false,
            },
            &st.profiles,
        )
        .unwrap();
        st.rooms.insert(ROOM.into(), room);
        let fake = Arc::new(Fake::default());
        let live = Live::start(
            Arc::new(Rooms::new(st)),
            Arc::new(FakeBackend(fake.clone())),
            Arc::new(NoKeys),
        );
        (live, fake)
    }

    fn code(ev: Option<ServerEvent>) -> String {
        let ev = ev.expect("an answer");
        assert_eq!(ev.kind, "error", "{:?}", ev.payload);
        ev.payload["code"].as_str().unwrap().to_owned()
    }

    fn sessions(live: &Live) -> usize {
        live.rooms.lock().unwrap().sessions.len()
    }

    fn device_with(perms: &[&str]) -> DeviceRecord {
        let now = OffsetDateTime::now_utc();
        DeviceRecord {
            device_id: DEVICE.into(),
            name: "phone".into(),
            platform: "android".into(),
            cert_serial_hex: "0a".into(),
            not_after: now + time::Duration::days(30),
            registered_at: now,
            revoked_at: None,
            permissions: perms.iter().map(|p| (*p).to_owned()).collect(),
            device_spki_fingerprint: None,
        }
    }

    fn profile_list_frame(live: &Arc<Live>, rec: &DeviceRecord, crid: &str) -> Option<ServerEvent> {
        let raw = br#"{"type":"profile.list","payload":{}}"#;
        let frame = RoomFrame {
            kind: "profile.list".into(),
            payload: json!({}),
        };
        live.handle(rec, raw, frame, None, crid)
    }

    /// `profile.list` needs `room.create` (`room.read` alone is refused), and the answer is
    /// the shape of PROTOCOL 10.5 with no secret-bearing field.
    #[tokio::test]
    async fn profile_list_needs_room_create_and_leaks_nothing() {
        let (live, _fake) = live();
        let reader = device_with(&[perm::ROOM_READ]);
        assert_eq!(
            code(profile_list_frame(&live, &reader, "c-1")),
            "perm.denied"
        );
        let owner = device_with(&[perm::ROOM_CREATE]);
        let ev = profile_list_frame(&live, &owner, "c-2").expect("an answer");
        assert_eq!(ev.kind, "profile.list.result");
        assert_eq!(ev.client_request_id.as_deref(), Some("c-2"));
        assert_eq!(ev.payload["v"], 1);
        let items = ev.payload["items"].as_array().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["kind"], "ssh");
        assert_eq!(items[0]["display"], "u@127.0.0.1:9");
        for k in items[0].as_object().unwrap().keys() {
            assert!(
                [
                    "profileId",
                    "name",
                    "kind",
                    "dialect",
                    "envLabel",
                    "display"
                ]
                .contains(&k.as_str()),
                "forbidden field {k}"
            );
        }
    }

    /// S5-2 review #5: the WebSocket layer's check passed, then the device was revoked (registry
    /// first, then its sessions: none yet), and only then does `room.connect` run. It must not
    /// leave a session behind. The same for the emergency lock and a shutdown. And a session
    /// whose owner is no longer active is ended by the ticker.
    #[tokio::test]
    async fn a_revocation_racing_connect_never_leaves_a_session() {
        let (live, fake) = live();
        fake.revoked.store(true, Ordering::SeqCst);
        assert_eq!(code(live.connect(DEVICE, ROOM, "c-1")), "perm.denied");
        assert_eq!(sessions(&live), 0, "revoked: no session");
        fake.revoked.store(false, Ordering::SeqCst);
        fake.locked.store(true, Ordering::SeqCst);
        assert_eq!(code(live.connect(DEVICE, ROOM, "c-2")), "perm.denied");
        assert_eq!(sessions(&live), 0, "locked: no session");
        fake.locked.store(false, Ordering::SeqCst);

        // Nothing in the way: a session (the control), then the ticker ends it once its
        // owner is revoked.
        let ok = live.connect(DEVICE, ROOM, "c-3").unwrap();
        assert_eq!(ok.kind, "connection.state");
        assert_eq!(sessions(&live), 1);
        fake.revoked.store(true, Ordering::SeqCst);
        live.tick();
        assert_eq!(
            sessions(&live),
            0,
            "the ticker ends a revoked owner's session"
        );
        fake.revoked.store(false, Ordering::SeqCst);

        live.rooms.shutdown_sessions();
        assert_eq!(code(live.connect(DEVICE, ROOM, "c-4")), "room.closed");
        assert_eq!(sessions(&live), 0, "shut down: no session");
    }

    /// S5-2 review #1 (unit level; the end-to-end test with a real SSH connection is in
    /// `tests/rooms_live.rs`): a session that closed itself and is replaced by a new
    /// `room.connect` is stopped, with its own end reason, and dropping one cancels its task.
    #[tokio::test]
    async fn a_replaced_session_is_stopped_and_a_dropped_one_cancels_its_task() {
        let (live, _fake) = live();
        assert!(live.connect(DEVICE, ROOM, "c-1").is_some());
        let (token, end) = {
            let mut g = live.rooms.lock().unwrap();
            let s = g.sessions.get_mut(ROOM).unwrap();
            s.life.close(EndReason::SetupTimeout);
            (s.stop.clone(), s.end.clone())
        };
        assert!(!token.is_cancelled());
        assert!(live.connect(DEVICE, ROOM, "c-2").is_some());
        assert!(
            token.is_cancelled(),
            "the old session's task is told to close"
        );
        assert_eq!(end.get(), Some(&EndReason::SetupTimeout));
        assert_eq!(sessions(&live), 1, "only the new one counts");

        let token = live.rooms.lock().unwrap().sessions[ROOM].stop.clone();
        live.rooms.lock().unwrap().sessions.clear();
        assert!(token.is_cancelled(), "Drop cancels the task's token");
    }

    /// S5-2 review #8: uses of challenges that the book no longer knows are forgotten, so a
    /// long session never fills [`MAX_USES`].
    #[tokio::test]
    async fn uses_of_unknown_challenges_are_pruned() {
        let (live, _fake) = live();
        assert!(live.connect(DEVICE, ROOM, "c-1").is_some());
        let mut g = live.rooms.lock().unwrap();
        let s = g.sessions.get_mut(ROOM).unwrap();
        for i in 0..MAX_USES {
            s.uses.insert(
                format!("ch-{i}"),
                ChallengeUse::Connect {
                    request_id: "r".into(),
                },
            );
        }
        prune_uses(&mut g, ROOM);
        assert!(g.sessions[ROOM].uses.is_empty());
    }

    /// S5-2 review #4: best-effort audit writes are bounded; the ones past the limit are
    /// dropped (and logged), never queued as tasks.
    #[tokio::test]
    async fn best_effort_audits_are_bounded() {
        let (live, fake) = live();
        for _ in 0..MAX_AUDIT_TASKS + 5 {
            live.audit(AuditEvent::RemoteConnect, DEVICE, "x".into());
        }
        assert_eq!(live.audit_tasks.load(Ordering::SeqCst), MAX_AUDIT_TASKS);
        for _ in 0..50 {
            if live.audit_tasks.load(Ordering::SeqCst) == 0 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(live.audit_tasks.load(Ordering::SeqCst), 0);
        assert_eq!(fake.audits.load(Ordering::SeqCst), MAX_AUDIT_TASKS);
    }

    // ------------------------------------------------------------ log follow, stream gaps

    use bridge_remote::follow::{IoFut, LogStat};

    /// A log file the test appends to. `dropped`: the follow let go of it (over SFTP, its
    /// channel would close).
    #[derive(Default)]
    struct LogDisk {
        data: Mutex<Vec<u8>>,
        dropped: std::sync::atomic::AtomicBool,
        /// Called once, at the next read (from inside the follow's poll).
        on_read: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    struct MockLog(Arc<LogDisk>);

    impl Drop for MockLog {
        fn drop(&mut self) {
            self.0.dropped.store(true, Ordering::SeqCst);
        }
    }

    impl MockLog {
        fn stat(&self) -> LogStat {
            LogStat {
                size: self.0.data.lock().unwrap().len() as u64,
                ..Default::default()
            }
        }
    }

    impl FollowIo for MockLog {
        fn stat_path(&mut self) -> IoFut<'_, Result<Option<LogStat>, RemoteError>> {
            let s = self.stat();
            Box::pin(async move { Ok(Some(s)) })
        }
        fn stat_open(&mut self) -> IoFut<'_, Result<LogStat, RemoteError>> {
            let s = self.stat();
            Box::pin(async move { Ok(s) })
        }
        fn read_open(&mut self, offset: u64, len: u32) -> IoFut<'_, Result<Vec<u8>, RemoteError>> {
            let hook = self.0.on_read.lock().unwrap().take();
            if let Some(h) = hook {
                h();
            }
            let d = self.0.data.lock().unwrap();
            let off = (offset as usize).min(d.len());
            let end = (off + len as usize).min(d.len());
            let r = d[off..end].to_vec();
            drop(d);
            Box::pin(async move { Ok(r) })
        }
        fn reopen(&mut self) -> IoFut<'_, Result<(), RemoteError>> {
            Box::pin(async { Ok(()) })
        }
    }

    const SID: &str = "sess-1";

    /// A connected SSH session of [`DEVICE`] (cwd `/var/log`) put in place directly: no task,
    /// no remote. Hold [`busy`] on the returned connection so the ticker sees it in use rather
    /// than closed.
    fn connected(live: &Live) -> Arc<Conn> {
        let conn = Arc::new(Conn::Ssh(tokio::sync::Mutex::new(None)));
        let mut g = live.rooms.lock().unwrap();
        let profile_id = g.rooms[ROOM].0.profile_id().to_owned();
        let clock = live.clock();
        let mut life =
            RemoteSession::new(clock.clone(), ROOM, SID, DEVICE, 1, SessionLimits::DEFAULT)
                .unwrap();
        for t in [
            Transition::BeginConnect,
            Transition::HostkeyTrusted,
            Transition::ConnectApproved,
            Transition::SecretReceived,
            Transition::AuthSucceeded,
        ] {
            life.apply(t).unwrap();
        }
        g.sessions.insert(
            ROOM.into(),
            LiveSession {
                owner: DEVICE.into(),
                profile_id,
                life,
                book: CommandBook::new(clock),
                kind: RoomKind::Ssh,
                stop: CancellationToken::new(),
                end: Arc::new(OnceLock::new()),
                cwd: Some("/var/log".into()),
                posix: true,
                running: None,
                cancel_wanted: None,
                uses: HashMap::new(),
                connect_fields: Vec::new(),
                attempt: None,
                secrets_tx: None,
                conn: Some(conn.clone()),
                host_key: None,
                follow: None,
                last_follow: None,
            },
        );
        conn
    }

    fn busy(c: &Conn) -> tokio::sync::MutexGuard<'_, Option<SshSession>> {
        match c {
            Conn::Ssh(m) => m.try_lock().unwrap(),
            _ => unreachable!(),
        }
    }

    async fn follow(live: &Arc<Live>, disk: &Arc<LogDisk>) {
        live.clone()
            .start_follow(
                ROOM.into(),
                SID.into(),
                DEVICE.into(),
                "q-1".into(),
                "c-f".into(),
                Box::new(MockLog(disk.clone())),
            )
            .await
            .unwrap();
    }

    /// The events queued for the phone once the tasks have run. Time does not move.
    async fn drain(rx: &mut mpsc::Receiver<ServerEvent>) -> Vec<ServerEvent> {
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        let mut v = Vec::new();
        while let Ok(e) = rx.try_recv() {
            v.push(e);
        }
        v
    }

    fn of_kind<'a>(evs: &'a [ServerEvent], kind: &str) -> Vec<&'a ServerEvent> {
        evs.iter().filter(|e| e.kind == kind).collect()
    }

    fn error_code_for(evs: &[ServerEvent], crid: &str) -> String {
        let e = evs
            .iter()
            .find(|e| e.client_request_id.as_deref() == Some(crid))
            .expect("an answer");
        assert_eq!(e.kind, "error", "{:?}", e.payload);
        e.payload["code"].as_str().unwrap().to_owned()
    }

    /// Follow only a log the PC registered (a path outside the registry is refused before
    /// anything is opened), and one follow per session.
    #[tokio::test(start_paused = true)]
    async fn follow_is_for_registered_logs_only_and_one_per_session() {
        let (live, _fake) = live();
        let (_g, mut rx) = live.register(DEVICE);
        let conn = connected(&live);
        let _busy = busy(&conn);
        let ask = |text: &str, crid: &str| {
            live.input(
                DEVICE,
                wire::InputSubmit {
                    room_id: ROOM.into(),
                    mode: InputMode::Query,
                    text: text.into(),
                    export: false,
                },
                crid,
            )
        };
        assert!(ask("/etc/passwd 실시간 로그 보여줘", "c-1").is_none());
        assert_eq!(error_code_for(&drain(&mut rx).await, "c-1"), "perm.denied");
        assert!(ask("../log/other.log 실시간 로그 보여줘", "c-2").is_none());
        assert_eq!(error_code_for(&drain(&mut rx).await, "c-2"), "perm.denied");

        // The registered one (cwd /var/log + app.log) passes the registry; a second follow
        // in the same session is `room.busy` before any channel is opened.
        let disk = Arc::new(LogDisk::default());
        follow(&live, &disk).await;
        assert!(ask("app.log 실시간 로그 보여줘", "c-3").is_none());
        assert_eq!(error_code_for(&drain(&mut rx).await, "c-3"), "room.busy");
    }

    /// Lines are cleaned and linked to the query that started the follow; `log.stop` is for
    /// the session's owner only, ends the follow, and is idempotent.
    #[tokio::test(start_paused = true)]
    async fn log_stop_is_owner_only_and_idempotent() {
        let (live, _fake) = live();
        let (_g, mut rx) = live.register(DEVICE);
        let conn = connected(&live);
        let _busy = busy(&conn);
        live.rooms
            .lock()
            .unwrap()
            .rooms
            .get_mut(ROOM)
            .unwrap()
            .1
            .grant("dev-b", RoomPermission::Query)
            .unwrap();
        let disk = Arc::new(LogDisk::default());
        disk.data.lock().unwrap().extend_from_slice(b"before\n");
        follow(&live, &disk).await;
        let evs = drain(&mut rx).await;
        let st = of_kind(&evs, "log.state");
        assert_eq!(st.len(), 1);
        assert_eq!(st[0].payload["state"], "following");
        assert_eq!(st[0].payload["requestId"], "q-1");
        let sub = st[0].payload["subscriptionId"].as_str().unwrap().to_owned();

        disk.data
            .lock()
            .unwrap()
            .extend_from_slice(b"a\x1b[31mb\x1b]52;c;eA==\x07\xe2\x80\xae!\n");
        tokio::time::advance(POLL_INTERVAL).await;
        let evs = drain(&mut rx).await;
        let b = of_kind(&evs, "log.batch");
        assert_eq!(b.len(), 1, "{evs:?}");
        assert_eq!(
            b[0].payload["lines"],
            json!(["ab!"]),
            "only new, cleaned lines"
        );
        assert_eq!(b[0].payload["requestId"], "q-1");
        assert_eq!(b[0].payload["subscriptionId"], sub.as_str());

        let stop = |dev: &str, crid: &str| {
            let rec = DeviceRecord {
                device_id: dev.into(),
                ..device_with(&[])
            };
            let raw = br#"{"type":"log.stop","payload":{"roomId":"room-1"}}"#;
            let frame = RoomFrame {
                kind: "log.stop".into(),
                payload: json!({"roomId": ROOM}),
            };
            live.handle(&rec, raw, frame, None, crid)
        };
        assert_eq!(code(stop("dev-b", "c-1")), "perm.denied");
        assert!(live.rooms.lock().unwrap().sessions[ROOM].follow.is_some());
        assert!(drain(&mut rx).await.is_empty(), "a non-owner stops nothing");

        assert_eq!(stop(DEVICE, "c-2").unwrap().kind, "room.state");
        assert!(live.rooms.lock().unwrap().sessions[ROOM].follow.is_none());
        let evs = drain(&mut rx).await;
        let st = of_kind(&evs, "log.state");
        assert_eq!(st.len(), 1);
        assert_eq!(st[0].payload["state"], "stopped");
        assert_eq!(st[0].payload["reason"], "stopped");
        assert!(disk.dropped.load(Ordering::SeqCst));
        // Again: the same answer, nothing to stop.
        assert_eq!(stop(DEVICE, "c-3").unwrap().kind, "room.state");
        assert!(drain(&mut rx).await.is_empty());
    }

    /// Whatever ends the session ends its follow at once (no poll needed): a revocation and
    /// a disconnect here; the emergency lock, shutdown, timers and deletion stop sessions
    /// the same way.
    #[tokio::test(start_paused = true)]
    async fn follow_stops_at_once_on_revocation_and_on_session_end() {
        let (live, _fake) = live();
        let (_g, mut rx) = live.register(DEVICE);
        for (how, want) in [("revoke", "revoked"), ("disconnect", "cancelled")] {
            let conn = connected(&live);
            let _busy = busy(&conn);
            let disk = Arc::new(LogDisk::default());
            follow(&live, &disk).await;
            assert_eq!(of_kind(&drain(&mut rx).await, "log.state").len(), 1);
            if how == "revoke" {
                live.rooms
                    .lock()
                    .unwrap()
                    .stop_sessions(super::super::SessionScope::Device(DEVICE));
            } else {
                assert!(live.disconnect(DEVICE, ROOM, "c-d").is_some());
            }
            let evs = drain(&mut rx).await;
            let st = of_kind(&evs, "log.state");
            assert_eq!(st.len(), 1, "{how}: {evs:?}");
            assert_eq!(st[0].payload["state"], "stopped");
            assert_eq!(st[0].payload["reason"], want);
            assert!(
                disk.dropped.load(Ordering::SeqCst),
                "{how}: let go of the log"
            );
        }
    }

    /// 2026-12-14: a device's last WebSocket closing is logged (`device disconnected`, the pair
    /// of the server's `device connected`), once, not while another of its sockets is open.
    #[tokio::test]
    async fn the_last_websocket_closing_logs_device_disconnected() {
        #[derive(Clone, Default)]
        struct Cap(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Cap {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let cap = Cap::default();
        let writer = cap.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let (live, _fake) = live();
        let count = || {
            String::from_utf8_lossy(&cap.0.lock().unwrap())
                .matches("device disconnected")
                .count()
        };
        let (g1, _rx1) = live.register(DEVICE);
        let (g2, _rx2) = live.register(DEVICE);
        drop(g1);
        assert_eq!(count(), 0, "another socket is still open");
        drop(g2);
        assert_eq!(count(), 1);
        let text = String::from_utf8_lossy(&cap.0.lock().unwrap()).into_owned();
        assert!(text.contains(DEVICE), "{text}");
    }

    /// Output a WebSocket's full queue would not take is reported as `stream.gap` before its
    /// next event, and output with no WebSocket at all on the device's next one.
    #[tokio::test(start_paused = true)]
    async fn a_full_queue_becomes_a_gap_never_a_silent_loss() {
        let (live, _fake) = live();
        let (g, mut rx) = live.register(DEVICE);
        let key = StreamKey::request(ROOM, "req-1");
        let chunk = |seq: u64| {
            event(
                &OutputChunk {
                    v: wire::EVENT_VERSION,
                    room_id: ROOM.into(),
                    request_id: "req-1".into(),
                    stream: "stdout",
                    text: "0123456789".into(),
                    seq,
                },
                Some(ROOM),
                None,
            )
            .unwrap()
        };
        for _ in 0..EVENT_QUEUE {
            live.outbox.try_send(DEVICE, error("x", None));
        }
        for seq in 1..=3 {
            live.outbox
                .send_stream(DEVICE, chunk(seq), key.clone(), seq, 10)
                .await;
        }
        for _ in 0..EVENT_QUEUE {
            assert_eq!(rx.recv().await.unwrap().kind, "error");
        }
        // The gap comes first (from the ticker or before the next event), then chunk 4: none
        // of 1..=3 was queued.
        live.outbox
            .send_stream(DEVICE, chunk(4), key.clone(), 4, 10)
            .await;
        let gap = rx.recv().await.unwrap();
        assert_eq!(gap.kind, "stream.gap");
        assert_eq!(gap.payload["requestId"], "req-1");
        assert_eq!(gap.payload["fromSeq"], 1);
        assert_eq!(gap.payload["toSeq"], 3);
        assert_eq!(gap.payload["droppedBytes"], 30);
        let next = rx.recv().await.unwrap();
        assert_eq!(next.kind, "output.chunk");
        assert_eq!(next.payload["seq"], 4);

        drop(g);
        drop(rx);
        live.outbox.send_stream(DEVICE, chunk(5), key, 5, 10).await;
        let (_g2, mut rx2) = live.register(DEVICE);
        live.tick();
        let gap = rx2.recv().await.unwrap();
        assert_eq!(gap.kind, "stream.gap");
        assert_eq!(gap.payload["fromSeq"], 5);
        assert_eq!(gap.payload["toSeq"], 5);
    }

    fn socket_ids(live: &Live) -> Vec<u64> {
        live.outbox.lock().sockets[DEVICE]
            .iter()
            .map(|(i, _)| *i)
            .collect()
    }

    fn a_gap(rid: &str, seq: u64) -> Gap {
        Gap {
            key: StreamKey::request(ROOM, rid),
            from: seq,
            to: seq,
            bytes: 1,
        }
    }

    async fn settle() {
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
    }

    /// Review F1: an overlapping reconnect (the old WebSocket closes while the new one is up).
    /// What the old one missed goes to the new one and the ticker reports it: never parked on
    /// the device, where only a later registration would find it.
    #[tokio::test(start_paused = true)]
    async fn an_overlapping_reconnect_gets_the_old_sockets_gap() {
        let (live, _fake) = live();
        let (old, _old_rx) = live.register(DEVICE);
        for _ in 0..EVENT_QUEUE {
            live.outbox.try_send(DEVICE, error("x", None));
        }
        let (_new, mut new_rx) = live.register(DEVICE);
        let chunk = event(
            &OutputChunk {
                v: wire::EVENT_VERSION,
                room_id: ROOM.into(),
                request_id: "req-1".into(),
                stream: "stdout",
                text: "0123456789".into(),
                seq: 1,
            },
            Some(ROOM),
            None,
        )
        .unwrap();
        // The old queue is full: after the wait, seq 1 is its gap. The new one gets it.
        live.outbox
            .send_stream(DEVICE, chunk, StreamKey::request(ROOM, "req-1"), 1, 10)
            .await;
        assert_eq!(new_rx.recv().await.unwrap().kind, "output.chunk");
        drop(old);
        assert!(live.outbox.lock().device_gaps.is_empty(), "not parked");
        live.tick();
        let gap = new_rx.try_recv().expect("the ticker reports it now");
        assert_eq!(gap.kind, "stream.gap");
        assert_eq!(gap.payload["requestId"], "req-1");
        assert_eq!(gap.payload["fromSeq"], 1);
    }

    /// Review F1: gaps put back for a closed WebSocket go in front of the device's live one;
    /// a dropped `flush_wait` loses nothing; past [`MAX_GAPS`] streams fold into a room gap.
    #[tokio::test(start_paused = true)]
    async fn gaps_are_put_back_kept_on_cancel_and_folded() {
        let (live, _fake) = live();
        let (a, _a_rx) = live.register(DEVICE);
        let (_b, mut b_rx) = live.register(DEVICE);
        let ids = socket_ids(&live);
        let (ida, idb) = (ids[0], ids[1]);
        live.outbox
            .lock()
            .lost(DEVICE, Some(idb), a_gap("later", 2));
        drop(a);
        live.outbox
            .lock()
            .put_back(DEVICE, ida, vec![a_gap("first", 1)]);
        {
            let g = live.outbox.lock();
            assert!(g.device_gaps.is_empty());
            let keys: Vec<_> = g.socket_gaps[&idb]
                .iter()
                .map(|x| x.key.request_id.clone().unwrap())
                .collect();
            assert_eq!(keys, ["first", "later"], "put back in front");
        }

        // B's queue is full: a flush that waits is dropped mid-send; its gaps stay.
        let tx = live.outbox.senders(DEVICE)[0].1.clone();
        while tx.try_send(error("x", None)).is_ok() {}
        let inner = live.outbox.inner.clone();
        let waited = tokio::time::timeout(
            Duration::from_millis(10),
            flush_wait(&inner, DEVICE, idb, &tx),
        )
        .await;
        assert!(waited.is_err(), "still waiting when dropped");
        assert_eq!(live.outbox.lock().socket_gaps[&idb].len(), 2);
        while b_rx.try_recv().is_ok() {}
        assert!(flush_wait(&inner, DEVICE, idb, &tx).await);
        let got: Vec<_> = std::iter::from_fn(|| b_rx.try_recv().ok()).collect();
        assert_eq!(of_kind(&got, "stream.gap").len(), 2);

        // Folding: one stream past the cap joins a gap of its room, with no stream named.
        let mut list = Vec::new();
        for i in 0..=MAX_GAPS {
            add_gap(&mut list, a_gap(&format!("r{i}"), i as u64));
        }
        assert_eq!(list.len(), MAX_GAPS);
        let folded: Vec<_> = list.iter().filter(|x| x.key.request_id.is_none()).collect();
        assert_eq!(folded.len(), 1);
        assert_eq!(
            (folded[0].from, folded[0].to, folded[0].bytes),
            (0, MAX_GAPS as u64, 2)
        );
    }

    /// Review F3: a source skip is a gap through the gap path (kept for a device with no
    /// WebSocket, reported on its next one), and the follow's state is in `room.state`
    /// (attach, `log.stop`), running or ended with its reason.
    #[tokio::test(start_paused = true)]
    async fn a_skip_is_a_kept_gap_and_room_state_carries_the_follow() {
        let (live, _fake) = live();
        let conn = connected(&live);
        let _busy = busy(&conn);
        let disk = Arc::new(LogDisk::default());
        follow(&live, &disk).await;
        // Let its task start (and arm its poll timer) before time moves.
        settle().await;
        let sub = live.rooms.lock().unwrap().sessions[ROOM]
            .follow
            .as_ref()
            .unwrap()
            .id
            .clone();
        // No WebSocket: 300 KiB of lines at once; the poll skips all but the last 64 KiB.
        disk.data
            .lock()
            .unwrap()
            .extend_from_slice(&[b"x".repeat(1023), b"\n".to_vec()].concat().repeat(300));
        tokio::time::advance(POLL_INTERVAL).await;
        settle().await;
        let (_g, mut rx) = live.register(DEVICE);
        live.tick();
        let gap = rx.try_recv().expect("kept for the next WebSocket");
        assert_eq!(gap.kind, "stream.gap");
        assert_eq!(gap.payload["subscriptionId"], sub.as_str());
        assert_eq!(gap.payload["fromSeq"], 0, "the skip's own seq");
        assert_eq!(gap.payload["toSeq"], 1, "and the batch lost with it");
        assert!(gap.payload["droppedBytes"].as_u64().unwrap() > 200 * 1024);

        let st = live.attach(DEVICE, ROOM, "c-a").unwrap();
        assert_eq!(st.kind, "room.state");
        assert_eq!(
            st.payload["follow"],
            json!({"subscriptionId": sub, "requestId": "q-1", "state": "following"})
        );
        let st = live.log_stop(DEVICE, ROOM, None, "c-s").unwrap();
        assert_eq!(
            st.payload["follow"],
            json!({"subscriptionId": sub, "requestId": "q-1", "state": "stopped", "reason": "stopped"})
        );
        settle().await;
        let st = live.attach(DEVICE, ROOM, "c-b").unwrap();
        assert_eq!(st.payload["follow"]["state"], "stopped");
        assert_eq!(st.payload["follow"]["reason"], "stopped");
    }

    /// Review F4: a stop that comes while a poll is running: the lines it read are not sent,
    /// and the log is let go of at once.
    #[tokio::test(start_paused = true)]
    async fn nothing_is_sent_after_log_stop_even_from_a_poll_in_flight() {
        let (live, _fake) = live();
        let (_g, mut rx) = live.register(DEVICE);
        let conn = connected(&live);
        let _busy = busy(&conn);
        let disk = Arc::new(LogDisk::default());
        follow(&live, &disk).await;
        assert_eq!(of_kind(&drain(&mut rx).await, "log.state").len(), 1);
        for i in 0..300 {
            disk.data
                .lock()
                .unwrap()
                .extend_from_slice(format!("line {i}\n").as_bytes());
        }
        let weak = Arc::downgrade(&live);
        *disk.on_read.lock().unwrap() = Some(Box::new(move || {
            let live = weak.upgrade().unwrap();
            assert_eq!(
                live.log_stop(DEVICE, ROOM, None, "c-s").unwrap().kind,
                "room.state"
            );
        }));
        tokio::time::advance(POLL_INTERVAL).await;
        let evs = drain(&mut rx).await;
        assert!(of_kind(&evs, "log.batch").is_empty(), "{evs:?}");
        let st = of_kind(&evs, "log.state");
        assert_eq!(st.len(), 1);
        assert_eq!(st[0].payload["state"], "stopped");
        assert_eq!(st[0].payload["reason"], "stopped");
        assert!(disk.dropped.load(Ordering::SeqCst));
    }

    /// The emergency lock and the idle timeout end the session, and with it the follow, with
    /// that reason.
    #[tokio::test(start_paused = true)]
    async fn follow_stops_on_emergency_lock_and_on_idle_timeout() {
        for how in ["locked", "idle"] {
            let (live, fake) = live();
            let clock = Arc::new(bridge_rooms::clock::ManualClock::new(1_000_000));
            live.set_clock_for_test(clock.clone());
            let (_g, mut rx) = live.register(DEVICE);
            let conn = connected(&live);
            let _busy = busy(&conn);
            let disk = Arc::new(LogDisk::default());
            follow(&live, &disk).await;
            assert_eq!(of_kind(&drain(&mut rx).await, "log.state").len(), 1);
            let want = if how == "locked" {
                fake.locked.store(true, Ordering::SeqCst);
                "revoked"
            } else {
                clock.advance(SessionLimits::DEFAULT.idle + Duration::from_secs(1));
                "idle_timeout"
            };
            live.tick();
            let evs = drain(&mut rx).await;
            let st = of_kind(&evs, "log.state");
            assert_eq!(st.len(), 1, "{how}: {evs:?}");
            assert_eq!(st[0].payload["state"], "stopped");
            assert_eq!(st[0].payload["reason"], want, "{how}");
            assert!(disk.dropped.load(Ordering::SeqCst), "{how}");
        }
    }
}

/// The submitted secret of one field, moved out (it stays `Zeroizing`).
fn take_secret(secrets: &mut Vec<SecretSubmit>, field: &str) -> Option<SecretSubmit> {
    let i = secrets.iter().position(|s| s.field == field)?;
    Some(secrets.swap_remove(i))
}

/// The adapter futures, boxed as `dyn Future + Send` where their lifetimes are named. rustc
/// cannot prove some of them `Send` for every lifetime when they are awaited inside a spawned
/// task ("implementation of `Send` is not general enough", MySQL connects and metadata
/// reads); the coercion here proves it once per call, with the lifetimes known. (The PostgreSQL
/// adapter boxes its own driver futures, so its futures are `Send` as they are.)
mod boxed {
    use super::*;

    pub(super) type Fut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

    pub(super) fn my_direct<'a>(
        c: &'a DbConnector,
        t: &'a DbTarget,
        s: &'a mut SecretSubmit,
    ) -> Fut<'a, Result<DbSession, RemoteError>> {
        Box::pin(c.connect_direct(t, &mut s.value))
    }

    pub(super) fn my_tunneled<'a>(
        c: &'a DbConnector,
        t: &'a DbTarget,
        h: &'a SshSession,
        s: &'a mut SecretSubmit,
    ) -> Fut<'a, Result<DbSession, RemoteError>> {
        Box::pin(c.connect_tunneled(t, h, &mut s.value))
    }

    pub(super) fn my_tables(d: &DbSession) -> Fut<'_, Result<Vec<String>, RemoteError>> {
        Box::pin(d.list_tables())
    }

    pub(super) fn my_exec<'a>(
        d: &'a DbSession,
        r: DbRequest<'a>,
    ) -> Fut<'a, Result<DbResult, RemoteError>> {
        Box::pin(d.execute(r))
    }
}
