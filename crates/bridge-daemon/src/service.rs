//! Service router (`/v1/*`) — reachable only through the mTLS listener.
//!
//! # What a cut stops
//!
//! A lock, a revocation or a shutdown cuts a WebSocket at once. An expired certificate is
//! noticed within `recheck_interval`. Whatever the WebSocket is doing then is abandoned, even a
//! send to a client that does not read, and no further command is handled.
//! * **Not sent any more:** whatever is still in tungstenite's or rustls' buffers. They are
//!   dropped with the connection. They hold data only while a send is in progress or a pong is
//!   due, because every send is flushed down to the OS socket before the next message is read.
//!   In those cases there is not even a close frame: writing it would also send that data.
//!   (TLS's own messages, such as a key update, carry no application data.)
//! * **Can still arrive:** whatever the OS socket had already accepted. Closing the socket does
//!   not take it back, and the bridge cannot tell how much of it the client gets. This can
//!   include the first part of an abandoned message.
//! * **Can still be sent:** one close frame, if nothing was unsent, within [`CLOSE_LIMIT`].
//! * **Can still finish:** the one step that the task is in, if it is running on another thread
//!   at the moment of the cut. That is **either** one command **or** one message, not both. The
//!   cut is checked after each wait and again right before each message, including pings, pongs
//!   and the hello. So a command that had passed the first check is still handled, with all its
//!   effects, but its reply is not sent. A message that had passed the second check can still be
//!   handed to the OS in that one attempt. If it blocks there, the rest is dropped.
//!
//! The same goes for an HTTP connection. A request that was being handled may finish, but its
//! response is not handed to hyper, and no further request is handled. A response that hyper
//! already had can still be written in the attempt that is in progress.
//!
//! Nothing waits for the client. The socket is dropped first, then the device's WebSocket slot
//! and the listener slot are free again.
//!
//! # Limits (C5, `netpolicy.rs`)
//!
//! * HTTP: every request of a device counts against `DEVICE_HTTP_REQUESTS`, after the access
//!   check; more get `429 rate.limited`. (Per source and the time per request: `server.rs`.)
//! * WebSocket: one command at a time per WebSocket (the loop reads the next frame only once the
//!   last command, a replay or a renewal included, has its answer), at most `MAX_WS_PER_DEVICE`
//!   WebSockets per device, and every command that is not a room command
//!   ([`is_room_command`]), a frame that does not parse or a binary frame included, counts
//!   against `DEVICE_COMMANDS`. One over it gets an `error rate.limited` with its request id,
//!   before its id is recorded or anything else is looked at.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use bridge_protocol::limits::{MAX_FRAME_BYTES, PROTOCOL_VERSION};
use bridge_protocol::{
    ClientCommand, ErrorCode, ParsedCommand, ServerEvent, close_code, parse_client_frame,
};
use bridge_security::dedupe::DedupeOutcome;
use bridge_security::device_cert::DevicePrincipal;
use bridge_security::registry::{DeviceAuthError, DeviceRecord};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio_util::sync::CancellationToken;

use crate::conns::{ConnGuard, CutReason, RegisterError};
use crate::hooks::HookPoint;
use crate::server::{AuthedConn, ConnPermit};
use crate::state::{AccessError, BridgeState};

/// How long a close frame may take. The longest that a cut can be held up.
const CLOSE_LIMIT: Duration = Duration::from_millis(500);

/// Limit for tungstenite's write buffer (unlimited by default): one frame of the largest size,
/// with some space for its header and control frames. [`Socket`] already keeps it to a single
/// message. This also holds if something is ever written without a flush.
const MAX_WRITE_BUFFER: usize = MAX_FRAME_BYTES + 4 * 1024;

pub fn router(state: Arc<BridgeState>) -> Router {
    Router::new()
        .route("/v1/whoami", get(whoami))
        .route("/v1/ws", get(ws_upgrade))
        .fallback(|| async { StatusCode::NOT_FOUND })
        .layer(middleware::from_fn_with_state(state.clone(), auth_layer))
        .with_state(state)
}

fn auth_code(e: DeviceAuthError) -> ErrorCode {
    match e {
        DeviceAuthError::Revoked => ErrorCode::AuthRevoked,
        DeviceAuthError::Expired => ErrorCode::AuthExpired,
        // Unknown device / serial no longer bound: treated as revoked credentials.
        DeviceAuthError::Unknown | DeviceAuthError::SerialMismatch => ErrorCode::AuthRevoked,
    }
}

fn access_code(e: AccessError) -> ErrorCode {
    match e {
        AccessError::EmergencyLocked => ErrorCode::EmergencyLocked,
        AccessError::Device(d) => auth_code(d),
    }
}

fn access_close_code(e: AccessError) -> u16 {
    match e {
        AccessError::EmergencyLocked => close_code::EMERGENCY,
        AccessError::Device(_) => close_code::AUTH,
    }
}

fn access_status(e: AccessError) -> StatusCode {
    match e {
        AccessError::EmergencyLocked => StatusCode::SERVICE_UNAVAILABLE,
        AccessError::Device(_) => StatusCode::UNAUTHORIZED,
    }
}

fn access_response(e: AccessError) -> Response {
    (
        access_status(e),
        Json(json!({"error": access_code(e).as_str()})),
    )
        .into_response()
}

/// Per-request re-check of the TLS principal against the *current* registry.
async fn auth_layer(
    State(state): State<Arc<BridgeState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let Some(conn) = req.extensions().get::<AuthedConn>().cloned() else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "auth.required"})),
        )
            .into_response();
    };
    match state.authorize(&conn.principal, OffsetDateTime::now_utc()) {
        Ok(rec) => {
            // Per device over all its connections (`netpolicy::DEVICE_HTTP_REQUESTS`); after the
            // access check, so a refused device counts nothing.
            let limits = state.conns.device_limits();
            if !limits.http_request(&rec.device_id, std::time::Instant::now()) {
                return rate_limited_response();
            }
            req.extensions_mut().insert(rec);
            next.run(req).await
        }
        Err(e) => access_response(e),
    }
}

/// `429 {"error":"rate.limited"}`.
fn rate_limited_response() -> Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        Json(json!({"error": ErrorCode::RateLimited.as_str()})),
    )
        .into_response()
}

async fn whoami(Extension(rec): Extension<DeviceRecord>) -> Json<Value> {
    Json(json!({"deviceId": rec.device_id, "permissions": rec.permissions}))
}

async fn ws_upgrade(
    State(state): State<Arc<BridgeState>>,
    Extension(conn): Extension<AuthedConn>,
    Extension(slot): Extension<ConnPermit>,
    ws: WebSocketUpgrade,
) -> Response {
    // Reserve the per-device WS slot before answering 101; registration also refuses while the
    // emergency lock is active, and the guard (registered while the HTTP connection's own guard
    // is still live) covers the socket from here on, so there is no unregistered window.
    let guard = match state.conns.register_ws(&conn.principal.device_id) {
        Ok(g) => g,
        Err(RegisterError::EmergencyLocked) => {
            return access_response(AccessError::EmergencyLocked);
        }
        Err(RegisterError::ShuttingDown) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        Err(RegisterError::TooManyWebSockets | RegisterError::TooManyConnections) => {
            tracing::warn!(device = %conn.principal.device_id, "websocket refused: per-device limit");
            return rate_limited_response();
        }
    };
    // The listener slot must outlive the upgrade (hyper ends the HTTP connection task on
    // hand-off), so the WebSocket owns it.
    let Some(permit) = slot.take() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    ws.max_message_size(MAX_FRAME_BYTES)
        .max_frame_size(MAX_FRAME_BYTES)
        // Each frame goes straight to the socket. Must be below the maximum.
        .write_buffer_size(0)
        .max_write_buffer_size(MAX_WRITE_BUFFER)
        .on_upgrade(move |socket| async move {
            let _permit = permit;
            ws_loop(state, conn.principal, guard, socket).await;
        })
}

fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_default()
}

fn event(kind: &str, client_request_id: Option<String>, payload: Value) -> ServerEvent {
    ServerEvent {
        protocol_version: PROTOCOL_VERSION,
        event_id: uuid::Uuid::new_v4().to_string(),
        kind: kind.into(),
        room_id: None,
        session_id: None,
        client_request_id,
        sequence: None,
        timestamp: now_rfc3339(),
        payload,
    }
}

fn error_event(code: ErrorCode, detail: &str, client_request_id: Option<String>) -> ServerEvent {
    event(
        "error",
        client_request_id,
        json!({"code": code.as_str(), "message": detail}),
    )
}

/// RFC 6455 "going away": the server drops an idle (presumed half-open) socket or shuts down.
const CLOSE_GOING_AWAY: u16 = 1001;

enum Outcome {
    /// Answered later through the room events (or not at all).
    None,
    Reply(ServerEvent),
    /// AI rooms (S7): a replay or a history page, sent before anything else.
    Stream(crate::rooms::live::ai_rooms::AiStream),
    /// `cert.renew` (PROTOCOL §1.3): its answer, once the renewal has ended. Cuts still win
    /// (`ws_loop`); the renewal itself runs to its end either way.
    Renew(crate::renew::RenewFuture, String),
    Close(u16, &'static str),
}

/// A WebSocket that remembers whether it has unsent data. Write to it only through these
/// methods. They may be dropped at any time, and then nothing more is written.
struct Socket {
    ws: WebSocket,
    /// Cancelled by a cut. After that, only [`Self::close_after_cut`] writes anything.
    cut: CancellationToken,
    send_limit: Duration,
    /// True from before a send starts until the OS socket has accepted all of it, and from a
    /// ping until its pong has been sent. While it is true, something may still be in a buffer,
    /// and any later write, even a close frame, would send it too.
    unsent: bool,
}

impl Socket {
    /// Safe to drop: there is no await after the message has been taken.
    async fn recv(&mut self) -> Option<Result<Message, axum::Error>> {
        let msg = self.ws.recv().await;
        if matches!(msg, Some(Ok(Message::Ping(_)))) {
            // tungstenite has already queued its own pong.
            self.unsent = true;
        }
        msg
    }

    /// False if the connection must be dropped. Starts nothing after a cut.
    async fn send(&mut self, msg: Message) -> bool {
        if self.cut.is_cancelled() {
            return false;
        }
        let limit = self.send_limit;
        self.send_within(limit, msg).await
    }

    async fn send_within(&mut self, limit: Duration, msg: Message) -> bool {
        self.unsent = true;
        // Also flushes tungstenite and rustls, so afterwards neither holds any data.
        let sent = tokio::time::timeout(limit, self.ws.send(msg)).await;
        self.unsent = !matches!(sent, Ok(Ok(())));
        !self.unsent
    }

    async fn send_event(&mut self, ev: &ServerEvent) -> bool {
        match serde_json::to_string(ev) {
            Ok(s) => self.send(Message::Text(s.into())).await,
            Err(_) => false,
        }
    }

    /// Like [`Self::close_after_cut`], but leaves it to [`ws_loop`] after a cut. It knows the
    /// reason for the cut.
    async fn close(&mut self, code: u16, reason: &'static str) {
        if !self.cut.is_cancelled() {
            self.close_after_cut(code, reason).await;
        }
    }

    /// Best effort, within [`CLOSE_LIMIT`]. Does not wait for the client's close frame.
    async fn close_after_cut(&mut self, code: u16, reason: &'static str) {
        if self.unsent {
            return;
        }
        let frame = CloseFrame {
            code,
            reason: reason.into(),
        };
        self.send_within(CLOSE_LIMIT, Message::Close(Some(frame)))
            .await;
    }
}

/// Races the whole session against everything that can cut it, so no wait inside the session
/// can delay a cut. Returning drops the socket first, then `guard`, and then the caller's
/// listener slot.
async fn ws_loop(
    state: Arc<BridgeState>,
    principal: DevicePrincipal,
    guard: ConnGuard,
    ws: WebSocket,
) {
    let mut socket = Socket {
        ws,
        cut: guard.token.clone(),
        send_limit: state.config.ws_send_timeout,
        unsent: false,
    };
    // `biased`: once cut, the session is not even polled again. The session's pings use the same
    // ticks as the access check, which comes first. So no ping goes out right before that check
    // ends the connection. Its pong could still be unread when the socket is closed, and Windows
    // then resets the connection, which can lose the close frame. (Any other unread data has
    // the same effect, so a client cannot rely on getting a close code.)
    let start = tokio::time::Instant::now();
    let lost = tokio::select! {
        biased;
        _ = guard.token.cancelled() => None,
        e = state.access_lost(&principal, start) => Some(e),
        _ = ws_session(&state, &principal, &guard, &mut socket, start) => {
            if !guard.token.is_cancelled() {
                return;
            }
            None
        }
    };
    let (code, reason) = match (lost, guard.reason()) {
        (Some(e), _) => (access_close_code(e), access_code(e).as_str()),
        (None, Some(CutReason::Emergency)) => {
            (close_code::EMERGENCY, ErrorCode::EmergencyLocked.as_str())
        }
        (None, Some(CutReason::Shutdown)) => (CLOSE_GOING_AWAY, "shutting down"),
        // PROTOCOL §1.4: not a revocation. The phone reconnects and checks the new pin.
        (None, Some(CutReason::KeyChanged)) => (CLOSE_GOING_AWAY, "server key changed"),
        (None, _) => (close_code::AUTH, ErrorCode::AuthRevoked.as_str()),
    };
    tracing::info!(device = %principal.device_id, code, unsent = socket.unsent, "closing websocket (cut)");
    socket.close_after_cut(code, reason).await;
}

/// Ends by itself only for reasons other than a cut. [`ws_loop`] may drop it at any await.
async fn ws_session(
    state: &BridgeState,
    principal: &DevicePrincipal,
    guard: &ConnGuard,
    socket: &mut Socket,
    start: tokio::time::Instant,
) {
    state.hooks.sync(HookPoint::WsStart);
    // `guard` is already registered, so this check cannot miss a concurrent emergency lock:
    // a lock after registration cancels `guard.token`, which `ws_loop` watches.
    let rec = match state.authorize(principal, OffsetDateTime::now_utc()) {
        Ok(r) => r,
        Err(e) => {
            return socket
                .close(access_close_code(e), access_code(e).as_str())
                .await;
        }
    };
    // Room events for this device (outputs, results, challenges, session ends). Registered
    // before the hello, so nothing sent after it is missed; dropped with the session.
    let (_room_guard, mut room_events) = match state.live.get() {
        Some(live) => {
            let (g, rx) = live.register(&principal.device_id);
            (Some(g), rx)
        }
        None => (None, tokio::sync::mpsc::channel(1).1),
    };
    // AI rooms (PROTOCOL 11.4): the history's last committed sequence and its epoch, read after
    // the registration: every event after it reaches this WebSocket live.
    let (sequence, history_epoch) = mark(state);
    let mut hello = event(
        "hello",
        None,
        json!({
            "deviceId": rec.device_id,
            "bridgeId": state.identity.bridge_id,
            "protocolVersion": PROTOCOL_VERSION,
            "sequence": sequence,
            "historyEpoch": history_epoch,
            "permissions": rec.permissions,
            // PROTOCOL §10.1: the SSH/DB room protocol is served; §11.1: `ai.v1` with AI rooms.
            "capabilities": capabilities(state),
        }),
    );
    if let Some(due) = renew_due(state, principal) {
        hello.payload["certRenewDue"] = json!(due);
    }
    // PROTOCOL §1.4: the announced next server key, signed by the current one.
    if let Some(notice) = crate::keys::current_notice(&state.server_key_next)
        && let Some(field) = notice.hello_field(OffsetDateTime::now_utc())
    {
        hello.payload["serverKeyNext"] = field.clone();
    }
    // PROTOCOL §1.3: a WebSocket with the current certificate confirms a renewal; the one
    // before it is no longer accepted from now on.
    if let Some(r) = state.renew.get() {
        r.confirm(principal);
    }
    if !socket.send_event(&hello).await {
        return;
    }
    let mut tick = state.recheck_ticks(start);
    // Liveness: any inbound frame (incl. Pong) refreshes this. A half-open socket (peer gone
    // without FIN) never answers the per-tick Ping and is closed after `ws_idle_timeout`, which
    // drops `guard` (per-device WS slot) and the listener permit.
    let idle_limit = state.config.ws_idle_timeout;
    let mut last_seen = tokio::time::Instant::now();
    // AI rooms (S7): the `sequence` of the last `sync.complete`. Live events up to it were in
    // that replay (or its snapshots) and are not sent again.
    let mut watermark: Option<u64> = None;
    loop {
        tokio::select! {
            _ = tick.tick() => {
                // This arm may have been ready before a cut. Then neither `send` nor `close`
                // below writes anything, also if the cut is a shutdown, which `authorize`
                // knows nothing about.
                state.hooks.sync(HookPoint::WsTick);
                if last_seen.elapsed() >= idle_limit {
                    tracing::info!(device = %principal.device_id, "closing websocket (idle)");
                    return socket.close(CLOSE_GOING_AWAY, "idle timeout").await;
                }
                // In case access ended between the two checks on this tick: see `ws_loop`.
                if let Err(e) = state.authorize(principal, OffsetDateTime::now_utc()) {
                    return socket.close(access_close_code(e), access_code(e).as_str()).await;
                }
                if !socket.send(Message::Ping(Default::default())).await {
                    return;
                }
            }
            Some(ev) = room_events.recv() => {
                if covered(watermark, &ev) {
                    continue;
                }
                // The cut is checked again by `send`.
                if !socket.send_event(&ev).await {
                    return;
                }
            }
            msg = socket.recv() => {
                state.hooks.sync(HookPoint::WsReceived);
                // Several messages may be handled without giving way to `ws_loop`. After a cut,
                // none of them may be. (`send` checks again, but this stops the command.)
                if guard.token.is_cancelled() {
                    return;
                }
                let msg = match msg {
                    Some(Ok(m)) => {
                        last_seen = tokio::time::Instant::now();
                        m
                    }
                    // Includes frames above the size limit (tungstenite capacity error).
                    _ => return,
                };
                match msg {
                    Message::Text(t) => {
                        let outcome = handle_text(state, principal, t.as_bytes());
                        // The frame may have held a `secret.submit` value: wipe the buffer we
                        // own (best effort: only if no other reference to it exists).
                        wipe_frame(Message::Text(t));
                        state.hooks.sync(HookPoint::WsHandled);
                        match outcome {
                            Outcome::None => {}
                            Outcome::Reply(ev) => {
                                if !socket.send_event(&ev).await {
                                    return;
                                }
                            }
                            Outcome::Close(code, reason) => return socket.close(code, reason).await,
                            Outcome::Renew(renewal, crid) => {
                                let ev = renewed_event(renewal.await, crid);
                                if !socket.send_event(&ev).await {
                                    return;
                                }
                            }
                            // Before anything else (live events wait in their queue; one that
                            // does not fit becomes a `sync.gap`). `ws_loop` still races cuts.
                            Outcome::Stream(mut stream) => {
                                while let Some(ev) = stream.events.recv().await {
                                    if ev.kind == "sync.complete" {
                                        watermark = ev.payload["sequence"].as_u64().max(watermark);
                                    }
                                    if !socket.send_event(&ev).await {
                                        return;
                                    }
                                }
                            }
                        }
                    }
                    Message::Binary(_) => {
                        // Not a room command: counted like one that does not parse.
                        let ev = if command_allowed(state, principal) {
                            error_event(ErrorCode::ProtoInvalid, "binary frames not accepted", None)
                        } else {
                            rate_limited_event(None)
                        };
                        if !socket.send_event(&ev).await {
                            return;
                        }
                    }
                    Message::Close(_) => return,
                    // tungstenite has prepared its own pong, but would only write it during
                    // later reads, without waiting. With a client that does not read, the
                    // bridge would then keep reading, and pongs would fill the write buffer up
                    // to `MAX_WRITE_BUFFER`. (After that, tungstenite keeps only the newest one,
                    // so this is bounded, but only by that limit.) A close frame would come after
                    // them. This replaces that pong, so there is still only one, and waits for
                    // it like for any reply.
                    Message::Ping(data) => {
                        if !socket.send(Message::Pong(data)).await {
                            return;
                        }
                    }
                    Message::Pong(_) => {}
                }
            }
        }
    }
}

/// Room commands: the SSH/DB room frames, `room.list` and the AI room commands. The room services
/// limit them themselves; every other command counts against [`crate::netpolicy::DEVICE_COMMANDS`].
fn is_room_command(c: &ClientCommand) -> bool {
    matches!(
        c,
        ClientCommand::Room(_)
            | ClientCommand::RoomList
            | ClientCommand::MessageSend(_)
            | ClientCommand::MessageKey(_)
            | ClientCommand::RoomResize(_)
            | ClientCommand::RoomReady(_)
            | ClientCommand::RoomStart(_)
            | ClientCommand::RoomStop(_)
            | ClientCommand::LeaseAcquire(_)
            | ClientCommand::LeaseRelease(_)
            | ClientCommand::InteractionInput(_)
            | ClientCommand::Group(_)
    )
}

/// Counts one command of this device that is not a room command. `false`: over the limit.
fn command_allowed(state: &BridgeState, principal: &DevicePrincipal) -> bool {
    let limits = state.conns.device_limits();
    limits.command(&principal.device_id, std::time::Instant::now())
}

fn rate_limited_event(client_request_id: Option<String>) -> ServerEvent {
    error_event(
        ErrorCode::RateLimited,
        "too many requests; try again later",
        client_request_id,
    )
}

fn handle_text(state: &BridgeState, principal: &DevicePrincipal, bytes: &[u8]) -> Outcome {
    let now = OffsetDateTime::now_utc();
    // Every command re-checks emergency lock / revocation / expiry / serial binding.
    let rec = match state.authorize(principal, now) {
        Ok(r) => r,
        Err(e) => return Outcome::Close(access_close_code(e), access_code(e).as_str()),
    };
    let cmd = match parse_client_frame(bytes) {
        Ok(c) => c,
        Err(e) if e.code == ErrorCode::ProtoTooLarge && bytes.len() > MAX_FRAME_BYTES => {
            return Outcome::Close(close_code::TOO_LARGE, ErrorCode::ProtoTooLarge.as_str());
        }
        Err(e) if command_allowed(state, principal) => {
            return Outcome::Reply(error_event(e.code, e.detail, None));
        }
        Err(_) => return Outcome::Reply(rate_limited_event(None)),
    };
    let crid = cmd.client_request_id.clone();
    // Before anything else is looked at or recorded (the request id included): a refused
    // command changes nothing.
    if !is_room_command(&cmd.command) && !command_allowed(state, principal) {
        return Outcome::Reply(rate_limited_event(crid));
    }
    // The TLS principal is the only identity. Any claimed deviceId must match it.
    let claims = [
        cmd.device_claim.as_deref(),
        cmd.command.payload_device_claim(),
    ];
    if claims.iter().flatten().any(|c| *c != principal.device_id) {
        tracing::warn!(device = %principal.device_id, "principal mismatch in command");
        return Outcome::Reply(error_event(
            ErrorCode::AuthPrincipalMismatch,
            "deviceId does not match TLS principal",
            crid,
        ));
    }
    let Some(crid_val) = crid.clone() else {
        return Outcome::Reply(error_event(
            ErrorCode::ProtoInvalid,
            "clientRequestId required",
            None,
        ));
    };
    // An attachment's parts (design `attachments.md` §3.2: up to 1200 a minute) are not
    // remembered for duplicates: their offset makes a repeat harmless (acknowledged, never
    // written twice), and they would fill the window every other command needs.
    // The live view's acks (a few a second, `browser.view.ack`) likewise: a repeat only acks a
    // frame again. The remote control's inputs (`browser.control.input`, up to 20 a second) too:
    // a phone never sends one again.
    let part = matches!(&cmd.command, ClientCommand::Group(f)
        if f.kind == "attach.part"
            || f.kind == "browser.view.ack"
            || f.kind == "browser.control.input");
    let seen = if part {
        DedupeOutcome::Fresh
    } else {
        state
            .dedupe
            .check_and_record(&principal.device_id, &crid_val, now)
    };
    match seen {
        DedupeOutcome::Fresh => {}
        DedupeOutcome::Duplicate => {
            // PROTOCOL §11.1: a repeated `message.send` gets the message it already made.
            if matches!(cmd.command, ClientCommand::MessageSend(_))
                && let Some(ev) = state
                    .live
                    .get()
                    .and_then(|live| live.ai_duplicate(&rec, &crid_val))
            {
                return Outcome::Reply(ev);
            }
            return Outcome::Reply(error_event(
                ErrorCode::ProtoDuplicate,
                "duplicate clientRequestId",
                crid,
            ));
        }
        DedupeOutcome::Full => {
            return Outcome::Reply(error_event(
                ErrorCode::RateLimited,
                "too many pending request ids",
                crid,
            ));
        }
    }
    match cmd.command {
        ClientCommand::Room(frame) => {
            let Some(live) = state.live.get() else {
                return Outcome::Reply(error_event(
                    ErrorCode::ProtoNotImplemented,
                    "not enabled in this build",
                    crid,
                ));
            };
            match live.handle(&rec, bytes, frame, cmd.room_id.as_deref(), &crid_val) {
                Some(ev) => Outcome::Reply(ev),
                None => Outcome::None,
            }
        }
        // AI rooms (PROTOCOL §11.4): replay from the history; without them, as before.
        ClientCommand::SyncRequest(req)
            if state.live.get().is_some_and(|l| l.ai.get().is_some()) =>
        {
            match state
                .live
                .get()
                .and_then(|live| live.ai_sync(&rec, bytes, req, &crid_val))
            {
                Some(Ok(stream)) => Outcome::Stream(stream),
                Some(Err(ev)) => Outcome::Reply(*ev),
                None => Outcome::Reply(error_event(
                    ErrorCode::ProtoNotImplemented,
                    "not enabled",
                    crid,
                )),
            }
        }
        ClientCommand::HistoryPage(req) => match state.live.get() {
            Some(live) => {
                match live.ai_history_page(&rec, bytes, req, cmd.room_id.as_deref(), &crid_val) {
                    Ok(stream) => Outcome::Stream(stream),
                    Err(ev) => Outcome::Reply(*ev),
                }
            }
            None => Outcome::Reply(error_event(
                ErrorCode::ProtoNotImplemented,
                "not enabled in this build",
                crid,
            )),
        },
        // AI rooms (H3, PROTOCOL §11.3): the user deletes one room's history.
        ClientCommand::HistoryClear(req) => match state.live.get() {
            Some(live) => {
                match live.ai_history_clear(&rec, bytes, req, cmd.room_id.as_deref(), &crid_val) {
                    Ok(stream) => Outcome::Stream(stream),
                    Err(ev) => Outcome::Reply(*ev),
                }
            }
            None => Outcome::Reply(error_event(
                ErrorCode::ProtoNotImplemented,
                "not enabled in this build",
                crid,
            )),
        },
        // AI rooms (PROTOCOL §11.3): only once `ai.v1` is announced.
        ClientCommand::ExecProfileList => {
            let reply = state.live.get().and_then(|live| {
                live.ai_exec_profile_list(&rec, bytes, cmd.room_id.as_deref(), &crid_val)
            });
            Outcome::Reply(reply.unwrap_or_else(|| {
                error_event(ErrorCode::ProtoNotImplemented, "not enabled", crid)
            }))
        }
        // AI talk group (PROTOCOL §12.2): only once `ai.group.v1` is announced.
        ClientCommand::Group(frame) => match state.live.get().and_then(|live| {
            live.ai_group_command(&rec, bytes, frame, cmd.room_id.as_deref(), &crid_val)
        }) {
            Some(Ok(stream)) => Outcome::Stream(stream),
            Some(Err(ev)) => Outcome::Reply(*ev),
            None => Outcome::Reply(error_event(
                ErrorCode::ProtoNotImplemented,
                "not enabled",
                crid,
            )),
        },
        ClientCommand::RoomList => match state.live.get() {
            Some(live) => Outcome::Reply(live.room_list(&rec, &crid_val)),
            None => Outcome::Reply(event("room.list.result", crid, json!({"rooms": []}))),
        },
        // A message with phone attachments (design `attachments.md` §3.1): an AI chat room
        // only; its files are written before the message is taken (on the stream).
        ClientCommand::MessageSend(m) if m.attachments.is_some() => match state
            .live
            .get()
            .and_then(|live| live.ai_attach_send(&rec, bytes, m, cmd.room_id.as_deref(), &crid_val))
        {
            Some(Ok(stream)) => Outcome::Stream(stream),
            Some(Err(ev)) => Outcome::Reply(*ev),
            None => Outcome::Reply(error_event(
                ErrorCode::ProtoNotImplemented,
                "not enabled in this build",
                crid,
            )),
        },
        // AI rooms (PROTOCOL §11.3): the room ACL and the envelope/payload `roomId` are checked
        // there (`rooms/live/ai_rooms.rs`).
        command @ (ClientCommand::MessageSend(_)
        | ClientCommand::MessageKey(_)
        | ClientCommand::RoomResize(_)
        | ClientCommand::RoomReady(_)
        | ClientCommand::RoomStart(_)
        | ClientCommand::RoomStop(_)
        | ClientCommand::LeaseAcquire(_)
        | ClientCommand::LeaseRelease(_)
        | ClientCommand::InteractionInput(_)) => {
            let reply = state.live.get().and_then(|live| {
                live.ai_command(&rec, bytes, command, cmd.room_id.as_deref(), &crid_val)
            });
            Outcome::Reply(reply.unwrap_or_else(|| {
                error_event(
                    ErrorCode::ProtoNotImplemented,
                    "not enabled in this build",
                    crid,
                )
            }))
        }
        // A prompt of an AI room (S9, PROTOCOL §11.5); any other request is the bridge's own.
        ClientCommand::ApprovalResponse(ref p)
            if state
                .live
                .get()
                .is_some_and(|live| live.ai_knows_request(&p.request_id)) =>
        {
            let reply = state
                .live
                .get()
                .and_then(|live| live.ai_approval_response(&rec, bytes, p, &crid_val));
            Outcome::Reply(reply.unwrap_or_else(|| {
                error_event(ErrorCode::ApprovalNotFound, "unknown requestId", crid)
            }))
        }
        // PROTOCOL §1.4: the phone keeps the announced next server key's pin.
        ClientCommand::ServerKeyAck(ref p) => {
            let notice = crate::keys::current_notice(&state.server_key_next);
            let announced = notice.as_ref().is_some_and(|n| {
                n.fingerprint == p.fingerprint && n.hello_field(OffsetDateTime::now_utc()).is_some()
            });
            if !announced {
                return Outcome::Reply(error_event(
                    ErrorCode::ProtoInvalid,
                    "not the announced key",
                    crid,
                ));
            }
            if let Some(acks) = state.key_acks.get() {
                acks.ack(&principal.device_id, &p.fingerprint);
            }
            Outcome::Reply(event(
                "server.keyAcked",
                crid,
                json!({"fingerprint": p.fingerprint}),
            ))
        }
        // PROTOCOL §1.3: the device's own certificate, for the key of this connection only.
        ClientCommand::CertRenew(ref p) if state.renew.get().is_some() => {
            use base64::Engine as _;
            let Ok(csr) = base64::engine::general_purpose::STANDARD.decode(&p.csr_der) else {
                return Outcome::Reply(error_event(ErrorCode::ProtoInvalid, "csrDer", crid));
            };
            match state.renew.get() {
                Some(r) => Outcome::Renew(r.renew(principal.clone(), csr), crid_val),
                None => Outcome::Reply(error_event(
                    ErrorCode::ProtoNotImplemented,
                    "not enabled",
                    crid,
                )),
            }
        }
        _ => Outcome::Reply(dispatch(state, &rec, cmd, now)),
    }
}

/// `cert.renewed {certificateDer, caCertDer, notAfter}` (DER in standard base64, notAfter
/// RFC 3339), or the `error` that says why not. Either way the current certificate keeps working.
fn renewed_event(
    result: Result<crate::renew::Renewed, crate::renew::RenewRefusal>,
    crid: String,
) -> ServerEvent {
    use base64::Engine as _;
    let b64 = |d: &[u8]| base64::engine::general_purpose::STANDARD.encode(d);
    match result {
        Ok(r) => event(
            "cert.renewed",
            Some(crid),
            json!({
                "certificateDer": b64(&r.cert_der),
                "caCertDer": b64(&r.ca_cert_der),
                "notAfter": r.not_after.format(&Rfc3339).unwrap_or_default(),
            }),
        ),
        Err(e) => error_event(e.code(), "certificate not renewed", Some(crid)),
    }
}

/// `hello.certRenewDue` (PROTOCOL §1.3): present, and `true`, only while the certificate of this
/// connection is inside its renewal window and renewal is available. Absent otherwise, so a
/// phone app that does not know the field still reads every other `hello`.
fn renew_due(state: &BridgeState, principal: &DevicePrincipal) -> Option<bool> {
    (state.renew.get().is_some()
        && bridge_security::renewal::renewal_due(principal.not_after, OffsetDateTime::now_utc()))
    .then_some(true)
}

/// `hello {sequence, historyEpoch}`: with AI rooms, the history's (PROTOCOL §11.4).
fn mark(state: &BridgeState) -> (u64, Option<String>) {
    state
        .live
        .get()
        .and_then(|live| live.ai_history_mark())
        .unwrap_or_else(|| {
            (
                state.sequence.load(std::sync::atomic::Ordering::SeqCst),
                None,
            )
        })
}

/// Already sent by the last replay (AI rooms, S7): an event, or a `sync.gap`, whose sequence is
/// not above the watermark.
fn covered(watermark: Option<u64>, ev: &ServerEvent) -> bool {
    let Some(w) = watermark else {
        return false;
    };
    match ev.sequence {
        Some(s) => s <= w,
        None => ev.kind == "sync.gap" && ev.payload["toSequence"].as_u64().is_some_and(|t| t <= w),
    }
}

/// `hello.capabilities` (PROTOCOL §10.1, §11.1).
fn capabilities(state: &BridgeState) -> Vec<&'static str> {
    match state.live.get() {
        Some(live) => live.capabilities(),
        None => bridge_rooms::wire::CAPABILITIES.to_vec(),
    }
}

/// Best effort: zero a text frame's buffer once it is handled, if this is its only owner.
/// tungstenite may still share it with its read buffer, and TLS/WS internals keep their own
/// copies (PROTOCOL §10.2 `secret.submit`).
fn wipe_frame(msg: Message) {
    if let Ok(mut buf) = msg.into_data().try_into_mut() {
        buf.fill(0);
        std::hint::black_box(&buf);
    }
}

fn dispatch(
    state: &BridgeState,
    rec: &DeviceRecord,
    cmd: ParsedCommand,
    now: OffsetDateTime,
) -> ServerEvent {
    let crid = cmd.client_request_id.clone();
    match cmd.command {
        ClientCommand::SyncRequest(_) => event(
            "sync.complete",
            crid,
            json!({"sequence": state.sequence.load(std::sync::atomic::Ordering::SeqCst)}),
        ),
        // Handled in `handle_text` (AI rooms).
        ClientCommand::HistoryPage(_)
        | ClientCommand::HistoryClear(_)
        | ClientCommand::ExecProfileList => error_event(
            ErrorCode::ProtoNotImplemented,
            "not enabled in this build",
            crid,
        ),
        // Handled in `handle_text` (room service).
        ClientCommand::RoomList | ClientCommand::Room(_) => error_event(
            ErrorCode::ProtoNotImplemented,
            "not enabled in this build",
            crid,
        ),
        ClientCommand::ApprovalResponse(p) => {
            let Some(req) = state.approvals.get(&p.request_id) else {
                return error_event(ErrorCode::ApprovalNotFound, "unknown requestId", crid);
            };
            let current = state.current_session(&req.room_id);
            match state.approvals.respond(
                rec,
                &p.request_id,
                &p.selected_option_id,
                &p.action_digest,
                current.as_ref(),
                now,
            ) {
                // PTY delivery is not wired (G2/G3 not passed): the approval is consumed and the
                // server-owned bytes are dropped; the client is told delivery did not happen.
                Ok(_server_bytes) => event(
                    "approval.resolved",
                    crid,
                    json!({"requestId": p.request_id, "state": "consumed", "delivered": false}),
                ),
                Err(e) => error_event(e.code(), "approval rejected", crid),
            }
        }
        // Handled in `handle_text` (AI rooms).
        ClientCommand::MessageSend(_)
        | ClientCommand::LeaseAcquire(_)
        | ClientCommand::LeaseRelease(_)
        | ClientCommand::InteractionInput(_)
        | ClientCommand::RoomReady(_)
        | ClientCommand::RoomStart(_)
        | ClientCommand::RoomStop(_)
        | ClientCommand::MessageKey(_)
        | ClientCommand::RoomResize(_)
        // Remote control stays disabled.
        | ClientCommand::ControlChallengeRequest(_)
        | ClientCommand::ControlSigned(_)
        // Handled in `handle_text` (it needs the principal); here only if renewal is off.
        | ClientCommand::CertRenew(_)
        | ClientCommand::ServerKeyAck(_)
        // Handled in `handle_text` (AI talk group); here only without `ai.group.v1`.
        | ClientCommand::Group(_) => error_event(
            ErrorCode::ProtoNotImplemented,
            "not enabled in this build",
            crid,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// S7: after `sync.complete{sequence: W}`, live AI events up to W (and gaps that end by W)
    /// were in the replay; later ones, and events without a sequence, still go out.
    #[test]
    fn the_watermark_drops_only_what_the_replay_had() {
        let at = |seq: Option<u64>| ServerEvent {
            sequence: seq,
            ..event("message.delivery", None, json!({}))
        };
        let gap = |to: u64| {
            event(
                "sync.gap",
                None,
                json!({"fromSequence": 1, "toSequence": to}),
            )
        };
        assert!(!covered(None, &at(Some(1))));
        assert!(covered(Some(5), &at(Some(5))));
        assert!(covered(Some(5), &at(Some(2))));
        assert!(!covered(Some(5), &at(Some(6))));
        assert!(!covered(Some(5), &at(None)));
        assert!(covered(Some(5), &gap(5)));
        assert!(!covered(Some(5), &gap(6)));
    }

    /// The phone-facing rooms with nothing behind them: AI rooms stay off.
    struct NoBackend;

    impl crate::rooms::live::Backend for NoBackend {
        fn change(
            &self,
            _: crate::rooms::ChangeRequest,
        ) -> crate::rooms::live::BoxFut<Result<crate::rooms::ChangeDone, crate::rooms::ChangeError>>
        {
            Box::pin(async { Err(crate::rooms::ChangeError::Internal) })
        }
        fn audit(
            &self,
            _: bridge_storage::AuditNote,
        ) -> crate::rooms::live::BoxFut<Result<(), ()>> {
            Box::pin(async { Err(()) })
        }
        fn device_active(&self, _: &str) -> bool {
            true
        }
        fn emergency_locked(&self) -> bool {
            false
        }
    }

    struct NoKeys;

    impl bridge_remote::hostkey::HostKeyStore for NoKeys {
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

    /// A state with one paired device, that device's principal, and the saves to keep.
    fn one_device() -> (BridgeState, DevicePrincipal, impl Sized) {
        use bridge_security::identity::BridgeIdentity;
        use rcgen::PublicKeyData;
        let now = OffsetDateTime::now_utc();
        let identity = Arc::new(BridgeIdentity::generate(&[], now).unwrap());
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let spki = key.subject_public_key_info();
        let spki = rcgen::SubjectPublicKeyInfo::from_der(&spki).unwrap();
        let id = uuid::Uuid::new_v4().to_string();
        let not_after = now + time::Duration::days(1);
        let issued = identity
            .device_ca()
            .issue_with_validity(&id, &spki, now - time::Duration::hours(1), not_after)
            .unwrap();
        let device = DeviceRecord {
            device_id: id,
            name: "phone".into(),
            platform: "android".into(),
            cert_serial_hex: issued.serial_hex.clone(),
            not_after,
            registered_at: now,
            revoked_at: None,
            permissions: Default::default(),
            device_spki_fingerprint: None,
        };
        let start = crate::conns::StartValues::fixed(1, 1);
        let (saves, registry, conns) = crate::saves::Saves::new(vec![device], false, start);
        let state = BridgeState::new(Default::default(), identity, registry, conns);
        let principal = DevicePrincipal::from_cert_der(&issued.cert_der).unwrap();
        (state, principal, saves)
    }

    fn not_implemented(outcome: Outcome, crid: &str) {
        let Outcome::Reply(ev) = outcome else {
            panic!("not a reply");
        };
        assert_eq!(ev.kind, "error");
        assert_eq!(
            ev.payload["code"], "proto.not_implemented",
            "{:?}",
            ev.payload
        );
        assert_eq!(ev.client_request_id.as_deref(), Some(crid));
    }

    fn reply(outcome: Outcome) -> ServerEvent {
        match outcome {
            Outcome::Reply(ev) => ev,
            _ => panic!("not a reply"),
        }
    }

    /// C5: commands that are not room commands count per device. Past the limit each one gets
    /// `rate.limited` with its request id, and nothing is recorded: the same id works once the
    /// window has room again. Room commands (`room.list`) and other devices are not affected,
    /// and frames that do not parse count too.
    #[tokio::test]
    async fn non_room_commands_are_rate_limited_per_device_without_a_state_change() {
        use crate::netpolicy::DEVICE_COMMANDS;
        let sync = |crid: &str| {
            format!(
                r#"{{"protocolVersion":1,"eventId":"e-1","type":"sync.request","clientRequestId":"{crid}","payload":{{"afterSequence":0}}}}"#
            )
        };
        let (state, principal, _saves) = one_device();
        for n in 0..DEVICE_COMMANDS.max - 1 {
            let ev = reply(handle_text(
                &state,
                &principal,
                sync(&format!("c-{n}")).as_bytes(),
            ));
            assert_eq!(ev.kind, "sync.complete", "{:?}", ev.payload);
        }
        // One that does not parse uses the last place.
        let ev = reply(handle_text(&state, &principal, b"{"));
        assert_ne!(ev.payload["code"], "rate.limited");
        for frame in [sync("over"), "{".to_owned()] {
            let ev = reply(handle_text(&state, &principal, frame.as_bytes()));
            assert_eq!(ev.payload["code"], "rate.limited", "{:?}", ev.payload);
        }
        let ev = reply(handle_text(&state, &principal, sync("over").as_bytes()));
        assert_eq!(ev.client_request_id.as_deref(), Some("over"));
        // Nothing was recorded for the refused id.
        let now = OffsetDateTime::now_utc();
        assert_eq!(
            state
                .dedupe
                .check_and_record(&principal.device_id, "over", now),
            DedupeOutcome::Fresh
        );
        // Room commands go on.
        let list = r#"{"protocolVersion":1,"eventId":"e-1","type":"room.list","clientRequestId":"r-1","payload":{}}"#;
        let ev = reply(handle_text(&state, &principal, list.as_bytes()));
        assert_eq!(ev.kind, "room.list.result");
        // Another device has its own count.
        let limits = state.conns.device_limits();
        assert!(limits.command("another-device", std::time::Instant::now()));
    }

    /// `exec.profile.list` without AI rooms is `proto.not_implemented` (PROTOCOL §11.3): with no
    /// phone-facing rooms at all, with rooms but AI rooms off, and in `dispatch` as well.
    #[tokio::test]
    async fn exec_profile_list_without_ai_rooms_is_not_implemented() {
        let frame = |crid: &str| {
            format!(
                r#"{{"protocolVersion":1,"eventId":"e-1","type":"exec.profile.list","clientRequestId":"{crid}","payload":{{}}}}"#
            )
        };
        let (state, principal, _saves) = one_device();
        not_implemented(
            handle_text(&state, &principal, frame("c-1").as_bytes()),
            "c-1",
        );
        let now = OffsetDateTime::now_utc();
        let rec = state.authorize(&principal, now).unwrap();
        let cmd = parse_client_frame(frame("c-2").as_bytes()).unwrap();
        not_implemented(Outcome::Reply(dispatch(&state, &rec, cmd, now)), "c-2");

        let rooms = Arc::new(crate::rooms::Rooms::new(crate::rooms::RoomsState::load(
            Default::default(),
            &[],
            "00000000-0000-4000-8000-000000000001",
        )));
        let live = crate::rooms::live::Live::start(rooms, Arc::new(NoBackend), Arc::new(NoKeys));
        assert!(!live.capabilities().contains(&"ai.v1"));
        assert!(state.live.set(live).is_ok());
        not_implemented(
            handle_text(&state, &principal, frame("c-3").as_bytes()),
            "c-3",
        );
    }
}
