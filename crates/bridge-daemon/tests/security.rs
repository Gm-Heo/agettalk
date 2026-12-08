//! End-to-end security tests against a real daemon over real TLS (rustls client).
//! Every test asserts that a request which must fail actually fails.
//!
//! Windows only for now: every test starts a real bridge on a store below `AGETTALK_TEST_ROOT`
//! (`bridge_storage::test_support`), and the store opens only on Windows until the Unix store
//! lands (docs/design/unix-bridge.md S5).

#![cfg(windows)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bridge_daemon::{
    ApproveError, ApproveFailure, ApproveRefusal, Bridge, BridgeConfig, BridgeHandle, ConfigError,
    HookPoint, LockError, PairingSession, PairingStartError, RevokeError, ShutdownPhase,
    StartError, StartFailure, StartRefusal, UnlockOutcome, WithdrawCause,
};
use bridge_protocol::pairing::{CsrRequest, CsrResponse, QrPayload, RevealRequest, StatusResponse};
use bridge_security::approval::{
    ApprovalOption, ApprovalSource, CurrentSession, NewApproval, VerificationLevel,
};
use bridge_security::dedupe::DedupeOutcome;
use bridge_security::fingerprint::cert_spki_der;
use bridge_security::identity::BridgeIdentity;
use bridge_security::pairing::PairingError;
use bridge_security::registry::{DeviceRecord, perm};
use bridge_security::rng::b64url;
use bridge_security::sas::{compute_commitment, compute_sas};
use bridge_security::tls::pinned_client_config;
use bridge_storage::test_support::TestRoot;
use bridge_storage::{AuditEvent, FaultPoint, OpenError, RevokeResult};
use futures_util::{SinkExt, StreamExt};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, PublicKeyData};
use rustls::ClientConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;

type Ws = WebSocketStream<TlsStream<TcpStream>>;

// ---------------------------------------------------------------- helpers

/// A fresh, private place for a data directory, removed on drop. Never the real one.
struct TestDir(TestRoot);

impl TestDir {
    fn new() -> Self {
        Self(TestRoot::new())
    }
}

/// A running bridge and its private data directory. Fields drop in order: bridge first.
struct TestBridge {
    bridge: BridgeHandle,
    _dir: TestDir,
}

impl std::ops::Deref for TestBridge {
    type Target = BridgeHandle;
    fn deref(&self) -> &BridgeHandle {
        &self.bridge
    }
}

async fn start_with(config: BridgeConfig) -> TestBridge {
    let dir = TestDir::new();
    let bridge = Bridge::start(BridgeConfig {
        data_dir: Some(dir.0.data()),
        record_root: Some(dir.0.record_root()),
        ..config
    })
    .await
    .unwrap();
    TestBridge { bridge, _dir: dir }
}

/// Has no data directory on purpose: `start_with` adds one.
fn test_config() -> BridgeConfig {
    BridgeConfig {
        service_addr: "127.0.0.1:0".parse().unwrap(),
        pairing_addr: "127.0.0.1:0".parse().unwrap(),
        recheck_interval: Duration::from_millis(200),
        handshake_timeout: Duration::from_secs(5),
        ..BridgeConfig::default()
    }
}

async fn start() -> TestBridge {
    start_with(test_config()).await
}

struct Device {
    id: String,
    cert: CertificateDer<'static>,
    key_der: Vec<u8>,
}

impl Device {
    fn auth(&self) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        (
            vec![self.cert.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone())),
        )
    }
}

/// Issue a device cert from `issuer` and (optionally) register it durably with `h`.
async fn mint(
    h: &BridgeHandle,
    issuer: &BridgeIdentity,
    cert_not_after: OffsetDateTime,
    register: bool,
) -> Device {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let spki = rcgen::SubjectPublicKeyInfo::from_der(&key.subject_public_key_info()).unwrap();
    let id = uuid::Uuid::new_v4().to_string();
    let now = OffsetDateTime::now_utc();
    let issued = issuer
        .device_ca()
        .issue_with_validity(&id, &spki, now - time::Duration::hours(2), cert_not_after)
        .unwrap();
    if register {
        h.seed_device(DeviceRecord {
            device_id: id.clone(),
            name: "test-phone".into(),
            platform: "android".into(),
            cert_serial_hex: issued.serial_hex.clone(),
            // Registry expiry deliberately far in the future so that cert-level checks are
            // what is being tested where relevant.
            not_after: now + time::Duration::days(90),
            registered_at: now,
            revoked_at: None,
            permissions: perm::default_grant().into_iter().collect(),
            device_spki_fingerprint: None,
        })
        .await
        .unwrap();
    }
    Device {
        id,
        cert: issued.cert_der,
        key_der: key.serialize_der(),
    }
}

async fn mint_ok(h: &BridgeHandle) -> Device {
    mint(
        h,
        &h.state().identity,
        OffsetDateTime::now_utc() + time::Duration::days(90),
        true,
    )
    .await
}

fn client(h: &BridgeHandle, dev: Option<&Device>) -> Arc<ClientConfig> {
    Arc::new(
        pinned_client_config(
            &h.state().identity.server_fingerprint(),
            dev.map(Device::auth),
        )
        .unwrap(),
    )
}

async fn tls_connect(
    addr: SocketAddr,
    cfg: Arc<ClientConfig>,
) -> std::io::Result<TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(addr).await?;
    TlsConnector::from(cfg)
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
}

/// Minimal HTTP/1.1 over TLS. Err(..) = transport/TLS failure (no HTTP response at all).
async fn http(
    addr: SocketAddr,
    cfg: Arc<ClientConfig>,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> Result<(u16, String), String> {
    let fut = async {
        let mut s = tls_connect(addr, cfg).await.map_err(|e| e.to_string())?;
        let mut req =
            format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if let Some(b) = body {
            req.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                b.len()
            ));
        }
        req.push_str("\r\n");
        if let Some(b) = body {
            req.push_str(b);
        }
        s.write_all(req.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&buf).to_string();
        let status: u16 = text
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse().ok())
            .ok_or_else(|| format!("no http response: {text:?}"))?;
        let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
        Ok((status, body))
    };
    tokio::time::timeout(Duration::from_secs(10), fut)
        .await
        .map_err(|_| "timeout".to_string())?
}

/// The server must abort the handshake with the given TLS alert (no HTTP response at all).
fn assert_tls_alert(r: &Result<(u16, String), String>, alert: &str) {
    match r {
        Err(e) => assert_eq!(
            e,
            &format!("received fatal alert: {alert}"),
            "unexpected failure kind"
        ),
        Ok((s, b)) => panic!("expected TLS rejection ({alert}), got HTTP {s}: {b}"),
    }
}

async fn ws_connect(addr: SocketAddr, cfg: Arc<ClientConfig>) -> Result<Ws, String> {
    let tls = tls_connect(addr, cfg).await.map_err(|e| e.to_string())?;
    let (ws, _) =
        tokio_tungstenite::client_async(format!("wss://127.0.0.1:{}/v1/ws", addr.port()), tls)
            .await
            .map_err(|e| e.to_string())?;
    Ok(ws)
}

async fn ws_next(ws: &mut Ws) -> Value {
    loop {
        let m = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("timeout waiting for ws message")
            .expect("ws ended")
            .expect("ws error");
        match m {
            Message::Text(t) => return serde_json::from_str(t.as_str()).unwrap(),
            Message::Close(c) => panic!("unexpected close: {c:?}"),
            _ => continue,
        }
    }
}

/// Wait for the server to close; returns the close code (None if the stream just ended/errored).
async fn ws_close_code(ws: &mut Ws, within: Duration) -> Option<u16> {
    let deadline = tokio::time::Instant::now() + within;
    loop {
        match tokio::time::timeout_at(deadline, ws.next()).await {
            Err(_) => panic!("server did not close the websocket in time"),
            Ok(None) | Ok(Some(Err(_))) => return None,
            Ok(Some(Ok(Message::Close(c)))) => return c.map(|f| u16::from(f.code)),
            Ok(Some(Ok(_))) => continue,
        }
    }
}

fn cmd(kind: &str, crid: &str, payload: Value) -> Message {
    Message::Text(
        json!({"protocolVersion":1,"eventId":uuid::Uuid::new_v4().to_string(),"type":kind,
               "clientRequestId":crid,"payload":payload})
        .to_string()
        .into(),
    )
}

async fn ws_ready(h: &BridgeHandle, dev: &Device) -> Ws {
    let mut ws = ws_connect(h.service_addr(), client(h, Some(dev)))
        .await
        .unwrap();
    let hello = ws_next(&mut ws).await;
    assert_eq!(hello["type"], "hello");
    assert_eq!(hello["payload"]["deviceId"], dev.id.as_str());
    ws
}

/// How long a write by the client must make no progress before it counts as blocked.
const STALL: Duration = Duration::from_millis(1500);
/// Far more than all the buffers between client and bridge can hold.
const MAX_FLOOD_BYTES: usize = 32 * 1024 * 1024;
/// How long a cut may take to release everything. It leaves room for a busy test machine, but
/// is far shorter than any timeout in [`flood_config`].
const CUT_LIMIT: Duration = Duration::from_secs(2);

/// Only one connection at a time, so a second one shows that the listener slot is free. Every
/// timeout that could end a blocked connection by itself is far longer than the tests.
fn flood_config() -> BridgeConfig {
    BridgeConfig {
        // The longest one that is allowed.
        recheck_interval: Duration::from_secs(30),
        ws_idle_timeout: Duration::from_secs(120),
        ws_send_timeout: Duration::from_secs(120),
        max_service_connections: 1,
        ..test_config()
    }
}

/// Like `tls_connect`, with a small receive buffer, so that a client that does not read blocks
/// the bridge quickly.
async fn tls_connect_small(h: &BridgeHandle, dev: &Device) -> TlsStream<TcpStream> {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    let tcp = socket.connect(h.service_addr()).await.unwrap();
    let name = ServerName::try_from("127.0.0.1").unwrap();
    let connector = TlsConnector::from(client(h, Some(dev)));
    connector.connect(name, tcp).await.unwrap()
}

/// Sends messages and never reads, not even the hello, until the bridge stops reading. Returns
/// how many messages were sent. The last write may be unfinished.
async fn send_until_blocked(ws: &mut Ws, message: impl Fn(usize) -> Message) -> usize {
    let (mut n, mut bytes) = (0, 0);
    loop {
        let next = message(n);
        bytes += next.len();
        assert!(bytes < MAX_FLOOD_BYTES, "the bridge never stopped reading");
        match tokio::time::timeout(STALL, ws.send(next)).await {
            Ok(sent) => sent.expect("the bridge dropped the connection"),
            Err(_) => return n,
        }
        n += 1;
    }
}

/// The reply repeats this id, so it is long.
fn flood_id(n: usize) -> String {
    format!("{n:0>200}")
}

/// A WebSocket from a real mTLS client that keeps sending commands and never reads.
struct BlockedWs {
    ws: Ws,
    sent: usize,
}

impl BlockedWs {
    /// Returns only once there is proof that the bridge is stuck in a send. Its loop either
    /// reads or sends. The client's writes have stopped, so the bridge does not read. The last
    /// commands are in its buffers, but it has not handled them. The first test below also
    /// shows that reading the replies is all it takes to continue.
    async fn new(h: &BridgeHandle, dev: &Device) -> Self {
        let url = format!("wss://127.0.0.1:{}/v1/ws", h.service_addr().port());
        let tls = tls_connect_small(h, dev).await;
        let (mut ws, _) = tokio_tungstenite::client_async(url, tls).await.unwrap();
        let command = |n| cmd("room.list", &flood_id(n), json!({}));
        let sent = send_until_blocked(&mut ws, command).await;
        assert!(sent > 10, "only {sent} commands were sent");
        assert_eq!(h.state().conns.count(), 1, "not connected any more");
        let blocked = Self { ws, sent };
        assert!(!blocked.handled(h, dev, 1), "the last command was handled");
        blocked
    }

    /// Whether the bridge has handled the `from_last`-th command from the end. This uses the id
    /// up, so ask only once for each command.
    fn handled(&self, h: &BridgeHandle, dev: &Device, from_last: usize) -> bool {
        let id = flood_id(self.sent - from_last);
        let now = OffsetDateTime::now_utc();
        match h.state().dedupe.check_and_record(&dev.id, &id, now) {
            DedupeOutcome::Fresh => false,
            DedupeOutcome::Duplicate => true,
            DedupeOutcome::Full => panic!("too many commands to tell"),
        }
    }

    /// Read everything that still arrives. Returns the number of replies, and whether there was
    /// a close frame. `None` if nothing arrives for [`STALL`] on a connection that is still up.
    async fn drain(&mut self) -> Option<(usize, bool)> {
        let (mut replies, mut close) = (0, false);
        loop {
            match tokio::time::timeout(STALL, self.ws.next()).await {
                Err(_) => return None,
                Ok(Some(Ok(Message::Text(_)))) => replies += 1,
                Ok(Some(Ok(Message::Close(_)))) => close = true,
                Ok(Some(Ok(_))) => {}
                Ok(None | Some(Err(_))) => return Some((replies, close)),
            }
        }
    }
}

/// Wait until no connection is registered any more, for at most `limit`.
async fn assert_released(h: &BridgeHandle, limit: Duration) {
    let released = async {
        while h.state().conns.count() > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let result = tokio::time::timeout(limit, released).await;
    assert!(result.is_ok(), "the connection still has its slot");
}

/// The only listener slot is free again: this device can open a WebSocket.
async fn assert_slot_is_free(h: &BridgeHandle, dev: &Device) {
    // The listener slot is released right after the registration.
    let connected = async {
        while ws_connect(h.service_addr(), client(h, Some(dev)))
            .await
            .is_err()
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let result = tokio::time::timeout(CUT_LIMIT, connected).await;
    assert!(result.is_ok(), "the listener slot is not free");
}

// ---------------------------------------------------------------- tests

/// SEC-REVOKE-06, checks the method used below: the bridge really is blocked by the unread
/// replies. It stays blocked, and continues as soon as the client reads.
#[tokio::test]
async fn sec_revoke_06_a_client_that_does_not_read_blocks_the_bridge_in_a_send() {
    let h = start_with(flood_config()).await;
    let d = mint_ok(&h).await;
    let mut blocked = BlockedWs::new(&h, &d).await;
    tokio::time::sleep(STALL).await;
    assert!(!blocked.handled(&h, &d, 2), "the bridge was not blocked");
    assert_eq!(blocked.drain().await, None, "the bridge dropped it");
    assert!(blocked.handled(&h, &d, 3), "reading did not unblock it");
}

/// SEC-REVOKE-06: after a cut during a blocked send, nothing waits for the client, no queued
/// command is handled, and there is no close frame (the unsent data would go out before it).
async fn assert_cut_while_blocked(
    h: &BridgeHandle,
    d: &Device,
    mut blocked: BlockedWs,
    limit: Duration,
) {
    assert_released(h, limit).await;
    assert!(!blocked.handled(h, d, 2), "handled a command after the cut");
    let (_, close) = blocked.drain().await.expect("the socket is still open");
    assert!(!close, "a close frame came after unsent data");
    assert!(!blocked.handled(h, d, 3), "handled a command after the cut");
}

#[tokio::test]
async fn sec_revoke_06_lock_cuts_a_websocket_that_is_blocked_in_a_send() {
    let h = start_with(flood_config()).await;
    let d = mint_ok(&h).await;
    let blocked = BlockedWs::new(&h, &d).await;
    let lock = h.lock_now();
    assert_cut_while_blocked(&h, &d, blocked, CUT_LIMIT).await;
    within(lock.saved()).await.unwrap();
    unlock(&h).await.unwrap();
    assert_slot_is_free(&h, &d).await;
}

#[tokio::test]
async fn sec_revoke_06_revocation_cuts_a_websocket_that_is_blocked_in_a_send() {
    let h = start_with(flood_config()).await;
    let (d, other) = (mint_ok(&h).await, mint_ok(&h).await);
    let blocked = BlockedWs::new(&h, &d).await;
    let revoke = h.begin_revoke(&d.id).unwrap();
    assert_cut_while_blocked(&h, &d, blocked, CUT_LIMIT).await;
    within(revoke.saved()).await.unwrap();
    assert_slot_is_free(&h, &other).await;
}

#[tokio::test]
async fn sec_revoke_06_shutdown_cuts_a_websocket_that_is_blocked_in_a_send() {
    let h = start_with(flood_config()).await;
    let d = mint_ok(&h).await;
    let blocked = BlockedWs::new(&h, &d).await;
    h.begin_shutdown();
    assert_cut_while_blocked(&h, &d, blocked, CUT_LIMIT).await;
    // Ends only once every listener slot has been given back.
    let ended = async {
        while !h.service_ended() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let result = tokio::time::timeout(CUT_LIMIT, ended).await;
    assert!(result.is_ok(), "the listener slot was not given back");
    assert_eq!(within(h.shutdown()).await.phase, ShutdownPhase::Closed);
}

/// A device whose certificate expires soon, and how long that is from now.
async fn mint_expiring(h: &BridgeHandle) -> (Device, OffsetDateTime) {
    let expiry = OffsetDateTime::now_utc() + time::Duration::seconds(12);
    // Certificates only store whole seconds.
    let expiry = expiry.replace_nanosecond(0).unwrap();
    (mint(h, &h.state().identity, expiry, true).await, expiry)
}

/// The rest of the time until `expiry`, plus the recheck interval and [`CUT_LIMIT`].
fn until_cut(h: &BridgeHandle, expiry: OffsetDateTime) -> Duration {
    let left = expiry - OffsetDateTime::now_utc();
    let left = Duration::try_from(left).expect("expired before it was blocked");
    left + h.state().config.recheck_interval + CUT_LIMIT
}

#[tokio::test]
async fn sec_revoke_06_expiry_cuts_a_websocket_that_is_blocked_in_a_send() {
    let h = start_with(BridgeConfig {
        recheck_interval: Duration::from_millis(200),
        ..flood_config()
    })
    .await;
    let (d, expiry) = mint_expiring(&h).await;
    let other = mint_ok(&h).await;
    let blocked = BlockedWs::new(&h, &d).await;
    let limit = until_cut(&h, expiry);
    assert_cut_while_blocked(&h, &d, blocked, limit).await;
    assert!(OffsetDateTime::now_utc() >= expiry, "not cut by the expiry");
    assert_slot_is_free(&h, &other).await;
}

/// SEC-REVOKE-06: without any cut, a blocked send still ends at its own limit.
#[tokio::test]
async fn sec_revoke_06_blocked_send_is_limited_without_a_cut() {
    let h = start_with(BridgeConfig {
        ws_send_timeout: STALL * 3,
        ..flood_config()
    })
    .await;
    let d = mint_ok(&h).await;
    let blocked = BlockedWs::new(&h, &d).await;
    assert_cut_while_blocked(&h, &d, blocked, STALL * 3 + CUT_LIMIT).await;
    assert_slot_is_free(&h, &d).await;
}

/// SEC-REVOKE-06: pongs wait for the client like any other reply, so a client that sends pings
/// and never reads stops the bridge from reading. Without that, the bridge reads on forever
/// (which is what makes this test fail) and fills its write buffer with pongs. Only
/// `MAX_WRITE_BUFFER` limits that: past it, tungstenite replaces its one pending pong. This test
/// does not measure the buffer.
#[tokio::test]
async fn sec_revoke_06_pongs_do_not_pile_up_and_a_lock_still_cuts() {
    let h = start_with(flood_config()).await;
    let d = mint_ok(&h).await;
    let url = format!("wss://127.0.0.1:{}/v1/ws", h.service_addr().port());
    let tls = tls_connect_small(&h, &d).await;
    let (mut ws, _) = tokio_tungstenite::client_async(url, tls).await.unwrap();
    send_until_blocked(&mut ws, |_| Message::Ping(vec![7; 125].into())).await;
    assert_eq!(h.state().conns.count(), 1);
    let lock = h.lock_now();
    assert_released(&h, CUT_LIMIT).await;
    within(lock.saved()).await.unwrap();
    unlock(&h).await.unwrap();
    assert_slot_is_free(&h, &d).await;
}

/// A ping gets exactly one pong, with the same data.
#[tokio::test]
async fn each_ping_gets_exactly_one_pong() {
    let h = start_with(flood_config()).await;
    let d = mint_ok(&h).await;
    let mut ws = ws_ready(&h, &d).await;
    for data in ["one", "two"] {
        ws.send(Message::Ping(data.into())).await.unwrap();
    }
    ws.send(cmd("room.list", "after", json!({}))).await.unwrap();
    let mut pongs = Vec::new();
    loop {
        match within(ws.next()).await.unwrap().unwrap() {
            Message::Pong(data) => pongs.push(data),
            Message::Text(_) => break,
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(pongs, ["one", "two"]);
}

/// Sends pings and commands as fast as it can and reads everything, until the connection ends.
/// Counts what it has read in `replies`.
async fn flood_and_read(ws: Ws, replies: Arc<AtomicUsize>) {
    let (mut tx, mut rx) = ws.split();
    let write = async {
        let mut n = 0;
        loop {
            let msg = if n % 2 == 0 {
                Message::Ping("more".into())
            } else {
                cmd("room.list", &flood_id(n), json!({}))
            };
            if tx.send(msg).await.is_err() {
                return;
            }
            n += 1;
        }
    };
    let read = async {
        while let Some(Ok(_)) = rx.next().await {
            replies.fetch_add(1, Ordering::SeqCst);
        }
    };
    tokio::join!(write, read);
}

/// SEC-REVOKE-06: a device that never stops sending is cut as quickly as any other. Its input is
/// always ready, so every arm of the loop competes with it, on several threads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sec_revoke_06_constant_input_does_not_hold_up_a_cut() {
    for how in ["lock", "revoke", "expiry", "shutdown"] {
        let h = start_with(BridgeConfig {
            recheck_interval: Duration::from_millis(200),
            ..flood_config()
        })
        .await;
        let (d, expiry) = mint_expiring(&h).await;
        let replies = Arc::new(AtomicUsize::new(0));
        let ws = ws_ready(&h, &d).await;
        let flood = tokio::spawn(flood_and_read(ws, replies.clone()));
        within(async {
            while replies.load(Ordering::SeqCst) < 200 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(!flood.is_finished(), "{how}: ended by itself");
        assert_eq!(h.state().conns.count(), 1, "{how}");
        match how {
            "lock" => drop(h.lock_now()),
            "revoke" => drop(h.begin_revoke(&d.id).unwrap()),
            "shutdown" => drop(h.begin_shutdown()),
            _ => {}
        }
        let limit = if how == "expiry" {
            until_cut(&h, expiry)
        } else {
            CUT_LIMIT
        };
        assert_released(&h, limit).await;
        let expired = OffsetDateTime::now_utc() >= expiry;
        assert_eq!(expired, how == "expiry", "{how}: cut by something else");
        let ended = tokio::time::timeout(CUT_LIMIT, flood).await;
        ended.expect("the socket is still open").unwrap();
    }
}

/// Everything that arrives until the connection ends.
async fn read_rest(ws: &mut Ws) -> Vec<Message> {
    let mut seen = Vec::new();
    while let Some(Ok(msg)) = within(ws.next()).await {
        seen.push(msg);
    }
    seen
}

/// SEC-REVOKE-06: the cut happens inside the step, after the arm of the loop was chosen, so only
/// the checks in that step can notice it. No hello, ping, pong or reply is started after it, for
/// any kind of cut. A command that had already passed its check is still handled, but gets no
/// reply.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sec_revoke_06_no_message_is_started_after_a_cut() {
    use HookPoint::{WsHandled, WsReceived, WsStart, WsTick};
    for (cut, code) in [("shutdown", 1001), ("lock", 4408), ("revoke", 4401)] {
        for (point, send) in [
            (WsStart, None),
            (WsTick, None),
            (WsReceived, Some("command")),
            (WsReceived, Some("ping")),
            (WsReceived, Some("binary")),
            (WsHandled, Some("command")),
        ] {
            let case = format!("{cut} at {point:?}, sent {send:?}");
            let ticks = if point == WsTick { 200 } else { 30_000 };
            let h = Arc::new(
                start_with(BridgeConfig {
                    recheck_interval: Duration::from_millis(ticks),
                    ..flood_config()
                })
                .await,
            );
            let d = mint_ok(&h).await;
            let (weak, id) = (Arc::downgrade(&h), d.id.clone());
            // Set up before connecting, so this is the first time that the point is reached.
            h.hooks().call_next(point, move || {
                let h = weak.upgrade().unwrap();
                match cut {
                    "shutdown" => drop(h.begin_shutdown()),
                    "lock" => drop(h.lock_now()),
                    _ => drop(h.begin_revoke(&id).unwrap()),
                }
            });
            let mut ws = ws_connect(h.service_addr(), client(&h, Some(&d)))
                .await
                .unwrap();
            let request = flood_id(1);
            match send {
                Some("command") => ws.send(cmd("room.list", &request, json!({}))).await,
                Some("ping") => ws.send(Message::Ping("data".into())).await,
                Some(_) => ws.send(Message::Binary("data".into())).await,
                None => Ok(()),
            }
            .unwrap();
            let seen = read_rest(&mut ws).await;
            let is_hello = |m: &Message| matches!(m, Message::Text(t) if t.contains("hello"));
            let hello = usize::from(point != WsStart);
            let hellos = seen.iter().filter(|m| is_hello(m)).count();
            assert_eq!(hellos, hello, "{case}: {seen:?}");
            let close = match seen.last() {
                Some(Message::Close(c)) => c.as_ref().map(|c| u16::from(c.code)),
                _ => None,
            };
            // After a ping, tungstenite holds its own pong, which a close frame would send too.
            let expected = (send != Some("ping")).then_some(code);
            assert_eq!(close, expected, "{case}: {seen:?}");
            let others = seen.len() - hello - usize::from(close.is_some());
            assert_eq!(others, 0, "{case}: {seen:?}");
            if send == Some("command") {
                let now = OffsetDateTime::now_utc();
                let seen = h.state().dedupe.check_and_record(&d.id, &request, now);
                let handled = seen == DedupeOutcome::Duplicate;
                assert_eq!(handled, point == WsHandled, "{case}");
            }
            assert_released(&h, CUT_LIMIT).await;
        }
    }
}

/// SEC-REVOKE-06: the same for HTTP. The cut happens while the first of two pipelined requests
/// is being handled, so neither is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sec_revoke_06_no_http_response_is_started_after_a_cut() {
    for cut in ["shutdown", "lock", "revoke"] {
        let h = Arc::new(start_with(flood_config()).await);
        let d = mint_ok(&h).await;
        let (weak, id) = (Arc::downgrade(&h), d.id.clone());
        h.hooks().call_next(HookPoint::HttpHandled, move || {
            let h = weak.upgrade().unwrap();
            match cut {
                "shutdown" => drop(h.begin_shutdown()),
                "lock" => drop(h.lock_now()),
                _ => drop(h.begin_revoke(&id).unwrap()),
            }
        });
        let mut tls = tls_connect(h.service_addr(), client(&h, Some(&d)))
            .await
            .unwrap();
        let request = b"GET /v1/whoami HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".repeat(2);
        tls.write_all(&request).await.unwrap();
        let mut response = Vec::new();
        // The connection is dropped without a TLS close, so this may be an error.
        let _ = within(tls.read_to_end(&mut response)).await;
        let response = String::from_utf8_lossy(&response);
        assert_eq!(response, "", "{cut}: answered after the cut");
        assert_released(&h, CUT_LIMIT).await;
    }
}

/// SEC-REVOKE-06: an HTTP response that is blocked (pipelined requests, never read) cannot hold
/// up a cut either. Expiry matters most here: while it is blocked, no request is checked.
#[tokio::test]
async fn sec_revoke_06_blocked_http_response_does_not_hold_up_a_cut() {
    for how in ["lock", "expiry"] {
        let h = start_with(BridgeConfig {
            recheck_interval: Duration::from_millis(200),
            ..flood_config()
        })
        .await;
        let (d, expiry) = mint_expiring(&h).await;
        let other = mint_ok(&h).await;
        let mut tls = tls_connect_small(&h, &d).await;
        let request = b"GET /v1/whoami HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".repeat(50);
        let mut bytes = 0;
        while let Ok(sent) = tokio::time::timeout(STALL, tls.write_all(&request)).await {
            sent.expect("the bridge dropped the connection");
            bytes += request.len();
            assert!(bytes < MAX_FLOOD_BYTES, "the bridge never stopped reading");
        }
        assert_eq!(h.state().conns.count(), 1, "{how}");
        if how == "lock" {
            let lock = h.lock_now();
            assert_released(&h, CUT_LIMIT).await;
            within(lock.saved()).await.unwrap();
            unlock(&h).await.unwrap();
        } else {
            assert_released(&h, until_cut(&h, expiry)).await;
        }
        assert_slot_is_free(&h, &other).await;
    }
}

#[tokio::test]
async fn registered_device_can_connect() {
    let h = start().await;
    let d = mint_ok(&h).await;
    let (s, body) = http(
        h.service_addr(),
        client(&h, Some(&d)),
        "GET",
        "/v1/whoami",
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(s, 200);
    assert!(body.contains(&d.id));
}

/// SEC-AUTH-01: no client certificate -> TLS handshake rejected, no HTTP reachable.
#[tokio::test]
async fn sec_auth_01_no_client_cert_rejected() {
    let h = start().await;
    let r = http(
        h.service_addr(),
        client(&h, None),
        "GET",
        "/v1/whoami",
        &[],
        None,
    )
    .await;
    assert_tls_alert(&r, "CertificateRequired");
    assert!(
        ws_connect(h.service_addr(), client(&h, None))
            .await
            .is_err()
    );
}

/// SEC-AUTH-02: certificate from a foreign CA is rejected even if the registry has an entry
/// with the same deviceId and serial (only the CA chain check stands in the way).
#[tokio::test]
async fn sec_auth_02_foreign_ca_rejected() {
    let h = start().await;
    let foreign = BridgeIdentity::generate(&[], OffsetDateTime::now_utc()).unwrap();
    let d = mint(
        &h,
        &foreign,
        OffsetDateTime::now_utc() + time::Duration::days(1),
        true,
    )
    .await;
    let r = http(
        h.service_addr(),
        client(&h, Some(&d)),
        "GET",
        "/v1/whoami",
        &[],
        None,
    )
    .await;
    assert_tls_alert(&r, "UnknownCA");

    // Self-signed cert claiming a registered device id is rejected as well.
    let ok = mint_ok(&h).await;
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut p = CertificateParams::default();
    p.distinguished_name = rcgen::DistinguishedName::new();
    p.distinguished_name
        .push(rcgen::DnType::CommonName, ok.id.as_str());
    p.subject_alt_names = vec![rcgen::SanType::URI(
        format!("urn:agettalk:device:{}", ok.id).try_into().unwrap(),
    )];
    let self_signed = Device {
        id: ok.id.clone(),
        cert: p.self_signed(&key).unwrap().der().clone(),
        key_der: key.serialize_der(),
    };
    assert_tls_alert(
        &http(
            h.service_addr(),
            client(&h, Some(&self_signed)),
            "GET",
            "/v1/whoami",
            &[],
            None,
        )
        .await,
        "UnknownCA",
    );
}

/// SEC-AUTH-04: a certificate from OUR Device CA that is not in the registry is rejected
/// ("same CA" alone is not sufficient).
#[tokio::test]
async fn sec_auth_04_unregistered_same_ca_rejected() {
    let h = start().await;
    let d = mint(
        &h,
        &h.state().identity,
        OffsetDateTime::now_utc() + time::Duration::days(1),
        false,
    )
    .await;
    assert_tls_alert(
        &http(
            h.service_addr(),
            client(&h, Some(&d)),
            "GET",
            "/v1/whoami",
            &[],
            None,
        )
        .await,
        "AccessDenied",
    );
}

/// SEC-AUTH-03: client pinned to a different server key aborts before sending anything.
/// Verified via the pairing endpoint: the token never reaches the server (no failure counted).
#[tokio::test]
async fn sec_auth_03_wrong_pin_aborts_before_token_sent() {
    let h = start().await;
    let p = h.start_pairing().await.unwrap();
    let other = BridgeIdentity::generate(&[], OffsetDateTime::now_utc()).unwrap();
    let wrong = Arc::new(pinned_client_config(&other.server_fingerprint(), None).unwrap());
    let body = csr_body(&p.qr.pairing_token);
    let r = http(p.addr, wrong, "POST", "/pair/v1/csr", &[], Some(&body)).await;
    assert!(r.is_err(), "{r:?}");
    // Token is still valid: the request never reached the server.
    let ok = Arc::new(pinned_client_config(&p.qr.server_key_fingerprint, None).unwrap());
    let (s, _) = http(p.addr, ok, "POST", "/pair/v1/csr", &[], Some(&body))
        .await
        .unwrap();
    assert_eq!(s, 200);
}

/// SEC-AUTH-05 (handshake): expired certificate rejected even though the registry entry is
/// still "valid" — the TLS layer enforces notAfter.
#[tokio::test]
async fn sec_auth_05_expired_cert_rejected_at_handshake() {
    let h = start().await;
    let d = mint(
        &h,
        &h.state().identity,
        OffsetDateTime::now_utc() - time::Duration::minutes(5),
        true,
    )
    .await;
    assert_tls_alert(
        &http(
            h.service_addr(),
            client(&h, Some(&d)),
            "GET",
            "/v1/whoami",
            &[],
            None,
        )
        .await,
        "CertificateExpired",
    );
}

/// SEC-AUTH-05 (long-lived connection): cert expires while a WebSocket is open -> closed 4401.
#[tokio::test]
async fn sec_auth_05_expiry_during_connection_closes_ws() {
    let h = start().await;
    let d = mint(
        &h,
        &h.state().identity,
        OffsetDateTime::now_utc() + time::Duration::seconds(3),
        true,
    )
    .await;
    let mut ws = ws_ready(&h, &d).await;
    let code = ws_close_code(&mut ws, Duration::from_secs(10)).await;
    assert_eq!(code, Some(4401));
    // and cannot come back
    assert!(
        ws_connect(h.service_addr(), client(&h, Some(&d)))
            .await
            .is_err()
    );
}

/// SEC-REVOKE-01 / 02: revocation closes the active WebSocket (4401), cuts open HTTP
/// keep-alive connections, and blocks new handshakes.
#[tokio::test]
async fn sec_revoke_01_02_revoked_device_cut_and_rejected() {
    // Periodic recheck set to the 30 s maximum: a close within 3 s can only come from the
    // immediate revocation cut, not from the periodic re-validation.
    let h = start_with(BridgeConfig {
        recheck_interval: Duration::from_secs(30),
        ..test_config()
    })
    .await;
    let d = mint_ok(&h).await;
    let other = mint_ok(&h).await;
    let mut ws = ws_ready(&h, &d).await;
    let mut ws_other = ws_ready(&h, &other).await;

    // An idle keep-alive HTTP connection.
    let mut keep = tls_connect(h.service_addr(), client(&h, Some(&d)))
        .await
        .unwrap();
    keep.write_all(b"GET /v1/whoami HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    let mut buf = vec![0u8; 4096];
    let n = keep.read(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));

    assert_eq!(h.revoke_device(&d.id).await, Ok(RevokeResult::Revoked));
    assert_eq!(
        ws_close_code(&mut ws, Duration::from_secs(3)).await,
        Some(4401)
    );

    // Keep-alive connection: either cut, or the next request is refused with 401.
    let _ = keep
        .write_all(b"GET /v1/whoami HTTP/1.1\r\nHost: x\r\n\r\n")
        .await;
    let n = tokio::time::timeout(Duration::from_secs(3), keep.read(&mut buf))
        .await
        .unwrap()
        .unwrap_or(0);
    let resp = String::from_utf8_lossy(&buf[..n]).to_string();
    assert!(n == 0 || resp.starts_with("HTTP/1.1 401"), "{resp}");

    assert_tls_alert(
        &http(
            h.service_addr(),
            client(&h, Some(&d)),
            "GET",
            "/v1/whoami",
            &[],
            None,
        )
        .await,
        "CertificateRevoked",
    );

    // Other devices are unaffected.
    ws_other
        .send(cmd("sync.request", "c1", json!({"afterSequence":0})))
        .await
        .unwrap();
    assert_eq!(ws_next(&mut ws_other).await["type"], "sync.complete");
}

/// SEC-REVOKE-03: the server never resumes sessions, so a revoked device cannot come back via a
/// cached TLS session/ticket even with a resumption-capable client.
#[tokio::test]
async fn sec_revoke_03_no_tls_resumption() {
    let h = start().await;
    let d = mint_ok(&h).await;
    let cfg = client(&h, Some(&d)); // rustls client has in-memory resumption enabled by default
    for _ in 0..2 {
        let mut s = tls_connect(h.service_addr(), cfg.clone()).await.unwrap();
        s.write_all(b"GET /v1/whoami HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        assert_eq!(
            s.get_ref().1.handshake_kind(),
            Some(rustls::HandshakeKind::Full)
        );
    }
    h.revoke_device(&d.id).await.unwrap();
    assert_tls_alert(
        &http(h.service_addr(), cfg, "GET", "/v1/whoami", &[], None).await,
        "CertificateRevoked",
    );
}

fn csr_body(token: &str) -> String {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    csr_body_with(token, &key, &[9u8; 32])
}

fn csr_body_with(token: &str, key: &KeyPair, commitment: &[u8; 32]) -> String {
    use base64::Engine;
    let mut p = CertificateParams::new(vec![]).unwrap();
    p.distinguished_name
        .push(rcgen::DnType::CommonName, "admin");
    let csr = p.serialize_request(key).unwrap();
    serde_json::to_string(&CsrRequest {
        pairing_token: token.into(),
        csr_der: base64::engine::general_purpose::STANDARD.encode(csr.der()),
        device_name: "Galaxy".into(),
        platform: "android".into(),
        client_commitment: b64url(commitment),
    })
    .unwrap()
}

fn pairing_client(qr: &QrPayload) -> Arc<ClientConfig> {
    Arc::new(pinned_client_config(&qr.server_key_fingerprint, None).unwrap())
}

/// Full pairing over the network: QR -> pinned TLS -> CSR + commitment -> server nonce -> reveal
/// -> same code on both sides -> PC approval -> certificate -> mTLS service access. Also: token reuse rejected (SEC-PAIR-01) and the pairing listener
/// shuts down after the certificate is delivered.
#[tokio::test]
async fn sec_pair_end_to_end_and_token_reuse() {
    let h = start().await;
    let phone = Phone::commit(&h).await;
    let (addr, pc, token) = (phone.addr, phone.client.clone(), phone.token.clone());

    // Reuse of the consumed token.
    let (s, body) = http(
        addr,
        pc.clone(),
        "POST",
        "/pair/v1/csr",
        &[],
        Some(&csr_body(&token)),
    )
    .await
    .unwrap();
    assert_eq!(s, 401, "{body}");
    assert!(body.contains("pairing.already_used"));

    assert_eq!(phone.status().await.status, "awaiting_reveal");
    let path = format!("/pair/v1/status/{}", phone.pairing_id);
    let hdr = [("x-agettalk-pairing-token", token.as_str())];
    // Without the token: refused.
    let (s, _) = http(addr, pc.clone(), "GET", &path, &[], None)
        .await
        .unwrap();
    assert_eq!(s, 401);

    // Reveal. A repeat (a lost response) gets the same answer.
    for _ in 0..2 {
        let ack = (200, r#"{"status":"pending_approval"}"#.to_string());
        assert_eq!(phone.reveal(&phone.nonce).await, ack);
    }
    assert_eq!(phone.status().await.status, "pending_approval");

    // The PC shows the code that the phone computes itself, then the owner approves.
    let pending = h.pending_pairing().unwrap();
    assert_eq!(pending.pairing_id, phone.pairing_id);
    assert_eq!(pending.sas, Some(phone.code().into()));
    let rec = phone.approve(&h).await.unwrap();
    let dev = phone.finish().await;
    assert_eq!(dev.id, rec.device_id);

    let (s, body) = http(
        h.service_addr(),
        client(&h, Some(&dev)),
        "GET",
        "/v1/whoami",
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(s, 200);
    assert!(body.contains(&rec.device_id));

    // A lost response can be fetched again, a limited number of times and with the token only.
    // Nothing else works, and then the listener closes.
    let (s, _) = http(addr, pc.clone(), "GET", &path, &[], None)
        .await
        .unwrap();
    assert_eq!(s, 401);
    let (s, body) = http(
        addr,
        pc.clone(),
        "POST",
        "/pair/v1/csr",
        &[],
        Some(&csr_body(&token)),
    )
    .await
    .unwrap();
    assert_eq!((s, body.as_str()), (410, r#"{"error":"pairing.closed"}"#));
    for _ in 0..bridge_security::policy::RESULT_MAX_REPEATS {
        let (s, body) = http(addr, pc.clone(), "GET", &path, &hdr, None)
            .await
            .unwrap();
        let again: StatusResponse = serde_json::from_str(&body).unwrap();
        assert_eq!((s, again.status.as_str()), (200, "approved"));
        assert_eq!(again.device_id.as_ref(), Some(&rec.device_id));
    }
    assert_refuses_connections(addr).await;
    assert!(h.devices()[0].revoked_at.is_none());
}

/// SEC-PAIR-11: before the reveal, the PC has no code to show, and approving is refused and
/// registers nothing, in memory or on disk. Rejecting still works.
#[tokio::test]
async fn sec_pair_11_approval_before_reveal_registers_nothing() {
    let dir = TestDir::new();
    let h = Bridge::start(config_in(&dir)).await.unwrap();
    let phone = Phone::commit(&h).await;
    let pending = h.pending_pairing().unwrap();
    assert_eq!(
        (&pending.pairing_id, &pending.sas),
        (&phone.pairing_id, &None)
    );
    assert!(matches!(
        phone.approve(&h).await,
        Err(ApproveError::Refused(ApproveRefusal::Changed))
    ));
    assert_eq!(phone.status().await.status, "awaiting_reveal");
    assert!(h.devices().is_empty());
    assert!(h.audit_log(10).await.unwrap().is_empty());
    h.reject_pairing(&phone.pairing_id).await.unwrap();
    // The right value comes too late: no code, and the phone can still learn the outcome.
    let (s, body) = phone.reveal(&phone.nonce).await;
    assert_eq!((s, body.as_str()), (410, r#"{"error":"pairing.closed"}"#));
    assert_eq!(h.pending_pairing(), None);
    assert!(phone.approve(&h).await.is_err());
    assert_eq!(phone.status().await.status, "rejected");
    h.shutdown().await;

    let h = Bridge::start(config_in(&dir)).await.unwrap();
    assert!(h.devices().is_empty(), "registered on disk");
    let log = h.audit_log(10).await.unwrap();
    assert!(log.iter().all(|e| e.event == AuditEvent::PairRejected));
    h.shutdown().await;
}

/// Open a pinned connection as the phone does and return the server's SPKI. Sends no HTTP.
async fn probe(p: &PairingSession) -> (TlsStream<TcpStream>, Vec<u8>) {
    let s = tls_connect(p.addr, pairing_client(&p.qr)).await.unwrap();
    let cert = s.get_ref().1.peer_certificates().unwrap()[0].clone();
    (s, cert_spki_der(&cert).unwrap())
}

/// PROTOCOL.md §2: the phone first connects without sending HTTP, only to read the server SPKI.
/// The only slot is free again well before the 10-second idle timeout once that connection
/// closes, with or without a TLS close. The SPKI is the same every time.
#[tokio::test]
async fn tls_probe_frees_its_slot_when_it_closes() {
    let h = start_with(BridgeConfig {
        max_pairing_connections: 1,
        ..test_config()
    })
    .await;
    let p = h.start_pairing().await.unwrap();
    let (mut held, spki) = probe(&p).await;
    for tls_close in [true, false, true, false] {
        // Control: there really is only one slot, and it is in use.
        assert!(tls_connect(p.addr, pairing_client(&p.qr)).await.is_err());
        if tls_close {
            held.shutdown().await.unwrap();
        }
        drop(held);
        held = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match tls_connect(p.addr, pairing_client(&p.qr)).await {
                    Ok(s) => break s,
                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        })
        .await
        .expect("slot not freed");
        let cert = &held.get_ref().1.peer_certificates().unwrap()[0];
        assert_eq!(cert_spki_der(cert).unwrap(), spki);
    }
}

/// Such connections are not failures and change nothing, before or during a pairing. A full
/// pairing works right after them (no waiting here), with the SPKI they returned.
#[tokio::test]
async fn tls_probe_is_not_a_failure_and_pairing_works_right_after() {
    let max = bridge_security::policy::PAIRING_MAX_FAILURES;
    let h = start_with(BridgeConfig {
        // This test is not about slots.
        max_pairing_connections: 64,
        ..test_config()
    })
    .await;
    let p = h.start_pairing().await.unwrap();
    let (first, spki) = probe(&p).await;
    drop(first);
    for _ in 0..max {
        assert_eq!(probe(&p).await.1, spki);
        assert_eq!(h.pending_pairing(), None);
    }
    let phone = Phone::commit_to(p, spki).await;
    let before = h.pending_pairing();
    for _ in 0..max {
        drop(tls_connect(phone.addr, phone.client.clone()).await.unwrap());
    }
    assert_eq!(h.pending_pairing(), before);
    // Exactly zero failures so far: all but one of the allowed ones are still available.
    for _ in 0..max - 1 {
        assert_eq!(phone.post_reveal(None, &phone.reveal_body()).await.0, 401);
    }
    assert_eq!(phone.status().await.status, "awaiting_reveal");

    assert_eq!(phone.reveal(&phone.nonce).await.0, 200);
    assert_eq!(h.pending_pairing().unwrap().sas, Some(phone.code().into()));
    phone.approve(&h).await.unwrap();
    let dev = phone.finish().await;
    assert_eq!(whoami(&h, client(&h, Some(&dev))).await.unwrap().0, 200);
}

/// The URLs in the QR code and in the approval carry a bracketed IPv6 host and the real port.
#[tokio::test]
async fn ipv6_host_is_bracketed_in_all_urls() {
    for host in ["::1", "[::1]"] {
        let h = start_with(BridgeConfig {
            advertised_host: host.into(),
            ..test_config()
        })
        .await;
        let p = h.start_pairing().await.unwrap();
        let service = format!("wss://[::1]:{}/v1/ws", h.service_addr().port());
        assert_eq!(p.qr.endpoint, service);
        assert_eq!(
            p.qr.pairing_endpoint,
            format!("https://[::1]:{}", p.addr.port())
        );
        h.cancel_pairing(p.session_id).unwrap();
        let phone = Phone::submit(&h).await;
        phone.approve(&h).await.unwrap();
        assert_eq!(phone.status().await.service_endpoint, Some(service));
    }
}

/// A bad name or host stops the start before the data directory is touched.
#[tokio::test]
async fn invalid_qr_settings_are_refused_at_start() {
    let dir = TestDir::new();
    let bad_name = BridgeConfig {
        server_name: "PC\u{202E}".into(),
        ..config_in(&dir)
    };
    let bad_host = BridgeConfig {
        advertised_host: "home:443".into(),
        ..config_in(&dir)
    };
    assert!(matches!(
        Bridge::start(bad_name).await,
        Err(StartError::Config(ConfigError::BadServerName))
    ));
    assert!(matches!(
        Bridge::start(bad_host).await,
        Err(StartError::Config(ConfigError::BadAdvertisedHost))
    ));
    assert!(!dir.0.data().exists());
}

/// SEC-PAIR-10 (network): revealing a value other than the committed one ends the pairing. The
/// right value no longer works, nothing can be approved, and the listener closes.
#[tokio::test]
async fn sec_pair_10_mismatched_reveal_ends_pairing() {
    let h = start().await;
    for revealed in [false, true] {
        let phone = Phone::commit(&h).await;
        if revealed {
            assert_eq!(phone.reveal(&phone.nonce).await.0, 200);
        }
        assert_eq!(h.pending_pairing().unwrap().sas.is_some(), revealed);
        let (s, body) = phone.reveal(&[0xEE; 32]).await;
        assert_eq!(s, 401);
        assert_eq!(body, r#"{"error":"pairing.commitment_mismatch"}"#);
        assert_eq!(h.pending_pairing(), None);
        assert!(phone.approve(&h).await.is_err());
        assert!(h.devices().is_empty());
        assert_listener_closes(&phone).await;
    }
}

/// Every refused reveal over the network, with its status and error code.
#[tokio::test]
async fn reveal_errors_over_http() {
    let h = start().await;
    let phone = Phone::commit(&h).await;
    let good = json!({"pairingId": phone.pairing_id, "clientNonce": b64url(&phone.nonce)});
    let with = |key: &str, value: Value| {
        let mut v = good.clone();
        v[key] = value;
        v.to_string()
    };
    let deep = format!("{}1{}", "[".repeat(5), "]".repeat(5));
    let too_large = with("clientNonce", "A".repeat(17 * 1024).into());
    let token = phone.token.as_str();
    for (body, status) in [
        ("", 400),
        ("{}", 400),
        (deep.as_str(), 400),
        (&with("clientNonce", "short".into()), 400),
        (
            &with("clientNonce", format!("{}B", "A".repeat(42)).into()),
            400,
        ),
        (&with("pairingToken", token.into()), 400),
        (&with("sas", "123456".into()), 400),
        (&too_large, 413),
        (&with("pairingId", "other".into()), 404),
    ] {
        let (s, text) = phone.post_reveal(Some(token), body).await;
        assert_eq!(s, status, "{body:.80}: {text}");
    }
    assert_eq!(phone.status().await.status, "awaiting_reveal");
    assert_eq!(h.pending_pairing().unwrap().sas, None);

    // Wrong or missing tokens are refused; however many there are, they end nothing
    // (SEC-DOS-04), and the right reveal still works.
    let (good, wrong) = (good.to_string(), b64url(&[0; 32]));
    for header in [None, Some("short"), Some(wrong.as_str())] {
        for _ in 0..3 {
            let (s, body) = phone.post_reveal(header, &good).await;
            let unauthorized = json!({"error": "pairing.unauthorized"}).to_string();
            assert_eq!((s, body), (401, unauthorized));
        }
    }
    assert_eq!(phone.status().await.status, "awaiting_reveal");
    assert_eq!(phone.reveal(&phone.nonce).await.0, 200);
    assert_eq!(h.pending_pairing().unwrap().sas, Some(phone.code().into()));
}

/// A request in the v1 format is refused and does not use up the token.
#[tokio::test]
async fn v1_pairing_request_rejected() {
    let h = start().await;
    let p = h.start_pairing().await.unwrap();
    let pc = pairing_client(&p.qr);
    let good = csr_body(&p.qr.pairing_token);
    let mut both: Value = serde_json::from_str(&good).unwrap();
    both["clientNonce"] = both["clientCommitment"].clone();
    let mut v1 = both.clone();
    v1.as_object_mut().unwrap().remove("clientCommitment");
    for (body, expected) in [(v1.to_string(), 400), (both.to_string(), 400), (good, 200)] {
        let (s, text) = http(p.addr, pc.clone(), "POST", "/pair/v1/csr", &[], Some(&body))
            .await
            .unwrap();
        assert_eq!(s, expected, "{text}");
        assert_eq!(h.pending_pairing().is_some(), expected == 200);
    }
}

/// SEC-PAIR-09: the pairing listener serves only /pair/v1/*; service routes are unreachable
/// there. And the service listener does not serve pairing routes.
#[tokio::test]
async fn sec_pair_09_listener_route_separation() {
    let h = start().await;
    let p = h.start_pairing().await.unwrap();
    let pc = pairing_client(&p.qr);
    for path in [
        "/v1/whoami",
        "/v1/ws",
        "/",
        "/pair/v1",
        "/pair/v1/",
        "/pair/v1/approve",
        "/pair/v1/reject",
        "/pair/v1/pending",
        "/pair/v1/status",
        "/pair/v1/csr/x",
        "/pair/v1/reveal/x",
        "/pair/v2/csr",
        "/pair/v1/../../v1/whoami",
    ] {
        for (method, body) in [("GET", None), ("POST", Some("{}"))] {
            let (s, _) = http(p.addr, pc.clone(), method, path, &[], body)
                .await
                .unwrap();
            assert_eq!(s, 404, "{method} {path}");
        }
    }
    // The three routes exist, each with one method only.
    for (method, path, expected) in [
        ("POST", "/pair/v1/csr", 400),
        ("GET", "/pair/v1/csr", 405),
        ("POST", "/pair/v1/reveal", 400),
        ("GET", "/pair/v1/reveal", 405),
        ("GET", "/pair/v1/status/x", 401),
        ("POST", "/pair/v1/status/x", 405),
    ] {
        let body = (method == "POST").then_some("{}");
        let (s, _) = http(p.addr, pc.clone(), method, path, &[], body)
            .await
            .unwrap();
        assert_eq!(s, expected, "{method} {path}");
    }
    // A WebSocket upgrade attempt against the pairing listener fails.
    assert!(ws_connect(p.addr, pc.clone()).await.is_err());
    // Service listener with a valid device: pairing routes don't exist there.
    let d = mint_ok(&h).await;
    let (s, _) = http(
        h.service_addr(),
        client(&h, Some(&d)),
        "POST",
        "/pair/v1/csr",
        &[],
        Some(&csr_body(&p.qr.pairing_token)),
    )
    .await
    .unwrap();
    assert_eq!(s, 404);
}

/// SEC-PAIR-03 (network): 5 replays of the token terminate the session and close the listener.
/// SEC-DOS-04: wrong tokens before them, more than five, end nothing.
#[tokio::test]
async fn sec_pair_03_lockout_closes_listener() {
    let h = start().await;
    let p = h.start_pairing().await.unwrap();
    let pc = pairing_client(&p.qr);
    let wrong =
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, [1u8; 32]);
    let addr = p.addr;
    let csr = |token: &str| {
        let body = csr_body(token);
        let pc = pc.clone();
        async move {
            let r = http(addr, pc, "POST", "/pair/v1/csr", &[], Some(&body)).await;
            r.map(|(status, _)| status)
        }
    };
    // Loopback is exempt from the per-source share, so all of them reach the session.
    for _ in 0..10 {
        assert_eq!(csr(&wrong).await, Ok(401));
    }
    assert_eq!(h.active_pairing(), Some(p.session_id));
    assert_eq!(csr(&p.qr.pairing_token).await, Ok(200));
    let mut statuses = vec![];
    for _ in 0..5 {
        statuses.push(csr(&p.qr.pairing_token).await.unwrap());
    }
    assert_eq!(statuses, vec![401, 401, 401, 401, 401]);
    // The token no longer works at all.
    let r = csr(&p.qr.pairing_token).await;
    assert!(matches!(r, Ok(410)) || r.is_err(), "{r:?}");
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(
        http(p.addr, pc, "GET", "/pair/v1/status/x", &[], None)
            .await
            .is_err(),
        "listener should be closed"
    );
}

/// SEC-AUTHZ-01: deviceId claims in envelope or payload that differ from the TLS principal are
/// rejected (auth.principal_mismatch) and not processed.
#[tokio::test]
async fn sec_authz_01_principal_mismatch_rejected() {
    let h = start().await;
    let d = mint_ok(&h).await;
    let victim = mint_ok(&h).await;
    let mut ws = ws_ready(&h, &d).await;

    let mut env = json!({"protocolVersion":1,"eventId":"e1","type":"room.list","clientRequestId":"c1",
                         "deviceId": victim.id, "payload":{}});
    ws.send(Message::Text(env.to_string().into()))
        .await
        .unwrap();
    let r = ws_next(&mut ws).await;
    assert_eq!(r["type"], "error");
    assert_eq!(r["payload"]["code"], "auth.principal_mismatch");

    ws.send(cmd(
        "approval.response",
        "c2",
        json!({"requestId":"r1","selectedOptionId":"once","actionDigest":"sha256:00","deviceId": victim.id}),
    ))
    .await
    .unwrap();
    let r = ws_next(&mut ws).await;
    assert_eq!(r["payload"]["code"], "auth.principal_mismatch");

    // Matching claim is fine.
    env["deviceId"] = json!(d.id);
    env["clientRequestId"] = json!("c3");
    ws.send(Message::Text(env.to_string().into()))
        .await
        .unwrap();
    assert_eq!(ws_next(&mut ws).await["type"], "room.list.result");
}

/// SEC-PROTO-01..03 + SEC-REPLAY-01 over a live WebSocket.
#[tokio::test]
async fn sec_proto_ws_validation_and_dedupe() {
    let h = start().await;
    let d = mint_ok(&h).await;
    let mut ws = ws_ready(&h, &d).await;

    ws.send(cmd("system.exec", "c1", json!({"cmd":"calc.exe"})))
        .await
        .unwrap();
    assert_eq!(
        ws_next(&mut ws).await["payload"]["code"],
        "proto.unknown_type"
    );

    ws.send(cmd(
        "room.create",
        "c2",
        json!({"name":"x","profileId":"p","executable":"cmd.exe"}),
    ))
    .await
    .unwrap();
    assert_eq!(ws_next(&mut ws).await["payload"]["code"], "proto.invalid");

    let deep = format!("{}{}", "[".repeat(64), "]".repeat(64));
    ws.send(Message::Text(
        format!(r#"{{"protocolVersion":1,"eventId":"e","type":"room.list","clientRequestId":"c3","payload":{{"x":{deep}}}}}"#).into(),
    ))
    .await
    .unwrap();
    assert_eq!(ws_next(&mut ws).await["payload"]["code"], "proto.invalid");

    ws.send(cmd("room.list", "dup", json!({}))).await.unwrap();
    assert_eq!(ws_next(&mut ws).await["type"], "room.list.result");
    ws.send(cmd("room.list", "dup", json!({}))).await.unwrap();
    assert_eq!(ws_next(&mut ws).await["payload"]["code"], "proto.duplicate");

    ws.send(cmd("room.list", "", json!({}))).await.unwrap();
    assert_eq!(ws_next(&mut ws).await["payload"]["code"], "proto.invalid");

    // `message.send` belongs to the AI rooms (PROTOCOL §11.3) and must name its room: without a
    // `roomId` it is malformed (§11.1).
    ws.send(cmd("message.send", "c4", json!({"text":"dir\r"})))
        .await
        .unwrap();
    assert_eq!(ws_next(&mut ws).await["payload"]["code"], "proto.invalid");
    // A room that is not an AI room this device may use, including one that does not exist, is
    // refused without saying which (§10.1, §11): nothing reaches any process.
    ws.send(cmd(
        "message.send",
        "c4b",
        json!({"roomId":"room-00000000000000000000000000000000","text":"dir\r"}),
    ))
    .await
    .unwrap();
    assert_eq!(ws_next(&mut ws).await["payload"]["code"], "perm.denied");

    // Oversized frame: connection is terminated, nothing processed.
    let big = "a".repeat(300 * 1024);
    let _ = ws
        .send(cmd("message.send", "c5", json!({"text": big})))
        .await;
    let code = ws_close_code(&mut ws, Duration::from_secs(5)).await;
    assert!(
        code.is_none() || code == Some(4413) || code == Some(1009),
        "{code:?}"
    );
}

/// SEC-APPR-01/02/07 over the WebSocket: digest change, replay and stale session rejected.
#[tokio::test]
async fn sec_appr_ws_digest_replay_stale() {
    let h = start().await;
    let d = mint_ok(&h).await;
    let st = h.state();
    st.set_current_session(CurrentSession {
        room_id: "room-1".into(),
        session_id: "s-1".into(),
        generation: 1,
    });
    let mut inputs = std::collections::HashMap::new();
    inputs.insert("once".to_string(), b"y\r".to_vec());
    inputs.insert("deny".to_string(), b"n\r".to_vec());
    let mk = |inputs: std::collections::HashMap<String, Vec<u8>>| NewApproval {
        room_id: "room-1".into(),
        session_id: "s-1".into(),
        generation: 1,
        source: ApprovalSource::Bridge,
        verification_level: VerificationLevel::Verified,
        title: "Start profile".into(),
        raw_excerpt: "claude --print".into(),
        options: vec![
            ApprovalOption {
                id: "once".into(),
                label: "allow".into(),
            },
            ApprovalOption {
                id: "deny".into(),
                label: "deny".into(),
            },
        ],
        inputs,
        expires_at: OffsetDateTime::now_utc() + time::Duration::seconds(60),
    };
    let req = st.approvals.create(mk(inputs.clone())).unwrap();
    let mut ws = ws_ready(&h, &d).await;

    let resp = |crid: &str, digest: &str, opt: &str| {
        cmd(
            "approval.response",
            crid,
            json!({"requestId": req.request_id, "selectedOptionId": opt, "actionDigest": digest}),
        )
    };
    ws.send(resp("a1", "sha256:0000", "once")).await.unwrap();
    assert_eq!(
        ws_next(&mut ws).await["payload"]["code"],
        "approval.digest_mismatch"
    );
    ws.send(resp("a2", &req.action_digest, "always"))
        .await
        .unwrap();
    assert_eq!(
        ws_next(&mut ws).await["payload"]["code"],
        "approval.invalid_option"
    );
    ws.send(resp("a3", &req.action_digest, "once"))
        .await
        .unwrap();
    let ok = ws_next(&mut ws).await;
    assert_eq!(ok["type"], "approval.resolved");
    assert_eq!(ok["payload"]["delivered"], false);
    ws.send(resp("a4", &req.action_digest, "once"))
        .await
        .unwrap();
    assert_eq!(
        ws_next(&mut ws).await["payload"]["code"],
        "approval.already_consumed"
    );

    // Process restarted (generation bump) -> older pending request is stale.
    let req2 = st.approvals.create(mk(inputs)).unwrap();
    st.set_current_session(CurrentSession {
        room_id: "room-1".into(),
        session_id: "s-1".into(),
        generation: 2,
    });
    ws.send(cmd(
        "approval.response",
        "a5",
        json!({"requestId": req2.request_id, "selectedOptionId": "once", "actionDigest": req2.action_digest}),
    ))
    .await
    .unwrap();
    assert_eq!(ws_next(&mut ws).await["payload"]["code"], "approval.stale");
}

/// SEC-EMERG-01: emergency lock cuts live connections (4408), refuses new ones and pairing.
#[tokio::test]
async fn sec_emerg_01_emergency_lock() {
    let h = start().await;
    let d = mint_ok(&h).await;
    let mut ws = ws_ready(&h, &d).await;
    assert_eq!(h.emergency_lock().await, Ok(1));
    assert_eq!(
        ws_close_code(&mut ws, Duration::from_secs(3)).await,
        Some(4408)
    );
    assert!(
        http(
            h.service_addr(),
            client(&h, Some(&d)),
            "GET",
            "/v1/whoami",
            &[],
            None
        )
        .await
        .is_err()
    );
    assert!(matches!(
        h.start_pairing().await,
        Err(PairingStartError::Refused(StartRefusal::EmergencyLocked))
    ));
    unlock(&h).await.unwrap();
    let (s, _) = http(
        h.service_addr(),
        client(&h, Some(&d)),
        "GET",
        "/v1/whoami",
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(s, 200);
}

/// SEC-NET-01 (daemon level): the daemon refuses to start on a non-loopback address unless
/// internet access is on (owner decision 2026-12-08). The "on" case is only validated, never
/// started: a test must not listen on every address of this PC.
#[tokio::test]
async fn sec_net_01_daemon_refuses_external_bind() {
    let mut c = test_config();
    c.service_addr = "0.0.0.0:0".parse().unwrap();
    assert!(matches!(
        Bridge::start(c.clone()).await,
        Err(StartError::Config(ConfigError::ExternalNotEnabled(_)))
    ));
    c.pairing_addr = "203.0.113.5:0".parse().unwrap();
    c.allow_external = true;
    // Internet access with the home-network limits (no /24 group share) is refused: only the
    // internet limits (what `apply_saved` sets) are accepted.
    assert_eq!(c.validate(), Err(ConfigError::LooseSourceLimits));
    use bridge_daemon::netpolicy::SourceLimits;
    c.service_sources = SourceLimits::SERVICE_INTERNET;
    c.pairing_sources = SourceLimits::PAIRING_INTERNET;
    assert_eq!(c.validate(), Ok(()));
}

/// SEC-EMERG-02 (M1): the emergency lock is part of every re-check (`authorize`), so the WS
/// periodic tick, each WS command, and each HTTP request all refuse a valid device while locked,
/// independent of whether its connection was registered in time to be cut.
#[tokio::test]
async fn sec_emerg_02_authorize_refuses_while_locked() {
    use bridge_daemon::state::AccessError;
    use bridge_security::device_cert::DevicePrincipal;
    let h = start().await;
    let d = mint_ok(&h).await;
    let principal = DevicePrincipal::from_cert_der(&d.cert).unwrap();
    assert!(
        h.state()
            .authorize(&principal, OffsetDateTime::now_utc())
            .is_ok()
    );
    h.emergency_lock().await.unwrap();
    assert_eq!(
        h.state()
            .authorize(&principal, OffsetDateTime::now_utc())
            .err(),
        Some(AccessError::EmergencyLocked)
    );
    // Registration is refused too: nothing can register after the lock and survive it.
    assert!(h.register_connection(&d.id, false).is_err());
    assert!(h.register_connection(&d.id, true).is_err());
    unlock(&h).await.unwrap();
    assert!(
        h.state()
            .authorize(&principal, OffsetDateTime::now_utc())
            .is_ok()
    );
}

/// SEC-DOS-WS-01 (M3): a device cannot hold more than MAX_WS_PER_DEVICE WebSockets.
#[tokio::test]
async fn sec_dos_ws_01_per_device_websocket_cap() {
    use bridge_daemon::conns::MAX_WS_PER_DEVICE;
    let h = start().await;
    let d = mint_ok(&h).await;
    let other = mint_ok(&h).await;
    let mut held = Vec::new();
    for _ in 0..MAX_WS_PER_DEVICE {
        held.push(ws_ready(&h, &d).await);
    }
    let Err(e) = ws_connect(h.service_addr(), client(&h, Some(&d))).await else {
        panic!("WebSocket beyond the per-device cap must be refused");
    };
    assert!(e.contains("429"), "{e}");
    // Other devices are unaffected.
    let _o = ws_ready(&h, &other).await;
    // Closing one frees a slot.
    let mut first = held.remove(0);
    first.close(None).await.unwrap();
    while first.next().await.is_some() {}
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        match ws_connect(h.service_addr(), client(&h, Some(&d))).await {
            Ok(_) => break,
            Err(_) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => panic!("slot not released: {e}"),
        }
    }
}

/// SEC-DOS-WS-02 (M3): upgraded WebSockets keep holding their listener slot, so
/// `max_service_connections` bounds live WebSockets too.
#[tokio::test]
async fn sec_dos_ws_02_websockets_count_against_listener_limit() {
    let h = start_with(BridgeConfig {
        max_service_connections: 2,
        ..test_config()
    })
    .await;
    let a = mint_ok(&h).await;
    let b = mint_ok(&h).await;
    let _wa = ws_ready(&h, &a).await;
    let mut wb = ws_ready(&h, &b).await;
    // Give a (regressed) server time to release the slots after the upgrade hand-off.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let r = http(
        h.service_addr(),
        client(&h, Some(&a)),
        "GET",
        "/v1/whoami",
        &[],
        None,
    )
    .await;
    assert!(r.is_err(), "third connection admitted: {r:?}");
    // Closing a WebSocket frees its slot.
    wb.close(None).await.unwrap();
    while wb.next().await.is_some() {}
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let r = http(
            h.service_addr(),
            client(&h, Some(&a)),
            "GET",
            "/v1/whoami",
            &[],
            None,
        )
        .await;
        match r {
            Ok((200, _)) => break,
            _ if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            other => panic!("slot not released: {other:?}"),
        }
    }
}

/// L6: the accept loop's per-source limit, on loopback with its exemption turned off (no other
/// address is ever bound in tests). A WebSocket keeps its source's place for its whole life;
/// once it ends, the place is free again.
#[tokio::test]
async fn per_source_place_is_held_by_a_websocket_and_freed_when_it_ends() {
    use bridge_daemon::netpolicy::SourceLimits;
    let h = start_with(BridgeConfig {
        service_sources: SourceLimits {
            per_source: 1,
            exempt_loopback: false,
            ..SourceLimits::SERVICE
        },
        ..test_config()
    })
    .await;
    let a = mint_ok(&h).await;
    let mut ws = ws_ready(&h, &a).await;
    // Give a (regressed) server time to release the place after the upgrade hand-off.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let whoami = || {
        http(
            h.service_addr(),
            client(&h, Some(&a)),
            "GET",
            "/v1/whoami",
            &[],
            None,
        )
    };
    // Dropped right after accept(), before TLS: no HTTP answer at all.
    let r = whoami().await;
    assert!(r.is_err(), "a second connection from the source: {r:?}");
    ws.close(None).await.unwrap();
    while ws.next().await.is_some() {}
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        match whoami().await {
            Ok((200, _)) => break,
            _ if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            other => panic!("the source's place was not given back: {other:?}"),
        }
    }
}

/// L6: the pairing listener's per-source share of wrong tokens, end to end over TLS (loopback
/// counted, as a host on the network would be). Two wrong tokens get `401`; from then on the
/// source gets `429` and the pairing manager never sees it, so the owner's session stays open.
#[tokio::test]
async fn sec_pair_wrong_tokens_from_one_source_get_429_and_leave_the_session_open() {
    use bridge_daemon::netpolicy::SourceLimits;
    let h = start_with(BridgeConfig {
        pairing_sources: SourceLimits {
            exempt_loopback: false,
            ..SourceLimits::PAIRING
        },
        ..test_config()
    })
    .await;
    let p = h.start_pairing().await.unwrap();
    let pc = pairing_client(&p.qr);
    let wrong =
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, [1u8; 32]);
    let mut statuses = vec![];
    for _ in 0..5 {
        let (status, body) = http(
            p.addr,
            pc.clone(),
            "POST",
            "/pair/v1/csr",
            &[],
            Some(&csr_body(&wrong)),
        )
        .await
        .unwrap();
        if status == 429 {
            assert!(body.contains("rate.limited"), "{body}");
        }
        statuses.push(status);
    }
    assert_eq!(statuses, vec![401, 401, 429, 429, 429]);
    // Wrong tokens never end it (SEC-DOS-04); the share only keeps this host away.
    assert_eq!(h.active_pairing(), Some(p.session_id));
}

/// C5 (SEC-DOS-06): WebSocket commands that are not room commands count per device, over all
/// its WebSockets. Past the limit each gets `error rate.limited` with its request id; room
/// commands still work, and so does another device.
#[tokio::test]
async fn sec_dos_06_websocket_commands_are_limited_per_device() {
    use bridge_daemon::netpolicy::DEVICE_COMMANDS;
    let h = start().await;
    let d = mint_ok(&h).await;
    let other = mint_ok(&h).await;
    let mut first = ws_ready(&h, &d).await;
    let mut second = ws_ready(&h, &d).await;
    let half = DEVICE_COMMANDS.max / 2;
    for (w, (ws, n)) in [
        (&mut first, half),
        (&mut second, DEVICE_COMMANDS.max - half),
    ]
    .into_iter()
    .enumerate()
    {
        for i in 0..n {
            ws.send(cmd("exec.profile.list", &format!("c-{w}-{i}"), json!({})))
                .await
                .unwrap();
            let r = ws_next(ws).await;
            assert_ne!(r["payload"]["code"], "rate.limited", "{r}");
        }
    }
    for (w, ws) in [&mut first, &mut second].into_iter().enumerate() {
        ws.send(cmd("exec.profile.list", "over", json!({})))
            .await
            .unwrap();
        let r = ws_next(ws).await;
        assert_eq!(r["type"], "error");
        assert_eq!(r["payload"]["code"], "rate.limited", "{r}");
        assert_eq!(r["clientRequestId"], "over");
        // Room commands are not counted here (request ids are per device: one each).
        let rooms = format!("rooms-{w}");
        ws.send(cmd("room.list", &rooms, json!({}))).await.unwrap();
        let r = ws_next(ws).await;
        assert_eq!(r["type"], "room.list.result", "{r}");
    }
    let mut third = ws_ready(&h, &other).await;
    third
        .send(cmd("exec.profile.list", "fine", json!({})))
        .await
        .unwrap();
    assert_ne!(ws_next(&mut third).await["payload"]["code"], "rate.limited");
}

/// C5 (SEC-DOS-07): HTTP requests count per device over all its connections, and per source
/// (here loopback, with its exemption off). Past either share: `429 rate.limited`.
#[tokio::test]
async fn sec_dos_07_http_requests_are_limited_per_device_and_per_source() {
    use bridge_daemon::netpolicy::{DEVICE_HTTP_REQUESTS, SourceLimits};
    let h = start().await;
    let d = mint_ok(&h).await;
    for _ in 0..DEVICE_HTTP_REQUESTS.max {
        assert_eq!(whoami(&h, client(&h, Some(&d))).await.unwrap().0, 200);
    }
    let (status, body) = whoami(&h, client(&h, Some(&d))).await.unwrap();
    assert_eq!(
        (status, body.as_str()),
        (429, r#"{"error":"rate.limited"}"#)
    );
    let other = mint_ok(&h).await;
    assert_eq!(whoami(&h, client(&h, Some(&other))).await.unwrap().0, 200);

    let h = start_with(BridgeConfig {
        service_sources: SourceLimits {
            per_source_requests: 3,
            exempt_loopback: false,
            ..SourceLimits::SERVICE
        },
        ..test_config()
    })
    .await;
    let devices = [mint_ok(&h).await, mint_ok(&h).await];
    let mut statuses = vec![];
    for n in 0..5 {
        let dev = &devices[n % 2];
        statuses.push(whoami(&h, client(&h, Some(dev))).await.unwrap().0);
    }
    assert_eq!(statuses, [200, 200, 200, 429, 429]);
}

/// SEC-PAIR-DOS-01 (L2): a slow-body client on the pairing listener is answered 408 (with the
/// usual error body) after the request timeout instead of holding a pairing slot for the whole pairing window.
#[tokio::test]
async fn sec_pair_dos_01_slow_body_times_out() {
    let h = start_with(BridgeConfig {
        pairing_request_timeout: Duration::from_millis(500),
        ..test_config()
    })
    .await;
    let p = h.start_pairing().await.unwrap();
    let mut s = tls_connect(p.addr, pairing_client(&p.qr)).await.unwrap();
    s.write_all(
        b"POST /pair/v1/csr HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n\
          Content-Length: 1000\r\n\r\n{\"pairingToken\":",
    )
    .await
    .unwrap();
    s.flush().await.unwrap();
    let mut resp = String::new();
    let read = async {
        let mut buf = [0u8; 1024];
        while !resp.ends_with('}') {
            match s.read(&mut buf).await {
                Ok(n) if n > 0 => resp.push_str(&String::from_utf8_lossy(&buf[..n])),
                _ => break,
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), read)
        .await
        .expect("slow-body request was not timed out");
    assert!(resp.starts_with("HTTP/1.1 408"), "{resp:?}");
    assert!(
        resp.ends_with("\r\n\r\n{\"error\":\"pairing.timeout\"}"),
        "{resp:?}"
    );
}

/// SEC-DOS-WS-03 (F1): a half-open WebSocket (client upgraded, then went silent without FIN and
/// never answers pings) is closed after `ws_idle_timeout`, releasing both its per-device WS slot
/// and its listener permit. A live client that keeps reading (answering pings) is not closed.
#[tokio::test]
async fn sec_dos_ws_03_idle_half_open_websocket_released() {
    use bridge_daemon::conns::MAX_WS_PER_DEVICE;
    let h = start_with(BridgeConfig {
        recheck_interval: Duration::from_millis(100),
        ws_idle_timeout: Duration::from_millis(300),
        // Exactly enough permits for the silent sockets + one live socket + one probe.
        max_service_connections: MAX_WS_PER_DEVICE + 2,
        ..test_config()
    })
    .await;
    let d = mint_ok(&h).await;
    let other = mint_ok(&h).await;
    let mut live = ws_ready(&h, &other).await;
    // Silent clients: keep the stream (no FIN) but never poll it again, so pings go unanswered.
    let mut silent = Vec::new();
    for _ in 0..MAX_WS_PER_DEVICE {
        silent.push(ws_ready(&h, &d).await);
    }
    let Err(e) = ws_connect(h.service_addr(), client(&h, Some(&d))).await else {
        panic!("cap must be reached first");
    };
    assert!(e.contains("429"), "{e}");

    // The live client keeps reading for well past the idle limit and must not be closed.
    let until = tokio::time::Instant::now() + Duration::from_millis(1000);
    loop {
        match tokio::time::timeout_at(until, live.next()).await {
            Err(_) => break,
            Ok(Some(Ok(Message::Close(c)))) => panic!("live websocket closed: {c:?}"),
            Ok(Some(Ok(_))) => continue,
            Ok(other) => panic!("live websocket ended: {other:?}"),
        }
    }

    // By now the silent sockets are past the idle limit: a new WS from the same device works.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut fresh = loop {
        match ws_connect(h.service_addr(), client(&h, Some(&d))).await {
            Ok(ws) => break ws,
            Err(_) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => panic!("half-open websockets still hold their slots: {e}"),
        }
    };
    assert_eq!(ws_next(&mut fresh).await["type"], "hello");
    drop(silent);
}

/// SEC-EMERG-03 (F2): while the emergency lock is active the pairing HTTP handlers refuse (503)
/// even if the listener is still reachable, a reveal has no effect, the PC cannot approve a
/// pending pairing, and a new pairing listener cannot be started.
#[tokio::test]
async fn sec_emerg_03_pairing_refused_while_locked() {
    let h = start().await;
    let phone = Phone::commit(&h).await;
    let (addr, pc) = (phone.addr, phone.client.clone());

    // State-level lock only: the listener stays up, so the handlers themselves are exercised.
    h.memory_only_lock()();
    let path = format!("/pair/v1/status/{}", phone.pairing_id);
    let hdr = [("x-agettalk-pairing-token", phone.token.as_str())];
    let (s, body) = http(addr, pc.clone(), "GET", &path, &hdr, None)
        .await
        .unwrap();
    assert_eq!(s, 503, "{body}");
    assert!(body.contains("emergency.locked"), "{body}");
    let (s, body) = http(
        addr,
        pc,
        "POST",
        "/pair/v1/csr",
        &[],
        Some(&csr_body(&phone.token)),
    )
    .await
    .unwrap();
    assert_eq!(s, 503, "{body}");
    // Neither the right value nor a wrong one reaches the session.
    for nonce in [phone.nonce, [0xEE; 32]] {
        let (s, body) = phone.reveal(&nonce).await;
        assert_eq!(s, 503, "{body}");
        assert!(body.contains("emergency.locked"), "{body}");
    }

    let pending = h.pending_pairing().expect("pairing still pending");
    assert_eq!(pending.sas, None);
    assert!(matches!(
        h.approve_pairing(&pending.pairing_id, OffsetDateTime::now_utc())
            .await,
        Err(ApproveError::Refused(ApproveRefusal::EmergencyLocked))
    ));
    assert!(h.pending_pairing().is_some(), "approval must not happen");
    assert!(h.devices().is_empty());
    assert!(matches!(
        h.start_pairing().await,
        Err(PairingStartError::Refused(StartRefusal::EmergencyLocked))
    ));
}

/// A real emergency lock (not just the flag) at any stage ends the pairing for good, also after
/// it is lifted.
#[tokio::test]
async fn sec_emerg_03_lock_ends_pairing_at_every_stage() {
    let h = start().await;
    for revealed in [false, true] {
        let phone = Phone::commit(&h).await;
        if revealed {
            assert_eq!(phone.reveal(&phone.nonce).await.0, 200);
        }
        h.emergency_lock().await.unwrap();
        assert_eq!(h.pending_pairing(), None);
        unlock(&h).await.unwrap();
        assert_eq!(h.pending_pairing(), None);
        assert!(matches!(
            phone.approve(&h).await,
            Err(ApproveError::Refused(ApproveRefusal::Changed))
        ));
        assert!(h.devices().is_empty());
        assert_listener_closes(&phone).await;
    }
}

// ---------------------------------------------------------------- persistence (SEC-DATA, SEC-KEY)

fn config_in(dir: &TestDir) -> BridgeConfig {
    BridgeConfig {
        data_dir: Some(dir.0.data()),
        record_root: Some(dir.0.record_root()),
        ..test_config()
    }
}

/// Start a bridge whose storage fails at `point` while the returned switch is on.
async fn start_failing(dir: &TestDir, point: FaultPoint) -> (BridgeHandle, Arc<AtomicBool>) {
    let on = Arc::new(AtomicBool::new(false));
    let flag = on.clone();
    let h = Bridge::start_with_store(config_in(dir), |o| {
        o.fault_hook = Some(Arc::new(move |p| {
            if p == point && flag.load(Ordering::SeqCst) {
                return Err(std::io::Error::other("injected disk failure"));
            }
            Ok(())
        }));
    })
    .await
    .unwrap();
    (h, on)
}

async fn whoami(h: &BridgeHandle, cfg: Arc<ClientConfig>) -> Result<(u16, String), String> {
    http(h.service_addr(), cfg, "GET", "/v1/whoami", &[], None).await
}

/// Lift the current lock, as an owner who has just seen it would.
async fn unlock(h: &BridgeHandle) -> Result<(), String> {
    match h.emergency_unlock(h.lock_view().epoch).await {
        Ok(UnlockOutcome::Unlocked) => Ok(()),
        Ok(outcome) => Err(format!("accepted: {outcome:?}")),
        Err(refusal) => Err(format!("refused: {refusal:?}")),
    }
}

/// A regression must fail the test, not hang it.
async fn within<F: Future>(f: F) -> F::Output {
    tokio::time::timeout(Duration::from_secs(10), f)
        .await
        .expect("timed out")
}

/// Wait, with a limit, until nothing listens on `addr`. Binding tells at once, even while
/// accepted connections are still open. Connecting would not do: on Windows it takes about 2 s
/// to be refused, which is as long as a listener gives its connections to finish.
async fn assert_refuses_connections(addr: SocketAddr) {
    within(async {
        while std::net::TcpListener::bind(addr).is_err() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
}

/// Simulate a restart that loses unsaved state: force the shutdown as the owner would, and wait
/// until the data directory is free.
async fn force_restart(h: BridgeHandle) {
    h.begin_shutdown();
    let mut changed = h.watch_changes();
    let view = within(async {
        loop {
            changed.borrow_and_update();
            let view = h.shutdown_view();
            if view.phase == ShutdownPhase::BlockedUnsaved {
                break view;
            }
            changed.changed().await.unwrap();
        }
    })
    .await;
    // Nothing is running, so the shutdown task then closes the store.
    let closed = h.hooks().pause_next(HookPoint::StoreClosed);
    h.force_shutdown(view.unsaved_revision).unwrap();
    assert_eq!(within(h.shutdown()).await.phase, ShutdownPhase::Forced);
    within(closed.reached).await.unwrap();
}

/// A loopback address with a port that was free a moment ago, to test rebinding.
fn fixed_addr() -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
}

/// F3: a session that ends normally while the final response is on its way does not cut it off.
/// New connections are refused in the meantime. Lock, revocation and shutdown do cut it off.
/// The certificate was already put into the response, so only the revocation revokes the device.
#[tokio::test]
async fn f3_final_response_survives_a_normal_end_but_not_a_cut() {
    for how in ["cancel", "lock", "revoke", "shutdown"] {
        let h = start().await;
        let phone = Phone::submit(&h).await;
        let id = phone.approve(&h).await.unwrap().device_id;
        let built = h.hooks().pause_next(HookPoint::StatusBuilt);
        let (addr, pc) = (phone.addr, phone.client.clone());
        let (token, path) = (
            phone.token.clone(),
            format!("/pair/v1/status/{}", phone.pairing_id),
        );
        let response = tokio::spawn(async move {
            let hdr = [("x-agettalk-pairing-token", token.as_str())];
            http(addr, pc, "GET", &path, &hdr, None).await
        });
        within(built.reached).await.unwrap();
        let started = std::time::Instant::now();
        match how {
            "cancel" => {
                // The result is out, so there is no active session and nothing to withdraw.
                assert_eq!(h.active_pairing(), None);
                assert!(h.cancel_pairing(phone.session_id).unwrap().is_empty());
            }
            "lock" => drop(h.lock_now()),
            "revoke" => drop(h.begin_revoke(&id).unwrap()),
            _ => drop(h.begin_shutdown()),
        }
        assert_refuses_connections(addr).await;
        if how == "cancel" {
            drop(built.release);
            let (s, body) = within(response).await.unwrap().unwrap();
            assert_eq!(s, 200, "{body}");
            let st: StatusResponse = serde_json::from_str(&body).unwrap();
            assert!(st.certificate_der.is_some());
        } else {
            // Still paused: only the cut can end the connection.
            let r = within(response).await.unwrap();
            assert!(r.is_err(), "{how}: {r:?}");
            // A drain would also end it, but only after its full 2 s.
            let took = started.elapsed();
            assert!(took < Duration::from_secs(2), "{how}: {took:?}");
            drop(built.release);
        }
        let revoked = h.devices()[0].revoked_at.is_some();
        assert_eq!(revoked, how == "revoke", "{how}");
        // The save of the lock or revocation may still hold the store.
        assert_eq!(within(h.shutdown()).await.phase, ShutdownPhase::Closed);
    }
}

/// F3: the final response also survives the watchdog, which closes the listener on its own once
/// the session has ended (here, after the rejection was put into the response).
#[tokio::test]
async fn f3_rejection_survives_the_watchdog() {
    let h = start().await;
    let phone = Phone::submit(&h).await;
    h.reject_pairing(&phone.pairing_id).await.unwrap();
    let built = h.hooks().pause_next(HookPoint::StatusBuilt);
    let (status, ()) = within(async {
        tokio::join!(phone.status(), async {
            built.reached.await.unwrap();
            assert_refuses_connections(phone.addr).await;
            drop(built.release);
        })
    })
    .await;
    assert_eq!(status.status, "rejected");
}

/// F7 and start serialisation, on a fixed port. While the old listener still has a response in
/// progress, two new starts wait for it. Then exactly one of them gets the port, and the other
/// finds its session active. Neither fails with a bind error.
#[tokio::test]
async fn f7_concurrent_starts_wait_for_the_port_and_only_one_wins() {
    let addr = fixed_addr();
    let h = start_with(BridgeConfig {
        pairing_addr: addr,
        ..test_config()
    })
    .await;
    let phone = Phone::submit(&h).await;
    assert!(matches!(
        within(h.start_pairing()).await,
        Err(PairingStartError::Refused(StartRefusal::PairingActive))
    ));
    assert_eq!(phone.status().await.status, "pending_approval");
    let built = h.hooks().pause_next(HookPoint::StatusBuilt);
    let ((), ()) = within(async {
        tokio::join!(
            async {
                assert_eq!(phone.status().await.status, "pending_approval");
            },
            async {
                built.reached.await.unwrap();
                h.cancel_pairing(phone.session_id).unwrap();
                let (mut a, mut b) = (Box::pin(h.start_pairing()), Box::pin(h.start_pairing()));
                assert!(futures_util::poll!(&mut a).is_pending(), "did not wait");
                assert!(futures_util::poll!(&mut b).is_pending(), "did not wait");
                drop(built.release);
                let (a, b) = tokio::join!(a, b);
                let (won, lost) = match (a, b) {
                    (Ok(won), Err(lost)) | (Err(lost), Ok(won)) => (won, lost),
                    (a, b) => panic!("{:?} / {:?}", a.err(), b.err()),
                };
                assert!(
                    matches!(lost, PairingStartError::Failed(StartFailure::PairingActive)),
                    "{lost}"
                );
                assert_eq!(won.addr, addr);
                assert_eq!(h.active_pairing(), Some(won.session_id));
                // The old session's id does not affect the new session.
                assert_eq!(
                    h.cancel_pairing(phone.session_id).err(),
                    Some(PairingError::NotFound)
                );
                drop(tls_connect(addr, pairing_client(&won.qr)).await.unwrap());
                h.cancel_pairing(won.session_id).unwrap();
            }
        )
    })
    .await;

    // Quick restarts, with an idle connection left open each time.
    for _ in 0..5 {
        let p = within(h.start_pairing()).await.unwrap();
        let idle = tls_connect(addr, pairing_client(&p.qr)).await.unwrap();
        h.cancel_pairing(p.session_id).unwrap();
        let next = within(h.start_pairing()).await.unwrap();
        h.cancel_pairing(next.session_id).unwrap();
        drop(idle);
    }
}

/// F3/F7: a request that never finishes holds up the next start for a limited time only.
#[tokio::test]
async fn f7_stuck_request_delays_the_next_start_for_a_limited_time() {
    let h = start_with(BridgeConfig {
        pairing_addr: fixed_addr(),
        ..test_config()
    })
    .await;
    let phone = Phone::submit(&h).await;
    let built = h.hooks().pause_next(HookPoint::StatusBuilt);
    let path = format!("/pair/v1/status/{}", phone.pairing_id);
    let hdr = [("x-agettalk-pairing-token", phone.token.as_str())];
    let stuck = http(phone.addr, phone.client.clone(), "GET", &path, &hdr, None);
    let (stuck, ()) = within(async {
        tokio::join!(stuck, async {
            built.reached.await.unwrap();
            h.cancel_pairing(phone.session_id).unwrap();
            h.start_pairing().await.unwrap();
        })
    })
    .await;
    assert!(stuck.is_err(), "{stuck:?}");
    drop(built.release);
}

/// Lock and cancel do not wait for a start that is itself waiting for the old listener. The
/// start then fails, and nothing is left open.
#[tokio::test]
async fn lock_and_cancel_do_not_wait_for_a_start() {
    let h = start_with(BridgeConfig {
        pairing_addr: fixed_addr(),
        ..test_config()
    })
    .await;
    let phone = Phone::submit(&h).await;
    let built = h.hooks().pause_next(HookPoint::StatusBuilt);
    let path = format!("/pair/v1/status/{}", phone.pairing_id);
    let hdr = [("x-agettalk-pairing-token", phone.token.as_str())];
    let held = http(phone.addr, phone.client.clone(), "GET", &path, &hdr, None);
    let (held, ()) = within(async {
        tokio::join!(held, async {
            built.reached.await.unwrap();
            h.cancel_pairing(phone.session_id).unwrap();
            let mut start = Box::pin(h.start_pairing());
            assert!(futures_util::poll!(&mut start).is_pending());
            // Neither of these can be waiting: they are not async.
            assert_eq!(
                h.cancel_pairing(phone.session_id).err(),
                Some(PairingError::Closed)
            );
            let lock = h.lock_now();
            assert!(h.is_emergency_locked());
            assert!(matches!(
                start.await,
                Err(PairingStartError::Failed(StartFailure::EmergencyLocked))
            ));
            lock.saved().await.unwrap();
        })
    })
    .await;
    assert!(held.is_err(), "the lock did not cut it off: {held:?}");
    assert_eq!(h.active_pairing(), None);
    assert_refuses_connections(phone.addr).await;
}

/// A shutdown closes open WebSockets (1001) and refuses new connections at once, without waiting
/// for a save that is in progress.
#[tokio::test]
async fn shutdown_cuts_the_network_at_once() {
    let h = start_with(BridgeConfig {
        recheck_interval: Duration::from_secs(30),
        ws_idle_timeout: Duration::from_secs(60),
        ..test_config()
    })
    .await;
    let d = mint_ok(&h).await;
    let other = mint_ok(&h).await;
    let mut ws = ws_ready(&h, &d).await;
    let save = h.hooks().pause_next(HookPoint::RevocationSave);
    let revoke = h.begin_revoke(&other.id).unwrap();
    within(save.reached).await.unwrap();
    assert_eq!(h.begin_shutdown().phase, ShutdownPhase::Draining);
    assert_eq!(
        ws_close_code(&mut ws, Duration::from_secs(5)).await,
        Some(1001)
    );
    assert_refuses_connections(h.service_addr()).await;
    assert_eq!(h.shutdown_view().phase, ShutdownPhase::Draining);
    drop(save.release);
    assert_eq!(within(revoke.saved()).await, Ok(RevokeResult::Revoked));
    assert_eq!(within(h.shutdown()).await.phase, ShutdownPhase::Closed);
}

async fn assert_listener_closes(phone: &Phone) {
    tokio::time::sleep(Duration::from_millis(600)).await;
    let r = http(
        phone.addr,
        phone.client.clone(),
        "GET",
        "/pair/v1/status/x",
        &[],
        None,
    )
    .await;
    assert!(r.is_err(), "pairing listener should be closed: {r:?}");
}

/// A phone in the middle of pairing.
struct Phone {
    session_id: uuid::Uuid,
    addr: SocketAddr,
    client: Arc<ClientConfig>,
    token: String,
    pairing_id: String,
    key: KeyPair,
    bridge_id: String,
    server_spki: Vec<u8>,
    nonce: [u8; 32],
    server_nonce: [u8; 32],
}

impl Phone {
    /// Open pairing on the bridge and send a CSR and commitment over the network.
    async fn commit(h: &BridgeHandle) -> Self {
        let p = h.start_pairing().await.unwrap();
        Self::commit_to(p, h.state().identity.server_spki_der()).await
    }

    async fn commit_to(p: PairingSession, server_spki: Vec<u8>) -> Self {
        let client = pairing_client(&p.qr);
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let nonce = bridge_security::rng::random_bytes().unwrap();
        let commitment = compute_commitment(
            &p.qr.bridge_id,
            &server_spki,
            &key.subject_public_key_info(),
            &nonce,
        );
        let body = csr_body_with(&p.qr.pairing_token, &key, &commitment);
        let (s, body) = http(
            p.addr,
            client.clone(),
            "POST",
            "/pair/v1/csr",
            &[],
            Some(&body),
        )
        .await
        .unwrap();
        assert_eq!(s, 200, "{body}");
        let resp: CsrResponse = serde_json::from_str(&body).unwrap();
        Self {
            session_id: p.session_id,
            addr: p.addr,
            client,
            token: p.qr.pairing_token,
            pairing_id: resp.pairing_id,
            key,
            bridge_id: p.qr.bridge_id,
            server_spki,
            nonce,
            server_nonce: bridge_security::rng::b64url_decode_32(&resp.server_nonce).unwrap(),
        }
    }

    /// Commit and reveal, so that the owner can approve.
    async fn submit(h: &BridgeHandle) -> Self {
        let phone = Self::commit(h).await;
        let (s, body) = phone.reveal(&phone.nonce).await;
        assert_eq!(s, 200, "{body}");
        phone
    }

    async fn reveal(&self, nonce: &[u8; 32]) -> (u16, String) {
        let body = self.reveal_body_with(nonce);
        self.post_reveal(Some(&self.token), &body).await
    }

    fn reveal_body(&self) -> String {
        self.reveal_body_with(&self.nonce)
    }

    fn reveal_body_with(&self, nonce: &[u8; 32]) -> String {
        serde_json::to_string(&RevealRequest {
            pairing_id: self.pairing_id.clone(),
            client_nonce: b64url(nonce),
        })
        .unwrap()
    }

    async fn post_reveal(&self, token: Option<&str>, body: &str) -> (u16, String) {
        let hdr: Vec<_> = token
            .map(|t| ("x-agettalk-pairing-token", t))
            .into_iter()
            .collect();
        http(
            self.addr,
            self.client.clone(),
            "POST",
            "/pair/v1/reveal",
            &hdr,
            Some(body),
        )
        .await
        .unwrap()
    }

    /// The code as the phone computes it.
    fn code(&self) -> String {
        compute_sas(
            &self.bridge_id,
            &self.server_spki,
            &self.key.subject_public_key_info(),
            &self.nonce,
            &self.server_nonce,
        )
    }

    async fn status(&self) -> StatusResponse {
        let path = format!("/pair/v1/status/{}", self.pairing_id);
        let hdr = [("x-agettalk-pairing-token", self.token.as_str())];
        let (s, body) = http(self.addr, self.client.clone(), "GET", &path, &hdr, None)
            .await
            .unwrap();
        assert_eq!(s, 200, "{body}");
        serde_json::from_str(&body).unwrap()
    }

    async fn approve(&self, h: &BridgeHandle) -> Result<DeviceRecord, ApproveError> {
        h.approve_pairing(&self.pairing_id, OffsetDateTime::now_utc())
            .await
    }

    /// Fetch the issued certificate.
    async fn finish(self) -> Device {
        use base64::Engine;
        let st = self.status().await;
        assert_eq!(st.status, "approved");
        let cert = base64::engine::general_purpose::STANDARD
            .decode(st.certificate_der.unwrap())
            .unwrap();
        Device {
            id: st.device_id.unwrap(),
            cert: CertificateDer::from(cert),
            key_der: self.key.serialize_der(),
        }
    }
}

/// SEC-DATA-03 / SEC-REVOKE-04: after a restart the bridge has the same id, pin and CA. A phone
/// paired before still connects using the *old* pin and certificate, and a phone revoked before
/// is still refused in the TLS handshake. A new phone can still be paired.
#[tokio::test]
async fn sec_data_03_restart_keeps_identity_devices_and_revocation() {
    let dir = TestDir::new();
    let h = Bridge::start(config_in(&dir)).await.unwrap();
    assert!(h.is_first_run());
    let (id, pin) = (h.bridge_id().to_string(), h.server_fingerprint());
    let ca = h.state().identity.device_ca().cert_der().clone();
    let mut paired = Vec::new();
    for _ in 0..2 {
        let phone = Phone::submit(&h).await;
        phone.approve(&h).await.unwrap();
        paired.push(phone.finish().await);
    }
    let (good, lost) = (&paired[0], &paired[1]);
    // Built once, with the pin from before the restart, and reused afterwards.
    let good_client = client(&h, Some(good));
    let lost_client = client(&h, Some(lost));
    assert_eq!(whoami(&h, good_client.clone()).await.unwrap().0, 200);
    assert_eq!(whoami(&h, lost_client.clone()).await.unwrap().0, 200);
    assert_eq!(h.revoke_device(&lost.id).await, Ok(RevokeResult::Revoked));
    h.shutdown().await;

    for _ in 0..2 {
        let h = Bridge::start(config_in(&dir)).await.unwrap();
        assert!(!h.is_first_run());
        assert_eq!(h.bridge_id(), id);
        assert_eq!(h.server_fingerprint(), pin);
        assert_eq!(h.state().identity.device_ca().cert_der(), &ca);
        let (s, body) = whoami(&h, good_client.clone()).await.unwrap();
        assert_eq!(s, 200);
        assert!(body.contains(&good.id));
        assert_tls_alert(&whoami(&h, lost_client.clone()).await, "CertificateRevoked");
        assert_eq!(
            h.revoke_device(&lost.id).await,
            Ok(RevokeResult::AlreadyRevoked)
        );
        h.shutdown().await;
    }
    let h = Bridge::start(config_in(&dir)).await.unwrap();
    let phone = Phone::submit(&h).await;
    phone.approve(&h).await.unwrap();
    let fresh = phone.finish().await;
    assert_eq!(whoami(&h, client(&h, Some(&fresh))).await.unwrap().0, 200);
    let events: Vec<_> = h
        .audit_log(100)
        .await
        .unwrap()
        .into_iter()
        .map(|e| e.event)
        .collect();
    use AuditEvent::{DeviceRevoked, PairApproved};
    assert_eq!(
        events,
        [PairApproved, PairApproved, DeviceRevoked, PairApproved]
    );
    h.shutdown().await;
}

/// SEC-EMERG-04: a restart does not clear the emergency lock. Devices and pairing stay refused
/// until a local unlock, which then also survives a restart.
#[tokio::test]
async fn sec_emerg_04_lock_survives_restart() {
    let dir = TestDir::new();
    let h = Bridge::start(config_in(&dir)).await.unwrap();
    let d = mint_ok(&h).await;
    let c = client(&h, Some(&d));
    assert_eq!(whoami(&h, c.clone()).await.unwrap().0, 200);
    h.emergency_lock().await.unwrap();
    h.shutdown().await;

    for _ in 0..2 {
        let h = Bridge::start(config_in(&dir)).await.unwrap();
        assert!(h.is_emergency_locked());
        assert!(whoami(&h, c.clone()).await.is_err());
        assert!(matches!(
            h.start_pairing().await,
            Err(PairingStartError::Refused(StartRefusal::EmergencyLocked))
        ));
        h.shutdown().await;
    }
    let h = Bridge::start(config_in(&dir)).await.unwrap();
    unlock(&h).await.unwrap();
    assert_eq!(whoami(&h, c.clone()).await.unwrap().0, 200);
    h.shutdown().await;
    let h = Bridge::start(config_in(&dir)).await.unwrap();
    assert_eq!(whoami(&h, c).await.unwrap().0, 200);
    h.shutdown().await;
}

/// SEC-DATA-04: if the registration cannot be stored, the phone gets no certificate and nothing
/// is registered. The owner can approve again once the disk works.
#[tokio::test]
async fn sec_data_04_no_certificate_before_durable_registration() {
    let dir = TestDir::new();
    let (h, failing) = start_failing(&dir, FaultPoint::BeforeCommit).await;
    let phone = Phone::submit(&h).await;
    failing.store(true, Ordering::SeqCst);
    let e = phone.approve(&h).await.unwrap_err();
    assert!(
        matches!(&e, ApproveError::Failed(ApproveFailure::NotRegistered(s)) if s.nothing_written()),
        "{e}"
    );
    let st = phone.status().await;
    assert_eq!(st.status, "pending_approval");
    assert!(st.certificate_der.is_none());
    assert!(h.devices().is_empty());

    failing.store(false, Ordering::SeqCst);
    phone.approve(&h).await.unwrap();
    let dev = phone.finish().await;
    let c = client(&h, Some(&dev));
    assert_eq!(whoami(&h, c.clone()).await.unwrap().0, 200);
    h.shutdown().await;
    let h = Bridge::start(config_in(&dir)).await.unwrap();
    assert_eq!(h.devices().len(), 1, "only the stored approval exists");
    assert_eq!(whoami(&h, c).await.unwrap().0, 200);
    h.shutdown().await;
}

/// SEC-DATA-04: the registration was written but not fully confirmed. Still no certificate. The
/// leftover registration is reported, listed as revoked, and can be revoked on disk later.
#[tokio::test]
async fn sec_data_04_half_stored_registration_is_withdrawn() {
    let dir = TestDir::new();
    let (h, failing) = start_failing(&dir, FaultPoint::BeforeAnchor).await;
    let phone = Phone::submit(&h).await;
    failing.store(true, Ordering::SeqCst);
    let e = phone.approve(&h).await.unwrap_err();
    let ApproveError::Failed(ApproveFailure::NotWithdrawn { device_id, .. }) = e else {
        panic!("{e}");
    };
    let st = phone.status().await;
    assert_eq!(st.status, "rejected");
    assert!(st.certificate_der.is_none());
    let listed = h.devices();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].revoked_at.is_some());

    failing.store(false, Ordering::SeqCst);
    assert_eq!(h.revoke_device(&device_id).await, Ok(RevokeResult::Revoked));
    h.shutdown().await;
    let h = Bridge::start(config_in(&dir)).await.unwrap();
    assert!(h.devices().iter().all(|d| d.revoked_at.is_some()));
    h.shutdown().await;
}

/// SEC-EMERG-05: an emergency lock that lands while the approval is being written wins. No
/// certificate, and the registration is revoked in memory and on disk.
#[tokio::test]
async fn sec_emerg_05_lock_during_approval_write_withdraws_device() {
    let dir = TestDir::new();
    type LockNow = Box<dyn Fn() + Send + Sync>;
    let lock = Arc::new(std::sync::Mutex::new(None::<LockNow>));
    let slot = lock.clone();
    let h = Bridge::start_with_store(config_in(&dir), |o| {
        o.fault_hook = Some(Arc::new(move |p| {
            if p == FaultPoint::AfterCommit
                && let Some(lock) = slot.lock().unwrap().take()
            {
                // Memory only, and without closing the pairing session, so only the re-check
                // of the lock after the write can stop the approval.
                lock();
            }
            Ok(())
        }));
    })
    .await
    .unwrap();
    let phone = Phone::submit(&h).await;
    *lock.lock().unwrap() = Some(Box::new(h.memory_only_lock()));
    assert!(matches!(
        phone.approve(&h).await,
        Err(ApproveError::Failed(ApproveFailure::Withdrawn(
            WithdrawCause::EmergencyLocked
        )))
    ));
    assert_eq!(h.devices().len(), 1);
    assert!(h.devices()[0].revoked_at.is_some());
    unlock(&h).await.unwrap();
    let st = phone.status().await;
    assert_eq!(st.status, "rejected");
    assert!(st.certificate_der.is_none());
    h.shutdown().await;
    let h = Bridge::start(config_in(&dir)).await.unwrap();
    assert!(h.devices()[0].revoked_at.is_some());
    h.shutdown().await;
}

/// SEC-REVOKE-05: with a failing disk, revocation still cuts the live connection and refuses new
/// ones at once, and reports that it is not stored. The restart in the middle shows why that
/// report matters. Retrying makes it permanent.
#[tokio::test]
async fn sec_revoke_05_cut_is_immediate_and_failed_write_is_reported() {
    let dir = TestDir::new();
    let (h, failing) = start_failing(&dir, FaultPoint::BeforeCommit).await;
    let d = mint_ok(&h).await;
    let c = client(&h, Some(&d));
    let mut ws = ws_ready(&h, &d).await;
    failing.store(true, Ordering::SeqCst);
    let e = h.revoke_device(&d.id).await.unwrap_err();
    assert!(matches!(e, RevokeError::NotPersisted(_)));
    assert!(e.to_string().contains("AFTER A RESTART"));
    assert_eq!(
        ws_close_code(&mut ws, Duration::from_secs(3)).await,
        Some(4401)
    );
    assert_tls_alert(&whoami(&h, c.clone()).await, "CertificateRevoked");
    // A retry on a still failing disk must not claim success.
    assert!(h.revoke_device(&d.id).await.is_err());
    force_restart(h).await;

    let (h, failing) = start_failing(&dir, FaultPoint::BeforeCommit).await;
    assert_eq!(whoami(&h, c.clone()).await.unwrap().0, 200);
    failing.store(true, Ordering::SeqCst);
    assert!(h.revoke_device(&d.id).await.is_err());
    failing.store(false, Ordering::SeqCst);
    assert_eq!(h.revoke_device(&d.id).await, Ok(RevokeResult::Revoked));
    h.shutdown().await;
    let h = Bridge::start(config_in(&dir)).await.unwrap();
    assert_tls_alert(&whoami(&h, c).await, "CertificateRevoked");
    h.shutdown().await;
}

/// SEC-EMERG-06: a lock that cannot be stored is active anyway and reported. An unlock that
/// cannot be stored leaves the bridge locked.
#[tokio::test]
async fn sec_emerg_06_failed_lock_and_unlock_writes_fail_safe() {
    let dir = TestDir::new();
    let (h, failing) = start_failing(&dir, FaultPoint::BeforeCommit).await;
    failing.store(true, Ordering::SeqCst);
    assert!(matches!(
        h.emergency_lock().await,
        Err(LockError::NotPersisted { .. })
    ));
    assert!(h.is_emergency_locked());
    assert!(matches!(
        h.emergency_unlock(h.lock_view().epoch).await,
        Ok(UnlockOutcome::LockMayBeLost(_))
    ));
    assert!(h.is_emergency_locked());
    // Locking again stores it.
    failing.store(false, Ordering::SeqCst);
    h.emergency_lock().await.unwrap();
    h.shutdown().await;
    let h = Bridge::start(config_in(&dir)).await.unwrap();
    assert!(h.is_emergency_locked());
    h.shutdown().await;
}

/// SEC-DATA-05: the daemon refuses a directory that is in use and a store that is incomplete or
/// damaged, and never replaces the identity. (Every single case is covered in `bridge-storage`.)
#[tokio::test]
async fn sec_data_05_daemon_fails_closed() {
    let dir = TestDir::new();
    let h = Bridge::start(config_in(&dir)).await.unwrap();
    let id = h.bridge_id().to_string();
    assert!(matches!(
        Bridge::start(config_in(&dir)).await,
        Err(StartError::Store(OpenError::InUse(_)))
    ));
    h.shutdown().await;

    let key = dir.0.data().join("store").join("device-ca.key");
    let good = std::fs::read(&key).unwrap();
    std::fs::remove_file(&key).unwrap();
    assert!(matches!(
        Bridge::start(config_in(&dir)).await,
        Err(StartError::Store(OpenError::MissingPart("device-ca.key")))
    ));
    let mut bad = good.clone();
    *bad.last_mut().unwrap() ^= 1;
    std::fs::write(&key, bad).unwrap();
    assert!(matches!(
        Bridge::start(config_in(&dir)).await,
        Err(StartError::Store(OpenError::KeyLocked { .. }))
    ));
    std::fs::write(&key, good).unwrap();
    let h = Bridge::start(config_in(&dir)).await.unwrap();
    assert_eq!(h.bridge_id(), id);
    h.shutdown().await;
}

/// Rejections take effect and are recorded in the audit log without any device data.
#[tokio::test]
async fn rejection_is_final_and_audited() {
    let h = start().await;
    let phone = Phone::submit(&h).await;
    h.reject_pairing(&phone.pairing_id).await.unwrap();
    assert!(phone.approve(&h).await.is_err());
    assert_eq!(phone.status().await.status, "rejected");
    let log = h.audit_log(10).await.unwrap();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].event, AuditEvent::PairRejected);
    assert_eq!(log[0].device_id, None);
    assert!(h.devices().is_empty());
}
