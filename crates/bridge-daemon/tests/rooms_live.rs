//! S5-2 end to end: a phone (mTLS WebSocket, like `security.rs`) uses SSH and DB rooms of a real
//! bridge, against an in-test SSH server (russh, with SFTP and `direct-tcpip`) and a fake MySQL
//! server (TLS 1.3, `mysql_native_password`) reached through the SSH tunnel. Quick critical
//! tests only (owner decision D5). Every store lives below `AGETTALK_TEST_ROOT`.

#![cfg(windows)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bridge_admin::proto::Sas;
use bridge_daemon::rooms::{ChangeRequest, ProfileInput, TlsInput};
use bridge_daemon::{Bridge, BridgeConfig, BridgeHandle};
use bridge_rooms::challenge::{
    ChallengeBinding, ChallengeKind, enrollment_code, enrollment_pop_input, sha256, signing_input,
};
use bridge_rooms::clock::{Clock, ManualClock};
use bridge_rooms::profile::{DbDialect, ProfileSpec};
use bridge_rooms::room::{AuthMethod, Endpoint, EnvLabel, RoomKind, RoomTarget, Tunnel};
use bridge_security::registry::{DeviceRecord, perm};
use bridge_security::tls::pinned_client_config;
use bridge_storage::test_support::TestRoot;
use futures_util::{SinkExt, StreamExt};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256,
    PublicKeyData, SigningKey,
};
use russh::keys::PrivateKey;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::server::{self, Auth, Msg as SMsg, Response};
use russh::{Channel, ChannelId, ChannelMsg};
use russh_sftp::protocol::{
    File, FileAttributes, FileMode, Handle, Name, SftpHandle, Status, StatusCode, Version,
};
use rustls::ClientConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;

type Ws = WebSocketStream<TlsStream<TcpStream>>;

const SSH_USER: &str = "test";
const DB_USER: &str = "reader";
const DB_NAME: &str = "shop";
const TLS_NAME: &str = "db.test";
const HOME: &str = "/home/test";
/// The one-time code that the fake SSH server asks for over keyboard-interactive (L2).
const KBD_CODE: &str = "otp-482913-never-logged";

// ---------------------------------------------------------------- log capture

/// Everything every test of this file logs, at every level (one global subscriber), except the
/// WebSocket library's own frame dumps: tungstenite prints whole frames at TRACE, on both the
/// test phone and the bridge. The daemon's own subscriber always cuts those targets off
/// (`bridge_daemon::logging`, test `tests/log_filter.rs`), so they never reach its log; this
/// capture checks everything the bridge's own code and the adapters log at any level.
fn captured() -> &'static Arc<Mutex<Vec<u8>>> {
    use tracing_subscriber::Layer as _;
    use tracing_subscriber::layer::SubscriberExt as _;
    static BUF: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();
    BUF.get_or_init(|| {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let w = buf.clone();
        let layer = tracing_subscriber::fmt::layer()
            .with_writer(move || Capture(w.clone()))
            .with_ansi(false)
            .with_filter(tracing_subscriber::filter::filter_fn(|m| {
                !m.target().starts_with("tungstenite")
                    && !m.target().starts_with("tokio_tungstenite")
            }));
        let _ = tracing::subscriber::set_global_default(tracing_subscriber::registry().with(layer));
        buf
    })
}

struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------- bridge and phone

struct TestBridge {
    bridge: BridgeHandle,
    root: TestRoot,
}

impl std::ops::Deref for TestBridge {
    type Target = BridgeHandle;
    fn deref(&self) -> &BridgeHandle {
        &self.bridge
    }
}

async fn start() -> TestBridge {
    captured();
    let root = TestRoot::new();
    let bridge = Bridge::start(BridgeConfig {
        data_dir: Some(root.data()),
        record_root: Some(root.record_root()),
        service_addr: "127.0.0.1:0".parse().unwrap(),
        pairing_addr: "127.0.0.1:0".parse().unwrap(),
        recheck_interval: Duration::from_millis(200),
        handshake_timeout: Duration::from_secs(5),
        ..BridgeConfig::default()
    })
    .await
    .unwrap();
    TestBridge { bridge, root }
}

struct Phone {
    id: String,
    cert: CertificateDer<'static>,
    key_der: Vec<u8>,
    /// The approval key (P-256, as the phone's Keystore key).
    approval: KeyPair,
}

async fn phone(h: &BridgeHandle) -> Phone {
    phone_with(h, &[]).await
}

/// [`phone`] with more device permissions (as the PC would grant them).
async fn phone_with(h: &BridgeHandle, extra: &[&str]) -> Phone {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let spki = rcgen::SubjectPublicKeyInfo::from_der(&key.subject_public_key_info()).unwrap();
    let id = uuid::Uuid::new_v4().to_string();
    let now = OffsetDateTime::now_utc();
    let issued = h
        .state()
        .identity
        .device_ca()
        .issue_with_validity(
            &id,
            &spki,
            now - time::Duration::hours(2),
            now + time::Duration::days(30),
        )
        .unwrap();
    let mut permissions: std::collections::BTreeSet<String> =
        perm::default_grant().into_iter().collect();
    permissions.insert(perm::ROOM_CREATE.into());
    permissions.extend(extra.iter().map(|p| (*p).to_owned()));
    h.seed_device(DeviceRecord {
        device_id: id.clone(),
        name: "test-phone".into(),
        platform: "android".into(),
        cert_serial_hex: issued.serial_hex.clone(),
        not_after: now + time::Duration::days(90),
        registered_at: now,
        revoked_at: None,
        permissions,
        device_spki_fingerprint: None,
    })
    .await
    .unwrap();
    Phone {
        id,
        cert: issued.cert_der,
        key_der: key.serialize_der(),
        approval: KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap(),
    }
}

async fn ws(h: &BridgeHandle, p: &Phone) -> Ws {
    ws_hello(h, p).await.0
}

/// A WebSocket and its `hello`.
async fn ws_hello(h: &BridgeHandle, p: &Phone) -> (Ws, Value) {
    let cfg: Arc<ClientConfig> = Arc::new(
        pinned_client_config(
            &h.state().identity.server_fingerprint(),
            Some((
                vec![p.cert.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(p.key_der.clone())),
            )),
        )
        .unwrap(),
    );
    let addr: SocketAddr = h.service_addr();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = TlsConnector::from(cfg)
        .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
        .await
        .unwrap();
    let (mut ws, _) =
        tokio_tungstenite::client_async(format!("wss://127.0.0.1:{}/v1/ws", addr.port()), tls)
            .await
            .unwrap();
    let hello = next(&mut ws).await;
    assert_eq!(hello["type"], "hello");
    assert!(
        hello["payload"]["capabilities"]
            .as_array()
            .unwrap()
            .contains(&json!("rooms.v1"))
    );
    // S6b: AI rooms are served by every bridge.
    assert!(
        hello["payload"]["capabilities"]
            .as_array()
            .unwrap()
            .contains(&json!("ai.v1"))
    );
    (ws, hello)
}

/// The next text event (pings skipped).
async fn next(ws: &mut Ws) -> Value {
    loop {
        let m = tokio::time::timeout(Duration::from_secs(20), ws.next())
            .await
            .expect("timeout waiting for an event")
            .expect("websocket ended")
            .expect("websocket error");
        if let Message::Text(t) = m {
            return serde_json::from_str(t.as_str()).unwrap();
        }
    }
}

/// The next event of type `kind`; `error` events fail the test unless that is what is asked.
async fn expect(ws: &mut Ws, kind: &str) -> Value {
    let wait = async {
        loop {
            let e = next(ws).await;
            if e["type"] == kind {
                return e;
            }
            assert_ne!(e["type"], "error", "while waiting for {kind}: {e}");
        }
    };
    tokio::time::timeout(LIMIT, wait)
        .await
        .unwrap_or_else(|_| panic!("no {kind} in time"))
}

/// The longest any one expected event may take (pings keep a socket busy, so each wait has
/// an overall limit).
const LIMIT: Duration = Duration::from_secs(30);

async fn send(ws: &mut Ws, kind: &str, payload: Value) -> String {
    let crid = uuid::Uuid::new_v4().to_string();
    let frame = json!({"protocolVersion":1,"eventId":uuid::Uuid::new_v4().to_string(),
        "type":kind,"clientRequestId":crid,"payload":payload});
    ws.send(Message::Text(frame.to_string().into()))
        .await
        .unwrap();
    crid
}

/// The error answering `crid`.
async fn error_for(ws: &mut Ws, crid: &str) -> String {
    let wait = async {
        loop {
            let e = next(ws).await;
            if e["clientRequestId"] == crid {
                assert_eq!(e["type"], "error", "expected a refusal: {e}");
                return e["payload"]["code"].as_str().unwrap().to_owned();
            }
        }
    };
    tokio::time::timeout(LIMIT, wait)
        .await
        .expect("no answer in time")
}

/// Enroll the phone's approval key over the WebSocket, and approve it on the PC with the code.
async fn enroll(h: &BridgeHandle, ws: &mut Ws, p: &Phone) {
    let spki = p.approval.subject_public_key_info();
    let pop = p
        .approval
        .sign(&enrollment_pop_input(h.bridge_id(), &p.id, &spki).unwrap())
        .unwrap();
    send(
        ws,
        "approvalKey.enroll",
        json!({"spkiDer": STANDARD.encode(&spki), "popSignature": STANDARD.encode(&pop)}),
    )
    .await;
    let pending = expect(ws, "approvalKey.pending").await["payload"].clone();
    let nonce: [u8; 32] = URL_SAFE_NO_PAD
        .decode(pending["serverNonce"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let code = enrollment_code(h.bridge_id(), &p.id, &spki, &nonce).unwrap();
    h.config_change(ChangeRequest::ApprovalKeyApprove {
        device_id: p.id.clone(),
        key_fingerprint: pending["fingerprint"].as_str().unwrap().into(),
        code: Sas::new(&code).unwrap(),
    })
    .await
    .unwrap();
}

/// The phone's signature over an `approval.challenge` payload, built field by field.
fn sign(key: &KeyPair, c: &Value) -> String {
    let s = |k: &str| c[k].as_str().unwrap_or("").to_owned();
    let hex32 = |k: &str| -> [u8; 32] {
        let h = s(k);
        let h = h.strip_prefix("sha256:").unwrap();
        let v: Vec<u8> = (0..32)
            .map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        v.try_into().unwrap()
    };
    let kind = match c["kind"].as_str().unwrap() {
        "ssh.connect" => ChallengeKind::SshConnect,
        "ssh.exec" => ChallengeKind::SshExec,
        "db.connect" => ChallengeKind::DbConnect,
        "db.export" => ChallengeKind::DbExport,
        _ => ChallengeKind::DbQuery,
    };
    let binding = ChallengeBinding {
        bridge_id: s("bridgeId"),
        device_id: s("deviceId"),
        request_id: s("requestId"),
        kind,
        room_id: s("roomId"),
        session_id: s("sessionId"),
        generation: c["generation"].as_u64().unwrap(),
        target: s("target"),
        profile_id: s("profileId"),
        profile_digest: hex32("profileDigest"),
        cwd: s("cwd"),
        key_id: c["keyId"].as_str().map(str::to_owned),
        key_fingerprint: c["keyFingerprint"].as_str().map(str::to_owned),
        host_key: c["hostKey"].as_str().map(str::to_owned),
        text_digest: sha256(s("text").as_bytes()),
    };
    assert_eq!(
        hex32("textDigest"),
        binding.text_digest,
        "native checks the digest"
    );
    let nonce: [u8; 32] = URL_SAFE_NO_PAD
        .decode(s("nonce"))
        .unwrap()
        .try_into()
        .unwrap();
    let input = signing_input(&binding, &s("challengeId"), &nonce, &s("expiresAt")).unwrap();
    STANDARD.encode(key.sign(&input).unwrap())
}

async fn approve(ws: &mut Ws, key: &KeyPair, challenge: &Value) -> String {
    let sig = sign(key, challenge);
    send(
        ws,
        "approval.sign",
        json!({"challengeId": challenge["challengeId"], "signature": sig}),
    )
    .await
}

async fn ssh_profile(h: &BridgeHandle, port: u16) -> String {
    ssh_profile_with(h, port, AuthMethod::Password).await
}

async fn ssh_profile_with(h: &BridgeHandle, port: u16, auth_method: AuthMethod) -> String {
    let spec = ProfileSpec {
        kind: RoomKind::Ssh,
        env_label: EnvLabel::Development,
        target: RoomTarget::Ssh(Endpoint::new(SSH_USER, "127.0.0.1", port).unwrap()),
        auth_method,
        key_id: None,
        read_only: false,
        registered_logs: vec!["/var/log/app.log".into()],
        db_channel_binding: Default::default(),
        db_tls: None,
    };
    let done = h
        .config_change(ChangeRequest::ProfileCreate(ProfileInput {
            spec,
            dialect: None,
            tls: TlsInput::None,
            tls_server_name: None,
        }))
        .await
        .unwrap();
    match done.outcome {
        bridge_daemon::rooms::ChangeOutcome::ProfileCreated(id) => id,
        other => panic!("{other:?}"),
    }
}

async fn create_room(ws: &mut Ws, profile: &str) -> String {
    send(
        ws,
        "room.create",
        json!({"profileId": profile, "name": "app server"}),
    )
    .await;
    let s = expect(ws, "room.state").await;
    s["payload"]["roomId"].as_str().unwrap().to_owned()
}

/// `room.connect` up to `connected`, with the host key already trusted. `secrets`: field → value.
/// Returns the session id.
async fn connect(ws: &mut Ws, p: &Phone, room: &str, secrets: &[(&str, &str)]) -> String {
    send(ws, "room.connect", json!({"roomId": room})).await;
    let ch = expect(ws, "approval.challenge").await["payload"].clone();
    assert!(ch["kind"].as_str().unwrap().ends_with(".connect"));
    // The verified SSH host key (the server, or the tunnel hop) is shown and signed.
    assert!(
        ch["hostKey"].as_str().unwrap().starts_with("SHA256:"),
        "{ch}"
    );
    approve(ws, &p.approval, &ch).await;
    let req = expect(ws, "secret.request").await["payload"].clone();
    for (field, value) in secrets {
        send(
            ws,
            "secret.submit",
            json!({"attemptId": req["attemptId"], "field": field, "value": value}),
        )
        .await;
    }
    loop {
        let e = expect(ws, "connection.state").await;
        if e["payload"]["state"] == "connected" {
            return e["payload"]["sessionId"].as_str().unwrap().to_owned();
        }
    }
}

/// First connection: the host key goes pending, the owner approves it on the PC.
async fn trust_host(h: &BridgeHandle, ws: &mut Ws, room: &str, port: u16) {
    send(ws, "room.connect", json!({"roomId": room})).await;
    let pending = expect(ws, "hostkey.pending").await["payload"].clone();
    // Then `error hostkey.unknown` and `session.ended`.
    while next(ws).await["type"] != "session.ended" {}
    h.config_change(ChangeRequest::HostKeyApprove {
        host: "127.0.0.1".into(),
        port,
        fingerprint: pending["fingerprint"].as_str().unwrap().into(),
    })
    .await
    .unwrap();
}

async fn eventually(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..200 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("never happened: {what}");
}

// ---------------------------------------------------------------- fake SSH server

#[derive(Default)]
struct ServerLog {
    passwords: Mutex<Vec<String>>,
    /// keyboard-interactive answers (the one-time code of the KI test).
    kbd_answers: Mutex<Vec<String>>,
    execs: Mutex<Vec<String>>,
    /// SSH connections whose session task has ended.
    ended: AtomicUsize,
}

impl ServerLog {
    fn ran(&self, needle: &str) -> bool {
        self.execs
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.lines().nth(1) == Some(needle))
    }
}

#[derive(Clone)]
struct FakeSsh {
    password: String,
    log: Arc<ServerLog>,
}

impl server::Handler for FakeSsh {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.log.passwords.lock().unwrap().push(password.to_owned());
        Ok(if user == SSH_USER && password == self.password {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    /// keyboard-interactive (L2): one round, one hidden prompt; the answer is `KBD_CODE`.
    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        match response {
            None => Ok(Auth::Partial {
                name: "".into(),
                instructions: "".into(),
                prompts: vec![("Verification code: ".into(), false)].into(),
            }),
            Some(mut r) => {
                let answer = r
                    .next()
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .unwrap_or_default();
                self.log.kbd_answers.lock().unwrap().push(answer.clone());
                Ok(if user == SSH_USER && answer == KBD_CODE {
                    Auth::Accept
                } else {
                    Auth::reject()
                })
            }
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<SMsg>,
        reply: server::ChannelOpenHandle,
        _session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        tokio::spawn(serve_channel(channel, self.log.clone()));
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        _name: &str,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)
    }

    #[allow(clippy::too_many_arguments)]
    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<SMsg>,
        host: &str,
        port: u32,
        _oa: &str,
        _op: u32,
        reply: server::ChannelOpenHandle,
        _session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        match TcpStream::connect((host, u16::try_from(port).unwrap_or(0))).await {
            Ok(mut tcp) => {
                reply.accept().await;
                tokio::spawn(async move {
                    let mut s = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut s, &mut tcp).await;
                });
            }
            Err(_) => reply.reject(russh::ChannelOpenFailure::ConnectFailed).await,
        }
        Ok(())
    }
}

async fn ssh_server(password: &str) -> (u16, Arc<ServerLog>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Arc::new(ServerLog::default());
    let config = Arc::new(server::Config {
        keys: vec![PrivateKey::from(Ed25519Keypair::from_seed(&[7; 32]))],
        auth_rejection_time: Duration::from_millis(1),
        auth_rejection_time_initial: Some(Duration::from_millis(1)),
        ..Default::default()
    });
    let handler = FakeSsh {
        password: password.into(),
        log: log.clone(),
    };
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let (cfg, h) = (config.clone(), handler.clone());
            tokio::spawn(async move {
                if let Ok(running) = server::run_stream(cfg, sock, h.clone()).await {
                    let _ = running.await;
                }
                h.log.ended.fetch_add(1, Ordering::SeqCst);
            });
        }
    });
    (port, log)
}

/// The probe (`cd && printf 'agettalk-posix-%s-N\n' "$((6*7))" && pwd -P`), `cd -- '<dir>' ||
/// exit 97` wrappers and a few commands.
fn run_script(script: &str, out: &mut Vec<u8>) -> u32 {
    let mut cwd = HOME.to_owned();
    let mut status = 0;
    for line in script.split('\n') {
        for part in line.split(" && ") {
            let cmd = part.split(" || ").next().unwrap_or("");
            status = if cmd == "cd" {
                cwd = HOME.into();
                0
            } else if let Some(p) = cmd.strip_prefix("cd -- ") {
                let p = p.trim_matches('\'');
                cwd = if p.starts_with('/') {
                    p.into()
                } else if p == ".." {
                    "/home".into()
                } else {
                    format!("{cwd}/{p}")
                };
                0
            } else if let Some(rest) = cmd.strip_prefix("printf 'agettalk-posix-%s") {
                let suffix = rest.strip_suffix("\\n' \"$((6*7))\"").unwrap_or("");
                out.extend_from_slice(format!("agettalk-posix-42{suffix}\n").as_bytes());
                0
            } else if cmd == "pwd -P" {
                out.extend_from_slice(format!("{cwd}\n").as_bytes());
                0
            } else if cmd.starts_with("ls") {
                out.extend_from_slice(b"a.txt\n\x1b[31mb.txt\x1b[0m\n");
                0
            } else if cmd.starts_with("rm ") {
                0
            } else {
                127
            };
            if status != 0 {
                break;
            }
        }
    }
    status
}

async fn serve_channel(mut ch: Channel<SMsg>, log: Arc<ServerLog>) {
    while let Some(msg) = ch.wait().await {
        match msg {
            ChannelMsg::Exec { command, .. } => {
                let script = String::from_utf8_lossy(&command).into_owned();
                log.execs.lock().unwrap().push(script.clone());
                let mut out = Vec::new();
                let code = run_script(&script, &mut out);
                let _ = ch.data_bytes(out).await;
                let _ = ch.exit_status(code).await;
                let _ = ch.eof().await;
                let _ = ch.close().await;
                return;
            }
            ChannelMsg::RequestSubsystem { name, .. } if name == "sftp" => {
                russh_sftp::server::run(ch.into_stream(), FakeSftp { sent: false }).await;
                return;
            }
            ChannelMsg::Close => return,
            _ => {}
        }
    }
}

struct FakeSftp {
    sent: bool,
}

fn attrs(mode: FileMode, size: u64) -> FileAttributes {
    let mut a = FileAttributes {
        size: Some(size),
        mtime: Some(1_700_000_000),
        permissions: Some(0o644),
        ..FileAttributes::empty()
    };
    a.set_type(mode);
    a
}

impl russh_sftp::server::Handler for FakeSftp {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: std::collections::HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Self::Error> {
        if path != HOME {
            return Err(StatusCode::NoSuchFile);
        }
        self.sent = false;
        Ok(Handle {
            id,
            handle: SftpHandle::from("d1".to_owned()),
        })
    }

    async fn readdir(&mut self, id: u32, _handle: SftpHandle) -> Result<Name, Self::Error> {
        if self.sent {
            return Err(StatusCode::Eof);
        }
        self.sent = true;
        Ok(Name {
            id,
            files: vec![
                File::new("notes.txt", attrs(FileMode::REG, 12)),
                File::new("logs", attrs(FileMode::DIR, 4096)),
            ],
        })
    }

    async fn close(&mut self, id: u32, _handle: SftpHandle) -> Result<Status, Self::Error> {
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "Ok".into(),
            language_tag: "en-US".into(),
        })
    }
}

// ---------------------------------------------------------------- fake MySQL server

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

const NONCE: &[u8; 20] = b"abcdefghijklmnopqrst";

fn sha1(parts: &[&[u8]]) -> Vec<u8> {
    let mut c = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    for p in parts {
        c.update(p);
    }
    c.finish().as_ref().to_vec()
}

fn native_scramble(pw: &str) -> Vec<u8> {
    let h1 = sha1(&[pw.as_bytes()]);
    let h2 = sha1(&[&h1]);
    let h3 = sha1(&[NONCE, &h2]);
    h1.iter().zip(h3).map(|(a, b)| a ^ b).collect()
}

fn auth_response(body: &[u8]) -> Option<&[u8]> {
    let rest = body.get(32..)?;
    let user_end = rest.iter().position(|b| *b == 0)?;
    let rest = &rest[user_end + 1..];
    let (&len, rest) = rest.split_first()?;
    rest.get(..usize::from(len))
}

async fn read_pk(s: &mut (dyn Io + '_)) -> std::io::Result<Vec<u8>> {
    let mut h = [0u8; 4];
    s.read_exact(&mut h).await?;
    let len = usize::from(h[0]) | (usize::from(h[1]) << 8) | (usize::from(h[2]) << 16);
    let mut body = vec![0u8; len];
    s.read_exact(&mut body).await?;
    Ok(body)
}

async fn write_pk(s: &mut (dyn Io + '_), seq: &mut u8, body: &[u8]) -> std::io::Result<()> {
    let len = body.len();
    let h = [len as u8, (len >> 8) as u8, (len >> 16) as u8, *seq];
    *seq = seq.wrapping_add(1);
    s.write_all(&h).await?;
    s.write_all(body).await?;
    s.flush().await
}

fn lenenc_str(out: &mut Vec<u8>, s: &[u8]) {
    assert!(s.len() < 251);
    out.push(s.len() as u8);
    out.extend_from_slice(s);
}

fn ok_packet(header: u8) -> Vec<u8> {
    vec![header, 0, 0, 0x02, 0x00, 0, 0]
}

fn err_packet(code: u16) -> Vec<u8> {
    let mut b = vec![0xff];
    b.extend_from_slice(&code.to_le_bytes());
    b.extend_from_slice(b"#HY000fake error");
    b
}

fn greeting(id: u32) -> Vec<u8> {
    let caps: u32 =
        0x1 | 0x8 | 0x200 | 0x800 | 0x2000 | 0x8000 | 0x10000 | 0x20000 | 0x80000 | 0x0100_0000;
    let mut b = vec![10];
    b.extend_from_slice(b"8.4.0-fake\0");
    b.extend_from_slice(&id.to_le_bytes());
    b.extend_from_slice(b"abcdefgh\0");
    b.extend_from_slice(&(caps as u16).to_le_bytes());
    b.push(255);
    b.extend_from_slice(&2u16.to_le_bytes());
    b.extend_from_slice(&((caps >> 16) as u16).to_le_bytes());
    b.push(21);
    b.extend_from_slice(&[0; 10]);
    b.extend_from_slice(b"ijklmnopqrst\0");
    b.extend_from_slice(b"mysql_native_password\0");
    b
}

async fn result_set(
    s: &mut (dyn Io + '_),
    cols: &[&str],
    rows: &[Vec<&str>],
) -> std::io::Result<()> {
    let mut seq = 1u8;
    write_pk(s, &mut seq, &[cols.len() as u8]).await?;
    for name in cols {
        let mut c = Vec::new();
        for part in [&b"def"[..], b"", b"", b""] {
            lenenc_str(&mut c, part);
        }
        lenenc_str(&mut c, name.as_bytes());
        lenenc_str(&mut c, name.as_bytes());
        c.push(0x0c);
        c.extend_from_slice(&63u16.to_le_bytes());
        c.extend_from_slice(&255u32.to_le_bytes());
        c.push(8); // LONGLONG
        c.extend_from_slice(&0u16.to_le_bytes());
        c.push(0);
        c.extend_from_slice(&[0, 0]);
        write_pk(s, &mut seq, &c).await?;
    }
    for row in rows {
        let mut r = Vec::new();
        for v in row {
            lenenc_str(&mut r, v.as_bytes());
        }
        write_pk(s, &mut seq, &r).await?;
    }
    write_pk(s, &mut seq, &ok_packet(0xfe)).await
}

struct Pki {
    ca_der: Vec<u8>,
    tls: Arc<rustls::ServerConfig>,
}

fn pki() -> Pki {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![TLS_NAME.to_owned()])
        .unwrap()
        .signed_by(&leaf_key, &ca)
        .unwrap();
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    )
    .unwrap();
    Pki {
        ca_der: ca.der().to_vec(),
        tls: Arc::new(tls),
    }
}

async fn mysql_server(pki: &Pki, password: &'static str) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let queries = Arc::new(Mutex::new(Vec::new()));
    let (tls, log) = (pki.tls.clone(), queries.clone());
    tokio::spawn(async move {
        let mut next_id = 100u32;
        while let Ok((sock, _)) = listener.accept().await {
            next_id += 1;
            let (tls, log, id) = (tls.clone(), log.clone(), next_id);
            tokio::spawn(async move {
                let _ = serve_mysql(sock, tls, log, id, password).await;
            });
        }
    });
    (port, queries)
}

async fn serve_mysql(
    mut tcp: TcpStream,
    tls: Arc<rustls::ServerConfig>,
    log: Arc<Mutex<Vec<String>>>,
    id: u32,
    password: &str,
) -> std::io::Result<()> {
    let mut seq = 0u8;
    write_pk(&mut tcp, &mut seq, &greeting(id)).await?;
    let first = read_pk(&mut tcp).await?;
    if first.len() != 32 {
        return Ok(()); // no TLS: refused
    }
    let mut s: Box<dyn Io> = Box::new(tokio_rustls::TlsAcceptor::from(tls).accept(tcp).await?);
    let response = read_pk(&mut *s).await?;
    let mut seq = 3u8;
    if auth_response(&response) != Some(&native_scramble(password)[..]) {
        return write_pk(&mut *s, &mut seq, &err_packet(1045)).await;
    }
    write_pk(&mut *s, &mut seq, &ok_packet(0)).await?;
    let mut read_only = false;
    loop {
        let body = read_pk(&mut *s).await?;
        let Some((&cmd, rest)) = body.split_first() else {
            return Ok(());
        };
        let sql = String::from_utf8_lossy(rest).into_owned();
        let mut seq = 1u8;
        match cmd {
            0x01 => return Ok(()),
            // Cannot prepare: the adapter falls back to the text protocol for allow-listed reads.
            0x16 => write_pk(&mut *s, &mut seq, &err_packet(1295)).await?,
            0x19 => {}
            0x03 => {
                log.lock().unwrap().push(sql.clone());
                if sql == "SET SESSION TRANSACTION READ ONLY" {
                    read_only = true;
                }
                if sql.starts_with("SET ") || sql.starts_with("KILL QUERY ") {
                    write_pk(&mut *s, &mut seq, &ok_packet(0)).await?;
                } else if sql == "SELECT CONNECTION_ID()" {
                    let id = id.to_string();
                    result_set(&mut *s, &["c"], &[vec![id.as_str()]]).await?;
                } else if sql.starts_with("SELECT @@session.autocommit") {
                    let ro = if read_only { "1" } else { "0" };
                    result_set(&mut *s, &["a", "b"], &[vec!["1", ro]]).await?;
                } else if sql == "SELECT a FROM rows250" {
                    let rows: Vec<Vec<&str>> = (0..250).map(|_| vec!["7"]).collect();
                    result_set(&mut *s, &["a"], &rows).await?;
                } else if sql == "SELECT * FROM users" {
                    result_set(&mut *s, &["name", "password"], &[vec!["7", "424242"]]).await?;
                } else if sql == "SELECT name AS n, password AS p FROM users" {
                    result_set(&mut *s, &["n", "p"], &[vec!["7", "424242"]]).await?;
                } else {
                    write_pk(&mut *s, &mut seq, &err_packet(1064)).await?;
                }
            }
            _ => write_pk(&mut *s, &mut seq, &err_packet(1047)).await?,
        }
    }
}

// ---------------------------------------------------------------- tests

/// Room, host key (pending → PC approval), connect approval and password, a plain query, an
/// auto-allowed `ls`, and `rm` that runs only with a valid signature from the owner's approved
/// key: a wrong signature, another device, a replay and an expired challenge are all refused,
/// and nothing runs until the valid one. Also: a command whose audit entry can't be written
/// never runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssh_room_plain_query_auto_ls_and_signed_rm() {
    let h = start().await;
    let (port, server) = ssh_server("pw-correct").await;
    let a = phone(&h).await;
    let b = phone(&h).await;
    let mut wa = ws(&h, &a).await;
    let mut wb = ws(&h, &b).await;
    enroll(&h, &mut wa, &a).await;
    enroll(&h, &mut wb, &b).await;
    let profile = ssh_profile(&h, port).await;
    let room = create_room(&mut wa, &profile).await;
    trust_host(&h, &mut wa, &room, port).await;
    connect(&mut wa, &a, &room, &[("sshPassword", "pw-correct")]).await;
    let cwd = expect(&mut wa, "cwd.updated").await;
    assert_eq!(cwd["payload"]["path"], HOME);
    assert_eq!(cwd["payload"]["verified"], true);

    // Plain query → SFTP listing. Nothing goes through a shell.
    let execs = server.execs.lock().unwrap().len();
    send(
        &mut wa,
        "input.submit",
        json!({"roomId": room, "mode": "query", "text": "/home/test 파일목록 보여줘"}),
    )
    .await;
    let list = expect(&mut wa, "sftp.list").await;
    assert_eq!(list["payload"]["entries"][0]["name"], "notes.txt");
    assert_eq!(server.execs.lock().unwrap().len(), execs);

    // Auto-allowed `ls`: runs without approval; escapes are removed from the output.
    send(
        &mut wa,
        "input.submit",
        json!({"roomId": room, "mode": "direct", "text": "@c ls -al"}),
    )
    .await;
    let prepared = expect(&mut wa, "command.prepared").await;
    assert_eq!(prepared["payload"]["policy"], "auto_readonly");
    let out = expect(&mut wa, "output.chunk").await;
    assert_eq!(out["payload"]["text"], "a.txt\nb.txt\n");
    let done = loop {
        let s = expect(&mut wa, "command.state").await;
        if s["payload"]["state"] != "executing" {
            break s;
        }
    };
    assert_eq!(done["payload"]["state"], "completed");
    assert!(server.ran("ls -al"));

    // `rm` needs approval. The challenge only goes to the owner's device.
    let rm = "@c rm -f /tmp/x";
    let clock = Arc::new(ManualClock::new(1_800_000_000_000));
    h.rooms()
        .lock()
        .unwrap()
        .set_challenge_clock_for_test(clock.clone() as Arc<dyn Clock>);
    send(
        &mut wa,
        "input.submit",
        json!({"roomId": room, "mode": "direct", "text": rm}),
    )
    .await;
    assert_eq!(
        expect(&mut wa, "command.prepared").await["payload"]["policy"],
        "approval_required"
    );
    let ch = expect(&mut wa, "approval.challenge").await["payload"].clone();
    assert_eq!(ch["text"], "rm -f /tmp/x");
    // Wrong signature (other key): refused, and that consumes the challenge.
    let c = approve(&mut wa, &b.approval, &ch).await;
    assert_eq!(error_for(&mut wa, &c).await, "approval.signature_invalid");
    let c = approve(&mut wa, &a.approval, &ch).await;
    assert_eq!(error_for(&mut wa, &c).await, "approval.already_consumed");
    assert!(!server.ran("rm -f /tmp/x"), "nothing ran without approval");

    // Another device (even with its own approved key): not found, and nothing runs.
    send(
        &mut wa,
        "input.submit",
        json!({"roomId": room, "mode": "direct", "text": rm}),
    )
    .await;
    let ch = expect(&mut wa, "approval.challenge").await["payload"].clone();
    let c = approve(&mut wb, &b.approval, &ch).await;
    assert_eq!(error_for(&mut wb, &c).await, "approval.not_found");
    // Expired (31 s on the challenge clock): refused.
    clock.advance(Duration::from_secs(31));
    let c = approve(&mut wa, &a.approval, &ch).await;
    assert_eq!(error_for(&mut wa, &c).await, "approval.expired");
    assert!(!server.ran("rm -f /tmp/x"));

    // The valid signature of the owner: runs once. A replay is refused.
    send(
        &mut wa,
        "input.submit",
        json!({"roomId": room, "mode": "direct", "text": rm}),
    )
    .await;
    let ch = expect(&mut wa, "approval.challenge").await["payload"].clone();
    approve(&mut wa, &a.approval, &ch).await;
    loop {
        let s = expect(&mut wa, "command.state").await;
        if s["payload"]["state"] == "completed" {
            break;
        }
    }
    assert!(server.ran("rm -f /tmp/x"));
    let c = approve(&mut wa, &a.approval, &ch).await;
    assert_eq!(error_for(&mut wa, &c).await, "approval.already_consumed");

    // Audit before start: if the entry can't be written, nothing runs.
    h.fail_room_audits_for_test(true);
    send(
        &mut wa,
        "input.submit",
        json!({"roomId": room, "mode": "direct", "text": "@c ls -l"}),
    )
    .await;
    let s = loop {
        let s = expect(&mut wa, "command.state").await;
        if s["payload"]["state"] != "executing" {
            break s;
        }
    };
    assert_eq!(s["payload"]["state"], "rejected", "{s}");
    assert!(!server.ran("ls -l"), "no audit entry, no run");
    h.fail_room_audits_for_test(false);

    let log = h.audit_log(100).await.unwrap();
    assert!(log.iter().any(|e| {
        e.detail
            .as_deref()
            .is_some_and(|d| d.contains("policy=approved"))
    }));
    assert!(
        log.iter()
            .all(|e| !e.detail.as_deref().unwrap_or("").contains("/tmp/x"))
    );
    drop((wa, wb));
    h.shutdown().await;
}

/// L2: an SSH profile with keyboard-interactive auth. After the signed connect approval the
/// server's own question is shown in `secret.request` (a `kbd-1-1` field, hidden); the code
/// typed on the phone reaches the server and is never logged. A wrong code ends the attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keyboard_interactive_asks_the_servers_question() {
    let h = start().await;
    let (port, server) = ssh_server("unused-password").await;
    let a = phone(&h).await;
    let mut wa = ws(&h, &a).await;
    enroll(&h, &mut wa, &a).await;
    let profile = ssh_profile_with(&h, port, AuthMethod::KeyboardInteractive).await;
    let room = create_room(&mut wa, &profile).await;
    trust_host(&h, &mut wa, &room, port).await;

    // A wrong code: refused by the server, the attempt ends.
    send(&mut wa, "room.connect", json!({"roomId": room})).await;
    let ch = expect(&mut wa, "approval.challenge").await["payload"].clone();
    assert!(ch.get("keyFingerprint").is_none(), "no key: {ch}");
    approve(&mut wa, &a.approval, &ch).await;
    let req = expect(&mut wa, "secret.request").await["payload"].clone();
    assert_eq!(req["fields"][0]["field"], "kbd-1-1", "{req}");
    assert_eq!(req["fields"][0]["prompt"], "Verification code:", "{req}");
    send(
        &mut wa,
        "secret.submit",
        json!({"attemptId": req["attemptId"], "field": "kbd-1-1", "value": "000000"}),
    )
    .await;
    while next(&mut wa).await["type"] != "session.ended" {}
    // A wrong secret delays the next attempt of this room by 1 s (§10.8 attempt limits).
    tokio::time::sleep(Duration::from_millis(1100)).await;

    // The right code: connected (one KI authentication counts once, whatever its rounds).
    connect(&mut wa, &a, &room, &[("kbd-1-1", KBD_CODE)]).await;
    assert_eq!(
        *server.kbd_answers.lock().unwrap(),
        vec!["000000".to_owned(), KBD_CODE.to_owned()]
    );
    let logs = String::from_utf8_lossy(&captured().lock().unwrap()).into_owned();
    assert!(!logs.contains(KBD_CODE), "the one-time code was logged");
    let audit = h.audit_log(200).await.unwrap();
    assert!(
        audit
            .iter()
            .all(|e| !e.detail.as_deref().unwrap_or("").contains(KBD_CODE))
    );
    drop(wa);
    h.shutdown().await;
}

/// A DB room through the SSH tunnel: SSH password and DB password are asked separately, the
/// SELECT is auto-allowed (read-only MySQL profile) and the result is cut at 200 rows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn db_select_through_the_tunnel_with_limits() {
    let h = start().await;
    let (ssh_port, _server) = ssh_server("ssh-pw").await;
    let pki = pki();
    let (db_port, queries) = mysql_server(&pki, "db-pw").await;
    let anchor = h.root.join("db-ca.der");
    std::fs::write(&anchor, &pki.ca_der).unwrap();
    let spec = ProfileSpec {
        kind: RoomKind::Db,
        env_label: EnvLabel::Development,
        target: RoomTarget::Db {
            endpoint: Endpoint::new(DB_USER, "127.0.0.1", db_port).unwrap(),
            database: DB_NAME.into(),
            tunnel: Some(Tunnel {
                endpoint: Endpoint::new(SSH_USER, "127.0.0.1", ssh_port).unwrap(),
                auth_method: AuthMethod::Password,
                key_id: None,
            }),
        },
        auth_method: AuthMethod::Password,
        key_id: None,
        read_only: true,
        registered_logs: Vec::new(),
        db_channel_binding: Default::default(),
        db_tls: None,
    };
    let done = h
        .config_change(ChangeRequest::ProfileCreate(ProfileInput {
            spec,
            dialect: Some(DbDialect::MySql),
            tls: TlsInput::File(anchor),
            tls_server_name: Some(TLS_NAME.into()),
        }))
        .await
        .unwrap();
    let bridge_daemon::rooms::ChangeOutcome::ProfileCreated(profile) = done.outcome else {
        panic!()
    };
    let a = phone(&h).await;
    let mut wa = ws(&h, &a).await;
    enroll(&h, &mut wa, &a).await;
    let room = create_room(&mut wa, &profile).await;
    trust_host(&h, &mut wa, &room, ssh_port).await;
    connect(
        &mut wa,
        &a,
        &room,
        &[("sshPassword", "ssh-pw"), ("dbPassword", "db-pw")],
    )
    .await;

    send(
        &mut wa,
        "input.submit",
        json!({"roomId": room, "mode": "direct", "text": "@c SELECT a FROM rows250"}),
    )
    .await;
    assert_eq!(
        expect(&mut wa, "command.prepared").await["payload"]["policy"],
        "auto_readonly"
    );
    let schema = expect(&mut wa, "db.result.schema").await;
    assert_eq!(schema["payload"]["columns"][0]["name"], "a");
    let mut rows = 0;
    loop {
        let e = next(&mut wa).await;
        match e["type"].as_str().unwrap() {
            "db.result.rows" => {
                let batch = e["payload"]["rows"].as_array().unwrap().len();
                assert!(batch <= 50);
                rows += batch;
            }
            "result.truncated" => assert_eq!(e["payload"]["reason"], "rows"),
            "db.result.done" => {
                assert_eq!(e["payload"]["rowCount"], 200);
                break;
            }
            "error" => panic!("{e}"),
            _ => {}
        }
    }
    assert_eq!(rows, 200);
    assert!(
        queries
            .lock()
            .unwrap()
            .iter()
            .any(|q| q == "SET SESSION TRANSACTION READ ONLY")
    );
    drop(wa);
    h.shutdown().await;
}

/// The first `db.result.schema` and `db.result.rows` after a submit, up to `db.result.done`.
async fn db_result(ws: &mut Ws) -> (Value, Vec<Value>) {
    let schema = expect(ws, "db.result.schema").await["payload"].clone();
    let mut rows = Vec::new();
    loop {
        let e = next(ws).await;
        match e["type"].as_str().unwrap() {
            "db.result.rows" => rows.extend(e["payload"]["rows"].as_array().unwrap().clone()),
            "db.result.done" => return (schema, rows),
            "error" => panic!("{e}"),
            _ => {}
        }
    }
}

/// L8 and L7 with a fake MySQL server: the profile's sensitive columns are masked before the
/// result leaves the Bridge (by label; every column once the statement names one), the value,
/// its length and NULL-ness are gone; an export needs the `db.export` device permission and a
/// signed `db.export` approval every time (even for an allow-listed SELECT), and only then is
/// the result unmasked and marked as an export.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sensitive_columns_are_masked_and_export_needs_its_own_approval() {
    let h = start().await;
    let (ssh_port, _server) = ssh_server("ssh-pw").await;
    let pki = pki();
    let (db_port, _queries) = mysql_server(&pki, "db-pw").await;
    let anchor = h.root.join("db-ca.der");
    std::fs::write(&anchor, &pki.ca_der).unwrap();
    let spec = ProfileSpec {
        kind: RoomKind::Db,
        env_label: EnvLabel::Development,
        target: RoomTarget::Db {
            endpoint: Endpoint::new(DB_USER, "127.0.0.1", db_port).unwrap(),
            database: DB_NAME.into(),
            tunnel: Some(Tunnel {
                endpoint: Endpoint::new(SSH_USER, "127.0.0.1", ssh_port).unwrap(),
                auth_method: AuthMethod::Password,
                key_id: None,
            }),
        },
        auth_method: AuthMethod::Password,
        key_id: None,
        read_only: true,
        registered_logs: Vec::new(),
        db_channel_binding: Default::default(),
        db_tls: None,
    };
    let done = h
        .config_change(ChangeRequest::ProfileCreate(ProfileInput {
            spec,
            dialect: Some(DbDialect::MySql),
            tls: TlsInput::File(anchor),
            tls_server_name: Some(TLS_NAME.into()),
        }))
        .await
        .unwrap();
    let bridge_daemon::rooms::ChangeOutcome::ProfileCreated(profile) = done.outcome else {
        panic!()
    };
    h.config_change(ChangeRequest::ProfileSensitiveSet(
        profile.clone(),
        vec!["*token*".into(), "password".into()],
    ))
    .await
    .unwrap();
    let a = phone_with(&h, &[bridge_rooms::sensitive::DB_EXPORT_PERMISSION]).await;
    let mut wa = ws(&h, &a).await;
    enroll(&h, &mut wa, &a).await;
    let room = create_room(&mut wa, &profile).await;
    trust_host(&h, &mut wa, &room, ssh_port).await;
    connect(
        &mut wa,
        &a,
        &room,
        &[("sshPassword", "ssh-pw"), ("dbPassword", "db-pw")],
    )
    .await;

    // By label.
    send(
        &mut wa,
        "input.submit",
        json!({"roomId": room, "mode": "direct", "text": "@c SELECT * FROM users"}),
    )
    .await;
    // (The fake server's columns are all BIGINT.)
    let (schema, rows) = db_result(&mut wa).await;
    assert_eq!(schema["columns"][0].get("masked"), None);
    assert_eq!(schema["columns"][1]["masked"], true);
    assert_eq!(schema.get("export"), None);
    assert_eq!(rows[0][0]["v"], "7");
    assert_eq!(rows[0][1], json!({"t": "masked"}));
    // An alias doesn't hide the column: the statement names it, so everything is masked.
    send(
        &mut wa,
        "input.submit",
        json!({"roomId": room, "mode": "direct",
               "text": "@c SELECT name AS n, password AS p FROM users"}),
    )
    .await;
    let (schema, rows) = db_result(&mut wa).await;
    assert_eq!(schema["columns"][0]["masked"], true);
    assert_eq!(rows[0], json!([{"t": "masked"}, {"t": "masked"}]));
    assert!(!serde_json::to_string(&rows).unwrap().contains("424242"));

    // Without the device permission: refused before anything else.
    let b = phone(&h).await;
    let mut wb = ws(&h, &b).await;
    let c = send(
        &mut wb,
        "input.submit",
        json!({"roomId": room, "mode": "direct", "text": "@c SELECT * FROM users", "export": true}),
    )
    .await;
    assert_eq!(error_for(&mut wb, &c).await, "perm.denied");
    // Only in direct mode.
    let c = send(
        &mut wa,
        "input.submit",
        json!({"roomId": room, "mode": "query", "text": "tables", "export": true}),
    )
    .await;
    assert!(!error_for(&mut wa, &c).await.is_empty());

    // With it: always a signed `db.export`, even though the SELECT is allow-listed.
    send(
        &mut wa,
        "input.submit",
        json!({"roomId": room, "mode": "direct", "text": "@c SELECT * FROM users", "export": true}),
    )
    .await;
    assert_eq!(
        expect(&mut wa, "command.prepared").await["payload"]["policy"],
        "approval_required"
    );
    let ch = expect(&mut wa, "approval.challenge").await["payload"].clone();
    assert_eq!(ch["kind"], "db.export");
    approve(&mut wa, &a.approval, &ch).await;
    let (schema, rows) = db_result(&mut wa).await;
    assert_eq!(schema["export"], true);
    assert_eq!(schema["columns"][1].get("masked"), None);
    assert_eq!(rows[0][1]["v"], "424242");
    drop(wa);
    drop(wb);
    h.shutdown().await;
}

/// Revoking the device ends its session at once: the SSH connection closes and the room has no
/// session any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revocation_during_a_session_closes_it() {
    let h = start().await;
    let (port, server) = ssh_server("pw").await;
    let a = phone(&h).await;
    let mut wa = ws(&h, &a).await;
    enroll(&h, &mut wa, &a).await;
    let profile = ssh_profile(&h, port).await;
    let room = create_room(&mut wa, &profile).await;
    trust_host(&h, &mut wa, &room, port).await;
    let ended_before = server.ended.load(Ordering::SeqCst);
    connect(&mut wa, &a, &room, &[("sshPassword", "pw")]).await;
    assert_eq!(h.rooms().lock().unwrap().session_count(), 1);
    h.revoke_device(&a.id).await.unwrap();
    assert!(
        h.rooms().lock().unwrap().session_count() == 0,
        "stopped at once"
    );
    eventually("the SSH connection closes", || {
        server.ended.load(Ordering::SeqCst) > ended_before
    })
    .await;
    h.shutdown().await;
}

/// The emergency lock ends every session and voids every challenge.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn emergency_lock_clears_every_session_and_challenge() {
    let h = start().await;
    let (port, server) = ssh_server("pw").await;
    let a = phone(&h).await;
    let mut wa = ws(&h, &a).await;
    enroll(&h, &mut wa, &a).await;
    let profile = ssh_profile(&h, port).await;
    let room = create_room(&mut wa, &profile).await;
    trust_host(&h, &mut wa, &room, port).await;
    connect(&mut wa, &a, &room, &[("sshPassword", "pw")]).await;
    let ended_before = server.ended.load(Ordering::SeqCst);
    send(
        &mut wa,
        "input.submit",
        json!({"roomId": room, "mode": "direct", "text": "@c rm -f /tmp/y"}),
    )
    .await;
    expect(&mut wa, "approval.challenge").await;
    assert_eq!(h.rooms().lock().unwrap().challenges().pending_count(), 1);
    let _ = h.lock_now();
    {
        let mut g = h.rooms().lock().unwrap();
        assert_eq!(g.session_count(), 0);
        assert_eq!(g.challenges().pending_count(), 0);
    }
    eventually("the SSH connection closes", || {
        server.ended.load(Ordering::SeqCst) > ended_before
    })
    .await;
    assert!(!server.ran("rm -f /tmp/y"));
    h.shutdown().await;
}

/// A device without rights in the room can't connect or run anything there, and can't feed or
/// burn another device's secret attempt; the owner's attempt still works afterwards. The
/// passwords never appear in the logs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreign_device_is_refused_and_secrets_are_never_logged() {
    const SECRET: &str = "pw-7f3a9c-never-logged";
    let h = start().await;
    let (port, server) = ssh_server(SECRET).await;
    let a = phone(&h).await;
    let b = phone(&h).await;
    let mut wa = ws(&h, &a).await;
    let mut wb = ws(&h, &b).await;
    enroll(&h, &mut wa, &a).await;
    let profile = ssh_profile(&h, port).await;
    let room = create_room(&mut wa, &profile).await;
    trust_host(&h, &mut wa, &room, port).await;

    // Room ACL first: B has no rights in A's room.
    let c = send(&mut wb, "room.connect", json!({"roomId": room})).await;
    assert_eq!(error_for(&mut wb, &c).await, "perm.denied");
    let c = send(
        &mut wb,
        "input.submit",
        json!({"roomId": room, "mode": "direct", "text": "@c ls"}),
    )
    .await;
    assert_eq!(error_for(&mut wb, &c).await, "perm.denied");

    send(&mut wa, "room.connect", json!({"roomId": room})).await;
    let ch = expect(&mut wa, "approval.challenge").await["payload"].clone();
    approve(&mut wa, &a.approval, &ch).await;
    let req = expect(&mut wa, "secret.request").await["payload"].clone();
    // Even with every right in the room (granted on the PC), B is not the attempt's device.
    h.rooms().lock().unwrap().grant_for_test(&room, &b.id);
    // B submits (a wrong value) into A's attempt: refused, nothing reaches the server.
    let c = send(
        &mut wb,
        "secret.submit",
        json!({"attemptId": req["attemptId"], "field": "sshPassword", "value": "guess-1"}),
    )
    .await;
    assert_eq!(error_for(&mut wb, &c).await, "perm.denied");
    send(
        &mut wa,
        "secret.submit",
        json!({"attemptId": req["attemptId"], "field": "sshPassword", "value": SECRET}),
    )
    .await;
    loop {
        let e = expect(&mut wa, "connection.state").await;
        if e["payload"]["state"] == "connected" {
            break;
        }
    }
    assert_eq!(*server.passwords.lock().unwrap(), vec![SECRET.to_owned()]);
    // Single use: the same field again is refused.
    let c = send(
        &mut wa,
        "secret.submit",
        json!({"attemptId": req["attemptId"], "field": "sshPassword", "value": SECRET}),
    )
    .await;
    assert_eq!(error_for(&mut wa, &c).await, "proto.duplicate");

    drop((wa, wb));
    h.shutdown().await;
    let logs = String::from_utf8_lossy(&captured().lock().unwrap()).into_owned();
    assert!(!logs.is_empty(), "the capture works");
    let leaks: Vec<&str> = logs.lines().filter(|l| l.contains(SECRET)).collect();
    assert!(leaks.is_empty(), "a secret was logged: {leaks:#?}");
    assert!(!logs.contains("guess-1"), "a secret was logged");
}

/// S5-2 review #1: a session that closed itself (idle time, seen by `session.keepalive`) is still
/// in the map until the 1 s ticker comes. A `room.connect` in that window must end it properly:
/// its SSH connection closes, its `session.ended` gives the real reason, and only the new
/// session counts toward the caps. (The ticker is paused, so only `room.connect` can do it.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnect_after_an_idle_expiry_closes_the_old_connection() {
    let h = start().await;
    let (port, server) = ssh_server("pw").await;
    let a = phone(&h).await;
    let mut wa = ws(&h, &a).await;
    enroll(&h, &mut wa, &a).await;
    let profile = ssh_profile(&h, port).await;
    let room = create_room(&mut wa, &profile).await;
    trust_host(&h, &mut wa, &room, port).await;
    let clock = Arc::new(ManualClock::new(1_800_000_000_000));
    h.set_room_clock_for_test(clock.clone() as Arc<dyn Clock>);
    let old = connect(&mut wa, &a, &room, &[("sshPassword", "pw")]).await;
    let ended_before = server.ended.load(Ordering::SeqCst);

    h.pause_room_ticker_for_test(true);
    clock.advance(Duration::from_secs(11 * 60));
    let c = send(&mut wa, "session.keepalive", json!({"roomId": room})).await;
    assert_eq!(error_for(&mut wa, &c).await, "room.expired");
    send(&mut wa, "room.connect", json!({"roomId": room})).await;
    let ended = loop {
        let e = expect(&mut wa, "session.ended").await;
        if e["payload"]["sessionId"] == old.as_str() {
            break e;
        }
    };
    assert_eq!(ended["payload"]["reason"], "idle_timeout");
    eventually("the old SSH connection closes", || {
        server.ended.load(Ordering::SeqCst) > ended_before
    })
    .await;
    assert_eq!(
        h.rooms().lock().unwrap().session_count(),
        1,
        "only the new session counts"
    );
    h.pause_room_ticker_for_test(false);
    drop(wa);
    h.shutdown().await;
}

/// S5-2 review #3: `room.delete` is for the room's creator only (another device gets
/// `perm.denied` and nothing changes). The creator's delete ends the session (its SSH
/// connection closes), answers `room.deleted` once on disk with a `roomDeleted` audit entry, and
/// the room is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn room_delete_is_for_its_creator_only_and_ends_its_session() {
    let h = start().await;
    let (port, server) = ssh_server("pw").await;
    let a = phone(&h).await;
    let b = phone(&h).await;
    let mut wa = ws(&h, &a).await;
    let mut wb = ws(&h, &b).await;
    enroll(&h, &mut wa, &a).await;
    let profile = ssh_profile(&h, port).await;
    let room = create_room(&mut wa, &profile).await;
    trust_host(&h, &mut wa, &room, port).await;
    connect(&mut wa, &a, &room, &[("sshPassword", "pw")]).await;
    let ended_before = server.ended.load(Ordering::SeqCst);

    let c = send(&mut wb, "room.delete", json!({"roomId": room})).await;
    assert_eq!(error_for(&mut wb, &c).await, "perm.denied");
    assert_eq!(h.rooms().lock().unwrap().session_count(), 1);

    send(&mut wa, "room.delete", json!({"roomId": room})).await;
    let (mut ended, mut deleted) = (None, None);
    while ended.is_none() || deleted.is_none() {
        let e = tokio::time::timeout(LIMIT, next(&mut wa)).await.unwrap();
        match e["type"].as_str().unwrap() {
            "session.ended" => ended = Some(e),
            "room.deleted" => deleted = Some(e),
            "error" => panic!("{e}"),
            _ => {}
        }
    }
    assert_eq!(ended.unwrap()["payload"]["reason"], "revoked");
    assert_eq!(deleted.unwrap()["payload"]["roomId"], room.as_str());
    eventually("the SSH connection closes", || {
        server.ended.load(Ordering::SeqCst) > ended_before
    })
    .await;
    assert!(!h.rooms().lock().unwrap().rooms().contains_key(&room));
    let c = send(&mut wa, "room.connect", json!({"roomId": room})).await;
    assert_eq!(error_for(&mut wa, &c).await, "perm.denied");
    let log = h.audit_log(100).await.unwrap();
    assert!(log.iter().any(|e| {
        e.event == bridge_storage::AuditEvent::RoomDeleted
            && e.detail.as_deref() == Some(format!("room={room}").as_str())
    }));
    drop((wa, wb));
    h.shutdown().await;
}

/// S6b over the real WebSocket (`hello` announcing `ai.v1` is checked in [`ws`]): an AI command is checked like every
/// other (a repeated `clientRequestId` is a duplicate before anything runs); envelope and payload
/// `roomId` must agree; an unknown room looks like a room without the right.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ai_commands_are_checked_on_the_websocket() {
    let h = start().await;
    let p = phone(&h).await;
    let mut ws = ws(&h, &p).await;
    let raw = |kind: &str, crid: &str, room: Option<&str>, payload: Value| {
        let mut f = json!({"protocolVersion":1,"eventId":uuid::Uuid::new_v4().to_string(),
            "type":kind,"clientRequestId":crid,"payload":payload});
        if let Some(r) = room {
            f["roomId"] = json!(r);
        }
        Message::Text(f.to_string().into())
    };
    let room = "room-0123456789abcdef0123456789abcdef";
    ws.send(raw(
        "message.send",
        "c-1",
        None,
        json!({"roomId": room, "text": "x"}),
    ))
    .await
    .unwrap();
    assert_eq!(error_for(&mut ws, "c-1").await, "perm.denied");
    ws.send(raw(
        "message.send",
        "c-1",
        None,
        json!({"roomId": room, "text": "x"}),
    ))
    .await
    .unwrap();
    assert_eq!(error_for(&mut ws, "c-1").await, "proto.duplicate");
    ws.send(raw(
        "room.stop",
        "c-2",
        Some("room-ffffffffffffffffffffffffffffffff"),
        json!({"roomId": room}),
    ))
    .await
    .unwrap();
    assert_eq!(error_for(&mut ws, "c-2").await, "proto.invalid");
    within_shutdown(&h).await;
}

/// S7 over the real WebSocket: `hello` carries the history's sequence and epoch; `sync.request`
/// with them answers `sync.complete` with the same; `history.page` is checked (bounds, rights).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ai_sync_and_history_page_on_the_websocket() {
    let h = start().await;
    let p = phone(&h).await;
    let (mut ws, hello) = ws_hello(&h, &p).await;
    let epoch = hello["payload"]["historyEpoch"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(epoch.len(), 32);
    assert!(epoch.bytes().all(|b| b.is_ascii_hexdigit()));
    let seq = hello["payload"]["sequence"].as_u64().unwrap();
    let c = send(
        &mut ws,
        "sync.request",
        json!({"afterSequence": seq, "historyEpoch": epoch}),
    )
    .await;
    let done = expect(&mut ws, "sync.complete").await;
    assert_eq!(done["clientRequestId"], c.as_str());
    assert_eq!(done["payload"]["sequence"], seq);
    assert_eq!(done["payload"]["historyEpoch"], epoch.as_str());
    let room = "room-0123456789abcdef0123456789abcdef";
    let c = send(
        &mut ws,
        "history.page",
        json!({"roomId": room, "limit": 10}),
    )
    .await;
    assert_eq!(error_for(&mut ws, &c).await, "perm.denied");
    // Refused by the parser (no `clientRequestId` in the answer).
    send(&mut ws, "history.page", json!({"roomId": room, "limit": 0})).await;
    let e = next(&mut ws).await;
    assert_eq!(e["type"], "error");
    assert_eq!(e["payload"]["code"], "proto.invalid");
    within_shutdown(&h).await;
}

/// The bridge-pty fixture built next to this test binary (`cargo build -p bridge-pty --bin
/// agettalk-pty-fixture`).
fn pty_fixture() -> std::path::PathBuf {
    std::env::current_exe()
        .unwrap()
        .ancestors()
        .skip(1)
        .map(|d| d.join("agettalk-pty-fixture.exe"))
        .find(|f| f.is_file())
        .expect("build the fixture first: cargo build -p bridge-pty --bin agettalk-pty-fixture")
}

/// S7 review over the real WebSocket, with a real AI room: while live events of the room keep
/// coming, a `sync.request` from `hello.sequence` S0 answers `sync.complete{W}`; every sequence
/// S0+1..=W was seen before it (live or replayed), and after it no event with a sequence up to W
/// arrives (the watermark drops the live copies the replay already carried).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ai_watermark_on_the_websocket() {
    use bridge_daemon::rooms::exec::{ExecDone, ExecInput, ExecOutcome, ExecRequest};
    let h = start().await;
    let bin = h.root.join("bin");
    let work = h.root.join("work");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(&work).unwrap();
    let exe = bin.join("agettalk-pty-fixture.exe");
    std::fs::copy(pty_fixture(), &exe).unwrap();
    let change = h
        .exec_measure(ExecRequest::Create {
            input: ExecInput {
                name: "Fixture".into(),
                path: exe.to_string_lossy().into_owned(),
                shell: false,
                entry_files: vec![],
                args: vec!["echo-stdin".into()],
                resume_args: None,
                cwd_choices: vec![work.to_string_lossy().into_owned()],
                env_set: vec![],
                env_pass: vec![],
                approval: Default::default(),
                readiness: bridge_rooms::exec_profile::Readiness::FirstOutput,
                pty_default: bridge_rooms::exec_profile::PtySize::default(),
            },
            confirm: None,
        })
        .await
        .unwrap();
    let ExecDone::Changed {
        outcome: ExecOutcome::Created(profile),
        ..
    } = h.exec_change(change).await.unwrap()
    else {
        panic!("not created")
    };
    let p = phone(&h).await;
    let (mut ws, hello) = ws_hello(&h, &p).await;
    let epoch = hello["payload"]["historyEpoch"]
        .as_str()
        .unwrap()
        .to_owned();
    let s0 = hello["payload"]["sequence"].as_u64().unwrap();
    send(
        &mut ws,
        "room.create",
        json!({"profileId": profile, "name": "fixture"}),
    )
    .await;
    let room = loop {
        let e = expect(&mut ws, "room.state").await;
        if e["payload"]["phase"] == "active" {
            break e["payload"]["roomId"].as_str().unwrap().to_owned();
        }
    };
    // Live events keep coming while the replay runs.
    for i in 0..8 {
        send(
            &mut ws,
            "message.send",
            json!({"roomId": room, "text": format!("m{i}")}),
        )
        .await;
    }
    let c = send(
        &mut ws,
        "sync.request",
        json!({"afterSequence": s0, "historyEpoch": epoch}),
    )
    .await;
    for i in 8..12 {
        send(
            &mut ws,
            "message.send",
            json!({"roomId": room, "text": format!("m{i}")}),
        )
        .await;
    }
    let mut seen = std::collections::BTreeSet::new();
    let w = loop {
        let e = next(&mut ws).await;
        assert_ne!(e["type"], "error", "{e}");
        if e["type"] == "sync.complete" && e["clientRequestId"] == c.as_str() {
            break e["payload"]["sequence"].as_u64().unwrap();
        }
        if let Some(s) = e["sequence"].as_u64() {
            seen.insert(s);
        }
    };
    assert!(w > s0);
    let missing: Vec<u64> = (s0 + 1..=w).filter(|s| !seen.contains(s)).collect();
    assert!(
        missing.is_empty(),
        "not seen before sync.complete: {missing:?}"
    );
    // Until the last message's end state: nothing at or below W any more.
    let mut sent = 0;
    let wait = async {
        while sent < 12 {
            let e = next(&mut ws).await;
            assert_ne!(e["type"], "error", "{e}");
            if let Some(s) = e["sequence"].as_u64() {
                assert!(s > w, "an event at {s} after sync.complete {w}: {e}");
            }
            if e["type"] == "message.delivery" && e["payload"]["state"] == "sent" {
                sent += 1;
            }
            if e["type"] == "sync.gap" {
                assert!(e["payload"]["toSequence"].as_u64().unwrap() > w, "{e}");
            }
        }
    };
    // Some `sent` came before sync.complete: wait until the history has them all instead.
    let _ = tokio::time::timeout(Duration::from_secs(5), wait).await;
    within_shutdown(&h).await;
}

async fn within_shutdown(h: &BridgeHandle) {
    tokio::time::timeout(LIMIT, h.shutdown()).await.unwrap();
}
