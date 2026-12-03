//! Oracle adapter and driver-patch tests against a fake TNS listener (TLS 1.3, the connect,
//! protocol, data types and both authentication phases, then a `STATUS` answer to every
//! request). No Oracle server is involved: queries are never answered with rows.

use std::io;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicBool, AtomicUsize};

use bridge_rooms::profile::{DbTlsTrust, ProfileSpec};
use bridge_rooms::room::{AuthMethod, Endpoint, EnvLabel, RoomKind, RoomTarget};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;
use crate::target::ResolveFuture;

const DB_USER: &str = "appuser";
const DB_PASSWORD: &str = "ora secret pw 42";
const TLS_NAME: &str = "db.test";
const SERVICE: &str = "FREEPDB1";

const CONNECT: u8 = 1;
const ACCEPT: u8 = 2;
const REDIRECT: u8 = 5;
const DATA: u8 = 6;
const MARKER: u8 = 12;
const VERIFIER_12C: u32 = 0x4815;
const VERIFIER_11G: u32 = 0xb152;

// ---------------------------------------------------------------- certificates

struct Pki {
    ca_der: Vec<u8>,
    leaf_chain: Vec<rustls::pki_types::CertificateDer<'static>>,
    leaf_key: Vec<u8>,
}

fn pki(name: &str) -> Pki {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec![name.to_owned()])
        .unwrap()
        .signed_by(&leaf_key, &ca)
        .unwrap();
    Pki {
        ca_der: ca.der().to_vec(),
        leaf_chain: vec![leaf.der().clone()],
        leaf_key: leaf_key.serialize_der(),
    }
}

fn server_tls(p: &Pki) -> Arc<rustls::ServerConfig> {
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        p.leaf_chain.clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(p.leaf_key.clone())),
    )
    .unwrap();
    Arc::new(cfg)
}

// ---------------------------------------------------------------- TNS / TTC encoding

trait Wire: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Wire for T {}

struct Pkt {
    typ: u8,
    data_flags: u16,
    body: Vec<u8>,
}

/// One packet; the length is 16 bits until the connection is accepted, 32 bits after.
async fn read_pkt(s: &mut (dyn Wire + '_), full: bool) -> io::Result<Pkt> {
    let mut head = [0u8; 8];
    s.read_exact(&mut head).await?;
    let len = if full {
        u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize
    } else {
        usize::from(u16::from_be_bytes([head[0], head[1]]))
    };
    if !(8..=1 << 20).contains(&len) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut rest = vec![0u8; len - 8];
    s.read_exact(&mut rest).await?;
    let typ = head[4];
    let (data_flags, body) = if typ == DATA && rest.len() >= 2 {
        (u16::from_be_bytes([rest[0], rest[1]]), rest[2..].to_vec())
    } else {
        (0, rest)
    };
    Ok(Pkt {
        typ,
        data_flags,
        body,
    })
}

fn pkt(typ: u8, body: &[u8], full: bool) -> Vec<u8> {
    let extra = if typ == DATA { 2 } else { 0 };
    let len = 8 + extra + body.len();
    let mut v = if full {
        u32::try_from(len).unwrap().to_be_bytes().to_vec()
    } else {
        let mut v = u16::try_from(len).unwrap().to_be_bytes().to_vec();
        v.extend([0, 0]);
        v
    };
    v.extend([typ, 0, 0, 0]);
    if typ == DATA {
        v.extend([0, 0]);
    }
    v.extend_from_slice(body);
    v
}

/// Oracle's variable-length unsigned integer: a length byte, then big-endian bytes.
fn ub(n: u32) -> Vec<u8> {
    if n == 0 {
        return vec![0];
    }
    let b = n.to_be_bytes();
    let skip = b.iter().take_while(|x| **x == 0).count();
    let mut v = vec![u8::try_from(4 - skip).unwrap()];
    v.extend_from_slice(&b[skip..]);
    v
}

/// A string with a ub4 length, then a short length and the bytes.
fn dstr(s: &str) -> Vec<u8> {
    let mut v = ub(u32::try_from(s.len()).unwrap());
    if !s.is_empty() {
        v.push(u8::try_from(s.len()).unwrap());
        v.extend_from_slice(s.as_bytes());
    }
    v
}

/// `STATUS`: call status 0, sequence 0. Ends every answer (no end-of-response support).
fn status() -> Vec<u8> {
    let mut v = vec![9];
    v.extend(ub(0));
    v.extend(ub(0));
    v
}

fn params(pairs: &[(&str, String, u32)]) -> Vec<u8> {
    let mut v = vec![8];
    v.extend(ub(u32::try_from(pairs.len()).unwrap()));
    for (k, val, flags) in pairs {
        v.extend(dstr(k));
        v.extend(dstr(val));
        v.extend(ub(*flags));
    }
    v.extend(status());
    v
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

fn protocol_answer() -> Vec<u8> {
    let mut v = vec![1, 6, 0, b'x', 0];
    v.extend(873u16.to_le_bytes()); // AL32UTF8
    v.push(0); // flags
    v.extend([0, 0]); // no character set graph
    v.extend(11u16.to_be_bytes()); // FDO length
    v.extend([0; 5]);
    v.extend([0, 0]); // offsets
    v.extend([0, 0]);
    v.extend(2000u16.to_be_bytes()); // AL16UTF16
    v.extend([0, 0]); // no compile or runtime capabilities
    v
}

fn data_types_answer() -> Vec<u8> {
    let mut v = vec![2, 0x80, 0, 0, 0, 60, 60, 60, 0x80, 0, 0, 0];
    v.extend([0, 0]);
    v
}

fn phase_one_answer(verifier: u32, (vgen, sder): (&str, &str)) -> Vec<u8> {
    params(&[
        ("AUTH_SESSKEY", hex(&[0x5a; 32]), 0),
        ("AUTH_VFR_DATA", hex(&[0x11; 16]), verifier),
        ("AUTH_PBKDF2_CSK_SALT", hex(&[0x22; 16]), 0),
        ("AUTH_PBKDF2_VGEN_COUNT", vgen.into(), 0),
        ("AUTH_PBKDF2_SDER_COUNT", sder.into(), 0),
    ])
}

fn phase_two_answer() -> Vec<u8> {
    params(&[
        ("AUTH_SESSION_ID", "41".into(), 0),
        ("AUTH_SERIAL_NUM", "7".into(), 0),
        ("AUTH_VERSION_NO", "385875968".into(), 0),
    ])
}

// ---------------------------------------------------------------- the fake listener

#[derive(Default)]
struct OraLog {
    tls_handshakes: AtomicUsize,
    tls12_hellos: AtomicUsize,
    connects: AtomicUsize,
    auth_phase_one: AtomicUsize,
    auth_phase_two: AtomicUsize,
    /// Requests after authentication (statements, transaction ends, log off).
    requests: AtomicUsize,
    interrupts: AtomicUsize,
    /// The session with the driver ended (its stream closed or failed).
    ended: AtomicBool,
    /// Bytes of the phase two message (holds the encrypted password).
    phase_two: StdMutex<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Normal,
    Redirect,
    /// A `REDIRECT` announcing 0 bytes of address data, again for every connect packet.
    RedirectZero,
    Tls12,
}

#[derive(Clone)]
struct FakeOra {
    tls: Arc<rustls::ServerConfig>,
    mode: Mode,
    verifier: u32,
    /// Leave the request with this index (0-based, after authentication) unanswered.
    hold: Option<usize>,
    /// Answer the request with this index one byte at a time, without end.
    drip: Option<usize>,
    /// Answer the request with this index with part of a packet; the rest follows the
    /// interrupt, before the reset marker.
    split: Option<usize>,
    /// Answer the request with this index with a packet header larger than the SDU.
    oversized: Option<usize>,
    /// `AUTH_PBKDF2_VGEN_COUNT` and `AUTH_PBKDF2_SDER_COUNT` of the first answer.
    pbkdf2: (&'static str, &'static str),
    log: Arc<OraLog>,
}

impl FakeOra {
    fn new(p: &Pki) -> Self {
        Self {
            tls: server_tls(p),
            mode: Mode::Normal,
            verifier: VERIFIER_12C,
            hold: None,
            drip: None,
            split: None,
            oversized: None,
            pbkdf2: ("4096", "3"),
            log: Arc::new(OraLog::default()),
        }
    }

    fn with(mut self, f: impl FnOnce(&mut Self)) -> Self {
        f(&mut self);
        self
    }

    async fn listen(self) -> (u16, Arc<OraLog>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let log = Arc::clone(&self.log);
        tokio::spawn(async move {
            while let Ok((s, _)) = l.accept().await {
                tokio::spawn(self.clone().serve(s));
            }
        });
        (port, log)
    }

    /// Answer a TLS 1.3-only `ClientHello` as a TLS 1.2-only server would (an alert).
    async fn tls12_only<S: Wire>(&self, s: &mut S) {
        let mut head = [0u8; 5];
        if s.read_exact(&mut head).await.is_err() || head[0] != 0x16 {
            return;
        }
        let mut hello = vec![0; usize::from(u16::from_be_bytes([head[3], head[4]]))];
        if s.read_exact(&mut hello).await.is_err() {
            return;
        }
        self.log.tls12_hellos.fetch_add(1, Ordering::SeqCst);
        let _ = s
            .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46])
            .await;
        let mut sink = [0u8; 512];
        while matches!(
            tokio::time::timeout(Duration::from_secs(5), s.read(&mut sink)).await,
            Ok(Ok(n)) if n > 0
        ) {}
    }

    async fn serve<S: Wire + 'static>(self, mut s: S) {
        if self.mode == Mode::Tls12 {
            self.tls12_only(&mut s).await;
            return;
        }
        let Ok(mut s) = tokio_rustls::TlsAcceptor::from(Arc::clone(&self.tls))
            .accept(s)
            .await
        else {
            return;
        };
        self.log.tls_handshakes.fetch_add(1, Ordering::SeqCst);
        let _ = self.session(&mut s).await;
        self.log.ended.store(true, Ordering::SeqCst);
    }

    async fn send(&self, s: &mut (dyn Wire + '_), bytes: &[u8]) -> io::Result<()> {
        s.write_all(bytes).await?;
        s.flush().await
    }

    async fn session(&self, s: &mut (dyn Wire + '_)) -> io::Result<()> {
        let c = read_pkt(s, false).await?;
        if c.typ != CONNECT || c.body.len() < 18 {
            return Ok(());
        }
        self.log.connects.fetch_add(1, Ordering::SeqCst);
        // Connect data above 230 bytes follows in its own data packet.
        if u16::from_be_bytes([c.body[16], c.body[17]]) > 230 {
            read_pkt(s, false).await?;
        }
        if self.mode == Mode::Redirect {
            let to = "(ADDRESS=(PROTOCOL=tcp)(HOST=10.9.9.9)(PORT=1521))\0(DESCRIPTION=)";
            let mut r = pkt(
                REDIRECT,
                &u16::try_from(to.len()).unwrap().to_be_bytes(),
                false,
            );
            r.extend(pkt(DATA, to.as_bytes(), false));
            self.send(s, &r).await?;
            let mut sink = [0u8; 256];
            while matches!(s.read(&mut sink).await, Ok(n) if n > 0) {}
            return Ok(());
        }
        if self.mode == Mode::RedirectZero {
            loop {
                self.send(s, &pkt(REDIRECT, &0u16.to_be_bytes(), false))
                    .await?;
                let c = read_pkt(s, false).await?;
                if c.typ != CONNECT || c.body.len() < 18 {
                    return Ok(());
                }
                self.log.connects.fetch_add(1, Ordering::SeqCst);
                if u16::from_be_bytes([c.body[16], c.body[17]]) > 230 {
                    read_pkt(s, false).await?;
                }
            }
        }
        let mut accept = 315u16.to_be_bytes().to_vec();
        accept.extend([0; 12]);
        accept.push(0); // no native network encryption
        accept.extend([0; 9]);
        accept.extend(super::SDU.to_be_bytes());
        self.send(s, &pkt(ACCEPT, &accept, false)).await?;
        read_pkt(s, true).await?;
        self.send(s, &pkt(DATA, &protocol_answer(), true)).await?;
        read_pkt(s, true).await?;
        self.send(s, &pkt(DATA, &data_types_answer(), true)).await?;
        read_pkt(s, true).await?;
        self.log.auth_phase_one.fetch_add(1, Ordering::SeqCst);
        self.send(
            s,
            &pkt(DATA, &phase_one_answer(self.verifier, self.pbkdf2), true),
        )
        .await?;
        let two = read_pkt(s, true).await?;
        self.log.auth_phase_two.fetch_add(1, Ordering::SeqCst);
        *self.log.phase_two.lock().unwrap() = two.body;
        self.send(s, &pkt(DATA, &phase_two_answer(), true)).await?;
        let mut answered = 0;
        // The rest of a packet sent in part (`split`), sent after the interrupt.
        let mut rest: Option<Vec<u8>> = None;
        loop {
            let p = read_pkt(s, true).await?;
            if p.typ == MARKER {
                // An interrupt: reset marker, then one answer that the driver discards.
                if p.body.get(2) == Some(&3) {
                    self.log.interrupts.fetch_add(1, Ordering::SeqCst);
                    let mut r = rest.take().unwrap_or_default();
                    r.extend(pkt(MARKER, &[1, 0, 2], true));
                    r.extend(pkt(DATA, &status(), true));
                    self.send(s, &r).await?;
                }
                continue;
            }
            if p.typ != DATA || p.data_flags & 0x40 != 0 {
                continue;
            }
            self.log.requests.fetch_add(1, Ordering::SeqCst);
            let index = answered;
            answered += 1;
            if self.hold == Some(index) {
                continue;
            }
            if self.drip == Some(index) {
                // A packet that never completes, one byte at a time, until the driver goes.
                let mut head = 8000u32.to_be_bytes().to_vec();
                head.extend([DATA, 0, 0, 0, 0, 0]);
                self.send(s, &head).await?;
                loop {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    self.send(s, &[0]).await?;
                }
            }
            if self.split == Some(index) {
                // 4000 bytes of a 6000-byte data packet now, the rest after the interrupt.
                let mut whole = pkt(DATA, &[0u8; 5990], true);
                rest = Some(whole.split_off(4000));
                self.send(s, &whole).await?;
                continue;
            }
            if self.oversized == Some(index) {
                let mut head = (super::SDU + 100).to_be_bytes().to_vec();
                head.extend([DATA, 0, 0, 0, 0, 0]);
                self.send(s, &head).await?;
                continue;
            }
            self.send(s, &pkt(DATA, &status(), true)).await?;
        }
    }
}

// ---------------------------------------------------------------- client fixtures

fn tls_of(p: &Pki) -> TlsSetup {
    tls::setup(
        &DbTlsTrust {
            anchor_der: p.ca_der.clone(),
            server_name: Some(TLS_NAME.into()),
        },
        TLS_NAME,
    )
    .unwrap()
}

fn config() -> oracledb::Config {
    oracledb::Config::default()
        .set_user(DB_USER)
        .set_password(DB_PASSWORD)
}

/// A test's connection: dropped (log off) on a blocking thread, never on a tokio worker.
struct Held(Option<Connection>);

impl Held {
    fn take(mut self) -> Connection {
        self.0.take().unwrap()
    }
}

impl std::ops::Deref for Held {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        self.0.as_ref().unwrap()
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if let Some(c) = self.0.take() {
            drop(Handle::current().spawn_blocking(move || drop(c)));
        }
    }
}

/// The driver over an in-memory stream to `fake`, with our bridge, on a blocking thread.
async fn driver_connect(
    fake: FakeOra,
    protocol: &'static str,
    tls: TlsSetup,
) -> (Result<Held, oracledb::Error>, Arc<Watch>) {
    let (client, server) = tokio::io::duplex(64 * 1024);
    tokio::spawn(fake.serve(server));
    let watch = Arc::new(Watch::new(Duration::from_secs(10)));
    let bridge = BridgeStream::new(Box::new(client), Handle::current(), Arc::clone(&watch));
    let r = tokio::task::spawn_blocking(move || {
        let target = StreamTarget {
            host: "127.0.0.1",
            port: 1522,
            service_name: SERVICE,
            protocol,
            sdu: SDU,
        };
        Connection::connect_on_stream(config(), &target, Box::new(bridge), tls)
            .map(|c| Held(Some(c)))
    })
    .await
    .unwrap();
    (r, watch)
}

fn fast() -> DbOptions {
    DbOptions {
        connect_timeout: Duration::from_secs(10),
        query_timeout: Duration::from_secs(5),
        cancel_grace: Duration::from_secs(2),
        ..DbOptions::default()
    }
}

/// A session on a connection to `fake` (read-only profile).
async fn session(p: &Pki, fake: FakeOra) -> (OraSession, Arc<OraLog>) {
    session_with(p, fake, true, None).await
}

/// A session on a connection to `fake`, with the profile's read-only flag and an optional
/// pinned-value reader (pinned to `("APP", "APP")`).
async fn session_with(
    p: &Pki,
    fake: FakeOra,
    read_only: bool,
    read_pins: Option<PinReader>,
) -> (OraSession, Arc<OraLog>) {
    let log = Arc::clone(&fake.log);
    let (conn, watch) = driver_connect(fake, "tcps", tls_of(p)).await;
    let conn = conn.unwrap().take();
    let pinned = ("APP".to_owned(), "APP".to_owned());
    (
        OraSession::with_pins(conn, watch, read_only, fast(), read_pins, pinned),
        log,
    )
}

fn ora_spec(port: u16, anchor: &[u8]) -> ProfileSpec {
    ProfileSpec {
        kind: RoomKind::Db,
        env_label: EnvLabel::Development,
        target: RoomTarget::Db {
            endpoint: Endpoint::new(DB_USER, "127.0.0.1", port).unwrap(),
            database: SERVICE.into(),
            tunnel: None,
        },
        auth_method: AuthMethod::Password,
        key_id: None,
        read_only: true,
        registered_logs: Vec::new(),
        db_channel_binding: Default::default(),
        db_tls: Some(DbTlsTrust {
            anchor_der: anchor.to_vec(),
            server_name: Some(TLS_NAME.into()),
        }),
    }
}

fn ora_target(spec: ProfileSpec) -> (ProfileRegistry, OraTarget) {
    let mut reg = ProfileRegistry::new();
    let id = reg
        .create_with_dialect(spec, Some(DbDialect::Oracle))
        .unwrap();
    let t = OraTarget::from_registry(&reg, &id).unwrap();
    (reg, t)
}

struct Loopback(u16);

impl Resolver for Loopback {
    fn resolve<'a>(&'a self, _host: &'a str, _port: u16) -> ResolveFuture<'a> {
        let port = self.0;
        Box::pin(async move { Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]) })
    }
}

fn pw() -> Zeroizing<String> {
    Zeroizing::new(DB_PASSWORD.to_owned())
}

// ---------------------------------------------------------------- tests

/// O2: a `tcp` (plaintext) target is refused before a single byte is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plain_tcp_is_refused_before_anything_is_sent() {
    let p = pki(TLS_NAME);
    let (client, mut server) = tokio::io::duplex(64 * 1024);
    let seen = tokio::spawn(async move {
        let mut got = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), server.read_to_end(&mut got)).await;
        got
    });
    let watch = Arc::new(Watch::new(Duration::from_secs(2)));
    let bridge = BridgeStream::new(Box::new(client), Handle::current(), watch);
    let tls = tls_of(&p);
    let r = tokio::task::spawn_blocking(move || {
        let target = StreamTarget {
            host: "127.0.0.1",
            port: 1521,
            service_name: SERVICE,
            protocol: "tcp",
            sdu: SDU,
        };
        Connection::connect_on_stream(config(), &target, Box::new(bridge), tls).map(|_| ())
    })
    .await
    .unwrap();
    let e = r.unwrap_err();
    assert!(matches!(e.kind(), ErrorKind::AgettalkTlsRequired), "{e}");
    assert_eq!(connect_error(&e), RemoteError::DbTlsRequired);
    let got = seen.await.unwrap();
    assert!(
        got.is_empty(),
        "nothing may be sent in plaintext: {} bytes",
        got.len()
    );
}

/// O2: a server without TLS 1.3 is a version error; nothing else is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls12_only_server_is_refused() {
    let p = pki(TLS_NAME);
    let fake = FakeOra::new(&p).with(|f| f.mode = Mode::Tls12);
    let (port, log) = fake.listen().await;
    let (_reg, t) = ora_target(ora_spec(port, &p.ca_der));
    let mut buf = pw();
    let r = OraConnector::new()
        .with_resolver(Arc::new(Loopback(port)))
        .with_options(fast())
        .connect_direct(&t, &mut buf)
        .await;
    assert_eq!(r.unwrap_err(), RemoteError::DbTlsVersion);
    assert!(buf.is_empty(), "caller's buffer wiped");
    assert_eq!(log.tls12_hellos.load(Ordering::SeqCst), 1);
    assert_eq!(log.connects.load(Ordering::SeqCst), 0);
    assert_eq!(RemoteError::DbTlsVersion.code(), "db.tls_version");
}

/// O1: a listener redirect is refused; the driver dials nothing else.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listener_redirect_is_refused() {
    let p = pki(TLS_NAME);
    let fake = FakeOra::new(&p).with(|f| f.mode = Mode::Redirect);
    let log = Arc::clone(&fake.log);
    let (r, _w) = driver_connect(fake, "tcps", tls_of(&p)).await;
    let e = r.map(|_| ()).unwrap_err();
    assert!(
        matches!(e.kind(), ErrorKind::AgettalkRedirectRefused),
        "{e}"
    );
    assert_eq!(connect_error(&e), RemoteError::DbRedirectRefused);
    assert_eq!(RemoteError::DbRedirectRefused.code(), "db.redirect_refused");
    assert_eq!(log.connects.load(Ordering::SeqCst), 1);
    assert_eq!(log.auth_phase_one.load(Ordering::SeqCst), 0);
}

/// O3: an 11G (SHA-1) verifier is refused while reading the first answer; nothing derived from
/// the password is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verifier_11g_is_refused_before_the_password_is_used() {
    let p = pki(TLS_NAME);
    let fake = FakeOra::new(&p).with(|f| f.verifier = VERIFIER_11G);
    let log = Arc::clone(&fake.log);
    let (r, _w) = driver_connect(fake, "tcps", tls_of(&p)).await;
    let e = r.map(|_| ()).unwrap_err();
    assert!(
        matches!(e.kind(), ErrorKind::AgettalkVerifierRefused),
        "{e}"
    );
    assert_eq!(connect_error(&e), RemoteError::DbAuthUnsupported);
    // Give the fake a moment to read anything that might have followed.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(log.auth_phase_one.load(Ordering::SeqCst), 1);
    assert_eq!(log.auth_phase_two.load(Ordering::SeqCst), 0);
}

/// O3: after a 12C authentication the connection holds no password, and `Debug` of the
/// configuration never shows it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn password_is_taken_out_after_authentication() {
    let p = pki(TLS_NAME);
    let shown = format!("{:?}", config());
    assert!(!shown.contains(DB_PASSWORD), "{shown}");
    let fake = FakeOra::new(&p);
    let log = Arc::clone(&fake.log);
    let (r, _w) = driver_connect(fake, "tcps", tls_of(&p)).await;
    let conn = r.unwrap();
    assert!(!conn.agettalk_holds_password());
    assert_eq!(log.auth_phase_two.load(Ordering::SeqCst), 1);
    // The phase two message carries the password only encrypted.
    let two = log.phase_two.lock().unwrap().clone();
    assert!(
        !two.windows(DB_PASSWORD.len())
            .any(|w| w == DB_PASSWORD.as_bytes())
    );
    assert!(two.windows(13).any(|w| w == b"AUTH_PASSWORD"));
    // A password change cannot reuse it.
    let e = conn.change_password(DB_PASSWORD, "new").unwrap_err();
    assert!(matches!(e.kind(), ErrorKind::AgettalkPasswordNotRetained));
    tokio::task::spawn_blocking(move || drop(conn))
        .await
        .unwrap();
}

/// Child of [`packet_dump_variable_prints_nothing`]: a full connection with the environment
/// variable that upstream used to dump every packet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "run as a child process by packet_dump_variable_prints_nothing"]
async fn child_connect_with_packet_variable() {
    assert!(std::env::var_os("RSO_DEBUG_PACKETS").is_some());
    let p = pki(TLS_NAME);
    let (r, _w) = driver_connect(FakeOra::new(&p), "tcps", tls_of(&p)).await;
    let conn = r.unwrap();
    tokio::task::spawn_blocking(move || drop(conn))
        .await
        .unwrap();
}

/// O4: with `RSO_DEBUG_PACKETS` set, a whole connection (TLS, both authentication phases, log
/// off) writes nothing to stdout or stderr.
#[test]
fn packet_dump_variable_prints_nothing() {
    let exe = std::env::current_exe().unwrap();
    let out = std::process::Command::new(exe)
        .args([
            "db::oracle::tests::child_connect_with_packet_variable",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("RSO_DEBUG_PACKETS", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stdout}\n{stderr}");
    assert!(stdout.contains("1 passed"), "{stdout}");
    for text in [&stdout, &stderr] {
        for needle in ["Sending", "Receiving", "AUTH_", "0000 :", DB_USER] {
            assert!(!text.contains(needle), "{needle} in output:\n{text}");
        }
    }
}

/// O5: a cancel that came before the statement started ends it `Cancelled`; nothing is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_before_start_is_sticky() {
    let p = pki(TLS_NAME);
    let fake = FakeOra::new(&p).with(|f| f.hold = Some(0));
    let (s, log) = session(&p, fake).await;
    let h = s.cancel_handle();
    assert!(!h.cancel(), "no statement running yet");
    let r = s
        .execute(DbRequest::Direct("SELECT 1 FROM dual"))
        .await
        .unwrap();
    assert_eq!(r.status, OraStatus::Cancelled);
    assert!(!r.interrupted);
    assert_eq!(log.requests.load(Ordering::SeqCst), 0, "nothing sent");
    s.close().await;
}

/// O5: a cancel during a statement interrupts the read, the driver sends a break and resets the
/// connection, and the session stays usable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_during_a_statement_sends_a_break() {
    let p = pki(TLS_NAME);
    // `SET TRANSACTION READ ONLY` is answered, the query is not.
    let fake = FakeOra::new(&p).with(|f| f.hold = Some(1));
    let (s, log) = session(&p, fake).await;
    let h = s.cancel_handle();
    let stop = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        h.cancel()
    });
    let r = s
        .execute(DbRequest::Direct("SELECT 1 FROM dual"))
        .await
        .unwrap();
    assert!(stop.await.unwrap(), "the statement was running");
    assert_eq!(r.status, OraStatus::Cancelled);
    assert!(r.interrupted);
    assert_eq!(log.interrupts.load(Ordering::SeqCst), 1);
    assert!(!s.is_closed());
    s.close().await;
}

/// O6: cells are mapped one by one against the budget; the rest of the row that passes it is
/// never mapped, and the row limit applies before a row is mapped.
#[test]
fn cell_budget_stops_mapping_mid_row() {
    let limits = ResultLimits {
        max_rows: 200,
        max_bytes: 10_000,
        cell_preview_bytes: 4096,
    };
    let mut c = Collector::new(limits);
    let big = "x".repeat(4000);
    let mut mapped = 0;
    let mut rows = 0;
    while take_row(&mut c, 3, |_| {
        mapped += 1;
        map_cell(Some(CellView::Str(&big)), 4096)
    }) {
        rows += 1;
    }
    assert_eq!(rows, 0, "a 12 KB row does not fit a 10 KB budget");
    assert_eq!(
        mapped, 3,
        "the third cell passed the budget; nothing after it"
    );
    assert_eq!(c.truncated, Some(Truncation::Bytes));
    // Previews are cut at the cell limit; LOBs show their size only.
    let cell = map_cell(Some(CellView::Str(&big)), 100);
    assert_eq!(
        cell,
        PgCell::Str {
            v: "x".repeat(100),
            len: 4000,
            trunc: true
        }
    );
    let lob = map_cell(
        Some(CellView::Lob {
            type_name: "DB_TYPE_CLOB",
            size: Some(1 << 30),
        }),
        100,
    );
    assert_eq!(
        lob,
        PgCell::Other {
            type_name: "db_type_clob".into(),
            len: 1 << 30
        }
    );
    // Row limit.
    let mut c = Collector::new(ResultLimits::default());
    let mut n = 0;
    while take_row(&mut c, 1, |_| PgCell::Int("1".into())) {
        n += 1;
    }
    assert_eq!(n, 200);
    assert_eq!(c.truncated, Some(Truncation::Rows));
    assert_eq!(oracledb::MAX_RESPONSE_BYTES, 16 * 1024 * 1024);
}

/// O8: read-only sessions refuse blocks, DDL, `ALTER SESSION`, `EXECUTE IMMEDIATE` and
/// transaction control before anything is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn read_only_refusals_send_nothing() {
    let p = pki(TLS_NAME);
    let (s, log) = session(&p, FakeOra::new(&p)).await;
    for sql in [
        "BEGIN DELETE FROM t; COMMIT; END;",
        "DECLARE x NUMBER; BEGIN NULL; END;\n/",
        "CALL p()",
        "ALTER SESSION SET CURRENT_SCHEMA = other",
        "CREATE TABLE t (a NUMBER)",
        "SELECT 1 FROM dual WHERE EXECUTE IMMEDIATE = 1",
        "COMMIT",
        "SET TRANSACTION READ WRITE",
    ] {
        assert_eq!(
            s.execute(DbRequest::Direct(sql)).await.unwrap_err(),
            RemoteError::DbUnsupported,
            "{sql}"
        );
    }
    assert_eq!(log.requests.load(Ordering::SeqCst), 0, "nothing sent");
    assert!(!s.is_closed());
    s.close().await;
}

/// O7: the connect and execute futures run inside spawned tasks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn futures_run_in_spawned_tasks() {
    let p = pki(TLS_NAME);
    let fake = FakeOra::new(&p).with(|f| f.mode = Mode::Tls12);
    let (port, _log) = fake.listen().await;
    let (_reg, t) = ora_target(ora_spec(port, &p.ca_der));
    let connector = OraConnector::new()
        .with_resolver(Arc::new(Loopback(port)))
        .with_options(fast());
    let r = tokio::spawn(async move {
        let mut buf = pw();
        connector.connect_direct(&t, &mut buf).await.map(|_| ())
    })
    .await
    .unwrap();
    assert_eq!(r, Err(RemoteError::DbTlsVersion));

    let (s, _log) = session(&p, FakeOra::new(&p).with(|f| f.hold = Some(0))).await;
    s.cancel_handle().cancel();
    let (s, r) = tokio::spawn(async move {
        let r = s.execute(DbRequest::Direct("SELECT 1 FROM dual")).await;
        (s, r)
    })
    .await
    .unwrap();
    assert_eq!(r.unwrap().status, OraStatus::Cancelled);
    tokio::spawn(s.close()).await.unwrap();
}

// ---------------------------------------------------------------- review findings

/// Connects to the fake over loopback the way the daemon does (profile, resolver, our TLS).
async fn connect_profile(spec: ProfileSpec, port: u16) -> Result<OraSession, RemoteError> {
    let (_reg, t) = ora_target(spec);
    let mut buf = pw();
    OraConnector::new()
        .with_resolver(Arc::new(Loopback(port)))
        .with_options(fast())
        .connect_direct(&t, &mut buf)
        .await
}

/// O1: host or service name text that would change the connect descriptor is refused before
/// the stream is used.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn descriptor_injection_through_the_target_is_refused() {
    let p = pki(TLS_NAME);
    for (host, service) in [
        ("db)(HOST=10.9.9.9", SERVICE),
        ("127.0.0.1", "FREEPDB1)(SERVER=dedicated"),
        ("127.0.0.1", "S=1"),
        ("db host", SERVICE),
        ("", SERVICE),
    ] {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let seen = tokio::spawn(async move {
            let mut got = Vec::new();
            let _ =
                tokio::time::timeout(Duration::from_secs(2), server.read_to_end(&mut got)).await;
            got
        });
        let bridge = BridgeStream::new(
            Box::new(client),
            Handle::current(),
            Arc::new(Watch::new(Duration::from_secs(2))),
        );
        let tls = tls_of(&p);
        let (h, s) = (host.to_owned(), service.to_owned());
        let r = tokio::task::spawn_blocking(move || {
            let target = StreamTarget {
                host: &h,
                port: 1521,
                service_name: &s,
                protocol: "tcps",
                sdu: SDU,
            };
            Connection::connect_on_stream(config(), &target, Box::new(bridge), tls).map(|_| ())
        })
        .await
        .unwrap();
        assert!(r.is_err(), "{host} / {service}");
        assert!(
            seen.await.unwrap().is_empty(),
            "{host} / {service}: nothing sent"
        );
    }
}

/// O2: a certificate from another CA, or one for another name, fails TLS before anything of
/// the Oracle protocol is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_ca_or_server_name_is_untrusted() {
    let p = pki(TLS_NAME);
    let other = pki(TLS_NAME);
    let (port, log) = FakeOra::new(&p).listen().await;
    let r = connect_profile(ora_spec(port, &other.ca_der), port).await;
    assert_eq!(r.unwrap_err(), RemoteError::DbTlsUntrusted);
    let mut spec = ora_spec(port, &p.ca_der);
    if let Some(t) = spec.db_tls.as_mut() {
        t.server_name = Some("other.test".into());
    }
    let r = connect_profile(spec, port).await;
    assert_eq!(r.unwrap_err(), RemoteError::DbTlsUntrusted);
    assert_eq!(log.tls_handshakes.load(Ordering::SeqCst), 0);
    assert_eq!(log.connects.load(Ordering::SeqCst), 0);
}

/// O1: a redirect that announces no address is refused at once (upstream sent the connect
/// packet again for every such answer, until the connect deadline).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zero_length_redirect_is_refused_at_once() {
    let p = pki(TLS_NAME);
    let fake = FakeOra::new(&p).with(|f| f.mode = Mode::RedirectZero);
    let log = Arc::clone(&fake.log);
    let started = Instant::now();
    let (r, _w) = driver_connect(fake, "tcps", tls_of(&p)).await;
    let e = r.map(|_| ()).unwrap_err();
    assert!(
        matches!(e.kind(), ErrorKind::AgettalkRedirectRefused),
        "{e}"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(log.connects.load(Ordering::SeqCst), 1);
}

/// O3: PBKDF2 iteration counts of 0 or above the caps are refused before the password is used.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pbkdf2_iteration_counts_are_capped() {
    let p = pki(TLS_NAME);
    for counts in [
        ("0", "3"),
        ("100001", "3"),
        ("4096", "0"),
        ("4096", "10001"),
    ] {
        let fake = FakeOra::new(&p).with(|f| f.pbkdf2 = counts);
        let log = Arc::clone(&fake.log);
        let (r, _w) = driver_connect(fake, "tcps", tls_of(&p)).await;
        assert!(r.is_err(), "{counts:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(log.auth_phase_one.load(Ordering::SeqCst), 1, "{counts:?}");
        assert_eq!(log.auth_phase_two.load(Ordering::SeqCst), 0, "{counts:?}");
    }
}

/// O5: a cancel that arrives while a packet is half received. The rest of that packet follows
/// the interrupt; the reset exchange must read it as the same packet (upstream had already
/// counted it as returned and shifted the buffer: garbage or an out-of-bounds panic).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_mid_packet_resets_cleanly() {
    let p = pki(TLS_NAME);
    // `SET TRANSACTION READ ONLY` is answered, the query gets 4000 of 6000 bytes.
    let (s, log) = session(&p, FakeOra::new(&p).with(|f| f.split = Some(1))).await;
    let h = s.cancel_handle();
    let stop = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        h.cancel()
    });
    let r = s
        .execute(DbRequest::Direct("SELECT 1 FROM dual"))
        .await
        .unwrap();
    assert!(stop.await.unwrap());
    assert_eq!(r.status, OraStatus::Cancelled);
    assert_eq!(log.interrupts.load(Ordering::SeqCst), 1);
    assert!(!s.is_closed(), "the reset succeeded");
    s.close().await;
}

/// O5: the transaction end after a statement has an absolute deadline. A server that answers
/// one byte at a time cannot keep the blocking thread (upstream renewed the limit on every
/// read outside a statement).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_drip_cannot_stretch_the_transaction_end() {
    let p = pki(TLS_NAME);
    // SET TRANSACTION answered, the query held (cancelled), the ROLLBACK dripped.
    let fake = FakeOra::new(&p).with(|f| {
        f.hold = Some(1);
        f.drip = Some(2);
    });
    let (s, _log) = session(&p, fake).await;
    let h = s.cancel_handle();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        h.cancel()
    });
    let started = Instant::now();
    let r = tokio::time::timeout(
        Duration::from_secs(20),
        s.execute(DbRequest::Direct("SELECT 1 FROM dual")),
    )
    .await
    .expect("the rollback ends by its own deadline");
    assert_eq!(r.unwrap_err(), RemoteError::DbSessionPolicy);
    assert!(s.is_closed());
    // Check limit (5 s) + cancel grace (2 s) + the cancel delay.
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
}

/// O5: a cancel still interrupts the session's own calls: a COMMIT that drips ends as soon as
/// the cancel (and the grace for the reset) is over, not at the check limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_interrupts_a_dripping_commit() {
    let p = pki(TLS_NAME);
    // Writable profile: the UPDATE is answered, the COMMIT dripped.
    let fake = FakeOra::new(&p).with(|f| f.drip = Some(1));
    let (s, log) = session_with(&p, fake, false, None).await;
    let h = s.cancel_handle();
    let stop = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(500)).await;
        h.cancel()
    });
    let started = Instant::now();
    let r = tokio::time::timeout(
        Duration::from_secs(20),
        s.execute(DbRequest::Direct("UPDATE t SET a = 1")),
    )
    .await
    .unwrap();
    assert!(stop.await.unwrap(), "the commit was running");
    assert_eq!(log.requests.load(Ordering::SeqCst), 2);
    // The commit's outcome is unknown and the connection could not be reset: closed.
    assert_eq!(r.unwrap_err(), RemoteError::DbSessionPolicy);
    assert!(s.is_closed());
    // Cancel delay (0.5 s) + cancel grace (2 s), well under the 5 s check limit.
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "{:?}",
        started.elapsed()
    );
}

/// O5: `close()` logs off under an absolute deadline; a server that drips its answer to the
/// log off cannot keep the blocking thread.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_does_not_leave_a_thread_behind() {
    let p = pki(TLS_NAME);
    let (s, log) = session(&p, FakeOra::new(&p).with(|f| f.drip = Some(0))).await;
    let started = Instant::now();
    s.close().await;
    while !log.ended.load(Ordering::SeqCst) && started.elapsed() < Duration::from_secs(15) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        log.ended.load(Ordering::SeqCst),
        "the log-off thread let the stream go"
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
}

/// O8: a pinned value that changed after a statement closes the session; an unchanged one
/// keeps it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pin_mismatch_closes_the_session() {
    fn same(_: &Connection) -> Result<(String, String), RemoteError> {
        Ok(("APP".into(), "APP".into()))
    }
    fn changed(_: &Connection) -> Result<(String, String), RemoteError> {
        Ok(("OTHER".into(), "APP".into()))
    }
    let p = pki(TLS_NAME);
    for (reader, closes) in [(same as PinReader, false), (changed as PinReader, true)] {
        // The query is held and cancelled; the rollback is answered; then the pins are read.
        let fake = FakeOra::new(&p).with(|f| f.hold = Some(1));
        let (s, _log) = session_with(&p, fake, true, Some(reader)).await;
        let h = s.cancel_handle();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            h.cancel()
        });
        let r = s.execute(DbRequest::Direct("SELECT 1 FROM dual")).await;
        if closes {
            assert_eq!(r.unwrap_err(), RemoteError::DbSessionPolicy);
            assert!(s.is_closed());
        } else {
            assert_eq!(r.unwrap().status, OraStatus::Cancelled);
            assert!(!s.is_closed());
        }
        s.close().await;
    }
}

/// O6: a packet larger than the SDU ends the session at once (upstream waited for it).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn packet_over_the_sdu_closes_the_session() {
    let p = pki(TLS_NAME);
    let (s, _log) = session(&p, FakeOra::new(&p).with(|f| f.oversized = Some(1))).await;
    let r = tokio::time::timeout(
        Duration::from_secs(10),
        s.execute(DbRequest::Direct("SELECT 1 FROM dual")),
    )
    .await
    .unwrap();
    assert_eq!(r.unwrap_err(), RemoteError::DbSessionPolicy);
    assert!(s.is_closed());
}

/// An interrupted statement of a kind that may have committed part of its work is `Unknown`.
#[test]
fn interrupted_blocks_and_ddl_are_unknown() {
    use Interrupt::{Cancel, Timeout};
    assert_eq!(
        interrupted_status(Kind::Query, Some(Cancel)),
        OraStatus::Cancelled
    );
    assert_eq!(
        interrupted_status(Kind::Dml, Some(Timeout)),
        OraStatus::TimedOut
    );
    for kind in [Kind::Plsql, Kind::Ddl, Kind::Other] {
        assert_eq!(interrupted_status(kind, Some(Cancel)), OraStatus::Unknown);
        assert_eq!(interrupted_status(kind, Some(Timeout)), OraStatus::Unknown);
    }
}
