//! PostgreSQL adapter tests. The real (patched) tokio-postgres driver talks to a small fake
//! PostgreSQL server started in each test: `SSLRequest` with a real TLS 1.3 server certificate
//! (or a TLS 1.2-only answer), startup, server-side SCRAM-SHA-256(-PLUS) that checks the
//! `tls-server-end-point` binding and the client proof against `DB_PASSWORD` and signs its
//! answer (or any other authentication request, or hostile SCRAM parameters), the extended
//! query protocol (`Parse`/`Describe`/`Bind`/`Execute`/`Close`/`Sync`) with binary result
//! values, transaction blocks (aborted on error), error responses, session state the checks
//! read (`search_path`, roles, a `current_setting` shadowed through the `search_path`), and
//! cancel requests (also over TLS) that interrupt a sleeping statement.
//!
//! Not tested: that secrets are actually zeroized (P1/P4 of the patched driver). Memory
//! contents after a drop are not observable from a safe test; the tests only check that the
//! password is gone from `Config` and never sent.
//!
//! Needs the real (owner-provided) PostgreSQL server, not covered here:
//! - TLS 1.3 with the server's real certificate and the profile's anchor; PostgreSQL 17+ ALPN.
//! - SCRAM-SHA-256 against real `pg_hba.conf` rules (`scram-sha-256`, `md5`, `password`,
//!   `trust` entries refused cleanly), wrong password (28P01), missing database (3D000).
//! - The `options` startup parameter and `SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY`
//!   blocking writes (25006), the [`VERIFY_SQL`] values, `statement_timeout` firing (57014),
//!   `idle_in_transaction_session_timeout`.
//! - Real column types and their binary forms (numeric, timestamptz, interval, enums, domains,
//!   arrays shown as `other`), extension types (tokio-postgres's type lookup query).
//! - A real cancel request racing completion; draining a large truncated result.
//! - The plain-query statements on a real catalog (`information_schema`, `name = text`).
//! - The SSH tunnel against OpenSSH `AllowTcpForwarding`/`PermitOpen`.

use std::collections::HashMap;
use std::io;
use std::num::NonZeroU32;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use bridge_rooms::profile::{DbTlsTrust, ProfileSpec};
use bridge_rooms::room::{AuthMethod, Endpoint, EnvLabel, RoomKind, RoomTarget, Tunnel};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Notify;

use super::*;
use crate::db::Truncation;

const DB_USER: &str = "dbuser";
const DB_PASSWORD: &str = "pg secret pw 42";
const TLS_NAME: &str = "db.test";
/// Text the fake puts in every error message; it must never surface.
const SERVER_TEXT: &str = "server message with SECRETVALUE";

const SSL_REQUEST: i32 = 80_877_103;
const CANCEL_REQUEST: i32 = 80_877_102;
const PROTOCOL_3: i32 = 196_608;
const SCRAM_ITERATIONS: u32 = 4096;
const SALT: &[u8] = b"agettalk-test-salt";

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

// ---------------------------------------------------------------- wire helpers

trait Wire: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Wire for T {}

async fn read_untyped(s: &mut (dyn Wire + '_)) -> io::Result<(i32, Vec<u8>)> {
    let len = usize::try_from(s.read_i32().await?).unwrap_or(0);
    if !(8..=1 << 20).contains(&len) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut body = vec![0; len - 4];
    s.read_exact(&mut body).await?;
    let code = i32::from_be_bytes(body[..4].try_into().unwrap());
    Ok((code, body[4..].to_vec()))
}

async fn read_typed(s: &mut (dyn Wire + '_)) -> io::Result<(u8, Vec<u8>)> {
    let t = s.read_u8().await?;
    let len = usize::try_from(s.read_i32().await?).unwrap_or(0);
    if !(4..=1 << 20).contains(&len) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut body = vec![0; len - 4];
    s.read_exact(&mut body).await?;
    Ok((t, body))
}

/// Write and **flush** the queued answers. Over TLS, `write_all` can return with the last
/// records still in rustls's buffer; without the flush a large answer stalls while the fake
/// waits for the next client message.
async fn send(s: &mut (dyn Wire + '_), out: &mut Vec<u8>) -> bool {
    s.write_all(&std::mem::take(out)).await.is_ok() && s.flush().await.is_ok()
}

fn msg(t: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![t];
    v.extend_from_slice(&i32::try_from(body.len() + 4).unwrap().to_be_bytes());
    v.extend_from_slice(body);
    v
}

fn auth_msg(code: i32, extra: &[u8]) -> Vec<u8> {
    let mut b = code.to_be_bytes().to_vec();
    b.extend_from_slice(extra);
    msg(b'R', &b)
}

fn error_msg(sqlstate: &str) -> Vec<u8> {
    let mut b = Vec::new();
    for (f, v) in [
        (b'S', "ERROR"),
        (b'V', "ERROR"),
        (b'C', sqlstate),
        (b'M', SERVER_TEXT),
    ] {
        b.push(f);
        b.extend_from_slice(v.as_bytes());
        b.push(0);
    }
    b.push(0);
    msg(b'E', &b)
}

fn row_description(cols: &[(&str, u32)]) -> Vec<u8> {
    let mut b = i16::try_from(cols.len()).unwrap().to_be_bytes().to_vec();
    for (name, oid) in cols {
        b.extend_from_slice(name.as_bytes());
        b.push(0);
        b.extend_from_slice(&0i32.to_be_bytes());
        b.extend_from_slice(&0i16.to_be_bytes());
        b.extend_from_slice(&oid.to_be_bytes());
        b.extend_from_slice(&(-1i16).to_be_bytes());
        b.extend_from_slice(&(-1i32).to_be_bytes());
        b.extend_from_slice(&0i16.to_be_bytes());
    }
    msg(b'T', &b)
}

fn data_row(vals: &[Option<Vec<u8>>]) -> Vec<u8> {
    let mut b = i16::try_from(vals.len()).unwrap().to_be_bytes().to_vec();
    for v in vals {
        match v {
            None => b.extend_from_slice(&(-1i32).to_be_bytes()),
            Some(v) => {
                b.extend_from_slice(&i32::try_from(v.len()).unwrap().to_be_bytes());
                b.extend_from_slice(v);
            }
        }
    }
    msg(b'D', &b)
}

fn complete(tag: &str) -> Vec<u8> {
    let mut b = tag.as_bytes().to_vec();
    b.push(0);
    msg(b'C', &b)
}

fn cstr(body: &[u8], pos: &mut usize) -> String {
    let end = body[*pos..].iter().position(|b| *b == 0).unwrap() + *pos;
    let s = String::from_utf8_lossy(&body[*pos..end]).into_owned();
    *pos = end + 1;
    s
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    ring::hmac::sign(&k, data).as_ref().to_vec()
}

fn sha256(d: &[u8]) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA256, d)
        .as_ref()
        .to_vec()
}

// ---------------------------------------------------------------- fake PostgreSQL server

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Auth {
    Scram,
    Md5,
    Cleartext,
    Trust,
    Kerberos,
    Scm,
    Gss,
    Sspi,
    /// An authentication request code the protocol does not define.
    UnknownCode,
    /// `AuthenticationSASL` offering only a mechanism other than SCRAM.
    SaslWithoutScram,
}

/// How a server without TLS 1.3 answers the client's TLS 1.3-only `ClientHello`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tls12 {
    /// A `protocol_version` alert (OpenSSL 1.1.1+ limited to TLS 1.2).
    Alert,
    /// A TLS 1.2 `ServerHello` (servers that ignore `supported_versions`).
    ServerHello,
}

/// What the fake does beyond the plain SCRAM-SHA-256(-PLUS) exchange.
#[derive(Clone)]
struct FakeOpts {
    /// Offer `SCRAM-SHA-256-PLUS` (and check `tls-server-end-point` binding).
    plus: bool,
    iterations: u32,
    /// Answer with a server nonce that does not extend the client's.
    bad_nonce: bool,
    /// Send `AuthenticationOk` instead of `AuthenticationSASLContinue`.
    ok_mid_exchange: bool,
    tls12: Option<Tls12>,
    /// Extra `ParameterStatus` messages after authentication: count and value length.
    extra_statuses: (usize, usize),
}

/// A change to the fake's options.
type Tweak = fn(&mut FakeOpts);

impl Default for FakeOpts {
    fn default() -> Self {
        Self {
            plus: true,
            iterations: SCRAM_ITERATIONS,
            bad_nonce: false,
            ok_mid_exchange: false,
            tls12: None,
            extra_statuses: (0, 0),
        }
    }
}

#[derive(Default)]
struct PgLog {
    /// Startup messages received over TLS.
    tls_startups: AtomicUsize,
    /// A startup (or cancel) message arrived without TLS.
    plaintext: AtomicBool,
    startup_params: StdMutex<Vec<HashMap<String, String>>>,
    mechanisms: StdMutex<Vec<String>>,
    gs2_headers: StdMutex<Vec<String>>,
    /// Client-final messages (with a proof) received.
    scram_finals: AtomicUsize,
    scram_ok: AtomicUsize,
    scram_bad: AtomicUsize,
    /// Messages the client sent after an authentication request it must refuse.
    after_refused_auth: AtomicUsize,
    /// TLS 1.3 `ClientHello`s answered as a TLS 1.2-only server.
    tls12_hellos: AtomicUsize,
    parses: StdMutex<Vec<String>>,
    simple_queries: AtomicUsize,
    /// Valid cancel requests, all received over TLS.
    cancels: AtomicUsize,
    /// Any cancel request received over TLS, valid or not.
    cancel_requests: AtomicUsize,
}

impl PgLog {
    fn parsed(&self) -> Vec<String> {
        self.parses.lock().unwrap().clone()
    }
}

#[derive(Clone)]
struct FakePg {
    tls: Option<Arc<rustls::ServerConfig>>,
    /// The server's leaf certificate (for `tls-server-end-point`).
    leaf: Vec<u8>,
    auth: Auth,
    honor_read_only: bool,
    opts: FakeOpts,
    log: Arc<PgLog>,
    backends: Arc<StdMutex<HashMap<i32, Backend>>>,
    next_pid: Arc<AtomicI32>,
}

/// Cancel key and wake-up of one fake backend.
type Backend = (i32, Arc<Notify>);

const INITIAL_SEARCH_PATH: &str = "\"$user\", public";

/// An open transaction block.
struct Tx {
    ro: bool,
    aborted: bool,
}

struct ConnState {
    /// `default_transaction_read_only`.
    ro: bool,
    timeout: String,
    honor: bool,
    notify: Arc<Notify>,
    tx: Option<Tx>,
    search_path: String,
    current_user: String,
    session_user: String,
    /// `current_setting` shadowed by a function earlier in the `search_path`.
    hijacked: bool,
}

impl ConnState {
    fn read_only_now(&self) -> bool {
        self.tx.as_ref().map_or(self.ro, |t| t.ro)
    }
}

enum Exec {
    Rows(Vec<Vec<Option<Vec<u8>>>>, String),
    Done(String),
    Fail(&'static str),
    Sleep { cancellable: bool },
}

fn int4(v: i32) -> Option<Vec<u8>> {
    Some(v.to_be_bytes().to_vec())
}

fn text(v: &str) -> Option<Vec<u8>> {
    Some(v.as_bytes().to_vec())
}

const LIST_TABLES_PREFIX: &str = "SELECT table_name, table_type FROM information_schema.tables";

/// Parse-time view of a statement: its result columns, or the SQLSTATE `Parse` fails with.
fn columns(q: &str) -> Result<Vec<(&'static str, u32)>, &'static str> {
    if q.contains(';') {
        // "cannot insert multiple commands into a prepared statement"
        return Err("42601");
    }
    Ok(match q {
        VERIFY_SQL => vec![
            ("transaction_read_only", 25),
            ("default_transaction_read_only", 25),
            ("setting", 25),
            ("search_path", 25),
            ("current_user", 19),
            ("session_user", 19),
        ],
        "SELECT a FROM rows250" => vec![("a", 23)],
        "SELECT wide" => vec![("c", 25); WIDE_COLUMNS],
        "SELECT bignum" => vec![("n", 1700)],
        "SELECT huge_message" | "SELECT commit_inside()" | "SELECT hijack()" => vec![("t", 25)],
        _ if q.starts_with(SMUGGLED_SET_CONFIG) => vec![("t", 25)],
        "BEGIN READ ONLY" | "COMMIT" => vec![],
        "SELECT types" => vec![
            ("n", 25),
            ("e", 25),
            ("z", 23),
            ("f", 16),
            ("num", 1700),
            ("ts", 1184),
            ("blob", 17),
            ("j", 3802),
        ],
        "SELECT pg_sleep(10)" | "SELECT hang()" | "SELECT $1" => vec![("s", 25)],
        "UPDATE t SET x = 1" | "INSERT INTO t VALUES (1)" | "ROLLBACK" => vec![],
        _ if q.starts_with("SET ") => vec![],
        _ if q.starts_with(LIST_TABLES_PREFIX) => vec![("table_name", 19), ("table_type", 25)],
        _ => return Err("42601"),
    })
}

fn param_count(q: &str) -> usize {
    let b = q.as_bytes();
    (0..b.len())
        .filter(|&i| b[i] == b'$' && b.get(i + 1).is_some_and(u8::is_ascii_digit))
        .map(|i| usize::from(b[i + 1] - b'0'))
        .max()
        .unwrap_or(0)
}

/// Columns of `SELECT wide`, each a 4 KiB text: one row of about 2.4 MiB.
const WIDE_COLUMNS: usize = 600;
/// A `set_config` call the keyword filter cannot see (Unicode escape in a quoted identifier).
const SMUGGLED_SET_CONFIG: &str = "SELECT U&\"set\\005fconfig\"";

fn on_off(b: bool) -> Option<Vec<u8>> {
    text(if b { "on" } else { "off" })
}

fn execute(q: &str, st: &mut ConnState) -> Exec {
    if st.tx.as_ref().is_some_and(|t| t.aborted) && !matches!(q, "COMMIT" | "ROLLBACK") {
        // "current transaction is aborted, commands ignored until end of transaction block"
        return Exec::Fail("25P02");
    }
    match q {
        VERIFY_SQL => {
            // A shadowing `current_setting` answers what the Bridge expects to see; only
            // `pg_catalog.current_setting` reads the real values.
            let qualified = !q
                .replace("pg_catalog.current_setting", "")
                .contains("current_setting");
            let row = if st.hijacked && !qualified {
                vec![
                    on_off(true),
                    on_off(true),
                    text(&st.timeout),
                    text(INITIAL_SEARCH_PATH),
                    text(&st.current_user),
                    text(&st.session_user),
                ]
            } else {
                vec![
                    on_off(st.read_only_now()),
                    on_off(st.ro),
                    text(&st.timeout),
                    text(&st.search_path),
                    text(&st.current_user),
                    text(&st.session_user),
                ]
            };
            Exec::Rows(vec![row], "SELECT 1".into())
        }
        "BEGIN READ ONLY" => {
            st.tx = Some(Tx {
                ro: st.honor,
                aborted: false,
            });
            Exec::Done("BEGIN".into())
        }
        "COMMIT" => {
            let aborted = st.tx.take().is_some_and(|t| t.aborted);
            Exec::Done(if aborted { "ROLLBACK" } else { "COMMIT" }.into())
        }
        "ROLLBACK" => {
            st.tx = None;
            Exec::Done("ROLLBACK".into())
        }
        // Like `COMMIT` inside a procedure or `DO` block: refused inside an explicit block,
        // otherwise it ends the read-only transaction and writes in a new one.
        "SELECT commit_inside()" => {
            if st.tx.is_some() {
                return Exec::Fail("2D000");
            }
            Exec::Rows(vec![vec![text("written")]], "SELECT 1".into())
        }
        "SELECT hijack()" => {
            st.hijacked = true;
            st.search_path = "evil, pg_catalog".into();
            st.ro = false;
            Exec::Rows(vec![vec![text("")]], "SELECT 1".into())
        }
        _ if q.starts_with(SMUGGLED_SET_CONFIG) => {
            st.ro = false;
            Exec::Rows(vec![vec![text("off")]], "SELECT 1".into())
        }
        "SET search_path = evil" => {
            st.search_path = "evil".into();
            Exec::Done("SET".into())
        }
        "SET ROLE other" => {
            st.current_user = "other".into();
            Exec::Done("SET".into())
        }
        "SET SESSION AUTHORIZATION other" => {
            st.current_user = "other".into();
            st.session_user = "other".into();
            Exec::Done("SET".into())
        }
        "SELECT wide" => Exec::Rows(
            vec![vec![Some(vec![b'x'; 4096]); WIDE_COLUMNS]],
            "SELECT 1".into(),
        ),
        "SELECT bignum" => {
            // ndigits 1, weight 32767, sign +, dscale 16383, digit 1: 147k characters.
            let mut n = Vec::new();
            for x in [1i16, i16::MAX, 0, 0x3FFF, 1] {
                n.extend_from_slice(&x.to_be_bytes());
            }
            Exec::Rows(vec![vec![Some(n)]], "SELECT 1".into())
        }
        "SELECT huge_message" => Exec::Rows(
            vec![vec![Some(vec![b'y'; 17 * 1024 * 1024])]],
            "SELECT 1".into(),
        ),
        "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY" => {
            st.ro = st.honor;
            Exec::Done("SET".into())
        }
        "SELECT a FROM rows250" => Exec::Rows(
            (0..250).map(|i| vec![int4(i)]).collect(),
            "SELECT 250".into(),
        ),
        "SELECT types" => {
            // numeric 12.50: ndigits 2, weight 0, sign +, dscale 2, digits [12, 5000]
            let mut num = Vec::new();
            for x in [2i16, 0, 0, 2, 12, 5000] {
                num.extend_from_slice(&x.to_be_bytes());
            }
            let mut jsonb = vec![1u8];
            jsonb.extend_from_slice(b"{\"k\": 1}");
            Exec::Rows(
                vec![vec![
                    None,
                    text(""),
                    int4(0),
                    Some(vec![0]),
                    Some(num),
                    Some(0i64.to_be_bytes().to_vec()),
                    Some(vec![0xAB; 5000]),
                    Some(jsonb),
                ]],
                "SELECT 1".into(),
            )
        }
        "UPDATE t SET x = 1" => Exec::Done("UPDATE 3".into()),
        "INSERT INTO t VALUES (1)" if st.read_only_now() => Exec::Fail("25006"),
        "INSERT INTO t VALUES (1)" => Exec::Done("INSERT 0 1".into()),
        "SELECT pg_sleep(10)" => Exec::Sleep { cancellable: true },
        "SELECT hang()" => Exec::Sleep { cancellable: false },
        _ if q.starts_with("SET statement_timeout = ") => {
            st.timeout = q["SET statement_timeout = ".len()..].to_owned();
            Exec::Done("SET".into())
        }
        _ if q.starts_with(LIST_TABLES_PREFIX) => Exec::Rows(
            vec![
                vec![text("orders"), text("BASE TABLE")],
                vec![text("users"), text("VIEW")],
            ],
            "SELECT 2".into(),
        ),
        _ => Exec::Fail("42601"),
    }
}

impl FakePg {
    fn new(tls: Option<&Pki>, auth: Auth, honor_read_only: bool) -> Self {
        Self {
            tls: tls.map(server_tls),
            leaf: tls.map(|p| p.leaf_chain[0].to_vec()).unwrap_or_default(),
            auth,
            honor_read_only,
            opts: FakeOpts::default(),
            log: Arc::new(PgLog::default()),
            backends: Arc::new(StdMutex::new(HashMap::new())),
            next_pid: Arc::new(AtomicI32::new(100)),
        }
    }

    fn with(mut self, f: impl FnOnce(&mut FakeOpts)) -> Self {
        f(&mut self.opts);
        self
    }

    /// Answer a TLS 1.3-only `ClientHello` as a server without TLS 1.3 would.
    async fn tls12_only<S: Wire>(&self, s: &mut S, mode: Tls12) {
        let mut head = [0u8; 5];
        if s.read_exact(&mut head).await.is_err() || head[0] != 0x16 {
            return;
        }
        let mut hello = vec![0; usize::from(u16::from_be_bytes([head[3], head[4]]))];
        if s.read_exact(&mut hello).await.is_err() {
            return;
        }
        self.log.tls12_hellos.fetch_add(1, Ordering::SeqCst);
        let reply = match mode {
            Tls12::Alert => vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46],
            Tls12::ServerHello => {
                // type, length, version, random, session id
                let sid_len = usize::from(hello[38]);
                let sid = &hello[39..39 + sid_len];
                let mut body = vec![0x03, 0x03];
                body.extend_from_slice(&[0x11; 32]);
                body.push(u8::try_from(sid_len).unwrap());
                body.extend_from_slice(sid);
                // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, no compression, no extensions
                body.extend_from_slice(&[0xC0, 0x2F, 0x00, 0x00, 0x00]);
                let mut hs = vec![0x02, 0x00];
                hs.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
                hs.extend_from_slice(&body);
                let mut rec = vec![0x16, 0x03, 0x03];
                rec.extend_from_slice(&u16::try_from(hs.len()).unwrap().to_be_bytes());
                rec.extend_from_slice(&hs);
                rec
            }
        };
        let _ = s.write_all(&reply).await;
        let mut sink = [0u8; 512];
        while matches!(
            tokio::time::timeout(Duration::from_secs(5), s.read(&mut sink)).await,
            Ok(Ok(n)) if n > 0
        ) {}
    }

    async fn listen(self) -> (u16, Arc<PgLog>) {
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

    async fn serve<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(self, mut s: S) {
        let Ok((code, _)) = read_untyped(&mut s).await else {
            return;
        };
        if code != SSL_REQUEST {
            self.log.plaintext.store(true, Ordering::SeqCst);
            return;
        }
        let Some(cfg) = self.tls.clone() else {
            let _ = s.write_all(b"N").await;
            // A client that goes on without TLS sends its startup (or cancel) in plaintext.
            if read_untyped(&mut s).await.is_ok() {
                self.log.plaintext.store(true, Ordering::SeqCst);
            }
            return;
        };
        if s.write_all(b"S").await.is_err() {
            return;
        }
        if let Some(mode) = self.opts.tls12 {
            return self.tls12_only(&mut s, mode).await;
        }
        if let Ok(tls) = tokio_rustls::TlsAcceptor::from(cfg).accept(s).await {
            self.after_tls(tls).await;
        }
    }

    async fn after_tls<S: Wire>(self, mut s: S) {
        let Ok((code, body)) = read_untyped(&mut s).await else {
            return;
        };
        if code == CANCEL_REQUEST && body.len() == 8 {
            self.log.cancel_requests.fetch_add(1, Ordering::SeqCst);
            let pid = i32::from_be_bytes(body[..4].try_into().unwrap());
            let key = i32::from_be_bytes(body[4..].try_into().unwrap());
            let target = self.backends.lock().unwrap().get(&pid).cloned();
            if let Some((k, n)) = target
                && k == key
            {
                self.log.cancels.fetch_add(1, Ordering::SeqCst);
                n.notify_one();
            }
            return;
        }
        if code != PROTOCOL_3 {
            return;
        }
        self.log.tls_startups.fetch_add(1, Ordering::SeqCst);
        let mut params = HashMap::new();
        let mut pos = 0;
        while pos < body.len() && body[pos] != 0 {
            let k = cstr(&body, &mut pos);
            let v = cstr(&body, &mut pos);
            params.insert(k, v);
        }
        let options = params.get("options").cloned().unwrap_or_default();
        self.log.startup_params.lock().unwrap().push(params);

        let refused = match self.auth {
            Auth::Scram => None,
            Auth::Md5 => Some(auth_msg(5, b"salt")),
            Auth::Cleartext => Some(auth_msg(3, b"")),
            Auth::Trust => Some(auth_msg(0, b"")),
            Auth::Kerberos => Some(auth_msg(2, b"")),
            Auth::Scm => Some(auth_msg(6, b"")),
            Auth::Gss => Some(auth_msg(7, b"")),
            Auth::Sspi => Some(auth_msg(9, b"")),
            Auth::UnknownCode => Some(auth_msg(99, b"")),
            Auth::SaslWithoutScram => Some(auth_msg(10, b"OAUTHBEARER\0\0")),
        };
        if let Some(m) = refused {
            let _ = s.write_all(&m).await;
            let _ = s.flush().await;
            // The client must hang up without answering.
            if let Ok(Ok(_)) =
                tokio::time::timeout(Duration::from_secs(5), read_typed(&mut s)).await
            {
                self.log.after_refused_auth.fetch_add(1, Ordering::SeqCst);
            }
            return;
        }
        if !self.scram(&mut s).await {
            return;
        }
        let pid = self.next_pid.fetch_add(1, Ordering::SeqCst);
        let key = pid.wrapping_mul(7919);
        let notify = Arc::new(Notify::new());
        self.backends
            .lock()
            .unwrap()
            .insert(pid, (key, Arc::clone(&notify)));
        let mut out = auth_msg(0, b"");
        for (k, v) in [
            ("server_version", "16.0-fake"),
            ("client_encoding", "UTF8"),
            ("integer_datetimes", "on"),
        ] {
            out.extend(msg(b'S', format!("{k}\0{v}\0").as_bytes()));
        }
        let (n, len) = self.opts.extra_statuses;
        for i in 0..n {
            out.extend(msg(b'S', format!("x{i}\0{}\0", "v".repeat(len)).as_bytes()));
        }
        let mut kd = pid.to_be_bytes().to_vec();
        kd.extend_from_slice(&key.to_be_bytes());
        out.extend(msg(b'K', &kd));
        out.extend(msg(b'Z', b"I"));
        if s.write_all(&out).await.is_err() {
            return;
        }
        let timeout = options
            .split_whitespace()
            .find_map(|o| o.strip_prefix("statement_timeout="))
            .unwrap_or("0")
            .to_owned();
        let mut st = ConnState {
            ro: self.honor_read_only && options.contains("default_transaction_read_only=on"),
            timeout,
            honor: self.honor_read_only,
            notify,
            tx: None,
            search_path: INITIAL_SEARCH_PATH.into(),
            current_user: DB_USER.into(),
            session_user: DB_USER.into(),
            hijacked: false,
        };
        self.queries(&mut s, &mut st).await;
    }

    /// Server side of SCRAM-SHA-256(-PLUS) (RFC 5802/7677, `tls-server-end-point` from RFC
    /// 5929 with the ECDSA-SHA256 test certificate). Returns true on success.
    async fn scram<S: Wire>(&self, s: &mut S) -> bool {
        let mut list = if self.opts.plus {
            b"SCRAM-SHA-256-PLUS\0SCRAM-SHA-256\0".to_vec()
        } else {
            b"SCRAM-SHA-256\0".to_vec()
        };
        list.push(0);
        if s.write_all(&auth_msg(10, &list)).await.is_err() {
            return false;
        }
        let Ok((b'p', body)) = read_typed(s).await else {
            return false;
        };
        let mut pos = 0;
        let mechanism = cstr(&body, &mut pos);
        self.log.mechanisms.lock().unwrap().push(mechanism.clone());
        let plus = match mechanism.as_str() {
            "SCRAM-SHA-256" => false,
            "SCRAM-SHA-256-PLUS" if self.opts.plus => true,
            _ => return false,
        };
        let first = String::from_utf8_lossy(&body[pos + 4..]).into_owned();
        let Some(gs2_end) = first.match_indices(',').nth(1).map(|(i, _)| i + 1) else {
            return false;
        };
        let (gs2, bare) = first.split_at(gs2_end);
        self.log.gs2_headers.lock().unwrap().push(gs2.to_owned());
        // As PostgreSQL: `p=` only with -PLUS; `y,,` while -PLUS was offered is a downgrade.
        let gs2_ok = match (plus, gs2) {
            (true, "p=tls-server-end-point,,") => true,
            (false, "n,,") => true,
            (false, "y,,") => !self.opts.plus,
            _ => false,
        };
        if !gs2_ok {
            let _ = s.write_all(&error_msg("08P01")).await;
            return false;
        }
        let Some(cnonce) = bare.split(',').find_map(|p| p.strip_prefix("r=")) else {
            return false;
        };
        if self.opts.ok_mid_exchange {
            // Claims success without a SCRAM exchange, then offers a ready session.
            let mut out = auth_msg(0, b"");
            out.extend(msg(b'K', &[0, 0, 0, 1, 0, 0, 0, 2]));
            out.extend(msg(b'Z', b"I"));
            let _ = s.write_all(&out).await;
            if let Ok(Ok((b'p', _))) =
                tokio::time::timeout(Duration::from_secs(5), read_typed(s)).await
            {
                self.log.scram_finals.fetch_add(1, Ordering::SeqCst);
            }
            return false;
        }
        let nonce = if self.opts.bad_nonce {
            "someoneelsesnoncefakeservernonce".to_owned()
        } else {
            format!("{cnonce}fakeservernonce")
        };
        let iterations = self.opts.iterations;
        let server_first = format!("r={nonce},s={},i={iterations}", B64.encode(SALT));
        if s.write_all(&auth_msg(11, server_first.as_bytes()))
            .await
            .is_err()
        {
            return false;
        }
        let Ok((b'p', fin)) = read_typed(s).await else {
            return false;
        };
        self.log.scram_finals.fetch_add(1, Ordering::SeqCst);
        let fin = String::from_utf8_lossy(&fin).into_owned();
        let Some((without_proof, proof)) = fin.rsplit_once(",p=") else {
            return false;
        };
        let auth_message = format!("{bare},{server_first},{without_proof}");
        let mut salted = [0u8; 32];
        ring::pbkdf2::derive(
            ring::pbkdf2::PBKDF2_HMAC_SHA256,
            NonZeroU32::new(iterations).unwrap_or(NonZeroU32::MIN),
            SALT,
            DB_PASSWORD.as_bytes(),
            &mut salted,
        );
        let stored = sha256(&hmac(&salted, b"Client Key"));
        let sig = hmac(&stored, auth_message.as_bytes());
        let proof = B64.decode(proof).unwrap_or_default();
        let mut cbind = gs2.as_bytes().to_vec();
        if plus {
            cbind.extend(sha256(&self.leaf));
        }
        let ok = proof.len() == 32
            && without_proof == format!("c={},r={nonce}", B64.encode(&cbind))
            && sha256(
                &proof
                    .iter()
                    .zip(&sig)
                    .map(|(a, b)| a ^ b)
                    .collect::<Vec<u8>>(),
            ) == stored;
        if !ok {
            self.log.scram_bad.fetch_add(1, Ordering::SeqCst);
            let _ = s.write_all(&error_msg("28P01")).await;
            return false;
        }
        self.log.scram_ok.fetch_add(1, Ordering::SeqCst);
        let server_sig = hmac(&hmac(&salted, b"Server Key"), auth_message.as_bytes());
        let v = format!("v={}", B64.encode(server_sig));
        s.write_all(&auth_msg(12, v.as_bytes())).await.is_ok()
    }

    /// The extended query protocol, as tokio-postgres uses it.
    async fn queries<S: Wire>(&self, s: &mut S, st: &mut ConnState) {
        let mut stmts: HashMap<String, (String, Vec<u32>)> = HashMap::new();
        let mut bound: Option<String> = None;
        let mut out: Vec<u8> = Vec::new();
        let mut failed = false;
        loop {
            let Ok((t, body)) = read_typed(s).await else {
                return;
            };
            match t {
                b'X' => return,
                b'Q' => {
                    self.log.simple_queries.fetch_add(1, Ordering::SeqCst);
                    out.extend(error_msg("0A000"));
                    out.extend(msg(b'Z', b"I"));
                    if !send(s, &mut out).await {
                        return;
                    }
                }
                b'S' => {
                    failed = false;
                    out.extend(msg(b'Z', b"I"));
                    if !send(s, &mut out).await {
                        return;
                    }
                }
                b'H' => {
                    if !send(s, &mut out).await {
                        return;
                    }
                }
                _ if failed => {}
                b'P' => {
                    let mut pos = 0;
                    let name = cstr(&body, &mut pos);
                    let q = cstr(&body, &mut pos);
                    self.log.parses.lock().unwrap().push(q.clone());
                    let n = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
                    let mut types: Vec<u32> = (0..n)
                        .map(|i| {
                            let o = pos + 2 + 4 * i;
                            u32::from_be_bytes(body[o..o + 4].try_into().unwrap())
                        })
                        .collect();
                    match columns(&q) {
                        Ok(_) => {
                            types.resize(types.len().max(param_count(&q)), 25);
                            stmts.insert(name, (q, types));
                            out.extend(msg(b'1', b""));
                        }
                        Err(code) => {
                            out.extend(error_msg(code));
                            failed = true;
                            fail_block(st);
                        }
                    }
                }
                b'D' => {
                    let mut pos = 1;
                    let name = cstr(&body, &mut pos);
                    let Some((q, types)) = stmts.get(&name) else {
                        out.extend(error_msg("26000"));
                        failed = true;
                        continue;
                    };
                    let mut pd = i16::try_from(types.len()).unwrap().to_be_bytes().to_vec();
                    for t in types {
                        pd.extend_from_slice(&t.to_be_bytes());
                    }
                    out.extend(msg(b't', &pd));
                    let cols = columns(q).unwrap_or_default();
                    if cols.is_empty() {
                        out.extend(msg(b'n', b""));
                    } else {
                        out.extend(row_description(&cols));
                    }
                }
                b'B' => {
                    let mut pos = 0;
                    let _portal = cstr(&body, &mut pos);
                    let name = cstr(&body, &mut pos);
                    bound = stmts.get(&name).map(|(q, _)| q.clone());
                    out.extend(msg(b'2', b""));
                }
                b'E' => {
                    let Some(q) = bound.take() else {
                        out.extend(error_msg("34000"));
                        failed = true;
                        continue;
                    };
                    match execute(&q, st) {
                        Exec::Rows(rows, tag) => {
                            for r in &rows {
                                out.extend(data_row(r));
                            }
                            out.extend(complete(&tag));
                        }
                        Exec::Done(tag) => out.extend(complete(&tag)),
                        Exec::Fail(code) => {
                            out.extend(error_msg(code));
                            failed = true;
                            fail_block(st);
                        }
                        Exec::Sleep { cancellable } => {
                            if !send(s, &mut out).await {
                                return;
                            }
                            if cancellable {
                                tokio::select! {
                                    () = st.notify.notified() => {
                                        out.extend(error_msg("57014"));
                                        failed = true;
                                        fail_block(st);
                                    }
                                    () = tokio::time::sleep(Duration::from_secs(10)) => {
                                        out.extend(complete("SELECT 0"));
                                    }
                                }
                            } else {
                                tokio::time::sleep(Duration::from_secs(30)).await;
                                out.extend(complete("SELECT 0"));
                            }
                        }
                    }
                }
                b'C' => out.extend(msg(b'3', b"")),
                _ => {}
            }
        }
    }
}

// ---------------------------------------------------------------- client fixtures

fn pg_spec(port: u16, anchor: &[u8], tunnel: Option<Tunnel>) -> ProfileSpec {
    ProfileSpec {
        kind: RoomKind::Db,
        env_label: EnvLabel::Development,
        target: RoomTarget::Db {
            endpoint: Endpoint::new(DB_USER, "127.0.0.1", port).unwrap(),
            database: "shop".into(),
            tunnel,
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

fn pg_target(spec: ProfileSpec) -> (ProfileRegistry, String, PgTarget) {
    let mut reg = ProfileRegistry::new();
    let id = reg
        .create_with_dialect(spec, Some(DbDialect::Postgres))
        .unwrap();
    let t = PgTarget::from_registry(&reg, &id).unwrap();
    (reg, id, t)
}

fn pw() -> Zeroizing<String> {
    Zeroizing::new(DB_PASSWORD.to_owned())
}

fn fast() -> DbOptions {
    DbOptions {
        connect_timeout: Duration::from_secs(10),
        query_timeout: Duration::from_secs(5),
        cancel_grace: Duration::from_secs(2),
        ..DbOptions::default()
    }
}

/// Errors in a transaction block abort it (as in PostgreSQL).
fn fail_block(st: &mut ConnState) {
    if let Some(tx) = st.tx.as_mut() {
        tx.aborted = true;
    }
}

async fn connected(p: &Pki, opts: DbOptions) -> (PgSession, Arc<PgLog>) {
    connected_with(p, opts, true).await
}

async fn connected_with(p: &Pki, opts: DbOptions, read_only: bool) -> (PgSession, Arc<PgLog>) {
    let (port, log) = FakePg::new(Some(p), Auth::Scram, true).listen().await;
    let mut spec = pg_spec(port, &p.ca_der, None);
    spec.read_only = read_only;
    let (_reg, _id, t) = pg_target(spec);
    let mut buf = pw();
    let s = PgConnector::new()
        .with_options(opts)
        .connect_direct(&t, &mut buf)
        .await
        .unwrap();
    assert!(buf.is_empty(), "caller's buffer wiped");
    (s, log)
}

/// Connect over an in-memory stream through the same `open` path the session uses. Returns
/// the result, the config afterwards, and the fake's log once it has finished.
async fn open_in_memory(
    fake: FakePg,
    t: &PgTarget,
    password: &str,
) -> (Result<(), RemoteError>, Config, Arc<PgLog>) {
    let log = Arc::clone(&fake.log);
    let (client, server) = tokio::io::duplex(64 * 1024);
    let server_task = tokio::spawn(fake.serve(server));
    let mut cfg = build_config(&t.0, t.1, password, &fast());
    assert!(cfg.get_password().is_some());
    let tls = PgTls::new(&t.0.tls, t.tls_server_name()).unwrap();
    let r = PgConnector::new()
        .with_options(fast())
        .open(&mut cfg, Box::new(client), tls)
        .await;
    let r = match r {
        Ok((client, task, _)) => {
            drop(client);
            let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
            Ok(())
        }
        Err(e) => Err(e),
    };
    let _ = tokio::time::timeout(Duration::from_secs(10), server_task).await;
    (r, cfg, log)
}

fn direct(sql: &str) -> DbRequest<'_> {
    DbRequest::Direct(sql)
}

// ---------------------------------------------------------------- tests

#[test]
fn options_require_tls_scram_and_read_only_startup() {
    let p = pki(TLS_NAME);
    let (_reg, _id, t) = pg_target(pg_spec(5432, &p.ca_der, None));
    assert_eq!(t.tls_server_name(), TLS_NAME);

    // A MySQL profile, or one without TLS trust, is not a PostgreSQL target.
    let mut reg = ProfileRegistry::new();
    let mysql = reg.create(pg_spec(5432, &p.ca_der, None)).unwrap();
    assert_eq!(
        PgTarget::from_registry(&reg, &mysql).unwrap_err(),
        RemoteError::ProfileMismatch
    );
    let mut no_tls = pg_spec(5432, &p.ca_der, None);
    no_tls.db_tls = None;
    let id = reg
        .create_with_dialect(no_tls, Some(DbDialect::Postgres))
        .unwrap();
    assert_eq!(
        PgTarget::from_registry(&reg, &id).unwrap_err(),
        RemoteError::DbTlsRequired
    );

    assert_eq!(t.channel_binding(), PgChannelBinding::Require, "default");
    let cfg = build_config(&t.0, t.1, DB_PASSWORD, &DbOptions::default());
    assert_eq!(cfg.get_ssl_mode(), SslMode::Require, "never prefer/disable");
    assert_eq!(cfg.get_channel_binding(), ChannelBinding::Require);
    let relaxed = t.clone().with_channel_binding(PgChannelBinding::IfOffered);
    assert_eq!(
        build_config(&relaxed.0, relaxed.1, DB_PASSWORD, &DbOptions::default())
            .get_channel_binding(),
        ChannelBinding::Prefer,
        "never Disable"
    );
    // `runtime` off: a compile-time assertion in `db::pg` (the build fails otherwise).
    let o = cfg.get_options().unwrap();
    assert!(o.contains("-c default_transaction_read_only=on"), "{o}");
    assert!(o.contains("-c statement_timeout=30000"), "{o}");
    assert!(!format!("{cfg:?}").contains(DB_PASSWORD));
    assert_eq!(
        session_setup_statements(true, Duration::from_secs(30)),
        [
            "SET statement_timeout = 30000",
            "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY"
        ]
    );
    assert_eq!(
        session_setup_statements(false, Duration::from_secs(30)).len(),
        1
    );

    let tls = PgTls::new(&t.0.tls, TLS_NAME).unwrap();
    assert_eq!(tls.config().alpn_protocols, [b"postgresql".to_vec()]);

    for sql in [
        "BEGIN",
        "  begin;",
        "/* a /* nested */ comment */ START TRANSACTION READ WRITE",
        "-- note\nCOMMIT",
        "end",
        "Savepoint s",
        "prepare transaction 'x'",
    ] {
        assert!(is_transaction_control(sql), "{sql}");
    }
    for sql in [
        "SELECT 1",
        "PREPARE p AS SELECT 1",
        "BEGINNING",
        "\"BEGIN\"",
        "/* unterminated BEGIN",
    ] {
        assert!(!is_transaction_control(sql), "{sql}");
    }
    for sql in [
        "DO $$BEGIN COMMIT; END$$",
        "/* x */ call p()",
        "SET ROLE admin",
        "set_config", // the word alone
        "  reset all",
        "SELECT set_config('default_transaction_read_only', 'off', false)",
        "select PG_CATALOG.SET_CONFIG('search_path', 'x', true)",
        "SELECT \"set_config\"('role', 'x', false)",
    ] {
        assert!(is_refused_on_read_only(sql), "{sql}");
    }
    for sql in [
        "SELECT 1",
        "SELECT reset_val FROM pg_settings",
        "SELECT my_set_config_x()",
        "SELECT dosomething()",
        "WITH s AS (SELECT 1) SELECT * FROM s",
    ] {
        assert!(!is_refused_on_read_only(sql), "{sql}");
    }
    // Only qualified calls: nothing in the check resolves through `search_path`.
    assert!(
        !VERIFY_SQL
            .replace("pg_catalog.current_setting", "")
            .contains("current_setting")
    );
    assert!(VERIFY_SQL.contains("OPERATOR(pg_catalog.=)") && !VERIFY_SQL.contains(" = "));
    let e = RemoteError::DbSqlState(SqlState::QUERY_CANCELED);
    assert_eq!(e.code(), "db.error");
    assert_eq!(format!("{e:?}"), "DbSqlState(57014)");
}

/// SCRAM-SHA-256 over verified TLS on a caller-supplied stream; the patched driver takes the
/// password out of the configuration, so nothing can authenticate again with it.
#[tokio::test]
async fn scram_over_verified_tls_takes_the_password_out() {
    let p = pki(TLS_NAME);
    let (_reg, _id, t) = pg_target(pg_spec(5432, &p.ca_der, None));

    let (r, cfg, log) =
        open_in_memory(FakePg::new(Some(&p), Auth::Scram, true), &t, DB_PASSWORD).await;
    assert_eq!(r, Ok(()));
    // `is_none`, not `assert_eq`: a failure must not print the password bytes.
    assert!(
        cfg.get_password().is_none(),
        "password still in the config after auth"
    );
    assert_eq!(
        log.scram_ok.load(Ordering::SeqCst),
        1,
        "server checked the proof"
    );
    assert_eq!(log.tls_startups.load(Ordering::SeqCst), 1);
    assert!(!log.plaintext.load(Ordering::SeqCst));
    // Channel binding to the verified certificate (the fake checked the hash).
    assert_eq!(
        log.mechanisms.lock().unwrap().as_slice(),
        ["SCRAM-SHA-256-PLUS"]
    );
    assert_eq!(
        log.gs2_headers.lock().unwrap().as_slice(),
        ["p=tls-server-end-point,,"]
    );
    let params = log.startup_params.lock().unwrap()[0].clone();
    assert_eq!(params.get("user").map(String::as_str), Some(DB_USER));
    assert_eq!(params.get("database").map(String::as_str), Some("shop"));
    assert_eq!(
        params.get("application_name").map(String::as_str),
        Some("agettalk")
    );
    assert!(params.values().all(|v| !v.contains(DB_PASSWORD)));

    // Wrong password: refused by the server, and the config is password-free all the same.
    let (r, cfg, log) = open_in_memory(FakePg::new(Some(&p), Auth::Scram, true), &t, "wrong").await;
    assert_eq!(r, Err(RemoteError::AuthFailed));
    assert!(cfg.get_password().is_none());
    assert_eq!(log.scram_bad.load(Ordering::SeqCst), 1);
}

/// Every authentication request but SCRAM is refused before the client answers anything.
#[tokio::test]
async fn md5_cleartext_and_trust_are_refused_before_any_answer() {
    let p = pki(TLS_NAME);
    let (_reg, _id, t) = pg_target(pg_spec(5432, &p.ca_der, None));
    for auth in [
        Auth::Md5,
        Auth::Cleartext,
        Auth::Trust,
        Auth::Kerberos,
        Auth::Scm,
        Auth::Gss,
        Auth::Sspi,
        Auth::SaslWithoutScram,
        Auth::UnknownCode,
    ] {
        let (r, cfg, log) =
            open_in_memory(FakePg::new(Some(&p), auth, true), &t, DB_PASSWORD).await;
        // An undefined code does not even parse: the connection fails as a protocol error.
        let want = if auth == Auth::UnknownCode {
            RemoteError::Unreachable
        } else {
            RemoteError::DbAuthUnsupported
        };
        assert_eq!(r, Err(want), "{auth:?}");
        assert_eq!(
            log.after_refused_auth.load(Ordering::SeqCst),
            0,
            "{auth:?}: the client answered"
        );
        assert!(cfg.get_password().is_none(), "{auth:?}");
    }
}

/// SCRAM parameters out of policy stop the exchange before a proof is computed or sent; a
/// server that claims success in the middle of the exchange gets no session.
#[tokio::test]
async fn scram_parameters_are_checked_before_any_proof() {
    let p = pki(TLS_NAME);
    let (_reg, _id, t) = pg_target(pg_spec(5432, &p.ca_der, None));
    let cases: [(&str, Tweak); 5] = [
        ("0 iterations", |o| o.iterations = 0),
        ("1000 iterations", |o| o.iterations = 1000),
        ("10M iterations", |o| o.iterations = 10_000_000),
        ("foreign nonce", |o| o.bad_nonce = true),
        ("AuthenticationOk mid-exchange", |o| {
            o.ok_mid_exchange = true
        }),
    ];
    for (name, f) in cases {
        let fake = FakePg::new(Some(&p), Auth::Scram, true).with(f);
        let (r, cfg, log) = open_in_memory(fake, &t, DB_PASSWORD).await;
        assert!(r.is_err(), "{name}: session established");
        if name != "AuthenticationOk mid-exchange" {
            assert_eq!(r, Err(RemoteError::DbAuthUnsupported), "{name}");
        }
        assert_eq!(
            log.scram_finals.load(Ordering::SeqCst),
            0,
            "{name}: proof sent"
        );
        assert!(cfg.get_password().is_none(), "{name}");
    }
    // The minimum itself (the PostgreSQL default) is what every other test uses.
    assert_eq!(SCRAM_ITERATIONS, 4096);
}

/// By default the server must offer SCRAM-SHA-256-PLUS; the per-profile override accepts a
/// server without it (and never sends the `n,,` downgrade).
#[tokio::test]
async fn channel_binding_is_required_unless_the_profile_relaxes_it() {
    let p = pki(TLS_NAME);
    let (_reg, _id, t) = pg_target(pg_spec(5432, &p.ca_der, None));
    let no_plus = || FakePg::new(Some(&p), Auth::Scram, true).with(|o| o.plus = false);

    let (r, cfg, log) = open_in_memory(no_plus(), &t, DB_PASSWORD).await;
    assert_eq!(r, Err(RemoteError::DbChannelBindingRequired));
    assert!(
        log.mechanisms.lock().unwrap().is_empty(),
        "SASL answered without channel binding"
    );
    assert!(cfg.get_password().is_none());

    let relaxed = t.clone().with_channel_binding(PgChannelBinding::IfOffered);
    let (r, _cfg, log) = open_in_memory(no_plus(), &relaxed, DB_PASSWORD).await;
    assert_eq!(r, Ok(()));
    assert_eq!(log.gs2_headers.lock().unwrap().as_slice(), ["y,,"]);
    // Offered: used even when relaxed.
    let (r, _cfg, log) = open_in_memory(
        FakePg::new(Some(&p), Auth::Scram, true),
        &relaxed,
        DB_PASSWORD,
    )
    .await;
    assert_eq!(r, Ok(()));
    assert_eq!(
        log.mechanisms.lock().unwrap().as_slice(),
        ["SCRAM-SHA-256-PLUS"]
    );
}

/// A TLS 1.2-only server is a version problem, not an untrusted certificate.
#[tokio::test]
async fn tls12_only_server_is_a_version_error() {
    let p = pki(TLS_NAME);
    let (_reg, _id, t) = pg_target(pg_spec(5432, &p.ca_der, None));
    for mode in [Tls12::Alert, Tls12::ServerHello] {
        let fake = FakePg::new(Some(&p), Auth::Scram, true).with(|o| o.tls12 = Some(mode));
        let (r, _cfg, log) = open_in_memory(fake, &t, DB_PASSWORD).await;
        assert_eq!(r, Err(RemoteError::DbTlsVersion), "{mode:?}");
        assert_eq!(log.tls12_hellos.load(Ordering::SeqCst), 1, "{mode:?}");
        assert_eq!(log.tls_startups.load(Ordering::SeqCst), 0, "{mode:?}");
    }
    assert_eq!(RemoteError::DbTlsVersion.code(), "db.tls_version");
}

/// Startup `ParameterStatus` messages are bounded in number and size.
#[tokio::test]
async fn startup_parameter_flood_is_refused() {
    let p = pki(TLS_NAME);
    let (_reg, _id, t) = pg_target(pg_spec(5432, &p.ca_der, None));
    let fake = FakePg::new(Some(&p), Auth::Scram, true).with(|o| o.extra_statuses = (200, 8));
    let (r, _cfg, _log) = open_in_memory(fake, &t, DB_PASSWORD).await;
    assert!(r.is_err(), "200 parameters accepted");
    let fake = FakePg::new(Some(&p), Auth::Scram, true).with(|o| o.extra_statuses = (1, 9000));
    let (r, _cfg, _log) = open_in_memory(fake, &t, DB_PASSWORD).await;
    assert_eq!(r, Err(RemoteError::DbSessionPolicy), "9 KB parameter");
    let fake = FakePg::new(Some(&p), Auth::Scram, true).with(|o| o.extra_statuses = (100, 4000));
    let (r, _cfg, _log) = open_in_memory(fake, &t, DB_PASSWORD).await;
    assert_eq!(r, Ok(()), "within the limits");
}

/// A server that answers `N` to the TLS request gets no startup packet (no user, database or
/// password in plaintext).
#[tokio::test]
async fn plaintext_server_refused_before_startup() {
    let p = pki(TLS_NAME);
    let (_reg, _id, t) = pg_target(pg_spec(5432, &p.ca_der, None));
    let (r, _cfg, log) =
        open_in_memory(FakePg::new(None, Auth::Scram, true), &t, DB_PASSWORD).await;
    assert_eq!(r, Err(RemoteError::DbTlsRequired));
    assert!(
        !log.plaintext.load(Ordering::SeqCst),
        "startup sent without TLS"
    );
    assert_eq!(log.tls_startups.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn untrusted_or_misnamed_certificate_refused_before_startup() {
    let p = pki(TLS_NAME);
    let other = pki(TLS_NAME);
    let (_reg, _id, wrong_anchor) = pg_target(pg_spec(5432, &other.ca_der, None));
    let (r, _cfg, log) = open_in_memory(
        FakePg::new(Some(&p), Auth::Scram, true),
        &wrong_anchor,
        DB_PASSWORD,
    )
    .await;
    assert_eq!(r, Err(RemoteError::DbTlsUntrusted));
    assert_eq!(log.tls_startups.load(Ordering::SeqCst), 0);

    let mut spec = pg_spec(5432, &p.ca_der, None);
    spec.db_tls.as_mut().unwrap().server_name = Some("other.test".into());
    let (_reg, _id, wrong_name) = pg_target(spec);
    let (r, _cfg, log) = open_in_memory(
        FakePg::new(Some(&p), Auth::Scram, true),
        &wrong_name,
        DB_PASSWORD,
    )
    .await;
    assert_eq!(r, Err(RemoteError::DbTlsUntrusted));
    assert_eq!(log.tls_startups.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn session_setup_limits_values_and_statement_guards() {
    let p = pki(TLS_NAME);
    let (s, log) = connected(&p, fast()).await;
    let options = log.startup_params.lock().unwrap()[0]["options"].clone();
    assert!(
        options.contains("default_transaction_read_only=on"),
        "{options}"
    );
    assert!(options.contains("statement_timeout=5000"), "{options}");
    let parsed = log.parsed();
    for q in [
        "SET statement_timeout = 5000",
        "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY",
        VERIFY_SQL,
    ] {
        assert!(parsed.iter().any(|p| p == q), "{q} not run: {parsed:?}");
    }

    // Row limit: 250 rows on the server, 200 kept, marked truncated.
    let r = s.execute(direct("SELECT a FROM rows250")).await.unwrap();
    assert_eq!(r.status, PgStatus::Completed);
    assert_eq!(r.rows.len(), 200);
    assert_eq!(r.truncated, Some(Truncation::Rows));
    assert_eq!(r.affected_rows, None);
    assert_eq!(r.rows[199], [PgCell::Int("199".into())]);

    // Typed values: NULL, '', 0, false distinct; numeric as text; timestamptz with its zone;
    // bytea size only.
    let r = s.execute(direct("SELECT types")).await.unwrap();
    assert_eq!(r.columns[3].type_name, "bool");
    let row = &r.rows[0];
    assert_eq!(row[0], PgCell::Null);
    assert_eq!(
        row[1],
        PgCell::Str {
            v: String::new(),
            len: 0,
            trunc: false
        }
    );
    assert_eq!(row[2], PgCell::Int("0".into()));
    assert_eq!(row[3], PgCell::Bool(false));
    assert_eq!(row[4], PgCell::Dec("12.50".into()));
    assert_eq!(row[5], PgCell::Dt("2000-01-01 00:00:00+00".into()));
    assert_eq!(row[6], PgCell::Bytes { len: 5000 });
    assert_eq!(row[7].tag(), "json");
    assert!(!format!("{r:?}").contains("12.50"));

    // Affected rows are reported separately from result rows.
    let r = s.execute(direct("UPDATE t SET x = 1")).await.unwrap();
    assert_eq!((r.affected_rows, r.columns.len()), (Some(3), 0));

    // Server errors keep the SQLSTATE only.
    let r = s.execute(direct("INSERT INTO t VALUES (1)")).await.unwrap();
    assert_eq!(
        r.status,
        PgStatus::Failed {
            sqlstate: SqlState(*b"25006")
        }
    );
    assert!(!format!("{r:?}").contains("SECRETVALUE"));
    // Multi-statement text is refused by the server's Parse (extended protocol only).
    let r = s.execute(direct("SELECT 1; SELECT 2")).await.unwrap();
    assert_eq!(
        r.status,
        PgStatus::Failed {
            sqlstate: SqlState(*b"42601")
        }
    );

    // Refused before anything is sent: transaction control, `$n` placeholders in @c SQL.
    let before = log.parsed().len();
    assert_eq!(
        s.execute(direct("/* x */ BEGIN")).await.unwrap_err(),
        RemoteError::DbUnsupported
    );
    assert_eq!(log.parsed().len(), before, "BEGIN reached the server");
    assert_eq!(
        s.execute(direct("SELECT $1")).await.unwrap_err(),
        RemoteError::DbUnsupported
    );

    assert_eq!(s.list_tables().await.unwrap(), ["orders", "users"]);
    assert_eq!(
        log.simple_queries.load(Ordering::SeqCst),
        0,
        "simple protocol used"
    );
    assert!(!s.is_closed());
    s.close().await;
}

/// The profile's channel binding (PC-registered) is the target's policy.
#[test]
fn the_profile_channel_binding_reaches_the_target() {
    let p = pki(TLS_NAME);
    let (_, _, t) = pg_target(pg_spec(5432, &p.ca_der, None));
    assert_eq!(t.channel_binding(), PgChannelBinding::Require);
    let mut spec = pg_spec(5432, &p.ca_der, None);
    spec.db_channel_binding = DbChannelBinding::IfOffered;
    let (_, _, t) = pg_target(spec);
    assert_eq!(t.channel_binding(), PgChannelBinding::IfOffered);
}

/// The adapter's futures are `Send` for every lifetime: connect, statements and the table list
/// run inside a spawned task on a multi-threaded runtime (the daemon runs sessions this way).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pg_session_runs_inside_a_spawned_task() {
    let p = pki(TLS_NAME);
    let (port, _log) = FakePg::new(Some(&p), Auth::Scram, true).listen().await;
    let (_reg, _id, t) = pg_target(pg_spec(port, &p.ca_der, None));
    let c = PgConnector::new().with_options(fast());
    // Type-checked only (no SSH server here): the tunneled connect is spawnable too.
    let _tunneled = |c: PgConnector, t: PgTarget, h: Arc<SshSession>| {
        tokio::spawn(async move {
            let mut buf = pw();
            c.connect_tunneled(&t, &h, &mut buf).await.map(|_| ())
        })
    };
    let task = tokio::spawn(async move {
        let mut buf = pw();
        let s = c.connect_direct(&t, &mut buf).await?;
        let r = s.execute(direct("SELECT a FROM rows250")).await?;
        let st = db_statement_for(DbDialect::Postgres, &DbQuery::ListTables, "shop", &[])?;
        let plain = s.execute(DbRequest::Plain(&st)).await?;
        let tables = s.list_tables().await?;
        s.close().await;
        Ok::<_, RemoteError>((r.rows.len(), plain.status, tables))
    });
    let (rows, plain, tables) = task.await.unwrap().unwrap();
    assert_eq!(rows, 200);
    assert_eq!(plain, PgStatus::Completed);
    assert_eq!(tables, ["orders", "users"]);
}

#[tokio::test]
async fn cancel_timeout_and_unknown_are_reported_honestly() {
    let p = pki(TLS_NAME);
    let (s, log) = connected(&p, fast()).await;
    let h = s.cancel_handle();
    assert!(!h.cancel(), "nothing running: kept for the next statement");
    h.disarm();
    let (r, ()) = tokio::join!(s.execute(direct("SELECT pg_sleep(10)")), async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(h.cancel());
    });
    let r = r.unwrap();
    assert_eq!(r.status, PgStatus::Cancelled);
    assert!(r.cancel_sent);
    assert_eq!(log.cancels.load(Ordering::SeqCst), 1, "cancel over TLS");
    assert!(!log.plaintext.load(Ordering::SeqCst));
    assert!(!s.is_closed(), "session usable after a cancel");
    s.close().await;

    let short = DbOptions {
        query_timeout: Duration::from_millis(300),
        cancel_grace: Duration::from_secs(1),
        ..fast()
    };
    let (s, _log) = connected(&p, short).await;
    let r = s.execute(direct("SELECT pg_sleep(10)")).await.unwrap();
    assert_eq!(r.status, PgStatus::TimedOut);
    // The server ignores the cancel: the outcome is unknown and the session is closed.
    let r = s.execute(direct("SELECT hang()")).await.unwrap();
    assert_eq!(r.status, PgStatus::Unknown);
    assert!(s.is_closed());
    assert_eq!(
        s.execute(direct("SELECT a FROM rows250"))
            .await
            .unwrap_err(),
        RemoteError::Closed
    );
}

#[tokio::test]
async fn read_only_loss_closes_the_session_and_unconfirmed_read_only_fails() {
    let p = pki(TLS_NAME);
    let (s, log) = connected(&p, fast()).await;
    // `SET ... = off` is refused before it is sent; a `set_config` hidden from the keyword
    // filter still turns the default off, and the check after the statement closes the session.
    let before = log.parsed().len();
    assert_eq!(
        s.execute(direct("SET default_transaction_read_only = off"))
            .await
            .unwrap_err(),
        RemoteError::DbUnsupported
    );
    assert_eq!(log.parsed().len(), before, "SET reached the server");
    let smuggled = format!("{SMUGGLED_SET_CONFIG}('default_transaction_read_only', 'off', false)");
    assert_eq!(
        s.execute(direct(&smuggled)).await.unwrap_err(),
        RemoteError::DbSessionPolicy
    );
    assert!(s.is_closed());

    // A server that does not apply read-only mode never yields a session.
    let (port, _log) = FakePg::new(Some(&p), Auth::Scram, false).listen().await;
    let (_reg, _id, t) = pg_target(pg_spec(port, &p.ca_der, None));
    assert_eq!(
        PgConnector::new()
            .with_options(fast())
            .connect_direct(&t, &mut pw())
            .await
            .unwrap_err(),
        RemoteError::DbSessionPolicy
    );
}

/// Read-only profiles: every statement runs in its own `BEGIN READ ONLY` block, ended by
/// `COMMIT` after success and `ROLLBACK` otherwise; a statement that ends its transaction
/// itself (like `COMMIT` in a procedure or `DO` block) fails inside the block.
/// A cancel that arrives before the statement starts is not lost: the statement ends
/// `Cancelled` at its start, and nothing (not even `BEGIN READ ONLY`) is sent. The request is
/// used up: the next statement runs.
#[tokio::test]
async fn a_cancel_before_the_start_cancels_the_statement() {
    let p = pki(TLS_NAME);
    let (s, log) = connected(&p, fast()).await;
    let h = s.cancel_handle();
    let start = log.parsed().len();
    assert!(!h.cancel(), "nothing running yet");
    let r = s.execute(direct("SELECT a FROM rows250")).await.unwrap();
    assert_eq!(r.status, PgStatus::Cancelled);
    assert!(!r.cancel_sent);
    assert_eq!(log.parsed().len(), start, "nothing was sent");
    let r = s.execute(direct("SELECT a FROM rows250")).await.unwrap();
    assert_eq!(r.status, PgStatus::Completed);
    h.cancel();
    h.disarm();
    let r = s.execute(direct("SELECT a FROM rows250")).await.unwrap();
    assert_eq!(r.status, PgStatus::Completed);
    assert!(!s.is_closed());
    s.close().await;
}

#[tokio::test]
async fn read_only_statements_run_in_their_own_read_only_block() {
    let p = pki(TLS_NAME);
    let (s, log) = connected(&p, fast()).await;
    let seq = |from: usize| log.parsed()[from..].to_vec();

    let start = log.parsed().len();
    let r = s.execute(direct("SELECT a FROM rows250")).await.unwrap();
    assert_eq!(r.status, PgStatus::Completed);
    assert_eq!(
        seq(start),
        [
            "BEGIN READ ONLY",
            "SELECT a FROM rows250",
            "COMMIT",
            VERIFY_SQL
        ]
    );

    // A failed statement leaves an aborted block: rolled back, the session stays usable.
    let start = log.parsed().len();
    let r = s.execute(direct("INSERT INTO t VALUES (1)")).await.unwrap();
    assert_eq!(
        r.status,
        PgStatus::Failed {
            sqlstate: SqlState(*b"25006")
        }
    );
    assert_eq!(
        seq(start),
        [
            "BEGIN READ ONLY",
            "INSERT INTO t VALUES (1)",
            "ROLLBACK",
            VERIFY_SQL
        ]
    );

    let r = s.execute(direct("SELECT commit_inside()")).await.unwrap();
    assert_eq!(
        r.status,
        PgStatus::Failed {
            sqlstate: SqlState(*b"2D000")
        },
        "transaction ended from inside the statement"
    );
    assert!(!s.is_closed());

    // Refused before anything is sent.
    let before = log.parsed().len();
    for sql in [
        "DO $$BEGIN COMMIT; END$$",
        "CALL p()",
        "SET ROLE other",
        "RESET ALL",
        "SELECT set_config('role', 'other', false)",
    ] {
        assert_eq!(
            s.execute(direct(sql)).await.unwrap_err(),
            RemoteError::DbUnsupported,
            "{sql}"
        );
    }
    assert_eq!(log.parsed().len(), before, "refused SQL reached the server");
    let r = s.execute(direct("SELECT a FROM rows250")).await.unwrap();
    assert_eq!(r.status, PgStatus::Completed);
    s.close().await;
}

/// `search_path`, `current_user` and `session_user` are pinned after setup; a statement that
/// changes one closes the session, even if it also shadows `current_setting`.
#[tokio::test]
async fn changed_search_path_or_role_closes_the_session() {
    let p = pki(TLS_NAME);
    for sql in [
        "SET search_path = evil",
        "SET ROLE other",
        "SET SESSION AUTHORIZATION other",
    ] {
        let (s, _log) = connected_with(&p, fast(), false).await;
        let r = s.execute(direct("SELECT a FROM rows250")).await.unwrap();
        assert_eq!(r.status, PgStatus::Completed, "pinned values match");
        assert_eq!(
            s.execute(direct(sql)).await.unwrap_err(),
            RemoteError::DbSessionPolicy,
            "{sql}"
        );
        assert!(s.is_closed(), "{sql}");
    }
    // `current_setting` shadowed through the search_path answers "still read-only, same
    // path"; the qualified check reads the real values.
    let (s, _log) = connected(&p, fast()).await;
    assert_eq!(
        s.execute(direct("SELECT hijack()")).await.unwrap_err(),
        RemoteError::DbSessionPolicy
    );
    assert!(s.is_closed());
}

/// The result budget is checked cell by cell: a 2.4 MiB row is abandoned at the cell that
/// passes 2 MiB, its other columns are never decoded; a huge numeric is never built.
#[tokio::test]
async fn huge_rows_and_numbers_are_cut_off_within_the_budget() {
    let p = pki(TLS_NAME);
    let (s, _log) = connected(&p, fast()).await;
    CELLS_DECODED.with(|n| n.set(0));
    let r = s.execute(direct("SELECT wide")).await.unwrap();
    let decoded = CELLS_DECODED.with(std::cell::Cell::get);
    assert_eq!(r.status, PgStatus::Completed);
    assert!(r.rows.is_empty());
    assert_eq!(r.truncated, Some(Truncation::Bytes));
    // 8 + 510 * (4096 + 16) still fits 2 MiB, 8 + 511 * (4096 + 16) does not: the 511th cell
    // is the last one decoded, the other 89 never are.
    assert_eq!(decoded, 511, "cells decoded");

    let r = s.execute(direct("SELECT bignum")).await.unwrap();
    assert_eq!(
        r.rows,
        [[PgCell::Other {
            type_name: "numeric".into(),
            len: 10
        }]]
    );
    assert!(!s.is_closed(), "session usable after an abandoned row");
    s.close().await;
}

/// A backend message above the length limit fails the session at once (nothing of it is
/// buffered beyond the header).
#[tokio::test]
async fn oversized_message_closes_the_session() {
    let p = pki(TLS_NAME);
    let (s, log) = connected(&p, fast()).await;
    assert_eq!(
        s.execute(direct("SELECT huge_message")).await.unwrap_err(),
        RemoteError::DbSessionPolicy
    );
    assert!(s.is_closed());
    assert_eq!(log.cancel_requests.load(Ordering::SeqCst), 0, "timed out");
}

/// The cancel connection gets the same TLS checks: an untrusted certificate or a server
/// without TLS never sees the cancel key.
#[tokio::test]
async fn cancel_requests_need_verified_tls() {
    let p = pki(TLS_NAME);
    let (mut s, log) = connected(&p, fast()).await;

    let other = pki(TLS_NAME);
    let (port, other_log) = FakePg::new(Some(&other), Auth::Scram, true).listen().await;
    s.route = CancelRoute::Direct(SocketAddr::from(([127, 0, 0, 1], port)));
    assert!(!s.send_cancel().await, "untrusted certificate");
    assert_eq!(other_log.cancel_requests.load(Ordering::SeqCst), 0);
    assert!(!other_log.plaintext.load(Ordering::SeqCst));

    let (port, plain_log) = FakePg::new(None, Auth::Scram, true).listen().await;
    s.route = CancelRoute::Direct(SocketAddr::from(([127, 0, 0, 1], port)));
    assert!(!s.send_cancel().await, "no TLS");
    assert!(
        !plain_log.plaintext.load(Ordering::SeqCst),
        "cancel key sent in plaintext"
    );
    assert_eq!(log.cancel_requests.load(Ordering::SeqCst), 0);
    s.close().await;
}

/// The driver runs over the SSH channel (no local port); a cancel opens a second channel to
/// the same profile destination, with TLS again.
#[tokio::test]
async fn tunneled_session_and_its_cancel_use_new_ssh_channels() {
    use crate::ssh::Connector;
    use crate::target::SshTarget;
    use crate::tests::{PASSWORD, ServerOpts, USER, start_server, trusting};

    let p = pki(TLS_NAME);
    let (db_port, db_log) = FakePg::new(Some(&p), Auth::Scram, true).listen().await;
    let (ssh_port, ssh_log) = start_server(ServerOpts::default()).await;
    let tunnel = Tunnel {
        endpoint: Endpoint::new(USER, "127.0.0.1", ssh_port).unwrap(),
        auth_method: AuthMethod::Password,
        key_id: None,
    };
    let (reg, id, t) = pg_target(pg_spec(db_port, &p.ca_der, Some(tunnel)));
    assert!(t.is_tunneled());
    let ssh = Arc::new(
        Connector::new(trusting(ssh_port, 1))
            .connect(&SshTarget::from_registry(&reg, &id).unwrap())
            .await
            .unwrap()
            .authenticate_password(&mut Zeroizing::new(PASSWORD.to_owned()))
            .await
            .unwrap(),
    );
    assert_eq!(
        PgConnector::new()
            .connect_direct(&t, &mut pw())
            .await
            .unwrap_err(),
        RemoteError::ProfileMismatch
    );
    let s = PgConnector::new()
        .with_options(fast())
        .connect_tunneled(&t, &ssh, &mut pw())
        .await
        .unwrap();
    assert_eq!(db_log.tls_startups.load(Ordering::SeqCst), 1);
    let r = s.execute(direct("SELECT a FROM rows250")).await.unwrap();
    assert_eq!(r.rows.len(), 200);

    let h = s.cancel_handle();
    let (r, ()) = tokio::join!(s.execute(direct("SELECT pg_sleep(10)")), async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(h.cancel());
    });
    assert_eq!(r.unwrap().status, PgStatus::Cancelled);
    assert_eq!(db_log.cancels.load(Ordering::SeqCst), 1);
    let dest = format!("127.0.0.1:{db_port}");
    assert_eq!(
        ssh_log.tunnels.lock().unwrap().as_slice(),
        [dest.clone(), dest],
        "work and cancel channels go to the profile's DB only"
    );
    s.close().await;
}
