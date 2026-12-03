//! DB adapter tests. The real mysql_async driver talks to a small fake MySQL server started in
//! each test on 127.0.0.1 (protocol 4.1 handshake, `CLIENT_SSL` upgrade with a real TLS 1.3
//! server certificate, OK/ERR packets, text-protocol result sets). It refuses every
//! `COM_STMT_PREPARE` with 1295 so the text-protocol path and its guard are exercised.
//!
//! The fake checks the `mysql_native_password` scramble against `DB_PASSWORD` (ERR 1045
//! otherwise), can announce a MariaDB version, and can ask for an auth plugin switch.
//!
//! Needs the real (owner-provided) MySQL 8.4 and MariaDB, not covered here:
//! - TLS 1.3 with the server's own certificate (SAN required: MySQL's auto-generated
//!   certificates have no SAN and will fail name verification), `require_secure_transport`.
//! - `caching_sha2_password` full and fast authentication, wrong password (1045).
//! - Binary protocol (`COM_STMT_PREPARE`/`EXECUTE`) for SELECT and the plain-query statements,
//!   bound parameters, real column types (DECIMAL, DATETIME(6), TIMESTAMP, JSON, BLOB, BIT),
//!   which `SHOW`/`DESCRIBE`/`EXPLAIN` forms are preparable on 8.4, multi-statement text
//!   refused by `PREPARE` (1064), `BEGIN`/`START TRANSACTION`/`LOCK TABLES` refused (1295).
//! - `SET SESSION TRANSACTION READ ONLY` blocking writes (1792), `max_execution_time` (3024),
//!   `KILL QUERY` from the control connection (1317) and its race with completion, affected
//!   rows of UPDATE/DELETE, warnings, draining after truncation of a large result.
//! - The SSH tunnel against OpenSSH `AllowTcpForwarding`/`PermitOpen`.
//! - MariaDB: `max_statement_time` (1969), `tx_read_only`, `KILL QUERY`, a `client_ed25519`
//!   account refused cleanly, `caching_sha2_password` full auth over TLS on MySQL.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bridge_rooms::profile::{DbTlsTrust, ProfileRegistry, ProfileSpec};
use bridge_rooms::room::{AuthMethod, Endpoint, EnvLabel, RoomKind, RoomTarget, Tunnel};
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

use super::*;

const DB_USER: &str = "dbuser";
const DB_PASSWORD: &str = "db secret pw 42";
const TLS_NAME: &str = "db.test";

// ---------------------------------------------------------------- certificates

struct Pki {
    ca_der: Vec<u8>,
    leaf_chain: Vec<CertificateDer<'static>>,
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

/// A self-signed server certificate (no CA): the "pin" form of a trust anchor.
fn self_signed(name: &str) -> Pki {
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec![name.to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    Pki {
        ca_der: cert.der().to_vec(),
        leaf_chain: vec![cert.der().clone()],
        leaf_key: key.serialize_der(),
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

// ---------------------------------------------------------------- fake MySQL server

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

#[derive(Default)]
struct DbLog {
    connections: AtomicUsize,
    /// A packet carrying the user name arrived before TLS (plaintext credentials).
    plaintext_credentials: AtomicBool,
    /// Handshake responses received over TLS.
    tls_logins: AtomicUsize,
    /// Handshake responses whose scramble did not match `DB_PASSWORD` (answered with 1045).
    auth_failures: AtomicUsize,
    /// Bytes the client sent after an auth plugin switch request.
    after_switch: AtomicUsize,
    /// Commands the fake does not implement (e.g. 0x11 `COM_CHANGE_USER`).
    other_cmds: Mutex<Vec<u8>>,
    queries: Mutex<Vec<(u32, String)>>,
    prepares: Mutex<Vec<String>>,
    kills: Mutex<Vec<u32>>,
}

const MYSQL_VERSION: &str = "8.4.0-fake";
const NONCE: &[u8; 20] = b"abcdefghijklmnopqrst";

fn sha1(parts: &[&[u8]]) -> Vec<u8> {
    let mut c = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    for p in parts {
        c.update(p);
    }
    c.finish().as_ref().to_vec()
}

/// `mysql_native_password`: SHA1(pw) XOR SHA1(nonce, SHA1(SHA1(pw))).
fn native_scramble(pw: &str) -> Vec<u8> {
    let h1 = sha1(&[pw.as_bytes()]);
    let h2 = sha1(&[&h1]);
    let h3 = sha1(&[NONCE, &h2]);
    h1.iter().zip(h3).map(|(a, b)| a ^ b).collect()
}

/// The auth response of a protocol-4.1 handshake response (1-byte length form).
fn auth_response(body: &[u8]) -> Option<&[u8]> {
    let rest = body.get(32..)?;
    let user_end = rest.iter().position(|b| *b == 0)?;
    let rest = &rest[user_end + 1..];
    let (&len, rest) = rest.split_first()?;
    rest.get(..usize::from(len))
}

impl DbLog {
    fn sql(&self) -> Vec<String> {
        self.queries
            .lock()
            .unwrap()
            .iter()
            .map(|(_, q)| q.clone())
            .collect()
    }
}

#[derive(Clone)]
struct FakeDb {
    tls: Option<Arc<rustls::ServerConfig>>,
    honor_read_only: bool,
    version: &'static str,
    /// Answer the handshake response with an auth switch to this plugin.
    switch_to: Option<&'static str>,
    log: Arc<DbLog>,
    next_id: Arc<AtomicU32>,
    /// Added to the connection id the greeting announces (a man in the middle, or a lying
    /// server); `SELECT CONNECTION_ID()` answers the real id.
    greeting_id_delta: u32,
}

async fn read_pk(s: &mut (dyn Io + '_)) -> io::Result<Vec<u8>> {
    let mut h = [0u8; 4];
    s.read_exact(&mut h).await?;
    let len = usize::from(h[0]) | usize::from(h[1]) << 8 | usize::from(h[2]) << 16;
    let mut body = vec![0u8; len];
    s.read_exact(&mut body).await?;
    Ok(body)
}

async fn write_pk(s: &mut (dyn Io + '_), seq: &mut u8, body: &[u8]) -> io::Result<()> {
    let len = body.len();
    let h = [len as u8, (len >> 8) as u8, (len >> 16) as u8, *seq];
    *seq = seq.wrapping_add(1);
    s.write_all(&h).await?;
    s.write_all(body).await?;
    s.flush().await
}

fn lenenc(out: &mut Vec<u8>, n: u64) {
    if n < 251 {
        out.push(n as u8);
    } else if n < 1 << 16 {
        out.push(0xfc);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else {
        out.push(0xfe);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

fn lenenc_str(out: &mut Vec<u8>, s: &[u8]) {
    lenenc(out, s.len() as u64);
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

fn greeting(id: u32, ssl: bool, version: &str) -> Vec<u8> {
    let mut caps: u32 = 0x1 | 0x8 | 0x200 | 0x2000 | 0x8000 | 0x10000 | 0x20000 | 0x80000;
    caps |= 0x0100_0000; // DEPRECATE_EOF
    if ssl {
        caps |= 0x800;
    }
    let mut b = vec![10];
    b.extend_from_slice(version.as_bytes());
    b.push(0);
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

/// Column (type, charset) and text-protocol rows.
async fn result_set(
    s: &mut (dyn Io + '_),
    cols: &[(&str, u8, u16)],
    rows: &[Vec<Option<&str>>],
) -> io::Result<()> {
    let mut seq = 1u8;
    let mut b = Vec::new();
    lenenc(&mut b, cols.len() as u64);
    write_pk(s, &mut seq, &b).await?;
    for (name, ty, charset) in cols {
        let mut c = Vec::new();
        for part in [&b"def"[..], b"", b"", b""] {
            lenenc_str(&mut c, part);
        }
        lenenc_str(&mut c, name.as_bytes());
        lenenc_str(&mut c, name.as_bytes());
        c.push(0x0c);
        c.extend_from_slice(&charset.to_le_bytes());
        c.extend_from_slice(&255u32.to_le_bytes());
        c.push(*ty);
        c.extend_from_slice(&0u16.to_le_bytes());
        c.push(0);
        c.extend_from_slice(&[0, 0]);
        write_pk(s, &mut seq, &c).await?;
    }
    for row in rows {
        let mut r = Vec::new();
        for v in row {
            match v {
                None => r.push(0xfb),
                Some(t) => lenenc_str(&mut r, t.as_bytes()),
            }
        }
        write_pk(s, &mut seq, &r).await?;
    }
    write_pk(s, &mut seq, &ok_packet(0xfe)).await
}

const LONGLONG: u8 = 8;
const VAR_STRING: u8 = 253;

impl FakeDb {
    fn new(tls: Option<&Pki>, honor_read_only: bool) -> Self {
        FakeDb {
            tls: tls.map(server_tls),
            honor_read_only,
            version: MYSQL_VERSION,
            switch_to: None,
            log: Arc::new(DbLog::default()),
            next_id: Arc::new(AtomicU32::new(100)),
            greeting_id_delta: 0,
        }
    }

    async fn start(tls: Option<&Pki>, honor_read_only: bool) -> (u16, Arc<DbLog>) {
        Self::new(tls, honor_read_only).listen().await
    }

    async fn listen(self) -> (u16, Arc<DbLog>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let log = Arc::clone(&self.log);
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let f = self.clone();
                tokio::spawn(async move {
                    let _ = f.serve(sock).await;
                });
            }
        });
        (port, log)
    }

    async fn serve<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        self,
        mut tcp: S,
    ) -> io::Result<()> {
        self.log.connections.fetch_add(1, Ordering::SeqCst);
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let mut seq = 0u8;
        let hello = greeting(
            id.wrapping_add(self.greeting_id_delta),
            self.tls.is_some(),
            self.version,
        );
        write_pk(&mut tcp, &mut seq, &hello).await?;
        let first = read_pk(&mut tcp).await?;
        let mut s: Box<dyn Io> = if first.len() == 32 && self.tls.is_some() {
            let acceptor = tokio_rustls::TlsAcceptor::from(self.tls.clone().unwrap());
            Box::new(acceptor.accept(tcp).await?)
        } else {
            if first
                .windows(DB_USER.len())
                .any(|w| w == DB_USER.as_bytes())
            {
                self.log.plaintext_credentials.store(true, Ordering::SeqCst);
            }
            return Ok(());
        };
        let response = read_pk(&mut *s).await?;
        self.log.tls_logins.fetch_add(1, Ordering::SeqCst);
        let mut seq = 3u8;
        if let Some(plugin) = self.switch_to {
            let mut b = vec![0xfe];
            b.extend_from_slice(plugin.as_bytes());
            b.push(0);
            b.extend_from_slice(&[7u8; 32]);
            write_pk(&mut *s, &mut seq, &b).await?;
            let mut buf = [0u8; 64];
            let n = tokio::time::timeout(Duration::from_secs(2), s.read(&mut buf))
                .await
                .unwrap_or(Ok(0))
                .unwrap_or(0);
            self.log.after_switch.fetch_add(n, Ordering::SeqCst);
            return Ok(());
        }
        if auth_response(&response) != Some(&native_scramble(DB_PASSWORD)[..]) {
            self.log.auth_failures.fetch_add(1, Ordering::SeqCst);
            return write_pk(&mut *s, &mut seq, &err_packet(1045)).await;
        }
        write_pk(&mut *s, &mut seq, &ok_packet(0)).await?;
        let mut read_only = false;
        loop {
            let body = read_pk(&mut *s).await?;
            let Some((&cmd, rest)) = body.split_first() else {
                return Ok(());
            };
            let text = String::from_utf8_lossy(rest).into_owned();
            let mut seq = 1u8;
            match cmd {
                0x01 => return Ok(()),
                0x16 => {
                    self.log.prepares.lock().unwrap().push(text);
                    write_pk(&mut *s, &mut seq, &err_packet(1295)).await?;
                }
                0x19 => {}
                0x03 => {
                    self.log.queries.lock().unwrap().push((id, text.clone()));
                    self.query(&mut *s, id, &text, &mut read_only).await?;
                }
                _ => {
                    self.log.other_cmds.lock().unwrap().push(cmd);
                    write_pk(&mut *s, &mut seq, &err_packet(1047)).await?;
                }
            }
        }
    }

    async fn query(
        &self,
        s: &mut (dyn Io + '_),
        id: u32,
        sql: &str,
        read_only: &mut bool,
    ) -> io::Result<()> {
        let mut seq = 1u8;
        if sql == "SET SESSION TRANSACTION READ ONLY" {
            *read_only = self.honor_read_only;
        }
        if sql.starts_with("SET ") {
            return write_pk(s, &mut seq, &ok_packet(0)).await;
        }
        if let Some(n) = sql.strip_prefix("KILL QUERY ") {
            self.log.kills.lock().unwrap().push(n.parse().unwrap_or(0));
            return write_pk(s, &mut seq, &ok_packet(0)).await;
        }
        match sql {
            "SELECT CONNECTION_ID()" => {
                let id = id.to_string();
                result_set(s, &[("c", LONGLONG, 63)], &[vec![Some(id.as_str())]]).await
            }
            q if q == DbFlavor::MySql.verify_sql() || q == DbFlavor::MariaDb.verify_sql() => {
                let ro = if *read_only { "1" } else { "0" };
                let cols = [("a", LONGLONG, 63), ("b", LONGLONG, 63)];
                result_set(s, &cols, &[vec![Some("1"), Some(ro)]]).await
            }
            "SELECT a FROM rows250" => {
                let rows: Vec<Vec<Option<&str>>> = (0..250).map(|_| vec![Some("7")]).collect();
                result_set(s, &[("a", LONGLONG, 63)], &rows).await
            }
            "SELECT a, b, c, d FROM mixed" => {
                let cols = [
                    ("a", VAR_STRING, 255),
                    ("b", VAR_STRING, 255),
                    ("c", LONGLONG, 63),
                    ("d", VAR_STRING, 255),
                ];
                result_set(s, &cols, &[vec![None, Some(""), Some("0"), Some("0")]]).await
            }
            "SELECT a FROM slow" => {
                for _ in 0..500 {
                    if self.log.kills.lock().unwrap().contains(&id) {
                        return write_pk(s, &mut seq, &err_packet(1317)).await;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                result_set(s, &[("a", LONGLONG, 63)], &[vec![Some("1")]]).await
            }
            "SELECT a FROM stuck" => {
                tokio::time::sleep(Duration::from_secs(30)).await;
                Ok(())
            }
            // One row of 600 x 4 KiB strings (about 2.4 MiB, one packet).
            "SELECT c FROM wide" => {
                let big = "x".repeat(4096);
                let cols = vec![("c", VAR_STRING, 255); 600];
                result_set(s, &cols, &[vec![Some(big.as_str()); 600]]).await
            }
            // A 17 MiB row: two packets (16 MiB - 1, then the rest).
            "SELECT a FROM bigrow" => {
                let mut b = Vec::new();
                lenenc(&mut b, 1);
                write_pk(s, &mut seq, &b).await?;
                let mut c = Vec::new();
                for part in [&b"def"[..], b"", b"", b"", b"a", b"a"] {
                    lenenc_str(&mut c, part);
                }
                c.extend_from_slice(&[0x0c, 255, 0, 0, 0, 1, 0, VAR_STRING, 0, 0, 0, 0, 0]);
                write_pk(s, &mut seq, &c).await?;
                let mut row = Vec::new();
                lenenc_str(&mut row, &vec![b'y'; 17 * 1024 * 1024]);
                for chunk in row.chunks(0xFF_FFFF) {
                    let len = chunk.len();
                    let h = [len as u8, (len >> 8) as u8, (len >> 16) as u8, seq];
                    seq = seq.wrapping_add(1);
                    s.write_all(&h).await?;
                    s.write_all(chunk).await?;
                }
                s.flush().await
            }
            // A result set header announcing 2^40 columns.
            "SELECT a FROM manycols" => {
                let mut b = Vec::new();
                lenenc(&mut b, 1 << 40);
                write_pk(s, &mut seq, &b).await?;
                tokio::time::sleep(Duration::from_secs(10)).await;
                Ok(())
            }
            _ => write_pk(s, &mut seq, &err_packet(1064)).await,
        }
    }
}

// ---------------------------------------------------------------- client fixtures

fn db_spec(port: u16, anchor: &[u8], tunnel: Option<Tunnel>) -> ProfileSpec {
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

fn target_of(spec: ProfileSpec) -> (ProfileRegistry, String, DbTarget) {
    let mut reg = ProfileRegistry::new();
    let id = reg.create(spec).unwrap();
    let t = DbTarget::from_registry(&reg, &id).unwrap();
    (reg, id, t)
}

fn pw() -> Zeroizing<String> {
    Zeroizing::new(DB_PASSWORD.to_owned())
}

fn fast() -> DbOptions {
    DbOptions {
        connect_timeout: Duration::from_secs(10),
        query_timeout: Duration::from_secs(5),
        cancel_grace: Duration::from_millis(500),
        ..DbOptions::default()
    }
}

async fn connected(pki: &Pki, opts: DbOptions) -> (DbSession, Arc<DbLog>) {
    let (port, log) = FakeDb::start(Some(pki), true).await;
    let (_reg, _id, t) = target_of(db_spec(port, &pki.ca_der, None));
    let s = DbConnector::new()
        .with_options(opts)
        .connect_direct(&t, &mut pw())
        .await
        .unwrap();
    (s, log)
}

fn direct(sql: &str) -> DbRequest<'_> {
    DbRequest::Direct(sql)
}

// ---------------------------------------------------------------- tests

#[test]
fn opts_require_verified_tls_single_statements_and_read_only_setup() {
    let p = pki(TLS_NAME);
    let (_reg, _id, t) = target_of(db_spec(3306, &p.ca_der, None));
    let ip: IpAddr = "10.0.0.5".parse().unwrap();
    for via in [Via::Direct(vec![ip]), Via::Tunnel] {
        let o = build_opts(&t, &via, DB_PASSWORD).unwrap();
        // Before connecting the options hold the password (the driver takes it out), but
        // their Debug output never shows it.
        assert_eq!(o.pass(), Some(DB_PASSWORD));
        let dbg = format!("{o:?}");
        assert!(!dbg.contains(DB_PASSWORD), "{dbg}");
        let ssl = o.ssl_opts().expect("TLS is never optional");
        assert!(ssl.disable_built_in_roots(), "only the profile anchor");
        assert_eq!(ssl.root_certs().len(), 1);
        assert!(!ssl.accept_invalid_certs());
        assert!(!ssl.skip_domain_validation());
        assert_eq!(ssl.tls_hostname_override(), Some(TLS_NAME));
        assert!(!o.prefer_socket(), "no socket reconnect (would skip TLS)");
        assert_eq!(o.stmt_cache_size(), 0);
        assert!(!o.enable_cleartext_plugin());
        assert_eq!(o.user(), Some(DB_USER));
        assert_eq!(o.db_name(), Some("shop"));
        assert_eq!(o.ip_or_hostname(), "127.0.0.1");
        match via {
            Via::Direct(_) => assert_eq!(o.resolved_ips().as_deref(), Some(&[ip][..])),
            // Nothing to dial: tunnel options only work with the tunnel stream.
            Via::Tunnel => assert_eq!(o.resolved_ips().as_deref(), Some(&[][..])),
        }
    }
    // Other driver types that can carry a password redact it too.
    let change = mysql_async::ChangeUserOpts::default().with_pass(Some(DB_PASSWORD.to_owned()));
    let dbg = format!("{change:?}");
    assert!(!dbg.contains(DB_PASSWORD), "{dbg}");
    let url = Opts::from_url("mysql://u:db%20secret%20pw%2042@127.0.0.1:3306/shop").unwrap();
    assert_eq!(url.pass(), Some(DB_PASSWORD));
    let dbg = format!("{url:?}");
    assert!(
        !dbg.contains("secret"),
        "URL address keeps no password: {dbg}"
    );
    // Multi-statement text never reaches the text protocol; only allow-listed single reads do.
    for multi in [
        "SELECT 1; DROP TABLE t",
        "SELECT 1;SELECT 2",
        "DROP TABLE t",
        "BEGIN",
        "SELECT 1 /*; DROP */",
    ] {
        assert!(!text_protocol_allowed(multi), "{multi}");
    }
    assert!(text_protocol_allowed("SHOW TABLES"));
    assert!(text_protocol_allowed("SELECT a FROM t WHERE b = 'x;y'"));
    // Read-only setup, in order.
    let ro = session_setup_statements(DbFlavor::MySql, true, Duration::from_secs(30));
    assert_eq!(
        ro,
        [
            "SET SESSION autocommit = 1",
            "SET SESSION max_execution_time = 30000",
            "SET SESSION TRANSACTION READ ONLY"
        ]
    );
    assert!(
        !session_setup_statements(DbFlavor::MySql, false, Duration::from_secs(30))
            .iter()
            .any(|s| s.contains("READ ONLY"))
    );
    // MariaDB: `max_statement_time` in seconds, `tx_read_only`.
    assert_eq!(
        session_setup_statements(DbFlavor::MariaDb, true, Duration::from_millis(30_250)),
        [
            "SET SESSION autocommit = 1",
            "SET SESSION max_statement_time = 30.250",
            "SET SESSION TRANSACTION READ ONLY"
        ]
    );
    assert!(
        DbFlavor::MariaDb
            .verify_sql()
            .contains("@@session.tx_read_only")
    );
    // No TLS trust registered → no target at all.
    let mut spec = db_spec(3306, &p.ca_der, None);
    spec.db_tls = None;
    let mut reg = ProfileRegistry::new();
    let id = reg.create(spec).unwrap();
    assert_eq!(
        DbTarget::from_registry(&reg, &id).unwrap_err(),
        RemoteError::DbTlsRequired
    );
    // A trust anchor that is not a certificate is refused.
    assert_eq!(check_trust_anchor(b"not a cert"), Err(RemoteError::Invalid));
}

#[test]
fn status_mapping_is_honest() {
    let server = |code| {
        Err(StmtError::Driver(mysql_async::Error::Server(
            mysql_async::ServerError {
                code,
                message: String::new(),
                state: String::new(),
            },
        )))
    };
    let ok: Result<(), StmtError> = Ok(());
    assert_eq!(
        status_of(Some(&ok), Some(Interrupt::Cancel)),
        (DbStatus::Completed, false),
        "finished before the kill took effect"
    );
    assert_eq!(
        status_of(Some(&server(1317)), Some(Interrupt::Cancel)),
        (DbStatus::Cancelled, false)
    );
    assert_eq!(
        status_of(Some(&server(1317)), Some(Interrupt::Timeout)),
        (DbStatus::TimedOut, false)
    );
    assert_eq!(
        status_of(Some(&server(3024)), None),
        (DbStatus::TimedOut, false)
    );
    assert_eq!(
        status_of(Some(&server(1969)), None),
        (DbStatus::TimedOut, false),
        "MariaDB max_statement_time"
    );
    assert_eq!(
        status_of(Some(&server(1317)), None),
        (DbStatus::Failed { code: 1317 }, false),
        "someone else's KILL is not our cancel"
    );
    assert_eq!(
        status_of(Some(&server(1792)), None),
        (DbStatus::Failed { code: 1792 }, false)
    );
    let io: Result<(), StmtError> = Err(StmtError::Driver(mysql_async::Error::Driver(
        DriverError::ConnectionClosed,
    )));
    assert_eq!(status_of(Some(&io), None), (DbStatus::Unknown, true));
    assert_eq!(
        status_of(None, Some(Interrupt::Cancel)),
        (DbStatus::Unknown, true)
    );
}

/// The patched driver over a caller-supplied in-memory stream: TLS on top of it, the
/// password checked by the server, then gone from the connection's options.
#[tokio::test]
async fn in_memory_stream_connects_and_password_is_gone_after_auth() {
    let p = pki(TLS_NAME);
    let fake = FakeDb::new(Some(&p), true);
    let log = Arc::clone(&fake.log);
    let (client, server) = tokio::io::duplex(64 * 1024);
    tokio::spawn(fake.serve(server));
    let (_reg, _id, t) = target_of(db_spec(3306, &p.ca_der, None));
    let opts = build_opts(&t, &Via::Tunnel, DB_PASSWORD).unwrap();
    let mut conn = Conn::new_on_stream(opts, client).await.unwrap();
    assert_eq!(
        log.tls_logins.load(Ordering::SeqCst),
        1,
        "credentials over TLS"
    );
    assert_eq!(
        log.auth_failures.load(Ordering::SeqCst),
        0,
        "right password"
    );
    // After authentication the connection keeps no password, and Debug shows none.
    assert_eq!(conn.opts().pass(), None);
    let dbg = format!("{conn:?}");
    assert!(!dbg.contains(DB_PASSWORD), "{dbg}");
    let row: Option<Row> = conn
        .query_first(DbFlavor::MySql.verify_sql())
        .await
        .unwrap();
    assert!(row.is_some());
    conn.disconnect().await.unwrap();
}

/// What remains after authentication cannot authenticate again: `change_user` is refused by
/// the driver before anything is sent, and a reconnect with the kept options sends no valid
/// scramble (the fake checks it like a real server).
#[tokio::test]
async fn change_user_and_reconnect_need_a_fresh_password() {
    let p = pki(TLS_NAME);
    let (s, log) = connected(&p, fast()).await;
    let mut guard = s.work.lock().await;
    let conn = guard.as_mut().unwrap();
    assert_eq!(conn.opts().pass(), None);

    let e = conn
        .change_user(mysql_async::ChangeUserOpts::default())
        .await
        .unwrap_err();
    assert!(
        matches!(
            e,
            mysql_async::Error::Driver(DriverError::PasswordNotRetained)
        ),
        "{e:?}"
    );
    assert!(log.other_cmds.lock().unwrap().is_empty(), "nothing sent");
    // With a fresh password the request goes out (the fake does not implement it).
    let fresh = mysql_async::ChangeUserOpts::default().with_pass(Some(DB_PASSWORD.to_owned()));
    let _ = conn.change_user(fresh).await;
    assert_eq!(log.other_cmds.lock().unwrap().as_slice(), [0x11]);
    assert_eq!(
        conn.opts().pass(),
        None,
        "the fresh password is not kept either"
    );

    // Reconnect from the kept options: no password, so the server refuses it.
    let kept = conn.opts().clone();
    let e = Conn::new(kept).await.unwrap_err();
    assert!(
        matches!(&e, mysql_async::Error::Server(se) if se.code == 1045),
        "{e:?}"
    );
    assert_eq!(log.auth_failures.load(Ordering::SeqCst), 1);
    drop(guard);
    s.close().await;
}

/// The id for `KILL QUERY` comes from `SELECT CONNECTION_ID()` over TLS; a greeting that
/// announces another id (it travels before TLS) closes the session before any KILL exists.
#[tokio::test]
async fn kill_id_is_read_after_tls_and_a_spoofed_greeting_id_closes_the_session() {
    let p = pki(TLS_NAME);
    // Honest greeting: the id is asked once, after the setup and the policy check.
    let (s, log) = connected(&p, fast()).await;
    let sql = log.sql();
    assert_eq!(
        sql.iter()
            .filter(|q| *q == "SELECT CONNECTION_ID()")
            .count(),
        1
    );
    assert_eq!(sql.last().unwrap(), "SELECT CONNECTION_ID()");
    s.close().await;

    // The greeting announces another id than the server's own answer.
    let mut fake = FakeDb::new(Some(&p), true);
    fake.greeting_id_delta = 1000;
    let (port, log) = fake.listen().await;
    let (_reg, _id, t) = target_of(db_spec(port, &p.ca_der, None));
    let e = DbConnector::new()
        .with_options(fast())
        .connect_direct(&t, &mut pw())
        .await
        .unwrap_err();
    assert_eq!(e, RemoteError::DbSessionPolicy);
    assert!(log.kills.lock().unwrap().is_empty());
    assert_eq!(log.connections.load(Ordering::SeqCst), 2, "both opened");
}

/// TLS is required inside the vendored driver too, whatever the caller built.
#[tokio::test]
async fn vendored_driver_refuses_to_connect_without_tls_options() {
    let p = pki(TLS_NAME);
    let (port, log) = FakeDb::start(Some(&p), true).await;
    let plain: Opts = OptsBuilder::default()
        .ip_or_hostname("127.0.0.1")
        .tcp_port(port)
        .user(Some(DB_USER))
        .pass(Some(DB_PASSWORD))
        .prefer_socket(false)
        .into();
    assert!(plain.ssl_opts().is_none());
    let tls_required =
        |e: &mysql_async::Error| matches!(e, mysql_async::Error::Driver(DriverError::TlsRequired));
    // Over a caller's stream: refused before one byte is read or written.
    let fake = FakeDb::new(Some(&p), true);
    let mem_log = Arc::clone(&fake.log);
    let (client, server) = tokio::io::duplex(64 * 1024);
    tokio::spawn(fake.serve(server));
    let e = Conn::new_on_stream(plain.clone(), client)
        .await
        .unwrap_err();
    assert!(tls_required(&e), "{e:?}");
    // Dialled by the driver: refused before it dials.
    let e = Conn::new(plain).await.unwrap_err();
    assert!(tls_required(&e), "{e:?}");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(log.connections.load(Ordering::SeqCst), 0, "never dialled");
    assert_eq!(mem_log.tls_logins.load(Ordering::SeqCst), 0);
    assert!(!mem_log.plaintext_credentials.load(Ordering::SeqCst));
    assert_eq!(
        connect_error(&mysql_async::Error::Driver(DriverError::TlsRequired)),
        RemoteError::DbTlsRequired
    );
    // An unknown auth plugin is "unsupported", not "unreachable".
    assert_eq!(
        connect_error(&mysql_async::Error::Driver(
            DriverError::UnknownAuthPlugin { name: "x".into() }
        )),
        RemoteError::DbAuthUnsupported
    );
}

/// Waits (bounded) until the dropped streams of this thread have been wiped `n` more times.
async fn wipes_since(before: usize, n: usize) -> bool {
    for _ in 0..200 {
        if mysql_async::agettalk_final_wipes() >= before + n {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

/// The write buffer of a connect that fails, or whose future is dropped, is wiped when its
/// stream goes (test hook `agettalk_final_wipes`, one count per wiped stream).
#[tokio::test]
async fn failed_or_abandoned_connect_wipes_the_write_buffer() {
    let p = pki(TLS_NAME);
    let (_reg, _id, t) = target_of(db_spec(3306, &p.ca_der, None));

    // Wrong password: the server answers 1045, `continue_auth` fails.
    let before = mysql_async::agettalk_final_wipes();
    let fake = FakeDb::new(Some(&p), true);
    let log = Arc::clone(&fake.log);
    let (client, server) = tokio::io::duplex(64 * 1024);
    tokio::spawn(fake.serve(server));
    let opts = build_opts(&t, &Via::Tunnel, "not the password").unwrap();
    let e = Conn::new_on_stream(opts, client).await.unwrap_err();
    assert!(
        matches!(&e, mysql_async::Error::Server(s) if s.code == 1045),
        "{e:?}"
    );
    assert_eq!(log.auth_failures.load(Ordering::SeqCst), 1);
    assert!(wipes_since(before, 1).await, "error path wipes");

    // The future is dropped while waiting for a server that never answers.
    let before = mysql_async::agettalk_final_wipes();
    let (client, _silent_server) = tokio::io::duplex(64 * 1024);
    let opts = build_opts(&t, &Via::Tunnel, DB_PASSWORD).unwrap();
    let r = tokio::time::timeout(
        Duration::from_millis(100),
        Conn::new_on_stream(opts, client),
    )
    .await;
    assert!(r.is_err(), "timed out, future dropped");
    assert!(wipes_since(before, 1).await, "dropped future wipes");
}

/// The MySQL path takes MySQL and MariaDB profiles only; the pg path takes only Postgres.
#[tokio::test]
async fn mysql_path_refuses_other_dialects_and_pg_path_refuses_mysql() {
    use super::pg::PgTarget;
    let p = pki(TLS_NAME);
    let mut reg = ProfileRegistry::new();
    let mut make = |d| {
        reg.create_with_dialect(db_spec(3306, &p.ca_der, None), Some(d))
            .unwrap()
    };
    let (my, maria, pg, ora) = (
        make(DbDialect::MySql),
        make(DbDialect::MariaDb),
        make(DbDialect::Postgres),
        make(DbDialect::Oracle),
    );
    assert!(DbTarget::from_registry(&reg, &my).is_ok());
    assert!(DbTarget::from_registry(&reg, &maria).is_ok());
    for id in [&pg, &ora] {
        assert_eq!(
            DbTarget::from_registry(&reg, id).unwrap_err(),
            RemoteError::ProfileMismatch
        );
    }
    assert!(PgTarget::from_registry(&reg, &pg).is_ok());
    for id in [&my, &maria, &ora] {
        assert_eq!(
            PgTarget::from_registry(&reg, id).unwrap_err(),
            RemoteError::ProfileMismatch
        );
    }
    // A target built for another protocol cannot be connected by the MySQL path either.
    let foreign = DbTarget::from_registry_for(&reg, &pg, &[DbDialect::Postgres]).unwrap();
    let mut secret = pw();
    let e = DbConnector::new()
        .with_options(fast())
        .connect_direct(&foreign, &mut secret)
        .await
        .unwrap_err();
    assert_eq!(e, RemoteError::ProfileMismatch);
    assert!(secret.is_empty(), "caller buffer wiped");
}

#[tokio::test]
async fn mariadb_greeting_selects_mariadb_session_variables() {
    for version in ["5.5.5-10.11.6-MariaDB-log", "11.4.2-MariaDB"] {
        let p = pki(TLS_NAME);
        let mut fake = FakeDb::new(Some(&p), true);
        fake.version = version;
        let (port, log) = fake.listen().await;
        let (_reg, _id, t) = target_of(db_spec(port, &p.ca_der, None));
        let s = DbConnector::new()
            .with_options(fast())
            .connect_direct(&t, &mut pw())
            .await
            .unwrap();
        assert_eq!(s.flavor(), DbFlavor::MariaDb, "{version}");
        let sql = log.sql();
        let setup = session_setup_statements(DbFlavor::MariaDb, true, fast().query_timeout);
        assert_eq!(&sql[..3], &setup[..]);
        assert_eq!(sql[1], "SET SESSION max_statement_time = 5.000");
        assert_eq!(sql[6], DbFlavor::MariaDb.verify_sql());
        assert!(!sql.iter().any(|q| q.contains("max_execution_time")));
        assert!(!sql.iter().any(|q| q.contains("transaction_read_only")));
        s.close().await;
    }
}

#[tokio::test]
async fn unsupported_auth_plugins_are_refused_before_any_answer() {
    for plugin in [
        "client_ed25519",
        "parsec",
        "sha256_password",
        "mysql_clear_password",
    ] {
        let p = pki(TLS_NAME);
        let mut fake = FakeDb::new(Some(&p), true);
        fake.version = "5.5.5-10.11.6-MariaDB";
        fake.switch_to = Some(plugin);
        let (port, log) = fake.listen().await;
        let (_reg, _id, t) = target_of(db_spec(port, &p.ca_der, None));
        let e = DbConnector::new()
            .with_options(fast())
            .connect_direct(&t, &mut pw())
            .await
            .unwrap_err();
        assert_eq!(e, RemoteError::DbAuthUnsupported, "{plugin}");
        assert_eq!(e.code(), "db.auth_unsupported");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(log.after_switch.load(Ordering::SeqCst), 0, "{plugin}");
    }
}

#[tokio::test]
async fn plaintext_server_refused_before_credentials() {
    let p = pki(TLS_NAME);
    let (port, log) = FakeDb::start(None, true).await;
    let (_reg, _id, t) = target_of(db_spec(port, &p.ca_der, None));
    let mut secret = pw();
    let e = DbConnector::new()
        .with_options(fast())
        .connect_direct(&t, &mut secret)
        .await
        .unwrap_err();
    assert_eq!(e, RemoteError::DbTlsRequired);
    assert_eq!(e.code(), "db.tls_required");
    assert!(secret.is_empty(), "caller buffer wiped");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(log.connections.load(Ordering::SeqCst), 1);
    assert!(!log.plaintext_credentials.load(Ordering::SeqCst));
    assert_eq!(log.tls_logins.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn untrusted_or_misnamed_certificate_refused_before_credentials() {
    let server = pki(TLS_NAME);
    let other_ca = pki(TLS_NAME);
    let (port, log) = FakeDb::start(Some(&server), true).await;
    // Anchor of another CA.
    let (_r, _i, t) = target_of(db_spec(port, &other_ca.ca_der, None));
    let e = DbConnector::new()
        .with_options(fast())
        .connect_direct(&t, &mut pw())
        .await
        .unwrap_err();
    assert_eq!(e, RemoteError::DbTlsUntrusted);
    // Right CA, wrong expected name.
    let mut spec = db_spec(port, &server.ca_der, None);
    spec.db_tls.as_mut().unwrap().server_name = Some("other.test".into());
    let (_r, _i, t) = target_of(spec);
    let e = DbConnector::new()
        .with_options(fast())
        .connect_direct(&t, &mut pw())
        .await
        .unwrap_err();
    assert_eq!(e, RemoteError::DbTlsUntrusted);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        log.tls_logins.load(Ordering::SeqCst),
        0,
        "no credentials sent"
    );
    assert!(!log.plaintext_credentials.load(Ordering::SeqCst));
}

#[tokio::test]
async fn verified_session_setup_limits_values_and_multi_statement_guard() {
    let p = pki(TLS_NAME);
    let dials = DRIVER_TCP_DIALS.with(std::cell::Cell::get);
    let (s, log) = connected(&p, fast()).await;
    // Positive control for the tunnel test's hook: the direct path lets the driver dial.
    assert_eq!(DRIVER_TCP_DIALS.with(std::cell::Cell::get), dials + 2);
    for conn in [&s.work, &s.control] {
        let g = conn.lock().await;
        let c = g.as_ref().unwrap();
        assert_eq!(c.opts().pass(), None, "no password after auth");
        let dbg = format!("{c:?}");
        assert!(!dbg.contains(DB_PASSWORD), "{dbg}");
    }
    assert_eq!(log.tls_logins.load(Ordering::SeqCst), 2, "work + control");
    let sql = log.sql();
    let setup = session_setup_statements(DbFlavor::MySql, true, fast().query_timeout);
    assert_eq!(&sql[..3], &setup[..], "work connection setup in order");
    assert_eq!(sql[3..6], setup[..], "control connection setup");
    assert_eq!(sql[6], DbFlavor::MySql.verify_sql());
    assert_eq!(s.flavor(), DbFlavor::MySql);
    let dbg = format!("{s:?}");
    assert!(!dbg.contains(DB_PASSWORD), "{dbg}");

    // Row limit: 250 available, 200 kept, marked truncated; SQL not rewritten.
    let r = s.execute(direct("SELECT a FROM rows250")).await.unwrap();
    assert_eq!(r.status, DbStatus::Completed);
    assert_eq!(r.rows.len(), 200);
    assert_eq!(r.truncated, Some(Truncation::Rows));
    assert_eq!(r.affected_rows, None);
    assert!(log.sql().contains(&"SELECT a FROM rows250".to_owned()));
    assert!(!log.sql().iter().any(|q| q.contains("LIMIT")));
    let dbg = format!("{r:?}");
    assert!(
        dbg.contains("rows: 200") && !dbg.contains("Int") && !dbg.contains("int("),
        "Debug shows counts only: {dbg}"
    );

    // NULL, '', 0 and '0' stay distinct.
    let r = s
        .execute(direct("SELECT a, b, c, d FROM mixed"))
        .await
        .unwrap();
    assert_eq!(r.truncated, None);
    assert_eq!(r.columns.len(), 4);
    assert_eq!(
        r.rows[0],
        vec![
            Cell::Null,
            Cell::Str {
                v: String::new(),
                len: 0,
                trunc: false
            },
            Cell::Int("0".into()),
            Cell::Str {
                v: "0".into(),
                len: 1,
                trunc: false
            },
        ]
    );

    // Multi-statement text: prepare refused, no text-protocol fallback, nothing ran.
    let before = log.sql().len();
    assert_eq!(
        s.execute(direct("SELECT 1; DROP TABLE t"))
            .await
            .unwrap_err(),
        RemoteError::DbUnsupported
    );
    assert_eq!(log.sql().len(), before);
    assert!(!log.sql().iter().any(|q| q.contains("DROP")));
    assert!(
        log.prepares
            .lock()
            .unwrap()
            .contains(&"SELECT 1; DROP TABLE t".to_owned())
    );
    // Session still usable and still verified after every statement.
    assert!(!s.is_closed());
    let verifies = log
        .sql()
        .iter()
        .filter(|q| *q == DbFlavor::MySql.verify_sql())
        .count();
    assert_eq!(verifies, 1 + 2, "after connect and after each statement");
    s.close().await;
}

#[tokio::test]
async fn cancel_timeout_and_unknown_are_reported_honestly() {
    let p = pki(TLS_NAME);
    let (s, log) = connected(&p, fast()).await;
    let s = Arc::new(s);
    let cancel = s.cancel_handle();
    assert!(
        !cancel.cancel(),
        "nothing running: kept for the next statement"
    );
    cancel.disarm();
    let runner = {
        let s = Arc::clone(&s);
        tokio::spawn(async move { s.execute(DbRequest::Direct("SELECT a FROM slow")).await })
    };
    for _ in 0..200 {
        if log.sql().iter().any(|q| q == "SELECT a FROM slow") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        s.execute(direct("SELECT a FROM rows250"))
            .await
            .unwrap_err(),
        RemoteError::Busy
    );
    assert!(cancel.cancel());
    let r = runner.await.unwrap().unwrap();
    assert_eq!(r.status, DbStatus::Cancelled);
    assert!(r.kill_sent);
    let work_id = log.queries.lock().unwrap()[0].0;
    assert_eq!(log.kills.lock().unwrap().as_slice(), [work_id]);
    assert!(!s.is_closed());

    // Client-side timeout: KILL QUERY, then the server's 1317 → TimedOut.
    let s = Arc::try_unwrap(s).unwrap();
    s.close().await;
    let opts = DbOptions {
        query_timeout: Duration::from_millis(300),
        ..fast()
    };
    let (s, _log) = connected(&p, opts).await;
    let r = s.execute(direct("SELECT a FROM slow")).await.unwrap();
    assert_eq!(r.status, DbStatus::TimedOut);
    // No answer even after KILL: Unknown, and the session is closed (never reused).
    let r = s.execute(direct("SELECT a FROM stuck")).await.unwrap();
    assert_eq!(r.status, DbStatus::Unknown);
    assert!(s.is_closed());
    assert_eq!(
        s.execute(direct("SELECT a FROM rows250"))
            .await
            .unwrap_err(),
        RemoteError::Closed
    );
}

/// A cancel that arrives before the statement starts is not lost: the statement ends
/// `Cancelled` at its start and is never sent. The request is used up: the next one runs.
#[tokio::test]
async fn a_cancel_before_the_start_cancels_the_statement() {
    let p = pki(TLS_NAME);
    let (s, log) = connected(&p, fast()).await;
    let cancel = s.cancel_handle();
    assert!(!cancel.cancel(), "nothing running yet");
    let r = s.execute(direct("SELECT a FROM rows250")).await.unwrap();
    assert_eq!(r.status, DbStatus::Cancelled);
    assert!(!r.kill_sent);
    assert!(
        !log.sql().iter().any(|q| q == "SELECT a FROM rows250"),
        "never sent"
    );
    let r = s.execute(direct("SELECT a FROM rows250")).await.unwrap();
    assert_eq!(r.status, DbStatus::Completed);
    // Disarmed (its command ended): the next statement runs.
    cancel.cancel();
    cancel.disarm();
    let r = s.execute(direct("SELECT a FROM rows250")).await.unwrap();
    assert_eq!(r.status, DbStatus::Completed);
    assert!(!s.is_closed());
    s.close().await;
}

#[tokio::test]
async fn self_signed_pin_works_and_unconfirmed_read_only_fails_closed() {
    let p = self_signed(TLS_NAME);
    let (s, _log) = connected(&p, fast()).await;
    assert!(s.read_only());
    s.close().await;

    let ca = pki(TLS_NAME);
    let (port, _log) = FakeDb::start(Some(&ca), false).await;
    let (_r, _i, t) = target_of(db_spec(port, &ca.ca_der, None));
    let e = DbConnector::new()
        .with_options(fast())
        .connect_direct(&t, &mut pw())
        .await
        .unwrap_err();
    assert_eq!(e, RemoteError::DbSessionPolicy);
}

/// The tunnel path hands each SSH channel to the driver as its stream: the driver opens no TCP
/// socket of its own, so there is no local listener or port (the old one-shot forwarder needed
/// `Conn::new` to dial a loopback port). Both connections keep no password.
#[tokio::test]
async fn tunneled_session_runs_tls_over_the_ssh_stream_without_a_local_port() {
    use crate::ssh::Connector;
    use crate::target::SshTarget;
    use crate::tests::{PASSWORD, ServerOpts, USER, start_server, trusting};

    let p = pki(TLS_NAME);
    let (db_port, db_log) = FakeDb::start(Some(&p), true).await;
    let (ssh_port, ssh_log) = start_server(ServerOpts::default()).await;
    let tunnel = Tunnel {
        endpoint: Endpoint::new(USER, "127.0.0.1", ssh_port).unwrap(),
        auth_method: AuthMethod::Password,
        key_id: None,
    };
    let (reg, id, t) = target_of(db_spec(db_port, &p.ca_der, Some(tunnel)));
    assert!(t.is_tunneled());
    let ssh = Connector::new(trusting(ssh_port, 1))
        .connect(&SshTarget::from_registry(&reg, &id).unwrap())
        .await
        .unwrap()
        .authenticate_password(&mut Zeroizing::new(PASSWORD.to_owned()))
        .await
        .unwrap();
    // A direct connect of a tunneled profile is refused.
    assert_eq!(
        DbConnector::new()
            .connect_direct(&t, &mut pw())
            .await
            .unwrap_err(),
        RemoteError::ProfileMismatch
    );
    let dials = DRIVER_TCP_DIALS.with(std::cell::Cell::get);
    let s = DbConnector::new()
        .with_options(fast())
        .connect_tunneled(&t, &ssh, &mut pw())
        .await
        .unwrap();
    assert_eq!(
        DRIVER_TCP_DIALS.with(std::cell::Cell::get),
        dials,
        "the driver dialled TCP itself: a local forwarder or a direct dial"
    );
    for conn in [&s.work, &s.control] {
        let g = conn.lock().await;
        let c = g.as_ref().unwrap();
        assert_eq!(c.opts().pass(), None, "no password after auth");
        assert_eq!(
            c.opts().resolved_ips().as_deref(),
            Some(&[][..]),
            "nothing to dial"
        );
    }
    assert_eq!(db_log.tls_logins.load(Ordering::SeqCst), 2);
    let r = s.execute(direct("SELECT a FROM rows250")).await.unwrap();
    assert_eq!(r.rows.len(), 200);
    assert_eq!(
        ssh_log.tunnels.lock().unwrap().as_slice(),
        [
            format!("127.0.0.1:{db_port}"),
            format!("127.0.0.1:{db_port}")
        ],
        "both channels go to the profile's DB only"
    );
    s.close().await;
}

/// Sizes: the result budget is checked cell by cell (the rest of a 2.4 MiB row is never
/// mapped); a row packet above 16 MiB and an absurd column count end the session instead of
/// being buffered or preallocated.
#[tokio::test]
async fn huge_rows_and_metadata_are_bounded() {
    let p = pki(TLS_NAME);
    let (s, _log) = connected(&p, fast()).await;
    CELLS_MAPPED.with(|n| n.set(0));
    let r = s.execute(direct("SELECT c FROM wide")).await.unwrap();
    assert_eq!(r.status, DbStatus::Completed);
    assert!(r.rows.is_empty());
    assert_eq!(r.truncated, Some(Truncation::Bytes));
    // 8 + 511 * (4096 + 16) passes 2 MiB: the 511th cell is the last one mapped.
    assert_eq!(CELLS_MAPPED.with(std::cell::Cell::get), 511);
    let r = s.execute(direct("SELECT a FROM rows250")).await.unwrap();
    assert_eq!(r.rows.len(), 200, "session usable after an abandoned row");
    s.close().await;

    for sql in ["SELECT a FROM bigrow", "SELECT a FROM manycols"] {
        let (s, _log) = connected(&p, fast()).await;
        let r = s.execute(direct(sql)).await.unwrap();
        assert_eq!(r.status, DbStatus::Unknown, "{sql}");
        assert!(s.is_closed(), "{sql}");
    }
}

/// mysql_async enables rustls `tls12` only through its `default-rustls*` features. With the
/// features this workspace selects, rustls stays TLS 1.3 only wherever this crate is linked
/// (S5 links it into the daemon). If this fails, the build gained TLS 1.2: the listeners still
/// pin TLS 1.3 explicitly, but the security docs and the daemon's tests must be revisited.
#[test]
fn rustls_in_this_build_is_tls13_only() {
    let versions: Vec<_> = rustls::ALL_VERSIONS.iter().map(|v| v.version).collect();
    assert_eq!(versions, [rustls::ProtocolVersion::TLSv1_3]);
    assert_eq!(rustls::DEFAULT_VERSIONS.len(), 1);
}
