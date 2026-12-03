//! PostgreSQL client for DB rooms (owner decision 2026-12-02 "DB 종류"; design §3.4 mirrored;
//! request §2, §5, §7).
//!
//! tokio-postgres 0.7.18 with postgres-protocol 0.6.12, **vendored and patched**
//! (`third_party/tokio-postgres`, `third_party/postgres-protocol`, see
//! `third_party/tokio-postgres/AGETTALK_PATCHES.md`), built **without default features**: there is
//! no `runtime` feature, so the driver cannot resolve names or open sockets itself. One `Client`
//! per session, **no pool, no reconnect**.
//!
//! Flow: [`PgTarget::from_registry`] (an enabled PC-registered DB profile whose dialect is
//! `postgres`, with TLS trust) → [`PgConnector::connect_direct`] (resolved addresses re-checked
//! with `is_forbidden_ip`; we dial only those addresses and hand the socket to the driver) or
//! [`PgConnector::connect_tunneled`] (the authenticated [`SshSession`] of the same profile; the
//! driver runs over a `direct-tcpip` [`crate::tunnel::TunnelStream`], no local listener) →
//! [`PgSession`].
//!
//! # TLS
//!
//! `sslmode=require` with our own rustls connector ([`tls`]): TLS 1.3 only, the profile's anchor
//! as the only root, name verification against the profile's server name. A server that refuses
//! TLS is refused before the startup message ([`RemoteError::DbTlsRequired`]); a certificate that
//! fails verification is [`RemoteError::DbTlsUntrusted`]; a server without TLS 1.3 is
//! [`RemoteError::DbTlsVersion`]. Over a tunnel the same checks run on top of the SSH channel.
//!
//! The startup message (user, database, `options`, `application_name`) is sent right after the
//! verified handshake, **before** the server says which authentication it wants; it never
//! contains the password. So a server that then asks for a refused method has seen those
//! values (over verified TLS), but nothing password-derived.
//!
//! # SCRAM channel binding
//!
//! The TLS stream provides `tls-server-end-point` data (hash of the verified server
//! certificate). Whenever the server offers `SCRAM-SHA-256-PLUS` it is used; if it is offered
//! but the certificate's binding cannot be computed (RSASSA-PSS, EdDSA), the connection is
//! refused. [`PgChannelBinding::Require`] (the default) also refuses a server that does not offer
//! `-PLUS` at all, before the SCRAM exchange starts ([`RemoteError::DbChannelBindingRequired`]).
//! Every PostgreSQL 11+ server built with OpenSSL offers it on a TLS connection; poolers and
//! proxies that end TLS themselves (PgBouncer, RDS Proxy, Cloud SQL Auth Proxy, Supavisor) do
//! not. For those the PC owner can relax a profile (`ProfileSpec::db_channel_binding`, CLI
//! `--channel-binding if-offered` with a typed confirmation) to [`PgChannelBinding::IfOffered`]
//! (read by [`PgTarget::from_registry`]); the strict certificate check still applies.
//!
//! SCRAM parameters from the server are checked before any key is derived: the iteration count
//! must be within 4096..=100000 and the server nonce must extend ours; otherwise
//! [`RemoteError::DbAuthUnsupported`].
//!
//! # The password (patched driver)
//!
//! Upstream keeps the password as a plain `Vec<u8>` in `Config` (never zeroized), keeps the
//! SCRAM-normalized copy and the salted password (password-equivalent) in plain buffers, and
//! answers `password` (cleartext) and `md5` requests automatically. Patched:
//! - the caller's buffer is wiped before the first network byte; our copy goes into `Config`
//!   (patched: `Zeroizing`), and `Config::connect_raw_once` **takes** it out before connecting,
//!   uses it for this one authentication and drops it as soon as authentication ends, success
//!   or failure. The `Config` is then password-free and dropped; the `Client` never had it.
//! - only SCRAM-SHA-256 is accepted. `trust` (no authentication request), `password`, `md5`,
//!   Kerberos, SCM, GSS, SSPI, unknown requests and SASL without SCRAM are refused before the
//!   client answers the request ([`RemoteError::DbAuthUnsupported`]; the startup message has
//!   already gone, see TLS above). The password itself never goes on the wire.
//! - SCRAM intermediates (normalized password, salted password, client/stored/server keys,
//!   proof) are zeroized; HMAC states zeroize on drop.
//!
//! Not covered: rustls internal buffers, the framed write buffer holding the (one-time) SCRAM
//! proof, `stringprep` temporaries for non-ASCII passwords, stack temporaries, allocator
//! copies, swap and crash dumps.
//!
//! # Session
//!
//! Startup parameters (`options`): `statement_timeout` (30 s default),
//! `idle_in_transaction_session_timeout` 60 s, and for read-only profiles
//! `default_transaction_read_only=on`. Then [`session_setup_statements`]
//! (`SET statement_timeout`, `SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY`). After
//! connecting and after **every** statement [`VERIFY_SQL`] re-reads `transaction_read_only`,
//! `default_transaction_read_only`, `statement_timeout`, `search_path`, `current_user` and
//! `session_user`; a mismatch closes the session (`db.session_policy`). The last three are
//! pinned to the values read right after setup, so `SET search_path`, `SET ROLE` and
//! `SET SESSION AUTHORIZATION` (also through `set_config`) end the session. [`VERIFY_SQL`]
//! calls only schema-qualified functions and operators (`pg_catalog.current_setting`,
//! `OPERATOR(pg_catalog.=)`; `current_user`/`session_user` are keywords), so objects a user
//! creates earlier in the `search_path` cannot answer in its place. Since `DISCARD ALL`/
//! `RESET ALL` fall back to the startup values, the startup parameter keeps a read-only session
//! read-only even then.
//!
//! # Read-only profiles
//!
//! Every statement (user SQL and plain queries) runs in its own `BEGIN READ ONLY` … `COMMIT`;
//! a failed, cancelled or timed-out statement is followed by `ROLLBACK`; if ending the block
//! fails the session is closed. Inside an explicit block a `COMMIT` issued by a procedure or a
//! `DO` block fails (PostgreSQL refuses transaction control there), so it cannot end the
//! read-only transaction and run writes in a new one. On top of that, statements whose first
//! keyword is `DO`, `CALL`, `SET` or `RESET`, and any text containing the word `set_config`
//! (also inside literals: false positives are accepted), are refused before anything is sent
//! ([`RemoteError::DbUnsupported`]). These are defence in depth: the role a read-only profile
//! uses must itself hold only `SELECT` (and `USAGE` on its schemas), no ownership, no
//! `CREATE`, no `pg_write_server_files`/`pg_execute_server_program`, and must not be able to
//! `SET ROLE` to a role that has more.
//!
//! # Statements
//!
//! Only the extended query protocol is used (`Parse`/`Bind`/`Execute`), for user SQL, plain
//! queries, setup and checks alike: the server refuses more than one statement in a `Parse`
//! (SQLSTATE 42601), so multi-statement text cannot run. The simple query protocol is never
//! used: PostgreSQL can prepare every statement this adapter runs, so it is never unavoidable.
//! Direct SQL with `$n` placeholders is refused ([`RemoteError::DbUnsupported`]). Explicit
//! transactions are refused before anything is sent (first keyword `BEGIN`, `START`, `COMMIT`,
//! `END`, `ROLLBACK`, `ABORT`, `SAVEPOINT`, `RELEASE`, `PREPARE TRANSACTION`, after comments),
//! as for MySQL (design §3.4); the idle-in-transaction timeout is a second net.
//!
//! # Cancel and timeout
//!
//! At the client timeout or on `command.cancel` ([`DbCancel`]) the adapter sends a PostgreSQL
//! cancel request (`CancelToken`) over a **fresh** connection to the same target: the same
//! checked address (direct) or a new `direct-tcpip` channel of the same SSH session (tunnel),
//! with the same verified TLS. Then it waits up to [`DbOptions::cancel_grace`]: SQLSTATE 57014 →
//! `Cancelled`/`TimedOut`; finished first → `Completed`; no answer → `Unknown` and the session is
//! closed. A 57014 without our request (the server's `statement_timeout`) is `TimedOut`.
//!
//! # Sizes
//!
//! The patched codec refuses any backend message above 16 MiB (64 KiB for error, notice,
//! notification and authentication messages, 8 KiB for `ParameterStatus`) as soon as its header
//! arrives, so nothing larger is ever buffered; the session is then closed and the statement
//! reports [`RemoteError::DbSessionPolicy`]. Startup accepts at most 128 `ParameterStatus` and
//! 32 notices. Rows are decoded cell by cell against the 2 MiB result budget: the first cell
//! that passes it stops the fetch, and the rest of that row is never decoded (see [`result`]).
//! A `numeric` whose text would pass 1024 characters is `other` (type and size only).
//!
//! # Logging
//!
//! Patched driver: no SQL text, parameter values or server notices are logged (upstream logs
//! the first two at debug, including the simple-query and batch texts, and notices at info).
//! This module logs only static events with the profile id. Errors keep the SQLSTATE only,
//! never the server message, SQL or values.

mod result;
mod tls;
mod value;

#[cfg(test)]
mod tests;

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use bridge_rooms::profile::{DbChannelBinding, DbDialect, ProfileRegistry};
use bridge_rooms::query::{DbQuery, DbStatement, SqlParam, db_statement_for};
use futures_util::StreamExt;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio_postgres::config::{ChannelBinding, SslMode, SslNegotiation};
use tokio_postgres::types::{ToSql, Type};
use tokio_postgres::{CancelToken, Client, Config};
use zeroize::Zeroizing;

use super::{
    BusyGuard, CancelState, DbCancel, DbOptions, DbRequest, DbTarget, Interrupt,
    MAX_DIRECT_SQL_BYTES, MAX_TABLES, take_password,
};
use crate::error::RemoteError;
use crate::secret::wipe;
use crate::ssh::SshSession;
use crate::target::{MAX_RESOLVED_ADDRS, Resolver, SystemResolver, check_resolved};

pub use result::{PgResult, PgStatus};
pub use value::{PgCell, PgColumn};

use result::{Collector, ROW_OVERHEAD};
use tls::PgTls;
use value::{Raw, map_value};

// Build check: the driver must not have its `runtime` feature (it could then resolve names and
// open sockets itself). Its manifest still says `default = ["runtime"]`; the workspace turns
// default features off, and this fails the build if feature unification turns them back on.
const _: () = assert!(
    !tokio_postgres::AGETTALK_RUNTIME_FEATURE,
    "tokio-postgres must be built without its `runtime` feature"
);

/// Re-reads the session settings that must hold after every statement. Only schema-qualified
/// functions and operators (and the `current_user`/`session_user` keywords): nothing here can be
/// resolved through the session's `search_path`.
pub const VERIFY_SQL: &str = "SELECT pg_catalog.current_setting('transaction_read_only'), \
     pg_catalog.current_setting('default_transaction_read_only'), \
     (SELECT s.setting FROM pg_catalog.pg_settings s \
     WHERE s.name OPERATOR(pg_catalog.=) 'statement_timeout'), \
     pg_catalog.current_setting('search_path'), current_user, session_user";

/// Shown to the DB server as the client application.
const APPLICATION_NAME: &str = "agettalk";
/// Request §5: an open transaction left idle is ended by the server after 60 s.
const IDLE_IN_TRANSACTION_MS: u32 = 60_000;

/// A PostgreSQL SQLSTATE (five ASCII characters). The only part of a server error we keep.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SqlState([u8; 5]);

impl SqlState {
    /// `57014`: statement cancelled (cancel request or `statement_timeout`).
    pub const QUERY_CANCELED: SqlState = SqlState(*b"57014");
    /// `0A000`: used for statements this adapter refuses to run.
    pub const FEATURE_NOT_SUPPORTED: SqlState = SqlState(*b"0A000");
    /// `XX000`: the server sent something that is not a SQLSTATE.
    const INTERNAL: SqlState = SqlState(*b"XX000");

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("XX000")
    }

    fn of(code: &tokio_postgres::error::SqlState) -> Self {
        let b = code.code().as_bytes();
        match <[u8; 5]>::try_from(b) {
            Ok(a)
                if a.iter()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()) =>
            {
                SqlState(a)
            }
            _ => Self::INTERNAL,
        }
    }

    /// Authentication failures: wrong password (`28P01`), no `pg_hba.conf` entry or role
    /// not allowed (`28000`).
    fn is_auth_failure(self) -> bool {
        matches!(&self.0, b"28P01" | b"28000")
    }
}

impl std::fmt::Debug for SqlState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// SCRAM channel binding policy of a PostgreSQL target (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PgChannelBinding {
    /// The server must offer `SCRAM-SHA-256-PLUS`, and it is used. Default.
    #[default]
    Require,
    /// Per-profile override for servers that cannot offer it (poolers or proxies that end TLS):
    /// `-PLUS` is still used, and required to work, whenever the server offers it; otherwise
    /// plain `SCRAM-SHA-256` (`y,,`) over the verified TLS session.
    IfOffered,
}

/// A DB target of an enabled PostgreSQL profile.
#[derive(Clone, PartialEq, Eq)]
pub struct PgTarget(DbTarget, PgChannelBinding);

impl std::fmt::Debug for PgTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("PgTarget")
            .field(&self.0)
            .field(&self.1)
            .finish()
    }
}

impl PgTarget {
    /// The DB target of an enabled `postgres` DB profile. Other dialects are
    /// [`RemoteError::ProfileMismatch`]; no TLS trust is [`RemoteError::DbTlsRequired`].
    /// Channel binding is the profile's (`ProfileSpec::db_channel_binding`, PC-registered;
    /// [`PgChannelBinding::Require`] unless the owner relaxed it).
    pub fn from_registry(reg: &ProfileRegistry, profile_id: &str) -> Result<Self, RemoteError> {
        // The dialect check is inside: the MySQL path refuses Postgres profiles and this one
        // refuses everything but Postgres.
        let t = DbTarget::from_registry_for(reg, profile_id, &[DbDialect::Postgres])?;
        let binding = match reg.active(profile_id)?.db_channel_binding() {
            DbChannelBinding::Required => PgChannelBinding::Require,
            DbChannelBinding::IfOffered => PgChannelBinding::IfOffered,
        };
        Ok(Self(t, binding))
    }

    /// Override the channel binding policy (tests; the profile's own setting comes from
    /// [`PgTarget::from_registry`]).
    pub fn with_channel_binding(mut self, policy: PgChannelBinding) -> Self {
        self.1 = policy;
        self
    }

    pub fn channel_binding(&self) -> PgChannelBinding {
        self.1
    }

    pub fn profile_id(&self) -> &str {
        self.0.profile_id()
    }
    pub fn profile_digest(&self) -> [u8; 32] {
        self.0.profile_digest()
    }
    pub fn read_only(&self) -> bool {
        self.0.read_only()
    }
    pub fn is_tunneled(&self) -> bool {
        self.0.is_tunneled()
    }
    pub fn tls_server_name(&self) -> &str {
        self.0.tls_server_name()
    }
}

fn millis(d: Duration) -> u32 {
    u32::try_from(d.as_millis()).unwrap_or(u32::MAX)
}

/// The `options` startup parameter.
pub fn startup_options(read_only: bool, query_timeout: Duration) -> String {
    let mut o = format!(
        "-c statement_timeout={} -c idle_in_transaction_session_timeout={IDLE_IN_TRANSACTION_MS}",
        millis(query_timeout)
    );
    if read_only {
        o.push_str(" -c default_transaction_read_only=on");
    }
    o
}

/// Statements run right after connecting, in this order (extended protocol).
pub fn session_setup_statements(read_only: bool, query_timeout: Duration) -> Vec<String> {
    let mut v = vec![format!("SET statement_timeout = {}", millis(query_timeout))];
    if read_only {
        v.push("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY".to_owned());
    }
    v
}

/// Driver configuration for one connection. The only place `Config` is built.
pub(crate) fn build_config(
    t: &DbTarget,
    binding: PgChannelBinding,
    password: &str,
    opts: &DbOptions,
) -> Config {
    let mut c = Config::new();
    c.user(t.endpoint.user())
        .password(password)
        .dbname(t.database.as_str())
        .options(startup_options(t.read_only, opts.query_timeout))
        .application_name(APPLICATION_NAME)
        // Never `prefer`/`disable`: a server without TLS is refused before the startup packet.
        .ssl_mode(SslMode::Require)
        .ssl_negotiation(SslNegotiation::Postgres)
        // Never `Disable`. With `Prefer` the patched driver still refuses a server that offers
        // `-PLUS` when our certificate binding cannot be computed.
        .channel_binding(match binding {
            PgChannelBinding::Require => ChannelBinding::Require,
            PgChannelBinding::IfOffered => ChannelBinding::Prefer,
        });
    c
}

/// Skips whitespace and comments (`--` lines, nested `/* */`) and returns the rest.
fn skip_noise(mut s: &str) -> &str {
    loop {
        s = s.trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
        if let Some(r) = s.strip_prefix("--") {
            s = r.find('\n').map_or("", |i| &r[i..]);
        } else if s.starts_with("/*") {
            let mut depth = 0usize;
            let mut i = 0;
            let b = s.as_bytes();
            while i + 1 < b.len() {
                if b[i] == b'/' && b[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if b[i] == b'*' && b[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            if depth != 0 {
                return "";
            }
            s = &s[i..];
        } else {
            return s;
        }
    }
}

fn next_word(s: &str) -> (String, &str) {
    let s = skip_noise(s);
    let end = s
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(s.len());
    (s[..end].to_ascii_uppercase(), &s[end..])
}

/// Transaction control, refused before anything is sent (explicit transactions are out of the
/// MVP, design §3.4 / request §5).
pub(crate) fn is_transaction_control(sql: &str) -> bool {
    let (first, rest) = next_word(sql);
    match first.as_str() {
        "BEGIN" | "START" | "COMMIT" | "END" | "ROLLBACK" | "ABORT" | "SAVEPOINT" | "RELEASE" => {
            true
        }
        "PREPARE" => next_word(rest).0 == "TRANSACTION",
        _ => false,
    }
}

/// Read-only profiles: statements refused before anything is sent (see the module docs). The
/// first keyword `DO`, `CALL`, `SET` or `RESET`, or the word `set_config` anywhere (literals and
/// comments included: a false positive only refuses a statement).
pub(crate) fn is_refused_on_read_only(sql: &str) -> bool {
    let (first, _) = next_word(sql);
    if matches!(first.as_str(), "DO" | "CALL" | "SET" | "RESET") {
        return true;
    }
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'$' || c >= 0x80;
    let b = sql.as_bytes();
    const NEEDLE: &[u8] = b"set_config";
    b.windows(NEEDLE.len()).enumerate().any(|(i, w)| {
        w.eq_ignore_ascii_case(NEEDLE)
            && (i == 0 || !word(b[i - 1]))
            && b.get(i + NEEDLE.len()).is_none_or(|c| !word(*c))
    })
}

fn connect_error(e: &tokio_postgres::Error) -> RemoteError {
    if e.is_auth_method_refused() {
        return RemoteError::DbAuthUnsupported;
    }
    if e.is_channel_binding_refused() {
        return RemoteError::DbChannelBindingRequired;
    }
    if e.is_message_too_large() {
        return RemoteError::DbSessionPolicy;
    }
    if e.is_tls() {
        match tls::classify_tls_failure(e) {
            Some(tls::TlsFailure::Version) => return RemoteError::DbTlsVersion,
            Some(tls::TlsFailure::Untrusted) => return RemoteError::DbTlsUntrusted,
            None => {}
        }
        // A transport failure during the handshake, as opposed to the server's `N`.
        let io = std::error::Error::source(e).is_some_and(|s| s.is::<std::io::Error>());
        return if io {
            RemoteError::Unreachable
        } else {
            RemoteError::DbTlsRequired
        };
    }
    // SCRAM parameters out of policy (iteration count, nonce, salt) or a server signature that
    // does not verify: the client stopped the exchange.
    if e.is_authentication() {
        return RemoteError::DbAuthUnsupported;
    }
    match e.code().map(SqlState::of) {
        Some(s) if s.is_auth_failure() => RemoteError::AuthFailed,
        Some(s) => RemoteError::DbSqlState(s),
        None => RemoteError::Unreachable,
    }
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
type BoxIo = Box<dyn Io>;

type Connected = (
    Client,
    tokio_postgres::Connection<BoxIo, tls::PgTlsStream<BoxIo>>,
);
type ConnectFut<'a> =
    Pin<Box<dyn Future<Output = Result<Connected, tokio_postgres::Error>> + Send + 'a>>;

/// The driver's connect future, boxed as `dyn Future + Send` with its lifetime named. Awaited
/// directly inside an `async fn`, rustc cannot prove it `Send` for every lifetime of the borrows
/// it holds ("implementation of `Send` is not general enough"), which made every connect future
/// of this module unusable in a spawned task. The coercion here proves it once, for `'a`.
fn connect_once(cfg: &mut Config, stream: BoxIo, tls: PgTls) -> ConnectFut<'_> {
    Box::pin(cfg.connect_raw_once(stream, tls))
}

/// The driver's cancel-request future, boxed for the same reason as [`connect_once`].
fn cancel_once(
    token: &CancelToken,
    stream: BoxIo,
    tls: PgTls,
) -> Pin<Box<dyn Future<Output = Result<(), tokio_postgres::Error>> + Send + '_>> {
    Box::pin(token.cancel_query_raw(stream, tls))
}

/// Where a cancel request goes: a fresh connection to the same target.
#[derive(Debug, Clone)]
enum CancelRoute {
    /// The checked address the session connected to.
    Direct(SocketAddr),
    /// A new `direct-tcpip` channel of the profile's SSH session. If the SSH session is gone,
    /// no cancel can be sent (the statement then ends `Unknown` or completes).
    Tunnel(Weak<SshSession>),
}

/// Opens PostgreSQL sessions to profile targets.
#[derive(Clone)]
pub struct PgConnector {
    resolver: Arc<dyn Resolver>,
    opts: DbOptions,
}

impl std::fmt::Debug for PgConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgConnector")
            .field("opts", &self.opts)
            .finish_non_exhaustive()
    }
}

impl Default for PgConnector {
    fn default() -> Self {
        Self::new()
    }
}

impl PgConnector {
    pub fn new() -> Self {
        Self {
            resolver: Arc::new(SystemResolver),
            opts: DbOptions::default(),
        }
    }

    /// Replace name resolution (tests). The answer is still checked with `is_forbidden_ip`.
    pub fn with_resolver(mut self, resolver: Arc<dyn Resolver>) -> Self {
        self.resolver = resolver;
        self
    }

    pub fn with_options(mut self, opts: DbOptions) -> Self {
        self.opts = opts;
        self
    }

    /// Connect to a PostgreSQL profile without an SSH hop. The caller's password buffer is
    /// wiped before any network activity, whatever the outcome.
    pub async fn connect_direct(
        &self,
        t: &PgTarget,
        password: &mut Zeroizing<String>,
    ) -> Result<PgSession, RemoteError> {
        let (t, binding) = (&t.0, t.1);
        if t.tunneled {
            wipe(password);
            return Err(RemoteError::ProfileMismatch);
        }
        let pass = take_password(password)?;
        let tls = PgTls::new(&t.tls, t.tls_server_name())?;
        let ep = &t.endpoint;
        let addrs = tokio::time::timeout(
            self.opts.resolve_timeout,
            self.resolver.resolve(ep.host(), ep.port()),
        )
        .await
        .map_err(|_| RemoteError::Resolve)?
        .map_err(|_| RemoteError::Resolve)?;
        check_resolved(&addrs)?;
        let mut cfg = build_config(t, binding, &pass, &self.opts);
        drop(pass);
        let (stream, addr) = self.dial(&addrs).await?;
        self.establish(
            t,
            &mut cfg,
            Box::new(stream),
            tls,
            CancelRoute::Direct(addr),
        )
        .await
    }

    /// Connect to a PostgreSQL profile through its SSH hop. `ssh` must be the authenticated
    /// session of the same profile (same id and digest). The connection runs over a
    /// `direct-tcpip` channel; a cancel request later opens another channel of `ssh` (held
    /// weakly: the PostgreSQL session does not keep the SSH session alive).
    pub async fn connect_tunneled(
        &self,
        t: &PgTarget,
        ssh: &Arc<SshSession>,
        password: &mut Zeroizing<String>,
    ) -> Result<PgSession, RemoteError> {
        let (t, binding) = (&t.0, t.1);
        let bound = t.tunneled
            && ssh.target().profile_id() == t.profile_id
            && ssh.target().profile_digest() == t.profile_digest;
        if !bound {
            wipe(password);
            return Err(RemoteError::ProfileMismatch);
        }
        let pass = take_password(password)?;
        let tls = PgTls::new(&t.tls, t.tls_server_name())?;
        let mut cfg = build_config(t, binding, &pass, &self.opts);
        drop(pass);
        let stream = ssh.open_tunnel().await?;
        let route = CancelRoute::Tunnel(Arc::downgrade(ssh));
        self.establish(t, &mut cfg, Box::new(stream), tls, route)
            .await
    }

    /// TCP to the checked addresses, in order. Only these addresses are ever dialled.
    async fn dial(&self, addrs: &[SocketAddr]) -> Result<(TcpStream, SocketAddr), RemoteError> {
        let mut tried: Vec<SocketAddr> = Vec::new();
        for a in addrs {
            if tried.contains(a) || tried.len() >= MAX_RESOLVED_ADDRS {
                continue;
            }
            tried.push(*a);
            if let Ok(Ok(s)) =
                tokio::time::timeout(self.opts.connect_timeout, TcpStream::connect(*a)).await
            {
                let _ = s.set_nodelay(true);
                return Ok((s, *a));
            }
        }
        Err(RemoteError::Unreachable)
    }

    /// TLS, SCRAM and startup over `stream`. The patched driver takes the password out of
    /// `cfg` on the first poll; afterwards `cfg` holds none, whatever the outcome.
    async fn open(
        &self,
        cfg: &mut Config,
        stream: BoxIo,
        tls: PgTls,
    ) -> Result<(Client, JoinHandle<()>, Arc<AtomicBool>), RemoteError> {
        let r =
            tokio::time::timeout(self.opts.connect_timeout, connect_once(cfg, stream, tls)).await;
        match r {
            Ok(Ok((client, connection))) => {
                // The connection task ends when the client is dropped or the stream closes.
                // Its error (which may carry server text) is discarded, never logged; only
                // "a message passed the size limit" is kept. The flag is set before the
                // connection is dropped, and only that drop lets waiting requests see the end.
                let oversized = Arc::new(AtomicBool::new(false));
                let flag = Arc::clone(&oversized);
                let task = tokio::spawn(async move {
                    let mut connection = std::pin::pin!(connection);
                    let r = connection.as_mut().await;
                    if r.is_err_and(|e| e.is_message_too_large()) {
                        flag.store(true, Ordering::SeqCst);
                    }
                });
                Ok((client, task, oversized))
            }
            Ok(Err(e)) => Err(connect_error(&e)),
            Err(_) => Err(RemoteError::Unreachable),
        }
    }

    async fn establish(
        &self,
        t: &DbTarget,
        cfg: &mut Config,
        stream: BoxIo,
        tls: PgTls,
        route: CancelRoute,
    ) -> Result<PgSession, RemoteError> {
        let (client, task, oversized) = self.open(cfg, stream, tls.clone()).await?;
        let session = PgSession {
            token: client.cancel_token(),
            client: Mutex::new(Some(client)),
            task: std::sync::Mutex::new(Some(task)),
            oversized,
            pinned: std::sync::OnceLock::new(),
            tls,
            route,
            profile_id: t.profile_id.clone(),
            database: t.database.clone(),
            read_only: t.read_only,
            opts: self.opts,
            busy: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            cancel: Arc::new(CancelState::new()),
        };
        if let Err(e) = session.setup().await {
            session.close().await;
            return Err(e);
        }
        tracing::debug!(profile_id = t.profile_id.as_str(), "postgres connected");
        Ok(session)
    }
}

enum StmtError {
    Driver(tokio_postgres::Error),
    /// Direct SQL with `$n` placeholders.
    Unsupported,
}

impl From<tokio_postgres::Error> for StmtError {
    fn from(e: tokio_postgres::Error) -> Self {
        StmtError::Driver(e)
    }
}

struct Exec {
    collector: Collector,
    columns: Vec<PgColumn>,
    affected: Option<u64>,
    preview: usize,
}

type Param = Box<dyn ToSql + Sync + Send>;

fn to_params(st: &DbStatement) -> Result<(Vec<Param>, Vec<Type>), RemoteError> {
    let mut params: Vec<Param> = Vec::with_capacity(st.params.len());
    let mut types = Vec::with_capacity(st.params.len());
    for p in &st.params {
        match p {
            SqlParam::Str(s) => {
                params.push(Box::new(s.clone()));
                types.push(Type::TEXT);
            }
            SqlParam::U64(n) => {
                params.push(Box::new(
                    i64::try_from(*n).map_err(|_| RemoteError::Invalid)?,
                ));
                types.push(Type::INT8);
            }
        }
    }
    Ok((params, types))
}

async fn run_statement(
    client: &Client,
    sql: &str,
    types: &[Type],
    params: &[Param],
    out: &mut Exec,
) -> Result<(), StmtError> {
    // Parse + Describe: one statement only, its parameter and result types.
    let stmt = client.prepare_typed(sql, types).await?;
    if stmt.params().len() != params.len() {
        return Err(StmtError::Unsupported);
    }
    let it = params.iter().map(|p| &**p as &(dyn ToSql + Sync));
    let rows = client.query_raw(&stmt, it).await?;
    futures_util::pin_mut!(rows);
    let cols = stmt.columns();
    if cols.is_empty() {
        while let Some(r) = rows.next().await {
            r?;
        }
        out.affected = Some(rows.rows_affected().unwrap_or(0));
        return Ok(());
    }
    out.columns = cols.iter().map(PgColumn::of).collect();
    'rows: while let Some(row) = rows.next().await {
        let row = row?;
        if !out.collector.wants_more() {
            break;
        }
        // Running budget: checked after every cell, so a row that passes the budget is left at
        // that cell and its other columns are never decoded.
        let mut cells = Vec::with_capacity(cols.len());
        let mut size = ROW_OVERHEAD;
        for (i, c) in cols.iter().enumerate() {
            let raw: Raw<'_> = row.try_get(i)?;
            let cell = map_value(c.type_(), raw.0, out.preview);
            #[cfg(test)]
            CELLS_DECODED.with(|n| n.set(n.get() + 1));
            size += cell.budget();
            if !out.collector.fits(size) {
                break 'rows;
            }
            cells.push(cell);
        }
        out.collector.push_sized(cells, size);
    }
    // Dropping the row stream early: the connection task reads and discards the rest.
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// Test hook: result cells decoded on this thread.
    pub(crate) static CELLS_DECODED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Pure outcome mapping (see module docs). Returns the status and whether the connection
/// state is lost (session must close).
fn status_of(r: Option<&Result<(), StmtError>>, why: Option<Interrupt>) -> (PgStatus, bool) {
    let Some(r) = r else {
        return (PgStatus::Unknown, true);
    };
    match r {
        Ok(()) => (PgStatus::Completed, false),
        Err(StmtError::Unsupported) => (
            PgStatus::Failed {
                sqlstate: SqlState::FEATURE_NOT_SUPPORTED,
            },
            false,
        ),
        Err(StmtError::Driver(e)) => match e.code().map(SqlState::of) {
            Some(s) if s == SqlState::QUERY_CANCELED => {
                let status = match why {
                    Some(Interrupt::Cancel) => PgStatus::Cancelled,
                    Some(Interrupt::Timeout) | None => PgStatus::TimedOut,
                };
                (status, false)
            }
            Some(s) => (PgStatus::Failed { sqlstate: s }, false),
            None => (PgStatus::Unknown, true),
        },
    }
}

/// Settings read right after setup that no statement may change (see the module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pinned {
    search_path: String,
    current_user: String,
    session_user: String,
}

/// Fail closed unless the session still has the statement timeout, (read-only profiles) is
/// read-only, and (once pinned) has the same `search_path` and roles. Returns what it read.
async fn check_session(
    client: &Client,
    read_only: bool,
    query_timeout: Duration,
    pinned: Option<&Pinned>,
    limit: Duration,
) -> Result<Pinned, RemoteError> {
    let row = tokio::time::timeout(limit, client.query_one(VERIFY_SQL, &[]))
        .await
        .map_err(|_| RemoteError::DbSessionPolicy)?
        .map_err(|_| RemoteError::DbSessionPolicy)?;
    let get = |i: usize| -> Result<String, RemoteError> {
        row.try_get::<_, String>(i)
            .map_err(|_| RemoteError::DbSessionPolicy)
    };
    let (tx_ro, default_ro, timeout) = (get(0)?, get(1)?, get(2)?);
    let now = Pinned {
        search_path: get(3)?,
        current_user: get(4)?,
        session_user: get(5)?,
    };
    if timeout != millis(query_timeout).to_string()
        || (read_only && (tx_ro != "on" || default_ro != "on"))
        || pinned.is_some_and(|p| *p != now)
    {
        return Err(RemoteError::DbSessionPolicy);
    }
    Ok(now)
}

/// Read-only profiles: the statements that open and close the read-only block around each
/// statement.
const BEGIN_READ_ONLY: &str = "BEGIN READ ONLY";
const COMMIT: &str = "COMMIT";
const ROLLBACK: &str = "ROLLBACK";

/// An authenticated PostgreSQL session of one profile.
pub struct PgSession {
    client: Mutex<Option<Client>>,
    task: std::sync::Mutex<Option<JoinHandle<()>>>,
    /// Set by the connection task when the server sent a message above the size limit.
    oversized: Arc<AtomicBool>,
    /// `search_path` and roles read after setup.
    pinned: std::sync::OnceLock<Pinned>,
    /// Process id and secret key of the backend, plus the TLS mode. No password.
    token: CancelToken,
    tls: PgTls,
    route: CancelRoute,
    profile_id: String,
    database: String,
    read_only: bool,
    opts: DbOptions,
    busy: AtomicBool,
    closed: AtomicBool,
    cancel: Arc<CancelState>,
}

impl std::fmt::Debug for PgSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgSession")
            .field("profile_id", &self.profile_id)
            .field("read_only", &self.read_only)
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

impl PgSession {
    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }
    pub fn read_only(&self) -> bool {
        self.read_only
    }
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
    /// Same handle type as the MySQL session; `cancel()` makes `execute` send a cancel request.
    pub fn cancel_handle(&self) -> DbCancel {
        DbCancel(Arc::clone(&self.cancel))
    }

    async fn setup(&self) -> Result<(), RemoteError> {
        let g = self.client.lock().await;
        let Some(client) = g.as_ref() else {
            return Err(RemoteError::Closed);
        };
        for s in session_setup_statements(self.read_only, self.opts.query_timeout) {
            match tokio::time::timeout(self.opts.connect_timeout, client.execute(s.as_str(), &[]))
                .await
            {
                Ok(Ok(_)) => {}
                Ok(Err(_)) => return Err(RemoteError::DbSessionPolicy),
                Err(_) => return Err(RemoteError::Unreachable),
            }
        }
        let now = check_session(
            client,
            self.read_only,
            self.opts.query_timeout,
            None,
            self.opts.connect_timeout,
        )
        .await?;
        // Pinned from here on: `search_path` and both roles must stay as they are now.
        self.pinned.set(now).map_err(|_| RemoteError::Internal)
    }

    /// Close the session. A new session needs the password again.
    pub async fn close(self) {
        self.closed.store(true, Ordering::Release);
        // Dropping the client makes the connection task send Terminate and finish.
        self.client.lock().await.take();
        let task = self.task.lock().ok().and_then(|mut t| t.take());
        if let Some(mut task) = task
            && tokio::time::timeout(Duration::from_secs(3), &mut task)
                .await
                .is_err()
        {
            task.abort();
        }
    }

    fn mark_closed(&self, client: &mut Option<Client>) {
        self.closed.store(true, Ordering::Release);
        client.take();
        if let Some(task) = self.task.lock().ok().and_then(|mut t| t.take()) {
            task.abort();
        }
        tracing::debug!(
            profile_id = self.profile_id.as_str(),
            "postgres session closed"
        );
    }

    /// A cancel request over a fresh, verified TLS connection to the same target. `true` if
    /// it was delivered (the server sends no answer to a cancel request).
    async fn send_cancel(&self) -> bool {
        let deliver = async {
            let stream: BoxIo = match &self.route {
                CancelRoute::Direct(a) => {
                    let s = TcpStream::connect(*a).await.ok()?;
                    let _ = s.set_nodelay(true);
                    Box::new(s)
                }
                CancelRoute::Tunnel(ssh) => Box::new(ssh.upgrade()?.open_tunnel().await.ok()?),
            };
            cancel_once(&self.token, stream, self.tls.clone())
                .await
                .ok()
        };
        matches!(
            tokio::time::timeout(self.opts.cancel_grace, deliver).await,
            Ok(Some(()))
        )
    }

    /// Limit for the session's own short statements (checks, block control).
    fn check_limit(&self) -> Duration {
        self.opts.cancel_grace.max(Duration::from_secs(5))
    }

    async fn verify(&self, client: &Client) -> Result<(), RemoteError> {
        let Some(pinned) = self.pinned.get() else {
            return Err(RemoteError::DbSessionPolicy);
        };
        check_session(
            client,
            self.read_only,
            self.opts.query_timeout,
            Some(pinned),
            self.check_limit(),
        )
        .await
        .map(|_| ())
    }

    /// `BEGIN READ ONLY`, `COMMIT` or `ROLLBACK` (extended protocol, like everything else).
    async fn block(&self, client: &Client, sql: &str) -> Result<(), RemoteError> {
        match tokio::time::timeout(self.check_limit(), client.execute(sql, &[])).await {
            Ok(Ok(_)) => Ok(()),
            _ => Err(RemoteError::DbSessionPolicy),
        }
    }

    /// Read-only profiles: end the statement's read-only block. `COMMIT` only after a statement
    /// that completed, `ROLLBACK` otherwise. A failed `COMMIT` (or any end hit by a late cancel
    /// request) is followed by one `ROLLBACK`; if that fails too the caller closes the session.
    async fn end_block(
        &self,
        client: &Client,
        completed: bool,
        cancel_sent: bool,
    ) -> Result<(), RemoteError> {
        let first = if completed { COMMIT } else { ROLLBACK };
        let r = self.block(client, first).await;
        if r.is_ok() || (first == ROLLBACK && !cancel_sent) {
            return r;
        }
        self.block(client, ROLLBACK).await
    }

    /// Run one statement under the session limits. Statement-level failures are
    /// `Ok(PgResult { status: Failed { sqlstate } })`; `Err` is for input or session problems.
    pub async fn execute(&self, req: DbRequest<'_>) -> Result<PgResult, RemoteError> {
        self.execute_with(req, self.opts.limits).await
    }

    async fn execute_with(
        &self,
        req: DbRequest<'_>,
        limits: super::ResultLimits,
    ) -> Result<PgResult, RemoteError> {
        let (sql, params, types) = match req {
            DbRequest::Plain(st) => {
                let (p, t) = to_params(st)?;
                (st.sql.as_str(), p, t)
            }
            DbRequest::Direct(sql) => {
                if sql.trim().is_empty() || sql.len() > MAX_DIRECT_SQL_BYTES || sql.contains('\0') {
                    return Err(RemoteError::Invalid);
                }
                if is_transaction_control(sql) {
                    return Err(RemoteError::DbUnsupported);
                }
                (sql, Vec::new(), Vec::new())
            }
        };
        if self.read_only && is_refused_on_read_only(sql) {
            return Err(RemoteError::DbUnsupported);
        }
        if self.is_closed() {
            return Err(RemoteError::Closed);
        }
        self.busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| RemoteError::Busy)?;
        let _busy = BusyGuard(&self.busy);
        let mut guard = self.client.lock().await;
        let Some(client) = guard.as_ref() else {
            return Err(RemoteError::Closed);
        };
        let started = Instant::now();
        let mut exec = Exec {
            collector: Collector::new(limits),
            columns: Vec::new(),
            affected: None,
            preview: limits.cell_preview_bytes,
        };
        // A cancel that came before the start: nothing is sent, not even the read-only block.
        let Some(gen_id) = self.cancel.begin() else {
            return Ok(PgResult {
                status: PgStatus::Cancelled,
                columns: exec.columns,
                truncated: exec.collector.truncated(),
                rows: exec.collector.into_rows(),
                affected_rows: None,
                elapsed: started.elapsed(),
                cancel_sent: false,
            });
        };
        // Read-only profiles: the statement runs in its own read-only block (module docs).
        // (A cancel from here on interrupts the statement below at once.)
        if self.read_only
            && let Err(e) = self.block(client, BEGIN_READ_ONLY).await
        {
            self.cancel.end();
            self.mark_closed(&mut guard);
            return Err(e);
        }
        let mut rx = self.cancel.tx.subscribe();
        let (finished, why, cancel_sent) = {
            let fut = run_statement(client, sql, &types, &params, &mut exec);
            tokio::pin!(fut);
            let deadline = tokio::time::sleep(self.opts.query_timeout);
            tokio::pin!(deadline);
            let cancelled = async {
                if rx.wait_for(|g| *g == gen_id).await.is_err() {
                    std::future::pending::<()>().await;
                }
            };
            tokio::pin!(cancelled);
            let why = tokio::select! {
                r = &mut fut => Err(r),
                () = &mut deadline => Ok(Interrupt::Timeout),
                () = &mut cancelled => Ok(Interrupt::Cancel),
            };
            match why {
                Err(r) => (Some(r), None, false),
                Ok(why) => {
                    let sent = self.send_cancel().await;
                    let r = tokio::time::timeout(self.opts.cancel_grace, &mut fut)
                        .await
                        .ok();
                    (r, Some(why), sent)
                }
            }
        };
        self.cancel.end();

        let unsupported = matches!(finished, Some(Err(StmtError::Unsupported)));
        let (status, mut broken) = status_of(finished.as_ref(), why);
        broken |= client.is_closed();
        if broken && self.oversized.load(Ordering::SeqCst) {
            // The server sent a message above the size limit; the codec ended the connection.
            self.mark_closed(&mut guard);
            return Err(RemoteError::DbSessionPolicy);
        }
        if !broken
            && self.read_only
            && let Err(e) = self
                .end_block(
                    client,
                    status == PgStatus::Completed && !unsupported,
                    cancel_sent,
                )
                .await
        {
            self.mark_closed(&mut guard);
            return Err(e);
        }
        if unsupported {
            if broken {
                self.mark_closed(&mut guard);
            }
            return Err(RemoteError::DbUnsupported);
        }
        if !broken {
            let mut checked = self.verify(client).await;
            if checked.is_err() && cancel_sent {
                // A late cancel request may have hit the check itself; ask once more.
                checked = self.verify(client).await;
            }
            if let Err(e) = checked {
                let _ =
                    tokio::time::timeout(self.opts.cancel_grace, client.execute("ROLLBACK", &[]))
                        .await;
                self.mark_closed(&mut guard);
                return Err(e);
            }
        } else {
            self.mark_closed(&mut guard);
        }
        Ok(PgResult {
            status,
            columns: exec.columns,
            truncated: exec.collector.truncated(),
            rows: exec.collector.into_rows(),
            affected_rows: exec.affected.filter(|_| status == PgStatus::Completed),
            elapsed: started.elapsed(),
            cancel_sent,
        })
    }

    /// Table names of the current schema, for plain-query metadata
    /// (`bridge_rooms::query::db_statement_for` refuses names not in this list).
    pub async fn list_tables(&self) -> Result<Vec<String>, RemoteError> {
        let st = db_statement_for(
            DbDialect::Postgres,
            &DbQuery::ListTables,
            &self.database,
            &[],
        )?;
        let limits = super::ResultLimits {
            max_rows: MAX_TABLES,
            max_bytes: 2 * 1024 * 1024,
            cell_preview_bytes: 256,
        };
        let r = self.execute_with(DbRequest::Plain(&st), limits).await?;
        match r.status {
            PgStatus::Completed => {}
            PgStatus::Failed { sqlstate } => return Err(RemoteError::DbSqlState(sqlstate)),
            _ => return Err(RemoteError::Unreachable),
        }
        Ok(r.rows
            .into_iter()
            .filter_map(|row| match row.into_iter().next() {
                Some(PgCell::Str {
                    v, trunc: false, ..
                }) => Some(v),
                _ => None,
            })
            .collect())
    }
}
