//! MySQL / MariaDB client for DB rooms (design §3.4, request §2, §5, §7; slice S4).
//!
//! mysql_async 0.37.1, **vendored and patched** (`third_party/mysql_async`, see its
//! `AGETTALK_PATCHES.md`; `default-features = false`, `minimal-rust`, `rustls-tls`, `ring`), one
//! [`mysql_async::Conn`] per role and **no pool**: no automatic reconnect, no re-authentication.
//!
//! Flow: [`DbTarget::from_registry`] (PC-registered DB profile with TLS trust) →
//! [`DbConnector::connect_direct`] (resolved addresses re-checked with `is_forbidden_ip`, then
//! only those addresses are dialled) or [`DbConnector::connect_tunneled`] (an authenticated
//! [`crate::ssh::SshSession`] of the same profile; each connection runs directly over its own
//! [`crate::tunnel::TunnelStream`] via the patched `Conn::new_on_stream`: no local listener,
//! no loopback port) → [`DbSession`]: a work connection plus a control connection opened at
//! the same time (used only for `KILL QUERY`).
//!
//! # TLS
//!
//! Required on both connections; see [`tls`]. Credentials are sent only after the server
//! certificate chained to the profile's single anchor and carried the expected name. Over a
//! tunnel, rustls runs on top of the SSH channel with the same checks.
//!
//! # The password (patched driver)
//!
//! The caller's buffer is wiped before the first network byte; our copy is `Zeroizing` and is
//! moved into the driver's `Opts` (patched: stored as `Zeroizing`, redacted in `Debug`). Each
//! `Conn` takes the password out of its `Opts` before connecting, uses it for the handshake
//! response, an auth switch or `caching_sha2_password` full authentication, and drops
//! (zeroizes) it as soon as authentication ends, success or failure. `Conn::opts().pass()` is
//! then `None`; `change_user` without a fresh password is refused by the driver, and the
//! session never reconnects. The authentication packets go through zeroized buffers and the
//! framed write buffer is zeroed after authentication. Not covered: rustls internal buffers,
//! stack temporaries inside mysql_common's scramble functions, allocator copies, swap and
//! crash dumps.
//!
//! # MySQL and MariaDB
//!
//! The profile's dialect (`ConnectionProfile::db_dialect()`) must be `MySql` or `MariaDb`:
//! [`DbTarget::from_registry`] and the connect functions refuse any other
//! ([`RemoteError::ProfileMismatch`]), as the Postgres path refuses all but `Postgres`. The
//! session flavor is read from the server greeting ([`DbFlavor`]). A spoofed greeting (it is
//! sent before TLS) only selects the other variable names, which the real server then refuses,
//! so the session fails closed. If the profile says one of MySQL/MariaDB and the greeting says
//! the other, the session still runs, and the SQL classifier stays strict: `text_protocol_allowed`
//! uses `classify_sql`, which accepts a text only if both the MySQL and the MariaDB rules do,
//! so the MariaDB rules (never looser) always apply. Nothing is loosened by either side.
//!
//! The connection id used by `KILL QUERY` is not the greeting's (it arrives before TLS and
//! could be altered to aim the KILL at another session): after TLS and authentication the work
//! connection asks `SELECT CONNECTION_ID()`. A different answer closes the session
//! (`db.session_policy`). MariaDB uses `max_statement_time`
//! (seconds, all statements) instead of `max_execution_time`, `@@session.tx_read_only`
//! instead of `@@session.transaction_read_only` (the latter only exists from 11.1), and
//! reports a statement timeout as 1969. Supported authentication: `mysql_native_password` and
//! `caching_sha2_password`. `client_ed25519`, `parsec`, `sha256_password`, `mysql_clear_password`
//! and unknown plugins are refused before anything is sent ([`RemoteError::DbAuthUnsupported`]).
//!
//! # Statements
//!
//! mysql_async always advertises `CLIENT_MULTI_STATEMENTS` (not configurable), so the adapter
//! never relies on it being off. Every statement goes through `COM_STMT_PREPARE`, which the
//! server accepts for **one statement only**; plain queries bind their values as parameters.
//! Only if the server says the statement cannot be prepared (error 1295) **and** the
//! allow-list classifier rates the text `AutoReadOnly` (which proves a single statement) does it
//! fall back to the text protocol (`SHOW ...`, `DESCRIBE`). Anything else is
//! `RemoteError::DbUnsupported`: transaction control (`BEGIN`, `START TRANSACTION`, `XA`) and
//! `LOCK TABLES` cannot be prepared, so explicit transactions are refused (design §3.4).
//!
//! Session setup ([`session_setup_statements`]): autocommit on, the statement time limit, and for
//! read-only profiles `SET SESSION TRANSACTION READ ONLY` (applies to every autocommit
//! statement of the session; `START TRANSACTION READ ONLY` is not used because explicit
//! transactions are refused). After connecting and after **every** statement the adapter reads
//! `@@session.autocommit` and the read-only flag; if a statement turned
//! autocommit off or (read-only profile) read-only off, the session is closed
//! (`db.session_policy`).
//!
//! Timeout (30 s default) and `command.cancel`: `KILL QUERY <id>` on the control connection,
//! then up to [`DbOptions::cancel_grace`] for the work connection to answer. 1317 and 3024/1969 →
//! `Cancelled`/`TimedOut`; finished first → `Completed`; no answer → `Unknown` and the session
//! is closed. Rows: see [`result`] (budget checked cell by cell). Values: see [`value`].
//! Sizes: the driver buffers one whole packet (a row) and refuses packets above 16 MiB
//! (`max_allowed_packet`); result set metadata is bounded in the patched driver (P7). Either
//! failure ends the statement `Unknown` and closes the session.
//!
//! # Logging
//!
//! mysql_async is built without its `tracing` feature and has no `log` dependency. This module
//! logs only static events with the profile id. Errors keep the MySQL error **code** only,
//! never the server message, the SQL text or values.

pub mod oracle;
pub mod pg;
mod result;
mod tls;
mod value;

#[cfg(test)]
mod tests;

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bridge_rooms::classify_sql::classify_sql;
use bridge_rooms::profile::{DbDialect, DbTlsTrust, ProfileRegistry};
use bridge_rooms::query::{DbQuery, DbStatement, SqlParam, db_statement};
use bridge_rooms::room::{Endpoint, RoomTarget};
use bridge_rooms::route::Classification;
use mysql_async::prelude::{Protocol, Queryable};
use mysql_async::{Conn, DriverError, Opts, OptsBuilder, Params, QueryResult, Row, Value};
use tokio::sync::{Mutex, watch};
use zeroize::Zeroizing;

use crate::error::RemoteError;
use crate::secret::{check_secret, wipe};
use crate::ssh::SshSession;
use crate::target::{Resolver, SystemResolver, check_resolved};
use crate::tunnel::TunnelStream;

pub use result::{DbResult, DbStatus, ResultLimits, Truncation};
pub use tls::check_trust_anchor;
pub use value::{Cell, ColumnMeta};

use result::Collector;
use value::{ColInfo, map_value};

/// Longest direct (`@c`) SQL text accepted (the `input.submit` text limit).
pub const MAX_DIRECT_SQL_BYTES: usize = 16 * 1024;
/// Most table names read for plain-query metadata.
pub const MAX_TABLES: usize = 4096;
/// Client-side packet limit: the driver buffers one whole packet (a row is one packet) before
/// anything is mapped, and refuses a larger one (`PacketTooLarge`, the session closes). Same
/// bound as the PostgreSQL message limit. (Upstream default here was the 64 MiB server
/// default.) A packet is at most 16 MiB - 1 bytes on the wire, so this also refuses rows that
/// would need a second packet.
const MAX_ALLOWED_PACKET: usize = 16 * 1024 * 1024;

const ER_UNSUPPORTED_PS: u16 = 1295;
const ER_QUERY_INTERRUPTED: u16 = 1317;
const ER_QUERY_TIMEOUT: u16 = 3024;
/// MariaDB: `max_statement_time` exceeded.
const ER_STATEMENT_TIMEOUT: u16 = 1969;
/// Access denied, account locked, password expired, no matching plugin user.
const AUTH_ERRORS: [u16; 4] = [1045, 1698, 1862, 3118];

/// Server family, from the greeting's version string (`...-MariaDB`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DbFlavor {
    MySql,
    MariaDb,
}

impl DbFlavor {
    fn of(conn: &Conn) -> Self {
        if conn.is_mariadb() {
            DbFlavor::MariaDb
        } else {
            DbFlavor::MySql
        }
    }

    /// Reads autocommit and the session's read-only flag.
    pub fn verify_sql(self) -> &'static str {
        match self {
            DbFlavor::MySql => "SELECT @@session.autocommit, @@session.transaction_read_only",
            // `transaction_read_only` exists only from MariaDB 11.1; `tx_read_only` in all.
            DbFlavor::MariaDb => "SELECT @@session.autocommit, @@session.tx_read_only",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DbOptions {
    pub resolve_timeout: Duration,
    /// TCP + TLS + authentication of one connection.
    pub connect_timeout: Duration,
    /// Per statement, client side; also sent to the server as `max_execution_time` (MySQL,
    /// SELECT only) or `max_statement_time` (MariaDB, every statement).
    pub query_timeout: Duration,
    /// After `KILL QUERY`, how long the work connection may take to answer.
    pub cancel_grace: Duration,
    pub limits: ResultLimits,
}

impl Default for DbOptions {
    fn default() -> Self {
        Self {
            resolve_timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(20),
            query_timeout: Duration::from_secs(30),
            cancel_grace: Duration::from_secs(5),
            limits: ResultLimits::default(),
        }
    }
}

/// A DB endpoint taken from an enabled, PC-registered profile.
#[derive(Clone, PartialEq, Eq)]
pub struct DbTarget {
    profile_id: String,
    profile_digest: [u8; 32],
    dialect: DbDialect,
    endpoint: Endpoint,
    database: String,
    read_only: bool,
    tunneled: bool,
    tls: DbTlsTrust,
}

impl std::fmt::Debug for DbTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbTarget")
            .field("profile_id", &self.profile_id)
            .field("endpoint", &self.endpoint)
            .field("database", &self.database)
            .field("read_only", &self.read_only)
            .field("tunneled", &self.tunneled)
            .field("tls_server_name", &self.tls_server_name())
            .finish_non_exhaustive()
    }
}

impl DbTarget {
    /// The DB target of an enabled DB profile. A profile without TLS trust is refused
    /// (`db.tls_required`): there is no plaintext mode.
    ///
    /// Only `MySql` and `MariaDb` profiles: any other dialect (Postgres, Oracle) is
    /// [`RemoteError::ProfileMismatch`].
    pub fn from_registry(reg: &ProfileRegistry, profile_id: &str) -> Result<Self, RemoteError> {
        Self::from_registry_for(reg, profile_id, &[DbDialect::MySql, DbDialect::MariaDb])
    }

    /// As [`DbTarget::from_registry`] for the dialects the caller's protocol speaks (the
    /// Postgres adapter passes `[Postgres]`). The profile's dialect must be one of `allowed`.
    pub(crate) fn from_registry_for(
        reg: &ProfileRegistry,
        profile_id: &str,
        allowed: &[DbDialect],
    ) -> Result<Self, RemoteError> {
        let p = reg.active(profile_id)?;
        let RoomTarget::Db {
            endpoint,
            database,
            tunnel,
        } = p.target()
        else {
            return Err(RemoteError::ProfileMismatch);
        };
        let dialect = match p.db_dialect() {
            Some(d) if allowed.contains(&d) => d,
            _ => return Err(RemoteError::ProfileMismatch),
        };
        let tls = p.db_tls().cloned().ok_or(RemoteError::DbTlsRequired)?;
        check_trust_anchor(&tls.anchor_der)?;
        Ok(Self {
            profile_id: p.id().to_owned(),
            profile_digest: p.digest(),
            dialect,
            endpoint: endpoint.clone(),
            database: database.clone(),
            read_only: p.read_only(),
            tunneled: tunnel.is_some(),
            tls,
        })
    }

    /// The MySQL connect path takes only MySQL-family profiles.
    fn speaks_mysql(&self) -> bool {
        matches!(self.dialect, DbDialect::MySql | DbDialect::MariaDb)
    }

    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }
    pub fn profile_digest(&self) -> [u8; 32] {
        self.profile_digest
    }
    pub fn read_only(&self) -> bool {
        self.read_only
    }
    pub fn is_tunneled(&self) -> bool {
        self.tunneled
    }
    /// The name the DB certificate must carry.
    pub fn tls_server_name(&self) -> &str {
        self.tls
            .server_name
            .as_deref()
            .unwrap_or(self.endpoint.host())
    }
}

/// Statements run right after connecting, in this order, on both connections.
pub fn session_setup_statements(
    flavor: DbFlavor,
    read_only: bool,
    query_timeout: Duration,
) -> Vec<String> {
    let ms = u32::try_from(query_timeout.as_millis()).unwrap_or(u32::MAX);
    let limit = match flavor {
        DbFlavor::MySql => format!("SET SESSION max_execution_time = {ms}"),
        // Seconds, fractional allowed.
        DbFlavor::MariaDb => format!(
            "SET SESSION max_statement_time = {}.{:03}",
            ms / 1000,
            ms % 1000
        ),
    };
    let mut v = vec!["SET SESSION autocommit = 1".to_owned(), limit];
    if read_only {
        v.push("SET SESSION TRANSACTION READ ONLY".to_owned());
    }
    v
}

/// Where the driver's bytes go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Via {
    /// The driver dials the profile's host, only at these already-checked addresses.
    Direct(Vec<IpAddr>),
    /// A caller-supplied SSH tunnel stream (`Conn::new_on_stream`). The options carry an empty
    /// address list, so they cannot be used to dial anything.
    Tunnel,
}

/// Driver options for one connection. The only place `Opts` are built.
pub(crate) fn build_opts(t: &DbTarget, via: &Via, password: &str) -> Result<Opts, RemoteError> {
    let ssl = tls::ssl_opts(&t.tls, t.tls_server_name())?;
    let ips = match via {
        Via::Direct(ips) => ips.clone(),
        Via::Tunnel => Vec::new(),
    };
    Ok(OptsBuilder::default()
        .ip_or_hostname(t.endpoint.host())
        .tcp_port(t.endpoint.port())
        .resolved_ips(Some(ips))
        .user(Some(t.endpoint.user()))
        .pass(Some(password))
        .db_name(Some(t.database.as_str()))
        .ssl_opts(Some(ssl))
        // No socket/named-pipe reconnect: it would re-authenticate and skip TLS.
        .prefer_socket(false)
        // Statements are prepared and closed one by one (no cache of user SQL).
        .stmt_cache_size(0)
        .enable_cleartext_plugin(false)
        .client_found_rows(false)
        // Both set, so connecting runs no settings query of its own.
        .max_allowed_packet(Some(MAX_ALLOWED_PACKET))
        .wait_timeout(Some(28_800))
        .into())
}

/// Only allow-listed single reads may use the text protocol (see module docs).
pub(crate) fn text_protocol_allowed(sql: &str) -> bool {
    classify_sql(sql) == Classification::AutoReadOnly
}

/// What to run.
#[derive(Debug, Clone, Copy)]
pub enum DbRequest<'a> {
    /// A plain query built by `bridge_rooms::query::db_statement` (fixed SQL, bound values).
    Plain(&'a DbStatement),
    /// `@c` SQL that the caller has classified `AutoReadOnly` or had approved. Run unmodified.
    Direct(&'a str),
}

fn take_password(p: &mut Zeroizing<String>) -> Result<Zeroizing<String>, RemoteError> {
    let checked = check_secret(p);
    let copy = Zeroizing::new(p.as_str().to_owned());
    wipe(p);
    checked.map(|()| copy)
}

fn connect_error(e: &mysql_async::Error) -> RemoteError {
    if tls::is_tls_failure(e) {
        return RemoteError::DbTlsUntrusted;
    }
    match e {
        mysql_async::Error::Driver(
            DriverError::NoClientSslFlagFromServer | DriverError::TlsRequired,
        ) => RemoteError::DbTlsRequired,
        mysql_async::Error::Driver(
            DriverError::AuthPluginUnsupported { .. }
            | DriverError::UnknownAuthPlugin { .. }
            | DriverError::CleartextPluginDisabled
            | DriverError::MysqlOldPasswordDisabled,
        ) => RemoteError::DbAuthUnsupported,
        mysql_async::Error::Server(s) if AUTH_ERRORS.contains(&s.code) => RemoteError::AuthFailed,
        mysql_async::Error::Server(s) => RemoteError::DbServer(s.code),
        _ => RemoteError::Unreachable,
    }
}

async fn quiet_close(conn: Conn) {
    let _ = tokio::time::timeout(Duration::from_secs(3), conn.disconnect()).await;
}

fn as_i64(v: Option<&Value>) -> Option<i64> {
    match v? {
        Value::Int(i) => Some(*i),
        Value::UInt(u) => i64::try_from(*u).ok(),
        Value::Bytes(b) => std::str::from_utf8(b).ok()?.parse().ok(),
        _ => None,
    }
}

/// Fail closed unless autocommit is on and (read-only profiles) the session is read-only.
async fn check_session(
    conn: &mut Conn,
    flavor: DbFlavor,
    read_only: bool,
) -> Result<(), RemoteError> {
    let row: Option<Row> = conn
        .query_first(flavor.verify_sql())
        .await
        .map_err(|_| RemoteError::DbSessionPolicy)?;
    let row = row.ok_or(RemoteError::DbSessionPolicy)?;
    let autocommit = as_i64(row.as_ref(0));
    let ro = as_i64(row.as_ref(1));
    if autocommit != Some(1) || (read_only && ro != Some(1)) {
        return Err(RemoteError::DbSessionPolicy);
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// Test hook: connections for which the driver opened its own TCP socket on this thread.
    pub(crate) static DRIVER_TCP_DIALS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Test hook: result cells mapped on this thread.
    pub(crate) static CELLS_MAPPED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Opens DB connections to profile targets.
#[derive(Clone)]
pub struct DbConnector {
    resolver: Arc<dyn Resolver>,
    opts: DbOptions,
}

impl std::fmt::Debug for DbConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbConnector")
            .field("opts", &self.opts)
            .finish_non_exhaustive()
    }
}

impl Default for DbConnector {
    fn default() -> Self {
        Self::new()
    }
}

impl DbConnector {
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

    /// Connect to a DB profile without an SSH hop. The caller's password buffer is wiped
    /// before any network activity, whatever the outcome.
    pub async fn connect_direct(
        &self,
        t: &DbTarget,
        password: &mut Zeroizing<String>,
    ) -> Result<DbSession, RemoteError> {
        if t.tunneled || !t.speaks_mysql() {
            wipe(password);
            return Err(RemoteError::ProfileMismatch);
        }
        let pass = take_password(password)?;
        let ep = &t.endpoint;
        let addrs = tokio::time::timeout(
            self.opts.resolve_timeout,
            self.resolver.resolve(ep.host(), ep.port()),
        )
        .await
        .map_err(|_| RemoteError::Resolve)?
        .map_err(|_| RemoteError::Resolve)?;
        check_resolved(&addrs)?;
        let mut ips: Vec<IpAddr> = Vec::new();
        for a in &addrs {
            if !ips.contains(&a.ip()) {
                ips.push(a.ip());
            }
        }
        let work = build_opts(t, &Via::Direct(ips.clone()), &pass)?;
        let ctl = build_opts(t, &Via::Direct(ips), &pass)?;
        drop(pass);
        self.establish(t, (work, None), (ctl, None)).await
    }

    /// Connect to a DB profile through its SSH hop. `ssh` must be the authenticated session of
    /// the same profile (same id and digest). Each connection runs over its own
    /// `direct-tcpip` channel, handed to the driver as its stream: nothing listens locally.
    pub async fn connect_tunneled(
        &self,
        t: &DbTarget,
        ssh: &SshSession,
        password: &mut Zeroizing<String>,
    ) -> Result<DbSession, RemoteError> {
        let bound = t.tunneled
            && t.speaks_mysql()
            && ssh.target().profile_id() == t.profile_id
            && ssh.target().profile_digest() == t.profile_digest;
        if !bound {
            wipe(password);
            return Err(RemoteError::ProfileMismatch);
        }
        let pass = take_password(password)?;
        let work_ch = ssh.open_tunnel().await?;
        let ctl_ch = ssh.open_tunnel().await?;
        let work = build_opts(t, &Via::Tunnel, &pass)?;
        let ctl = build_opts(t, &Via::Tunnel, &pass)?;
        drop(pass);
        self.establish(t, (work, Some(work_ch)), (ctl, Some(ctl_ch)))
            .await
    }

    /// One connection: over `stream` if given, else the driver dials the checked addresses in
    /// `opts`. The driver drops the password from `opts` once authentication ends.
    async fn open(&self, opts: Opts, stream: Option<TunnelStream>) -> Result<Conn, RemoteError> {
        let connect = match stream {
            Some(s) => Conn::new_on_stream(opts, s),
            None => {
                #[cfg(test)]
                DRIVER_TCP_DIALS.with(|n| n.set(n.get() + 1));
                Conn::new(opts)
            }
        };
        match tokio::time::timeout(self.opts.connect_timeout, connect).await {
            Ok(Ok(c)) => Ok(c),
            Ok(Err(e)) => Err(connect_error(&e)),
            Err(_) => Err(RemoteError::Unreachable),
        }
    }

    async fn setup(
        &self,
        conn: &mut Conn,
        flavor: DbFlavor,
        read_only: bool,
    ) -> Result<(), RemoteError> {
        for s in session_setup_statements(flavor, read_only, self.opts.query_timeout) {
            match tokio::time::timeout(self.opts.connect_timeout, conn.query_drop(s)).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Err(RemoteError::DbSessionPolicy),
                Err(_) => return Err(RemoteError::Unreachable),
            }
        }
        Ok(())
    }

    /// `SELECT CONNECTION_ID()` on the work connection (after TLS and authentication). Must
    /// equal the greeting's id, else `DbSessionPolicy` (the caller closes the session).
    async fn verified_conn_id(&self, work: &mut Conn) -> Result<u32, RemoteError> {
        let row = tokio::time::timeout(
            self.opts.connect_timeout,
            work.query_first::<Row, _>("SELECT CONNECTION_ID()"),
        )
        .await
        .map_err(|_| RemoteError::Unreachable)?
        .map_err(|_| RemoteError::DbSessionPolicy)?
        .ok_or(RemoteError::DbSessionPolicy)?;
        let id = as_i64(row.as_ref(0)).and_then(|n| u32::try_from(n).ok());
        match id {
            Some(id) if id == work.id() => Ok(id),
            _ => Err(RemoteError::DbSessionPolicy),
        }
    }

    async fn establish(
        &self,
        t: &DbTarget,
        work: (Opts, Option<TunnelStream>),
        ctl: (Opts, Option<TunnelStream>),
    ) -> Result<DbSession, RemoteError> {
        let (ctl_opts, ctl_stream) = ctl;
        let mut work = self.open(work.0, work.1).await?;
        let mut control = match self.open(ctl_opts, ctl_stream).await {
            Ok(c) => c,
            Err(e) => {
                quiet_close(work).await;
                return Err(e);
            }
        };
        let flavor = DbFlavor::of(&work);
        // Both connections must reach the same kind of server.
        let mut ready = if DbFlavor::of(&control) == flavor {
            self.setup(&mut work, flavor, t.read_only).await
        } else {
            Err(RemoteError::DbSessionPolicy)
        };
        if ready.is_ok() {
            ready = self.setup(&mut control, flavor, t.read_only).await;
        }
        if ready.is_ok() {
            ready = check_session(&mut work, flavor, t.read_only).await;
        }
        // The id for `KILL QUERY`: asked of the server over the authenticated TLS session. The
        // greeting's id travels before TLS and could have been changed on the way.
        let mut conn_id = 0;
        if ready.is_ok() {
            match self.verified_conn_id(&mut work).await {
                Ok(id) => conn_id = id,
                Err(e) => ready = Err(e),
            }
        }
        if let Err(e) = ready {
            quiet_close(work).await;
            quiet_close(control).await;
            return Err(e);
        }
        tracing::debug!(profile_id = t.profile_id.as_str(), "db connected");
        Ok(DbSession {
            work: Mutex::new(Some(work)),
            control: Mutex::new(Some(control)),
            conn_id,
            profile_id: t.profile_id.clone(),
            database: t.database.clone(),
            read_only: t.read_only,
            flavor,
            opts: self.opts,
            busy: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            cancel: Arc::new(CancelState::new()),
        })
    }
}

pub(crate) struct CancelState {
    /// The generation of the running statement (0 when idle), and whether a cancel arrived
    /// while none was running. One mutex, so a cancel and a statement's start can't miss each
    /// other: the cancel either sees the statement running, or leaves the flag that the start
    /// takes.
    gate: std::sync::Mutex<(u64, bool)>,
    next: AtomicU64,
    /// Last generation a cancel was requested for.
    tx: watch::Sender<u64>,
}

impl CancelState {
    pub(crate) fn new() -> Self {
        let (tx, _) = watch::channel(0u64);
        Self {
            gate: std::sync::Mutex::new((0, false)),
            next: AtomicU64::new(0),
            tx,
        }
    }

    fn gate(&self) -> std::sync::MutexGuard<'_, (u64, bool)> {
        self.gate.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// A statement starts: its generation, or `None` if a cancel was asked for before it
    /// started (it must not run; the request is used up).
    pub(crate) fn begin(&self) -> Option<u64> {
        let mut g = self.gate();
        if std::mem::take(&mut g.1) {
            return None;
        }
        let id = self.next.fetch_add(1, Ordering::AcqRel) + 1;
        g.0 = id;
        Some(id)
    }

    /// The statement has ended (or was never sent).
    pub(crate) fn end(&self) {
        self.gate().0 = 0;
    }
}

/// Cancels the statement running on a session (`command.cancel`). Cloneable, usable from
/// another task while `execute` is in progress.
#[derive(Clone)]
pub struct DbCancel(Arc<CancelState>);

impl std::fmt::Debug for DbCancel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DbCancel")
    }
}

impl DbCancel {
    /// Ask the running statement to stop. The outcome (`Cancelled`, `Completed` if it finished
    /// first, or `Unknown`) is reported by `execute`.
    ///
    /// **Sticky:** if no statement is running yet, the request is kept, and the next statement
    /// of this session ends `Cancelled` at its start without being sent. Returns whether a
    /// statement was running. Call [`DbCancel::disarm`] when the command it was meant for is over.
    pub fn cancel(&self) -> bool {
        let mut g = self.0.gate();
        if g.0 == 0 {
            g.1 = true;
            return false;
        }
        self.0.tx.send_replace(g.0);
        true
    }

    /// Drop a kept request (the command it was for has ended), so that it can't cancel the
    /// session's next statement.
    pub fn disarm(&self) {
        self.0.gate().1 = false;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Interrupt {
    Cancel,
    Timeout,
}

enum StmtError {
    Driver(mysql_async::Error),
    /// Not preparable and not an allow-listed read, or `?` placeholders in direct SQL.
    Unsupported,
}

impl From<mysql_async::Error> for StmtError {
    fn from(e: mysql_async::Error) -> Self {
        StmtError::Driver(e)
    }
}

struct Exec {
    collector: Collector,
    columns: Vec<ColumnMeta>,
    affected: Option<u64>,
    warnings: u16,
    preview: usize,
}

async fn consume<P: Protocol>(
    mut qr: QueryResult<'_, 'static, P>,
    out: &mut Exec,
) -> Result<(), mysql_async::Error> {
    match qr.columns() {
        Some(cols) if !cols.is_empty() => {
            out.columns = cols.iter().map(ColumnMeta::of).collect();
            let infos: Vec<ColInfo> = cols.iter().map(ColInfo::of).collect();
            'rows: while let Some(row) = qr.next().await? {
                if !out.collector.wants_more() {
                    break;
                }
                // Running budget: checked after every cell; the rest of a row that passes it
                // is never mapped.
                let mut cells = Vec::with_capacity(infos.len());
                let mut size = result::ROW_OVERHEAD;
                for (v, c) in row.unwrap_raw().into_iter().zip(infos.iter()) {
                    let cell = map_value(*c, v, out.preview);
                    #[cfg(test)]
                    CELLS_MAPPED.with(|n| n.set(n.get() + 1));
                    size += cell.budget();
                    if !out.collector.fits(size) {
                        break 'rows;
                    }
                    cells.push(cell);
                }
                out.collector.push_sized(cells, size);
            }
        }
        _ => out.affected = Some(qr.affected_rows()),
    }
    out.warnings = qr.warnings();
    // Remaining rows and result sets are read and discarded.
    qr.drop_result().await
}

async fn run_statement(
    conn: &mut Conn,
    sql: &str,
    params: Params,
    expected_params: usize,
    text_ok: bool,
    out: &mut Exec,
) -> Result<(), StmtError> {
    let stmt = match conn.prep(sql).await {
        Ok(s) => s,
        Err(mysql_async::Error::Server(e)) if e.code == ER_UNSUPPORTED_PS => {
            if !text_ok {
                return Err(StmtError::Unsupported);
            }
            let qr = conn.query_iter(sql).await?;
            return Ok(consume(qr, out).await?);
        }
        Err(e) => return Err(e.into()),
    };
    if usize::from(stmt.num_params()) != expected_params {
        let _ = conn.close(stmt).await;
        return Err(StmtError::Unsupported);
    }
    let r = match conn.exec_iter(&stmt, params).await {
        Ok(qr) => consume(qr, out).await,
        Err(e) => Err(e),
    };
    if matches!(r, Ok(()) | Err(mysql_async::Error::Server(_))) {
        let _ = conn.close(stmt).await;
    }
    Ok(r?)
}

/// Pure outcome mapping (see module docs). Returns the status and whether the connection
/// state is lost (session must close).
fn status_of(r: Option<&Result<(), StmtError>>, why: Option<Interrupt>) -> (DbStatus, bool) {
    let Some(r) = r else {
        return (DbStatus::Unknown, true);
    };
    match r {
        Ok(()) => (DbStatus::Completed, false),
        Err(StmtError::Unsupported) => (DbStatus::Failed { code: 0 }, false),
        Err(StmtError::Driver(mysql_async::Error::Server(e))) => {
            let timeout = e.code == ER_QUERY_TIMEOUT || e.code == ER_STATEMENT_TIMEOUT;
            let interrupted = e.code == ER_QUERY_INTERRUPTED || timeout;
            let status = match (interrupted, why) {
                (true, Some(Interrupt::Cancel)) => DbStatus::Cancelled,
                (true, Some(Interrupt::Timeout)) => DbStatus::TimedOut,
                (true, None) if timeout => DbStatus::TimedOut,
                _ => DbStatus::Failed { code: e.code },
            };
            (status, false)
        }
        Err(StmtError::Driver(_)) => (DbStatus::Unknown, true),
    }
}

fn to_params(st: &DbStatement) -> Params {
    if st.params.is_empty() {
        return Params::Empty;
    }
    Params::Positional(
        st.params
            .iter()
            .map(|p| match p {
                SqlParam::Str(s) => Value::Bytes(s.as_bytes().to_vec()),
                SqlParam::U64(n) => Value::UInt(*n),
            })
            .collect(),
    )
}

struct BusyGuard<'a>(&'a AtomicBool);

impl Drop for BusyGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// An authenticated DB session of one profile: a work connection and a control connection.
pub struct DbSession {
    work: Mutex<Option<Conn>>,
    control: Mutex<Option<Conn>>,
    conn_id: u32,
    profile_id: String,
    database: String,
    read_only: bool,
    opts: DbOptions,
    busy: AtomicBool,
    closed: AtomicBool,
    cancel: Arc<CancelState>,
    flavor: DbFlavor,
}

impl std::fmt::Debug for DbSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbSession")
            .field("profile_id", &self.profile_id)
            .field("connection_id", &self.conn_id)
            .field("flavor", &self.flavor)
            .field("read_only", &self.read_only)
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

impl DbSession {
    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }
    pub fn read_only(&self) -> bool {
        self.read_only
    }
    /// MySQL or MariaDB, from the server greeting (for dialect-specific SQL rules).
    pub fn flavor(&self) -> DbFlavor {
        self.flavor
    }
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
    pub fn cancel_handle(&self) -> DbCancel {
        DbCancel(Arc::clone(&self.cancel))
    }

    /// Close both connections. A new session needs the password again.
    pub async fn close(self) {
        self.closed.store(true, Ordering::Release);
        if let Some(c) = self.work.lock().await.take() {
            quiet_close(c).await;
        }
        if let Some(c) = self.control.lock().await.take() {
            quiet_close(c).await;
        }
    }

    async fn mark_closed(&self, work: &mut Option<Conn>) {
        self.closed.store(true, Ordering::Release);
        work.take();
        self.control.lock().await.take();
        tracing::debug!(profile_id = self.profile_id.as_str(), "db session closed");
    }

    async fn kill_query(&self) -> bool {
        let mut g = self.control.lock().await;
        let Some(c) = g.as_mut() else {
            return false;
        };
        let kill = format!("KILL QUERY {}", self.conn_id);
        match tokio::time::timeout(self.opts.cancel_grace, c.query_drop(kill)).await {
            Ok(Ok(())) => true,
            Ok(Err(mysql_async::Error::Server(_))) => false,
            _ => {
                // Control connection state unknown: no further cancels on it.
                g.take();
                false
            }
        }
    }

    /// Run one statement under the session limits. Statement-level failures are
    /// `Ok(DbResult { status: Failed { code } })`; `Err` is for input or session problems.
    pub async fn execute(&self, req: DbRequest<'_>) -> Result<DbResult, RemoteError> {
        self.execute_with(req, self.opts.limits).await
    }

    async fn execute_with(
        &self,
        req: DbRequest<'_>,
        limits: ResultLimits,
    ) -> Result<DbResult, RemoteError> {
        let (sql, params, expected, text_ok) = match req {
            DbRequest::Plain(st) => (st.sql.as_str(), to_params(st), st.params.len(), false),
            DbRequest::Direct(sql) => {
                if sql.trim().is_empty() || sql.len() > MAX_DIRECT_SQL_BYTES || sql.contains('\0') {
                    return Err(RemoteError::Invalid);
                }
                (sql, Params::Empty, 0, text_protocol_allowed(sql))
            }
        };
        if self.is_closed() {
            return Err(RemoteError::Closed);
        }
        self.busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| RemoteError::Busy)?;
        let _busy = BusyGuard(&self.busy);
        let mut guard = self.work.lock().await;
        let Some(conn) = guard.as_mut() else {
            return Err(RemoteError::Closed);
        };

        let started = Instant::now();
        let mut exec = Exec {
            collector: Collector::new(limits),
            columns: Vec::new(),
            affected: None,
            warnings: 0,
            preview: limits.cell_preview_bytes,
        };
        // A cancel that came before the start: nothing is sent.
        let Some(gen_id) = self.cancel.begin() else {
            return Ok(DbResult {
                status: DbStatus::Cancelled,
                columns: exec.columns,
                truncated: exec.collector.truncated(),
                rows: exec.collector.into_rows(),
                affected_rows: None,
                warnings: 0,
                elapsed: started.elapsed(),
                kill_sent: false,
            });
        };
        let mut rx = self.cancel.tx.subscribe();
        let (finished, why, kill_sent) = {
            let fut = run_statement(conn, sql, params, expected, text_ok, &mut exec);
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
                    let kill_sent = self.kill_query().await;
                    let r = tokio::time::timeout(self.opts.cancel_grace, &mut fut)
                        .await
                        .ok();
                    (r, Some(why), kill_sent)
                }
            }
        };
        self.cancel.end();

        if matches!(finished, Some(Err(StmtError::Unsupported))) {
            return Err(RemoteError::DbUnsupported);
        }
        let (status, broken) = status_of(finished.as_ref(), why);
        if broken {
            self.mark_closed(&mut guard).await;
        } else if let Some(conn) = guard.as_mut() {
            let mut checked = check_session(conn, self.flavor, self.read_only).await;
            if checked.is_err() && kill_sent {
                // A late KILL QUERY may have hit the check itself; ask once more.
                checked = check_session(conn, self.flavor, self.read_only).await;
            }
            if let Err(e) = checked {
                if let Some(conn) = guard.as_mut() {
                    let _ =
                        tokio::time::timeout(self.opts.cancel_grace, conn.query_drop("ROLLBACK"))
                            .await;
                }
                self.mark_closed(&mut guard).await;
                return Err(e);
            }
        }
        Ok(DbResult {
            status,
            columns: exec.columns,
            truncated: exec.collector.truncated(),
            rows: exec.collector.into_rows(),
            affected_rows: exec.affected,
            warnings: exec.warnings,
            elapsed: started.elapsed(),
            kill_sent,
        })
    }

    /// Table names of the profile's database, for plain-query metadata
    /// (`bridge_rooms::query::db_statement` refuses names not in this list).
    pub async fn list_tables(&self) -> Result<Vec<String>, RemoteError> {
        let st = db_statement(&DbQuery::ListTables, &self.database, &[])?;
        let limits = ResultLimits {
            max_rows: MAX_TABLES,
            max_bytes: 2 * 1024 * 1024,
            cell_preview_bytes: 256,
        };
        let r = self.execute_with(DbRequest::Plain(&st), limits).await?;
        match r.status {
            DbStatus::Completed => {}
            DbStatus::Failed { code } => return Err(RemoteError::DbServer(code)),
            _ => return Err(RemoteError::Unreachable),
        }
        Ok(r.rows
            .into_iter()
            .filter_map(|row| match row.into_iter().next() {
                Some(Cell::Str {
                    v, trunc: false, ..
                }) => Some(v),
                _ => None,
            })
            .collect())
    }
}
