//! Oracle Database client for DB rooms (owner decision 2026-12-03; design
//! `ssh-db-rooms-and-mobile.md` "Oracle 드라이버 검토", patches O1–O8).
//!
//! oracledb 26.0.0-beta.6 (Oracle's pure-Rust thin driver), **vendored and patched**
//! (`third_party/oracledb`, see its `AGETTALK_PATCHES.md`). One driver `Connection` per session,
//! **no pool, no reconnect**.
//!
//! Flow: [`OraTarget::from_registry`] (an enabled PC-registered DB profile whose dialect is
//! `oracle`, with TLS trust; the profile's database name is the **service name**) →
//! [`OraConnector::connect_direct`] (resolved addresses re-checked with `is_forbidden_ip`; we dial
//! only those and hand the socket to the driver) or [`OraConnector::connect_tunneled`] (the
//! authenticated [`SshSession`] of the same profile; the driver runs over a `direct-tcpip`
//! channel) → [`OraSession`].
//!
//! # Driver patches in use
//!
//! - **O1 stream:** the driver gets our stream (`Connection::connect_on_stream`) and never
//!   resolves, dials, reads `tnsnames.ora` or environment variables. Every listener redirect is
//!   refused ([`RemoteError::DbRedirectRefused`]), also one announcing no address: it would
//!   leave the SSH tunnel or the checked address. The target is the profile's host, port and
//!   service name (letters, digits, `_`, `.`, `$`, `#`, `-`: the profile rule for Oracle
//!   database names, the same set the driver accepts), never a connect string. The driver
//!   sends a fixed process id and `agettalk` as program, machine and OS user.
//! - **O2 TLS:** `tcps` only; our rustls configuration ([`tls`]): ring, TLS 1.3 only, the
//!   profile's anchor as the only root, name verification, no resumption. A server without
//!   TLS 1.3 is [`RemoteError::DbTlsVersion`]; a certificate that fails is
//!   [`RemoteError::DbTlsUntrusted`]. The driver re-checks TLS 1.3 before authentication. TLS
//!   is what authenticates the server: the driver does not check the server's
//!   `AUTH_SVR_RESPONSE` (proof that it knows the password verifier).
//! - **O3 password:** the caller's buffer is wiped before the first network byte; our copy is
//!   moved into the driver's configuration (`Zeroizing`), taken out by the driver's client
//!   before connecting and dropped as soon as authentication ends, success or failure. The 12C
//!   verifier (PBKDF2-SHA512) only: an 11G (SHA-1) verifier is refused while reading the server's
//!   first answer, before anything derived from the password is computed
//!   ([`RemoteError::DbAuthUnsupported`]). PBKDF2 iteration counts from the server are capped
//!   (password key 1..=100,000, combo key 1..=10,000). PBKDF2 key, password hash, session key
//!   halves, combo key and padding buffers are `Zeroizing`; the combo key is not kept. Not
//!   covered: rustls internal buffers, stack temporaries inside the hash crates, allocator
//!   copies.
//! - **O4 logging:** the driver's packet dump is gone; it has no logging. This module logs only
//!   static events with the profile id; errors keep the ORA number only.
//! - **O5 cancel / O7 async:** the driver is synchronous. Every driver call runs on a
//!   `spawn_blocking` thread over [`bridge::BridgeStream`]; the async API returns `Send`
//!   futures and never blocks a tokio worker. Every driver call has an **absolute** deadline
//!   that arriving data never extends: the connect timeout while connecting, the query timeout
//!   for a statement, [`check_limit`] for the session's own calls (transaction end, the pinned
//!   values, log off). [`DbCancel`] interrupts the statement and, until it has interrupted
//!   something, the transaction end and the pinned-value check of the same statement. An
//!   interrupted read makes the driver send an INTERRUPT marker and reset the connection,
//!   within [`DbOptions::cancel_grace`]. Cancel is sticky like the other adapters: a cancel
//!   that came before the statement started ends it `Cancelled` with nothing sent. No answer to
//!   the reset → `Unknown` and the session is closed. An interrupted query or DML statement is
//!   `Cancelled`/`TimedOut` (it is rolled back); an interrupted PL/SQL block, DDL or other
//!   statement is `Unknown` (it may have committed part of its work).
//! - **O6 caps:** packets above the SDU (8 KiB) and responses above
//!   [`oracledb::MAX_RESPONSE_BYTES`] (16 MiB, the MySQL/PostgreSQL bound) end the session
//!   ([`RemoteError::DbSessionPolicy`]). Rows are fetched 25 at a time and mapped cell by cell
//!   against the 2 MiB result budget and the 200-row limit ([`ResultLimits`]); LOBs show their
//!   type and size only (never fetched), `NUMBER` is decimal text. Malformed values (short
//!   dates and intervals, oversized `NUMBER`s, short LOB locators) are driver errors, not
//!   panics; a panic that is left still ends on the blocking thread (the session is closed),
//!   which needs unwinding (`panic = "abort"` does not compile, see below). Running the driver
//!   in a child process would also contain an abort or a hang; that is a possible later step.
//! - **O8 read-only:** see [`sql`]: read-only profiles send queries only. Each statement of a
//!   read-only profile runs as `SET TRANSACTION READ ONLY` → statement → `ROLLBACK`; if
//!   `SET TRANSACTION` fails (a transaction is already open) the session is closed. Writable
//!   profiles: the statement, then `COMMIT` if it completed, else `ROLLBACK`. The statement
//!   kind from the driver's parser must equal ours, else it is refused before anything is sent.
//!   After connecting and after every statement [`VERIFY_SQL`] re-reads the current schema and
//!   session user, pinned to the values read right after connecting; a change closes the
//!   session. The pin check is a tripwire, not a guarantee: it sees the state after the
//!   statement only. A definer-rights function with `PRAGMA AUTONOMOUS_TRANSACTION` still
//!   escapes the read-only transaction: the account of a read-only profile must hold SELECT
//!   grants only.

// A driver panic must end on its blocking thread (`spawn_blocking` turns it into an error and
// the session is closed). With `panic = "abort"` it would end the daemon instead.
#[cfg(panic = "abort")]
compile_error!("bridge-remote's Oracle adapter needs panic = \"unwind\"");

mod bridge;
mod sql;
mod tls;

#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bridge_rooms::profile::{DbDialect, ProfileRegistry};
use bridge_rooms::query::{DbQuery, DbStatement, SqlParam, db_statement_for};
use oracledb::{CellView, Connection, ErrorKind, StreamTarget, TlsSetup, ToDbValue};
use tokio::net::TcpStream;
use tokio::runtime::Handle;
use zeroize::Zeroizing;

use super::pg::PgCell;
use super::{
    BusyGuard, CancelState, DbCancel, DbOptions, DbRequest, DbTarget, Interrupt,
    MAX_DIRECT_SQL_BYTES, MAX_TABLES, ResultLimits, Truncation, take_password,
};
use crate::error::RemoteError;
use crate::secret::wipe;
use crate::ssh::SshSession;
use crate::target::{MAX_RESOLVED_ADDRS, Resolver, SystemResolver, check_resolved};

use bridge::{BridgeStream, Io, Watch};
use sql::Kind;

/// Session data unit requested from the listener; also the largest packet the driver accepts.
pub const SDU: u32 = 8192;
/// Rows per fetch round trip (and prefetched with the execute).
const FETCH_ROWS: u32 = 25;
/// Re-read after connecting and after every statement; must not change.
pub const VERIFY_SQL: &str = "SELECT SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA'), \
     SYS_CONTEXT('USERENV', 'SESSION_USER') FROM DUAL";
/// `ORA-01013`: user requested cancel of current operation.
const ORA_CANCELLED: u32 = 1013;
/// Invalid credentials, null password, account locked, password expired.
const AUTH_ERRORS: [u32; 4] = [1017, 1005, 28000, 28001];
/// `NUMBER` text longer than this is shown as `other` (type only).
const MAX_NUMBER_TEXT: usize = 128;
/// Budget of a row before its first cell.
const ROW_OVERHEAD: usize = 8;

/// A DB target of an enabled Oracle profile.
#[derive(Clone, PartialEq, Eq)]
pub struct OraTarget(DbTarget);

impl std::fmt::Debug for OraTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("OraTarget").field(&self.0).finish()
    }
}

impl OraTarget {
    /// The DB target of an enabled `oracle` DB profile. Other dialects are
    /// [`RemoteError::ProfileMismatch`]; no TLS trust is [`RemoteError::DbTlsRequired`].
    pub fn from_registry(reg: &ProfileRegistry, profile_id: &str) -> Result<Self, RemoteError> {
        DbTarget::from_registry_for(reg, profile_id, &[DbDialect::Oracle]).map(Self)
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
    /// The Oracle service name (the profile's database name).
    pub fn service_name(&self) -> &str {
        &self.0.database
    }
}

/// Outcome of one statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OraStatus {
    Completed,
    Cancelled,
    TimedOut,
    /// The server refused the statement: the ORA error number only.
    Failed {
        code: u32,
    },
    Unknown,
}

/// Column description sent with `db.result.schema`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OraColumn {
    pub name: String,
    /// Oracle type name (`VARCHAR2`, `NUMBER`, `CLOB`, ...).
    pub type_name: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct OraResult {
    pub status: OraStatus,
    pub columns: Vec<OraColumn>,
    /// Same cell shapes as PostgreSQL results (the daemon renders them alike).
    pub rows: Vec<Vec<PgCell>>,
    pub truncated: Option<Truncation>,
    pub affected_rows: Option<u64>,
    pub elapsed: Duration,
    /// The statement's reads were interrupted (timeout or cancel) and a break was sent.
    pub interrupted: bool,
}

impl std::fmt::Debug for OraResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OraResult")
            .field("status", &self.status)
            .field("columns", &self.columns.len())
            .field("rows", &self.rows.len())
            .field("truncated", &self.truncated)
            .field("affected_rows", &self.affected_rows)
            .field("elapsed", &self.elapsed)
            .field("interrupted", &self.interrupted)
            .finish()
    }
}

/// Rows kept so far, under the limits (same rules as the MySQL and PostgreSQL collectors).
struct Collector {
    limits: ResultLimits,
    rows: Vec<Vec<PgCell>>,
    bytes: usize,
    truncated: Option<Truncation>,
}

impl Collector {
    fn new(limits: ResultLimits) -> Self {
        Self {
            limits,
            rows: Vec::new(),
            bytes: 0,
            truncated: None,
        }
    }

    fn wants_more(&mut self) -> bool {
        if self.truncated.is_some() {
            return false;
        }
        if self.rows.len() >= self.limits.max_rows {
            self.truncated = Some(Truncation::Rows);
            return false;
        }
        true
    }

    fn fits(&mut self, row_bytes: usize) -> bool {
        if self.bytes.saturating_add(row_bytes) > self.limits.max_bytes {
            self.truncated = Some(Truncation::Bytes);
            return false;
        }
        true
    }
}

/// Map one row cell by cell against the budget. `false`: stop fetching (the row was not kept;
/// cells after the one that passed the budget were never mapped).
fn take_row(c: &mut Collector, ncols: usize, mut cell: impl FnMut(usize) -> PgCell) -> bool {
    if !c.wants_more() {
        return false;
    }
    let mut cells = Vec::with_capacity(ncols);
    let mut size = ROW_OVERHEAD;
    for i in 0..ncols {
        let v = cell(i);
        size += v.budget();
        if !c.fits(size) {
            return false;
        }
        cells.push(v);
    }
    c.bytes += size;
    c.rows.push(cells);
    true
}

fn preview(s: &str, max: usize) -> PgCell {
    if s.len() <= max {
        return PgCell::Str {
            v: s.to_owned(),
            len: s.len(),
            trunc: false,
        };
    }
    let mut cut = max;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    PgCell::Str {
        v: s[..cut].to_owned(),
        len: s.len(),
        trunc: true,
    }
}

/// One driver value as a cell. LOBs: type and size from the locator only.
fn map_cell(v: Option<CellView<'_>>, preview_max: usize) -> PgCell {
    let Some(v) = v else {
        return PgCell::Null;
    };
    match v {
        CellView::Null => PgCell::Null,
        CellView::Str(s) => preview(s, preview_max),
        CellView::Bytes(b) => PgCell::Bytes { len: b.len() },
        CellView::Number(n) if n.len() > MAX_NUMBER_TEXT => PgCell::Other {
            type_name: "number".into(),
            len: n.len(),
        },
        CellView::Number(n) => {
            if n.contains(['.', 'e', 'E']) {
                PgCell::Dec(n)
            } else {
                PgCell::Int(n)
            }
        }
        CellView::Float(f) => PgCell::Dec(f.to_string()),
        CellView::Bool(b) => PgCell::Bool(b),
        CellView::DateTime(s) => PgCell::Dt(s),
        CellView::Text(s) => preview(&s, preview_max),
        CellView::Lob { type_name, size } => PgCell::Other {
            type_name: type_name.to_ascii_lowercase(),
            len: size.unwrap_or(0),
        },
        CellView::Other(kind) => PgCell::Other {
            type_name: kind.to_owned(),
            len: 0,
        },
        _ => PgCell::Other {
            type_name: "unknown".into(),
            len: 0,
        },
    }
}

fn connect_error(e: &oracledb::Error) -> RemoteError {
    match e.kind() {
        ErrorKind::AgettalkTlsRequired => return RemoteError::DbTlsRequired,
        ErrorKind::AgettalkVerifierRefused => return RemoteError::DbAuthUnsupported,
        ErrorKind::AgettalkRedirectRefused => return RemoteError::DbRedirectRefused,
        ErrorKind::AgettalkPacketTooLarge => return RemoteError::DbSessionPolicy,
        ErrorKind::NotImplemented(_) => return RemoteError::DbAuthUnsupported,
        ErrorKind::ListenerRefusedConnection(_, _, _, code) => {
            return RemoteError::DbOracle(u32::try_from(*code).unwrap_or(u32::MAX));
        }
        ErrorKind::InvalidServiceName(..) => return RemoteError::DbOracle(12514),
        ErrorKind::InvalidSid(..) => return RemoteError::DbOracle(12505),
        _ => {}
    }
    match tls::classify_tls_failure(e) {
        Some(tls::TlsFailure::Version) => return RemoteError::DbTlsVersion,
        Some(tls::TlsFailure::Untrusted) => return RemoteError::DbTlsUntrusted,
        None => {}
    }
    match e
        .db_error_code()
        .map(|c| u32::try_from(c).unwrap_or(u32::MAX))
    {
        Some(c) if AUTH_ERRORS.contains(&c) => RemoteError::AuthFailed,
        Some(c) => RemoteError::DbOracle(c),
        None => RemoteError::Unreachable,
    }
}

/// Reads the pinned values (current schema, session user).
fn read_pinned(conn: &Connection) -> Result<(String, String), RemoteError> {
    let row = conn
        .query_row(VERIFY_SQL, &[])
        .map_err(|_| RemoteError::DbSessionPolicy)?;
    let get = |i: usize| match row.agettalk_cell(i) {
        Some(CellView::Str(s)) => Ok(s.to_owned()),
        _ => Err(RemoteError::DbSessionPolicy),
    };
    Ok((get(0)?, get(1)?))
}

/// A user name the driver would read as `user[proxy]` is refused.
fn check_user(user: &str) -> Result<(), RemoteError> {
    if user.is_empty() || user.contains(['[', ']']) {
        return Err(RemoteError::Invalid);
    }
    Ok(())
}

/// Opens Oracle sessions to profile targets.
#[derive(Clone)]
pub struct OraConnector {
    resolver: Arc<dyn Resolver>,
    opts: DbOptions,
}

impl std::fmt::Debug for OraConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OraConnector")
            .field("opts", &self.opts)
            .finish_non_exhaustive()
    }
}

impl Default for OraConnector {
    fn default() -> Self {
        Self::new()
    }
}

impl OraConnector {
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

    /// Connect to an Oracle profile without an SSH hop. The caller's password buffer is wiped
    /// before any network activity, whatever the outcome.
    pub async fn connect_direct(
        &self,
        t: &OraTarget,
        password: &mut Zeroizing<String>,
    ) -> Result<OraSession, RemoteError> {
        let t = &t.0;
        if t.tunneled {
            wipe(password);
            return Err(RemoteError::ProfileMismatch);
        }
        let pass = take_password(password)?;
        let tls = tls::setup(&t.tls, t.tls_server_name())?;
        let ep = &t.endpoint;
        let addrs = tokio::time::timeout(
            self.opts.resolve_timeout,
            self.resolver.resolve(ep.host(), ep.port()),
        )
        .await
        .map_err(|_| RemoteError::Resolve)?
        .map_err(|_| RemoteError::Resolve)?;
        check_resolved(&addrs)?;
        let stream = self.dial(&addrs).await?;
        self.establish(t, Box::new(stream), tls, pass).await
    }

    /// Connect to an Oracle profile through its SSH hop. `ssh` must be the authenticated session
    /// of the same profile (same id and digest). The connection runs over a `direct-tcpip`
    /// channel; nothing listens locally.
    pub async fn connect_tunneled(
        &self,
        t: &OraTarget,
        ssh: &SshSession,
        password: &mut Zeroizing<String>,
    ) -> Result<OraSession, RemoteError> {
        let t = &t.0;
        let bound = t.tunneled
            && ssh.target().profile_id() == t.profile_id
            && ssh.target().profile_digest() == t.profile_digest;
        if !bound {
            wipe(password);
            return Err(RemoteError::ProfileMismatch);
        }
        let pass = take_password(password)?;
        let tls = tls::setup(&t.tls, t.tls_server_name())?;
        let stream = ssh.open_tunnel().await?;
        self.establish(t, Box::new(stream), tls, pass).await
    }

    /// TCP to the checked addresses, in order. Only these addresses are ever dialled.
    async fn dial(&self, addrs: &[SocketAddr]) -> Result<TcpStream, RemoteError> {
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
                return Ok(s);
            }
        }
        Err(RemoteError::Unreachable)
    }

    /// TLS, authentication and the pinned values over `stream`, on a blocking thread.
    async fn establish(
        &self,
        t: &DbTarget,
        stream: Box<dyn Io>,
        tls: TlsSetup,
        pass: Zeroizing<String>,
    ) -> Result<OraSession, RemoteError> {
        check_user(t.endpoint.user())?;
        // The whole connect (TLS, authentication, the pinned values) within one deadline.
        let watch = Arc::new(Watch::new(self.opts.connect_timeout));
        let bridge = BridgeStream::new(stream, Handle::current(), Arc::clone(&watch));
        let config = oracledb::Config::default()
            .set_user(t.endpoint.user())
            .set_password(&pass);
        drop(pass);
        let host = t.endpoint.host().to_owned();
        let port = t.endpoint.port();
        let service = t.database.clone();
        let job_watch = Arc::clone(&watch);
        let limit = check_limit(&self.opts);
        let grace = self.opts.cancel_grace;
        // The connection is wrapped in `Shared` on the blocking thread, so whatever happens to
        // the result (even a caller that stopped waiting) drops it off the tokio workers.
        let job = move || -> Result<Shared, RemoteError> {
            let target = StreamTarget {
                host: &host,
                port,
                service_name: &service,
                protocol: "tcps",
                sdu: SDU,
            };
            let conn = Connection::connect_on_stream(config, &target, Box::new(bridge), tls)
                .map_err(|e| connect_error(&e))?;
            if conn.agettalk_holds_password() {
                return Err(RemoteError::Internal);
            }
            let mut shared = Shared {
                conn: Mutex::new(Some(conn)),
                watch: job_watch,
                pinned: (String::new(), String::new()),
                read_pins: Some(read_pinned),
                limit,
                grace,
            };
            // Still under the connect deadline. On failure `shared` logs off (own deadline).
            let pinned = read_pinned(shared.conn().as_ref().ok_or(RemoteError::Internal)?)?;
            shared.pinned = pinned;
            shared.watch.set_deadline(None);
            Ok(shared)
        };
        let shared = tokio::task::spawn_blocking(job)
            .await
            .map_err(|_| RemoteError::Internal)??;
        tracing::debug!(profile_id = t.profile_id.as_str(), "oracle connected");
        Ok(OraSession {
            shared: Arc::new(shared),
            profile_id: t.profile_id.clone(),
            database: t.database.clone(),
            read_only: t.read_only,
            opts: self.opts,
            busy: AtomicBool::new(false),
            closed: Arc::new(AtomicBool::new(false)),
            cancel: Arc::new(CancelState::new()),
        })
    }
}

/// Limit for the session's own short calls (transaction end, checks, log off). Absolute per
/// call: data that keeps arriving does not extend it.
fn check_limit(opts: &DbOptions) -> Duration {
    opts.cancel_grace.max(Duration::from_secs(5))
}

/// Reads the pinned values (current schema, session user).
type PinReader = fn(&Connection) -> Result<(String, String), RemoteError>;

/// What the blocking thread owns.
struct Shared {
    conn: Mutex<Option<Connection>>,
    watch: Arc<Watch>,
    /// Current schema and session user read right after connecting.
    pinned: (String, String),
    /// Re-reads the pinned values after each statement: always [`read_pinned`] outside unit
    /// tests (`None` only there: the fake server answers no queries).
    read_pins: Option<PinReader>,
    /// [`check_limit`].
    limit: Duration,
    /// [`DbOptions::cancel_grace`].
    grace: Duration,
}

impl Shared {
    fn conn(&self) -> std::sync::MutexGuard<'_, Option<Connection>> {
        self.conn.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Arms the watch for one of the session's own calls: an absolute deadline, and the
    /// statement's cancel line if it is still open (a cancel already used for the statement is
    /// not applied again, so the transaction can still be ended).
    fn arm_own_call(&self, cancel: Option<(u64, tokio::sync::watch::Receiver<u64>)>) {
        let (gen_id, rx) = match cancel {
            Some((g, rx)) => (g, Some(rx)),
            None => (0, None),
        };
        self.watch.arm(
            gen_id,
            rx,
            tokio::time::Instant::now() + self.limit,
            self.grace,
        );
    }

    /// Logs off and drops `conn` under the session's own call limit. Blocking: call it on a
    /// blocking thread.
    fn log_off(watch: &Watch, conn: Connection, limit: Duration, grace: Duration) {
        watch.arm(0, None, tokio::time::Instant::now() + limit, grace);
        drop(conn);
        watch.disarm();
    }
}

impl Drop for Shared {
    /// The driver logs off over the network when its connection is dropped, with blocking
    /// reads (`Handle::block_on`) that must never run on a tokio worker: they panic there. The
    /// log off runs on a plain thread of its own, not `spawn_blocking`: while the runtime shuts
    /// down, `spawn_blocking` drops its closure (and the connection) on the calling thread,
    /// which may be a worker. The thread ends by the absolute log-off deadline; a panic there
    /// (a timer of a runtime that has shut down) is caught and stays on that thread. If no
    /// thread can be started the connection is leaked rather than dropped on a worker (its
    /// socket stays open until the process ends).
    fn drop(&mut self) {
        let conn = self
            .conn
            .get_mut()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        let Some(conn) = conn else {
            return;
        };
        let watch = Arc::clone(&self.watch);
        let (limit, grace) = (self.limit, self.grace);
        let slot = Arc::new(Mutex::new(Some(conn)));
        let job_slot = Arc::clone(&slot);
        let started = std::thread::Builder::new()
            .name("oracle-logoff".into())
            .spawn(move || {
                let conn = job_slot.lock().unwrap_or_else(|p| p.into_inner()).take();
                if let Some(conn) = conn {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        Shared::log_off(&watch, conn, limit, grace);
                    }));
                }
            });
        if started.is_err()
            && let Some(conn) = slot.lock().unwrap_or_else(|p| p.into_inner()).take()
        {
            std::mem::forget(conn);
        }
    }
}

/// A bound value of a plain query.
enum Param {
    Str(String),
    Int(i64),
}

/// One statement's job, run on a blocking thread.
struct Job {
    text: String,
    kind: Kind,
    params: Vec<Param>,
    read_only: bool,
    limits: ResultLimits,
    gen_id: u64,
    rx: tokio::sync::watch::Receiver<u64>,
    deadline: tokio::time::Instant,
    grace: Duration,
}

/// What the job reports back.
struct JobOut {
    status: OraStatus,
    columns: Vec<OraColumn>,
    collector: Collector,
    affected: Option<u64>,
    interrupted: bool,
    /// Refused before anything was sent.
    unsupported: bool,
    /// The session must be closed (connection state lost or session rule broken).
    close: Option<RemoteError>,
}

enum StmtError {
    Driver(oracledb::Error),
    Unsupported,
}

impl From<oracledb::Error> for StmtError {
    fn from(e: oracledb::Error) -> Self {
        StmtError::Driver(e)
    }
}

/// Builds the statement (a local parse) and checks it before anything is sent.
fn run_statement(
    conn: &Connection,
    job: &Job,
    out: &mut JobOut,
    arm: impl FnOnce() -> Result<(), StmtError>,
) -> Result<(), StmtError> {
    let mut stmt = conn
        .statement(&job.text)
        .map_err(|_| StmtError::Unsupported)?
        .fetch_array_size(FETCH_ROWS)
        .prefetch_rows(FETCH_ROWS)
        .fetch_lobs()
        .exclude_from_cache()
        .build()
        .map_err(|_| StmtError::Unsupported)?;
    // O8: the driver's parser must agree with ours, and only our own binds may appear.
    let driver = Kind::of_driver(
        stmt.is_query(),
        stmt.is_dml(),
        stmt.is_plsql(),
        stmt.is_ddl(),
    );
    if driver != job.kind || stmt.bind_names().len() != job.params.len() {
        return Err(StmtError::Unsupported);
    }
    arm()?;
    let values: Vec<&dyn ToDbValue> = job
        .params
        .iter()
        .map(|p| match p {
            Param::Str(s) => s as &dyn ToDbValue,
            Param::Int(n) => n as &dyn ToDbValue,
        })
        .collect();
    if job.kind == Kind::Query {
        let cursor = stmt.query(&values)?;
        out.columns = cursor
            .columns()
            .iter()
            .map(|m| OraColumn {
                name: m.name().to_owned(),
                type_name: m.db_type().name().to_owned(),
            })
            .collect();
        let ncols = out.columns.len();
        let preview_max = job.limits.cell_preview_bytes;
        for row in cursor {
            let row = row?;
            let more = take_row(&mut out.collector, ncols, |i| {
                map_cell(row.agettalk_cell(i), preview_max)
            });
            if !more {
                break;
            }
        }
    } else {
        let r = stmt.execute(&values)?;
        out.affected = Some(r.rows_affected());
    }
    Ok(())
}

/// The status of a statement whose reads were interrupted (timeout or cancel; the driver sent
/// a break and reset the connection). A query or a DML statement is rolled back afterwards, so
/// it did not take effect. A PL/SQL block, DDL (implicit commit) or another statement may
/// have committed part of its work before the break: `Unknown`.
fn interrupted_status(kind: Kind, fired: Option<Interrupt>) -> OraStatus {
    match (kind, fired) {
        (Kind::Query | Kind::Dml, Some(Interrupt::Cancel)) => OraStatus::Cancelled,
        (Kind::Query | Kind::Dml, _) => OraStatus::TimedOut,
        (Kind::Plsql | Kind::Ddl | Kind::Other, _) => OraStatus::Unknown,
    }
}

/// The whole statement on the blocking thread: transaction, statement, end, checks. Every
/// driver call is armed with an absolute deadline; the statement's cancel line stays armed for
/// the transaction end and the pinned-value check until it has interrupted something.
fn run_job(shared: &Shared, job: Job) -> JobOut {
    let mut out = JobOut {
        status: OraStatus::Unknown,
        columns: Vec::new(),
        collector: Collector::new(job.limits),
        affected: None,
        interrupted: false,
        unsupported: false,
        close: None,
    };
    let mut guard = shared.conn();
    let Some(conn) = guard.as_mut() else {
        out.close = Some(RemoteError::Closed);
        return out;
    };
    let watch = &shared.watch;
    let mut set_tx_failed = false;
    let rx = job.rx.clone();
    let r = run_statement(conn, &job, &mut out, || {
        watch.arm(job.gen_id, Some(rx), job.deadline, job.grace);
        if job.read_only && conn.execute("SET TRANSACTION READ ONLY", &[]).is_err() {
            set_tx_failed = true;
            return Err(StmtError::Unsupported);
        }
        Ok(())
    });
    let fired = watch.disarm();
    out.interrupted = fired.is_some();
    if set_tx_failed {
        // A transaction was already open, or the call was interrupted: fail closed.
        out.close = Some(RemoteError::DbSessionPolicy);
        guard.take();
        return out;
    }
    let mut lost = false;
    out.status = match &r {
        Ok(()) => OraStatus::Completed,
        Err(StmtError::Unsupported) => {
            out.unsupported = true;
            return out;
        }
        Err(StmtError::Driver(e)) => {
            let code = e
                .db_error_code()
                .map(|c| u32::try_from(c).unwrap_or(u32::MAX));
            if e.is_call_timeout() || code == Some(ORA_CANCELLED) {
                interrupted_status(job.kind, fired)
            } else if let Some(code) = code {
                OraStatus::Failed { code }
            } else {
                lost = true;
                if matches!(e.kind(), ErrorKind::AgettalkPacketTooLarge) {
                    out.close = Some(RemoteError::DbSessionPolicy);
                }
                OraStatus::Unknown
            }
        }
    };
    if lost {
        out.close.get_or_insert(RemoteError::Closed);
        guard.take();
        return out;
    }
    // The cancel line for the session's own calls, while it has not interrupted anything.
    let open_cancel = |used: bool| (!used).then(|| (job.gen_id, job.rx.clone()));
    // End the statement's transaction. A failed COMMIT means the statement did not take
    // effect: it is reported as failed (or unknown) and rolled back.
    shared.arm_own_call(open_cancel(out.interrupted));
    let ended = if !job.read_only && out.status == OraStatus::Completed {
        match conn.commit() {
            Ok(()) => Ok(()),
            Err(e) => {
                out.status = match e.db_error_code() {
                    Some(c) => OraStatus::Failed {
                        code: u32::try_from(c).unwrap_or(u32::MAX),
                    },
                    None => OraStatus::Unknown,
                };
                conn.rollback()
            }
        }
    } else {
        conn.rollback()
    };
    if watch.disarm().is_some() {
        out.interrupted = true;
    }
    if ended.is_err() {
        out.close = Some(RemoteError::DbSessionPolicy);
        guard.take();
        return out;
    }
    // Pinned schema and user. A tripwire, not a guarantee: it notices a session whose schema
    // or user changed by the time the statement is over (a definer-rights call that ran in
    // between and switched back is not seen).
    let Some(read_pins) = shared.read_pins else {
        return out;
    };
    shared.arm_own_call(open_cancel(out.interrupted));
    let now = read_pins(conn);
    if watch.disarm().is_some() {
        out.interrupted = true;
    }
    match now {
        Ok(now) if now == shared.pinned => {}
        _ => {
            out.close = Some(RemoteError::DbSessionPolicy);
            guard.take();
        }
    }
    out
}

/// An authenticated Oracle session of one profile.
pub struct OraSession {
    shared: Arc<Shared>,
    profile_id: String,
    database: String,
    read_only: bool,
    opts: DbOptions,
    busy: AtomicBool,
    closed: Arc<AtomicBool>,
    cancel: Arc<CancelState>,
}

impl std::fmt::Debug for OraSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OraSession")
            .field("profile_id", &self.profile_id)
            .field("read_only", &self.read_only)
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

impl OraSession {
    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }
    pub fn read_only(&self) -> bool {
        self.read_only
    }
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
    /// Same handle type as the other adapters; `cancel()` interrupts the running statement.
    pub fn cancel_handle(&self) -> DbCancel {
        DbCancel(Arc::clone(&self.cancel))
    }

    /// Close the session (log off on a blocking thread). A new session needs the password
    /// again.
    pub async fn close(self) {
        self.closed.store(true, Ordering::Release);
        let shared = Arc::clone(&self.shared);
        // The log off has its own absolute deadline (`check_limit`), so the blocking thread
        // ends even if we stop waiting for it.
        let job = tokio::task::spawn_blocking(move || {
            let conn = shared.conn().take();
            if let Some(conn) = conn {
                Shared::log_off(&shared.watch, conn, shared.limit, shared.grace);
            }
        });
        let wait = check_limit(&self.opts) + self.opts.cancel_grace;
        let _ = tokio::time::timeout(wait, job).await;
    }

    /// Run one statement under the session limits. Statement-level failures are
    /// `Ok(OraResult { status: Failed { code } })`; `Err` is for input or session problems.
    pub async fn execute(&self, req: DbRequest<'_>) -> Result<OraResult, RemoteError> {
        self.execute_with(req, self.opts.limits).await
    }

    async fn execute_with(
        &self,
        req: DbRequest<'_>,
        limits: ResultLimits,
    ) -> Result<OraResult, RemoteError> {
        let (sql, params) = match req {
            DbRequest::Plain(st) => (st.sql.as_str(), to_params(st)?),
            DbRequest::Direct(sql) => {
                if sql.trim().is_empty() || sql.len() > MAX_DIRECT_SQL_BYTES || sql.contains('\0') {
                    return Err(RemoteError::Invalid);
                }
                (sql, Vec::new())
            }
        };
        let (text, kind) = sql::prepare(sql, self.read_only)?;
        if self.is_closed() {
            return Err(RemoteError::Closed);
        }
        self.busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| RemoteError::Busy)?;
        let _busy = BusyGuard(&self.busy);
        let started = Instant::now();
        // A cancel that came before the start: nothing is sent, not even the transaction.
        let Some(gen_id) = self.cancel.begin() else {
            return Ok(OraResult {
                status: OraStatus::Cancelled,
                columns: Vec::new(),
                rows: Vec::new(),
                truncated: None,
                affected_rows: None,
                elapsed: started.elapsed(),
                interrupted: false,
            });
        };
        let job = Job {
            text,
            kind,
            params,
            read_only: self.read_only,
            limits,
            gen_id,
            rx: self.cancel.tx.subscribe(),
            deadline: tokio::time::Instant::now() + self.opts.query_timeout,
            grace: self.opts.cancel_grace,
        };
        let shared = Arc::clone(&self.shared);
        let out = tokio::task::spawn_blocking(move || run_job(&shared, job)).await;
        self.cancel.end();
        let out = match out {
            Ok(o) => o,
            Err(_) => {
                // The driver panicked: its state is unknown.
                self.closed.store(true, Ordering::Release);
                return Err(RemoteError::Internal);
            }
        };
        if let Some(e) = out.close {
            self.closed.store(true, Ordering::Release);
            tracing::debug!(
                profile_id = self.profile_id.as_str(),
                "oracle session closed"
            );
            if e != RemoteError::Closed {
                return Err(e);
            }
        }
        if out.unsupported {
            return Err(RemoteError::DbUnsupported);
        }
        Ok(OraResult {
            status: out.status,
            columns: out.columns,
            truncated: out.collector.truncated,
            rows: out.collector.rows,
            affected_rows: out.affected.filter(|_| out.status == OraStatus::Completed),
            elapsed: started.elapsed(),
            interrupted: out.interrupted,
        })
    }

    /// Table and view names of the current schema, for plain-query metadata
    /// (`bridge_rooms::query::db_statement_for` refuses names not in this list).
    pub async fn list_tables(&self) -> Result<Vec<String>, RemoteError> {
        let st = db_statement_for(DbDialect::Oracle, &DbQuery::ListTables, &self.database, &[])?;
        let limits = ResultLimits {
            max_rows: MAX_TABLES,
            max_bytes: 2 * 1024 * 1024,
            cell_preview_bytes: 256,
        };
        let r = self.execute_with(DbRequest::Plain(&st), limits).await?;
        match r.status {
            OraStatus::Completed => {}
            OraStatus::Failed { code } => return Err(RemoteError::DbOracle(code)),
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

fn to_params(st: &DbStatement) -> Result<Vec<Param>, RemoteError> {
    st.params
        .iter()
        .map(|p| match p {
            SqlParam::Str(s) => Ok(Param::Str(s.clone())),
            SqlParam::U64(n) => i64::try_from(*n)
                .map(Param::Int)
                .map_err(|_| RemoteError::Invalid),
        })
        .collect()
}

#[cfg(test)]
impl OraSession {
    /// A session over a connection the test opened. The fake server answers no queries, so
    /// the pinned values are given (`pinned`) and re-read with `read_pins` (`None`: not
    /// re-read).
    fn with_pins(
        conn: Connection,
        watch: Arc<Watch>,
        read_only: bool,
        opts: DbOptions,
        read_pins: Option<PinReader>,
        pinned: (String, String),
    ) -> Self {
        watch.set_deadline(None);
        OraSession {
            shared: Arc::new(Shared {
                conn: Mutex::new(Some(conn)),
                watch,
                pinned,
                read_pins,
                limit: check_limit(&opts),
                grace: opts.cancel_grace,
            }),
            profile_id: "prof-test".into(),
            database: "FREEPDB1".into(),
            read_only,
            opts,
            busy: AtomicBool::new(false),
            closed: Arc::new(AtomicBool::new(false)),
            cancel: Arc::new(CancelState::new()),
        }
    }
}
