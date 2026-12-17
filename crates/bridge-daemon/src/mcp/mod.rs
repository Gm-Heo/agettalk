//! Local MCP server for AI CLI runs (design `ai-talk-orchestration.md` §7-§8, PROTOCOL §13.4,
//! SEC-MCP-01..08). Transport and auth (P3e1); the tool backend over the orchestrator
//! ([`backend`]), the feature gate ([`gate`]) and the listener's life ([`runtime`], wired in
//! `rooms::live::ai_rooms::group::orch_wire`) are P3e2. Inert while `mcp_server` is off (the
//! owner's switch, default off; the build gate is on since 2026-12-10).
//!
//! * Its own listener on `127.0.0.1:<port>` only, its own router ([`http::router`]); it shares
//!   nothing with the service or pairing listeners. No fallback port: if the port can't be bound,
//!   [`McpServer::start`] fails with [`McpError::PortUnavailable`] and the caller switches MCP
//!   off and tells the PC.
//! * Every request goes through the checks of [`http`] in a fixed order, then a bearer token
//!   ([`auth::TokenRegistry`]) whose [`auth::Binding`] is the only identity.
//! * Audit events ([`McpAudit`]) carry no body and no token; refusals are rate-limited like
//!   `refusals.rs` ([`AUDIT_EVERY`], [`AUDIT_PER_HOUR`]).

pub mod auth;
pub mod backend;
pub mod browser_tools;
pub mod desktop_tools;
pub mod gate;
pub mod http;
pub mod jsonrpc;
pub mod runtime;
pub mod tools;

#[cfg(test)]
mod backend_tests;
#[cfg(test)]
mod tests;

use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

use crate::netpolicy::canonical;
use crate::pairing_http::LockProbe;
use crate::server::PeerIp;

pub use auth::{AuthFailClass, Binding, IssueError, Token, TokenRegistry};
pub use browser_tools::{BrowserCall, BrowserTools};
pub use desktop_tools::{DesktopCall, DesktopTools};
pub use tools::{DisabledBackend, FeatureGate, Tool, ToolBackend, ToolOutcome};

/// Body bytes at most (PROTOCOL §13.4).
pub const MAX_BODY_BYTES: usize = 64 * 1024;
/// At most one audit entry per refusal class this often; the rest is counted in the next one.
pub const AUDIT_EVERY: Duration = Duration::from_secs(10 * 60);
/// Audit entries of refusals per hour, over every class.
pub const AUDIT_PER_HOUR: u32 = 12;
const HOUR: Duration = Duration::from_secs(60 * 60);
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

/// The limits of the endpoint. [`Default`] is the designed one; tests may lower them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpLimits {
    /// Requests per token per [`Self::per_token_window`].
    pub per_token_requests: usize,
    pub per_token_window: Duration,
    /// Requests in flight over all tokens.
    pub global_in_flight: usize,
    /// Time for one request after authentication (body read, parse, tool), then `504`.
    pub call_timeout: Duration,
    pub max_body_bytes: usize,
    /// Open TCP connections at most.
    pub max_connections: usize,
    /// How long requests in progress get after [`McpHandle::shutdown`].
    pub drain_timeout: Duration,
}

impl Default for McpLimits {
    fn default() -> Self {
        Self {
            per_token_requests: 60,
            per_token_window: Duration::from_secs(60),
            global_in_flight: 16,
            call_timeout: Duration::from_secs(10),
            max_body_bytes: MAX_BODY_BYTES,
            max_connections: 32,
            drain_timeout: Duration::from_secs(2),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct McpConfig {
    /// The fixed port from the store. `0` is refused (it would be a different port each time).
    pub port: u16,
    pub limits: McpLimits,
}

/// Carries no token, path or request content.
#[derive(Debug, thiserror::Error)]
pub enum McpError {
    #[error("MCP port {port} on 127.0.0.1 is not available")]
    PortUnavailable { port: u16 },
    #[error("MCP port must be a fixed, non-zero port")]
    InvalidPort,
    #[error("MCP listener is not on a loopback address")]
    NotLoopback,
}

// ---- Audit ------------------------------------------------------------------------------------

/// Which per-token or global limit refused a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RateLimitKind {
    Global,
    TokenInFlight,
    TokenRate,
}

impl RateLimitKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RateLimitKind::Global => "global",
            RateLimitKind::TokenInFlight => "tokenInFlight",
            RateLimitKind::TokenRate => "tokenRate",
        }
    }

    fn index(self) -> usize {
        4 + match self {
            RateLimitKind::Global => 0,
            RateLimitKind::TokenInFlight => 1,
            RateLimitKind::TokenRate => 2,
        }
    }
}

const GATE_SLOTS: usize = 7;

/// An audit event. No request body, no argument, no token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpAuditEvent {
    /// `more`: refusals of this class left out since its last entry.
    AuthFailed {
        reason: AuthFailClass,
        more: u64,
    },
    RateLimited {
        limit: RateLimitKind,
        more: u64,
    },
    ToolCalled {
        tool: &'static str,
        agent_id: String,
        ok: bool,
    },
}

impl McpAuditEvent {
    /// `key=value` detail for the store's audit grammar.
    pub fn detail(&self) -> String {
        match self {
            McpAuditEvent::AuthFailed { reason, more } => {
                format!("event=auth_failed reason={} more={more}", reason.as_str())
            }
            McpAuditEvent::RateLimited { limit, more } => {
                format!("event=rate_limited limit={} more={more}", limit.as_str())
            }
            McpAuditEvent::ToolCalled { tool, agent_id, ok } => {
                format!("event=tool_called tool={tool} agent={agent_id} ok={ok}")
            }
        }
    }
}

/// Where audit events go (the store's audit log, in a later slice). Must not block for long.
pub trait McpAudit: Send + Sync {
    fn record(&self, event: McpAuditEvent);
}

/// Drops every event.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoAudit;

impl McpAudit for NoAudit {
    fn record(&self, _event: McpAuditEvent) {}
}

#[derive(Debug, Default, Clone, Copy)]
struct GateSlot {
    last: Option<Instant>,
    more: u64,
}

#[derive(Debug, Default)]
struct GateInner {
    slots: [GateSlot; GATE_SLOTS],
    hour: Option<(Instant, u32)>,
}

/// Rate limit of refusal audit entries: one per class every [`AUDIT_EVERY`], [`AUDIT_PER_HOUR`]
/// in all. A fixed number of classes, so bounded memory.
#[derive(Debug, Default)]
pub(crate) struct AuditGate {
    inner: Mutex<GateInner>,
}

impl AuditGate {
    /// `Some(more)`: write an entry now, with `more` left out before it.
    pub(crate) fn admit(&self, slot: usize, now: Instant) -> Option<u64> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let g = &mut *guard;
        let s = g.slots.get_mut(slot)?;
        if s.last
            .is_some_and(|l| now.saturating_duration_since(l) < AUDIT_EVERY)
        {
            s.more = s.more.saturating_add(1);
            return None;
        }
        let (start, n) = g.hour.get_or_insert((now, 0));
        if now.saturating_duration_since(*start) >= HOUR {
            *start = now;
            *n = 0;
        }
        if *n >= AUDIT_PER_HOUR {
            s.more = s.more.saturating_add(1);
            return None;
        }
        *n += 1;
        s.last = Some(now);
        Some(std::mem::take(&mut s.more))
    }
}

// ---- State ------------------------------------------------------------------------------------

/// What the MCP router needs. Nothing of `BridgeState`: the registry, the switches, the tool
/// backend, the audit sink and a read-only emergency-lock probe.
pub struct McpState {
    pub(crate) registry: Arc<TokenRegistry>,
    pub(crate) features: Arc<dyn FeatureGate>,
    pub(crate) backend: Arc<dyn ToolBackend>,
    /// The agent browser (`crate::browser`); `None`: the browser tools answer
    /// `feature.disabled`.
    pub(crate) browser: Option<Arc<dyn BrowserTools>>,
    /// The agent desktop VM (`crate::desktop`); `None`: the desktop tools answer
    /// `feature.disabled`.
    pub(crate) desktop: Option<Arc<dyn DesktopTools>>,
    audit: Arc<dyn McpAudit>,
    locked: LockProbe,
    gate: AuditGate,
}

impl fmt::Debug for McpState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpState")
            .field("registry", &self.registry)
            .field("locked", &(self.locked)())
            .finish_non_exhaustive()
    }
}

impl McpState {
    pub fn new(
        registry: Arc<TokenRegistry>,
        features: Arc<dyn FeatureGate>,
        backend: Arc<dyn ToolBackend>,
        audit: Arc<dyn McpAudit>,
        locked: LockProbe,
    ) -> Self {
        Self {
            registry,
            features,
            backend,
            browser: None,
            desktop: None,
            audit,
            locked,
            gate: AuditGate::default(),
        }
    }

    /// With the agent browser's tools.
    #[must_use]
    pub fn with_browser(mut self, browser: Arc<dyn BrowserTools>) -> Self {
        self.browser = Some(browser);
        self
    }

    /// With the desktop VM's tools.
    #[must_use]
    pub fn with_desktop(mut self, desktop: Arc<dyn DesktopTools>) -> Self {
        self.desktop = Some(desktop);
        self
    }

    pub fn registry(&self) -> &Arc<TokenRegistry> {
        &self.registry
    }

    /// The emergency lock: every tool is refused while it is on (T74).
    pub fn is_locked(&self) -> bool {
        (self.locked)()
    }

    /// Unconditional (tool calls).
    pub(crate) fn audit(&self, event: McpAuditEvent) {
        self.audit.record(event);
    }

    /// Logged and audited at the gate's rate only, so a flood fills neither.
    pub(crate) fn audit_auth_failed(&self, reason: AuthFailClass) {
        if let Some(more) = self.gate.admit(reason.index(), Instant::now()) {
            tracing::info!(
                reason = reason.as_str(),
                more,
                "mcp request refused: not authenticated"
            );
            self.audit
                .record(McpAuditEvent::AuthFailed { reason, more });
        }
    }

    pub(crate) fn audit_rate_limited(&self, limit: RateLimitKind) {
        if let Some(more) = self.gate.admit(limit.index(), Instant::now()) {
            tracing::info!(
                limit = limit.as_str(),
                more,
                "mcp request refused: rate limited"
            );
            self.audit
                .record(McpAuditEvent::RateLimited { limit, more });
        }
    }
}

// ---- Server -----------------------------------------------------------------------------------

pub struct McpServer;

impl McpServer {
    /// Binds `127.0.0.1:<cfg.port>` and serves until [`McpHandle::shutdown`] (or the handle is
    /// dropped). Never another address or port.
    pub async fn start(cfg: McpConfig, state: Arc<McpState>) -> Result<McpHandle, McpError> {
        if cfg.port == 0 {
            return Err(McpError::InvalidPort);
        }
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, cfg.port));
        let listener = TcpListener::bind(addr).await.map_err(|e| {
            tracing::warn!(port = cfg.port, error = %e, "mcp listener could not bind");
            McpError::PortUnavailable { port: cfg.port }
        })?;
        Self::start_on(listener, cfg.limits, state)
    }

    /// Serves an already bound loopback listener (tests bind port 0).
    pub(crate) fn start_on(
        listener: TcpListener,
        limits: McpLimits,
        state: Arc<McpState>,
    ) -> Result<McpHandle, McpError> {
        let local = listener.local_addr().map_err(|_| McpError::NotLoopback)?;
        if !local.ip().is_loopback() {
            return Err(McpError::NotLoopback);
        }
        let router = http::router(local.port(), state, limits);
        let stop = CancellationToken::new();
        let conns = Arc::new(Semaphore::new(limits.max_connections));
        let task = tokio::spawn(accept_loop(
            listener,
            router,
            stop.clone(),
            conns.clone(),
            limits.drain_timeout,
        ));
        tracing::info!(port = local.port(), "mcp listener started");
        Ok(McpHandle {
            local,
            stop,
            task: Some(task),
            conns,
            max_connections: limits.max_connections,
            drain_timeout: limits.drain_timeout,
        })
    }
}

/// The running server. Dropping it stops accepting and cuts connections after the drain time.
pub struct McpHandle {
    local: SocketAddr,
    stop: CancellationToken,
    task: Option<JoinHandle<()>>,
    conns: Arc<Semaphore>,
    max_connections: usize,
    drain_timeout: Duration,
}

impl fmt::Debug for McpHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpHandle")
            .field("local", &self.local)
            .finish_non_exhaustive()
    }
}

impl McpHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    pub fn port(&self) -> u16 {
        self.local.port()
    }

    /// `http://127.0.0.1:<port>/mcp`, for `AGETTALK_MCP_URL`.
    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/mcp", self.local.port())
    }

    /// Stops accepting, lets requests in progress finish for the drain time, and returns once
    /// the listening socket is closed and the connections have ended (or been cut).
    pub async fn shutdown(mut self) {
        self.stop.cancel();
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
        let slots = u32::try_from(self.max_connections).unwrap_or(u32::MAX);
        let wait = self.drain_timeout + Duration::from_millis(500);
        let _ = tokio::time::timeout(wait, self.conns.acquire_many(slots)).await;
        tracing::info!(port = self.local.port(), "mcp listener stopped");
    }
}

impl Drop for McpHandle {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

async fn accept_loop(
    listener: TcpListener,
    router: axum::Router,
    stop: CancellationToken,
    conns: Arc<Semaphore>,
    drain_timeout: Duration,
) {
    loop {
        let accepted = tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            r = listener.accept() => r,
        };
        let (tcp, peer) = match accepted {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "mcp accept failed; backing off");
                tokio::select! {
                    _ = stop.cancelled() => break,
                    _ = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => {}
                }
                continue;
            }
        };
        let peer_ip = canonical(peer.ip());
        // Checked again per request (SEC-MCP-01); this only saves the work.
        if !peer_ip.is_loopback() {
            tracing::debug!("mcp connection refused: not loopback");
            continue;
        }
        let Ok(permit) = conns.clone().try_acquire_owned() else {
            tracing::debug!("mcp connection refused: listener full");
            continue;
        };
        let router = router.clone();
        let stop = stop.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let svc = hyper::service::service_fn(move |mut req: hyper::Request<Incoming>| {
                req.extensions_mut().insert(PeerIp(peer_ip));
                router.clone().oneshot(req)
            });
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT)
                .max_buf_size(MAX_BODY_BYTES)
                .serve_connection(TokioIo::new(tcp), svc);
            tokio::pin!(conn);
            tokio::select! {
                biased;
                _ = stop.cancelled() => {
                    conn.as_mut().graceful_shutdown();
                    let _ = tokio::time::timeout(drain_timeout, &mut conn).await;
                }
                _ = &mut conn => {}
            }
        });
    }
    drop(listener);
}
