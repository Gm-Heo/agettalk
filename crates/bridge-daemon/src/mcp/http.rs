//! The MCP router: one route, `POST /mcp`, and every check in a fixed order (PROTOCOL §13.4,
//! SEC-MCP-01..05). Each refusal has its own internal reason ([`Refusal`]); every
//! authentication failure gets the very same `401` ([`unauthorized`]).
//!
//! Order:
//! 1. peer address is loopback ([`PeerIp`] from the accept loop; missing = refused) - `403`
//! 2. `Host` exactly `127.0.0.1:<port>` or `localhost:<port>` (DNS rebinding) - `403`
//! 3. no `Origin`, no `Sec-Fetch-*` header (a browser) - `403`
//! 4. path `/mcp` without query - `404`; method `POST` - `405` with `Allow: POST` (no SSE)
//! 5. `Content-Type: application/json` (`charset=utf-8` allowed) - `415`
//! 6. `Accept` lists `application/json` - `406`
//! 7. `MCP-Protocol-Version`, when present, is supported - `400`
//! 8. `Content-Length`, when present, within the limit - `413`
//! 9. `Authorization: Bearer <token>` - `401`, before any byte of the body is read
//! 10. global in flight, token in flight, token rate - `429`
//! 11. then, under the per-call timeout (`504`): the body (streamed, cut at the limit, `413`),
//!     strict JSON (`400`), the JSON-RPC method (`200`/`202`).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::header::{
    ACCEPT, ALLOW, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, HOST, ORIGIN, WWW_AUTHENTICATE,
};
use axum::http::{HeaderMap, Method, StatusCode, request::Parts};
use axum::response::{IntoResponse, Response};
use serde_json::Value;
use time::OffsetDateTime;
use tokio::sync::Semaphore;

use super::auth::bearer;
use super::jsonrpc::{self, Reply, SERVER_ERROR, SUPPORTED_PROTOCOL_VERSIONS, error_body};
use super::{McpLimits, McpState, RateLimitKind};
use crate::netpolicy::{Rate, Windowed, canonical};
use crate::server::PeerIp;

pub const MCP_PATH: &str = "/mcp";
pub const PROTOCOL_VERSION_HEADER: &str = "mcp-protocol-version";

/// Why a request was refused before authentication. Internal (log); the status and a fixed
/// body are all the peer sees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    NoPeer,
    NotLoopback,
    Host,
    Origin,
    FetchMetadata,
    NotFound,
    Method,
    ContentType,
    Accept,
    ProtocolVersion,
    BodyLength,
}

impl Refusal {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Refusal::NoPeer => "noPeer",
            Refusal::NotLoopback => "notLoopback",
            Refusal::Host => "host",
            Refusal::Origin => "origin",
            Refusal::FetchMetadata => "fetchMetadata",
            Refusal::NotFound => "notFound",
            Refusal::Method => "method",
            Refusal::ContentType => "contentType",
            Refusal::Accept => "accept",
            Refusal::ProtocolVersion => "protocolVersion",
            Refusal::BodyLength => "bodyLength",
        }
    }

    fn status(self) -> StatusCode {
        match self {
            Refusal::NoPeer
            | Refusal::NotLoopback
            | Refusal::Host
            | Refusal::Origin
            | Refusal::FetchMetadata => StatusCode::FORBIDDEN,
            Refusal::NotFound => StatusCode::NOT_FOUND,
            Refusal::Method => StatusCode::METHOD_NOT_ALLOWED,
            Refusal::ContentType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Refusal::Accept => StatusCode::NOT_ACCEPTABLE,
            Refusal::ProtocolVersion => StatusCode::BAD_REQUEST,
            Refusal::BodyLength => StatusCode::PAYLOAD_TOO_LARGE,
        }
    }

    /// The fixed message of the body. The five `403`s share one, so the answer does not say
    /// which check failed.
    fn message(self) -> &'static str {
        match self {
            Refusal::NoPeer
            | Refusal::NotLoopback
            | Refusal::Host
            | Refusal::Origin
            | Refusal::FetchMetadata => "forbidden",
            Refusal::NotFound => "not found",
            Refusal::Method => "method not allowed",
            Refusal::ContentType => "unsupported content type",
            Refusal::Accept => "not acceptable",
            Refusal::ProtocolVersion => "unsupported protocol version",
            Refusal::BodyLength => "request too large",
        }
    }
}

struct Shared {
    hosts: [String; 2],
    state: Arc<McpState>,
    limits: McpLimits,
    global: Arc<Semaphore>,
    per_token: Windowed<[u8; 32]>,
}

/// The MCP router for a listener on `127.0.0.1:<port>`. Shares nothing with the service or
/// pairing routers.
pub fn router(port: u16, state: Arc<McpState>, limits: McpLimits) -> Router {
    let shared = Arc::new(Shared {
        hosts: [format!("127.0.0.1:{port}"), format!("localhost:{port}")],
        state,
        limits,
        global: Arc::new(Semaphore::new(limits.global_in_flight)),
        per_token: Windowed::new(Rate {
            max: limits.per_token_requests,
            window: limits.per_token_window,
        }),
    });
    Router::new().fallback(handle).with_state(shared)
}

fn json_response(status: StatusCode, body: &Value) -> Response {
    let bytes = serde_json::to_vec(body).unwrap_or_default();
    axum::http::Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .header(CACHE_CONTROL, "no-store")
        .body(Body::from(bytes))
        .unwrap_or_else(|_| status.into_response())
}

fn refusal_response(r: Refusal) -> Response {
    tracing::debug!(reason = r.as_str(), "mcp request refused");
    let mut resp = json_response(r.status(), &error_body(SERVER_ERROR, r.message()));
    if r == Refusal::Method {
        resp.headers_mut()
            .insert(ALLOW, axum::http::HeaderValue::from_static("POST"));
    }
    resp
}

/// The one answer to every authentication failure (missing, malformed, unknown, revoked,
/// expired): same status, headers and body.
pub(crate) fn unauthorized() -> Response {
    let mut resp = json_response(
        StatusCode::UNAUTHORIZED,
        &error_body(SERVER_ERROR, "unauthorized"),
    );
    resp.headers_mut().insert(
        WWW_AUTHENTICATE,
        axum::http::HeaderValue::from_static("Bearer"),
    );
    resp
}

fn too_many() -> Response {
    json_response(
        StatusCode::TOO_MANY_REQUESTS,
        &error_body(SERVER_ERROR, "rate limited"),
    )
}

fn timed_out() -> Response {
    json_response(
        StatusCode::GATEWAY_TIMEOUT,
        &error_body(SERVER_ERROR, "timeout"),
    )
}

fn reply_response(r: Reply) -> Response {
    match r {
        Reply::Ok(v) => json_response(StatusCode::OK, &v),
        Reply::Accepted => axum::http::Response::builder()
            .status(StatusCode::ACCEPTED)
            .header(CACHE_CONTROL, "no-store")
            .body(Body::empty())
            .unwrap_or_else(|_| StatusCode::ACCEPTED.into_response()),
        Reply::Bad(v) => json_response(StatusCode::BAD_REQUEST, &v),
    }
}

/// Exactly one value of `name`.
fn single(h: &HeaderMap, name: impl axum::http::header::AsHeaderName) -> Option<&str> {
    let mut all = h.get_all(name).iter();
    let v = all.next()?;
    if all.next().is_some() {
        return None;
    }
    v.to_str().ok()
}

fn host_ok(hosts: &[String; 2], parts: &Parts) -> bool {
    let Some(host) = single(&parts.headers, HOST) else {
        return false;
    };
    if !hosts.iter().any(|h| h == host) {
        return false;
    }
    // An absolute-form target must name the same authority.
    parts.uri.authority().is_none_or(|a| a.as_str() == host)
}

fn content_type_ok(h: &HeaderMap) -> bool {
    let Some(v) = single(h, CONTENT_TYPE) else {
        return false;
    };
    let mut parts = v.split(';');
    let media = parts.next().unwrap_or("").trim();
    media.eq_ignore_ascii_case("application/json")
        && parts.all(|p| match p.trim().split_once('=') {
            Some((k, v)) => {
                k.trim().eq_ignore_ascii_case("charset")
                    && v.trim().trim_matches('"').eq_ignore_ascii_case("utf-8")
            }
            None => false,
        })
}

fn accept_ok(h: &HeaderMap) -> bool {
    h.get_all(ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|m| {
            m.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/json")
        })
}

fn protocol_version_ok(h: &HeaderMap) -> bool {
    if h.get(PROTOCOL_VERSION_HEADER).is_none() {
        return true;
    }
    single(h, PROTOCOL_VERSION_HEADER).is_some_and(|v| SUPPORTED_PROTOCOL_VERSIONS.contains(&v))
}

fn length_ok(h: &HeaderMap, max: usize) -> bool {
    if h.get(CONTENT_LENGTH).is_none() {
        return true;
    }
    single(h, CONTENT_LENGTH)
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|n| n <= max as u64)
}

/// Steps 1-8 of the module docs.
fn pre_auth(sh: &Shared, parts: &Parts) -> Result<(), Refusal> {
    let peer: Option<IpAddr> = parts.extensions.get::<PeerIp>().map(|p| canonical(p.0));
    match peer {
        None => return Err(Refusal::NoPeer),
        Some(ip) if !ip.is_loopback() => return Err(Refusal::NotLoopback),
        Some(_) => {}
    }
    if !host_ok(&sh.hosts, parts) {
        return Err(Refusal::Host);
    }
    if parts.headers.contains_key(ORIGIN) {
        return Err(Refusal::Origin);
    }
    if parts
        .headers
        .keys()
        .any(|k| k.as_str().starts_with("sec-fetch-"))
    {
        return Err(Refusal::FetchMetadata);
    }
    if parts.uri.path() != MCP_PATH || parts.uri.query().is_some() {
        return Err(Refusal::NotFound);
    }
    if parts.method != Method::POST {
        return Err(Refusal::Method);
    }
    if !content_type_ok(&parts.headers) {
        return Err(Refusal::ContentType);
    }
    if !accept_ok(&parts.headers) {
        return Err(Refusal::Accept);
    }
    if !protocol_version_ok(&parts.headers) {
        return Err(Refusal::ProtocolVersion);
    }
    if !length_ok(&parts.headers, sh.limits.max_body_bytes) {
        return Err(Refusal::BodyLength);
    }
    Ok(())
}

async fn handle(State(sh): State<Arc<Shared>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    if let Err(r) = pre_auth(&sh, &parts) {
        return refusal_response(r);
    }
    let authed = match sh
        .state
        .registry
        .authenticate(bearer(&parts.headers), OffsetDateTime::now_utc())
    {
        Ok(a) => a,
        Err(class) => {
            sh.state.audit_auth_failed(class);
            return unauthorized();
        }
    };
    // Held until the answer is built **and** until the tool's detached work ends (a share goes
    // with it, `backend::CALL_HOLD`): a `504` or a closed connection never frees a place while
    // that work still runs, so orphaned work stays within these limits.
    let Ok(global) = sh.global.clone().try_acquire_owned() else {
        sh.state.audit_rate_limited(RateLimitKind::Global);
        return too_many();
    };
    let Ok(mine) = authed.in_flight.clone().try_acquire_owned() else {
        sh.state.audit_rate_limited(RateLimitKind::TokenInFlight);
        return too_many();
    };
    let hold: Arc<dyn std::any::Any + Send + Sync> = Arc::new((global, mine));
    if !sh.per_token.take(authed.key, Instant::now()) {
        sh.state.audit_rate_limited(RateLimitKind::TokenRate);
        return too_many();
    }
    let binding = authed.binding;
    let work = async {
        // Streamed and cut at the limit, whatever `Content-Length` said (or if it was absent).
        let Ok(bytes) = axum::body::to_bytes(body, sh.limits.max_body_bytes).await else {
            return refusal_response(Refusal::BodyLength);
        };
        reply_response(jsonrpc::handle(&sh.state, &binding, &bytes).await)
    };
    let work = super::backend::CALL_HOLD.scope(hold, work);
    match tokio::time::timeout(sh.limits.call_timeout, work).await {
        Ok(r) => r,
        Err(_) => {
            tracing::info!("mcp request timed out");
            timed_out()
        }
    }
}
