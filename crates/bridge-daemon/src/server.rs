//! TLS accept loop + per-connection hyper HTTP/1.1 serving (with upgrades for WebSocket).

use std::future::Future;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::{Json, Router};
use bridge_protocol::pairing::PairingErrorBody;
use bridge_security::device_cert::DevicePrincipal;
use hyper::Request;
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::ServerConfig;
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

use crate::conns::RegisterError;
use crate::hooks::{HookPoint, Hooks};
use crate::netpolicy::{
    Rate, Refusal, SERVICE_REQUEST_TIMEOUT, SourceGate, SourceLimits, SourceTicket, Sources,
    Windowed, canonical, source_key,
};
use crate::state::BridgeState;

/// Pause after a failed `accept()` (e.g. EMFILE) so the loop does not spin at 100% CPU.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

/// Also bounds keep-alive idle time: hyper (1.13) arms this timer whenever it waits for the next
/// request head, including on an idle keep-alive connection.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Authenticated TLS principal of the connection, inserted into every request's extensions by
/// the service listener. Handlers never derive identity from request content.
#[derive(Debug, Clone)]
pub struct AuthedConn {
    pub principal: DevicePrincipal,
}

/// The listener's per-connection slot, exposed to handlers through request extensions.
///
/// hyper's connection future completes as soon as an upgrade is handed off, so a permit held by
/// the connection task alone would be released while the WebSocket lives on. The upgrade handler
/// [`take`](Self::take)s the permit and keeps it for the WebSocket's lifetime instead.
#[derive(Clone)]
pub struct ConnPermit(Arc<Mutex<Option<ConnSlot>>>);

/// The listener slot and the source's place ([`SourceTicket`]) of one connection. Holding it
/// keeps both; a WebSocket holds it for its whole life, so it counts for its source too.
pub struct ConnSlot {
    _permit: OwnedSemaphorePermit,
    _source: Option<SourceTicket>,
}

impl ConnPermit {
    #[cfg(test)]
    fn new(p: OwnedSemaphorePermit) -> Self {
        Self::with_source(p, None)
    }

    fn with_source(p: OwnedSemaphorePermit, source: Option<SourceTicket>) -> Self {
        Self(Arc::new(Mutex::new(Some(ConnSlot {
            _permit: p,
            _source: source,
        }))))
    }

    pub fn take(&self) -> Option<ConnSlot> {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).take()
    }
}

/// The source address of the connection a request came on (canonical: an IPv4-mapped address
/// as IPv4), in every request's extensions. The pairing listener counts wrong tokens by it.
#[derive(Debug, Clone, Copy)]
pub struct PeerIp(pub IpAddr);

#[derive(Clone)]
pub enum ListenerKind {
    Service(Arc<BridgeState>),
    Pairing,
}

/// How a listener stops. Both stop accepting at once.
#[derive(Clone)]
pub struct ListenerStop {
    /// Immediate: every connection is dropped, even in the middle of a response.
    pub cut: CancellationToken,
    /// Graceful: requests in progress get up to `drain_timeout` to finish. Idle connections and
    /// unfinished handshakes are dropped at once. A child of `cut`, so `cut` implies it.
    pub drain: CancellationToken,
}

impl ListenerStop {
    pub fn new(cut: CancellationToken) -> Self {
        let drain = cut.child_token();
        Self { cut, drain }
    }
}

pub struct ListenerLimits {
    /// For [`ListenerStop::drain`].
    pub drain_timeout: Duration,
    pub max_connections: usize,
    pub handshake_timeout: Duration,
    /// Total time allowed to produce a response, body read included (slow-body clients).
    /// The pairing listener answers `408` in the pairing error format after it; `None` there
    /// means unbounded. The service listener never takes longer than
    /// [`SERVICE_REQUEST_TIMEOUT`], whatever is set here, and answers a bare `408`.
    pub request_timeout: Option<Duration>,
    /// How much each source may connect ([`crate::netpolicy`]).
    pub sources: SourceLimits,
    /// Which sources may connect at all: [`Sources::Internet`] only while internet access is on.
    pub accept: Sources,
}

/// What the answer to a request that ran out of time looks like.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TimeoutAnswer {
    /// `408 {"error":"pairing.timeout"}`.
    Pairing,
    /// A bare `408`.
    Service,
}

/// The per-request limits of one listener, shared by all its connections: the time a request
/// may take, and the requests of one source ([`source_key`]) in a window
/// ([`SourceLimits::per_source_requests`]).
#[derive(Clone)]
struct RequestLimits {
    timeout: Option<(Duration, TimeoutAnswer)>,
    per_source: Arc<Windowed<IpAddr>>,
    exempt_loopback: bool,
}

impl RequestLimits {
    fn new(kind: &ListenerKind, limits: &ListenerLimits) -> Self {
        let timeout = match kind {
            ListenerKind::Service(_) => {
                let t = limits
                    .request_timeout
                    .map_or(SERVICE_REQUEST_TIMEOUT, |t| t.min(SERVICE_REQUEST_TIMEOUT));
                Some((t, TimeoutAnswer::Service))
            }
            ListenerKind::Pairing => limits.request_timeout.map(|t| (t, TimeoutAnswer::Pairing)),
        };
        Self::with(limits.sources, timeout)
    }

    fn with(sources: SourceLimits, timeout: Option<(Duration, TimeoutAnswer)>) -> Self {
        Self {
            timeout,
            per_source: Arc::new(Windowed::new(Rate {
                max: sources.per_source_requests,
                window: sources.window,
            })),
            exempt_loopback: sources.exempt_loopback,
        }
    }

    /// Counts one request of `peer`. `false`: answer `429 rate.limited`, nothing else.
    fn allows(&self, peer: IpAddr, now: Instant) -> bool {
        (self.exempt_loopback && peer.is_loopback()) || self.per_source.take(source_key(peer), now)
    }
}

fn error_response(status: StatusCode, code: &str) -> axum::response::Response {
    let body = Json(PairingErrorBody { error: code.into() });
    (status, body).into_response()
}

/// Wait for the next accepted item. Accept errors (EMFILE, ENFILE, ...) are logged and followed
/// by a short backoff instead of an immediate retry. `None` once `shutdown` fires.
async fn accept_next<T, F, Fut>(
    mut accept: F,
    shutdown: &CancellationToken,
    label: &str,
) -> Option<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = std::io::Result<T>>,
{
    loop {
        let r = tokio::select! {
            _ = shutdown.cancelled() => return None,
            r = accept() => r,
        };
        match r {
            Ok(v) => return Some(v),
            Err(e) => {
                tracing::warn!(listener = label, error = %e, "accept failed; backing off");
                tokio::select! {
                    _ = shutdown.cancelled() => return None,
                    _ = tokio::time::sleep(ACCEPT_ERROR_BACKOFF) => {}
                }
            }
        }
    }
}

/// Returns once the listening socket is closed and every connection has ended. That takes at most
/// about `drain_timeout`, or no time after a cut. WebSockets hold their slots too. They end
/// through their own guard, not through `stop`.
pub async fn serve(
    listener: TcpListener,
    tls: Arc<ServerConfig>,
    router: Router,
    kind: ListenerKind,
    limits: ListenerLimits,
    stop: ListenerStop,
) {
    let acceptor = TlsAcceptor::from(tls);
    let sem = Arc::new(Semaphore::new(limits.max_connections));
    let label = match kind {
        ListenerKind::Service(_) => "service",
        ListenerKind::Pairing => "pairing",
    };
    let gate = SourceGate::new(limits.sources, limits.accept);
    let requests = RequestLimits::new(&kind, &limits);
    // Refusals are logged at most once per period and reason, with the number left out.
    let refused = |why: Refusal, peer: IpAddr| {
        if let Some(skipped) = gate.should_log(why, Instant::now()) {
            tracing::warn!(listener = label, %peer, reason = why.as_str(), skipped, "connection refused");
        }
    };
    while let Some((tcp, peer)) = accept_next(|| listener.accept(), &stop.drain, label).await {
        let peer_ip = canonical(peer.ip());
        // Before anything else, TLS included: only sources on this PC's own networks (and
        // public ones while the owner has internet access on).
        let source = match gate.admit(peer_ip, Instant::now()) {
            Ok(t) => t,
            Err(why) => {
                drop(tcp);
                refused(why, peer_ip);
                continue;
            }
        };
        if let ListenerKind::Service(st) = &kind
            && st.is_emergency_locked()
        {
            refused(Refusal::EmergencyLocked, peer_ip);
            continue;
        }
        let Ok(permit) = sem.clone().try_acquire_owned() else {
            refused(Refusal::ListenerFull, peer_ip);
            continue;
        };
        let acceptor = acceptor.clone();
        let router = router.clone();
        let kind = kind.clone();
        let stop = stop.clone();
        let hs_timeout = limits.handshake_timeout;
        let requests = requests.clone();
        tokio::spawn(async move {
            let mut source = source;
            let handshake = tokio::select! {
                biased;
                _ = stop.drain.cancelled() => return,
                r = tokio::time::timeout(hs_timeout, acceptor.accept(tcp)) => r,
            };
            // Authenticated or not, its pre-auth place is free from here on.
            source.handshake_done();
            // Released when this task ends unless a WebSocket upgrade took it over.
            let permit = ConnPermit::with_source(permit, Some(source));
            // Dropped after the connection itself, so that a free slot means a closed socket.
            let _slot = permit.clone();
            let tls = match handshake {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    tracing::info!(listener = label, %peer, error = %e, "tls handshake rejected");
                    if let ListenerKind::Service(st) = &kind {
                        st.refusals
                            .note(crate::refusals::RefusedReason::Tls, peer_ip);
                    }
                    return;
                }
                Err(_) => {
                    tracing::info!(listener = label, %peer, "tls handshake timeout");
                    if let ListenerKind::Service(st) = &kind {
                        st.refusals
                            .note(crate::refusals::RefusedReason::TlsTimeout, peer_ip);
                    }
                    return;
                }
            };
            match kind {
                ListenerKind::Service(state) => {
                    let Some(principal) = tls
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|c| c.first())
                        .and_then(|der| DevicePrincipal::from_cert_der(der).ok())
                    else {
                        // Unreachable with the mandatory verifier; fail closed anyway.
                        return;
                    };
                    // Register first, then check: an emergency lock that lands after the
                    // registration cuts this connection; one that landed before is seen by
                    // `register` (refused) or `authorize`.
                    let guard = match state.conns.register(&principal.device_id) {
                        Ok(g) => g,
                        Err(RegisterError::TooManyConnections) => {
                            tracing::info!(%peer, device = %principal.device_id, "connection refused: per-device limit");
                            return;
                        }
                        Err(_) => return,
                    };
                    if let Err(e) = state.authorize(&principal, OffsetDateTime::now_utc()) {
                        if let Some(reason) = crate::refusals::RefusedReason::of_access(e) {
                            state.refusals.note(reason, peer_ip);
                        }
                        return;
                    }
                    tracing::info!(%peer, device = %principal.device_id, "device connected");
                    let cancel = guard.token.clone();
                    let authed = AuthedConn {
                        principal: principal.clone(),
                    };
                    let serving = serve_http(
                        tls,
                        router,
                        Some(authed),
                        permit,
                        peer_ip,
                        requests,
                        cancel,
                        stop,
                        state.hooks.clone(),
                    );
                    // While a response is blocked, no request gets to the per-request check, so
                    // an expired device would keep its connection. Dropping `serving` drops the
                    // socket without waiting for the client. After an upgrade, `serving` has
                    // ended and the WebSocket watches for itself.
                    tokio::select! {
                        biased;
                        e = state.access_lost(&principal, tokio::time::Instant::now()) => {
                            tracing::info!(%peer, device = %principal.device_id, reason = %e, "dropping connection (recheck)");
                        }
                        _ = serving => {}
                    }
                    drop(guard);
                }
                ListenerKind::Pairing => {
                    serve_http(
                        tls,
                        router,
                        None,
                        permit,
                        peer_ip,
                        requests,
                        CancellationToken::new(),
                        stop,
                        Hooks::default(),
                    )
                    .await;
                }
            }
        });
    }
    drop(listener);
    // Every connection holds one slot, so holding all of them means that all have ended.
    let slots = u32::try_from(limits.max_connections).unwrap_or(u32::MAX);
    let drained = tokio::select! {
        biased;
        _ = stop.cut.cancelled() => false,
        r = tokio::time::timeout(limits.drain_timeout, sem.acquire_many(slots)) => r.is_ok(),
    };
    if !drained {
        stop.cut.cancel();
        let _ = sem.acquire_many(slots).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn serve_http<IO>(
    io: IO,
    router: Router,
    authed: Option<AuthedConn>,
    permit: ConnPermit,
    peer: IpAddr,
    requests: RequestLimits,
    cancel: CancellationToken,
    stop: ListenerStop,
    hooks: Hooks,
) where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // hyper can handle several requests in one poll, without giving way to the checks below.
    let cut = {
        let (cancel, stop) = (cancel.clone(), stop.cut.clone());
        move || cancel.is_cancelled() || stop.is_cancelled()
    };
    let svc = hyper::service::service_fn(move |mut req: Request<Incoming>| {
        let cut = cut.clone();
        let hooks = hooks.clone();
        // Counted when hyper hands the request over, before any handler sees it. A refused one
        // is answered without being routed (its body is never read).
        let allowed = requests.allows(peer, Instant::now());
        let timeout = requests.timeout;
        if let Some(a) = &authed {
            req.extensions_mut().insert(a.clone());
        }
        req.extensions_mut().insert(permit.clone());
        req.extensions_mut().insert(PeerIp(peer));
        let fut = router.clone().oneshot(req);
        async move {
            if cut() {
                // Never answered: the connection is dropped right after this poll.
                return std::future::pending().await;
            }
            let response = match timeout {
                _ if !allowed => {
                    drop(fut);
                    let code = bridge_protocol::ErrorCode::RateLimited.as_str();
                    Ok(error_response(StatusCode::TOO_MANY_REQUESTS, code))
                }
                None => fut.await,
                Some((t, answer)) => match tokio::time::timeout(t, fut).await {
                    Ok(r) => r,
                    Err(_) => Ok(match answer {
                        TimeoutAnswer::Pairing => {
                            error_response(StatusCode::REQUEST_TIMEOUT, "pairing.timeout")
                        }
                        TimeoutAnswer::Service => StatusCode::REQUEST_TIMEOUT.into_response(),
                    }),
                },
            };
            hooks.sync(HookPoint::HttpHandled);
            if cut() {
                return std::future::pending().await;
            }
            response
        }
    });
    let conn = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .max_buf_size(64 * 1024)
        .serve_connection(TokioIo::new(io), svc)
        .with_upgrades();
    tokio::pin!(conn);
    // `biased`: once cut, the connection is not even polled again.
    tokio::select! {
        biased;
        _ = cancel.cancelled() => return,
        _ = stop.cut.cancelled() => return,
        _ = stop.drain.cancelled() => {}
        _ = &mut conn => return,
    }
    conn.as_mut().graceful_shutdown();
    tokio::select! {
        biased;
        _ = cancel.cancelled() => {}
        _ = stop.cut.cancelled() => {}
        _ = &mut conn => {}
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::conns::StartValues;
    use crate::saves::Saves;
    use bridge_security::identity::BridgeIdentity;
    use bridge_security::registry::DeviceRecord;
    use rcgen::PublicKeyData;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// The client does not read, so the bridge cannot finish its response to an upgrade (101).
    /// At that point the WebSocket has its slot and the listener's, but nothing watches it yet.
    /// A cut must still free both at once. (This uses a pipe with a tiny buffer instead of a
    /// socket, because no OS buffer is small enough to hold back such a short response.)
    #[tokio::test]
    async fn a_stuck_upgrade_response_does_not_hold_up_a_cut() {
        for how in ["lock", "revoke", "stop"] {
            let now = OffsetDateTime::now_utc();
            let identity = Arc::new(BridgeIdentity::generate(&[], now).unwrap());
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let spki = key.subject_public_key_info();
            let spki = rcgen::SubjectPublicKeyInfo::from_der(&spki).unwrap();
            let id = uuid::Uuid::new_v4().to_string();
            let not_after = now + time::Duration::days(1);
            let issued = identity.device_ca();
            let issued = issued
                .issue_with_validity(&id, &spki, now - time::Duration::hours(1), not_after)
                .unwrap();
            let device = DeviceRecord {
                device_id: id.clone(),
                name: "phone".into(),
                platform: "android".into(),
                cert_serial_hex: issued.serial_hex.clone(),
                not_after,
                registered_at: now,
                revoked_at: None,
                permissions: Default::default(),
                device_spki_fingerprint: None,
            };
            let start = StartValues::fixed(1, 1);
            let (saves, registry, conns) = Saves::new(vec![device], false, start);
            let state = BridgeState::new(Default::default(), identity, registry, conns);
            let state = Arc::new(state);

            let slots = Arc::new(Semaphore::new(1));
            let permit = ConnPermit::new(slots.clone().try_acquire_owned().unwrap());
            let guard = state.conns.register(&id).unwrap();
            let authed = AuthedConn {
                principal: DevicePrincipal::from_cert_der(&issued.cert_der).unwrap(),
            };
            let (mut client, io) = tokio::io::duplex(16);
            let router = crate::service::router(state.clone());
            let serving = tokio::spawn(async move {
                let cancel = guard.token.clone();
                let stop = ListenerStop::new(CancellationToken::new());
                let hooks = Hooks::default();
                let peer = IpAddr::from([127, 0, 0, 1]);
                serve_http(
                    io,
                    router,
                    Some(authed),
                    permit,
                    peer,
                    RequestLimits::with(SourceLimits::SERVICE, None),
                    cancel,
                    stop,
                    hooks,
                )
                .await;
                drop(guard);
            });
            let request = b"GET /v1/ws HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\n\
                Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
                Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
            client.write_all(request).await.unwrap();
            let wait_for = async |connections| {
                let reached = async {
                    while state.conns.count() != connections {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                };
                let result = tokio::time::timeout(Duration::from_secs(2), reached).await;
                assert!(result.is_ok(), "{how}: never had {connections} connections");
            };
            // The connection and its WebSocket. It stays like that.
            wait_for(2).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(!serving.is_finished() && state.conns.count() == 2, "{how}");
            assert_eq!(slots.available_permits(), 0);

            match how {
                "lock" => drop(saves.apply_lock().1.cut()),
                "revoke" => drop(saves.apply_revocation(&id, now, None, None).cut.cut()),
                _ => saves.stop_connections(),
            }
            wait_for(0).await;
            let free = tokio::time::timeout(Duration::from_secs(2), slots.acquire()).await;
            assert!(free.is_ok(), "{how}: the listener slot is not free");
            serving.await.unwrap();
            let mut response = String::new();
            client.read_to_string(&mut response).await.unwrap();
            assert!(
                response.len() <= 16,
                "{how}: sent after the cut: {response}"
            );
        }
    }

    /// Serves one connection from `peer` with `requests`, sends `input`, and returns everything
    /// that comes back until the bridge closes the connection.
    async fn exchange(router: Router, requests: RequestLimits, peer: &str, input: &str) -> String {
        let (mut client, io) = tokio::io::duplex(64 * 1024);
        let permit = Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap();
        let serving = tokio::spawn(serve_http(
            io,
            router,
            None,
            ConnPermit::new(permit),
            peer.parse().unwrap(),
            requests,
            CancellationToken::new(),
            ListenerStop::new(CancellationToken::new()),
            Hooks::default(),
        ));
        client.write_all(input.as_bytes()).await.unwrap();
        let mut out = String::new();
        let read = client.read_to_string(&mut out);
        tokio::time::timeout(Duration::from_secs(5), read)
            .await
            .expect("the connection never ended")
            .unwrap();
        serving.await.unwrap();
        out
    }

    fn test_router() -> Router {
        Router::new()
            .route("/fast", axum::routing::get(|| async { "ok" }))
            .route(
                "/slow",
                axum::routing::get(|| async {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    "late"
                }),
            )
    }

    const KEEP: &str = "GET /fast HTTP/1.1\r\nHost: x\r\n\r\n";
    const LAST: &str = "GET /fast HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";

    /// C5: requests of one source count over all its connections (keep-alive included) and are
    /// answered `429 rate.limited` past the share, without reaching a handler. Other sources and
    /// (when exempt) loopback are not affected; a public IPv6 host counts as its /64.
    #[tokio::test]
    async fn requests_are_limited_per_source_over_all_connections() {
        let sources = SourceLimits {
            per_source_requests: 2,
            exempt_loopback: false,
            ..SourceLimits::SERVICE
        };
        let limits = RequestLimits::with(sources, None);
        let out = exchange(
            test_router(),
            limits.clone(),
            "192.168.0.5",
            &[KEEP, KEEP, LAST].concat(),
        )
        .await;
        assert_eq!(out.matches("HTTP/1.1 200").count(), 2, "{out}");
        assert_eq!(out.matches("HTTP/1.1 429").count(), 1, "{out}");
        assert!(out.contains(r#"{"error":"rate.limited"}"#), "{out}");
        // A new connection of the same source has no share left.
        let again = exchange(test_router(), limits.clone(), "192.168.0.5", LAST).await;
        assert!(again.starts_with("HTTP/1.1 429"), "{again}");
        // Another source has its own; one /64 is one source.
        let other = exchange(test_router(), limits.clone(), "192.168.0.6", LAST).await;
        assert!(other.starts_with("HTTP/1.1 200"), "{other}");
        for peer in ["2001:db8:1:2::1", "2001:db8:1:2::2"] {
            let out = exchange(test_router(), limits.clone(), peer, LAST).await;
            assert!(out.starts_with("HTTP/1.1 200"), "{peer}: {out}");
        }
        let third = exchange(test_router(), limits.clone(), "2001:db8:1:2::3", LAST).await;
        assert!(third.starts_with("HTTP/1.1 429"), "{third}");
        // Loopback counts only when it is not exempt.
        let exempt = RequestLimits::with(
            SourceLimits {
                per_source_requests: 1,
                ..SourceLimits::SERVICE
            },
            None,
        );
        let out = exchange(
            test_router(),
            exempt,
            "127.0.0.1",
            &[KEEP, KEEP, LAST].concat(),
        )
        .await;
        assert_eq!(out.matches("HTTP/1.1 200").count(), 3, "{out}");
    }

    /// C5: the service listener bounds the time of every request (a bare `408`); the pairing
    /// listener keeps its own answer. The service bound is never looser than
    /// `SERVICE_REQUEST_TIMEOUT`, whatever the listener's limits say.
    #[tokio::test]
    async fn a_slow_request_ends_with_408() {
        let slow = "GET /slow HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
        let t = Some((Duration::from_millis(200), TimeoutAnswer::Service));
        let out = exchange(
            test_router(),
            RequestLimits::with(SourceLimits::SERVICE, t),
            "192.168.0.5",
            slow,
        )
        .await;
        assert!(out.starts_with("HTTP/1.1 408"), "{out}");
        assert!(!out.contains("late"), "{out}");
        let t = Some((Duration::from_millis(200), TimeoutAnswer::Pairing));
        let out = exchange(
            test_router(),
            RequestLimits::with(SourceLimits::PAIRING, t),
            "192.168.0.5",
            slow,
        )
        .await;
        assert!(out.starts_with("HTTP/1.1 408"), "{out}");
        assert!(out.contains(r#"{"error":"pairing.timeout"}"#), "{out}");

        let limits = |request_timeout| ListenerLimits {
            drain_timeout: Duration::ZERO,
            max_connections: 1,
            handshake_timeout: Duration::from_secs(1),
            request_timeout,
            sources: SourceLimits::SERVICE,
            accept: Sources::Local,
        };
        let (state, _saves) = {
            let now = OffsetDateTime::now_utc();
            let identity = Arc::new(BridgeIdentity::generate(&[], now).unwrap());
            let (saves, registry, conns) = Saves::new(vec![], false, StartValues::fixed(1, 1));
            let state = BridgeState::new(Default::default(), identity, registry, conns);
            (Arc::new(state), saves)
        };
        let service = ListenerKind::Service(state);
        for (set, expected) in [
            (None, SERVICE_REQUEST_TIMEOUT),
            (Some(Duration::from_secs(3600)), SERVICE_REQUEST_TIMEOUT),
            (Some(Duration::from_secs(1)), Duration::from_secs(1)),
        ] {
            let got = RequestLimits::new(&service, &limits(set)).timeout;
            assert_eq!(got, Some((expected, TimeoutAnswer::Service)));
        }
        let got = RequestLimits::new(&ListenerKind::Pairing, &limits(None)).timeout;
        assert_eq!(got, None);
    }

    /// L3: a listener whose `accept()` keeps failing (EMFILE) must back off, not spin.
    #[tokio::test]
    async fn accept_errors_back_off() {
        let calls = Arc::new(AtomicUsize::new(0));
        let shutdown = CancellationToken::new();
        let (c, s) = (calls.clone(), shutdown.clone());
        let accept = move || {
            let n = c.fetch_add(1, Ordering::SeqCst);
            // Safety valve so a regression ends the test instead of hanging it.
            if n >= 1000 {
                s.cancel();
            }
            async { Err::<(), _>(std::io::Error::other("EMFILE")) }
        };
        let stopper = shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(350)).await;
            stopper.cancel();
        });
        assert!(accept_next(accept, &shutdown, "test").await.is_none());
        let n = calls.load(Ordering::SeqCst);
        assert!(n <= 6, "accept retried {n} times in 350 ms");
    }
}
