//! Pairing router: exposes ONLY the three `/pair/v1/*` routes below. Built as a separate Router with no access to the
//! service handlers or to `BridgeState`; it only holds the pairing manager and a read-only
//! emergency-lock probe.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use bridge_protocol::limits::MAX_PAIRING_BODY_BYTES;
use bridge_protocol::pairing::{CsrRequest, PairingErrorBody, RevealRequest};
use bridge_protocol::{ErrorCode, check_json_depth};
use bridge_security::pairing::{PairingError, PairingManager};
use serde::de::DeserializeOwned;
use time::OffsetDateTime;

use crate::hooks::{HookPoint, Hooks};
use crate::netpolicy::PairingFailures;
use crate::server::PeerIp;

pub const TOKEN_HEADER: &str = "x-agettalk-pairing-token";

/// Returns true while the emergency lock is active.
pub type LockProbe = Arc<dyn Fn() -> bool + Send + Sync>;

/// `exempt_loopback`: whether wrong tokens from loopback (this PC) go uncounted, as the
/// listener's [`crate::netpolicy::SourceLimits::exempt_loopback`].
pub fn router(
    mgr: Arc<PairingManager>,
    locked: LockProbe,
    hooks: Hooks,
    exempt_loopback: bool,
) -> Router {
    Router::new()
        .route("/pair/v1/csr", post(submit_csr))
        .route("/pair/v1/reveal", post(reveal))
        .route("/pair/v1/status/{pairing_id}", get(status))
        .fallback(|| async { StatusCode::NOT_FOUND })
        .layer(DefaultBodyLimit::max(MAX_PAIRING_BODY_BYTES))
        // Defense in depth: emergency lock also closes the listener, but any request that still
        // reaches a handler is refused before the pairing manager is touched.
        .layer(middleware::from_fn_with_state(locked, lock_layer))
        // Outside the lock check: a source that used up its share of wrong tokens never reaches
        // anything (see `netpolicy::PairingFailures`). One per router, so per pairing listener.
        .layer(middleware::from_fn_with_state(
            PairingFailures::new(exempt_loopback),
            source_layer,
        ))
        .layer(axum::Extension(hooks))
        .with_state(mgr)
}

/// Every `401` (a wrong or mismatched token) but a replay of the right token
/// ([`PairingError::is_token_replay`], counted by the session's own lockout) counts against the
/// request's source
/// ([`crate::netpolicy::source_key`]). A source with
/// [`crate::netpolicy::PAIRING_FAILURES_PER_SOURCE`] of them gets `429` from then on, and the
/// pairing manager never sees its requests. Wrong tokens never end the session anyway
/// (SEC-DOS-04); this keeps a guessing host from flooding the manager and the log, and the
/// session's total is only counted for a warning. Each request takes its place before it goes
/// on (failures plus requests in flight stay below the share), so requests sent at the same time
/// can't count more failures together; the place is given back unless the answer is `401`, also
/// when the request is cancelled. A request without a known source (never on a real listener) is
/// let through.
async fn source_layer(
    State(failures): State<Arc<PairingFailures>>,
    req: Request,
    next: Next,
) -> Response {
    let attempt = match req.extensions().get::<PeerIp>() {
        Some(PeerIp(ip)) => match failures.reserve(*ip) {
            Some(a) => Some(a),
            None => {
                return err(
                    StatusCode::TOO_MANY_REQUESTS,
                    ErrorCode::RateLimited.as_str(),
                );
            }
        },
        None => None,
    };
    let response = next.run(req).await;
    if response.status() == StatusCode::UNAUTHORIZED
        && response.extensions().get::<TokenReplay>().is_none()
        && let Some(a) = attempt
    {
        a.failed();
    }
    response
}

/// Marks a `401` that answered a replay of the right token ([`PairingError::is_token_replay`]):
/// [`source_layer`] gives its place back instead of counting a wrong token. Never sent.
#[derive(Debug, Clone, Copy)]
struct TokenReplay;

async fn lock_layer(State(locked): State<LockProbe>, req: Request, next: Next) -> Response {
    if locked() {
        tracing::info!("pairing request refused: emergency lock active");
        return err(
            StatusCode::SERVICE_UNAVAILABLE,
            ErrorCode::EmergencyLocked.as_str(),
        );
    }
    next.run(req).await
}

fn err(status: StatusCode, code: &str) -> Response {
    (status, Json(PairingErrorBody { error: code.into() })).into_response()
}

fn map_err(e: &PairingError) -> Response {
    // Logged without any token material.
    tracing::info!(error = %e, "pairing request rejected");
    let mut response = match e {
        PairingError::Unauthorized => err(StatusCode::UNAUTHORIZED, "pairing.unauthorized"),
        PairingError::AlreadyUsed => err(StatusCode::UNAUTHORIZED, "pairing.already_used"),
        PairingError::CommitmentMismatch => {
            err(StatusCode::UNAUTHORIZED, "pairing.commitment_mismatch")
        }
        PairingError::LockedOut => err(StatusCode::GONE, "pairing.locked_out"),
        PairingError::Closed | PairingError::Expired => err(StatusCode::GONE, "pairing.closed"),
        PairingError::Invalid | PairingError::Csr(_) => {
            err(StatusCode::BAD_REQUEST, "proto.invalid")
        }
        PairingError::NotFound | PairingError::NotPending | PairingError::NotRevealed => {
            err(StatusCode::NOT_FOUND, "pairing.not_found")
        }
        // The last two are PC-side errors and never reach this listener.
        PairingError::Internal | PairingError::Active | PairingError::NotDeliverable => {
            err(StatusCode::INTERNAL_SERVER_ERROR, "internal")
        }
    };
    if e.is_token_replay() {
        response.extensions_mut().insert(TokenReplay);
    }
    response
}

/// Strict parse. The error is dropped on purpose: it could quote the body.
fn parse<T: DeserializeOwned>(body: &[u8]) -> Option<T> {
    check_json_depth(body, 4).ok()?;
    serde_json::from_slice(body).ok()
}

/// A missing or unreadable token counts as a wrong one.
fn token(headers: &HeaderMap) -> &str {
    headers
        .get(TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

async fn submit_csr(State(mgr): State<Arc<PairingManager>>, body: Bytes) -> Response {
    let Some(req) = parse::<CsrRequest>(&body) else {
        return err(StatusCode::BAD_REQUEST, "proto.invalid");
    };
    match mgr.submit_csr(&req, OffsetDateTime::now_utc()) {
        Ok(r) => {
            tracing::info!(pairing_id = %r.pairing_id, "pairing CSR accepted; waiting for the phone's reveal");
            (StatusCode::OK, Json(r)).into_response()
        }
        Err(e) => map_err(&e),
    }
}

async fn reveal(
    State(mgr): State<Arc<PairingManager>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(req) = parse::<RevealRequest>(&body) else {
        return err(StatusCode::BAD_REQUEST, "proto.invalid");
    };
    match mgr.reveal(&req, token(&headers), OffsetDateTime::now_utc()) {
        Ok(r) => {
            tracing::info!("pairing reveal accepted");
            (StatusCode::OK, Json(r)).into_response()
        }
        Err(e) => map_err(&e),
    }
}

async fn status(
    State(mgr): State<Arc<PairingManager>>,
    Path(pairing_id): Path<String>,
    axum::Extension(hooks): axum::Extension<Hooks>,
    headers: HeaderMap,
) -> Response {
    let result = mgr.status(&pairing_id, token(&headers), OffsetDateTime::now_utc());
    hooks.at(HookPoint::StatusBuilt).await;
    match result {
        Ok(r) => (StatusCode::OK, Json(r)).into_response(),
        Err(e) => map_err(&e),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use axum::body::Body;
    use bridge_security::identity::BridgeIdentity;
    use tower::ServiceExt;

    use super::*;

    fn status_request(source: &str) -> Request {
        let mut req = Request::builder()
            .uri("/pair/v1/status/x")
            .header(TOKEN_HEADER, "wrong")
            .body(Body::empty())
            .unwrap();
        req.extensions_mut().insert(PeerIp(source.parse().unwrap()));
        req
    }

    async fn within<F: std::future::Future>(f: F) -> F::Output {
        tokio::time::timeout(Duration::from_secs(5), f)
            .await
            .expect("timed out")
    }

    /// L1: wrong tokens sent at the same time from one source never count more than its share.
    /// Two requests are held inside the handler (after the pairing manager has counted them);
    /// a third from the same source is answered `429` without reaching the manager, so one host
    /// can't end the owner's session alone however it times its requests.
    #[tokio::test]
    async fn concurrent_wrong_tokens_from_one_source_count_at_most_its_share() {
        let now = OffsetDateTime::now_utc();
        let identity = Arc::new(BridgeIdentity::generate(&[], now).unwrap());
        let mgr = Arc::new(PairingManager::new(
            identity,
            "wss://127.0.0.1:1/v1/ws".into(),
            Box::new(|_| true),
        ));
        let ticket = mgr.start(now).unwrap();
        let hooks = Hooks::default();
        let app = router(mgr.clone(), Arc::new(|| false), hooks.clone(), true);
        let mut held = Vec::new();
        let mut paused = Vec::new();
        for _ in 0..crate::netpolicy::PAIRING_FAILURES_PER_SOURCE {
            let mut pause = hooks.pause_next(HookPoint::StatusBuilt);
            let request = tokio::spawn(app.clone().oneshot(status_request("192.168.0.66")));
            within(&mut pause.reached).await.unwrap();
            held.push(request);
            paused.push(pause.release);
        }
        // Both are in flight: the source's share is taken.
        let third = within(app.clone().oneshot(status_request("192.168.0.66")))
            .await
            .unwrap();
        assert_eq!(third.status(), StatusCode::TOO_MANY_REQUESTS);
        // Another source still reaches the manager.
        let other = within(app.clone().oneshot(status_request("192.168.0.67")))
            .await
            .unwrap();
        assert_eq!(other.status(), StatusCode::UNAUTHORIZED);
        drop(paused);
        for request in held {
            let r = within(request).await.unwrap().unwrap();
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        }
        let after = app.clone().oneshot(status_request("192.168.0.66")).await;
        assert_eq!(after.unwrap().status(), StatusCode::TOO_MANY_REQUESTS);
        // Three failures in all: the session is still open.
        assert_eq!(mgr.active_session(now), Some(ticket.session_id));
    }

    /// SEC-DOS-04: wrong tokens from many sources, far more than the old limit of five, never end
    /// the owner's session; each source gets `429` after its share, and the right token still
    /// gets through afterwards.
    #[tokio::test]
    async fn wrong_tokens_from_many_sources_never_end_the_session() {
        let now = OffsetDateTime::now_utc();
        let identity = Arc::new(BridgeIdentity::generate(&[], now).unwrap());
        let mgr = Arc::new(PairingManager::new(
            identity,
            "wss://127.0.0.1:1/v1/ws".into(),
            Box::new(|_| true),
        ));
        let ticket = mgr.start(now).unwrap();
        let app = router(mgr.clone(), Arc::new(|| false), Hooks::default(), true);
        for n in 0..20 {
            let source = format!("192.168.1.{}", n + 10);
            for expected in [401, 401, 429] {
                let r = app.clone().oneshot(status_request(&source)).await.unwrap();
                assert_eq!(r.status().as_u16(), expected, "{source}");
            }
        }
        assert_eq!(mgr.active_session(now), Some(ticket.session_id));
        // The phone's own token still works: the status of an unknown id is `404`, not `401`.
        let mut req = Request::builder()
            .uri("/pair/v1/status/x")
            .header(TOKEN_HEADER, ticket.token.as_str())
            .body(Body::empty())
            .unwrap();
        req.extensions_mut()
            .insert(PeerIp("192.168.1.200".parse().unwrap()));
        let r = app.oneshot(req).await.unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    /// A4: the phone resending its CSR with the right token (a replay, `pairing.already_used`)
    /// never uses up its source's share of wrong tokens: its status polls go on. The session's
    /// own lockout still counts replays. Wrong tokens from the same source still use the share.
    #[tokio::test]
    async fn a_replay_of_the_right_token_is_not_a_wrong_token() {
        let now = OffsetDateTime::now_utc();
        let identity = Arc::new(BridgeIdentity::generate(&[], now).unwrap());
        let mgr = Arc::new(PairingManager::new(
            identity,
            "wss://127.0.0.1:1/v1/ws".into(),
            Box::new(|_| true),
        ));
        let ticket = mgr.start(now).unwrap();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let csr = rcgen::CertificateParams::new(vec![])
            .unwrap()
            .serialize_request(&key)
            .unwrap();
        let body = serde_json::to_vec(&CsrRequest {
            pairing_token: ticket.token.as_str().to_owned(),
            csr_der: bridge_security::rng::b64std(csr.der()),
            device_name: "phone".into(),
            platform: "android".into(),
            client_commitment: "A".repeat(43),
        })
        .unwrap();
        let app = router(mgr.clone(), Arc::new(|| false), Hooks::default(), true);
        let source = "203.0.113.20";
        let csr_request = || {
            let mut req = Request::builder()
                .method("POST")
                .uri("/pair/v1/csr")
                .header("content-type", "application/json")
                .body(Body::from(body.clone()))
                .unwrap();
            req.extensions_mut().insert(PeerIp(source.parse().unwrap()));
            req
        };
        let first = app.clone().oneshot(csr_request()).await.unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        // More replays than the share of wrong tokens: each one `401`, never `429`.
        let replays = crate::netpolicy::PAIRING_FAILURES_PER_SOURCE + 1;
        for _ in 0..replays {
            let r = app.clone().oneshot(csr_request()).await.unwrap();
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
            assert!(r.extensions().get::<TokenReplay>().is_some());
        }
        assert!(mgr.active_session(now).is_some());
        // Wrong tokens from that source still count: its share, then `429`.
        for expected in [401, 401, 429] {
            let r = app.clone().oneshot(status_request(source)).await.unwrap();
            assert_eq!(r.status().as_u16(), expected);
        }
    }

    /// A request that is cancelled (dropped) inside the handler gives its place back.
    #[tokio::test]
    async fn a_cancelled_request_gives_its_place_back() {
        let now = OffsetDateTime::now_utc();
        let identity = Arc::new(BridgeIdentity::generate(&[], now).unwrap());
        let mgr = Arc::new(PairingManager::new(
            identity,
            "wss://127.0.0.1:1/v1/ws".into(),
            Box::new(|_| true),
        ));
        let _ticket = mgr.start(now).unwrap();
        let hooks = Hooks::default();
        let app = router(mgr, Arc::new(|| false), hooks.clone(), true);
        for _ in 0..3 {
            let mut pause = hooks.pause_next(HookPoint::StatusBuilt);
            let request = tokio::spawn(app.clone().oneshot(status_request("192.168.0.66")));
            within(&mut pause.reached).await.unwrap();
            request.abort();
            let _ = request.await;
        }
        // Three cancelled, none counted.
        let r = app.oneshot(status_request("192.168.0.66")).await.unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }
}
