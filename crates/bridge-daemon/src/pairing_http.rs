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

pub const TOKEN_HEADER: &str = "x-agettalk-pairing-token";

/// Returns true while the emergency lock is active.
pub type LockProbe = Arc<dyn Fn() -> bool + Send + Sync>;

pub fn router(mgr: Arc<PairingManager>, locked: LockProbe, hooks: Hooks) -> Router {
    Router::new()
        .route("/pair/v1/csr", post(submit_csr))
        .route("/pair/v1/reveal", post(reveal))
        .route("/pair/v1/status/{pairing_id}", get(status))
        .fallback(|| async { StatusCode::NOT_FOUND })
        .layer(DefaultBodyLimit::max(MAX_PAIRING_BODY_BYTES))
        // Defense in depth: emergency lock also closes the listener, but any request that still
        // reaches a handler is refused before the pairing manager is touched.
        .layer(middleware::from_fn_with_state(locked, lock_layer))
        .layer(axum::Extension(hooks))
        .with_state(mgr)
}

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
    match e {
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
    }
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
