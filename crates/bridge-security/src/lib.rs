//! AGETTALK Bridge security core.
//!
//! Module map (each owns one security responsibility; see docs/security/SECURITY_REQUIREMENTS.md):
//! - [`fingerprint`]  server identity pin = `sha256:` + base64url(SHA-256(SPKI DER))
//! - [`identity`]     server TLS key and Device CA key (separate keys)
//! - [`device_cert`]  CSR proof-of-possession check, device cert issuance, principal extraction
//! - [`registry`]     registered devices, revocation, expiry, serial binding, grace certificate
//! - [`renewal`]      device certificate renewal checks (same key, window, rate limit)
//! - [`pairing`]      one-time pairing tokens, SAS, PC-side approval
//! - [`tls`]          rustls configs (TLS 1.3 only, no resumption), client-cert verifier
//!   that re-checks the registry, SPKI-pinning server verifier for clients
//! - [`approval`]     approval engine (digest binding, one-time CAS consumption)
//! - [`dedupe`]       clientRequestId de-duplication
//! - [`update`]       signed update manifest verification (anti-rollback)
//! - [`safe_path`]    filename sanitizing and handle-verified file opening under a root
//!
//! Storage note: every store in this crate is **in-memory**. Nothing is persisted and there is
//! no database encryption yet (SQLCipher evaluation is pending; see docs/adr).

// `test-hooks` must never be in a build that ships. Like in `bridge-storage`, the release profile
// refuses it, which relies on `debug_assertions`.
#[cfg(all(feature = "test-hooks", not(debug_assertions)))]
compile_error!(
    "bridge-security: the `test-hooks` feature must not be enabled in a release build \
     (debug_assertions is off). Run tests without --release"
);

pub mod approval;
pub mod dedupe;
pub mod device_cert;
pub mod fingerprint;
pub mod identity;
pub mod pairing;
pub mod registry;
pub mod renewal;
pub mod rng;
pub mod safe_path;
pub mod sas;
pub mod tls;
pub mod update;

/// Install-independent policy constants.
pub mod policy {
    use std::time::Duration;

    /// Device certificate lifetime (PROTOCOL.md §1.2).
    pub const DEVICE_CERT_LIFETIME: Duration = Duration::from_secs(90 * 24 * 3600);
    /// Renewal window before expiry (PROTOCOL.md §1.3): a device may renew only this close to
    /// the notAfter of the certificate it connects with.
    pub const DEVICE_CERT_RENEW_WINDOW: Duration = Duration::from_secs(14 * 24 * 3600);
    /// Renewal attempts per device within [`RENEW_RATE_WINDOW`] (SEC-RENEW-06). Enough for a
    /// lost answer and a retry or two; each attempt makes the Device CA sign.
    pub const RENEW_MAX_ATTEMPTS: usize = 4;
    pub const RENEW_RATE_WINDOW: Duration = Duration::from_secs(24 * 3600);
    /// Pairing token / pairing listener lifetime.
    pub const PAIRING_TTL: Duration = Duration::from_secs(120);
    /// Replays of the pairing token before the pairing session is terminated. Wrong tokens never
    /// count (SEC-DOS-04, `pairing.rs`).
    pub const PAIRING_MAX_FAILURES: u32 = 5;
    /// How long the response with the certificate can be fetched again after it was first built,
    /// within the session's own limit. Covers the phone's 20 s call limit, its 2 s poll interval
    /// and a new connection.
    pub const RESULT_REPEAT_WINDOW: Duration = Duration::from_secs(30);
    /// How often that response can be repeated after the first one: 2 repeats, so at most 3
    /// responses in total.
    pub const RESULT_MAX_REPEATS: u32 = 2;
    /// Upper bound for periodic re-validation of long-lived connections.
    pub const CONNECTION_RECHECK_INTERVAL: Duration = Duration::from_secs(30);
    /// clientRequestId retention.
    pub const DEDUPE_RETENTION: Duration = Duration::from_secs(24 * 3600);
}
