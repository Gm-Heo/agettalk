//! AGETTALK Bridge daemon library (the `agettalk-bridge` binary is a thin wrapper).
//!
//! Two network listeners, each with its own rustls `ServerConfig` and its own axum `Router`:
//! * **service** (`/v1/*`): TLS 1.3 + mandatory device client certificate, registry gate in the
//!   TLS verifier, again per HTTP request and per WebSocket command, periodic re-validation of
//!   long-lived WebSockets. A lock, revocation, expiry or shutdown drops them, even while a
//!   send is blocked; `service.rs` lists what can still arrive afterwards.
//! * **pairing** (`/pair/v1/*` only): opened on demand from the PC, closes after 120 s or when
//!   the pairing session ends; no client auth, token-based.
//!
//! Non-loopback binds are refused, except a private address of this PC when the owner has
//! switched same-network access on at the PC, or every address when the owner has switched
//! internet access on (owner decision 2026-12-08; both through `config::apply_saved`, off by
//! default). Sources on the PC's own networks (and public ones only with internet access) are
//! accepted, with per-source limits ([`netpolicy`]). The PC-side controls (start pairing,
//! approve, revoke, emergency lock) are in-process APIs on [`BridgeHandle`], used by the console
//! in `main.rs`, by tests, and by the local admin server ([`admin`], the named pipe).

// `test-hooks` exposes internals and fault injection. It must never be in a build that ships.
// Feature unification could turn it on for a workspace build (for example `--all-targets`, which
// builds the dev-dependency that enables it), so the release profile refuses it. This relies on
// `debug_assertions`: a custom profile that enables them bypasses the guard. Run the tests in
// the debug profile (`cargo test`); `cargo test --release` fails on purpose. See ADR-0004.
#[cfg(all(feature = "test-hooks", not(debug_assertions)))]
compile_error!(
    "bridge-daemon: the `test-hooks` feature must not be enabled in a release build \
     (debug_assertions is off). Run tests without --release; see docs/adr/0004-db-encryption-and-keys.md"
);

pub mod admin;
pub mod browser;
pub mod config;
pub mod conns;
pub mod desktop;
pub mod ending;
pub mod logging;
pub mod mcp;
pub mod netif;
pub mod netpolicy;
pub mod orch;
pub mod pairing_http;
pub mod sched;
pub mod server;
pub mod service;
pub mod state;

mod bridge;
mod hooks;
mod keys;
mod refusals;
mod renew;
pub mod rooms;
mod saves;

pub use bridge::{
    ApprovalShown, ApproveError, ApproveFailure, ApproveRefusal, ApproveTicket, BeforeWrite,
    Bridge, BridgeHandle, LockApplied, LockError, PairingRequestShown, PairingSession,
    PairingShown, PairingStartError, PreparedBridge, QrRefusal, ReadError, RejectAudit,
    RejectRefusal, RevokeApplied, RevokeError, ShutdownWatch, StartError, StartFailure,
    StartRefusal, StartTicket, UnlockOutcome, UnlockRefusal, UnlockTicket, WithdrawCause,
};
pub use config::{BridgeConfig, ConfigError};
pub use conns::{LockEpoch, LockNumber};
#[cfg(feature = "test-hooks")]
pub use hooks::{HookPoint, Hooks, Pause};
pub use saves::{
    AdminView, ExitBlocker, ForceError, LockView, MissedRejections, OperationKind,
    RunningOperations, SaveItem, SaveState, SavesGate, SavesPermit, ShutdownPhase, ShutdownView,
};
