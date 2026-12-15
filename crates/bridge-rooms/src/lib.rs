//! SSH/DB room core (design: docs/design/ssh-db-rooms-and-mobile.md §3, slice S1).
//!
//! Pure logic, no network and no I/O: room model and per-room ACL, remote-session timers,
//! the command state machine, approval challenges with ECDSA P-256 signature verification,
//! and the typed room protocol messages (docs/PROTOCOL.md §10). Slice S2 adds `@c` routing
//! (`route`), the fixed plain-query grammar (`query`) and the allowlist classifiers for shell
//! (`classify_sh`) and SQL (`classify_sql`, one rule set per DB dialect).
//!
//! Connection targets are registered on the PC only ([`profile`], owner decision 2026-12-02);
//! a phone picks a `profileId` and never sends a host, port, user or tunnel. AI CLI execution
//! profiles ([`exec_profile`], docs/design/ai-cli-rooms.md §3) follow the same rule: a phone
//! never sends an executable, argument, environment variable or folder.
//!
//! Rules that hold everywhere in this crate:
//! - Nothing here holds a password, key passphrase or other secret except the transient
//!   `secret.submit` value, which lives only inside [`zeroize::Zeroizing`] and is never printed.
//! - Every error fails closed: the caller must not execute, connect or extend anything.
//! - Time is read only through [`clock::Clock`]; enforcement uses the monotonic clock.
//! - The structs are not internally synchronised. The daemon (S5) keeps each one behind a
//!   single mutex, which makes every check-and-transition below atomic.

pub mod acl;
pub mod browser_cred;
pub mod challenge;
pub mod classify_sh;
pub mod classify_sql;
pub mod clock;
pub mod command;
pub mod error;
pub mod exec_profile;
pub mod features;
pub mod lifecycle;
pub mod mcp_reg;
pub mod profile;
pub mod query;
mod random;
pub mod room;
pub mod route;
pub mod schedule;
pub mod secret_mem;
pub mod sensitive;
pub mod talk;
pub mod tasks;
pub mod wire;

pub use error::RoomError;
