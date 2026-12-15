//! Unix system calls for the AGETTALK Bridge on Linux and macOS (docs/design/unix-bridge.md S1),
//! and the identity check of AI room executables on all three OSes (docs/design/ai-cli-rooms.md
//! S2).
//!
//! The public API is safe. `unsafe` appears only in small wrappers around single system calls,
//! each with a `SAFETY` comment, like the Windows code of the other crates.
//!
//! Module map:
//! - [`exe_identity`] Linux, macOS **and Windows**: an executable, its entry files and its working
//!   folder held open and hashed right before a start, and the started process checked against
//!   them (design ai-cli-rooms.md §3.5)
//!
//! - [`chat_root`] Linux, macOS **and Windows**: the root folder of AI talk groups and the project
//!   folders below it (docs/design/ai-talk-group.md §1.4, T67, SEC-TALK-05/06)
//!
//! Linux and macOS only:
//! - `meta`     `fstat` results and the permission judgements of design section 2.2 (pure)
//! - `dir`      directory handles: the `/`-down walk without links, `*at` calls on a held
//!   directory, `flock`, renames that never overwrite, directory `fsync`, local file system check
//! - `ids`      uid/gid of the process and the "no root, no setuid" rule; the uid at the
//!   other end of a Unix socket
//! - `netif`    addresses of interfaces that are up (`getifaddrs`)
//! - `process`  leaving the process without `atexit` handlers (`_exit`); no core dumps
//!   (`RLIMIT_CORE`, Linux `PR_SET_DUMPABLE`) while secrets are in memory
//! - `signals`  `SIGTERM` and `SIGHUP` handed to a thread through a self-pipe, never blocked
//! - `tty`      reading a secret from the terminal without echo
//! - `child`    terminal sessions of rooms (bridge-pty): waiting for output with a time limit
//!   (`select` on macOS, where `poll` does not work on terminals), ending a child and its group
//! - `macos`    macOS only: the per-user temporary folder (`confstr`)
//! - `keychain` the Bridge's key-encryption key in the macOS Keychain (the rule is compiled and
//!   tested on Linux too; the Keychain calls are macOS only)
//! - `errno`    the few error numbers that callers keep as plain codes
//!
//! - `job` Windows only: a Job Object with kill-on-close for the agent browser's process tree
//! - `parent_death` Linux only: `PR_SET_PDEATHSIG` for the agent browser
//!
//! On Windows only [`exe_identity`], [`chat_root`] and `job` are built. On every other platform the
//! crate is empty.

#![cfg(any(target_os = "linux", target_os = "macos", windows))]

// Like bridge-storage: fault injection must never be in a build that ships.
#[cfg(all(feature = "test-hooks", not(debug_assertions)))]
compile_error!(
    "bridge-os: the `test-hooks` feature must not be enabled in a release build (debug_assertions \
     is off). Run tests without --release"
);

pub mod chat_root;
pub mod exe_identity;

/// Windows: Job Object that kills its processes when the Bridge ends (agent browser).
#[cfg(windows)]
pub mod job;
/// Linux: `PR_SET_PDEATHSIG` for a child started by the Bridge (agent browser).
#[cfg(target_os = "linux")]
pub mod parent_death;
/// All platforms: the process-wide lock around spawns that inherit handles (agent browser).
pub mod spawn_lock;

#[cfg(unix)]
pub mod child;
#[cfg(unix)]
pub mod dir;
#[cfg(unix)]
pub mod errno;
#[cfg(unix)]
pub mod ids;
#[cfg(unix)]
pub mod keychain;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(unix)]
pub mod meta;
#[cfg(unix)]
pub mod netif;
#[cfg(unix)]
pub mod process;
#[cfg(unix)]
pub mod signals;
#[cfg(unix)]
pub mod tty;

#[cfg(unix)]
mod sys;
#[cfg(all(unix, feature = "test-hooks"))]
pub mod test_hooks;

#[cfg(unix)]
pub use dir::{Dir, Error, Locality, LockError, LockFile, WalkError};
#[cfg(unix)]
pub use meta::{Kind, Meta, Violation};
