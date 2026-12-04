//! Unix system calls for the AGETTALK Bridge on Linux and macOS (docs/design/unix-bridge.md S1).
//!
//! The public API is safe. `unsafe` appears only in small wrappers around single system calls,
//! each with a `SAFETY` comment, like the Windows code of the other crates.
//!
//! Module map:
//! - [`meta`]     `fstat` results and the permission judgements of design section 2.2 (pure)
//! - [`dir`]      directory handles: the `/`-down walk without links, `*at` calls on a held
//!   directory, `flock`, renames that never overwrite, directory `fsync`, local file system check
//! - [`ids`]      uid/gid of the process and the "no root, no setuid" rule; the uid at the
//!   other end of a Unix socket
//! - [`netif`]    addresses of interfaces that are up (`getifaddrs`)
//! - [`process`]  leaving the process without `atexit` handlers (`_exit`); no core dumps
//!   (`RLIMIT_CORE`, Linux `PR_SET_DUMPABLE`) while secrets are in memory
//! - [`signals`]  `SIGTERM` and `SIGHUP` handed to a thread through a self-pipe, never blocked
//! - [`tty`]      reading a secret from the terminal without echo
//! - [`child`]    terminal sessions of rooms (bridge-pty): waiting for output with a time limit
//!   (`select` on macOS, where `poll` does not work on terminals), ending a child and its group
//! - [`macos`]    macOS only: the per-user temporary folder (`confstr`)
//! - [`keychain`] the Bridge's key-encryption key in the macOS Keychain (the rule is compiled and
//!   tested on Linux too; the Keychain calls are macOS only)
//!
//! - [`errno`]    the few error numbers that callers keep as plain codes
//!
//! On every other platform (Windows included) the crate is empty.

#![cfg(any(target_os = "linux", target_os = "macos"))]

// Like bridge-storage: fault injection must never be in a build that ships.
#[cfg(all(feature = "test-hooks", not(debug_assertions)))]
compile_error!(
    "bridge-os: the `test-hooks` feature must not be enabled in a release build (debug_assertions \
     is off). Run tests without --release"
);

pub mod child;
pub mod dir;
pub mod errno;
pub mod ids;
pub mod keychain;
#[cfg(target_os = "macos")]
pub mod macos;
pub mod meta;
pub mod netif;
pub mod process;
pub mod signals;
pub mod tty;

mod sys;
#[cfg(feature = "test-hooks")]
pub mod test_hooks;

pub use dir::{Dir, Error, Locality, LockError, LockFile, WalkError};
pub use meta::{Kind, Meta, Violation};
