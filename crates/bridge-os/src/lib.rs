//! Unix system calls for the AGETTALK Bridge on Linux and macOS (docs/design/unix-bridge.md S1).
//!
//! The public API is safe. `unsafe` appears only in small wrappers around single system calls,
//! each with a `SAFETY` comment, like the Windows code of the other crates.
//!
//! Module map:
//! - [`meta`]     `fstat` results and the permission judgements of design section 2.2 (pure)
//! - [`dir`]      directory handles: the `/`-down walk without links, `*at` calls on a held
//!   directory, `flock`, renames that never overwrite, directory `fsync`, local file system check
//! - [`ids`]      uid/gid of the process and the "no root, no setuid" rule
//! - [`netif`]    addresses of interfaces that are up (`getifaddrs`)
//! - [`process`]  leaving the process without `atexit` handlers (`_exit`)
//! - [`tty`]      reading a secret from the terminal without echo
//! - [`macos`]    macOS only: the per-user temporary folder (`confstr`)
//! - [`keychain`] the Bridge's key-encryption key in the macOS Keychain (the rule is compiled and
//!   tested on Linux too; the Keychain calls are macOS only)
//!
//! On every other platform (Windows included) the crate is empty.

#![cfg(any(target_os = "linux", target_os = "macos"))]

pub mod dir;
pub mod ids;
pub mod keychain;
#[cfg(target_os = "macos")]
pub mod macos;
pub mod meta;
pub mod netif;
pub mod process;
pub mod tty;

mod sys;

pub use dir::{Dir, Error, Locality, LockError, LockFile, WalkError};
pub use meta::{Kind, Meta, Violation};
