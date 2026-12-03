//! SSH adapter for SSH and DB rooms (design: docs/design/ssh-db-rooms-and-mobile.md §3.3,
//! slice S3). russh (ring backend, no RSA, no zlib) and russh-sftp are confined to this crate.
//! The daemon wiring, storage, audit and rate limits are slice S5. The MySQL client (S4) is
//! [`db`]; see its module docs for TLS, the tunnel stream and the patched driver.
//!
//! Flow: [`target::SshTarget::from_registry`] (PC-registered profile only) →
//! [`ssh::Connector::connect`] (every resolved address re-checked with `is_forbidden_ip`,
//! host key pinned, fail closed before any secret is used) → `authenticate_password` /
//! `authenticate_key` / `start_keyboard_interactive` (one attempt, caller's secret buffer
//! wiped) → [`ssh::SshSession`]: [`exec`] (managed cwd, bounded output, cancel),
//! [`sftp`] (listing, registered-log tail), [`follow`] (live follow of a registered log by SFTP
//! size polling) or [`tunnel`] (`direct-tcpip` to the profile's DB).
//!
//! # What russh does with secrets (russh 0.65.4, read from source)
//!
//! - **Password.** `Handle::authenticate_password` moves our single `String` copy into
//!   `auth::Method::Password`, kept in `CommonSession::auth_method` until the server answers.
//!   On `USERAUTH_SUCCESS` and `USERAUTH_FAILURE` russh sets `auth_method = None`, and
//!   `Method`'s `Drop` zeroizes the password. The encoded packet is built in a `CryptoVec`
//!   (zeroized on drop and on reallocation) and encrypted in place. Our caller's buffer is
//!   wiped before the request is sent. Not verified: copies made by the allocator on
//!   reallocation outside `CryptoVec`, and swap/crash dumps.
//! - **Decrypted key.** We decrypt with `ssh-key` (KDF output and plaintext buffer are
//!   `Zeroizing`; `Ed25519PrivateKey` and `EcdsaPrivateKey` zeroize on drop) into an
//!   `Arc<PrivateKey>` whose only strong reference is moved into russh
//!   (`Method::PublicKey`). russh `take()`s it to sign after `USERAUTH_PK_OK` and drops it, or
//!   drops it on failure/success. A test holds a `Weak` and checks the key is freed once
//!   authentication returns. The passphrase buffer is wiped right after decryption. Signing
//!   creates a transient `ed25519_dalek::SigningKey` (zeroize-on-drop).
//! - **Keyboard-interactive answers.** russh takes `Vec<String>` and drops it after encoding
//!   **without zeroizing**: one heap copy per answer stays in freed memory. Our buffers are
//!   wiped. Recorded as not met (T39); fix would need a russh patch.
//! - russh keeps no password pool, no reconnect, no agent use unless asked (we never ask).
//!
//! # Logging
//!
//! This crate logs only static events with the profile id. Errors have static `Display`.
//! russh logs through `log` at debug/trace without channel data; the daemon should still cap
//! `russh` and `russh_sftp` at `warn`.
//!
//! # Not done in S3 (listed on purpose)
//!
//! - Session timers, attempt limits, audit, `secret.request` plumbing: S5.
//! - Everything marked "needs the real server" in the test module.

mod chan;
pub mod db;
pub mod error;
pub mod exec;
pub mod follow;
pub mod hostkey;
pub mod secret;
pub mod sftp;
pub mod ssh;
pub mod target;
pub mod tunnel;

pub use error::RemoteError;

#[cfg(test)]
mod tests;
