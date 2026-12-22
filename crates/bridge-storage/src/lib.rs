//! AGETTALK Bridge persistence: an encrypted record store plus OS-protected keys.
//!
//! The database is SQLCipher (all pages encrypted and authenticated). Each record is also sealed
//! with AES-256-GCM under a second key, and a root hash plus an anchor file detect old data being
//! put back, which SQLCipher alone does not. File names, sizes, timestamps, the SQLCipher salt and
//! the rollback journal header stay visible. See docs/adr/0004-db-encryption-and-keys.md for the full boundary.
//!
//! * [`protect`] keys wrapped by the OS (Windows DPAPI; macOS Keychain; the Linux passphrase key
//!   file, whose unlocked protector the caller passes in [`StoreOptions`]; other platforms
//!   refuse)
//! * [`rooms`]   the SSH/DB room configuration records (schema 3)
//! * [`backup`]  passphrase-encrypted backup files of profiles and encrypted SSH keys (L5)
//! * [`network`] the network settings record (schema 4)
//! * [`exec_profiles`] the execution profiles of AI CLI rooms (schema 5)
//! * [`ai_group`] the AI talk group: participants, root folder settings, custom agent icons, and
//!   the rules across them and the group's rooms (schema 5)
//! * [`orchestration`] schedules (with their fire cursor), standing approvals, MCP
//!   registrations, verified CLI versions, feature switches and the MCP port (schema 5)
//! * [`browser`] the agent browser's saved logins and remembered approvals (schema 6); never in a
//!   backup
//! * [`history`] the conversation history of AI rooms: a separate `history.db` (SQLCipher, key
//!   derived from the store's), group commits, epoch and checkpoint against rollback, retention
//! * `seal`      per-record encryption bound to store, schema, table and row (inside SQLCipher)
//! * `db`        schema, migrations, and the root hash that detects edited or replayed rows
//! * `store`     data directory, crash-safe first run, start-up checks, rollback anchor
//! * `record`  the rollback record outside the data directory (Windows registry; Linux and macOS
//!   files in a checked folder)
//! * [`Recovery`] what `agettalk-bridge recover` shows, and `FORGET`
//! * [`StoreHandle`] async API backed by one worker thread

// `test-hooks` adds fault injection. It must never be in a build that ships. Feature unification
// could turn it on for a workspace build (for example `--all-targets`, which builds the
// dev-dependency that enables it), so the release profile refuses it. This relies on
// `debug_assertions`: a custom profile that enables them, or a debug-build release, bypasses
// the guard. Run the tests in the debug profile (`cargo test`); `cargo test --release` fails on
// purpose. See ADR-0004.
#[cfg(all(feature = "test-hooks", not(debug_assertions)))]
compile_error!(
    "bridge-storage: the `test-hooks` feature must not be enabled in a release build \
     (debug_assertions is off). Run tests without --release; see docs/adr/0004-db-encryption-and-keys.md"
);

#[cfg(windows)]
mod acl;
// The same API as `acl`, for the store flow (docs/design/unix-bridge.md 2.2).
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod acl_unix;
pub mod ai_group;
pub mod backup;
pub mod browser;
mod db;
pub mod desktop_vm;
pub mod exec_profiles;
mod fsutil;
mod handle;
pub mod history;
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
mod layout;
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub use layout::{ATTACH_STAGING_DIR, BROWSER_DIR, MCP_BACKUP_DIR};
pub mod network;
pub mod orchestration;
pub mod protect;
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
mod record;
pub mod retention;
pub mod rooms;
mod seal;
mod store;
#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod test_dir_unix;
#[cfg(all(feature = "test-hooks", windows))]
pub mod test_support;
// The same API on Linux and macOS: a private test folder and a record root of tests.
#[cfg(all(feature = "test-hooks", any(target_os = "linux", target_os = "macos")))]
#[path = "test_support_unix.rs"]
pub mod test_support;

#[cfg(windows)]
pub use acl::private_dir_problem;
pub use db::{
    AuditEntry, AuditEvent, AuditNote, MAX_AUDIT_DETAIL, ai_approval_detail, check_audit_detail,
    check_event_detail,
};
pub use handle::StoreHandle;
#[cfg(all(
    feature = "test-hooks",
    any(windows, target_os = "linux", target_os = "macos")
))]
pub use record::{Fault as RecordFault, RecordFaultHook, SlotName as RecordSlot};
#[cfg(feature = "test-hooks")]
pub use store::FaultHook;
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
pub use store::recovery::{
    ForgetError, NothingToDo, Recovery, RecoveryAction, RecoveryReport, SlotView, StoreView,
};
pub use store::{
    FaultPoint, KeyChanged, Loaded, OpenError, PendingServerKey, RevokeResult, StoreCause,
    StoreError, StoreOptions,
};
