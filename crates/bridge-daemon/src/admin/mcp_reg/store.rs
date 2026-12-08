//! What the MCP registration commands need from the store (P3b) and from the MCP endpoint's
//! token registry (P3f). Defined here so that the commands and their tests do not depend on
//! either; `bridge.rs` hands real implementations in through [`super::McpRegEnv`].
//!
//! **Never stored, logged or audited here:** a token value (only its SHA-256), a path (only the
//! adapter's `~/...` label), a config file's content.

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use bridge_admin::proto::McpStaticToken;
use bridge_storage::orchestration::{
    AiFeatures, CliVerifiedVersionRecord, McpRegistrationRecord, McpSettings,
};

/// A boxed store future (no `async-trait` dependency).
pub(crate) type StoreFut<'a, T> = Pin<Box<dyn Future<Output = Result<T, StoreError>> + Send + 'a>>;

/// Why a store call did not save. Each one maps to exactly one wire answer (`core::store_error`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StoreError {
    /// The expected revision is not the current one (a stale screen): `itemNotFound`.
    Conflict,
    /// No such row (a verified version, a registration): `itemNotFound`.
    NotFound,
    /// The row is there already: `alreadyExists`.
    AlreadyExists,
    /// A store limit (`MAX_VERIFIED_VERSIONS`, `MAX_REGISTRATIONS`): `tooMany`.
    TooMany,
    /// The write said that nothing was written: `configNotSaved`.
    NotSaved,
    /// Nobody knows whether it was written: `configSaveUnknown`.
    SaveUnknown,
    /// The store is closing: `shuttingDown`.
    ShuttingDown,
    /// Too many writes at once: `notStarted{tooManyOperations}`.
    #[allow(dead_code)] // used when the real store (P3b) reports a full write queue
    Busy,
    /// A bug or damage: `internal`.
    Internal,
}

/// A saved write: its value, and whether the rollback protection is one generation behind
/// (`configSaved.save: savedRollbackProtectionBehind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Saved<T> {
    pub(crate) value: T,
    pub(crate) behind: bool,
}

/// The audit event of a write, appended **in the same commit** as the write. P3b maps each to a
/// `bridge_storage::AuditEvent` (see the stored names in [`McpAuditEvent::stored_name`]).
// The shared `Changed` postfix is the audit vocabulary; renaming the variants is invasive.
#[allow(clippy::enum_variant_names)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum McpAuditEvent {
    FeatureChanged,
    SettingsChanged,
    CliVerifiedChanged,
    RegistrationChanged,
    StaticTokenChanged,
}

impl McpAuditEvent {
    /// The stored name (`AuditEvent::as_str`) P3b is asked to use.
    #[allow(dead_code)] // used when the real store (P3b) maps the event to an AuditEvent
    pub(crate) fn stored_name(self) -> &'static str {
        match self {
            McpAuditEvent::FeatureChanged => "mcp_feature_changed",
            McpAuditEvent::SettingsChanged => "mcp_settings_changed",
            McpAuditEvent::CliVerifiedChanged => "cli_verified_changed",
            McpAuditEvent::RegistrationChanged => "mcp_registration_changed",
            McpAuditEvent::StaticTokenChanged => "mcp_static_token_changed",
        }
    }
}

/// An audit entry: `detail` is `key=value` pairs of `[A-Za-z0-9._:-]` only
/// (`bridge_storage::check_audit_detail`): never a token, a path or file content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct McpAudit {
    pub(crate) event: McpAuditEvent,
    pub(crate) detail: String,
}

/// One consistent read of every record these commands use.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct McpRegSnapshot {
    /// `None`: never set (every toggle off, revision 0).
    pub(crate) features: Option<AiFeatures>,
    /// `None`: no port saved (revision 0).
    pub(crate) mcp: Option<McpSettings>,
    pub(crate) verified: Vec<CliVerifiedVersionRecord>,
    pub(crate) registrations: Vec<McpRegistrationRecord>,
}

/// The store side (P3b). Every write is compare-and-set where it says so, appends its
/// [`McpAudit`] in the same commit, and is refused with [`StoreError::NotSaved`] when nothing
/// was written.
pub(crate) trait McpRegStore: Send + Sync {
    /// Every MCP record at once (`OrchRecords` minus schedules and standing approvals).
    fn snapshot(&self) -> StoreFut<'_, McpRegSnapshot>;

    /// Replace the owner's toggles when the stored revision is `expected_revision` (0: the row
    /// is not there yet), else [`StoreError::Conflict`]. `toggles` holds only `true` entries of
    /// `orchestration::FEATURE_NAMES`. Returns the new revision.
    fn features_set(
        &self,
        expected_revision: u64,
        toggles: std::collections::BTreeMap<String, bool>,
        audit: McpAudit,
    ) -> StoreFut<'_, Saved<u64>>;

    /// Set the MCP port when the stored revision is `expected_revision` (0: no row yet).
    /// Returns the new revision.
    fn mcp_port_set(
        &self,
        expected_revision: u64,
        port: u16,
        audit: McpAudit,
    ) -> StoreFut<'_, Saved<u64>>;

    /// Add a verified version ([`StoreError::AlreadyExists`], [`StoreError::TooMany`]).
    fn verified_add(
        &self,
        record: CliVerifiedVersionRecord,
        audit: McpAudit,
    ) -> StoreFut<'_, Saved<()>>;

    /// Remove `<adapter>@<version>` ([`StoreError::NotFound`]).
    fn verified_remove(
        &self,
        adapter: String,
        version: String,
        audit: McpAudit,
    ) -> StoreFut<'_, Saved<()>>;

    /// Insert or replace the registration of `record.agent_profile_id`.
    fn registration_put(
        &self,
        record: McpRegistrationRecord,
        audit: McpAudit,
    ) -> StoreFut<'_, Saved<()>>;

    /// Remove the registration of `profile_id` ([`StoreError::NotFound`]).
    fn registration_remove(&self, profile_id: String, audit: McpAudit) -> StoreFut<'_, Saved<()>>;
}

/// A static read-only token, issued in memory by the MCP endpoint (P3f). Only `hash` is ever
/// stored.
pub(crate) struct IssuedToken {
    pub(crate) token: McpStaticToken,
    /// SHA-256 of the token's text.
    pub(crate) hash: [u8; 32],
}

impl fmt::Debug for IssuedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IssuedToken(<redacted>)")
    }
}

/// The OS RNG failed, or the registry is full: nothing was issued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IssueFailed;

/// The MCP endpoint's static read-only tokens (P3f). An issued token is bound to the agent
/// `profile_id`, allows the **read tools only**, and works until revoked or until the Bridge
/// stops: the token lives in memory only and just its hash is stored
/// (`McpRegistrationRecord::static_token_hash`), which cannot bring it back. A stored hash
/// without a live token is shown as expired and may be issued again ([`Self::is_live`]).
pub(crate) trait StaticTokenIssuer: Send + Sync {
    /// A new token for `profile_id`, live at once. The text is returned once.
    fn issue(&self, profile_id: &str) -> Result<IssuedToken, IssueFailed>;

    /// End the agent's static token at once. Returns whether one was live.
    fn revoke(&self, profile_id: &str) -> bool;

    /// End this one token (as [`Self::issue`] returned it) at once, and no other: a later
    /// token of the same agent stays. Returns whether it was live.
    fn revoke_issued(&self, token: &McpStaticToken) -> bool;

    /// Whether the agent's static token works now (issued in this run and not revoked).
    fn is_live(&self, profile_id: &str) -> bool;
}
