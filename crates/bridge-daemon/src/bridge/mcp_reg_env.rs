//! The real implementations behind the PC's MCP registration commands (P3g2's
//! `admin::mcp_reg::store` traits; written in P3e2): the store side over `bridge-storage`'s
//! orchestration records, and the static read-only tokens over the MCP endpoint's shared
//! [`TokenRegistry`].
//!
//! * Every write goes through the Bridge's write gate (`Ops::write`) and appends its audit entry
//!   in the same commit (the store's own audit note). A changed feature switch or port is applied
//!   to the live MCP gate and listener right after it is saved (also when the rollback protection
//!   is behind: the write is saved).
//! * Store refusals map to exactly one [`StoreError`]: a stale revision is `Conflict`, a full
//!   table `TooMany`, a refused or unsaved write `NotSaved`, an unknown outcome `SaveUnknown`.
//! * **Static tokens** are bound to the agent's profile, read tools only, no project, no task,
//!   and live until revoked. Their stored hash is SHA-256 of the token's text. They are **not**
//!   loaded again at a restart (the registry keys on SHA-256 of the raw bytes; see the report's
//!   to-do), so after a restart the owner issues a new one; they also end with every other token
//!   when MCP is switched off or the emergency lock is set (fail closed).

use std::collections::BTreeMap;
use std::sync::{Arc, Weak};

use bridge_admin::proto::McpStaticToken;
use bridge_storage::orchestration::{
    CliVerifiedVersionRecord, MAX_REGISTRATIONS, MAX_VERIFIED_VERSIONS, McpRegistrationRecord,
};
use bridge_storage::{AuditEvent, AuditNote, StoreError as Db};
use time::OffsetDateTime;

use super::Ops;
use crate::admin::mcp_reg::store::{
    IssueFailed, IssuedToken, McpAudit, McpAuditEvent, McpRegSnapshot, McpRegStore, Saved,
    StaticTokenIssuer, StoreError, StoreFut,
};
use crate::mcp::tools::Tool;
use crate::mcp::{Binding, TokenRegistry};

/// The lane id of every static token's binding (no lane runs under it).
const STATIC_LANE: &str = "static";
/// How long a static token lives at most (until revoked, in practice).
const STATIC_TTL: time::Duration = time::Duration::days(3650);

fn event_of(e: McpAuditEvent) -> AuditEvent {
    match e {
        McpAuditEvent::FeatureChanged => AuditEvent::McpFeatureChanged,
        McpAuditEvent::SettingsChanged => AuditEvent::McpSettingsChanged,
        McpAuditEvent::CliVerifiedChanged => AuditEvent::CliVerifiedChanged,
        McpAuditEvent::RegistrationChanged => AuditEvent::McpRegistrationChanged,
        McpAuditEvent::StaticTokenChanged => AuditEvent::McpStaticTokenChanged,
    }
}

/// The store's audit note; a detail the store would refuse is dropped (the event stays).
fn note(a: &McpAudit) -> AuditNote {
    let event = event_of(a.event);
    let detail = Some(a.detail.clone())
        .filter(|d| bridge_storage::check_audit_detail(d))
        .filter(|d| bridge_storage::check_event_detail(event, Some(d)));
    AuditNote {
        at: OffsetDateTime::now_utc(),
        event,
        device_id: None,
        detail,
    }
}

/// A refused or failed write. `conflict`: the refusal text of a stale revision.
fn map_err(e: &Db, conflict: Option<&str>) -> StoreError {
    match e {
        Db::Refused(r) if Some(*r) == conflict => StoreError::Conflict,
        Db::Refused(_) | Db::NotSaved(_) => StoreError::NotSaved,
        Db::Unknown(_) => StoreError::SaveUnknown,
        Db::Closed => StoreError::ShuttingDown,
        // Handled by the callers (saved).
        Db::AnchorBehind(_) => StoreError::Internal,
    }
}

fn saved<T>(r: Result<T, Db>, behind: T, conflict: Option<&str>) -> Result<Saved<T>, StoreError> {
    match r {
        Ok(value) => Ok(Saved {
            value,
            behind: false,
        }),
        Err(Db::AnchorBehind(_)) => Ok(Saved {
            value: behind,
            behind: true,
        }),
        Err(e) => Err(map_err(&e, conflict)),
    }
}

/// See the module docs.
pub(crate) struct OpsMcpRegStore {
    pub(super) ops: Weak<Ops>,
}

/// The "휴대폰 첨부" switch at start (design `attachments.md` §12 item 1): the stored toggles
/// read as everywhere else ([`bridge_storage::orchestration::phone_attach_on`]); none saved is
/// on; the store unreadable is off (fail closed).
pub(crate) fn phone_attach_at_start<E>(
    read: Result<Option<bridge_storage::orchestration::AiFeatures>, E>,
) -> bool {
    match read {
        Ok(Some(f)) => f.phone_attach_on(),
        Ok(None) => true,
        Err(_) => false,
    }
}

/// The MCP port: the saved `mcp_settings.port`, or [`MCP_DEFAULT_PORT`] when none is saved (or
/// the read failed), as the PC's MCP screen shows it and `mcpApply` writes it into a CLI's
/// config. The listener still opens only while `mcp_server` is in effect.
pub(crate) async fn stored_or_default_port(store: &bridge_storage::StoreHandle) -> u16 {
    store
        .mcp_settings()
        .await
        .ok()
        .flatten()
        .map_or(bridge_admin::proto::MCP_DEFAULT_PORT, |m| m.port)
}

impl OpsMcpRegStore {
    fn ops(&self) -> Result<Arc<Ops>, StoreError> {
        self.ops.upgrade().ok_or(StoreError::ShuttingDown)
    }

    /// A saved switch or port change reaches the live gate and listener.
    fn apply_live(ops: &Arc<Ops>, toggles: Option<&BTreeMap<String, bool>>, port: Option<u16>) {
        let Some(live) = ops.state.live.get() else {
            return;
        };
        // The owner's "phone attach" switch (design `attachments.md` §12 item 1): stored as
        // its "off" entry; at once, with or without the orchestration wiring.
        if let Some(t) = toggles {
            live.ai_set_phone_attach(bridge_storage::orchestration::phone_attach_on(t));
        }
        let Some(wire) = live.orch_wire() else {
            return;
        };
        if let Some(t) = toggles {
            wire.gate().set_toggles(crate::mcp::gate::toggles_from(t));
            // The scheduler looks at the new switches now, not at its next 30 s tick.
            wire.wake_scheduler();
        }
        let runtime = wire.runtime.clone();
        let store = ops.store.clone();
        let live = live.clone();
        let switches_changed = toggles.is_some();
        ops.runtime.spawn(async move {
            // The listener first: it never waits for an orchestrator's task recovery below.
            // The port as stored now (a toggle change keeps the saved port); none saved: the
            // default port, as the PC shows and the CLI registration writes.
            let port = match port {
                Some(p) => Some(p),
                None => Some(stored_or_default_port(&store).await),
            };
            if let Err(e) = runtime.reconcile(port).await {
                tracing::warn!(error = %e, "MCP stays off after the owner's change");
            }
            // MCP turned off revokes every run token: their pending confirm cards end now.
            if let Some(ai) = live.ai.get() {
                ai.confirm_sweep();
            }
            // A switch turned on builds the orchestrator / scheduler now (not at the next start;
            // nothing once the Bridge is shutting down).
            if switches_changed {
                live.start_orchestration(&wire).await;
            }
        });
    }
}

impl McpRegStore for OpsMcpRegStore {
    fn snapshot(&self) -> StoreFut<'_, McpRegSnapshot> {
        Box::pin(async move {
            let ops = self.ops()?;
            let s = &ops.store;
            // Four reads of one worker; the PC's admin writes are one at a time.
            let features = s.ai_features().await.map_err(|e| map_err(&e, None))?;
            let mcp = s.mcp_settings().await.map_err(|e| map_err(&e, None))?;
            let verified = s
                .cli_verified_versions()
                .await
                .map_err(|e| map_err(&e, None))?;
            let registrations = s.mcp_registrations().await.map_err(|e| map_err(&e, None))?;
            Ok(McpRegSnapshot {
                features,
                mcp,
                verified: verified.into_values().collect(),
                registrations: registrations.into_values().collect(),
            })
        })
    }

    fn features_set(
        &self,
        expected_revision: u64,
        toggles: BTreeMap<String, bool>,
        audit: McpAudit,
    ) -> StoreFut<'_, Saved<u64>> {
        Box::pin(async move {
            let ops = self.ops()?;
            let call = ops
                .store
                .set_ai_features(expected_revision, toggles.clone(), note(&audit));
            let r = ops.write(call).await.map(|f| f.revision);
            let out = saved(
                r,
                expected_revision + 1,
                Some("the feature switches have changed"),
            )?;
            Self::apply_live(&ops, Some(&toggles), None);
            Ok(out)
        })
    }

    fn mcp_port_set(
        &self,
        expected_revision: u64,
        port: u16,
        audit: McpAudit,
    ) -> StoreFut<'_, Saved<u64>> {
        Box::pin(async move {
            let ops = self.ops()?;
            let call = ops
                .store
                .set_mcp_settings(expected_revision, port, note(&audit));
            let r = ops.write(call).await.map(|m| m.revision);
            let out = saved(
                r,
                expected_revision + 1,
                Some("the MCP settings have changed"),
            )?;
            Self::apply_live(&ops, None, Some(port));
            Ok(out)
        })
    }

    fn verified_add(
        &self,
        record: CliVerifiedVersionRecord,
        audit: McpAudit,
    ) -> StoreFut<'_, Saved<()>> {
        Box::pin(async move {
            let ops = self.ops()?;
            // The store replaces a row of the same id; the command wants `alreadyExists`.
            let now = ops
                .store
                .cli_verified_versions()
                .await
                .map_err(|e| map_err(&e, None))?;
            if now.contains_key(&record.row_id()) {
                return Err(StoreError::AlreadyExists);
            }
            if now.len() >= MAX_VERIFIED_VERSIONS {
                return Err(StoreError::TooMany);
            }
            let call = ops.store.set_cli_verified_version(record, note(&audit));
            saved(ops.write(call).await, (), None)
        })
    }

    fn verified_remove(
        &self,
        adapter: String,
        version: String,
        audit: McpAudit,
    ) -> StoreFut<'_, Saved<()>> {
        Box::pin(async move {
            let ops = self.ops()?;
            let call = ops
                .store
                .remove_cli_verified_version(&adapter, &version, note(&audit));
            match ops.write(call).await {
                Ok(true) => Ok(Saved {
                    value: (),
                    behind: false,
                }),
                Ok(false) => Err(StoreError::NotFound),
                Err(e) => saved(Err(e), (), None),
            }
        })
    }

    fn registration_put(
        &self,
        record: McpRegistrationRecord,
        audit: McpAudit,
    ) -> StoreFut<'_, Saved<()>> {
        Box::pin(async move {
            let ops = self.ops()?;
            let now = ops
                .store
                .mcp_registrations()
                .await
                .map_err(|e| map_err(&e, None))?;
            if !now.contains_key(&record.row_id()) && now.len() >= MAX_REGISTRATIONS {
                return Err(StoreError::TooMany);
            }
            let call = ops.store.put_mcp_registration(record, note(&audit));
            saved(ops.write(call).await, (), None)
        })
    }

    fn registration_remove(&self, profile_id: String, audit: McpAudit) -> StoreFut<'_, Saved<()>> {
        Box::pin(async move {
            let ops = self.ops()?;
            let call = ops.store.remove_mcp_registration(&profile_id, note(&audit));
            match ops.write(call).await {
                Ok(true) => Ok(Saved {
                    value: (),
                    behind: false,
                }),
                Ok(false) => Err(StoreError::NotFound),
                Err(e) => saved(Err(e), (), None),
            }
        })
    }
}

/// See the module docs.
pub(crate) struct RegistryStaticTokens {
    pub(super) registry: Arc<TokenRegistry>,
}

/// The read tools a static token may see (never a mutating one, nor `get_approval_result`,
/// which reads a run's own cards). A static token belongs to no lane and no task, so it gets no
/// tool that posts, queues or drafts; this is the token's tool scope, not a read-only mode (that
/// mode is gone since 2026-12-10).
fn read_tools() -> std::collections::BTreeSet<String> {
    Tool::ALL
        .iter()
        .filter(|t| !t.mutating() && !t.run_only())
        .map(|t| t.name().to_owned())
        .collect()
}

impl StaticTokenIssuer for RegistryStaticTokens {
    fn issue(&self, profile_id: &str) -> Result<IssuedToken, IssueFailed> {
        // One per agent: the old one (if any) ends first.
        self.revoke(profile_id);
        let binding = Binding {
            lane_room_id: STATIC_LANE.to_owned(),
            session_id: format!("static:{profile_id}"),
            generation: 0,
            agent_id: profile_id.to_owned(),
            project_id: String::new(),
            allowed_tools: read_tools(),
            current_task_id: None,
            root_task_id: None,
            depth: 0,
            expires_at: OffsetDateTime::now_utc() + STATIC_TTL,
        };
        let token = self.registry.issue(binding).map_err(|_| IssueFailed)?;
        let text = McpStaticToken::new(token.expose()).map_err(|_| {
            self.registry.revoke_token(token.expose());
            IssueFailed
        })?;
        let hash = bridge_rooms::challenge::sha256(token.expose().as_bytes());
        Ok(IssuedToken { token: text, hash })
    }

    fn revoke(&self, profile_id: &str) -> bool {
        self.registry
            .revoke_session(STATIC_LANE, &format!("static:{profile_id}"))
            > 0
    }

    fn is_live(&self, profile_id: &str) -> bool {
        self.registry
            .has_session(STATIC_LANE, &format!("static:{profile_id}"))
    }

    fn revoke_issued(&self, token: &McpStaticToken) -> bool {
        self.registry.revoke_token(token.expose())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The switch at start: none saved is on, a stored `false` is on (as the admin view reads
    /// it), a stored `true` is off, and an unreadable store is off.
    #[test]
    fn phone_attach_at_start_reads_like_the_admin_view() {
        use bridge_storage::orchestration::{AiFeatures, PHONE_ATTACH_OFF};
        let with = |v: Option<bool>| {
            let mut t = BTreeMap::new();
            if let Some(v) = v {
                t.insert(PHONE_ATTACH_OFF.to_owned(), v);
            }
            AiFeatures {
                owner_toggles: t,
                revision: 1,
            }
        };
        assert!(phone_attach_at_start::<()>(Ok(None)));
        assert!(phone_attach_at_start::<()>(Ok(Some(with(None)))));
        assert!(phone_attach_at_start::<()>(Ok(Some(with(Some(false))))));
        assert!(!phone_attach_at_start::<()>(Ok(Some(with(Some(true))))));
        assert!(!phone_attach_at_start::<&str>(Err("store unreadable")));
        // The live apply of a saved change reads the toggles the same way.
        for v in [None, Some(false), Some(true)] {
            let f = with(v);
            assert_eq!(
                bridge_storage::orchestration::phone_attach_on(&f.owner_toggles),
                phone_attach_at_start::<()>(Ok(Some(f.clone())))
            );
        }
    }

    #[test]
    fn static_token_is_read_only_and_revoked_by_profile() {
        let registry = Arc::new(TokenRegistry::new());
        let t = RegistryStaticTokens {
            registry: registry.clone(),
        };
        assert!(!t.is_live("prof-a"));
        let a = t.issue("prof-a").unwrap();
        let b = t.issue("prof-b").unwrap();
        assert!(t.is_live("prof-a") && t.is_live("prof-b"));
        let text = a.token.expose().to_owned();
        assert!((16..=128).contains(&text.len()));
        assert_eq!(a.hash, bridge_rooms::challenge::sha256(text.as_bytes()));
        let bind = registry.lookup(&text).expect("live");
        assert!(
            bind.allowed_tools
                .iter()
                .all(|n| { Tool::from_name(n).is_some_and(|t| !t.mutating()) })
        );
        assert!(!bind.allowed_tools.contains("delegate_task"));
        // A static token belongs to no run: it never reads a run's confirm cards.
        assert!(!bind.allowed_tools.contains("get_approval_result"));
        // Nor is it in any conversation: no agent-to-agent talk (SEC-TALK-17).
        assert!(!bind.allowed_tools.contains("say_to"));
        // A second issue replaces the first.
        let a2 = t.issue("prof-a").unwrap();
        assert!(registry.lookup(&text).is_none());
        assert!(t.revoke("prof-a"));
        assert!(registry.lookup(a2.token.expose()).is_none());
        assert!(!t.is_live("prof-a"));
        assert!(!t.revoke("prof-a"));
        // Another agent's token stays.
        assert!(registry.lookup(b.token.expose()).is_some());
    }

    #[test]
    fn store_errors_map_once() {
        let stale = "the MCP settings have changed";
        assert_eq!(
            map_err(&Db::Refused(stale), Some(stale)),
            StoreError::Conflict
        );
        assert_eq!(map_err(&Db::Refused("x"), None), StoreError::NotSaved);
        assert_eq!(map_err(&Db::Closed, None), StoreError::ShuttingDown);
    }
}
