//! The MCP server's life in the daemon (P3e2): one [`TokenRegistry`] shared by the router
//! ([`McpState`]) and the lane launcher ([`McpCred`]), and the listener started or stopped by
//! [`McpRuntime::reconcile`] to follow the owner's `mcp_server` switch and the stored port.
//!
//! **Inert while the switch is off** (the owner's default; the build gate is on): no listener is
//! bound, the URL given to [`McpCred::set_url`] is `None`, so no lane gets a token. Turning it
//! off again stops the listener and revokes every token at once. A port that cannot be bound is
//! never replaced by another (design §7): MCP stays off and the caller tells the PC.

use std::sync::Arc;

use tokio::sync::Mutex;

use super::gate::OwnerFeatureGate;
use super::tools::{FeatureGate, feature};
use super::{McpConfig, McpError, McpHandle, McpLimits, McpServer, McpState, TokenRegistry};
use crate::rooms::ai::mcp_cred::McpCred;

/// What [`McpRuntime::reconcile`] left running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpStatus {
    /// Not listening (switch off, no port, or the port failed: see the error).
    Off,
    /// Listening on `127.0.0.1:<port>`.
    Listening { port: u16 },
}

/// See the module docs.
pub struct McpRuntime {
    registry: Arc<TokenRegistry>,
    gate: Arc<OwnerFeatureGate>,
    cred: Arc<McpCred>,
    state: Arc<McpState>,
    limits: McpLimits,
    handle: Mutex<Option<McpHandle>>,
}

impl std::fmt::Debug for McpRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpRuntime")
            .field("registry", &self.registry)
            .finish_non_exhaustive()
    }
}

impl McpRuntime {
    /// `state` and `cred` must share `registry` (checked: a mismatch would let the router accept
    /// tokens the launcher never revokes, or the reverse).
    pub fn new(
        registry: Arc<TokenRegistry>,
        gate: Arc<OwnerFeatureGate>,
        cred: Arc<McpCred>,
        state: Arc<McpState>,
    ) -> Option<Self> {
        if !Arc::ptr_eq(&registry, cred.registry()) || !Arc::ptr_eq(&registry, state.registry()) {
            return None;
        }
        Some(Self {
            registry,
            gate,
            cred,
            state,
            limits: McpLimits::default(),
            handle: Mutex::new(None),
        })
    }

    pub fn gate(&self) -> &Arc<OwnerFeatureGate> {
        &self.gate
    }

    pub fn cred(&self) -> &Arc<McpCred> {
        &self.cred
    }

    /// Start, keep or stop the listener: it runs exactly while `mcp_server` is in effect and a
    /// port is stored. `port`: the store's `mcp_settings.port`. On a bind failure MCP stays off
    /// (no other port) and the error is returned for the PC.
    pub async fn reconcile(&self, port: Option<u16>) -> Result<McpStatus, McpError> {
        let port = port.filter(|p| *p != 0);
        let want = self.gate.enabled(feature::MCP_SERVER) && port.is_some();
        let mut h = self.handle.lock().await;
        match (want, port, h.as_ref()) {
            (true, Some(p), Some(cur)) if cur.port() == p => Ok(McpStatus::Listening { port: p }),
            (true, Some(p), _) => {
                if let Some(old) = h.take() {
                    self.cred.set_url(None);
                    old.shutdown().await;
                }
                let cfg = McpConfig {
                    port: p,
                    limits: self.limits,
                };
                match McpServer::start(cfg, self.state.clone()).await {
                    Ok(new) => {
                        self.cred.set_url(Some(new.url()));
                        *h = Some(new);
                        tracing::info!(port = p, "mcp server on");
                        Ok(McpStatus::Listening { port: p })
                    }
                    Err(e) => {
                        self.cred.set_url(None);
                        tracing::warn!(port = p, error = %e, "mcp server stays off");
                        Err(e)
                    }
                }
            }
            _ => {
                // Every token goes (also those of a listener that is gone already).
                self.cred.set_url(None);
                if let Some(old) = h.take() {
                    old.shutdown().await;
                    tracing::info!("mcp server off");
                }
                Ok(McpStatus::Off)
            }
        }
    }

    /// Bridge shutdown: the listener stops and every token is revoked.
    pub async fn shutdown(&self) {
        self.cred.set_url(None);
        if let Some(old) = self.handle.lock().await.take() {
            old.shutdown().await;
        }
    }

    pub async fn status(&self) -> McpStatus {
        match self.handle.lock().await.as_ref() {
            Some(h) => McpStatus::Listening { port: h.port() },
            None => McpStatus::Off,
        }
    }
}
