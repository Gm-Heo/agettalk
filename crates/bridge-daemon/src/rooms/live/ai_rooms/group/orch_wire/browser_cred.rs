//! The agent browser's saved logins in the AI group (design `agent-browser.md` step 5): the
//! product [`CredBackend`] of `crate::browser`.
//!
//! * **Values stay on the PC.** The sites (label, origins, user name, password) are written on
//!   the PC only (admin channel) and read here from the store's sealed `browser_site` records
//!   ([`SiteStore`]). No phone message carries a value.
//! * **No approval, no per-agent list** (owner decision 2026-12-17): any agent whose profile has
//!   the browser (`mcp.browser`) may list and fill any saved site while `browser_credentials` is
//!   in effect and the emergency lock is off. The fill is still only for the site's registered
//!   origins (checked by the manager on the live page), its values are never shown to the agent
//!   (masked), and every fill is audited (`browserCredentialFill`).
//! * **The desktop VM** (owner decision 2026-12-21, design `agent-desktop-vm.md` D4): the same
//!   sites for an agent whose profile has the desktop (`mcp.desktop`) while `mcp_desktop` and
//!   `browser_credentials` are in effect (`*_vm`); the page and field checks are the guest
//!   program's; the audit entry is the same event with `via=vm`.
//! * The phone's `browser.credential.*` commands (PROTOCOL §13.9) are answered
//!   `room.not_implemented`, and `browser.credential.v1` is not announced, so a phone never
//!   asks. The stored `browser_approval` records of earlier builds stay in the store and are not
//!   read.

use bridge_browser::origin::{Origin, SitePattern};
use bridge_storage::browser::{BrowserSiteRecord, BrowserSites};
use bridge_storage::{AuditEvent, AuditNote, StoreHandle};
use time::OffsetDateTime;

use super::*;
use crate::browser::cred::{
    CredBackend, CredRefusal, FillPlan, FillResult, PagePlan, SiteSummary,
};
use crate::browser::engine::BoxFut;
use crate::mcp::browser_tools::CredField;

/// The store's browser records as this module uses them. Production: [`StoreHandle`].
pub(crate) trait SiteStore: Send + Sync {
    fn sites(&self) -> BoxFut<'_, Option<BrowserSites>>;
    fn audit(&self, note: AuditNote) -> BoxFut<'_, ()>;
}

impl SiteStore for StoreHandle {
    fn sites(&self) -> BoxFut<'_, Option<BrowserSites>> {
        Box::pin(async move { self.browser_sites().await.ok() })
    }
    fn audit(&self, note: AuditNote) -> BoxFut<'_, ()> {
        Box::pin(async move {
            if let Err(e) = self.record_audit(note).await {
                tracing::warn!(error = %e, "a browser login audit entry was not written");
            }
        })
    }
}

fn note(event: AuditEvent, device: Option<&str>, detail: String) -> AuditNote {
    AuditNote {
        at: OffsetDateTime::now_utc(),
        event,
        device_id: device.map(str::to_owned),
        detail: bridge_storage::check_event_detail(event, Some(&detail)).then_some(detail),
    }
}

impl AiLive {
    /// `browser.credential.*` (the caller checked `room.write`): not offered any more (see the
    /// module docs).
    pub(in crate::rooms::live) async fn browser_cred_command(
        self: &Arc<Self>,
        _live: &Arc<Live>,
        _device: &str,
        _kind: &str,
        _payload: Value,
        crid: &str,
    ) -> ServerEvent {
        error(RoomError::NotImplemented.code(), Some(crid))
    }
}

// ---- The product backend ---------------------------------------------------------------------

/// [`CredBackend`] over the group (see the module docs).
pub(crate) struct GroupCred {
    pub(crate) live: Weak<Live>,
    pub(crate) profiles: Arc<dyn McpProfileFlags>,
}

/// Where a saved login is filled: the agent browser, or the desktop VM's browser (design
/// `agent-desktop-vm.md` D4). Each has its own profile right and switch; the store, the fill
/// switch, the lock and the audit event are shared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Via {
    Browser,
    Vm,
}

impl GroupCred {
    /// Every saved site, when the caller may use saved logins there: the fill switch in effect
    /// and the caller's profile has the browser (`mcp.browser`), or for the VM, the desktop
    /// (`mcp.desktop`, with `mcp_desktop` in effect).
    async fn sites_for(
        &self,
        caller: &Binding,
        via: Via,
    ) -> Result<Vec<BrowserSiteRecord>, CredRefusal> {
        let (l, _ai) = ctx(&self.live).ok_or(CredRefusal::Off)?;
        let w = l.orch_wire().ok_or(CredRefusal::Off)?;
        let allowed = match via {
            Via::Browser => self.profiles.browser_on(&caller.agent_id),
            Via::Vm => {
                w.gate.effective(Feature::McpDesktop) && self.profiles.desktop_on(&caller.agent_id)
            }
        };
        if !w.gate.effective(Feature::BrowserCredentials) || !allowed {
            return Err(CredRefusal::Off);
        }
        let store = w.site_store.clone().ok_or(CredRefusal::Off)?;
        let sites = store.sites().await.ok_or(CredRefusal::Unavailable)?;
        Ok(sites.into_values().collect())
    }

    async fn list_via(&self, caller: &Binding, via: Via) -> Result<Vec<SiteSummary>, CredRefusal> {
        let sites = match self.sites_for(caller, via).await {
            Ok(x) => x,
            Err(CredRefusal::Off) => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        Ok(sites
            .into_iter()
            .map(|s| SiteSummary {
                id: s.id.clone(),
                label: s.label.clone(),
                origins: s.origins.clone(),
            })
            .collect())
    }

    /// The caller's site `site`, under the lock check.
    async fn site(
        &self,
        caller: &Binding,
        site: &str,
        via: Via,
    ) -> Result<BrowserSiteRecord, CredRefusal> {
        let sites = self.sites_for(caller, via).await?;
        let (_, ai) = ctx(&self.live).ok_or(CredRefusal::Off)?;
        if ai.rooms.emergency() {
            return Err(CredRefusal::Locked);
        }
        sites
            .into_iter()
            .find(|s| s.id == site)
            .ok_or(CredRefusal::UnknownSite)
    }

    fn patterns(s: &BrowserSiteRecord) -> Result<Vec<SitePattern>, CredRefusal> {
        s.origins
            .iter()
            .map(|o| SitePattern::parse_with(o, s.flags.http_allowed))
            .collect::<Result<_, _>>()
            .map_err(|_| CredRefusal::Unavailable)
    }

    async fn prepare_fill(
        &self,
        caller: Arc<Binding>,
        site: String,
        field: CredField,
        via: Via,
    ) -> Result<FillPlan, CredRefusal> {
        let s = self.site(&caller, &site, via).await?;
        let patterns = Self::patterns(&s)?;
        let also_allow: Vec<Origin> = s
            .flags
            .also_allow_origins
            .iter()
            .map(|o| Origin::of_page(o))
            .collect::<Result<_, _>>()
            .map_err(|_| CredRefusal::Unavailable)?;
        let value = match field {
            CredField::Username => s.username.to_zeroizing(),
            CredField::Password => s.password.to_zeroizing(),
        };
        if value.is_empty() {
            return Err(CredRefusal::UnknownSite);
        }
        let secrets = [s.username.to_zeroizing(), s.password.to_zeroizing()]
            .into_iter()
            .filter(|v| !v.is_empty())
            .collect();
        Ok(FillPlan {
            site_id: s.id.clone(),
            sites: patterns,
            also_allow,
            http_ok: s.flags.http_allowed,
            value,
            secrets,
        })
    }

    /// The audit entry (`browserCredentialFill`; a VM fill has `via=vm`).
    fn audit(&self, caller: &Binding, r: FillResult<'_>, via: Via) {
        let Some((l, ai)) = ctx(&self.live) else {
            return;
        };
        let Some(store) = l.orch_wire().and_then(|w| w.site_store.clone()) else {
            return;
        };
        let mut detail = format!(
            "site={} field={} agent={}",
            r.site_id,
            r.field.as_str(),
            caller.agent_id
        );
        if via == Via::Vm {
            detail.push_str(" via=vm");
        }
        if let Some(o) = r.origin.and_then(|o| Origin::of_page(o).ok()) {
            let host = o.host().to_string().replace(['[', ']'], "");
            detail.push_str(&format!(
                " scheme={} host={host} port={}",
                o.scheme().as_str(),
                o.port()
            ));
        }
        match r.refused {
            None => detail.push_str(" ok=1"),
            Some(code) => detail.push_str(&format!(" ok=0 result={code}")),
        }
        let n = note(AuditEvent::BrowserCredentialFill, None, detail);
        ai.runtime.spawn(async move {
            store.audit(n).await;
        });
    }
}

impl CredBackend for GroupCred {
    fn list(&self, caller: Arc<Binding>) -> BoxFut<'_, Result<Vec<SiteSummary>, CredRefusal>> {
        Box::pin(async move { self.list_via(&caller, Via::Browser).await })
    }

    fn prepare(
        &self,
        caller: Arc<Binding>,
        site: String,
        field: CredField,
    ) -> BoxFut<'_, Result<FillPlan, CredRefusal>> {
        Box::pin(self.prepare_fill(caller, site, field, Via::Browser))
    }

    fn list_vm(&self, caller: Arc<Binding>) -> BoxFut<'_, Result<Vec<SiteSummary>, CredRefusal>> {
        Box::pin(async move { self.list_via(&caller, Via::Vm).await })
    }

    fn prepare_vm(
        &self,
        caller: Arc<Binding>,
        site: String,
        field: CredField,
    ) -> BoxFut<'_, Result<FillPlan, CredRefusal>> {
        Box::pin(self.prepare_fill(caller, site, field, Via::Vm))
    }

    fn finished_vm(&self, caller: &Binding, r: FillResult<'_>) {
        self.audit(caller, r, Via::Vm);
    }

    fn page_plan(
        &self,
        caller: Arc<Binding>,
        site: String,
        _field: CredField,
    ) -> BoxFut<'_, Result<PagePlan, CredRefusal>> {
        Box::pin(async move {
            let s = self.site(&caller, &site, Via::Browser).await?;
            Ok(PagePlan {
                sites: Self::patterns(&s)?,
                http_ok: s.flags.http_allowed,
            })
        })
    }

    fn headed_sites(&self) -> BoxFut<'_, Vec<SitePattern>> {
        Box::pin(async move {
            let Some((l, _)) = ctx(&self.live) else {
                return Vec::new();
            };
            let Some(w) = l.orch_wire() else {
                return Vec::new();
            };
            // As the trait says: nothing while saved logins are off.
            if !w.gate.effective(Feature::BrowserCredentials) {
                return Vec::new();
            }
            let Some(store) = w.site_store.clone() else {
                return Vec::new();
            };
            let Some(sites) = store.sites().await else {
                return Vec::new();
            };
            sites
                .into_values()
                .filter(|s| s.flags.headed)
                .filter_map(|s| Self::patterns(&s).ok())
                .flatten()
                .collect()
        })
    }

    fn finished(&self, caller: &Binding, r: FillResult<'_>) {
        self.audit(caller, r, Via::Browser);
    }
}
