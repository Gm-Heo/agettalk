//! The credential fill's contract with the rest of the Bridge (design `agent-browser.md` step 5,
//! C.3): the manager asks a [`CredBackend`] for the sites an agent may see and for a
//! [`FillPlan`] (the value and the lock to apply), then checks the live page itself.
//!
//! The product backend (`rooms::live::ai_rooms::group::orch_wire::browser_cred`) reads the
//! store's sealed `browser_site` records and the remembered approvals, asks the owner's phone
//! for a first-use approval (approve-v1 `browser.credential`) and writes the audit entries. The
//! tests use a fake.
//!
//! The value is in a [`Zeroizing`] buffer from the store to the CDP frame that types it (which
//! is wiped too, `bridge_browser::cdp`); it is never in a `Debug` output, a log, an error or a
//! tool result.

use std::fmt;
use std::sync::Arc;

use bridge_browser::origin::{Origin, SitePattern};
use zeroize::Zeroizing;

use super::engine::BoxFut;
use crate::mcp::Binding;
use crate::mcp::browser_tools::CredField;

/// What `browser_list_sites` shows of one site: never a user name or a password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteSummary {
    pub id: String,
    pub label: String,
    /// The stored origin entries (ASCII).
    pub origins: Vec<String>,
}

/// Why the backend refused a fill (a code and a fixed text; never a value).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredRefusal {
    /// No such site, or the agent may not use it (the same answer: no probing).
    UnknownSite,
    /// The feature is not in effect, or the agent's profile has no browser.
    Off,
    /// The emergency lock is on.
    Locked,
    /// The owner was asked on the phone; try again after the answer.
    ApprovalPending,
    /// The owner refused this request.
    Rejected,
    /// Too many open requests.
    Limit,
    /// The store could not be read.
    Unavailable,
}

impl CredRefusal {
    pub fn code(self) -> &'static str {
        match self {
            Self::UnknownSite => "browser.cred_unknown_site",
            Self::Off => "feature.disabled",
            Self::Locked => "emergency.locked",
            Self::ApprovalPending => "browser.cred_approval_pending",
            Self::Rejected => "browser.cred_rejected",
            Self::Limit => "browser.cred_limit",
            Self::Unavailable => "browser.cred_unavailable",
        }
    }

    pub fn text(self) -> &'static str {
        match self {
            Self::UnknownSite => "no saved login with that id for you (see browser_list_sites)",
            Self::Off => "saved logins are not available",
            Self::Locked => "the Bridge is locked",
            Self::ApprovalPending => {
                "the owner was asked on the phone to allow this login; try again after they \
                 answer"
            }
            Self::Rejected => "the owner did not allow this login",
            Self::Limit => "too many login requests are waiting",
            Self::Unavailable => "saved logins could not be read",
        }
    }
}

/// One approved fill: what to type and what the context may reach afterwards.
pub struct FillPlan {
    pub site_id: String,
    pub sites: Vec<SitePattern>,
    pub also_allow: Vec<Origin>,
    pub http_ok: bool,
    /// The value of the asked field.
    pub value: Zeroizing<String>,
    /// Every value of the site (user name and password): masked in the whole context from now
    /// on, whichever field was filled.
    pub secrets: Vec<Zeroizing<String>>,
}

impl fmt::Debug for FillPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FillPlan")
            .field("site_id", &self.site_id)
            .field("sites", &self.sites.len())
            .field("http_ok", &self.http_ok)
            .finish_non_exhaustive()
    }
}

/// What the page is checked against before an approval is looked at or asked for (B6: the
/// owner is not asked for a fill the page would refuse anyway).
#[derive(Debug, Clone)]
pub struct PagePlan {
    pub sites: Vec<SitePattern>,
    pub http_ok: bool,
}

/// How a fill ended, for the audit entry (`browserCredentialFill`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FillResult<'a> {
    pub site_id: &'a str,
    pub field: CredField,
    /// The page's origin (ASCII), when the page was looked at.
    pub origin: Option<&'a str>,
    /// `None`: typed and confirmed; else the refusal code.
    pub refused: Option<&'static str>,
}

pub trait CredBackend: Send + Sync {
    /// The sites `caller`'s agent may use.
    fn list(&self, caller: Arc<Binding>) -> BoxFut<'_, Result<Vec<SiteSummary>, CredRefusal>>;
    /// Every check that is not about the page (C.3): the agent may use the site, the feature is
    /// in effect, no lock, an approval holds (else the owner is asked and `ApprovalPending`).
    fn prepare(
        &self,
        caller: Arc<Binding>,
        site: String,
        field: CredField,
    ) -> BoxFut<'_, Result<FillPlan, CredRefusal>>;
    /// The site's origins for the page check, with every check of [`Self::prepare`] but the
    /// approval (nothing is asked). By default [`Self::prepare`]'s, for a backend that never
    /// asks.
    fn page_plan(
        &self,
        caller: Arc<Binding>,
        site: String,
        field: CredField,
    ) -> BoxFut<'_, Result<PagePlan, CredRefusal>> {
        Box::pin(async move {
            self.prepare(caller, site, field).await.map(|p| PagePlan {
                sites: p.sites.clone(),
                http_ok: p.http_ok,
            })
        })
    }
    /// The audit entry of a fill that got past [`Self::prepare`] (and of one refused there,
    /// but for an unknown site).
    fn finished(&self, caller: &Binding, result: FillResult<'_>);
}
