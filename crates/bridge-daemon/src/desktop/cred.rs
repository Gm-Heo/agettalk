//! The PC's saved logins for the VM's browser (design `agent-desktop-vm.md` D4; owner decision
//! 2026-12-21, "the Bridge fills it").
//!
//! * **Same store and rules as the agent browser** (`crate::browser::cred`): the sites, the fill
//!   switch `browser_credentials`, the emergency lock and the audit event
//!   (`browserCredentialFill`, `via=vm`) are the browser's; the right is the profile's desktop
//!   (`mcp.desktop`, with `mcp_desktop` in effect), not its browser
//!   ([`CredBackend::list_vm`], [`CredBackend::prepare_vm`]).
//! * **The page and the field are checked inside the VM, right before typing**, by the guest
//!   program (`cred.fill`, `bridge_vm::guest_proto`): the foreground window is a browser, the
//!   focused element is in its page (never the address bar), the page is https on one of the
//!   site's own entries (not its "may open after a fill" origins: the PC tells the owner a
//!   login goes only into those addresses), the field is a password field (`password`) or
//!   another text field (`username`). Only the guest program types it: never the VM keyboard
//!   (no fallback), never typed again after an answer that did not come.
//! * **The agent never gets the value**: not in a tool result, an error, the live view's overlay
//!   (it shows "a login was filled" only), a log or the audit (site id, field and origin only).
//!   The request's text is wiped after its helper call (`WipeGuestBody`), the value is a
//!   `Secret` (wiped, never in `Debug`). From the first fill on, every value of the filled
//!   sites is masked ([`bridge_browser::redact`]) in every guest text an agent gets (job output,
//!   files, windows, trees, pages), until the Bridge ends.
//! * **Residual risk** (owner, 2026-12-21): the agent is an administrator inside the VM and can
//!   read a filled field some other way (its own script, the browser's devtools, a copy to a
//!   file it transfers). The masking is a value scan, not a sandbox.

use bridge_vm::guest_proto::{
    CredKind, FillRefusal, GuestErrorCode, GuestRequest, GuestResponse, MAX_FILL_SITES, Secret,
};

use super::guest::guest_error;
use super::*;
use crate::browser::cred::{CredRefusal, FillResult};
use crate::mcp::browser_tools::CredField;

/// A refusal of the guest program's checks: the agent's code and what to do.
fn fill_refusal(r: FillRefusal) -> (&'static str, &'static str) {
    match r {
        FillRefusal::NotBrowser => (
            "desktop.cred_not_browser",
            "the front window of the VM is not a web browser: bring the browser with the login \
             page to the front (desktop_window focus), click the field and call again",
        ),
        FillRefusal::NoFocus => (
            "desktop.cred_no_focus",
            "no field of the front window has the keyboard focus: click the login field \
             (desktop_click) and call again",
        ),
        FillRefusal::NotInPage => (
            "desktop.cred_not_in_page",
            "the focus is not in the web page (it may be the address bar): click the login field \
             of the page and call again",
        ),
        FillRefusal::NotHttps => (
            "desktop.cred_not_https",
            "the page is not an https page: saved logins go only to https pages",
        ),
        FillRefusal::WrongSite => (
            "desktop.cred_wrong_site",
            "the page is not on one of this site's saved addresses (desktop_list_sites): open \
             the site's own login page",
        ),
        FillRefusal::WrongField => (
            "desktop.cred_wrong_field",
            "the focused field is not the right kind: field password needs a password field, \
             field username a text field that is not one (and not disabled or read-only); click \
             the right field and call again",
        ),
        FillRefusal::FocusMoved => (
            "desktop.cred_focus_moved",
            "the focus moved, or the VM was too slow, before typing: take a desktop_screenshot, \
             click the field and call again",
        ),
    }
}

/// The saved-login backend's refusal (no probing: an unknown site and one the agent may not use
/// are the same).
fn cred_refusal(r: CredRefusal) -> ToolOutcome {
    let text = match r {
        CredRefusal::UnknownSite => "no saved login with that id for you (see desktop_list_sites)",
        other => other.text(),
    };
    err(r.code(), text)
}

/// The audit's result code of an outcome (a fixed word: the audit takes no free text).
fn audit_code(o: &ToolOutcome) -> &'static str {
    const KNOWN: &[&str] = &[
        "desktop.busy",
        "desktop.human_driving",
        "desktop.starting",
        "desktop.stopping",
        "desktop.not_ready",
        "desktop.vm_off",
        "desktop.helper_off",
        "desktop.helper_outdated",
        "desktop.guest_unavailable",
        "desktop.guest_restarting",
        "desktop.guest_outdated",
        "desktop.secure_desktop",
        "desktop.timeout",
        "desktop.bad_argument",
        "emergency.locked",
    ];
    let code = o
        .structured
        .as_ref()
        .and_then(|s| s.get("error"))
        .and_then(|c| c.as_str())
        .unwrap_or("");
    KNOWN
        .iter()
        .find(|k| **k == code)
        .copied()
        .unwrap_or("desktop.failed")
}

fn kind(field: CredField) -> CredKind {
    match field {
        CredField::Username => CredKind::Username,
        CredField::Password => CredKind::Password,
    }
}

impl DesktopManager {
    /// `desktop_list_sites`.
    pub(super) async fn list_sites(&self, caller: &Binding) -> ToolOutcome {
        let Some(b) = self.cred.get() else {
            return ToolOutcome::ok(
                "No saved sites (the owner adds them on the PC).",
                Some(json!({ "sites": [] })),
            );
        };
        match b.list_vm(Arc::new(caller.clone())).await {
            Ok(sites) => {
                let lines: Vec<String> = sites
                    .iter()
                    .map(|s| format!("{} | {} | {}", s.id, s.label, s.origins.join(" ")))
                    .collect();
                let text = if lines.is_empty() {
                    "No saved sites for you (the owner adds them on the PC).".to_owned()
                } else {
                    format!(
                        "Saved sites (id | name | origins); fill one with desktop_fill_credential:\n{}",
                        lines.join("\n")
                    )
                };
                let list: Vec<_> = sites
                    .iter()
                    .map(|s| json!({ "id": s.id, "label": s.label, "origins": s.origins }))
                    .collect();
                ToolOutcome::ok(text, Some(json!({ "sites": list })))
            }
            Err(r) => cred_refusal(r),
        }
    }

    /// `desktop_fill_credential` (see the module docs).
    pub(super) async fn fill_credential(
        &self,
        caller: &Binding,
        site: String,
        field: CredField,
    ) -> ToolOutcome {
        let Some(b) = self.cred.get() else {
            return cred_refusal(CredRefusal::UnknownSite);
        };
        let audit = |refused: Option<&'static str>, origin: Option<&str>| {
            b.finished_vm(
                caller,
                FillResult {
                    site_id: &site,
                    field,
                    origin,
                    refused,
                },
            );
        };
        // The right, the switches, the lock and the site, before the VM is touched.
        let plan = match b
            .prepare_vm(Arc::new(caller.clone()), site.clone(), field)
            .await
        {
            Ok(p) => p,
            Err(r) => {
                if r != CredRefusal::UnknownSite {
                    audit(Some(r.code()), None);
                }
                return cred_refusal(r);
            }
        };
        let holder = match self.admit(caller) {
            Ok(h) => h,
            Err(o) => {
                audit(Some(audit_code(&o)), None);
                return o;
            }
        };
        // The site's own entries only: the PC tells the owner a login goes only into the login
        // fields of these addresses, and lists the extra origins as pages that may be opened
        // after a fill (the browser's after-fill lock), not as places to type into. Fewer
        // rather than a refusal.
        let mut sites: Vec<String> = plan.sites.iter().map(ToString::to_string).collect();
        sites.truncate(MAX_FILL_SITES);
        let req = GuestRequest::CredFill {
            field: kind(field),
            sites,
            value: Secret::new(plan.value.as_str()),
        };
        // Masked before anything is typed: no later answer shows a value of the site.
        {
            let mut r = self.filled.lock().unwrap_or_else(PoisonError::into_inner);
            for v in &plan.secrets {
                r.add_secret(v);
            }
        }
        drop(plan);
        let r = self.guest_ask(&req, self.call_timeout).await;
        drop(req);
        let _ = self.take_lease(&holder, Instant::now());
        match r {
            Ok(GuestResponse::Filled { origin }) => {
                // The overlay says a login was filled; never any text of it.
                self.show_action(&ViewAction::Fill);
                audit(None, Some(&origin));
                ToolOutcome::ok(
                    "desktop_fill_credential done: the field is filled (you can't see the value). \
                     Now press Enter (desktop_press_key) or click the page's Next / Sign in \
                     button, then take a desktop_screenshot.",
                    Some(json!({ "done": true })),
                )
            }
            Ok(GuestResponse::FillRefused { reason }) => {
                let (code, text) = fill_refusal(reason);
                audit(Some(code), None);
                err(code, text)
            }
            Ok(GuestResponse::Error {
                code: GuestErrorCode::Unsupported,
                ..
            }) => {
                audit(Some("desktop.guest_outdated"), None);
                err(
                    "desktop.guest_outdated",
                    "the program inside the VM is too old to fill saved logins. It is updated \
                     automatically while nobody uses the VM; try again in a few minutes, or ask \
                     the owner in the chat to update the VM helper in the PC app. Never type \
                     the password yourself.",
                )
            }
            Ok(GuestResponse::Error { code, message }) => {
                let o = guest_error(code, &message);
                audit(Some(audit_code(&o)), None);
                o
            }
            Ok(_) => {
                audit(Some("desktop.failed"), None);
                err(
                    "desktop.failed",
                    "the program inside the VM answered something else; take a \
                     desktop_screenshot and check the field before you call again",
                )
            }
            // Never the VM keyboard instead: a program that is not there types nothing.
            Err(f) => {
                let o = self.guest_failed(f).await;
                audit(Some(audit_code(&o)), None);
                o
            }
        }
    }

    /// A guest answer for an agent with every filled value masked (see the module docs).
    pub(super) fn mask_answer(&self, resp: GuestResponse) -> GuestResponse {
        let r = self.filled.lock().unwrap_or_else(PoisonError::into_inner);
        if r.is_empty() {
            return resp;
        }
        mask_response(&r, resp)
    }
}

/// Masks every **text** a guest answer holds (any string the guest wrote: the guest program is
/// the agents' as much as the VM is), field by field. Field names, the `result` tag and the
/// closed enums (error code, refusal, window state) are not text and stay, so any value (a user
/// name `name`, `id` or `edit`) leaves the answer readable. A transfer's `chunk` is file bytes
/// (Base64; masking would corrupt the file, and the transfer is not masked, design §7) and is
/// kept as is. The match is exhaustive: a new answer must say what its texts are.
pub(super) fn mask_response(
    r: &bridge_browser::redact::Redactor,
    resp: GuestResponse,
) -> GuestResponse {
    let m = |s: &mut String| {
        let masked = r.redact(s);
        if masked != *s {
            *s = masked;
        }
    };
    let mut resp = resp;
    match &mut resp {
        GuestResponse::Hello(h) => m(&mut h.exe_sha256),
        GuestResponse::Exec(e) => m(&mut e.output),
        GuestResponse::Procs { procs } => {
            for p in procs {
                m(&mut p.name);
                if let Some(t) = &mut p.title {
                    m(t);
                }
            }
        }
        GuestResponse::File(f) => m(&mut f.content),
        GuestResponse::Listing { entries, .. } => entries.iter_mut().for_each(|e| m(&mut e.name)),
        GuestResponse::Windows { windows } => {
            for w in windows {
                m(&mut w.title);
                m(&mut w.process);
            }
        }
        GuestResponse::Tree(t) => {
            for n in &mut t.nodes {
                m(&mut n.node);
                m(&mut n.role);
                m(&mut n.name);
                if let Some(v) = &mut n.value {
                    m(v);
                }
                n.states.iter_mut().for_each(m);
            }
        }
        GuestResponse::Page(p) => {
            m(&mut p.title);
            if let Some(u) = &mut p.url {
                m(u);
            }
            m(&mut p.text);
            for l in &mut p.links {
                m(&mut l.name);
                m(&mut l.url);
            }
        }
        GuestResponse::Filled { origin } => m(origin),
        GuestResponse::Error { message, .. } => m(message),
        GuestResponse::Chunk(_)
        | GuestResponse::Typed { .. }
        | GuestResponse::Done {}
        | GuestResponse::Wrote { .. }
        | GuestResponse::Edited { .. }
        | GuestResponse::FillRefused { .. } => {}
    }
    resp
}
