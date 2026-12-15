//! The agent browser's saved logins in the AI group (design `agent-browser.md` step 5,
//! PROTOCOL §13.9): the product [`CredBackend`] of `crate::browser`, and the owner's phone
//! answers.
//!
//! * **Values stay on the PC.** The sites (label, origins, user name, password, allowed agents)
//!   are written on the PC only (admin channel) and read here from the store's sealed
//!   `browser_site` records ([`SiteStore`]). No phone message carries a value; the request card
//!   shows the site's id, revision, label and origins (ASCII and Unicode), the agent and the
//!   scope.
//! * **First use is approved on the phone.** A fill with no approval that holds makes a request
//!   (`browser.credential.request`, not persisted, sent again after `sync.complete`) and answers
//!   `browser.cred_approval_pending`. The owner picks a scope (this session only, 1, 7 or 30
//!   days) and signs an approve-v1 `browser.credential` challenge whose text binds the site id
//!   and revision, label, origins, agent and scope; the device needs `room.approve` and the
//!   device permission `browser.credential` (never granted by default) and must manage the
//!   group. At `approval.sign` the binding is rebuilt from the live request, the live site record
//!   and the agent's live profile digest.
//! * **Remembered** in the store (`browser_approval`, at most 30 days, bound to the site id, the
//!   digest of its origins, the agent and its profile digest) or, for "this session only", in
//!   memory for the asking run's session (at most 12 hours). An edit of the site's origins or
//!   agents, a profile change, a revocation (phone or PC) or the emergency lock ends it.
//! * **Bounded**: [`REQUESTS_MAX`] requests, one per run and site.

use std::time::{Duration, Instant};

use bridge_browser::origin::{Origin, SitePattern};
use bridge_protocol::messages::{
    BROWSER_CREDENTIAL_APPROVALS_EVENT, BROWSER_CREDENTIAL_REQUEST_EVENT,
    BROWSER_CREDENTIAL_UPDATE_EVENT, BrowserCredentialApprove, BrowserCredentialList,
    BrowserCredentialReject, BrowserCredentialRevoke,
};
use bridge_rooms::browser_cred::{
    BrowserCredentialApproval, CredentialAgent, RememberScope, ShownOrigin,
    browser_credential_approval,
};
use bridge_rooms::challenge::ChallengeKind;
use bridge_rooms::clock::Clock;
use bridge_rooms::talk::AgentHandle;
use bridge_rooms::tasks::{ApprovalRequest, ApprovalScope};
use bridge_storage::browser::{
    BrowserApprovalRecord, BrowserApprovals, BrowserSiteRecord, BrowserSites, origins_digest,
};
use bridge_storage::{AuditEvent, AuditNote, StoreHandle};
use time::OffsetDateTime;

use super::*;
use crate::browser::cred::{
    CredBackend, CredRefusal, FillPlan, FillResult, PagePlan, SiteSummary,
};
use crate::browser::engine::BoxFut;
use crate::mcp::browser_tools::CredField;

/// Requests remembered at most (pending and finished).
pub(crate) const REQUESTS_MAX: usize = 32;
/// A pending request is cancelled after this (the agent asks again).
const REQUEST_TTL: Duration = Duration::from_secs(15 * 60);
/// A finished request is forgotten after this.
const FINISHED_KEEP: Duration = Duration::from_secs(10 * 60);
/// After a rejection the run's next tries within this are refused without asking again.
const REJECT_QUIET: Duration = Duration::from_secs(60);
/// Outstanding `browser.credential` challenges.
const BROWSER_SIGNS_MAX: usize = 32;
/// "This session only" approvals at most.
const SESSION_GRANTS_MAX: usize = 64;

/// The store's browser records as this module uses them. Production: [`StoreHandle`].
pub(crate) trait SiteStore: Send + Sync {
    fn sites(&self) -> BoxFut<'_, Option<BrowserSites>>;
    fn approvals(&self) -> BoxFut<'_, Option<BrowserApprovals>>;
    fn put_approval(&self, r: BrowserApprovalRecord, note: AuditNote) -> BoxFut<'_, bool>;
    fn remove_approval(&self, id: String, note: AuditNote) -> BoxFut<'_, Option<bool>>;
    fn audit(&self, note: AuditNote) -> BoxFut<'_, ()>;
}

impl SiteStore for StoreHandle {
    fn sites(&self) -> BoxFut<'_, Option<BrowserSites>> {
        Box::pin(async move { self.browser_sites().await.ok() })
    }
    fn approvals(&self) -> BoxFut<'_, Option<BrowserApprovals>> {
        Box::pin(async move { self.browser_approvals().await.ok() })
    }
    fn put_approval(&self, r: BrowserApprovalRecord, note: AuditNote) -> BoxFut<'_, bool> {
        Box::pin(async move { self.put_browser_approval(r, note).await.is_ok() })
    }
    fn remove_approval(&self, id: String, note: AuditNote) -> BoxFut<'_, Option<bool>> {
        Box::pin(async move { self.remove_browser_approval(&id, note).await.ok() })
    }
    fn audit(&self, note: AuditNote) -> BoxFut<'_, ()> {
        Box::pin(async move {
            if let Err(e) = self.record_audit(note).await {
                tracing::warn!(error = %e, "a browser login audit entry was not written");
            }
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReqState {
    Pending,
    /// Signed; the approval is being stored.
    Approving,
    Approved,
    Rejected,
    Cancelled,
}

impl ReqState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending | Self::Approving => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Cancelled => "cancelled",
        }
    }
}

/// One request of a run to use a site.
#[derive(Debug, Clone)]
pub(crate) struct CredRequest {
    pub(crate) request_id: String,
    pub(crate) room_id: String,
    pub(crate) agent_id: String,
    pub(crate) lane_room_id: String,
    pub(crate) session_id: String,
    pub(crate) generation: u64,
    pub(crate) handle: String,
    pub(crate) site_id: String,
    pub(crate) revision: u64,
    pub(crate) label: String,
    pub(crate) origins: Vec<ShownOrigin>,
    pub(crate) origins_sha: [u8; 32],
    pub(crate) created_ms: u64,
    created: Instant,
    pub(crate) state: ReqState,
    finished: Option<Instant>,
}

impl CredRequest {
    fn payload(&self) -> Value {
        let origins: Vec<Value> = self
            .origins
            .iter()
            .map(|o| match &o.unicode {
                Some(u) => json!({ "ascii": o.ascii, "unicode": u }),
                None => json!({ "ascii": o.ascii }),
            })
            .collect();
        json!({
            "v": wire::EVENT_VERSION,
            "roomId": self.room_id,
            "requestId": self.request_id,
            "agentId": self.agent_id,
            "handle": self.handle,
            "laneId": self.lane_room_id,
            "siteId": self.site_id,
            "revision": self.revision,
            "label": self.label,
            "origins": origins,
            "scopes": RememberScope::ALL.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
            "createdAtMs": self.created_ms,
        })
    }

    fn update(&self) -> (String, Value) {
        (
            self.room_id.clone(),
            json!({
                "v": wire::EVENT_VERSION,
                "roomId": self.room_id,
                "requestId": self.request_id,
                "state": self.state.as_str(),
                "atMs": now_ms(),
            }),
        )
    }

    fn of_run(&self, b: &Binding) -> bool {
        self.agent_id == b.agent_id
            && self.lane_room_id == b.lane_room_id
            && self.session_id == b.session_id
    }
}

/// A "this session only" approval.
#[derive(Debug, Clone)]
pub(crate) struct SessionGrant {
    pub(crate) approval_id: String,
    pub(crate) room_id: String,
    pub(crate) site_id: String,
    pub(crate) label: String,
    pub(crate) origins_sha: [u8; 32],
    /// The site's revision when approved: any edit ends it.
    pub(crate) site_revision: u64,
    /// The device that approved it: it must still be active and hold `browser.credential`.
    pub(crate) device_id: String,
    pub(crate) agent_id: String,
    pub(crate) profile_digest: [u8; 32],
    pub(crate) lane_room_id: String,
    pub(crate) session_id: String,
    pub(crate) expires: Instant,
    pub(crate) expires_ms: u64,
}

/// The requests and the session approvals (one leaf mutex in [`OrchWire`]).
#[derive(Debug, Default)]
pub(crate) struct BrowserCreds {
    requests: HashMap<String, CredRequest>,
    grants: Vec<SessionGrant>,
}

impl BrowserCreds {
    /// Pending requests past [`REQUEST_TTL`] or whose run is gone are cancelled, finished ones
    /// past [`FINISHED_KEEP`] forgotten; grants past their time or of a gone run dropped. The
    /// updates to publish.
    fn sweep(&mut self, now: Instant, live: impl Fn(&str, &str) -> bool) -> Vec<(String, Value)> {
        self.requests.retain(|_, r| {
            r.finished
                .is_none_or(|f| now.saturating_duration_since(f) < FINISHED_KEEP)
        });
        let mut out = Vec::new();
        for r in self.requests.values_mut() {
            let open = matches!(r.state, ReqState::Pending | ReqState::Approving);
            if open
                && (now.saturating_duration_since(r.created) >= REQUEST_TTL
                    || !live(&r.lane_room_id, &r.session_id))
            {
                r.state = ReqState::Cancelled;
                r.finished = Some(now);
                out.push(r.update());
            }
        }
        self.grants
            .retain(|g| g.expires > now && live(&g.lane_room_id, &g.session_id));
        out
    }

    /// The emergency lock: every request cancelled, every session approval gone.
    fn lock_all(&mut self, now: Instant) -> Vec<(String, Value)> {
        self.grants.clear();
        let mut out = Vec::new();
        for r in self.requests.values_mut() {
            if matches!(r.state, ReqState::Pending | ReqState::Approving) {
                r.state = ReqState::Cancelled;
                r.finished = Some(now);
                out.push(r.update());
            }
        }
        out
    }

    fn pending_in(&self, room_id: &str) -> Vec<&CredRequest> {
        let mut v: Vec<&CredRequest> = self
            .requests
            .values()
            .filter(|r| r.state == ReqState::Pending && r.room_id == room_id)
            .collect();
        v.sort_by(|a, b| (a.created_ms, &a.request_id).cmp(&(b.created_ms, &b.request_id)));
        v
    }

    /// The run's request for `site`, if any.
    fn of_run_for(&self, b: &Binding, site: &str) -> Option<&CredRequest> {
        self.requests
            .values()
            .filter(|r| r.of_run(b) && r.site_id == site)
            .max_by_key(|r| r.created_ms)
    }

    fn insert(&mut self, r: CredRequest) -> Result<(), CredRefusal> {
        while self.requests.len() >= REQUESTS_MAX {
            let Some(oldest) = self
                .requests
                .values()
                .filter_map(|r| r.finished.map(|f| (f, r.request_id.clone())))
                .min()
                .map(|(_, id)| id)
            else {
                return Err(CredRefusal::Limit);
            };
            self.requests.remove(&oldest);
        }
        self.requests.insert(r.request_id.clone(), r);
        Ok(())
    }

    fn finish(&mut self, id: &str, state: ReqState) -> Option<(String, Value)> {
        let r = self.requests.get_mut(id)?;
        r.state = state;
        r.finished = Some(Instant::now());
        Some(r.update())
    }
}

/// A `browser.credential` challenge: the request, the scope, the device, the binding it was
/// issued for (its room is used; `current` is rebuilt at `approval.sign`).
pub(crate) struct BrowserSign {
    request_id: String,
    scope: RememberScope,
    device: String,
    binding: ChallengeBinding,
    expires: Instant,
}

fn now_ms() -> u64 {
    SystemClock.unix_ms()
}

/// The origins as the card shows them: ASCII, and Unicode when it differs (punycode hosts).
fn shown(origins: &[String], http_allowed: bool) -> Option<Vec<ShownOrigin>> {
    origins
        .iter()
        .map(|o| {
            let p = SitePattern::parse_with(o, http_allowed).ok()?;
            let unicode = p.unicode_display();
            Some(ShownOrigin {
                ascii: o.clone(),
                unicode: (unicode != *o).then_some(unicode),
            })
        })
        .collect()
}

/// The approve-v1 request of `r` with `scope`, for `device`; `name`/`digest` are the agent's
/// display name and profile digest as they are now.
fn sign_request(
    r: &CredRequest,
    bridge_id: &str,
    device: &str,
    scope: RememberScope,
    name: &str,
    digest: [u8; 32],
) -> Result<ApprovalRequest, &'static str> {
    let invalid = RoomError::Invalid.code();
    let handle = AgentHandle::new(&r.handle).ok_or(invalid)?;
    browser_credential_approval(
        &ApprovalScope {
            bridge_id,
            device_id: device,
            room_id: &r.room_id,
            session_id: &r.session_id,
            generation: r.generation,
        },
        &r.request_id,
        &CredentialAgent {
            name,
            profile_id: &r.agent_id,
            profile_digest: digest,
        },
        &BrowserCredentialApproval {
            handle: &handle,
            site_id: &r.site_id,
            revision: r.revision,
            label: &r.label,
            origins: &r.origins,
            agent_id: &r.agent_id,
            scope,
        },
    )
    .map_err(|_| invalid)
}

fn note(event: AuditEvent, device: Option<&str>, detail: String) -> AuditNote {
    AuditNote {
        at: OffsetDateTime::now_utc(),
        event,
        device_id: device.map(str::to_owned),
        detail: bridge_storage::check_event_detail(event, Some(&detail)).then_some(detail),
    }
}

impl OrchWire {
    fn creds(&self) -> std::sync::MutexGuard<'_, BrowserCreds> {
        self.browser_creds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn browser_signs(&self) -> std::sync::MutexGuard<'_, HashMap<String, BrowserSign>> {
        self.browser_signs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn sweep_creds(&self, locked: bool) -> Vec<(String, Value)> {
        let mut c = self.creds();
        if locked {
            return c.lock_all(Instant::now());
        }
        c.sweep(Instant::now(), |l, s| self.registry.has_session(l, s))
    }
}

impl AiLive {
    /// `browser.credential.update`s into the group's sequencer (not persisted), without waiting.
    fn send_cred_updates(&self, updates: Vec<(String, Value)>) {
        let items: Vec<_> = updates
            .into_iter()
            .map(|(room, p)| {
                seq::group_item(
                    &room,
                    &room,
                    BROWSER_CREDENTIAL_UPDATE_EVENT,
                    p,
                    false,
                    None,
                )
            })
            .collect();
        if items.is_empty() {
            return;
        }
        let tx = self.seq_tx.clone();
        self.runtime.spawn(async move {
            let _ = tx.send(SeqIn::Items(items)).await;
        });
    }

    /// After the emergency lock and the owner's switches (from `confirm_sweep`): requests whose
    /// run is gone are cancelled; under the lock every request and session approval goes.
    pub(super) fn browser_sweep(&self, locked: bool) {
        let Some(w) = self.group.orch.get() else {
            return;
        };
        let u = w.sweep_creds(locked);
        self.send_cred_updates(u);
    }

    /// After a sync: each pending request of a group `device` may view, without a sequence, for
    /// a device that holds `browser.credential` (the only ones that can answer).
    pub(super) fn pending_cred_requests_for(&self, live: &Live, device: &str) -> Vec<ServerEvent> {
        if !live.backend.device_has(device, perm::BROWSER_CREDENTIAL) {
            return Vec::new();
        }
        let Some(w) = self.group.orch.get() else {
            return Vec::new();
        };
        let u = w.sweep_creds(self.rooms.emergency());
        self.send_cred_updates(u);
        let mut out = Vec::new();
        for gid in Self::group_ids(live) {
            if !self.group_allows(live, &gid, device, bridge_rooms::acl::RoomPermission::View) {
                continue;
            }
            let payloads: Vec<Value> = w
                .creds()
                .pending_in(&gid)
                .iter()
                .map(|r| r.payload())
                .collect();
            out.extend(
                payloads
                    .into_iter()
                    .map(|p| ai_event(BROWSER_CREDENTIAL_REQUEST_EVENT, &gid, None, p)),
            );
        }
        out
    }

    /// Whether `device` may answer saved-login requests of `gid`: manages it, holds
    /// `room.approve` and `browser.credential`, the feature is in effect.
    fn may_answer_creds(
        &self,
        live: &Live,
        w: &OrchWire,
        gid: &str,
        device: &str,
    ) -> Result<(), &'static str> {
        if !w.gate.effective(Feature::BrowserCredentials) {
            return Err("feature.disabled");
        }
        if !self.manages(live, gid, device)
            || !live.backend.device_has(device, perm::ROOM_APPROVE)
            || !live.backend.device_has(device, perm::BROWSER_CREDENTIAL)
        {
            return Err(RoomError::PermDenied.code());
        }
        Ok(())
    }

    /// `browser.credential.*` (the caller checked `room.write` and that the payload names a
    /// valid id).
    pub(in crate::rooms::live) async fn browser_cred_command(
        self: &Arc<Self>,
        live: &Arc<Live>,
        device: &str,
        kind: &str,
        payload: Value,
        crid: &str,
    ) -> ServerEvent {
        let c = Some(crid);
        let Some(w) = self.group.orch.get().cloned() else {
            return error(RoomError::NotImplemented.code(), c);
        };
        let gid = match payload.get("roomId").and_then(Value::as_str) {
            Some(g) if self.is_group_room(live, g) => g.to_owned(),
            _ => return error(RoomError::PermDenied.code(), c),
        };
        if let Err(code) = self.may_answer_creds(live, &w, &gid, device) {
            return error(code, c);
        }
        let locked = self.rooms.emergency();
        let u = w.sweep_creds(locked);
        self.send_cred_updates(u);
        match kind {
            "browser.credential.list" => {
                if serde_json::from_value::<BrowserCredentialList>(payload).is_err() {
                    return error(RoomError::Invalid.code(), c);
                }
                self.cred_approvals(&w, &gid, crid).await
            }
            "browser.credential.revoke" => {
                let Ok(x) = serde_json::from_value::<BrowserCredentialRevoke>(payload) else {
                    return error(RoomError::Invalid.code(), c);
                };
                if bridge_protocol::validate::check_id(&x.approval_id).is_err() {
                    return error(RoomError::Invalid.code(), c);
                }
                // A revocation only takes away: allowed under the lock too.
                let in_memory = {
                    let mut cr = w.creds();
                    let before = cr.grants.len();
                    cr.grants
                        .retain(|g| !(g.approval_id == x.approval_id && g.room_id == gid));
                    before != cr.grants.len()
                };
                let stored = match &w.site_store {
                    Some(s) if !in_memory => {
                        // Only an approval of an agent of this room (as the list shows).
                        match s.approvals().await {
                            None => return error("browser.cred_unavailable", c),
                            Some(all) => {
                                if !all.get(&x.approval_id).is_some_and(|a| {
                                    self.member(&gid, &a.agent_id).is_some()
                                }) {
                                    return error("browser.cred_unknown_approval", c);
                                }
                            }
                        }
                        let n = note(
                            AuditEvent::BrowserCredentialApproval,
                            Some(device),
                            format!("approval={} change=revoked by=phone", x.approval_id),
                        );
                        s.remove_approval(x.approval_id.clone(), n).await
                    }
                    _ => Some(false),
                };
                match stored {
                    Some(true) => {}
                    Some(false) if in_memory => {}
                    Some(false) => return error("browser.cred_unknown_approval", c),
                    None => return error("browser.cred_unavailable", c),
                }
                self.cred_approvals(&w, &gid, crid).await
            }
            "browser.credential.reject" => {
                let Ok(x) = serde_json::from_value::<BrowserCredentialReject>(payload) else {
                    return error(RoomError::Invalid.code(), c);
                };
                let done = {
                    let mut cr = w.creds();
                    match cr.requests.get(&x.request_id) {
                        Some(r) if r.room_id == gid && r.state == ReqState::Pending => {
                            cr.finish(&x.request_id, ReqState::Rejected)
                        }
                        _ => None,
                    }
                };
                let Some(u) = done else {
                    return error("approval.stale", c);
                };
                self.send_cred_updates(vec![u.clone()]);
                ai_event(BROWSER_CREDENTIAL_UPDATE_EVENT, &gid, c, u.1)
            }
            "browser.credential.approve" => {
                let Ok(x) = serde_json::from_value::<BrowserCredentialApprove>(payload) else {
                    return error(RoomError::Invalid.code(), c);
                };
                if locked {
                    return error("emergency.locked", c);
                }
                let Some(scope) = RememberScope::parse(&x.scope) else {
                    return error(RoomError::Invalid.code(), c);
                };
                self.cred_approve(live, &w, &gid, device, &x.request_id, scope, crid)
            }
            _ => error(RoomError::NotImplemented.code(), c),
        }
    }

    /// `browser.credential.approvals`: the stored approvals and this run's session approvals of
    /// the group's agents (no value; label from the live site).
    async fn cred_approvals(&self, w: &OrchWire, gid: &str, crid: &str) -> ServerEvent {
        let (sites, stored) = match &w.site_store {
            Some(s) => (s.sites().await, s.approvals().await),
            None => (None, None),
        };
        let (Some(sites), Some(stored)) = (sites, stored) else {
            return error("browser.cred_unavailable", Some(crid));
        };
        let label = |id: &str| sites.get(id).map(|s| s.label.clone()).unwrap_or_default();
        // Only the approvals of this room's agents (a phone in another room never sees them).
        let mut list: Vec<Value> = stored
            .values()
            .filter(|a| self.member(gid, &a.agent_id).is_some())
            .map(|a| {
                json!({
                    "approvalId": a.id,
                    "siteId": a.site_id,
                    "label": label(&a.site_id),
                    "agentId": a.agent_id,
                    "expiresAtMs": a.expires_at_ms,
                    "session": false,
                })
            })
            .collect();
        list.extend(
            w.creds()
                .grants
                .iter()
                .filter(|g| g.room_id == gid)
                .map(|g| {
                    json!({
                        "approvalId": g.approval_id,
                        "siteId": g.site_id,
                        "label": g.label,
                        "agentId": g.agent_id,
                        "expiresAtMs": g.expires_ms,
                        "session": true,
                    })
                }),
        );
        ai_event(
            BROWSER_CREDENTIAL_APPROVALS_EVENT,
            gid,
            Some(crid),
            json!({ "v": wire::EVENT_VERSION, "roomId": gid, "approvals": list }),
        )
    }

    #[expect(clippy::too_many_arguments, reason = "one command's inputs")]
    fn cred_approve(
        &self,
        live: &Arc<Live>,
        w: &OrchWire,
        gid: &str,
        device: &str,
        request_id: &str,
        scope: RememberScope,
        crid: &str,
    ) -> ServerEvent {
        let c = Some(crid);
        let req = w.creds().requests.get(request_id).cloned();
        let Some(req) = req.filter(|r| r.room_id == gid) else {
            return error("approval.stale", c);
        };
        if req.state != ReqState::Pending {
            return error("approval.stale", c);
        }
        let active = live.backend.device_active(device);
        let issued = {
            let Some(mut g) = live.rooms.lock() else {
                return error(RoomError::Internal.code(), c);
            };
            if !active || g.approval_key(device).is_none() {
                return error(RoomError::ApprovalKeyNotEnrolled.code(), c);
            }
            let st = &mut *g;
            let bridge_id = st.bridge_id.clone();
            let Some((name, digest)) = st.exec.registry().get(&req.agent_id).and_then(|v| {
                let name = AgentMeta::of(&v).name;
                Some((name, st.exec.registry().current_digest(&req.agent_id)?))
            }) else {
                return error("approval.stale", c);
            };
            let r = match sign_request(&req, &bridge_id, device, scope, &name, digest) {
                Ok(r) => r,
                Err(code) => return error(code, c),
            };
            match st
                .challenges
                .issue(r.binding.clone(), &r.text, st.exec.registry())
            {
                Ok(i) => (r, i),
                Err(RoomError::NotImplemented) => return error("feature.disabled", c),
                Err(e) => return error(e.code(), c),
            }
        };
        let (r, issued) = issued;
        remember(
            &mut *w.browser_signs(),
            BROWSER_SIGNS_MAX,
            |s: &BrowserSign| s.expires,
            issued.challenge_id.clone(),
            BrowserSign {
                request_id: req.request_id.clone(),
                scope,
                device: device.to_owned(),
                binding: r.binding.clone(),
                expires: Instant::now() + SIGN_TTL,
            },
        );
        let room = r.binding.room_id.clone();
        event(
            &ApprovalChallenge::new(&r.binding, &issued, &r.text),
            Some(&room),
            c,
        )
        .unwrap_or_else(|| error(RoomError::Internal.code(), c))
    }

    /// Whether `challenge_id` is a `browser.credential` challenge of this group.
    pub(in crate::rooms::live) fn owns_browser_challenge(&self, challenge_id: &str) -> bool {
        self.group
            .orch
            .get()
            .is_some_and(|w| w.browser_signs().contains_key(challenge_id))
    }

    /// `approval.sign` of a `browser.credential` challenge: its own device only; the binding is
    /// rebuilt from the live request (still pending), the live site record (same revision and
    /// origins) and the agent's live profile; verified and consumed once. Then the approval is
    /// remembered (stored for 1, 7 or 30 days; in memory for this session only).
    pub(in crate::rooms::live) fn browser_sign(
        self: &Arc<Self>,
        live: &Arc<Live>,
        rec: &DeviceRecord,
        a: wire::ApprovalSign,
        crid: &str,
    ) -> ServerEvent {
        let c = Some(crid);
        let device = rec.device_id.as_str();
        let Some(w) = self.group.orch.get().cloned() else {
            return error(RoomError::ApprovalNotFound.code(), c);
        };
        let entry = {
            let mut signs = w.browser_signs();
            match signs.get(&a.challenge_id) {
                Some(e) if e.device == device => signs.remove(&a.challenge_id),
                _ => None,
            }
        };
        let refuse = |code: &str| {
            live.denied(device, "approval.sign", code);
            error(code, c)
        };
        let Some(entry) = entry else {
            return refuse(RoomError::ApprovalNotFound.code());
        };
        if !rec.has(perm::ROOM_WRITE) {
            return refuse(RoomError::PermDenied.code());
        }
        if let Err(code) = self.may_answer_creds(live, &w, &entry.binding.room_id, device) {
            return refuse(code);
        }
        let locked = self.rooms.emergency();
        let u = w.sweep_creds(locked);
        self.send_cred_updates(u);
        if locked {
            return refuse("emergency.locked");
        }
        let req = match w.creds().requests.get(&entry.request_id).cloned() {
            Some(r) if r.state == ReqState::Pending => r,
            _ => return refuse("approval.stale"),
        };
        let active = live.backend.device_active(device);
        let verified = {
            let Some(mut g) = live.rooms.lock() else {
                return refuse(RoomError::Internal.code());
            };
            let st = &mut *g;
            let key = if active {
                st.approval_key(device)
            } else {
                None
            };
            let Some(acl) = st.ai_acl(&entry.binding.room_id).cloned() else {
                return refuse(RoomError::PermDenied.code());
            };
            let bridge_id = st.bridge_id.clone();
            let Some((name, digest)) = st.exec.registry().get(&req.agent_id).and_then(|v| {
                let name = AgentMeta::of(&v).name;
                Some((name, st.exec.registry().current_digest(&req.agent_id)?))
            }) else {
                return refuse("approval.stale");
            };
            let current = match sign_request(&req, &bridge_id, device, entry.scope, &name, digest) {
                Ok(r) => r.binding,
                Err(_) => return refuse("approval.stale"),
            };
            st.challenges
                .verify_and_consume(
                    &a.challenge_id,
                    device,
                    &a.signature_der,
                    key.as_ref(),
                    &current,
                    &acl,
                    st.exec.registry(),
                )
                .map(|x| (x, digest))
        };
        let (approved, digest) = match verified {
            Ok(x) => x,
            Err(e) => return refuse(e.code()),
        };
        if approved.kind() != ChallengeKind::BrowserCredential
            || approved.request_id() != req.request_id
        {
            return refuse(RoomError::Invalid.code());
        }
        {
            let mut cr = w.creds();
            match cr.requests.get_mut(&req.request_id) {
                Some(r) if r.state == ReqState::Pending => r.state = ReqState::Approving,
                _ => return refuse("approval.stale"),
            }
        }
        // The site must still be the one signed for (revision and origins): checked against the
        // store before the approval is remembered.
        let me = self.clone();
        let device_id = device.to_owned();
        let scope = entry.scope;
        let p = json!({
            "v": wire::EVENT_VERSION,
            "roomId": req.room_id,
            "requestId": req.request_id,
            "state": "consumed",
        });
        let room = req.room_id.clone();
        self.runtime.spawn(async move {
            let ok = me
                .remember_approval(&w, &req, scope, digest, &device_id)
                .await;
            let u = w.creds().finish(
                &req.request_id,
                if ok {
                    ReqState::Approved
                } else {
                    ReqState::Cancelled
                },
            );
            if let Some(u) = u {
                me.send_cred_updates(vec![u]);
            }
        });
        ai_event("approval.resolved", &room, c, p)
    }

    async fn remember_approval(
        &self,
        w: &OrchWire,
        req: &CredRequest,
        scope: RememberScope,
        profile_digest: [u8; 32],
        device: &str,
    ) -> bool {
        let Some(store) = &w.site_store else {
            return false;
        };
        let Some(sites) = store.sites().await else {
            return false;
        };
        let fits = sites.get(&req.site_id).is_some_and(|s| {
            s.revision == req.revision
                && origins_digest(&s.origins) == req.origins_sha
                && s.allowed_agents.contains(&req.agent_id)
        });
        if !fits || self.rooms.emergency() {
            return false;
        }
        let Some(approval_id) = crate::rooms::live::new_id("bap-") else {
            return false;
        };
        let detail = format!(
            "site={} agent={} approval={approval_id} scope={} change=granted by=phone",
            req.site_id,
            req.agent_id,
            scope.as_str()
        );
        let granted_ms = now_ms();
        let dur = u64::try_from(scope.duration_ms()).unwrap_or(0);
        if scope.persisted() {
            let r = BrowserApprovalRecord {
                id: approval_id,
                site_id: req.site_id.clone(),
                site_revision: req.revision,
                origins_sha256: req.origins_sha,
                agent_id: req.agent_id.clone(),
                profile_digest,
                device_id: device.to_owned(),
                granted_at_ms: i64::try_from(granted_ms).unwrap_or(0),
                expires_at_ms: i64::try_from(granted_ms + dur).unwrap_or(0),
            };
            let n = note(AuditEvent::BrowserCredentialApproval, Some(device), detail);
            return store.put_approval(r, n).await;
        }
        {
            let mut cr = w.creds();
            if cr.grants.len() >= SESSION_GRANTS_MAX {
                return false;
            }
            cr.grants.push(SessionGrant {
                approval_id,
                room_id: req.room_id.clone(),
                site_id: req.site_id.clone(),
                label: req.label.clone(),
                origins_sha: req.origins_sha,
                site_revision: req.revision,
                device_id: device.to_owned(),
                agent_id: req.agent_id.clone(),
                profile_digest,
                lane_room_id: req.lane_room_id.clone(),
                session_id: req.session_id.clone(),
                expires: Instant::now() + Duration::from_millis(dur),
                expires_ms: granted_ms + dur,
            });
        }
        store
            .audit(note(
                AuditEvent::BrowserCredentialApproval,
                Some(device),
                detail,
            ))
            .await;
        true
    }
}

// ---- The product backend ---------------------------------------------------------------------

/// [`CredBackend`] over the group (see the module docs).
pub(crate) struct GroupCred {
    pub(crate) live: Weak<Live>,
    pub(crate) profiles: Arc<dyn McpProfileFlags>,
}

impl GroupCred {
    /// The caller's group and handle, when its lane is its agent's lane of that group.
    fn caller_group(l: &Live, caller: &Binding) -> Option<(String, String)> {
        let gid = room_of_project(l, &caller.project_id)?;
        let handle = l.rooms.lock().and_then(|g| {
            let e = g.ai_rooms.get(&caller.lane_room_id)?;
            if e.record.group_id.as_deref() != Some(gid.as_str())
                || e.record.profile_id != caller.agent_id
            {
                return None;
            }
            let v = g.exec.registry().get(&caller.agent_id)?;
            AgentMeta::of(&v).handle
        })?;
        Some((gid, handle))
    }

    async fn sites_for(
        &self,
        caller: &Binding,
    ) -> Result<(Arc<OrchWire>, Vec<BrowserSiteRecord>), CredRefusal> {
        let (l, _ai) = ctx(&self.live).ok_or(CredRefusal::Off)?;
        let w = l.orch_wire().ok_or(CredRefusal::Off)?;
        if !w.gate.effective(Feature::BrowserCredentials)
            || !self.profiles.browser_on(&caller.agent_id)
        {
            return Err(CredRefusal::Off);
        }
        let store = w.site_store.clone().ok_or(CredRefusal::Off)?;
        let sites = store.sites().await.ok_or(CredRefusal::Unavailable)?;
        let mine = sites
            .into_values()
            .filter(|s| s.allowed_agents.contains(&caller.agent_id))
            .collect();
        Ok((w, mine))
    }

    async fn prepare_fill(
        &self,
        caller: Arc<Binding>,
        site: String,
        field: CredField,
    ) -> Result<FillPlan, CredRefusal> {
        let (w, sites) = self.sites_for(&caller).await?;
        let (l, ai) = ctx(&self.live).ok_or(CredRefusal::Off)?;
        if ai.rooms.emergency() {
            return Err(CredRefusal::Locked);
        }
        let s = sites
            .into_iter()
            .find(|s| s.id == site)
            .ok_or(CredRefusal::UnknownSite)?;
        let (gid, handle) = Self::caller_group(&l, &caller).ok_or(CredRefusal::UnknownSite)?;
        let patterns: Vec<SitePattern> = s
            .origins
            .iter()
            .map(|o| SitePattern::parse_with(o, s.flags.http_allowed))
            .collect::<Result<_, _>>()
            .map_err(|_| CredRefusal::Unavailable)?;
        let also_allow: Vec<Origin> = s
            .flags
            .also_allow_origins
            .iter()
            .map(|o| Origin::of_page(o))
            .collect::<Result<_, _>>()
            .map_err(|_| CredRefusal::Unavailable)?;
        let shown = shown(&s.origins, s.flags.http_allowed).ok_or(CredRefusal::Unavailable)?;
        let digest = l
            .rooms
            .lock()
            .and_then(|g| g.exec.registry().current_digest(&caller.agent_id))
            .ok_or(CredRefusal::Off)?;
        let sha = origins_digest(&s.origins);
        let now = now_ms();
        let store = w.site_store.clone().ok_or(CredRefusal::Off)?;
        let stored = store.approvals().await.ok_or(CredRefusal::Unavailable)?;
        // The approving device must still be active and still hold `browser.credential`
        // (the store also drops approvals of a revoked device or one that lost it).
        let device_ok = |d: &str| l.backend.device_has(d, perm::BROWSER_CREDENTIAL);
        let held = stored.values().any(|a| {
            device_ok(&a.device_id)
                && a.holds(
                    &s.id,
                    s.revision,
                    &sha,
                    &caller.agent_id,
                    &digest,
                    i64::try_from(now).unwrap_or(i64::MAX),
                )
        }) || {
            let u = w.sweep_creds(false);
            ai.send_cred_updates(u);
            w.creds().grants.iter().any(|g| {
                g.site_id == s.id
                    && g.site_revision == s.revision
                    && device_ok(&g.device_id)
                    && g.origins_sha == sha
                    && g.agent_id == caller.agent_id
                    && g.profile_digest == digest
                    && g.lane_room_id == caller.lane_room_id
                    && g.session_id == caller.session_id
            })
        };
        if !held {
            return Err(self.ask(&ai, &w, &caller, &gid, &handle, &s, shown, sha));
        }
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

    /// No approval holds: the run's request for the site (made now if there is none) decides.
    #[expect(clippy::too_many_arguments, reason = "one request's inputs")]
    fn ask(
        &self,
        ai: &AiLive,
        w: &OrchWire,
        caller: &Binding,
        gid: &str,
        handle: &str,
        s: &BrowserSiteRecord,
        origins: Vec<ShownOrigin>,
        sha: [u8; 32],
    ) -> CredRefusal {
        let existing = w
            .creds()
            .of_run_for(caller, &s.id)
            .map(|r| (r.request_id.clone(), r.state, r.revision, r.origins_sha));
        match existing {
            Some((_, ReqState::Pending | ReqState::Approving, rev, o))
                if rev == s.revision && o == sha =>
            {
                return CredRefusal::ApprovalPending;
            }
            Some((id, ReqState::Rejected, ..)) => {
                // Said; a try after [`REJECT_QUIET`] asks again (not at once: an agent that
                // retries in a loop does not flood the phone).
                let mut cr = w.creds();
                let recent = cr.requests.get(&id).and_then(|r| r.finished).is_some_and(|f| {
                    Instant::now().saturating_duration_since(f) < REJECT_QUIET
                });
                if recent {
                    return CredRefusal::Rejected;
                }
                cr.requests.remove(&id);
            }
            _ => {}
        }
        // One open request per site and agent across its runs: another run waits for it.
        let open_for_agent = w.creds().requests.values().any(|r| {
            matches!(r.state, ReqState::Pending | ReqState::Approving)
                && r.site_id == s.id
                && r.agent_id == caller.agent_id
        });
        if open_for_agent {
            return CredRefusal::ApprovalPending;
        }
        let Some(request_id) = crate::rooms::live::new_id("bcr-") else {
            return CredRefusal::Unavailable;
        };
        let r = CredRequest {
            request_id,
            room_id: gid.to_owned(),
            agent_id: caller.agent_id.clone(),
            lane_room_id: caller.lane_room_id.clone(),
            session_id: caller.session_id.clone(),
            generation: caller.generation,
            handle: handle.to_owned(),
            site_id: s.id.clone(),
            revision: s.revision,
            label: s.label.clone(),
            origins,
            origins_sha: sha,
            created_ms: now_ms(),
            created: Instant::now(),
            state: ReqState::Pending,
            finished: None,
        };
        // Signable as it will be signed (the closed text format).
        let fits = AgentHandle::new(handle).is_some_and(|h| {
            bridge_rooms::browser_cred::browser_credential_text(&BrowserCredentialApproval {
                handle: &h,
                site_id: &r.site_id,
                revision: r.revision,
                label: &r.label,
                origins: &r.origins,
                agent_id: &r.agent_id,
                scope: RememberScope::Day30,
            })
            .is_some()
        });
        if !fits {
            return CredRefusal::Unavailable;
        }
        let payload = r.payload();
        if let Err(e) = w.creds().insert(r) {
            return e;
        }
        let item = seq::group_item(
            gid,
            gid,
            BROWSER_CREDENTIAL_REQUEST_EVENT,
            payload,
            false,
            None,
        );
        let tx = ai.seq_tx.clone();
        ai.runtime.spawn(async move {
            let _ = tx.send(SeqIn::Items(vec![item])).await;
        });
        CredRefusal::ApprovalPending
    }
}

impl CredBackend for GroupCred {
    fn list(&self, caller: Arc<Binding>) -> BoxFut<'_, Result<Vec<SiteSummary>, CredRefusal>> {
        Box::pin(async move {
            let (_, sites) = match self.sites_for(&caller).await {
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
        })
    }

    fn prepare(
        &self,
        caller: Arc<Binding>,
        site: String,
        field: CredField,
    ) -> BoxFut<'_, Result<FillPlan, CredRefusal>> {
        Box::pin(self.prepare_fill(caller, site, field))
    }

    fn page_plan(
        &self,
        caller: Arc<Binding>,
        site: String,
        _field: CredField,
    ) -> BoxFut<'_, Result<PagePlan, CredRefusal>> {
        Box::pin(async move {
            let (_, sites) = self.sites_for(&caller).await?;
            let (_, ai) = ctx(&self.live).ok_or(CredRefusal::Off)?;
            if ai.rooms.emergency() {
                return Err(CredRefusal::Locked);
            }
            let s = sites
                .into_iter()
                .find(|s| s.id == site)
                .ok_or(CredRefusal::UnknownSite)?;
            let sites = s
                .origins
                .iter()
                .map(|o| SitePattern::parse_with(o, s.flags.http_allowed))
                .collect::<Result<_, _>>()
                .map_err(|_| CredRefusal::Unavailable)?;
            Ok(PagePlan {
                sites,
                http_ok: s.flags.http_allowed,
            })
        })
    }

    fn finished(&self, caller: &Binding, r: FillResult<'_>) {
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
