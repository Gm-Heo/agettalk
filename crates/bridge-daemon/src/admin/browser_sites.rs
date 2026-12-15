//! The agent browser's saved logins on the PC (design `agent-browser.md` step 5). PC only: no
//! phone message reaches these commands, and none carries a value.
//!
//! * `browserSiteList{}`: every site (never a value: only whether a user name and a password
//!   are set) and every remembered approval.
//! * `browserSiteAdd` / `browserSiteEdit`: the origins are parsed and normalised
//!   (`bridge_browser::origin::SitePattern`: https only in this build, `*.domain` for subdomains,
//!   never a public suffix); `tosChecked` must be true; the agents must be execution profiles
//!   of the registry. Refused during the emergency lock (`configLocked`). An edit is compare and
//!   set on the revision (`itemNotFound` when it changed); a `null` value keeps the stored one.
//! * `browserSiteRemove` / `browserApprovalRevoke`: narrow, allowed during the lock.
//!
//! Audit: `configChanged browserSite=<id> change=added|edited|removed` and
//! `browserCredentialApproval approval=<id> change=revoked by=pc`; never a value, a label or an
//! origin.

use std::future::Future;
use std::pin::Pin;
use std::time::{SystemTime, UNIX_EPOCH};

use bridge_admin::proto::{
    BROWSER_APPROVALS_MAX, BROWSER_SITES_MAX, Bounded, BrowserApprovalId, BrowserApprovalRef,
    BrowserApprovalView, BrowserSiteChanged, BrowserSiteId, BrowserSiteListView, BrowserSiteRef,
    BrowserSiteView, Command, CommandResult, ConfigDone, ConfigSave, ConfigSaved, DeviceId,
    ErrorCode, ExecProfileId, OkResult, SiteLabel, SiteOrigin, SiteSecret, UnixTime,
};
use bridge_browser::origin::{Origin, Scheme, SitePattern};
use bridge_storage::browser::{BrowserSiteFlags, BrowserSiteRecord, SecretText};
use bridge_storage::{AuditEvent, AuditNote, StoreError, StoreHandle};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use super::map::{error, internal};
use crate::bridge::BridgeHandle;

type Task = Pin<Box<dyn Future<Output = CommandResult> + Send>>;

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn note(event: AuditEvent, detail: String) -> AuditNote {
    AuditNote {
        at: OffsetDateTime::now_utc(),
        event,
        device_id: None,
        detail: Some(detail),
    }
}

fn saved(change: ConfigDone) -> CommandResult {
    CommandResult::Ok(OkResult::ConfigSaved(ConfigSaved {
        change,
        save: ConfigSave::Saved,
    }))
}

/// What the PC typed, checked: the normalised origins, the also-allowed origins and agents.
struct Checked {
    label: String,
    origins: Vec<String>,
    also_allow: Vec<String>,
    agents: Vec<String>,
}

/// The rules of the module docs. `Err`: the code to answer.
fn check(
    bridge: &BridgeHandle,
    label: &SiteLabel,
    origins: &[SiteOrigin],
    also_allow: &[SiteOrigin],
    agents: &[ExecProfileId],
    tos_checked: bool,
) -> Result<Checked, ErrorCode> {
    if !tos_checked || !bridge_rooms::browser_cred::label_ok(label.as_str()) || origins.is_empty() {
        return Err(ErrorCode::InvalidSetting);
    }
    let mut norm = Vec::new();
    for o in origins {
        // https only in this build (an http test origin needs the owner's local list, later).
        let p = SitePattern::parse(o.as_str()).map_err(|_| ErrorCode::InvalidSetting)?;
        let s = p.to_string();
        if norm.contains(&s) {
            return Err(ErrorCode::InvalidSetting);
        }
        norm.push(s);
    }
    let mut also = Vec::new();
    for o in also_allow {
        let u = Origin::of_page(o.as_str()).map_err(|_| ErrorCode::InvalidSetting)?;
        if u.scheme() != Scheme::Https {
            return Err(ErrorCode::InvalidSetting);
        }
        let s = u.to_string();
        if also.contains(&s) {
            return Err(ErrorCode::InvalidSetting);
        }
        also.push(s);
    }
    let mut ids = Vec::new();
    {
        let Some(g) = bridge.rooms().lock() else {
            return Err(ErrorCode::Internal);
        };
        for a in agents {
            if g.exec().registry().get(a.as_str()).is_none() || ids.contains(&a.as_str().to_owned())
            {
                return Err(ErrorCode::InvalidSetting);
            }
            ids.push(a.as_str().to_owned());
        }
    }
    Ok(Checked {
        label: label.as_str().to_owned(),
        origins: norm,
        also_allow: also,
        agents: ids,
    })
}

fn secret(s: &SiteSecret) -> SecretText {
    SecretText::new(Zeroizing::new(s.expose().to_owned()))
}

fn write_error(e: &StoreError) -> CommandResult {
    match e {
        StoreError::Refused("the browser site changed") => error(ErrorCode::ItemNotFound),
        StoreError::Refused("emergency locked") => error(ErrorCode::ConfigLocked),
        StoreError::Refused(_) => error(ErrorCode::InvalidSetting),
        e if e.nothing_written() => error(ErrorCode::ConfigNotSaved),
        _ => error(ErrorCode::ConfigSaveUnknown),
    }
}

/// The saved-login commands, answered once done or refused. `None`: another command.
pub(super) fn change(bridge: &BridgeHandle, cmd: &Command) -> Option<Task> {
    let (store, on) = bridge.browser_env();
    let locked = bridge.is_emergency_locked();
    let task: Task = match cmd {
        Command::BrowserSiteList(_) => Box::pin(async move { list(&store, on).await }),
        Command::BrowserSiteAdd(a) => {
            if locked {
                return Some(Box::pin(async { error(ErrorCode::ConfigLocked) }));
            }
            let c = match check(
                bridge,
                &a.label,
                a.origins.as_slice(),
                a.also_allow_origins.as_slice(),
                a.allowed_agents.as_slice(),
                a.tos_checked,
            ) {
                Ok(c) => c,
                Err(code) => return Some(Box::pin(async move { error(code) })),
            };
            if a.username.is_empty() && a.password.is_empty() {
                return Some(Box::pin(async { error(ErrorCode::InvalidSetting) }));
            }
            let Ok(rand) = bridge_security::rng::random_bytes::<16>() else {
                return Some(Box::pin(async { internal() }));
            };
            let id: String = format!(
                "site-{}",
                rand.iter().map(|b| format!("{b:02x}")).collect::<String>()
            );
            let record = BrowserSiteRecord {
                id: id.clone(),
                label: c.label,
                origins: c.origins,
                username: secret(&a.username),
                password: secret(&a.password),
                allowed_agents: c.agents,
                flags: BrowserSiteFlags {
                    headed: a.headed,
                    http_allowed: false,
                    also_allow_origins: c.also_allow,
                },
                tos_checked: true,
                revision: 1,
                created_at_ms: now_ms(),
            };
            Box::pin(async move {
                let n = note(
                    AuditEvent::ConfigChanged,
                    format!("browserSite={id} change=added"),
                );
                if store
                    .browser_sites()
                    .await
                    .is_ok_and(|s| s.len() >= BROWSER_SITES_MAX)
                {
                    return error(ErrorCode::TooMany);
                }
                match store.put_browser_site(record, None, n).await {
                    Ok(()) => match BrowserSiteId::new(id) {
                        Ok(site_id) => saved(ConfigDone::BrowserSiteAdded(BrowserSiteChanged {
                            site_id,
                            revision: 1,
                        })),
                        Err(_) => internal(),
                    },
                    Err(e) => write_error(&e),
                }
            })
        }
        Command::BrowserSiteEdit(e) => {
            if locked {
                return Some(Box::pin(async { error(ErrorCode::ConfigLocked) }));
            }
            let c = match check(
                bridge,
                &e.label,
                e.origins.as_slice(),
                e.also_allow_origins.as_slice(),
                e.allowed_agents.as_slice(),
                e.tos_checked,
            ) {
                Ok(c) => c,
                Err(code) => return Some(Box::pin(async move { error(code) })),
            };
            let e = e.clone();
            Box::pin(async move {
                let id = e.site_id.as_str().to_owned();
                let Ok(sites) = store.browser_sites().await else {
                    return error(ErrorCode::ConfigNotSaved);
                };
                let Some(old) = sites.get(&id) else {
                    return error(ErrorCode::ItemNotFound);
                };
                if old.revision != e.expected_revision {
                    return error(ErrorCode::ItemNotFound);
                }
                let username = e
                    .username
                    .as_ref()
                    .map_or_else(|| old.username.clone(), secret);
                let password = e
                    .password
                    .as_ref()
                    .map_or_else(|| old.password.clone(), secret);
                if username.is_empty() && password.is_empty() {
                    return error(ErrorCode::InvalidSetting);
                }
                let revision = old.revision + 1;
                let record = BrowserSiteRecord {
                    id: id.clone(),
                    label: c.label,
                    origins: c.origins,
                    username,
                    password,
                    allowed_agents: c.agents,
                    flags: BrowserSiteFlags {
                        headed: e.headed,
                        http_allowed: false,
                        also_allow_origins: c.also_allow,
                    },
                    tos_checked: true,
                    revision,
                    created_at_ms: old.created_at_ms,
                };
                let n = note(
                    AuditEvent::ConfigChanged,
                    format!("browserSite={id} change=edited revision={revision}"),
                );
                match store
                    .put_browser_site(record, Some(e.expected_revision), n)
                    .await
                {
                    Ok(()) => saved(ConfigDone::BrowserSiteEdited(BrowserSiteChanged {
                        site_id: e.site_id.clone(),
                        revision,
                    })),
                    Err(err) => write_error(&err),
                }
            })
        }
        Command::BrowserSiteRemove(r) => {
            let r = r.clone();
            Box::pin(async move {
                let id = r.site_id.as_str();
                let n = note(
                    AuditEvent::ConfigChanged,
                    format!("browserSite={id} change=removed"),
                );
                match store.remove_browser_site(id, n).await {
                    Ok(true) => saved(ConfigDone::BrowserSiteRemoved(BrowserSiteRef {
                        site_id: r.site_id.clone(),
                    })),
                    Ok(false) => error(ErrorCode::ItemNotFound),
                    Err(e) => write_error(&e),
                }
            })
        }
        Command::BrowserApprovalRevoke(r) => {
            let r = r.clone();
            Box::pin(async move {
                let id = r.approval_id.as_str();
                let n = note(
                    AuditEvent::BrowserCredentialApproval,
                    format!("approval={id} change=revoked by=pc"),
                );
                match store.remove_browser_approval(id, n).await {
                    Ok(true) => saved(ConfigDone::BrowserApprovalRevoked(BrowserApprovalRef {
                        approval_id: r.approval_id.clone(),
                    })),
                    Ok(false) => error(ErrorCode::ItemNotFound),
                    Err(e) => write_error(&e),
                }
            })
        }
        _ => return None,
    };
    Some(task)
}

async fn list(store: &StoreHandle, on: bool) -> CommandResult {
    let (Ok(sites), Ok(approvals)) = (store.browser_sites().await, store.browser_approvals().await)
    else {
        return internal();
    };
    let secs = |ms: i64| UnixTime::from_seconds(ms / 1000);
    let views: Option<Vec<BrowserSiteView>> = sites
        .values()
        .map(|s| {
            let origins = |v: &[String]| {
                v.iter()
                    .map(|o| SiteOrigin::new(o.clone()).ok())
                    .collect::<Option<Vec<_>>>()
                    .and_then(|v| Bounded::new(v).ok())
            };
            let agents = s
                .allowed_agents
                .iter()
                .map(|a| ExecProfileId::new(a.clone()).ok())
                .collect::<Option<Vec<_>>>()
                .and_then(|v| Bounded::new(v).ok())?;
            Some(BrowserSiteView {
                site_id: BrowserSiteId::new(s.id.clone()).ok()?,
                label: SiteLabel::new(s.label.clone()).ok()?,
                origins: origins(&s.origins)?,
                allowed_agents: agents,
                headed: s.flags.headed,
                also_allow_origins: origins(&s.flags.also_allow_origins)?,
                revision: s.revision,
                created_at: secs(s.created_at_ms),
                has_username: !s.username.is_empty(),
                has_password: !s.password.is_empty(),
            })
        })
        .collect();
    // One that can't be sent is left out (the phone can still revoke it).
    let approvals: Vec<BrowserApprovalView> = approvals
        .values()
        .take(BROWSER_APPROVALS_MAX)
        .filter_map(|a| {
            Some(BrowserApprovalView {
                approval_id: BrowserApprovalId::new(a.id.clone()).ok()?,
                site_id: BrowserSiteId::new(a.site_id.clone()).ok()?,
                agent_id: ExecProfileId::new(a.agent_id.clone()).ok()?,
                device_id: DeviceId::parse(&a.device_id).ok()?,
                granted_at: secs(a.granted_at_ms),
                expires_at: secs(a.expires_at_ms),
            })
        })
        .collect();
    let Some(views) = views else {
        return internal();
    };
    match (Bounded::new(views), Bounded::new(approvals)) {
        (Ok(sites), Ok(approvals)) => {
            CommandResult::Ok(OkResult::BrowserSiteList(BrowserSiteListView {
                sites,
                approvals,
                credentials_on: on,
            }))
        }
        _ => internal(),
    }
}
