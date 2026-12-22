//! The saved logins' product backend (`orch_wire/browser_cred.rs`, `GroupCred`) over the real
//! `Live` (owner decision 2026-12-17: no phone approval, no per-site agent list): any agent
//! whose profile has the browser lists and fills any saved site, and only then: not with the
//! feature off, not with the profile's browser off, not under the emergency lock, not for an
//! unknown site.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

use bridge_rooms::features::{Feature, OwnerToggles};
use bridge_storage::browser::{BrowserSiteFlags, BrowserSiteRecord, BrowserSites, SecretText};
use bridge_storage::AuditNote;
use zeroize::Zeroizing;

use super::*;
use crate::browser::cred::CredRefusal;
use crate::browser::engine::{BoxFut, Browser, Engine, EngineError};
use crate::browser::{BrowserManager, Limits};
use crate::mcp::Binding;
use crate::mcp::browser_tools::CredField;
use crate::rooms::ai::mcp_cred::McpProfileFlags;
use crate::rooms::live::ai_rooms::SiteStore;

struct NoEngine;

impl Engine for NoEngine {
    fn launch(&self, _dir: PathBuf) -> BoxFut<'_, Result<Arc<dyn Browser>, EngineError>> {
        Box::pin(std::future::ready(Err(EngineError::Unavailable(
            "none".into(),
        ))))
    }
}

/// Every profile has MCP; the browser as set.
struct Flags(AtomicBool);

impl McpProfileFlags for Flags {
    fn mcp_on(&self, _profile_id: &str) -> bool {
        true
    }
    fn browser_on(&self, _profile_id: &str) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// One saved site, made for another agent (the list is ignored now).
struct Sites;

impl SiteStore for Sites {
    fn sites(&self) -> BoxFut<'_, Option<BrowserSites>> {
        let s = BrowserSiteRecord {
            id: "site-0123456789abcdef0123456789abcdef".into(),
            label: "Example".into(),
            origins: vec!["https://login.example.com".into()],
            username: SecretText::new(Zeroizing::new("user-name".into())),
            password: SecretText::new(Zeroizing::new("pass-word".into())),
            allowed_agents: vec!["someone-else".into()],
            flags: BrowserSiteFlags {
                headed: true,
                ..Default::default()
            },
            tos_checked: true,
            revision: 1,
            created_at_ms: 1_000,
        };
        Box::pin(std::future::ready(Some(BTreeMap::from([(
            s.id.clone(),
            s,
        )]))))
    }
    fn audit(&self, _note: AuditNote) -> BoxFut<'_, ()> {
        Box::pin(std::future::ready(()))
    }
}

const SITE: &str = "site-0123456789abcdef0123456789abcdef";

fn binding(agent: &str) -> Arc<Binding> {
    Arc::new(Binding {
        lane_room_id: "lane".into(),
        session_id: "session".into(),
        generation: 1,
        agent_id: agent.to_owned(),
        project_id: "project".into(),
        allowed_tools: BTreeSet::new(),
        current_task_id: None,
        root_task_id: None,
        depth: 0,
        expires_at: time::OffsetDateTime::now_utc() + time::Duration::hours(1),
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn any_browser_agent_may_use_any_site_and_only_then() {
    let g = group_rig().await;
    let root = crate::rooms::tests::scratch_dir();
    let m = BrowserManager::new(
        Arc::new(NoEngine),
        root.data().join("browser"),
        Limits::default(),
    );
    let flags = Arc::new(Flags(AtomicBool::new(true)));
    let mut toggles = OwnerToggles::new();
    for f in [Feature::McpServer, Feature::McpBrowser] {
        toggles.set(f, true);
    }
    assert!(
        g.r.live
            .enable_orchestration(crate::rooms::live::ai_rooms::OrchStartup {
                toggles,
                profiles: Some(flags.clone()),
                browser_store: Some(Arc::new(Sites)),
                browser_for_test: Some(m.clone()),
                ..Default::default()
            })
            .await
    );
    let cred = m.cred_backend_for_test().expect("the group sets its backend");
    let me = binding(&g.a1);
    let refused = |r: Result<crate::browser::cred::FillPlan, CredRefusal>| r.err();

    // The feature off: nothing listed, a fill refused.
    assert!(cred.list(me.clone()).await.unwrap().is_empty());
    assert!(cred.headed_sites().await.is_empty());
    assert_eq!(
        refused(cred.prepare(me.clone(), SITE.into(), CredField::Password).await),
        Some(CredRefusal::Off)
    );

    // On: the site of another agent's list is listed and filled for this one.
    toggles.set(Feature::BrowserCredentials, true);
    g.r.live.orch_wire().unwrap().gate().set_toggles(toggles);
    // The site is marked to open in a window.
    assert_eq!(cred.headed_sites().await.len(), 1);
    let listed = cred.list(me.clone()).await.unwrap();
    assert_eq!(
        listed.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(),
        vec![SITE]
    );
    assert!(
        cred.prepare(me.clone(), SITE.into(), CredField::Username)
            .await
            .is_ok()
    );
    assert!(
        cred.page_plan(me.clone(), SITE.into(), CredField::Password)
            .await
            .is_ok()
    );
    // An unknown site.
    assert_eq!(
        refused(
            cred.prepare(
                me.clone(),
                "site-ffffffffffffffffffffffffffffffff".into(),
                CredField::Password
            )
            .await
        ),
        Some(CredRefusal::UnknownSite)
    );

    // The profile's browser off: as if the feature were off.
    flags.0.store(false, Ordering::SeqCst);
    assert!(cred.list(me.clone()).await.unwrap().is_empty());
    assert_eq!(
        refused(cred.prepare(me.clone(), SITE.into(), CredField::Password).await),
        Some(CredRefusal::Off)
    );
    flags.0.store(true, Ordering::SeqCst);

    // The emergency lock: refused.
    g.r.fake.emergency.store(true, Ordering::SeqCst);
    g.r.ai().rooms.on_emergency_lock();
    assert_eq!(
        refused(cred.prepare(me.clone(), SITE.into(), CredField::Password).await),
        Some(CredRefusal::Locked)
    );
    assert!(
        cred.page_plan(me, SITE.into(), CredField::Password)
            .await
            .is_err()
    );
}

/// No VM helper: the desktop manager is only the holder of the backend here.
struct NoHelper;

impl crate::desktop::VmClient for NoHelper {
    fn call(
        &self,
        _req: &bridge_vm::proto::Request,
    ) -> Result<bridge_vm::proto::Response, crate::desktop::CallError> {
        Err(crate::desktop::CallError::HelperOff)
    }
}

/// Every profile has MCP; the browser and the desktop as set.
struct DeskFlags {
    browser: AtomicBool,
    desktop: AtomicBool,
}

impl McpProfileFlags for DeskFlags {
    fn mcp_on(&self, _profile_id: &str) -> bool {
        true
    }
    fn browser_on(&self, _profile_id: &str) -> bool {
        self.browser.load(Ordering::SeqCst)
    }
    fn desktop_on(&self, _profile_id: &str) -> bool {
        self.desktop.load(Ordering::SeqCst)
    }
}

/// The desktop VM's saved logins (design `agent-desktop-vm.md` D4): the same sites and fill
/// switch, the profile's desktop right (never its browser right), `mcp_desktop` in effect, the
/// emergency lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_vm_fills_with_the_desktop_right_and_the_same_switches() {
    let g = group_rig().await;
    let d = crate::desktop::DesktopManager::new(Arc::new(NoHelper));
    let flags = Arc::new(DeskFlags {
        browser: AtomicBool::new(false),
        desktop: AtomicBool::new(true),
    });
    let mut toggles = OwnerToggles::new();
    for f in [Feature::McpServer, Feature::McpBrowser, Feature::McpDesktop] {
        toggles.set(f, true);
    }
    assert!(
        g.r.live
            .enable_orchestration(crate::rooms::live::ai_rooms::OrchStartup {
                toggles,
                profiles: Some(flags.clone()),
                browser_store: Some(Arc::new(Sites)),
                desktop_for_test: Some(d.clone()),
                ..Default::default()
            })
            .await
    );
    let cred = d.cred_backend_for_test().expect("the group sets the VM's backend");
    let me = binding(&g.a1);
    let refused = |r: Result<crate::browser::cred::FillPlan, CredRefusal>| r.err();

    // The fill switch off: nothing.
    assert!(cred.list_vm(me.clone()).await.unwrap().is_empty());
    assert_eq!(
        refused(cred.prepare_vm(me.clone(), SITE.into(), CredField::Password).await),
        Some(CredRefusal::Off)
    );

    // On: the desktop right alone is enough (the profile has no browser).
    toggles.set(Feature::BrowserCredentials, true);
    g.r.live.orch_wire().unwrap().gate().set_toggles(toggles.clone());
    let listed = cred.list_vm(me.clone()).await.unwrap();
    assert_eq!(
        listed.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(),
        vec![SITE]
    );
    let plan = cred
        .prepare_vm(me.clone(), SITE.into(), CredField::Password)
        .await
        .unwrap();
    assert_eq!(plan.value.as_str(), "pass-word");
    assert_eq!(plan.secrets.len(), 2);
    // ... but not the browser's: its own right is still needed there.
    assert!(cred.list(me.clone()).await.unwrap().is_empty());
    assert_eq!(
        refused(cred.prepare(me.clone(), SITE.into(), CredField::Password).await),
        Some(CredRefusal::Off)
    );

    // The profile's desktop off: as if the switch were off.
    flags.desktop.store(false, Ordering::SeqCst);
    flags.browser.store(true, Ordering::SeqCst);
    assert!(cred.list_vm(me.clone()).await.unwrap().is_empty());
    assert_eq!(
        refused(cred.prepare_vm(me.clone(), SITE.into(), CredField::Username).await),
        Some(CredRefusal::Off)
    );
    flags.desktop.store(true, Ordering::SeqCst);

    // `mcp_desktop` off: off.
    toggles.set(Feature::McpDesktop, false);
    g.r.live.orch_wire().unwrap().gate().set_toggles(toggles.clone());
    assert_eq!(
        refused(cred.prepare_vm(me.clone(), SITE.into(), CredField::Username).await),
        Some(CredRefusal::Off)
    );
    toggles.set(Feature::McpDesktop, true);
    g.r.live.orch_wire().unwrap().gate().set_toggles(toggles);
    assert!(cred.prepare_vm(me.clone(), SITE.into(), CredField::Username).await.is_ok());

    // The emergency lock: refused.
    g.r.fake.emergency.store(true, Ordering::SeqCst);
    g.r.ai().rooms.on_emergency_lock();
    assert_eq!(
        refused(cred.prepare_vm(me, SITE.into(), CredField::Password).await),
        Some(CredRefusal::Locked)
    );
}
