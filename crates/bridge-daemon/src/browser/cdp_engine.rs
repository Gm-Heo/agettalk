//! The real [`Engine`]: the system Edge, headless, over a CDP pipe (`bridge_browser`).
//! [`Engine::launch_headed`] starts a second, **visible** Edge for the saved-login sites the
//! owner marked "창을 띄워 열기" (Windows, macOS): no window at its start, one window per
//! context, and everything below holds for it the same way. In a visible window the owner may
//! type (a 2-step code) and close windows; a call whose tab is gone goes on in another tab of
//! the context or a new one (`ensure_tab`).
//!
//! **Every target is policed before it runs.** Browser-level `Target.setAutoAttach` with
//! `waitForDebuggerOnStart` pauses every new page (ours, popups) at its start; each attached
//! page, frame and worker session gets `Fetch.enable` on **all** resource types and its own
//! auto-attach, and only then `Runtime.runIfWaitingForDebugger`. A target whose interception
//! cannot be set up, or that is not in one of our contexts, is closed or left paused (fail
//! closed). Each `Fetch.requestPaused` is decided by `bridge_browser::policy::decide_request`
//! with the context's rules (scheme and host rules; after a fill, the filled site only).
//!
//! Only known kinds run (`page`, `iframe`, `worker`, `shared_worker`, `service_worker`), each
//! with its own auto-attach so nested workers are paused too; any other kind stays paused.
//!
//! **Every connection goes through an egress proxy** (`bridge_browser::proxy`): names are
//! resolved there and private addresses refused, which also covers WebSocket and WebRTC. Each
//! context has **its own** proxy (`Target.createBrowserContext{proxyServer}`) that also obeys
//! the context's post-fill lock (`ContextLock`): after a credential fill, connections to other
//! origins are cut and refused, so a WebSocket or EventSource opened before or after the fill
//! cannot carry the value away (the `Fetch` hook does not see WebSocket frames).
//!
//! **Credential fill** (step 5, [`Page::fill_check`], [`Page::fill_type`]): the checks run in
//! an isolated world (the page's script cannot change what they see), the field is hit-tested,
//! the value goes in through `Input.insertText` in a wiped CDP frame, and is confirmed by its
//! length only (nothing of it is read back). Screenshots then mask the filled fields and every
//! password field (PNG, `bridge_browser::mask`).
//!
//! **Live view** (step 6, [`Page::attach_view`], `ViewCore`): `Page.startScreencast` (JPEG
//! q50, ≤ 800 wide, acked at once, the newest frame wins) runs only while a phone views the
//! context's current tab. Every frame is scanned in the isolated world `agettalk-view`
//! (password inputs with a value, the filled fields, text matching the run's secrets); a frame
//! with nothing to mask goes as the browser encoded it, one with something is captured as PNG
//! between two scans (dropped if the page scrolled), painted and encoded in the Bridge
//! (`bridge_browser::mask::masked_jpeg`). The overlay of a typed text is `••••` for a password
//! or filled field.
//!
//! Also per context: downloads denied (`Browser.setDownloadBehavior`), clipboard permissions
//! denied (`Browser.setPermission`), no permission ever granted, JavaScript dialogs dismissed,
//! the user agent without the headless markers, a 1280x720 viewport.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use bridge_browser::cdp::{CdpError, Connection, Events, Session};
use bridge_browser::launch::{self, LaunchOptions, RunningBrowser, UaOverride};
use bridge_browser::policy::{self, Decision, OwnerListed, Refusal, RequestInfo};
use bridge_browser::mask::{MaskRect, mask_png};
use bridge_browser::origin::{Origin, Scheme};
use bridge_browser::proxy::{EgressProxy, SharedOwner};
use serde_json::{Value, json};
use tokio::sync::{Notify, Semaphore};
use zeroize::Zeroizing;

use base64::Engine as _;
use bridge_browser::redact::Redactor;

use super::engine::{
    BoxFut, Browser, CarriedState, ContextRules, ControlInput, ControlKey, Engine, EngineError,
    FillCheck, FillRefusal, FillTarget, OpResult, Page, PageState, PageView, TabInfo, ViewAction,
    ViewFrame, ViewSink,
};
use crate::mcp::browser_tools::{
    BrowserCall, ClickTarget, CredField, HistoryAction, KeyChord, MAX_TABS, SnapshotMode,
    TabsAction,
};

/// Page data read at most (snapshot, text, script result); the manager masks filled values
/// first and then cuts to what an agent gets.
const MAX_PAGE_TEXT: usize = 256 * 1024;
/// One a11y name or value at most (before the manager's cut).
const MAX_AX_FIELD: usize = 8 * 1024;
/// Event handlers running at once (requests, attaches).
const MAX_EVENT_TASKS: usize = 512;
/// The target kinds that may run.
const RUNNABLE: [&str; 5] = [
    "page",
    "iframe",
    "worker",
    "shared_worker",
    "service_worker",
];
/// a11y lines at most.
const MAX_AX_LINES: usize = 1500;
/// How long a navigation is waited for.
const LOAD_WAIT: Duration = Duration::from_millis(6000);
/// How long a new tab's set-up is waited for.
const ATTACH_WAIT: Duration = Duration::from_secs(3);
/// One CDP call of a tool at most.
const CALL_TIMEOUT: Duration = Duration::from_secs(7);
const VIEWPORT: (u32, u32) = (1280, 720);

/// `Target.setAutoAttach`: every new target paused at its start, flat sessions; all kinds but
/// the browser and tab wrappers (explicit, not the protocol default).
fn auto_attach() -> Value {
    json!({
        "autoAttach": true,
        "waitForDebuggerOnStart": true,
        "flatten": true,
        "filter": [{ "type": "browser", "exclude": true }, { "type": "tab", "exclude": true }, {}],
    })
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn cdp_err(e: &CdpError) -> EngineError {
    match e {
        CdpError::Closed => EngineError::Gone,
        CdpError::FrameTooLarge => EngineError::Failed("the page produced too much data"),
        CdpError::Timeout => EngineError::Failed("the browser did not answer in time"),
        _ => EngineError::Failed("the browser refused the action"),
    }
}

/// The system Edge (`launch::find_system_edge`).
#[derive(Debug, Default)]
pub struct CdpEngine {
    /// What the egress proxy lets through to a local address.
    owner: SharedOwner,
}

impl Engine for CdpEngine {
    fn set_owner_listed(&self, owner: &OwnerListed) {
        *lock(&self.owner) = owner.clone();
    }

    fn launch(&self, profile_dir: PathBuf) -> BoxFut<'_, Result<Arc<dyn Browser>, EngineError>> {
        Box::pin(self.start(profile_dir, false))
    }

    /// A visible Edge (Windows and macOS; Linux hosts have no display: headless there, design
    /// §10). The same start, policing, proxy, Job Object and contexts as the headless one.
    fn launch_headed(
        &self,
        profile_dir: PathBuf,
    ) -> BoxFut<'_, Result<Arc<dyn Browser>, EngineError>> {
        Box::pin(self.start(profile_dir, HEADED_SUPPORTED))
    }

    fn headed_supported(&self) -> bool {
        HEADED_SUPPORTED
    }
}

/// Whether a visible browser is started for the sites the owner marked so.
const HEADED_SUPPORTED: bool = cfg!(any(windows, target_os = "macos"));

impl CdpEngine {
    async fn start(
        &self,
        profile_dir: PathBuf,
        headed: bool,
    ) -> Result<Arc<dyn Browser>, EngineError> {
        {
            let edge = tokio::task::spawn_blocking(launch::find_system_edge)
                .await
                .map_err(|_| EngineError::Unavailable("the browser check failed".into()))?
                .map_err(|e| EngineError::Unavailable(e.to_string()))?;
            let proxy = EgressProxy::start(self.owner.clone())
                .await
                .map_err(|_| EngineError::Unavailable("the egress proxy did not start".into()))?;
            let mut opts = LaunchOptions::new(profile_dir);
            opts.extra_args = proxy.browser_args();
            opts.headed = headed;
            // CreateProcessW: briefly blocking.
            let mut running = launch::launch(edge, &opts)
                .await
                .map_err(|e| EngineError::Unavailable(e.to_string()))?;
            let events = running
                .take_events()
                .ok_or_else(|| EngineError::Unavailable("no event stream".into()))?;
            let conn = running.connection().clone();
            let ua = UaOverride::from_version(running.version());
            let hooks = Arc::new(Hooks {
                conn: conn.clone(),
                ua,
                contexts: Mutex::new(HashMap::new()),
                sessions: Mutex::new(HashMap::new()),
                attached: Notify::new(),
                views: Mutex::new(HashMap::new()),
            });
            tokio::spawn(event_loop(events, hooks.clone()));
            let setup = async {
                conn.call("Target.setAutoAttach", auto_attach(), None)
                    .await?;
                conn.call(
                    "Browser.setDownloadBehavior",
                    json!({ "behavior": "deny" }),
                    None,
                )
                .await
            };
            if let Err(e) = setup.await {
                drop(running);
                return Err(EngineError::Unavailable(format!(
                    "browser set-up failed: {e}"
                )));
            }
            let b: Arc<dyn Browser> = Arc::new(CdpBrowser {
                running: Mutex::new(Some(running)),
                hooks,
                owner: self.owner.clone(),
                _proxy: proxy,
            });
            Ok(b)
        }
    }
}

/// One attached target session.
#[derive(Debug, Clone)]
struct SessionInfo {
    context: String,
    target: String,
    kind: String,
    /// Interception is on and the target runs.
    ready: bool,
    /// The page's last `Security.visibleSecurityStateChanged` (pages only; `None` before it).
    security: Option<SecurityState>,
}

/// What the browser shows about the tab's connection security.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SecurityState {
    /// `secure`, `neutral` or `info` (not `insecure`, `insecure-broken` or `unknown`).
    ok: bool,
    /// A certificate error: the interstitial, or a page the user pressed through it to.
    cert_error: bool,
}

impl SecurityState {
    fn of(p: &Value) -> Option<Self> {
        let v = p.get("visibleSecurityState")?;
        let state = v.get("securityState")?.as_str()?;
        let net_error = v
            .pointer("/certificateSecurityState/certificateNetworkError")
            .and_then(Value::as_str)
            .is_some_and(|e| !e.is_empty());
        let cert_error = net_error || state == "insecure-broken";
        Some(Self {
            ok: matches!(state, "secure" | "neutral" | "info") && !cert_error,
            cert_error,
        })
    }
}

/// What the event loop and the pages share.
struct Hooks {
    conn: Connection,
    ua: Option<UaOverride>,
    /// Our browser contexts → their rules.
    contexts: Mutex<HashMap<String, ContextRules>>,
    /// Session id → what it is.
    sessions: Mutex<HashMap<String, SessionInfo>>,
    /// A session became ready.
    attached: Notify,
    /// Browser context → its page's live view (step 6).
    views: Mutex<HashMap<String, std::sync::Weak<ViewCore>>>,
}

impl Hooks {
    /// The live view of the context `sid` belongs to.
    fn view_of(&self, sid: &str) -> Option<Arc<ViewCore>> {
        let ctx = lock(&self.sessions).get(sid).map(|i| i.context.clone())?;
        lock(&self.views).get(&ctx).and_then(std::sync::Weak::upgrade)
    }

    /// The ready page session of `target`.
    fn page_session(&self, target: &str) -> Option<String> {
        lock(&self.sessions)
            .iter()
            .find(|(_, i)| i.target == target && i.kind == "page" && i.ready)
            .map(|(s, _)| s.clone())
    }
}

async fn event_loop(mut events: Events, hooks: Arc<Hooks>) {
    // Bounded: a page that floods requests waits here, it does not grow the task count.
    let slots = Arc::new(Semaphore::new(MAX_EVENT_TASKS));
    while let Some(ev) = events.recv().await {
        match ev.method.as_str() {
            "Fetch.requestPaused" => {
                let Some(sid) = ev.session_id.clone() else {
                    continue;
                };
                let Ok(permit) = slots.clone().acquire_owned().await else {
                    return;
                };
                let hooks = hooks.clone();
                tokio::spawn(async move {
                    on_request(&hooks, &sid, &ev.params).await;
                    drop(permit);
                });
            }
            "Target.attachedToTarget" => {
                let Ok(permit) = slots.clone().acquire_owned().await else {
                    return;
                };
                let hooks = hooks.clone();
                tokio::spawn(async move {
                    on_attached(&hooks, ev.session_id, &ev.params).await;
                    drop(permit);
                });
            }
            "Security.visibleSecurityStateChanged" => {
                if let Some(sid) = ev.session_id.as_deref()
                    && let Some(i) = lock(&hooks.sessions).get_mut(sid)
                {
                    i.security = SecurityState::of(&ev.params);
                    tracing::debug!(security = ?i.security, "agent browser page security");
                }
            }
            "Target.detachedFromTarget" => {
                if let Some(s) = ev.params.get("sessionId").and_then(Value::as_str) {
                    lock(&hooks.sessions).remove(s);
                }
            }
            // The live view (step 6): acknowledged at once (the browser sends the next only
            // after an ack), kept as the newest in a single slot.
            "Page.screencastFrame" => {
                let Some(sid) = ev.session_id.clone() else {
                    continue;
                };
                let n = ev.params.get("sessionId").and_then(Value::as_u64);
                if let Some(n) = n {
                    let conn = hooks.conn.clone();
                    let s = sid.clone();
                    tokio::spawn(async move {
                        let _ = conn
                            .call("Page.screencastFrameAck", json!({ "sessionId": n }), Some(&s))
                            .await;
                    });
                }
                if let Some(v) = hooks.view_of(&sid) {
                    v.offer(sid, ev.params);
                }
            }
            "Page.frameStartedLoading"
            | "Page.frameStoppedLoading"
            | "Page.frameNavigated"
            | "Page.navigatedWithinDocument" => {
                if let Some(sid) = ev.session_id.as_deref()
                    && let Some(v) = hooks.view_of(sid)
                {
                    v.on_page_event(sid, &ev.method, &ev.params);
                }
            }
            "Page.javascriptDialogOpening" => {
                if let Some(sid) = ev.session_id.clone() {
                    let conn = hooks.conn.clone();
                    tokio::spawn(async move {
                        let _ = conn
                            .call(
                                "Page.handleJavaScriptDialog",
                                json!({ "accept": false }),
                                Some(&sid),
                            )
                            .await;
                    });
                }
            }
            _ => {}
        }
    }
}

async fn on_request(hooks: &Hooks, sid: &str, p: &Value) {
    let Some(id) = p.get("requestId").and_then(Value::as_str) else {
        return;
    };
    let url = p
        .pointer("/request/url")
        .and_then(Value::as_str)
        .unwrap_or("");
    let kind = p
        .get("resourceType")
        .and_then(Value::as_str)
        .unwrap_or("Other");
    let rules = lock(&hooks.sessions)
        .get(sid)
        .and_then(|i| lock(&hooks.contexts).get(&i.context).cloned());
    let decision = match &rules {
        Some(r) => {
            let guard = r.lock.guard();
            policy::decide_request(
                &guard,
                &r.owner,
                &RequestInfo {
                    url,
                    resource_type: kind,
                },
            )
        }
        // Not one of ours: refused.
        None => Decision::Deny(Refusal::Unsupported),
    };
    let s = Some(sid);
    let _ = match decision {
        Decision::Allow => {
            hooks
                .conn
                .call("Fetch.continueRequest", json!({ "requestId": id }), s)
                .await
        }
        Decision::Deny(r) => {
            tracing::debug!(code = r.code(), "agent browser request refused");
            hooks
                .conn
                .call(
                    "Fetch.failRequest",
                    json!({ "requestId": id, "errorReason": "BlockedByClient" }),
                    s,
                )
                .await
        }
    };
}

/// A new target (any level): interception first, then it runs.
async fn on_attached(hooks: &Hooks, parent: Option<String>, p: &Value) {
    let Some(sid) = p
        .get("sessionId")
        .and_then(Value::as_str)
        .map(str::to_owned)
    else {
        return;
    };
    let info = p.get("targetInfo").cloned().unwrap_or(Value::Null);
    let target = info
        .get("targetId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let kind = info
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    // The context: the target's own, else its parent session's.
    let context = info
        .get("browserContextId")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            parent
                .as_ref()
                .and_then(|ps| lock(&hooks.sessions).get(ps).map(|i| i.context.clone()))
        });
    let ours = context
        .as_ref()
        .is_some_and(|c| lock(&hooks.contexts).contains_key(c));
    let Some(context) = context.filter(|_| ours) else {
        // Not ours (the start-up tab of the default context, or unknown): it stays paused.
        return;
    };
    if !RUNNABLE.contains(&kind.as_str()) {
        tracing::debug!(kind = %kind, "agent browser target of an unknown kind left paused");
        return;
    }
    lock(&hooks.sessions).insert(
        sid.clone(),
        SessionInfo {
            context,
            target: target.clone(),
            kind: kind.clone(),
            ready: false,
            security: None,
        },
    );
    let conn = &hooks.conn;
    let s = Some(sid.as_str());
    let set_up = async {
        let fetch = conn
            .call(
                "Fetch.enable",
                json!({ "patterns": [{ "urlPattern": "*", "requestStage": "Request" }] }),
                s,
            )
            .await;
        match fetch {
            Ok(_) => {}
            // A dedicated worker has no `Fetch` domain: its requests are made for its owner
            // frame and paused by that frame's interception (checked live, `browser_live.rs`).
            Err(CdpError::Protocol { code: -32601, .. }) if kind == "worker" => {}
            Err(e) => return Err(e),
        }
        // Every runnable kind: its own children (frames, nested workers) are paused too.
        conn.call("Target.setAutoAttach", auto_attach(), s).await?;
        Ok::<(), CdpError>(())
    };
    match set_up.await {
        Ok(()) => {
            // The user agent goes out before the target runs, but its answer may need the
            // renderer, which a same-process popup's opener holds until the popup runs: both
            // are sent before either answer is awaited.
            let ua = async {
                match (&hooks.ua, kind == "page") {
                    (Some(ua), true) => conn
                        .call("Emulation.setUserAgentOverride", ua.to_params(), s)
                        .await
                        .map(drop),
                    _ => Ok(()),
                }
            };
            let run = conn.call("Runtime.runIfWaitingForDebugger", json!({}), s);
            let (ua, _) = tokio::join!(ua, run);
            if let Err(e) = ua {
                tracing::debug!(error = %e, "agent browser user agent not set");
            }
            // What needs the page's renderer: after it runs (a popup's opener may hold the
            // renderer until the new page runs).
            if kind == "page" {
                let _ = conn.call("Page.enable", json!({}), s).await;
                // The connection security the fill and the input checks read (C.3).
                let _ = conn.call("Security.enable", json!({}), s).await;
                let _ = conn
                    .call(
                        "Emulation.setDeviceMetricsOverride",
                        json!({ "width": VIEWPORT.0, "height": VIEWPORT.1, "deviceScaleFactor": 1, "mobile": false }),
                        s,
                    )
                    .await;
            }
            if let Some(i) = lock(&hooks.sessions).get_mut(&sid) {
                i.ready = true;
            }
            hooks.attached.notify_waiters();
        }
        Err(e) => {
            tracing::warn!(error = %e, kind = %kind, "agent browser target not policed; closed");
            lock(&hooks.sessions).remove(&sid);
            if matches!(kind.as_str(), "page") {
                let _ = conn.close_target(&target).await;
            }
            // Others (frames, workers) stay paused: they never run.
        }
    }
}

/// Disposes a browser context unless disarmed (`context = None`).
struct ContextGuard {
    hooks: Arc<Hooks>,
    context: Option<String>,
}

impl Drop for ContextGuard {
    fn drop(&mut self) {
        let Some(ctx) = self.context.take() else {
            return;
        };
        lock(&self.hooks.contexts).remove(&ctx);
        lock(&self.hooks.views).remove(&ctx);
        lock(&self.hooks.sessions).retain(|_, i| i.context != ctx);
        let conn = self.hooks.conn.clone();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _ = conn.dispose_browser_context(&ctx).await;
            });
        }
    }
}

struct CdpBrowser {
    running: Mutex<Option<RunningBrowser>>,
    hooks: Arc<Hooks>,
    owner: SharedOwner,
    /// The default context's proxy (no page of ours runs there); lives as long as the browser.
    _proxy: EgressProxy,
}

impl Browser for CdpBrowser {
    fn new_page(&self, rules: ContextRules) -> BoxFut<'_, Result<Box<dyn Page>, EngineError>> {
        Box::pin(async move {
            let conn = self.hooks.conn.clone();
            // The context's own proxy, bound to its lock; it ends with the page.
            let proxy = EgressProxy::start_for(self.owner.clone(), Some(rules.lock.clone()))
                .await
                .map_err(|_| EngineError::Unavailable("the egress proxy did not start".into()))?;
            let ctx = conn
                .create_browser_context_proxied(&proxy.server(), EgressProxy::BYPASS)
                .await
                .map_err(|e| cdp_err(&e))?;
            lock(&self.hooks.contexts).insert(ctx.clone(), rules);
            // If this call is cancelled (the tool's time limit) before the page is handed over,
            // the context is still disposed.
            let mut guard = ContextGuard {
                hooks: self.hooks.clone(),
                context: Some(ctx.clone()),
            };
            let page = CdpPage {
                hooks: self.hooks.clone(),
                context: ctx.clone(),
                tabs: Vec::new(),
                current: 0,
                filled: Vec::new(),
                view: None,
                _proxy: proxy,
            };
            let set_up = async {
                conn.call(
                    "Browser.setDownloadBehavior",
                    json!({ "behavior": "deny", "browserContextId": ctx }),
                    None,
                )
                .await
                .map_err(|e| cdp_err(&e))?;
                // No clipboard access for page script (the PC's clipboard).
                for name in ["clipboard-read", "clipboard-write"] {
                    conn.call(
                        "Browser.setPermission",
                        json!({ "permission": { "name": name }, "setting": "denied", "browserContextId": ctx }),
                        None,
                    )
                    .await
                    .map_err(|e| cdp_err(&e))?;
                }
                Ok::<(), EngineError>(())
            };
            let mut page = page;
            let r = async {
                set_up.await?;
                page.open_tab().await
            }
            .await;
            match r {
                Ok(()) => {
                    guard.context = None;
                    Ok(Box::new(page) as Box<dyn Page>)
                }
                // The guard disposes it.
                Err(e) => Err(e),
            }
        })
    }

    fn has_exited(&self) -> bool {
        // A closed pipe is a dead browser too (it gets killed and replaced).
        self.hooks.conn.is_closed()
            || lock(&self.running)
                .as_ref()
                .is_none_or(RunningBrowser::has_exited)
    }

    fn kill(&self) {
        // Dropping it kills the process tree (job object / process group).
        drop(lock(&self.running).take());
    }

    fn shutdown(&self) -> BoxFut<'_, ()> {
        Box::pin(async move {
            let r = lock(&self.running).take();
            if let Some(r) = r {
                r.shutdown(Duration::from_secs(3)).await;
            }
        })
    }
}

/// The a11y tree as indented lines, walked depth first from the root (the CDP list is not in
/// tree order). Ignored and generic nodes are skipped without a level; a text equal to its
/// parent's name is not repeated. At most [`MAX_AX_LINES`] lines and [`MAX_PAGE_TEXT`] bytes.
fn ax_text(nodes: &[Value]) -> String {
    let id_of = |n: &Value| {
        n.get("nodeId")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned()
    };
    let by_id: HashMap<String, &Value> = nodes.iter().map(|n| (id_of(n), n)).collect();
    let Some(root) = nodes
        .iter()
        .find(|n| n.get("parentId").is_none())
        .or(nodes.first())
    else {
        return String::new();
    };
    let mut out = String::new();
    let mut lines = 0;
    let mut seen = std::collections::HashSet::new();
    // (node, display depth, the shown parent's name)
    let mut stack: Vec<(&Value, usize, String)> = vec![(root, 0, String::new())];
    while let Some((n, d, parent_name)) = stack.pop() {
        if !seen.insert(id_of(n)) {
            continue;
        }
        let ignored = n.get("ignored").and_then(Value::as_bool).unwrap_or(false);
        let role = n
            .pointer("/role/value")
            .and_then(Value::as_str)
            .unwrap_or("");
        let name = n
            .pointer("/name/value")
            .and_then(Value::as_str)
            .unwrap_or("");
        let value = n.pointer("/value/value").map(|v| match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        });
        let text = role == "StaticText";
        let show = !ignored
            && !matches!(
                role,
                "" | "none" | "generic" | "InlineTextBox" | "LineBreak"
            )
            && !(text && (name.trim().is_empty() || name == parent_name));
        let (child_depth, child_parent) = if show {
            let mut line = "  ".repeat(d.min(20));
            if let (Some(b), false) = (n.get("backendDOMNodeId").and_then(Value::as_u64), text) {
                line.push_str(&format!("[n{b}] "));
            }
            line.push_str(role);
            if !name.is_empty() {
                line.push(' ');
                line.push_str(&js_str(&truncate(name.to_owned(), MAX_AX_FIELD).0));
            }
            if let Some(v) = value.filter(|v| !v.is_empty()) {
                line.push_str(" value=");
                line.push_str(&js_str(&truncate(v, MAX_AX_FIELD).0));
            }
            line.push('\n');
            if out.len() + line.len() > MAX_PAGE_TEXT || lines >= MAX_AX_LINES {
                out.push_str("[…cut]\n");
                break;
            }
            out.push_str(&line);
            lines += 1;
            (d + 1, name.to_owned())
        } else {
            (d, parent_name)
        };
        let kids: Vec<&Value> = n
            .get("childIds")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|c| c.as_str().and_then(|c| by_id.get(c).copied()))
            .collect();
        for k in kids.into_iter().rev() {
            stack.push((k, child_depth, child_parent.clone()));
        }
    }
    out
}

struct CdpPage {
    hooks: Arc<Hooks>,
    context: String,
    /// Our view of the tabs (target ids, creation order); popups join when listed.
    tabs: Vec<String>,
    current: usize,
    /// Fields the Bridge typed a login into (`backendNodeId`s): masked in screenshots.
    filled: Vec<u64>,
    /// The live view (step 6), once attached.
    view: Option<Arc<ViewCore>>,
    /// This context's egress proxy (its connections, its lock).
    _proxy: EgressProxy,
}

/// The isolated world's name (the page's own script never runs there).
const FILL_WORLD: &str = "agettalk-fill";

/// In the isolated world: the focused element (through open shadow roots), or a refusal word.
const FOCUSED_JS: &str = "(() => { let el = document.activeElement; \
    if (!el || el === document.body || el === document.documentElement) return 'no_field'; \
    while (el.shadowRoot && el.shadowRoot.activeElement) el = el.shadowRoot.activeElement; \
    if (el.tagName === 'IFRAME' || el.tagName === 'FRAME' || el.tagName === 'OBJECT' || el.tagName === 'EMBED') return 'frame'; \
    return el; })()";

/// On the focused element: its kind, state, visibility and centre (CSS pixels of the view).
const FIELD_JS: &str = "function(want) { const el = this; \
    if (!(el instanceof HTMLInputElement)) return {r: 'field_type'}; \
    const t = (el.type || 'text').toLowerCase(); \
    const ok = want === 'password' ? t === 'password' : (t === 'text' || t === 'email' || t === 'tel'); \
    if (!ok) return {r: 'field_type'}; \
    if (el.readOnly || el.disabled) return {r: 'readonly'}; \
    for (let a = el; a; a = a.parentElement || (a.getRootNode && a.getRootNode().host) || null) { \
      const s = getComputedStyle(a); \
      if (s.display === 'none' || s.visibility === 'hidden' || s.visibility === 'collapse' || parseFloat(s.opacity) < 0.5) return {r: 'hidden'}; } \
    const rc = el.getBoundingClientRect(); \
    if (rc.width < 4 || rc.height < 4) return {r: 'hidden'}; \
    const x = rc.left + rc.width / 2, y = rc.top + rc.height / 2; \
    if (x < 0 || y < 0 || x >= innerWidth || y >= innerHeight) return {r: 'hidden'}; \
    return {r: 'ok', x, y, ready: document.readyState, secure: window.isSecureContext, href: location.href}; }";

/// The CSS-pixel boxes of every password field of the main document (open shadow roots too).
const PASSWORD_RECTS_JS: &str = "(() => { const out = []; const walk = (root) => { \
    for (const el of root.querySelectorAll('input')) { if ((el.type || '').toLowerCase() === 'password') { \
      const r = el.getBoundingClientRect(); if (r.width > 0 && r.height > 0) out.push([r.left, r.top, r.width, r.height]); } } \
    for (const h of root.querySelectorAll('*')) if (h.shadowRoot) walk(h.shadowRoot); }; \
    walk(document); return out.length > 64 ? null : out; })()";

/// `JSON.stringify` of a string, for a script.
fn js_str(s: &str) -> String {
    Value::from(s).to_string()
}

fn truncate(mut s: String, max: usize) -> (String, bool) {
    if s.len() <= max {
        return (s, false);
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s.truncate(end);
    (s, true)
}

impl CdpPage {
    fn session(&self) -> Result<Session, EngineError> {
        let target = self.tabs.get(self.current).ok_or(EngineError::NoTab)?;
        let sid = self.hooks.page_session(target).ok_or(EngineError::NoTab)?;
        Ok(Session::new(self.hooks.conn.clone(), sid))
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value, EngineError> {
        let s = self.session()?;
        self.hooks
            .conn
            .call_with_timeout(method, params, Some(s.id()), CALL_TIMEOUT)
            .await
            .map_err(|e| cdp_err(&e))
    }

    async fn eval(&self, expr: &str) -> Result<Value, EngineError> {
        let v = self
            .call(
                "Runtime.evaluate",
                json!({ "expression": expr, "returnByValue": true, "awaitPromise": true, "timeout": 5000 }),
            )
            .await?;
        if v.get("exceptionDetails").is_some() {
            return Err(EngineError::Failed("the script threw an error"));
        }
        Ok(v.pointer("/result/value").cloned().unwrap_or(Value::Null))
    }

    /// Open a blank tab in this context and make it current.
    async fn open_tab(&mut self) -> Result<(), EngineError> {
        self.sync_tabs().await?;
        if self.tabs.len() >= MAX_TABS as usize {
            return Err(EngineError::TooManyTabs);
        }
        let conn = self.hooks.conn.clone();
        let target = conn
            .create_target(&self.context, "about:blank")
            .await
            .map_err(|e| cdp_err(&e))?;
        let deadline = tokio::time::Instant::now() + ATTACH_WAIT;
        loop {
            let notified = self.hooks.attached.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.hooks.page_session(&target).is_some() {
                break;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                let _ = conn.close_target(&target).await;
                return Err(EngineError::Failed("the new tab could not be set up"));
            }
        }
        self.tabs.push(target);
        self.current = self.tabs.len() - 1;
        Ok(())
    }

    /// The page targets of this context as the browser has them, ours first in order.
    async fn targets(&self) -> Result<Vec<(String, TabInfo)>, EngineError> {
        let v = self
            .hooks
            .conn
            .call_with_timeout("Target.getTargets", json!({}), None, CALL_TIMEOUT)
            .await
            .map_err(|e| cdp_err(&e))?;
        let mut out = Vec::new();
        for t in v
            .get("targetInfos")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let s = |k: &str| t.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
            if s("type") == "page" && s("browserContextId") == self.context {
                out.push((
                    s("targetId"),
                    TabInfo {
                        url: s("url"),
                        title: s("title"),
                    },
                ));
            }
        }
        Ok(out)
    }

    /// Drop tabs that are gone, add popups; keep the current one if it lives.
    async fn sync_tabs(&mut self) -> Result<Vec<TabInfo>, EngineError> {
        let targets = self.targets().await?;
        let cur = self.tabs.get(self.current).cloned();
        self.tabs.retain(|t| targets.iter().any(|(id, _)| id == t));
        for (id, _) in &targets {
            if !self.tabs.contains(id) && self.hooks.page_session(id).is_some() {
                self.tabs.push(id.clone());
            }
        }
        self.current = cur
            .and_then(|c| self.tabs.iter().position(|t| *t == c))
            .unwrap_or_else(|| self.tabs.len().saturating_sub(1));
        Ok(self
            .tabs
            .iter()
            .filter_map(|t| {
                targets
                    .iter()
                    .find(|(id, _)| id == t)
                    .map(|(_, i)| i.clone())
            })
            .collect())
    }

    async fn wait_load(&self) {
        let deadline = tokio::time::Instant::now() + LOAD_WAIT;
        while tokio::time::Instant::now() < deadline {
            match self.eval("document.readyState").await {
                Ok(Value::String(s)) if s == "complete" => return,
                Err(EngineError::Gone) => return,
                _ => {}
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    }

    async fn page_info(&self) -> Result<OpResult, EngineError> {
        let v = self.eval("({u: location.href, t: document.title})").await?;
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
        Ok(OpResult::Page {
            url: truncate(s("u"), 2048).0,
            title: truncate(s("t"), 512).0,
        })
    }

    async fn node_center(&self, node: u64) -> Result<(f64, f64), EngineError> {
        let _ = self
            .call(
                "DOM.scrollIntoViewIfNeeded",
                json!({ "backendNodeId": node }),
            )
            .await;
        let v = self
            .call("DOM.getBoxModel", json!({ "backendNodeId": node }))
            .await
            .map_err(|_| EngineError::NoElement)?;
        let q: Vec<f64> = v
            .pointer("/model/content")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_f64).collect())
            .unwrap_or_default();
        if q.len() != 8 {
            return Err(EngineError::NoElement);
        }
        Ok((
            (q[0] + q[2] + q[4] + q[6]) / 4.0,
            (q[1] + q[3] + q[5] + q[7]) / 4.0,
        ))
    }

    /// A new isolated world of the main frame: its execution context id.
    async fn world(&self, frame_id: &str) -> Result<i64, FillRefusal> {
        let v = self
            .call(
                "Page.createIsolatedWorld",
                json!({ "frameId": frame_id, "worldName": FILL_WORLD, "grantUniveralAccess": false }),
            )
            .await
            .map_err(|_| FillRefusal::Engine)?;
        v.get("executionContextId")
            .and_then(Value::as_i64)
            .ok_or(FillRefusal::Engine)
    }

    /// The main frame: its id and committed URL.
    async fn main_frame(&self) -> Result<(String, String), FillRefusal> {
        let v = self
            .call("Page.getFrameTree", json!({}))
            .await
            .map_err(|_| FillRefusal::Engine)?;
        let f = v.pointer("/frameTree/frame").ok_or(FillRefusal::Engine)?;
        let s = |k: &str| f.get(k).and_then(Value::as_str).map(str::to_owned);
        if f.get("unreachableUrl").is_some() {
            return Err(FillRefusal::Origin);
        }
        Ok((s("id").ok_or(FillRefusal::Engine)?, s("url").ok_or(FillRefusal::Engine)?))
    }

    /// The focused field in an isolated world of `frame_id`: its object id and backend node id.
    async fn focused(&self, world: i64) -> Result<(String, u64), FillRefusal> {
        let v = self
            .call(
                "Runtime.evaluate",
                json!({ "expression": FOCUSED_JS, "contextId": world, "returnByValue": false }),
            )
            .await
            .map_err(|_| FillRefusal::Engine)?;
        if v.get("exceptionDetails").is_some() {
            return Err(FillRefusal::Engine);
        }
        let r = v.get("result").ok_or(FillRefusal::Engine)?;
        match r.get("value").and_then(Value::as_str) {
            Some("frame") => return Err(FillRefusal::Frame),
            Some(_) => return Err(FillRefusal::NoField),
            None => {}
        }
        let obj = r
            .get("objectId")
            .and_then(Value::as_str)
            .ok_or(FillRefusal::NoField)?
            .to_owned();
        let d = self
            .call("DOM.describeNode", json!({ "objectId": obj }))
            .await
            .map_err(|_| FillRefusal::NoField)?;
        let node = d
            .pointer("/node/backendNodeId")
            .and_then(Value::as_u64)
            .ok_or(FillRefusal::NoField)?;
        Ok((obj, node))
    }

    async fn call_on(&self, obj: &str, f: &str, args: Value) -> Result<Value, FillRefusal> {
        let v = self
            .call(
                "Runtime.callFunctionOn",
                json!({ "objectId": obj, "functionDeclaration": f, "arguments": args, "returnByValue": true }),
            )
            .await
            .map_err(|_| FillRefusal::Engine)?;
        if v.get("exceptionDetails").is_some() {
            return Err(FillRefusal::Engine);
        }
        Ok(v.pointer("/result/value").cloned().unwrap_or(Value::Null))
    }

    /// Every check of C.3 on the page; see [`Page::fill_check`].
    async fn check_fill(&mut self, c: FillCheck) -> Result<FillTarget, FillRefusal> {
        let (frame_id, url) = self.main_frame().await?;
        let origin = Origin::of_page(&url).map_err(|_| FillRefusal::Origin)?;
        if origin.scheme() == Scheme::Http && !c.http_ok {
            return Err(FillRefusal::Insecure);
        }
        if !c.sites.iter().any(|s| s.matches(&origin)) {
            return Err(FillRefusal::Origin);
        }
        let world = self.world(&frame_id).await?;
        let (obj, node) = self.focused(world).await?;
        let field = match c.field {
            CredField::Username => "username",
            CredField::Password => "password",
        };
        let v = self.call_on(&obj, FIELD_JS, json!([{ "value": field }])).await?;
        match v.get("r").and_then(Value::as_str) {
            Some("ok") => {}
            Some("field_type") => return Err(FillRefusal::FieldType),
            Some("readonly") => return Err(FillRefusal::ReadOnly),
            Some("hidden") => return Err(FillRefusal::Hidden),
            _ => return Err(FillRefusal::Engine),
        }
        if v.get("ready").and_then(Value::as_str) != Some("complete") {
            return Err(FillRefusal::Loading);
        }
        // The document the isolated world sees is the committed one (no navigation between).
        // The frame tree's URL has no fragment (a `#/login` route), `location.href` has.
        let href = v.get("href").and_then(Value::as_str).map(without_fragment);
        if href != Some(url.as_str()) {
            return Err(FillRefusal::Loading);
        }
        if origin.scheme() == Scheme::Https
            && (v.get("secure") != Some(&Value::Bool(true))
                || !self.security().is_some_and(|s| s.ok))
        {
            // Not known yet, or a certificate error the page was pressed through to.
            return Err(FillRefusal::Insecure);
        }
        let (x, y) = (
            v.get("x").and_then(Value::as_f64).ok_or(FillRefusal::Engine)?,
            v.get("y").and_then(Value::as_f64).ok_or(FillRefusal::Engine)?,
        );
        // Nothing on top of it (an overlay with `pointer-events:none` counts as on top).
        let _ = self.call("DOM.getDocument", json!({ "depth": 0 })).await;
        let hit = self
            .call(
                "DOM.getNodeForLocation",
                json!({ "x": x.round() as i64, "y": y.round() as i64, "includeUserAgentShadowDOM": false, "ignorePointerEventsNone": true }),
            )
            .await
            .map_err(|_| FillRefusal::Hidden)?;
        if hit.get("backendNodeId").and_then(Value::as_u64) != Some(node)
            || hit.get("frameId").and_then(Value::as_str).is_some_and(|f| f != frame_id)
        {
            return Err(FillRefusal::Hidden);
        }
        Ok(FillTarget {
            origin: origin.to_string(),
            node,
            frame_url: url,
            frame_id,
        })
    }

    /// See [`Page::fill_type`].
    async fn type_fill(
        &mut self,
        t: FillTarget,
        value: Zeroizing<String>,
    ) -> Result<(), FillRefusal> {
        let (frame_id, url) = self.main_frame().await?;
        if frame_id != t.frame_id || url != t.frame_url {
            return Err(FillRefusal::Changed);
        }
        let world = self.world(&frame_id).await?;
        let (obj, node) = self.focused(world).await.map_err(|_| FillRefusal::Changed)?;
        if node != t.node {
            return Err(FillRefusal::Changed);
        }
        // Marked filled first, then emptied, then the value goes in: every screenshot and live
        // frame from here on covers the field, also after a failed insert (it stays marked).
        // The secret itself was given to the redactor before this call (the value scan), and a
        // live frame whose look began before the mark is dropped or masked by its second scan
        // (`ViewCore::process`).
        if !self.filled.contains(&node) {
            self.filled.push(node);
        }
        if let Some(v) = &self.view {
            v.add_filled(node);
        }
        // Emptied by a property set: no selection, no event, no page handler runs.
        self.call_on(&obj, "function() { this.value = ''; }", json!([]))
            .await?;
        // Still the focused field, right before the insert.
        let (_, again) = self.focused(world).await.map_err(|_| FillRefusal::Changed)?;
        if again != node {
            return Err(FillRefusal::Changed);
        }
        let sid = self.session().map_err(|_| FillRefusal::Engine)?;
        self.hooks
            .conn
            .insert_secret_text(sid.id(), &value)
            .await
            .map_err(|_| FillRefusal::Engine)?;
        let units = value.encode_utf16().count();
        let v = self
            .call_on(&obj, "function() { return this.value.length; }", json!([]))
            .await?;
        if v.as_u64() != Some(units as u64) {
            return Err(FillRefusal::Verify);
        }
        Ok(())
    }

    /// The boxes to mask in a screenshot: the filled fields and every password field. Any
    /// step that fails is an error (no screenshot is given then), apart from a filled field
    /// that is gone or not rendered and the browser's own error page (nothing of a page).
    async fn mask_rects(&self) -> Result<Vec<MaskRect>, EngineError> {
        let fail = || EngineError::Failed("the screenshot could not be masked");
        let sid = self.session()?;
        let mut out = Vec::new();
        for &n in &self.filled {
            if let Some(r) = filled_box(&self.hooks.conn, sid.id(), n, CALL_TIMEOUT)
                .await
                .map_err(|()| fail())?
            {
                out.push(r);
            }
        }
        let frame = match self.main_frame().await {
            Ok((f, _)) => f,
            Err(FillRefusal::Origin) => return Ok(out),
            Err(_) => return Err(fail()),
        };
        let w = self.world(&frame).await.map_err(|_| fail())?;
        let v = self
            .call(
                "Runtime.evaluate",
                json!({ "expression": PASSWORD_RECTS_JS, "contextId": w, "returnByValue": true }),
            )
            .await
            .map_err(|_| fail())?;
        if v.get("exceptionDetails").is_some() {
            return Err(fail());
        }
        let found = v
            .pointer("/result/value")
            .and_then(Value::as_array)
            .ok_or_else(fail)?;
        for r in found {
            out.push(rect_of(r, 0).ok_or_else(fail)?);
        }
        Ok(out)
    }

    /// The connection security of the current tab as the browser shows it (`None`: not known).
    fn security(&self) -> Option<SecurityState> {
        let target = self.tabs.get(self.current)?;
        lock(&self.hooks.sessions)
            .values()
            .find(|i| &i.target == target && i.kind == "page" && i.ready)
            .and_then(|i| i.security)
    }

    /// Input into the page (click, keys, text, script, focus, select) is refused on a page with
    /// a certificate error and on the browser's error pages: the agent can not press through a
    /// certificate warning (`thisisunsafe`, "Proceed").
    async fn input_allowed(&self) -> Result<(), EngineError> {
        const NO: EngineError =
            EngineError::Failed("the page has a certificate or loading error; open another page");
        if self.security().is_some_and(|s| s.cert_error) {
            return Err(NO);
        }
        match self.main_frame().await {
            Ok(_) => Ok(()),
            Err(FillRefusal::Origin) => Err(NO),
            Err(_) => Err(EngineError::Failed("the browser refused the action")),
        }
    }

    async fn screenshot(&self) -> Result<OpResult, EngineError> {
        let rects = self.mask_rects().await?;
        let s = self.session()?;
        if rects.is_empty() && self.filled.is_empty() {
            return s
                .screenshot(Some(70))
                .await
                .map(|bytes| OpResult::Image { mime: "image/jpeg", bytes })
                .map_err(|e| cdp_err(&e));
        }
        let png = s.screenshot(None).await.map_err(|e| cdp_err(&e))?;
        // A screenshot that cannot be masked is not given.
        let bytes = mask_png(&png, &rects)
            .map_err(|_| EngineError::Failed("the screenshot could not be masked"))?;
        Ok(OpResult::Image { mime: "image/png", bytes })
    }

    async fn focus(&self, node: u64) -> Result<(), EngineError> {
        self.call("DOM.focus", json!({ "backendNodeId": node }))
            .await
            .map(|_| ())
            .map_err(|_| EngineError::NoElement)
    }

    async fn snapshot(&self, mode: SnapshotMode) -> Result<OpResult, EngineError> {
        let OpResult::Page { url, title } = self.page_info().await? else {
            return Err(EngineError::Failed("no page"));
        };
        let body = match mode {
            SnapshotMode::Text => {
                let v = self
                    .eval("document.body ? document.body.innerText : ''")
                    .await?;
                let (t, cut) = truncate(v.as_str().unwrap_or("").to_owned(), MAX_PAGE_TEXT);
                if cut { format!("{t}\n[…cut]") } else { t }
            }
            SnapshotMode::A11y => self.ax_lines().await?,
        };
        Ok(OpResult::Snapshot { url, title, body })
    }

    async fn ax_lines(&self) -> Result<String, EngineError> {
        let v = self.call("Accessibility.getFullAXTree", json!({})).await?;
        let nodes = v
            .get("nodes")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        Ok(ax_text(&nodes))
    }

    async fn press(&self, k: &KeyChord) -> Result<(), EngineError> {
        let mut down = json!({
            "type": if k.text.is_some() { "keyDown" } else { "rawKeyDown" },
            "key": k.key,
            "code": k.code,
            "windowsVirtualKeyCode": k.virtual_key,
            "modifiers": k.modifiers,
        });
        if let Some(t) = &k.text {
            down["text"] = json!(t);
        }
        // Editing commands the page would not get from a synthetic key otherwise.
        if k.modifiers & (2 | 4) != 0 && k.code == "KeyA" {
            down["commands"] = json!(["selectAll"]);
        }
        self.call("Input.dispatchKeyEvent", down).await?;
        self.call(
            "Input.dispatchKeyEvent",
            json!({
                "type": "keyUp",
                "key": k.key,
                "code": k.code,
                "windowsVirtualKeyCode": k.virtual_key,
                "modifiers": k.modifiers,
            }),
        )
        .await
        .map(|_| ())
    }

    async fn run_call(&mut self, call: BrowserCall) -> Result<OpResult, EngineError> {
        if matches!(
            call,
            BrowserCall::Click(_)
                | BrowserCall::Focus(_)
                | BrowserCall::Type { .. }
                | BrowserCall::PressKey(_)
                | BrowserCall::Select { .. }
                | BrowserCall::Script { .. }
        ) {
            self.input_allowed().await?;
        }
        match call {
            BrowserCall::Navigate { url } => {
                self.note(ViewAction::Navigate);
                let v = self.call("Page.navigate", json!({ "url": url })).await?;
                if let Some(e) = v.get("errorText").and_then(Value::as_str) {
                    return Err(if e.contains("BLOCKED_BY_CLIENT") {
                        EngineError::Refused(Refusal::Unsupported)
                    } else {
                        EngineError::Failed("the page could not be loaded")
                    });
                }
                self.wait_load().await;
                self.page_info().await
            }
            BrowserCall::History(a) => {
                match a {
                    HistoryAction::Reload => {
                        self.call("Page.reload", json!({})).await?;
                    }
                    HistoryAction::Back | HistoryAction::Forward => {
                        let h = self.call("Page.getNavigationHistory", json!({})).await?;
                        let cur = h.get("currentIndex").and_then(Value::as_i64).unwrap_or(0);
                        let to = if a == HistoryAction::Back {
                            cur - 1
                        } else {
                            cur + 1
                        };
                        let entry = usize::try_from(to)
                            .ok()
                            .and_then(|i| h.get("entries")?.as_array()?.get(i)?.get("id")?.as_i64())
                            .ok_or(EngineError::Failed("no page to go to"))?;
                        self.call("Page.navigateToHistoryEntry", json!({ "entryId": entry }))
                            .await?;
                    }
                }
                self.wait_load().await;
                self.page_info().await
            }
            BrowserCall::Snapshot(mode) => self.snapshot(mode).await,
            BrowserCall::Screenshot => self.screenshot().await,
            BrowserCall::Click(t) => {
                let (x, y) = match t {
                    ClickTarget::Node(n) => self.node_center(n).await?,
                    ClickTarget::Point { x, y } => (x, y),
                };
                self.session()?.click(x, y).await.map_err(|e| cdp_err(&e))?;
                self.note(ViewAction::Click { x, y });
                Ok(OpResult::Done)
            }
            BrowserCall::Focus(n) => self.focus(n).await.map(|()| OpResult::Done),
            BrowserCall::Type { text, node } => {
                if let Some(n) = node {
                    self.focus(n).await?;
                }
                let shown = self.typed_overlay(&text).await;
                self.call("Input.insertText", json!({ "text": text }))
                    .await?;
                if let Some(t) = shown {
                    self.note(ViewAction::Type { text: t });
                }
                Ok(OpResult::Done)
            }
            BrowserCall::PressKey(k) => {
                self.press(&k).await?;
                // A named key only: a character key could be part of a password.
                let name = (k.key.chars().count() > 1).then(|| k.key.clone());
                self.note(ViewAction::Key { name });
                Ok(OpResult::Done)
            }
            BrowserCall::Scroll { dx, dy } => {
                self.call(
                    "Input.dispatchMouseEvent",
                    json!({ "type": "mouseWheel", "x": VIEWPORT.0 / 2, "y": VIEWPORT.1 / 2, "deltaX": dx, "deltaY": dy }),
                )
                .await?;
                self.note(ViewAction::Scroll);
                Ok(OpResult::Done)
            }
            BrowserCall::Select { node, value } => {
                let v = self
                    .call("DOM.resolveNode", json!({ "backendNodeId": node }))
                    .await
                    .map_err(|_| EngineError::NoElement)?;
                let obj = v
                    .pointer("/object/objectId")
                    .and_then(Value::as_str)
                    .ok_or(EngineError::NoElement)?
                    .to_owned();
                let r = self
                    .call(
                        "Runtime.callFunctionOn",
                        json!({
                            "objectId": obj,
                            "functionDeclaration": "function(v){if(!(this instanceof HTMLSelectElement))return false;for(const o of this.options){if(o.value===v||o.text===v){this.value=o.value;this.dispatchEvent(new Event('input',{bubbles:true}));this.dispatchEvent(new Event('change',{bubbles:true}));return true;}}return false;}",
                            "arguments": [{ "value": value }],
                            "returnByValue": true,
                        }),
                    )
                    .await?;
                if r.pointer("/result/value") == Some(&Value::Bool(true)) {
                    Ok(OpResult::Done)
                } else {
                    Err(EngineError::NoElement)
                }
            }
            BrowserCall::Wait { ms, text } => {
                let limit = Duration::from_millis(u64::from(ms.unwrap_or(6000)));
                let Some(text) = text else {
                    tokio::time::sleep(limit).await;
                    return Ok(OpResult::Done);
                };
                let expr = format!(
                    "!!(document.body && document.body.innerText.includes({}))",
                    js_str(&text)
                );
                let deadline = tokio::time::Instant::now() + limit;
                loop {
                    if self.eval(&expr).await? == Value::Bool(true) {
                        return Ok(OpResult::Waited { found: true });
                    }
                    if tokio::time::Instant::now() >= deadline {
                        return Ok(OpResult::Waited { found: false });
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
            BrowserCall::Tabs { action, index } => {
                match action {
                    TabsAction::List => {}
                    TabsAction::New => self.open_tab().await?,
                    TabsAction::Switch | TabsAction::Close => {
                        self.sync_tabs().await?;
                        let i = index.map_or(usize::MAX, |i| i as usize);
                        let target = self.tabs.get(i).cloned().ok_or(EngineError::NoTab)?;
                        if action == TabsAction::Switch {
                            self.current = i;
                        } else {
                            let _ = self.hooks.conn.close_target(&target).await;
                            self.tabs.remove(i);
                            if self.tabs.is_empty() {
                                self.open_tab().await?;
                            }
                            self.current = self.current.min(self.tabs.len().saturating_sub(1));
                        }
                    }
                }
                let tabs = self.sync_tabs().await?;
                Ok(OpResult::Tabs {
                    current: self.current.min(tabs.len().saturating_sub(1)),
                    tabs,
                })
            }
            BrowserCall::Script { expression } => {
                let v = self.eval(&expression).await?;
                let text = v.to_string();
                if text.len() > MAX_PAGE_TEXT {
                    let (t, _) = truncate(text, MAX_PAGE_TEXT);
                    return Ok(OpResult::Value(Value::String(format!("{t}[…cut]"))));
                }
                Ok(OpResult::Value(v))
            }
            BrowserCall::Close | BrowserCall::ListSites | BrowserCall::FillCredential { .. } => {
                Err(EngineError::Failed("not here"))
            }
        }
    }
}

impl CdpPage {
    /// The current tab for the live view (after every operation: a tab may have been opened,
    /// switched or closed).
    fn publish_view(&self) {
        let Some(v) = &self.view else {
            return;
        };
        let target = self.tabs.get(self.current).cloned();
        let sid = target.as_ref().and_then(|t| self.hooks.page_session(t));
        v.set_current(target, sid, self.tabs.len() as u32);
    }

    /// An action for the live view's overlay (only while it is watched).
    fn note(&self, a: ViewAction) {
        if let Some(v) = &self.view {
            v.changed();
            if v.watched() {
                v.sink.action(a);
            }
        }
    }

    /// What the overlay shows of `browser_type`'s text (`None`: nobody watches): `••••` when
    /// the focused field is a password, one-time-code or card field or one the Bridge filled, or
    /// the text holds a filled value; the text otherwise. Anything not checkable counts as secret.
    async fn typed_overlay(&self, text: &str) -> Option<String> {
        let v = self.view.as_ref().filter(|v| v.watched())?;
        const DOTS: &str = "••••";
        if lock(&v.secrets).redact(text) != text {
            return Some(DOTS.to_owned());
        }
        Some(match self.focus_secret().await {
            Some((false, _, _)) => text.to_owned(),
            _ => DOTS.to_owned(),
        })
    }

    /// Whether the focused element (isolated world) is a password, one-time-code or card field
    /// or one the Bridge filled, with its object id and node. `None`: not known (counts as secret).
    async fn focus_secret(&self) -> Option<(bool, String, u64)> {
        let (frame_id, _) = self.main_frame().await.ok()?;
        let world = self.world(&frame_id).await.ok()?;
        let (obj, node) = self.focused(world).await.ok()?;
        if self.filled.contains(&node) {
            return Some((true, obj, node));
        }
        let t = self
            .call_on(
                &obj,
                "function() { if (!(this instanceof HTMLInputElement)) return false; \
                 const t = (this.type || '').toLowerCase(); \
                 const a = (this.getAttribute('autocomplete') || '').toLowerCase().split(/\\s+/); \
                 return t === 'password' || a.some((x) => x === 'one-time-code' || x === 'current-password' || x === 'new-password' || x.startsWith('cc-')); }",
                json!([]),
            )
            .await
            .ok()?;
        Some((t.as_bool()?, obj, node))
    }
}

/// An owner-typed secret shorter than this is not added to the value scan (it would mask every
/// such short string in the page text agents read).
const MIN_OWNER_SECRET_CHARS: usize = 4;

/// How long a tap or Enter may take to open a popup or tab that then becomes the current one.
const POPUP_WAIT: Duration = Duration::from_millis(300);

impl CdpPage {
    /// The current tab's view in CSS pixels (what a live-view frame shows).
    async fn view_size(&self) -> (f64, f64) {
        let v = self.call("Page.getLayoutMetrics", json!({})).await.ok();
        let get = |p: &str| {
            v.as_ref()
                .and_then(|v| v.pointer(p))
                .and_then(Value::as_f64)
                .filter(|x| x.is_finite() && *x >= 1.0)
        };
        match (
            get("/cssVisualViewport/clientWidth"),
            get("/cssVisualViewport/clientHeight"),
        ) {
            (Some(w), Some(h)) => (w, h),
            _ => (f64::from(VIEWPORT.0), f64::from(VIEWPORT.1)),
        }
    }

    /// A tab the owner's input opened (a popup, `target=_blank`) becomes the current one, so the
    /// phone shows it and the next input goes there.
    async fn follow_new_tab(&mut self, before: &[String]) {
        tokio::time::sleep(POPUP_WAIT).await;
        if self.sync_tabs().await.is_err() {
            return;
        }
        if let Some(i) = self.tabs.iter().rposition(|t| !before.contains(t)) {
            self.current = i;
        }
    }

    fn view_changed(&self) {
        if let Some(v) = &self.view {
            v.changed();
        }
    }

    /// See [`Page::control`].
    async fn control_input(
        &mut self,
        input: ControlInput,
        secrets: Arc<Mutex<Redactor>>,
    ) -> Result<(), EngineError> {
        self.ensure_tab().await?;
        self.input_allowed().await?;
        match input {
            ControlInput::Tap { x, y } => {
                let (w, h) = self.view_size().await;
                let before = self.tabs.clone();
                self.session()?
                    .click(x * w, y * h)
                    .await
                    .map_err(|e| cdp_err(&e))?;
                self.view_changed();
                self.follow_new_tab(&before).await;
            }
            ControlInput::Scroll { x, y, dx, dy } => {
                let (w, h) = self.view_size().await;
                self.call(
                    "Input.dispatchMouseEvent",
                    json!({ "type": "mouseWheel", "x": x * w, "y": y * h, "deltaX": dx * w, "deltaY": dy * h }),
                )
                .await?;
                self.view_changed();
            }
            ControlInput::Text(text) => {
                // Unknown counts as secret: the value scan is the safe side.
                let focus = self.focus_secret().await;
                let secret = focus.as_ref().is_none_or(|(s, _, _)| *s);
                if secret && text.chars().count() >= MIN_OWNER_SECRET_CHARS {
                    lock(&secrets).add_secret(&text);
                }
                // A secret field is marked filled before the text goes in, like a fill: every
                // screenshot and live frame covers its box from now on (also after "show
                // password" turns it into a text input, and for code or card fields).
                if let Some((true, _, node)) = &focus {
                    if !self.filled.contains(node) {
                        self.filled.push(*node);
                    }
                    if let Some(v) = &self.view {
                        v.add_filled(*node);
                    }
                }
                let sid = self.session()?;
                // The wiped path (the text may be a password).
                self.hooks
                    .conn
                    .insert_secret_text(sid.id(), &text)
                    .await
                    .map_err(|e| cdp_err(&e))?;
                self.view_changed();
                // The whole value of a secret field (typed in parts) joins the scan too.
                if let Some((true, obj, _)) = focus
                    && let Ok(v) = self
                        .call_on(
                            &obj,
                            "function() { return (this instanceof HTMLInputElement) ? this.value : null; }",
                            json!([]),
                        )
                        .await
                    && let Some(all) = v.as_str().map(|s| Zeroizing::new(s.to_owned()))
                    && all.chars().count() >= MIN_OWNER_SECRET_CHARS
                {
                    lock(&secrets).add_secret(&all);
                }
            }
            ControlInput::Key(k) => {
                let chord = crate::mcp::browser_tools::parse_key(k.name())
                    .ok_or(EngineError::Failed("unknown key"))?;
                let before = self.tabs.clone();
                self.press(&chord).await?;
                self.view_changed();
                if k == ControlKey::Enter {
                    self.follow_new_tab(&before).await;
                }
            }
        }
        Ok(())
    }
}

impl Drop for CdpPage {
    fn drop(&mut self) {
        if let Some(v) = &self.view {
            v.close();
        }
    }
}

impl CdpPage {
    /// The current tab, or another of the context's, or a new one: in a visible browser the
    /// owner may close the window (or a tab) by hand; the context, its cookies and its rules
    /// stay, and the next call goes on in a tab that lives.
    async fn ensure_tab(&mut self) -> Result<(), EngineError> {
        if self.session().is_ok() {
            return Ok(());
        }
        self.sync_tabs().await?;
        if self.session().is_err() && self.tabs.is_empty() {
            self.open_tab().await?;
        }
        Ok(())
    }

    /// The context's cookies and the current tab's URL (http(s) only).
    async fn carry(&mut self) -> Result<CarriedState, EngineError> {
        let url = match self.page_info().await {
            Ok(OpResult::Page { url, .. })
                if url.starts_with("https://") || url.starts_with("http://") =>
            {
                Some(url)
            }
            _ => None,
        };
        let cookies = self
            .hooks
            .conn
            .call_with_timeout(
                "Storage.getCookies",
                json!({ "browserContextId": self.context }),
                None,
                CALL_TIMEOUT,
            )
            .await
            .map_err(|e| cdp_err(&e))?;
        let cookies = cookies
            .get("cookies")
            .and_then(Value::as_array)
            .ok_or(EngineError::Failed("the browser did not give its cookies"))?;
        Ok(CarriedState {
            cookies: cookies.iter().filter_map(cookie_param).collect(),
            url,
        })
    }
}

/// A `Storage.getCookies` record as a `Storage.setCookies` parameter (only the fields a cookie
/// is set with; a session cookie stays one).
fn cookie_param(c: &Value) -> Option<Value> {
    let o = c.as_object()?;
    for k in ["name", "value", "domain"] {
        o.get(k)?.as_str()?;
    }
    let mut out = serde_json::Map::new();
    for k in [
        "name",
        "value",
        "domain",
        "path",
        "secure",
        "httpOnly",
        "sameSite",
        "priority",
        "sourceScheme",
        "sourcePort",
        "partitionKey",
    ] {
        if let Some(v) = o.get(k) {
            out.insert(k.to_owned(), v.clone());
        }
    }
    let session = o.get("session").and_then(Value::as_bool).unwrap_or(true);
    if let Some(e) = o.get("expires").filter(|e| !session && e.as_f64().is_some_and(|x| x > 0.0)) {
        out.insert("expires".to_owned(), e.clone());
    }
    Some(Value::Object(out))
}

impl Page for CdpPage {
    fn run(&mut self, call: BrowserCall) -> BoxFut<'_, Result<OpResult, EngineError>> {
        Box::pin(async move {
            let r = match self.ensure_tab().await {
                Ok(()) => self.run_call(call).await,
                Err(e) => Err(e),
            };
            self.publish_view();
            r
        })
    }

    fn control(
        &mut self,
        input: ControlInput,
        secrets: Arc<Mutex<Redactor>>,
    ) -> BoxFut<'_, Result<(), EngineError>> {
        Box::pin(async move {
            let r = self.control_input(input, secrets).await;
            self.publish_view();
            r
        })
    }

    fn carry_out(&mut self) -> BoxFut<'_, Result<CarriedState, EngineError>> {
        Box::pin(self.carry())
    }

    fn carry_in(&mut self, cookies: Vec<Value>) -> BoxFut<'_, Result<(), EngineError>> {
        Box::pin(async move {
            self.hooks
                .conn
                .call_with_timeout(
                    "Storage.setCookies",
                    json!({ "cookies": cookies, "browserContextId": self.context }),
                    None,
                    CALL_TIMEOUT,
                )
                .await
                .map(drop)
                .map_err(|e| cdp_err(&e))
        })
    }

    fn fill_check(&mut self, check: FillCheck) -> BoxFut<'_, Result<FillTarget, FillRefusal>> {
        Box::pin(self.check_fill(check))
    }

    fn fill_type(
        &mut self,
        target: FillTarget,
        value: Zeroizing<String>,
    ) -> BoxFut<'_, Result<(), FillRefusal>> {
        Box::pin(self.type_fill(target, value))
    }

    fn attach_view(
        &mut self,
        sink: Arc<dyn ViewSink>,
        secrets: Arc<Mutex<Redactor>>,
    ) -> Option<Arc<dyn PageView>> {
        let core = Arc::new_cyclic(|me| ViewCore {
            conn: self.hooks.conn.clone(),
            sink,
            secrets,
            st: Mutex::new(ViewSt::default()),
            slot: Mutex::new(None),
            wake: Notify::new(),
            op: tokio::sync::Mutex::new(()),
            me: me.clone(),
        });
        for &n in &self.filled {
            core.add_filled(n);
        }
        lock(&self.hooks.views).insert(self.context.clone(), Arc::downgrade(&core));
        self.view = Some(core.clone());
        self.publish_view();
        Some(core)
    }

    fn close(self: Box<Self>) -> BoxFut<'static, ()> {
        Box::pin(async move {
            let gone = lock(&self.hooks.views).remove(&self.context);
            if let Some(v) = gone.and_then(|v| v.upgrade()) {
                v.close();
            }
            let _ = self.hooks.conn.dispose_browser_context(&self.context).await;
            lock(&self.hooks.contexts).remove(&self.context);
            lock(&self.hooks.sessions).retain(|_, i| i.context != self.context);
        })
    }
}

// ---------------------------------------------------------------------- the live view (step 6)

/// The screencast's start settings; lowered while frames come out too large.
const VIEW_QUALITY: [u8; 3] = [50, 35, 20];
const VIEW_WIDTH: [u32; 3] = [800, 640, 480];
/// Of every this many compositor frames one is sent (the newest is kept anyway).
const VIEW_NTH_FRAME: u32 = 3;
/// One live-view CDP call at most.
const VIEW_CALL: Duration = Duration::from_secs(5);
/// The live view's isolated world (the page's script never runs there).
const VIEW_WORLD: &str = "agettalk-view";
/// Text read for the value scan at most (per frame).
const VIEW_SCAN_BYTES: usize = 512 * 1024;

/// In the isolated world: the view's scroll position, every visible password input **with a
/// value**, and (when `scan`) the visible text nodes and field values with their boxes (CSS
/// pixels of the view), for the value scan of the filled secrets. Never cut short silently:
/// a text that does not fit the budget whole, more than 4000 texts or 64 password inputs set
/// `over` (the frame is dropped then).
fn view_scan_js(scan: bool) -> String {
    format!(
        "((scan) => {{ const out = {{sx: scrollX, sy: scrollY, pw: [], tx: []}}; let budget = {VIEW_SCAN_BYTES}; \
         const vis = (r) => r.width > 0 && r.height > 0 && r.bottom > 0 && r.right > 0 && r.top < innerHeight && r.left < innerWidth; \
         const box = (r) => [r.left, r.top, r.width, r.height]; \
         const text = (s, r) => {{ s = String(s); if (s.length > budget || out.tx.length >= 4000) {{ out.over = true; return; }} budget -= s.length; out.tx.push([s].concat(box(r))); }}; \
         const walk = (root) => {{ \
           for (const el of root.querySelectorAll('input, textarea')) {{ const r = el.getBoundingClientRect(); if (!vis(r)) continue; \
             const t = el.tagName === 'INPUT' ? (el.type || '').toLowerCase() : 'textarea'; \
             if (t === 'password') {{ if (el.value) {{ if (out.pw.length < 64) out.pw.push(box(r)); else out.over = true; }} }} \
             else if (scan && el.value) text(el.value, r); }} \
           for (const h of root.querySelectorAll('*')) if (h.shadowRoot) walk(h.shadowRoot); }}; \
         walk(document); \
         if (scan) {{ const w = document.createTreeWalker(document.body || document.documentElement, NodeFilter.SHOW_TEXT); let n; \
           while ((n = w.nextNode())) {{ const s = n.nodeValue; if (!s || s.trim().length < 2) continue; \
             const rg = document.createRange(); rg.selectNodeContents(n); const r = rg.getBoundingClientRect(); if (vis(r)) text(s, r); \
             if (out.over) break; }} }} \
         return out; }})({scan})"
    )
}

/// A screencast frame older than this (or a change of the page this close to it) is not sent
/// as the browser encoded it: it is captured again and checked (see `ViewCore::process`).
const VIEW_FRESH: Duration = Duration::from_millis(300);

/// The scroll offset (CSS pixels) a screencast frame was captured at.
fn frame_scroll(p: &Value) -> Option<(i64, i64)> {
    let n = |k: &str| {
        p.pointer(&format!("/metadata/{k}"))
            .and_then(Value::as_f64)
            .filter(|v| v.is_finite())
            .map(|v| v.round() as i64)
    };
    Some((n("scrollOffsetX")?, n("scrollOffsetY")?))
}

/// `url` without its `#fragment`.
fn without_fragment(url: &str) -> &str {
    url.split_once('#').map_or(url, |(u, _)| u)
}

/// The border box of a filled field (CSS pixels of the view). `Ok(None)`: it is gone from the
/// document or not rendered (nothing of it shows); `Err`: not known.
async fn filled_box(
    conn: &Connection,
    sid: &str,
    node: u64,
    timeout: Duration,
) -> Result<Option<MaskRect>, ()> {
    let v = match conn
        .call_with_timeout(
            "DOM.getBoxModel",
            json!({ "backendNodeId": node }),
            Some(sid),
            timeout,
        )
        .await
    {
        Ok(v) => v,
        Err(CdpError::Protocol { message, .. })
            if message.starts_with("No node with given id")
                || message.starts_with("Could not compute box model") =>
        {
            return Ok(None);
        }
        Err(_) => return Err(()),
    };
    let q: Vec<f64> = v
        .pointer("/model/border")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_f64).collect())
        .unwrap_or_default();
    if q.len() != 8 {
        return Err(());
    }
    let xs = [q[0], q[2], q[4], q[6]];
    let ys = [q[1], q[3], q[5], q[7]];
    let x0 = xs.iter().copied().fold(f64::MAX, f64::min);
    let x1 = xs.iter().copied().fold(f64::MIN, f64::max);
    let y0 = ys.iter().copied().fold(f64::MAX, f64::min);
    let y1 = ys.iter().copied().fold(f64::MIN, f64::max);
    Ok(Some(MaskRect {
        x: x0,
        y: y0,
        w: x1 - x0,
        h: y1 - y0,
    }))
}

fn rect_of(v: &Value, skip: usize) -> Option<MaskRect> {
    let a = v.as_array()?;
    let n: Vec<f64> = a.iter().skip(skip).filter_map(Value::as_f64).collect();
    (n.len() == 4).then(|| MaskRect {
        x: n[0],
        y: n[1],
        w: n[2],
        h: n[3],
    })
}

/// What the view's scan found.
struct ViewScan {
    rects: Vec<MaskRect>,
    scroll: (i64, i64),
}

#[derive(Default)]
struct ViewSt {
    want: bool,
    closed: bool,
    worker: bool,
    target: Option<String>,
    session: Option<String>,
    /// The session the screencast runs on.
    running: Option<String>,
    /// Indexes into [`VIEW_QUALITY`], then [`VIEW_WIDTH`].
    step: usize,
    filled: Vec<u64>,
    world: Option<(String, i64)>,
    page: PageState,
    /// The last navigation, load, tab switch, agent action or fill: a screencast frame from
    /// around then is not sent as the browser encoded it.
    last_change: Option<Instant>,
}

impl ViewSt {
    fn settings(&self) -> (u8, u32) {
        let q = VIEW_QUALITY[self.step.min(VIEW_QUALITY.len() - 1)];
        let w = VIEW_WIDTH[self.step.saturating_sub(VIEW_QUALITY.len() - 1).min(VIEW_WIDTH.len() - 1)];
        (q, w)
    }
}

/// One page's live view: the screencast of its current tab, the masking of each frame, the
/// tab's state. See `super::live` for what the phone gets.
struct ViewCore {
    conn: Connection,
    sink: Arc<dyn ViewSink>,
    secrets: Arc<Mutex<Redactor>>,
    st: Mutex<ViewSt>,
    /// The newest frame not processed yet: (session, `Page.screencastFrame` params, when it
    /// came).
    slot: Mutex<Option<(String, Value, Instant)>>,
    wake: Notify,
    /// Starts and stops one at a time.
    op: tokio::sync::Mutex<()>,
    me: std::sync::Weak<ViewCore>,
}

impl PageView for ViewCore {
    fn set_streaming(&self, on: bool) {
        let spawn_worker = {
            let mut s = lock(&self.st);
            if s.closed {
                return;
            }
            if on && !s.want {
                s.step = 0;
            }
            s.want = on;
            let w = on && !s.worker;
            if w {
                s.worker = true;
            }
            w
        };
        if !on {
            lock(&self.slot).take();
        }
        let Some(me) = self.me.upgrade() else {
            return;
        };
        if spawn_worker {
            let m = me.clone();
            tokio::spawn(async move { m.worker().await });
        }
        tokio::spawn(async move { me.reconcile().await });
        self.wake.notify_waiters();
    }
}

impl ViewCore {
    fn watched(&self) -> bool {
        let s = lock(&self.st);
        s.want && !s.closed
    }

    fn close(&self) {
        {
            let mut s = lock(&self.st);
            s.closed = true;
            s.want = false;
        }
        lock(&self.slot).take();
        self.wake.notify_waiters();
    }

    fn add_filled(&self, node: u64) {
        let mut s = lock(&self.st);
        s.last_change = Some(Instant::now());
        if !s.filled.contains(&node) {
            s.filled.push(node);
        }
    }

    /// The run has a secret to look for, or a field the Bridge filled.
    fn has_secrets(&self) -> bool {
        !lock(&self.secrets).is_empty() || !lock(&self.st).filled.is_empty()
    }

    /// Something changed what the page shows (see [`ViewSt::last_change`]).
    fn changed(&self) {
        lock(&self.st).last_change = Some(Instant::now());
    }

    /// The page's current tab (`session` its page session) and its tab count.
    fn set_current(&self, target: Option<String>, session: Option<String>, tabs: u32) {
        let (moved, changed) = {
            let mut s = lock(&self.st);
            let moved = s.session != session;
            let changed = moved || s.page.tabs != tabs;
            if moved {
                s.target = target;
                s.session = session;
                s.world = None;
                s.page = PageState::default();
                s.last_change = Some(Instant::now());
            }
            s.page.tabs = tabs;
            (moved, changed)
        };
        if moved {
            lock(&self.slot).take();
            if let Some(me) = self.me.upgrade() {
                let m = me.clone();
                tokio::spawn(async move { m.reconcile().await });
                tokio::spawn(async move { me.refresh_info().await });
            }
        }
        if changed {
            self.emit_state();
        }
    }

    fn emit_state(&self) {
        let mut p = lock(&self.st).page.clone();
        p.title = lock(&self.secrets).redact(&p.title);
        self.sink.page_state(p);
    }

    /// A page event of session `sid` (only the current tab's main frame counts).
    fn on_page_event(&self, sid: &str, method: &str, p: &Value) {
        let refresh = {
            let mut s = lock(&self.st);
            if s.session.as_deref() != Some(sid) {
                return;
            }
            s.last_change = Some(Instant::now());
            let main = |id: Option<&str>| id.is_some() && id == s.target.as_deref();
            match method {
                "Page.frameStartedLoading" if main(p.get("frameId").and_then(Value::as_str)) => {
                    s.page.loading = true;
                    false
                }
                "Page.frameStoppedLoading" if main(p.get("frameId").and_then(Value::as_str)) => {
                    s.page.loading = false;
                    true
                }
                "Page.frameNavigated" if p.pointer("/frame/parentId").is_none() => {
                    if let Some(u) = p.pointer("/frame/url").and_then(Value::as_str) {
                        s.page.url = u.to_owned();
                    }
                    s.world = None;
                    true
                }
                "Page.navigatedWithinDocument"
                    if main(p.get("frameId").and_then(Value::as_str)) =>
                {
                    if let Some(u) = p.get("url").and_then(Value::as_str) {
                        s.page.url = u.to_owned();
                    }
                    true
                }
                _ => return,
            }
        };
        self.emit_state();
        if refresh && let Some(me) = self.me.upgrade() {
            tokio::spawn(async move { me.refresh_info().await });
        }
    }

    /// The current tab's URL and title from the browser (no page script involved).
    async fn refresh_info(&self) {
        let target = lock(&self.st).target.clone();
        let Some(t) = target else {
            return;
        };
        let Ok(v) = self
            .conn
            .call_with_timeout("Target.getTargetInfo", json!({ "targetId": t }), None, VIEW_CALL)
            .await
        else {
            return;
        };
        {
            let mut s = lock(&self.st);
            if s.target.as_deref() != Some(t.as_str()) {
                return;
            }
            let g = |k: &str| {
                v.pointer(&format!("/targetInfo/{k}"))
                    .and_then(Value::as_str)
                    .map(|x| truncate(x.to_owned(), 2048).0)
            };
            if let Some(u) = g("url") {
                s.page.url = u;
            }
            if let Some(t) = g("title") {
                s.page.title = t;
            }
        }
        self.emit_state();
    }

    /// The screencast runs on the current tab exactly while it is wanted.
    async fn reconcile(&self) {
        let _one = self.op.lock().await;
        let (desired, running, (q, w)) = {
            let s = lock(&self.st);
            let d = if s.want && !s.closed {
                s.session.clone()
            } else {
                None
            };
            (d, s.running.clone(), s.settings())
        };
        if desired == running {
            return;
        }
        if let Some(r) = running {
            let _ = self
                .conn
                .call_with_timeout("Page.stopScreencast", json!({}), Some(&r), VIEW_CALL)
                .await;
            lock(&self.st).running = None;
        }
        if let Some(d) = desired {
            let started = self
                .conn
                .call_with_timeout(
                    "Page.startScreencast",
                    json!({
                        "format": "jpeg",
                        "quality": q,
                        "maxWidth": w,
                        "maxHeight": w * VIEWPORT.1 / VIEWPORT.0,
                        "everyNthFrame": VIEW_NTH_FRAME,
                    }),
                    Some(&d),
                    VIEW_CALL,
                )
                .await;
            if started.is_ok() {
                lock(&self.st).running = Some(d);
            } else {
                tracing::debug!("the live view's screencast did not start");
            }
        }
    }

    /// Frames came out too large: lower the quality, then the size, and start again.
    async fn step_down(&self) {
        {
            let mut s = lock(&self.st);
            if s.step + 1 >= VIEW_QUALITY.len() + VIEW_WIDTH.len() - 1 {
                return;
            }
            s.step += 1;
        }
        {
            let _one = self.op.lock().await;
            let running = lock(&self.st).running.take();
            if let Some(r) = running {
                let _ = self
                    .conn
                    .call_with_timeout("Page.stopScreencast", json!({}), Some(&r), VIEW_CALL)
                    .await;
            }
        }
        self.reconcile().await;
    }

    /// The newest frame replaces any waiting one.
    fn offer(&self, sid: String, params: Value) {
        if lock(&self.st).running.as_deref() != Some(sid.as_str()) {
            return;
        }
        *lock(&self.slot) = Some((sid, params, Instant::now()));
        self.wake.notify_waiters();
    }

    async fn worker(self: Arc<Self>) {
        loop {
            let notified = self.wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut s = lock(&self.st);
                if s.closed || !s.want {
                    s.worker = false;
                    return;
                }
            }
            let item = lock(&self.slot).take();
            match item {
                Some((sid, p, came)) => self.process(&sid, &p, came).await,
                None => notified.await,
            }
        }
    }

    async fn call(&self, sid: &str, method: &str, params: Value) -> Result<Value, ()> {
        self.conn
            .call_with_timeout(method, params, Some(sid), VIEW_CALL)
            .await
            .map_err(drop)
    }

    /// The isolated world of `sid`'s main frame (made once per document).
    async fn view_world(&self, sid: &str) -> Result<i64, ()> {
        if let Some((s, w)) = lock(&self.st).world.clone()
            && s == sid
        {
            return Ok(w);
        }
        let tree = self.call(sid, "Page.getFrameTree", json!({})).await?;
        let frame = tree
            .pointer("/frameTree/frame/id")
            .and_then(Value::as_str)
            .ok_or(())?
            .to_owned();
        let v = self
            .call(
                sid,
                "Page.createIsolatedWorld",
                json!({ "frameId": frame, "worldName": VIEW_WORLD, "grantUniveralAccess": false }),
            )
            .await?;
        let w = v.get("executionContextId").and_then(Value::as_i64).ok_or(())?;
        lock(&self.st).world = Some((sid.to_owned(), w));
        Ok(w)
    }

    /// The boxes to paint over in a frame of `sid` now: password inputs with a value, the
    /// filled fields, and (`scan`) text holding a filled value. `Err`: not known (the frame is
    /// dropped).
    async fn scan(&self, sid: &str, scan: bool) -> Result<ViewScan, ()> {
        let expr = view_scan_js(scan);
        let mut v = Err(());
        for _ in 0..2 {
            let w = self.view_world(sid).await?;
            let r = self
                .call(
                    sid,
                    "Runtime.evaluate",
                    json!({ "expression": expr, "contextId": w, "returnByValue": true }),
                )
                .await;
            match r {
                Ok(r) if r.get("exceptionDetails").is_none() => {
                    v = Ok(r);
                    break;
                }
                // The document changed under the world: a new one.
                _ => lock(&self.st).world = None,
            }
        }
        let v = v?;
        let out = v.pointer("/result/value").ok_or(())?;
        // More than it could look at: not known (the frame is dropped).
        if out.get("over") == Some(&Value::Bool(true)) {
            return Err(());
        }
        let num = |k: &str| out.get(k).and_then(Value::as_f64).unwrap_or(0.0).round() as i64;
        let scroll = (num("sx"), num("sy"));
        let mut rects: Vec<MaskRect> = out
            .get("pw")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|r| rect_of(r, 0))
            .collect();
        if scan {
            let secrets = lock(&self.secrets);
            for t in out.get("tx").and_then(Value::as_array).into_iter().flatten() {
                let Some(s) = t.get(0).and_then(Value::as_str) else {
                    continue;
                };
                if secrets.redact(s) != s
                    && let Some(r) = rect_of(t, 1)
                {
                    rects.push(r);
                }
            }
        }
        let filled = lock(&self.st).filled.clone();
        for n in filled {
            // A box that can not be told drops the frame (never sent unmasked).
            if let Some(r) = filled_box(&self.conn, sid, n, VIEW_CALL).await? {
                rects.push(r);
            }
        }
        Ok(ViewScan { rects, scroll })
    }

    /// One screencast frame: sent as it is only when nothing needs a mask **and** the scan
    /// surely describes the frame (it came less than [`VIEW_FRESH`] ago, nothing changed the
    /// page from [`VIEW_FRESH`] before it came until after the scan, and the scroll it was
    /// captured at is the scan's); otherwise the view is captured as PNG between two scans,
    /// painted over (both scans' boxes), scaled and encoded as JPEG in the Bridge. A frame that
    /// cannot be checked or masked is dropped.
    async fn process(&self, sid: &str, p: &Value, came: Instant) {
        if lock(&self.st).running.as_deref() != Some(sid) {
            return;
        }
        let secrets = self.has_secrets();
        let Ok(first) = self.scan(sid, secrets).await else {
            return;
        };
        let fresh = came.elapsed() <= VIEW_FRESH
            && self.has_secrets() == secrets
            && lock(&self.st)
                .last_change
                .is_none_or(|t| t + VIEW_FRESH < came)
            && frame_scroll(p).is_some_and(|(x, y)| {
                (x - first.scroll.0).abs() <= 1 && (y - first.scroll.1).abs() <= 1
            });
        if !secrets && first.rects.is_empty() && fresh {
            let Some(jpeg) = p
                .get("data")
                .and_then(Value::as_str)
                .and_then(|d| base64::engine::general_purpose::STANDARD.decode(d).ok())
            else {
                return;
            };
            if jpeg.len() > super::live::MAX_JPEG_BYTES {
                self.step_down().await;
                return;
            }
            let Some((w, h)) = bridge_browser::jpeg::dimensions(&jpeg) else {
                return;
            };
            let css = |k: &str, d: u32| {
                p.pointer(&format!("/metadata/{k}"))
                    .and_then(Value::as_f64)
                    .filter(|v| v.is_finite() && *v >= 1.0)
                    .map_or(d, |v| v.round() as u32)
            };
            self.sink.frame(ViewFrame {
                jpeg,
                w,
                h,
                masked: false,
                css_w: css("deviceWidth", VIEWPORT.0),
                css_h: css("deviceHeight", VIEWPORT.1),
            });
            return;
        }
        let Ok(shot) = self
            .call(sid, "Page.captureScreenshot", json!({ "format": "png" }))
            .await
        else {
            return;
        };
        let Some(png) = shot
            .get("data")
            .and_then(Value::as_str)
            .and_then(|d| base64::engine::general_purpose::STANDARD.decode(d).ok())
        else {
            return;
        };
        // A fill began while this frame was looked at: the first scan did not look for its
        // value (the next frame will).
        if self.has_secrets() != secrets {
            return;
        }
        let Ok(second) = self.scan(sid, secrets).await else {
            return;
        };
        if first.scroll != second.scroll {
            // It moved while captured: the boxes may not cover it.
            return;
        }
        let mut rects = first.rects;
        rects.extend(second.rects);
        let (q, w) = lock(&self.st).settings();
        let masked = !rects.is_empty();
        let out = tokio::task::spawn_blocking(move || {
            bridge_browser::mask::masked_jpeg(&png, &rects, w, q, super::live::MAX_JPEG_BYTES)
        })
        .await;
        if let Ok(Ok(Some((jpeg, fw, fh)))) = out {
            self.sink.frame(ViewFrame {
                jpeg,
                w: fw,
                h: fh,
                masked,
                css_w: VIEWPORT.0,
                css_h: VIEWPORT.1,
            });
        }
    }
}

#[cfg(test)]
mod carry_tests {
    use super::*;

    #[test]
    fn a_cookie_record_becomes_a_set_cookie_parameter() {
        let c = json!({
            "name": "sid", "value": "v", "domain": ".bank.example", "path": "/",
            "expires": 1_900_000_000.5, "size": 4, "httpOnly": true, "secure": true,
            "session": false, "sameSite": "Lax", "priority": "Medium",
            "sourceScheme": "Secure", "sourcePort": 443,
        });
        let p = cookie_param(&c).unwrap();
        assert_eq!(p["expires"], 1_900_000_000.5);
        assert_eq!(p["httpOnly"], true);
        assert!(p.get("size").is_none() && p.get("session").is_none());
        // A session cookie stays one.
        let mut s = c.clone();
        s["session"] = json!(true);
        s["expires"] = json!(-1);
        assert!(cookie_param(&s).unwrap().get("expires").is_none());
        // A record without a name, value or domain is dropped.
        assert!(cookie_param(&json!({ "name": "a", "value": "b" })).is_none());
        // Never in a log: the carried state shows a count only.
        let st = CarriedState {
            cookies: vec![p],
            url: Some("https://bank.example/".into()),
        };
        let d = format!("{st:?}");
        assert!(!d.contains("sid") && !d.contains("bank.example"), "{d}");
    }
}
