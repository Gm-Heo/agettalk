//! The real [`Engine`]: the system Edge, headless, over a CDP pipe (`bridge_browser`).
//!
//! **Every target is policed before it runs.** Browser-level `Target.setAutoAttach` with
//! `waitForDebuggerOnStart` pauses every new page (ours, popups) at its start; each attached
//! page, frame and worker session gets `Fetch.enable` on **all** resource types and its own
//! auto-attach, and only then `Runtime.runIfWaitingForDebugger`. A target whose interception
//! cannot be set up, or that is not in one of our contexts, is closed or left paused (fail
//! closed). Each `Fetch.requestPaused` is decided by `bridge_browser::policy::decide_request`
//! with the context's rules (scheme and host rules; after a fill, the filled site only).
//!
//! Also per context: downloads denied (`Browser.setDownloadBehavior`), no permission is ever
//! granted (headless has no prompt; nothing calls `Browser.grantPermissions`), JavaScript
//! dialogs dismissed, the user agent without the headless markers, a 1280x720 viewport.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bridge_browser::cdp::{CdpError, Connection, Events, Session};
use bridge_browser::launch::{self, LaunchOptions, RunningBrowser, UaOverride};
use bridge_browser::policy::{self, Decision, Refusal, RequestInfo};
use serde_json::{Value, json};
use tokio::sync::Notify;

use super::engine::{BoxFut, Browser, ContextRules, Engine, EngineError, OpResult, Page, TabInfo};
use crate::mcp::browser_tools::{
    BrowserCall, ClickTarget, HistoryAction, KeyChord, MAX_TABS, SnapshotMode, TabsAction,
};

/// Page data returned at most (snapshot, text, script result).
const MAX_PAGE_TEXT: usize = 48 * 1024;
/// a11y lines at most.
const MAX_AX_LINES: usize = 1500;
/// How long a navigation is waited for.
const LOAD_WAIT: Duration = Duration::from_millis(6000);
/// How long a new tab's set-up is waited for.
const ATTACH_WAIT: Duration = Duration::from_secs(3);
/// One CDP call of a tool at most.
const CALL_TIMEOUT: Duration = Duration::from_secs(7);
const VIEWPORT: (u32, u32) = (1280, 720);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn cdp_err(e: &CdpError) -> EngineError {
    match e {
        CdpError::Closed => EngineError::Gone,
        CdpError::Timeout => EngineError::Failed("the browser did not answer in time"),
        _ => EngineError::Failed("the browser refused the action"),
    }
}

/// The system Edge (`launch::find_system_edge`).
#[derive(Debug, Default)]
pub struct CdpEngine;

impl Engine for CdpEngine {
    fn launch(&self, profile_dir: PathBuf) -> BoxFut<'_, Result<Arc<dyn Browser>, EngineError>> {
        Box::pin(async move {
            let edge = tokio::task::spawn_blocking(launch::find_system_edge)
                .await
                .map_err(|_| EngineError::Unavailable("the browser check failed".into()))?
                .map_err(|e| EngineError::Unavailable(e.to_string()))?;
            let opts = LaunchOptions::new(profile_dir);
            // CreateProcessW and the handle list: briefly blocking.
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
            });
            tokio::spawn(event_loop(events, hooks.clone()));
            let setup = async {
                conn.call(
                    "Target.setAutoAttach",
                    json!({ "autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true }),
                    None,
                )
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
            });
            Ok(b)
        })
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
}

impl Hooks {
    /// The ready page session of `target`.
    fn page_session(&self, target: &str) -> Option<String> {
        lock(&self.sessions)
            .iter()
            .find(|(_, i)| i.target == target && i.kind == "page" && i.ready)
            .map(|(s, _)| s.clone())
    }
}

async fn event_loop(mut events: Events, hooks: Arc<Hooks>) {
    while let Some(ev) = events.recv().await {
        match ev.method.as_str() {
            "Fetch.requestPaused" => {
                let Some(sid) = ev.session_id.clone() else {
                    continue;
                };
                let hooks = hooks.clone();
                tokio::spawn(async move { on_request(&hooks, &sid, &ev.params).await });
            }
            "Target.attachedToTarget" => {
                let hooks = hooks.clone();
                tokio::spawn(async move { on_attached(&hooks, ev.session_id, &ev.params).await });
            }
            "Target.detachedFromTarget" => {
                if let Some(s) = ev.params.get("sessionId").and_then(Value::as_str) {
                    lock(&hooks.sessions).remove(s);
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
            let guard = lock(&r.guard).clone();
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
    lock(&hooks.sessions).insert(
        sid.clone(),
        SessionInfo {
            context,
            target: target.clone(),
            kind: kind.clone(),
            ready: false,
        },
    );
    let conn = &hooks.conn;
    let s = Some(sid.as_str());
    let set_up = async {
        conn.call(
            "Fetch.enable",
            json!({ "patterns": [{ "urlPattern": "*", "requestStage": "Request" }] }),
            s,
        )
        .await?;
        if matches!(kind.as_str(), "page" | "iframe") {
            conn.call(
                "Target.setAutoAttach",
                json!({ "autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true }),
                s,
            )
            .await?;
        }
        if kind == "page" {
            conn.call("Page.enable", json!({}), s).await?;
            if let Some(ua) = &hooks.ua {
                conn.call("Emulation.setUserAgentOverride", ua.to_params(), s)
                    .await?;
            }
            conn.call(
                "Emulation.setDeviceMetricsOverride",
                json!({ "width": VIEWPORT.0, "height": VIEWPORT.1, "deviceScaleFactor": 1, "mobile": false }),
                s,
            )
            .await?;
        }
        Ok::<(), CdpError>(())
    };
    match set_up.await {
        Ok(()) => {
            if let Some(i) = lock(&hooks.sessions).get_mut(&sid) {
                i.ready = true;
            }
            let _ = conn
                .call("Runtime.runIfWaitingForDebugger", json!({}), s)
                .await;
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

struct CdpBrowser {
    running: Mutex<Option<RunningBrowser>>,
    hooks: Arc<Hooks>,
}

impl Browser for CdpBrowser {
    fn new_page(&self, rules: ContextRules) -> BoxFut<'_, Result<Box<dyn Page>, EngineError>> {
        Box::pin(async move {
            let conn = self.hooks.conn.clone();
            let ctx = conn
                .create_browser_context()
                .await
                .map_err(|e| cdp_err(&e))?;
            lock(&self.hooks.contexts).insert(ctx.clone(), rules);
            let page = CdpPage {
                hooks: self.hooks.clone(),
                context: ctx.clone(),
                tabs: Vec::new(),
                current: 0,
            };
            let set_up = async {
                conn.call(
                    "Browser.setDownloadBehavior",
                    json!({ "behavior": "deny", "browserContextId": ctx }),
                    None,
                )
                .await
                .map_err(|e| cdp_err(&e))?;
                Ok::<(), EngineError>(())
            };
            let mut page = page;
            let r = async {
                set_up.await?;
                page.open_tab().await
            }
            .await;
            match r {
                Ok(()) => Ok(Box::new(page) as Box<dyn Page>),
                Err(e) => {
                    Box::new(page).close().await;
                    Err(e)
                }
            }
        })
    }

    fn has_exited(&self) -> bool {
        lock(&self.running)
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

struct CdpPage {
    hooks: Arc<Hooks>,
    context: String,
    /// Our view of the tabs (target ids, creation order); popups join when listed.
    tabs: Vec<String>,
    current: usize,
}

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
        let mut depth: HashMap<String, usize> = HashMap::new();
        let mut out = String::new();
        let mut lines = 0;
        for n in &nodes {
            let id = n
                .get("nodeId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let d = n
                .get("parentId")
                .and_then(Value::as_str)
                .and_then(|p| depth.get(p))
                .map_or(0, |d| d + 1);
            let ignored = n.get("ignored").and_then(Value::as_bool).unwrap_or(false);
            let role = n
                .pointer("/role/value")
                .and_then(Value::as_str)
                .unwrap_or("");
            let show = !ignored
                && !matches!(
                    role,
                    "" | "none" | "generic" | "InlineTextBox" | "LineBreak"
                );
            // Hidden levels do not indent.
            depth.insert(id, if show { d } else { d.saturating_sub(1) });
            if !show {
                continue;
            }
            let name = n
                .pointer("/name/value")
                .and_then(Value::as_str)
                .unwrap_or("");
            let value = n.pointer("/value/value").map(|v| match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            });
            if role == "StaticText" && name.trim().is_empty() {
                continue;
            }
            let mut line = "  ".repeat(d.min(20));
            if let Some(b) = n.get("backendDOMNodeId").and_then(Value::as_u64) {
                if role != "StaticText" {
                    line.push_str(&format!("[n{b}] "));
                }
            }
            line.push_str(role);
            if !name.is_empty() {
                line.push(' ');
                line.push_str(&js_str(&truncate(name.to_owned(), 300).0));
            }
            if let Some(v) = value.filter(|v| !v.is_empty()) {
                line.push_str(" value=");
                line.push_str(&js_str(&truncate(v, 300).0));
            }
            line.push('\n');
            if out.len() + line.len() > MAX_PAGE_TEXT || lines >= MAX_AX_LINES {
                out.push_str("[…cut]\n");
                break;
            }
            out.push_str(&line);
            lines += 1;
        }
        Ok(out)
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
        match call {
            BrowserCall::Navigate { url } => {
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
            BrowserCall::Screenshot => {
                let s = self.session()?;
                s.screenshot(Some(70))
                    .await
                    .map(OpResult::Image)
                    .map_err(|e| cdp_err(&e))
            }
            BrowserCall::Click(t) => {
                let (x, y) = match t {
                    ClickTarget::Node(n) => self.node_center(n).await?,
                    ClickTarget::Point { x, y } => (x, y),
                };
                self.session()?.click(x, y).await.map_err(|e| cdp_err(&e))?;
                Ok(OpResult::Done)
            }
            BrowserCall::Focus(n) => self.focus(n).await.map(|()| OpResult::Done),
            BrowserCall::Type { text, node } => {
                if let Some(n) = node {
                    self.focus(n).await?;
                }
                self.call("Input.insertText", json!({ "text": text }))
                    .await?;
                Ok(OpResult::Done)
            }
            BrowserCall::PressKey(k) => self.press(&k).await.map(|()| OpResult::Done),
            BrowserCall::Scroll { dx, dy } => {
                self.call(
                    "Input.dispatchMouseEvent",
                    json!({ "type": "mouseWheel", "x": VIEWPORT.0 / 2, "y": VIEWPORT.1 / 2, "deltaX": dx, "deltaY": dy }),
                )
                .await?;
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
            BrowserCall::Close | BrowserCall::ListSites => Err(EngineError::Failed("not here")),
        }
    }
}

impl Page for CdpPage {
    fn run(&mut self, call: BrowserCall) -> BoxFut<'_, Result<OpResult, EngineError>> {
        Box::pin(self.run_call(call))
    }

    fn close(self: Box<Self>) -> BoxFut<'static, ()> {
        Box::pin(async move {
            let _ = self.hooks.conn.dispose_browser_context(&self.context).await;
            lock(&self.hooks.contexts).remove(&self.context);
            lock(&self.hooks.sessions).retain(|_, i| i.context != self.context);
        })
    }
}
