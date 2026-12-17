//! The manager over a fake engine: no browser is started by these tests.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bridge_browser::redact::Redactor;
use serde_json::{Value, json};
use time::OffsetDateTime;

use super::engine::{
    BoxFut, Browser, ContextRules, Engine, EngineError, FillCheck, FillRefusal, FillTarget,
    OpResult, Page, PageState, PageView, ViewSink,
};
use super::manager::{BrowserManager, Driver, Limits};
use crate::mcp::auth::Binding;
use crate::mcp::browser_tools::{self, BrowserTools};
use crate::mcp::tools::{Tool, ToolOutcome};
use crate::rooms::ai::mcp_cred::LaneSessionsEnded;

const SECRET: &str = "hunter2-Secret!";

#[derive(Default)]
struct Counters {
    launches: AtomicUsize,
    pages: AtomicUsize,
    closed_pages: AtomicUsize,
    kills: AtomicUsize,
    shutdowns: AtomicUsize,
    profiles: Mutex<Vec<PathBuf>>,
    /// What the fake page puts in every page text.
    page_text: Mutex<String>,
    /// A page operation sleeps this long.
    slow: Mutex<Duration>,
    /// A start sleeps this long.
    launch_slow: Mutex<Duration>,
    /// Starts fail.
    launch_fails: AtomicBool,
    /// The connection is gone: every browser reads dead.
    gone: AtomicBool,
    /// The fake page's origin for a fill check, and the refusal it gives (none: ok).
    fill_origin: Mutex<String>,
    fill_refusal: Mutex<Option<FillRefusal>>,
    /// What was typed, and whether the context was locked when it was.
    typed: Mutex<Vec<(String, bool)>>,
    /// The rules of the last page made.
    rules: Mutex<Option<ContextRules>>,
    /// Page operations run.
    runs: AtomicUsize,
    /// The live-view sinks the pages were given, oldest first.
    sinks: Mutex<Vec<Arc<dyn ViewSink>>>,
    /// Visible starts, and whether they fail.
    headed_launches: AtomicUsize,
    headed_fails: AtomicBool,
    /// Pages made in the visible browser.
    headed_pages: AtomicUsize,
    /// The cookies handed to new pages (`carry_in`).
    carried_in: Mutex<Vec<Vec<Value>>>,
    /// Reading (`carry_out`) or setting (`carry_in`) the cookies fails.
    carry_out_fails: AtomicBool,
    carry_in_fails: AtomicBool,
    /// Setting the cookies sleeps this long.
    carry_in_slow: Mutex<Duration>,
    /// The visible browser's profile folders.
    headed_profiles: Mutex<Vec<PathBuf>>,
    /// Page operations and owner inputs in the order they ran: `run-start`, `run-end`,
    /// `ctl:<input>`.
    log: Mutex<Vec<String>>,
    /// The focused field is a password field (an owner's text joins the value scan).
    secret_field: AtomicBool,
}

/// The cookie every fake page holds (its "login").
fn fake_cookie() -> Value {
    json!({ "name": "sid", "value": "login-cookie", "domain": "bank.example" })
}

struct FakeEngine(Arc<Counters>);

struct FakeBrowser {
    c: Arc<Counters>,
    dead: AtomicBool,
    headed: bool,
}

struct FakePage(Arc<Counters>);

impl FakeEngine {
    fn start(
        &self,
        profile_dir: PathBuf,
        headed: bool,
    ) -> BoxFut<'_, Result<Arc<dyn Browser>, EngineError>> {
        let c = self.0.clone();
        Box::pin(async move {
            assert!(profile_dir.is_dir(), "the manager made the folder");
            let counter = if headed {
                &c.headed_launches
            } else {
                &c.launches
            };
            counter.fetch_add(1, Ordering::SeqCst);
            let slow = *c.launch_slow.lock().unwrap();
            if !slow.is_zero() {
                tokio::time::sleep(slow).await;
            }
            let fails = if headed {
                &c.headed_fails
            } else {
                &c.launch_fails
            };
            if fails.load(Ordering::SeqCst) {
                return Err(EngineError::Unavailable("no browser".into()));
            }
            let list = if headed {
                &c.headed_profiles
            } else {
                &c.profiles
            };
            list.lock().unwrap().push(profile_dir);
            let b: Arc<dyn Browser> = Arc::new(FakeBrowser {
                c,
                dead: AtomicBool::new(false),
                headed,
            });
            Ok(b)
        })
    }
}

impl Engine for FakeEngine {
    fn launch(&self, profile_dir: PathBuf) -> BoxFut<'_, Result<Arc<dyn Browser>, EngineError>> {
        self.start(profile_dir, false)
    }
    fn launch_headed(
        &self,
        profile_dir: PathBuf,
    ) -> BoxFut<'_, Result<Arc<dyn Browser>, EngineError>> {
        self.start(profile_dir, true)
    }
}

impl Browser for FakeBrowser {
    fn new_page(&self, rules: ContextRules) -> BoxFut<'_, Result<Box<dyn Page>, EngineError>> {
        self.c.pages.fetch_add(1, Ordering::SeqCst);
        if self.headed {
            self.c.headed_pages.fetch_add(1, Ordering::SeqCst);
        }
        *self.c.rules.lock().unwrap() = Some(rules);
        let p: Box<dyn Page> = Box::new(FakePage(self.c.clone()));
        Box::pin(std::future::ready(Ok(p)))
    }
    fn has_exited(&self) -> bool {
        self.dead.load(Ordering::SeqCst) || self.c.gone.swap(false, Ordering::SeqCst)
    }
    fn kill(&self) {
        self.dead.store(true, Ordering::SeqCst);
        self.c.kills.fetch_add(1, Ordering::SeqCst);
    }
    fn shutdown(&self) -> BoxFut<'_, ()> {
        self.dead.store(true, Ordering::SeqCst);
        self.c.shutdowns.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::ready(()))
    }
}

impl Page for FakePage {
    fn run(
        &mut self,
        call: browser_tools::BrowserCall,
    ) -> BoxFut<'_, Result<OpResult, EngineError>> {
        use browser_tools::BrowserCall as C;
        let c = self.0.clone();
        Box::pin(async move {
            c.runs.fetch_add(1, Ordering::SeqCst);
            c.log.lock().unwrap().push("run-start".into());
            let slow = *c.slow.lock().unwrap();
            if !slow.is_zero() {
                tokio::time::sleep(slow).await;
            }
            c.log.lock().unwrap().push("run-end".into());
            let text = c.page_text.lock().unwrap().clone();
            if text == "GONE" {
                // What a closed CDP pipe looks like: the call fails, the browser reads dead.
                c.gone.store(true, Ordering::SeqCst);
                return Err(EngineError::Gone);
            }
            Ok(match call {
                C::Navigate { url } => OpResult::Page { url, title: text },
                C::Snapshot(_) => OpResult::Snapshot {
                    url: "https://example.com/".into(),
                    title: "t".into(),
                    body: text,
                },
                C::Script { .. } => OpResult::Value(json!({ "v": text, "n": [text] })),
                C::Screenshot => OpResult::Image {
                    mime: "image/jpeg",
                    bytes: vec![0xff, 0xd8, 0xff],
                },
                _ => OpResult::Done,
            })
        })
    }
    fn attach_view(
        &mut self,
        sink: Arc<dyn ViewSink>,
        _redactor: Arc<Mutex<Redactor>>,
    ) -> Option<Arc<dyn PageView>> {
        self.0.sinks.lock().unwrap().push(sink);
        None
    }
    fn close(self: Box<Self>) -> BoxFut<'static, ()> {
        self.0.closed_pages.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::ready(()))
    }
    fn carry_out(&mut self) -> BoxFut<'_, Result<super::engine::CarriedState, EngineError>> {
        let url = self.0.fill_origin.lock().unwrap().clone();
        let r = if self.0.carry_out_fails.load(Ordering::SeqCst) {
            Err(EngineError::Failed("no cookies"))
        } else {
            Ok(super::engine::CarriedState {
                cookies: vec![fake_cookie()],
                url: (!url.is_empty()).then_some(url),
            })
        };
        Box::pin(std::future::ready(r))
    }
    fn carry_in(&mut self, cookies: Vec<Value>) -> BoxFut<'_, Result<(), EngineError>> {
        let c = self.0.clone();
        Box::pin(async move {
            let slow = *c.carry_in_slow.lock().unwrap();
            if !slow.is_zero() {
                tokio::time::sleep(slow).await;
            }
            if c.carry_in_fails.load(Ordering::SeqCst) {
                return Err(EngineError::Failed("cookies not set"));
            }
            c.carried_in.lock().unwrap().push(cookies);
            Ok(())
        })
    }
    fn control(
        &mut self,
        input: super::engine::ControlInput,
        secrets: Arc<Mutex<Redactor>>,
    ) -> BoxFut<'_, Result<(), EngineError>> {
        let c = self.0.clone();
        Box::pin(async move {
            if let super::engine::ControlInput::Text(t) = &input
                && c.secret_field.load(Ordering::SeqCst)
            {
                secrets.lock().unwrap().add_secret(t);
            }
            c.log.lock().unwrap().push(format!("ctl:{input:?}"));
            Ok(())
        })
    }
    fn fill_check(&mut self, check: FillCheck) -> BoxFut<'_, Result<FillTarget, FillRefusal>> {
        let origin = self.0.fill_origin.lock().unwrap().clone();
        let refusal = *self.0.fill_refusal.lock().unwrap();
        Box::pin(async move {
            if let Some(r) = refusal {
                return Err(r);
            }
            let o = bridge_browser::origin::Origin::of_page(&origin).map_err(|_| FillRefusal::Origin)?;
            if !check.sites.iter().any(|s| s.matches(&o)) {
                return Err(FillRefusal::Origin);
            }
            Ok(FillTarget {
                origin: o.to_string(),
                node: 7,
                frame_url: origin,
                frame_id: "f".into(),
            })
        })
    }
    fn fill_type(
        &mut self,
        _target: FillTarget,
        value: zeroize::Zeroizing<String>,
    ) -> BoxFut<'_, Result<(), FillRefusal>> {
        let c = self.0.clone();
        Box::pin(async move {
            let locked = c
                .rules
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|r| r.lock.is_filled());
            c.typed.lock().unwrap().push((value.to_string(), locked));
            Ok(())
        })
    }
}

struct Fx {
    m: Arc<BrowserManager>,
    c: Arc<Counters>,
    live: Arc<Mutex<BTreeSet<(String, String)>>>,
    _root: bridge_storage::test_support::TestRoot,
    dir: PathBuf,
}

fn fx_with(limits: Limits) -> Fx {
    let root = crate::rooms::tests::scratch_dir();
    let dir = root.data().join("browser");
    let c = Arc::new(Counters::default());
    let m = BrowserManager::new(Arc::new(FakeEngine(c.clone())), dir.clone(), limits);
    let live: Arc<Mutex<BTreeSet<(String, String)>>> = Arc::default();
    let l = live.clone();
    m.set_live_probe(Arc::new(move |a: &str, b: &str| {
        l.lock().unwrap().contains(&(a.to_owned(), b.to_owned()))
    }));
    live.lock().unwrap().insert(("lane-1".into(), "s1".into()));
    live.lock().unwrap().insert(("lane-2".into(), "s2".into()));
    Fx {
        m,
        c,
        live,
        _root: root,
        dir,
    }
}

fn fx() -> Fx {
    fx_with(Limits {
        // The ticker never runs during a test; `sweep` is called by hand.
        tick: Duration::from_secs(3600),
        ..Limits::default()
    })
}

fn binding(lane: &str, session: &str) -> Arc<Binding> {
    Arc::new(Binding {
        lane_room_id: lane.into(),
        session_id: session.into(),
        generation: 1,
        agent_id: "a".into(),
        project_id: "p".into(),
        allowed_tools: BTreeSet::new(),
        current_task_id: None,
        root_task_id: None,
        depth: 0,
        expires_at: OffsetDateTime::now_utc() + time::Duration::hours(1),
    })
}

async fn call(fx: &Fx, lane: &str, session: &str, tool: Tool, args: Value) -> ToolOutcome {
    let c = browser_tools::parse(tool, args).expect("valid arguments");
    let tools: &dyn BrowserTools = &fx.m;
    tools.call(binding(lane, session), tool, c).await
}

fn code(o: &ToolOutcome) -> Option<&str> {
    o.structured.as_ref()?.get("error")?.as_str()
}

/// Wait for the background page closes.
async fn settle() {
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
}

#[tokio::test]
async fn scheme_and_host_rules_refuse_before_any_start() {
    let fx = fx();
    for (url, want) in [
        ("file:///C:/Windows/win.ini", "browser.scheme_refused"),
        ("javascript:alert(1)", "browser.scheme_refused"),
        ("data:text/html,<b>x</b>", "browser.scheme_refused"),
        ("chrome://settings", "browser.scheme_refused"),
        ("edge://settings", "browser.scheme_refused"),
        ("view-source:https://example.com/", "browser.scheme_refused"),
        ("http://example.com/", "browser.https_required"),
        ("https://127.0.0.1/", "browser.private_host"),
        ("https://192.168.0.1/", "browser.private_host"),
        ("https://[::1]/", "browser.private_host"),
        ("https://localhost/", "browser.private_host"),
        ("https://router.lan/", "browser.private_host"),
        ("https://user:pw@example.com/", "browser.userinfo_refused"),
        ("not a url", "browser.url_invalid"),
    ] {
        let o = call(
            &fx,
            "lane-1",
            "s1",
            Tool::BrowserNavigate,
            json!({ "url": url }),
        )
        .await;
        assert!(o.is_error, "{url}");
        assert_eq!(code(&o), Some(want), "{url}");
    }
    assert_eq!(fx.c.launches.load(Ordering::SeqCst), 0);
    // https starts the browser once, lazily.
    let o = call(
        &fx,
        "lane-1",
        "s1",
        Tool::BrowserNavigate,
        json!({ "url": "https://example.com/" }),
    )
    .await;
    assert!(!o.is_error, "{o:?}");
    let o = call(
        &fx,
        "lane-2",
        "s2",
        Tool::BrowserNavigate,
        json!({ "url": "https://example.org/" }),
    )
    .await;
    assert!(!o.is_error);
    assert_eq!(fx.c.launches.load(Ordering::SeqCst), 1);
    // One context per lane session.
    assert_eq!(fx.c.pages.load(Ordering::SeqCst), 2);
    assert_eq!(fx.m.context_count(), 2);
    // `browser_list_sites` starts nothing and lists nothing yet.
    let o = call(&fx, "lane-1", "s1", Tool::BrowserListSites, json!({})).await;
    assert_eq!(o.structured, Some(json!({ "sites": [] })));
}

#[tokio::test]
async fn clipboard_keys_are_refused() {
    let fx = fx();
    for k in [
        "Ctrl+C",
        "Ctrl+V",
        "Ctrl+X",
        "Meta+V",
        "Shift+Delete",
        "Ctrl+Shift+Delete",
    ] {
        let o = call(
            &fx,
            "lane-1",
            "s1",
            Tool::BrowserPressKey,
            json!({ "key": k }),
        )
        .await;
        assert_eq!(code(&o), Some("browser.clipboard_refused"), "{k}");
    }
    let o = call(
        &fx,
        "lane-1",
        "s1",
        Tool::BrowserPressKey,
        json!({ "key": "Ctrl+A" }),
    )
    .await;
    assert!(!o.is_error);
    let o = call(
        &fx,
        "lane-1",
        "s1",
        Tool::BrowserPressKey,
        json!({ "key": "Delete" }),
    )
    .await;
    assert!(!o.is_error, "plain Delete is no clipboard key");
    // Insert is no key the tool takes; the guard refuses its chords anyway.
    let k = |s: &str| browser_tools::parse_key(s).unwrap();
    let mut ins = k("Delete");
    ins.code = "Insert".into();
    ins.modifiers = 8;
    assert!(super::manager::is_clipboard_chord(&ins));
    ins.modifiers = 2;
    assert!(super::manager::is_clipboard_chord(&ins));
    ins.modifiers = 0;
    assert!(!super::manager::is_clipboard_chord(&ins));
    assert!(!super::manager::is_clipboard_chord(&k("Shift+A")));
}

#[tokio::test]
async fn a_session_without_its_token_gets_nothing() {
    let fx = fx();
    let o = call(&fx, "lane-9", "s9", Tool::BrowserSnapshot, json!({})).await;
    assert_eq!(code(&o), Some("browser.session_ended"));
    assert_eq!(fx.c.launches.load(Ordering::SeqCst), 0);
    assert_eq!(fx.m.context_count(), 0);
}

#[tokio::test]
async fn page_text_is_framed_and_filled_values_are_masked() {
    let fx = fx();
    *fx.c.page_text.lock().unwrap() = format!("your password is {SECRET} ok");
    let o = call(
        &fx,
        "lane-1",
        "s1",
        Tool::BrowserSnapshot,
        json!({ "mode": "text" }),
    )
    .await;
    assert!(!o.is_error);
    // Not filled here: shown as is, between nonce markers.
    assert!(o.text.contains(SECRET));
    assert!(o.text.starts_with("<page-data nonce=\""));
    let nonce = o.text.split('"').nth(1).unwrap().to_owned();
    assert_eq!(nonce.len(), 16);
    assert!(o.text.contains(&format!("</page-data nonce=\"{nonce}\">")));

    fx.m.add_filled_value("lane-1", "s1", SECRET);
    for (tool, args) in [
        (Tool::BrowserSnapshot, json!({})),
        (
            Tool::BrowserScript,
            json!({ "expression": "document.body.innerText" }),
        ),
        (
            Tool::BrowserNavigate,
            json!({ "url": "https://example.com/" }),
        ),
    ] {
        let o = call(&fx, "lane-1", "s1", tool, args).await;
        assert!(!o.is_error, "{}", tool.name());
        assert!(!o.text.contains(SECRET), "{}: {}", tool.name(), o.text);
        assert!(
            !o.text.contains(&SECRET.to_ascii_lowercase()),
            "{}",
            tool.name()
        );
        assert!(o.text.contains("[가림]"), "{}: {}", tool.name(), o.text);
        assert!(
            o.structured
                .as_ref()
                .is_none_or(|s| !s.to_string().contains(SECRET))
        );
    }
    // Another lane's context knows nothing of it (and is not masked).
    let o = call(&fx, "lane-2", "s2", Tool::BrowserSnapshot, json!({})).await;
    assert!(o.text.contains(SECRET));
    // A new nonce every time.
    let a = call(&fx, "lane-2", "s2", Tool::BrowserSnapshot, json!({})).await;
    assert_ne!(a.text.split('"').nth(1), o.text.split('"').nth(1));
}

#[tokio::test]
async fn screenshot_is_an_image_item() {
    let fx = fx();
    let o = call(&fx, "lane-1", "s1", Tool::BrowserScreenshot, json!({})).await;
    let r = o.to_result();
    assert_eq!(r["content"][1]["type"], "image");
    assert_eq!(r["content"][1]["mimeType"], "image/jpeg");
    assert_eq!(r["content"][1]["data"], "/9j/");
}

#[tokio::test]
async fn idle_contexts_close_then_the_browser_exits() {
    let fx = fx();
    call(&fx, "lane-1", "s1", Tool::BrowserSnapshot, json!({})).await;
    let start = Instant::now();
    fx.m.sweep(start + Duration::from_secs(60));
    assert_eq!(fx.m.context_count(), 1, "not idle yet");
    fx.m.sweep(start + Duration::from_secs(10 * 60 + 1));
    assert_eq!(fx.m.context_count(), 0);
    settle().await;
    assert_eq!(fx.c.closed_pages.load(Ordering::SeqCst), 1);
    assert!(fx.m.is_running(), "the browser waits a minute");
    let t = start + Duration::from_secs(10 * 60 + 1);
    fx.m.sweep(t + Duration::from_secs(30));
    assert!(fx.m.is_running());
    fx.m.sweep(t + Duration::from_secs(61));
    settle().await;
    assert!(!fx.m.is_running());
    assert_eq!(fx.c.shutdowns.load(Ordering::SeqCst), 1);
    // The next call starts a fresh one, in a fresh folder; the old folder is gone.
    call(&fx, "lane-1", "s1", Tool::BrowserSnapshot, json!({})).await;
    assert_eq!(fx.c.launches.load(Ordering::SeqCst), 2);
    let p = fx.c.profiles.lock().unwrap().clone();
    assert_ne!(p[0], p[1]);
    assert!(!p[0].exists());
    assert!(p[1].is_dir());
}

#[tokio::test]
async fn a_busy_context_is_not_evicted() {
    let fx = fx();
    call(&fx, "lane-1", "s1", Tool::BrowserSnapshot, json!({})).await;
    *fx.c.slow.lock().unwrap() = Duration::from_millis(300);
    let m = fx.m.clone();
    let running = tokio::spawn(async move {
        let tools: &dyn BrowserTools = &m;
        let c = browser_tools::parse(Tool::BrowserSnapshot, json!({})).unwrap();
        tools
            .call(binding("lane-1", "s1"), Tool::BrowserSnapshot, c)
            .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    fx.m.sweep(Instant::now() + Duration::from_secs(3600));
    assert_eq!(fx.m.context_count(), 1);
    assert!(!running.await.unwrap().is_error);
}

#[tokio::test]
async fn emergency_lock_kills_the_browser_and_wipes_its_profile() {
    let fx = fx();
    call(&fx, "lane-1", "s1", Tool::BrowserSnapshot, json!({})).await;
    call(&fx, "lane-2", "s2", Tool::BrowserSnapshot, json!({})).await;
    let profile = fx.c.profiles.lock().unwrap()[0].clone();
    std::fs::write(profile.join("Cookies"), b"x").unwrap();
    fx.m.ended_all(true);
    assert_eq!(fx.c.kills.load(Ordering::SeqCst), 1);
    assert_eq!(fx.m.context_count(), 0);
    assert!(!fx.m.is_running());
    for _ in 0..50 {
        if !profile.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!profile.exists(), "profile wiped");
    assert!(fx.dir.is_dir(), "only the profile goes");
}

#[tokio::test]
async fn lane_end_closes_only_that_context() {
    let fx = fx();
    call(&fx, "lane-1", "s1", Tool::BrowserSnapshot, json!({})).await;
    call(&fx, "lane-2", "s2", Tool::BrowserSnapshot, json!({})).await;
    fx.live
        .lock()
        .unwrap()
        .remove(&("lane-1".to_owned(), "s1".to_owned()));
    fx.m.ended(&[("lane-1".into(), "s1".into())]);
    settle().await;
    assert_eq!(fx.m.context_count(), 1);
    assert_eq!(fx.c.closed_pages.load(Ordering::SeqCst), 1);
    let o = call(&fx, "lane-1", "s1", Tool::BrowserSnapshot, json!({})).await;
    assert_eq!(code(&o), Some("browser.session_ended"));
    // Not an emergency: the browser stays for the other lane.
    assert!(fx.m.is_running());
    assert_eq!(fx.c.kills.load(Ordering::SeqCst), 0);
    // `browser_close` is the agent's own way out.
    let o = call(&fx, "lane-2", "s2", Tool::BrowserClose, json!({})).await;
    assert!(!o.is_error);
    settle().await;
    assert_eq!(fx.m.context_count(), 0);
    assert_eq!(fx.c.closed_pages.load(Ordering::SeqCst), 2);
    // Every session ended (MCP off): contexts go, the browser exits when idle.
    call(&fx, "lane-2", "s2", Tool::BrowserSnapshot, json!({})).await;
    fx.m.ended_all(false);
    assert_eq!(fx.m.context_count(), 0);
    assert_eq!(fx.c.kills.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn human_driver_blocks_the_agent() {
    let fx = fx();
    call(&fx, "lane-1", "s1", Tool::BrowserSnapshot, json!({})).await;
    assert!(fx.m.set_driver("lane-1", "s1", Driver::Human));
    let o = call(
        &fx,
        "lane-1",
        "s1",
        Tool::BrowserClick,
        json!({ "ref": "n3" }),
    )
    .await;
    assert_eq!(code(&o), Some("browser.human_driving"));
    assert!(fx.m.set_driver("lane-1", "s1", Driver::None));
    let o = call(
        &fx,
        "lane-1",
        "s1",
        Tool::BrowserClick,
        json!({ "ref": "n3" }),
    )
    .await;
    assert!(!o.is_error);
}

#[tokio::test]
async fn a_slow_call_times_out() {
    let fx = fx_with(Limits {
        tool: Duration::from_millis(100),
        tick: Duration::from_secs(3600),
        ..Limits::default()
    });
    *fx.c.slow.lock().unwrap() = Duration::from_secs(2);
    let o = call(&fx, "lane-1", "s1", Tool::BrowserSnapshot, json!({})).await;
    assert_eq!(code(&o), Some("browser.timeout"));
    // The context is usable again.
    *fx.c.slow.lock().unwrap() = Duration::ZERO;
    let o = call(&fx, "lane-1", "s1", Tool::BrowserSnapshot, json!({})).await;
    assert!(!o.is_error);
}

#[tokio::test]
async fn stop_refuses_new_starts() {
    let fx = fx();
    call(&fx, "lane-1", "s1", Tool::BrowserSnapshot, json!({})).await;
    fx.m.stop();
    assert!(!fx.m.is_running());
    let o = call(&fx, "lane-1", "s1", Tool::BrowserSnapshot, json!({})).await;
    assert_eq!(code(&o), Some("browser.unavailable"));
    assert_eq!(fx.c.launches.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn an_emergency_lock_during_a_start_is_not_followed_by_another_start() {
    let fx = fx();
    *fx.c.launch_slow.lock().unwrap() = Duration::from_millis(1000);
    let m = fx.m.clone();
    let t = tokio::spawn(async move {
        let c = browser_tools::parse(
            Tool::BrowserNavigate,
            json!({ "url": "https://example.com/" }),
        )
        .unwrap();
        let tools: &dyn BrowserTools = &m;
        tools
            .call(binding("lane-1", "s1"), Tool::BrowserNavigate, c)
            .await
    });
    // Polled (not a fixed sleep): the start begins once the profile folders are ready.
    for _ in 0..400 {
        if fx.c.launches.load(Ordering::SeqCst) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(fx.c.launches.load(Ordering::SeqCst), 1);
    fx.m.kill_all();
    let o = t.await.unwrap();
    assert_eq!(code(&o), Some("browser.session_ended"), "{o:?}");
    settle().await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        fx.c.launches.load(Ordering::SeqCst),
        1,
        "no start after the lock"
    );
    assert!(!fx.m.is_running());
}

#[tokio::test]
async fn a_failed_start_is_not_retried_at_once() {
    let fx = fx();
    fx.c.launch_fails.store(true, Ordering::SeqCst);
    let nav = json!({ "url": "https://example.com/" });
    let o = call(&fx, "lane-1", "s1", Tool::BrowserNavigate, nav.clone()).await;
    assert_eq!(code(&o), Some("browser.unavailable"));
    let o = call(&fx, "lane-2", "s2", Tool::BrowserNavigate, nav).await;
    assert_eq!(code(&o), Some("browser.unavailable"));
    assert_eq!(fx.c.launches.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_browser_found_dead_after_a_call_is_killed_at_once() {
    let fx = fx();
    let nav = json!({ "url": "https://example.com/" });
    assert!(
        !call(&fx, "lane-1", "s1", Tool::BrowserNavigate, nav.clone())
            .await
            .is_error
    );
    // The page reports the connection gone and the browser looks dead.
    *fx.c.page_text.lock().unwrap() = "GONE".into();
    let o = call(&fx, "lane-1", "s1", Tool::BrowserSnapshot, json!({})).await;
    assert_eq!(code(&o), Some("browser.gone"));
    assert_eq!(fx.c.kills.load(Ordering::SeqCst), 1);
    assert!(!fx.m.is_running());
    *fx.c.page_text.lock().unwrap() = String::new();
    assert!(
        !call(&fx, "lane-1", "s1", Tool::BrowserNavigate, nav)
            .await
            .is_error
    );
    assert_eq!(fx.c.launches.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn profiles_a_crash_left_are_wiped_when_the_manager_is_made() {
    let root = crate::rooms::tests::scratch_dir();
    let dir = root.data().join("browser");
    for d in ["profile-00aa", "profile-headed-00bb", "other"] {
        std::fs::create_dir_all(dir.join(d).join("Default")).unwrap();
    }
    let c = Arc::new(Counters::default());
    let _m = BrowserManager::new(Arc::new(FakeEngine(c.clone())), dir.clone(), Limits::default());
    for _ in 0..400 {
        if !dir.join("profile-00aa").exists() && !dir.join("profile-headed-00bb").exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(!dir.join("profile-00aa").exists());
    assert!(!dir.join("profile-headed-00bb").exists(), "the visible browser's too");
    assert!(dir.join("other").exists(), "nothing else");
    assert_eq!(c.launches.load(Ordering::SeqCst), 0, "no browser was started for it");
}

// ---- Credential fill (step 5) -----------------------------------------------------------------

mod fill {
    use super::*;
    use crate::browser::cred::{
        CredBackend, CredRefusal, FillPlan, FillResult, PagePlan, SiteSummary,
    };
    use crate::mcp::browser_tools::CredField;
    use bridge_browser::origin::{Origin, SitePattern};
    use zeroize::Zeroizing;

    const SITE: &str = "site-00112233445566778899aabbccddeeff";
    const USER: &str = "owner-USERNAME-77";

    #[derive(Default)]
    struct FakeCred {
        refuse: Mutex<Option<CredRefusal>>,
        audits: Mutex<Vec<String>>,
        /// `prepare` calls (where the values are read).
        asked: AtomicUsize,
        /// The origin entries of the sites marked "창을 띄워 열기".
        headed: Mutex<Vec<String>>,
    }

    impl CredBackend for FakeCred {
        fn list(&self, _c: Arc<Binding>) -> BoxFut<'_, Result<Vec<SiteSummary>, CredRefusal>> {
            Box::pin(std::future::ready(Ok(vec![SiteSummary {
                id: SITE.into(),
                label: "Bank".into(),
                origins: vec!["https://bank.example".into()],
            }])))
        }
        fn prepare(
            &self,
            _c: Arc<Binding>,
            site: String,
            field: CredField,
        ) -> BoxFut<'_, Result<FillPlan, CredRefusal>> {
            let refuse = *self.refuse.lock().unwrap();
            self.asked.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                if let Some(r) = refuse {
                    return Err(r);
                }
                if site != SITE {
                    return Err(CredRefusal::UnknownSite);
                }
                let value = match field {
                    CredField::Username => USER,
                    CredField::Password => SECRET,
                };
                Ok(FillPlan {
                    site_id: site,
                    sites: vec![SitePattern::parse("https://bank.example").unwrap()],
                    also_allow: vec![Origin::of_page("https://id.example.net/").unwrap()],
                    http_ok: false,
                    value: Zeroizing::new(value.into()),
                    secrets: vec![Zeroizing::new(USER.into()), Zeroizing::new(SECRET.into())],
                })
            })
        }
        fn page_plan(
            &self,
            _c: Arc<Binding>,
            site: String,
            _field: CredField,
        ) -> BoxFut<'_, Result<PagePlan, CredRefusal>> {
            let refuse = *self.refuse.lock().unwrap();
            Box::pin(async move {
                match refuse {
                    Some(CredRefusal::Unavailable) | None => {}
                    Some(r) => return Err(r),
                }
                if site != SITE {
                    return Err(CredRefusal::UnknownSite);
                }
                Ok(PagePlan {
                    sites: vec![SitePattern::parse("https://bank.example").unwrap()],
                    http_ok: false,
                })
            })
        }
        fn headed_sites(&self) -> BoxFut<'_, Vec<SitePattern>> {
            let list = self
                .headed
                .lock()
                .unwrap()
                .iter()
                .map(|o| SitePattern::parse(o).unwrap())
                .collect();
            Box::pin(std::future::ready(list))
        }
        fn finished(&self, _c: &Binding, r: FillResult<'_>) {
            self.audits.lock().unwrap().push(format!(
                "site={} field={} origin={} ok={}",
                r.site_id,
                r.field.as_str(),
                r.origin.unwrap_or("-"),
                r.refused.unwrap_or("1")
            ));
        }
    }

    fn with_cred(fx: &Fx) -> Arc<FakeCred> {
        let b = Arc::new(FakeCred::default());
        fx.m.set_cred_backend(b.clone());
        b
    }

    fn fill_args(field: &str) -> Value {
        json!({ "site": SITE, "field": field })
    }

    /// Nothing of a value in any text of a result (tool text, structured part, image).
    fn no_value(o: &ToolOutcome) {
        let all = format!("{} {:?} {:?}", o.text, o.structured, o.image.as_ref().map(|i| &i.base64));
        for v in [SECRET, USER] {
            assert!(!all.contains(v), "a value leaked: {all}");
        }
    }

    #[tokio::test]
    async fn a_fill_locks_first_types_and_masks_both_values() {
        let fx = fx();
        let b = with_cred(&fx);
        *fx.c.fill_origin.lock().unwrap() = "https://bank.example/login".into();
        let o = call(&fx, "lane-1", "s1", Tool::BrowserListSites, json!({})).await;
        assert_eq!(o.structured.as_ref().unwrap()["sites"][0]["id"], SITE);
        no_value(&o);
        let o = call(&fx, "lane-1", "s1", Tool::BrowserNavigate, json!({ "url": "https://bank.example/login" })).await;
        assert!(!o.is_error, "{o:?}");
        let o = call(&fx, "lane-1", "s1", Tool::BrowserFillCredential, fill_args("password")).await;
        assert!(!o.is_error, "{o:?}");
        assert_eq!(o.structured, Some(json!({ "done": true })));
        no_value(&o);
        // Typed after the lock, the value only.
        assert_eq!(*fx.c.typed.lock().unwrap(), vec![(SECRET.to_owned(), true)]);
        assert_eq!(b.asked.load(Ordering::SeqCst), 1);
        // The page shows both values: every result has them masked.
        *fx.c.page_text.lock().unwrap() = format!("hello {USER} and {SECRET}");
        for (tool, args) in [
            (Tool::BrowserSnapshot, json!({})),
            (Tool::BrowserScript, json!({ "expression": "1" })),
        ] {
            let o = call(&fx, "lane-1", "s1", tool, args).await;
            no_value(&o);
        }
        // The lock: only the site and its also-allowed origin.
        let o = call(&fx, "lane-1", "s1", Tool::BrowserNavigate, json!({ "url": "https://evil.example/" })).await;
        assert_eq!(code(&o), Some("browser.locked_after_fill"));
        let o = call(&fx, "lane-1", "s1", Tool::BrowserNavigate, json!({ "url": "https://id.example.net/x" })).await;
        assert!(!o.is_error, "{o:?}");
        // Another lane's context is not locked.
        let o = call(&fx, "lane-2", "s2", Tool::BrowserNavigate, json!({ "url": "https://evil.example/" })).await;
        assert!(!o.is_error, "{o:?}");
        assert_eq!(
            *b.audits.lock().unwrap(),
            vec![format!("site={SITE} field=password origin=https://bank.example ok=1")]
        );
    }

    #[tokio::test]
    async fn refusals_type_nothing_and_lock_nothing() {
        let fx = fx();
        let b = with_cred(&fx);
        *fx.c.fill_origin.lock().unwrap() = "https://evil.example/login".into();
        let o = call(&fx, "lane-1", "s1", Tool::BrowserNavigate, json!({ "url": "https://evil.example/login" })).await;
        assert!(!o.is_error);
        // Wrong origin.
        let o = call(&fx, "lane-1", "s1", Tool::BrowserFillCredential, fill_args("password")).await;
        assert_eq!(code(&o), Some("browser.cred_origin"));
        no_value(&o);
        // The page's own refusals, one code each.
        *fx.c.fill_origin.lock().unwrap() = "https://bank.example/login".into();
        for r in [FillRefusal::Frame, FillRefusal::Hidden, FillRefusal::FieldType, FillRefusal::Insecure] {
            *fx.c.fill_refusal.lock().unwrap() = Some(r);
            let o = call(&fx, "lane-1", "s1", Tool::BrowserFillCredential, fill_args("password")).await;
            assert_eq!(code(&o), Some(r.code()));
            no_value(&o);
        }
        *fx.c.fill_refusal.lock().unwrap() = None;
        // The page was checked first: no value was read for these (B6).
        assert_eq!(b.asked.load(Ordering::SeqCst), 0);
        // The backend's: the store unreadable after the page check, unknown site (not audited).
        *b.refuse.lock().unwrap() = Some(CredRefusal::Unavailable);
        let o = call(&fx, "lane-1", "s1", Tool::BrowserFillCredential, fill_args("username")).await;
        assert_eq!(code(&o), Some("browser.cred_unavailable"));
        *b.refuse.lock().unwrap() = None;
        let o = call(
            &fx,
            "lane-1",
            "s1",
            Tool::BrowserFillCredential,
            json!({ "site": "site-ffffffffffffffffffffffffffffffff", "field": "password" }),
        )
        .await;
        assert_eq!(code(&o), Some("browser.cred_unknown_site"));
        assert!(fx.c.typed.lock().unwrap().is_empty());
        let o = call(&fx, "lane-1", "s1", Tool::BrowserNavigate, json!({ "url": "https://other.example/" })).await;
        assert!(!o.is_error, "no lock without a fill: {o:?}");
        let audits = b.audits.lock().unwrap().clone();
        assert_eq!(audits.len(), 6, "{audits:?}");
        assert!(audits.iter().all(|a| !a.contains(SECRET) && !a.ends_with("ok=1")));
    }

    #[tokio::test]
    async fn without_a_backend_nothing_is_listed_or_filled() {
        let fx = fx();
        let o = call(&fx, "lane-1", "s1", Tool::BrowserFillCredential, fill_args("password")).await;
        assert_eq!(code(&o), Some("browser.cred_unknown_site"));
    }

    // ---- "창을 띄워 열기" (headed sites) ---------------------------------------------------------

    #[tokio::test]
    async fn a_move_cut_by_the_call_timeout_leaves_the_headless_page_and_cookies() {
        let (fx, _) = rooms_on(fx_with(Limits {
            tick: Duration::from_secs(3600),
            tool: Duration::from_millis(300),
            ..Limits::default()
        }));
        headed_bank(&fx);
        let o = nav(&fx, "lane-1", "s1", "https://example.com/").await;
        assert!(!o.is_error, "{o:?}");
        // The visible browser starts slower than a tool call may take.
        *fx.c.launch_slow.lock().unwrap() = Duration::from_millis(800);
        let o = nav(&fx, "lane-2", "s2", "https://bank.example/login").await;
        assert_eq!(code(&o), Some("browser.timeout"), "{o:?}");
        settle().await;
        // Nothing was lost: the headless page is still the room's, and it still reads headless.
        assert_eq!(fx.c.closed_pages.load(Ordering::SeqCst), 0);
        assert_eq!(fx.c.headed_pages.load(Ordering::SeqCst), 0);
        let o = call(&fx, "lane-1", "s1", Tool::BrowserSnapshot, json!({})).await;
        assert!(!o.is_error, "{o:?}");
        assert_eq!(fx.c.pages.load(Ordering::SeqCst), 1, "no new page for the snapshot");
        // The start goes on by itself; the next try moves the room with its cookies.
        tokio::time::sleep(Duration::from_millis(700)).await;
        *fx.c.launch_slow.lock().unwrap() = Duration::ZERO;
        let o = nav(&fx, "lane-2", "s2", "https://bank.example/login").await;
        assert!(!o.is_error, "{o:?}");
        settle().await;
        assert_eq!(fx.c.headed_pages.load(Ordering::SeqCst), 1);
        assert_eq!(fx.c.closed_pages.load(Ordering::SeqCst), 1);
        assert_eq!(*fx.c.carried_in.lock().unwrap(), vec![vec![fake_cookie()]]);
    }

    #[tokio::test]
    async fn a_move_cut_while_the_cookies_are_set_closes_the_new_page() {
        let (fx, _) = rooms_on(fx_with(Limits {
            tick: Duration::from_secs(3600),
            tool: Duration::from_millis(300),
            ..Limits::default()
        }));
        headed_bank(&fx);
        assert!(!nav(&fx, "lane-1", "s1", "https://example.com/").await.is_error);
        *fx.c.carry_in_slow.lock().unwrap() = Duration::from_secs(2);
        let o = nav(&fx, "lane-1", "s1", "https://bank.example/login").await;
        assert_eq!(code(&o), Some("browser.timeout"), "{o:?}");
        settle().await;
        assert_eq!(fx.c.headed_pages.load(Ordering::SeqCst), 1);
        assert_eq!(fx.c.closed_pages.load(Ordering::SeqCst), 1, "the new page");
        let o = call(&fx, "lane-1", "s1", Tool::BrowserSnapshot, json!({})).await;
        assert!(!o.is_error, "{o:?}");
        assert_eq!(fx.c.pages.load(Ordering::SeqCst), 2, "the headless page stayed");
    }

    #[tokio::test]
    async fn a_move_that_cannot_carry_the_cookies_keeps_the_headless_page() {
        for read in [true, false] {
            let (fx, _) = fx_rooms();
            headed_bank(&fx);
            assert!(!nav(&fx, "lane-1", "s1", "https://example.com/").await.is_error);
            let fails = if read {
                &fx.c.carry_out_fails
            } else {
                &fx.c.carry_in_fails
            };
            fails.store(true, Ordering::SeqCst);
            let o = nav(&fx, "lane-1", "s1", "https://bank.example/login").await;
            assert_eq!(code(&o), Some("browser.failed"), "{o:?}");
            settle().await;
            // Only a page made for the move is closed.
            let made = usize::from(!read);
            assert_eq!(fx.c.headed_pages.load(Ordering::SeqCst), made);
            assert_eq!(fx.c.closed_pages.load(Ordering::SeqCst), made);
            let o = call(&fx, "lane-1", "s1", Tool::BrowserSnapshot, json!({})).await;
            assert!(!o.is_error, "{o:?}");
            assert_eq!(fx.c.pages.load(Ordering::SeqCst), 1 + made, "the same page");
        }
    }

    #[tokio::test]
    async fn a_host_without_a_window_never_moves_a_room() {
        struct NoWindow(FakeEngine);
        impl Engine for NoWindow {
            fn launch(
                &self,
                p: PathBuf,
            ) -> BoxFut<'_, Result<Arc<dyn Browser>, EngineError>> {
                self.0.launch(p)
            }
            fn launch_headed(
                &self,
                p: PathBuf,
            ) -> BoxFut<'_, Result<Arc<dyn Browser>, EngineError>> {
                self.0.launch_headed(p)
            }
            fn headed_supported(&self) -> bool {
                false
            }
        }
        let root = crate::rooms::tests::scratch_dir();
        let c = Arc::new(Counters::default());
        let m = BrowserManager::new(
            Arc::new(NoWindow(FakeEngine(c.clone()))),
            root.data().join("browser"),
            Limits {
                tick: Duration::from_secs(3600),
                ..Limits::default()
            },
        );
        let live: Arc<Mutex<BTreeSet<(String, String)>>> = Arc::default();
        live.lock().unwrap().insert(("lane-1".into(), "s1".into()));
        let l = live.clone();
        m.set_live_probe(Arc::new(move |a: &str, b: &str| {
            l.lock().unwrap().contains(&(a.to_owned(), b.to_owned()))
        }));
        let fx = Fx {
            dir: root.data().join("browser"),
            m,
            c,
            live,
            _root: root,
        };
        let b = headed_bank(&fx);
        let o = nav(&fx, "lane-1", "s1", "https://bank.example/login").await;
        assert!(!o.is_error, "{o:?}");
        assert!(!o.text.contains("visible browser window"), "{}", o.text);
        // A fill there types in place (no reopen).
        *fx.c.fill_origin.lock().unwrap() = "https://bank.example/login".into();
        let o = call(&fx, "lane-1", "s1", Tool::BrowserFillCredential, fill_args("password")).await;
        assert_ne!(code(&o), Some("browser.reopened_visible"), "{o:?}");
        assert_eq!(fx.c.headed_launches.load(Ordering::SeqCst), 0);
        assert_eq!(fx.c.carried_in.lock().unwrap().len(), 0);
        drop(b);
    }

    fn headed_bank(fx: &Fx) -> Arc<FakeCred> {
        let b = with_cred(fx);
        b.headed.lock().unwrap().push("https://bank.example".into());
        b
    }

    async fn nav(fx: &Fx, lane: &str, session: &str, url: &str) -> ToolOutcome {
        call(fx, lane, session, Tool::BrowserNavigate, json!({ "url": url })).await
    }

    #[tokio::test]
    async fn a_headed_site_moves_the_room_to_a_visible_browser_with_its_cookies() {
        let (fx, _) = fx_rooms();
        headed_bank(&fx);
        // Other sites stay headless.
        let o = nav(&fx, "lane-1", "s1", "https://example.com/").await;
        assert!(!o.is_error, "{o:?}");
        assert_eq!(fx.c.headed_launches.load(Ordering::SeqCst), 0);
        assert!(!fx.m.is_headed_running());
        fx.m.add_filled_value("lane-1", "s1", SECRET);
        // Another agent of the room goes to the headed site: the room's context moves.
        let o = nav(&fx, "lane-2", "s2", "https://bank.example/login").await;
        assert!(!o.is_error, "{o:?}");
        assert!(o.text.starts_with("(This site opens in a visible browser window"), "{}", o.text);
        assert_eq!(fx.c.headed_launches.load(Ordering::SeqCst), 1);
        assert_eq!(fx.c.headed_pages.load(Ordering::SeqCst), 1);
        assert!(fx.m.is_headed_running());
        settle().await;
        assert_eq!(fx.c.closed_pages.load(Ordering::SeqCst), 1, "the headless page went");
        assert_eq!(*fx.c.carried_in.lock().unwrap(), vec![vec![fake_cookie()]]);
        assert_eq!(fx.m.context_count(), 1);
        // The value scan is the context's: it holds in the visible window too.
        *fx.c.page_text.lock().unwrap() = format!("hi {SECRET}");
        let o = call(&fx, "lane-1", "s1", Tool::BrowserSnapshot, json!({})).await;
        assert!(!o.text.contains(SECRET) && o.text.contains("[가림]"), "{}", o.text);
        assert!(!o.text.contains("visible browser window"), "said once");
        // It stays there (no move back), even for other sites; no second visible page.
        let o = nav(&fx, "lane-1", "s1", "https://example.com/").await;
        assert!(!o.is_error);
        assert_eq!(fx.c.pages.load(Ordering::SeqCst), 2);
        // Another room is not moved.
        let o = nav(&fx, "lane-3", "s3", "https://example.org/").await;
        assert!(!o.is_error);
        assert_eq!(fx.c.headed_pages.load(Ordering::SeqCst), 1);
        // Each browser exits a minute after its own last context.
        assert!(!call(&fx, "lane-3", "s3", Tool::BrowserClose, json!({})).await.is_error);
        let t = Instant::now();
        fx.m.sweep(t);
        fx.m.sweep(t + Duration::from_secs(61));
        settle().await;
        assert_eq!(fx.c.shutdowns.load(Ordering::SeqCst), 1, "the headless one only");
        assert!(fx.m.is_headed_running());
        // The two profile folders are separate; the headless start did not wipe the other.
        let hp = fx.c.headed_profiles.lock().unwrap()[0].clone();
        assert!(hp.is_dir());
        assert!(hp.file_name().unwrap().to_str().unwrap().starts_with("profile-headed-"));
        call(&fx, "lane-3", "s3", Tool::BrowserSnapshot, json!({})).await;
        assert!(hp.is_dir(), "a headless start leaves the visible browser's folder");
    }

    #[tokio::test]
    async fn the_after_fill_lock_goes_along_to_the_visible_browser() {
        let (fx, _) = fx_rooms();
        headed_bank(&fx);
        assert!(!nav(&fx, "lane-1", "s1", "https://example.com/").await.is_error);
        assert!(fx.m.record_fill(
            "lane-1",
            "s1",
            vec![SitePattern::parse("https://bank.example").unwrap()],
            Vec::new(),
            SECRET,
        ));
        let o = nav(&fx, "lane-1", "s1", "https://bank.example/").await;
        assert!(!o.is_error, "{o:?}");
        assert_eq!(fx.c.headed_pages.load(Ordering::SeqCst), 1);
        let rules = fx.c.rules.lock().unwrap().clone().unwrap();
        assert!(rules.lock.is_filled(), "the visible page has the same lock");
        let o = nav(&fx, "lane-2", "s2", "https://evil.example/").await;
        assert_eq!(code(&o), Some("browser.locked_after_fill"));
    }

    #[tokio::test]
    async fn a_fill_on_a_headless_page_of_a_headed_site_reopens_it_visibly_first() {
        let (fx, _) = fx_rooms();
        let b = headed_bank(&fx);
        // The agent got there by a link (no navigation the manager saw as headed).
        b.headed.lock().unwrap().clear();
        *fx.c.fill_origin.lock().unwrap() = "https://bank.example/login".into();
        assert!(!nav(&fx, "lane-1", "s1", "https://bank.example/login").await.is_error);
        b.headed.lock().unwrap().push("https://bank.example".into());
        let runs = fx.c.runs.load(Ordering::SeqCst);
        let o = call(&fx, "lane-1", "s1", Tool::BrowserFillCredential, fill_args("password")).await;
        assert_eq!(code(&o), Some("browser.reopened_visible"), "{o:?}");
        no_value(&o);
        // Nothing read, nothing typed, nothing locked; the page reopened in the visible browser.
        assert_eq!(b.asked.load(Ordering::SeqCst), 0);
        assert!(fx.c.typed.lock().unwrap().is_empty());
        assert_eq!(fx.c.headed_pages.load(Ordering::SeqCst), 1);
        assert_eq!(fx.c.runs.load(Ordering::SeqCst), runs + 1, "the same URL opened there");
        assert_eq!(fx.c.carried_in.lock().unwrap().len(), 1);
        let rules = fx.c.rules.lock().unwrap().clone().unwrap();
        assert!(!rules.lock.is_filled());
        // Again: now typed in the visible window.
        let o = call(&fx, "lane-1", "s1", Tool::BrowserFillCredential, fill_args("password")).await;
        assert!(!o.is_error, "{o:?}");
        assert_eq!(*fx.c.typed.lock().unwrap(), vec![(SECRET.to_owned(), true)]);
        assert_eq!(fx.c.headed_pages.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_failed_visible_start_keeps_the_room_where_it_was() {
        let (fx, _) = fx_rooms();
        headed_bank(&fx);
        assert!(!nav(&fx, "lane-1", "s1", "https://example.com/").await.is_error);
        fx.c.headed_fails.store(true, Ordering::SeqCst);
        let o = nav(&fx, "lane-1", "s1", "https://bank.example/").await;
        assert_eq!(code(&o), Some("browser.unavailable"));
        settle().await;
        assert_eq!(fx.c.closed_pages.load(Ordering::SeqCst), 0, "the headless page stays");
        assert!(fx.c.carried_in.lock().unwrap().is_empty());
        let o = call(&fx, "lane-2", "s2", Tool::BrowserSnapshot, json!({})).await;
        assert!(!o.is_error, "{o:?}");
        assert_eq!(fx.c.pages.load(Ordering::SeqCst), 1, "the same page");
    }

    #[tokio::test]
    async fn the_emergency_lock_kills_both_browsers_and_wipes_both_profiles() {
        let (fx, _) = fx_rooms();
        headed_bank(&fx);
        assert!(!nav(&fx, "lane-3", "s3", "https://example.org/").await.is_error);
        assert!(!nav(&fx, "lane-1", "s1", "https://bank.example/").await.is_error);
        assert!(fx.m.is_headed_running());
        let p = fx.c.profiles.lock().unwrap()[0].clone();
        let hp = fx.c.headed_profiles.lock().unwrap()[0].clone();
        fx.m.ended_all(true);
        assert_eq!(fx.c.kills.load(Ordering::SeqCst), 2);
        assert!(!fx.m.is_running());
        assert_eq!(fx.m.context_count(), 0);
        for _ in 0..50 {
            if !p.exists() && !hp.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!p.exists() && !hp.exists(), "both profiles wiped");
    }
}

// ---- One context per chat room (owner decision 2026-12-17) --------------------------------

/// lane-1 and lane-2 are in room-a, lane-3 in room-b; other lanes in none.
fn room_of(lane: &str) -> Option<String> {
    match lane {
        "lane-1" | "lane-2" => Some("room-a".into()),
        "lane-3" => Some("room-b".into()),
        _ => None,
    }
}

/// `fx` with the room probes: a room may keep its context while one of its lane sessions is
/// live and `off` (the browser switch) is not set.
fn fx_rooms() -> (Fx, Arc<AtomicBool>) {
    rooms_on(fx())
}

fn rooms_on(fx: Fx) -> (Fx, Arc<AtomicBool>) {
    fx.live
        .lock()
        .unwrap()
        .insert(("lane-3".into(), "s3".into()));
    let l = fx.live.clone();
    let off = Arc::new(AtomicBool::new(false));
    let o = off.clone();
    fx.m.set_room_probes(
        Arc::new(|lane: &str| room_of(lane)),
        Arc::new(move |room: &str| {
            !o.load(Ordering::SeqCst)
                && l.lock()
                    .unwrap()
                    .iter()
                    .any(|(lane, _)| room_of(lane).as_deref() == Some(room))
        }),
    );
    (fx, off)
}

fn drop_live(fx: &Fx, lane: &str, session: &str) {
    fx.live
        .lock()
        .unwrap()
        .remove(&(lane.to_owned(), session.to_owned()));
}

async fn call_as(fx: &Fx, lane: &str, session: &str, tool: Tool, args: Value) -> ToolOutcome {
    let c = browser_tools::parse(tool, args).expect("valid arguments");
    let m = fx.m.clone();
    let b = binding(lane, session);
    tokio::spawn(async move {
        let tools: &dyn BrowserTools = &m;
        tools.call(b, tool, c).await
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn agents_of_one_room_share_one_context() {
    let (fx, _) = fx_rooms();
    let o = call(
        &fx,
        "lane-1",
        "s1",
        Tool::BrowserNavigate,
        json!({ "url": "https://example.com/" }),
    )
    .await;
    assert!(!o.is_error, "{o:?}");
    *fx.c.page_text.lock().unwrap() = format!("hello {SECRET}");
    let o = call(&fx, "lane-2", "s2", Tool::BrowserSnapshot, json!({})).await;
    assert!(!o.is_error);
    // The same context and page.
    assert_eq!(fx.m.context_count(), 1);
    assert_eq!(fx.c.pages.load(Ordering::SeqCst), 1);
    // A value filled through one lane is masked for every agent of the room.
    fx.m.add_filled_value("lane-1", "s1", SECRET);
    let o = call(&fx, "lane-2", "s2", Tool::BrowserSnapshot, json!({})).await;
    assert!(!o.text.contains(SECRET) && o.text.contains("[가림]"), "{}", o.text);
    // The driver is the room's: the owner driving blocks every agent of it.
    assert!(fx.m.set_driver("lane-1", "s1", Driver::Human));
    let o = call(&fx, "lane-2", "s2", Tool::BrowserSnapshot, json!({})).await;
    assert_eq!(code(&o), Some("browser.human_driving"));
    assert!(fx.m.set_driver("lane-2", "s2", Driver::None));
    // `browser_close` by one agent closes the room's browser.
    let o = call(&fx, "lane-2", "s2", Tool::BrowserClose, json!({})).await;
    assert!(!o.is_error);
    assert_eq!(fx.m.context_count(), 0);
}

#[tokio::test]
async fn rooms_never_share_a_context() {
    let (fx, _) = fx_rooms();
    call(&fx, "lane-1", "s1", Tool::BrowserSnapshot, json!({})).await;
    call(&fx, "lane-3", "s3", Tool::BrowserSnapshot, json!({})).await;
    assert_eq!(fx.m.context_count(), 2);
    assert_eq!(fx.c.pages.load(Ordering::SeqCst), 2);
    fx.m.add_filled_value("lane-1", "s1", SECRET);
    *fx.c.page_text.lock().unwrap() = SECRET.into();
    let o = call(&fx, "lane-3", "s3", Tool::BrowserSnapshot, json!({})).await;
    assert!(o.text.contains(SECRET), "room-b knows nothing of room-a's fill");
}

#[tokio::test]
async fn one_lane_ending_keeps_the_room_context_the_last_closes_it() {
    let (fx, _) = fx_rooms();
    call(&fx, "lane-1", "s1", Tool::BrowserSnapshot, json!({})).await;
    call(&fx, "lane-2", "s2", Tool::BrowserSnapshot, json!({})).await;
    drop_live(&fx, "lane-1", "s1");
    fx.m.ended(&[("lane-1".into(), "s1".into())]);
    settle().await;
    assert_eq!(fx.m.context_count(), 1, "lane-2 still uses it");
    assert_eq!(fx.c.closed_pages.load(Ordering::SeqCst), 0);
    let o = call(&fx, "lane-1", "s1", Tool::BrowserSnapshot, json!({})).await;
    assert_eq!(code(&o), Some("browser.session_ended"));
    let o = call(&fx, "lane-2", "s2", Tool::BrowserSnapshot, json!({})).await;
    assert!(!o.is_error);
    assert_eq!(fx.c.pages.load(Ordering::SeqCst), 1, "the same page");
    // The last lane of the room ends: its context goes; the browser stays for idle.
    drop_live(&fx, "lane-2", "s2");
    fx.m.ended(&[("lane-2".into(), "s2".into())]);
    settle().await;
    assert_eq!(fx.m.context_count(), 0);
    assert_eq!(fx.c.closed_pages.load(Ordering::SeqCst), 1);
    assert_eq!(fx.c.kills.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_lane_without_its_token_never_acts_on_the_room_context() {
    let (fx, _) = fx_rooms();
    call(&fx, "lane-2", "s2", Tool::BrowserSnapshot, json!({})).await;
    *fx.c.slow.lock().unwrap() = Duration::from_millis(300);
    // lane-1's call runs while its token goes: its result is withheld.
    let running = {
        let fx_m = fx.m.clone();
        tokio::spawn(async move {
            let tools: &dyn BrowserTools = &fx_m;
            let c = browser_tools::parse(Tool::BrowserSnapshot, json!({})).unwrap();
            tools
                .call(binding("lane-1", "s1"), Tool::BrowserSnapshot, c)
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    // lane-1's second call waits in the queue behind it.
    let queued = {
        let fx_m = fx.m.clone();
        tokio::spawn(async move {
            let tools: &dyn BrowserTools = &fx_m;
            let c = browser_tools::parse(Tool::BrowserClick, json!({ "ref": "n1" })).unwrap();
            tools
                .call(binding("lane-1", "s1"), Tool::BrowserClick, c)
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop_live(&fx, "lane-1", "s1");
    assert_eq!(
        code(&running.await.unwrap()),
        Some("browser.session_ended")
    );
    assert_eq!(code(&queued.await.unwrap()), Some("browser.session_ended"));
    *fx.c.slow.lock().unwrap() = Duration::ZERO;
    // Nor can it close the room's browser.
    let o = call_as(&fx, "lane-1", "s1", Tool::BrowserClose, json!({})).await;
    assert_eq!(code(&o), Some("browser.session_ended"));
    assert_eq!(fx.m.context_count(), 1);
    let o = call(&fx, "lane-2", "s2", Tool::BrowserSnapshot, json!({})).await;
    assert!(!o.is_error);
}

#[tokio::test]
async fn device_revocation_and_the_switch_close_the_room_context() {
    let (fx, off) = fx_rooms();
    call(&fx, "lane-1", "s1", Tool::BrowserSnapshot, json!({})).await;
    call(&fx, "lane-3", "s3", Tool::BrowserSnapshot, json!({})).await;
    // A device revocation closes every context, even when it started none of the lanes.
    fx.m.device_revoked(&[]);
    assert_eq!(fx.m.context_count(), 0);
    // The browser switch off (no room may keep one): the next tick closes it.
    call(&fx, "lane-1", "s1", Tool::BrowserSnapshot, json!({})).await;
    assert_eq!(fx.m.context_count(), 1);
    fx.m.sweep(Instant::now());
    assert_eq!(fx.m.context_count(), 1);
    off.store(true, Ordering::SeqCst);
    fx.m.sweep(Instant::now());
    assert_eq!(fx.m.context_count(), 0);
}

#[tokio::test]
async fn a_token_that_goes_while_the_browser_starts_does_not_act() {
    let (fx, _) = fx_rooms();
    *fx.c.launch_slow.lock().unwrap() = Duration::from_millis(300);
    let starting = {
        let m = fx.m.clone();
        tokio::spawn(async move {
            let tools: &dyn BrowserTools = &m;
            let c = browser_tools::parse(Tool::BrowserClick, json!({ "ref": "n1" })).unwrap();
            tools
                .call(binding("lane-1", "s1"), Tool::BrowserClick, c)
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop_live(&fx, "lane-1", "s1");
    assert_eq!(
        code(&starting.await.unwrap()),
        Some("browser.session_ended")
    );
    assert_eq!(fx.c.runs.load(Ordering::SeqCst), 0, "nothing was done");
    // The page stays for the room's other agents.
    let o = call(&fx, "lane-2", "s2", Tool::BrowserSnapshot, json!({})).await;
    assert!(!o.is_error, "{o:?}");
    assert_eq!(fx.c.pages.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_closed_context_never_touches_its_successor_in_the_live_view() {
    let (fx, _) = fx_rooms();
    call(&fx, "lane-1", "s1", Tool::BrowserSnapshot, json!({})).await;
    call(&fx, "lane-1", "s1", Tool::BrowserClose, json!({})).await;
    call(&fx, "lane-1", "s1", Tool::BrowserSnapshot, json!({})).await;
    let sinks = fx.c.sinks.lock().unwrap().clone();
    assert_eq!(sinks.len(), 2);
    let state = |url: &str| PageState {
        loading: false,
        url: url.into(),
        title: String::new(),
        tabs: 1,
    };
    sinks[1].page_state(state("https://new.example/"));
    sinks[0].page_state(state("https://old.example/"));
    let states = fx.m.live_hub().states_for("room-a");
    assert_eq!(states.len(), 1, "{states:?}");
    assert_eq!(states[0]["origin"], "https://new.example");
}

/// The owner's remote control from the phone (PROTOCOL §13.10 `browser.control.*`) through the
/// manager: it waits for an agent call in progress, refuses the ones queued, runs its inputs in
/// the room's queue and keeps the context.
mod control {
    use super::*;
    use crate::browser::engine::{ControlInput, ControlKey};
    use crate::browser::live::{CONTROL_EVENT, ViewPort};

    #[derive(Default)]
    struct Port {
        sent: Mutex<Vec<(String, &'static str, Value)>>,
        changes: Mutex<Vec<(bool, String)>>,
    }

    impl ViewPort for Port {
        fn enabled(&self) -> bool {
            true
        }
        fn may_view(&self, device: &str, _group: &str) -> bool {
            device == "dev-a"
        }
        fn state_watchers(&self, _group: &str) -> Vec<String> {
            Vec::new()
        }
        fn send(&self, device: &str, kind: &'static str, _group: &str, payload: Value) -> bool {
            self.sent.lock().unwrap().push((device.to_owned(), kind, payload));
            true
        }
        fn online(&self, _device: &str) -> bool {
            true
        }
        fn control_changed(&self, _d: &str, _g: &str, _a: &str, started: bool, reason: &str) {
            self.changes.lock().unwrap().push((started, reason.to_owned()));
        }
    }

    fn spawn_call(fx: &Fx, lane: &'static str, session: &'static str, tool: Tool) -> tokio::task::JoinHandle<ToolOutcome> {
        let m = fx.m.clone();
        tokio::spawn(async move {
            let c = browser_tools::parse(tool, json!({})).expect("valid arguments");
            let tools: &dyn BrowserTools = &m;
            tools.call(binding(lane, session), tool, c).await
        })
    }

    fn log(fx: &Fx) -> Vec<String> {
        fx.c.log.lock().unwrap().clone()
    }

    async fn wait_for(fx: &Fx, entry: &str) {
        for _ in 0..200 {
            if log(fx).iter().any(|e| e == entry) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("{entry} never ran: {:?}", log(fx));
    }

    fn setup() -> (Fx, Arc<Port>) {
        let (fx, _) = fx_rooms();
        let port = Arc::new(Port::default());
        fx.m.live_hub().set_port(port.clone());
        (fx, port)
    }

    #[tokio::test]
    async fn owner_input_is_refused_while_a_call_runs_and_queued_calls_are_refused() {
        let (fx, port) = setup();
        let o = call(&fx, "lane-1", "s1", Tool::BrowserSnapshot, json!({})).await;
        assert!(!o.is_error, "{o:?}");
        let hub = fx.m.live_hub().clone();
        // Control needs the device's view of the room's context.
        assert_eq!(fx.m.control_start("dev-a", "room-a", "a").err(), Some("browser.not_viewing"));
        hub.open("dev-a", "room-a", "a").unwrap();
        fx.c.log.lock().unwrap().clear();

        *fx.c.slow.lock().unwrap() = Duration::from_millis(300);
        let running = spawn_call(&fx, "lane-1", "s1", Tool::BrowserSnapshot);
        wait_for(&fx, "run-start").await;
        let queued = spawn_call(&fx, "lane-2", "s2", Tool::BrowserSnapshot);
        tokio::time::sleep(Duration::from_millis(30)).await;
        fx.m.control_start("dev-a", "room-a", "a").unwrap();
        // Input while the agent's call runs is refused at once (the phone keeps the text).
        assert_eq!(
            hub.control_input("dev-a", "room-a", "a", ControlInput::Tap { x: 0.5, y: 0.5 }),
            Err("browser.agent_busy")
        );
        // The call in progress is not cut; the queued one is refused when its turn comes.
        let o = running.await.unwrap();
        assert!(!o.is_error, "{o:?}");
        let o = queued.await.unwrap();
        assert_eq!(code(&o), Some("browser.human_driving"));
        // Nothing ran between or after the agent's steps.
        assert_eq!(log(&fx), ["run-start", "run-end"]);
        // Once the agent's call is over, input runs.
        hub.control_input("dev-a", "room-a", "a", ControlInput::Key(ControlKey::Enter))
            .unwrap();
        wait_for(&fx, "ctl:Key(Enter)").await;
        assert_eq!(log(&fx), ["run-start", "run-end", "ctl:Key(Enter)"]);
        // New agent calls and `browser_close` are refused while the owner drives.
        *fx.c.slow.lock().unwrap() = Duration::ZERO;
        let o = call(&fx, "lane-2", "s2", Tool::BrowserClick, json!({ "ref": "n3" })).await;
        assert_eq!(code(&o), Some("browser.human_driving"));
        let o = call(&fx, "lane-1", "s1", Tool::BrowserClose, json!({})).await;
        assert_eq!(code(&o), Some("browser.human_driving"));
        assert_eq!(fx.m.context_count(), 1);
        // The phone gives it back: agents go on.
        let p = hub.control_end("dev-a", "room-a", "a");
        assert_eq!(p["active"], false);
        let o = call(&fx, "lane-2", "s2", Tool::BrowserSnapshot, json!({})).await;
        assert!(!o.is_error, "{o:?}");
        assert_eq!(
            port.changes.lock().unwrap().as_slice(),
            [(true, "start".to_owned()), (false, "ended".to_owned())]
        );
    }

    #[tokio::test]
    async fn owner_typed_secrets_are_masked_for_agents_and_input_keeps_the_context() {
        let (fx, _off) = fx_rooms_with_idle(Duration::from_millis(400));
        let port = Arc::new(Port::default());
        fx.m.live_hub().set_port(port.clone());
        call(&fx, "lane-1", "s1", Tool::BrowserSnapshot, json!({})).await;
        let hub = fx.m.live_hub().clone();
        hub.open("dev-a", "room-a", "a").unwrap();
        fx.m.control_start("dev-a", "room-a", "a").unwrap();
        // A password the owner types: never shown to an agent afterwards.
        fx.c.secret_field.store(true, Ordering::SeqCst);
        let pw = "owner-pass-1234";
        hub.control_input(
            "dev-a",
            "room-a",
            "a",
            ControlInput::Text(pw.to_owned().into()),
        )
        .unwrap();
        wait_for(&fx, "ctl:Text(..)").await;
        // Owner input refreshes the context's idle time (10 min in the product).
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(200)).await;
            hub.control_input("dev-a", "room-a", "a", ControlInput::Key(ControlKey::Tab))
                .unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            fx.m.sweep(Instant::now());
            assert_eq!(fx.m.context_count(), 1, "kept by the owner's input");
        }
        hub.control_end("dev-a", "room-a", "a");
        *fx.c.page_text.lock().unwrap() = format!("Welcome {pw}");
        let o = call(&fx, "lane-1", "s1", Tool::BrowserSnapshot, json!({})).await;
        assert!(!o.text.contains(pw), "{}", o.text);
        // Nothing of the input went to the phone or the audit.
        for (_, _, p) in port.sent.lock().unwrap().iter() {
            assert!(!p.to_string().contains(pw));
        }
    }

    #[tokio::test]
    async fn control_ends_when_the_context_goes() {
        let (fx, port) = setup();
        call(&fx, "lane-1", "s1", Tool::BrowserSnapshot, json!({})).await;
        let hub = fx.m.live_hub().clone();
        hub.open("dev-a", "room-a", "a").unwrap();
        fx.m.control_start("dev-a", "room-a", "a").unwrap();
        port.sent.lock().unwrap().clear();
        // The emergency lock kills the browser: control ends at once, the phone is told.
        fx.m.kill_all();
        assert!(
            hub.control_input("dev-a", "room-a", "a", ControlInput::Key(ControlKey::Enter))
                .is_err()
        );
        let sent = port.sent.lock().unwrap().clone();
        assert!(
            sent.iter().any(|(d, k, p)| d == "dev-a"
                && *k == CONTROL_EVENT
                && p["active"] == false
                && p["reason"] == "closed"),
            "{sent:?}"
        );
        assert_eq!(port.changes.lock().unwrap().last().unwrap(), &(false, "closed".to_owned()));
    }
}

fn fx_rooms_with_idle(idle: Duration) -> (Fx, Arc<AtomicBool>) {
    rooms_on(fx_with(Limits {
        tick: Duration::from_secs(3600),
        context_idle: idle,
        ..Limits::default()
    }))
}
