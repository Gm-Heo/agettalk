//! The manager over a fake engine: no browser is started by these tests.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use time::OffsetDateTime;

use super::engine::{BoxFut, Browser, ContextRules, Engine, EngineError, OpResult, Page};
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
}

struct FakeEngine(Arc<Counters>);

struct FakeBrowser {
    c: Arc<Counters>,
    dead: AtomicBool,
}

struct FakePage(Arc<Counters>);

impl Engine for FakeEngine {
    fn launch(&self, profile_dir: PathBuf) -> BoxFut<'_, Result<Arc<dyn Browser>, EngineError>> {
        let c = self.0.clone();
        Box::pin(async move {
            assert!(profile_dir.is_dir(), "the manager made the folder");
            c.launches.fetch_add(1, Ordering::SeqCst);
            let slow = *c.launch_slow.lock().unwrap();
            if !slow.is_zero() {
                tokio::time::sleep(slow).await;
            }
            if c.launch_fails.load(Ordering::SeqCst) {
                return Err(EngineError::Unavailable("no browser".into()));
            }
            c.profiles.lock().unwrap().push(profile_dir);
            let b: Arc<dyn Browser> = Arc::new(FakeBrowser {
                c,
                dead: AtomicBool::new(false),
            });
            Ok(b)
        })
    }
}

impl Browser for FakeBrowser {
    fn new_page(&self, _rules: ContextRules) -> BoxFut<'_, Result<Box<dyn Page>, EngineError>> {
        self.c.pages.fetch_add(1, Ordering::SeqCst);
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
            let slow = *c.slow.lock().unwrap();
            if !slow.is_zero() {
                tokio::time::sleep(slow).await;
            }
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
                C::Screenshot => OpResult::Image(vec![0xff, 0xd8, 0xff]),
                _ => OpResult::Done,
            })
        })
    }
    fn close(self: Box<Self>) -> BoxFut<'static, ()> {
        self.0.closed_pages.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::ready(()))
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
    fx.m.sweep(start + Duration::from_secs(5 * 60 + 1));
    assert_eq!(fx.m.context_count(), 0);
    settle().await;
    assert_eq!(fx.c.closed_pages.load(Ordering::SeqCst), 1);
    assert!(fx.m.is_running(), "the browser waits a minute");
    let t = start + Duration::from_secs(5 * 60 + 1);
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
    *fx.c.launch_slow.lock().unwrap() = Duration::from_millis(300);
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
    tokio::time::sleep(Duration::from_millis(100)).await;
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
