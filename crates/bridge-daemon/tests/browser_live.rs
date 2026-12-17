//! The agent browser against the **real system Edge** (opt-in, it starts a browser):
//!
//! `cargo test -p bridge-daemon --test browser_live -- --ignored --nocapture`
//!
//! Serves its pages from tiny HTTP servers on 127.0.0.1 (listed as owner origins for the test;
//! loopback is refused otherwise) and drives `BrowserManager` + `CdpEngine` through the MCP tool
//! entry point, as a lane run would.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bridge_browser::origin::Origin;
use bridge_browser::policy::OwnerListed;
use bridge_daemon::browser::cdp_engine::CdpEngine;
use bridge_daemon::browser::{BrowserManager, Driver, Limits};
use bridge_daemon::mcp::Binding;
use bridge_daemon::mcp::browser_tools::{self, BrowserTools};
use bridge_daemon::mcp::{Tool, ToolOutcome};
use serde_json::{Value, json};

const SECRET: &str = "hunter2-Secret!";
const LANE: &str = "lane-live";
const SESSION: &str = "s-live";

type Log = Arc<Mutex<Vec<String>>>;

/// A tiny HTTP/1.0 server: `route(path) -> (content type, extra headers, body)`.
fn serve(route: impl Fn(&str, u16) -> (String, String) + Send + Sync + 'static) -> (u16, Log) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let log: Log = Arc::default();
    let route = Arc::new(route);
    let lg = log.clone();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let route = route.clone();
            let lg = lg.clone();
            // Every connection is seen, even one that never sends a request (a preconnect).
            lg.lock().unwrap().push("CONN".into());
            std::thread::spawn(move || handle(s, port, &*route, &lg));
        }
    });
    (port, log)
}

fn handle(mut s: TcpStream, port: u16, route: &dyn Fn(&str, u16) -> (String, String), log: &Log) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let head = String::from_utf8_lossy(&buf).to_string();
    let path = head.split_whitespace().nth(1).unwrap_or("/").to_owned();
    log.lock().unwrap().push(path.clone());
    let (headers, body) = route(&path, port);
    let status = if headers.starts_with("Location:") {
        "302 Found"
    } else {
        "200 OK"
    };
    let resp = format!(
        "HTTP/1.0 {status}\r\nContent-Length: {}\r\nConnection: close\r\nAccess-Control-Allow-Origin: *\r\n{headers}\r\n{body}",
        body.len()
    );
    let _ = s.write_all(resp.as_bytes());
}

fn html(body: &str) -> (String, String) {
    (
        "Content-Type: text/html; charset=utf-8\r\n".into(),
        body.to_owned(),
    )
}

fn binding() -> Arc<Binding> {
    Arc::new(Binding {
        lane_room_id: LANE.into(),
        session_id: SESSION.into(),
        generation: 1,
        agent_id: "a".into(),
        project_id: "p".into(),
        allowed_tools: BTreeSet::new(),
        current_task_id: None,
        root_task_id: None,
        depth: 0,
        expires_at: time::OffsetDateTime::now_utc() + time::Duration::hours(1),
    })
}

async fn call(m: &Arc<BrowserManager>, tool: Tool, args: Value) -> ToolOutcome {
    let c = browser_tools::parse(tool, args.clone()).expect("valid arguments");
    let t0 = Instant::now();
    let tools: &dyn BrowserTools = m;
    let o = tools.call(binding(), tool, c).await;
    println!(
        "{} {} -> {} in {:?}: {}",
        tool.name(),
        args,
        if o.is_error { "ERR" } else { "ok" },
        t0.elapsed(),
        o.text
            .chars()
            .take(300)
            .collect::<String>()
            .replace('\n', " | ")
    );
    o
}

async fn ok(m: &Arc<BrowserManager>, tool: Tool, args: Value) -> ToolOutcome {
    let o = call(m, tool, args).await;
    assert!(
        !o.is_error,
        "{}: {} {:?}",
        tool.name(),
        o.text,
        o.structured
    );
    o
}

fn code(o: &ToolOutcome) -> Option<String> {
    Some(o.structured.as_ref()?.get("error")?.as_str()?.to_owned())
}

/// The framed page data.
fn body(o: &ToolOutcome) -> String {
    let t = &o.text;
    let start = t.find('\n').map_or(0, |i| i + 1);
    let end = t.find("\n</page-data").unwrap_or(t.len());
    t[start..end].to_owned()
}

/// A script's JSON result.
async fn js(m: &Arc<BrowserManager>, expr: &str) -> Value {
    let o = ok(m, Tool::BrowserScript, json!({ "expression": expr })).await;
    serde_json::from_str(&body(&o)).unwrap_or(Value::String(body(&o)))
}

/// The ref of the first a11y line with `role` and a name containing `name`.
fn find_ref(snapshot: &str, role: &str, name: &str) -> String {
    for line in snapshot.lines() {
        let l = line.trim_start();
        if let Some(rest) = l.strip_prefix("[n") {
            let (id, tail) = rest.split_once("] ").unwrap();
            if tail.starts_with(role) && tail.contains(name) {
                return format!("n{id}");
            }
        }
    }
    panic!("no {role} {name:?} in:\n{snapshot}");
}

fn edge_processes_with(dir: &Path) -> usize {
    let needle = dir.to_string_lossy().replace('\'', "''");
    let script = format!(
        "@(Get-CimInstance Win32_Process -Filter \"Name='msedge.exe'\" | Where-Object {{ $_.CommandLine -like '*{needle}*' }}).Count"
    );
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .unwrap_or(0)
}

fn files_named(dir: &Path, name: &str) -> usize {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    rd.flatten()
        .map(|e| {
            let p = e.path();
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                files_named(&p, name)
            } else {
                usize::from(
                    p.file_name()
                        .is_some_and(|n| n.to_string_lossy().contains(name)),
                )
            }
        })
        .sum()
}

async fn until(what: &str, secs: u64, f: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(secs);
    while !f() {
        assert!(Instant::now() < end, "timed out waiting: {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "starts the real system Edge"]
async fn the_real_edge_end_to_end() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_test_writer()
        .try_init();
    // Origin B (listed) answers pings; origin C (not listed) must never be reached.
    let (pb, log_b) = serve(|path, _| match path {
        "/ping" => ("Content-Type: text/plain\r\n".into(), "pong".into()),
        _ => html("<title>B</title><p>origin B</p>"),
    });
    let (pc, log_c) = serve(|_, _| html("<title>C</title>evil"));
    let (pa, log_a) = serve(move |path, _| {
        match path {
        "/" => html(&format!(
            r#"<!doctype html><title>Home</title><h1>Hello agent</h1>
<input id="name" aria-label="Name">
<button id="btn" onclick="document.title='clicked:'+document.getElementById('name').value">Go</button>
<select id="sel" aria-label="Pick"><option value="a">Alpha</option><option value="b">Beta</option></select>
<p id="secret">token {SECRET} here</p>
<a href="/page2">next page</a>
<div style="height:3000px">tall</div>
<script>
document.addEventListener('keydown',e=>{{if(e.key==='Enter')document.body.dataset.enter='1'}});
setTimeout(()=>{{const p=document.createElement('p');p.textContent='Later text';document.body.appendChild(p)}},800);
</script>"#
        )),
        "/page2" => html("<title>Page2</title><p>second</p>"),
        "/popup" => html(&format!(
            r#"<title>Popup</title>
<button style="width:300px;height:60px" onclick="window.open('http://127.0.0.1:{pc}/evil','_blank')">open evil</button>
<button style="width:300px;height:60px" onclick="window.open('/page2','_blank')">open good</button>"#
        )),
        "/xo" => html(&format!(
            r#"<title>xo</title><script>
fetch('http://127.0.0.1:{pb}/ping').then(()=>document.title='reached').catch(()=>document.title='blocked');
</script>"#
        )),
        "/ws" => html(&format!(
            r#"<title>ws</title><link rel="preconnect" href="http://127.0.0.1:{pc}"><link rel="dns-prefetch" href="http://127.0.0.1:{pc}">
<script>
const s=new WebSocket('ws://127.0.0.1:{pc}/ws');
s.onopen=()=>document.title='ws:open';s.onerror=()=>document.title='ws:blocked';
</script>"#
        )),
        "/worker" => html(
            r#"<title>worker</title><script>
const w=new Worker('/w1.js');w.onmessage=e=>document.title='w:'+e.data;
</script>"#,
        ),
        "/w1.js" => (
            "Content-Type: text/javascript\r\n".into(),
            "const n=new Worker('/w2.js');n.onmessage=e=>postMessage(e.data);".into(),
        ),
        "/w2.js" => (
            "Content-Type: text/javascript\r\n".into(),
            format!("fetch('http://127.0.0.1:{pb}/nested').then(()=>postMessage('reached'),()=>postMessage('blocked'));"),
        ),
        "/redir" => (format!("Location: http://127.0.0.1:{pb}/fromredir\r\n"), String::new()),
        "/download" => (
            "Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=agettalk-live-dl.bin\r\n".into(),
            "binary".into(),
        ),
        _ => html("<title>404</title>"),
    }
    });
    let a = |p: &str| format!("http://127.0.0.1:{pa}{p}");

    let dir: PathBuf =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("agettalk-browser-live-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let m = BrowserManager::new(
        Arc::new(CdpEngine::default()),
        dir.clone(),
        Limits {
            tick: Duration::from_secs(3600),
            ..Limits::default()
        },
    );
    m.set_live_probe(Arc::new(|_, _| true));

    // Not listed: refused before any start.
    let o = call(
        &m,
        Tool::BrowserNavigate,
        json!({ "url": format!("http://127.0.0.1:{pc}/") }),
    )
    .await;
    assert_eq!(code(&o).as_deref(), Some("browser.https_required"));
    let o = call(
        &m,
        Tool::BrowserNavigate,
        json!({ "url": format!("https://127.0.0.1:{pc}/") }),
    )
    .await;
    assert_eq!(code(&o).as_deref(), Some("browser.private_host"));
    assert!(!m.is_running());

    let listed = |p: u16| Origin::of_page(&format!("http://127.0.0.1:{p}/")).unwrap();
    m.set_owner_listed(OwnerListed {
        origins: vec![listed(pa), listed(pb)],
    });

    // Navigate (the first call starts Edge; allow a retry if the start is slow).
    let mut o = call(&m, Tool::BrowserNavigate, json!({ "url": a("/") })).await;
    if code(&o).as_deref() == Some("browser.timeout") {
        o = call(&m, Tool::BrowserNavigate, json!({ "url": a("/") })).await;
    }
    assert!(!o.is_error, "{}", o.text);
    assert!(o.text.contains("Title: Home"), "{}", o.text);
    assert!(m.is_running());
    let profile = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("profile-")
        })
        .expect("a profile folder");

    // Snapshot text: framed; the secret is shown until it was "filled".
    let o = ok(&m, Tool::BrowserSnapshot, json!({ "mode": "text" })).await;
    assert!(o.text.starts_with("<page-data nonce=\""));
    assert!(o.text.contains("Hello agent") && o.text.contains(SECRET));
    m.add_filled_value(LANE, SESSION, SECRET);
    let o = ok(&m, Tool::BrowserSnapshot, json!({ "mode": "text" })).await;
    assert!(
        !o.text.contains(SECRET) && o.text.contains("[가림]"),
        "{}",
        o.text
    );
    let snap = body(&ok(&m, Tool::BrowserSnapshot, json!({})).await);
    assert!(!snap.contains(SECRET), "{snap}");
    println!("{snap}");
    let name = find_ref(&snap, "textbox", "Name");
    let go = find_ref(&snap, "button", "Go");
    let pick = find_ref(&snap, "combobox", "Pick");

    // Screenshot: a JPEG image item.
    let o = ok(&m, Tool::BrowserScreenshot, json!({})).await;
    let img = o.image.as_ref().expect("image");
    assert!(img.base64.starts_with("/9j/"), "not a JPEG");

    // Focus, type, click.
    ok(&m, Tool::BrowserFocus, json!({ "ref": name })).await;
    ok(&m, Tool::BrowserType, json!({ "text": "bob" })).await;
    ok(&m, Tool::BrowserClick, json!({ "ref": go })).await;
    assert_eq!(js(&m, "document.title").await, json!("clicked:bob"));
    // Keys.
    ok(&m, Tool::BrowserPressKey, json!({ "key": "Enter" })).await;
    assert_eq!(
        js(&m, "document.body.dataset.enter || ''").await,
        json!("1")
    );
    ok(&m, Tool::BrowserFocus, json!({ "ref": name })).await;
    ok(&m, Tool::BrowserPressKey, json!({ "key": "Ctrl+A" })).await;
    ok(&m, Tool::BrowserType, json!({ "text": "x" })).await;
    assert_eq!(
        js(&m, "document.getElementById('name').value").await,
        json!("x")
    );
    let o = call(&m, Tool::BrowserPressKey, json!({ "key": "Ctrl+V" })).await;
    assert_eq!(code(&o).as_deref(), Some("browser.clipboard_refused"));
    // Scroll.
    ok(&m, Tool::BrowserScroll, json!({ "dy": 600 })).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(js(&m, "window.scrollY").await.as_f64().unwrap_or(0.0) > 0.0);
    // Select.
    ok(
        &m,
        Tool::BrowserSelect,
        json!({ "ref": pick, "value": "Beta" }),
    )
    .await;
    assert_eq!(
        js(&m, "document.getElementById('sel').value").await,
        json!("b")
    );
    // Wait for text (appears after 0.8 s; already there by now or soon).
    let o = ok(&m, Tool::BrowserWait, json!({ "text": "Later text" })).await;
    assert_eq!(o.structured, Some(json!({ "found": true })));
    let o = ok(&m, Tool::BrowserWait, json!({ "ms": 200 })).await;
    assert!(!o.is_error);
    // Script results are scanned.
    let v = js(&m, "document.getElementById('secret').textContent").await;
    assert!(
        !v.to_string().contains(SECRET) && v.to_string().contains("[가림]"),
        "{v}"
    );
    let v = js(&m, "btoa(document.getElementById('secret').textContent)").await;
    println!("base64 of a text holding the secret: {v}");

    // History.
    ok(&m, Tool::BrowserNavigate, json!({ "url": a("/page2") })).await;
    let o = ok(&m, Tool::BrowserHistory, json!({ "action": "back" })).await;
    // The title may come back from the back-forward cache ("clicked:bob").
    assert!(o.text.contains(&format!("URL: {}\n", a("/"))), "{}", o.text);
    let o = ok(&m, Tool::BrowserHistory, json!({ "action": "forward" })).await;
    assert!(o.text.contains("Title: Page2"), "{}", o.text);
    let o = ok(&m, Tool::BrowserHistory, json!({ "action": "reload" })).await;
    assert!(o.text.contains("Title: Page2"), "{}", o.text);

    // Popups: one to an unlisted origin never reaches it; one to A is a new tab.
    ok(&m, Tool::BrowserNavigate, json!({ "url": a("/popup") })).await;
    let snap = body(&ok(&m, Tool::BrowserSnapshot, json!({})).await);
    let evil = find_ref(&snap, "button", "open evil");
    let good = find_ref(&snap, "button", "open good");
    ok(&m, Tool::BrowserClick, json!({ "ref": evil })).await;
    ok(&m, Tool::BrowserClick, json!({ "ref": good })).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(
        log_c.lock().unwrap().is_empty(),
        "origin C reached: {:?}",
        log_c.lock().unwrap()
    );
    let o = ok(&m, Tool::BrowserTabs, json!({ "action": "list" })).await;
    let tabs = body(&o);
    assert!(tabs.contains("Page2"), "the good popup is a tab: {tabs}");
    let n = o.structured.as_ref().unwrap()["count"].as_u64().unwrap();
    assert!(n >= 2, "{tabs}");
    let idx = tabs
        .lines()
        .find(|l| l.contains("Page2"))
        .and_then(|l| l.trim_start_matches(['*', ' ']).split(':').next())
        .and_then(|i| i.parse::<u32>().ok())
        .unwrap();
    ok(
        &m,
        Tool::BrowserTabs,
        json!({ "action": "switch", "index": idx }),
    )
    .await;
    assert_eq!(js(&m, "document.title").await, json!("Page2"));
    ok(
        &m,
        Tool::BrowserTabs,
        json!({ "action": "close", "index": idx }),
    )
    .await;
    let o = ok(&m, Tool::BrowserTabs, json!({ "action": "new" })).await;
    assert!(o.structured.as_ref().unwrap()["count"].as_u64().unwrap() >= 2);

    // Downloads are denied.
    let _ = call(&m, Tool::BrowserNavigate, json!({ "url": a("/download") })).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(files_named(&profile, "agettalk-live-dl"), 0);
    if let Some(home) = std::env::var_os("USERPROFILE") {
        assert_eq!(
            files_named(&Path::new(&home).join("Downloads"), "agettalk-live-dl"),
            0
        );
    }

    // Egress proxy: a WebSocket, a preconnect and a dns-prefetch to an unlisted local origin
    // never connect (CDP Fetch does not see WebSockets; the proxy does).
    ok(&m, Tool::BrowserNavigate, json!({ "url": a("/ws") })).await;
    ok(&m, Tool::BrowserWait, json!({ "ms": 1500 })).await;
    assert_eq!(js(&m, "document.title").await, json!("ws:blocked"));
    assert!(
        log_c.lock().unwrap().is_empty(),
        "origin C reached: {:?}",
        log_c.lock().unwrap()
    );
    // A nested dedicated worker runs (it is attached, policed and resumed) and its fetch to a
    // listed origin goes out (before a fill).
    let t0 = Instant::now();
    ok(&m, Tool::BrowserNavigate, json!({ "url": a("/worker") })).await;
    ok(&m, Tool::BrowserWait, json!({ "ms": 1500 })).await;
    println!("A served so far: {:?}", log_a.lock().unwrap());
    assert_eq!(js(&m, "document.title").await, json!("w:reached"));
    println!("nested worker page: {:?}", t0.elapsed());
    assert!(log_b.lock().unwrap().iter().any(|p| p == "/nested"));

    // Before a fill, a listed cross-origin fetch works; after it, it is refused.
    ok(&m, Tool::BrowserNavigate, json!({ "url": a("/xo") })).await;
    let o = ok(&m, Tool::BrowserWait, json!({ "ms": 1000 })).await;
    drop(o);
    assert_eq!(js(&m, "document.title").await, json!("reached"));
    let pings = log_b
        .lock()
        .unwrap()
        .iter()
        .filter(|p| *p == "/ping")
        .count();
    assert_eq!(pings, 1);
    assert!(m.record_fill(LANE, SESSION, vec![], vec![listed(pa)], SECRET));
    ok(&m, Tool::BrowserNavigate, json!({ "url": a("/xo") })).await;
    ok(&m, Tool::BrowserWait, json!({ "ms": 1000 })).await;
    assert_eq!(js(&m, "document.title").await, json!("blocked"));
    let pings2 = log_b
        .lock()
        .unwrap()
        .iter()
        .filter(|p| *p == "/ping")
        .count();
    assert_eq!(pings2, 1, "the fetch to B left the browser after the fill");
    // The main frame is locked too.
    let o = call(
        &m,
        Tool::BrowserNavigate,
        json!({ "url": format!("http://127.0.0.1:{pb}/") }),
    )
    .await;
    assert_eq!(code(&o).as_deref(), Some("browser.locked_after_fill"));
    // A link click to B is refused by the request hook.
    let o = ok(
        &m,
        Tool::BrowserScript,
        json!({ "expression": format!("location.href='http://127.0.0.1:{pb}/';1") }),
    )
    .await;
    drop(o);
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(
        !log_b.lock().unwrap().iter().any(|p| p == "/"),
        "B's page loaded after the fill"
    );

    // The nested worker's fetch is decided by the context's rules too.
    let nested = log_b
        .lock()
        .unwrap()
        .iter()
        .filter(|p| *p == "/nested")
        .count();
    ok(&m, Tool::BrowserNavigate, json!({ "url": a("/worker") })).await;
    ok(&m, Tool::BrowserWait, json!({ "ms": 1500 })).await;
    assert_eq!(js(&m, "document.title").await, json!("w:blocked"));
    let nested2 = log_b
        .lock()
        .unwrap()
        .iter()
        .filter(|p| *p == "/nested")
        .count();
    assert_eq!(
        nested, nested2,
        "a nested worker's fetch left after the fill"
    );
    // A redirect hop to B is paused and refused too.
    let _ = call(&m, Tool::BrowserNavigate, json!({ "url": a("/redir") })).await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(log_a.lock().unwrap().iter().any(|p| p == "/redir"));
    assert!(
        !log_b.lock().unwrap().iter().any(|p| p == "/fromredir"),
        "the redirect hop left"
    );

    // The owner drives: the agent waits.
    assert!(m.set_driver(LANE, SESSION, Driver::Human));
    let o = call(&m, Tool::BrowserSnapshot, json!({})).await;
    assert_eq!(code(&o).as_deref(), Some("browser.human_driving"));
    assert!(m.set_driver(LANE, SESSION, Driver::None));

    // Idle shutdown: the context after 5 min, the browser 1 min later.
    let now = Instant::now();
    m.sweep(now + Duration::from_secs(5 * 60 + 1));
    assert_eq!(m.context_count(), 0);
    m.sweep(now + Duration::from_secs(5 * 60 + 62));
    until("the browser exits", 15, || !m.is_running()).await;
    until("the profile is removed", 15, || !profile.exists()).await;
    until("no msedge left", 15, || edge_processes_with(&dir) == 0).await;

    // Kill on drop: a new start, then the manager goes.
    let mut o = call(&m, Tool::BrowserNavigate, json!({ "url": a("/page2") })).await;
    if code(&o).as_deref() == Some("browser.timeout") {
        o = call(&m, Tool::BrowserNavigate, json!({ "url": a("/page2") })).await;
    }
    assert!(!o.is_error, "{}", o.text);
    assert!(edge_processes_with(&dir) > 0);
    drop(m);
    until("no msedge after drop", 15, || {
        edge_processes_with(&dir) == 0
    })
    .await;
    until("no profile after drop", 15, || {
        std::fs::read_dir(&dir).map_or(true, |rd| rd.flatten().next().is_none())
    })
    .await;
    println!("A served: {:?}", log_a.lock().unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}

// ---- Step 5: the credential fill against the real Edge ---------------------------------------

const USER: &str = "live-USER-marker";
const PASS: &str = "live-PASS-marker!7";

/// A backend that always allows the one site (the phone approval and the store are the
/// product's; here only the page checks, the lock and the masking are under test).
struct OneSite {
    site: String,
    also_allow: Vec<Origin>,
    audits: Mutex<Vec<String>>,
}

impl bridge_daemon::browser::cred::CredBackend for OneSite {
    fn list(
        &self,
        _caller: Arc<Binding>,
    ) -> bridge_daemon::browser::engine::BoxFut<
        '_,
        Result<
            Vec<bridge_daemon::browser::cred::SiteSummary>,
            bridge_daemon::browser::cred::CredRefusal,
        >,
    > {
        let s = bridge_daemon::browser::cred::SiteSummary {
            id: "site-00112233445566778899aabbccddeeff".into(),
            label: "Live".into(),
            origins: vec![self.site.clone()],
        };
        Box::pin(async move { Ok(vec![s]) })
    }

    fn prepare(
        &self,
        _caller: Arc<Binding>,
        site: String,
        field: bridge_daemon::mcp::browser_tools::CredField,
    ) -> bridge_daemon::browser::engine::BoxFut<
        '_,
        Result<bridge_daemon::browser::cred::FillPlan, bridge_daemon::browser::cred::CredRefusal>,
    > {
        use bridge_daemon::mcp::browser_tools::CredField;
        // `site`: one origin entry or several, comma-separated.
        let patterns: Vec<_> = self
            .site
            .split(',')
            .map(|s| bridge_browser::origin::SitePattern::parse_with(s, true).unwrap())
            .collect();
        let also = self.also_allow.clone();
        Box::pin(async move {
            Ok(bridge_daemon::browser::cred::FillPlan {
                site_id: site,
                sites: patterns,
                also_allow: also,
                http_ok: true,
                value: zeroize::Zeroizing::new(
                    match field {
                        CredField::Username => USER,
                        CredField::Password => PASS,
                    }
                    .to_owned(),
                ),
                secrets: vec![
                    zeroize::Zeroizing::new(USER.to_owned()),
                    zeroize::Zeroizing::new(PASS.to_owned()),
                ],
            })
        })
    }

    fn finished(&self, _caller: &Binding, r: bridge_daemon::browser::cred::FillResult<'_>) {
        self.audits.lock().unwrap().push(format!(
            "site={} field={:?} origin={:?} refused={:?}",
            r.site_id, r.field, r.origin, r.refused
        ));
    }
}

fn no_value(o: &ToolOutcome) {
    let all = format!("{} {:?}", o.text, o.structured);
    assert!(
        !all.contains(USER) && !all.contains(PASS),
        "a value is in a result: {all}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "starts the real system Edge"]
async fn credential_fill_on_the_real_edge() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_test_writer()
        .try_init();
    // B: listed before the fill (a WebSocket to it opens), not allowed after it.
    let (pb, log_b) = serve(|path, _| match path {
        "/frame" => {
            html(r#"<title>frame</title><input id="fp" type="password" aria-label="FramePass">"#)
        }
        _ => html("<title>B</title>"),
    });
    let (pa, _log_a) = serve(move |path, _| match path {
        "/login" => html(&format!(
            r#"<!doctype html><title>Login</title>
<input id="u" aria-label="User" autocomplete="username">
<input id="p" type="password" aria-label="Pass">
<input id="t" type="text" aria-label="Plain">
<input id="h" type="password" aria-label="Covered" style="position:absolute;top:300px;left:10px">
<div style="position:absolute;top:290px;left:0;width:400px;height:60px;background:#fff">cover</div>
<iframe id="f" src="http://127.0.0.1:{pb}/frame" style="position:absolute;top:400px;width:300px;height:80px"></iframe>
<script>
function ws(){{const s=new WebSocket('ws://127.0.0.1:{pb}/ws');
s.onopen=()=>{{document.title='ws:open';s.close()}};s.onerror=()=>document.title='ws:blocked';}}
</script>"#
        )),
        _ => html("<title>A</title>"),
    });
    let a = |p: &str| format!("http://127.0.0.1:{pa}{p}");
    let dir: PathBuf =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("agettalk-browser-cred-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let m = BrowserManager::new(
        Arc::new(CdpEngine::default()),
        dir.clone(),
        Limits {
            tick: Duration::from_secs(3600),
            ..Limits::default()
        },
    );
    m.set_live_probe(Arc::new(|_, _| true));
    let listed = |p: u16| Origin::of_page(&format!("http://127.0.0.1:{p}/")).unwrap();
    m.set_owner_listed(OwnerListed {
        origins: vec![listed(pa), listed(pb)],
    });
    let backend = Arc::new(OneSite {
        site: format!("http://127.0.0.1:{pa}"),
        also_allow: Vec::new(),
        audits: Mutex::default(),
    });
    m.set_cred_backend(backend.clone());
    let fill =
        |field: &str| json!({ "site": "site-00112233445566778899aabbccddeeff", "field": field });

    let mut o = call(&m, Tool::BrowserNavigate, json!({ "url": a("/login") })).await;
    if code(&o).as_deref() == Some("browser.timeout") {
        o = call(&m, Tool::BrowserNavigate, json!({ "url": a("/login") })).await;
    }
    assert!(!o.is_error, "{}", o.text);
    let o = ok(&m, Tool::BrowserListSites, json!({})).await;
    assert!(
        o.text.contains("site-00112233445566778899aabbccddeeff"),
        "{}",
        o.text
    );

    // Before the fill a WebSocket to B reaches it (the test server does not upgrade it, so the
    // page sees an error either way: the server's log tells).
    let ws_seen = || log_b.lock().unwrap().iter().filter(|p| *p == "/ws").count();
    js(&m, "ws(),1").await;
    ok(&m, Tool::BrowserWait, json!({ "ms": 1000 })).await;
    assert_eq!(ws_seen(), 1, "the WebSocket handshake reached B before the fill");

    let snap = body(&ok(&m, Tool::BrowserSnapshot, json!({})).await);
    let user = find_ref(&snap, "textbox", "User");
    let pass = find_ref(&snap, "textbox", "Pass");
    let plain = find_ref(&snap, "textbox", "Plain");

    // A password into a text field: refused, nothing typed.
    ok(&m, Tool::BrowserFocus, json!({ "ref": plain })).await;
    let o = call(&m, Tool::BrowserFillCredential, fill("password")).await;
    println!("password into text: {:?}", code(&o));
    assert_eq!(code(&o).as_deref(), Some("browser.cred_field_type"));
    assert_eq!(
        js(&m, "document.getElementById('t').value").await,
        json!("")
    );

    // Covered by another element: refused.
    js(&m, "document.getElementById('h').focus(),1").await;
    let o = call(&m, Tool::BrowserFillCredential, fill("password")).await;
    println!("covered: {:?}", code(&o));
    assert_eq!(code(&o).as_deref(), Some("browser.cred_hidden"));
    assert_eq!(
        js(&m, "document.getElementById('h').value").await,
        json!("")
    );

    // Inside a frame: refused.
    js(&m, "document.getElementById('f').focus(),1").await;
    let o = call(&m, Tool::BrowserFillCredential, fill("password")).await;
    println!("frame: {:?}", code(&o));
    assert!(o.is_error);
    assert!(
        code(&o).is_some_and(|c| c.starts_with("browser.cred_")),
        "{:?}",
        code(&o)
    );

    // Success: the user name, then the password.
    ok(&m, Tool::BrowserFocus, json!({ "ref": user })).await;
    let o = ok(&m, Tool::BrowserFillCredential, fill("username")).await;
    no_value(&o);
    ok(&m, Tool::BrowserFocus, json!({ "ref": pass })).await;
    let o = ok(&m, Tool::BrowserFillCredential, fill("password")).await;
    no_value(&o);
    let n = js(
        &m,
        "[document.getElementById('u').value.length,document.getElementById('p').value.length]",
    )
    .await;
    assert_eq!(n, json!([USER.len(), PASS.len()]));
    // The values never come back: script results, snapshots, the screenshot is PNG (masked).
    let o = ok(&m, Tool::BrowserScript, json!({ "expression": "document.getElementById('u').value+'|'+document.getElementById('p').value" })).await;
    no_value(&o);
    let o = ok(&m, Tool::BrowserSnapshot, json!({ "mode": "text" })).await;
    no_value(&o);
    let o = ok(&m, Tool::BrowserScreenshot, json!({})).await;
    assert!(
        o.image.as_ref().unwrap().base64.starts_with("iVBOR"),
        "masked PNG"
    );

    // After the fill: a WebSocket to B no longer connects (the context's proxy cuts it).
    let before = log_b
        .lock()
        .unwrap()
        .iter()
        .filter(|p| *p == "CONN")
        .count();
    js(&m, "ws(),1").await;
    ok(&m, Tool::BrowserWait, json!({ "ms": 1500 })).await;
    assert_eq!(js(&m, "document.title").await, json!("ws:blocked"));
    let after = log_b
        .lock()
        .unwrap()
        .iter()
        .filter(|p| *p == "CONN")
        .count();
    assert_eq!(before, after, "a connection to B after the fill");
    assert_eq!(ws_seen(), 1, "the WebSocket handshake reached B after the fill");

    // A wrong origin: on B's page the site (A) does not match.
    let o = call(
        &m,
        Tool::BrowserNavigate,
        json!({ "url": format!("http://127.0.0.1:{pb}/frame") }),
    )
    .await;
    assert_eq!(code(&o).as_deref(), Some("browser.locked_after_fill"));
    let audits = backend.audits.lock().unwrap().clone();
    println!("audits: {audits:#?}");
    assert!(
        audits
            .iter()
            .all(|a| !a.contains(USER) && !a.contains(PASS))
    );
    assert_eq!(
        audits.iter().filter(|a| a.contains("refused=None")).count(),
        2
    );
    drop(m);
    until("no msedge after drop", 15, || {
        edge_processes_with(&dir) == 0
    })
    .await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "starts the real system Edge"]
async fn credential_fill_refuses_a_wrong_origin_on_the_real_edge() {
    let (pa, _) =
        serve(|_, _| html(r#"<title>A</title><input id="p" type="password" aria-label="Pass">"#));
    let (pb, _) = serve(|_, _| html("<title>B</title>"));
    let dir: PathBuf =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("agettalk-browser-cred2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let m = BrowserManager::new(
        Arc::new(CdpEngine::default()),
        dir.clone(),
        Limits::default(),
    );
    m.set_live_probe(Arc::new(|_, _| true));
    let listed = |p: u16| Origin::of_page(&format!("http://127.0.0.1:{p}/")).unwrap();
    m.set_owner_listed(OwnerListed {
        origins: vec![listed(pa), listed(pb)],
    });
    // The site is B; the page is A.
    m.set_cred_backend(Arc::new(OneSite {
        site: format!("http://127.0.0.1:{pb}"),
        also_allow: Vec::new(),
        audits: Mutex::default(),
    }));
    let url = format!("http://127.0.0.1:{pa}/");
    let mut o = call(&m, Tool::BrowserNavigate, json!({ "url": url })).await;
    if code(&o).as_deref() == Some("browser.timeout") {
        o = call(&m, Tool::BrowserNavigate, json!({ "url": url })).await;
    }
    assert!(!o.is_error, "{}", o.text);
    let snap = body(&ok(&m, Tool::BrowserSnapshot, json!({})).await);
    let pass = find_ref(&snap, "textbox", "Pass");
    ok(&m, Tool::BrowserFocus, json!({ "ref": pass })).await;
    let o = call(
        &m,
        Tool::BrowserFillCredential,
        json!({ "site": "site-00112233445566778899aabbccddeeff", "field": "password" }),
    )
    .await;
    assert_eq!(code(&o).as_deref(), Some("browser.cred_origin"));
    assert_eq!(
        js(&m, "document.getElementById('p').value").await,
        json!("")
    );
    drop(m);
    until("no msedge after drop", 15, || {
        edge_processes_with(&dir) == 0
    })
    .await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// A tiny HTTPS/1.0 server with a self-signed certificate for 127.0.0.1 (no browser trusts it).
/// The log has "TLS" per finished handshake and every request path.
fn serve_tls(route: impl Fn(&str) -> (String, String) + Send + Sync + 'static) -> (u16, Log) {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let tls = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .unwrap(),
    );
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let log: Log = Arc::default();
    let route = Arc::new(route);
    let lg = log.clone();
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let (route, lg, tls) = (route.clone(), lg.clone(), tls.clone());
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                let conn = rustls::ServerConnection::new(tls).unwrap();
                let mut s = rustls::StreamOwned::new(conn, s);
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                lg.lock().unwrap().push("TLS".into());
                let head = String::from_utf8_lossy(&buf).to_string();
                let path = head.split_whitespace().nth(1).unwrap_or("/").to_owned();
                lg.lock().unwrap().push(path.clone());
                let (headers, body) = route(&path);
                let resp = format!(
                    "HTTP/1.0 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
            });
        }
    });
    (port, log)
}

/// Review fixes A4–A7 on the real Edge: a `#/login` route fills (the frame tree's URL has no
/// fragment); screenshots stay masked after the filled field is gone (navigated away); a
/// certificate warning can not be pressed through (`thisisunsafe`, a script, a click) and no
/// login is filled on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "starts the real system Edge"]
async fn credential_fill_hash_routes_and_certificate_errors_on_the_real_edge() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_test_writer()
        .try_init();
    let (pa, _) = serve(|path, _| match path {
        "/app" => html(r#"<!doctype html><title>App</title><input id="p" type="password" aria-label="Pass">"#),
        _ => html("<title>Next</title><p>no fields</p>"),
    });
    let (pt, log_t) = serve_tls(|_| {
        html(r#"<!doctype html><title>Secure</title><input id="p" type="password" aria-label="Pass">"#)
    });
    let dir: PathBuf = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("agettalk-browser-cred3-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let m = BrowserManager::new(
        Arc::new(CdpEngine::default()),
        dir.clone(),
        Limits {
            tick: Duration::from_secs(3600),
            ..Limits::default()
        },
    );
    m.set_live_probe(Arc::new(|_, _| true));
    m.set_owner_listed(OwnerListed {
        origins: vec![
            Origin::of_page(&format!("http://127.0.0.1:{pa}/")).unwrap(),
            Origin::of_page(&format!("https://127.0.0.1:{pt}/")).unwrap(),
        ],
    });
    let fill = json!({ "site": "site-00112233445566778899aabbccddeeff", "field": "password" });

    // One site with both origins.
    m.set_cred_backend(Arc::new(OneSite {
        site: format!("https://127.0.0.1:{pt},http://127.0.0.1:{pa}"),
        also_allow: Vec::new(),
        audits: Mutex::default(),
    }));
    // --- The certificate warning first (nothing filled yet, so the context is not locked).
    let url = format!("https://127.0.0.1:{pt}/login");
    let mut o = call(&m, Tool::BrowserNavigate, json!({ "url": url })).await;
    if code(&o).as_deref() == Some("browser.timeout") {
        o = call(&m, Tool::BrowserNavigate, json!({ "url": url })).await;
    }
    println!("navigate to the bad certificate: error={} {}", o.is_error, o.text);
    let snap = call(&m, Tool::BrowserSnapshot, json!({})).await;
    println!("interstitial snapshot: {}", snap.text.chars().take(1500).collect::<String>());
    let refused = |o: &ToolOutcome| o.is_error && o.text.contains("certificate");
    let o = call(&m, Tool::BrowserScript, json!({ "expression": "location.href" })).await;
    assert!(refused(&o), "a script ran on the warning: {}", o.text);
    for k in "thisisunsafe".chars() {
        let o = call(&m, Tool::BrowserPressKey, json!({ "key": k.to_string() })).await;
        assert!(refused(&o), "a key went to the warning: {}", o.text);
    }
    let o = call(&m, Tool::BrowserType, json!({ "text": "thisisunsafe" })).await;
    assert!(refused(&o), "text went to the warning: {}", o.text);
    let o = call(&m, Tool::BrowserClick, json!({ "x": 640, "y": 400 })).await;
    assert!(refused(&o), "a click went to the warning: {}", o.text);
    let o = call(&m, Tool::BrowserFillCredential, fill.clone()).await;
    println!("fill on the warning: {:?}", code(&o));
    assert!(code(&o).is_some_and(|c| c.starts_with("browser.cred_")), "{o:?}");
    ok(&m, Tool::BrowserWait, json!({ "ms": 1000 })).await;
    let served = log_t.lock().unwrap().clone();
    assert!(!served.iter().any(|p| p == "/login"), "the warning was pressed through: {served:?}");
    // A screenshot of the warning is given (nothing of a page to mask).
    let o = call(&m, Tool::BrowserScreenshot, json!({})).await;
    assert!(!o.is_error, "{}", o.text);

    // --- A `#/login` route on the http site.
    ok(
        &m,
        Tool::BrowserNavigate,
        json!({ "url": format!("http://127.0.0.1:{pa}/app#/login") }),
    )
    .await;
    let snap = body(&ok(&m, Tool::BrowserSnapshot, json!({})).await);
    let pass = find_ref(&snap, "textbox", "Pass");
    ok(&m, Tool::BrowserFocus, json!({ "ref": pass })).await;
    js(&m, "document.getElementById('p').value='old-text',1").await;
    let o = ok(&m, Tool::BrowserFillCredential, fill.clone()).await;
    no_value(&o);
    // The old text was replaced, not added to.
    assert_eq!(
        js(&m, "document.getElementById('p').value.length").await,
        json!(PASS.len())
    );
    let o = ok(&m, Tool::BrowserScreenshot, json!({})).await;
    assert!(o.image.as_ref().unwrap().base64.starts_with("iVBOR"), "masked PNG");
    // Away from the page (same site, the lock lets it): the filled field is gone, the
    // screenshot is still given.
    ok(
        &m,
        Tool::BrowserNavigate,
        json!({ "url": format!("http://127.0.0.1:{pa}/next") }),
    )
    .await;
    let o = ok(&m, Tool::BrowserScreenshot, json!({})).await;
    assert!(o.image.is_some());
    drop(m);
    until("no msedge after drop", 15, || edge_processes_with(&dir) == 0).await;
    let _ = std::fs::remove_dir_all(&dir);
}

// ---- Step 6: the live view against the real Edge ---------------------------------------------

/// The rooms' side for the live view: one device, its right switchable, every send recorded.
struct LivePort {
    may: std::sync::atomic::AtomicBool,
    sent: Mutex<Vec<(String, &'static str, Value)>>,
}

impl bridge_daemon::browser::live::ViewPort for LivePort {
    fn enabled(&self) -> bool {
        true
    }
    fn may_view(&self, device: &str, group: &str) -> bool {
        device == "dev" && group == "g-live" && self.may.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn state_watchers(&self, _group: &str) -> Vec<String> {
        Vec::new()
    }
    fn send(&self, device: &str, kind: &'static str, _group: &str, payload: Value) -> bool {
        self.sent
            .lock()
            .unwrap()
            .push((device.to_owned(), kind, payload));
        true
    }
    fn online(&self, _device: &str) -> bool {
        true
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "starts the real system Edge"]
async fn live_view_on_the_real_edge() {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_test_writer()
        .try_init();
    let (pa, _) = serve(|_, _| {
        html(
            r#"<!doctype html><title>View</title><h1>Live view</h1>
<input id="p" type="password" aria-label="Pass" value="visible-pass-123">
<p id="n">0</p>
<script>let i=0;setInterval(()=>{document.getElementById('n').textContent=String(++i)},200);</script>"#,
        )
    });
    let dir: PathBuf = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("agettalk-browser-view-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let m = BrowserManager::new(
        Arc::new(CdpEngine::default()),
        dir.clone(),
        Limits {
            tick: Duration::from_secs(3600),
            ..Limits::default()
        },
    );
    m.set_live_probe(Arc::new(|_, _| true));
    m.set_room_probes(
        Arc::new(|_: &str| Some("g-live".into())),
        Arc::new(|_: &str| true),
    );
    let port = Arc::new(LivePort {
        may: std::sync::atomic::AtomicBool::new(true),
        sent: Mutex::default(),
    });
    let hub = m.live_hub().clone();
    hub.set_port(port.clone());
    m.set_owner_listed(OwnerListed {
        origins: vec![Origin::of_page(&format!("http://127.0.0.1:{pa}/")).unwrap()],
    });
    let url = format!("http://127.0.0.1:{pa}/");
    let mut o = call(&m, Tool::BrowserNavigate, json!({ "url": url })).await;
    if code(&o).as_deref() == Some("browser.timeout") {
        o = call(&m, Tool::BrowserNavigate, json!({ "url": url })).await;
    }
    assert!(!o.is_error, "{}", o.text);

    // Open: the state names the origin only.
    let st = hub.open("dev", "g-live", "a").expect("a view");
    println!("open: {st}");
    assert_ne!(st["state"], "off");
    assert_eq!(st["origin"], format!("http://127.0.0.1:{pa}"));

    // Frames come (the counter keeps the page changing), each masked (a password with a value).
    let frames = || -> Vec<Value> {
        port.sent
            .lock()
            .unwrap()
            .iter()
            .filter(|(d, k, _)| d == "dev" && *k == "browser.frame")
            .map(|(_, _, p)| p.clone())
            .collect()
    };
    let end = Instant::now() + Duration::from_secs(20);
    let mut seen = 0;
    while seen < 3 {
        assert!(Instant::now() < end, "no frames from the screencast");
        tokio::time::sleep(Duration::from_millis(200)).await;
        let f = frames();
        if f.len() > seen {
            seen = f.len();
            let last = f.last().unwrap();
            hub.ack("dev", "g-live", "a", last["frameId"].as_u64().unwrap());
        }
    }
    for f in frames() {
        assert_eq!(f["masked"], true, "the password field is painted over");
        let jpeg = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            f["jpeg"].as_str().unwrap(),
        )
        .unwrap();
        assert!(jpeg.len() <= bridge_daemon::browser::live::MAX_JPEG_BYTES);
        let (w, h) = bridge_browser::jpeg::dimensions(&jpeg).expect("a JPEG");
        assert_eq!((u64::from(w), u64::from(h)), (f["w"].as_u64().unwrap(), f["h"].as_u64().unwrap()));
    }

    // The right goes: a last `off` (nothing of the page), then no more frames.
    port.may.store(false, std::sync::atomic::Ordering::SeqCst);
    until("off after the right went", 5, || {
        port.sent.lock().unwrap().iter().any(|(d, k, p)| {
            d == "dev" && *k == "browser.state" && p["state"] == "off" && p.get("origin").is_none()
        })
    })
    .await;
    let n = frames().len();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(frames().len(), n, "no frame after the view ended");
    drop(m);
    until("no msedge after drop", 15, || edge_processes_with(&dir) == 0).await;
    let _ = std::fs::remove_dir_all(&dir);
}
