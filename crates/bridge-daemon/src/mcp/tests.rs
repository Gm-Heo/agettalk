//! SEC-MCP-01..08 at the HTTP level (router `oneshot`, the peer address set like the accept loop
//! does), plus one round trip over a real loopback socket.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

use super::auth::tests::binding;
use super::tools::*;
use super::*;

const PORT: u16 = 47_123;

// ---- Fixture ----------------------------------------------------------------------------------

#[derive(Default)]
struct Flags {
    off: Mutex<BTreeSet<String>>,
}

impl Flags {
    fn set(&self, f: &str, on: bool) {
        let mut g = self.off.lock().unwrap();
        if on {
            g.remove(f);
        } else {
            g.insert(f.to_owned());
        }
    }
}

impl FeatureGate for Flags {
    fn enabled(&self, f: &str) -> bool {
        !self.off.lock().unwrap().contains(f)
    }
}

#[derive(Default)]
struct RecordingAudit(Mutex<Vec<McpAuditEvent>>);

impl McpAudit for RecordingAudit {
    fn record(&self, e: McpAuditEvent) {
        self.0.lock().unwrap().push(e);
    }
}

impl RecordingAudit {
    fn events(&self) -> Vec<McpAuditEvent> {
        self.0.lock().unwrap().clone()
    }
}

#[derive(Default)]
struct TestBackend {
    calls: Mutex<Vec<(&'static str, String)>>,
    entered: AtomicUsize,
    /// When set, every call waits for a permit.
    hold: Option<Arc<tokio::sync::Semaphore>>,
    sleep: Option<Duration>,
}

impl TestBackend {
    fn run(&self, tool: &'static str, caller: Arc<Binding>) -> ToolFuture<'_> {
        Box::pin(async move {
            self.calls
                .lock()
                .unwrap()
                .push((tool, caller.agent_id.clone()));
            self.entered.fetch_add(1, Ordering::SeqCst);
            if let Some(h) = &self.hold {
                let _p = h.acquire().await;
            }
            if let Some(d) = self.sleep {
                tokio::time::sleep(d).await;
            }
            ToolOutcome::ok(
                "done",
                Some(json!({"agentId": caller.agent_id, "projectId": caller.project_id})),
            )
        })
    }

    fn calls(&self) -> Vec<(&'static str, String)> {
        self.calls.lock().unwrap().clone()
    }
}

impl ToolBackend for TestBackend {
    fn list_agents(&self, c: Arc<Binding>, _: NoArgs) -> ToolFuture<'_> {
        self.run("list_agents", c)
    }
    fn list_projects(&self, c: Arc<Binding>, _: NoArgs) -> ToolFuture<'_> {
        self.run("list_projects", c)
    }
    fn send_message(&self, c: Arc<Binding>, _: SendMessageArgs) -> ToolFuture<'_> {
        self.run("send_message", c)
    }
    fn get_messages(&self, c: Arc<Binding>, _: GetMessagesArgs) -> ToolFuture<'_> {
        self.run("get_messages", c)
    }
    fn delegate_task(&self, c: Arc<Binding>, _: DelegateTaskArgs) -> ToolFuture<'_> {
        self.run("delegate_task", c)
    }
    fn ask_agent(&self, c: Arc<Binding>, _: AskAgentArgs) -> ToolFuture<'_> {
        self.run("ask_agent", c)
    }
    fn request_review(&self, c: Arc<Binding>, _: RequestReviewArgs) -> ToolFuture<'_> {
        self.run("request_review", c)
    }
    fn get_task_status(&self, c: Arc<Binding>, _: TaskIdArgs) -> ToolFuture<'_> {
        self.run("get_task_status", c)
    }
    fn get_task_result(&self, c: Arc<Binding>, _: TaskIdArgs) -> ToolFuture<'_> {
        self.run("get_task_result", c)
    }
    fn schedule_task(&self, c: Arc<Binding>, _: ScheduleTaskArgs) -> ToolFuture<'_> {
        self.run("schedule_task", c)
    }
    fn request_approval(&self, c: Arc<Binding>, _: RequestApprovalArgs) -> ToolFuture<'_> {
        self.run("request_approval", c)
    }
    fn get_approval_result(&self, c: Arc<Binding>, _: ApprovalResultArgs) -> ToolFuture<'_> {
        self.run("get_approval_result", c)
    }
    fn say_to(&self, c: Arc<Binding>, _: SayToArgs) -> ToolFuture<'_> {
        self.run("say_to", c)
    }
    fn send_image(&self, c: Arc<Binding>, _: SendImageArgs) -> ToolFuture<'_> {
        self.run("send_image", c)
    }
}

struct Fx {
    app: Router,
    state: Arc<McpState>,
    flags: Arc<Flags>,
    audit: Arc<RecordingAudit>,
    backend: Arc<TestBackend>,
    locked: Arc<AtomicBool>,
}

fn fx() -> Fx {
    fx_with(TestBackend::default(), McpLimits::default())
}

fn fx_with(backend: TestBackend, limits: McpLimits) -> Fx {
    let flags = Arc::new(Flags::default());
    let audit = Arc::new(RecordingAudit::default());
    let backend = Arc::new(backend);
    let locked = Arc::new(AtomicBool::new(false));
    let probe = {
        let l = locked.clone();
        Arc::new(move || l.load(Ordering::SeqCst)) as crate::pairing_http::LockProbe
    };
    let state = Arc::new(McpState::new(
        Arc::new(TokenRegistry::new()),
        flags.clone(),
        backend.clone(),
        audit.clone(),
        probe,
    ));
    Fx {
        app: http::router(PORT, state.clone(), limits),
        state,
        flags,
        audit,
        backend,
        locked,
    }
}

impl Fx {
    fn token(&self, agent: &str) -> Token {
        self.state.registry().issue(binding(agent, "s1")).unwrap()
    }
}

type Headers = Vec<(String, String)>;

fn headers(token: Option<&str>) -> Headers {
    let mut h = vec![
        ("host".to_owned(), format!("127.0.0.1:{PORT}")),
        ("content-type".to_owned(), "application/json".to_owned()),
        (
            "accept".to_owned(),
            "application/json, text/event-stream".to_owned(),
        ),
    ];
    if let Some(t) = token {
        h.push(("authorization".to_owned(), format!("Bearer {t}")));
    }
    h
}

fn set(mut h: Headers, name: &str, value: &str) -> Headers {
    h.retain(|(n, _)| n != name);
    h.push((name.to_owned(), value.to_owned()));
    h
}

fn add(mut h: Headers, name: &str, value: &str) -> Headers {
    h.push((name.to_owned(), value.to_owned()));
    h
}

fn without(mut h: Headers, name: &str) -> Headers {
    h.retain(|(n, _)| n != name);
    h
}

fn build(
    method: &str,
    path: &str,
    hs: &Headers,
    body: impl Into<Body>,
    peer: Option<&str>,
) -> Request<Body> {
    let mut b = Request::builder().method(method).uri(path);
    for (n, v) in hs {
        b = b.header(n.as_str(), v.as_str());
    }
    let mut r = b.body(body.into()).unwrap();
    if let Some(p) = peer {
        r.extensions_mut()
            .insert(crate::server::PeerIp(p.parse().unwrap()));
    }
    r
}

fn local(hs: &Headers, body: impl Into<Body>) -> Request<Body> {
    build("POST", "/mcp", hs, body, Some("127.0.0.1"))
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let r = tokio::time::timeout(Duration::from_secs(30), app.clone().oneshot(req))
        .await
        .expect("timed out")
        .unwrap();
    let (p, b) = r.into_parts();
    let bytes = axum::body::to_bytes(b, usize::MAX).await.unwrap();
    (p.status, p.headers, bytes.to_vec())
}

async fn status(app: &Router, req: Request<Body>) -> StatusCode {
    send(app, req).await.0
}

/// A `200` JSON-RPC answer.
async fn rpc(fx: &Fx, token: &str, msg: Value) -> Value {
    let (s, _, b) = send(&fx.app, local(&headers(Some(token)), msg.to_string())).await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
    serde_json::from_slice(&b).unwrap()
}

fn ping() -> String {
    json!({"jsonrpc":"2.0","id":1,"method":"ping"}).to_string()
}

fn call(name: &str, args: Value) -> Value {
    json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":name,"arguments":args}})
}

fn valid_args(t: Tool) -> Value {
    match t {
        Tool::ListAgents | Tool::ListProjects => json!({}),
        Tool::SendMessage => json!({"text":"hi"}),
        Tool::GetMessages => json!({"limit":10}),
        Tool::DelegateTask => {
            json!({"target":"b","project":"p","instruction":"do it","mode":"rw","idempotencyKey":"k1"})
        }
        Tool::AskAgent => {
            json!({"target":"b","project":"p","instruction":"why?","idempotencyKey":"k2"})
        }
        Tool::RequestReview => json!({"target":"b","project":"p","subject":"the change"}),
        Tool::GetTaskStatus | Tool::GetTaskResult => json!({"taskId":"t1"}),
        Tool::ScheduleTask => {
            json!({"instruction":"run tests","recurrence":{"kind":"daily","at":"03:00"}})
        }
        Tool::RequestApproval => json!({"title":"t","detail":"d"}),
        Tool::GetApprovalResult => json!({"cardId":"cfm-1"}),
        Tool::SayTo => json!({"to":"@b","text":"what do you think?"}),
        Tool::SendImage => json!({"path":"out/chart.png","caption":"chart"}),
        Tool::BrowserNavigate => json!({"url":"https://example.com/"}),
        Tool::BrowserHistory => json!({"action":"back"}),
        Tool::BrowserSnapshot => json!({"mode":"text"}),
        Tool::BrowserClick => json!({"ref":"n1"}),
        Tool::BrowserFocus => json!({"ref":"n1"}),
        Tool::BrowserType => json!({"text":"hello"}),
        Tool::BrowserPressKey => json!({"key":"Enter"}),
        Tool::BrowserScroll => json!({"dy":200}),
        Tool::BrowserSelect => json!({"ref":"n1","value":"a"}),
        Tool::BrowserWait => json!({"ms":10}),
        Tool::BrowserTabs => json!({"action":"list"}),
        Tool::BrowserScript => json!({"expression":"1+1"}),
        Tool::BrowserFillCredential => {
            json!({"site":"site-00112233445566778899aabbccddeeff","field":"password"})
        }
        Tool::BrowserScreenshot | Tool::BrowserClose | Tool::BrowserListSites => json!({}),
        Tool::DesktopScreenshot => json!({}),
        Tool::DesktopClick => json!({"x":10,"y":20}),
        Tool::DesktopType => json!({"text":"hello"}),
        Tool::DesktopPressKey => json!({"key":"Ctrl+L"}),
        Tool::DesktopScroll => json!({"x":10,"y":20,"notches":3}),
        Tool::DesktopWait => json!({"ms":10}),
        Tool::DesktopRun => json!({"command":"dir","shell":"cmd"}),
        Tool::DesktopJobOutput => json!({"jobId":1,"since":0}),
        Tool::DesktopJobKill => json!({"jobId":1}),
        Tool::DesktopOpen => json!({"target":"notepad.exe"}),
        Tool::DesktopProcesses | Tool::DesktopWindows => json!({}),
        Tool::DesktopProcessKill => json!({"pid":4}),
        Tool::DesktopFileRead => json!({"path":"C:\\a.txt"}),
        Tool::DesktopFileWrite => json!({"path":"C:\\a.txt","content":"hi"}),
        Tool::DesktopFileEdit => json!({"path":"C:\\a.txt","old":"a","new":"b"}),
        Tool::DesktopFileList => json!({"path":"C:\\"}),
        Tool::DesktopFileOp => json!({"op":"mkdir","path":"C:\\x"}),
        Tool::DesktopWindow => json!({"window":1,"action":"focus"}),
        Tool::DesktopUiTree => json!({"window":1}),
        Tool::DesktopUiAct => json!({"window":1,"ref":"e1","action":"invoke"}),
        Tool::DesktopPageRead => json!({"mode":"links"}),
        Tool::DesktopFileTransfer => {
            json!({"direction":"fromVm","name":"a.txt","vmPath":"C:\\a.txt"})
        }
        Tool::DesktopListSites => json!({}),
        Tool::DesktopFillCredential => {
            json!({"site":"site-00112233445566778899aabbccddeeff","field":"username"})
        }
    }
}

fn tool_names(list: &Value) -> Vec<String> {
    list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_owned())
        .collect()
}

async fn wait_entered(b: &TestBackend, n: usize) {
    tokio::time::timeout(Duration::from_secs(10), async {
        while b.entered.load(Ordering::SeqCst) < n {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("backend not reached");
}

// ---- SEC-MCP-01 -------------------------------------------------------------------------------

#[tokio::test]
async fn sec_mcp_01_non_loopback_refused() {
    let fx = fx();
    let t = fx.token("a");
    let hs = headers(Some(t.expose()));
    for peer in [
        "192.168.0.5",
        "10.0.0.1",
        "203.0.113.9",
        "::ffff:192.168.0.5",
        "fe80::1",
    ] {
        let r = build("POST", "/mcp", &hs, ping(), Some(peer));
        assert_eq!(status(&fx.app, r).await, StatusCode::FORBIDDEN, "{peer}");
    }
    // No peer address at all (never from the accept loop): refused too.
    let r = build("POST", "/mcp", &hs, ping(), None);
    assert_eq!(status(&fx.app, r).await, StatusCode::FORBIDDEN);
    // IPv6 loopback and an IPv4-mapped loopback are loopback.
    for peer in ["::1", "::ffff:127.0.0.1", "127.0.0.1"] {
        let r = build("POST", "/mcp", &hs, ping(), Some(peer));
        assert_eq!(status(&fx.app, r).await, StatusCode::OK, "{peer}");
    }
    // Refused before authentication: no audit entry, nothing called.
    assert!(fx.audit.events().is_empty());
}

#[tokio::test]
async fn sec_mcp_01_no_fallback_port() {
    let holder = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = holder.local_addr().unwrap().port();
    let fx = fx();
    let cfg = McpConfig {
        port,
        limits: McpLimits::default(),
    };
    match McpServer::start(cfg, fx.state.clone()).await {
        Err(McpError::PortUnavailable { port: p }) => assert_eq!(p, port),
        other => panic!("expected PortUnavailable, got {other:?}"),
    }
    let zero = McpConfig {
        port: 0,
        limits: McpLimits::default(),
    };
    assert!(matches!(
        McpServer::start(zero, fx.state.clone()).await,
        Err(McpError::InvalidPort)
    ));
    drop(holder);
}

// ---- SEC-MCP-02 -------------------------------------------------------------------------------

#[tokio::test]
async fn sec_mcp_02_host_mismatch_403() {
    let fx = fx();
    let t = fx.token("a");
    let base = headers(Some(t.expose()));
    for host in [
        "127.0.0.1:1".to_owned(),
        "127.0.0.1".to_owned(),
        "localhost".to_owned(),
        format!("LOCALHOST:{PORT}"),
        format!("[::1]:{PORT}"),
        format!("127.0.0.2:{PORT}"),
        format!("127.0.0.1:{PORT}.evil.example"),
        format!("127.0.0.1:0{PORT}"),
        format!(" 127.0.0.1:{PORT}"),
    ] {
        let r = local(&set(base.clone(), "host", &host), ping());
        assert_eq!(status(&fx.app, r).await, StatusCode::FORBIDDEN, "{host}");
    }
    let r = local(&without(base.clone(), "host"), ping());
    assert_eq!(status(&fx.app, r).await, StatusCode::FORBIDDEN);
    let two = add(base.clone(), "host", &format!("localhost:{PORT}"));
    assert_eq!(
        status(&fx.app, local(&two, ping())).await,
        StatusCode::FORBIDDEN
    );
    // An absolute-form target naming another authority.
    let r = build(
        "POST",
        &format!("http://evil.example:{PORT}/mcp"),
        &base,
        ping(),
        Some("127.0.0.1"),
    );
    assert_eq!(status(&fx.app, r).await, StatusCode::FORBIDDEN);
    for host in [format!("127.0.0.1:{PORT}"), format!("localhost:{PORT}")] {
        let r = local(&set(base.clone(), "host", &host), ping());
        assert_eq!(status(&fx.app, r).await, StatusCode::OK, "{host}");
    }
}

#[tokio::test]
async fn sec_mcp_02_rebinding_name_refused() {
    let fx = fx();
    let t = fx.token("a");
    // A page on a rebinding name reaching 127.0.0.1, even with a stolen token.
    let hs = set(
        headers(Some(t.expose())),
        "host",
        &format!("rebind.attacker.example:{PORT}"),
    );
    let (s, _, body) = send(
        &fx.app,
        local(&hs, call("list_agents", json!({})).to_string()),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(fx.backend.calls().is_empty());
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["error"]["message"], "forbidden");
}

// ---- SEC-MCP-03 -------------------------------------------------------------------------------

#[tokio::test]
async fn sec_mcp_03_origin_present_403() {
    let fx = fx();
    let t = fx.token("a");
    let base = headers(Some(t.expose()));
    let host_403 = send(&fx.app, local(&set(base.clone(), "host", "x:1"), ping())).await;
    for (name, value) in [
        ("origin", format!("http://127.0.0.1:{PORT}")),
        ("origin", "null".to_owned()),
        ("sec-fetch-site", "cross-site".to_owned()),
        ("sec-fetch-mode", "cors".to_owned()),
        ("sec-fetch-dest", "empty".to_owned()),
        ("sec-fetch-user", "?1".to_owned()),
    ] {
        let got = send(&fx.app, local(&add(base.clone(), name, &value), ping())).await;
        assert_eq!(got.0, StatusCode::FORBIDDEN, "{name}");
        // The same answer as any other 403: nothing says which check failed.
        assert_eq!(got.2, host_403.2, "{name}");
    }
    assert!(fx.audit.events().is_empty());
}

#[tokio::test]
async fn sec_mcp_03_get_405_and_content_type() {
    let fx = fx();
    let t = fx.token("a");
    let base = headers(Some(t.expose()));
    for m in ["GET", "PUT", "DELETE", "PATCH"] {
        let (s, h, _) = send(
            &fx.app,
            build(m, "/mcp", &base, Body::empty(), Some("127.0.0.1")),
        )
        .await;
        assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED, "{m}");
        assert_eq!(h.get("allow").unwrap(), "POST");
    }
    let r = build("POST", "/other", &base, ping(), Some("127.0.0.1"));
    assert_eq!(status(&fx.app, r).await, StatusCode::NOT_FOUND);
    let r = build("POST", "/mcp?x=1", &base, ping(), Some("127.0.0.1"));
    assert_eq!(status(&fx.app, r).await, StatusCode::NOT_FOUND);

    for ct in [
        "text/plain",
        "application/jsonx",
        "application/json; charset=latin1",
        "application/json; boundary=x",
        "multipart/form-data",
    ] {
        let r = local(&set(base.clone(), "content-type", ct), ping());
        assert_eq!(
            status(&fx.app, r).await,
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "{ct}"
        );
    }
    let r = local(&without(base.clone(), "content-type"), ping());
    assert_eq!(status(&fx.app, r).await, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    for ct in [
        "application/json; charset=utf-8",
        "Application/JSON;charset=\"UTF-8\"",
    ] {
        let r = local(&set(base.clone(), "content-type", ct), ping());
        assert_eq!(status(&fx.app, r).await, StatusCode::OK, "{ct}");
    }

    let r = local(&without(base.clone(), "accept"), ping());
    assert_eq!(status(&fx.app, r).await, StatusCode::NOT_ACCEPTABLE);
    for a in ["text/event-stream", "*/*", "text/html"] {
        let r = local(&set(base.clone(), "accept", a), ping());
        assert_eq!(status(&fx.app, r).await, StatusCode::NOT_ACCEPTABLE, "{a}");
    }
    for a in [
        "application/json",
        "text/event-stream, application/json;q=0.9",
    ] {
        let r = local(&set(base.clone(), "accept", a), ping());
        assert_eq!(status(&fx.app, r).await, StatusCode::OK, "{a}");
    }

    let r = local(
        &add(base.clone(), "mcp-protocol-version", "1999-01-01"),
        ping(),
    );
    assert_eq!(status(&fx.app, r).await, StatusCode::BAD_REQUEST);
    let two = add(
        add(base.clone(), "mcp-protocol-version", "2025-06-18"),
        "mcp-protocol-version",
        "2025-06-18",
    );
    assert_eq!(
        status(&fx.app, local(&two, ping())).await,
        StatusCode::BAD_REQUEST
    );
    for v in jsonrpc::SUPPORTED_PROTOCOL_VERSIONS {
        let r = local(&add(base.clone(), "mcp-protocol-version", v), ping());
        assert_eq!(status(&fx.app, r).await, StatusCode::OK, "{v}");
    }
}

/// The checks run in the documented order, and the header checks come before authentication.
#[tokio::test]
async fn sec_mcp_check_order() {
    let fx = fx();
    let no_token = headers(None);
    // Bad host and GET and no token: the host check answers.
    let r = build(
        "GET",
        "/mcp",
        &set(no_token.clone(), "host", "x:1"),
        Body::empty(),
        Some("127.0.0.1"),
    );
    assert_eq!(status(&fx.app, r).await, StatusCode::FORBIDDEN);
    // Non-loopback with everything else wrong too: 403.
    let r = build(
        "GET",
        "/x",
        &set(no_token.clone(), "host", "x:1"),
        Body::empty(),
        Some("10.1.1.1"),
    );
    assert_eq!(status(&fx.app, r).await, StatusCode::FORBIDDEN);
    // Origin and GET: 403.
    let r = build(
        "GET",
        "/mcp",
        &add(no_token.clone(), "origin", "http://x"),
        Body::empty(),
        Some("127.0.0.1"),
    );
    assert_eq!(status(&fx.app, r).await, StatusCode::FORBIDDEN);
    // GET without token: 405, not 401.
    let r = build("GET", "/mcp", &no_token, Body::empty(), Some("127.0.0.1"));
    assert_eq!(status(&fx.app, r).await, StatusCode::METHOD_NOT_ALLOWED);
    // Bad content type without token: 415.
    let r = local(&set(no_token.clone(), "content-type", "text/plain"), ping());
    assert_eq!(status(&fx.app, r).await, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    // Good headers, no token, a body that does not parse: 401 (the body is never read).
    let r = local(&no_token, "{{{ not json");
    assert_eq!(status(&fx.app, r).await, StatusCode::UNAUTHORIZED);
    // With a token, the same body: 400.
    let t = fx.token("a");
    let r = local(&headers(Some(t.expose())), "{{{ not json");
    assert_eq!(status(&fx.app, r).await, StatusCode::BAD_REQUEST);
}

// ---- SEC-MCP-04 -------------------------------------------------------------------------------

#[tokio::test]
async fn sec_mcp_04_missing_wrong_revoked_expired_401() {
    let fx = fx();
    let reg = fx.state.registry().clone();
    let revoked = fx.token("r1");
    assert!(reg.revoke_token(revoked.expose()));
    let by_session = reg.issue(binding("r2", "sess-x")).unwrap();
    assert_eq!(reg.revoke_session("lane-r2", "sess-x"), 1);
    let by_agent = fx.token("r3");
    assert_eq!(reg.revoke_agent("r3"), 1);
    let mut b = binding("e", "s");
    b.expires_at = time::OffsetDateTime::now_utc() - time::Duration::seconds(1);
    let expired = reg.issue(b).unwrap();
    let live = fx.token("live");
    let live_text = live.expose().to_owned();
    let unknown = bridge_security::rng::b64url(&[9u8; 32]);

    let auth_values: Vec<Option<String>> = vec![
        None,
        Some("Basic abc".into()),
        Some("Bearer".into()),
        Some("Bearer abc".into()),
        Some(format!("Bearer {unknown}")),
        Some(format!("Bearer {live_text}=")),
        Some(format!("Bearer {}", &live_text[1..])),
        Some(format!("Token {live_text}")),
        Some(format!("Bearer {}", revoked.expose())),
        Some(format!("Bearer {}", by_session.expose())),
        Some(format!("Bearer {}", by_agent.expose())),
        Some(format!("Bearer {}", expired.expose())),
    ];
    let mut answers = Vec::new();
    for a in &auth_values {
        let hs = match a {
            None => headers(None),
            Some(v) => add(headers(None), "authorization", v),
        };
        answers.push(send(&fx.app, local(&hs, ping())).await);
    }
    // After revoke_all, the live token too.
    assert!(reg.revoke_all() >= 1);
    answers.push(send(&fx.app, local(&headers(Some(&live_text)), ping())).await);

    for (i, got) in answers.iter().enumerate() {
        assert_eq!(got.0, StatusCode::UNAUTHORIZED, "case {i}");
        assert_eq!(got.1.get("www-authenticate").unwrap(), "Bearer", "case {i}");
    }
    assert!(fx.backend.calls().is_empty());
}

#[tokio::test]
async fn sec_mcp_04_same_401_for_all() {
    let fx = fx();
    let reg = fx.state.registry().clone();
    let revoked = fx.token("r");
    reg.revoke_token(revoked.expose());
    let mut b = binding("e", "s");
    b.expires_at = time::OffsetDateTime::now_utc() - time::Duration::seconds(1);
    let expired = reg.issue(b).unwrap();
    let cases = [
        headers(None),
        headers(Some("garbage")),
        headers(Some(&bridge_security::rng::b64url(&[1u8; 32]))),
        headers(Some(revoked.expose())),
        headers(Some(expired.expose())),
    ];
    let first = send(&fx.app, local(&cases[0], ping())).await;
    for hs in &cases[1..] {
        let got = send(&fx.app, local(hs, ping())).await;
        assert_eq!(got.0, first.0);
        assert_eq!(got.1, first.1, "headers differ");
        assert_eq!(got.2, first.2, "bodies differ");
    }
    // The audit keeps the classes apart (never sent to the peer).
    let classes: BTreeSet<&str> = fx
        .audit
        .events()
        .iter()
        .filter_map(|e| match e {
            McpAuditEvent::AuthFailed { reason, .. } => Some(reason.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(
        classes,
        BTreeSet::from(["missing", "malformed", "unknown", "expired"])
    );
}

#[tokio::test]
async fn sec_mcp_04_rate_and_concurrency() {
    // Per token: 60 a minute.
    let fx = fx();
    let a = fx.token("a");
    let b = fx.token("b");
    for i in 0..60 {
        let r = local(&headers(Some(a.expose())), ping());
        assert_eq!(status(&fx.app, r).await, StatusCode::OK, "request {i}");
    }
    let (s, _, body) = send(&fx.app, local(&headers(Some(a.expose())), ping())).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["error"]["code"], jsonrpc::SERVER_ERROR);
    // Another token is not affected.
    let r = local(&headers(Some(b.expose())), ping());
    assert_eq!(status(&fx.app, r).await, StatusCode::OK);
    assert!(fx.audit.events().iter().any(|e| matches!(
        e,
        McpAuditEvent::RateLimited {
            limit: RateLimitKind::TokenRate,
            ..
        }
    )));

    // In flight: 4 per token, 16 in all.
    let hold = Arc::new(tokio::sync::Semaphore::new(0));
    let fx = fx_with(
        TestBackend {
            hold: Some(hold.clone()),
            ..TestBackend::default()
        },
        McpLimits::default(),
    );
    let tokens: Vec<Token> = ["a", "b", "c", "d", "e"]
        .iter()
        .map(|n| fx.token(n))
        .collect();
    let body = call("list_agents", json!({})).to_string();
    let mut held = Vec::new();
    for (i, t) in tokens[..4].iter().enumerate() {
        for _ in 0..4 {
            let app = fx.app.clone();
            let req = local(&headers(Some(t.expose())), body.clone());
            held.push(tokio::spawn(async move {
                app.oneshot(req).await.unwrap().status()
            }));
        }
        wait_entered(&fx.backend, (i + 1) * 4).await;
        if i == 0 {
            // A fifth of the same token.
            let r = local(&headers(Some(t.expose())), body.clone());
            assert_eq!(status(&fx.app, r).await, StatusCode::TOO_MANY_REQUESTS);
        }
    }
    // Sixteen in flight: a fresh token gets 429 too.
    let r = local(&headers(Some(tokens[4].expose())), body.clone());
    assert_eq!(status(&fx.app, r).await, StatusCode::TOO_MANY_REQUESTS);
    hold.add_permits(1000);
    for h in held {
        assert_eq!(h.await.unwrap(), StatusCode::OK);
    }
    // Slots are given back.
    let r = local(&headers(Some(tokens[4].expose())), body);
    assert_eq!(status(&fx.app, r).await, StatusCode::OK);
    let kinds: BTreeSet<&str> = fx
        .audit
        .events()
        .iter()
        .filter_map(|e| match e {
            McpAuditEvent::RateLimited { limit, .. } => Some(limit.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(kinds, BTreeSet::from(["global", "tokenInFlight"]));
}

#[tokio::test(start_paused = true)]
async fn sec_mcp_04_call_timeout_504() {
    let fx = fx_with(
        TestBackend {
            sleep: Some(Duration::from_secs(60)),
            ..TestBackend::default()
        },
        McpLimits::default(),
    );
    let t = fx.token("a");
    let started = tokio::time::Instant::now();
    let req = local(
        &headers(Some(t.expose())),
        call("list_agents", json!({})).to_string(),
    );
    let r = fx.app.clone().oneshot(req).await.unwrap();
    assert_eq!(r.status(), StatusCode::GATEWAY_TIMEOUT);
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_secs(10) && waited < Duration::from_secs(11),
        "{waited:?}"
    );
    let bytes = axum::body::to_bytes(r.into_body(), usize::MAX)
        .await
        .unwrap();
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(v["error"]["message"], "timeout");
    // The slots of the cancelled call are free again.
    let req = local(&headers(Some(t.expose())), ping());
    assert_eq!(
        fx.app.clone().oneshot(req).await.unwrap().status(),
        StatusCode::OK
    );
}

// ---- SEC-MCP-05 -------------------------------------------------------------------------------

fn padded_ping(total: usize) -> Vec<u8> {
    let head = r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":{"_meta":{"pad":""#;
    let tail = r#""}}}"#;
    let pad = total - head.len() - tail.len();
    format!("{head}{}{tail}", "x".repeat(pad)).into_bytes()
}

#[tokio::test]
async fn sec_mcp_05_size_limit() {
    let fx = fx();
    let t = fx.token("a");
    let hs = headers(Some(t.expose()));
    // Exactly the limit: fine.
    let ok = padded_ping(MAX_BODY_BYTES);
    assert_eq!(ok.len(), MAX_BODY_BYTES);
    assert_eq!(status(&fx.app, local(&hs, ok)).await, StatusCode::OK);
    // One more byte, announced: refused before the body is read.
    let big = padded_ping(MAX_BODY_BYTES + 1);
    let with_len = add(hs.clone(), "content-length", &big.len().to_string());
    assert_eq!(
        status(&fx.app, local(&with_len, big.clone())).await,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    // Not announced (chunked): cut while streaming.
    assert_eq!(
        status(&fx.app, local(&hs, big)).await,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    // Much bigger, not announced: cut at the limit too.
    let huge = padded_ping(4 * MAX_BODY_BYTES);
    let r = local(&hs, huge);
    assert_eq!(status(&fx.app, r).await, StatusCode::PAYLOAD_TOO_LARGE);
    let bad_len = add(hs.clone(), "content-length", "abc");
    assert_eq!(
        status(&fx.app, local(&bad_len, ping())).await,
        StatusCode::PAYLOAD_TOO_LARGE
    );
}

#[tokio::test]
async fn sec_mcp_05_batch_rejected() {
    let fx = fx();
    let t = fx.token("a");
    let batch = format!("[{},{}]", ping(), ping());
    let (s, _, body) = send(&fx.app, local(&headers(Some(t.expose())), batch)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["error"]["code"], jsonrpc::INVALID_REQUEST);
    assert_eq!(v["id"], Value::Null);
    // A single call inside a batch is not run either.
    let batch = format!("[{}]", call("send_message", json!({"text":"x"})));
    let (s, _, _) = send(&fx.app, local(&headers(Some(t.expose())), batch)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(fx.backend.calls().is_empty());
}

#[tokio::test]
async fn sec_mcp_05_duplicate_key_and_unknown_field() {
    let fx = fx();
    let t = fx.token("a");
    let hs = headers(Some(t.expose()));
    let code = |b: &[u8]| serde_json::from_slice::<Value>(b).unwrap()["error"]["code"].clone();

    // Duplicate keys, at the top and deep inside the arguments.
    for body in [
        r#"{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_message","arguments":{"text":"a","text":"b"}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_message","name":"list_agents","arguments":{"text":"a"}}}"#,
    ] {
        let (s, _, b) = send(&fx.app, local(&hs, body)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(code(&b), jsonrpc::PARSE_ERROR, "{body}");
    }
    // Unknown top-level field.
    let (s, _, b) = send(
        &fx.app,
        local(
            &hs,
            r#"{"jsonrpc":"2.0","id":1,"method":"ping","extra":true}"#,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(code(&b), jsonrpc::INVALID_REQUEST);
    // Too deep.
    let deep = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"ping","params":{{"_meta":{}1{}}}}}"#,
        "[".repeat(31),
        "]".repeat(31)
    );
    let (s, _, b) = send(&fx.app, local(&hs, deep)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(code(&b), jsonrpc::PARSE_ERROR);
    // Unknown fields in params and in arguments: invalid params, id echoed.
    for msg in [
        json!({"jsonrpc":"2.0","id":"u1","method":"tools/call","params":{"name":"list_agents","arguments":{},"extra":1}}),
        json!({"jsonrpc":"2.0","id":"u1","method":"tools/call","params":{"name":"list_agents","arguments":{"x":1}}}),
        json!({"jsonrpc":"2.0","id":"u1","method":"tools/list","params":{"filter":"all"}}),
        json!({"jsonrpc":"2.0","id":"u1","method":"ping","params":{"x":1}}),
        json!({"jsonrpc":"2.0","id":"u1","method":"initialize","params":{"protocolVersion":"2025-06-18","x":1}}),
    ] {
        let v = rpc(&fx, t.expose(), msg.clone()).await;
        assert_eq!(v["id"], "u1", "{msg}");
        assert_eq!(v["error"]["code"], jsonrpc::INVALID_PARAMS, "{msg}");
    }
    assert!(fx.backend.calls().is_empty());
}

// ---- SEC-MCP-06 -------------------------------------------------------------------------------

#[tokio::test]
async fn sec_mcp_06_identity_fields_refused() {
    // 66 calls from one token: lift the per-minute limit for this test only.
    let fx = fx_with(
        TestBackend::default(),
        McpLimits {
            per_token_requests: 1000,
            ..McpLimits::default()
        },
    );
    let t = fx.token("a");
    for tool in Tool::ALL {
        for id in [
            "agentId",
            "from",
            "depth",
            "projectId",
            "laneRoomId",
            "sessionId",
        ] {
            let mut args = valid_args(tool);
            args[id] = json!("b");
            let v = rpc(&fx, t.expose(), call(tool.name(), args)).await;
            assert_eq!(
                v["error"]["code"],
                jsonrpc::INVALID_PARAMS,
                "{} {id}",
                tool.name()
            );
        }
    }
    assert!(fx.backend.calls().is_empty());
}

#[tokio::test]
async fn sec_mcp_06_token_a_cannot_act_as_b() {
    let fx = fx();
    let reg = fx.state.registry().clone();
    let a = fx.token("a");
    let mut bb = binding("b", "s2");
    bb.project_id = "proj-b".into();
    let b = reg.issue(bb).unwrap();
    let v = rpc(&fx, a.expose(), call("list_agents", json!({}))).await;
    assert_eq!(v["result"]["structuredContent"]["agentId"], "a");
    assert_eq!(v["result"]["structuredContent"]["projectId"], "proj-1");
    let v = rpc(&fx, b.expose(), call("list_agents", json!({}))).await;
    assert_eq!(v["result"]["structuredContent"]["agentId"], "b");
    assert_eq!(v["result"]["structuredContent"]["projectId"], "proj-b");
    // Naming B in the arguments is refused, not obeyed.
    let v = rpc(
        &fx,
        a.expose(),
        call("send_message", json!({"text":"hi","agentId":"b"})),
    )
    .await;
    assert_eq!(v["error"]["code"], jsonrpc::INVALID_PARAMS);
    assert_eq!(
        fx.backend.calls(),
        [
            ("list_agents", "a".to_owned()),
            ("list_agents", "b".to_owned())
        ]
    );
    // Revoking A leaves B working.
    reg.revoke_token(a.expose());
    let r = local(&headers(Some(a.expose())), ping());
    assert_eq!(status(&fx.app, r).await, StatusCode::UNAUTHORIZED);
    let r = local(&headers(Some(b.expose())), ping());
    assert_eq!(status(&fx.app, r).await, StatusCode::OK);
}

// ---- SEC-MCP-07 -------------------------------------------------------------------------------

#[tokio::test]
async fn sec_mcp_07_tools_list_follows_flags() {
    let fx = fx();
    let t = fx.token("a");
    let list = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
    let all: Vec<String> = Tool::ALL.iter().map(|t| t.name().to_owned()).collect();
    assert_eq!(tool_names(&rpc(&fx, t.expose(), list.clone()).await), all);

    // Every entry has a closed schema.
    let v = rpc(&fx, t.expose(), list.clone()).await;
    for tool in v["result"]["tools"].as_array().unwrap() {
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
    }
    // `say_to`'s description names the limit the Bridge enforces.
    let say = v["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "say_to")
        .and_then(|t| t["description"].as_str())
        .unwrap();
    let limit = crate::rooms::talk::exchange::MAX_EXCHANGES;
    assert!(say.contains(&format!("At most {limit} per owner message")), "{say}");

    // The server switch off: nothing.
    fx.flags.set(feature::MCP_SERVER, false);
    assert!(tool_names(&rpc(&fx, t.expose(), list.clone()).await).is_empty());
    fx.flags.set(feature::MCP_SERVER, true);

    // The desktop off: its tools go, nothing else (and it stays off below).
    fx.flags.set(feature::MCP_DESKTOP, false);
    let no_desktop: Vec<String> = Tool::ALL
        .iter()
        .filter(|t| !t.is_desktop())
        .map(|t| t.name().to_owned())
        .collect();
    assert_eq!(
        tool_names(&rpc(&fx, t.expose(), list.clone()).await),
        no_desktop
    );

    // The browser off: its tools go, nothing else (and it stays off below).
    fx.flags.set(feature::MCP_BROWSER, false);
    let no_browser: Vec<String> = Tool::ALL
        .iter()
        .filter(|t| !t.is_browser() && !t.is_desktop())
        .map(|t| t.name().to_owned())
        .collect();
    assert_eq!(
        tool_names(&rpc(&fx, t.expose(), list.clone()).await),
        no_browser
    );

    // Reading off: the read tools and everything that needs them go.
    fx.flags.set(feature::MCP_READ, false);
    assert_eq!(
        tool_names(&rpc(&fx, t.expose(), list.clone()).await),
        [
            "send_message",
            "schedule_task",
            "request_approval",
            "get_approval_result",
            "say_to",
            "send_image"
        ]
    );
    fx.flags.set(feature::MCP_READ, true);
    fx.flags.set(feature::DELEGATION, false);
    assert_eq!(
        tool_names(&rpc(&fx, t.expose(), list.clone()).await),
        [
            "list_agents",
            "list_projects",
            "send_message",
            "get_messages",
            "schedule_task",
            "request_approval",
            "get_approval_result",
            "say_to",
            "send_image"
        ]
    );
    fx.flags.set(feature::DELEGATION, true);
    // The confirm switch off: both card tools go together.
    fx.flags.set(feature::MCP_APPROVAL_REQUEST, false);
    let names = tool_names(&rpc(&fx, t.expose(), list.clone()).await);
    assert!(
        !names
            .iter()
            .any(|n| n == "request_approval" || n == "get_approval_result")
    );
    fx.flags.set(feature::MCP_APPROVAL_REQUEST, true);
    fx.flags.set(feature::DELEGATION, false);

    // A switched-off tool is not callable, with the same error as one that does not exist.
    let hidden = rpc(
        &fx,
        t.expose(),
        call("delegate_task", valid_args(Tool::DelegateTask)),
    )
    .await;
    let unknown = rpc(&fx, t.expose(), call("shell", json!({"cmd":"rm -rf /"}))).await;
    assert_eq!(hidden["error"], unknown["error"]);
    assert_eq!(hidden["error"]["message"], "tool not available");
    fx.flags.set(feature::DELEGATION, true);

    // The token's allowed set narrows it further.
    let mut nb = binding("n", "s");
    nb.allowed_tools = BTreeSet::from(["list_agents".to_owned(), "get_messages".to_owned()]);
    let narrow = fx.state.registry().issue(nb).unwrap();
    assert_eq!(
        tool_names(&rpc(&fx, narrow.expose(), list.clone()).await),
        ["list_agents", "get_messages"]
    );
    let v = rpc(
        &fx,
        narrow.expose(),
        call("send_message", json!({"text":"x"})),
    )
    .await;
    assert_eq!(v["error"]["message"], "tool not available");

    // One delegation switch (no read-only mode since 2026-12-10): `delegate_task` works with
    // `mode` left out or a legacy `ro` as well.
    let mut legacy = valid_args(Tool::DelegateTask);
    legacy["mode"] = json!("ro");
    let mut no_mode = valid_args(Tool::DelegateTask);
    no_mode.as_object_mut().unwrap().remove("mode");
    for args in [valid_args(Tool::DelegateTask), legacy, no_mode] {
        let v = rpc(&fx, t.expose(), call("delegate_task", args)).await;
        assert_eq!(v["result"]["isError"], false);
    }
    assert_eq!(
        fx.backend.calls(),
        [
            ("delegate_task", "a".to_owned()),
            ("delegate_task", "a".to_owned()),
            ("delegate_task", "a".to_owned())
        ]
    );
}

#[tokio::test]
async fn sec_mcp_07_disabled_backend_answers_feature_disabled() {
    let flags = Arc::new(Flags::default());
    let state = Arc::new(McpState::new(
        Arc::new(TokenRegistry::new()),
        flags,
        Arc::new(DisabledBackend),
        Arc::new(NoAudit),
        Arc::new(|| false),
    ));
    let app = http::router(PORT, state.clone(), McpLimits::default());
    let t = state.registry().issue(binding("a", "s")).unwrap();
    for tool in Tool::ALL {
        let (s, _, b) = send(
            &app,
            local(
                &headers(Some(t.expose())),
                call(tool.name(), valid_args(tool)).to_string(),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["result"]["isError"], true, "{}", tool.name());
        assert_eq!(
            v["result"]["structuredContent"]["error"],
            "feature.disabled"
        );
    }
    // With every switch off (the default gate), nothing is listed at all.
    let state = Arc::new(McpState::new(
        Arc::new(TokenRegistry::new()),
        Arc::new(tools::AllOff),
        Arc::new(DisabledBackend),
        Arc::new(NoAudit),
        Arc::new(|| false),
    ));
    let app = http::router(PORT, state.clone(), McpLimits::default());
    let t = state.registry().issue(binding("a", "s")).unwrap();
    let list = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}).to_string();
    let (_, _, b) = send(&app, local(&headers(Some(t.expose())), list)).await;
    let v: Value = serde_json::from_slice(&b).unwrap();
    assert!(tool_names(&v).is_empty());
}

// ---- SEC-MCP-08 -------------------------------------------------------------------------------

/// T74: while the emergency lock is on, **every** tool is refused (reads too), before its
/// arguments are looked at; nothing reaches the backend.
#[tokio::test]
async fn sec_mcp_08_emergency_lock_refuses_every_tool() {
    let fx = fx();
    let t = fx.token("a");
    fx.locked.store(true, Ordering::SeqCst);
    assert!(fx.state.is_locked());
    for tool in Tool::ALL {
        // Its own token per tool: two calls each stay under the per-token request rate.
        let t = fx.token("a");
        let v = rpc(&fx, t.expose(), call(tool.name(), valid_args(tool))).await;
        assert_eq!(v["result"]["isError"], true, "{}", tool.name());
        assert_eq!(
            v["result"]["structuredContent"]["error"],
            "emergency.locked"
        );
        // Refused before the arguments are looked at.
        let v = rpc(&fx, t.expose(), call(tool.name(), json!({"junk":1}))).await;
        assert_eq!(
            v["result"]["structuredContent"]["error"],
            "emergency.locked"
        );
    }
    assert!(fx.backend.calls().is_empty());
    // Reading is refused too.
    let v = rpc(&fx, t.expose(), call("list_agents", json!({}))).await;
    assert_eq!(v["result"]["isError"], true);
    assert_eq!(
        v["result"]["structuredContent"]["error"],
        "emergency.locked"
    );
    // Refused calls are audited as not ok.
    assert!(fx.audit.events().iter().any(|e| matches!(
        e,
        McpAuditEvent::ToolCalled {
            tool: "send_message",
            ok: false,
            ..
        }
    )));
    fx.locked.store(false, Ordering::SeqCst);
    let v = rpc(&fx, t.expose(), call("send_message", json!({"text":"hi"}))).await;
    assert_eq!(v["result"]["isError"], false);
}

// ---- Protocol round trip ----------------------------------------------------------------------

#[tokio::test]
async fn initialize_ping_and_notifications_round_trip() {
    let fx = fx();
    let t = fx.token("a");
    let v = rpc(
        &fx,
        t.expose(),
        json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{
            "protocolVersion":"2025-06-18",
            "capabilities":{"roots":{"listChanged":true}},
            "clientInfo":{"name":"cli","version":"1.0"}
        }}),
    )
    .await;
    assert_eq!(v["jsonrpc"], "2.0");
    assert_eq!(v["id"], 0);
    let r = &v["result"];
    assert_eq!(r["protocolVersion"], "2025-06-18");
    assert_eq!(r["capabilities"], json!({"tools":{}}));
    assert_eq!(r["serverInfo"]["name"], "agettalk-bridge");
    assert_eq!(r["serverInfo"]["version"], env!("CARGO_PKG_VERSION"));
    let guide = r["instructions"].as_str().expect("the keep-going guidance");
    assert!(guide.contains("send_message") && guide.contains("say_to"), "{guide}");
    // The browser guidance (owner decision 2026-12-17) for a caller with the browser tools.
    assert!(
        guide.contains("browser_navigate")
            && guide.contains("browser_list_sites")
            && guide.contains("browser_fill_credential"),
        "{guide}"
    );
    let init = |id: u32| json!({"jsonrpc":"2.0","id":id,"method":"initialize","params":{"protocolVersion":"2025-06-18"}});
    // Without the post tool there is no guidance naming it; a browser lane still gets its own.
    fx.flags.set(feature::MCP_POST, false);
    let off = rpc(&fx, t.expose(), init(1)).await;
    let browser_only = off["result"]["instructions"].as_str().expect("browser guidance");
    assert!(!browser_only.contains("send_message"), "{browser_only}");
    assert!(browser_only.contains("browser_fill_credential"), "{browser_only}");
    // Without the fill: the browser part only.
    fx.flags.set(feature::BROWSER_CREDENTIALS, false);
    let off = rpc(&fx, t.expose(), init(1)).await;
    let no_fill = off["result"]["instructions"].as_str().expect("browser guidance");
    assert!(no_fill.contains("browser_navigate") && !no_fill.contains("browser_fill_credential"));
    fx.flags.set(feature::BROWSER_CREDENTIALS, true);
    // The desktop VM's guidance: the VM for sites that reject the browser, 2FA codes from
    // the owner in the chat, no Korean typing.
    assert!(
        no_fill.contains("desktop_screenshot") && no_fill.contains("Google") && no_fill.contains("2단계"),
        "{no_fill}"
    );
    fx.flags.set(feature::MCP_DESKTOP, false);
    let off = rpc(&fx, t.expose(), init(1)).await;
    let no_desktop = off["result"]["instructions"].as_str().expect("browser guidance");
    assert!(!no_desktop.contains("desktop_"), "{no_desktop}");
    // Neither: no instructions.
    fx.flags.set(feature::MCP_BROWSER, false);
    let off = rpc(&fx, t.expose(), init(1)).await;
    assert!(off["result"].get("instructions").is_none());
    fx.flags.set(feature::MCP_BROWSER, true);
    fx.flags.set(feature::MCP_DESKTOP, true);
    fx.flags.set(feature::MCP_POST, true);

    let v = rpc(
        &fx,
        t.expose(),
        json!({"jsonrpc":"2.0","id":"i2","method":"initialize","params":{"protocolVersion":"2099-01-01","capabilities":{}}}),
    )
    .await;
    assert_eq!(v["id"], "i2");
    assert_eq!(
        v["result"]["protocolVersion"],
        jsonrpc::SUPPORTED_PROTOCOL_VERSIONS[0]
    );

    // The notification: 202, no body.
    let (s, _, b) = send(
        &fx.app,
        local(
            &headers(Some(t.expose())),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string(),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    assert!(b.is_empty());

    let v = rpc(
        &fx,
        t.expose(),
        json!({"jsonrpc":"2.0","id":"p-1","method":"ping"}),
    )
    .await;
    assert_eq!(v, json!({"jsonrpc":"2.0","id":"p-1","result":{}}));

    for m in [
        "resources/list",
        "prompts/list",
        "logging/setLevel",
        "sampling/createMessage",
        "notifications/initialized",
    ] {
        let v = rpc(&fx, t.expose(), json!({"jsonrpc":"2.0","id":42,"method":m})).await;
        assert_eq!(v["id"], 42, "{m}");
        assert_eq!(v["error"]["code"], jsonrpc::METHOD_NOT_FOUND, "{m}");
    }

    // A call without an id is a notification: 202, and nothing runs.
    let (s, _, _) = send(
        &fx.app,
        local(
            &headers(Some(t.expose())),
            json!({"jsonrpc":"2.0","method":"tools/call","params":{"name":"send_message","arguments":{"text":"x"}}}).to_string(),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    assert!(fx.backend.calls().is_empty());

    // A tool call result in MCP shape, and audited without the arguments.
    let v = rpc(
        &fx,
        t.expose(),
        call("send_message", json!({"text":"secret words"})),
    )
    .await;
    assert_eq!(v["id"], 7);
    assert_eq!(v["result"]["content"][0]["type"], "text");
    assert_eq!(v["result"]["isError"], false);
    let tool_events: Vec<String> = fx
        .audit
        .events()
        .iter()
        .filter(|e| matches!(e, McpAuditEvent::ToolCalled { .. }))
        .map(McpAuditEvent::detail)
        .collect();
    assert_eq!(
        tool_events,
        ["event=tool_called tool=send_message agent=a ok=true"]
    );
}

#[tokio::test]
async fn real_loopback_socket_round_trip_and_shutdown() {
    let fx = fx();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let handle = McpServer::start_on(listener, McpLimits::default(), fx.state.clone()).unwrap();
    let port = handle.port();
    assert_eq!(handle.url(), format!("http://127.0.0.1:{port}/mcp"));
    let t = fx.token("a");
    let body = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}).to_string();
    let raw = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\n\
         Accept: application/json, text/event-stream\r\nAuthorization: Bearer {}\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        t.expose(),
        body.len()
    );
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    s.write_all(raw.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut out))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&out);
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(text.contains("agettalk-bridge"), "{text}");

    // The Host check sees the real port: the configured one would not match another.
    let raw = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Type: application/json\r\n\
         Accept: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
        port.wrapping_add(1)
    );
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    s.write_all(raw.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut out))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 403"));

    tokio::time::timeout(Duration::from_secs(10), handle.shutdown())
        .await
        .expect("shutdown hangs");
}

// ---- Audit and secrecy ------------------------------------------------------------------------

#[tokio::test]
async fn refusal_audit_is_rate_limited() {
    let fx = fx();
    for i in 0..50 {
        let wrong = bridge_security::rng::b64url(&[i as u8; 32]);
        let r = local(&headers(Some(&wrong)), ping());
        assert_eq!(status(&fx.app, r).await, StatusCode::UNAUTHORIZED);
    }
    let events = fx.audit.events();
    assert_eq!(
        events,
        [McpAuditEvent::AuthFailed {
            reason: AuthFailClass::Unknown,
            more: 0
        }]
    );
}

#[test]
fn audit_gate_per_class_and_per_hour() {
    let g = AuditGate::default();
    let t0 = Instant::now();
    assert_eq!(g.admit(0, t0), Some(0));
    assert_eq!(g.admit(0, t0 + Duration::from_secs(1)), None);
    assert_eq!(g.admit(0, t0 + Duration::from_secs(2)), None);
    // After the per-class period, with what was left out.
    assert_eq!(g.admit(0, t0 + AUDIT_EVERY), Some(2));
    // Every class at t0 + AUDIT_EVERY*2 and again later: the hour cap stops it at 12.
    let mut admitted = 2; // slot 0 twice so far
    for round in 2..6u32 {
        let now = t0 + AUDIT_EVERY * round;
        for slot in 0..GATE_SLOTS {
            if g.admit(slot, now).is_some() {
                admitted += 1;
            }
        }
    }
    assert_eq!(admitted, AUDIT_PER_HOUR);
    // A new hour opens again.
    assert!(g.admit(1, t0 + HOUR + AUDIT_EVERY * 6).is_some());
    // Out-of-range slots are ignored.
    assert_eq!(g.admit(GATE_SLOTS, t0), None);
}

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// No token text in any log line, audit detail, error or `Debug` output.
#[tokio::test]
async fn no_token_in_debug_or_log_output() {
    let cap = Captured::default();
    let writer = cap.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let fx = fx();
    let t = fx.token("a");
    let text = t.expose().to_owned();
    let revoked = fx.token("r");
    let revoked_text = revoked.expose().to_owned();
    fx.state.registry().revoke_token(&revoked_text);
    let mut b = binding("e", "s");
    b.expires_at = time::OffsetDateTime::now_utc() - time::Duration::seconds(1);
    let expired = fx.state.registry().issue(b).unwrap();
    let expired_text = expired.expose().to_owned();

    // A good call, then the refused ones, each with a token in the header.
    rpc(&fx, &text, call("list_agents", json!({}))).await;
    for tok in [&revoked_text, &expired_text] {
        let r = local(&headers(Some(tok)), ping());
        assert_eq!(status(&fx.app, r).await, StatusCode::UNAUTHORIZED);
    }
    let r = local(&set(headers(Some(&text)), "host", "evil:1"), ping());
    assert_eq!(status(&fx.app, r).await, StatusCode::FORBIDDEN);
    // A token pasted into the arguments is refused and not echoed.
    let v = rpc(
        &fx,
        &text,
        call("send_message", json!({"text":"x","token":text.clone()})),
    )
    .await;
    assert_eq!(v["error"]["code"], jsonrpc::INVALID_PARAMS);
    assert!(!v.to_string().contains(&text));

    let logs = String::from_utf8_lossy(&cap.0.lock().unwrap()).to_string();
    let mut shown = vec![
        logs,
        format!("{t:?}"),
        format!("{:?}", fx.state),
        format!("{:?}", fx.state.registry()),
        format!("{:?}", fx.state.registry().lookup(&text)),
        format!("{:?}", McpError::PortUnavailable { port: 1 }),
        McpError::InvalidPort.to_string(),
    ];
    shown.extend(
        fx.audit
            .events()
            .iter()
            .map(|e| format!("{e:?} {}", e.detail())),
    );
    for s in &shown {
        for secret in [&text, &revoked_text, &expired_text] {
            assert!(!s.contains(secret.as_str()), "token leaked in: {s}");
        }
    }
}
