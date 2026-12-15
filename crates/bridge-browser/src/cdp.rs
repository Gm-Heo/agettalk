//! Chrome DevTools Protocol over the browser's debugging pipe (docs/design/agent-browser.md
//! "Transport").
//!
//! Framing: one JSON message per frame, each frame ended by a NUL byte (`\0`). JSON never holds
//! a raw NUL (it is escaped as `\u0000` inside strings), so the NUL is unambiguous.
//!
//! Threads: one plain thread writes frames to the pipe, one reads and splits frames. Replies go
//! to the waiting call (a `oneshot`), events to a bounded Tokio channel ([`Events`]). Nothing is
//! logged here; in particular no params of any call and nothing of a secret call
//! ([`Connection::insert_secret_text`]) ever reaches a log, an error or a `Debug` output.
//!
//! Every call has a time limit ([`Connection::call_with_timeout`]): a browser that never answers
//! must not hang a lane.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc as std_mpsc};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

/// Largest frame accepted from the browser. Screenshots and accessibility trees are the big
/// ones; a bigger frame is skipped (never buffered): a reply fails its call with
/// [`CdpError::FrameTooLarge`], an event is dropped and counted. The connection stays up, so a
/// page cannot cut the Bridge off the browser by producing a huge value.
pub const MAX_FRAME: usize = 64 * 1024 * 1024;
/// Events buffered for the consumer. When full, further events are dropped and counted
/// ([`Connection::dropped_events`]); replies are never dropped.
pub const EVENT_QUEUE: usize = 4096;
/// Default limit for one call.
pub const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, thiserror::Error)]
pub enum CdpError {
    #[error("the browser did not answer in time")]
    Timeout,
    #[error("the connection to the browser is closed")]
    Closed,
    /// The browser answered with an error. For a secret call the message is withheld.
    #[error("browser error {code}: {message}")]
    Protocol { code: i64, message: String },
    #[error("a frame from the browser is too large")]
    FrameTooLarge,
    #[error("the browser sent a malformed reply")]
    Malformed,
}

/// A CDP event.
#[derive(Debug, Clone)]
pub struct Event {
    pub method: String,
    /// The flat session the event belongs to (`None`: the browser itself).
    pub session_id: Option<String>,
    pub params: Value,
}

/// What the decoder yields.
#[derive(Debug, PartialEq, Eq)]
pub enum Frame {
    Data(Vec<u8>),
    /// A frame over [`MAX_FRAME`], skipped; the call id if its start shows one.
    TooLarge(Option<u64>),
}

/// Bytes kept of a skipped frame, to read its call id.
const SKIP_HEAD: usize = 64;

/// Splits the byte stream from the browser into frames.
#[derive(Debug, Default)]
pub struct FrameDecoder {
    buf: Vec<u8>,
    /// Inside a frame over the limit: its first bytes.
    skipping: Option<Vec<u8>>,
}

/// The id of a reply from its first bytes (`{"id":12,...`; Chromium writes it first).
fn head_id(head: &[u8]) -> Option<u64> {
    let rest = head.strip_prefix(b"{\"id\":")?;
    let n = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    if n == 0 || n >= rest.len() || rest[n] != b',' {
        return None;
    }
    std::str::from_utf8(&rest[..n]).ok()?.parse().ok()
}

impl FrameDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Append `bytes`; return every complete frame (without its NUL).
    pub fn push(&mut self, bytes: &[u8]) -> Vec<Frame> {
        let mut out = Vec::new();
        let mut rest = bytes;
        loop {
            let end = rest.iter().position(|b| *b == 0);
            let part = &rest[..end.unwrap_or(rest.len())];
            if self.skipping.is_none() && self.buf.len() + part.len() > MAX_FRAME {
                let mut head = std::mem::take(&mut self.buf);
                head.truncate(SKIP_HEAD);
                self.buf = Vec::new();
                self.skipping = Some(head);
            }
            if let Some(head) = &mut self.skipping {
                let room = SKIP_HEAD.saturating_sub(head.len()).min(part.len());
                head.extend_from_slice(&part[..room]);
            } else {
                self.buf.extend_from_slice(part);
            }
            let Some(i) = end else {
                return out;
            };
            match self.skipping.take() {
                Some(head) => out.push(Frame::TooLarge(head_id(&head))),
                None => out.push(Frame::Data(std::mem::take(&mut self.buf))),
            }
            rest = &rest[i + 1..];
        }
    }
}

/// One frame for a call: `{"id":..,"method":..,"params":..[,"sessionId":..]}\0`.
pub fn encode_call(id: u64, method: &str, params: &Value, session: Option<&str>) -> Vec<u8> {
    let mut m = json!({ "id": id, "method": method, "params": params });
    if let Some(s) = session {
        m["sessionId"] = Value::String(s.to_owned());
    }
    let mut out = serde_json::to_vec(&m).unwrap_or_default();
    out.push(0);
    out
}

/// The frame of `Input.insertText` with a secret, built straight into a wiped buffer that is
/// reserved large enough up front so it never reallocates (a reallocation would leave a copy).
fn encode_secret_insert(
    id: u64,
    session: &str,
    text: &str,
) -> Result<Zeroizing<Vec<u8>>, CdpError> {
    // JSON escaping makes at most 6 bytes of one byte (`\u001f`).
    let head = serde_json::to_string(
        &json!({ "id": id, "method": "Input.insertText", "sessionId": session }),
    )
    .map_err(|_| CdpError::Malformed)?;
    let cap = head.len() + text.len() * 6 + 32;
    let mut buf = Zeroizing::new(Vec::with_capacity(cap));
    let start = buf.as_ptr();
    // `head` ends with `}`; reopen it to add the params.
    buf.extend_from_slice(&head.as_bytes()[..head.len() - 1]);
    buf.extend_from_slice(br#","params":{"text":"#);
    serde_json::to_writer(&mut *buf, text).map_err(|_| CdpError::Malformed)?;
    buf.extend_from_slice(b"}}\0");
    debug_assert_eq!(buf.as_ptr(), start, "secret frame reallocated");
    Ok(buf)
}

struct Pending {
    tx: oneshot::Sender<Result<Value, CdpError>>,
    /// The error message of a secret call is withheld.
    secret: bool,
}

struct Inner {
    next_id: AtomicU64,
    pending: Mutex<HashMap<u64, Pending>>,
    writer: Mutex<Option<std_mpsc::Sender<Zeroizing<Vec<u8>>>>>,
    closed: AtomicBool,
    dropped_events: AtomicU64,
    timeout: Duration,
}

impl Inner {
    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        if let Ok(mut w) = self.writer.lock() {
            w.take();
        }
        let pending: Vec<Pending> = match self.pending.lock() {
            Ok(mut p) => p.drain().map(|(_, v)| v).collect(),
            Err(_) => Vec::new(),
        };
        for p in pending {
            let _ = p.tx.send(Err(CdpError::Closed));
        }
    }
}

/// The events of a [`Connection`]. Drain it: when it is full, events are dropped.
pub type Events = mpsc::Receiver<Event>;

/// A CDP connection. Cheap to clone; the pipe closes when the last clone is dropped or
/// [`Connection::close`] is called, and the browser then exits by itself.
#[derive(Clone)]
pub struct Connection {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

impl Connection {
    /// Start the two pipe threads. `to_browser` gets the frames; `from_browser` is read until
    /// end of file. `timeout` is the limit of [`Connection::call`].
    pub fn start<R, W>(
        from_browser: R,
        to_browser: W,
        timeout: Duration,
    ) -> std::io::Result<(Connection, Events)>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        let (wtx, wrx) = std_mpsc::channel::<Zeroizing<Vec<u8>>>();
        let (etx, erx) = mpsc::channel(EVENT_QUEUE);
        let inner = Arc::new(Inner {
            next_id: AtomicU64::new(1),
            pending: Mutex::new(HashMap::new()),
            writer: Mutex::new(Some(wtx)),
            closed: AtomicBool::new(false),
            dropped_events: AtomicU64::new(0),
            timeout,
        });
        let wi = Arc::downgrade(&inner);
        std::thread::Builder::new()
            .name("cdp-write".into())
            .spawn(move || writer_loop(to_browser, wrx, wi))?;
        let ri = Arc::downgrade(&inner);
        std::thread::Builder::new()
            .name("cdp-read".into())
            .spawn(move || reader_loop(from_browser, etx, ri))?;
        Ok((Connection { inner }, erx))
    }

    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::SeqCst)
    }

    /// Events dropped because [`Events`] was full.
    pub fn dropped_events(&self) -> u64 {
        self.inner.dropped_events.load(Ordering::Relaxed)
    }

    /// Close the pipe to the browser and fail every waiting call.
    pub fn close(&self) {
        self.inner.close();
    }

    /// Call `method` with the default time limit.
    pub async fn call(
        &self,
        method: &str,
        params: Value,
        session: Option<&str>,
    ) -> Result<Value, CdpError> {
        self.call_with_timeout(method, params, session, self.inner.timeout)
            .await
    }

    pub async fn call_with_timeout(
        &self,
        method: &str,
        params: Value,
        session: Option<&str>,
        timeout: Duration,
    ) -> Result<Value, CdpError> {
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let frame = Zeroizing::new(encode_call(id, method, &params, session));
        self.send_frame(id, frame, false, timeout).await
    }

    /// `Input.insertText` with a secret into the focused element of `session`. The frame is
    /// built in a wiped buffer, the reply carries nothing, and an error says only its code.
    pub async fn insert_secret_text(
        &self,
        session: &str,
        text: &Zeroizing<String>,
    ) -> Result<(), CdpError> {
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let frame = encode_secret_insert(id, session, text)?;
        self.send_frame(id, frame, true, self.inner.timeout)
            .await
            .map(|_| ())
    }

    async fn send_frame(
        &self,
        id: u64,
        frame: Zeroizing<Vec<u8>>,
        secret: bool,
        timeout: Duration,
    ) -> Result<Value, CdpError> {
        if self.is_closed() {
            return Err(CdpError::Closed);
        }
        let (tx, rx) = oneshot::channel();
        self.inner
            .pending
            .lock()
            .map_err(|_| CdpError::Closed)?
            .insert(id, Pending { tx, secret });
        let sent = match self.inner.writer.lock() {
            Ok(w) => w.as_ref().is_some_and(|w| w.send(frame).is_ok()),
            Err(_) => false,
        };
        if !sent {
            self.forget(id);
            return Err(CdpError::Closed);
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => Err(CdpError::Closed),
            Err(_) => {
                self.forget(id);
                Err(CdpError::Timeout)
            }
        }
    }

    fn forget(&self, id: u64) {
        if let Ok(mut p) = self.inner.pending.lock() {
            p.remove(&id);
        }
    }
}

fn writer_loop<W: Write>(
    mut w: W,
    rx: std_mpsc::Receiver<Zeroizing<Vec<u8>>>,
    inner: std::sync::Weak<Inner>,
) {
    // Ends when every sender is gone (closed connection) or the pipe breaks. `w` is dropped on
    // return, which closes our end of the pipe: the browser then exits.
    while let Ok(frame) = rx.recv() {
        if w.write_all(&frame).and_then(|()| w.flush()).is_err() {
            break;
        }
    }
    if let Some(i) = inner.upgrade() {
        i.close();
    }
}

fn reader_loop<R: Read>(mut r: R, events: mpsc::Sender<Event>, inner: std::sync::Weak<Inner>) {
    let mut dec = FrameDecoder::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match r.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        let frames = dec.push(&buf[..n]);
        let Some(i) = inner.upgrade() else {
            return;
        };
        for f in frames {
            match f {
                Frame::Data(f) => dispatch(&i, &events, &f),
                Frame::TooLarge(Some(id)) => {
                    let p = i.pending.lock().ok().and_then(|mut p| p.remove(&id));
                    if let Some(p) = p {
                        let _ = p.tx.send(Err(CdpError::FrameTooLarge));
                    }
                }
                Frame::TooLarge(None) => {
                    i.dropped_events.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
    if let Some(i) = inner.upgrade() {
        i.close();
    }
}

fn dispatch(inner: &Inner, events: &mpsc::Sender<Event>, frame: &[u8]) {
    let Ok(mut v) = serde_json::from_slice::<Value>(frame) else {
        return;
    };
    if let Some(id) = v.get("id").and_then(Value::as_u64) {
        let p = inner.pending.lock().ok().and_then(|mut p| p.remove(&id));
        let Some(p) = p else {
            return;
        };
        let r = if let Some(e) = v.get("error") {
            let code = e.get("code").and_then(Value::as_i64).unwrap_or(0);
            let message = if p.secret {
                "(withheld)".to_owned()
            } else {
                e.get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .chars()
                    .take(512)
                    .collect()
            };
            Err(CdpError::Protocol { code, message })
        } else {
            match v.get_mut("result").map(Value::take) {
                Some(r) => Ok(r),
                None => Err(CdpError::Malformed),
            }
        };
        let _ = p.tx.send(r);
        return;
    }
    let Some(method) = v.get("method").and_then(Value::as_str).map(str::to_owned) else {
        return;
    };
    let ev = Event {
        method,
        session_id: v
            .get("sessionId")
            .and_then(Value::as_str)
            .map(str::to_owned),
        params: v.get_mut("params").map(Value::take).unwrap_or(Value::Null),
    };
    if events.try_send(ev).is_err() {
        inner.dropped_events.fetch_add(1, Ordering::Relaxed);
    }
}

// ------------------------------------------------------------------------- typed commands

/// `Browser.getVersion`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrowserVersion {
    pub protocol_version: String,
    /// `Edg/143.0.3650.66`, `HeadlessEdg/...` or similar.
    pub product: String,
    pub user_agent: String,
    pub js_version: String,
}

fn str_field(v: &Value, k: &str) -> Result<String, CdpError> {
    v.get(k)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or(CdpError::Malformed)
}

impl Connection {
    pub async fn browser_version(&self, timeout: Duration) -> Result<BrowserVersion, CdpError> {
        let v = self
            .call_with_timeout("Browser.getVersion", json!({}), None, timeout)
            .await?;
        Ok(BrowserVersion {
            protocol_version: str_field(&v, "protocolVersion")?,
            product: str_field(&v, "product")?,
            user_agent: str_field(&v, "userAgent")?,
            js_version: v
                .get("jsVersion")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
        })
    }

    /// A new in-memory browser context (no disk profile of its own; gone when disposed).
    pub async fn create_browser_context(&self) -> Result<String, CdpError> {
        let v = self
            .call(
                "Target.createBrowserContext",
                json!({ "disposeOnDetach": true }),
                None,
            )
            .await?;
        str_field(&v, "browserContextId")
    }

    /// A context whose connections all go through `proxy_server` (its own egress proxy, so the
    /// proxy can tell this context's connections apart: the post-fill lock, step 5), but those
    /// matched by `bypass` (`<-loopback>`: none is direct).
    pub async fn create_browser_context_proxied(
        &self,
        proxy_server: &str,
        bypass: &str,
    ) -> Result<String, CdpError> {
        let v = self
            .call(
                "Target.createBrowserContext",
                json!({ "disposeOnDetach": true, "proxyServer": proxy_server, "proxyBypassList": bypass }),
                None,
            )
            .await?;
        str_field(&v, "browserContextId")
    }

    pub async fn dispose_browser_context(&self, context: &str) -> Result<(), CdpError> {
        self.call(
            "Target.disposeBrowserContext",
            json!({ "browserContextId": context }),
            None,
        )
        .await
        .map(|_| ())
    }

    pub async fn create_target(&self, context: &str, url: &str) -> Result<String, CdpError> {
        let v = self
            .call(
                "Target.createTarget",
                json!({ "url": url, "browserContextId": context }),
                None,
            )
            .await?;
        str_field(&v, "targetId")
    }

    /// Attach in flat mode; the returned session id goes with every call for that tab.
    pub async fn attach_to_target(&self, target: &str) -> Result<String, CdpError> {
        let v = self
            .call(
                "Target.attachToTarget",
                json!({ "targetId": target, "flatten": true }),
                None,
            )
            .await?;
        str_field(&v, "sessionId")
    }

    pub async fn close_target(&self, target: &str) -> Result<(), CdpError> {
        self.call("Target.closeTarget", json!({ "targetId": target }), None)
            .await
            .map(|_| ())
    }

    /// Ask the browser to exit. It may close the pipe before it answers.
    pub async fn browser_close(&self, timeout: Duration) -> Result<(), CdpError> {
        match self
            .call_with_timeout("Browser.close", json!({}), None, timeout)
            .await
        {
            Ok(_) | Err(CdpError::Closed) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

/// One attached tab (flat session).
#[derive(Debug, Clone)]
pub struct Session {
    conn: Connection,
    id: String,
}

impl Session {
    pub fn new(conn: Connection, id: String) -> Self {
        Self { conn, id }
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub async fn call(&self, method: &str, params: Value) -> Result<Value, CdpError> {
        self.conn.call(method, params, Some(&self.id)).await
    }

    pub async fn enable_page_and_runtime(&self) -> Result<(), CdpError> {
        self.call("Page.enable", json!({})).await?;
        self.call("Runtime.enable", json!({})).await.map(|_| ())
    }

    /// `Page.navigate`; returns the main frame id. A navigation the browser refused (for
    /// example blocked by the navigation lock) is an error with its `errorText`.
    pub async fn navigate(&self, url: &str) -> Result<String, CdpError> {
        let v = self.call("Page.navigate", json!({ "url": url })).await?;
        if let Some(e) = v.get("errorText").and_then(Value::as_str) {
            return Err(CdpError::Protocol {
                code: 0,
                message: e.chars().take(256).collect(),
            });
        }
        str_field(&v, "frameId")
    }

    /// `Page.captureScreenshot` as decoded bytes (`jpeg` with `quality`, or `png`).
    pub async fn screenshot(&self, jpeg_quality: Option<u8>) -> Result<Vec<u8>, CdpError> {
        use base64::Engine as _;
        let params = match jpeg_quality {
            Some(q) => json!({ "format": "jpeg", "quality": q.min(100) }),
            None => json!({ "format": "png" }),
        };
        let v = self.call("Page.captureScreenshot", params).await?;
        let data = v
            .get("data")
            .and_then(Value::as_str)
            .ok_or(CdpError::Malformed)?;
        base64::engine::general_purpose::STANDARD
            .decode(data)
            .map_err(|_| CdpError::Malformed)
    }

    /// Intercept main-document requests (`Fetch.requestPaused` events follow): the navigation
    /// lock after a credential fill continues or fails each one.
    pub async fn intercept_documents(&self) -> Result<(), CdpError> {
        self.call(
            "Fetch.enable",
            json!({ "patterns": [{ "urlPattern": "*", "resourceType": "Document", "requestStage": "Request" }] }),
        )
        .await
        .map(|_| ())
    }

    pub async fn continue_request(&self, request_id: &str) -> Result<(), CdpError> {
        self.call("Fetch.continueRequest", json!({ "requestId": request_id }))
            .await
            .map(|_| ())
    }

    pub async fn fail_request(&self, request_id: &str) -> Result<(), CdpError> {
        self.call(
            "Fetch.failRequest",
            json!({ "requestId": request_id, "errorReason": "BlockedByClient" }),
        )
        .await
        .map(|_| ())
    }

    pub async fn set_user_agent(&self, ua: &crate::launch::UaOverride) -> Result<(), CdpError> {
        self.call("Emulation.setUserAgentOverride", ua.to_params())
            .await
            .map(|_| ())
    }

    /// `Runtime.evaluate` with `returnByValue`; the caller redacts the result.
    pub async fn evaluate(&self, expression: &str) -> Result<Value, CdpError> {
        let v = self
            .call(
                "Runtime.evaluate",
                json!({ "expression": expression, "returnByValue": true, "awaitPromise": true }),
            )
            .await?;
        if v.get("exceptionDetails").is_some() {
            return Err(CdpError::Protocol {
                code: 0,
                message: "the expression threw".to_owned(),
            });
        }
        Ok(v.get("result")
            .and_then(|r| r.get("value"))
            .cloned()
            .unwrap_or(Value::Null))
    }

    /// A left click at CSS pixel `(x, y)` of the viewport.
    pub async fn click(&self, x: f64, y: f64) -> Result<(), CdpError> {
        for (kind, extra) in [
            ("mouseMoved", json!({})),
            ("mousePressed", json!({ "button": "left", "clickCount": 1 })),
            (
                "mouseReleased",
                json!({ "button": "left", "clickCount": 1 }),
            ),
        ] {
            let mut p = json!({ "type": kind, "x": x, "y": y });
            if let (Some(p), Some(e)) = (p.as_object_mut(), extra.as_object()) {
                p.extend(e.clone());
            }
            self.call("Input.dispatchMouseEvent", p).await?;
        }
        Ok(())
    }

    /// Type a secret into the focused element (see [`Connection::insert_secret_text`]).
    pub async fn insert_secret_text(&self, text: &Zeroizing<String>) -> Result<(), CdpError> {
        self.conn.insert_secret_text(&self.id, text).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};

    #[test]
    fn frames_split_on_nul_across_chunks() {
        let mut d = FrameDecoder::new();
        assert!(d.push(b"{\"a\"").is_empty());
        let f = d.push(b":1}\0{\"b\":2}\0{\"c\"");
        assert_eq!(
            f,
            vec![
                Frame::Data(b"{\"a\":1}".to_vec()),
                Frame::Data(b"{\"b\":2}".to_vec())
            ]
        );
        let f = d.push(b":3}\0");
        assert_eq!(f, vec![Frame::Data(b"{\"c\":3}".to_vec())]);
        assert!(d.push(b"").is_empty());
    }

    #[test]
    fn oversized_frame_is_skipped() {
        let mut d = FrameDecoder::new();
        assert!(d.push(b"{\"id\":42,\"result\":\"").is_empty());
        let big = vec![b'x'; MAX_FRAME];
        assert!(d.push(&big).is_empty());
        assert!(d.push(&big).is_empty());
        assert!(d.buf.is_empty(), "nothing of it is kept");
        assert_eq!(
            d.push(b"\"}\0{\"id\":43,\"result\":{}}\0"),
            vec![
                Frame::TooLarge(Some(42)),
                Frame::Data(b"{\"id\":43,\"result\":{}}".to_vec())
            ]
        );
        // An event: no id.
        let mut big = b"{\"method\":\"X\",\"params\":\"".to_vec();
        big.resize(MAX_FRAME + 10, b'y');
        big.push(0);
        assert_eq!(d.push(&big), vec![Frame::TooLarge(None)]);
        assert_eq!(head_id(b"{\"id\":7,"), Some(7));
        assert_eq!(head_id(b"{\"id\":7"), None);
    }

    #[test]
    fn call_frames_are_json_with_one_trailing_nul() {
        let f = encode_call(7, "Page.navigate", &json!({ "url": "a\u{0}b" }), Some("S"));
        assert_eq!(f.iter().filter(|b| **b == 0).count(), 1);
        assert_eq!(f.last(), Some(&0));
        let v: Value = serde_json::from_slice(&f[..f.len() - 1]).unwrap();
        assert_eq!(v["id"], 7);
        assert_eq!(v["sessionId"], "S");
        assert_eq!(v["params"]["url"], "a\u{0}b");
    }

    #[test]
    fn secret_frame_is_valid_and_does_not_reallocate() {
        let text = "p\"w\\d\u{1}한글";
        let f = encode_secret_insert(3, "SID", text).unwrap();
        assert_eq!(f.last(), Some(&0));
        let v: Value = serde_json::from_slice(&f[..f.len() - 1]).unwrap();
        assert_eq!(v["method"], "Input.insertText");
        assert_eq!(v["sessionId"], "SID");
        assert_eq!(v["params"]["text"], text);
        assert_eq!(v["id"], 3);
        // Worst case: every byte escaped.
        let worst = "\u{1}".repeat(100);
        assert!(encode_secret_insert(4, "SID", &worst).is_ok());
    }

    /// A fake browser on in-memory pipes: answers each call by echoing its id, with an event
    /// first; `Fail.me` gets an error; `Input.insertText` an error that must be withheld.
    fn fake_browser() -> (Connection, Events) {
        let (to_fake_r, to_fake_w) = std::io::pipe().unwrap();
        let (from_fake_r, mut from_fake_w) = std::io::pipe().unwrap();
        std::thread::spawn(move || {
            let mut r = BufReader::new(to_fake_r);
            loop {
                let mut frame = Vec::new();
                match r.read_until(0, &mut frame) {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
                frame.pop();
                let v: Value = serde_json::from_slice(&frame).unwrap();
                let id = v["id"].as_u64().unwrap();
                let method = v["method"].as_str().unwrap().to_owned();
                if method == "Never.answer" {
                    continue;
                }
                let ev =
                    json!({ "method": "Test.event", "params": { "for": id }, "sessionId": "S" });
                let reply = match method.as_str() {
                    "Fail.me" => {
                        json!({ "id": id, "error": { "code": -32000, "message": "nope" } })
                    }
                    "Input.insertText" => {
                        json!({ "id": id, "error": { "code": -32602, "message": v["params"]["text"] } })
                    }
                    _ => json!({ "id": id, "result": { "echo": method } }),
                };
                let mut out = serde_json::to_vec(&ev).unwrap();
                out.push(0);
                out.extend(serde_json::to_vec(&reply).unwrap());
                out.push(0);
                if from_fake_w.write_all(&out).is_err() {
                    return;
                }
            }
        });
        Connection::start(from_fake_r, to_fake_w, Duration::from_secs(5)).unwrap()
    }

    #[tokio::test]
    async fn calls_get_their_replies_and_events_flow() {
        let (c, mut ev) = fake_browser();
        let (a, b) = tokio::join!(
            c.call("A.one", json!({}), None),
            c.call("B.two", json!({}), Some("S"))
        );
        assert_eq!(a.unwrap()["echo"], "A.one");
        assert_eq!(b.unwrap()["echo"], "B.two");
        let e = ev.recv().await.unwrap();
        assert_eq!(e.method, "Test.event");
        assert_eq!(e.session_id.as_deref(), Some("S"));
        match c.call("Fail.me", json!({}), None).await {
            Err(CdpError::Protocol { code, message }) => {
                assert_eq!(code, -32000);
                assert_eq!(message, "nope");
            }
            r => panic!("{r:?}"),
        }
    }

    #[tokio::test]
    async fn secret_call_errors_withhold_the_message() {
        let (c, _ev) = fake_browser();
        let secret = Zeroizing::new("hunter2-secret".to_owned());
        match c.insert_secret_text("S", &secret).await {
            Err(e @ CdpError::Protocol { .. }) => {
                let shown = format!("{e} {e:?}");
                assert!(!shown.contains("hunter2"), "{shown}");
            }
            r => panic!("{r:?}"),
        }
    }

    #[tokio::test]
    async fn a_call_without_answer_times_out() {
        let (c, _ev) = fake_browser();
        let r = c
            .call_with_timeout("Never.answer", json!({}), None, Duration::from_millis(100))
            .await;
        assert!(matches!(r, Err(CdpError::Timeout)), "{r:?}");
        // The connection still works afterwards.
        assert!(c.call("A.one", json!({}), None).await.is_ok());
    }

    #[tokio::test]
    async fn closing_fails_waiting_and_later_calls() {
        let (c, _ev) = fake_browser();
        let c2 = c.clone();
        let waiting = tokio::spawn(async move {
            c2.call_with_timeout("Never.answer", json!({}), None, Duration::from_secs(10))
                .await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        c.close();
        assert!(matches!(waiting.await.unwrap(), Err(CdpError::Closed)));
        assert!(matches!(
            c.call("A.one", json!({}), None).await,
            Err(CdpError::Closed)
        ));
        assert!(c.is_closed());
    }

    #[tokio::test]
    async fn browser_exit_closes_the_connection() {
        let (to_r, to_w) = std::io::pipe().unwrap();
        let (from_r, from_w) = std::io::pipe().unwrap();
        let (c, _ev) = Connection::start(from_r, to_w, Duration::from_secs(5)).unwrap();
        drop(from_w);
        drop(to_r);
        let r = c.call("A.one", json!({}), None).await;
        assert!(matches!(r, Err(CdpError::Closed)), "{r:?}");
    }
}
