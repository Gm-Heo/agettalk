//! The agent browser's egress proxy: every connection the browser makes goes through it
//! (`--proxy-server`, loopback not bypassed, WebRTC without non-proxied UDP), so what CDP
//! `Fetch` does not see (WebSocket, preconnects, WebRTC over TCP) is still checked, and names are
//! resolved **here**, where the addresses are checked.
//!
//! * Listens on `127.0.0.1`, an ephemeral port, one per browser start.
//! * `CONNECT host:port` (https, wss) and absolute-form `http://` requests (http, ws). Anything
//!   else is refused.
//! * The name is resolved once; if **any** address is not public ([`is_private_ip`]), or the name
//!   is a local one ([`is_private_host`]), the connection is refused unless the owner listed
//!   that exact host and port. The proxy connects to the address it checked (never resolves
//!   again) and never to itself.
//! * A refused connection gets `403` and is closed; nothing is logged.
//!
//! **One proxy per browser context** ([`EgressProxy::start_for`], given to
//! `Target.createBrowserContext{proxyServer}`): its port tells which context a connection is for,
//! so the context's post-fill lock ([`ContextLock`]) applies here too. After a credential fill
//! every new connection of the context (WebSocket, WebTransport over TCP, preconnects, `fetch`
//! alike) must go to an origin the lock admits, or it gets `403`; and every connection that was
//! open before the fill and is not admitted is **cut** at the fill. A `CONNECT host:port` is
//! taken as `https://host:port` (https and wss), an absolute-form request as `http://host:port`
//! (http and ws). The browser-level proxy ([`EgressProxy::start`]) carries no context.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

use tokio::sync::Notify;

use crate::origin::{Origin, OriginHost, SitePattern};
use crate::policy::{FillGuard, OwnerListed, is_private_host, is_private_ip};

/// A request head at most.
const MAX_HEAD: usize = 16 * 1024;
/// Connections at once.
const MAX_CONNECTIONS: usize = 256;
const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The owner-listed origins the proxy lets through to a local address (shared with the
/// manager; read at each connection).
pub type SharedOwner = Arc<Mutex<OwnerListed>>;

/// The post-fill lock of one browser context, shared by its request hook (CDP `Fetch`, through
/// [`ContextLock::guard`]) and its own egress proxy. Set once by [`ContextLock::fill`] and never
/// undone (the context closes instead).
#[derive(Debug, Default)]
pub struct ContextLock {
    inner: Mutex<LockInner>,
}

#[derive(Debug, Default)]
struct LockInner {
    guard: FillGuard,
    next: u64,
    /// Open connections: their origin and the signal that cuts them.
    conns: Vec<(u64, Origin, Arc<Notify>)>,
}

/// One registered connection; leaves the lock's list when dropped.
struct ConnTicket<'a> {
    lock: &'a ContextLock,
    id: u64,
    cut: Arc<Notify>,
}

impl Drop for ConnTicket<'_> {
    fn drop(&mut self) {
        self.lock.lock().conns.retain(|(i, _, _)| *i != self.id);
    }
}

impl ContextLock {
    fn lock(&self) -> std::sync::MutexGuard<'_, LockInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The lock as it is now (for the `Fetch.requestPaused` decision).
    pub fn guard(&self) -> FillGuard {
        self.lock().guard.clone()
    }

    pub fn is_filled(&self) -> bool {
        self.lock().guard.filled
    }

    /// A credential is about to be typed: from now on only `sites` and `also_allow` (added to
    /// what an earlier fill allowed). Every open connection that the lock does not admit is cut
    /// now. Returns how many were cut.
    pub fn fill(&self, sites: Vec<SitePattern>, also_allow: Vec<Origin>) -> usize {
        let mut g = self.lock();
        g.guard.filled = true;
        g.guard.sites.extend(sites);
        g.guard.also_allow.extend(also_allow);
        let guard = g.guard.clone();
        let mut cut = 0;
        g.conns.retain(|(_, o, n)| {
            if guard.admits(o) {
                return true;
            }
            // A stored permit: a connection between its check and its wait still ends.
            n.notify_one();
            cut += 1;
            false
        });
        cut
    }

    /// Registers a connection to `origin`, or `None` when the lock refuses it now. Checked and
    /// registered under one lock, so a fill can never miss a connection that was let through.
    fn register(&self, origin: Origin) -> Option<ConnTicket<'_>> {
        let mut g = self.lock();
        if g.guard.filled && !g.guard.admits(&origin) {
            return None;
        }
        g.next += 1;
        let id = g.next;
        let cut = Arc::new(Notify::new());
        g.conns.push((id, origin, cut.clone()));
        Some(ConnTicket {
            lock: self,
            id,
            cut,
        })
    }

    /// Open connections (tests).
    pub fn open_connections(&self) -> usize {
        self.lock().conns.len()
    }
}

/// The origin a proxied connection is for: `CONNECT` is https/wss, absolute form http/ws.
fn conn_origin(tls: bool, host: &str, port: u16) -> Option<Origin> {
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let scheme = if tls { "https" } else { "http" };
    Origin::of_page(&format!("{scheme}://{host}:{port}/")).ok()
}

/// A running proxy; stops when dropped.
#[derive(Debug)]
pub struct EgressProxy {
    port: u16,
    task: JoinHandle<()>,
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl EgressProxy {
    /// The browser-level proxy (no context lock).
    pub async fn start(owner: SharedOwner) -> std::io::Result<EgressProxy> {
        Self::start_for(owner, None).await
    }

    /// A proxy for one browser context: its connections also obey `lock` (see the module docs).
    pub async fn start_for(
        owner: SharedOwner,
        lock: Option<Arc<ContextLock>>,
    ) -> std::io::Result<EgressProxy> {
        let l = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
        let port = l.local_addr()?.port();
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let task = tokio::spawn(async move {
            loop {
                let Ok((c, peer)) = l.accept().await else {
                    // Out of sockets or similar: do not spin.
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                // The browser only (the listener is on loopback).
                if !peer.ip().is_loopback() {
                    continue;
                }
                let Ok(permit) = slots.clone().acquire_owned().await else {
                    return;
                };
                let owner = owner.clone();
                let lock = lock.clone();
                tokio::spawn(async move {
                    let _ = serve(c, port, &owner, lock.as_deref()).await;
                    drop(permit);
                });
            }
        });
        Ok(EgressProxy { port, task })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// `proxyServer` of `Target.createBrowserContext` for a context proxy.
    pub fn server(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// `proxyBypassList` of a context: loopback goes through the proxy too.
    pub const BYPASS: &'static str = "<-loopback>";

    /// The browser switches that send everything through it.
    pub fn browser_args(&self) -> Vec<std::ffi::OsString> {
        vec![
            format!("--proxy-server=http://127.0.0.1:{}", self.port).into(),
            // Loopback goes through the proxy too (Chromium bypasses it by default).
            "--proxy-bypass-list=<-loopback>".into(),
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".into(),
        ]
    }
}

/// Why a target is refused (debug log only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    BadRequest,
    PrivateAddress,
    Itself,
    NoAddress,
    /// After a credential fill in this context: not an origin of the filled site.
    LockedAfterFill,
}

/// `host:port` of a `CONNECT` target (`[v6]:port` too).
fn split_authority(a: &str) -> Option<(String, u16)> {
    let (h, p) = a.rsplit_once(':')?;
    let port: u16 = p.parse().ok().filter(|p| *p != 0)?;
    let h = h
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(h);
    if h.is_empty() || h.len() > 253 {
        return None;
    }
    Some((h.to_ascii_lowercase(), port))
}

fn listed(owner: &OwnerListed, host: &str, port: u16) -> bool {
    owner.origins.iter().any(|o: &Origin| {
        o.port() == port
            && match o.host() {
                OriginHost::Domain(d) => d.eq_ignore_ascii_case(host),
                OriginHost::Ipv4(a) => host.parse::<IpAddr>().ok() == Some(IpAddr::V4(*a)),
                OriginHost::Ipv6(a) => host.parse::<IpAddr>().ok() == Some(IpAddr::V6(*a)),
            }
    })
}

/// The addresses to connect to for `host:port`, or why not.
pub async fn check_target(
    host: &str,
    port: u16,
    own_port: u16,
    owner: &OwnerListed,
) -> Result<Vec<SocketAddr>, Refused> {
    let addrs: Vec<SocketAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, port)],
        Err(_) => {
            let looked =
                tokio::time::timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((host, port))).await;
            match looked {
                Ok(Ok(a)) => a.collect(),
                _ => return Err(Refused::NoAddress),
            }
        }
    };
    if addrs.is_empty() {
        return Err(Refused::NoAddress);
    }
    if addrs
        .iter()
        .any(|a| a.port() == own_port && a.ip().is_loopback())
    {
        return Err(Refused::Itself);
    }
    if listed(owner, host, port) {
        return Ok(addrs);
    }
    let local_name =
        host.parse::<IpAddr>().is_err() && is_private_host(&OriginHost::Domain(host.to_owned()));
    if local_name || addrs.iter().any(|a| is_private_ip(a.ip())) {
        return Err(Refused::PrivateAddress);
    }
    Ok(addrs)
}

async fn refuse(c: &mut TcpStream, _why: Refused) {
    let _ = c
        .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await;
}

/// One head (up to the empty line) read on top of `buf` (bytes already read): it and the bytes
/// after it.
async fn read_head<R: tokio::io::AsyncRead + Unpin>(
    c: &mut R,
    mut buf: Vec<u8>,
) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut chunk = [0u8; 2048];
    loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(i + 4);
            return Some((buf, rest));
        }
        if buf.len() > MAX_HEAD {
            return None;
        }
        let n = c.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

async fn connect(addrs: &[SocketAddr]) -> Option<TcpStream> {
    for a in addrs {
        if let Ok(Ok(s)) = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(a)).await {
            return Some(s);
        }
    }
    None
}

/// Copies both ways until either side ends or the context lock cuts the connection.
async fn pipe(c: &mut TcpStream, up: &mut TcpStream, ticket: Option<&ConnTicket<'_>>) {
    match ticket {
        Some(t) => {
            tokio::select! {
                _ = tokio::io::copy_bidirectional(c, up) => {}
                () = t.cut.notified() => {}
            }
        }
        None => {
            let _ = tokio::io::copy_bidirectional(c, up).await;
        }
    }
}

async fn serve(
    mut c: TcpStream,
    own_port: u16,
    owner: &SharedOwner,
    lock: Option<&ContextLock>,
) -> std::io::Result<()> {
    let Ok(Some((head, rest))) =
        tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut c, Vec::with_capacity(1024))).await
    else {
        return Ok(());
    };
    let Ok(text) = std::str::from_utf8(&head) else {
        refuse(&mut c, Refused::BadRequest).await;
        return Ok(());
    };
    let mut lines = text.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split(' ');
    let (Some(method), Some(target), Some(_version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        refuse(&mut c, Refused::BadRequest).await;
        return Ok(());
    };
    let owner = owner.lock().unwrap_or_else(PoisonError::into_inner).clone();
    if method == "CONNECT" {
        let Some((host, port)) = split_authority(target) else {
            refuse(&mut c, Refused::BadRequest).await;
            return Ok(());
        };
        let addrs = match check_target(&host, port, own_port, &owner).await {
            Ok(a) => a,
            Err(why) => {
                refuse(&mut c, why).await;
                return Ok(());
            }
        };
        let ticket = match admit(lock, true, &host, port) {
            Ok(t) => t,
            Err(why) => {
                refuse(&mut c, why).await;
                return Ok(());
            }
        };
        let Some(mut up) = connect(&addrs).await else {
            let _ = c
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Ok(());
        };
        c.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        if !rest.is_empty() {
            up.write_all(&rest).await?;
        }
        pipe(&mut c, &mut up, ticket.as_ref()).await;
        return Ok(());
    }
    // Absolute form: `GET http://host:port/path HTTP/1.1` (http and ws only).
    let Ok(url) = url::Url::parse(target) else {
        refuse(&mut c, Refused::BadRequest).await;
        return Ok(());
    };
    if !matches!(url.scheme(), "http" | "ws")
        || !method.bytes().all(|b| b.is_ascii_uppercase())
        || !url.username().is_empty()
        || url.password().is_some()
    {
        refuse(&mut c, Refused::BadRequest).await;
        return Ok(());
    }
    let host = match url.host() {
        Some(url::Host::Domain(d)) => d.to_ascii_lowercase(),
        Some(url::Host::Ipv4(a)) => a.to_string(),
        Some(url::Host::Ipv6(a)) => a.to_string(),
        None => {
            refuse(&mut c, Refused::BadRequest).await;
            return Ok(());
        }
    };
    let port = url.port_or_known_default().unwrap_or(80);
    let addrs = match check_target(&host, port, own_port, &owner).await {
        Ok(a) => a,
        Err(why) => {
            refuse(&mut c, why).await;
            return Ok(());
        }
    };
    let ticket = match admit(lock, false, &host, port) {
        Ok(t) => t,
        Err(why) => {
            refuse(&mut c, why).await;
            return Ok(());
        }
    };
    let Some(mut up) = connect(&addrs).await else {
        let _ = c
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Ok(());
    };
    let mut path = url.path().to_owned();
    if let Some(q) = url.query() {
        path.push('?');
        path.push_str(q);
    }
    let upgrade = text
        .to_ascii_lowercase()
        .lines()
        .any(|l| l.starts_with("upgrade:"));
    let mut out = format!("{method} {path} HTTP/1.1\r\n");
    for l in lines.filter(|l| !l.is_empty()) {
        let name = l
            .split(':')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "proxy-connection" | "proxy-authorization" | "keep-alive"
        ) || (name == "connection" && !upgrade)
        {
            continue;
        }
        out.push_str(l);
        out.push_str("\r\n");
    }
    // One request per connection: the next one may be for another host.
    if !upgrade {
        out.push_str("Connection: close\r\n");
    }
    out.push_str("\r\n");
    up.write_all(out.as_bytes()).await?;
    if !rest.is_empty() {
        up.write_all(&rest).await?;
    }
    if upgrade {
        pipe(&mut c, &mut up, ticket.as_ref()).await;
        return Ok(());
    }
    let answer = answer_closed(&mut c, &mut up);
    match &ticket {
        Some(t) => {
            tokio::select! {
                () = answer => {}
                () = t.cut.notified() => {}
            }
        }
        None => answer.await,
    }
    Ok(())
}

/// A plain http request's body goes up while its answer comes down (a body larger than the
/// head's read, or one sent after `100 Continue`, does not wait for the answer). Interim
/// `1xx` heads pass as they are; the final head says `Connection: close`, so the browser
/// never sends a request for another host down this connection (it would reach this checked
/// host instead). Ends when the answer does.
async fn answer_closed(c: &mut TcpStream, up: &mut TcpStream) {
    let (mut cr, mut cw) = c.split();
    let (mut ur, mut uw) = up.split();
    let upload = async {
        let _ = tokio::io::copy(&mut cr, &mut uw).await;
        let _ = uw.shutdown().await;
        std::future::pending::<()>().await;
    };
    let download = async {
        let mut pending = Vec::new();
        loop {
            let Ok(Some((head, rest))) =
                tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut ur, pending)).await
            else {
                return;
            };
            if is_interim(&head) {
                if cw.write_all(&head).await.is_err() {
                    return;
                }
                pending = rest;
                continue;
            }
            if cw.write_all(&close_response_head(&head)).await.is_err()
                || cw.write_all(&rest).await.is_err()
            {
                return;
            }
            break;
        }
        let _ = tokio::io::copy(&mut ur, &mut cw).await;
        let _ = cw.shutdown().await;
    };
    tokio::select! {
        () = upload => {}
        () = download => {}
    }
}

/// An interim response head (`HTTP/1.x 1xx`, not `101`: only an upgrade switches).
fn is_interim(head: &[u8]) -> bool {
    head.len() >= 12
        && head.starts_with(b"HTTP/1.")
        && head[8] == b' '
        && head[9] == b'1'
        && &head[9..12] != b"101"
}

/// The context lock's word on a connection (`Ok(None)`: the browser-level proxy, no lock).
fn admit<'a>(
    lock: Option<&'a ContextLock>,
    tls: bool,
    host: &str,
    port: u16,
) -> Result<Option<ConnTicket<'a>>, Refused> {
    let Some(lock) = lock else {
        return Ok(None);
    };
    let origin = conn_origin(tls, host, port).ok_or(Refused::BadRequest)?;
    lock.register(origin)
        .map(Some)
        .ok_or(Refused::LockedAfterFill)
}

/// A response head with its connection headers replaced by `Connection: close`.
fn close_response_head(head: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(head);
    let mut out = String::with_capacity(text.len() + 40);
    for (i, l) in text.split("\r\n").filter(|l| !l.is_empty()).enumerate() {
        let name = l
            .split(':')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if i > 0
            && matches!(
                name.as_str(),
                "connection" | "keep-alive" | "proxy-connection"
            )
        {
            continue;
        }
        out.push_str(l);
        out.push_str("\r\n");
    }
    out.push_str("Connection: close\r\nProxy-Connection: close\r\n\r\n");
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn none() -> OwnerListed {
        OwnerListed::default()
    }

    #[test]
    fn answers_close_the_connection() {
        let h = close_response_head(b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\nContent-Length: 2\r\n\r\n");
        assert_eq!(
            String::from_utf8(h).unwrap(),
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\nProxy-Connection: close\r\n\r\n"
        );
    }

    #[test]
    fn authorities() {
        assert_eq!(
            split_authority("Example.com:443"),
            Some(("example.com".into(), 443))
        );
        assert_eq!(split_authority("[::1]:8443"), Some(("::1".into(), 8443)));
        assert_eq!(split_authority("a.com"), None);
        assert_eq!(split_authority("a.com:0"), None);
        assert_eq!(split_authority(":443"), None);
    }

    #[tokio::test]
    async fn private_targets_are_refused_unless_listed() {
        for (h, p) in [
            ("127.0.0.1", 80),
            ("10.1.2.3", 443),
            ("::1", 443),
            ("localhost", 443),
            ("169.254.169.254", 80),
        ] {
            assert_eq!(
                check_target(h, p, 1, &none()).await,
                Err(Refused::PrivateAddress),
                "{h}"
            );
        }
        let o = OwnerListed {
            origins: vec![Origin::of_page("http://127.0.0.1:8080/").unwrap()],
        };
        assert!(check_target("127.0.0.1", 8080, 1, &o).await.is_ok());
        assert_eq!(
            check_target("127.0.0.1", 8081, 1, &o).await,
            Err(Refused::PrivateAddress)
        );
        // Never itself, listed or not.
        assert_eq!(
            check_target("127.0.0.1", 8080, 8080, &o).await,
            Err(Refused::Itself)
        );
        assert!(check_target("93.184.215.14", 443, 1, &none()).await.is_ok());
    }

    /// A context proxy: before a fill a listed target goes through; the fill cuts an open
    /// tunnel to an origin outside the site (a WebSocket opened before the fill) and refuses
    /// new ones; the filled site's own origin still connects.
    #[tokio::test]
    async fn the_context_lock_cuts_and_refuses_after_a_fill() {
        // An echo server that keeps the connection open.
        let srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sp = srv.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = srv.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 256];
                    while let Ok(n) = s.read(&mut b).await {
                        if n == 0 || s.write_all(&b[..n]).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        let local = |p: u16| Origin::of_page(&format!("http://127.0.0.1:{p}/")).unwrap();
        let owner: SharedOwner = Arc::new(Mutex::new(OwnerListed {
            origins: vec![local(sp)],
        }));
        let lock = Arc::new(ContextLock::default());
        let proxy = EgressProxy::start_for(owner, Some(lock.clone())).await.unwrap();
        let open = || async {
            let mut c = TcpStream::connect(("127.0.0.1", proxy.port())).await.unwrap();
            c.write_all(format!("CONNECT 127.0.0.1:{sp} HTTP/1.1\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut head = [0u8; 39];
            c.read_exact(&mut head).await.unwrap();
            (c, String::from_utf8_lossy(&head).into_owned())
        };
        let (mut before, head) = open().await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        before.write_all(b"ping").await.unwrap();
        let mut b = [0u8; 4];
        before.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"ping");
        assert_eq!(lock.open_connections(), 1);
        // The fill admits another origin only: the open tunnel is cut.
        let site = SitePattern::parse("https://bank.example.com").unwrap();
        assert_eq!(lock.fill(vec![site], Vec::new()), 1);
        let mut rest = Vec::new();
        let n = tokio::time::timeout(Duration::from_secs(5), before.read_to_end(&mut rest))
            .await
            .expect("cut")
            .unwrap_or(0);
        assert_eq!(n, 0, "nothing more after the cut");
        // A new one is refused.
        let (_, head) = open().await;
        assert!(head.starts_with("HTTP/1.1 403"), "{head}");
        // An origin of the lock connects (CONNECT is https://host:port).
        let me = Origin::of_page(&format!("https://127.0.0.1:{sp}/")).unwrap();
        lock.fill(Vec::new(), vec![me]);
        let (_, head) = open().await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert!(lock.is_filled());
    }

    #[test]
    fn connection_origins() {
        assert_eq!(
            conn_origin(true, "example.com", 443).unwrap().to_string(),
            "https://example.com"
        );
        assert_eq!(
            conn_origin(false, "::1", 8080).unwrap().to_string(),
            "http://[::1]:8080"
        );
    }

    /// B1: a POST whose body comes after `100 Continue` (and after the head, in pieces) reaches
    /// the server, the interim head reaches the browser as it is, and the final one says
    /// `Connection: close`.
    #[tokio::test]
    async fn a_body_after_100_continue_goes_up_while_the_answer_comes() {
        let srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sp = srv.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = srv.accept().await.unwrap();
            let (head, mut body) = read_head(&mut s, Vec::new()).await.unwrap();
            assert!(String::from_utf8_lossy(&head).contains("Expect: 100-continue"));
            s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.unwrap();
            let mut b = [0u8; 64];
            while body.len() < 10 {
                let n = s.read(&mut b).await.unwrap();
                assert!(n > 0, "the body did not come");
                body.extend_from_slice(&b[..n]);
            }
            assert_eq!(&body, b"0123456789");
            s.write_all(b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });
        let owner: SharedOwner = Arc::default();
        owner.lock().unwrap().origins =
            vec![Origin::of_page(&format!("http://127.0.0.1:{sp}/")).unwrap()];
        let proxy = EgressProxy::start(owner).await.unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", proxy.port())).await.unwrap();
        c.write_all(
            format!(
                "POST http://127.0.0.1:{sp}/up HTTP/1.1\r\nHost: 127.0.0.1:{sp}\r\nContent-Length: 10\r\nExpect: 100-continue\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let (interim, rest) = tokio::time::timeout(Duration::from_secs(5), read_head(&mut c, Vec::new()))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(interim, b"HTTP/1.1 100 Continue\r\n\r\n");
        assert!(rest.is_empty());
        c.write_all(b"01234").await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        c.write_all(b"56789").await.unwrap();
        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut out))
            .await
            .unwrap()
            .unwrap();
        let out = String::from_utf8_lossy(&out);
        assert!(out.starts_with("HTTP/1.1 200 OK\r\n"), "{out}");
        assert!(out.contains("Connection: close\r\n") && !out.contains("keep-alive"), "{out}");
        assert!(out.ends_with("ok"), "{out}");
        assert!(is_interim(b"HTTP/1.1 103 Early Hints\r\n\r\n"));
        assert!(!is_interim(b"HTTP/1.1 101 Switching Protocols\r\n\r\n"));
        assert!(!is_interim(b"HTTP/1.1 200 OK\r\n\r\n"));
    }

    /// A real round trip: an http request to a listed local server goes through; an unlisted
    /// one gets 403.
    #[tokio::test]
    async fn proxies_listed_and_refuses_unlisted() {
        let srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sp = srv.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = srv.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 1024];
                    let _ = s.read(&mut b).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                });
            }
        });
        let owner: SharedOwner = Arc::default();
        let proxy = EgressProxy::start(owner.clone()).await.unwrap();
        let ask = |req: String| {
            let port = proxy.port();
            async move {
                let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                c.write_all(req.as_bytes()).await.unwrap();
                let mut out = Vec::new();
                let _ = c.read_to_end(&mut out).await;
                String::from_utf8_lossy(&out).into_owned()
            }
        };
        let get = format!("GET http://127.0.0.1:{sp}/x HTTP/1.1\r\nHost: 127.0.0.1:{sp}\r\n\r\n");
        assert!(ask(get.clone()).await.starts_with("HTTP/1.1 403"));
        let conn = format!("CONNECT 127.0.0.1:{sp} HTTP/1.1\r\nHost: 127.0.0.1:{sp}\r\n\r\n");
        assert!(ask(conn).await.starts_with("HTTP/1.1 403"));
        owner.lock().unwrap().origins =
            vec![Origin::of_page(&format!("http://127.0.0.1:{sp}/")).unwrap()];
        let r = ask(get).await;
        assert!(r.starts_with("HTTP/1.1 200") && r.ends_with("ok"), "{r}");
        let own = format!("GET http://127.0.0.1:{}/ HTTP/1.1\r\n\r\n", proxy.port());
        assert!(ask(own).await.starts_with("HTTP/1.1 403"));
        assert!(
            ask("GET /relative HTTP/1.1\r\n\r\n".into())
                .await
                .starts_with("HTTP/1.1 403")
        );
    }
}
