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
//! Residual: the post-fill lock of one context is not applied here (the proxy does not know
//! which context a connection is for): after a fill, WebSocket traffic can still reach public
//! hosts.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

use crate::origin::{Origin, OriginHost};
use crate::policy::{OwnerListed, is_private_host, is_private_ip};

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
    pub async fn start(owner: SharedOwner) -> std::io::Result<EgressProxy> {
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
                tokio::spawn(async move {
                    let _ = serve(c, port, &owner).await;
                    drop(permit);
                });
            }
        });
        Ok(EgressProxy { port, task })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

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

async fn read_head(c: &mut TcpStream) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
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

async fn serve(mut c: TcpStream, own_port: u16, owner: &SharedOwner) -> std::io::Result<()> {
    let Ok(Some((head, rest))) = tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut c)).await else {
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
        let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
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
    if !upgrade {
        // The answer says `Connection: close` too, so the browser never sends a request for
        // another host down this connection (it would reach this checked host instead).
        let Ok(Some((head, body))) = tokio::time::timeout(HEAD_TIMEOUT, read_head(&mut up)).await
        else {
            return Ok(());
        };
        c.write_all(&close_response_head(&head)).await?;
        c.write_all(&body).await?;
    }
    let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
    Ok(())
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
