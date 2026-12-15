//! Which URLs the agent browser may load (docs/design/agent-browser.md "Navigation rules" and
//! "After a fill"). Pure, no I/O: the daemon applies these decisions to every request the browser
//! reports through CDP `Fetch.requestPaused` (all resource types) and to every `browser_navigate`.
//!
//! **Scheme and host rules (always):**
//! - `https` pages load; `http` only for an origin the owner listed;
//! - `about:blank` is the one other page allowed;
//! - `file:`, `data:`, `javascript:`, `blob:`, `chrome:`, `edge:`, `devtools:`, `view-source:`,
//!   `ftp:` and every other scheme are refused as a page;
//! - loopback, private, link-local, CGNAT, benchmark, multicast, reserved and unique-local
//!   addresses (IPv4 inside NAT64, 6to4 and mapped IPv6 too, [`is_private_ip`]), and local names
//!   (`localhost`, `*.localhost`, `*.local`, `*.localdomain`, `*.internal`, `*.intranet`,
//!   `*.corp`, `*.home`, `*.home.arpa`, `*.lan`, `*.private`, one-label names) are refused unless
//!   the owner listed that exact origin; this applies to subresources too, so a page cannot be
//!   used to probe the owner's network;
//! - a user name or password in a URL is refused.
//!
//! **After a credential fill in a browser context** ([`FillGuard::filled`]): every http(s)
//! request of that context, whatever its type (page, frame, script, image, `fetch`, form post,
//! beacon), must go to an origin of the filled site entries ([`SitePattern::matches`]) or of the
//! entry's `alsoAllowOrigins`; everything else is refused. `data:` and `blob:` subresources stay
//! allowed (they do not leave the machine).
//!
//! **Here only the URL is looked at.** A public name that resolves to a private address, and
//! WebSocket or WebRTC traffic (not seen by CDP `Fetch`), are stopped by the browser's egress
//! proxy ([`crate::proxy`]), which resolves every name itself and checks the addresses with
//! [`is_private_ip`].

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::Url;

use crate::origin::{Origin, OriginHost, Scheme, SitePattern};

/// Why a URL is refused. Codes are stable (tool errors).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Not a URL, or too long.
    Invalid,
    /// A scheme that is never a page (`file:`, `javascript:`, ...).
    Scheme,
    /// `http` to an origin the owner did not list.
    NotHttps,
    /// A user name or password in the URL.
    Userinfo,
    /// A loopback, private or local host the owner did not list.
    PrivateHost,
    /// After a fill: an origin outside the filled site and its `alsoAllowOrigins`.
    LockedAfterFill,
    /// A request of a kind this browser never makes on the agent's behalf.
    Unsupported,
}

impl Refusal {
    pub fn code(self) -> &'static str {
        match self {
            Refusal::Invalid => "browser.url_invalid",
            Refusal::Scheme => "browser.scheme_refused",
            Refusal::NotHttps => "browser.https_required",
            Refusal::Userinfo => "browser.userinfo_refused",
            Refusal::PrivateHost => "browser.private_host",
            Refusal::LockedAfterFill => "browser.locked_after_fill",
            Refusal::Unsupported => "browser.request_refused",
        }
    }
}

/// What the owner listed on the PC: origins that may also be loaded over `http`, or that are on
/// a private network. Exact origins only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OwnerListed {
    pub origins: Vec<Origin>,
}

impl OwnerListed {
    fn contains(&self, o: &Origin) -> bool {
        self.origins.iter().any(|x| x == o)
    }
}

/// The post-fill state of one browser context.
#[derive(Debug, Clone, Default)]
pub struct FillGuard {
    /// A credential was filled in this context (stays set until the context closes).
    pub filled: bool,
    /// The site entries whose credentials were filled here.
    pub sites: Vec<SitePattern>,
    /// Their `alsoAllowOrigins` (exact origins).
    pub also_allow: Vec<Origin>,
}

impl FillGuard {
    /// Whether `o` may be reached after the fill (a filled entry matches it, or it is one of the
    /// `alsoAllowOrigins`).
    pub fn admits(&self, o: &Origin) -> bool {
        self.sites.iter().any(|s| s.matches(o)) || self.also_allow.iter().any(|a| a == o)
    }
}

/// One request the browser reports (`Fetch.requestPaused`).
#[derive(Debug, Clone, Copy)]
pub struct RequestInfo<'a> {
    pub url: &'a str,
    /// CDP `Network.ResourceType` (`Document`, `Script`, `XHR`, `Fetch`, `Image`, ...).
    pub resource_type: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny(Refusal),
}

/// Is `host` loopback, private, link-local or a local name.
pub fn is_private_host(host: &OriginHost) -> bool {
    match host {
        OriginHost::Ipv4(a) => private_v4(*a),
        OriginHost::Ipv6(a) => private_v6(*a),
        OriginHost::Domain(d) => {
            let d = d.as_str();
            !d.contains('.')
                || d == "localhost"
                || [
                    ".localhost",
                    ".local",
                    ".localdomain",
                    ".internal",
                    ".intranet",
                    ".corp",
                    ".home",
                    ".home.arpa",
                    ".lan",
                    ".private",
                ]
                .iter()
                .any(|s| d.ends_with(s))
        }
    }
}

/// Not a public unicast address: what the agent browser never connects to unless the owner
/// listed it.
pub fn is_private_ip(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(a) => private_v4(a),
        IpAddr::V6(a) => private_v6(a),
    }
}

fn private_v4(a: Ipv4Addr) -> bool {
    let o = a.octets();
    a.is_loopback()
        || a.is_private()
        || a.is_link_local()
        || a.is_unspecified()
        || a.is_broadcast()
        || a.is_multicast()
        // 100.64.0.0/10 (carrier-grade NAT, also Tailscale).
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        // 0.0.0.0/8.
        || o[0] == 0
        // 192.0.0.0/24 (IETF protocol assignments).
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        // 198.18.0.0/15 (benchmarking).
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        // 240.0.0.0/4 (reserved).
        || o[0] >= 240
}

fn private_v6(a: Ipv6Addr) -> bool {
    if let Some(v4) = a.to_ipv4_mapped() {
        return private_v4(v4);
    }
    let s = a.segments();
    let embedded =
        |hi: u16, lo: u16| private_v4(Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo)));
    // 64:ff9b::/96 and 64:ff9b:1::/48 (NAT64): the IPv4 inside.
    if s[0] == 0x64 && s[1] == 0xff9b && (s[2..6] == [0, 0, 0, 0] || s[2] == 1) {
        return embedded(s[6], s[7]);
    }
    // 2002::/16 (6to4): the IPv4 inside.
    if s[0] == 0x2002 {
        return embedded(s[1], s[2]);
    }
    a.is_loopback()
        || a.is_unspecified()
        || a.is_multicast()
        // ::/96 (IPv4-compatible, deprecated).
        || s[..6] == [0, 0, 0, 0, 0, 0]
        // fc00::/7 unique local, fe80::/10 link local, fec0::/10 site local.
        || (s[0] & 0xfe00) == 0xfc00
        || (s[0] & 0xffc0) == 0xfe80
        || (s[0] & 0xffc0) == 0xfec0
        // 100::/64 (discard), 2001:db8::/32 (documentation).
        || (s[0] == 0x100 && s[1..4] == [0, 0, 0])
        || (s[0] == 0x2001 && s[1] == 0xdb8)
}

/// The origin of a page URL the agent asked for (`browser_navigate`) or the browser is about to
/// load as a page or frame. `Ok(None)`: `about:blank`.
pub fn check_page(url: &str, owner: &OwnerListed) -> Result<Option<Origin>, Refusal> {
    if url == "about:blank" {
        return Ok(None);
    }
    if url.len() > crate::origin::MAX_URL_LEN {
        return Err(Refusal::Invalid);
    }
    let parsed = Url::parse(url).map_err(|_| Refusal::Invalid)?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return Err(Refusal::Scheme);
    }
    let origin = Origin::of_page(url).map_err(|e| match e {
        crate::origin::OriginError::Userinfo => Refusal::Userinfo,
        _ => Refusal::Invalid,
    })?;
    check_origin(&origin, owner)?;
    Ok(Some(origin))
}

fn check_origin(origin: &Origin, owner: &OwnerListed) -> Result<(), Refusal> {
    let listed = owner.contains(origin);
    if origin.scheme() == Scheme::Http && !listed {
        return Err(Refusal::NotHttps);
    }
    if is_private_host(origin.host()) && !listed {
        return Err(Refusal::PrivateHost);
    }
    Ok(())
}

/// The decision for one request of a context (see the module docs).
pub fn decide_request(guard: &FillGuard, owner: &OwnerListed, req: &RequestInfo<'_>) -> Decision {
    let deny = Decision::Deny;
    let Ok(parsed) = Url::parse(req.url) else {
        return deny(Refusal::Invalid);
    };
    let document = req.resource_type == "Document";
    match parsed.scheme() {
        "https" | "http" => {}
        // Same-document data, never a page: only as a subresource.
        "data" | "blob" if !document => return Decision::Allow,
        _ if document => return deny(Refusal::Scheme),
        _ => return deny(Refusal::Unsupported),
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return deny(Refusal::Userinfo);
    }
    let Ok(origin) = Origin::of_page(req.url) else {
        return deny(Refusal::Invalid);
    };
    if let Err(r) = check_origin(&origin, owner) {
        return deny(r);
    }
    if guard.filled && !guard.admits(&origin) {
        return deny(Refusal::LockedAfterFill);
    }
    Decision::Allow
}

#[cfg(test)]
mod tests {
    use super::*;

    fn o(s: &str) -> Origin {
        Origin::of_page(s).unwrap()
    }

    fn none() -> OwnerListed {
        OwnerListed::default()
    }

    #[test]
    fn pages_need_https_unless_listed() {
        assert_eq!(
            check_page("https://example.com/a", &none()),
            Ok(Some(o("https://example.com")))
        );
        assert_eq!(check_page("about:blank", &none()), Ok(None));
        assert_eq!(
            check_page("http://example.com/", &none()),
            Err(Refusal::NotHttps)
        );
        let listed = OwnerListed {
            origins: vec![o("http://example.com")],
        };
        assert!(check_page("http://example.com/x", &listed).is_ok());
        // Another port is another origin.
        assert_eq!(
            check_page("http://example.com:8080/", &listed),
            Err(Refusal::NotHttps)
        );
    }

    #[test]
    fn page_schemes_are_refused() {
        for u in [
            "file:///C:/Windows/win.ini",
            "data:text/html,<b>x</b>",
            "javascript:alert(1)",
            "blob:https://example.com/0f",
            "chrome://settings",
            "edge://settings",
            "devtools://devtools/bundled/inspector.html",
            "view-source:https://example.com",
            "ftp://example.com/",
            "about:settings",
            "ws://example.com/",
        ] {
            assert_eq!(check_page(u, &none()), Err(Refusal::Scheme), "{u}");
        }
        assert_eq!(check_page("not a url", &none()), Err(Refusal::Invalid));
        assert_eq!(
            check_page("https://a@example.com/", &none()),
            Err(Refusal::Userinfo)
        );
    }

    #[test]
    fn private_and_local_hosts_are_refused_unless_listed() {
        for u in [
            "https://127.0.0.1/",
            "https://localhost/",
            "https://a.localhost/",
            "https://[::1]/",
            "https://10.0.0.1/",
            "https://172.16.5.4/",
            "https://192.168.0.1/",
            "https://169.254.169.254/",
            "https://100.100.1.1/",
            "https://0.0.0.0/",
            "https://[fd00::1]/",
            "https://[fe80::1]/",
            "https://[::ffff:192.168.0.1]/",
            "https://router/",
            "https://nas.local/",
            "https://x.internal/",
            "https://x.home.arpa/",
            "https://0x7f.1/",
        ] {
            assert_eq!(check_page(u, &none()), Err(Refusal::PrivateHost), "{u}");
        }
        assert!(check_page("https://8.8.8.8/", &none()).is_ok());
        assert!(check_page("https://[2606:4700::1111]/", &none()).is_ok());
        let listed = OwnerListed {
            origins: vec![o("https://192.168.0.1"), o("http://nas.local:5000")],
        };
        assert!(check_page("https://192.168.0.1/admin", &listed).is_ok());
        assert!(check_page("http://nas.local:5000/", &listed).is_ok());
        assert_eq!(
            check_page("https://192.168.0.2/", &listed),
            Err(Refusal::PrivateHost)
        );
    }

    fn req<'a>(url: &'a str, t: &'a str) -> RequestInfo<'a> {
        RequestInfo {
            url,
            resource_type: t,
        }
    }

    #[test]
    fn before_a_fill_public_https_loads_and_private_subresources_do_not() {
        let g = FillGuard::default();
        for t in [
            "Document", "Script", "Image", "XHR", "Fetch", "Ping", "Other",
        ] {
            assert_eq!(
                decide_request(&g, &none(), &req("https://cdn.example.net/x", t)),
                Decision::Allow,
                "{t}"
            );
            assert_eq!(
                decide_request(&g, &none(), &req("https://192.168.0.1/x", t)),
                Decision::Deny(Refusal::PrivateHost),
                "{t}"
            );
        }
        assert_eq!(
            decide_request(&g, &none(), &req("data:image/png;base64,AA", "Image")),
            Decision::Allow
        );
        assert_eq!(
            decide_request(&g, &none(), &req("blob:https://a.com/1", "XHR")),
            Decision::Allow
        );
        assert_eq!(
            decide_request(&g, &none(), &req("data:text/html,x", "Document")),
            Decision::Deny(Refusal::Scheme)
        );
        assert_eq!(
            decide_request(&g, &none(), &req("file:///etc/passwd", "Document")),
            Decision::Deny(Refusal::Scheme)
        );
        assert_eq!(
            decide_request(&g, &none(), &req("file:///etc/passwd", "Image")),
            Decision::Deny(Refusal::Unsupported)
        );
        assert_eq!(
            decide_request(&g, &none(), &req("http://example.com/x", "Image")),
            Decision::Deny(Refusal::NotHttps)
        );
    }

    #[test]
    fn after_a_fill_only_the_site_and_also_allow_origins_load() {
        let g = FillGuard {
            filled: true,
            sites: vec![
                SitePattern::parse("https://*.bank.com").unwrap(),
                SitePattern::parse("https://login.example.com").unwrap(),
            ],
            also_allow: vec![o("https://static.bankcdn.net")],
        };
        let allow = |u: &str, t: &str| decide_request(&g, &none(), &req(u, t));
        for t in [
            "Document",
            "Script",
            "XHR",
            "Fetch",
            "Image",
            "Ping",
            "Other",
            "Stylesheet",
        ] {
            assert_eq!(allow("https://www.bank.com/a", t), Decision::Allow, "{t}");
            assert_eq!(
                allow("https://login.example.com/p", t),
                Decision::Allow,
                "{t}"
            );
            assert_eq!(
                allow("https://static.bankcdn.net/app.js", t),
                Decision::Allow,
                "{t}"
            );
            assert_eq!(
                allow("https://evil.com/steal?p=x", t),
                Decision::Deny(Refusal::LockedAfterFill),
                "{t}"
            );
            // The wildcard does not cover the bare domain, and exact origins mean the port too.
            assert_eq!(
                allow("https://bank.com/", t),
                Decision::Deny(Refusal::LockedAfterFill),
                "{t}"
            );
            assert_eq!(
                allow("https://login.example.com:8443/", t),
                Decision::Deny(Refusal::LockedAfterFill),
                "{t}"
            );
        }
        assert_eq!(allow("data:image/gif;base64,R0", "Image"), Decision::Allow);
        // http is never an entry's origin.
        assert_eq!(
            allow("http://www.bank.com/", "XHR"),
            Decision::Deny(Refusal::NotHttps)
        );
    }

    #[test]
    fn more_private_ranges() {
        let p = |s: &str| is_private_ip(s.parse().unwrap());
        for a in [
            "198.18.0.1",
            "198.19.255.255",
            "192.0.0.8",
            "224.0.0.1",
            "239.1.1.1",
            "240.0.0.1",
            "255.255.255.255",
            "100.100.1.1",
            "::",
            "::1",
            "::127.0.0.1",
            "fec0::1",
            "ff02::1",
            "64:ff9b::7f00:1",
            "64:ff9b::c0a8:101",
            "64:ff9b:1::a00:1",
            "2002:7f00:1::",
            "2002:c0a8:101::",
            "::ffff:10.0.0.1",
            "fe80::1",
            "fd00::1",
            "2001:db8::1",
            "100::1",
        ] {
            assert!(p(a), "{a}");
        }
        for a in [
            "8.8.8.8",
            "198.20.0.1",
            "192.0.2.1",
            "2606:4700::1111",
            "64:ff9b::808:808",
            "2002:808:808::",
        ] {
            assert!(!p(a), "{a}");
        }
        for d in [
            "printer.localdomain",
            "wiki.intranet",
            "x.corp",
            "nas.home",
            "a.private",
        ] {
            assert!(is_private_host(&OriginHost::Domain(d.into())), "{d}");
        }
    }
}
