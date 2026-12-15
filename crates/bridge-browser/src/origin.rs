//! Origins for credential filling (docs/design/agent-browser.md "Origin rule"). Pure, no I/O.
//!
//! A stored site entry ([`SitePattern`]) is an **https** origin: `(scheme, ASCII host, port)`.
//! A page may receive the entry's credential only when its own origin ([`Origin::of_page`])
//! matches exactly, or, when the owner wrote the entry as `https://*.example.com`, when the page
//! host is a **subdomain** of `example.com` (never `example.com` itself) on the same port.
//!
//! Rules (each one has a test below):
//! - parsing is the WHATWG URL parser of the `url` crate: hosts come out lower case, IDNA mapped
//!   to ASCII (punycode), percent-decoded, IPv4 shorthand normalised, IPv6 compressed;
//! - a user name or password in the URL is refused (page and entry), so
//!   `https://bank.com@evil.com` never matches `bank.com`;
//! - one trailing dot is removed (`bank.com.` is `bank.com`); an empty label is refused;
//! - the port is explicit or the scheme's default, compared exactly;
//! - an entry must be https; a page with http never matches (the certificate check is the
//!   caller's, on the live connection);
//! - a wildcard is only a leading `*.` on a domain of at least two labels that is not a public
//!   suffix ([`is_public_suffix`]): `*.com`, `*.co.kr`, `*.github.io` are refused;
//! - punycode hosts are allowed but [`host_warning`] tells the PC to show the Unicode form and a
//!   warning (mixed scripts are called out separately).

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use url::{Host, Url};

/// Longest site entry or page URL accepted (bytes).
pub const MAX_URL_LEN: usize = 8 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scheme {
    Https,
    Http,
}

impl Scheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Scheme::Https => "https",
            Scheme::Http => "http",
        }
    }

    fn default_port(self) -> u16 {
        match self {
            Scheme::Https => 443,
            Scheme::Http => 80,
        }
    }
}

/// The host of an origin. A domain is ASCII, lower case, without a trailing dot.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum OriginHost {
    Domain(String),
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
}

impl fmt::Display for OriginHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OriginHost::Domain(d) => f.write_str(d),
            OriginHost::Ipv4(a) => write!(f, "{a}"),
            OriginHost::Ipv6(a) => write!(f, "[{a}]"),
        }
    }
}

/// `(scheme, host, port)`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Origin {
    scheme: Scheme,
    host: OriginHost,
    port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OriginError {
    #[error("not a valid URL")]
    Invalid,
    #[error("too long")]
    TooLong,
    #[error("only http and https pages have an origin here")]
    UnsupportedScheme,
    #[error("a site entry must use https")]
    NotHttps,
    #[error("a user name or password in the URL is not allowed")]
    Userinfo,
    #[error("no host")]
    NoHost,
    #[error("the host is not valid")]
    BadHost,
    #[error("a site entry has no query or fragment")]
    QueryOrFragment,
    #[error("a wildcard is only allowed as a leading `*.` on a domain")]
    BadWildcard,
    #[error("a wildcard over a public suffix is not allowed")]
    PublicSuffixWildcard,
}

impl Origin {
    /// The origin of a page URL (the main frame's committed URL). `about:`, `data:`, `blob:`,
    /// `file:` and every other non-http(s) URL has none here.
    pub fn of_page(url: &str) -> Result<Origin, OriginError> {
        if url.len() > MAX_URL_LEN {
            return Err(OriginError::TooLong);
        }
        let parsed = Url::parse(url).map_err(|_| OriginError::Invalid)?;
        from_url(&parsed)
    }

    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    pub fn host(&self) -> &OriginHost {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

impl fmt::Display for Origin {
    /// `https://host` with the port only when it is not the scheme's default.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}", self.scheme.as_str(), self.host)?;
        if self.port != self.scheme.default_port() {
            write!(f, ":{}", self.port)?;
        }
        Ok(())
    }
}

fn from_url(u: &Url) -> Result<Origin, OriginError> {
    let scheme = match u.scheme() {
        "https" => Scheme::Https,
        "http" => Scheme::Http,
        _ => return Err(OriginError::UnsupportedScheme),
    };
    if !u.username().is_empty() || u.password().is_some() {
        return Err(OriginError::Userinfo);
    }
    let host = match u.host() {
        None => return Err(OriginError::NoHost),
        Some(Host::Domain(d)) => OriginHost::Domain(normalise_domain(d)?),
        Some(Host::Ipv4(a)) => OriginHost::Ipv4(a),
        Some(Host::Ipv6(a)) => OriginHost::Ipv6(a),
    };
    let port = u
        .port_or_known_default()
        .unwrap_or_else(|| scheme.default_port());
    Ok(Origin { scheme, host, port })
}

/// Lower case ASCII (the parser did it; checked again), one trailing dot removed, no empty label.
fn normalise_domain(d: &str) -> Result<String, OriginError> {
    let d = d.strip_suffix('.').unwrap_or(d);
    if d.is_empty()
        || d.len() > 253
        || d.split('.').any(|l| l.is_empty() || l.len() > 63)
        || !d.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.' || b == b'_'
        })
    {
        return Err(OriginError::BadHost);
    }
    Ok(d.to_owned())
}

/// A stored site entry: an https origin, or `https://*.domain[:port]` for its subdomains.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SitePattern {
    origin: Origin,
    /// Subdomains of `origin`'s host only (never the host itself).
    wildcard: bool,
}

impl SitePattern {
    /// Parse what the owner typed on the PC. A path is allowed and ignored (a pasted login page
    /// URL); a query or fragment is refused so that what is stored is plainly what was meant.
    pub fn parse(input: &str) -> Result<SitePattern, OriginError> {
        Self::parse_with(input, false)
    }

    /// [`SitePattern::parse`], and with `allow_http` an `http://` entry too. Only for a site whose
    /// `httpAllowed` flag is set **and** whose origins the owner listed (a loopback test page):
    /// the PC never saves such an entry in this build, the fill refuses one that is not listed.
    pub fn parse_with(input: &str, allow_http: bool) -> Result<SitePattern, OriginError> {
        let input = input.trim();
        if input.len() > MAX_URL_LEN {
            return Err(OriginError::TooLong);
        }
        let lower_head: String = input
            .chars()
            .take(8)
            .collect::<String>()
            .to_ascii_lowercase();
        let (scheme, rest) = if lower_head.starts_with("https://") {
            ("https", &input["https://".len()..])
        } else if lower_head.starts_with("http://") && allow_http {
            ("http", &input["http://".len()..])
        } else {
            return Err(if lower_head.starts_with("http://") {
                OriginError::NotHttps
            } else {
                OriginError::Invalid
            });
        };
        let (wildcard, rest) = match rest.strip_prefix("*.") {
            Some(r) => (true, r),
            None => (false, rest),
        };
        // The authority: up to the first `/`, `\`, `?` or `#` (the URL parser treats `\` as `/`
        // for https). No other `*` may be in it.
        let auth_end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
        if rest[..auth_end].contains('*') {
            return Err(OriginError::BadWildcard);
        }
        let parsed =
            Url::parse(&format!("{scheme}://{rest}")).map_err(|_| OriginError::Invalid)?;
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(OriginError::QueryOrFragment);
        }
        let origin = from_url(&parsed)?;
        if origin.scheme != Scheme::Https && !allow_http {
            return Err(OriginError::NotHttps);
        }
        if wildcard {
            let OriginHost::Domain(base) = &origin.host else {
                return Err(OriginError::BadWildcard);
            };
            if is_public_suffix(base) {
                return Err(OriginError::PublicSuffixWildcard);
            }
        }
        Ok(SitePattern { origin, wildcard })
    }

    pub fn origin(&self) -> &Origin {
        &self.origin
    }

    pub fn is_wildcard(&self) -> bool {
        self.wildcard
    }

    /// Does the page origin get this entry's credential? The same scheme (an https entry never
    /// matches an http page; an http entry exists only through [`SitePattern::parse_with`]);
    /// same port; host equal (exact entry) or a strict subdomain (wildcard entry).
    pub fn matches(&self, page: &Origin) -> bool {
        if page.scheme != self.origin.scheme || page.port != self.origin.port {
            return false;
        }
        if !self.wildcard {
            return page.host == self.origin.host;
        }
        match (&self.origin.host, &page.host) {
            (OriginHost::Domain(base), OriginHost::Domain(h)) => {
                h.len() > base.len() + 1
                    && h.ends_with(base.as_str())
                    && h.as_bytes()[h.len() - base.len() - 1] == b'.'
            }
            _ => false,
        }
    }
}

impl SitePattern {
    /// The entry as the owner reads it: the host's labels in Unicode where they are punycode
    /// (`https://*.bücher.example`), otherwise exactly [`fmt::Display`]. Shown next to the ASCII
    /// form, never instead of it (the ASCII form is what is matched).
    pub fn unicode_display(&self) -> String {
        let ascii = self.to_string();
        let OriginHost::Domain(d) = &self.origin.host else {
            return ascii;
        };
        if !d.split('.').any(|l| l.starts_with("xn--")) {
            return ascii;
        }
        let (unicode, result) = idna::domain_to_unicode(d);
        if result.is_err() {
            return ascii;
        }
        ascii.replacen(d.as_str(), &unicode, 1)
    }
}

impl fmt::Display for SitePattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.wildcard {
            return self.origin.fmt(f);
        }
        write!(f, "{}://*.{}", self.origin.scheme.as_str(), self.origin.host)?;
        if self.origin.port != self.origin.scheme.default_port() {
            write!(f, ":{}", self.origin.port)?;
        }
        Ok(())
    }
}

// ------------------------------------------------------------------------- public suffixes

/// Multi-label public suffixes (ICANN and common private ones) under which a wildcard is
/// refused. **Not the full Public Suffix List**: a small embedded list of the common ones, so no
/// list is downloaded or bundled (docs/design/agent-browser.md "Wildcard entries"). Together
/// with [`generic_second_level`] it covers the usual cases; a suffix missing here only means a
/// too-wide wildcard is accepted, which the PC shows to the owner before saving.
const PUBLIC_SUFFIXES: &[&str] = &[
    // Korea (ICANN): second levels and the regional ones.
    "ac.kr",
    "co.kr",
    "es.kr",
    "go.kr",
    "hs.kr",
    "kg.kr",
    "mil.kr",
    "ms.kr",
    "ne.kr",
    "or.kr",
    "pe.kr",
    "re.kr",
    "sc.kr",
    "seoul.kr",
    "busan.kr",
    "daegu.kr",
    "incheon.kr",
    "gwangju.kr",
    "daejeon.kr",
    "ulsan.kr",
    "gyeonggi.kr",
    "gangwon.kr",
    "chungbuk.kr",
    "chungnam.kr",
    "jeonbuk.kr",
    "jeonnam.kr",
    "gyeongbuk.kr",
    "gyeongnam.kr",
    "jeju.kr",
    // Other ICANN second levels that the generic rule below misses.
    "ltd.uk",
    "plc.uk",
    "me.uk",
    "nhs.uk",
    "police.uk",
    "lg.jp",
    "ad.jp",
    "ed.jp",
    "gr.jp",
    "id.au",
    "asn.au",
    "csiro.au",
    "govt.nz",
    "geek.nz",
    "school.nz",
    "gc.ca",
    "qc.ca",
    "on.ca",
    "bc.ca",
    "ab.ca",
    "blogspot.com",
    // Private suffixes: one name per customer below them.
    "github.io",
    "githubusercontent.com",
    "gitlab.io",
    "herokuapp.com",
    "herokussl.com",
    "appspot.com",
    "firebaseapp.com",
    "web.app",
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "now.sh",
    "netlify.app",
    "netlify.com",
    "onrender.com",
    "fly.dev",
    "glitch.me",
    "repl.co",
    "replit.dev",
    "ngrok.io",
    "ngrok-free.app",
    "ngrok.app",
    "trycloudflare.com",
    "azurewebsites.net",
    "azurestaticapps.net",
    "cloudapp.net",
    "cloudapp.azure.com",
    "blob.core.windows.net",
    "web.core.windows.net",
    "azureedge.net",
    "azurefd.net",
    "cloudfront.net",
    "amazonaws.com",
    "s3.amazonaws.com",
    "elasticbeanstalk.com",
    "awsapprunner.com",
    "run.app",
    "cloudfunctions.net",
    "myshopify.com",
    "wixsite.com",
    "squarespace.com",
    "wordpress.com",
    "blogspot.kr",
    "tumblr.com",
    "weebly.com",
    "surge.sh",
    "readthedocs.io",
    "gitbook.io",
    "notion.site",
    "deno.dev",
    "supabase.co",
    "duckdns.org",
    "dyndns.org",
    "no-ip.org",
    "ddns.net",
    "sharepoint.com",
];

/// Second-level labels that ccTLDs commonly sell names under (`co.uk`, `com.au`, `or.jp`).
const GENERIC_SLDS: &[&str] = &[
    "ac", "biz", "co", "com", "edu", "gen", "go", "gob", "gov", "gv", "info", "int", "mil", "ne",
    "net", "nic", "nom", "or", "org", "sch",
];

/// `sld.cc` where `cc` is a two-letter country code and `sld` is one of [`GENERIC_SLDS`].
fn generic_second_level(domain: &str) -> bool {
    let mut labels = domain.rsplit('.');
    let (Some(tld), Some(sld), None) = (labels.next(), labels.next(), labels.next()) else {
        return false;
    };
    tld.len() == 2 && tld.bytes().all(|b| b.is_ascii_lowercase()) && GENERIC_SLDS.contains(&sld)
}

/// Is `domain` (ASCII, lower case, no trailing dot) a public suffix as far as this crate knows:
/// one label (`com`, `kr`, `localhost`), an embedded [`PUBLIC_SUFFIXES`] entry, or a generic
/// second level under a country code.
pub fn is_public_suffix(domain: &str) -> bool {
    !domain.contains('.') || PUBLIC_SUFFIXES.contains(&domain) || generic_second_level(domain)
}

// ------------------------------------------------------------------------- IDN warning

/// What the PC shows next to an entry or a page whose host has punycode labels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostWarning {
    /// An internationalised name: show the Unicode form next to the ASCII one.
    Punycode { unicode: String },
    /// A label mixes scripts in a way that is not normal for one language (Latin with Cyrillic,
    /// Greek with Latin, ...): a likely look-alike.
    MixedScript { unicode: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Script {
    Latin,
    Greek,
    Cyrillic,
    Han,
    Kana,
    Hangul,
    Other,
}

fn script_of(c: char) -> Option<Script> {
    let u = c as u32;
    Some(match u {
        _ if c.is_ascii_digit() || c == '-' || c == '_' => return None,
        0x41..=0x5a | 0x61..=0x7a | 0xc0..=0x24f | 0x1e00..=0x1eff => Script::Latin,
        0x370..=0x3ff | 0x1f00..=0x1fff => Script::Greek,
        0x400..=0x52f | 0x2de0..=0x2dff | 0xa640..=0xa69f => Script::Cyrillic,
        0x3040..=0x30ff | 0x31f0..=0x31ff => Script::Kana,
        0x1100..=0x11ff | 0x3130..=0x318f | 0xac00..=0xd7af => Script::Hangul,
        0x3400..=0x4dbf | 0x4e00..=0x9fff | 0xf900..=0xfaff | 0x20000..=0x2ffff => Script::Han,
        _ => Script::Other,
    })
}

/// Script sets that are normal inside one label.
fn mixture_is_normal(scripts: &[Script]) -> bool {
    use Script::*;
    let allowed: [&[Script]; 3] = [&[Latin, Han, Kana], &[Latin, Han, Hangul], &[Latin]];
    scripts.len() <= 1
        || allowed
            .iter()
            .any(|set| scripts.iter().all(|s| set.contains(s)))
}

/// A warning for a host with punycode (`xn--`) labels, `None` for a plain ASCII host or an IP.
pub fn host_warning(host: &OriginHost) -> Option<HostWarning> {
    let OriginHost::Domain(d) = host else {
        return None;
    };
    if !d.split('.').any(|l| l.starts_with("xn--")) {
        return None;
    }
    let (unicode, result) = idna::domain_to_unicode(d);
    if result.is_err() {
        // Not decodable: show it as a look-alike, the strongest warning.
        return Some(HostWarning::MixedScript { unicode });
    }
    let mixed = unicode.split('.').any(|label| {
        let mut seen: Vec<Script> = Vec::new();
        for s in label.chars().filter_map(script_of) {
            if !seen.contains(&s) {
                seen.push(s);
            }
        }
        !mixture_is_normal(&seen)
    });
    Some(if mixed {
        HostWarning::MixedScript { unicode }
    } else {
        HostWarning::Punycode { unicode }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(s: &str) -> Origin {
        Origin::of_page(s).unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    fn site(s: &str) -> SitePattern {
        SitePattern::parse(s).unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    #[test]
    fn exact_match_is_scheme_host_port() {
        let p = site("https://bank.example.com");
        assert!(p.matches(&page("https://bank.example.com/login?x=1#f")));
        assert!(p.matches(&page("https://BANK.example.COM:443/")));
        assert!(!p.matches(&page("https://bank.example.com:8443/")));
        assert!(!p.matches(&page("http://bank.example.com/")));
        assert!(!p.matches(&page("https://example.com/")));
        assert!(!p.matches(&page("https://a.bank.example.com/")));
        assert!(!p.matches(&page("https://bank.example.com.evil.net/")));
        assert!(!p.matches(&page("https://evilbank.example.com/")));
        let p = site("https://bank.example.com:8443/login");
        assert!(p.matches(&page("https://bank.example.com:8443/x")));
        assert!(!p.matches(&page("https://bank.example.com/x")));
    }

    #[test]
    fn userinfo_is_refused() {
        assert_eq!(
            Origin::of_page("https://bank.com@evil.com/"),
            Err(OriginError::Userinfo)
        );
        assert_eq!(
            Origin::of_page("https://u:p@bank.com/"),
            Err(OriginError::Userinfo)
        );
        assert_eq!(
            SitePattern::parse("https://user@bank.com"),
            Err(OriginError::Userinfo)
        );
        assert_eq!(
            SitePattern::parse("https://*.bank.com@evil.com"),
            Err(OriginError::Userinfo)
        );
    }

    #[test]
    fn trailing_dot_is_normalised_once() {
        let p = site("https://bank.com.");
        assert!(p.matches(&page("https://bank.com/")));
        assert!(site("https://bank.com").matches(&page("https://bank.com./")));
        assert_eq!(p.to_string(), "https://bank.com");
        assert_eq!(
            Origin::of_page("https://bank.com../"),
            Err(OriginError::BadHost)
        );
    }

    #[test]
    fn https_is_required_for_entries_and_pages() {
        assert_eq!(
            SitePattern::parse("http://bank.com"),
            Err(OriginError::NotHttps)
        );
        assert_eq!(SitePattern::parse("bank.com"), Err(OriginError::Invalid));
        assert_eq!(
            SitePattern::parse("ftp://bank.com"),
            Err(OriginError::Invalid)
        );
        assert_eq!(
            SitePattern::parse("HTTPS://Bank.com").unwrap().to_string(),
            "https://bank.com"
        );
        assert!(!site("https://bank.com").matches(&page("http://bank.com:443/")));
    }

    #[test]
    fn non_http_pages_have_no_origin() {
        for u in [
            "about:blank",
            "data:text/html,hi",
            "blob:https://bank.com/1234",
            "file:///C:/x.html",
            "javascript:alert(1)",
            "chrome://settings",
            "edge://settings",
        ] {
            assert!(Origin::of_page(u).is_err(), "{u}");
        }
        assert_eq!(Origin::of_page("not a url"), Err(OriginError::Invalid));
    }

    #[test]
    fn query_and_fragment_are_refused_in_entries() {
        assert_eq!(
            SitePattern::parse("https://evil.com#@bank.com"),
            Err(OriginError::QueryOrFragment)
        );
        assert_eq!(
            SitePattern::parse("https://bank.com/?next=x"),
            Err(OriginError::QueryOrFragment)
        );
        assert_eq!(site("https://bank.com/a/b").to_string(), "https://bank.com");
        // A backslash ends the authority like a slash.
        assert_eq!(site("https://bank.com\\x").to_string(), "https://bank.com");
    }

    #[test]
    fn ip_hosts() {
        let p = site("https://[::1]:8443");
        assert!(p.matches(&page("https://[0:0:0:0:0:0:0:1]:8443/")));
        assert!(!p.matches(&page("https://[::2]:8443/")));
        assert_eq!(p.to_string(), "https://[::1]:8443");
        let p = site("https://192.168.0.10");
        assert!(p.matches(&page("https://192.168.0.10/")));
        // IPv4 shorthand and hex are normalised by the URL parser.
        assert!(site("https://127.0.0.1").matches(&page("https://0x7f.1/")));
        assert!(!p.matches(&page("https://192.168.0.11/")));
        assert_eq!(
            SitePattern::parse("https://*.192.168.0.10"),
            Err(OriginError::BadWildcard)
        );
        assert_eq!(
            SitePattern::parse("https://*.[::1]"),
            Err(OriginError::BadWildcard)
        );
    }

    #[test]
    fn idna_and_percent_encoding_become_ascii() {
        let p = site("https://한국.kr");
        assert_eq!(
            p.origin().host(),
            &OriginHost::Domain("xn--3e0b707e.kr".into())
        );
        assert!(p.matches(&page("https://xn--3e0b707e.kr/")));
        assert!(site("https://example.com").matches(&page("https://ex%61mple.com/")));
        // Full-width letters map to ASCII under IDNA.
        assert!(site("https://example.com").matches(&page("https://ｅｘａｍｐｌｅ.com/")));
    }

    #[test]
    fn wildcard_matches_strict_subdomains_only() {
        let p = site("https://*.example.com");
        assert!(p.is_wildcard());
        assert!(p.matches(&page("https://a.example.com/")));
        assert!(p.matches(&page("https://a.b.example.com/")));
        assert!(!p.matches(&page("https://example.com/")));
        assert!(!p.matches(&page("https://badexample.com/")));
        assert!(!p.matches(&page("https://a.example.com:8443/")));
        assert!(!p.matches(&page("http://a.example.com/")));
        assert!(!p.matches(&page("https://example.com.evil.net/")));
        assert_eq!(p.to_string(), "https://*.example.com");
        let p = site("https://*.example.com:8443");
        assert!(p.matches(&page("https://x.example.com:8443/")));
        assert!(!p.matches(&page("https://x.example.com/")));
        assert_eq!(p.to_string(), "https://*.example.com:8443");
    }

    #[test]
    fn malformed_wildcards_are_refused() {
        for s in [
            "https://*",
            "https://*example.com",
            "https://*.*.example.com",
            "https://a.*.example.com",
            "https://example.*.com",
            "https://ex*ample.com",
            "https://*.example.com:*",
        ] {
            assert!(
                matches!(
                    SitePattern::parse(s),
                    Err(OriginError::BadWildcard | OriginError::Invalid)
                ),
                "{s}: {:?}",
                SitePattern::parse(s)
            );
        }
    }

    #[test]
    fn wildcard_over_a_public_suffix_is_refused() {
        for s in [
            "https://*.com",
            "https://*.kr",
            "https://*.co.kr",
            "https://*.or.kr",
            "https://*.seoul.kr",
            "https://*.co.uk",
            "https://*.com.au",
            "https://*.co.jp",
            "https://*.github.io",
            "https://*.herokuapp.com",
            "https://*.azurewebsites.net",
            "https://*.localhost",
            "https://*.com.",
        ] {
            assert_eq!(
                SitePattern::parse(s),
                Err(OriginError::PublicSuffixWildcard),
                "{s}"
            );
        }
        for s in [
            "https://*.example.co.kr",
            "https://*.naver.com",
            "https://*.me.github.io",
            "https://*.example.uk",
        ] {
            assert!(SitePattern::parse(s).is_ok(), "{s}");
        }
        // Exact entries on such names are fine.
        assert!(SitePattern::parse("https://github.io").is_ok());
    }

    #[test]
    fn http_entries_only_when_asked_and_never_match_https() {
        assert_eq!(
            SitePattern::parse("http://127.0.0.1:8080/"),
            Err(OriginError::NotHttps)
        );
        let p = SitePattern::parse_with("http://127.0.0.1:8080/login", true).unwrap();
        assert_eq!(p.to_string(), "http://127.0.0.1:8080");
        assert!(p.matches(&page("http://127.0.0.1:8080/x")));
        assert!(!p.matches(&page("https://127.0.0.1:8080/x")));
        assert!(!p.matches(&page("http://127.0.0.1:8081/x")));
        let s = site("https://bank.example.com");
        assert!(!s.matches(&page("http://bank.example.com/")));
        // An https entry parsed with the flag is still an https entry.
        let s = SitePattern::parse_with("https://bank.example.com", true).unwrap();
        assert!(!s.matches(&page("http://bank.example.com/")));
        assert!(s.matches(&page("https://bank.example.com/")));
    }

    #[test]
    fn unicode_display_shows_punycode_hosts_in_unicode() {
        let p = site("https://*.xn--bcher-kva.example");
        assert_eq!(p.to_string(), "https://*.xn--bcher-kva.example");
        assert_eq!(p.unicode_display(), "https://*.bücher.example");
        let p = site("https://bank.example.com:8443");
        assert_eq!(p.unicode_display(), "https://bank.example.com:8443");
    }

    #[test]
    fn host_warnings() {
        assert_eq!(host_warning(page("https://example.com").host()), None);
        assert_eq!(host_warning(page("https://[::1]").host()), None);
        match host_warning(page("https://한국.kr").host()) {
            Some(HostWarning::Punycode { unicode }) => assert_eq!(unicode, "한국.kr"),
            w => panic!("{w:?}"),
        }
        // Latin "pple" with a Cyrillic "а".
        match host_warning(page("https://\u{430}pple.com").host()) {
            Some(HostWarning::MixedScript { unicode }) => assert_eq!(unicode, "\u{430}pple.com"),
            w => panic!("{w:?}"),
        }
        // Japanese: Kanji and Kana in one label is normal.
        assert!(matches!(
            host_warning(page("https://日本語ドメイン.jp").host()),
            Some(HostWarning::Punycode { .. })
        ));
    }

    #[test]
    fn long_input_is_refused() {
        let long = format!("https://{}.com", "a".repeat(MAX_URL_LEN));
        assert_eq!(SitePattern::parse(&long), Err(OriginError::TooLong));
        assert_eq!(Origin::of_page(&long), Err(OriginError::TooLong));
    }
}
