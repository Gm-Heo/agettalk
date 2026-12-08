//! Run tokens of the MCP server (design `ai-talk-orchestration.md` §7, PROTOCOL §13.4).
//!
//! Memory only. A token is 32 bytes from the OS RNG ([`bridge_security::rng::random_bytes`]),
//! handed out once as base64url; the registry keeps only its sha256. A lookup hashes what was
//! presented, finds the entry by that hash and compares the hashes again in constant time
//! ([`bridge_security::fingerprint::fingerprint_eq`], which uses `subtle`). Unknown, revoked,
//! expired and malformed tokens all end the same way for the peer ([`AuthFailClass`] is only for
//! the audit and is never sent).
//!
//! The [`Binding`] is the **only** source of identity of a request: tool arguments never carry
//! an agent, project or depth (their structs reject unknown fields, `tools.rs`).
//!
//! Nothing here prints a token: [`Token`] has a redacted `Debug` and no `Display`, the registry's
//! `Debug` shows a count, and errors carry no token material.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bridge_security::fingerprint::fingerprint_eq;
use bridge_security::rng::{b64url, b64url_decode_32, random_bytes, sha256};
use time::OffsetDateTime;
use tokio::sync::Semaphore;

/// Live tokens at most (lane sessions are few; this only bounds memory).
pub const MAX_TOKENS: usize = 256;
/// Requests of one token in flight at once (PROTOCOL §13.4).
pub const PER_TOKEN_IN_FLIGHT: usize = 4;

/// What a run may do with its project.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Ro,
    Rw,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Ro => "ro",
            Mode::Rw => "rw",
        }
    }
}

/// Who a token speaks for. Set by the Bridge when it starts the lane session; never taken from
/// a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub lane_room_id: String,
    pub session_id: String,
    pub generation: u64,
    pub agent_id: String,
    pub project_id: String,
    pub mode: Mode,
    /// Tool names this token may see and call (`tools.rs` names). Intersected with the feature
    /// switches.
    pub allowed_tools: BTreeSet<String>,
    pub current_task_id: Option<String>,
    pub root_task_id: Option<String>,
    pub depth: u8,
    pub expires_at: OffsetDateTime,
}

/// A token as handed out once to the launcher. Not `Clone`, not `Display`, `Debug` redacted.
pub struct Token(String);

impl Token {
    /// The base64url text, for `AGETTALK_MCP_TOKEN` only. Never log it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(<redacted>)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IssueError {
    #[error("OS random number generator unavailable")]
    Random,
    #[error("too many live MCP tokens")]
    Full,
}

/// Why a request was not authenticated. Internal (audit and log); the peer always gets the
/// same `401`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthFailClass {
    /// No `Authorization` header, or not exactly one.
    Missing,
    /// Not `Bearer <43 base64url characters>`.
    Malformed,
    /// Well formed, but no live token has that hash (never issued, or revoked).
    Unknown,
    /// Known, but past its `expires_at` (removed on the way).
    Expired,
}

impl AuthFailClass {
    pub const ALL: [AuthFailClass; 4] = [
        AuthFailClass::Missing,
        AuthFailClass::Malformed,
        AuthFailClass::Unknown,
        AuthFailClass::Expired,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            AuthFailClass::Missing => "missing",
            AuthFailClass::Malformed => "malformed",
            AuthFailClass::Unknown => "unknown",
            AuthFailClass::Expired => "expired",
        }
    }

    pub(crate) fn index(self) -> usize {
        match self {
            AuthFailClass::Missing => 0,
            AuthFailClass::Malformed => 1,
            AuthFailClass::Unknown => 2,
            AuthFailClass::Expired => 3,
        }
    }
}

struct Entry {
    hash: [u8; 32],
    binding: Arc<Binding>,
    in_flight: Arc<Semaphore>,
}

/// An authenticated request's token: its hash (the rate-limit key, never shown), its binding
/// and its in-flight slots.
pub(crate) struct Authed {
    pub(crate) key: [u8; 32],
    pub(crate) binding: Arc<Binding>,
    pub(crate) in_flight: Arc<Semaphore>,
}

/// See the module docs. A leaf mutex, held only for a map operation.
#[derive(Default)]
pub struct TokenRegistry {
    inner: Mutex<HashMap<[u8; 32], Entry>>,
}

impl fmt::Debug for TokenRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenRegistry")
            .field("live", &self.lock().len())
            .finish()
    }
}

impl TokenRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<[u8; 32], Entry>> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A new token for `binding`. The text is returned once; only its sha256 is kept.
    pub fn issue(&self, binding: Binding) -> Result<Token, IssueError> {
        self.issue_with(binding, random_bytes::<32>)
    }

    fn issue_with<R>(&self, binding: Binding, random: R) -> Result<Token, IssueError>
    where
        R: FnOnce() -> Result<[u8; 32], bridge_security::rng::RngError>,
    {
        let mut g = self.lock();
        let now = OffsetDateTime::now_utc();
        if g.len() >= MAX_TOKENS {
            g.retain(|_, e| e.binding.expires_at > now);
            if g.len() >= MAX_TOKENS {
                return Err(IssueError::Full);
            }
        }
        let raw = random().map_err(|_| IssueError::Random)?;
        let hash = sha256(&raw);
        g.insert(
            hash,
            Entry {
                hash,
                binding: Arc::new(binding),
                in_flight: Arc::new(Semaphore::new(PER_TOKEN_IN_FLIGHT)),
            },
        );
        Ok(Token(b64url(&raw)))
    }

    /// The binding of a live token. `None` for anything else (unknown, revoked, expired,
    /// malformed), without saying which.
    pub fn lookup(&self, token: &str) -> Option<Arc<Binding>> {
        self.authenticate(Some(token), OffsetDateTime::now_utc())
            .ok()
            .map(|a| a.binding)
    }

    /// `presented`: the token text after `Bearer ` (`None`: no usable header).
    pub(crate) fn authenticate(
        &self,
        presented: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<Authed, AuthFailClass> {
        let presented = presented.ok_or(AuthFailClass::Missing)?;
        let raw = b64url_decode_32(presented).ok_or(AuthFailClass::Malformed)?;
        let hash = sha256(&raw);
        let mut g = self.lock();
        let Some(entry) = g.get(&hash) else {
            return Err(AuthFailClass::Unknown);
        };
        // The map found it by hash; compare again in constant time so that the decision itself
        // never depends on a short-circuiting comparison.
        if !fingerprint_eq(&b64url(&entry.hash), &b64url(&hash)) {
            return Err(AuthFailClass::Unknown);
        }
        if entry.binding.expires_at <= now {
            g.remove(&hash);
            return Err(AuthFailClass::Expired);
        }
        Ok(Authed {
            key: hash,
            binding: entry.binding.clone(),
            in_flight: entry.in_flight.clone(),
        })
    }

    /// `true` if it was live.
    pub fn revoke_token(&self, token: &str) -> bool {
        let Some(raw) = b64url_decode_32(token) else {
            return false;
        };
        self.lock().remove(&sha256(&raw)).is_some()
    }

    /// Every token of one lane session (session end, profile or root change). Returns how many.
    pub fn revoke_session(&self, lane_room_id: &str, session_id: &str) -> usize {
        self.revoke_where(|b| b.lane_room_id == lane_room_id && b.session_id == session_id)
    }

    /// The task that one lane session's tokens now act for (the orchestrator dispatched a task
    /// into the lane, or it ended: all `None`/0). Only these three fields change; the identity
    /// (lane, session, agent, project, mode, tools, expiry) stays. Requests already
    /// authenticated keep the binding they had. Returns how many tokens changed.
    pub fn set_session_task(
        &self,
        lane_room_id: &str,
        session_id: &str,
        current_task_id: Option<&str>,
        root_task_id: Option<&str>,
        depth: u8,
    ) -> usize {
        let mut g = self.lock();
        let mut n = 0;
        for e in g.values_mut() {
            if e.binding.lane_room_id == lane_room_id && e.binding.session_id == session_id {
                let mut b = Binding::clone(&e.binding);
                b.current_task_id = current_task_id.map(str::to_owned);
                b.root_task_id = root_task_id.map(str::to_owned);
                b.depth = depth;
                e.binding = Arc::new(b);
                n += 1;
            }
        }
        n
    }

    /// Every token of one agent. Returns how many.
    pub fn revoke_agent(&self, agent_id: &str) -> usize {
        self.revoke_where(|b| b.agent_id == agent_id)
    }

    /// Every token (emergency lock, MCP switched off, shutdown). Returns how many.
    pub fn revoke_all(&self) -> usize {
        let mut g = self.lock();
        let n = g.len();
        g.clear();
        n
    }

    fn revoke_where(&self, f: impl Fn(&Binding) -> bool) -> usize {
        let mut g = self.lock();
        let before = g.len();
        g.retain(|_, e| !f(&e.binding));
        before - g.len()
    }

    /// Whether one lane session (or a static token's `static:{profile}` session) still has a
    /// token here. The emergency lock or a listener restart empties the registry, so a stored
    /// "issued" mark can be checked against this.
    pub fn has_session(&self, lane_room_id: &str, session_id: &str) -> bool {
        self.lock()
            .values()
            .any(|e| e.binding.lane_room_id == lane_room_id && e.binding.session_id == session_id)
    }

    /// Whether `text` contains a live token anywhere (as its 43-character base64url text). A
    /// posted message or read answer that does is refused or redacted: a token in the group would
    /// let anyone who reads it act as that run (T74/T76).
    pub fn contains_live_token(&self, text: &str) -> bool {
        !self.live_token_spans(text).is_empty()
    }

    /// `text` with every live token replaced by `[redacted]` (`None`: there was none).
    pub fn redact_live_tokens(&self, text: &str) -> Option<String> {
        let spans = self.live_token_spans(text);
        if spans.is_empty() {
            return None;
        }
        let mut out = String::with_capacity(text.len());
        let mut at = 0;
        for (s, e) in spans {
            out.push_str(text.get(at..s).unwrap_or_default());
            out.push_str("[redacted]");
            at = e;
        }
        out.push_str(text.get(at..).unwrap_or_default());
        Some(out)
    }

    /// Byte ranges (ascending, not overlapping) of live tokens in `text`: every 43-character
    /// window of every base64url run at least that long is decoded and looked up by hash. The
    /// map is locked once; an empty registry costs nothing.
    fn live_token_spans(&self, text: &str) -> Vec<(usize, usize)> {
        const LEN: usize = 43;
        let g = self.lock();
        if g.is_empty() {
            return Vec::new();
        }
        let b = text.as_bytes();
        let is_b64 = |c: u8| c.is_ascii_alphanumeric() || c == b'-' || c == b'_';
        let mut spans = Vec::new();
        let mut i = 0;
        while i < b.len() {
            if !is_b64(b[i]) {
                i += 1;
                continue;
            }
            let start = i;
            while i < b.len() && is_b64(b[i]) {
                i += 1;
            }
            // The run `start..i` is ASCII, so every index in it is a char boundary.
            let mut w = start;
            while w + LEN <= i {
                let hit = text
                    .get(w..w + LEN)
                    .and_then(b64url_decode_32)
                    .is_some_and(|raw| g.contains_key(&sha256(&raw)));
                if hit {
                    spans.push((w, w + LEN));
                    w += LEN;
                } else {
                    w += 1;
                }
            }
        }
        spans
    }

    /// Live (not yet removed) tokens.
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The token of an `Authorization` header: exactly one header, `Bearer ` (scheme
/// case-insensitive) and a non-empty rest. `None` otherwise.
pub(crate) fn bearer(headers: &axum::http::HeaderMap) -> Option<&str> {
    let mut all = headers.get_all(axum::http::header::AUTHORIZATION).iter();
    let value = all.next()?;
    if all.next().is_some() {
        return None;
    }
    let s = value.to_str().ok()?;
    let (scheme, rest) = s.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let rest = rest.trim_matches(' ');
    (!rest.is_empty()).then_some(rest)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn binding(agent: &str, session: &str) -> Binding {
        Binding {
            lane_room_id: format!("lane-{agent}"),
            session_id: session.into(),
            generation: 1,
            agent_id: agent.into(),
            project_id: "proj-1".into(),
            mode: Mode::Rw,
            allowed_tools: crate::mcp::tools::Tool::ALL
                .iter()
                .map(|t| t.name().to_owned())
                .collect(),
            current_task_id: None,
            root_task_id: None,
            depth: 0,
            expires_at: OffsetDateTime::now_utc() + time::Duration::hours(1),
        }
    }

    #[test]
    fn issue_returns_43_char_base64url_and_keeps_only_the_hash() {
        let r = TokenRegistry::new();
        let t = r.issue(binding("a", "s1")).unwrap();
        assert_eq!(t.expose().len(), 43);
        assert!(b64url_decode_32(t.expose()).is_some());
        let raw = b64url_decode_32(t.expose()).unwrap();
        let g = r.lock();
        let e = g.values().next().unwrap();
        assert_eq!(e.hash, sha256(&raw));
        assert_ne!(e.hash, raw);
    }

    /// Item 6: the registry answers "is there a live token in this text" and redacts it; a dead
    /// token, a look-alike or a token inside a longer base64url run around it are handled.
    #[test]
    fn live_tokens_in_text_are_found_and_redacted() {
        let r = TokenRegistry::new();
        assert!(!r.contains_live_token("nothing here"));
        let a = r.issue(binding("a", "s1")).unwrap();
        let t = a.expose().to_owned();
        assert!(!r.contains_live_token("plain text, no token"));
        assert!(!r.contains_live_token(&b64url(&[9u8; 32])));
        for text in [
            t.clone(),
            format!("my token is {t}."),
            format!("AGETTALK_MCP_TOKEN={t}"),
            format!("xx{t}yy"),
            format!("한글 {t}\n{t}"),
        ] {
            assert!(r.contains_live_token(&text), "{text}");
            let red = r.redact_live_tokens(&text).unwrap();
            assert!(!red.contains(&t), "{red}");
            assert!(red.contains("[redacted]"));
        }
        assert_eq!(
            r.redact_live_tokens(&format!("a {t} b")).as_deref(),
            Some("a [redacted] b")
        );
        assert_eq!(r.redact_live_tokens("no token"), None);
        // Revoked: no longer a live token.
        assert!(r.revoke_token(&t));
        assert!(!r.contains_live_token(&t));
        assert!(!r.has_session("lane-a", "s1"));
    }

    #[test]
    fn has_session_follows_issue_and_revoke() {
        let r = TokenRegistry::new();
        let _a = r.issue(binding("a", "s1")).unwrap();
        assert!(r.has_session("lane-a", "s1"));
        assert!(!r.has_session("lane-a", "s2"));
        r.revoke_all();
        assert!(!r.has_session("lane-a", "s1"));
    }

    #[test]
    fn lookup_finds_live_tokens_only() {
        let r = TokenRegistry::new();
        let a = r.issue(binding("a", "s1")).unwrap();
        let b = r.issue(binding("b", "s2")).unwrap();
        assert_eq!(r.lookup(a.expose()).unwrap().agent_id, "a");
        assert_eq!(r.lookup(b.expose()).unwrap().agent_id, "b");
        assert!(r.lookup("").is_none());
        assert!(r.lookup("not-a-token").is_none());
        assert!(r.lookup(&b64url(&[7u8; 32])).is_none());
        // A non-canonical spelling of the same bytes is not the token.
        assert!(r.lookup(&format!("{}=", a.expose())).is_none());
    }

    #[test]
    fn revocations() {
        let r = TokenRegistry::new();
        let a = r.issue(binding("a", "s1")).unwrap();
        let a2 = r.issue(binding("a", "s9")).unwrap();
        let b = r.issue(binding("b", "s2")).unwrap();
        let c = r.issue(binding("c", "s3")).unwrap();
        assert!(r.revoke_token(c.expose()));
        assert!(!r.revoke_token(c.expose()));
        assert!(r.lookup(c.expose()).is_none());
        assert_eq!(r.revoke_session("lane-b", "s2"), 1);
        assert!(r.lookup(b.expose()).is_none());
        assert_eq!(r.revoke_session("lane-b", "s2"), 0);
        assert_eq!(r.revoke_agent("a"), 2);
        assert!(r.lookup(a.expose()).is_none());
        assert!(r.lookup(a2.expose()).is_none());
        let d = r.issue(binding("d", "s4")).unwrap();
        assert_eq!(r.revoke_all(), 1);
        assert!(r.lookup(d.expose()).is_none());
        assert!(r.is_empty());
    }

    #[test]
    fn expired_tokens_fail_and_are_removed() {
        let r = TokenRegistry::new();
        let mut b = binding("a", "s1");
        b.expires_at = OffsetDateTime::now_utc() - time::Duration::seconds(1);
        let t = r.issue(b).unwrap();
        assert!(matches!(
            r.authenticate(Some(t.expose()), OffsetDateTime::now_utc()),
            Err(AuthFailClass::Expired)
        ));
        assert!(r.is_empty());
    }

    #[test]
    fn random_failure_fails_closed() {
        let r = TokenRegistry::new();
        let e = r
            .issue_with(binding("a", "s"), || Err(bridge_security::rng::RngError))
            .unwrap_err();
        assert_eq!(e, IssueError::Random);
        assert!(r.is_empty());
    }

    #[test]
    fn the_registry_is_bounded() {
        let r = TokenRegistry::new();
        for _ in 0..MAX_TOKENS {
            r.issue(binding("a", "s")).unwrap();
        }
        assert_eq!(r.issue(binding("a", "s")).unwrap_err(), IssueError::Full);
    }

    #[test]
    fn no_token_text_in_debug_output() {
        let r = TokenRegistry::new();
        let t = r.issue(binding("a", "s1")).unwrap();
        let text = t.expose().to_owned();
        for shown in [
            format!("{t:?}"),
            format!("{r:?}"),
            format!("{:?}", r.lookup(&text)),
            format!("{:?}", IssueError::Full),
            format!("{}", IssueError::Random),
        ] {
            assert!(!shown.contains(&text), "{shown}");
        }
    }

    #[test]
    fn bearer_parsing() {
        use axum::http::{HeaderMap, HeaderValue, header::AUTHORIZATION};
        let one = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert(AUTHORIZATION, HeaderValue::from_str(v).unwrap());
            h
        };
        assert_eq!(bearer(&one("Bearer abc")), Some("abc"));
        assert_eq!(bearer(&one("bearer abc")), Some("abc"));
        assert_eq!(bearer(&one("Basic abc")), None);
        assert_eq!(bearer(&one("Bearer ")), None);
        assert_eq!(bearer(&one("Bearer")), None);
        assert_eq!(bearer(&HeaderMap::new()), None);
        let mut two = one("Bearer abc");
        two.append(AUTHORIZATION, HeaderValue::from_static("Bearer def"));
        assert_eq!(bearer(&two), None);
    }
}
