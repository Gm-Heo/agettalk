//! The `browser.credential` approval (design `agent-browser.md` step 5, PROTOCOL §13.9): the
//! owner allows, from the phone, that the Bridge types one saved login of the PC into an
//! agent's browser. Gated by [`crate::features::Feature::BrowserCredentials`].
//!
//! The signing input is approve-v1 with: `target` = the agent's display name,
//! `profileId`/`profileDigest` = its execution profile, `cwd` = `site:<siteId>`, `requestId` =
//! the fill request id, `sessionId`/`generation` = the asking run's, `roomId` = the AI group,
//! `keyId`/`keyFingerprint`/`hostKey` empty, and `text` = [`browser_credential_text`]: a closed
//! format the phone rebuilds byte for byte from the request card and the scope the owner chose:
//!
//! ```text
//! [browser sign-in · @<handle>]
//! [site <siteId> rev <revision>] <label>
//! [origin <ascii>]                      (or `[origin <ascii> (<unicode>)]` when they differ)
//! [agent <agentId>]
//! [remember session|1d|7d|30d]
//! ```
//!
//! No user name or password is ever in it (the phone never sees one).

use crate::challenge::sha256;

use crate::challenge::{ChallengeBinding, ChallengeKind, MAX_COMMAND_TEXT_BYTES};
use crate::error::RoomError;
use crate::talk::AgentHandle;
use crate::tasks::{ApprovalRequest, ApprovalScope};

/// Origins of one site at most (as the store).
pub const MAX_ORIGINS: usize = 8;
/// Longest label (as the store).
pub const MAX_LABEL_BYTES: usize = 128;
/// Longest origin text, ASCII or Unicode.
pub const MAX_ORIGIN_BYTES: usize = 300;
/// The `cwd` prefix of the kind.
pub const CWD_PREFIX: &str = "site:";

/// How long the owner's approval is remembered (owner decision 2026-12-15: at most 30 days).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RememberScope {
    /// Until the asking run's session ends (never longer than [`SESSION_MAX_MS`]); in memory
    /// only.
    Session,
    Day1,
    Day7,
    Day30,
}

/// A session-only approval is forgotten after this even if the session goes on.
pub const SESSION_MAX_MS: i64 = 12 * 60 * 60 * 1000;
const DAY_MS: i64 = 24 * 60 * 60 * 1000;

impl RememberScope {
    pub const ALL: [RememberScope; 4] = [Self::Session, Self::Day1, Self::Day7, Self::Day30];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::Day1 => "1d",
            Self::Day7 => "7d",
            Self::Day30 => "30d",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }

    /// How long it lasts at most.
    pub fn duration_ms(self) -> i64 {
        match self {
            Self::Session => SESSION_MAX_MS,
            Self::Day1 => DAY_MS,
            Self::Day7 => 7 * DAY_MS,
            Self::Day30 => 30 * DAY_MS,
        }
    }

    /// Whether the approval is stored (survives a restart); `Session` is not.
    pub fn persisted(self) -> bool {
        self != Self::Session
    }
}

/// One origin as the card shows it: the ASCII (punycode) form and, when it differs, the
/// Unicode form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShownOrigin {
    pub ascii: String,
    pub unicode: Option<String>,
}

/// What a `browser.credential` shows and binds.
#[derive(Debug, Clone, Copy)]
pub struct BrowserCredentialApproval<'a> {
    pub handle: &'a AgentHandle,
    pub site_id: &'a str,
    pub revision: u64,
    pub label: &'a str,
    pub origins: &'a [ShownOrigin],
    /// The agent's id (= its execution profile id).
    pub agent_id: &'a str,
    pub scope: RememberScope,
}

/// Characters that hide or reorder text: bidi controls, zero-width characters, the soft
/// hyphen. Refused in a label and a Unicode origin, so that what the card shows is what it says.
pub fn is_hiding_char(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{061c}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}'
            | '\u{feff}'
    )
}

/// 1 to 128 of `A-Z a-z 0-9 . _ : -`.
fn id_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// A label: 1 to 128 bytes, no control or hiding character.
pub fn label_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_LABEL_BYTES
        && !s.chars().any(|c| c.is_control() || is_hiding_char(c))
}

/// No space, bracket or parenthesis (they delimit the line).
fn delimiter(c: char) -> bool {
    c.is_whitespace() || matches!(c, '[' | ']' | '(' | ')')
}

fn origin_ok(o: &ShownOrigin) -> bool {
    let a = &o.ascii;
    let ascii_ok = !a.is_empty()
        && a.len() <= MAX_ORIGIN_BYTES
        && a.bytes().all(|b| b.is_ascii_graphic())
        && !a.chars().any(delimiter);
    let unicode_ok = o.unicode.as_deref().is_none_or(|u| {
        !u.is_empty()
            && u.len() <= MAX_ORIGIN_BYTES
            && u != a
            && !u
                .chars()
                .any(|c| c.is_control() || is_hiding_char(c) || delimiter(c))
    });
    ascii_ok && unicode_ok
}

/// The signed text (see the module docs). `None` if a field breaks the closed format.
pub fn browser_credential_text(a: &BrowserCredentialApproval<'_>) -> Option<String> {
    let site_ok = a.site_id.strip_prefix("site-").is_some_and(|h| {
        h.len() == 32 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    });
    if !site_ok
        || a.revision == 0
        || !label_ok(a.label)
        || a.origins.is_empty()
        || a.origins.len() > MAX_ORIGINS
        || !a.origins.iter().all(origin_ok)
        || !id_ok(a.agent_id)
    {
        return None;
    }
    let mut t = format!(
        "[browser sign-in · @{}]\n[site {} rev {}] {}\n",
        a.handle.as_str(),
        a.site_id,
        a.revision,
        a.label
    );
    for o in a.origins {
        match &o.unicode {
            Some(u) => t.push_str(&format!("[origin {} ({u})]\n", o.ascii)),
            None => t.push_str(&format!("[origin {}]\n", o.ascii)),
        }
    }
    t.push_str(&format!(
        "[agent {}]\n[remember {}]",
        a.agent_id,
        a.scope.as_str()
    ));
    Some(t)
}

/// The agent a `browser.credential` is about.
#[derive(Debug, Clone, Copy)]
pub struct CredentialAgent<'a> {
    /// The agent's display name (challenge `target`).
    pub name: &'a str,
    pub profile_id: &'a str,
    pub profile_digest: [u8; 32],
}

/// `browser.credential`: the binding and its text (see the module docs).
pub fn browser_credential_approval(
    scope: &ApprovalScope<'_>,
    request_id: &str,
    agent: &CredentialAgent<'_>,
    a: &BrowserCredentialApproval<'_>,
) -> Result<ApprovalRequest, RoomError> {
    let text = browser_credential_text(a).ok_or(RoomError::Invalid)?;
    if text.len() > MAX_COMMAND_TEXT_BYTES
        || agent.name.is_empty()
        || agent.profile_id != a.agent_id
    {
        return Err(RoomError::Invalid);
    }
    let binding = ChallengeBinding {
        bridge_id: scope.bridge_id.to_owned(),
        device_id: scope.device_id.to_owned(),
        request_id: request_id.to_owned(),
        kind: ChallengeKind::BrowserCredential,
        room_id: scope.room_id.to_owned(),
        session_id: scope.session_id.to_owned(),
        generation: scope.generation,
        target: agent.name.to_owned(),
        profile_id: agent.profile_id.to_owned(),
        profile_digest: agent.profile_digest,
        cwd: format!("{CWD_PREFIX}{}", a.site_id),
        key_id: None,
        key_fingerprint: None,
        host_key: None,
        text_digest: sha256(text.as_bytes()),
    };
    Ok(ApprovalRequest { binding, text })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::challenge::signing_input;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn hex32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    fn origins(v: &serde_json::Value) -> Vec<ShownOrigin> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|o| ShownOrigin {
                ascii: o["ascii"].as_str().unwrap().to_owned(),
                unicode: o["unicode"].as_str().map(str::to_owned),
            })
            .collect()
    }

    /// `browserVectors` of `approve-v1-vectors.json`: the Rust builder makes exactly the text
    /// and the signing input (Dart reads the same file).
    #[test]
    fn browser_vectors() {
        let doc: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/security/approve-v1-vectors.json"
        ))
        .unwrap();
        let vectors = doc["browserVectors"].as_array().unwrap();
        assert!(vectors.len() >= 2);
        for v in vectors {
            let s = |k: &str| v[k].as_str().unwrap();
            let name = s("name");
            let b = &v["build"];
            let scope = ApprovalScope {
                bridge_id: s("bridgeId"),
                device_id: s("deviceId"),
                room_id: s("roomId"),
                session_id: s("sessionId"),
                generation: v["generation"].as_u64().unwrap(),
            };
            let handle = AgentHandle::new(b["handle"].as_str().unwrap()).unwrap();
            let shown = origins(&b["origins"]);
            let a = BrowserCredentialApproval {
                handle: &handle,
                site_id: b["siteId"].as_str().unwrap(),
                revision: b["revision"].as_u64().unwrap(),
                label: b["label"].as_str().unwrap(),
                origins: &shown,
                agent_id: s("profileId"),
                scope: RememberScope::parse(b["remember"].as_str().unwrap()).unwrap(),
            };
            let agent = CredentialAgent {
                name: s("target"),
                profile_id: s("profileId"),
                profile_digest: hex32(s("profileDigestHex")),
            };
            let r = browser_credential_approval(&scope, s("requestId"), &agent, &a).unwrap();
            assert_eq!(r.binding.kind.as_str(), s("kind"), "{name}");
            assert_eq!(r.binding.cwd, s("cwd"), "{name}");
            assert_eq!(r.text, s("text"), "{name}: builder text");
            let input = signing_input(
                &r.binding,
                s("challengeId"),
                &hex32(s("nonceHex")),
                s("expiresAt"),
            )
            .unwrap();
            let e = &v["expect"];
            assert_eq!(
                format!("sha256:{}", hex(&r.binding.text_digest)),
                e["textDigest"],
                "{name}"
            );
            assert_eq!(hex(&input), e["hex"], "{name}");
            assert_eq!(input.len() as u64, e["length"].as_u64().unwrap(), "{name}");
            assert_eq!(hex(&sha256(&input)), e["sha256"], "{name}");
        }
    }

    fn sample<'a>(
        handle: &'a AgentHandle,
        origins: &'a [ShownOrigin],
    ) -> BrowserCredentialApproval<'a> {
        BrowserCredentialApproval {
            handle,
            site_id: "site-0123456789abcdef0123456789abcdef",
            revision: 3,
            label: "Bank",
            origins,
            agent_id: "xp-1",
            scope: RememberScope::Day7,
        }
    }

    #[test]
    fn the_format_is_closed() {
        let h = AgentHandle::new("claude").unwrap();
        let o = vec![ShownOrigin {
            ascii: "https://bank.example".into(),
            unicode: None,
        }];
        assert!(browser_credential_text(&sample(&h, &o)).is_some());
        let refused = |f: &dyn Fn(&mut BrowserCredentialApproval<'_>, &mut Vec<ShownOrigin>)| {
            let mut o = o.clone();
            let mut a = sample(&h, &[]);
            f(&mut a, &mut o);
            let a = BrowserCredentialApproval { origins: &o, ..a };
            assert!(browser_credential_text(&a).is_none());
        };
        refused(&|a, _| a.label = "a\nb");
        refused(&|a, _| a.label = "\u{202e}knab");
        refused(&|a, _| a.label = "");
        refused(&|a, _| a.site_id = "site-1");
        refused(&|a, _| a.revision = 0);
        refused(&|a, _| a.agent_id = "xp 1");
        refused(&|_, o| o.clear());
        refused(&|_, o| o[0].ascii = "https://a.example] [origin https://b.example".into());
        refused(&|_, o| o[0].unicode = Some("https://b\u{200b}ank.example".into()));
        refused(&|_, o| o[0].unicode = Some(o[0].ascii.clone()));
        refused(&|_, o| *o = vec![o[0].clone(); 9]);
        // Every scope gives a different text, so a signature for 1 day never stands for 30.
        let texts: std::collections::BTreeSet<_> = RememberScope::ALL
            .iter()
            .map(|&scope| {
                browser_credential_text(&BrowserCredentialApproval {
                    scope,
                    ..sample(&h, &o)
                })
            })
            .collect();
        assert_eq!(texts.len(), 4);
        assert_eq!(RememberScope::Day30.duration_ms(), 30 * DAY_MS);
        assert!(!RememberScope::Session.persisted());
        assert_eq!(RememberScope::parse("30d"), Some(RememberScope::Day30));
        assert_eq!(RememberScope::parse("31d"), None);
    }

    #[test]
    fn the_kind_needs_exec_and_its_gate() {
        let k = ChallengeKind::BrowserCredential;
        assert_eq!(k.as_str(), "browser.credential");
        assert_eq!(k.required_permission(), crate::acl::RoomPermission::Exec);
        assert_eq!(
            k.build_gate(),
            Some(crate::features::Feature::BrowserCredentials)
        );
        assert_eq!(k.issuable(), crate::features::BROWSER_CREDENTIALS);
    }
}
