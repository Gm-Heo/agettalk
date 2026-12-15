//! The agent browser's saved logins (design `agent-browser.md` step 5, store schema 6).
//!
//! * [`BrowserSiteRecord`]: one sealed row per site in the `browser_site` table: a label, its
//!   origins (at most [`MAX_SITE_ORIGINS`], an entry may be `https://*.example.com`), the user
//!   name and password, the agents allowed to use it, its flags and the owner's terms check.
//!   Written **only from the PC** (the admin channel); no phone message ever carries a value.
//! * [`BrowserApprovalRecord`]: one row per remembered phone approval in `browser_approval`:
//!   bound to the site id, the digest of its origins ([`origins_digest`]), the agent and the
//!   agent's execution profile digest, at most [`MAX_APPROVAL_MS`] (30 days) long.
//!
//! Like every record of this crate the rows are sealed under the store, schema, table and **row
//! id** (the site id), and covered by the root hash, so a row moved to another id, swapped, edited
//! or put back from an older copy is refused when the store opens. The values are never in a
//! plain column. Neither table goes into a backup (`backup.rs` takes profiles and SSH keys only).
//!
//! Secrets in memory are [`SecretText`]: wiped when dropped, never printed by `Debug`.
//!
//! The rules across records ([`check`]) hold in every write and again when the store loads: an
//! approval names an existing site, the counts are bounded. What the origins mean is checked by
//! the daemon (`bridge_browser::origin`) before it writes and again before it fills.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use bridge_security::registry::DeviceRecord;
use bridge_security::rng::sha256;

/// The device permission that answers fill requests (`bridge_security::registry::perm`).
pub const APPROVE_PERMISSION: &str = bridge_security::registry::perm::BROWSER_CREDENTIAL;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::exec_profiles::hex_bytes;
use crate::orchestration::id_ok;
use crate::rooms::{text_loadable, text_ok};

/// Sites at most.
pub const MAX_BROWSER_SITES: usize = 64;
/// Origins of one site at most.
pub const MAX_SITE_ORIGINS: usize = 8;
/// `alsoAllowOrigins` of one site at most.
pub const MAX_ALSO_ALLOW: usize = 8;
/// Agents allowed to use one site at most.
pub const MAX_ALLOWED_AGENTS: usize = 32;
/// Longest label.
pub const MAX_LABEL_BYTES: usize = 128;
/// Longest stored origin text.
pub const MAX_ORIGIN_BYTES: usize = 300;
/// Longest user name.
pub const MAX_USERNAME_BYTES: usize = 512;
/// Longest password.
pub const MAX_PASSWORD_BYTES: usize = 1024;
/// Remembered approvals at most.
pub const MAX_APPROVALS: usize = 256;
/// The longest an approval is remembered (owner decision 2026-12-15).
pub const MAX_APPROVAL_MS: i64 = 30 * 24 * 60 * 60 * 1000;

/// A secret text (a user name or a password): wiped when dropped, `Debug` shows nothing,
/// serialized as a plain JSON string **only** inside the sealed row.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretText(Zeroizing<String>);

impl SecretText {
    pub fn new(s: Zeroizing<String>) -> Self {
        Self(s)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// A copy in its own wiped buffer.
    pub fn to_zeroizing(&self) -> Zeroizing<String> {
        Zeroizing::new(self.0.as_str().to_owned())
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Serialize for SecretText {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SecretText {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Self(Zeroizing::new(String::deserialize(d)?)))
    }
}

/// A site's flags.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserSiteFlags {
    /// The owner allows a visible (headed) browser for this site when the headless one is
    /// refused by the site (not built yet: the flag is kept).
    pub headed: bool,
    /// The origins may be `http://` (only for origins the owner also listed as local test
    /// origins; the PC refuses to save it in this build).
    pub http_allowed: bool,
    /// Exact origins the context may also reach after a fill (a login's identity provider).
    pub also_allow_origins: Vec<String>,
}

/// One saved login. See the module docs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserSiteRecord {
    /// `site-` and 32 lowercase hex characters (made by the daemon).
    pub id: String,
    pub label: String,
    /// Normalised origin patterns (the ASCII form, `bridge_browser::origin::SitePattern`).
    pub origins: Vec<String>,
    pub username: SecretText,
    pub password: SecretText,
    /// Execution profile ids of the agents that may use it.
    pub allowed_agents: Vec<String>,
    pub flags: BrowserSiteFlags,
    /// The owner confirmed that the site's terms allow an automated login. Always `true`.
    pub tos_checked: bool,
    /// 1 at creation, +1 at every edit.
    pub revision: u64,
    pub created_at_ms: i64,
}

impl fmt::Debug for BrowserSiteRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrowserSiteRecord")
            .field("id", &self.id)
            .field("origins", &self.origins.len())
            .field("allowed_agents", &self.allowed_agents.len())
            .field("revision", &self.revision)
            .finish_non_exhaustive()
    }
}

/// Stored origin text: printable ASCII without spaces, bounded.
fn origin_text_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_ORIGIN_BYTES && s.bytes().all(|b| b.is_ascii_graphic())
}

fn unique<T: Ord>(v: &[T]) -> bool {
    v.iter().collect::<BTreeSet<_>>().len() == v.len()
}

/// The digest of a site's origins an approval is bound to: SHA-256 over the length-prefixed
/// origin texts in their stored order.
pub fn origins_digest(origins: &[String]) -> [u8; 32] {
    let mut b = b"agettalk-browser-origins-v1".to_vec();
    for o in origins {
        b.extend_from_slice(&(o.len() as u64).to_be_bytes());
        b.extend_from_slice(o.as_bytes());
    }
    sha256(&b)
}

/// `site-` + 32 lowercase hex.
pub fn site_id_ok(s: &str) -> bool {
    s.strip_prefix("site-").is_some_and(|h| {
        h.len() == 32
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

impl BrowserSiteRecord {
    pub fn row_id(&self) -> String {
        self.id.clone()
    }

    /// Shape only (what writes accept); [`Self::loadable`] is the same with the older text rule.
    pub fn well_formed(&self) -> bool {
        self.shape(text_ok)
    }

    fn loadable(&self) -> bool {
        self.shape(text_loadable)
    }

    fn shape(&self, text: fn(&str) -> bool) -> bool {
        let f = &self.flags;
        site_id_ok(&self.id)
            && text(&self.label)
            && self.label.len() <= MAX_LABEL_BYTES
            && (1..=MAX_SITE_ORIGINS).contains(&self.origins.len())
            && self.origins.iter().all(|o| origin_text_ok(o))
            && unique(&self.origins)
            && self.username.len() <= MAX_USERNAME_BYTES
            && self.password.len() <= MAX_PASSWORD_BYTES
            && !(self.username.is_empty() && self.password.is_empty())
            && !self.username.expose().chars().any(char::is_control)
            && !self.password.expose().chars().any(char::is_control)
            && self.allowed_agents.len() <= MAX_ALLOWED_AGENTS
            && self.allowed_agents.iter().all(|a| id_ok(a))
            && unique(&self.allowed_agents)
            && f.also_allow_origins.len() <= MAX_ALSO_ALLOW
            && f.also_allow_origins.iter().all(|o| origin_text_ok(o))
            && unique(&f.also_allow_origins)
            && self.tos_checked
            && self.revision >= 1
            && self.created_at_ms >= 0
    }
}

/// One remembered phone approval of a fill. See the module docs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserApprovalRecord {
    /// `bap-` + hex (made by the daemon).
    pub id: String,
    pub site_id: String,
    /// The site's revision when it was approved: any edit of the site (origins, also-allowed
    /// origins, flags, values, agents) ends it. `0` in a row written before it was stored
    /// (never holds; dropped by the next commit of these records).
    #[serde(default)]
    pub site_revision: u64,
    #[serde(with = "hex_bytes")]
    pub origins_sha256: [u8; 32],
    pub agent_id: String,
    #[serde(with = "hex_bytes")]
    pub profile_digest: [u8; 32],
    /// The device that signed it.
    pub device_id: String,
    pub granted_at_ms: i64,
    pub expires_at_ms: i64,
}

impl BrowserApprovalRecord {
    pub fn row_id(&self) -> String {
        self.id.clone()
    }

    pub fn well_formed(&self) -> bool {
        self.id.starts_with("bap-")
            && id_ok(&self.id)
            && site_id_ok(&self.site_id)
            && id_ok(&self.agent_id)
            && id_ok(&self.device_id)
            && self.granted_at_ms >= 0
            && self.expires_at_ms > self.granted_at_ms
            && self.expires_at_ms - self.granted_at_ms <= MAX_APPROVAL_MS
    }

    /// Whether it still holds at `now_ms` for exactly this site revision, origins, agent and
    /// profile. The approving device is checked by the caller (it must still be active and hold
    /// [`APPROVE_PERMISSION`]); the store drops approvals of a device that loses either.
    pub fn holds(
        &self,
        site_id: &str,
        site_revision: u64,
        origins_sha256: &[u8; 32],
        agent_id: &str,
        profile_digest: &[u8; 32],
        now_ms: i64,
    ) -> bool {
        self.site_id == site_id
            && self.site_revision == site_revision
            && self.origins_sha256 == *origins_sha256
            && self.agent_id == agent_id
            && self.profile_digest == *profile_digest
            && now_ms < self.expires_at_ms
    }
}

pub type BrowserSites = BTreeMap<String, BrowserSiteRecord>;
pub type BrowserApprovals = BTreeMap<String, BrowserApprovalRecord>;

/// Every browser record of a store (schema 6). Empty until set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BrowserRecords {
    pub sites: BrowserSites,
    pub approvals: BrowserApprovals,
}

impl BrowserRecords {
    pub fn is_empty(&self) -> bool {
        self.sites.is_empty() && self.approvals.is_empty()
    }

    /// Approvals that no longer fit their site (it is gone or was edited at all: its revision
    /// moved) or whose approving device is revoked, gone or no longer holds
    /// [`APPROVE_PERMISSION`] are removed. Called before every commit of these records and of a
    /// device change.
    pub(crate) fn settle(&mut self, devices: &BTreeMap<String, DeviceRecord>) {
        let sites = &self.sites;
        self.approvals.retain(|_, a| {
            sites.get(&a.site_id).is_some_and(|s| {
                s.revision == a.site_revision
                    && origins_digest(&s.origins) == a.origins_sha256
                    && s.allowed_agents.contains(&a.agent_id)
            }) && devices
                .get(&a.device_id)
                .is_some_and(|d| d.revoked_at.is_none() && d.has(APPROVE_PERMISSION))
        });
    }
}

/// The rules across the browser records (every write and every load).
pub(crate) fn check(r: &BrowserRecords, loading: bool) -> Result<(), &'static str> {
    if r.sites.len() > MAX_BROWSER_SITES {
        return Err("too many browser sites");
    }
    if r.approvals.len() > MAX_APPROVALS {
        return Err("too many browser approvals");
    }
    for (id, s) in &r.sites {
        let ok = if loading {
            s.loadable()
        } else {
            s.well_formed()
        };
        if !ok || s.row_id() != *id {
            return Err("a browser site record is malformed");
        }
    }
    for (id, a) in &r.approvals {
        if !a.well_formed() || a.row_id() != *id {
            return Err("a browser approval record is malformed");
        }
        if !r.sites.contains_key(&a.site_id) {
            return Err("a browser approval names no site");
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const PASSWORD: &str = "PW-MARKER-correct-horse-7319";
    pub(crate) const USERNAME: &str = "USER-MARKER-owner@example.com";

    pub(crate) fn site(id_hex: char) -> BrowserSiteRecord {
        BrowserSiteRecord {
            id: format!("site-{}", id_hex.to_string().repeat(32)),
            label: "Example bank".into(),
            origins: vec![
                "https://bank.example.com".into(),
                "https://*.login.example.com".into(),
            ],
            username: SecretText::new(Zeroizing::new(USERNAME.into())),
            password: SecretText::new(Zeroizing::new(PASSWORD.into())),
            allowed_agents: vec!["xp-claude".into()],
            flags: BrowserSiteFlags {
                headed: false,
                http_allowed: false,
                also_allow_origins: vec!["https://id.example.net".into()],
            },
            tos_checked: true,
            revision: 1,
            created_at_ms: 1_000,
        }
    }

    pub(crate) fn approval(id: &str, s: &BrowserSiteRecord) -> BrowserApprovalRecord {
        BrowserApprovalRecord {
            id: id.into(),
            site_id: s.id.clone(),
            site_revision: s.revision,
            origins_sha256: origins_digest(&s.origins),
            agent_id: s.allowed_agents[0].clone(),
            profile_digest: [7; 32],
            device_id: "dev-a".into(),
            granted_at_ms: 10_000,
            expires_at_ms: 10_000 + MAX_APPROVAL_MS,
        }
    }

    #[test]
    fn debug_never_shows_a_value() {
        let s = site('a');
        let d = format!("{s:?} {:?} {:?}", s.username, s.password);
        assert!(!d.contains("MARKER"), "{d}");
        let r = BrowserRecords {
            sites: [(s.id.clone(), s)].into(),
            ..Default::default()
        };
        assert!(!format!("{r:?}").contains("MARKER"));
    }

    #[test]
    fn shapes() {
        assert!(site('a').well_formed());
        let bad = |f: fn(&mut BrowserSiteRecord)| {
            let mut s = site('a');
            f(&mut s);
            assert!(!s.well_formed());
        };
        bad(|s| s.id = "site-1".into());
        bad(|s| s.tos_checked = false);
        bad(|s| s.origins.clear());
        bad(|s| s.origins = vec!["https://a.example".into(); 2]);
        bad(|s| s.origins = (0..9).map(|i| format!("https://a{i}.example")).collect());
        bad(|s| s.origins.push("https://a b".into()));
        bad(|s| {
            s.username = SecretText::default();
            s.password = SecretText::default();
        });
        bad(|s| s.password = SecretText::new(Zeroizing::new("a\nb".into())));
        bad(|s| s.password = SecretText::new(Zeroizing::new("x".repeat(1025))));
        bad(|s| s.label = "\u{202e}moc.knab".into());
        bad(|s| s.revision = 0);
        bad(|s| s.allowed_agents = vec!["a".into(), "a".into()]);
        let s = site('a');
        let mut a = approval("bap-1", &s);
        assert!(a.well_formed());
        a.expires_at_ms = a.granted_at_ms + MAX_APPROVAL_MS + 1;
        assert!(!a.well_formed(), "over 30 days");
    }

    /// A row written before the site revision was stored loads (no corrupt store) and never
    /// holds.
    #[test]
    fn an_older_approval_row_loads_and_never_holds() {
        let s = site('a');
        let a = approval("bap-1", &s);
        let mut v = serde_json::to_value(&a).unwrap();
        assert!(v.as_object_mut().unwrap().remove("site_revision").is_some());
        let old: BrowserApprovalRecord = serde_json::from_value(v).unwrap();
        assert_eq!(old.site_revision, 0);
        assert!(old.well_formed());
        let d = origins_digest(&s.origins);
        assert!(!old.holds(&s.id, s.revision, &d, "xp-claude", &[7; 32], 10_001));
    }

    #[test]
    fn approvals_hold_only_for_their_binding() {
        let s = site('a');
        let a = approval("bap-1", &s);
        let d = origins_digest(&s.origins);
        assert!(a.holds(&s.id, 1, &d, "xp-claude", &[7; 32], 10_001));
        assert!(!a.holds(&s.id, 2, &d, "xp-claude", &[7; 32], 10_001));
        assert!(!a.holds(&s.id, 1, &d, "xp-claude", &[7; 32], a.expires_at_ms));
        assert!(!a.holds(&s.id, 1, &d, "xp-codex", &[7; 32], 10_001));
        assert!(!a.holds(&s.id, 1, &d, "xp-claude", &[8; 32], 10_001));
        assert!(!a.holds(&s.id, 1, &[0; 32], "xp-claude", &[7; 32], 10_001));
        // Settling drops approvals whose site, revision, origins, agent or device changed.
        let dev = |perms: &[&str], revoked: bool| {
            let t = time::OffsetDateTime::UNIX_EPOCH;
            let d = DeviceRecord {
                device_id: "dev-a".into(),
                name: "n".into(),
                platform: "ios".into(),
                cert_serial_hex: "0a".into(),
                not_after: t,
                registered_at: t,
                revoked_at: revoked.then_some(t),
                permissions: perms.iter().map(|p| (*p).to_owned()).collect(),
                device_spki_fingerprint: None,
            };
            BTreeMap::from([("dev-a".to_owned(), d)])
        };
        let ok = dev(&[APPROVE_PERMISSION], false);
        let fresh = || {
            let mut r = BrowserRecords::default();
            r.sites.insert(s.id.clone(), s.clone());
            r.approvals.insert("bap-1".into(), a.clone());
            r
        };
        let mut r = fresh();
        r.settle(&ok);
        assert_eq!(r.approvals.len(), 1);
        r.sites.get_mut(&s.id).unwrap().origins.pop();
        r.settle(&ok);
        assert!(r.approvals.is_empty(), "origins changed");
        let mut r = fresh();
        r.sites.get_mut(&s.id).unwrap().allowed_agents.clear();
        r.settle(&ok);
        assert!(r.approvals.is_empty(), "agent taken off");
        let mut r = fresh();
        r.sites.get_mut(&s.id).unwrap().revision = 2;
        r.settle(&ok);
        assert!(r.approvals.is_empty(), "site edited");
        for (devices, why) in [
            (BTreeMap::new(), "device gone"),
            (dev(&[APPROVE_PERMISSION], true), "device revoked"),
            (dev(&["room.approve"], false), "permission taken"),
        ] {
            let mut r = fresh();
            r.settle(&devices);
            assert!(r.approvals.is_empty(), "{why}");
        }
        assert_ne!(
            origins_digest(&["ab".into(), "c".into()]),
            origins_digest(&["a".into(), "bc".into()])
        );
    }
}
