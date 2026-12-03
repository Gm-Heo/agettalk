//! Approval engine (PROTOCOL.md §4).
//!
//! The mobile only ever sends `{requestId, selectedOptionId, actionDigest}`; the bytes written to
//! the PTY come from the server-side `option -> bytes` map. A response is accepted at most once
//! via a compare-and-swap `pending -> consumed` under the engine lock, and only if room, session,
//! process generation, digest, expiry, permission and option all match the *current* state.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use bridge_protocol::ErrorCode;
use serde::Serialize;
use time::OffsetDateTime;

use crate::registry::{DeviceRecord, perm};
use crate::rng::sha256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalSource {
    Bridge,
    CliAdapter,
    PtyDetected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationLevel {
    Verified,
    Detected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApprovalOption {
    pub id: String,
    pub label: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalState {
    Pending,
    Consumed,
    Delivered,
    DeliveryUnknown,
    Stale,
    Expired,
}

/// Input to create a request. `inputs` maps option id -> exact bytes to write; only options the
/// CLI actually offered may be listed (no invented options).
pub struct NewApproval {
    pub room_id: String,
    pub session_id: String,
    pub generation: u64,
    pub source: ApprovalSource,
    pub verification_level: VerificationLevel,
    pub title: String,
    pub raw_excerpt: String,
    pub options: Vec<ApprovalOption>,
    pub inputs: HashMap<String, Vec<u8>>,
    pub expires_at: OffsetDateTime,
}

#[derive(Debug, Clone)]
pub struct ApprovalRequest {
    pub request_id: String,
    pub room_id: String,
    pub session_id: String,
    pub generation: u64,
    pub source: ApprovalSource,
    pub verification_level: VerificationLevel,
    pub title: String,
    pub raw_excerpt: String,
    pub options: Vec<ApprovalOption>,
    pub action_digest: String,
    pub expires_at: OffsetDateTime,
    pub state: ApprovalState,
    inputs: HashMap<String, Vec<u8>>,
}

/// What the session layer considers current for a room right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentSession {
    pub room_id: String,
    pub session_id: String,
    pub generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ApprovalError {
    #[error("approval not found")]
    NotFound,
    #[error("approval expired")]
    Expired,
    #[error("approval stale (session/generation changed)")]
    Stale,
    #[error("action digest mismatch")]
    DigestMismatch,
    #[error("approval already consumed")]
    AlreadyConsumed,
    #[error("option not offered")]
    InvalidOption,
    #[error("permission denied")]
    PermissionDenied,
    #[error("invalid approval definition")]
    InvalidDefinition,
}

impl ApprovalError {
    pub fn code(self) -> ErrorCode {
        match self {
            ApprovalError::NotFound => ErrorCode::ApprovalNotFound,
            ApprovalError::Expired => ErrorCode::ApprovalExpired,
            ApprovalError::Stale => ErrorCode::ApprovalStale,
            ApprovalError::DigestMismatch => ErrorCode::ApprovalDigestMismatch,
            ApprovalError::AlreadyConsumed => ErrorCode::ApprovalAlreadyConsumed,
            ApprovalError::InvalidOption => ErrorCode::ApprovalInvalidOption,
            ApprovalError::PermissionDenied => ErrorCode::PermDenied,
            ApprovalError::InvalidDefinition => ErrorCode::ProtoInvalid,
        }
    }
}

/// `"sha256:" + lowercase hex(SHA-256(canonical JSON))` where canonical JSON is the object
/// `{roomId, sessionId, generation, source, title, rawExcerpt, options}` serialized with keys in
/// lexicographic order (recursively), no insignificant whitespace, serde_json string escaping.
pub fn action_digest(
    room_id: &str,
    session_id: &str,
    generation: u64,
    source: ApprovalSource,
    title: &str,
    raw_excerpt: &str,
    options: &[ApprovalOption],
) -> String {
    // serde_json::Map is a BTreeMap (no preserve_order feature) => sorted keys.
    let mut m: BTreeMap<&str, serde_json::Value> = BTreeMap::new();
    m.insert("roomId", room_id.into());
    m.insert("sessionId", session_id.into());
    m.insert("generation", generation.into());
    m.insert("source", serde_json::to_value(source).unwrap_or_default());
    m.insert("title", title.into());
    m.insert("rawExcerpt", raw_excerpt.into());
    let opts: Vec<serde_json::Value> = options
        .iter()
        .map(|o| {
            let mut om = serde_json::Map::new();
            om.insert("id".into(), o.id.clone().into());
            om.insert("label".into(), o.label.clone().into());
            serde_json::Value::Object(om)
        })
        .collect();
    m.insert("options", opts.into());
    let canonical = serde_json::to_vec(&m).unwrap_or_default();
    format!("sha256:{}", hex::encode(sha256(&canonical)))
}

#[derive(Default)]
pub struct ApprovalEngine {
    inner: Mutex<HashMap<String, ApprovalRequest>>,
}

impl ApprovalEngine {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, ApprovalRequest>> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn create(&self, n: NewApproval) -> Result<ApprovalRequest, ApprovalError> {
        // PTY-derived prompts can never be "verified" (THREAT_MODEL T15).
        if n.source == ApprovalSource::PtyDetected
            && n.verification_level == VerificationLevel::Verified
        {
            return Err(ApprovalError::InvalidDefinition);
        }
        if n.options.is_empty()
            || n.options.len() != n.inputs.len()
            || !n.options.iter().all(|o| n.inputs.contains_key(&o.id))
        {
            return Err(ApprovalError::InvalidDefinition);
        }
        let mut ids: Vec<&str> = n.options.iter().map(|o| o.id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        if ids.len() != n.options.len() {
            return Err(ApprovalError::InvalidDefinition);
        }
        let digest = action_digest(
            &n.room_id,
            &n.session_id,
            n.generation,
            n.source,
            &n.title,
            &n.raw_excerpt,
            &n.options,
        );
        let req = ApprovalRequest {
            request_id: uuid::Uuid::new_v4().to_string(),
            room_id: n.room_id,
            session_id: n.session_id,
            generation: n.generation,
            source: n.source,
            verification_level: n.verification_level,
            title: n.title,
            raw_excerpt: n.raw_excerpt,
            options: n.options,
            action_digest: digest,
            expires_at: n.expires_at,
            state: ApprovalState::Pending,
            inputs: n.inputs,
        };
        self.lock().insert(req.request_id.clone(), req.clone());
        Ok(req)
    }

    pub fn get(&self, request_id: &str) -> Option<ApprovalRequest> {
        self.lock().get(request_id).cloned()
    }

    /// Validate and consume a response. Returns the server-owned input bytes for the chosen
    /// option. All checks and the state transition happen under one lock (atomic CAS).
    pub fn respond(
        &self,
        device: &DeviceRecord,
        request_id: &str,
        selected_option_id: &str,
        presented_digest: &str,
        current: Option<&CurrentSession>,
        now: OffsetDateTime,
    ) -> Result<Vec<u8>, ApprovalError> {
        let mut g = self.lock();
        let req = g.get_mut(request_id).ok_or(ApprovalError::NotFound)?;
        match req.state {
            ApprovalState::Pending => {}
            ApprovalState::Expired => return Err(ApprovalError::Expired),
            ApprovalState::Stale => return Err(ApprovalError::Stale),
            _ => return Err(ApprovalError::AlreadyConsumed),
        }
        if !device.has(perm::ROOM_APPROVE) {
            return Err(ApprovalError::PermissionDenied);
        }
        if now >= req.expires_at {
            req.state = ApprovalState::Expired;
            return Err(ApprovalError::Expired);
        }
        match current {
            Some(c)
                if c.room_id == req.room_id
                    && c.session_id == req.session_id
                    && c.generation == req.generation => {}
            _ => {
                req.state = ApprovalState::Stale;
                return Err(ApprovalError::Stale);
            }
        }
        // Recompute from stored fields: detects any in-memory tampering of the definition too.
        let expected = action_digest(
            &req.room_id,
            &req.session_id,
            req.generation,
            req.source,
            &req.title,
            &req.raw_excerpt,
            &req.options,
        );
        if !crate::fingerprint::fingerprint_eq(&expected, &req.action_digest)
            || !crate::fingerprint::fingerprint_eq(&expected, presented_digest)
        {
            return Err(ApprovalError::DigestMismatch);
        }
        let bytes = req
            .inputs
            .get(selected_option_id)
            .cloned()
            .ok_or(ApprovalError::InvalidOption)?;
        req.state = ApprovalState::Consumed;
        Ok(bytes)
    }

    /// After the PTY write. `ok=false` (or crash boundary) => DeliveryUnknown; never auto-resend.
    pub fn mark_delivery(&self, request_id: &str, ok: bool) {
        if let Some(r) = self.lock().get_mut(request_id)
            && r.state == ApprovalState::Consumed
        {
            r.state = if ok {
                ApprovalState::Delivered
            } else {
                ApprovalState::DeliveryUnknown
            };
        }
    }

    /// Process exit / generation change: every pending request of that room becomes stale.
    pub fn mark_room_stale(&self, room_id: &str) -> usize {
        let mut n = 0;
        for r in self.lock().values_mut() {
            if r.room_id == room_id && r.state == ApprovalState::Pending {
                r.state = ApprovalState::Stale;
                n += 1;
            }
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use time::Duration;

    fn device(perms: &[&str]) -> DeviceRecord {
        let now = OffsetDateTime::now_utc();
        DeviceRecord {
            device_id: "d".into(),
            name: "p".into(),
            platform: "android".into(),
            cert_serial_hex: "aa".into(),
            not_after: now + Duration::days(1),
            registered_at: now,
            revoked_at: None,
            permissions: perms.iter().map(|s| s.to_string()).collect(),
            device_spki_fingerprint: None,
        }
    }

    fn new_req(now: OffsetDateTime) -> NewApproval {
        let mut inputs = HashMap::new();
        inputs.insert("once".to_string(), b"y\r".to_vec());
        inputs.insert("deny".to_string(), b"n\r".to_vec());
        NewApproval {
            room_id: "room-1".into(),
            session_id: "sess-1".into(),
            generation: 3,
            source: ApprovalSource::Bridge,
            verification_level: VerificationLevel::Verified,
            title: "Run profile".into(),
            raw_excerpt: "rm -rf build".into(),
            options: vec![
                ApprovalOption {
                    id: "once".into(),
                    label: "이번만 허용".into(),
                },
                ApprovalOption {
                    id: "deny".into(),
                    label: "거절".into(),
                },
            ],
            inputs,
            expires_at: now + Duration::seconds(60),
        }
    }

    fn cur() -> CurrentSession {
        CurrentSession {
            room_id: "room-1".into(),
            session_id: "sess-1".into(),
            generation: 3,
        }
    }

    #[test]
    fn valid_response_returns_server_bytes_once() {
        let now = OffsetDateTime::now_utc();
        let e = ApprovalEngine::new();
        let r = e.create(new_req(now)).unwrap();
        let d = device(&[perm::ROOM_APPROVE]);
        assert_eq!(
            e.respond(
                &d,
                &r.request_id,
                "once",
                &r.action_digest,
                Some(&cur()),
                now
            )
            .unwrap(),
            b"y\r"
        );
        e.mark_delivery(&r.request_id, true);
        assert_eq!(
            e.get(&r.request_id).unwrap().state,
            ApprovalState::Delivered
        );
    }

    /// SEC-APPR-01: replay of the same approval is rejected.
    #[test]
    fn sec_appr_01_replay_rejected() {
        let now = OffsetDateTime::now_utc();
        let e = ApprovalEngine::new();
        let r = e.create(new_req(now)).unwrap();
        let d = device(&[perm::ROOM_APPROVE]);
        e.respond(
            &d,
            &r.request_id,
            "once",
            &r.action_digest,
            Some(&cur()),
            now,
        )
        .unwrap();
        assert_eq!(
            e.respond(
                &d,
                &r.request_id,
                "once",
                &r.action_digest,
                Some(&cur()),
                now
            )
            .unwrap_err(),
            ApprovalError::AlreadyConsumed
        );
        assert_eq!(
            e.respond(
                &d,
                &r.request_id,
                "deny",
                &r.action_digest,
                Some(&cur()),
                now
            )
            .unwrap_err(),
            ApprovalError::AlreadyConsumed
        );
    }

    /// SEC-APPR-01: two devices racing -> exactly one consumption.
    #[test]
    fn sec_appr_01_concurrent_single_consumption() {
        let now = OffsetDateTime::now_utc();
        let e = Arc::new(ApprovalEngine::new());
        let r = e.create(new_req(now)).unwrap();
        let hs: Vec<_> = (0..16)
            .map(|_| {
                let e = e.clone();
                let r = r.clone();
                std::thread::spawn(move || {
                    e.respond(
                        &device(&[perm::ROOM_APPROVE]),
                        &r.request_id,
                        "once",
                        &r.action_digest,
                        Some(&cur()),
                        now,
                    )
                })
            })
            .collect();
        let ok = hs
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|r| r.is_ok())
            .count();
        assert_eq!(ok, 1);
    }

    /// SEC-APPR-02: changed action target => digest differs => old approval rejected.
    #[test]
    fn sec_appr_02_digest_change_rejected() {
        let now = OffsetDateTime::now_utc();
        let e = ApprovalEngine::new();
        let r = e.create(new_req(now)).unwrap();
        let mut changed = new_req(now);
        changed.raw_excerpt = "rm -rf /".into();
        let other_digest = action_digest(
            &changed.room_id,
            &changed.session_id,
            changed.generation,
            changed.source,
            &changed.title,
            &changed.raw_excerpt,
            &changed.options,
        );
        assert_ne!(other_digest, r.action_digest);
        let d = device(&[perm::ROOM_APPROVE]);
        assert_eq!(
            e.respond(&d, &r.request_id, "once", &other_digest, Some(&cur()), now)
                .unwrap_err(),
            ApprovalError::DigestMismatch
        );
        // still pending: the legit digest works afterwards
        assert!(
            e.respond(
                &d,
                &r.request_id,
                "once",
                &r.action_digest,
                Some(&cur()),
                now
            )
            .is_ok()
        );
    }

    #[test]
    fn digest_is_canonical_and_sensitive() {
        let o = vec![ApprovalOption {
            id: "a".into(),
            label: "A".into(),
        }];
        let d1 = action_digest("r", "s", 1, ApprovalSource::Bridge, "t", "x", &o);
        assert_eq!(
            d1,
            action_digest("r", "s", 1, ApprovalSource::Bridge, "t", "x", &o)
        );
        assert!(d1.starts_with("sha256:") && d1.len() == 7 + 64);
        assert_ne!(
            d1,
            action_digest("r", "s", 2, ApprovalSource::Bridge, "t", "x", &o)
        );
        assert_ne!(
            d1,
            action_digest("r", "s", 1, ApprovalSource::PtyDetected, "t", "x", &o)
        );
        let o2 = vec![ApprovalOption {
            id: "a".into(),
            label: "B".into(),
        }];
        assert_ne!(
            d1,
            action_digest("r", "s", 1, ApprovalSource::Bridge, "t", "x", &o2)
        );
    }

    /// SEC-APPR-03: expired approval rejected and stays rejected.
    #[test]
    fn sec_appr_03_expired_rejected() {
        let now = OffsetDateTime::now_utc();
        let e = ApprovalEngine::new();
        let r = e.create(new_req(now)).unwrap();
        let d = device(&[perm::ROOM_APPROVE]);
        let later = now + Duration::seconds(61);
        assert_eq!(
            e.respond(
                &d,
                &r.request_id,
                "once",
                &r.action_digest,
                Some(&cur()),
                later
            )
            .unwrap_err(),
            ApprovalError::Expired
        );
        assert_eq!(
            e.respond(
                &d,
                &r.request_id,
                "once",
                &r.action_digest,
                Some(&cur()),
                now
            )
            .unwrap_err(),
            ApprovalError::Expired
        );
    }

    /// SEC-APPR-07: session/generation change (process restart) makes approval stale.
    #[test]
    fn sec_appr_07_generation_change_is_stale() {
        let now = OffsetDateTime::now_utc();
        let e = ApprovalEngine::new();
        let d = device(&[perm::ROOM_APPROVE]);
        let r = e.create(new_req(now)).unwrap();
        let mut c = cur();
        c.generation = 4;
        assert_eq!(
            e.respond(&d, &r.request_id, "once", &r.action_digest, Some(&c), now)
                .unwrap_err(),
            ApprovalError::Stale
        );
        let r2 = e.create(new_req(now)).unwrap();
        assert_eq!(
            e.respond(&d, &r2.request_id, "once", &r2.action_digest, None, now)
                .unwrap_err(),
            ApprovalError::Stale
        );
        let r3 = e.create(new_req(now)).unwrap();
        assert_eq!(e.mark_room_stale("room-1"), 1);
        assert_eq!(
            e.respond(
                &d,
                &r3.request_id,
                "once",
                &r3.action_digest,
                Some(&cur()),
                now
            )
            .unwrap_err(),
            ApprovalError::Stale
        );
    }

    /// SEC-APPR-08: option not offered; missing permission.
    #[test]
    fn sec_appr_08_invalid_option_and_permission() {
        let now = OffsetDateTime::now_utc();
        let e = ApprovalEngine::new();
        let r = e.create(new_req(now)).unwrap();
        assert_eq!(
            e.respond(
                &device(&[perm::ROOM_READ]),
                &r.request_id,
                "once",
                &r.action_digest,
                Some(&cur()),
                now
            )
            .unwrap_err(),
            ApprovalError::PermissionDenied
        );
        let d = device(&[perm::ROOM_APPROVE]);
        assert_eq!(
            e.respond(
                &d,
                &r.request_id,
                "always",
                &r.action_digest,
                Some(&cur()),
                now
            )
            .unwrap_err(),
            ApprovalError::InvalidOption
        );
        assert_eq!(
            e.respond(&d, "missing", "once", &r.action_digest, Some(&cur()), now)
                .unwrap_err(),
            ApprovalError::NotFound
        );
    }

    /// SEC-APPR-04: PTY-detected prompts cannot be created as verified.
    #[test]
    fn sec_appr_04_pty_detected_cannot_be_verified() {
        let now = OffsetDateTime::now_utc();
        let e = ApprovalEngine::new();
        let mut n = new_req(now);
        n.source = ApprovalSource::PtyDetected;
        n.verification_level = VerificationLevel::Verified;
        assert_eq!(e.create(n).unwrap_err(), ApprovalError::InvalidDefinition);
        let mut n = new_req(now);
        n.inputs.remove("deny");
        assert_eq!(e.create(n).unwrap_err(), ApprovalError::InvalidDefinition);
    }

    #[test]
    fn failed_delivery_is_unknown_not_retried() {
        let now = OffsetDateTime::now_utc();
        let e = ApprovalEngine::new();
        let r = e.create(new_req(now)).unwrap();
        let d = device(&[perm::ROOM_APPROVE]);
        e.respond(
            &d,
            &r.request_id,
            "once",
            &r.action_digest,
            Some(&cur()),
            now,
        )
        .unwrap();
        e.mark_delivery(&r.request_id, false);
        assert_eq!(
            e.get(&r.request_id).unwrap().state,
            ApprovalState::DeliveryUnknown
        );
        assert_eq!(
            e.respond(
                &d,
                &r.request_id,
                "once",
                &r.action_digest,
                Some(&cur()),
                now
            )
            .unwrap_err(),
            ApprovalError::AlreadyConsumed
        );
    }
}
