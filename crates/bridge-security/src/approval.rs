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

/// The `expiresAt` of a request that waits for its owner however long that takes (the AI rooms'
/// detected prompts since 2026-12-14: the owner may answer hours later, after reopening the
/// app). The latest time RFC 3339 can carry, so the wire keeps its required field. Never add to
/// it (it is the end of `time`'s range): [`ApprovalEngine::prune`] counts from
/// [`ApprovalRequest::ended_at`] instead.
pub const NEVER_EXPIRES: OffsetDateTime = time::macros::datetime!(9999-12-31 23:59:59 UTC);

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

/// `pending → consumed → delivered ("sent") → handled | unconfirmed`; `delivery_unknown` when the
/// write timed out or failed (never sent again); `stale` (session or generation changed, the
/// prompt left the screen or was used up by other input, or a consumed answer could not be
/// written at all); `expired`. Only [`ApprovalEngine`] moves a request between them: nothing the
/// CLI prints changes a state (SEC-APPR-11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalState {
    Pending,
    Consumed,
    /// Written to the child (`sent` on the wire).
    Delivered,
    DeliveryUnknown,
    Stale,
    Expired,
    /// Written, and the prompt's region changed within 5 s afterwards (display only: never used
    /// for a security decision).
    Handled,
    /// Written, and the region did not change within 5 s (display only).
    Unconfirmed,
}

impl ApprovalState {
    /// The wire name (`interaction.resolved.state`, PROTOCOL §11.5).
    pub fn as_str(self) -> &'static str {
        match self {
            ApprovalState::Pending => "pending",
            ApprovalState::Consumed => "consumed",
            ApprovalState::Delivered => "sent",
            ApprovalState::DeliveryUnknown => "delivery_unknown",
            ApprovalState::Stale => "stale",
            ApprovalState::Expired => "expired",
            ApprovalState::Handled => "handled",
            ApprovalState::Unconfirmed => "unconfirmed",
        }
    }

    /// No further state follows.
    pub fn is_final(self) -> bool {
        matches!(
            self,
            ApprovalState::DeliveryUnknown
                | ApprovalState::Stale
                | ApprovalState::Expired
                | ApprovalState::Handled
                | ApprovalState::Unconfirmed
        )
    }
}

/// One answer to a request, as the server checks it ([`ApprovalEngine::answer`]).
#[derive(Debug, Clone, Copy)]
pub struct Answer<'a> {
    pub request_id: &'a str,
    pub option_id: &'a str,
    /// The `actionDigest` the phone echoed; `None` when the command carries none
    /// (`interaction.input{optionId}`): then only the stored definition is checked.
    pub action_digest: Option<&'a str>,
    /// The room's session now (`None`: nothing runs).
    pub current: Option<&'a CurrentSession>,
    /// The digest of the prompt region shown now, if the prompt shown now is this request
    /// (`None`: another prompt, or none, is shown).
    pub screen_now: Option<&'a str>,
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
    /// When it last changed state after `pending` (`None` while pending): what
    /// [`ApprovalEngine::prune`] counts from, so a request that never expires is still forgotten
    /// once it ended.
    pub ended_at: Option<OffsetDateTime>,
    inputs: HashMap<String, Vec<u8>>,
    /// The screen region it was detected in (`sha256:<hex>`): an answer is taken only while the
    /// same region is shown ([`ApprovalEngine::create_detected`]).
    screen_digest: Option<String>,
}

impl ApprovalRequest {
    /// Every state change goes through here: it stamps [`Self::ended_at`].
    fn set_state(&mut self, state: ApprovalState, now: OffsetDateTime) {
        self.state = state;
        self.ended_at = Some(now);
    }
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
        self.insert(uuid::Uuid::new_v4().to_string(), n, None)
    }

    /// A prompt candidate of an AI room (S9): its id is the detector's `requestId` (the one
    /// `interaction.detected` carries) and an answer is taken only while `screen_digest` is the
    /// digest of the region shown ([`Answer::screen_now`]). Only `source=pty_detected` with
    /// `verificationLevel=detected`. An id already in use is refused.
    pub fn create_detected(
        &self,
        request_id: &str,
        n: NewApproval,
        screen_digest: &str,
    ) -> Result<ApprovalRequest, ApprovalError> {
        if n.source != ApprovalSource::PtyDetected
            || n.verification_level != VerificationLevel::Detected
            || bridge_protocol::validate::check_id(request_id).is_err()
            || screen_digest.is_empty()
        {
            return Err(ApprovalError::InvalidDefinition);
        }
        self.insert(request_id.to_owned(), n, Some(screen_digest.to_owned()))
    }

    fn insert(
        &self,
        request_id: String,
        n: NewApproval,
        screen_digest: Option<String>,
    ) -> Result<ApprovalRequest, ApprovalError> {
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
            request_id,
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
            ended_at: None,
            inputs: n.inputs,
            screen_digest,
        };
        let mut g = self.lock();
        if g.contains_key(&req.request_id) {
            return Err(ApprovalError::InvalidDefinition);
        }
        g.insert(req.request_id.clone(), req.clone());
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
            req.set_state(ApprovalState::Expired, now);
            return Err(ApprovalError::Expired);
        }
        match current {
            Some(c)
                if c.room_id == req.room_id
                    && c.session_id == req.session_id
                    && c.generation == req.generation => {}
            _ => {
                req.set_state(ApprovalState::Stale, now);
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
        req.set_state(ApprovalState::Consumed, now);
        Ok(bytes)
    }

    /// After the PTY write. `ok=false` (or crash boundary) => DeliveryUnknown; never auto-resend.
    pub fn mark_delivery(&self, request_id: &str, ok: bool) {
        if let Some(r) = self.lock().get_mut(request_id)
            && r.state == ApprovalState::Consumed
        {
            let next = if ok {
                ApprovalState::Delivered
            } else {
                ApprovalState::DeliveryUnknown
            };
            r.set_state(next, OffsetDateTime::now_utc());
        }
    }

    /// An answer to a prompt candidate (AI rooms, S9). All checks, in this order, under one lock:
    /// the request exists (`not_found`), the device has `room.approve` (`perm.denied`), it is
    /// still `pending` (`expired` / `stale` / `already_consumed`), the room's session and
    /// generation are still the request's (`stale`), it has not expired (`expired`), the option
    /// is one the server offered (`invalid_option`), the echoed `actionDigest` (if any) and the
    /// stored definition match (`digest_mismatch`), the prompt region shown now is the one it was
    /// detected in (`stale`). With `consume`, then the CAS `pending → consumed` and the
    /// server-owned bytes of the option; without, `Ok(None)`. A refusal changes nothing: a
    /// request goes `stale` or `expired` only through [`Self::mark_stale`] and
    /// [`Self::expire_due`], each once, so its end is announced once. The caller checks the room
    /// ACL and the lease first and queues the bytes under the room's lock.
    pub fn answer(
        &self,
        device: &DeviceRecord,
        a: &Answer<'_>,
        consume: bool,
        now: OffsetDateTime,
    ) -> Result<Option<Vec<u8>>, ApprovalError> {
        let mut g = self.lock();
        let req = g.get_mut(a.request_id).ok_or(ApprovalError::NotFound)?;
        if !device.has(perm::ROOM_APPROVE) {
            return Err(ApprovalError::PermissionDenied);
        }
        match req.state {
            ApprovalState::Pending => {}
            ApprovalState::Expired => return Err(ApprovalError::Expired),
            ApprovalState::Stale => return Err(ApprovalError::Stale),
            _ => return Err(ApprovalError::AlreadyConsumed),
        }
        match a.current {
            Some(c)
                if c.room_id == req.room_id
                    && c.session_id == req.session_id
                    && c.generation == req.generation => {}
            _ => return Err(ApprovalError::Stale),
        }
        if now >= req.expires_at {
            return Err(ApprovalError::Expired);
        }
        let Some(bytes) = req.inputs.get(a.option_id).cloned() else {
            return Err(ApprovalError::InvalidOption);
        };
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
            || a.action_digest
                .is_some_and(|d| !crate::fingerprint::fingerprint_eq(&expected, d))
        {
            return Err(ApprovalError::DigestMismatch);
        }
        if let Some(shown) = &req.screen_digest
            && a.screen_now != Some(shown.as_str())
        {
            return Err(ApprovalError::Stale);
        }
        if !consume {
            return Ok(None);
        }
        req.set_state(ApprovalState::Consumed, now);
        Ok(Some(bytes))
    }

    /// After the write was seen to work: `handled` if the prompt's region changed within the
    /// time, else `unconfirmed`. Display only. False unless it was `delivered`.
    pub fn mark_outcome(&self, request_id: &str, handled: bool) -> bool {
        match self.lock().get_mut(request_id) {
            Some(r) if r.state == ApprovalState::Delivered => {
                let next = if handled {
                    ApprovalState::Handled
                } else {
                    ApprovalState::Unconfirmed
                };
                r.set_state(next, OffsetDateTime::now_utc());
                true
            }
            _ => false,
        }
    }

    /// A consumed answer that was **never written** (the prompt left the screen before it was
    /// its turn, the process ended, the emergency lock, the lease moved): `consumed → stale`. It is
    /// not answerable again. False unless it was `consumed`.
    pub fn abandon(&self, request_id: &str) -> bool {
        match self.lock().get_mut(request_id) {
            Some(r) if r.state == ApprovalState::Consumed => {
                r.set_state(ApprovalState::Stale, OffsetDateTime::now_utc());
                true
            }
            _ => false,
        }
    }

    /// The prompt left the screen, was used up by other input, or its process ended: a pending
    /// request is `stale`. Returns the state it had (`None`: unknown).
    pub fn mark_stale(&self, request_id: &str) -> Option<ApprovalState> {
        let mut g = self.lock();
        let r = g.get_mut(request_id)?;
        let before = r.state;
        if before == ApprovalState::Pending {
            r.set_state(ApprovalState::Stale, OffsetDateTime::now_utc());
        }
        Some(before)
    }

    /// Pending requests past their expiry become `expired`: `(room, request)` of each, for the
    /// caller's `interaction.resolved{expired}`. A request made with [`NEVER_EXPIRES`] never is.
    pub fn expire_due(&self, now: OffsetDateTime) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for r in self.lock().values_mut() {
            if r.state == ApprovalState::Pending && now >= r.expires_at {
                r.set_state(ApprovalState::Expired, now);
                out.push((r.room_id.clone(), r.request_id.clone()));
            }
        }
        out.sort();
        out
    }

    /// Forget requests no longer `pending` that ended (their last state change,
    /// [`ApprovalRequest::ended_at`]) more than `keep` ago (bounded memory): final ones, and also
    /// `consumed` / `delivered` ones whose next state never came (an outcome or a delivery that
    /// was lost). A forgotten id answers `not_found`; a late state for it changes nothing. A
    /// `pending` one is never forgotten here: it waits for its answer, its end (stale, the
    /// emergency lock, a revocation) or [`Self::expire_due`].
    pub fn prune(&self, now: OffsetDateTime, keep: time::Duration) {
        self.lock().retain(|_, r| {
            let ended_long_ago = r
                .ended_at
                .and_then(|t| t.checked_add(keep))
                .is_some_and(|t| now >= t);
            !(r.state != ApprovalState::Pending && ended_long_ago)
        });
    }

    /// Pending requests that are not past their time, per room (the PC's activity view: a count
    /// only, never a prompt's text).
    pub fn pending_by_room(&self, now: OffsetDateTime) -> HashMap<String, usize> {
        let mut out = HashMap::new();
        for r in self.lock().values() {
            if r.state == ApprovalState::Pending && now < r.expires_at {
                *out.entry(r.room_id.clone()).or_insert(0) += 1;
            }
        }
        out
    }

    /// Process exit / generation change: every pending request of that room becomes stale.
    pub fn mark_room_stale(&self, room_id: &str) -> usize {
        let mut n = 0;
        let now = OffsetDateTime::now_utc();
        for r in self.lock().values_mut() {
            if r.room_id == room_id && r.state == ApprovalState::Pending {
                r.set_state(ApprovalState::Stale, now);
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

    fn detected(now: OffsetDateTime) -> NewApproval {
        let mut n = new_req(now);
        n.source = ApprovalSource::PtyDetected;
        n.verification_level = VerificationLevel::Detected;
        n.options = vec![
            ApprovalOption {
                id: "yes".into(),
                label: "Yes".into(),
            },
            ApprovalOption {
                id: "no".into(),
                label: "No".into(),
            },
        ];
        n.inputs = HashMap::from([
            ("yes".to_string(), b"y\r".to_vec()),
            ("no".to_string(), b"n\r".to_vec()),
        ]);
        n
    }

    const SCREEN: &str = "sha256:aa";

    /// S9: a detected prompt keeps the detector's id; the check alone changes nothing; one
    /// consumption, then `sent` and `handled`; nothing moves backwards.
    #[test]
    fn a_detected_prompt_moves_through_its_states_once() {
        let now = OffsetDateTime::now_utc();
        let e = ApprovalEngine::new();
        let r = e.create_detected("int-1", detected(now), SCREEN).unwrap();
        assert_eq!(r.request_id, "int-1");
        let d = device(&[perm::ROOM_APPROVE]);
        let c = cur();
        let a = Answer {
            request_id: "int-1",
            option_id: "yes",
            action_digest: Some(&r.action_digest),
            current: Some(&c),
            screen_now: Some(SCREEN),
        };
        assert_eq!(e.answer(&d, &a, false, now), Ok(None));
        assert_eq!(e.get("int-1").unwrap().state, ApprovalState::Pending);
        assert_eq!(e.answer(&d, &a, true, now), Ok(Some(b"y\r".to_vec())));
        assert_eq!(e.get("int-1").unwrap().state, ApprovalState::Consumed);
        // A second answer (any option, also the check alone) is refused: never written twice.
        for (opt, consume) in [("yes", true), ("no", true), ("yes", false)] {
            let a2 = Answer {
                option_id: opt,
                ..a
            };
            assert_eq!(
                e.answer(&d, &a2, consume, now),
                Err(ApprovalError::AlreadyConsumed)
            );
        }
        assert!(!e.mark_outcome("int-1", true), "not written yet");
        e.mark_delivery("int-1", true);
        assert_eq!(e.get("int-1").unwrap().state.as_str(), "sent");
        assert!(e.mark_outcome("int-1", true));
        assert_eq!(e.get("int-1").unwrap().state, ApprovalState::Handled);
        assert!(!e.mark_outcome("int-1", false));
        assert!(!e.abandon("int-1"));
        assert_eq!(e.mark_stale("int-1"), Some(ApprovalState::Handled));
        assert_eq!(e.get("int-1").unwrap().state, ApprovalState::Handled);
        // Without an echoed digest (`interaction.input{optionId}`) the stored one is checked.
        let r2 = e.create_detected("int-2", detected(now), SCREEN).unwrap();
        let a = Answer {
            request_id: &r2.request_id,
            action_digest: None,
            option_id: "no",
            ..a
        };
        assert_eq!(e.answer(&d, &a, true, now), Ok(Some(b"n\r".to_vec())));
        e.mark_delivery("int-2", true);
        assert!(e.mark_outcome("int-2", false));
        assert_eq!(e.get("int-2").unwrap().state.as_str(), "unconfirmed");
    }

    /// S9: the checks come in their order; each failing one alone gives its own refusal, and a
    /// refusal changes no state (the end is announced once, by `mark_stale` / `expire_due`).
    #[test]
    fn answer_refusals_come_in_order() {
        let now = OffsetDateTime::now_utc();
        let good = cur();
        let mut other_gen = cur();
        other_gen.generation = 4;
        let mut other_session = cur();
        other_session.session_id = "sess-2".into();
        let approver = device(&[perm::ROOM_APPROVE]);
        let writer = device(&[perm::ROOM_WRITE]);
        struct Case<'a> {
            dev: &'a DeviceRecord,
            current: Option<&'a CurrentSession>,
            at: OffsetDateTime,
            option: &'a str,
            digest: Option<&'a str>,
            screen: Option<&'a str>,
        }
        let base = Case {
            dev: &approver,
            current: Some(&good),
            at: now,
            option: "yes",
            digest: None,
            screen: Some(SCREEN),
        };
        let run = |c: Case<'_>| {
            let e = ApprovalEngine::new();
            let r = e.create_detected("int-1", detected(now), SCREEN).unwrap();
            let digest = c
                .digest
                .map_or_else(|| r.action_digest.clone(), str::to_owned);
            let a = Answer {
                request_id: "int-1",
                option_id: c.option,
                action_digest: Some(&digest),
                current: c.current,
                screen_now: c.screen,
            };
            let out = e.answer(c.dev, &a, true, c.at);
            (out, e.get("int-1").unwrap().state)
        };
        let late = now + Duration::seconds(61);
        // Everything wrong: the first check speaks.
        let all = Case {
            dev: &writer,
            current: Some(&other_gen),
            at: late,
            option: "always",
            digest: Some("sha256:00"),
            screen: Some("sha256:bb"),
        };
        assert_eq!(run(all).0, Err(ApprovalError::PermissionDenied));
        let cases: Vec<(Case<'_>, ApprovalError, ApprovalState)> = vec![
            (
                Case {
                    dev: &writer,
                    ..base
                },
                ApprovalError::PermissionDenied,
                ApprovalState::Pending,
            ),
            (
                Case {
                    current: Some(&other_gen),
                    at: late,
                    ..base
                },
                ApprovalError::Stale,
                ApprovalState::Pending,
            ),
            (
                Case {
                    current: Some(&other_session),
                    ..base
                },
                ApprovalError::Stale,
                ApprovalState::Pending,
            ),
            (
                Case {
                    current: None,
                    ..base
                },
                ApprovalError::Stale,
                ApprovalState::Pending,
            ),
            (
                Case {
                    at: late,
                    option: "always",
                    ..base
                },
                ApprovalError::Expired,
                ApprovalState::Pending,
            ),
            (
                Case {
                    option: "always",
                    digest: Some("sha256:00"),
                    ..base
                },
                ApprovalError::InvalidOption,
                ApprovalState::Pending,
            ),
            (
                Case {
                    digest: Some("sha256:00"),
                    screen: None,
                    ..base
                },
                ApprovalError::DigestMismatch,
                ApprovalState::Pending,
            ),
            (
                Case {
                    screen: Some("sha256:bb"),
                    ..base
                },
                ApprovalError::Stale,
                ApprovalState::Pending,
            ),
            (
                Case {
                    screen: None,
                    ..base
                },
                ApprovalError::Stale,
                ApprovalState::Pending,
            ),
        ];
        for (i, (c, err, state)) in cases.into_iter().enumerate() {
            assert_eq!(run(c), (Err(err), state), "case {i}");
        }
        assert_eq!(
            run(base),
            (Ok(Some(b"y\r".to_vec())), ApprovalState::Consumed)
        );
        // An unknown request.
        let e = ApprovalEngine::new();
        let a = Answer {
            request_id: "int-x",
            option_id: "yes",
            action_digest: None,
            current: Some(&good),
            screen_now: Some(SCREEN),
        };
        assert_eq!(
            e.answer(&approver, &a, true, now),
            Err(ApprovalError::NotFound)
        );
    }

    /// SEC-APPR-01 (S9): many answers at once, one consumption.
    #[test]
    fn concurrent_answers_consume_once() {
        let now = OffsetDateTime::now_utc();
        let e = Arc::new(ApprovalEngine::new());
        let r = e.create_detected("int-1", detected(now), SCREEN).unwrap();
        let hs: Vec<_> = (0..16)
            .map(|i| {
                let (e, digest) = (e.clone(), r.action_digest.clone());
                std::thread::spawn(move || {
                    let c = cur();
                    let a = Answer {
                        request_id: "int-1",
                        option_id: if i % 2 == 0 { "yes" } else { "no" },
                        action_digest: Some(&digest),
                        current: Some(&c),
                        screen_now: Some(SCREEN),
                    };
                    e.answer(&device(&[perm::ROOM_APPROVE]), &a, true, now)
                })
            })
            .collect();
        let ok = hs
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(Result::is_ok)
            .count();
        assert_eq!(ok, 1);
    }

    /// S9: only detected-level PTY prompts, unique ids; stale, abandoned, expired and pruned.
    #[test]
    fn detected_requests_go_stale_expire_and_are_forgotten() {
        let now = OffsetDateTime::now_utc();
        let e = ApprovalEngine::new();
        let mut verified = detected(now);
        verified.verification_level = VerificationLevel::Verified;
        assert_eq!(
            e.create_detected("int-1", verified, SCREEN).unwrap_err(),
            ApprovalError::InvalidDefinition
        );
        assert_eq!(
            e.create_detected("int-1", new_req(now), SCREEN)
                .unwrap_err(),
            ApprovalError::InvalidDefinition,
            "a bridge source is not a detected prompt"
        );
        assert_eq!(
            e.create_detected("bad id", detected(now), SCREEN)
                .unwrap_err(),
            ApprovalError::InvalidDefinition
        );
        e.create_detected("int-1", detected(now), SCREEN).unwrap();
        assert_eq!(
            e.create_detected("int-1", detected(now), SCREEN)
                .unwrap_err(),
            ApprovalError::InvalidDefinition,
            "an id is never reused"
        );
        e.create_detected("int-2", detected(now), SCREEN).unwrap();
        e.create_detected("int-3", detected(now), SCREEN).unwrap();
        assert_eq!(e.mark_stale("int-1"), Some(ApprovalState::Pending));
        assert_eq!(e.get("int-1").unwrap().state, ApprovalState::Stale);
        assert_eq!(e.mark_stale("missing"), None);
        // A consumed answer that is never written: stale, never answerable again.
        let d = device(&[perm::ROOM_APPROVE]);
        let c = cur();
        let a = Answer {
            request_id: "int-2",
            option_id: "yes",
            action_digest: None,
            current: Some(&c),
            screen_now: Some(SCREEN),
        };
        e.answer(&d, &a, true, now).unwrap();
        assert!(e.abandon("int-2"));
        assert_eq!(e.get("int-2").unwrap().state, ApprovalState::Stale);
        assert_eq!(e.answer(&d, &a, true, now), Err(ApprovalError::Stale));
        // Only pending ones expire.
        assert!(e.expire_due(now).is_empty());
        let later = now + Duration::seconds(60);
        assert_eq!(
            e.expire_due(later),
            [("room-1".to_string(), "int-3".to_string())]
        );
        assert!(e.expire_due(later).is_empty());
        assert_eq!(e.get("int-3").unwrap().ended_at, Some(later));
        // Final ones are forgotten once they ended long enough ago (not by their expiry).
        e.prune(now + Duration::seconds(59), Duration::seconds(60));
        assert!(e.get("int-1").is_some());
        e.prune(later + Duration::seconds(61), Duration::seconds(60));
        assert!(e.get("int-1").is_none() && e.get("int-3").is_none());
    }

    /// 2026-12-14: a request made with [`NEVER_EXPIRES`] waits for its owner however long: it
    /// never expires, is answered (once) hours later while session, generation, digest and the
    /// region shown still match, never refuses for its time, and is forgotten after it ended
    /// (counted from its end, never from the expiry: no overflow at the end of time's range).
    #[test]
    fn a_never_expiring_request_waits_for_its_owner_and_is_still_forgotten() {
        let now = OffsetDateTime::now_utc();
        let e = ApprovalEngine::new();
        let mut n = detected(now);
        n.expires_at = NEVER_EXPIRES;
        e.create_detected("int-1", n, SCREEN).unwrap();
        let mut n = detected(now);
        n.expires_at = NEVER_EXPIRES;
        e.create_detected("int-2", n, SCREEN).unwrap();
        let days_later = now + Duration::days(3);
        assert!(e.expire_due(days_later).is_empty());
        assert!(
            e.expire_due(NEVER_EXPIRES - Duration::seconds(1))
                .is_empty()
        );
        // Pending ones are never pruned, however late.
        e.prune(NEVER_EXPIRES, Duration::minutes(10));
        assert_eq!(e.get("int-1").unwrap().state, ApprovalState::Pending);
        assert_eq!(e.get("int-1").unwrap().ended_at, None);
        assert_eq!(e.pending_by_room(days_later).get("room-1"), Some(&2));
        // The owner answers three days later: every other check still applies.
        let d = device(&[perm::ROOM_APPROVE]);
        let c = cur();
        let mut other = cur();
        other.generation = 9;
        let a = Answer {
            request_id: "int-1",
            option_id: "yes",
            action_digest: None,
            current: Some(&other),
            screen_now: Some(SCREEN),
        };
        assert_eq!(
            e.answer(&d, &a, true, days_later),
            Err(ApprovalError::Stale)
        );
        let a = Answer {
            current: Some(&c),
            screen_now: Some("sha256:bb"),
            ..a
        };
        assert_eq!(
            e.answer(&d, &a, true, days_later),
            Err(ApprovalError::Stale)
        );
        let a = Answer {
            screen_now: Some(SCREEN),
            ..a
        };
        assert_eq!(
            e.answer(&d, &a, true, days_later),
            Ok(Some(b"y\r".to_vec()))
        );
        assert_eq!(
            e.answer(&d, &a, true, days_later),
            Err(ApprovalError::AlreadyConsumed)
        );
        assert_eq!(e.get("int-1").unwrap().ended_at, Some(days_later));
        // Ended: forgotten `keep` after its end.
        let keep = Duration::minutes(10);
        e.prune(days_later + keep - Duration::seconds(1), keep);
        assert!(e.get("int-1").is_some());
        e.prune(days_later + keep, keep);
        assert!(e.get("int-1").is_none());
        assert_eq!(e.get("int-2").unwrap().state, ApprovalState::Pending);
        // Its room's end ends it too, and then it goes the same way.
        assert_eq!(e.mark_room_stale("room-1"), 1);
        e.prune(NEVER_EXPIRES, keep);
        assert!(e.get("int-2").is_none());
    }

    /// S9 review [5]: `consumed` and `delivered` ones whose next state never came are forgotten
    /// too (`keep` after their last change); `pending` ones never are. A late state for a
    /// forgotten id changes nothing.
    #[test]
    fn consumed_and_delivered_requests_are_forgotten_too() {
        let now = OffsetDateTime::now_utc();
        let e = ApprovalEngine::new();
        let d = device(&[perm::ROOM_APPROVE]);
        let c = cur();
        for id in ["int-c", "int-d", "int-p"] {
            e.create_detected(id, detected(now), SCREEN).unwrap();
        }
        for id in ["int-c", "int-d"] {
            let a = Answer {
                request_id: id,
                option_id: "no",
                action_digest: None,
                current: Some(&c),
                screen_now: Some(SCREEN),
            };
            e.answer(&d, &a, true, now).unwrap();
        }
        e.mark_delivery("int-d", true);
        let changed = OffsetDateTime::now_utc();
        let keep = Duration::seconds(60);
        e.prune(now + keep - Duration::seconds(1), keep);
        assert!(e.get("int-c").is_some() && e.get("int-d").is_some());
        e.prune(changed + keep, keep);
        assert!(e.get("int-c").is_none() && e.get("int-d").is_none());
        assert_eq!(e.get("int-p").unwrap().state, ApprovalState::Pending);
        e.mark_delivery("int-c", true);
        assert!(!e.mark_outcome("int-d", true));
        assert!(e.get("int-c").is_none() && e.get("int-d").is_none());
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
