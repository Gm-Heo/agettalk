//! Answers to the prompt candidates of AI rooms (S9; design `ai-cli-rooms.md` §6.3, AI-D4;
//! PROTOCOL §11.5).
//!
//! A detected prompt (`interaction.detected`) is one request of [`ApprovalEngine`]: its id is the
//! detector's `requestId`, its options and their bytes are the server's
//! (`rooms::ai::output::answer_bytes`). **It does not expire** (2026-12-14): the owner may answer
//! hours later, after reopening the app, and until then the CLI waits on its prompt. Its
//! `expiresAt` is [`NEVER_EXPIRES`] (the phone's parser requires the field); the profile's
//! `interactionTtlSec` is kept (it is part of the profile digest) but no longer used. A request
//! still ends when the prompt leaves the screen or its session ends (`stale`), on the emergency
//! lock, and an answer still has to match the session, generation, digest and region shown now.
//! The phone answers with `approval.response{requestId, selectedOptionId, actionDigest}` or
//! `interaction.input{interactionId, optionId}`; it never sends bytes.
//!
//! # Checks, in this order
//! 1. the request exists (`approval.not_found`); 2. device permissions `room.approve` and
//!    `room.write` (`perm.denied`; an answer writes to the child, as `interaction.input` does);
//!    3. the room's ACL `exec` of the TLS principal (`perm.denied`); then, under
//!    the room's lock ([`AiRoomHandle::answer`]): 4. the emergency lock, the input lock, a revoked
//!    device; 5. the lease (another holder: `lease.not_held`; a free one is taken); 6. room in
//!    the queue; then, in the engine: 7. still `pending`; 8. the room's session and generation are
//!    the request's (`approval.stale`); 9. not expired (never, see above); 10. the option is one
//!    the server offered
//!    (`approval.invalid_option`); 11. the echoed `actionDigest` (`approval.digest_mismatch`);
//!    12. the prompt region shown now is the one it was detected in (`approval.stale`); 13. the CAS
//!    `pending → consumed` (a second answer: `approval.already_consumed`, never written twice).
//!
//! An **allow** answer (every option but `no`) of a profile with `signAllow` (the default) needs
//! a signature first (AI-D4): checks 1-12 run without consuming, then an `approval.challenge` of
//! kind `ai.approve` goes to the device (it needs an approved approval key:
//! `approval.key_not_enrolled`). `approval.sign` verifies it (its own device only, once, the
//! binding as it is now) and only then runs checks 1-13 again and consumes. A `deny` answer
//! (`no`) needs no signature. A refused signature leaves the request pending; a device whose
//! signatures for one request were invalid [`SIGN_FAILURES_MAX`] times gets no more challenges
//! for it (`rate.limited`), and the request stays open for the others. Only an invalid signature
//! counts (not an expired challenge, a missing key or a permission).
//!
//! A shell room has no detected prompts (its actor does not look for them), so nothing here.
//!
//! Only after every check are the server's bytes queued; they are written once
//! `interaction.resolved{consumed}` is recorded and only while the prompt is still the one shown
//! (else `stale`, nothing written). Nothing the CLI prints changes a request's state.

use std::collections::HashMap;
use std::sync::Arc;

use bridge_protocol::messages::ApprovalResponse;
use bridge_rooms::RoomError;
use bridge_rooms::acl::RoomPermission;
use bridge_rooms::challenge::{ChallengeBinding, ChallengeKind, sha256};
use bridge_rooms::wire::{self, ApprovalChallenge};
use bridge_security::approval::{
    Answer, ApprovalOption, ApprovalSource, ApprovalState, CurrentSession, NEVER_EXPIRES,
    NewApproval, VerificationLevel,
};
use bridge_security::registry::{DeviceRecord, perm};
use serde_json::{Value, json};
use time::OffsetDateTime;

use super::{AiLive, ai_event};
use crate::rooms::ai::{AiRoomHandle, AnswerRefused};
use crate::rooms::live::{Live, error, event};

/// Outstanding `ai.approve` challenges (each lives 30 s in the challenge book).
const SIGNS_MAX: usize = 256;
/// Invalid signatures by one device for one request after which that device gets no more
/// challenges for it (`rate.limited`): a request is not a free target for guessing. Counted per
/// device, so no device closes a request for another.
pub(crate) const SIGN_FAILURES_MAX: u32 = 5;
/// Requests in an end state are forgotten this long after they ended.
const KEEP_ENDED: time::Duration = time::Duration::minutes(10);

/// An `ai.approve` challenge: the answer it is for.
pub(super) struct SignEntry {
    request_id: String,
    option_id: String,
    device: String,
    /// When it was issued: past [`SIGN_KEEP`] it is forgotten, and a full map loses its oldest
    /// entry first (never an arbitrary one).
    issued: std::time::Instant,
}

/// How long an issued `ai.approve` challenge is remembered here: its own lifetime and some
/// grace (the book refuses it as expired after `CHALLENGE_TTL` anyway).
const SIGN_KEEP: std::time::Duration =
    std::time::Duration::from_secs(bridge_rooms::challenge::CHALLENGE_TTL.as_secs() + 30);

/// Make room for one more challenge: entries past [`SIGN_KEEP`] go first; while the map is
/// still full, the oldest goes.
fn make_room(signs: &mut HashMap<String, SignEntry>, now: std::time::Instant) {
    signs.retain(|_, e| now.saturating_duration_since(e.issued) < SIGN_KEEP);
    while signs.len() >= SIGNS_MAX {
        let Some(oldest) = signs
            .iter()
            .min_by_key(|(_, e)| e.issued)
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        signs.remove(&oldest);
    }
}

/// What `interaction.detected` adds for an answerable prompt.
pub(super) struct Detected {
    pub(super) action_digest: String,
    pub(super) expires_at: String,
    /// The options whose answer needs a signature.
    pub(super) sign_options: Vec<String>,
}

/// `no` is the only deny answer; every other option allows something.
fn is_allow(option_id: &str) -> bool {
    option_id != "no"
}

fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

impl AiLive {
    fn signs(&self) -> std::sync::MutexGuard<'_, HashMap<String, SignEntry>> {
        self.signs.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The room's profile: `(signAllow, name, id)`. (Its `interactionTtlSec` is not used: a
    /// request waits for its owner, see the module docs.)
    fn policy(&self, live: &Live, room: &str) -> Option<(bool, String, String)> {
        let h = self.rooms.get(room)?;
        let id = h.profile_id().to_owned();
        let g = live.rooms.lock()?;
        let p = g.exec.registry().get(&id)?;
        let s = p.spec();
        Some((s.approval.sign_allow, s.name.clone(), id))
    }

    /// The engine's request of a detected prompt (from the sequencer). `None`: nothing the
    /// server can answer, or no session: typed text only.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn detected(
        &self,
        live: &Live,
        room: &str,
        generation: u32,
        session: Option<&str>,
        request_id: &str,
        title: &str,
        excerpt: &str,
        options: &[(String, String)],
        answers: Vec<Vec<u8>>,
        screen_digest: &str,
    ) -> Option<Detected> {
        let session = session?;
        if options.is_empty() || options.len() != answers.len() {
            return None;
        }
        // S9 review: never answerable in a shell room (its actor does not detect there; this is
        // the second line).
        if self.rooms.get(room).is_none_or(|h| h.shell()) {
            return None;
        }
        let (sign_allow, _, _) = self.policy(live, room)?;
        let n = NewApproval {
            room_id: room.to_owned(),
            session_id: session.to_owned(),
            generation: u64::from(generation),
            source: ApprovalSource::PtyDetected,
            verification_level: VerificationLevel::Detected,
            title: title.to_owned(),
            raw_excerpt: excerpt.to_owned(),
            options: options
                .iter()
                .map(|(id, label)| ApprovalOption {
                    id: id.clone(),
                    label: label.clone(),
                })
                .collect(),
            inputs: options
                .iter()
                .map(|(id, _)| id.clone())
                .zip(answers)
                .collect(),
            // Waits for the owner however long (module docs).
            expires_at: NEVER_EXPIRES,
        };
        match self.approvals.create_detected(request_id, n, screen_digest) {
            Ok(r) => Some(Detected {
                action_digest: r.action_digest,
                expires_at: rfc3339(r.expires_at),
                sign_options: if sign_allow {
                    options
                        .iter()
                        .filter(|(id, _)| is_allow(id))
                        .map(|(id, _)| id.clone())
                        .collect()
                } else {
                    Vec::new()
                },
            }),
            Err(e) => {
                tracing::warn!(room = %room, error = %e, "a prompt candidate could not become an approval request; typed text only");
                None
            }
        }
    }

    /// Whether `request_id` is a prompt of an AI room (else `approval.response` is the
    /// bridge's own).
    pub(crate) fn knows_request(&self, request_id: &str) -> bool {
        self.approvals.get(request_id).is_some()
    }

    /// **Tests only**: the state of a request.
    #[cfg(test)]
    pub(crate) fn approvals_state(&self, request_id: &str) -> Option<&'static str> {
        self.approvals.get(request_id).map(|r| r.state.as_str())
    }

    /// Whether `challenge_id` is an `ai.approve` challenge.
    pub(crate) fn owns_challenge(&self, challenge_id: &str) -> bool {
        self.signs().contains_key(challenge_id)
    }

    /// The ticker: expiry, and what is no longer needed is forgotten.
    pub(super) fn tick_answers(&self, live: &Live) {
        self.expire_answers();
        self.approvals.prune(OffsetDateTime::now_utc(), KEEP_ENDED);
        if let Some(g) = live.rooms.lock() {
            self.signs().retain(|id, _| g.challenges.is_known(id));
        }
        let approvals = &self.approvals;
        self.sign_failures().retain(|(id, _), _| {
            approvals
                .get(id)
                .is_some_and(|r| r.state == ApprovalState::Pending)
        });
    }

    fn sign_failures(&self) -> std::sync::MutexGuard<'_, HashMap<(String, String), u32>> {
        self.sign_failures.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// `device` had [`SIGN_FAILURES_MAX`] invalid signatures for `request_id`.
    fn sign_barred(&self, request_id: &str, device: &str) -> bool {
        self.sign_failures()
            .get(&(request_id.to_owned(), device.to_owned()))
            .is_some_and(|n| *n >= SIGN_FAILURES_MAX)
    }

    /// An invalid signature (`approval.signature_invalid`; nothing else counts): the request
    /// stays pending. At [`SIGN_FAILURES_MAX`] for one device, that device's other challenges
    /// for it are dropped and it gets no new ones; the request stays open for the others.
    fn sign_failed(&self, room: &str, request_id: &str, device: &str) {
        let n = {
            let mut f = self.sign_failures();
            let n = f
                .entry((request_id.to_owned(), device.to_owned()))
                .or_insert(0);
            *n = n.saturating_add(1);
            *n
        };
        if n < SIGN_FAILURES_MAX {
            return;
        }
        self.signs()
            .retain(|_, e| !(e.request_id == request_id && e.device == device));
        tracing::warn!(room = %room, "too many invalid signatures from one device for one prompt; it gets no more challenges for it");
    }

    /// `approval.response` for a prompt of an AI room.
    pub(crate) fn approval_response(
        &self,
        live: &Arc<Live>,
        rec: &DeviceRecord,
        raw: &[u8],
        p: ApprovalResponse,
        crid: &str,
    ) -> bridge_protocol::ServerEvent {
        let c = Some(crid);
        if !live
            .limiter()
            .may_send_frame(&rec.device_id, std::time::Instant::now())
        {
            return error(RoomError::RateLimited.code(), c);
        }
        if wire::check_unique_keys(raw).is_err()
            || p.device_id.as_deref().is_some_and(|d| d != rec.device_id)
        {
            return error(RoomError::Invalid.code(), c);
        }
        self.answer(
            live,
            rec,
            &p.request_id,
            &p.selected_option_id,
            Some(&p.action_digest),
            crid,
        )
    }

    /// `interaction.input{optionId}` (the room ACL `exec` was checked by the caller; the rest
    /// is checked here as for `approval.response`, without an echoed digest).
    pub(super) fn interaction_option(
        &self,
        live: &Arc<Live>,
        rec: &DeviceRecord,
        h: &AiRoomHandle,
        request_id: &str,
        option_id: &str,
        crid: &str,
    ) -> bridge_protocol::ServerEvent {
        match self.approvals.get(request_id) {
            // An answer to another room's prompt through this room: not found here.
            Some(r) if r.room_id == h.room_id() => {
                self.answer(live, rec, request_id, option_id, None, crid)
            }
            _ => error(RoomError::ApprovalNotFound.code(), Some(crid)),
        }
    }

    /// Checks 1-3, then the signature (allow) or the consumption (deny, `signAllow: false`).
    fn answer(
        &self,
        live: &Arc<Live>,
        rec: &DeviceRecord,
        request_id: &str,
        option_id: &str,
        digest: Option<&str>,
        crid: &str,
    ) -> bridge_protocol::ServerEvent {
        let c = Some(crid);
        let device = rec.device_id.as_str();
        let Some(req) = self.approvals.get(request_id) else {
            return error(RoomError::ApprovalNotFound.code(), c);
        };
        // Both rights, for allow and deny alike: an answer writes to the child.
        if !rec.has(perm::ROOM_APPROVE) || !rec.has(perm::ROOM_WRITE) {
            live.denied(device, "approval.response", RoomError::PermDenied.code());
            return error(RoomError::PermDenied.code(), c);
        }
        let Some(h) = self.rooms.get(&req.room_id) else {
            return error(RoomError::PermDenied.code(), c);
        };
        if !self.allowed(live, &h, device, RoomPermission::Exec) {
            live.denied(device, "approval.response", RoomError::PermDenied.code());
            return error(RoomError::PermDenied.code(), c);
        }
        // A missing profile cannot start or run anything: the strict way.
        let sign = self
            .policy(live, &req.room_id)
            .is_none_or(|(sign_allow, ..)| sign_allow);
        if sign && is_allow(option_id) {
            if self.sign_barred(request_id, device) {
                live.denied(device, "approval.response", RoomError::RateLimited.code());
                return error(RoomError::RateLimited.code(), c);
            }
            return match self.consume(rec, &h, request_id, option_id, digest, false) {
                Ok(()) => self.challenge(live, rec, &h, request_id, option_id, crid),
                Err(e) => self.refused(live, device, "approval.response", e, crid),
            };
        }
        match self.consume(rec, &h, request_id, option_id, digest, true) {
            Ok(()) => resolved(h.room_id(), request_id, option_id, crid),
            Err(e) => self.refused(live, device, "approval.response", e, crid),
        }
    }

    /// Checks 4-13 under the room's lock; with `consume`, the CAS and the bytes queued.
    fn consume(
        &self,
        rec: &DeviceRecord,
        h: &AiRoomHandle,
        request_id: &str,
        option_id: &str,
        digest: Option<&str>,
        consume: bool,
    ) -> Result<(), Refusal> {
        let now = OffsetDateTime::now_utc();
        let room = h.room_id().to_owned();
        let engine = &self.approvals;
        let r = h.answer(
            &rec.device_id,
            request_id,
            option_id,
            |generation, session, screen| {
                let current = session.map(|s| CurrentSession {
                    room_id: room.clone(),
                    session_id: s.to_owned(),
                    generation: u64::from(generation),
                });
                let a = Answer {
                    request_id,
                    option_id,
                    action_digest: digest,
                    current: current.as_ref(),
                    screen_now: screen,
                };
                engine.answer(rec, &a, consume, now)
            },
        );
        match r {
            Ok(_) => Ok(()),
            Err(AnswerRefused::Room(e)) => Err(Refusal::Room(e)),
            Err(AnswerRefused::Check(e)) => Err(Refusal::Code(e.code().as_str())),
            Err(AnswerRefused::Unqueued(e)) => {
                // Consumed but never queued: it ends, never written (cannot happen).
                tracing::error!(room = %h.room_id(), "a consumed answer could not be queued; it is not written");
                engine.abandon(request_id);
                Err(Refusal::Room(e))
            }
        }
    }

    /// A refusal of checks 4-14; `op` is the audit label (`approval.response`, `approval.sign`).
    fn refused(
        &self,
        live: &Arc<Live>,
        device: &str,
        op: &'static str,
        r: Refusal,
        crid: &str,
    ) -> bridge_protocol::ServerEvent {
        match r {
            Refusal::Room(e) => Self::ai_error(live, &e, crid),
            Refusal::Code(code) => {
                live.denied(device, op, code);
                error(code, Some(crid))
            }
        }
    }

    /// The binding of an `ai.approve` for `request_id` as the room is now.
    fn binding(
        &self,
        live: &Live,
        h: &AiRoomHandle,
        device: &str,
        request_id: &str,
    ) -> Result<(ChallengeBinding, String), RoomError> {
        let req = self
            .approvals
            .get(request_id)
            .ok_or(RoomError::ApprovalNotFound)?;
        let session = h.session_id().ok_or(RoomError::ApprovalStale)?;
        let generation = u64::from(h.generation());
        let g = live.rooms.lock().ok_or(RoomError::Internal)?;
        let entry = g.ai_rooms.get(h.room_id()).ok_or(RoomError::PermDenied)?;
        // A lane without its group has no ACL: no binding (fail closed).
        g.ai_acl(h.room_id()).ok_or(RoomError::PermDenied)?;
        let profile = g
            .exec
            .registry()
            .get(h.profile_id())
            .ok_or(RoomError::ApprovalStale)?;
        let digest = g
            .exec
            .registry()
            .current_digest(h.profile_id())
            .ok_or(RoomError::ApprovalStale)?;
        let b = ChallengeBinding {
            bridge_id: g.bridge_id.clone(),
            device_id: device.to_owned(),
            request_id: request_id.to_owned(),
            kind: ChallengeKind::AiApprove,
            room_id: h.room_id().to_owned(),
            session_id: session,
            generation,
            target: profile.spec().name.clone(),
            profile_id: h.profile_id().to_owned(),
            profile_digest: digest,
            cwd: entry.record.cwd_canonical.clone().unwrap_or_default(),
            key_id: None,
            key_fingerprint: None,
            host_key: None,
            text_digest: sha256(req.raw_excerpt.as_bytes()),
        };
        Ok((b, req.raw_excerpt))
    }

    /// An `ai.approve` challenge for an allow answer that passed checks 1-12.
    fn challenge(
        &self,
        live: &Live,
        rec: &DeviceRecord,
        h: &AiRoomHandle,
        request_id: &str,
        option_id: &str,
        crid: &str,
    ) -> bridge_protocol::ServerEvent {
        let c = Some(crid);
        let device = rec.device_id.as_str();
        let (b, text) = match self.binding(live, h, device, request_id) {
            Ok(x) => x,
            Err(e) => return error(e.code(), c),
        };
        let active = live.backend.device_active(device);
        let issued = {
            let Some(mut g) = live.rooms.lock() else {
                return error(RoomError::Internal.code(), c);
            };
            if !active || g.approval_key(device).is_none() {
                return error(RoomError::ApprovalKeyNotEnrolled.code(), c);
            }
            let st = &mut *g;
            match st.challenges.issue(b.clone(), &text, st.exec.registry()) {
                Ok(i) => i,
                Err(e) => return error(e.code(), c),
            }
        };
        {
            let mut signs = self.signs();
            let now = std::time::Instant::now();
            make_room(&mut signs, now);
            signs.insert(
                issued.challenge_id.clone(),
                SignEntry {
                    request_id: request_id.to_owned(),
                    option_id: option_id.to_owned(),
                    device: device.to_owned(),
                    issued: now,
                },
            );
        }
        event(
            &ApprovalChallenge::new(&b, &issued, &text),
            Some(h.room_id()),
            c,
        )
        .unwrap_or_else(|| error(RoomError::Internal.code(), c))
    }

    /// `approval.sign` of an `ai.approve` challenge: its own device only, verified against the
    /// binding as the room is now, once; then the answer is checked again and consumed.
    pub(crate) fn approval_sign(
        &self,
        live: &Arc<Live>,
        rec: &DeviceRecord,
        a: wire::ApprovalSign,
        crid: &str,
    ) -> bridge_protocol::ServerEvent {
        let c = Some(crid);
        let device = rec.device_id.as_str();
        // Another device's challenge: as unknown, and it stays (the book does the same).
        let entry = {
            let mut signs = self.signs();
            match signs.get(&a.challenge_id) {
                Some(e) if e.device == device => signs.remove(&a.challenge_id),
                _ => None,
            }
        };
        let Some(entry) = entry else {
            live.denied(device, "approval.sign", RoomError::ApprovalNotFound.code());
            return error(RoomError::ApprovalNotFound.code(), c);
        };
        let refuse = |code: &'static str| {
            live.denied(device, "approval.sign", code);
            error(code, c)
        };
        if !rec.has(perm::ROOM_APPROVE) || !rec.has(perm::ROOM_WRITE) {
            return refuse(RoomError::PermDenied.code());
        }
        let Some(req) = self.approvals.get(&entry.request_id) else {
            return refuse(RoomError::ApprovalNotFound.code());
        };
        let Some(h) = self.rooms.get(&req.room_id) else {
            return refuse(RoomError::PermDenied.code());
        };
        let (current, _) = match self.binding(live, &h, device, &entry.request_id) {
            Ok(x) => x,
            Err(e) => return refuse(e.code()),
        };
        // Revocation is checked here too (read before the rooms mutex).
        let active = live.backend.device_active(device);
        // For the log line of a signature that does not verify (a public fingerprint only).
        let approved_fp: Option<String>;
        let verified = {
            let Some(mut g) = live.rooms.lock() else {
                return refuse(RoomError::Internal.code());
            };
            let st = &mut *g;
            let key = if active {
                st.approval_key(device)
            } else {
                None
            };
            approved_fp = key.as_ref().map(|k| k.key.fingerprint());
            // A lane's ACL is its group's, read now (SEC-TALK-04).
            let Some(group_acl) = st.ai_acl(h.room_id()) else {
                return refuse(RoomError::PermDenied.code());
            };
            // The binding names the lane; the group's grants are checked under the lane's id
            // (the challenge book requires the ACL's room id to be the binding's).
            let acl = if group_acl.room_id() == h.room_id() {
                group_acl.clone()
            } else {
                match group_acl.for_room(h.room_id()) {
                    Ok(a) => a,
                    Err(e) => return refuse(e.code()),
                }
            };
            st.challenges.verify_and_consume(
                &a.challenge_id,
                device,
                &a.signature_der,
                key.as_ref(),
                &current,
                &acl,
                st.exec.registry(),
            )
        };
        if let Err(e) = verified {
            // Only a signature that does not verify counts (not an expired challenge, a key
            // that is not enrolled, a permission, a stale binding).
            if e == RoomError::ApprovalSignatureInvalid {
                // The signed fields are the challenge's own, so this is almost always a phone
                // whose key is not the one approved on the PC (a newer enrollment that was not
                // approved): the phone's `approvalKey.check` tells it so.
                tracing::warn!(
                    device = %device,
                    room = %req.room_id,
                    approved_key = approved_fp.as_deref().unwrap_or("-"),
                    "approval signature did not verify against this device's approved key"
                );
                self.sign_failed(&req.room_id, &entry.request_id, device);
            }
            return refuse(e.code());
        }
        match self.consume(rec, &h, &entry.request_id, &entry.option_id, None, true) {
            Ok(()) => resolved(h.room_id(), &entry.request_id, &entry.option_id, crid),
            Err(e) => self.refused(live, device, "approval.sign", e, crid),
        }
    }
}

enum Refusal {
    Room(crate::rooms::ai::AiError),
    Code(&'static str),
}

/// The answer to the device: consumed and queued (its states follow as
/// `interaction.resolved`).
fn resolved(
    room: &str,
    request_id: &str,
    option_id: &str,
    crid: &str,
) -> bridge_protocol::ServerEvent {
    let p: Value = json!({
        "v": wire::EVENT_VERSION,
        "roomId": room,
        "requestId": request_id,
        "optionId": option_id,
        "state": "consumed",
    });
    ai_event("approval.resolved", room, Some(crid), p)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(issued: std::time::Instant) -> SignEntry {
        SignEntry {
            request_id: "r".into(),
            option_id: "yes".into(),
            device: "d".into(),
            issued,
        }
    }

    /// A full map loses its oldest challenge (never an arbitrary one); entries past their
    /// time go first.
    #[test]
    fn a_full_challenge_map_drops_the_oldest() {
        let t = std::time::Instant::now();
        let mut signs = HashMap::new();
        for i in 0..SIGNS_MAX {
            signs.insert(
                format!("c{i:04}"),
                entry(t + std::time::Duration::from_millis(i as u64)),
            );
        }
        let now = t + std::time::Duration::from_secs(1);
        make_room(&mut signs, now);
        assert_eq!(signs.len(), SIGNS_MAX - 1);
        assert!(!signs.contains_key("c0000"), "the oldest went");
        assert!(signs.contains_key("c0001"));
        assert!(signs.contains_key(&format!("c{:04}", SIGNS_MAX - 1)));
        // Past their time: all of them go, nothing else is needed.
        make_room(
            &mut signs,
            t + SIGN_KEEP + std::time::Duration::from_secs(1),
        );
        assert!(signs.is_empty());
    }
}
