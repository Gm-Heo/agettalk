//! Pairing: one-time tokens, nonce commitment, short code (SAS), PC approval (PROTOCOL.md §2).
//!
//! State machine of the single pairing session (one per pairing-listener run):
//! ```text
//! Open --CSR + commitment + token--> AwaitingReveal --matching reveal--> Pending
//! Pending --begin_approval--> Approving (signing, then checked again) --complete_approval--> Approved
//! Approving --signing failed--> Pending
//! Approving --abort_approval--> Pending (retry) | Rejected
//! AwaitingReveal | Pending --PC reject--> Rejected
//! Approved --first response with the certificate built--> Approved, result returned
//! Approved, result returned --(repeat window over | repeats used up | next start())--> closed
//! Rejected --response built--> closed
//! any state --(expiry | close())--> closed
//! any state except Approved --(5 replays of the token | conflicting reveal)--> closed
//! ```
//! Wrong tokens are refused in every state and never close anything (see below).
//! "Closed" is a flag next to the state and is never cleared. A closed session shows nothing to
//! the PC owner, cannot be approved, and cannot complete an approval already in progress. All
//! transitions happen under one mutex.
//!
//! **Undelivered certificates.** If a session closes as Approved before any response contained
//! the certificate, the same step drops the certificate and lists the device. The daemon takes
//! each device off that list exactly once ([`PairingManager::take_undelivered`]) and revokes it.
//! So either a response contained the certificate or the device is withdrawn, never both. A
//! response being built is the last thing the bridge knows; it cannot know whether the phone
//! received it. A registration whose response was lost stays active.
//!
//! **Repeats.** After the first response with the certificate, the same token and pairing id can
//! fetch it again: at most `RESULT_MAX_REPEATS` times, within `RESULT_REPEAT_WINDOW`, and never
//! past the session's own limit. Phones already poll again after a network error, so this recovers
//! a lost reply. It exposes nothing new, since the certificate is useless without the phone's
//! private key. Everything else treats such a session as closed. An emergency lock or a
//! revocation of the device ends it.
//!
//! **Wrong tokens (SEC-DOS-04).** A wrong, missing or malformed token is always refused and
//! never counts towards the lockout. Anyone who can reach the pairing listener can send one, so
//! counting them let outsiders end the owner's pairing with five requests; and nobody can guess
//! the 256-bit token, so the lockout protected nothing against them. The daemon limits wrong
//! tokens per source before they get here (`bridge-daemon` `netpolicy::PairingFailures`).
//!
//! **The lockout** counts misuse of the right token only: a replay of a used token. Only someone
//! who has the token (the phone, or whoever saw the QR code) can do that. The fifth ends the
//! session, but only until the approval is complete. From then on the device is fixed, and a
//! lockout would only get the approved device withdrawn.
//!
//! **Time.** A session ends at its wall-clock expiry or its monotonic deadline, whichever comes
//! first, so moving the PC clock back cannot extend it.
//!
//! **Locking.** The delivery check runs under this module's mutex and takes the daemon's registry
//! and connection locks. Never call into this module while holding either of those.
//!
//! Order (ADR-0006): the device commits to its nonce, then `serverNonce` is generated, then the
//! device reveals its nonce. The code is computed only after that reveal has been checked, and
//! only then can the request be approved.
//!
//! A repeated reveal of the same value gets the same answer and changes nothing. A conflicting
//! one closes the session, even while an approval is being written: `complete_approval` then
//! fails and the caller withdraws the registration. While the certificate is only being signed,
//! nothing is registered yet, and `begin_approval` fails. Once the approval is complete, a conflicting
//! reveal is refused but changes nothing. Closing the session at that point would
//! get the approved device withdrawn.
//!
//! Approval is split in two because the registration must be durable before the certificate can
//! be delivered, and the disk write must not run under this module's mutex. The certificate only
//! becomes visible to `status` in `complete_approval`; until then the phone sees
//! `pending_approval`.
//!
//! **What the owner was shown.** The PC approves through [`PairingManager::reserve_approval`],
//! which compares every field the owner was shown with the live session and request, and moves
//! the request to `Approving`, in one step under the mutex. A mismatch changes nothing. From then
//! on, nothing else can approve, reject or change that request. The [`Reserved`] it returns is
//! the only way on to signing. Dropped before it was signed, it puts the request back to
//! `Pending` if the session is still open (nothing was issued). A session that ends meanwhile
//! stays ended, and signing then fails. [`PairingManager::reject_shown`] compares the session and
//! pairing id under the same mutex.
//!
//! **The code (SAS)** is kept, wiped on drop, only while the request is `Pending` or
//! `Approving` in an open session. Every other transition, and every end of the session (close,
//! cancel, expiry once noticed, lockout, replacement), drops it.
//!
//! The token is compared in constant time, consumed under the same lock that checks it (no
//! check-then-use race), and never logged: only an 8-hex-char hash hint is ever exposed. Nonces
//! are never logged either.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use bridge_protocol::pairing::{
    CsrRequest, CsrResponse, RevealRequest, RevealResponse, RevealStatus, StatusResponse,
};
use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::device_cert::{CsrError, verify_csr};
use crate::identity::{BridgeIdentity, IdentityError};
use crate::registry::{DeviceRecord, perm};
use crate::rng::{
    RngError, b64std, b64std_decode, b64url, b64url_decode, b64url_decode_32, random_bytes, sha256,
};
use crate::sas::{compute_commitment, compute_sas};

impl PairingError {
    /// The right token was presented again for a request that already used it (a replay, e.g.
    /// the phone resending a CSR whose reply it lost). The session's own lockout counts it
    /// (`count_failure`); a daemon's per-source share of *wrong* tokens must not, or the owner's
    /// phone would lose its status polls to its own retries. Every other `401` answer, a wrong
    /// token above all, still counts there.
    pub fn is_token_replay(&self) -> bool {
        matches!(self, PairingError::AlreadyUsed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PairingError {
    #[error("the pairing session is closed")]
    Closed,
    #[error("another pairing session is still active; finish or cancel it first")]
    Active,
    #[error("the device was revoked, or the emergency lock was set, before approval completed")]
    NotDeliverable,
    #[error("pairing session expired")]
    Expired,
    #[error("pairing token invalid")]
    Unauthorized,
    #[error("pairing token already used")]
    AlreadyUsed,
    #[error("too many failures; pairing session terminated")]
    LockedOut,
    #[error("request invalid")]
    Invalid,
    #[error("CSR rejected: {0}")]
    Csr(#[from] CsrError),
    #[error("the revealed value does not match the commitment")]
    CommitmentMismatch,
    #[error("unknown pairing id")]
    NotFound,
    #[error("pairing not awaiting approval")]
    NotPending,
    #[error("the phone has not proven its commitment yet; there is no code to check")]
    NotRevealed,
    #[error("internal error")]
    Internal,
}

impl From<RngError> for PairingError {
    fn from(_: RngError) -> Self {
        PairingError::Internal
    }
}
impl From<IdentityError> for PairingError {
    fn from(_: IdentityError) -> Self {
        PairingError::Internal
    }
}

/// What the PC shows in the QR code. `token` is secret.
pub struct PairingTicket {
    /// Names this session on the PC side. Not secret; the phone never sees it.
    pub session_id: uuid::Uuid,
    pub token: Zeroizing<String>,
    pub expires_at: OffsetDateTime,
    /// Safe-to-log hint: first 8 hex chars of SHA-256(token).
    pub token_hint: String,
}

impl std::fmt::Debug for PairingTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingTicket")
            .field("session_id", &self.session_id)
            .field("token", &"<redacted>")
            .field("token_hint", &self.token_hint)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// The request as shown to the PC owner, who can reject it at any time.
#[derive(Clone, PartialEq, Eq)]
pub struct PendingView {
    pub pairing_id: String,
    pub device_name: String,
    pub platform: String,
    /// `None` until the reveal has been checked. The request cannot be approved before that.
    /// Wiped when dropped.
    pub sas: Option<Zeroizing<String>>,
    pub device_spki_fingerprint: String,
}

/// Shows whether there is a code, but never the code.
impl std::fmt::Debug for PendingView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingView")
            .field("pairing_id", &self.pairing_id)
            .field("device_name", &self.device_name)
            .field("platform", &self.platform)
            .field("sas", &self.sas.as_ref().map(|_| "<redacted>"))
            .field("device_spki_fingerprint", &self.device_spki_fingerprint)
            .finish()
    }
}

/// Exactly what the PC owner was shown when they approved ([`PairingManager::reserve_approval`]).
/// Every field is compared; the code in constant time.
#[derive(Clone, Copy)]
pub struct ShownApproval<'a> {
    pub session_id: uuid::Uuid,
    pub pairing_id: &'a str,
    pub sas: &'a str,
    pub device_spki_fingerprint: &'a str,
    pub device_name: &'a str,
    pub platform: &'a str,
}

impl std::fmt::Debug for ShownApproval<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShownApproval")
            .field("session_id", &self.session_id)
            .field("pairing_id", &self.pairing_id)
            .field("sas", &"<redacted>")
            .field("device_spki_fingerprint", &self.device_spki_fingerprint)
            .field("device_name", &self.device_name)
            .field("platform", &self.platform)
            .finish()
    }
}

/// [`PairingManager::reserve_approval`] or [`PairingManager::reject_shown`] refused. Nothing
/// was changed, except that a session whose time had run out is now closed, as every read does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotShown {
    /// No session with that id is open now.
    #[error("that pairing session is not the current one, or it has ended")]
    StaleSession,
    /// The session is open, but its request is not the one shown, or it cannot be approved or
    /// rejected now.
    #[error("the pairing has changed or is not waiting any more")]
    Changed,
}

/// The phase of the current session, for the PC owner ([`PairingManager::admin_view`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionPhase {
    /// Waiting for a phone to use the token.
    Open,
    /// The token was used; no code until the phone's reveal has been checked.
    AwaitingReveal,
    /// Has a code; can be approved or rejected.
    Pending,
    /// Approved by the owner; being signed and stored. Nothing is deliverable yet.
    Approving,
    /// Approved and deliverable; no response with the certificate built yet.
    ApprovedNotCollected,
    /// A response with the certificate was built; only repeats are possible.
    ResultReturned,
    /// Rejected; the phone has not read that yet.
    Rejected,
    /// Closed: cancelled, expired, locked out, replaced or finished.
    Ended,
}

/// The current session as the PC owner can be shown it, read in one step. `Debug` never shows
/// the code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminPairing {
    pub session_id: uuid::Uuid,
    pub phase: SessionPhase,
    /// Until the session ends, by whichever clock is earlier. 0 once it has ended.
    pub remaining_ms: u64,
    /// Only in `AwaitingReveal` and `Pending`.
    pub request: Option<AdminRequest>,
}

/// See [`AdminPairing`].
#[derive(Clone, PartialEq, Eq)]
pub struct AdminRequest {
    pub pairing_id: String,
    pub device_name: String,
    pub platform: String,
    pub device_spki_fingerprint: String,
    /// Only in `Pending`. Wiped on drop.
    pub sas: Option<Zeroizing<String>>,
}

/// Shows whether there is a code, but never the code.
impl std::fmt::Debug for AdminRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminRequest")
            .field("pairing_id", &self.pairing_id)
            .field("device_name", &self.device_name)
            .field("platform", &self.platform)
            .field("device_spki_fingerprint", &self.device_spki_fingerprint)
            .field("sas", &self.sas.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// What the device sent with its CSR. Set once per session; setting it consumes the token and
/// fixes the commitment.
struct DeviceRequest {
    pairing_id: String,
    device_name: String,
    platform: String,
    /// From the verified CSR.
    device_spki_der: Vec<u8>,
    commitment: [u8; 32],
}

enum State {
    Open,
    /// No code exists yet, and approval is refused.
    AwaitingReveal {
        server_nonce: [u8; 32],
    },
    /// The code is in [`Session::sas`].
    Pending,
    /// The PC approved: reserved, then signed, then the registration is being made durable.
    /// Nothing is deliverable yet. The code is still in [`Session::sas`].
    Approving {
        /// Names this approval and no other, in any session.
        approval: u64,
    },
    Approved {
        device_id: String,
        cert_der: Vec<u8>,
        permissions: Vec<String>,
        /// Set once a response with the certificate was built.
        returned: Option<Returned>,
    },
    /// Closed after the approval. The certificate is gone.
    Ended,
    Rejected {
        /// Whether a reveal had been accepted before.
        revealed: bool,
    },
}

/// Limits for repeating the response with the certificate.
struct Returned {
    until: Instant,
    repeats_left: u32,
}

/// Both clocks. A limit has passed as soon as either one says so.
#[derive(Clone, Copy)]
struct Clock {
    wall: OffsetDateTime,
    mono: Instant,
}

struct Session {
    id: uuid::Uuid,
    token: Zeroizing<[u8; 32]>,
    expires_at: OffsetDateTime,
    deadline: Instant,
    /// Misuses of the right token (replays). The session ends at `PAIRING_MAX_FAILURES` of
    /// them. Wrong tokens are not counted here (SEC-DOS-04).
    failures: u32,
    closed: bool,
    request: Option<DeviceRequest>,
    state: State,
    /// The code. `Some` only while `state` is `Pending` or `Approving` and the session is open;
    /// wiped when dropped. Only [`Self::set_state`] and [`Self::end`] may let go of it.
    sas: Option<Zeroizing<String>>,
    /// Approved devices whose certificate was never in a response, until the daemon takes them.
    /// Handed on to the next session, so replacing this one loses nothing.
    undelivered: Vec<String>,
}

impl Session {
    /// Every state change after the reveal goes through here, so that the code does not
    /// outlive the states that need it.
    fn set_state(&mut self, state: State) {
        if !matches!(state, State::Pending | State::Approving { .. }) {
            self.sas = None;
        }
        self.state = state;
    }

    /// The only way to close a session: also settles what happens to an approved device, and
    /// wipes the code. The state itself is kept, so a late step can still tell which approval
    /// it was.
    fn end(&mut self) {
        self.closed = true;
        self.sas = None;
        if !matches!(self.state, State::Approved { .. }) {
            return;
        }
        if let State::Approved {
            device_id,
            returned: None,
            ..
        } = std::mem::replace(&mut self.state, State::Ended)
        {
            self.undelivered.push(device_id);
        }
    }

    fn result_returned(&self) -> bool {
        matches!(
            self.state,
            State::Approved {
                returned: Some(_),
                ..
            }
        )
    }

    /// Like [`Self::check_alive`], but a session that only repeats its result counts as closed.
    fn check_open(&mut self, clock: Clock) -> Result<(), PairingError> {
        self.check_alive(clock)?;
        if self.result_returned() {
            return Err(PairingError::Closed);
        }
        Ok(())
    }

    /// Fails if the session is closed, and closes it if it has run out of time.
    fn check_alive(&mut self, clock: Clock) -> Result<(), PairingError> {
        if self.closed {
            return Err(if self.failures >= crate::policy::PAIRING_MAX_FAILURES {
                PairingError::LockedOut
            } else {
                PairingError::Closed
            });
        }
        if clock.wall >= self.expires_at || clock.mono >= self.deadline {
            self.end();
            return Err(PairingError::Expired);
        }
        if let State::Approved {
            returned: Some(r), ..
        } = &self.state
            && clock.mono >= r.until
        {
            self.end();
            return Err(PairingError::Closed);
        }
        Ok(())
    }

    fn is_approving(&self, id: u64) -> bool {
        matches!(&self.state, State::Approving { approval, .. } if *approval == id)
    }

    fn request(&self, pairing_id: &str) -> Option<&DeviceRequest> {
        self.request.as_ref().filter(|r| r.pairing_id == pairing_id)
    }
}

/// Runs right before the server nonce is generated, to check the order or fail the RNG.
#[cfg(test)]
type NonceHook = Box<dyn Fn(&Session) -> Result<(), RngError> + Send + Sync>;

/// Runs while a certificate is being signed, to look at the manager, wait, or fail the signing.
#[cfg(any(test, feature = "test-hooks"))]
pub type SignHook = Arc<dyn Fn(&PairingManager) -> Result<(), PairingError> + Send + Sync>;

/// Whether this device's certificate may be handed out right now.
pub type DeliveryCheck = Box<dyn Fn(&str) -> bool + Send + Sync>;

pub struct PairingManager {
    identity: Arc<BridgeIdentity>,
    session: Mutex<Option<Session>>,
    service_endpoint: String,
    delivery_check: DeliveryCheck,
    /// The last id used for [`State::Approving`].
    approvals: AtomicU64,
    #[cfg(test)]
    nonce_hook: Option<NonceHook>,
    #[cfg(any(test, feature = "test-hooks"))]
    sign_hook: Mutex<Option<SignHook>>,
    /// Runs at the start of `reserve_approval`, before the mutex is taken.
    #[cfg(test)]
    reserve_hook: Mutex<Option<SignHook>>,
    /// Moves only the monotonic clock forward.
    #[cfg(test)]
    mono_skip: Mutex<std::time::Duration>,
}

/// An issued but undelivered certificate and the record that must be made durable first.
/// Dropping it without `complete_approval`/`abort_approval` leaves the session un-approvable
/// until it expires, which is the safe direction.
#[must_use = "persist the record, then call complete_approval or abort_approval"]
pub struct PreparedApproval {
    approval: u64,
    record: DeviceRecord,
    cert_der: Vec<u8>,
}

impl PreparedApproval {
    pub fn record(&self) -> &DeviceRecord {
        &self.record
    }
}

/// A request that [`PairingManager::reserve_approval`] moved to `Approving`. Nothing is issued
/// yet. [`Self::sign`] issues the certificate. Dropped without that (an approval task that never
/// ran, a refusal after the reservation, a panic), it puts the request back to `Pending`, but
/// only if the session is still open and still in this approval. It never reopens a session.
#[must_use = "sign it, or drop it to put the request back to pending"]
pub struct Reserved {
    manager: Arc<PairingManager>,
    approval: u64,
    session_id: uuid::Uuid,
    pairing_id: String,
    name: String,
    platform: String,
    spki: Vec<u8>,
    /// When the reservation was made, to count the time that passes until signing ends.
    started: OffsetDateTime,
    /// Cleared once signing has returned: from then on the session decides by itself.
    armed: bool,
}

impl std::fmt::Debug for Reserved {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reserved")
            .field("session_id", &self.session_id)
            .field("pairing_id", &self.pairing_id)
            .finish_non_exhaustive()
    }
}

impl Reserved {
    pub fn session_id(&self) -> uuid::Uuid {
        self.session_id
    }

    pub fn pairing_id(&self) -> &str {
        &self.pairing_id
    }

    /// Step 1 of the approval for this reservation: [`PairingManager::begin_approval`] without
    /// its first step. Fails without signing if the session has ended or the reservation is no
    /// longer this approval.
    pub fn sign(mut self, now: OffsetDateTime) -> Result<PreparedApproval, PairingError> {
        let manager = self.manager.clone();
        let result = manager.sign_reserved(&self, now);
        // Not reached on a panic, so the drop then puts the request back.
        self.armed = false;
        result
    }
}

impl Drop for Reserved {
    fn drop(&mut self) {
        if self.armed {
            self.manager.release(self.approval);
        }
    }
}

pub fn token_hint(token: &[u8]) -> String {
    hex::encode(&sha256(token)[..4])
}

impl PairingManager {
    /// `delivery_check` runs under the session mutex whenever an approval completes or a response
    /// with the certificate is about to be built. It must be quick, must not wait, and must not
    /// call this manager. Once a lock or revocation is visible to it, no new response contains
    /// the certificate, even before the session itself has been closed.
    pub fn new(
        identity: Arc<BridgeIdentity>,
        service_endpoint: String,
        delivery_check: DeliveryCheck,
    ) -> Self {
        Self {
            identity,
            session: Mutex::new(None),
            service_endpoint,
            delivery_check,
            approvals: AtomicU64::new(0),
            #[cfg(test)]
            nonce_hook: None,
            #[cfg(any(test, feature = "test-hooks"))]
            sign_hook: Mutex::new(None),
            #[cfg(test)]
            reserve_hook: Mutex::new(None),
            #[cfg(test)]
            mono_skip: Mutex::new(std::time::Duration::ZERO),
        }
    }

    /// For tests: run `hook` at the start of every signing from now on.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn set_sign_hook(&self, hook: Option<SignHook>) {
        *self.sign_hook.lock().unwrap_or_else(|p| p.into_inner()) = hook;
    }

    /// Call with the session mutex held: time spent waiting for it must count.
    fn clock(&self, wall: OffsetDateTime) -> Clock {
        let mono = Instant::now();
        #[cfg(test)]
        let mono = mono + *self.mono_skip.lock().unwrap();
        Clock { wall, mono }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Session>> {
        self.session.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// PC-side only (GUI/console). Refused with `Active` while a session is in progress. A
    /// session that only repeats its result is already decided, so a new start ends it.
    pub fn start(&self, now: OffsetDateTime) -> Result<PairingTicket, PairingError> {
        let token = Zeroizing::new(random_bytes::<32>()?);
        let mut g = self.lock();
        let clock = self.clock(now);
        let mut undelivered = Vec::new();
        if let Some(old) = g.as_mut() {
            if old.check_open(clock).is_ok() {
                return Err(PairingError::Active);
            }
            old.end();
            undelivered = std::mem::take(&mut old.undelivered);
        }
        let id = uuid::Uuid::new_v4();
        let expires_at = now + crate::policy::PAIRING_TTL;
        let ticket = PairingTicket {
            session_id: id,
            token: Zeroizing::new(b64url(token.as_ref())),
            expires_at,
            token_hint: token_hint(token.as_ref()),
        };
        *g = Some(Session {
            id,
            token,
            expires_at,
            deadline: clock.mono + crate::policy::PAIRING_TTL,
            failures: 0,
            closed: false,
            request: None,
            state: State::Open,
            sas: None,
            undelivered,
        });
        Ok(ticket)
    }

    /// True while this session's listener should stay up, including for repeats of the result.
    /// Closes the session if it has run out of time.
    pub fn is_listening(&self, session_id: uuid::Uuid, now: OffsetDateTime) -> bool {
        let mut g = self.lock();
        let clock = self.clock(now);
        g.as_mut()
            .is_some_and(|s| s.id == session_id && s.check_alive(clock).is_ok())
    }

    /// True while this session is in the phase `open`: it is alive and no phone has used its
    /// token yet. Closes the session if it has run out of time, like every read.
    pub fn is_open(&self, session_id: uuid::Uuid, now: OffsetDateTime) -> bool {
        let mut g = self.lock();
        let clock = self.clock(now);
        g.as_mut().is_some_and(|s| {
            s.id == session_id && s.check_alive(clock).is_ok() && matches!(s.state, State::Open)
        })
    }

    /// The session that makes [`Self::start`] answer `Active`, if any.
    pub fn active_session(&self, now: OffsetDateTime) -> Option<uuid::Uuid> {
        let mut g = self.lock();
        let clock = self.clock(now);
        let s = g.as_mut()?;
        s.check_open(clock).ok()?;
        Some(s.id)
    }

    /// Close whatever session there is (emergency lock, shutdown).
    pub fn close(&self) {
        if let Some(s) = self.lock().as_mut() {
            s.end();
        }
    }

    /// Close only this session. `NotFound` if it is not the current one, `Closed` if it has
    /// already ended.
    pub fn close_session(
        &self,
        session_id: uuid::Uuid,
        now: OffsetDateTime,
    ) -> Result<(), PairingError> {
        let mut g = self.lock();
        let clock = self.clock(now);
        let s = g
            .as_mut()
            .filter(|s| s.id == session_id)
            .ok_or(PairingError::NotFound)?;
        s.check_alive(clock).map_err(|_| PairingError::Closed)?;
        s.end();
        Ok(())
    }

    /// The owner revoked this device. If the current session approved it, that session ends here
    /// and is returned. The owner's revocation replaces a withdrawal that was not taken yet.
    pub fn device_revoked(&self, device_id: &str) -> Option<uuid::Uuid> {
        let mut g = self.lock();
        let s = g.as_mut()?;
        let ours = matches!(&s.state, State::Approved { device_id: d, .. } if d == device_id);
        if ours {
            s.end();
        }
        s.undelivered.retain(|d| d != device_id);
        ours.then_some(s.id)
    }

    /// Approved devices whose session ended before any response contained their certificate.
    /// Returns each one exactly once; the caller must revoke it durably.
    pub fn take_undelivered(&self) -> Vec<String> {
        match self.lock().as_mut() {
            Some(s) => std::mem::take(&mut s.undelivered),
            None => Vec::new(),
        }
    }

    /// Checks the token. The caller holds the lock and has checked that the session is still
    /// open. A wrong (or missing, or malformed) token is refused but never ends the session
    /// (SEC-DOS-04, see the module docs).
    fn authenticate(s: &Session, token_b64: &str) -> Result<(), PairingError> {
        let presented = b64url_decode(token_b64).unwrap_or_default();
        let ok = presented.len() == 32 && bool::from(presented.as_slice().ct_eq(s.token.as_ref()));
        if ok {
            return Ok(());
        }
        Err(PairingError::Unauthorized)
    }

    /// One misuse of the right token (a replay). Closes the session at the limit. Does nothing
    /// once the approval is complete: see the module docs.
    fn count_failure(s: &mut Session) {
        if matches!(s.state, State::Approved { .. }) {
            return;
        }
        s.failures += 1;
        if s.failures >= crate::policy::PAIRING_MAX_FAILURES {
            s.end();
        }
    }

    /// `POST /pair/v1/csr`. The token is checked and consumed, and the commitment stored, under
    /// one lock. An invalid request does not consume the token.
    pub fn submit_csr(
        &self,
        req: &CsrRequest,
        now: OffsetDateTime,
    ) -> Result<CsrResponse, PairingError> {
        req.check_limits().map_err(|_| PairingError::Invalid)?;
        let mut g = self.lock();
        let s = g.as_mut().ok_or(PairingError::Closed)?;
        s.check_open(self.clock(now))?;
        Self::authenticate(s, &req.pairing_token)?;
        if s.request.is_some() {
            // Valid token presented again: replay. Count it as a failure.
            Self::count_failure(s);
            return Err(PairingError::AlreadyUsed);
        }
        let commitment = b64url_decode_32(&req.client_commitment).ok_or(PairingError::Invalid)?;
        let csr_der = b64std_decode(&req.csr_der).ok_or(PairingError::Invalid)?;
        let csr = verify_csr(&csr_der)?;
        let pairing_id = uuid::Uuid::new_v4().to_string();
        s.request = Some(DeviceRequest {
            pairing_id: pairing_id.clone(),
            device_name: req.device_name.clone(),
            platform: req.platform.clone(),
            device_spki_der: csr.spki_der,
            commitment,
        });
        // Only now that the commitment is fixed, and from the OS RNG alone. The token is already
        // used up, so a failure ends the session.
        let server_nonce = match self.new_server_nonce(s) {
            Ok(n) => n,
            Err(e) => {
                s.end();
                return Err(e.into());
            }
        };
        s.state = State::AwaitingReveal { server_nonce };
        Ok(CsrResponse {
            pairing_id,
            server_nonce: b64url(&server_nonce),
        })
    }

    fn new_server_nonce(&self, _session: &Session) -> Result<[u8; 32], RngError> {
        #[cfg(test)]
        if let Some(hook) = &self.nonce_hook {
            hook(_session)?;
        }
        random_bytes()
    }

    /// `POST /pair/v1/reveal` (token required). The module docs describe repeated and
    /// conflicting reveals.
    pub fn reveal(
        &self,
        req: &RevealRequest,
        token_b64: &str,
        now: OffsetDateTime,
    ) -> Result<RevealResponse, PairingError> {
        req.check_limits().map_err(|_| PairingError::Invalid)?;
        let mut g = self.lock();
        let s = g.as_mut().ok_or(PairingError::Closed)?;
        s.check_open(self.clock(now))?;
        Self::authenticate(s, token_b64)?;
        let device = s.request(&req.pairing_id).ok_or(PairingError::NotFound)?;
        let client_nonce = b64url_decode_32(&req.client_nonce).ok_or(PairingError::Invalid)?;
        let server_spki = self.identity.server_spki_der();
        let expected = compute_commitment(
            &self.identity.bridge_id,
            &server_spki,
            &device.device_spki_der,
            &client_nonce,
        );
        // The commitment fixes the nonce, so this also tells a repeated reveal from a
        // conflicting one, without keeping the nonce.
        if !bool::from(expected.ct_eq(&device.commitment)) {
            if !matches!(s.state, State::Approved { .. }) {
                s.end();
            }
            return Err(PairingError::CommitmentMismatch);
        }
        match &s.state {
            State::AwaitingReveal { server_nonce } => {
                let sas = compute_sas(
                    &self.identity.bridge_id,
                    &server_spki,
                    &device.device_spki_der,
                    &client_nonce,
                    server_nonce,
                );
                s.sas = Some(Zeroizing::new(sas));
                s.set_state(State::Pending);
            }
            // Already accepted: same answer, no change.
            State::Pending
            | State::Approving { .. }
            | State::Approved { .. }
            | State::Rejected { revealed: true } => {}
            // Rejected before any reveal. Nothing to accept; `status` still says `rejected`.
            State::Open | State::Ended | State::Rejected { revealed: false } => {
                return Err(PairingError::Closed);
            }
        }
        Ok(RevealResponse {
            status: RevealStatus::PendingApproval,
        })
    }

    /// `GET /pair/v1/status/{pairingId}` (token required).
    pub fn status(
        &self,
        pairing_id: &str,
        token_b64: &str,
        now: OffsetDateTime,
    ) -> Result<StatusResponse, PairingError> {
        let mut g = self.lock();
        let s = g.as_mut().ok_or(PairingError::Closed)?;
        let clock = self.clock(now);
        s.check_alive(clock)?;
        Self::authenticate(s, token_b64)?;
        let empty = |status: &str| StatusResponse {
            status: status.into(),
            device_id: None,
            certificate_der: None,
            ca_cert_der: None,
            service_endpoint: None,
            permissions: None,
        };
        s.request(pairing_id).ok_or(PairingError::NotFound)?;
        if let State::Approved { device_id, .. } = &s.state
            && !(self.delivery_check)(device_id)
        {
            s.end();
            return Err(PairingError::Closed);
        }
        let deadline = s.deadline;
        match &mut s.state {
            // Unreachable: a request without a server nonce closes the session.
            State::Open => Err(PairingError::NotFound),
            // Unreachable: only a closed session is in this state.
            State::Ended => Err(PairingError::Closed),
            State::AwaitingReveal { .. } => Ok(empty("awaiting_reveal")),
            State::Pending | State::Approving { .. } => Ok(empty("pending_approval")),
            State::Rejected { .. } => {
                s.end();
                Ok(empty("rejected"))
            }
            State::Approved {
                device_id,
                cert_der,
                permissions,
                returned,
            } => {
                let response = StatusResponse {
                    status: "approved".into(),
                    device_id: Some(device_id.clone()),
                    certificate_der: Some(b64std(cert_der)),
                    ca_cert_der: Some(b64std(self.identity.device_ca().cert_der())),
                    service_endpoint: Some(self.service_endpoint.clone()),
                    permissions: Some(permissions.clone()),
                };
                // From here on the device is not withdrawn, because the phone may get its
                // certificate. Whether it does is unknown.
                let limits = returned.get_or_insert(Returned {
                    until: deadline.min(clock.mono + crate::policy::RESULT_REPEAT_WINDOW),
                    repeats_left: crate::policy::RESULT_MAX_REPEATS + 1,
                });
                limits.repeats_left -= 1;
                if limits.repeats_left == 0 {
                    s.end();
                }
                Ok(response)
            }
        }
    }

    /// For the PC UI: the request that can be rejected now, and approved once it has a code.
    /// Nothing is shown for a closed or expired session.
    pub fn pending(&self, now: OffsetDateTime) -> Option<PendingView> {
        let mut g = self.lock();
        let s = g.as_mut()?;
        s.check_open(self.clock(now)).ok()?;
        let sas = match (&s.state, &s.sas) {
            (State::AwaitingReveal { .. }, _) => None,
            (State::Pending, Some(sas)) => Some(sas.clone()),
            _ => return None,
        };
        let device = s.request.as_ref()?;
        Some(PendingView {
            pairing_id: device.pairing_id.clone(),
            device_name: device.device_name.clone(),
            platform: device.platform.clone(),
            sas,
            device_spki_fingerprint: crate::fingerprint::spki_fingerprint(&device.device_spki_der),
        })
    }

    /// The current session for the PC owner: its phase and remaining time, and its request while
    /// that can be shown, all from one moment. Includes a session that has ended (`Ended`) until
    /// the next one starts. Changes nothing, except that it closes a session whose time has run
    /// out, as every read does. The code is only copied in `Pending`.
    pub fn admin_view(&self, now: OffsetDateTime) -> Option<AdminPairing> {
        let mut g = self.lock();
        let clock = self.clock(now);
        let s = g.as_mut()?;
        // Only to close the session if its time is up; the phase says the rest.
        let _ = s.check_alive(clock);
        let phase = if s.closed {
            SessionPhase::Ended
        } else {
            match &s.state {
                State::Open => SessionPhase::Open,
                State::AwaitingReveal { .. } => SessionPhase::AwaitingReveal,
                State::Pending => SessionPhase::Pending,
                State::Approving { .. } => SessionPhase::Approving,
                State::Approved { returned: None, .. } => SessionPhase::ApprovedNotCollected,
                State::Approved {
                    returned: Some(_), ..
                } => SessionPhase::ResultReturned,
                State::Rejected { .. } => SessionPhase::Rejected,
                // Only a closed session is in this state.
                State::Ended => SessionPhase::Ended,
            }
        };
        let remaining_ms = if phase == SessionPhase::Ended {
            0
        } else {
            let wall = (s.expires_at - clock.wall).max(time::Duration::ZERO);
            let wall = std::time::Duration::try_from(wall).unwrap_or_default();
            let mut until = s.deadline;
            if let State::Approved {
                returned: Some(r), ..
            } = &s.state
            {
                until = until.min(r.until);
            }
            let left = wall.min(until.saturating_duration_since(clock.mono));
            u64::try_from(left.as_millis()).unwrap_or(u64::MAX)
        };
        let request = match phase {
            SessionPhase::AwaitingReveal | SessionPhase::Pending => {
                s.request.as_ref().map(|device| AdminRequest {
                    pairing_id: device.pairing_id.clone(),
                    device_name: device.device_name.clone(),
                    platform: device.platform.clone(),
                    device_spki_fingerprint: crate::fingerprint::spki_fingerprint(
                        &device.device_spki_der,
                    ),
                    sas: match phase {
                        SessionPhase::Pending => s.sas.clone(),
                        _ => None,
                    },
                })
            }
            _ => None,
        };
        Some(AdminPairing {
            session_id: s.id,
            phase,
            remaining_ms,
            request,
        })
    }

    /// For tests: run `hook` at the start of every `reserve_approval`, before the mutex.
    #[cfg(test)]
    fn set_reserve_hook(&self, hook: Option<SignHook>) {
        *self.reserve_hook.lock().unwrap() = hook;
    }

    /// PC owner approval of exactly what the owner was shown. Under the session mutex, in one
    /// step: the session with `shown.session_id` is open, its request has `shown.pairing_id`,
    /// is `Pending`, and has the same code (constant time), device key fingerprint, name and
    /// platform. Then the request is `Approving`, so that nothing else can approve, reject or
    /// change it. Any difference refuses, and changes nothing.
    ///
    /// [`Reserved::sign`] continues the approval. See [`Reserved`] for what dropping it does.
    pub fn reserve_approval(
        self: &Arc<Self>,
        shown: &ShownApproval<'_>,
        now: OffsetDateTime,
    ) -> Result<Reserved, NotShown> {
        #[cfg(test)]
        {
            let hook = self.reserve_hook.lock().unwrap().clone();
            if let Some(hook) = hook {
                let _ = hook(self);
            }
        }
        let started = OffsetDateTime::now_utc();
        let approval = self.approvals.fetch_add(1, Ordering::Relaxed) + 1;
        let mut g = self.lock();
        let clock = self.clock(now);
        let s = g
            .as_mut()
            .filter(|s| s.id == shown.session_id)
            .ok_or(NotShown::StaleSession)?;
        s.check_open(clock).map_err(|_| NotShown::StaleSession)?;
        let (Some(device), State::Pending, Some(code)) = (&s.request, &s.state, &s.sas) else {
            return Err(NotShown::Changed);
        };
        // Every field, each on its own, so that none can be left out by accident.
        let same = [
            device.pairing_id == shown.pairing_id,
            bool::from(code.as_bytes().ct_eq(shown.sas.as_bytes())),
            crate::fingerprint::spki_fingerprint(&device.device_spki_der)
                == shown.device_spki_fingerprint,
            device.device_name == shown.device_name,
            device.platform == shown.platform,
        ];
        if !same.iter().all(|same| *same) {
            return Err(NotShown::Changed);
        }
        let reserved = Reserved {
            manager: self.clone(),
            approval,
            session_id: s.id,
            pairing_id: device.pairing_id.clone(),
            name: device.device_name.clone(),
            platform: device.platform.clone(),
            spki: device.device_spki_der.clone(),
            started,
            armed: true,
        };
        s.set_state(State::Approving { approval });
        Ok(reserved)
    }

    /// A reservation that was dropped unsigned: back to `Pending`, if nothing else happened.
    fn release(&self, approval: u64) {
        let mut g = self.lock();
        let ours = |s: &&mut Session| !s.closed && s.is_approving(approval);
        if let Some(s) = g.as_mut().filter(ours) {
            Self::end_approving(s, true);
        }
    }

    /// [`Reserved::sign`]. The session must still be open and in this approval, before signing
    /// and after it.
    fn sign_reserved(
        &self,
        r: &Reserved,
        now: OffsetDateTime,
    ) -> Result<PreparedApproval, PairingError> {
        {
            let mut g = self.lock();
            let clock = self.clock(now + Self::passed(r.started));
            let s = g
                .as_mut()
                .filter(|s| s.is_approving(r.approval))
                .ok_or(PairingError::Closed)?;
            s.check_open(clock)?;
        }
        self.sign_and_check(
            r.approval,
            r.name.clone(),
            r.platform.clone(),
            &r.spki,
            now,
            r.started,
        )
    }

    fn passed(since: OffsetDateTime) -> time::Duration {
        (OffsetDateTime::now_utc() - since).max(time::Duration::ZERO)
    }

    /// PC owner approval by pairing id alone, step 1: issue the certificate but keep it
    /// undeliverable. Refused with `NotRevealed` until the reveal has been checked. Only one
    /// approval can be in flight; a second call (or a reject) gets `NotPending`. Only for tests:
    /// the PC approves through [`Self::reserve_approval`], which binds what the owner saw.
    ///
    /// The session changes to `Approving` in the same step as the checks. Signing comes after
    /// that, without the mutex, so a lock never waits for it. Then, under the mutex again, the
    /// session must still be open and in this same approval. If not, this fails without changing
    /// anything, and nothing may be registered. Otherwise, if signing failed, the request is
    /// pending again. If the session ends after this check, [`Self::complete_approval`] fails.
    #[cfg(test)]
    fn begin_approval(
        &self,
        pairing_id: &str,
        now: OffsetDateTime,
    ) -> Result<PreparedApproval, PairingError> {
        let started = OffsetDateTime::now_utc();
        let approval = self.approvals.fetch_add(1, Ordering::Relaxed) + 1;
        let (name, platform, spki) = {
            let mut g = self.lock();
            let s = g.as_mut().ok_or(PairingError::Closed)?;
            s.check_open(self.clock(now))?;
            let device = s.request(pairing_id).ok_or(PairingError::NotPending)?;
            match &s.state {
                State::Pending => {}
                State::AwaitingReveal { .. } => return Err(PairingError::NotRevealed),
                _ => return Err(PairingError::NotPending),
            }
            let parts = (
                device.device_name.clone(),
                device.platform.clone(),
                device.device_spki_der.clone(),
            );
            s.set_state(State::Approving { approval });
            parts
        };
        self.sign_and_check(approval, name, platform, &spki, now, started)
    }

    /// Signs without the mutex, then checks the session again under it.
    fn sign_and_check(
        &self,
        approval: u64,
        name: String,
        platform: String,
        spki: &[u8],
        now: OffsetDateTime,
        started: OffsetDateTime,
    ) -> Result<PreparedApproval, PairingError> {
        let signed = self.sign(approval, name, platform, spki, now);

        let mut g = self.lock();
        // Signing can take any amount of time, so `now` is out of date. If the PC clock was moved
        // back meanwhile, the monotonic clock still counts.
        let clock = self.clock(now + Self::passed(started));
        let s = g
            .as_mut()
            .filter(|s| s.is_approving(approval))
            .ok_or(PairingError::Closed)?;
        s.check_open(clock)?;
        if signed.is_err() {
            // Nothing was issued, so nothing can have been stored.
            Self::end_approving(s, true);
        }
        signed
    }

    /// Only without the session mutex.
    fn sign(
        &self,
        approval: u64,
        name: String,
        platform: String,
        spki: &[u8],
        now: OffsetDateTime,
    ) -> Result<PreparedApproval, PairingError> {
        #[cfg(any(test, feature = "test-hooks"))]
        {
            // Released before the hook runs, because the hook may wait.
            let hook = {
                let g = self.sign_hook.lock().unwrap_or_else(|p| p.into_inner());
                g.clone()
            };
            if let Some(hook) = hook {
                hook(self)?;
            }
        }
        let device_id = uuid::Uuid::new_v4().to_string();
        let pk = rcgen::SubjectPublicKeyInfo::from_der(spki).map_err(|_| PairingError::Internal)?;
        let issued = self.identity.device_ca().issue_device_cert(
            &device_id,
            &pk,
            now,
            crate::policy::DEVICE_CERT_LIFETIME,
        )?;
        // The key that the certificate really carries, read back from the certificate that was
        // issued, not from the request.
        let fingerprint = crate::fingerprint::cert_fingerprint(&issued.cert_der)
            .map_err(|_| PairingError::Internal)?;
        let record = DeviceRecord {
            device_id,
            name,
            platform,
            cert_serial_hex: issued.serial_hex.clone(),
            not_after: issued.not_after,
            registered_at: now,
            revoked_at: None,
            permissions: perm::default_grant().into_iter().collect(),
            // For the key of the issued certificate: the value that the owner was shown and
            // approved (`reserve_approval` compares it).
            device_spki_fingerprint: Some(fingerprint),
        };
        Ok(PreparedApproval {
            approval,
            record,
            cert_der: issued.cert_der.to_vec(),
        })
    }

    /// Step 2: make the certificate deliverable. Call only once the record is durable and in the
    /// registry. Fails if the session was closed, expired or replaced meanwhile, or if the
    /// delivery check refuses. The certificate is then never delivered, and the caller must
    /// withdraw the registration. After `Ok` that is no longer the caller's job: see
    /// [`Self::take_undelivered`].
    pub fn complete_approval(
        &self,
        prepared: PreparedApproval,
        now: OffsetDateTime,
    ) -> Result<DeviceRecord, PairingError> {
        let mut g = self.lock();
        let s = g.as_mut().ok_or(PairingError::Closed)?;
        s.check_open(self.clock(now))?;
        if !s.is_approving(prepared.approval) {
            return Err(PairingError::NotPending);
        }
        if !(self.delivery_check)(&prepared.record.device_id) {
            s.set_state(State::Rejected { revealed: true });
            return Err(PairingError::NotDeliverable);
        }
        s.set_state(State::Approved {
            device_id: prepared.record.device_id.clone(),
            cert_der: prepared.cert_der,
            permissions: prepared.record.permissions.iter().cloned().collect(),
            returned: None,
        });
        Ok(prepared.record)
    }

    /// Step 2 alternative: the record could not be made durable. `retry` returns the session to
    /// `Pending` (only valid if nothing was written); otherwise it ends as rejected. Neither
    /// reopens a session that was closed meanwhile.
    pub fn abort_approval(&self, prepared: PreparedApproval, retry: bool) {
        let mut g = self.lock();
        let ours = |s: &&mut Session| !s.closed && s.is_approving(prepared.approval);
        if let Some(s) = g.as_mut().filter(ours) {
            Self::end_approving(s, retry);
        }
    }

    /// Only for an open session.
    fn end_approving(s: &mut Session, retry: bool) {
        if matches!(s.state, State::Approving { .. }) {
            s.set_state(if retry {
                State::Pending
            } else {
                State::Rejected { revealed: true }
            });
        }
    }

    /// PC owner rejection. Works before and after the reveal, but not once approval has started.
    pub fn reject(&self, pairing_id: &str, now: OffsetDateTime) -> Result<(), PairingError> {
        let mut g = self.lock();
        let s = g.as_mut().ok_or(PairingError::Closed)?;
        s.check_open(self.clock(now))?;
        s.request(pairing_id).ok_or(PairingError::NotPending)?;
        Self::reject_in(s)
    }

    /// [`Self::reject`] of exactly the session and request the owner was shown, compared and
    /// rejected in one step under the mutex. A refusal rejected nothing.
    pub fn reject_shown(
        &self,
        session_id: uuid::Uuid,
        pairing_id: &str,
        now: OffsetDateTime,
    ) -> Result<(), NotShown> {
        let mut g = self.lock();
        let clock = self.clock(now);
        let s = g
            .as_mut()
            .filter(|s| s.id == session_id)
            .ok_or(NotShown::StaleSession)?;
        s.check_open(clock).map_err(|_| NotShown::StaleSession)?;
        s.request(pairing_id).ok_or(NotShown::Changed)?;
        Self::reject_in(s).map_err(|_| NotShown::Changed)
    }

    /// The rejection itself, once the request is known to be the right one.
    fn reject_in(s: &mut Session) -> Result<(), PairingError> {
        let revealed = match &s.state {
            State::AwaitingReveal { .. } => false,
            State::Pending => true,
            _ => return Err(PairingError::NotPending),
        };
        s.set_state(State::Rejected { revealed });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_cert::tests::make_csr;
    use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256, PublicKeyData};
    use time::Duration;

    fn setup() -> (PairingManager, OffsetDateTime) {
        let now = OffsetDateTime::now_utc();
        let id = Arc::new(BridgeIdentity::generate(&[], now).unwrap());
        (manager(id, Box::new(|_| true)), now)
    }

    fn manager(id: Arc<BridgeIdentity>, check: DeliveryCheck) -> PairingManager {
        PairingManager::new(id, "wss://127.0.0.1:18443".into(), check)
    }

    /// End any session that is still active, as the owner would, and start a new one.
    fn fresh(m: &PairingManager, now: OffsetDateTime) -> PairingTicket {
        m.close();
        m.start(now).unwrap()
    }

    fn req(token: &str) -> CsrRequest {
        let k = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        CsrRequest {
            pairing_token: token.into(),
            csr_der: b64std(&make_csr(&k, "phone")),
            device_name: "Pixel".into(),
            platform: "android".into(),
            // Enough for tests that never reveal. The others use `Phone`.
            client_commitment: b64url(&[7u8; 32]),
        }
    }

    /// A device that has sent its CSR and commitment.
    struct Phone {
        token: String,
        id: String,
        nonce: [u8; 32],
        server_nonce: [u8; 32],
        spki: Vec<u8>,
    }

    impl Phone {
        fn submit(m: &PairingManager, now: OffsetDateTime) -> Self {
            let token = fresh(m, now).token.to_string();
            let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
            let spki = key.subject_public_key_info();
            let nonce = random_bytes().unwrap();
            let server_spki = m.identity.server_spki_der();
            let c = compute_commitment(&m.identity.bridge_id, &server_spki, &spki, &nonce);
            let req = CsrRequest {
                csr_der: b64std(&make_csr(&key, "phone")),
                client_commitment: b64url(&c),
                ..req(&token)
            };
            let resp = m.submit_csr(&req, now).unwrap();
            Self {
                token,
                id: resp.pairing_id,
                nonce,
                server_nonce: b64url_decode_32(&resp.server_nonce).unwrap(),
                spki,
            }
        }

        /// Submitted and revealed.
        fn pending(m: &PairingManager, now: OffsetDateTime) -> Self {
            let p = Self::submit(m, now);
            assert_eq!(p.reveal(m, now), ACK);
            p
        }

        fn send(
            &self,
            m: &PairingManager,
            nonce: [u8; 32],
            now: OffsetDateTime,
        ) -> Result<RevealResponse, PairingError> {
            m.reveal(&reveal_req(&self.id, &b64url(&nonce)), &self.token, now)
        }

        fn reveal(
            &self,
            m: &PairingManager,
            now: OffsetDateTime,
        ) -> Result<RevealResponse, PairingError> {
            self.send(m, self.nonce, now)
        }

        /// Reveal a value other than the committed one.
        fn reveal_other(
            &self,
            m: &PairingManager,
            now: OffsetDateTime,
        ) -> Result<RevealResponse, PairingError> {
            let mut other = self.nonce;
            other[31] ^= 1;
            self.send(m, other, now)
        }

        fn status(&self, m: &PairingManager, now: OffsetDateTime) -> Result<String, PairingError> {
            m.status(&self.id, &self.token, now).map(|s| s.status)
        }

        /// Submitted, revealed and approved. Also returns the device id.
        fn approved(m: &PairingManager, now: OffsetDateTime) -> (Self, String) {
            let p = Self::pending(m, now);
            let prepared = m.begin_approval(&p.id, now).unwrap();
            let rec = m.complete_approval(prepared, now).unwrap();
            (p, rec.device_id)
        }
    }

    const ACK: Result<RevealResponse, PairingError> = Ok(RevealResponse {
        status: RevealStatus::PendingApproval,
    });

    fn reveal_req(id: &str, nonce: &str) -> RevealRequest {
        RevealRequest {
            pairing_id: id.into(),
            client_nonce: nonce.into(),
        }
    }

    /// Closed for everything except, possibly, repeating the result.
    fn assert_finished(m: &PairingManager, p: &Phone, now: OffsetDateTime) {
        assert_eq!(m.active_session(now), None);
        assert_eq!(m.pending(now), None);
        assert_eq!(
            m.begin_approval(&p.id, now).err(),
            Some(PairingError::Closed)
        );
        assert_eq!(m.reject(&p.id, now), Err(PairingError::Closed));
        assert_eq!(p.reveal(m, now), Err(PairingError::Closed));
        assert_eq!(
            m.submit_csr(&req(&p.token), now).err(),
            Some(PairingError::Closed)
        );
    }

    /// A conflicting reveal (or any other closure) is final for everyone.
    fn assert_closed(m: &PairingManager, p: &Phone, now: OffsetDateTime) {
        assert_finished(m, p, now);
        assert_eq!(p.status(m, now), Err(PairingError::Closed));
        assert_eq!(m.take_undelivered(), Vec::<String>::new());
    }

    #[test]
    fn token_is_256_bit_and_redacted() {
        let (m, now) = setup();
        let t = fresh(&m, now);
        assert_eq!(b64url_decode(&t.token).unwrap().len(), 32);
        assert_eq!(t.expires_at - now, Duration::seconds(120));
        let dbg = format!("{t:?}");
        assert!(
            !dbg.contains(t.token.as_str()),
            "token must not appear in Debug"
        );
        assert_eq!(t.token_hint.len(), 8);
        let r = req(&t.token);
        assert!(!format!("{r:?}").contains(t.token.as_str()));
    }

    /// Full happy path. The certificate is not deliverable between begin and complete.
    #[test]
    fn happy_path_delivers_only_after_complete() {
        let (m, now) = setup();
        let phone = Phone::submit(&m, now);
        let (id, token) = (phone.id.as_str(), phone.token.as_str());
        assert_eq!(phone.status(&m, now).unwrap(), "awaiting_reveal");
        assert_eq!(phone.reveal(&m, now), ACK);
        let p = m.pending(now).unwrap();
        assert_eq!(p.pairing_id, id);
        // The same code as the phone computes from what it knows.
        let expected = compute_sas(
            &m.identity.bridge_id,
            &m.identity.server_spki_der(),
            &phone.spki,
            &phone.nonce,
            &phone.server_nonce,
        );
        assert_eq!(p.sas, Some(expected.into()));
        assert_eq!(phone.status(&m, now).unwrap(), "pending_approval");
        let prepared = m.begin_approval(id, now).unwrap();
        let st = m.status(id, token, now).unwrap();
        assert_eq!(st.status, "pending_approval");
        assert!(st.certificate_der.is_none(), "delivered before durable");
        // One approval at a time, and no reject while it is in flight.
        assert!(m.begin_approval(id, now).is_err());
        assert_eq!(m.reject(id, now), Err(PairingError::NotPending));
        let rec = m.complete_approval(prepared, now).unwrap();
        let st = m.status(id, token, now).unwrap();
        assert_eq!(st.status, "approved");
        assert_eq!(st.device_id.as_deref(), Some(rec.device_id.as_str()));
        assert!(st.certificate_der.is_some());
        // Only the result can be fetched again, a limited number of times.
        assert_finished(&m, &phone, now);
        for _ in 0..crate::policy::RESULT_MAX_REPEATS {
            let again = m.status(id, token, now).unwrap();
            assert_eq!(again.certificate_der, st.certificate_der);
        }
        assert_closed(&m, &phone, now);
    }

    /// F2: however a session ends after the approval, the device is withdrawn exactly once if no
    /// response contained its certificate, and never if one did.
    #[test]
    fn f2_undelivered_approval_is_withdrawn_exactly_once() {
        type End = fn(&PairingManager, &Phone, OffsetDateTime);
        let ends: [(&str, End); 4] = [
            ("expiry seen by the watchdog", |m, _, now| {
                let id = m.active_session(now).unwrap();
                assert!(!m.is_listening(id, now + crate::policy::PAIRING_TTL));
            }),
            ("expiry seen by the phone", |m, p, now| {
                let end = now + crate::policy::PAIRING_TTL;
                assert_eq!(p.status(m, end), Err(PairingError::Expired));
            }),
            ("cancel", |m, _, now| {
                let id = m.active_session(now).unwrap();
                m.close_session(id, now).unwrap();
                assert_eq!(m.close_session(id, now), Err(PairingError::Closed));
            }),
            ("lock or shutdown", |m, _, _| m.close()),
        ];
        for (how, end) in ends {
            let (m, now) = setup();
            let (p, device) = Phone::approved(&m, now);
            end(&m, &p, now);
            assert_eq!(p.status(&m, now), Err(PairingError::Closed), "{how}");
            // Not lost when the next session takes over, and only listed once.
            m.close();
            m.start(now).unwrap();
            assert_eq!(m.take_undelivered(), [device], "{how}");
            m.close();
            assert!(m.take_undelivered().is_empty(), "{how}: twice");
        }

        // Once a response contained the certificate, nothing is withdrawn.
        let (m, now) = setup();
        let (p, _) = Phone::approved(&m, now);
        assert_eq!(p.status(&m, now).unwrap(), "approved");
        m.close();
        assert_closed(&m, &p, now);
    }

    /// F2: a certificate response racing with the end of the session. Exactly one of them wins.
    #[test]
    fn f2_certificate_or_withdrawal_never_both() {
        let (m, now) = setup();
        let expired = now + crate::policy::PAIRING_TTL;
        for round in 0..4 * ROUNDS {
            let (p, device) = Phone::approved(&m, now);
            let id = m.active_session(now).unwrap();
            let status = || p.status(&m, now);
            let end = || match round % 3 {
                0 => m.close(),
                1 => m.close_session(id, now).unwrap(),
                _ => assert!(!m.is_listening(id, expired)),
            };
            // The first closure usually gets a head start, so both take turns.
            let status = if round % 2 == 0 {
                race(status, end).0
            } else {
                race(end, status).1
            };
            match status {
                Ok(s) => {
                    assert_eq!(s, "approved");
                    assert!(m.take_undelivered().is_empty(), "response and withdrawal");
                }
                Err(e) => {
                    assert_eq!(e, PairingError::Closed);
                    assert_eq!(m.take_undelivered(), [device]);
                }
            }
        }
    }

    /// The result can be repeated only with the right token and id, only for a limited time, and
    /// never past the session limit.
    #[test]
    fn repeated_result_is_bounded() {
        use crate::policy::{PAIRING_TTL, RESULT_REPEAT_WINDOW};
        let wrong = b64url(&[0; 32]);
        let (m, now) = setup();
        let (p, _) = Phone::approved(&m, now);
        assert_eq!(p.status(&m, now).unwrap(), "approved");
        assert_eq!(
            m.status(&p.id, &wrong, now).unwrap_err(),
            PairingError::Unauthorized
        );
        assert_eq!(
            m.status("other", &p.token, now).unwrap_err(),
            PairingError::NotFound
        );
        assert_eq!(p.status(&m, now).unwrap(), "approved");
        *m.mono_skip.lock().unwrap() = RESULT_REPEAT_WINDOW;
        assert_eq!(p.status(&m, now), Err(PairingError::Closed));
        assert_closed(&m, &p, now);

        // First returned just before the session limit: the window does not extend it.
        let (m, now) = setup();
        let (p, _) = Phone::approved(&m, now);
        *m.mono_skip.lock().unwrap() = PAIRING_TTL - std::time::Duration::from_secs(5);
        assert_eq!(p.status(&m, now).unwrap(), "approved");
        *m.mono_skip.lock().unwrap() = PAIRING_TTL;
        assert_eq!(p.status(&m, now), Err(PairingError::Expired));
        assert_closed(&m, &p, now);

        // Starting a new session ends the repeats, and nothing is withdrawn.
        let (m, now) = setup();
        let (p, _) = Phone::approved(&m, now);
        assert_eq!(p.status(&m, now).unwrap(), "approved");
        m.start(now).unwrap();
        assert_eq!(p.status(&m, now), Err(PairingError::Unauthorized));
        assert!(m.take_undelivered().is_empty());
    }

    /// A revocation by the owner ends the session without a second withdrawal. A refused
    /// delivery check stops the first response, a repeat, and the approval itself, even before
    /// anything has closed the session.
    #[test]
    fn revocation_or_lock_stops_the_certificate() {
        use std::sync::atomic::{AtomicBool, Ordering};
        for fetched in [false, true] {
            let (m, now) = setup();
            let (p, device) = Phone::approved(&m, now);
            let id = m.active_session(now).unwrap();
            if fetched {
                assert_eq!(p.status(&m, now).unwrap(), "approved");
            }
            assert_eq!(m.device_revoked("other"), None);
            assert_eq!(m.device_revoked(&device), Some(id));
            assert_closed(&m, &p, now);
            assert_eq!(m.device_revoked(&device), None);
        }

        let now = OffsetDateTime::now_utc();
        let id = Arc::new(BridgeIdentity::generate(&[], now).unwrap());
        let allowed = Arc::new(AtomicBool::new(true));
        let a = allowed.clone();
        let m = manager(id, Box::new(move |_| a.load(Ordering::SeqCst)));
        for fetched in [false, true] {
            allowed.store(true, Ordering::SeqCst);
            let (p, device) = Phone::approved(&m, now);
            if fetched {
                assert_eq!(p.status(&m, now).unwrap(), "approved");
            }
            allowed.store(false, Ordering::SeqCst);
            assert_eq!(p.status(&m, now), Err(PairingError::Closed));
            let expected = if fetched { vec![] } else { vec![device] };
            assert_eq!(m.take_undelivered(), expected);
        }
        let p = Phone::pending(&m, now);
        let prepared = m.begin_approval(&p.id, now).unwrap();
        assert_eq!(
            m.complete_approval(prepared, now).err(),
            Some(PairingError::NotDeliverable)
        );
        assert_eq!(p.status(&m, now).unwrap(), "rejected");
        assert!(m.take_undelivered().is_empty(), "the caller withdraws it");
    }

    /// Before the approval is complete, replays end the session at the limit as ever, also while
    /// the registration is being written; wrong tokens never do (SEC-DOS-04). After it, wrong
    /// tokens and replays are refused but cannot get the approved device withdrawn.
    #[test]
    fn wrong_tokens_cannot_remove_an_approved_device() {
        let wrong = b64url(&[0; 32]);
        let (m, now) = setup();
        let p = Phone::pending(&m, now);
        let prepared = m.begin_approval(&p.id, now).unwrap();
        for _ in 0..crate::policy::PAIRING_MAX_FAILURES * 4 {
            let unauthorized = Some(PairingError::Unauthorized);
            assert_eq!(m.status(&p.id, &wrong, now).err(), unauthorized);
        }
        for _ in 0..crate::policy::PAIRING_MAX_FAILURES {
            assert!(m.submit_csr(&req(&p.token), now).is_err());
        }
        assert_eq!(
            m.complete_approval(prepared, now).err(),
            Some(PairingError::LockedOut)
        );

        let p = Phone::pending(&m, now);
        // One short of the limit.
        for _ in 1..crate::policy::PAIRING_MAX_FAILURES {
            assert!(m.submit_csr(&req(&p.token), now).is_err());
        }
        let prepared = m.begin_approval(&p.id, now).unwrap();
        m.complete_approval(prepared, now).unwrap();
        for _ in 0..crate::policy::PAIRING_MAX_FAILURES {
            let unauthorized = Some(PairingError::Unauthorized);
            assert_eq!(m.status(&p.id, &wrong, now).err(), unauthorized);
            assert_eq!(m.submit_csr(&req(&wrong), now).err(), unauthorized);
            let replay = m.submit_csr(&req(&p.token), now).err();
            assert_eq!(replay, Some(PairingError::AlreadyUsed));
        }
        assert!(m.take_undelivered().is_empty());
        assert_eq!(p.status(&m, now).unwrap(), "approved");
    }

    /// Moving the PC clock back does not extend a session.
    #[test]
    fn clock_moved_back_does_not_extend_the_session() {
        let (m, now) = setup();
        let (p, device) = Phone::approved(&m, now);
        let id = m.active_session(now).unwrap();
        let earlier = now - Duration::hours(1);
        *m.mono_skip.lock().unwrap() =
            crate::policy::PAIRING_TTL - std::time::Duration::from_secs(5);
        assert!(m.is_listening(id, earlier));
        *m.mono_skip.lock().unwrap() = crate::policy::PAIRING_TTL;
        assert_eq!(p.status(&m, earlier), Err(PairingError::Expired));
        assert!(!m.is_listening(id, earlier));
        assert_eq!(m.take_undelivered(), [device]);
    }

    /// An active session is never replaced, and an old id never closes a newer session.
    #[test]
    fn start_never_replaces_and_old_ids_never_close_a_session() {
        let (m, now) = setup();
        let a = m.start(now).unwrap();
        assert_eq!(m.start(now).err(), Some(PairingError::Active));
        assert_eq!(m.active_session(now), Some(a.session_id));
        m.close_session(a.session_id, now).unwrap();
        let b = m.start(now).unwrap();
        assert_eq!(
            m.close_session(a.session_id, now),
            Err(PairingError::NotFound)
        );
        assert!(!m.is_listening(a.session_id, now));
        assert!(m.is_listening(b.session_id, now));
        // An expired session does not block a new one.
        m.start(now + crate::policy::PAIRING_TTL).unwrap();
    }

    /// A failed durable write can be retried if nothing was written, and is final otherwise.
    /// A session closed, replaced or expired during the write never delivers the certificate.
    #[test]
    fn aborted_or_overtaken_approval_never_delivers() {
        let (m, now) = setup();
        let phone = Phone::pending(&m, now);
        let p = m.begin_approval(&phone.id, now).unwrap();
        m.abort_approval(p, true);
        assert!(m.pending(now).unwrap().sas.is_some());
        let p = m.begin_approval(&phone.id, now).unwrap();
        m.abort_approval(p, false);
        assert!(m.begin_approval(&phone.id, now).is_err());
        assert_eq!(phone.status(&m, now).unwrap(), "rejected");

        let phone = Phone::pending(&m, now);
        let p = m.begin_approval(&phone.id, now).unwrap();
        m.close();
        assert_eq!(
            m.complete_approval(p, now).err(),
            Some(PairingError::Closed)
        );

        let phone = Phone::pending(&m, now);
        let p = m.begin_approval(&phone.id, now).unwrap();
        fresh(&m, now);
        assert!(m.complete_approval(p, now).is_err());

        let phone = Phone::pending(&m, now);
        let p = m.begin_approval(&phone.id, now).unwrap();
        let end = now + crate::policy::PAIRING_TTL;
        assert_eq!(
            m.complete_approval(p, end).unwrap_err(),
            PairingError::Expired
        );
    }

    /// SEC-PAIR-01: token reuse rejected.
    #[test]
    fn sec_pair_01_token_reuse_rejected() {
        let (m, now) = setup();
        let t = fresh(&m, now);
        m.submit_csr(&req(&t.token), now).unwrap();
        assert_eq!(
            m.submit_csr(&req(&t.token), now).unwrap_err(),
            PairingError::AlreadyUsed
        );
    }

    /// SEC-PAIR-02: expired token rejected (120s).
    #[test]
    fn sec_pair_02_expired_token_rejected() {
        let (m, now) = setup();
        let t = fresh(&m, now);
        let later = now + Duration::seconds(120);
        assert_eq!(
            m.submit_csr(&req(&t.token), later).unwrap_err(),
            PairingError::Expired
        );
        assert_eq!(m.active_session(later), None);
        assert_eq!(
            m.submit_csr(&req(&t.token), now).unwrap_err(),
            PairingError::Closed
        );
    }

    /// SEC-PAIR-03: 5 replays of the token terminate the session; even the correct token then
    /// fails. SEC-DOS-04: wrong and malformed tokens, however many, are refused and end nothing.
    #[test]
    fn sec_pair_03_lockout_after_5_failures() {
        let (m, now) = setup();
        let t = fresh(&m, now);
        let wrong = b64url(&[0u8; 32]);
        for token in [wrong.as_str(), "short", ""] {
            for i in 0..crate::policy::PAIRING_MAX_FAILURES * 4 {
                assert_eq!(
                    m.submit_csr(&req(token), now).unwrap_err(),
                    PairingError::Unauthorized,
                    "{token:?}, attempt {i}"
                );
            }
        }
        assert_eq!(m.active_session(now), Some(t.session_id));
        m.submit_csr(&req(&t.token), now).unwrap();
        for i in 0..crate::policy::PAIRING_MAX_FAILURES {
            assert_eq!(
                m.submit_csr(&req(&t.token), now).unwrap_err(),
                PairingError::AlreadyUsed,
                "replay {i}"
            );
        }
        for token in [t.token.as_str(), wrong.as_str()] {
            assert_eq!(
                m.submit_csr(&req(token), now).unwrap_err(),
                PairingError::LockedOut
            );
        }
        assert_eq!(m.active_session(now), None);
    }

    /// SEC-PAIR-04: concurrent submissions with the valid token -> exactly one wins.
    #[test]
    fn sec_pair_04_concurrent_consumption_single_winner() {
        let (m, now) = setup();
        let m = Arc::new(m);
        let t = fresh(&m, now);
        let reqs: Vec<CsrRequest> = (0..16).map(|_| req(&t.token)).collect();
        let barrier = Arc::new(std::sync::Barrier::new(reqs.len()));
        let handles: Vec<_> = reqs
            .into_iter()
            .map(|r| {
                let m = m.clone();
                let b = barrier.clone();
                std::thread::spawn(move || {
                    b.wait();
                    m.submit_csr(&r, now)
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    }

    /// SEC-PAIR-08: no device is registered without PC approval; rejection is final.
    #[test]
    fn sec_pair_08_rejection_and_no_auto_approval() {
        let (m, now) = setup();
        // With and without an accepted reveal.
        for phone_at in [Phone::submit, Phone::pending] {
            let phone = phone_at(&m, now);
            m.reject(&phone.id, now).unwrap();
            // Neither the real id nor another one can be approved.
            for id in [phone.id.as_str(), "nope"] {
                assert_eq!(
                    m.begin_approval(id, now).err(),
                    Some(PairingError::NotPending)
                );
            }
            assert_eq!(phone.status(&m, now).unwrap(), "rejected");
            // After the rejection was delivered the session is closed for good.
            assert_closed(&m, &phone, now);
        }
    }

    /// The code authorizes an approval, so `{:?}` must not leak it into a log.
    #[test]
    fn debug_output_hides_the_code() {
        let (m, now) = setup();
        let p = Phone::submit(&m, now);
        assert!(format!("{:?}", m.pending(now)).contains("sas: None"));
        p.reveal(&m, now).unwrap();
        let view = m.pending(now).unwrap();
        let code = view.sas.clone().unwrap();
        for text in [format!("{view:?}"), format!("{view:#?}")] {
            assert!(!text.contains(code.as_str()), "{text}");
            assert!(text.contains("<redacted>"), "{text}");
            assert!(text.contains(&view.pairing_id), "{text}");
        }
    }

    /// Signing runs without the session mutex, so nothing has to wait for it. The request can
    /// already not be approved or rejected again. If signing fails, it is pending again, unless
    /// its session was closed meanwhile.
    #[test]
    fn signing_does_not_hold_the_session_mutex() {
        for fail in [false, true] {
            let (m, now) = setup();
            let p = Phone::pending(&m, now);
            let id = p.id.clone();
            m.set_sign_hook(Some(Arc::new(move |m| {
                assert!(m.session.try_lock().is_ok(), "signing holds the mutex");
                assert_eq!(m.reject(&id, now), Err(PairingError::NotPending));
                assert_eq!(m.pending(now), None);
                if fail {
                    return Err(PairingError::Internal);
                }
                Ok(())
            })));
            let prepared = m.begin_approval(&p.id, now);
            m.set_sign_hook(None);
            if fail {
                assert_eq!(prepared.err(), Some(PairingError::Internal));
                assert!(m.pending(now).unwrap().sas.is_some());
                assert!(m.begin_approval(&p.id, now).is_ok());
            } else {
                assert!(m.complete_approval(prepared.unwrap(), now).is_ok());
            }
        }
    }

    /// A11: whatever ends the session while its certificate is being signed, `begin_approval`
    /// fails, so the caller never gets a record to register. A failed signing does not reopen it
    /// either, and neither changes a session that replaced it.
    #[test]
    fn session_that_ends_during_signing_never_yields_a_registration() {
        for fail in [false, true] {
            for how in [
                "close",
                "cancel",
                "conflicting reveal",
                "lockout",
                "monotonic expiry",
                "replaced",
                "replaced and approving",
            ] {
                let (m, now) = setup();
                let p = Arc::new(Phone::pending(&m, now));
                let p2 = p.clone();
                let next = Arc::new(Mutex::new(None));
                let next2 = next.clone();
                m.set_sign_hook(Some(Arc::new(move |m| {
                    m.set_sign_hook(None);
                    match how {
                        "close" => m.close(),
                        "cancel" => {
                            let id = m.active_session(now).unwrap();
                            m.close_session(id, now).unwrap();
                        }
                        "conflicting reveal" => assert_eq!(
                            p2.reveal_other(m, now),
                            Err(PairingError::CommitmentMismatch)
                        ),
                        "lockout" => {
                            for _ in 0..crate::policy::PAIRING_MAX_FAILURES {
                                m.submit_csr(&req(&p2.token), now).unwrap_err();
                            }
                        }
                        // Nothing has noticed the expiry before the check after signing does.
                        "monotonic expiry" => {
                            *m.mono_skip.lock().unwrap() = crate::policy::PAIRING_TTL;
                        }
                        _ => {
                            let other = Phone::pending(m, now);
                            let begun = how == "replaced and approving";
                            let begun = begun.then(|| m.begin_approval(&other.id, now).unwrap());
                            *next2.lock().unwrap() = Some((other, begun));
                        }
                    }
                    if fail {
                        return Err(PairingError::Internal);
                    }
                    Ok(())
                })));
                let expected = match how {
                    "lockout" => PairingError::LockedOut,
                    "monotonic expiry" => PairingError::Expired,
                    _ => PairingError::Closed,
                };
                let result = m.begin_approval(&p.id, now);
                assert_eq!(
                    result.err(),
                    Some(expected),
                    "{how}, signing failed: {fail}"
                );
                match next.lock().unwrap().take() {
                    None => {
                        assert_eq!(m.active_session(now), None, "{how}");
                        assert_eq!(m.pending(now), None, "{how}");
                        assert!(m.begin_approval(&p.id, now).is_err(), "{how}");
                        // Whatever it was before, the failed signing must not have changed it.
                        let g = m.session.lock().unwrap();
                        let state = &g.as_ref().unwrap().state;
                        assert!(matches!(state, State::Approving { .. }), "{how}");
                    }
                    Some((other, None)) => {
                        assert_eq!(m.pending(now).unwrap().pairing_id, other.id);
                    }
                    Some((_, Some(begun))) => {
                        assert!(m.complete_approval(begun, now).is_ok());
                    }
                }
            }
        }
    }

    /// The approval itself is checked, not just its state: a late result of an approval that was
    /// retried does not touch the new one in the same session.
    #[test]
    fn each_approval_is_distinct_even_in_the_same_session() {
        let (m, now) = setup();
        let p = Phone::pending(&m, now);
        let first = m.begin_approval(&p.id, now).unwrap();
        let copy = |p: &PreparedApproval| PreparedApproval {
            approval: p.approval,
            record: p.record.clone(),
            cert_der: p.cert_der.clone(),
        };
        let (late, later) = (copy(&first), copy(&first));
        m.abort_approval(first, true);
        let second = m.begin_approval(&p.id, now).unwrap();
        let result = m.complete_approval(late, now);
        assert_eq!(result.err(), Some(PairingError::NotPending));
        m.abort_approval(later, false);
        assert!(m.complete_approval(second, now).is_ok());
    }

    /// The stored fingerprint is that of the key in the certificate that was issued, which is
    /// also the one the owner was shown.
    #[test]
    fn the_stored_fingerprint_is_that_of_the_issued_certificate() {
        let (m, now) = setup();
        let p = Phone::pending(&m, now);
        let shown = Seen::now(&m, now).fingerprint;
        let prepared = m.begin_approval(&p.id, now).unwrap();
        let of_cert = crate::fingerprint::cert_fingerprint(&prepared.cert_der).unwrap();
        assert_eq!(
            prepared.record.device_spki_fingerprint.as_deref(),
            Some(of_cert.as_str())
        );
        assert_eq!(of_cert, shown);
    }

    /// The expiry check after signing uses the time that has passed since, not the time of the
    /// request. The wall clock is checked too, so this holds without the monotonic clock.
    #[test]
    fn signing_that_outlasts_the_session_fails_on_the_wall_clock() {
        let (m, now) = setup();
        let p = Phone::pending(&m, now);
        m.set_sign_hook(Some(Arc::new(|_| {
            std::thread::sleep(std::time::Duration::from_millis(60));
            Ok(())
        })));
        // Less time is left than signing takes.
        let end = now + crate::policy::PAIRING_TTL;
        let result = m.begin_approval(&p.id, end - Duration::milliseconds(30));
        assert_eq!(result.err(), Some(PairingError::Expired));
    }

    #[test]
    fn status_requires_token() {
        let (m, now) = setup();
        let t = fresh(&m, now);
        let resp = m.submit_csr(&req(&t.token), now).unwrap();
        assert_eq!(
            m.status(&resp.pairing_id, &b64url(&[1u8; 32]), now)
                .unwrap_err(),
            PairingError::Unauthorized
        );
    }

    #[test]
    fn invalid_csr_does_not_consume_token() {
        let (m, now) = setup();
        let t = fresh(&m, now);
        let mut bad = req(&t.token);
        bad.csr_der = b64std(b"garbage");
        assert!(matches!(m.submit_csr(&bad, now), Err(PairingError::Csr(_))));
        m.submit_csr(&req(&t.token), now).unwrap();
    }

    #[test]
    fn malformed_commitment_does_not_consume_token() {
        let (m, now) = setup();
        let t = fresh(&m, now);
        let mut bad = req(&t.token);
        // Right length, but not canonical (unused bit set), then not base64url at all.
        for c in [format!("{}B", "A".repeat(42)), "+".repeat(43)] {
            bad.client_commitment = c;
            assert_eq!(m.submit_csr(&bad, now).unwrap_err(), PairingError::Invalid);
        }
        m.submit_csr(&req(&t.token), now).unwrap();
    }

    /// SEC-PAIR-10, bridge side: when the server nonce is generated, the token is already used
    /// up and the commitment is fixed. If the RNG fails there, the session ends.
    #[test]
    fn sec_pair_10_server_nonce_is_generated_after_the_commitment_is_stored() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (mut m, now) = setup();
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = calls.clone();
        m.nonce_hook = Some(Box::new(move |s| {
            seen.fetch_add(1, Ordering::SeqCst);
            assert_eq!(s.request.as_ref().unwrap().commitment, [7; 32]);
            assert!(matches!(s.state, State::Open), "nonce already chosen");
            Ok(())
        }));
        let t = fresh(&m, now);
        // Refused requests do not even generate a nonce.
        let mut bad = req(&t.token);
        bad.csr_der = b64std(b"garbage");
        assert!(m.submit_csr(&bad, now).is_err());
        assert!(m.submit_csr(&req(&b64url(&[0; 32])), now).is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let first = req(&t.token);
        let a = m.submit_csr(&first, now).unwrap();
        assert_eq!(
            m.submit_csr(&first, now).unwrap_err(),
            PairingError::AlreadyUsed
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1, "one nonce per session");

        // Identical device input in a new session gives another nonce (256 random bits).
        let t = fresh(&m, now);
        let again = CsrRequest {
            pairing_token: t.token.to_string(),
            ..first
        };
        assert_ne!(
            a.server_nonce,
            m.submit_csr(&again, now).unwrap().server_nonce
        );

        m.nonce_hook = Some(Box::new(|_| Err(RngError)));
        let t = fresh(&m, now);
        let r = req(&t.token);
        assert_eq!(m.submit_csr(&r, now).unwrap_err(), PairingError::Internal);
        assert_eq!(m.submit_csr(&r, now).unwrap_err(), PairingError::Closed);
        assert_eq!(m.active_session(now), None);
        assert_eq!(m.pending(now), None);
    }

    /// SEC-PAIR-10, PC side: a device that knows the server nonce cannot switch to another client
    /// nonce to get a code it likes. The first try ends the session.
    #[test]
    fn sec_pair_10_committed_device_cannot_reveal_another_nonce() {
        let (m, now) = setup();
        let p = Phone::submit(&m, now);
        // The device can compute the code for any nonce it wants...
        let mut wanted = p.nonce;
        wanted[0] ^= 0x80;
        let _ = compute_sas(
            &m.identity.bridge_id,
            &m.identity.server_spki_der(),
            &p.spki,
            &wanted,
            &p.server_nonce,
        );
        // ...but it cannot reveal that nonce, and it gets no second try, even with the right one.
        assert_eq!(
            p.send(&m, wanted, now),
            Err(PairingError::CommitmentMismatch)
        );
        assert_closed(&m, &p, now);
    }

    /// SEC-PAIR-10: the commitment only opens for this bridgeId, this server key and the key in
    /// the CSR. A commitment made for a fake bridge is useless here.
    #[test]
    fn sec_pair_10_commitment_for_other_bridge_or_key_is_rejected() {
        let (m, now) = setup();
        let other_id = "00000000-0000-4000-8000-000000000001";
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let other_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let spki = key.subject_public_key_info();
        let other_spki = other_key.subject_public_key_info();
        let server = m.identity.server_spki_der();
        let id = m.identity.bridge_id.as_str();
        let nonce = [5u8; 32];
        let run = |commitment: [u8; 32]| {
            let t = fresh(&m, now);
            let r = CsrRequest {
                csr_der: b64std(&make_csr(&key, "phone")),
                client_commitment: b64url(&commitment),
                ..req(&t.token)
            };
            let pairing_id = m.submit_csr(&r, now).unwrap().pairing_id;
            let res = m.reveal(&reveal_req(&pairing_id, &b64url(&nonce)), &t.token, now);
            (
                res,
                m.pending(now).and_then(|v| v.sas),
                m.active_session(now).is_some(),
            )
        };
        let (res, sas, active) = run(compute_commitment(id, &server, &spki, &nonce));
        assert!(res == ACK && sas.is_some() && active, "control");
        for (what, c) in [
            (
                "bridgeId",
                compute_commitment(other_id, &server, &spki, &nonce),
            ),
            (
                "server SPKI",
                compute_commitment(id, &other_spki, &spki, &nonce),
            ),
            (
                "device SPKI",
                compute_commitment(id, &server, &other_spki, &nonce),
            ),
        ] {
            let mismatch = Err(PairingError::CommitmentMismatch);
            assert_eq!(run(c), (mismatch, None, false), "{what}");
        }
    }

    /// SEC-PAIR-11: before the reveal there is no code, and approval is refused in the manager
    /// itself. The refusal changes nothing: the phone can still reveal.
    #[test]
    fn sec_pair_11_no_code_and_no_approval_before_the_reveal() {
        let (m, now) = setup();
        let p = Phone::submit(&m, now);
        let view = m.pending(now).unwrap();
        assert_eq!((view.pairing_id, view.sas), (p.id.clone(), None));
        assert_eq!(
            m.begin_approval(&p.id, now).err(),
            Some(PairingError::NotRevealed)
        );
        assert_eq!(p.status(&m, now).unwrap(), "awaiting_reveal");
        assert_eq!(p.reveal(&m, now), ACK);
        assert!(m.pending(now).unwrap().sas.is_some());
        assert!(m.begin_approval(&p.id, now).is_ok());
    }

    /// Malformed reveals, wrong pairing ids and wrong tokens neither reveal nor close, however
    /// many there are (SEC-DOS-04); the right reveal still works after them.
    #[test]
    fn reveal_input_errors_and_lockout() {
        let (m, now) = setup();
        let t = fresh(&m, now);
        let nonce = b64url(&[1; 32]);
        assert_eq!(
            m.reveal(&reveal_req("x", &nonce), &t.token, now),
            Err(PairingError::NotFound),
            "reveal before the CSR"
        );

        let p = Phone::submit(&m, now);
        let nonce = b64url(&p.nonce);
        let not_canonical = format!("{}B", "A".repeat(42));
        for _ in 0..crate::policy::PAIRING_MAX_FAILURES + 1 {
            for bad in ["", &nonce[1..], &format!("{nonce}="), &not_canonical] {
                assert_eq!(
                    m.reveal(&reveal_req(&p.id, bad), &p.token, now),
                    Err(PairingError::Invalid),
                    "{bad:?}"
                );
            }
            for id in ["", "x", "00000000-0000-4000-8000-000000000001"] {
                assert_eq!(
                    m.reveal(&reveal_req(id, &nonce), &p.token, now),
                    Err(PairingError::NotFound)
                );
            }
        }
        assert_eq!(p.status(&m, now).unwrap(), "awaiting_reveal");

        // Wrong tokens, with the right nonce.
        let wrong = b64url(&[0; 32]);
        for _ in 0..crate::policy::PAIRING_MAX_FAILURES + 1 {
            for token in ["", "short", &wrong] {
                assert_eq!(
                    m.reveal(&reveal_req(&p.id, &nonce), token, now),
                    Err(PairingError::Unauthorized)
                );
            }
        }
        assert_eq!(m.pending(now).unwrap().sas, None);
        assert_eq!(p.status(&m, now).unwrap(), "awaiting_reveal");
        assert_eq!(p.reveal(&m, now), ACK);
        assert!(m.pending(now).unwrap().sas.is_some());
        assert!(m.begin_approval(&p.id, now).is_ok());
    }

    /// The token stays single-use in every state, and replays count towards the lockout.
    #[test]
    fn token_replay_is_refused_after_commit_and_after_reveal() {
        let (m, now) = setup();
        let p = Phone::submit(&m, now);
        let replay = || m.submit_csr(&req(&p.token), now).err();
        assert_eq!(replay(), Some(PairingError::AlreadyUsed));
        assert_eq!(p.status(&m, now).unwrap(), "awaiting_reveal");
        assert_eq!(p.reveal(&m, now), ACK);
        let sas = m.pending(now).unwrap().sas;
        for _ in 0..3 {
            assert_eq!(replay(), Some(PairingError::AlreadyUsed));
            assert_eq!(m.pending(now).unwrap().sas, sas, "replay changed the code");
        }
        assert_eq!(replay(), Some(PairingError::AlreadyUsed));
        assert_eq!(replay(), Some(PairingError::LockedOut));
        assert_eq!(m.pending(now), None);
    }

    /// The 120-second limit covers the reveal and everything after it.
    #[test]
    fn expiry_ends_every_stage() {
        let (m, now) = setup();
        let end = now + crate::policy::PAIRING_TTL;
        let last = end - Duration::seconds(1);

        let p = Phone::submit(&m, now);
        assert_eq!(p.reveal(&m, last), ACK, "just in time");
        assert!(m.pending(last).is_some());
        assert_eq!(m.pending(end), None);
        assert_closed(&m, &p, now);

        let p = Phone::submit(&m, now);
        assert_eq!(p.reveal(&m, end), Err(PairingError::Expired));
        assert_closed(&m, &p, now);

        let p = Phone::pending(&m, now);
        assert_eq!(
            m.begin_approval(&p.id, end).err(),
            Some(PairingError::Expired)
        );
        assert_closed(&m, &p, now);

        let p = Phone::submit(&m, now);
        assert_eq!(m.reject(&p.id, end), Err(PairingError::Expired));
        assert_closed(&m, &p, now);
    }

    /// Repeating the accepted reveal gives the same answer in every state and never moves the
    /// state or changes the code.
    #[test]
    fn repeated_reveal_is_idempotent_in_every_state() {
        let (m, now) = setup();
        let p = Phone::pending(&m, now);
        let view = m.pending(now);
        assert_eq!(p.reveal(&m, now), ACK);
        assert_eq!(m.pending(now), view);

        let prepared = m.begin_approval(&p.id, now).unwrap();
        assert_eq!(p.reveal(&m, now), ACK);
        assert_eq!(m.pending(now), None, "went back to pending");
        assert_eq!(
            m.begin_approval(&p.id, now).err(),
            Some(PairingError::NotPending)
        );
        m.abort_approval(prepared, true);
        assert_eq!(p.reveal(&m, now), ACK);
        assert_eq!(m.pending(now), view, "a retry keeps the same code");

        let prepared = m.begin_approval(&p.id, now).unwrap();
        m.complete_approval(prepared, now).unwrap();
        assert_eq!(p.reveal(&m, now), ACK);
        assert_eq!(p.status(&m, now).unwrap(), "approved");
        assert_finished(&m, &p, now);

        let p = Phone::pending(&m, now);
        m.reject(&p.id, now).unwrap();
        assert_eq!(p.reveal(&m, now), ACK);
        assert_eq!(m.pending(now), None);
        assert_eq!(p.status(&m, now).unwrap(), "rejected");
    }

    /// A rejection before the reveal is final. The right value then produces no code and does
    /// not use up the outcome that `status` reports.
    #[test]
    fn reveal_after_early_rejection_is_refused() {
        let (m, now) = setup();
        let p = Phone::submit(&m, now);
        m.reject(&p.id, now).unwrap();
        for _ in 0..2 {
            assert_eq!(p.reveal(&m, now), Err(PairingError::Closed));
            assert_eq!(m.pending(now), None);
            assert!(m.begin_approval(&p.id, now).is_err());
        }
        assert_eq!(p.status(&m, now).unwrap(), "rejected");
    }

    /// A conflicting reveal closes the session in every state before the approval is complete.
    /// If an approval is in progress, neither completing nor aborting it gets around that.
    #[test]
    fn conflicting_reveal_closes_the_session_until_approval_is_complete() {
        let (m, now) = setup();
        let mismatch = Err(PairingError::CommitmentMismatch);

        let p = Phone::submit(&m, now);
        assert_eq!(p.reveal_other(&m, now), mismatch);
        assert_closed(&m, &p, now);

        let p = Phone::pending(&m, now);
        assert_eq!(p.reveal_other(&m, now), mismatch);
        assert_closed(&m, &p, now);

        for phone_at in [Phone::submit, Phone::pending] {
            let p = phone_at(&m, now);
            m.reject(&p.id, now).unwrap();
            assert_eq!(p.reveal_other(&m, now), mismatch);
            assert_closed(&m, &p, now);
        }

        let p = Phone::pending(&m, now);
        let prepared = m.begin_approval(&p.id, now).unwrap();
        assert_eq!(p.reveal_other(&m, now), mismatch);
        assert_eq!(
            m.complete_approval(prepared, now).err(),
            Some(PairingError::Closed)
        );
        assert_closed(&m, &p, now);

        for retry in [true, false] {
            let p = Phone::pending(&m, now);
            let prepared = m.begin_approval(&p.id, now).unwrap();
            assert_eq!(p.reveal_other(&m, now), mismatch);
            m.abort_approval(prepared, retry);
            assert_closed(&m, &p, now);
        }
    }

    /// After the approval is complete, conflicting reveals are refused, but they do not undo it
    /// or stop the certificate, no matter how many there are.
    #[test]
    fn conflicting_reveal_does_not_undo_a_completed_approval() {
        let (m, now) = setup();
        let p = Phone::pending(&m, now);
        let prepared = m.begin_approval(&p.id, now).unwrap();
        let rec = m.complete_approval(prepared, now).unwrap();
        for _ in 0..crate::policy::PAIRING_MAX_FAILURES + 1 {
            assert_eq!(
                p.reveal_other(&m, now),
                Err(PairingError::CommitmentMismatch)
            );
        }
        let st = m.status(&p.id, &p.token, now).unwrap();
        assert_eq!(st.status, "approved");
        assert_eq!(st.device_id, Some(rec.device_id));
        assert!(st.certificate_der.is_some());
        assert_finished(&m, &p, now);
    }

    /// A value or approval from an old session does nothing in the session that replaced it.
    #[test]
    fn reveal_from_a_replaced_session_is_refused() {
        let (m, now) = setup();
        let old = Phone::submit(&m, now);
        let new = Phone::submit(&m, now);
        assert_eq!(old.reveal(&m, now), Err(PairingError::Unauthorized));
        assert_eq!(
            m.reveal(&reveal_req(&old.id, &b64url(&old.nonce)), &new.token, now),
            Err(PairingError::NotFound)
        );
        assert_eq!(m.pending(now).unwrap().sas, None);
        assert_eq!(new.reveal(&m, now), ACK);
    }

    /// Runs both closures at the same time and returns both results.
    fn race<A: Send, B: Send>(
        a: impl FnOnce() -> A + Send,
        b: impl FnOnce() -> B + Send,
    ) -> (A, B) {
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                barrier.wait();
                a()
            });
            barrier.wait();
            let b = b();
            (first.join().unwrap(), b)
        })
    }

    const ROUNDS: usize = 30;

    #[test]
    fn concurrent_reveals_with_a_conflict_never_stay_approvable() {
        let (m, now) = setup();
        for _ in 0..ROUNDS {
            let p = Phone::submit(&m, now);
            let barrier = std::sync::Barrier::new(8);
            let results: Vec<_> = std::thread::scope(|scope| {
                let threads: Vec<_> = (0..8)
                    .map(|i| {
                        let (m, p, barrier) = (&m, &p, &barrier);
                        scope.spawn(move || {
                            barrier.wait();
                            if i % 4 == 0 {
                                p.reveal_other(m, now)
                            } else {
                                p.reveal(m, now)
                            }
                        })
                    })
                    .collect();
                threads.into_iter().map(|t| t.join().unwrap()).collect()
            });
            // The first conflicting value closes the session; everything after it finds it
            // closed, including the second conflicting value.
            let mismatch = Err(PairingError::CommitmentMismatch);
            assert_eq!(results.iter().filter(|r| **r == mismatch).count(), 1);
            let expected = |r: &_| *r == ACK || *r == mismatch || *r == Err(PairingError::Closed);
            assert!(results.iter().all(expected), "{results:?}");
            assert_closed(&m, &p, now);
        }
    }

    #[test]
    fn concurrent_identical_reveals_all_succeed() {
        let (m, now) = setup();
        for _ in 0..ROUNDS {
            let p = Phone::submit(&m, now);
            let (a, b) = race(|| p.reveal(&m, now), || p.reveal(&m, now));
            assert_eq!((a, b), (ACK, ACK));
            assert!(m.pending(now).unwrap().sas.is_some());
        }
    }

    #[test]
    fn reveal_racing_with_approval() {
        let (m, now) = setup();
        for _ in 0..ROUNDS {
            // The accepted reveal: approval works after it and is refused before it.
            let p = Phone::submit(&m, now);
            let (reveal, begin) = race(|| p.reveal(&m, now), || m.begin_approval(&p.id, now));
            assert_eq!(reveal, ACK);
            match begin {
                Ok(prepared) => drop(m.complete_approval(prepared, now).unwrap()),
                Err(e) => {
                    assert_eq!(e, PairingError::NotRevealed);
                    assert!(m.pending(now).unwrap().sas.is_some());
                }
            }

            // A conflicting reveal: either the approval completed first and stays, or it fails.
            // There is nothing in between.
            let p = Phone::pending(&m, now);
            let (reveal, done) = race(
                || p.reveal_other(&m, now),
                || {
                    let prepared = m.begin_approval(&p.id, now)?;
                    m.complete_approval(prepared, now)
                },
            );
            assert_eq!(reveal, Err(PairingError::CommitmentMismatch));
            match done {
                Ok(_) => assert_eq!(p.status(&m, now).unwrap(), "approved"),
                Err(e) => assert_eq!(e, PairingError::Closed),
            }
            assert_finished(&m, &p, now);
        }
    }

    #[test]
    fn reveal_racing_with_rejection_and_close() {
        let (m, now) = setup();
        for _ in 0..ROUNDS {
            let p = Phone::submit(&m, now);
            let (reveal, reject) = race(|| p.reveal(&m, now), || m.reject(&p.id, now));
            assert_eq!(reject, Ok(()), "both orders allow a rejection");
            assert!(reveal == ACK || reveal == Err(PairingError::Closed));
            assert_eq!(m.pending(now), None);
            assert!(m.begin_approval(&p.id, now).is_err());
            assert_eq!(p.status(&m, now).unwrap(), "rejected");

            // The emergency lock closes the session this way.
            let p = Phone::submit(&m, now);
            let (reveal, ()) = race(|| p.reveal(&m, now), || m.close());
            assert!(reveal == ACK || reveal == Err(PairingError::Closed));
            assert_closed(&m, &p, now);
        }
    }

    // ------------------------------------------------- what the owner was shown (A30.3 (f))

    /// What the owner sees now, kept as owned values.
    struct Seen {
        session_id: uuid::Uuid,
        pairing_id: String,
        sas: Zeroizing<String>,
        fingerprint: String,
        name: String,
        platform: String,
    }

    impl Seen {
        fn now(m: &PairingManager, now: OffsetDateTime) -> Self {
            let view = m.admin_view(now).unwrap();
            let r = view.request.unwrap();
            Self {
                session_id: view.session_id,
                pairing_id: r.pairing_id,
                sas: r.sas.unwrap(),
                fingerprint: r.device_spki_fingerprint,
                name: r.device_name,
                platform: r.platform,
            }
        }

        fn shown(&self) -> ShownApproval<'_> {
            ShownApproval {
                session_id: self.session_id,
                pairing_id: &self.pairing_id,
                sas: &self.sas,
                device_spki_fingerprint: &self.fingerprint,
                device_name: &self.name,
                platform: &self.platform,
            }
        }
    }

    /// Everything a refusal must leave as it was, the code included. The remaining time is left
    /// out, because it runs.
    fn snapshot(m: &PairingManager, now: OffsetDateTime) -> (Option<AdminPairing>, bool) {
        let view = m.admin_view(now).map(|mut v| {
            v.remaining_ms = 0;
            v
        });
        (view, sas_kept(m))
    }

    fn sas_kept(m: &PairingManager) -> bool {
        m.lock().as_ref().is_some_and(|s| s.sas.is_some())
    }

    fn phase(m: &PairingManager, now: OffsetDateTime) -> Option<SessionPhase> {
        m.admin_view(now).map(|v| v.phase)
    }

    fn current_session(m: &PairingManager, now: OffsetDateTime) -> uuid::Uuid {
        m.admin_view(now).unwrap().session_id
    }

    /// Each of the six fields is compared, under the mutex: any other value is refused, and
    /// nothing changes. With all of them right, the request is reserved, and then nothing else
    /// can approve or reject it.
    #[test]
    fn reserve_refuses_any_changed_field_and_changes_nothing() {
        let (m, now) = setup();
        let m = Arc::new(m);
        let p = Phone::pending(&m, now);
        let seen = Seen::now(&m, now);
        let right = seen.shown();
        let wrong_sas = if right.sas == "000000" {
            "000001"
        } else {
            "000000"
        };
        let other_pairing = uuid::Uuid::new_v4().to_string();
        let other_fingerprint = format!("{}0", seen.fingerprint);
        let cases = [
            (
                "sessionId",
                ShownApproval {
                    session_id: uuid::Uuid::new_v4(),
                    ..right
                },
            ),
            (
                "pairingId",
                ShownApproval {
                    pairing_id: &other_pairing,
                    ..right
                },
            ),
            (
                "sas",
                ShownApproval {
                    sas: wrong_sas,
                    ..right
                },
            ),
            (
                "sas length",
                ShownApproval {
                    sas: &right.sas[..5],
                    ..right
                },
            ),
            (
                "fingerprint",
                ShownApproval {
                    device_spki_fingerprint: &other_fingerprint,
                    ..right
                },
            ),
            (
                "name",
                ShownApproval {
                    device_name: "Pixel2",
                    ..right
                },
            ),
            (
                "platform",
                ShownApproval {
                    platform: "ios",
                    ..right
                },
            ),
        ];
        for (field, wrong) in cases {
            let before = snapshot(&m, now);
            let expected = match field {
                "sessionId" => NotShown::StaleSession,
                _ => NotShown::Changed,
            };
            let refusal = m.reserve_approval(&wrong, now).err();
            assert_eq!(refusal, Some(expected), "{field}");
            assert_eq!(snapshot(&m, now), before, "{field}");
            assert_eq!(phase(&m, now), Some(SessionPhase::Pending), "{field}");
            assert_eq!(p.status(&m, now).unwrap(), "pending_approval", "{field}");
        }
        let reserved = m.reserve_approval(&right, now).unwrap();
        assert_eq!(
            (reserved.session_id(), reserved.pairing_id()),
            (seen.session_id, seen.pairing_id.as_str())
        );
        assert_eq!(phase(&m, now), Some(SessionPhase::Approving));
        assert_eq!(m.pending(now), None);
        assert_eq!(m.reject(&p.id, now), Err(PairingError::NotPending));
        let again = m.reject_shown(seen.session_id, &seen.pairing_id, now);
        assert_eq!(again, Err(NotShown::Changed));
        let twice = m.reserve_approval(&right, now).err();
        assert_eq!(twice, Some(NotShown::Changed));
        let prepared = reserved.sign(now).unwrap();
        let record = m.complete_approval(prepared, now).unwrap();
        assert_eq!(
            (record.name.as_str(), record.platform.as_str()),
            ("Pixel", "android")
        );
    }

    /// A session change and an approval, in a fixed order each way: the change lands in the
    /// window right before the reservation takes the mutex, or right after the reservation.
    /// The approval either reserves exactly the pairing that was shown, or is refused. Nothing
    /// else is ever reserved, and a session that replaced it is left alone.
    #[test]
    fn reserve_racing_a_session_change_reserves_only_what_was_shown() {
        for change in ["cancel", "close", "replace", "reject", "conflicting reveal"] {
            for change_first in [true, false] {
                let (m, now) = setup();
                let m = Arc::new(m);
                let p = Arc::new(Phone::pending(&m, now));
                let seen = Seen::now(&m, now);
                let next = Arc::new(Mutex::new(None));
                let apply = {
                    let (p, next) = (p.clone(), next.clone());
                    move |m: &PairingManager| match change {
                        "cancel" => m.close_session(current_session(m, now), now).unwrap(),
                        "close" => m.close(),
                        "replace" => *next.lock().unwrap() = Some(Phone::pending(m, now)),
                        // Refused once the request is reserved.
                        "reject" => drop(m.reject(&p.id, now)),
                        _ => assert_eq!(
                            p.reveal_other(m, now),
                            Err(PairingError::CommitmentMismatch)
                        ),
                    }
                };
                let result = if change_first {
                    let apply = apply.clone();
                    m.set_reserve_hook(Some(Arc::new(move |m| {
                        apply(m);
                        Ok(())
                    })));
                    let result = m.reserve_approval(&seen.shown(), now);
                    m.set_reserve_hook(None);
                    result
                } else {
                    let result = m.reserve_approval(&seen.shown(), now);
                    apply(&m);
                    result
                };
                let case = format!("{change}, change first: {change_first}");
                match result {
                    Ok(reserved) => {
                        assert!(!change_first, "{case}: reserved after the change");
                        assert_eq!(
                            (reserved.session_id(), reserved.pairing_id()),
                            (seen.session_id, seen.pairing_id.as_str()),
                            "{case}"
                        );
                        let signed = reserved.sign(now);
                        // Only a rejection, which the reservation refused, leaves it approvable.
                        assert_eq!(signed.is_ok(), change == "reject", "{case}");
                        if let Ok(prepared) = signed {
                            m.complete_approval(prepared, now).unwrap();
                            assert_eq!(p.status(&m, now).unwrap(), "approved", "{case}");
                        }
                    }
                    Err(refusal) => {
                        assert!(change_first, "{case}: refused without a change");
                        let expected = match change {
                            "reject" => NotShown::Changed,
                            _ => NotShown::StaleSession,
                        };
                        assert_eq!(refusal, expected, "{case}");
                        let approving = phase(&m, now) == Some(SessionPhase::Approving);
                        assert!(!approving, "{case}");
                    }
                }
                // A session that replaced the shown one was not touched.
                if let Some(other) = next.lock().unwrap().take() {
                    let view = m.admin_view(now).unwrap();
                    assert_ne!(view.session_id, seen.session_id, "{case}");
                    assert_eq!(view.phase, SessionPhase::Pending, "{case}");
                    assert_eq!(view.request.unwrap().pairing_id, other.id, "{case}");
                    assert!(sas_kept(&m), "{case}");
                }
            }
        }
    }

    /// A reservation that is dropped before it was signed puts the request back to pending,
    /// with its code. It never reopens a session that ended meanwhile.
    #[test]
    fn a_dropped_reservation_is_released_and_never_reopens_a_session() {
        let (m, now) = setup();
        let m = Arc::new(m);
        let _p = Phone::pending(&m, now);
        let seen = Seen::now(&m, now);
        let before = snapshot(&m, now);

        // Never signed, like an approval task that never ran.
        drop(m.reserve_approval(&seen.shown(), now).unwrap());
        assert_eq!(snapshot(&m, now), before);

        // Signing panicked: the drop on the way out releases it.
        let reserved = m.reserve_approval(&seen.shown(), now).unwrap();
        m.set_sign_hook(Some(Arc::new(|_| panic!("signing panicked"))));
        let panicked =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| reserved.sign(now)));
        m.set_sign_hook(None);
        assert!(panicked.is_err());
        assert_eq!(snapshot(&m, now), before);

        // Signed: the reservation is used up; `abort_approval` decides from here.
        let reserved = m.reserve_approval(&seen.shown(), now).unwrap();
        let prepared = reserved.sign(now).unwrap();
        assert_eq!(phase(&m, now), Some(SessionPhase::Approving));
        m.abort_approval(prepared, true);
        assert_eq!(snapshot(&m, now), before);

        // The session ended while reserved: it stays ended, and its code is gone.
        let reserved = m.reserve_approval(&seen.shown(), now).unwrap();
        m.close_session(seen.session_id, now).unwrap();
        drop(reserved);
        assert_eq!(phase(&m, now), Some(SessionPhase::Ended));
        assert!(!sas_kept(&m));
        assert_eq!(m.active_session(now), None);
    }

    /// The code is kept while the request is pending or being approved, and wiped by every
    /// step that ends that.
    #[test]
    fn the_code_is_wiped_once_it_is_not_needed() {
        let ends = [
            "approved",
            "rejected",
            "rejected as shown",
            "cancelled",
            "closed",
            "expired",
            "locked out",
            "conflicting reveal",
            "not deliverable",
            "approval aborted",
            "replaced",
        ];
        for how in ends {
            let now = OffsetDateTime::now_utc();
            let id = Arc::new(BridgeIdentity::generate(&[], now).unwrap());
            let deliverable = Arc::new(std::sync::atomic::AtomicBool::new(true));
            let check = deliverable.clone();
            let check: DeliveryCheck = Box::new(move |_| check.load(Ordering::SeqCst));
            let m = Arc::new(manager(id, check));
            let p = Phone::pending(&m, now);
            assert!(sas_kept(&m), "{how}");
            let seen = Seen::now(&m, now);
            let signed = || {
                let reserved = m.reserve_approval(&seen.shown(), now).unwrap();
                assert!(sas_kept(&m), "{how}: kept while approving");
                reserved.sign(now).unwrap()
            };
            match how {
                "approved" => drop(m.complete_approval(signed(), now).unwrap()),
                "rejected" => m.reject(&p.id, now).unwrap(),
                "rejected as shown" => {
                    let session = seen.session_id;
                    m.reject_shown(session, &seen.pairing_id, now).unwrap();
                }
                "cancelled" => m.close_session(seen.session_id, now).unwrap(),
                "closed" => m.close(),
                // Wiped once the expiry is noticed, by any read.
                "expired" => {
                    *m.mono_skip.lock().unwrap() = crate::policy::PAIRING_TTL;
                    assert_eq!(phase(&m, now), Some(SessionPhase::Ended));
                }
                "locked out" => {
                    for _ in 0..crate::policy::PAIRING_MAX_FAILURES {
                        m.submit_csr(&req(&p.token), now).unwrap_err();
                    }
                }
                "conflicting reveal" => drop(p.reveal_other(&m, now).unwrap_err()),
                "not deliverable" => {
                    let prepared = signed();
                    deliverable.store(false, Ordering::SeqCst);
                    let result = m.complete_approval(prepared, now);
                    assert_eq!(result.err(), Some(PairingError::NotDeliverable));
                }
                "approval aborted" => m.abort_approval(signed(), false),
                _ => {
                    m.close();
                    drop(m.start(now).unwrap());
                }
            }
            assert!(!sas_kept(&m), "{how}");
            let view = m.admin_view(now).unwrap();
            assert!(view.request.is_none_or(|r| r.sas.is_none()), "{how}");
        }
    }

    /// `is_open` is true only for this session, only until a phone has used its token, and
    /// only while the session is alive (A31: the daemon forgets the QR when it turns false).
    #[test]
    fn is_open_only_until_the_token_is_used() {
        let (m, now) = setup();
        let ticket = fresh(&m, now);
        assert!(m.is_open(ticket.session_id, now));
        assert!(!m.is_open(uuid::Uuid::new_v4(), now));
        m.close();
        assert!(!m.is_open(ticket.session_id, now));
        let _phone = Phone::submit(&m, now);
        let session = m.active_session(now).unwrap();
        assert!(!m.is_open(session, now));
    }

    /// The admin view names each phase, with the request only while it can be shown, and the
    /// code only while pending.
    #[test]
    fn admin_view_shows_each_phase_from_one_read() {
        let (m, now) = setup();
        let m = Arc::new(m);
        assert_eq!(m.admin_view(now), None);
        let t = fresh(&m, now);
        let view = m.admin_view(now).unwrap();
        assert_eq!(
            (view.session_id, view.phase),
            (t.session_id, SessionPhase::Open)
        );
        let ttl = crate::policy::PAIRING_TTL.as_millis() as u64;
        assert!(view.remaining_ms > 0 && view.remaining_ms <= ttl);
        assert!(view.request.is_none());

        let p = Phone::submit(&m, now);
        let view = m.admin_view(now).unwrap();
        assert_eq!(view.phase, SessionPhase::AwaitingReveal);
        let r = view.request.unwrap();
        assert_eq!((r.pairing_id.as_str(), r.sas), (p.id.as_str(), None));

        assert_eq!(p.reveal(&m, now), ACK);
        let view = m.admin_view(now).unwrap();
        assert_eq!(view.phase, SessionPhase::Pending);
        let sas = view.request.unwrap().sas.unwrap();
        assert_eq!(Some(sas.clone()), m.pending(now).unwrap().sas);
        let debug = format!("{:?}", m.admin_view(now).unwrap());
        assert!(!debug.contains(sas.as_str()));

        let seen = Seen::now(&m, now);
        let reserved = m.reserve_approval(&seen.shown(), now).unwrap();
        let view = m.admin_view(now).unwrap();
        assert_eq!((view.phase, view.request), (SessionPhase::Approving, None));
        let prepared = reserved.sign(now).unwrap();
        m.complete_approval(prepared, now).unwrap();
        assert_eq!(phase(&m, now), Some(SessionPhase::ApprovedNotCollected));
        assert_eq!(p.status(&m, now).unwrap(), "approved");
        assert_eq!(phase(&m, now), Some(SessionPhase::ResultReturned));
        m.close();
        let view = m.admin_view(now).unwrap();
        assert_eq!((view.phase, view.remaining_ms), (SessionPhase::Ended, 0));

        let p = Phone::pending(&m, now);
        m.reject(&p.id, now).unwrap();
        assert_eq!(phase(&m, now), Some(SessionPhase::Rejected));
        assert_eq!(p.status(&m, now).unwrap(), "rejected");
        assert_eq!(phase(&m, now), Some(SessionPhase::Ended));
    }

    /// `reject_shown` rejects only the session and request named, in one step.
    #[test]
    fn reject_shown_rejects_only_what_was_shown() {
        let (m, now) = setup();
        let p = Phone::submit(&m, now);
        let session = current_session(&m, now);
        let before = snapshot(&m, now);
        let other = uuid::Uuid::new_v4();
        let stale = m.reject_shown(other, &p.id, now);
        assert_eq!(stale, Err(NotShown::StaleSession));
        let changed = m.reject_shown(session, "other", now);
        assert_eq!(changed, Err(NotShown::Changed));
        assert_eq!(snapshot(&m, now), before);
        assert_eq!(m.reject_shown(session, &p.id, now), Ok(()));
        assert_eq!(phase(&m, now), Some(SessionPhase::Rejected));
        let again = m.reject_shown(session, &p.id, now);
        assert_eq!(again, Err(NotShown::Changed));
        m.close();
        let ended = m.reject_shown(session, &p.id, now);
        assert_eq!(ended, Err(NotShown::StaleSession));
    }
}
