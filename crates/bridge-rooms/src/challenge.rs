//! Approval challenges and device approval-key signatures (design §3.7, §5.2, PROTOCOL §10.3).
//!
//! Key type: ECDSA P-256 for both the Android Keystore and the iOS Secure Enclave. The phone
//! registers the key as a DER SubjectPublicKeyInfo (`id-ecPublicKey` + `prime256v1`,
//! uncompressed point, exactly 91 bytes). A signature is ASN.1 DER `ECDSA-Sig-Value` over the
//! raw signing input with SHA-256 applied **once** (Android `SHA256withECDSA`, iOS
//! `.ecdsaSignatureMessageX962SHA256`), verified with ring `ECDSA_P256_SHA256_ASN1`.
//!
//! Signing input (`LP(x)` = u32 big-endian byte length || x, as in PROTOCOL §2.1):
//!
//! ```text
//! LP("agettalk-approve-v1") || LP(bridgeId) || LP(deviceId) || LP(challengeId) ||
//! LP(requestId) || LP(kind) || LP(roomId) || LP(sessionId) || LP(u64be(generation)) ||
//! LP(target) || LP(profileId) || LP(profileDigest[32]) || LP(cwd) || LP(keyId or "") ||
//! LP(keyFingerprint or "") || LP(hostKey or "") || LP(SHA-256(text)) || LP(nonce[32]) ||
//! LP(expiresAt)
//! ```
//!
//! `keyFingerprint` is the OpenSSH fingerprint (`SHA256:...`) of the public half of the
//! user's registered SSH key that `keyId` names (key authentication only, `ssh.connect` /
//! `db.connect` through a key-authenticated tunnel); empty otherwise. The phone shows it with
//! the approval (request §2A step 3), and a key replaced on the PC under the same `keyId` makes
//! every challenge issued before the replacement stale.
//!
//! `hostKey` is the OpenSSH fingerprint (`SHA256:...`) of the SSH server key that the session
//! verified against the PC's trusted keys (the SSH server itself, or the tunnel hop of a DB
//! room); empty for a DB room without a tunnel. The phone shows it with the approval.
//!
//! Strings are their UTF-8 bytes exactly as sent in `approval.challenge`; `expiresAt` is the
//! exact wire string. `profileDigest` ([`crate::profile::profile_digest`]) covers the whole
//! PC-registered profile, including the tunnel hop, `readOnly` and `authMethod`. A challenge
//! lives 30 s, is consumed by the first `approval.sign` **from its own device** that names it
//! (success or failure), and is refused if anything it binds has changed, including the
//! profile being edited or disabled.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bridge_protocol::validate::check_id;
use ring::digest::{SHA256, digest};
use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};

use crate::acl::{RoomAcl, RoomPermission};
use crate::clock::{Clock, SuspendDetector, format_rfc3339_ms};
use crate::error::RoomError;
use crate::profile::ProfileRegistry;
use crate::random;

pub const APPROVE_DOMAIN: &[u8] = b"agettalk-approve-v1";
pub const ENROLL_POP_DOMAIN: &[u8] = b"agettalk-approve-enroll-v1";
pub const ENROLL_CODE_DOMAIN: &[u8] = b"agettalk-approve-code-v1";
pub const CHALLENGE_TTL: Duration = Duration::from_secs(30);
pub const MAX_PENDING_PER_DEVICE: usize = 4;
pub const MAX_PENDING_TOTAL: usize = 64;
/// A device with this many failed `approval.sign` within [`FAILED_SIGN_WINDOW`] gets no new
/// challenge until the oldest failure leaves the window.
pub const MAX_FAILED_SIGNS_PER_DEVICE: usize = 8;
pub const FAILED_SIGN_WINDOW: Duration = Duration::from_secs(10 * 60);
/// Largest DER encoding of a P-256 ECDSA signature.
pub const MAX_SIGNATURE_DER_BYTES: usize = 72;
pub const MAX_TARGET_BYTES: usize = 512;
pub const MAX_CWD_BYTES: usize = 1024;
pub const MAX_COMMAND_TEXT_BYTES: usize = 16 * 1024;
/// DER SPKI header for an uncompressed P-256 key: SEQUENCE { SEQUENCE { id-ecPublicKey,
/// prime256v1 }, BIT STRING (66 bytes, 0 unused bits) }. Followed by `04 || X || Y`.
pub const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
pub const P256_SPKI_LEN: usize = 91;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeKind {
    SshConnect,
    SshExec,
    DbConnect,
    DbQuery,
    /// An unmasked DB result ("export", gaps L7/L8): `@c` SQL whose result keeps the values of
    /// sensitive columns. The same fields as [`ChallengeKind::DbQuery`]; its own kind, so that a
    /// signature for a masked query never releases unmasked values. Always signed, even for
    /// allow-listed SQL.
    DbExport,
    /// An allow answer to a CLI prompt of an AI room (AI-D4, PROTOCOL §11.5). The signing input
    /// is the same; its fields are filled as: `target` = the execution profile's name,
    /// `profileId`/`profileDigest` = the execution profile, `cwd` = the room's chosen folder,
    /// `text` = the prompt's `rawExcerpt`, `requestId` = the prompt's request id, `keyId` and
    /// `hostKey` empty.
    AiApprove,
    /// Approval of a delegated task (AI talk group P3, gated by
    /// [`crate::features::DELEGATION`]). Same signing input; fields: `target` = the target
    /// agent's name, `profileId`/`profileDigest` = its execution profile, `cwd` =
    /// `project:<name>` (never a path), `text` = delegation text v2
    /// ([`crate::tasks::delegation_text`], PROTOCOL §13.2): `[from @a · depth n · mode rw]`,
    /// `[instruction <bytes> bytes]`, the instruction's first bytes with every line prefixed by
    /// `> `, `[… <bytes> bytes · sha256:<hex>]` when it was cut, and `[action sha256:<hex>]`;
    /// `requestId` = the task id, `keyId`/`keyFingerprint`/`hostKey` empty.
    DelegationApprove,
    /// Approval of a schedule (P4, gated by [`crate::features::SCHEDULER`]). `text` = the
    /// normalized schedule JSON, a long instruction as prefix + SHA-256
    /// ([`crate::tasks::schedule_text`]); other fields as for `delegation.approve`.
    ScheduleApprove,
    /// The owner's answer to an agent's confirm request (P3, gated by
    /// [`crate::features::MCP_APPROVAL_REQUEST`]). `text` = the question, the allowed answers
    /// and the chosen answer ([`crate::tasks::confirm_text`]); other fields as for
    /// `delegation.approve`, with `target` = the asking agent.
    AgentConfirm,
    /// The owner allows the Bridge to type a saved login into an agent's browser (design
    /// `agent-browser.md` step 5, gated by [`crate::features::BROWSER_CREDENTIALS`]). `cwd` =
    /// `site:<siteId>`, `text` = [`crate::browser_cred::browser_credential_text`] (site, revision,
    /// label, origins, agent and the remembered scope; never a value); other fields as for
    /// `agent.confirm`.
    BrowserCredential,
}

impl ChallengeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ChallengeKind::SshConnect => "ssh.connect",
            ChallengeKind::SshExec => "ssh.exec",
            ChallengeKind::DbConnect => "db.connect",
            ChallengeKind::DbQuery => "db.query",
            ChallengeKind::DbExport => "db.export",
            ChallengeKind::AiApprove => "ai.approve",
            ChallengeKind::DelegationApprove => "delegation.approve",
            ChallengeKind::ScheduleApprove => "schedule.approve",
            ChallengeKind::AgentConfirm => "agent.confirm",
            ChallengeKind::BrowserCredential => "browser.credential",
        }
    }

    /// Room permission the signer must hold when the approval is consumed.
    pub fn required_permission(self) -> RoomPermission {
        match self {
            ChallengeKind::SshConnect | ChallengeKind::DbConnect => RoomPermission::Connect,
            ChallengeKind::SshExec
            | ChallengeKind::DbQuery
            | ChallengeKind::DbExport
            | ChallengeKind::AiApprove
            | ChallengeKind::DelegationApprove
            | ChallengeKind::ScheduleApprove
            | ChallengeKind::AgentConfirm
            | ChallengeKind::BrowserCredential => RoomPermission::Exec,
        }
    }

    /// The feature whose build gate must be on before this kind is issued (`None`: always).
    /// [`ChallengeBook::issue`] refuses a kind while its gate is off. Every gate is on since
    /// 2026-12-10 (owner decision); the gated kinds' cross-language vectors are `gatedVectors`
    /// of `docs/security/approve-v1-vectors.json`.
    pub fn build_gate(self) -> Option<crate::features::Feature> {
        use crate::features::Feature;
        match self {
            ChallengeKind::SshConnect
            | ChallengeKind::SshExec
            | ChallengeKind::DbConnect
            | ChallengeKind::DbQuery
            | ChallengeKind::DbExport
            | ChallengeKind::AiApprove => None,
            ChallengeKind::DelegationApprove => Some(Feature::Delegation),
            ChallengeKind::ScheduleApprove => Some(Feature::Scheduler),
            ChallengeKind::AgentConfirm => Some(Feature::McpApprovalRequest),
            ChallengeKind::BrowserCredential => Some(Feature::BrowserCredentials),
        }
    }

    /// Whether this build may issue the kind at all (see [`ChallengeKind::build_gate`]).
    pub fn issuable(self) -> bool {
        self.build_gate().is_none_or(crate::features::build_enabled)
    }
}

/// Where a challenge's profile digest is checked: the connection profiles (SSH/DB rooms) or the
/// execution profiles (AI rooms). `None`: missing, disabled or (execution profiles) not
/// approved, so every challenge bound to it is stale.
pub trait ProfileDigests {
    fn current_digest(&self, profile_id: &str) -> Option<[u8; 32]>;
}

impl ProfileDigests for ProfileRegistry {
    fn current_digest(&self, profile_id: &str) -> Option<[u8; 32]> {
        ProfileRegistry::current_digest(self, profile_id)
    }
}

impl ProfileDigests for crate::exec_profile::ExecProfileRegistry {
    fn current_digest(&self, profile_id: &str) -> Option<[u8; 32]> {
        crate::exec_profile::ExecProfileRegistry::current_digest(self, profile_id)
    }
}

/// Everything a challenge binds. At consumption the daemon rebuilds this from the live room,
/// session and command; any difference refuses the approval.
#[derive(Clone, PartialEq, Eq)]
pub struct ChallengeBinding {
    pub bridge_id: String,
    pub device_id: String,
    pub request_id: String,
    pub kind: ChallengeKind,
    pub room_id: String,
    pub session_id: String,
    pub generation: u64,
    /// `user@host:port` or `user@host:port/db` of the room's profile.
    pub target: String,
    /// The room's PC-registered connection profile.
    pub profile_id: String,
    /// [`crate::profile::ConnectionProfile::digest`] when the challenge was issued.
    pub profile_digest: [u8; 32],
    /// Managed cwd (SSH); empty for DB.
    pub cwd: String,
    pub key_id: Option<String>,
    /// OpenSSH fingerprint (`SHA256:...`) of the registered SSH key `key_id` names: its public
    /// half, readable without the passphrase. `Some` exactly when `key_id` is.
    pub key_fingerprint: Option<String>,
    /// OpenSSH fingerprint of the session's verified SSH host key (the server, or the tunnel
    /// hop of a DB room); `None` for a DB room without a tunnel.
    pub host_key: Option<String>,
    /// SHA-256 of the original command/SQL text (connect: of the empty string).
    pub text_digest: [u8; 32],
}

/// Longest host-key fingerprint bound in a challenge.
pub const MAX_HOST_KEY_BYTES: usize = 128;

impl std::fmt::Debug for ChallengeBinding {
    // The text digest is left out: short commands can be recovered from it (design §3.9).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChallengeBinding")
            .field("device_id", &self.device_id)
            .field("request_id", &self.request_id)
            .field("kind", &self.kind)
            .field("room_id", &self.room_id)
            .field("session_id", &self.session_id)
            .field("generation", &self.generation)
            .field("profile_id", &self.profile_id)
            .finish_non_exhaustive()
    }
}

/// Field-by-field comparison, listed explicitly so that a new field cannot be left unbound.
fn same_binding(a: &ChallengeBinding, b: &ChallengeBinding) -> bool {
    let ChallengeBinding {
        bridge_id,
        device_id,
        request_id,
        kind,
        room_id,
        session_id,
        generation,
        target,
        profile_id,
        profile_digest,
        cwd,
        key_id,
        key_fingerprint,
        host_key,
        text_digest,
    } = a;
    *bridge_id == b.bridge_id
        && *device_id == b.device_id
        && *request_id == b.request_id
        && *kind == b.kind
        && *room_id == b.room_id
        && *session_id == b.session_id
        && *generation == b.generation
        && *target == b.target
        && *profile_id == b.profile_id
        && *profile_digest == b.profile_digest
        && *cwd == b.cwd
        && *key_id == b.key_id
        && *key_fingerprint == b.key_fingerprint
        && *host_key == b.host_key
        && *text_digest == b.text_digest
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest(&SHA256, data).as_ref());
    out
}

/// `"sha256:" + lowercase hex`, the wire form of `textDigest`.
pub fn text_digest_hex(d: &[u8; 32]) -> String {
    let mut s = String::with_capacity(71);
    s.push_str("sha256:");
    for b in d {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub(crate) fn push_lp(out: &mut Vec<u8>, field: &[u8]) -> Result<(), RoomError> {
    let len = u32::try_from(field.len()).map_err(|_| RoomError::Invalid)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(field);
    Ok(())
}

/// The exact bytes the phone signs (see module docs).
pub fn signing_input(
    b: &ChallengeBinding,
    challenge_id: &str,
    nonce: &[u8; 32],
    expires_at: &str,
) -> Result<Vec<u8>, RoomError> {
    let mut out = Vec::with_capacity(512);
    push_lp(&mut out, APPROVE_DOMAIN)?;
    push_lp(&mut out, b.bridge_id.as_bytes())?;
    push_lp(&mut out, b.device_id.as_bytes())?;
    push_lp(&mut out, challenge_id.as_bytes())?;
    push_lp(&mut out, b.request_id.as_bytes())?;
    push_lp(&mut out, b.kind.as_str().as_bytes())?;
    push_lp(&mut out, b.room_id.as_bytes())?;
    push_lp(&mut out, b.session_id.as_bytes())?;
    push_lp(&mut out, &b.generation.to_be_bytes())?;
    push_lp(&mut out, b.target.as_bytes())?;
    push_lp(&mut out, b.profile_id.as_bytes())?;
    push_lp(&mut out, &b.profile_digest)?;
    push_lp(&mut out, b.cwd.as_bytes())?;
    push_lp(&mut out, b.key_id.as_deref().unwrap_or("").as_bytes())?;
    push_lp(
        &mut out,
        b.key_fingerprint.as_deref().unwrap_or("").as_bytes(),
    )?;
    push_lp(&mut out, b.host_key.as_deref().unwrap_or("").as_bytes())?;
    push_lp(&mut out, &b.text_digest)?;
    push_lp(&mut out, nonce)?;
    push_lp(&mut out, expires_at.as_bytes())?;
    Ok(out)
}

/// A registered approval public key (P-256 only).
#[derive(Clone, PartialEq, Eq)]
pub struct ApprovalPublicKey {
    spki: Vec<u8>,
}

impl std::fmt::Debug for ApprovalPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("ApprovalPublicKey")
            .field(&self.fingerprint())
            .finish()
    }
}

impl ApprovalPublicKey {
    /// Accept only the canonical 91-byte uncompressed P-256 SPKI. Whether the point is on the
    /// curve is proven by the proof-of-possession signature at enrollment.
    pub fn from_spki_der(der: &[u8]) -> Result<Self, RoomError> {
        if der.len() != P256_SPKI_LEN
            || der[..P256_SPKI_PREFIX.len()] != P256_SPKI_PREFIX
            || der[P256_SPKI_PREFIX.len()] != 0x04
        {
            return Err(RoomError::Invalid);
        }
        Ok(Self { spki: der.to_vec() })
    }

    pub fn spki_der(&self) -> &[u8] {
        &self.spki
    }

    /// `sha256:` + base64url(SHA-256(SPKI)), like `serverKeyFingerprint`.
    pub fn fingerprint(&self) -> String {
        format!("sha256:{}", URL_SAFE_NO_PAD.encode(sha256(&self.spki)))
    }

    fn verify(&self, message: &[u8], signature_der: &[u8]) -> Result<(), RoomError> {
        if signature_der.is_empty() || signature_der.len() > MAX_SIGNATURE_DER_BYTES {
            return Err(RoomError::ApprovalSignatureInvalid);
        }
        UnparsedPublicKey::new(
            &ECDSA_P256_SHA256_ASN1,
            &self.spki[P256_SPKI_PREFIX.len()..],
        )
        .verify(message, signature_der)
        .map_err(|_| RoomError::ApprovalSignatureInvalid)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalKeyStatus {
    /// Enrolled from the phone, waiting for the PC owner to compare the code.
    Pending,
    Approved,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalKeyRecord {
    pub device_id: String,
    pub key: ApprovalPublicKey,
    pub status: ApprovalKeyStatus,
}

/// `LP("agettalk-approve-enroll-v1") || LP(bridgeId) || LP(deviceId) || LP(spkiDer)`.
pub fn enrollment_pop_input(
    bridge_id: &str,
    device_id: &str,
    spki_der: &[u8],
) -> Result<Vec<u8>, RoomError> {
    let mut out = Vec::with_capacity(160);
    push_lp(&mut out, ENROLL_POP_DOMAIN)?;
    push_lp(&mut out, bridge_id.as_bytes())?;
    push_lp(&mut out, device_id.as_bytes())?;
    push_lp(&mut out, spki_der)?;
    Ok(out)
}

/// `approvalKey.enroll`: check the key format and the proof of possession. The result must be
/// stored as `Pending` until the PC owner approves it (design §2.2 B).
pub fn verify_enrollment(
    bridge_id: &str,
    device_id: &str,
    spki_der: &[u8],
    pop_signature_der: &[u8],
) -> Result<ApprovalKeyRecord, RoomError> {
    let key = ApprovalPublicKey::from_spki_der(spki_der)?;
    key.verify(
        &enrollment_pop_input(bridge_id, device_id, spki_der)?,
        pop_signature_der,
    )?;
    Ok(ApprovalKeyRecord {
        device_id: device_id.to_owned(),
        key,
        status: ApprovalKeyStatus::Pending,
    })
}

/// Six-digit code shown on both the PC and the phone before the PC approves an approval key.
/// `serverNonce` is generated by the Bridge after it has received the key, so a client cannot
/// grind keys for a matching code. Same `decimal6` as the pairing SAS.
pub fn enrollment_code(
    bridge_id: &str,
    device_id: &str,
    spki_der: &[u8],
    server_nonce: &[u8; 32],
) -> Result<String, RoomError> {
    let mut input = Vec::with_capacity(200);
    push_lp(&mut input, ENROLL_CODE_DOMAIN)?;
    push_lp(&mut input, bridge_id.as_bytes())?;
    push_lp(&mut input, device_id.as_bytes())?;
    push_lp(&mut input, spki_der)?;
    push_lp(&mut input, server_nonce)?;
    let h = sha256(&input);
    let mut first = [0u8; 8];
    first.copy_from_slice(&h[..8]);
    Ok(format!("{:06}", u64::from_be_bytes(first) % 1_000_000))
}

/// What the daemon needs to send `approval.challenge` (plus the binding and the text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedChallenge {
    pub challenge_id: String,
    pub nonce: [u8; 32],
    pub expires_at: String,
    pub deadline: Instant,
}

/// Proof that a challenge was verified and consumed. Only [`ChallengeBook`] creates it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedChallenge {
    challenge_id: String,
    request_id: String,
    device_id: String,
    room_id: String,
    session_id: String,
    generation: u64,
    kind: ChallengeKind,
    text_digest: [u8; 32],
}

impl ApprovedChallenge {
    pub fn challenge_id(&self) -> &str {
        &self.challenge_id
    }
    pub fn request_id(&self) -> &str {
        &self.request_id
    }
    pub fn device_id(&self) -> &str {
        &self.device_id
    }
    pub fn room_id(&self) -> &str {
        &self.room_id
    }
    pub fn session_id(&self) -> &str {
        &self.session_id
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn kind(&self) -> ChallengeKind {
        self.kind
    }
    pub fn text_digest(&self) -> [u8; 32] {
        self.text_digest
    }

    #[cfg(test)]
    pub(crate) fn for_test(device: &str, room: &str, session: &str, generation: u64) -> Self {
        Self {
            challenge_id: "ch-test".into(),
            request_id: "req-test".into(),
            device_id: device.into(),
            room_id: room.into(),
            session_id: session.into(),
            generation,
            kind: ChallengeKind::SshExec,
            text_digest: [0; 32],
        }
    }
}

struct Entry {
    binding: ChallengeBinding,
    nonce: [u8; 32],
    expires_at: String,
    deadline: Instant,
    /// Burned by a failed `approval.sign`. Still counts toward the caps until `deadline`.
    consumed: bool,
}

/// A successfully used challenge: removed from the caps, remembered until its deadline so a
/// replay gets `approval.already_consumed`.
struct Tombstone {
    device_id: String,
    deadline: Instant,
}

/// Outstanding challenges of one Bridge.
pub struct ChallengeBook {
    clock: Arc<dyn Clock>,
    entries: HashMap<String, Entry>,
    tombstones: HashMap<String, Tombstone>,
    /// Failed `approval.sign` times per device, within [`FAILED_SIGN_WINDOW`].
    failures: HashMap<String, Vec<Instant>>,
    suspend: SuspendDetector,
}

impl std::fmt::Debug for ChallengeBook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChallengeBook")
            .field("entries", &self.entries.len())
            .field("tombstones", &self.tombstones.len())
            .finish_non_exhaustive()
    }
}

fn check_free_text(s: &str, max: usize) -> Result<(), RoomError> {
    if s.len() > max || s.chars().any(char::is_control) {
        return Err(RoomError::Invalid);
    }
    Ok(())
}

impl ChallengeBook {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        let suspend = SuspendDetector::new(clock.as_ref());
        Self {
            clock,
            entries: HashMap::new(),
            tombstones: HashMap::new(),
            failures: HashMap::new(),
            suspend,
        }
    }

    /// After a suspend (wall time ran far ahead of monotonic time) every outstanding
    /// challenge is expired: its 30 s may have passed in real time.
    fn check_suspend(&mut self, now: Instant) {
        if self.suspend.check(self.clock.as_ref()) {
            for e in self.entries.values_mut() {
                e.deadline = e.deadline.min(now);
            }
        }
    }

    fn prune(&mut self, now: Instant) {
        self.entries.retain(|_, e| now < e.deadline);
        self.tombstones.retain(|_, t| now < t.deadline);
        self.failures.retain(|_, v| {
            v.retain(|t| now < *t + FAILED_SIGN_WINDOW);
            !v.is_empty()
        });
    }

    /// Entries held by a device, pending **or burned by a failed sign**, until their deadline.
    /// So one device can never hold more than [`MAX_PENDING_PER_DEVICE`] of the global slots.
    fn held_by(&self, device_id: &str) -> usize {
        self.entries
            .values()
            .filter(|e| e.binding.device_id == device_id)
            .count()
    }

    fn recent_failures(&self, device_id: &str) -> usize {
        self.failures.get(device_id).map_or(0, Vec::len)
    }

    /// Issue a challenge for `binding`. `text` is the original command/SQL (empty for connect);
    /// it is not stored, only checked against `binding.text_digest`. The binding's profile
    /// must be enabled and its digest current.
    pub fn issue(
        &mut self,
        binding: ChallengeBinding,
        text: &str,
        profiles: &dyn ProfileDigests,
    ) -> Result<IssuedChallenge, RoomError> {
        if !binding.kind.issuable() {
            return Err(RoomError::NotImplemented);
        }
        for id in [
            &binding.bridge_id,
            &binding.device_id,
            &binding.request_id,
            &binding.room_id,
            &binding.session_id,
            &binding.profile_id,
        ] {
            check_id(id).map_err(|_| RoomError::Invalid)?;
        }
        if let Some(k) = &binding.key_id {
            check_id(k).map_err(|_| RoomError::Invalid)?;
        }
        check_free_text(&binding.target, MAX_TARGET_BYTES)?;
        if binding.target.is_empty() {
            return Err(RoomError::Invalid);
        }
        check_free_text(&binding.cwd, MAX_CWD_BYTES)?;
        if let Some(h) = &binding.host_key
            && (h.is_empty() || !h.bytes().all(|b| b.is_ascii_graphic()))
        {
            return Err(RoomError::Invalid);
        }
        check_free_text(
            binding.host_key.as_deref().unwrap_or(""),
            MAX_HOST_KEY_BYTES,
        )?;
        // The key's fingerprint comes with its id, and only then.
        match (&binding.key_id, &binding.key_fingerprint) {
            (Some(_), Some(fp)) => {
                if fp.is_empty()
                    || fp.len() > MAX_HOST_KEY_BYTES
                    || !fp.bytes().all(|b| b.is_ascii_graphic())
                {
                    return Err(RoomError::Invalid);
                }
            }
            (None, None) => {}
            _ => return Err(RoomError::Invalid),
        }
        if text.len() > MAX_COMMAND_TEXT_BYTES || sha256(text.as_bytes()) != binding.text_digest {
            return Err(RoomError::Invalid);
        }
        if profiles.current_digest(&binding.profile_id) != Some(binding.profile_digest) {
            return Err(RoomError::ApprovalStale);
        }
        let now = self.clock.now();
        self.check_suspend(now);
        self.prune(now);
        if self.held_by(&binding.device_id) >= MAX_PENDING_PER_DEVICE
            || self.recent_failures(&binding.device_id) >= MAX_FAILED_SIGNS_PER_DEVICE
            || self.entries.len() >= MAX_PENDING_TOTAL
        {
            return Err(RoomError::RateLimited);
        }
        let challenge_id = random::id("ch-")?;
        let nonce = random::bytes32()?;
        let ttl_ms = u64::try_from(CHALLENGE_TTL.as_millis()).map_err(|_| RoomError::Internal)?;
        let expires_at = format_rfc3339_ms(self.clock.unix_ms().saturating_add(ttl_ms));
        let deadline = now + CHALLENGE_TTL;
        self.entries.insert(
            challenge_id.clone(),
            Entry {
                binding,
                nonce,
                expires_at: expires_at.clone(),
                deadline,
                consumed: false,
            },
        );
        Ok(IssuedChallenge {
            challenge_id,
            nonce,
            expires_at,
            deadline,
        })
    }

    /// `approval.sign`.
    ///
    /// 1. The challenge must exist **for this principal**. A challenge of another device is
    ///    reported as `approval.not_found` and is left untouched (a foreign device cannot burn
    ///    it or learn that it exists).
    /// 2. From here the first attempt consumes it whatever the result, so a failed signature
    ///    cannot be retried. A successful one is removed and tombstoned; a failed one keeps
    ///    counting toward the caps until its deadline, and (unless it merely expired) counts as
    ///    a failed sign for the device.
    ///
    /// - `principal_device_id`: the TLS principal of the connection that sent the signature.
    /// - `key`: the approval key registered for that device, if any.
    /// - `current`: the binding rebuilt from the live room, session, command and profile.
    /// - `profiles`: the live registry; a disabled or edited profile makes the challenge stale
    ///   even if `current` was built from old data.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_and_consume(
        &mut self,
        challenge_id: &str,
        principal_device_id: &str,
        signature_der: &[u8],
        key: Option<&ApprovalKeyRecord>,
        current: &ChallengeBinding,
        acl: &RoomAcl,
        profiles: &dyn ProfileDigests,
    ) -> Result<ApprovedChallenge, RoomError> {
        let now = self.clock.now();
        self.check_suspend(now);
        if let Some(t) = self.tombstones.get(challenge_id) {
            return if t.device_id == principal_device_id {
                Err(RoomError::ApprovalAlreadyConsumed)
            } else {
                Err(RoomError::ApprovalNotFound)
            };
        }
        let entry = self
            .entries
            .get_mut(challenge_id)
            .ok_or(RoomError::ApprovalNotFound)?;
        if entry.binding.device_id != principal_device_id {
            return Err(RoomError::ApprovalNotFound);
        }
        if entry.consumed {
            return Err(RoomError::ApprovalAlreadyConsumed);
        }
        entry.consumed = true;
        let result = Self::check_entry(
            entry,
            now,
            challenge_id,
            principal_device_id,
            signature_der,
            key,
            current,
            acl,
            profiles,
        );
        match &result {
            Ok(_) => {
                let deadline = entry.deadline;
                self.entries.remove(challenge_id);
                self.tombstones.insert(
                    challenge_id.to_owned(),
                    Tombstone {
                        device_id: principal_device_id.to_owned(),
                        deadline,
                    },
                );
            }
            Err(RoomError::ApprovalExpired) => {}
            Err(_) => {
                let v = self
                    .failures
                    .entry(principal_device_id.to_owned())
                    .or_default();
                v.push(now);
                // Only the count within the window matters; keep the vector bounded.
                if v.len() > MAX_FAILED_SIGNS_PER_DEVICE {
                    v.remove(0);
                }
            }
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn check_entry(
        entry: &Entry,
        now: Instant,
        challenge_id: &str,
        principal_device_id: &str,
        signature_der: &[u8],
        key: Option<&ApprovalKeyRecord>,
        current: &ChallengeBinding,
        acl: &RoomAcl,
        profiles: &dyn ProfileDigests,
    ) -> Result<ApprovedChallenge, RoomError> {
        if now >= entry.deadline {
            return Err(RoomError::ApprovalExpired);
        }
        let record = key.ok_or(RoomError::ApprovalKeyNotEnrolled)?;
        if record.device_id != principal_device_id {
            return Err(RoomError::ApprovalKeyNotEnrolled);
        }
        match record.status {
            ApprovalKeyStatus::Approved => {}
            ApprovalKeyStatus::Pending | ApprovalKeyStatus::Disabled => {
                return Err(RoomError::ApprovalKeyNotEnrolled);
            }
        }
        let message = signing_input(
            &entry.binding,
            challenge_id,
            &entry.nonce,
            &entry.expires_at,
        )?;
        record.key.verify(&message, signature_der)?;
        if !same_binding(&entry.binding, current) {
            return Err(RoomError::ApprovalStale);
        }
        if profiles.current_digest(&entry.binding.profile_id) != Some(entry.binding.profile_digest)
        {
            return Err(RoomError::ApprovalStale);
        }
        if acl.room_id() != entry.binding.room_id {
            return Err(RoomError::ApprovalStale);
        }
        acl.require(
            principal_device_id,
            entry.binding.kind.required_permission(),
        )?;
        Ok(ApprovedChallenge {
            challenge_id: challenge_id.to_owned(),
            request_id: entry.binding.request_id.clone(),
            device_id: entry.binding.device_id.clone(),
            room_id: entry.binding.room_id.clone(),
            session_id: entry.binding.session_id.clone(),
            generation: entry.binding.generation,
            kind: entry.binding.kind,
            text_digest: entry.binding.text_digest,
        })
    }

    /// The command was cancelled, or the phone declined: drop the challenge.
    pub fn cancel(&mut self, challenge_id: &str) {
        self.entries.remove(challenge_id);
    }

    /// Room deleted, session ended or generation changed.
    pub fn invalidate_room(&mut self, room_id: &str) {
        self.entries.retain(|_, e| e.binding.room_id != room_id);
    }

    /// Device revoked, emergency lock or approval key changed.
    pub fn invalidate_device(&mut self, device_id: &str) {
        self.entries.retain(|_, e| e.binding.device_id != device_id);
    }

    /// Emergency lock: every outstanding challenge, of every device.
    pub fn invalidate_all(&mut self) {
        self.entries.clear();
    }

    /// Profile edited or disabled on the PC. (Verification re-checks the digest anyway.)
    pub fn invalidate_profile(&mut self, profile_id: &str) {
        self.entries
            .retain(|_, e| e.binding.profile_id != profile_id);
    }

    /// Whether this challenge can still be answered with anything but `approval.not_found`:
    /// pending, burned by a failed signature, or used (remembered for `already_consumed`), and
    /// not past its deadline. The daemon forgets its own notes about the others.
    pub fn is_known(&self, challenge_id: &str) -> bool {
        let now = self.clock.now();
        self.entries
            .get(challenge_id)
            .is_some_and(|e| now < e.deadline)
            || self
                .tombstones
                .get(challenge_id)
                .is_some_and(|t| now < t.deadline)
    }

    /// Challenges still waiting for a signature.
    pub fn pending_count(&self) -> usize {
        self.entries.values().filter(|e| !e.consumed).count()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use crate::profile::ProfileSpec;
    use crate::room::{AuthMethod, Endpoint, EnvLabel, RoomKind, RoomTarget};
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

    pub(crate) struct TestKey {
        pair: EcdsaKeyPair,
        rng: SystemRandom,
    }

    impl TestKey {
        pub(crate) fn new() -> Self {
            let rng = SystemRandom::new();
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
            let pair =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
                    .unwrap();
            Self { pair, rng }
        }

        pub(crate) fn spki(&self) -> Vec<u8> {
            let mut v = P256_SPKI_PREFIX.to_vec();
            v.extend_from_slice(self.pair.public_key().as_ref());
            v
        }

        pub(crate) fn sign(&self, msg: &[u8]) -> Vec<u8> {
            self.pair.sign(&self.rng, msg).unwrap().as_ref().to_vec()
        }

        fn record(&self, device: &str) -> ApprovalKeyRecord {
            ApprovalKeyRecord {
                device_id: device.into(),
                key: ApprovalPublicKey::from_spki_der(&self.spki()).unwrap(),
                status: ApprovalKeyStatus::Approved,
            }
        }
    }

    const TEXT: &str = "rm -rf /tmp/x";

    pub(crate) fn test_profile() -> ProfileSpec {
        ProfileSpec {
            kind: RoomKind::Ssh,
            env_label: EnvLabel::Production,
            target: RoomTarget::Ssh(Endpoint::new("support", "host.example", 22).unwrap()),
            auth_method: AuthMethod::Password,
            key_id: None,
            read_only: false,
            registered_logs: Vec::new(),
            db_channel_binding: Default::default(),
            db_tls: None,
        }
    }

    /// Registry with profile `prof-1` = `support@host.example:22`.
    pub(crate) fn registry() -> ProfileRegistry {
        let mut reg = ProfileRegistry::new();
        reg.restore("prof-1", test_profile(), true).unwrap();
        reg
    }

    fn binding() -> ChallengeBinding {
        ChallengeBinding {
            bridge_id: "00000000-0000-4000-8000-000000000001".into(),
            device_id: "dev-a".into(),
            request_id: "req-1".into(),
            kind: ChallengeKind::SshExec,
            room_id: "room-1".into(),
            session_id: "sess-1".into(),
            generation: 3,
            target: "support@host.example:22".into(),
            profile_id: "prof-1".into(),
            profile_digest: registry().current_digest("prof-1").unwrap(),
            cwd: "/home/test".into(),
            key_id: None,
            key_fingerprint: None,
            host_key: Some(VECTOR_HOST_KEY.into()),
            text_digest: sha256(TEXT.as_bytes()),
        }
    }

    fn binding_for(device: &str) -> ChallengeBinding {
        let mut b = binding();
        b.device_id = device.into();
        b
    }

    struct Fx {
        clock: Arc<ManualClock>,
        book: ChallengeBook,
        key: TestKey,
        record: ApprovalKeyRecord,
        acl: RoomAcl,
        reg: ProfileRegistry,
        issued: IssuedChallenge,
    }

    fn fx() -> Fx {
        let clock = Arc::new(ManualClock::new(1_796_169_600_000));
        let mut book = ChallengeBook::new(clock.clone());
        let key = TestKey::new();
        let record = key.record("dev-a");
        let acl = RoomAcl::for_creator("room-1", "dev-a").unwrap();
        let reg = registry();
        let issued = book.issue(binding(), TEXT, &reg).unwrap();
        Fx {
            clock,
            book,
            key,
            record,
            acl,
            reg,
            issued,
        }
    }

    impl Fx {
        fn sign_over(&self, b: &ChallengeBinding) -> Vec<u8> {
            self.sign_for(&self.issued, b)
        }

        fn sign_for(&self, issued: &IssuedChallenge, b: &ChallengeBinding) -> Vec<u8> {
            self.key.sign(
                &signing_input(b, &issued.challenge_id, &issued.nonce, &issued.expires_at).unwrap(),
            )
        }

        fn submit_as(
            &mut self,
            principal: &str,
            sig: &[u8],
            current: &ChallengeBinding,
        ) -> Result<ApprovedChallenge, RoomError> {
            let id = self.issued.challenge_id.clone();
            self.book.verify_and_consume(
                &id,
                principal,
                sig,
                Some(&self.record),
                current,
                &self.acl,
                &self.reg,
            )
        }

        fn submit(
            &mut self,
            sig: &[u8],
            current: &ChallengeBinding,
        ) -> Result<ApprovedChallenge, RoomError> {
            self.submit_as("dev-a", sig, current)
        }

        fn submit_id(&mut self, id: &str, sig: &[u8]) -> Result<ApprovedChallenge, RoomError> {
            self.book.verify_and_consume(
                id,
                "dev-a",
                sig,
                Some(&self.record),
                &binding(),
                &self.acl,
                &self.reg,
            )
        }
    }

    #[test]
    fn valid_signature_accepted_once() {
        let mut f = fx();
        assert_eq!(f.issued.expires_at, "2026-12-02T00:00:30.000Z");
        let sig = f.sign_over(&binding());
        let ok = f.submit(&sig, &binding()).unwrap();
        assert_eq!(ok.request_id(), "req-1");
        assert_eq!(ok.session_id(), "sess-1");
        assert_eq!(ok.kind(), ChallengeKind::SshExec);
    }

    #[test]
    fn challenge_replay_refused() {
        let mut f = fx();
        let sig = f.sign_over(&binding());
        f.submit(&sig, &binding()).unwrap();
        assert_eq!(
            f.submit(&sig, &binding()),
            Err(RoomError::ApprovalAlreadyConsumed)
        );
        assert_eq!(
            f.submit_as("dev-b", &sig, &binding()),
            Err(RoomError::ApprovalNotFound),
            "tombstone is private to its device"
        );
    }

    #[test]
    fn failed_attempt_burns_challenge() {
        let mut f = fx();
        assert_eq!(
            f.submit(&[0x30, 0x00], &binding()),
            Err(RoomError::ApprovalSignatureInvalid)
        );
        let sig = f.sign_over(&binding());
        assert_eq!(
            f.submit(&sig, &binding()),
            Err(RoomError::ApprovalAlreadyConsumed)
        );
    }

    #[test]
    fn principal_mismatch_does_not_burn() {
        let mut f = fx();
        let sig = f.sign_over(&binding());
        // Another device names dev-a's challenge: not found, and nothing is consumed.
        for _ in 0..3 {
            assert_eq!(
                f.submit_as("dev-b", &sig, &binding()),
                Err(RoomError::ApprovalNotFound)
            );
        }
        assert_eq!(f.book.pending_count(), 1);
        // The owner's correct signature still works.
        f.submit(&sig, &binding()).unwrap();
    }

    #[test]
    fn right_device_wrong_signature_burns() {
        let mut f = fx();
        let mut bad = f.sign_over(&binding());
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert_eq!(
            f.submit(&bad, &binding()),
            Err(RoomError::ApprovalSignatureInvalid)
        );
        assert_eq!(f.book.pending_count(), 0);
        let sig = f.sign_over(&binding());
        assert_eq!(
            f.submit(&sig, &binding()),
            Err(RoomError::ApprovalAlreadyConsumed)
        );
    }

    #[test]
    fn challenge_expired_refused() {
        let mut f = fx();
        let sig = f.sign_over(&binding());
        f.clock.advance(CHALLENGE_TTL);
        assert_eq!(f.submit(&sig, &binding()), Err(RoomError::ApprovalExpired));
    }

    #[test]
    fn suspend_expires_challenges() {
        let mut f = fx();
        let sig = f.sign_over(&binding());
        // The PC slept for an hour; the monotonic clock did not move.
        f.clock.advance_wall_only(Duration::from_secs(3600));
        assert_eq!(f.submit(&sig, &binding()), Err(RoomError::ApprovalExpired));
    }

    #[test]
    fn challenge_wrong_signature_refused() {
        let mut f = fx();
        let mut sig = f.sign_over(&binding());
        let last = sig.len() - 1;
        sig[last] ^= 1;
        assert_eq!(
            f.submit(&sig, &binding()),
            Err(RoomError::ApprovalSignatureInvalid)
        );
        let mut f = fx();
        assert_eq!(
            f.submit(&[0u8; 80], &binding()),
            Err(RoomError::ApprovalSignatureInvalid)
        );
    }

    #[test]
    fn challenge_wrong_key_refused() {
        let mut f = fx();
        let other = TestKey::new();
        let sig = other.sign(
            &signing_input(
                &binding(),
                &f.issued.challenge_id,
                &f.issued.nonce,
                &f.issued.expires_at,
            )
            .unwrap(),
        );
        assert_eq!(
            f.submit(&sig, &binding()),
            Err(RoomError::ApprovalSignatureInvalid)
        );
    }

    #[test]
    fn unapproved_or_foreign_key_refused() {
        for status in [ApprovalKeyStatus::Pending, ApprovalKeyStatus::Disabled] {
            let mut f = fx();
            f.record.status = status;
            let sig = f.sign_over(&binding());
            assert_eq!(
                f.submit(&sig, &binding()),
                Err(RoomError::ApprovalKeyNotEnrolled)
            );
        }
        let mut f = fx();
        f.record.device_id = "dev-b".into();
        let sig = f.sign_over(&binding());
        assert_eq!(
            f.submit(&sig, &binding()),
            Err(RoomError::ApprovalKeyNotEnrolled)
        );
        let mut f = fx();
        let sig = f.sign_over(&binding());
        let id = f.issued.challenge_id.clone();
        assert_eq!(
            f.book
                .verify_and_consume(&id, "dev-a", &sig, None, &binding(), &f.acl, &f.reg),
            Err(RoomError::ApprovalKeyNotEnrolled)
        );
    }

    #[test]
    fn acl_checked_at_consumption() {
        let mut f = fx();
        f.acl.revoke("dev-a", RoomPermission::Exec);
        let sig = f.sign_over(&binding());
        assert_eq!(f.submit(&sig, &binding()), Err(RoomError::PermDenied));
    }

    #[test]
    fn profile_changed_or_disabled_after_issue_is_stale() {
        let mut f = fx();
        let sig = f.sign_over(&binding());
        let mut edited = test_profile();
        edited.auth_method = AuthMethod::KeyboardInteractive;
        f.reg.update("prof-1", edited).unwrap();
        // `current` still carries the old digest: the registry check catches it.
        assert_eq!(f.submit(&sig, &binding()), Err(RoomError::ApprovalStale));

        let mut f = fx();
        let sig = f.sign_over(&binding());
        f.reg.disable("prof-1").unwrap();
        assert_eq!(f.submit(&sig, &binding()), Err(RoomError::ApprovalStale));

        let mut f = fx();
        f.reg.disable("prof-1").unwrap();
        assert_eq!(
            f.book.issue(binding(), TEXT, &f.reg).unwrap_err(),
            RoomError::ApprovalStale
        );
    }

    /// One test per bound field: (a) the phone signed a different value -> bad signature;
    /// (b) the live value changed since issue -> stale. Both refuse.
    macro_rules! bound_field_tests {
        ($($name:ident: $mutate:expr;)*) => {$(
            #[test]
            fn $name() {
                let mutate: fn(&mut ChallengeBinding) = $mutate;
                let mut changed = binding();
                mutate(&mut changed);
                assert!(!same_binding(&changed, &binding()));

                let mut f = fx();
                let sig = f.sign_over(&changed);
                assert_eq!(
                    f.submit(&sig, &binding()),
                    Err(RoomError::ApprovalSignatureInvalid),
                    "signed over a changed field"
                );

                let mut f = fx();
                let sig = f.sign_over(&binding());
                assert_eq!(
                    f.submit(&sig, &changed),
                    Err(RoomError::ApprovalStale),
                    "live value changed"
                );
            }
        )*};
    }

    bound_field_tests! {
        bound_bridge_id: |b| b.bridge_id = "00000000-0000-4000-8000-000000000002".into();
        bound_device_id: |b| b.device_id = "dev-b".into();
        bound_request_id: |b| b.request_id = "req-2".into();
        bound_kind: |b| b.kind = ChallengeKind::DbQuery;
        bound_room_id: |b| b.room_id = "room-2".into();
        bound_session_id: |b| b.session_id = "sess-2".into();
        bound_generation: |b| b.generation = 4;
        bound_target: |b| b.target = "root@host.example:22".into();
        bound_profile_id: |b| b.profile_id = "prof-2".into();
        bound_profile_digest: |b| b.profile_digest = [9; 32];
        bound_cwd: |b| b.cwd = "/".into();
        bound_key_id: |b| {
            b.key_id = Some("key-1".into());
            b.key_fingerprint = Some(VECTOR_KEY_FINGERPRINT.into());
        };
        bound_host_key: |b| b.host_key = Some("SHA256:AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI".into());
        bound_host_key_absent: |b| b.host_key = None;
        bound_text_digest: |b| b.text_digest = sha256(b"rm -rf /");
    }

    /// L3: a key connection binds the SSH key's public fingerprint. A key replaced on the PC
    /// under the same id (new fingerprint) makes the approval stale; a phone that signed some
    /// other fingerprint is refused. A fingerprint without its key id (or the reverse) is never
    /// issued.
    #[test]
    fn key_fingerprint_is_bound() {
        let keyed = || {
            let mut b = binding();
            b.kind = ChallengeKind::SshConnect;
            b.key_id = Some("key-1".into());
            b.key_fingerprint = Some(VECTOR_KEY_FINGERPRINT.into());
            b
        };
        let replaced = || {
            let mut b = keyed();
            b.key_fingerprint = Some("SHA256:BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ".into());
            b
        };
        let issue = |f: &mut Fx| {
            f.issued = f.book.issue(keyed(), TEXT, &f.reg).unwrap();
        };
        let mut f = fx();
        issue(&mut f);
        let sig = f.sign_over(&keyed());
        assert!(f.submit(&sig, &keyed()).is_ok());

        let mut f = fx();
        issue(&mut f);
        let sig = f.sign_over(&keyed());
        assert_eq!(f.submit(&sig, &replaced()), Err(RoomError::ApprovalStale));

        let mut f = fx();
        issue(&mut f);
        let sig = f.sign_over(&replaced());
        assert_eq!(
            f.submit(&sig, &keyed()),
            Err(RoomError::ApprovalSignatureInvalid)
        );

        let mut f = fx();
        let mut half = keyed();
        half.key_fingerprint = None;
        assert_eq!(
            f.book.issue(half, TEXT, &f.reg).unwrap_err(),
            RoomError::Invalid
        );
        let mut half = binding();
        half.key_fingerprint = Some(VECTOR_KEY_FINGERPRINT.into());
        assert_eq!(
            f.book.issue(half, TEXT, &f.reg).unwrap_err(),
            RoomError::Invalid
        );
        let mut bad = keyed();
        bad.key_fingerprint = Some("SHA256:a b".into());
        assert_eq!(
            f.book.issue(bad, TEXT, &f.reg).unwrap_err(),
            RoomError::Invalid
        );
    }

    #[test]
    fn signature_over_other_challenge_id_nonce_or_expiry_refused() {
        let mut f = fx();
        let sig = f.key.sign(
            &signing_input(
                &binding(),
                "ch-other",
                &f.issued.nonce,
                &f.issued.expires_at,
            )
            .unwrap(),
        );
        assert_eq!(
            f.submit(&sig, &binding()),
            Err(RoomError::ApprovalSignatureInvalid)
        );
        let mut f = fx();
        let sig = f.key.sign(
            &signing_input(
                &binding(),
                &f.issued.challenge_id,
                &[0; 32],
                &f.issued.expires_at,
            )
            .unwrap(),
        );
        assert_eq!(
            f.submit(&sig, &binding()),
            Err(RoomError::ApprovalSignatureInvalid)
        );
        let mut f = fx();
        let sig = f.key.sign(
            &signing_input(
                &binding(),
                &f.issued.challenge_id,
                &f.issued.nonce,
                "2099-01-01T00:00:00.000Z",
            )
            .unwrap(),
        );
        assert_eq!(
            f.submit(&sig, &binding()),
            Err(RoomError::ApprovalSignatureInvalid)
        );
    }

    #[test]
    fn issue_limits_and_text_digest() {
        let clock = Arc::new(ManualClock::new(0));
        let mut book = ChallengeBook::new(clock.clone());
        let reg = registry();
        assert_eq!(
            book.issue(binding(), "other text", &reg).unwrap_err(),
            RoomError::Invalid
        );
        let mut b = binding();
        b.cwd = "/home/\n".into();
        assert_eq!(book.issue(b, TEXT, &reg).unwrap_err(), RoomError::Invalid);
        for _ in 0..MAX_PENDING_PER_DEVICE {
            book.issue(binding(), TEXT, &reg).unwrap();
        }
        assert_eq!(
            book.issue(binding(), TEXT, &reg).unwrap_err(),
            RoomError::RateLimited
        );
        clock.advance(CHALLENGE_TTL);
        book.issue(binding(), TEXT, &reg).unwrap();
        assert_eq!(book.pending_count(), 1);
        book.invalidate_device("dev-a");
        assert_eq!(book.pending_count(), 0);
    }

    /// A device that burns its challenges with bad signatures still holds those slots until
    /// their deadline, so it can never take more than its share of the global cap.
    #[test]
    fn burned_challenges_count_toward_device_cap() {
        let mut f = fx();
        let mut ids = vec![f.issued.challenge_id.clone()];
        for _ in 1..MAX_PENDING_PER_DEVICE {
            ids.push(f.book.issue(binding(), TEXT, &f.reg).unwrap().challenge_id);
        }
        for id in &ids {
            assert_eq!(
                f.submit_id(id, &[0x30, 0x00]),
                Err(RoomError::ApprovalSignatureInvalid)
            );
        }
        assert_eq!(f.book.pending_count(), 0);
        assert_eq!(
            f.book.issue(binding(), TEXT, &f.reg).unwrap_err(),
            RoomError::RateLimited,
            "burned entries still count"
        );
        // Other devices are unaffected.
        f.book.issue(binding_for("dev-b"), TEXT, &f.reg).unwrap();
        // Successful signs do not hold slots: they are tombstoned instead.
        f.clock.advance(CHALLENGE_TTL);
        for _ in 0..MAX_PENDING_PER_DEVICE + 1 {
            let issued = f.book.issue(binding(), TEXT, &f.reg).unwrap();
            let sig = f.sign_for(&issued, &binding());
            f.submit_id(&issued.challenge_id, &sig).unwrap();
            assert_eq!(
                f.submit_id(&issued.challenge_id, &sig),
                Err(RoomError::ApprovalAlreadyConsumed)
            );
        }
    }

    #[test]
    fn failed_signs_rate_limited_per_device() {
        let mut f = fx();
        assert_eq!(
            f.submit(&[0x30, 0x00], &binding()),
            Err(RoomError::ApprovalSignatureInvalid)
        );
        for _ in 1..MAX_FAILED_SIGNS_PER_DEVICE {
            f.clock.advance(CHALLENGE_TTL);
            let id = f.book.issue(binding(), TEXT, &f.reg).unwrap().challenge_id;
            assert!(f.submit_id(&id, &[0x30, 0x00]).is_err());
        }
        f.clock.advance(CHALLENGE_TTL);
        assert_eq!(
            f.book.issue(binding(), TEXT, &f.reg).unwrap_err(),
            RoomError::RateLimited
        );
        f.book.issue(binding_for("dev-b"), TEXT, &f.reg).unwrap();
        f.clock.advance(FAILED_SIGN_WINDOW);
        f.book.issue(binding(), TEXT, &f.reg).unwrap();
    }

    #[test]
    fn global_cap_holds() {
        let clock = Arc::new(ManualClock::new(0));
        let mut book = ChallengeBook::new(clock);
        let reg = registry();
        for d in 0..MAX_PENDING_TOTAL / MAX_PENDING_PER_DEVICE {
            for _ in 0..MAX_PENDING_PER_DEVICE {
                book.issue(binding_for(&format!("dev-{d}")), TEXT, &reg)
                    .unwrap();
            }
        }
        assert_eq!(
            book.issue(binding_for("dev-x"), TEXT, &reg).unwrap_err(),
            RoomError::RateLimited
        );
    }

    #[test]
    fn spki_strict() {
        let k = TestKey::new();
        let spki = k.spki();
        ApprovalPublicKey::from_spki_der(&spki).unwrap();
        let mut bad = spki.clone();
        bad[P256_SPKI_PREFIX.len()] = 0x02;
        assert!(ApprovalPublicKey::from_spki_der(&bad).is_err());
        assert!(ApprovalPublicKey::from_spki_der(&spki[..90]).is_err());
        let mut long = spki.clone();
        long.push(0);
        assert!(ApprovalPublicKey::from_spki_der(&long).is_err());
        let mut p384 = spki;
        p384[20] = 0x22;
        assert!(ApprovalPublicKey::from_spki_der(&p384).is_err());
    }

    #[test]
    fn enrollment_pop_and_code() {
        let bridge = "00000000-0000-4000-8000-000000000001";
        let k = TestKey::new();
        let spki = k.spki();
        let pop = k.sign(&enrollment_pop_input(bridge, "dev-a", &spki).unwrap());
        let rec = verify_enrollment(bridge, "dev-a", &spki, &pop).unwrap();
        assert_eq!(rec.status, ApprovalKeyStatus::Pending);
        assert_eq!(
            verify_enrollment(bridge, "dev-b", &spki, &pop).unwrap_err(),
            RoomError::ApprovalSignatureInvalid
        );
        let other = TestKey::new();
        let pop2 = other.sign(&enrollment_pop_input(bridge, "dev-a", &spki).unwrap());
        assert!(verify_enrollment(bridge, "dev-a", &spki, &pop2).is_err());
        let code = enrollment_code(bridge, "dev-a", &spki, &[7; 32]).unwrap();
        assert_eq!(code.len(), 6);
        assert_ne!(
            code,
            enrollment_code(bridge, "dev-a", &spki, &[8; 32]).unwrap(),
            "server nonce changes the code (fails with probability 1e-6)"
        );
    }

    /// Cross-language vector (PROTOCOL §10.3). Kotlin/Swift must produce the same bytes. The
    /// profile digest is opaque to the phone, so the vector uses a fixed `[0x02; 32]`.
    #[test]
    fn signing_input_vector() {
        let mut b = binding();
        b.profile_digest = [0x02; 32];
        let input = signing_input(
            &b,
            "ch-00112233445566778899aabbccddeeff",
            &[0x01; 32],
            "2026-12-02T00:00:30.000Z",
        )
        .unwrap();
        assert_eq!(&input[..4], &[0, 0, 0, 19]);
        assert_eq!(&input[4..23], b"agettalk-approve-v1");
        let hex: String = sha256(&input).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, VECTOR_SHA256);
        assert_eq!(input.len(), VECTOR_LEN);
        assert_eq!(
            text_digest_hex(&b.text_digest),
            "sha256:".to_owned() + VECTOR_TEXT_DIGEST
        );
    }

    /// The shared vector file (`docs/security/approve-v1-vectors.json`, S9): every kind, the
    /// existing ones pinned bit for bit, `ai.approve` with its field mapping (PROTOCOL §11.5).
    /// The values were made by a separate implementation; Kotlin, Swift and Dart read the same
    /// file (S10).
    #[test]
    fn signing_input_vectors_of_every_kind() {
        let doc: serde_json::Value = serde_json::from_str(include_str!(
            "../../../docs/security/approve-v1-vectors.json"
        ))
        .unwrap();
        assert_eq!(doc["format"], "approve-v1");
        let kinds = [
            ChallengeKind::SshConnect,
            ChallengeKind::SshExec,
            ChallengeKind::DbConnect,
            ChallengeKind::DbQuery,
            ChallengeKind::DbExport,
            ChallengeKind::AiApprove,
        ];
        // Every kind the daemon can issue must be in `kinds` (and so need a vector): this match
        // stops compiling when a kind is added without one. The gated kinds have their vectors
        // under `gatedVectors` (asserted by `tasks::tests::gated_kind_vectors`, through the Rust
        // text builders), not here. Their build gates are on since 2026-12-10 (owner decision),
        // so they are issuable; the phone signs them (Dart, Kotlin and Swift accept the kinds).
        let _every_kind_listed = |k: ChallengeKind| match k {
            ChallengeKind::SshConnect
            | ChallengeKind::SshExec
            | ChallengeKind::DbConnect
            | ChallengeKind::DbQuery
            | ChallengeKind::DbExport
            | ChallengeKind::AiApprove => (),
            ChallengeKind::DelegationApprove
            | ChallengeKind::ScheduleApprove
            | ChallengeKind::AgentConfirm => (),
            // Under `browserVectors` (`browser_cred::tests::browser_vectors`); gated off.
            ChallengeKind::BrowserCredential => (),
        };
        for k in GATED_KINDS {
            assert!(k.issuable(), "{} is built in", k.as_str());
        }
        let hex32 = |s: &serde_json::Value| -> [u8; 32] {
            let s = s.as_str().unwrap();
            let mut out = [0u8; 32];
            for (i, b) in out.iter_mut().enumerate() {
                *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
            }
            out
        };
        let text = |v: &serde_json::Value, k: &str| v[k].as_str().unwrap().to_owned();
        let opt = |v: &serde_json::Value, k: &str| Some(text(v, k)).filter(|s| !s.is_empty());
        let mut seen = Vec::new();
        for v in doc["vectors"].as_array().unwrap() {
            let kind = *kinds
                .iter()
                .find(|k| k.as_str() == v["kind"])
                .expect("a known kind");
            seen.push(kind);
            let b = ChallengeBinding {
                bridge_id: text(v, "bridgeId"),
                device_id: text(v, "deviceId"),
                request_id: text(v, "requestId"),
                kind,
                room_id: text(v, "roomId"),
                session_id: text(v, "sessionId"),
                generation: v["generation"].as_u64().unwrap(),
                target: text(v, "target"),
                profile_id: text(v, "profileId"),
                profile_digest: hex32(&v["profileDigestHex"]),
                cwd: text(v, "cwd"),
                key_id: opt(v, "keyId"),
                key_fingerprint: opt(v, "keyFingerprint"),
                host_key: opt(v, "hostKey"),
                text_digest: sha256(text(v, "text").as_bytes()),
            };
            let input = signing_input(
                &b,
                &text(v, "challengeId"),
                &hex32(&v["nonceHex"]),
                &text(v, "expiresAt"),
            )
            .unwrap();
            let e = &v["expect"];
            let name = &v["name"];
            assert_eq!(text_digest_hex(&b.text_digest), e["textDigest"], "{name}");
            let hex: String = input.iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(hex, e["hex"], "{name}");
            assert_eq!(input.len() as u64, e["length"].as_u64().unwrap(), "{name}");
            let digest: String = sha256(&input).iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(digest, e["sha256"], "{name}");
        }
        for k in kinds {
            assert!(seen.contains(&k), "a vector for {}", k.as_str());
        }
        // The §10.3 vector is the file's first.
        assert_eq!(doc["vectors"][0]["expect"]["sha256"], VECTOR_SHA256);
        assert_eq!(doc["vectors"][0]["expect"]["length"], VECTOR_LEN);
    }

    /// `db.export` (L7) needs `exec`, and a signature made over the same SQL as `db.query`
    /// does not approve it: the kind is in the signing input.
    #[test]
    fn db_export_is_its_own_kind() {
        assert_eq!(ChallengeKind::DbExport.as_str(), "db.export");
        assert_eq!(
            ChallengeKind::DbExport.required_permission(),
            RoomPermission::Exec
        );
        let mut f = fx();
        let mut export = binding();
        export.kind = ChallengeKind::DbExport;
        let mut query = binding();
        query.kind = ChallengeKind::DbQuery;
        let issued = f.book.issue(export.clone(), TEXT, &f.reg).unwrap();
        let wrong = f.sign_for(&issued, &query);
        let id = issued.challenge_id.clone();
        assert_eq!(
            f.book.verify_and_consume(
                &id,
                "dev-a",
                &wrong,
                Some(&f.record),
                &export,
                &f.acl,
                &f.reg
            ),
            Err(RoomError::ApprovalSignatureInvalid)
        );
    }

    /// `ai.approve` binds like `ssh.exec`: `exec` in the room is needed when it is consumed, and
    /// its digest is checked against the execution profiles.
    #[test]
    fn ai_approve_needs_exec_and_an_approved_execution_profile() {
        use crate::exec_profile::{ExecProfileRegistry, tests::win_spec};
        assert_eq!(ChallengeKind::AiApprove.as_str(), "ai.approve");
        assert_eq!(
            ChallengeKind::AiApprove.required_permission(),
            RoomPermission::Exec
        );
        let mut reg = ExecProfileRegistry::new();
        let id = reg.create(win_spec(), |_| false).unwrap();
        let digest = reg.current_digest(&id).unwrap();
        let clock = Arc::new(ManualClock::new(1_796_169_600_000));
        let mut book = ChallengeBook::new(clock);
        let key = TestKey::new();
        let text = "Overwrite? [y/N]";
        let b = ChallengeBinding {
            bridge_id: "00000000-0000-4000-8000-000000000001".into(),
            device_id: "dev-a".into(),
            request_id: "int-1".into(),
            kind: ChallengeKind::AiApprove,
            room_id: "room-1".into(),
            session_id: "ses-1".into(),
            generation: 1,
            target: "Tool".into(),
            profile_id: id.clone(),
            profile_digest: digest,
            cwd: r"D:\work".into(),
            key_id: None,
            key_fingerprint: None,
            host_key: None,
            text_digest: sha256(text.as_bytes()),
        };
        let issued = book.issue(b.clone(), text, &reg).unwrap();
        let sig = key.sign(
            &signing_input(&b, &issued.challenge_id, &issued.nonce, &issued.expires_at).unwrap(),
        );
        // A connection-profile registry does not know the execution profile: stale.
        let mut other = ChallengeBinding {
            profile_id: "prof-1".into(),
            ..b.clone()
        };
        other.profile_digest = registry().current_digest("prof-1").unwrap();
        assert!(book.issue(other, text, &reg).is_err());
        let acl = RoomAcl::for_creator("room-1", "dev-a").unwrap();
        // Only `view`: refused at consumption.
        let mut viewer = RoomAcl::for_creator("room-1", "dev-b").unwrap();
        viewer.grant("dev-a", RoomPermission::View).unwrap();
        let ok = book
            .verify_and_consume(
                &issued.challenge_id,
                "dev-a",
                &sig,
                Some(&key.record("dev-a")),
                &b,
                &acl,
                &reg,
            )
            .unwrap();
        assert_eq!(ok.kind(), ChallengeKind::AiApprove);
        let issued = book.issue(b.clone(), text, &reg).unwrap();
        let sig = key.sign(
            &signing_input(&b, &issued.challenge_id, &issued.nonce, &issued.expires_at).unwrap(),
        );
        assert_eq!(
            book.verify_and_consume(
                &issued.challenge_id,
                "dev-a",
                &sig,
                Some(&key.record("dev-a")),
                &b,
                &viewer,
                &reg,
            ),
            Err(RoomError::PermDenied)
        );
    }

    /// Kinds that exist in code but are gated off. Their vectors are under `gatedVectors` of
    /// `approve-v1-vectors.json` (Rust and Dart builders asserted; the Kotlin and Swift
    /// signers do not accept these kinds yet), not in `vectors`.
    const GATED_KINDS: [ChallengeKind; 3] = [
        ChallengeKind::DelegationApprove,
        ChallengeKind::ScheduleApprove,
        ChallengeKind::AgentConfirm,
    ];

    #[test]
    fn gated_kinds_names_permission_and_gate() {
        use crate::features::Feature;
        let expect = [
            (
                ChallengeKind::DelegationApprove,
                "delegation.approve",
                Feature::Delegation,
            ),
            (
                ChallengeKind::ScheduleApprove,
                "schedule.approve",
                Feature::Scheduler,
            ),
            (
                ChallengeKind::AgentConfirm,
                "agent.confirm",
                Feature::McpApprovalRequest,
            ),
        ];
        for (k, name, gate) in expect {
            assert_eq!(k.as_str(), name);
            assert_eq!(k.required_permission(), RoomPermission::Exec);
            assert_eq!(k.build_gate(), Some(gate));
            assert!(
                k.issuable(),
                "{name} is built in (owner decision 2026-12-10)"
            );
        }
        for k in [
            ChallengeKind::SshConnect,
            ChallengeKind::SshExec,
            ChallengeKind::DbConnect,
            ChallengeKind::DbQuery,
            ChallengeKind::DbExport,
            ChallengeKind::AiApprove,
        ] {
            assert_eq!(k.build_gate(), None);
            assert!(k.issuable());
        }
    }

    /// `browser.credential` is refused by `issue` while its build gate is off (this build), and
    /// its name is in the signing input like any other kind.
    #[test]
    fn browser_credential_follows_its_gate() {
        let clock = Arc::new(ManualClock::new(0));
        let mut book = ChallengeBook::new(clock);
        let reg = registry();
        let mut b = binding();
        b.kind = ChallengeKind::BrowserCredential;
        let r = book.issue(b.clone(), TEXT, &reg);
        if crate::features::BROWSER_CREDENTIALS {
            r.unwrap();
        } else {
            assert_eq!(r.err(), Some(RoomError::NotImplemented));
            assert_eq!(book.pending_count(), 0);
        }
        let input = signing_input(&b, "ch-1", &[0x01; 32], "2026-12-02T00:00:30.000Z").unwrap();
        let lp = [&18u32.to_be_bytes()[..], b"browser.credential"].concat();
        assert!(input.windows(lp.len()).any(|w| w == lp.as_slice()));
    }

    /// The gated kinds' build gates are on (owner decision 2026-12-10): a challenge of each is
    /// issued like any other kind. (While a gate is off, `issue` refuses the kind with
    /// `NotImplemented`: the first check of `issue`.)
    #[test]
    fn gated_kinds_issued_with_gate_on() {
        let clock = Arc::new(ManualClock::new(0));
        let mut book = ChallengeBook::new(clock);
        let reg = registry();
        for k in GATED_KINDS {
            let mut b = binding();
            b.kind = k;
            b.request_id = format!("req-{}", k.as_str().replace('.', "-"));
            book.issue(b, TEXT, &reg)
                .unwrap_or_else(|e| panic!("{}: {e:?}", k.as_str()));
        }
        assert_eq!(book.pending_count(), GATED_KINDS.len());
    }

    /// The kind name is in the signing input: a signature for `ai.approve` (or any other kind)
    /// over the same fields never approves a gated kind. Wire format unchanged: only the
    /// `LP(kind)` bytes differ.
    #[test]
    fn gated_kinds_bound_by_name_in_signing_input() {
        let input = |k: ChallengeKind| {
            let mut b = binding();
            b.kind = k;
            signing_input(&b, "ch-1", &[0x01; 32], "2026-12-02T00:00:30.000Z").unwrap()
        };
        let base = input(ChallengeKind::AiApprove);
        let mut seen = vec![base.clone()];
        for k in GATED_KINDS {
            let v = input(k);
            assert!(!seen.contains(&v), "{}", k.as_str());
            assert_eq!(
                v.len() as isize - base.len() as isize,
                k.as_str().len() as isize - "ai.approve".len() as isize
            );
            let mut lp = (k.as_str().len() as u32).to_be_bytes().to_vec();
            lp.extend_from_slice(k.as_str().as_bytes());
            assert!(v.windows(lp.len()).any(|w| w == lp.as_slice()));
            seen.push(v);
        }
    }

    /// The field mapping of the gated kinds (see `crate::tasks`) fits what `issue` accepts:
    /// `cwd` is `project:<name>`, no key or host key, the text digest matches the text.
    #[test]
    fn gated_kind_bindings_follow_the_field_rules() {
        use crate::talk::{AgentHandle, ProjectName};
        use crate::tasks::{
            ApprovalAgent, ApprovalScope, DelegationApproval, Mode, TaskId, delegation_approval,
        };
        let project = ProjectName::new("web").unwrap();
        let scope = ApprovalScope {
            bridge_id: "00000000-0000-4000-8000-000000000001",
            device_id: "dev-a",
            room_id: "room-1",
            session_id: "ses-1",
            generation: 1,
        };
        let agent = ApprovalAgent {
            name: "Codex",
            profile_id: "xp-1",
            profile_digest: [0x05; 32],
            project: &project,
        };
        let task = TaskId::new("task-2");
        let from = AgentHandle::new("claude").unwrap();
        let r = delegation_approval(
            &scope,
            &agent,
            &DelegationApproval {
                task_id: &task,
                from: &from,
                depth: 1,
                mode: Mode::ReadWrite,
                instruction: "Fix it",
                action_digest: [0; 32],
            },
        )
        .unwrap();
        let b = &r.binding;
        assert_eq!(b.cwd, "project:web");
        assert!(check_free_text(&b.cwd, MAX_CWD_BYTES).is_ok());
        assert!(check_free_text(&b.target, MAX_TARGET_BYTES).is_ok());
        assert!(check_id(&b.request_id).is_ok());
        assert_eq!(
            (&b.key_id, &b.key_fingerprint, &b.host_key),
            (&None, &None, &None)
        );
        assert_eq!(b.text_digest, sha256(r.text.as_bytes()));
        assert!(r.text.len() <= MAX_COMMAND_TEXT_BYTES);
    }

    const VECTOR_SHA256: &str = "5e66dd522a463b408459cb1ca647c5d25c94bc22a61eb6d09120d099f68f12d5";
    /// 355 B before the host key was bound, + LP(hostKey) (4 + 50), + LP(keyFingerprint) (4 + 0,
    /// L3).
    const VECTOR_LEN: usize = 413;
    /// `SHA256:` and base64 (no padding) of `[0x01; 32]`.
    const VECTOR_HOST_KEY: &str = "SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
    /// `SHA256:` and base64 (no padding) of `[0x03; 32]`.
    const VECTOR_KEY_FINGERPRINT: &str = "SHA256:AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM";
    const VECTOR_TEXT_DIGEST: &str =
        "56e9568a063f756214288981d1d1a7eaa6bf8feb375c6e4c64a6843deadabc6e";
}
