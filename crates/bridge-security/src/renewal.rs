//! Device certificate renewal (PROTOCOL.md §1.3, SEC-RENEW-*).
//!
//! Pinned decisions:
//! * **Same key.** A renewal certifies the key the device already has: the CSR's public key must
//!   be byte-for-byte the SubjectPublicKeyInfo of the certificate the TLS handshake was made
//!   with, and (if the registry knows it) the fingerprint approved at pairing. A new key needs a
//!   new pairing on the PC. Allowing a key change here would let anyone who can use the
//!   hardware key for a moment (malware on the phone) move the device's identity to a key that
//!   can be copied off the phone, and the PC owner never approved that key.
//! * **Only over the authenticated service connection.** The request rides on the mTLS
//!   WebSocket, so the device has just proved possession of the key in the handshake, and the
//!   CSR signature proves it again for exactly this request. Every gate of a normal command ran
//!   first (emergency lock, registration, revocation, serial binding, expiry): a revoked,
//!   expired or locked device never reaches this code, and there is no unauthenticated path.
//! * **Only inside the window** ([`crate::policy::DEVICE_CERT_RENEW_WINDOW`] before the
//!   presented certificate's notAfter), and **rate limited** per device ([`RenewLimiter`]).

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use time::OffsetDateTime;

use crate::device_cert::{CsrError, DevicePrincipal, VerifiedCsr, verify_csr};
use crate::fingerprint::spki_fingerprint;
use crate::registry::DeviceRecord;

/// Largest accepted CSR (DER). A P-256 CSR is about 250 bytes.
pub const MAX_RENEW_CSR_BYTES: usize = 4 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RenewError {
    /// The presented certificate is not inside the renewal window yet.
    #[error("certificate is not due for renewal")]
    NotDue,
    /// The CSR is malformed, not P-256/SHA-256, or its signature (proof of possession) fails.
    #[error("CSR rejected")]
    Csr(CsrError),
    /// The CSR is for another key than the one the device is authenticated with.
    #[error("CSR key is not the device key")]
    KeyMismatch,
}

/// True once `now` is inside the renewal window of a certificate that ends at `not_after`
/// (and before it ends: an expired certificate never gets this far).
pub fn renewal_due(not_after: OffsetDateTime, now: OffsetDateTime) -> bool {
    let window = time::Duration::try_from(crate::policy::DEVICE_CERT_RENEW_WINDOW)
        .unwrap_or(time::Duration::ZERO);
    now < not_after && now >= not_after - window
}

/// Checks a renewal request of an **already authorized** connection (`principal` from its TLS
/// certificate, `record` from the registry check). Returns the verified CSR to issue for.
pub fn check_renewal(
    principal: &DevicePrincipal,
    record: &DeviceRecord,
    csr_der: &[u8],
    now: OffsetDateTime,
) -> Result<VerifiedCsr, RenewError> {
    if !renewal_due(principal.not_after, now) {
        return Err(RenewError::NotDue);
    }
    if csr_der.len() > MAX_RENEW_CSR_BYTES {
        return Err(RenewError::Csr(CsrError::Malformed));
    }
    let csr = verify_csr(csr_der).map_err(RenewError::Csr)?;
    if csr.spki_der != principal.spki_der {
        return Err(RenewError::KeyMismatch);
    }
    if let Some(approved) = &record.device_spki_fingerprint
        && *approved != spki_fingerprint(&csr.spki_der)
    {
        return Err(RenewError::KeyMismatch);
    }
    Ok(csr)
}

/// Attempts per device and window ([`crate::policy::RENEW_RATE_WINDOW`]). Counts every request
/// that passed the connection's gates, failed or not, so a device can't use renewal to make the
/// Bridge sign without end. Memory only (a restart forgets it, like the other rate limits).
pub struct RenewLimiter {
    max: usize,
    window: Duration,
    seen: HashMap<String, VecDeque<Instant>>,
}

impl RenewLimiter {
    pub fn new(max: usize, window: Duration) -> Self {
        Self {
            max,
            window,
            seen: HashMap::new(),
        }
    }

    /// The policy limiter ([`crate::policy::RENEW_MAX_ATTEMPTS`] per
    /// [`crate::policy::RENEW_RATE_WINDOW`]).
    pub fn policy() -> Self {
        Self::new(
            crate::policy::RENEW_MAX_ATTEMPTS,
            crate::policy::RENEW_RATE_WINDOW,
        )
    }

    /// Records an attempt at `now` and says whether it may go on.
    pub fn try_acquire(&mut self, device_id: &str, now: Instant) -> bool {
        let window = self.window;
        self.seen
            .retain(|_, q| q.back().is_some_and(|t| now.duration_since(*t) < window));
        let q = self.seen.entry(device_id.to_owned()).or_default();
        while q.front().is_some_and(|t| now.duration_since(*t) >= window) {
            q.pop_front();
        }
        if q.len() >= self.max {
            return false;
        }
        q.push_back(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_cert::tests::make_csr;
    use crate::identity::BridgeIdentity;
    use crate::registry::perm;
    use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256, PublicKeyData};

    struct Setup {
        principal: DevicePrincipal,
        record: DeviceRecord,
        key: KeyPair,
    }

    /// A device whose certificate ends `left` after `now`.
    fn setup(now: OffsetDateTime, left: time::Duration) -> Setup {
        let id = BridgeIdentity::generate(&[], now).unwrap();
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let device_id = uuid::Uuid::new_v4().to_string();
        let csr = verify_csr(&make_csr(&key, "phone")).unwrap();
        let issued = id
            .device_ca()
            .issue_with_validity(
                &device_id,
                &csr.public_key().unwrap(),
                now - time::Duration::days(80),
                now + left,
            )
            .unwrap();
        let principal = DevicePrincipal::from_cert_der(&issued.cert_der).unwrap();
        let record = DeviceRecord {
            device_id,
            name: "phone".into(),
            platform: "android".into(),
            cert_serial_hex: issued.serial_hex,
            not_after: issued.not_after,
            registered_at: now,
            revoked_at: None,
            permissions: perm::default_grant().into_iter().collect(),
            device_spki_fingerprint: Some(spki_fingerprint(&key.subject_public_key_info())),
        };
        Setup {
            principal,
            record,
            key,
        }
    }

    #[test]
    fn principal_carries_the_certificate_key() {
        let now = OffsetDateTime::now_utc();
        let s = setup(now, time::Duration::days(5));
        assert_eq!(s.principal.spki_der, s.key.subject_public_key_info());
    }

    /// SEC-RENEW-01: same key, inside the window: accepted.
    #[test]
    fn sec_renew_01_same_key_in_window_accepted() {
        let now = OffsetDateTime::now_utc();
        let s = setup(now, time::Duration::days(10));
        let csr = make_csr(&s.key, "ignored");
        let v = check_renewal(&s.principal, &s.record, &csr, now).unwrap();
        assert_eq!(v.spki_der, s.principal.spki_der);
    }

    /// SEC-RENEW-04: outside the window: refused, before the CSR is even looked at.
    #[test]
    fn sec_renew_04_not_due_outside_window() {
        let now = OffsetDateTime::now_utc();
        let s = setup(now, time::Duration::days(15));
        let csr = make_csr(&s.key, "x");
        assert_eq!(
            check_renewal(&s.principal, &s.record, &csr, now).unwrap_err(),
            RenewError::NotDue
        );
        assert!(!renewal_due(s.principal.not_after, now));
        assert!(renewal_due(
            s.principal.not_after,
            now + time::Duration::days(2)
        ));
        // Expired: never due (and never authorized in the first place).
        assert!(!renewal_due(
            s.principal.not_after,
            s.principal.not_after + time::Duration::seconds(1)
        ));
    }

    /// SEC-RENEW-03: a CSR for another key (valid proof of possession for *that* key) is refused.
    #[test]
    fn sec_renew_03_other_key_refused() {
        let now = OffsetDateTime::now_utc();
        let s = setup(now, time::Duration::days(3));
        let other = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        assert_eq!(
            check_renewal(&s.principal, &s.record, &make_csr(&other, "x"), now).unwrap_err(),
            RenewError::KeyMismatch
        );
        // The approved fingerprint must match as well.
        let mut rec = s.record.clone();
        rec.device_spki_fingerprint = Some(spki_fingerprint(&other.subject_public_key_info()));
        assert_eq!(
            check_renewal(&s.principal, &rec, &make_csr(&s.key, "x"), now).unwrap_err(),
            RenewError::KeyMismatch
        );
        // Unknown (schema 1) fingerprint: the certificate key alone decides.
        rec.device_spki_fingerprint = None;
        assert!(check_renewal(&s.principal, &rec, &make_csr(&s.key, "x"), now).is_ok());
    }

    /// SEC-RENEW-03: no proof of possession, or garbage: refused.
    #[test]
    fn sec_renew_03_bad_csr_refused() {
        let now = OffsetDateTime::now_utc();
        let s = setup(now, time::Duration::days(3));
        let mut der = make_csr(&s.key, "phone");
        let pos = der.windows(5).position(|w| w == b"phone").unwrap();
        der[pos] ^= 1;
        assert_eq!(
            check_renewal(&s.principal, &s.record, &der, now).unwrap_err(),
            RenewError::Csr(CsrError::BadSignature)
        );
        assert!(matches!(
            check_renewal(&s.principal, &s.record, b"junk", now).unwrap_err(),
            RenewError::Csr(_)
        ));
        let big = vec![0u8; MAX_RENEW_CSR_BYTES + 1];
        assert_eq!(
            check_renewal(&s.principal, &s.record, &big, now).unwrap_err(),
            RenewError::Csr(CsrError::Malformed)
        );
    }

    /// SEC-RENEW-06: attempts per device are limited within the window, and come back after it.
    #[test]
    fn sec_renew_06_rate_limit() {
        let mut l = RenewLimiter::new(2, Duration::from_secs(60));
        let t = Instant::now();
        assert!(l.try_acquire("a", t));
        assert!(l.try_acquire("a", t + Duration::from_secs(1)));
        assert!(!l.try_acquire("a", t + Duration::from_secs(2)));
        assert!(l.try_acquire("b", t + Duration::from_secs(2)), "per device");
        // At t+60 only the first attempt has left the window.
        assert!(l.try_acquire("a", t + Duration::from_secs(60)));
        assert!(!l.try_acquire("a", t + Duration::from_secs(60)));
    }
}
