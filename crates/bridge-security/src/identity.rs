//! Bridge identity: a server TLS key (pinned by mobiles) and a *separate* Device CA key that only
//! signs device client certificates. Every install generates its own keys; nothing is shared.
//!
//! KEY STORAGE: this module never touches disk. [`BridgeIdentity::export`] and
//! [`BridgeIdentity::restore`] are the hand-off points for `bridge-storage`, which protects each
//! private key separately with the OS key store. The server *certificate* is deliberately not
//! persisted: it is re-created from the persisted server key at every start, so the SPKI pin stays
//! the same while validity and SANs stay current. The Device CA certificate is persisted, because
//! issued device certificates chain to it.
//!
//! KEY CHANGES (SEC-KEY-*, PROTOCOL.md §1.4): the server part (key + certificate) and the Device
//! CA can be swapped while the Bridge runs. Every holder of the `Arc<BridgeIdentity>` (the TLS
//! configs through [`crate::tls::ServerCertResolver`] and the tracking client verifier, the
//! pairing manager, the renewal path) sees the new value from its next handshake or issuance.
//! Only the daemon may swap, and only after the store has saved the new keys:
//! - [`BridgeIdentity::renew_server_cert`]: same key, new validity. The pin does not change.
//! - [`BridgeIdentity::install_server_key`]: a new server key that phones were told about
//!   beforehand (signed by the current key, [`server_key_handover_input`]).
//! - [`BridgeIdentity::install`]: a new Device CA and server key together (the CA-lost
//!   procedure). Every device must be paired again.

use std::sync::{Arc, PoisonError, RwLock};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PublicKeyData, SanType, SerialNumber, SigningKey,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;
use time::{Duration as TDuration, OffsetDateTime};
use zeroize::Zeroizing;

use crate::device_cert::{IssuedDeviceCert, device_san_uri};
use crate::fingerprint::{cert_spki_der, spki_fingerprint};
use crate::rng::{RngError, random_bytes};

/// Validity of the server certificate. Phones pin the SPKI, not the certificate, so a new
/// certificate with the same key never needs anything on a phone.
pub const SERVER_CERT_LIFETIME_DAYS: i64 = 825;
/// The admin status warns (and the daemon renews by itself) this close to the server
/// certificate's notAfter (SEC-KEY-02).
pub const SERVER_CERT_WARN_DAYS: i64 = 60;
/// The daemon renews the server certificate by itself this close to its notAfter.
pub const SERVER_CERT_AUTO_RENEW_DAYS: i64 = 30;
/// How long phones keep an announced next server key (SEC-KEY-04): `until` in the handover.
pub const SERVER_KEY_NEXT_VALID_DAYS: i64 = 90;
/// The owner can switch to the announced key only this long after announcing it, so a phone
/// keeps the next pin at least `SERVER_KEY_NEXT_VALID_DAYS - SERVER_KEY_ACTIVATE_WITHIN_DAYS`
/// (30 days) after the switch.
pub const SERVER_KEY_ACTIVATE_WITHIN_DAYS: i64 = 60;
/// Domain separation of the handover signature.
pub const SERVER_KEY_HANDOVER_LABEL: &str = "agettalk-server-key-next-v1";

fn lp(out: &mut Vec<u8>, x: &[u8]) {
    out.extend_from_slice(&(x.len() as u32).to_be_bytes());
    out.extend_from_slice(x);
}

/// What the current server key signs to announce the next one (PROTOCOL.md §1.4):
/// `LP(label) || LP(bridgeId) || LP(currentSPKI) || LP(nextSPKI) || LP(until)`, where `until` is
/// the RFC 3339 text exactly as sent in `hello.serverKeyNext.until`.
pub fn server_key_handover_input(
    bridge_id: &str,
    current_spki: &[u8],
    next_spki: &[u8],
    until: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256);
    lp(&mut out, SERVER_KEY_HANDOVER_LABEL.as_bytes());
    lp(&mut out, bridge_id.as_bytes());
    lp(&mut out, current_spki);
    lp(&mut out, next_spki);
    lp(&mut out, until.as_bytes());
    out
}

/// Verifies an ECDSA P-256 / SHA-256 signature (DER) by the key in `spki_der`. What a phone does
/// with a handover; used by tests.
pub fn verify_p256_signature(spki_der: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use x509_parser::oid_registry::OID_SIG_ECDSA_WITH_SHA256;
    use x509_parser::prelude::FromDer;
    use x509_parser::x509::{AlgorithmIdentifier, SubjectPublicKeyInfo};
    let Ok((rest, spki)) = SubjectPublicKeyInfo::from_der(spki_der) else {
        return false;
    };
    if !rest.is_empty() {
        return false;
    }
    let alg = AlgorithmIdentifier {
        algorithm: OID_SIG_ECDSA_WITH_SHA256,
        parameters: None,
    };
    let sig = x509_parser::der_parser::asn1_rs::BitString::new(0, signature);
    x509_parser::verify::verify_signature(&spki, &alg, &sig, message).is_ok()
}

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("key/certificate generation failed")]
    Generation,
    #[error("stored identity is inconsistent: {0}")]
    Inconsistent(&'static str),
    #[error(transparent)]
    Rng(#[from] RngError),
}

impl From<rcgen::Error> for IdentityError {
    fn from(_: rcgen::Error) -> Self {
        IdentityError::Generation
    }
}

/// Positive, non-zero-leading 128-bit serial so DER encoding round-trips byte-exactly.
pub(crate) fn random_serial() -> Result<Vec<u8>, RngError> {
    let mut s = random_bytes::<16>()?;
    s[0] = (s[0] & 0x7f) | 0x01;
    Ok(s.to_vec())
}

pub struct DeviceCa {
    issuer: Issuer<'static, KeyPair>,
    cert: CertificateDer<'static>,
}

impl DeviceCa {
    fn generate(bridge_id: &str, now: OffsetDateTime) -> Result<Self, IdentityError> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let mut params = CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(
            DnType::CommonName,
            format!("AGETTALK Device CA {bridge_id}"),
        );
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.not_before = now - TDuration::minutes(5);
        params.not_after = now + TDuration::days(3650);
        params.serial_number = Some(SerialNumber::from_slice(&random_serial()?));
        let cert = params.self_signed(&key)?.der().clone();
        Self::from_parts(key, cert)
    }

    /// Fresh and restored CAs share this path, so both issue identically.
    fn from_parts(key: KeyPair, cert: CertificateDer<'static>) -> Result<Self, IdentityError> {
        let cert_spki = cert_spki_der(&cert)
            .map_err(|_| IdentityError::Inconsistent("device CA certificate unreadable"))?;
        if cert_spki != key.subject_public_key_info() {
            return Err(IdentityError::Inconsistent(
                "device CA key does not match its certificate",
            ));
        }
        let issuer = Issuer::from_ca_cert_der(&cert, key)?;
        Ok(Self { issuer, cert })
    }

    pub fn cert_der(&self) -> &CertificateDer<'static> {
        &self.cert
    }

    pub fn spki_der(&self) -> Vec<u8> {
        self.issuer.key().subject_public_key_info()
    }

    /// Issue a device certificate. All fields are chosen by the server; nothing from the CSR
    /// except the (already proof-of-possession-verified) public key is used.
    pub fn issue_device_cert(
        &self,
        device_id: &str,
        device_public_key: &rcgen::SubjectPublicKeyInfo,
        now: OffsetDateTime,
        lifetime: std::time::Duration,
    ) -> Result<IssuedDeviceCert, IdentityError> {
        let lifetime = TDuration::try_from(lifetime).map_err(|_| IdentityError::Generation)?;
        self.issue_with_validity(
            device_id,
            device_public_key,
            now - TDuration::minutes(5),
            now + lifetime,
        )
    }

    /// Lower-level issuance with explicit validity. Used by tests to mint already-expired
    /// certificates; production code goes through [`Self::issue_device_cert`].
    pub fn issue_with_validity(
        &self,
        device_id: &str,
        device_public_key: &rcgen::SubjectPublicKeyInfo,
        not_before: OffsetDateTime,
        not_after: OffsetDateTime,
    ) -> Result<IssuedDeviceCert, IdentityError> {
        let serial = random_serial()?;
        let mut p = CertificateParams::default();
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.distinguished_name.push(DnType::CommonName, device_id);
        p.subject_alt_names = vec![SanType::URI(
            device_san_uri(device_id)
                .try_into()
                .map_err(|_| IdentityError::Generation)?,
        )];
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        p.not_before = not_before;
        p.not_after = not_after;
        p.serial_number = Some(SerialNumber::from_slice(&serial));
        p.use_authority_key_identifier_extension = true;
        let cert = p.signed_by(device_public_key, &self.issuer)?;
        Ok(IssuedDeviceCert {
            device_id: device_id.to_string(),
            cert_der: cert.der().clone(),
            serial_hex: hex::encode(&serial),
            not_after,
        })
    }
}

/// Everything needed to rebuild the same identity. The two private keys are PKCS#8 DER and must
/// only ever be written through an OS key protector. No `Debug`/`Serialize` on purpose.
pub struct IdentityParts {
    pub bridge_id: String,
    pub server_key_der: Zeroizing<Vec<u8>>,
    pub device_ca_key_der: Zeroizing<Vec<u8>>,
    pub device_ca_cert_der: Vec<u8>,
}

fn load_p256(der: &[u8]) -> Result<KeyPair, IdentityError> {
    let key = KeyPair::try_from(der)
        .map_err(|_| IdentityError::Inconsistent("private key unreadable"))?;
    if !key.is_compatible(&PKCS_ECDSA_P256_SHA256) {
        return Err(IdentityError::Inconsistent("private key is not P-256"));
    }
    Ok(key)
}

/// The server key with its current certificate. Replaced as a whole, never changed in place.
struct ServerPart {
    key: KeyPair,
    cert: CertificateDer<'static>,
    not_after: OffsetDateTime,
    /// What the TLS listeners present ([`crate::tls::ServerCertResolver`]).
    certified: Arc<CertifiedKey>,
}

impl ServerPart {
    fn build(
        bridge_id: &str,
        key: KeyPair,
        server_names: &[String],
        now: OffsetDateTime,
    ) -> Result<Self, IdentityError> {
        let mut names = vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            "::1".to_string(),
        ];
        names.extend(server_names.iter().cloned());
        let mut params = CertificateParams::new(names)?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, format!("AGETTALK Bridge {bridge_id}"));
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let not_after = now + TDuration::days(SERVER_CERT_LIFETIME_DAYS);
        params.not_before = now - TDuration::minutes(5);
        params.not_after = not_after;
        params.serial_number = Some(SerialNumber::from_slice(&random_serial()?));
        let cert = params.self_signed(&key)?.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let certified =
            CertifiedKey::from_der(vec![cert.clone()], key_der, &crate::tls::provider())
                .map_err(|_| IdentityError::Generation)?;
        Ok(Self {
            key,
            cert,
            // What the certificate holds (whole seconds), not the finer `now` arithmetic.
            not_after: not_after
                .replace_nanosecond(0)
                .map_err(|_| IdentityError::Generation)?,
            certified: Arc::new(certified),
        })
    }
}

/// A newly made server key that is not in use yet: announced to phones first (SEC-KEY-04).
/// Its private key must only ever be written through an OS key protector.
pub struct NextServerKey {
    key: KeyPair,
}

impl NextServerKey {
    pub fn generate() -> Result<Self, IdentityError> {
        Ok(Self {
            key: KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?,
        })
    }

    pub fn from_der(der: &[u8]) -> Result<Self, IdentityError> {
        Ok(Self {
            key: load_p256(der)?,
        })
    }

    pub fn key_der(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.key.serialize_der())
    }

    pub fn spki_der(&self) -> Vec<u8> {
        self.key.subject_public_key_info()
    }

    pub fn fingerprint(&self) -> String {
        spki_fingerprint(&self.spki_der())
    }
}

impl std::fmt::Debug for NextServerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NextServerKey")
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

pub struct BridgeIdentity {
    pub bridge_id: String,
    /// SANs of every server certificate this identity makes.
    server_names: Vec<String>,
    server: RwLock<Arc<ServerPart>>,
    device_ca: RwLock<Arc<DeviceCa>>,
}

impl BridgeIdentity {
    /// Generate a fresh identity. `server_names` become DNS/IP SANs of the server certificate
    /// (informational only: mobiles authenticate the server by SPKI pin, not by hostname).
    pub fn generate(server_names: &[String], now: OffsetDateTime) -> Result<Self, IdentityError> {
        let bridge_id = uuid::Uuid::new_v4().to_string();
        let server_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let device_ca = DeviceCa::generate(&bridge_id, now)?;
        Self::assemble(bridge_id, server_key, device_ca, server_names, now)
    }

    /// Rebuild a persisted identity: same bridgeId, server key (pin) and Device CA. Fails on any
    /// mismatch between the parts; it never generates a replacement key.
    pub fn restore(
        parts: &IdentityParts,
        server_names: &[String],
        now: OffsetDateTime,
    ) -> Result<Self, IdentityError> {
        let (server_key, device_ca) = Self::checked_parts(parts)?;
        Self::assemble(
            parts.bridge_id.clone(),
            server_key,
            device_ca,
            server_names,
            now,
        )
    }

    fn checked_parts(parts: &IdentityParts) -> Result<(KeyPair, DeviceCa), IdentityError> {
        let server_key = load_p256(&parts.server_key_der)?;
        let device_ca = DeviceCa::from_parts(
            load_p256(&parts.device_ca_key_der)?,
            CertificateDer::from(parts.device_ca_cert_der.clone()),
        )?;
        if server_key.subject_public_key_info() == device_ca.spki_der() {
            return Err(IdentityError::Inconsistent(
                "server key and device CA key are the same key",
            ));
        }
        Ok((server_key, device_ca))
    }

    /// Copy out the parts for persistence. Contains private keys.
    pub fn export(&self) -> IdentityParts {
        let server = self.server();
        let ca = self.device_ca();
        IdentityParts {
            bridge_id: self.bridge_id.clone(),
            server_key_der: Zeroizing::new(server.key.serialize_der()),
            device_ca_key_der: Zeroizing::new(ca.issuer.key().serialize_der()),
            device_ca_cert_der: ca.cert.to_vec(),
        }
    }

    fn assemble(
        bridge_id: String,
        server_key: KeyPair,
        device_ca: DeviceCa,
        server_names: &[String],
        now: OffsetDateTime,
    ) -> Result<Self, IdentityError> {
        // New and restored identities both pass here. The exact bytes of the bridgeId go into the
        // pairing commitment and code, so only one spelling is allowed.
        let canonical = uuid::Uuid::parse_str(&bridge_id).map(|id| id.hyphenated().to_string());
        if canonical.as_ref() != Ok(&bridge_id) {
            return Err(IdentityError::Inconsistent("bridge id"));
        }
        let server = ServerPart::build(&bridge_id, server_key, server_names, now)?;
        Ok(Self {
            bridge_id,
            server_names: server_names.to_vec(),
            server: RwLock::new(Arc::new(server)),
            device_ca: RwLock::new(Arc::new(device_ca)),
        })
    }

    fn server(&self) -> Arc<ServerPart> {
        self.server
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The current server certificate (a copy: it can be replaced at any time).
    pub fn server_cert_der(&self) -> CertificateDer<'static> {
        self.server().cert.clone()
    }

    /// notAfter of the current server certificate (whole seconds).
    pub fn server_cert_not_after(&self) -> OffsetDateTime {
        self.server().not_after
    }

    /// The current server certificate and key, as the TLS listeners present them.
    pub fn certified_key(&self) -> Arc<CertifiedKey> {
        self.server().certified.clone()
    }

    pub fn server_key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.server().key.serialize_der()))
    }

    pub fn server_spki_der(&self) -> Vec<u8> {
        self.server().key.subject_public_key_info()
    }

    /// The value placed in the QR code and pinned by mobiles.
    pub fn server_fingerprint(&self) -> String {
        spki_fingerprint(&self.server_spki_der())
    }

    /// The current Device CA (it is only replaced by [`Self::install`]).
    pub fn device_ca(&self) -> Arc<DeviceCa> {
        self.device_ca
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// A new certificate for the same server key (SEC-KEY-02): the pin stays, and so does every
    /// phone. Takes effect for the next TLS handshake. Returns the new notAfter.
    pub fn renew_server_cert(&self, now: OffsetDateTime) -> Result<OffsetDateTime, IdentityError> {
        let mut slot = self.server.write().unwrap_or_else(PoisonError::into_inner);
        let key = load_p256(&slot.key.serialize_der())?;
        let part = ServerPart::build(&self.bridge_id, key, &self.server_names, now)?;
        let not_after = part.not_after;
        *slot = Arc::new(part);
        Ok(not_after)
    }

    /// The current server key's signature of a handover to `next` (SEC-KEY-04), over
    /// [`server_key_handover_input`]. ECDSA P-256 / SHA-256, DER.
    pub fn sign_handover(
        &self,
        next: &NextServerKey,
        until: &str,
    ) -> Result<(Vec<u8>, Vec<u8>), IdentityError> {
        let server = self.server();
        let current = server.key.subject_public_key_info();
        let input = server_key_handover_input(&self.bridge_id, &current, &next.spki_der(), until);
        let signature = server.key.sign(&input)?;
        Ok((current, signature))
    }

    /// Switch to `next` (SEC-KEY-05). The daemon calls this only after the store has saved it as
    /// the server key. Takes effect for the next TLS handshake; the pin changes.
    pub fn install_server_key(
        &self,
        next: &NextServerKey,
        now: OffsetDateTime,
    ) -> Result<(), IdentityError> {
        let key = load_p256(&next.key.serialize_der())?;
        if key.subject_public_key_info() == self.device_ca().spki_der() {
            return Err(IdentityError::Inconsistent(
                "server key and device CA key are the same key",
            ));
        }
        let part = ServerPart::build(&self.bridge_id, key, &self.server_names, now)?;
        *self.server.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(part);
        Ok(())
    }

    /// New keys for the CA-lost procedure (SEC-KEY-07): a new Device CA **and** a new server key,
    /// under the same bridgeId. Nothing changes until [`Self::install`].
    pub fn generate_replacement(
        &self,
        now: OffsetDateTime,
    ) -> Result<IdentityParts, IdentityError> {
        let server_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let ca = DeviceCa::generate(&self.bridge_id, now)?;
        Ok(IdentityParts {
            bridge_id: self.bridge_id.clone(),
            server_key_der: Zeroizing::new(server_key.serialize_der()),
            device_ca_key_der: Zeroizing::new(ca.issuer.key().serialize_der()),
            device_ca_cert_der: ca.cert.to_vec(),
        })
    }

    /// Replace the server key and the Device CA together (SEC-KEY-07). Only after the store has
    /// saved `parts`. Refuses parts of another bridge or that do not fit together.
    pub fn install(&self, parts: &IdentityParts, now: OffsetDateTime) -> Result<(), IdentityError> {
        if parts.bridge_id != self.bridge_id {
            return Err(IdentityError::Inconsistent("bridge id"));
        }
        let (server_key, device_ca) = Self::checked_parts(parts)?;
        let server = ServerPart::build(&self.bridge_id, server_key, &self.server_names, now)?;
        // Both under their locks at once, in this order everywhere, so nobody sees one without
        // the other for longer than this.
        let mut s = self.server.write().unwrap_or_else(PoisonError::into_inner);
        let mut c = self
            .device_ca
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *s = Arc::new(server);
        *c = Arc::new(device_ca);
        Ok(())
    }
}

impl std::fmt::Debug for BridgeIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BridgeIdentity")
            .field("bridge_id", &self.bridge_id)
            .field("server_fingerprint", &self.server_fingerprint())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fingerprint::cert_fingerprint;

    #[test]
    fn server_key_and_device_ca_key_are_distinct() {
        let id = BridgeIdentity::generate(&[], OffsetDateTime::now_utc()).unwrap();
        assert_ne!(id.server_spki_der(), id.device_ca().spki_der());
        assert_eq!(
            cert_fingerprint(&id.server_cert_der()).unwrap(),
            id.server_fingerprint()
        );
        // Debug output must not leak key material.
        let dbg = format!("{id:?}");
        assert!(!dbg.to_lowercase().contains("private"));
    }

    /// A restored identity keeps bridgeId, pin and CA, and the restored CA issues certificates
    /// that verify under the original CA certificate.
    #[test]
    fn restore_keeps_identity_and_ca() {
        use x509_parser::prelude::{FromDer, X509Certificate};
        let now = OffsetDateTime::now_utc();
        let a = BridgeIdentity::generate(&[], now).unwrap();
        let later = now + TDuration::days(400);
        let b = BridgeIdentity::restore(&a.export(), &["new.example".into()], later).unwrap();
        assert_eq!(a.bridge_id, b.bridge_id);
        assert_eq!(a.server_fingerprint(), b.server_fingerprint());
        assert_eq!(
            cert_fingerprint(&b.server_cert_der()).unwrap(),
            a.server_fingerprint()
        );
        assert_eq!(a.device_ca().cert_der(), b.device_ca().cert_der());
        let dev = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let pk = rcgen::SubjectPublicKeyInfo::from_der(&dev.subject_public_key_info()).unwrap();
        let issued = b
            .device_ca()
            .issue_device_cert("d", &pk, now, std::time::Duration::from_secs(60))
            .unwrap();
        let (_, cert) = X509Certificate::from_der(&issued.cert_der).unwrap();
        let a_ca = a.device_ca();
        let (_, ca) = X509Certificate::from_der(a_ca.cert_der()).unwrap();
        assert!(cert.verify_signature(Some(ca.public_key())).is_ok());
        assert_eq!(cert.issuer().as_raw(), ca.subject().as_raw());
    }

    /// Mixed-up parts are refused instead of producing a "new" identity.
    #[test]
    fn restore_rejects_inconsistent_parts() {
        let now = OffsetDateTime::now_utc();
        let a = BridgeIdentity::generate(&[], now).unwrap();
        let other = BridgeIdentity::generate(&[], now).unwrap();
        let bad = |f: &dyn Fn(&mut IdentityParts)| {
            let mut p = a.export();
            f(&mut p);
            assert!(matches!(
                BridgeIdentity::restore(&p, &[], now),
                Err(IdentityError::Inconsistent(_))
            ));
        };
        bad(&|p| p.device_ca_key_der = other.export().device_ca_key_der);
        bad(&|p| p.device_ca_cert_der = other.export().device_ca_cert_der);
        bad(&|p| std::mem::swap(&mut p.server_key_der, &mut p.device_ca_key_der));
        bad(&|p| p.server_key_der = p.device_ca_key_der.clone());
        bad(&|p| p.server_key_der = Zeroizing::new(b"garbage".to_vec()));
        bad(&|p| p.bridge_id = "not-a-uuid".into());
    }

    /// Other spellings of a stored bridgeId are refused, not normalized. The store restores every
    /// identity through this function.
    #[test]
    fn bridge_id_must_be_a_canonical_lowercase_uuid() {
        let now = OffsetDateTime::now_utc();
        let a = BridgeIdentity::generate(&[], now).unwrap();
        assert_eq!(a.bridge_id.len(), 36);
        assert!(a.bridge_id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => matches!(b, b'0'..=b'9' | b'a'..=b'f'),
        }));

        let id = "0a0b0c0d-0000-4000-8000-00000000000a";
        let restore = |id: &str| {
            let mut parts = a.export();
            parts.bridge_id = id.into();
            BridgeIdentity::restore(&parts, &[], now)
        };
        assert_eq!(restore(id).unwrap().bridge_id, id);
        for bad in [
            String::new(),
            id.to_uppercase(),
            id.replace('-', ""),
            format!("{{{id}}}"),
            format!("urn:uuid:{id}"),
            format!("{id} "),
        ] {
            assert!(
                matches!(restore(&bad), Err(IdentityError::Inconsistent("bridge id"))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn each_install_gets_unique_identity() {
        let now = OffsetDateTime::now_utc();
        let a = BridgeIdentity::generate(&[], now).unwrap();
        let b = BridgeIdentity::generate(&[], now).unwrap();
        assert_ne!(a.bridge_id, b.bridge_id);
        assert_ne!(a.server_fingerprint(), b.server_fingerprint());
        assert_ne!(a.device_ca().spki_der(), b.device_ca().spki_der());
    }

    fn not_after_of(der: &[u8]) -> OffsetDateTime {
        use x509_parser::prelude::{FromDer, X509Certificate};
        let (_, c) = X509Certificate::from_der(der).unwrap();
        c.validity().not_after.to_datetime()
    }

    /// SEC-KEY-02: a renewal keeps the key (and so the pin), and the certificate in use is the
    /// new one, with a later notAfter that the identity reports.
    #[test]
    fn sec_key_02_renewal_keeps_the_pin_and_extends_validity() {
        let now = OffsetDateTime::now_utc();
        let id = BridgeIdentity::generate(&["pc.example".into()], now).unwrap();
        let (pin, old) = (id.server_fingerprint(), id.server_cert_der());
        assert_eq!(not_after_of(&old), id.server_cert_not_after());
        let later = now + TDuration::days(800);
        let not_after = id.renew_server_cert(later).unwrap();
        assert_eq!(id.server_fingerprint(), pin);
        assert_ne!(id.server_cert_der(), old);
        assert_eq!(not_after, id.server_cert_not_after());
        assert_eq!(not_after_of(&id.server_cert_der()), not_after);
        assert!(not_after > not_after_of(&old));
        assert_eq!(
            cert_fingerprint(&id.certified_key().cert[0]).unwrap(),
            pin,
            "the TLS listeners present the renewed certificate"
        );
        assert_eq!(&id.certified_key().cert[0], &id.server_cert_der());
    }

    /// SEC-KEY-04: the handover is signed by the current key over the documented input, and the
    /// signature does not verify for any other next key, time or bridge.
    #[test]
    fn sec_key_04_handover_is_signed_by_the_current_key() {
        let now = OffsetDateTime::now_utc();
        let id = BridgeIdentity::generate(&[], now).unwrap();
        let next = NextServerKey::generate().unwrap();
        let until = "2027-03-08T00:00:00Z";
        let (current, sig) = id.sign_handover(&next, until).unwrap();
        assert_eq!(current, id.server_spki_der());
        let input = server_key_handover_input(&id.bridge_id, &current, &next.spki_der(), until);
        assert!(verify_p256_signature(&current, &input, &sig));
        let other = NextServerKey::generate().unwrap();
        for bad in [
            server_key_handover_input(&id.bridge_id, &current, &other.spki_der(), until),
            server_key_handover_input(
                &id.bridge_id,
                &current,
                &next.spki_der(),
                "2099-01-01T00:00:00Z",
            ),
            server_key_handover_input(
                "00000000-0000-4000-8000-000000000001",
                &current,
                &next.spki_der(),
                until,
            ),
        ] {
            assert!(!verify_p256_signature(&current, &bad, &sig));
        }
        // Not by the next key.
        assert!(!verify_p256_signature(&next.spki_der(), &input, &sig));
        // The framing is LP(label) first.
        assert_eq!(
            &input[..4],
            &(SERVER_KEY_HANDOVER_LABEL.len() as u32).to_be_bytes()
        );
    }

    /// SEC-KEY-05: installing the announced key changes the pin to exactly its fingerprint and
    /// keeps the Device CA; the exported parts restore to the new key.
    #[test]
    fn sec_key_05_install_switches_to_the_announced_key() {
        let now = OffsetDateTime::now_utc();
        let id = BridgeIdentity::generate(&[], now).unwrap();
        let ca = id.device_ca().cert_der().clone();
        let next = NextServerKey::generate().unwrap();
        let again = NextServerKey::from_der(&next.key_der()).unwrap();
        assert_eq!(again.fingerprint(), next.fingerprint());
        id.install_server_key(&next, now).unwrap();
        assert_eq!(id.server_fingerprint(), next.fingerprint());
        assert_eq!(
            cert_fingerprint(&id.server_cert_der()).unwrap(),
            next.fingerprint()
        );
        assert_eq!(id.device_ca().cert_der(), &ca);
        let restored = BridgeIdentity::restore(&id.export(), &[], now).unwrap();
        assert_eq!(restored.server_fingerprint(), next.fingerprint());
        assert!(NextServerKey::from_der(b"garbage").is_err());
    }

    /// SEC-KEY-07: the CA-lost replacement makes a new CA and a new server key under the same
    /// bridgeId; certificates of the old CA no longer verify under the new one.
    #[test]
    fn sec_key_07_replacement_changes_ca_and_server_key() {
        use x509_parser::prelude::{FromDer, X509Certificate};
        let now = OffsetDateTime::now_utc();
        let id = BridgeIdentity::generate(&[], now).unwrap();
        let (old_pin, old_ca) = (id.server_fingerprint(), id.device_ca());
        let dev = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let pk = rcgen::SubjectPublicKeyInfo::from_der(&dev.subject_public_key_info()).unwrap();
        let old_cert = old_ca
            .issue_device_cert("d", &pk, now, std::time::Duration::from_secs(60))
            .unwrap();
        let parts = id.generate_replacement(now).unwrap();
        // Nothing changed yet.
        assert_eq!(id.server_fingerprint(), old_pin);
        id.install(&parts, now).unwrap();
        assert_ne!(id.server_fingerprint(), old_pin);
        assert_ne!(id.device_ca().cert_der(), old_ca.cert_der());
        assert_ne!(id.server_spki_der(), id.device_ca().spki_der());
        let new_ca = id.device_ca();
        let (_, ca) = X509Certificate::from_der(new_ca.cert_der()).unwrap();
        let (_, cert) = X509Certificate::from_der(&old_cert.cert_der).unwrap();
        assert!(cert.verify_signature(Some(ca.public_key())).is_err());
        let restored = BridgeIdentity::restore(&id.export(), &[], now).unwrap();
        assert_eq!(restored.device_ca().cert_der(), new_ca.cert_der());
        // Parts of another bridge are refused and change nothing.
        let other = BridgeIdentity::generate(&[], now).unwrap();
        let pin = id.server_fingerprint();
        assert!(id.install(&other.export(), now).is_err());
        let mut mixed = id.generate_replacement(now).unwrap();
        mixed.server_key_der = mixed.device_ca_key_der.clone();
        assert!(id.install(&mixed, now).is_err());
        assert_eq!(id.server_fingerprint(), pin);
    }
}
