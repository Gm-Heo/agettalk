//! Bridge identity: a server TLS key (pinned by mobiles) and a *separate* Device CA key that only
//! signs device client certificates. Every install generates its own keys; nothing is shared.
//!
//! KEY STORAGE: this module never touches disk. [`BridgeIdentity::export`] and
//! [`BridgeIdentity::restore`] are the hand-off points for `bridge-storage`, which protects each
//! private key separately with the OS key store. The server *certificate* is deliberately not
//! persisted: it is re-created from the persisted server key at every start, so the SPKI pin stays
//! the same while validity and SANs stay current. The Device CA certificate is persisted, because
//! issued device certificates chain to it.

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PublicKeyData, SanType, SerialNumber,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use time::{Duration as TDuration, OffsetDateTime};
use zeroize::Zeroizing;

use crate::device_cert::{IssuedDeviceCert, device_san_uri};
use crate::fingerprint::{cert_spki_der, spki_fingerprint};
use crate::rng::{RngError, random_bytes};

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

pub struct BridgeIdentity {
    pub bridge_id: String,
    server_key: KeyPair,
    server_cert: CertificateDer<'static>,
    device_ca: DeviceCa,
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
        Self::assemble(
            parts.bridge_id.clone(),
            server_key,
            device_ca,
            server_names,
            now,
        )
    }

    /// Copy out the parts for persistence. Contains private keys.
    pub fn export(&self) -> IdentityParts {
        IdentityParts {
            bridge_id: self.bridge_id.clone(),
            server_key_der: Zeroizing::new(self.server_key.serialize_der()),
            device_ca_key_der: Zeroizing::new(self.device_ca.issuer.key().serialize_der()),
            device_ca_cert_der: self.device_ca.cert.to_vec(),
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
        params.not_before = now - TDuration::minutes(5);
        params.not_after = now + TDuration::days(825);
        params.serial_number = Some(SerialNumber::from_slice(&random_serial()?));
        let server_cert = params.self_signed(&server_key)?.der().clone();
        Ok(Self {
            bridge_id,
            server_key,
            server_cert,
            device_ca,
        })
    }

    pub fn server_cert_der(&self) -> &CertificateDer<'static> {
        &self.server_cert
    }

    pub fn server_key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.server_key.serialize_der()))
    }

    pub fn server_spki_der(&self) -> Vec<u8> {
        self.server_key.subject_public_key_info()
    }

    /// The value placed in the QR code and pinned by mobiles.
    pub fn server_fingerprint(&self) -> String {
        spki_fingerprint(&self.server_spki_der())
    }

    pub fn device_ca(&self) -> &DeviceCa {
        &self.device_ca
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
            cert_fingerprint(id.server_cert_der()).unwrap(),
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
            cert_fingerprint(b.server_cert_der()).unwrap(),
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
        let (_, ca) = X509Certificate::from_der(a.device_ca().cert_der()).unwrap();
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
}
