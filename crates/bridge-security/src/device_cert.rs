//! Device CSR verification, issued-certificate type and principal extraction.

use rustls::pki_types::CertificateDer;
use time::OffsetDateTime;
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::extensions::GeneralName;
use x509_parser::oid_registry::{
    OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_SIG_ECDSA_WITH_SHA256,
};
use x509_parser::prelude::{FromDer, X509Certificate};

pub const DEVICE_URI_PREFIX: &str = "urn:agettalk:device:";

pub fn device_san_uri(device_id: &str) -> String {
    format!("{DEVICE_URI_PREFIX}{device_id}")
}

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum CsrError {
    #[error("CSR could not be parsed")]
    Malformed,
    #[error("CSR signature (proof of possession) invalid")]
    BadSignature,
    #[error("CSR key must be ECDSA P-256 signed with SHA-256")]
    UnsupportedKey,
}

/// A CSR whose signature was verified with its own public key (proof of possession) and whose
/// key type is P-256. Subject, extensions and attributes in the CSR are intentionally dropped.
#[derive(Debug, Clone)]
pub struct VerifiedCsr {
    pub spki_der: Vec<u8>,
}

impl VerifiedCsr {
    pub fn public_key(&self) -> Result<rcgen::SubjectPublicKeyInfo, CsrError> {
        rcgen::SubjectPublicKeyInfo::from_der(&self.spki_der).map_err(|_| CsrError::UnsupportedKey)
    }
}

pub fn verify_csr(der: &[u8]) -> Result<VerifiedCsr, CsrError> {
    let (rest, csr) = X509CertificationRequest::from_der(der).map_err(|_| CsrError::Malformed)?;
    if !rest.is_empty() {
        return Err(CsrError::Malformed);
    }
    if csr.signature_algorithm.algorithm != OID_SIG_ECDSA_WITH_SHA256 {
        return Err(CsrError::UnsupportedKey);
    }
    let spki = &csr.certification_request_info.subject_pki;
    if spki.algorithm.algorithm != OID_KEY_TYPE_EC_PUBLIC_KEY {
        return Err(CsrError::UnsupportedKey);
    }
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok())
        .ok_or(CsrError::UnsupportedKey)?;
    if curve != OID_EC_P256 {
        return Err(CsrError::UnsupportedKey);
    }
    csr.verify_signature().map_err(|_| CsrError::BadSignature)?;
    let verified = VerifiedCsr {
        spki_der: spki.raw.to_vec(),
    };
    // Make sure the issuer side can consume the key.
    verified.public_key()?;
    Ok(verified)
}

#[derive(Clone)]
pub struct IssuedDeviceCert {
    pub device_id: String,
    pub cert_der: CertificateDer<'static>,
    pub serial_hex: String,
    pub not_after: OffsetDateTime,
}

impl std::fmt::Debug for IssuedDeviceCert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedDeviceCert")
            .field("device_id", &self.device_id)
            .field("serial_hex", &self.serial_hex)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

/// Authenticated identity derived *only* from a verified TLS client certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePrincipal {
    pub device_id: String,
    pub serial_hex: String,
    pub not_after: OffsetDateTime,
    /// DER SubjectPublicKeyInfo of the presented certificate: the device key that the TLS
    /// handshake proved possession of. Renewal requires a CSR for exactly this key
    /// (SEC-RENEW-03).
    pub spki_der: Vec<u8>,
}

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum PrincipalError {
    #[error("certificate could not be parsed")]
    Malformed,
    #[error("certificate does not carry a consistent AGETTALK device identity")]
    NoDeviceIdentity,
}

impl DevicePrincipal {
    /// Requires exactly one `urn:agettalk:device:{uuid}` SAN URI, and CN equal to that uuid.
    /// Must only be called on a certificate already verified against the Device CA.
    pub fn from_cert_der(der: &[u8]) -> Result<Self, PrincipalError> {
        let (rest, cert) = X509Certificate::from_der(der).map_err(|_| PrincipalError::Malformed)?;
        if !rest.is_empty() {
            return Err(PrincipalError::Malformed);
        }
        let mut cns = cert.subject().iter_common_name();
        let cn = cns
            .next()
            .and_then(|c| c.as_str().ok())
            .ok_or(PrincipalError::NoDeviceIdentity)?
            .to_string();
        if cns.next().is_some() {
            return Err(PrincipalError::NoDeviceIdentity);
        }
        let san = cert
            .subject_alternative_name()
            .map_err(|_| PrincipalError::Malformed)?
            .ok_or(PrincipalError::NoDeviceIdentity)?;
        let uris: Vec<&str> = san
            .value
            .general_names
            .iter()
            .filter_map(|g| match g {
                GeneralName::URI(u) => Some(*u),
                _ => None,
            })
            .collect();
        if uris.len() != 1 || san.value.general_names.len() != 1 {
            return Err(PrincipalError::NoDeviceIdentity);
        }
        let id = uris[0]
            .strip_prefix(DEVICE_URI_PREFIX)
            .ok_or(PrincipalError::NoDeviceIdentity)?;
        let parsed = uuid::Uuid::parse_str(id).map_err(|_| PrincipalError::NoDeviceIdentity)?;
        if parsed.hyphenated().to_string() != id || id != cn {
            return Err(PrincipalError::NoDeviceIdentity);
        }
        let not_after = OffsetDateTime::from_unix_timestamp(cert.validity().not_after.timestamp())
            .map_err(|_| PrincipalError::Malformed)?;
        Ok(Self {
            device_id: cn,
            serial_hex: hex::encode(cert.tbs_certificate.raw_serial()),
            not_after,
            spki_der: cert.tbs_certificate.subject_pki.raw.to_vec(),
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::identity::BridgeIdentity;
    use rcgen::{
        CertificateParams, DnType, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ED25519, SanType,
    };
    use x509_parser::extensions::ParsedExtension;

    pub fn make_csr(key: &KeyPair, cn: &str) -> Vec<u8> {
        let mut p = CertificateParams::new(vec![]).unwrap();
        p.distinguished_name.push(DnType::CommonName, cn);
        p.serialize_request(key).unwrap().der().to_vec()
    }

    #[test]
    fn valid_p256_csr_accepted() {
        let k = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let v = verify_csr(&make_csr(&k, "phone")).unwrap();
        use rcgen::PublicKeyData;
        assert_eq!(v.spki_der, k.subject_public_key_info());
    }

    /// SEC-PAIR-06: CSR whose signature does not match its key (no proof of possession).
    #[test]
    fn sec_pair_06_tampered_csr_rejected() {
        let k = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut der = make_csr(&k, "phone");
        // Flip a bit inside the subject CN (signed data) -> signature no longer verifies.
        let pos = der.windows(5).position(|w| w == b"phone").unwrap();
        der[pos] ^= 0x01;
        assert_eq!(verify_csr(&der).unwrap_err(), CsrError::BadSignature);
    }

    #[test]
    fn sec_pair_06_csr_with_foreign_public_key_rejected() {
        // Build CSR with key A, then splice key B's SPKI in: signature cannot verify.
        let a = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let b = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        use rcgen::PublicKeyData;
        let mut der = make_csr(&a, "phone");
        let spki_a = a.subject_public_key_info();
        let spki_b = b.subject_public_key_info();
        let pos = der
            .windows(spki_a.len())
            .position(|w| w == spki_a.as_slice())
            .unwrap();
        der[pos..pos + spki_b.len()].copy_from_slice(&spki_b);
        assert_eq!(verify_csr(&der).unwrap_err(), CsrError::BadSignature);
    }

    #[test]
    fn non_p256_csr_rejected() {
        let k = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        assert_eq!(
            verify_csr(&make_csr(&k, "x")).unwrap_err(),
            CsrError::UnsupportedKey
        );
        assert_eq!(verify_csr(b"garbage").unwrap_err(), CsrError::Malformed);
    }

    /// SEC-PAIR-07: client-chosen subject/role is ignored; server assigns id + EKU + lifetime.
    #[test]
    fn sec_pair_07_issued_cert_uses_server_assigned_fields() {
        let now = OffsetDateTime::now_utc();
        let id = BridgeIdentity::generate(&[], now).unwrap();
        let k = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p = CertificateParams::new(vec!["evil.example".into()]).unwrap();
        p.distinguished_name.push(DnType::CommonName, "admin");
        p.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            rcgen::ExtendedKeyUsagePurpose::CodeSigning,
        ];
        p.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let csr = p.serialize_request(&k).unwrap().der().to_vec();
        let v = verify_csr(&csr).unwrap();
        let device_id = uuid::Uuid::new_v4().to_string();
        let issued = id
            .device_ca()
            .issue_device_cert(
                &device_id,
                &v.public_key().unwrap(),
                now,
                crate::policy::DEVICE_CERT_LIFETIME,
            )
            .unwrap();

        let pr = DevicePrincipal::from_cert_der(&issued.cert_der).unwrap();
        assert_eq!(pr.device_id, device_id);
        assert_eq!(pr.serial_hex, issued.serial_hex);

        let (_, cert) = X509Certificate::from_der(&issued.cert_der).unwrap();
        assert!(!cert.is_ca());
        let mut saw_eku = false;
        for ext in cert.extensions() {
            if let ParsedExtension::ExtendedKeyUsage(eku) = ext.parsed_extension() {
                saw_eku = true;
                assert!(eku.client_auth && !eku.server_auth && !eku.any && !eku.code_signing);
            }
        }
        assert!(saw_eku);
        let life = cert.validity().not_after.timestamp() - now.unix_timestamp();
        assert!((89 * 86400..=90 * 86400).contains(&life), "lifetime {life}");
        // Public key is the CSR's key.
        use rcgen::PublicKeyData;
        assert_eq!(
            cert.tbs_certificate.subject_pki.raw,
            k.subject_public_key_info().as_slice()
        );
        // Issued by the device CA, not the server key.
        let id_ca = id.device_ca();
        let (_, ca) = X509Certificate::from_der(id_ca.cert_der()).unwrap();
        assert!(cert.verify_signature(Some(ca.public_key())).is_ok());
        let srv_der = id.server_cert_der();
        let (_, srv) = X509Certificate::from_der(&srv_der).unwrap();
        assert!(cert.verify_signature(Some(srv.public_key())).is_err());
    }

    #[test]
    fn principal_requires_consistent_cn_and_san() {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let id = uuid::Uuid::new_v4().to_string();
        let other = uuid::Uuid::new_v4().to_string();
        let mut p = CertificateParams::default();
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.distinguished_name
            .push(DnType::CommonName, other.as_str());
        p.subject_alt_names = vec![SanType::URI(device_san_uri(&id).try_into().unwrap())];
        let c = p.self_signed(&key).unwrap();
        assert_eq!(
            DevicePrincipal::from_cert_der(c.der()).unwrap_err(),
            PrincipalError::NoDeviceIdentity
        );
        // Two SAN URIs -> ambiguous -> rejected.
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.distinguished_name.push(DnType::CommonName, id.as_str());
        p.subject_alt_names = vec![
            SanType::URI(device_san_uri(&id).try_into().unwrap()),
            SanType::URI(device_san_uri(&other).try_into().unwrap()),
        ];
        let c = p.self_signed(&key).unwrap();
        assert!(DevicePrincipal::from_cert_der(c.der()).is_err());
    }
}
