//! Server identity fingerprint: `"sha256:" + base64url_nopad(SHA-256(SubjectPublicKeyInfo DER))`.
//! This is deliberately the SPKI hash, NOT the hash of the whole certificate, so re-issuing the
//! server certificate with the same key keeps the pin valid while a key change breaks it.

use subtle::ConstantTimeEq;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::rng::{b64url, sha256};

pub const PREFIX: &str = "sha256:";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FingerprintError {
    #[error("certificate could not be parsed")]
    BadCertificate,
}

/// Fingerprint of raw SPKI DER bytes.
pub fn spki_fingerprint(spki_der: &[u8]) -> String {
    format!("{PREFIX}{}", b64url(&sha256(spki_der)))
}

/// Extract the SPKI DER from a certificate.
pub fn cert_spki_der(cert_der: &[u8]) -> Result<Vec<u8>, FingerprintError> {
    let (rest, cert) =
        X509Certificate::from_der(cert_der).map_err(|_| FingerprintError::BadCertificate)?;
    if !rest.is_empty() {
        return Err(FingerprintError::BadCertificate);
    }
    Ok(cert.tbs_certificate.subject_pki.raw.to_vec())
}

/// Fingerprint of a certificate's SPKI.
pub fn cert_fingerprint(cert_der: &[u8]) -> Result<String, FingerprintError> {
    Ok(spki_fingerprint(&cert_spki_der(cert_der)?))
}

/// Constant-time comparison of two fingerprint strings.
pub fn fingerprint_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256, PublicKeyData};

    #[test]
    fn fingerprint_is_spki_hash_not_cert_hash() {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let c1 = CertificateParams::new(vec!["a.test".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let c2 = CertificateParams::new(vec!["b.test".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        assert_ne!(sha256(c1.der()), sha256(c2.der()), "different certs");
        let f1 = cert_fingerprint(c1.der()).unwrap();
        let f2 = cert_fingerprint(c2.der()).unwrap();
        assert_eq!(f1, f2, "same key => same pin");
        assert_eq!(f1, spki_fingerprint(&key.subject_public_key_info()));
        assert!(f1.starts_with("sha256:"));
        assert_eq!(f1.len(), 7 + 43, "base64url nopad of 32 bytes");
        assert!(!f1.contains('=') && !f1.contains('+') && !f1.contains('/'));

        let other = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let c3 = CertificateParams::new(vec!["a.test".into()])
            .unwrap()
            .self_signed(&other)
            .unwrap();
        assert!(!fingerprint_eq(&f1, &cert_fingerprint(c3.der()).unwrap()));
    }

    #[test]
    fn garbage_cert_rejected() {
        assert_eq!(
            cert_fingerprint(b"not a cert"),
            Err(FingerprintError::BadCertificate)
        );
    }
}
