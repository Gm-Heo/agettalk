//! rustls configuration.
//!
//! * TLS 1.3 only. The workspace builds rustls without the `tls12` feature, and configs also
//!   pin `with_protocol_versions(&[&TLS13])`.
//! * No session resumption: `NoServerSessionStorage`, zero TLS 1.3 tickets, no early data.
//!   A revoked device can therefore never skip the client-certificate check by resuming.
//! * Service listener: client certificate mandatory. [`DeviceClientVerifier`] first runs the
//!   standard WebPKI chain check against the Device CA (signature, validity window, clientAuth
//!   EKU), then requires a well-formed device principal AND a passing registry check
//!   (registered, not revoked, not expired, serial bound). Same-CA issuance alone is not enough.
//! * Pairing listener: separate `ServerConfig` with no client auth (token-based API only).
//! * [`SpkiPinVerifier`]: client-side server verification by SPKI pin (reference behaviour for
//!   the mobile app, used by tests). It is NOT an accept-any verifier: the pin must match in
//!   constant time and the handshake signature is verified with the pinned key.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{NoServerSessionStorage, WebPkiClientVerifier};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error as TlsError,
    RootCertStore, ServerConfig, SignatureScheme,
};
use time::OffsetDateTime;

use crate::device_cert::DevicePrincipal;
use crate::fingerprint::{cert_fingerprint, fingerprint_eq};
use crate::identity::BridgeIdentity;
use crate::registry::{DeviceAuthError, DeviceRegistry};

pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

#[derive(Debug, thiserror::Error)]
pub enum TlsConfigError {
    #[error("tls configuration error: {0}")]
    Tls(#[from] TlsError),
    #[error("client verifier error")]
    Verifier,
}

fn harden(cfg: &mut ServerConfig) {
    cfg.session_storage = Arc::new(NoServerSessionStorage {});
    cfg.send_tls13_tickets = 0;
    cfg.max_early_data_size = 0;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    cfg.ignore_client_order = true;
}

/// Wraps the WebPKI client verifier with the device registry gate.
pub struct DeviceClientVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    registry: Arc<dyn DeviceRegistry>,
}

impl std::fmt::Debug for DeviceClientVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeviceClientVerifier")
    }
}

impl DeviceClientVerifier {
    pub fn new(
        device_ca: &CertificateDer<'static>,
        registry: Arc<dyn DeviceRegistry>,
    ) -> Result<Self, TlsConfigError> {
        let mut roots = RootCertStore::empty();
        roots.add(device_ca.clone())?;
        let inner = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
            .build()
            .map_err(|_| TlsConfigError::Verifier)?;
        Ok(Self { inner, registry })
    }
}

fn unix_to_odt(now: UnixTime) -> Result<OffsetDateTime, TlsError> {
    OffsetDateTime::from_unix_timestamp(now.as_secs() as i64)
        .map_err(|_| TlsError::General("bad time".into()))
}

impl ClientCertVerifier for DeviceClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        // Device certs are issued directly by the Device CA; no intermediates are accepted.
        if !intermediates.is_empty() {
            return Err(TlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            ));
        }
        self.inner
            .verify_client_cert(end_entity, intermediates, now)?;
        let principal = DevicePrincipal::from_cert_der(end_entity).map_err(|_| {
            TlsError::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
        })?;
        let now = unix_to_odt(now)?;
        self.registry
            .check(&principal.device_id, &principal.serial_hex, now)
            .map_err(|e| {
                TlsError::InvalidCertificate(match e {
                    DeviceAuthError::Revoked => CertificateError::Revoked,
                    DeviceAuthError::Expired => CertificateError::Expired,
                    DeviceAuthError::Unknown | DeviceAuthError::SerialMismatch => {
                        CertificateError::ApplicationVerificationFailure
                    }
                })
            })?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Service listener config: mTLS mandatory + registry gate, TLS 1.3, no resumption.
pub fn service_server_config(
    identity: &BridgeIdentity,
    registry: Arc<dyn DeviceRegistry>,
) -> Result<Arc<ServerConfig>, TlsConfigError> {
    let verifier = Arc::new(DeviceClientVerifier::new(
        identity.device_ca().cert_der(),
        registry,
    )?);
    let mut cfg = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![identity.server_cert_der().clone()],
            identity.server_key_der(),
        )?;
    harden(&mut cfg);
    Ok(Arc::new(cfg))
}

/// Pairing listener config: same server identity, no client auth, TLS 1.3, no resumption.
/// A distinct `ServerConfig` object so nothing about the service config can leak into it.
pub fn pairing_server_config(
    identity: &BridgeIdentity,
) -> Result<Arc<ServerConfig>, TlsConfigError> {
    let mut cfg = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.server_cert_der().clone()],
            identity.server_key_der(),
        )?;
    harden(&mut cfg);
    Ok(Arc::new(cfg))
}

/// Server verification by SPKI pin (see module docs).
#[derive(Debug)]
pub struct SpkiPinVerifier {
    pin: String,
    provider: Arc<CryptoProvider>,
}

impl SpkiPinVerifier {
    pub fn new(pin: impl Into<String>) -> Self {
        Self {
            pin: pin.into(),
            provider: provider(),
        }
    }
}

impl ServerCertVerifier for SpkiPinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        // Identity = pinned key. Hostname/CA are intentionally not used (DDNS/IP changes must not
        // matter, and system CA trust must not override a pin failure).
        let fp = cert_fingerprint(end_entity)
            .map_err(|_| TlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        if fingerprint_eq(&fp, &self.pin) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        // Unreachable with a TLS1.3-only config; still verify properly rather than accept.
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Client config pinned to `pin`, optionally presenting a device certificate.
pub fn pinned_client_config(
    pin: &str,
    client_auth: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Result<ClientConfig, TlsConfigError> {
    let b = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SpkiPinVerifier::new(pin)));
    let mut cfg = match client_auth {
        Some((certs, key)) => b.with_client_auth_cert(certs, key)?,
        None => b.with_no_client_auth(),
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SEC-REVOKE-03 (config level): resumption and 0-RTT are disabled on both listeners.
    #[test]
    fn sec_revoke_03_resumption_disabled_in_config() {
        let id = BridgeIdentity::generate(&[], OffsetDateTime::now_utc()).unwrap();
        let reg: Arc<dyn DeviceRegistry> = crate::registry::InMemoryDeviceRegistry::load([]).0;
        for cfg in [
            service_server_config(&id, reg).unwrap(),
            pairing_server_config(&id).unwrap(),
        ] {
            assert_eq!(cfg.send_tls13_tickets, 0);
            assert_eq!(cfg.max_early_data_size, 0);
            assert!(!cfg.session_storage.can_cache());
            assert!(!cfg.ticketer.enabled());
        }
    }
}
