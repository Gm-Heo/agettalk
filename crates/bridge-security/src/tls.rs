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

use std::sync::{Arc, PoisonError, RwLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{
    ClientHello, NoServerSessionStorage, ResolvesServerCert, WebPkiClientVerifier,
};
use rustls::sign::CertifiedKey;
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
///
/// Built with [`Self::for_identity`], it follows the identity's Device CA: after the CA-lost
/// procedure (SEC-KEY-07) the next handshake is checked against the new CA only.
pub struct DeviceClientVerifier {
    /// The CA certificate that `inner` was built for, and `inner`.
    inner: RwLock<(Vec<u8>, Arc<dyn ClientCertVerifier>)>,
    /// From the first CA. A new CA of the same bridge has the same subject (`identity.rs`).
    hints: Vec<DistinguishedName>,
    identity: Option<Arc<BridgeIdentity>>,
    registry: Arc<dyn DeviceRegistry>,
}

impl std::fmt::Debug for DeviceClientVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DeviceClientVerifier")
    }
}

fn webpki_for(
    device_ca: &CertificateDer<'static>,
) -> Result<Arc<dyn ClientCertVerifier>, TlsConfigError> {
    let mut roots = RootCertStore::empty();
    roots.add(device_ca.clone())?;
    WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
        .build()
        .map_err(|_| TlsConfigError::Verifier)
}

impl DeviceClientVerifier {
    /// A verifier for one fixed Device CA.
    pub fn new(
        device_ca: &CertificateDer<'static>,
        registry: Arc<dyn DeviceRegistry>,
    ) -> Result<Self, TlsConfigError> {
        let inner = webpki_for(device_ca)?;
        Ok(Self {
            hints: inner.root_hint_subjects().to_vec(),
            inner: RwLock::new((device_ca.to_vec(), inner)),
            identity: None,
            registry,
        })
    }

    /// A verifier that always checks against the identity's current Device CA.
    pub fn for_identity(
        identity: Arc<BridgeIdentity>,
        registry: Arc<dyn DeviceRegistry>,
    ) -> Result<Self, TlsConfigError> {
        let mut v = Self::new(identity.device_ca().cert_der(), registry)?;
        v.identity = Some(identity);
        Ok(v)
    }

    /// The WebPKI verifier for the current CA. Rebuilt when the CA changed; a CA that can't be
    /// used is an error (no handshake passes), never the old one.
    fn current(&self) -> Result<Arc<dyn ClientCertVerifier>, TlsError> {
        let ca = match &self.identity {
            Some(id) => id.device_ca().cert_der().clone(),
            None => {
                return Ok(self
                    .inner
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .1
                    .clone());
            }
        };
        {
            let g = self.inner.read().unwrap_or_else(PoisonError::into_inner);
            if g.0 == ca.as_ref() {
                return Ok(g.1.clone());
            }
        }
        let fresh = webpki_for(&ca).map_err(|_| TlsError::General("device CA".into()))?;
        *self.inner.write().unwrap_or_else(PoisonError::into_inner) = (ca.to_vec(), fresh.clone());
        Ok(fresh)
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
        &self.hints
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
        self.current()?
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
        // The signature check does not depend on the CA.
        let inner = self
            .inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .1
            .clone();
        inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        let inner = self
            .inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .1
            .clone();
        inner.supported_verify_schemes()
    }
}

/// Presents the identity's **current** server certificate (SEC-KEY-02, SEC-KEY-05): a renewed
/// certificate or an installed key is used from the next handshake on, without a restart.
#[derive(Debug)]
pub struct ServerCertResolver {
    identity: Arc<BridgeIdentity>,
}

impl ServerCertResolver {
    pub fn new(identity: Arc<BridgeIdentity>) -> Self {
        Self { identity }
    }
}

impl ResolvesServerCert for ServerCertResolver {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.identity.certified_key())
    }
}

/// Service listener config: mTLS mandatory + registry gate, TLS 1.3, no resumption. Follows the
/// identity: its current server certificate and its current Device CA.
pub fn service_server_config(
    identity: &Arc<BridgeIdentity>,
    registry: Arc<dyn DeviceRegistry>,
) -> Result<Arc<ServerConfig>, TlsConfigError> {
    let verifier = Arc::new(DeviceClientVerifier::for_identity(
        identity.clone(),
        registry,
    )?);
    let mut cfg = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(Arc::new(ServerCertResolver::new(identity.clone())));
    harden(&mut cfg);
    Ok(Arc::new(cfg))
}

/// Pairing listener config: same server identity, no client auth, TLS 1.3, no resumption.
/// A distinct `ServerConfig` object so nothing about the service config can leak into it.
pub fn pairing_server_config(
    identity: &Arc<BridgeIdentity>,
) -> Result<Arc<ServerConfig>, TlsConfigError> {
    let mut cfg = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(ServerCertResolver::new(identity.clone())));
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
        let id = Arc::new(BridgeIdentity::generate(&[], OffsetDateTime::now_utc()).unwrap());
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

    /// One TLS 1.3 handshake in memory. `Ok` if both sides finished.
    fn handshake(server: Arc<ServerConfig>, client: ClientConfig) -> Result<(), TlsError> {
        use rustls::{ClientConnection, ServerConnection};
        let mut s = ServerConnection::new(server)?;
        let name = ServerName::try_from("localhost").unwrap();
        let mut c = ClientConnection::new(Arc::new(client), name)?;
        for _ in 0..16 {
            let mut buf = Vec::new();
            while c.wants_write() {
                c.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                s.read_tls(&mut &buf[..]).unwrap();
                s.process_new_packets()?;
            }
            let mut buf = Vec::new();
            while s.wants_write() {
                s.write_tls(&mut buf).unwrap();
            }
            if !buf.is_empty() {
                c.read_tls(&mut &buf[..]).unwrap();
                c.process_new_packets()?;
            }
            if !c.is_handshaking() && !s.is_handshaking() {
                return Ok(());
            }
        }
        Err(TlsError::General("handshake did not finish".into()))
    }

    fn device(
        id: &BridgeIdentity,
        name: &str,
        now: OffsetDateTime,
    ) -> (
        crate::registry::DeviceRecord,
        (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>),
    ) {
        use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256, PublicKeyData};
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let pk = rcgen::SubjectPublicKeyInfo::from_der(&key.subject_public_key_info()).unwrap();
        let issued = id
            .device_ca()
            .issue_device_cert(name, &pk, now, std::time::Duration::from_secs(3600))
            .unwrap();
        let rec = crate::registry::DeviceRecord {
            device_id: name.into(),
            name: name.into(),
            platform: "android".into(),
            cert_serial_hex: issued.serial_hex.clone(),
            not_after: issued.not_after,
            registered_at: now,
            revoked_at: None,
            permissions: Default::default(),
            device_spki_fingerprint: None,
        };
        let der = PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            key.serialize_der(),
        ));
        (rec, (vec![issued.cert_der.clone()], der))
    }

    /// SEC-KEY-02/04/06 at the TLS level, on one running config: a renewed certificate keeps
    /// the old pin working; an installed key works only for the new pin; after a CA
    /// replacement a certificate of the old CA is refused and one of the new CA is accepted.
    #[test]
    fn sec_key_running_configs_follow_the_identity() {
        let now = OffsetDateTime::now_utc();
        let id = Arc::new(BridgeIdentity::generate(&[], now).unwrap());
        let (old_dev, old_auth) = device(&id, "00000000-0000-4000-8000-0000000000a1", now);
        let (reg, mut writer) = crate::registry::InMemoryDeviceRegistry::load([old_dev]);
        let service = service_server_config(&id, reg.clone()).unwrap();
        let pairing = pairing_server_config(&id).unwrap();
        let pin0 = id.server_fingerprint();
        let client = |pin: &str, auth| pinned_client_config(pin, auth).unwrap();

        handshake(
            service.clone(),
            client(&pin0, Some((old_auth.0.clone(), old_auth.1.clone_key()))),
        )
        .unwrap();
        handshake(pairing.clone(), client(&pin0, None)).unwrap();

        // Renewal: same pin, still accepted on both listeners.
        id.renew_server_cert(now + time::Duration::days(1)).unwrap();
        handshake(
            service.clone(),
            client(&pin0, Some((old_auth.0.clone(), old_auth.1.clone_key()))),
        )
        .unwrap();
        handshake(pairing.clone(), client(&pin0, None)).unwrap();

        // Key switch: the old pin fails, the announced one works.
        let next = crate::identity::NextServerKey::generate().unwrap();
        id.install_server_key(&next, now).unwrap();
        assert!(handshake(pairing.clone(), client(&pin0, None)).is_err());
        assert!(
            handshake(
                service.clone(),
                client(&pin0, Some((old_auth.0.clone(), old_auth.1.clone_key())))
            )
            .is_err()
        );
        let pin1 = next.fingerprint();
        handshake(pairing.clone(), client(&pin1, None)).unwrap();
        handshake(
            service.clone(),
            client(&pin1, Some((old_auth.0.clone(), old_auth.1.clone_key()))),
        )
        .unwrap();

        // CA replacement: the old CA's certificate is refused by the chain check alone (the
        // registry still lists the device here), a new CA's is accepted.
        let parts = id.generate_replacement(now).unwrap();
        id.install(&parts, now).unwrap();
        let pin2 = id.server_fingerprint();
        assert!(handshake(service.clone(), client(&pin2, Some(old_auth))).is_err());
        let (new_dev, new_auth) = device(&id, "00000000-0000-4000-8000-0000000000a2", now);
        writer.register(new_dev).unwrap();
        handshake(service, client(&pin2, Some(new_auth))).unwrap();
    }
}
