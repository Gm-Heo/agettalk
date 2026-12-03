//! Oracle TLS (patch O2): our rustls configuration, handed to the patched driver.
//!
//! `tcps` only (the driver refuses `tcp` before the stream is used). rustls with the ring
//! provider and TLS 1.3 only; the profile's single anchor is the only root; webpki chain and
//! name verification against the profile's `server_name` (or the DB host), so over an SSH
//! tunnel the DB server's own identity is still checked; no session resumption; no client
//! certificate (no wallet). The driver checks again that the finished handshake is TLS 1.3
//! before it starts authentication. Oracle Database needs TLS 1.3 enabled on the listener
//! (`SSL_VERSION = 1.3`, available from 19c with a recent release update and in 23ai).

use std::io;
use std::sync::Arc;

use bridge_rooms::profile::DbTlsTrust;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};

use crate::db::check_trust_anchor;
use crate::error::RemoteError;

/// The TLS settings of one Oracle connection.
pub(crate) fn setup(
    trust: &DbTlsTrust,
    server_name: &str,
) -> Result<oracledb::TlsSetup, RemoteError> {
    check_trust_anchor(&trust.anchor_der)?;
    let name = ServerName::try_from(server_name.to_owned()).map_err(|_| RemoteError::Invalid)?;
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(trust.anchor_der.clone()))
        .map_err(|_| RemoteError::Invalid)?;
    let mut config =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| RemoteError::Internal)?
            .with_root_certificates(roots)
            .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    Ok(oracledb::TlsSetup::new(Arc::new(config), name))
}

/// What a rustls failure during the handshake means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TlsFailure {
    /// The server does not speak TLS 1.3 (a `protocol_version` alert or an older
    /// `ServerHello`). No certificate was looked at.
    Version,
    /// Certificate or name verification failed, or another TLS protocol error.
    Untrusted,
}

fn classify(e: &rustls::Error) -> TlsFailure {
    use rustls::{AlertDescription, PeerIncompatible};
    match e {
        rustls::Error::AlertReceived(AlertDescription::ProtocolVersion)
        | rustls::Error::PeerIncompatible(
            PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig
            | PeerIncompatible::ServerDoesNotSupportTls12Or13
            | PeerIncompatible::SupportedVersionsExtensionRequired,
        ) => TlsFailure::Version,
        _ => TlsFailure::Untrusted,
    }
}

/// The rustls failure behind a driver error, if there is one.
pub(crate) fn classify_tls_failure(e: &oracledb::Error) -> Option<TlsFailure> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(e);
    while let Some(err) = cur {
        if let Some(r) = err.downcast_ref::<rustls::Error>() {
            return Some(classify(r));
        }
        if let Some(r) = err
            .downcast_ref::<io::Error>()
            .and_then(|io| io.get_ref())
            .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        {
            return Some(classify(r));
        }
        cur = err.source();
    }
    None
}
