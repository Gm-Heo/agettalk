//! PostgreSQL TLS (design §3.4 "TLS 필수", threat T37), our own rustls connector.
//!
//! tokio-postgres hands TLS to a [`TlsConnect`] implementation and only decides *whether* TLS is
//! used (`sslmode`). We always use `sslmode=require` (never `prefer`, never `disable`): after the
//! `SSLRequest` a server that answers `N` is refused before the startup message, so the user
//! name, database and password never travel in plaintext. `require` alone does **not** verify
//! anything in tokio-postgres; all verification is here:
//!
//! - rustls with the ring provider and **TLS 1.3 only** (set explicitly, not just by the
//!   workspace's missing `tls12` feature);
//! - the profile's single anchor (private CA or the server's own self-signed certificate) is the
//!   only root; webpki chain and name verification against the profile's `server_name` (or the DB
//!   host), so over an SSH tunnel the DB server's own identity is still checked;
//! - ALPN `postgresql` (required by PostgreSQL 17+ for direct TLS, ignored by older servers);
//! - no session resumption: every connection (work and cancel) runs a full, verified handshake.
//!
//! SCRAM channel binding: the stream offers `tls-server-end-point` data, the hash of the
//! verified server certificate (RFC 5929: the hash of its signature algorithm, SHA-256 for
//! MD5/SHA-1; none for RSASSA-PSS and EdDSA certificates). The patched driver then uses
//! `SCRAM-SHA-256-PLUS` whenever the server offers it, and `PgChannelBinding::Require` (the
//! default) refuses a server that does not offer it. This binds the SCRAM proof to this TLS
//! session, so a proxy holding another certificate the profile also trusts cannot relay it.
//!
//! A server that only speaks TLS 1.2 (or older) is [`RemoteError::DbTlsVersion`], not
//! [`RemoteError::DbTlsUntrusted`]: see [`classify_tls_failure`].

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bridge_rooms::profile::DbTlsTrust;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::tls::{ChannelBinding, TlsConnect, TlsStream};

use crate::db::check_trust_anchor;
use crate::error::RemoteError;

/// A verified TLS connector for one profile. Cheap to clone (shared config).
#[derive(Clone)]
pub(crate) struct PgTls {
    config: Arc<ClientConfig>,
    name: ServerName<'static>,
}

impl std::fmt::Debug for PgTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgTls").field("name", &self.name).finish()
    }
}

impl PgTls {
    pub(crate) fn new(trust: &DbTlsTrust, server_name: &str) -> Result<Self, RemoteError> {
        check_trust_anchor(&trust.anchor_der)?;
        let name =
            ServerName::try_from(server_name.to_owned()).map_err(|_| RemoteError::Invalid)?;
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
        config.alpn_protocols = vec![b"postgresql".to_vec()];
        config.resumption = rustls::client::Resumption::disabled();
        Ok(Self {
            config: Arc::new(config),
            name,
        })
    }

    #[cfg(test)]
    pub(crate) fn config(&self) -> &ClientConfig {
        &self.config
    }
}

impl<S> TlsConnect<S> for PgTls
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = PgTlsStream<S>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<PgTlsStream<S>>> + Send>>;

    fn connect(self, stream: S) -> Self::Future {
        Box::pin(async move {
            let s = tokio_rustls::TlsConnector::from(self.config)
                .connect(self.name, stream)
                .await?;
            // The leaf certificate rustls has just verified.
            let binding = s
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|c| c.first())
                .map(|leaf| leaf.as_ref().to_vec());
            Ok(PgTlsStream(s, binding))
        })
    }
}

/// The TLS stream tokio-postgres runs the protocol over, with the verified server leaf
/// certificate (DER) for channel binding.
pub struct PgTlsStream<S>(tokio_rustls::client::TlsStream<S>, Option<Vec<u8>>);

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for PgTlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for PgTlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream for PgTlsStream<S> {
    fn channel_binding(&self) -> ChannelBinding {
        match &self.1 {
            Some(leaf) => ChannelBinding::from_server_certificate(leaf),
            None => ChannelBinding::none(),
        }
    }
}

/// What a rustls failure during the handshake means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TlsFailure {
    /// The server does not speak TLS 1.3: it answered with a `protocol_version` alert, or with a
    /// TLS 1.2 (or older) `ServerHello`. No certificate was looked at.
    Version,
    /// Certificate or name verification failed, or any other TLS protocol error.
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

/// The rustls failure behind a connect error, if there is one.
pub(crate) fn classify_tls_failure(e: &tokio_postgres::Error) -> Option<TlsFailure> {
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
