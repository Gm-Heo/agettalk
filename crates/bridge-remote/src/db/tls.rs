//! DB TLS options (design §3.4 "TLS 필수", threat T37).
//!
//! mysql_async 0.37.1 (read from source, `io/tls/rustls_io.rs`) builds a fresh rustls
//! `ClientConfig` per connection from `SslOpts`: a `RootCertStore` with the given roots (plus the
//! bundled Mozilla roots unless disabled) and webpki chain + name verification. There is no hook
//! for a custom `ServerCertVerifier`, so an SPKI/leaf-hash pin cannot be expressed. What we use:
//!
//! - the profile's single anchor (a private CA, or the server's own self-signed certificate) as
//!   the **only** root: `with_disable_built_in_roots(true)`;
//! - name verification on, against the profile's `server_name` (or the DB host), passed as the
//!   TLS name override, so over an SSH tunnel stream it still checks the DB server's identity;
//! - `accept_invalid_certs` and `skip_domain_validation` explicitly off.
//!
//! The protocol version comes from rustls's defaults. The workspace builds rustls without the
//! `tls12` feature (mysql_async adds `tls12` only through its `default-rustls*` features, which
//! we do not enable), so DB connections are TLS 1.3 only. A MySQL server must offer TLS 1.3
//! (MySQL 8.0.16+ built with OpenSSL 1.1.1+).
//!
//! When `SslOpts` is set, mysql_async refuses a server that does not advertise `CLIENT_SSL`
//! (`DriverError::NoClientSslFlagFromServer`) **before** it sends the handshake response, and
//! the credentials go only over the TLS stream.

use bridge_rooms::profile::{DbTlsTrust, MAX_TLS_ANCHOR_BYTES};
use mysql_async::SslOpts;
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, ServerName};

use crate::error::RemoteError;

/// PC-side check of a trust anchor before it is stored in a profile, repeated at connect time.
/// The anchor must be one DER X.509 certificate that rustls accepts as a root.
pub fn check_trust_anchor(der: &[u8]) -> Result<(), RemoteError> {
    if der.is_empty() || der.len() > MAX_TLS_ANCHOR_BYTES {
        return Err(RemoteError::Invalid);
    }
    let mut store = RootCertStore::empty();
    store
        .add(CertificateDer::from(der.to_vec()))
        .map_err(|_| RemoteError::Invalid)
}

/// The TLS options of every DB connection. Never "preferred", never without verification.
pub(crate) fn ssl_opts(trust: &DbTlsTrust, server_name: &str) -> Result<SslOpts, RemoteError> {
    check_trust_anchor(&trust.anchor_der)?;
    ServerName::try_from(server_name).map_err(|_| RemoteError::Invalid)?;
    Ok(SslOpts::default()
        .with_root_certs(vec![trust.anchor_der.clone().into()])
        .with_disable_built_in_roots(true)
        .with_danger_accept_invalid_certs(false)
        .with_danger_skip_domain_validation(false)
        .with_danger_tls_hostname_override(Some(server_name.to_owned())))
}

/// True if a connect error came from certificate or TLS-name verification.
pub(crate) fn is_tls_failure(e: &mysql_async::Error) -> bool {
    use mysql_async::{Error, IoError};
    match e {
        Error::Io(IoError::Tls(_)) => true,
        Error::Io(IoError::Io(io)) => io
            .get_ref()
            .is_some_and(|inner| inner.downcast_ref::<rustls::Error>().is_some()),
        _ => false,
    }
}
