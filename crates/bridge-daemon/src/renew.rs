//! Device certificate renewal over the authenticated service connection (PROTOCOL.md §1.3,
//! SEC-RENEW-*). The WebSocket side (`service.rs`) only decodes `cert.renew` and passes it here;
//! the checks, the issuance and the durable write are in `bridge/renew_ops.rs`, which owns the
//! store and the registry writer.
//!
//! Order of a renewal (one at a time per Bridge, serialized with the other device writes):
//! 1. the connection's gates again (emergency lock, registration, revocation, serial, expiry),
//! 2. the per-device rate limit (every attempt counts),
//! 3. window, CSR proof of possession, same key ([`bridge_security::renewal::check_renewal`]),
//! 4. issue (memory only), 5. write record + audit entry (disk first: it makes a certificate
//!    valid), 6. registry in memory, 7. gates once more, then the answer.
//!
//! A failure at any step leaves the current certificate valid. The certificate the phone used
//! stays valid as the grace certificate until its own notAfter, or until the phone opens a
//! WebSocket with the new one ([`CertRenewal::confirm`]).

use std::future::Future;
use std::pin::Pin;

use bridge_protocol::ErrorCode;
use bridge_security::device_cert::DevicePrincipal;
use time::OffsetDateTime;

use crate::state::AccessError;

/// The new certificate, for the `cert.renewed` answer.
pub(crate) struct Renewed {
    pub cert_der: Vec<u8>,
    pub ca_cert_der: Vec<u8>,
    pub not_after: OffsetDateTime,
}

/// Why a renewal was not done. The current certificate stays valid in every case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RenewRefusal {
    /// The connection lost access meanwhile (locked, revoked, expired, serial no longer valid).
    Access(AccessError),
    NotDue,
    KeyMismatch,
    BadCsr,
    RateLimited,
    /// Not saved, or unknown whether saved, or the Bridge is busy or stopping.
    Failed,
}

impl RenewRefusal {
    pub(crate) fn code(self) -> ErrorCode {
        match self {
            Self::Access(AccessError::EmergencyLocked) => ErrorCode::EmergencyLocked,
            Self::Access(_) => ErrorCode::AuthRevoked,
            Self::NotDue => ErrorCode::CertNotDue,
            Self::KeyMismatch => ErrorCode::CertKeyMismatch,
            Self::BadCsr => ErrorCode::ProtoInvalid,
            Self::RateLimited => ErrorCode::RateLimited,
            Self::Failed => ErrorCode::CertRenewFailed,
        }
    }
}

pub(crate) type RenewFuture = Pin<Box<dyn Future<Output = Result<Renewed, RenewRefusal>> + Send>>;

pub(crate) trait CertRenewal: Send + Sync {
    /// Starts a renewal for an authorized connection. It runs to its end even if the returned
    /// future is dropped (the WebSocket was cut).
    fn renew(&self, principal: DevicePrincipal, csr_der: Vec<u8>) -> RenewFuture;

    /// The connection authenticated with the device's current certificate: drop the grace
    /// certificate, if there is one (memory at once, disk in the background). Never waits.
    fn confirm(&self, principal: &DevicePrincipal);
}
