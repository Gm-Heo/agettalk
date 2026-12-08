use std::fmt;

/// Error codes from PROTOCOL.md §7.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    AuthPrincipalMismatch,
    AuthRevoked,
    AuthExpired,
    PermDenied,
    ProtoInvalid,
    ProtoTooLarge,
    ProtoUnknownType,
    ProtoDuplicate,
    ProtoNotImplemented,
    RateLimited,
    ApprovalNotFound,
    ApprovalExpired,
    ApprovalStale,
    ApprovalDigestMismatch,
    ApprovalAlreadyConsumed,
    ApprovalInvalidOption,
    RoomNotFound,
    RoomInputLocked,
    LeaseNotHeld,
    EmergencyLocked,
    /// `cert.renew` outside the renewal window (PROTOCOL.md §1.3).
    CertNotDue,
    /// `cert.renew` with a CSR for another key than the connection's certificate.
    CertKeyMismatch,
    /// `cert.renew` could not be completed (not saved, or the device changed meanwhile). The
    /// current certificate stays valid.
    CertRenewFailed,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::AuthPrincipalMismatch => "auth.principal_mismatch",
            ErrorCode::AuthRevoked => "auth.revoked",
            ErrorCode::AuthExpired => "auth.expired",
            ErrorCode::PermDenied => "perm.denied",
            ErrorCode::ProtoInvalid => "proto.invalid",
            ErrorCode::ProtoTooLarge => "proto.too_large",
            ErrorCode::ProtoUnknownType => "proto.unknown_type",
            ErrorCode::ProtoDuplicate => "proto.duplicate",
            ErrorCode::ProtoNotImplemented => "proto.not_implemented",
            ErrorCode::RateLimited => "rate.limited",
            ErrorCode::ApprovalNotFound => "approval.not_found",
            ErrorCode::ApprovalExpired => "approval.expired",
            ErrorCode::ApprovalStale => "approval.stale",
            ErrorCode::ApprovalDigestMismatch => "approval.digest_mismatch",
            ErrorCode::ApprovalAlreadyConsumed => "approval.already_consumed",
            ErrorCode::ApprovalInvalidOption => "approval.invalid_option",
            ErrorCode::RoomNotFound => "room.not_found",
            ErrorCode::RoomInputLocked => "room.input_locked",
            ErrorCode::LeaseNotHeld => "lease.not_held",
            ErrorCode::EmergencyLocked => "emergency.locked",
            ErrorCode::CertNotDue => "cert.not_due",
            ErrorCode::CertKeyMismatch => "cert.key_mismatch",
            ErrorCode::CertRenewFailed => "cert.renew_failed",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// WebSocket close codes (PROTOCOL.md §7).
pub mod close_code {
    pub const AUTH: u16 = 4401;
    pub const PERM: u16 = 4403;
    pub const EMERGENCY: u16 = 4408;
    pub const TOO_LARGE: u16 = 4413;
    pub const RATE: u16 = 4429;
}

/// A protocol validation failure. `detail` is a static string, so it can never echo
/// attacker-controlled payload contents into logs.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{code}: {detail}")]
pub struct ProtocolError {
    pub code: ErrorCode,
    pub detail: &'static str,
}

impl ProtocolError {
    pub const fn new(code: ErrorCode, detail: &'static str) -> Self {
        Self { code, detail }
    }
}
