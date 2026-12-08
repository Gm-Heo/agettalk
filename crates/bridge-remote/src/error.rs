//! Typed adapter errors with static messages and wire codes.
//!
//! No variant carries a password, passphrase, key, command text, command output, remote error
//! text or file content. `Display` is static, so logging an error never leaks any of them. The
//! host-key variants carry the presented key's algorithm and SHA-256 fingerprint (public data
//! the PC needs for `hostkey.pending`).

use bridge_rooms::RoomError;
use russh::ChannelOpenFailure;

use crate::hostkey::HostKey;

/// Why a `direct-tcpip` channel was refused (RFC 4254 §5.1 reason codes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelRefusal {
    /// The server does not allow TCP forwarding (`AllowTcpForwarding no`, `permitopen`, ...).
    Prohibited,
    /// Forwarding is allowed, but the server could not reach the destination.
    ConnectFailed,
    /// The server does not know `direct-tcpip`.
    UnknownChannelType,
    ResourceShortage,
    Other,
}

impl From<&ChannelOpenFailure> for TunnelRefusal {
    fn from(f: &ChannelOpenFailure) -> Self {
        match f {
            ChannelOpenFailure::AdministrativelyProhibited => TunnelRefusal::Prohibited,
            ChannelOpenFailure::ConnectFailed => TunnelRefusal::ConnectFailed,
            ChannelOpenFailure::UnknownChannelType => TunnelRefusal::UnknownChannelType,
            ChannelOpenFailure::ResourceShortage => TunnelRefusal::ResourceShortage,
            ChannelOpenFailure::Other { .. } => TunnelRefusal::Other,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RemoteError {
    /// No enabled profile with that id.
    #[error("profile not found")]
    ProfileNotFound,
    /// The profile is not an SSH target (or a DB profile without an SSH hop), or the
    /// operation does not fit the profile (exec on a tunnel-only session, tunnel on a shell
    /// session, wrong auth method, wrong keyId).
    #[error("operation does not match the profile")]
    ProfileMismatch,
    /// A resolved address (or the tunnel destination) is link-local, metadata, multicast, ...
    #[error("target address forbidden")]
    ForbiddenTarget,
    /// Name resolution failed or returned nothing.
    #[error("target name could not be resolved")]
    Resolve,
    /// TCP connect failed, SSH handshake failed, or a bounded wait timed out (channel open,
    /// exec/subsystem request, shell probe, SFTP listing or tail deadline).
    #[error("remote unreachable")]
    Unreachable,
    /// No trusted key for this host:port. The key was recorded for PC approval.
    #[error("host key unknown")]
    HostKeyUnknown(HostKey),
    /// No trusted key for this host:port, and the pending-approval queue is full: the key was
    /// **not** recorded. The PC must clear old pending keys before this one can be approved.
    #[error("host key pending queue full")]
    HostKeyPendingFull(HostKey),
    /// A key is trusted for this host:port but the server presented a different one.
    #[error("host key mismatch")]
    HostKeyMismatch(HostKey),
    /// Host certificates and keys we cannot fingerprint are refused.
    #[error("host key type unsupported")]
    HostKeyUnsupported,
    /// The server refused the credentials, or the key passphrase was wrong.
    #[error("remote authentication failed")]
    AuthFailed,
    /// PC-side key registration: the private key file is not encrypted.
    #[error("private key is not encrypted")]
    KeyNotEncrypted,
    /// PC-side key registration: algorithm, cipher or KDF not supported.
    #[error("private key type unsupported")]
    KeyUnsupported,
    /// PC-side key registration: not a parseable OpenSSH private key.
    #[error("private key invalid")]
    KeyInvalid,
    /// A command is already running on this session, or the session has no free channel.
    #[error("session busy")]
    Busy,
    /// The remote login shell did not pass the POSIX probe; direct commands are disabled.
    #[error("remote shell unsupported")]
    ShellUnsupported,
    /// No verified working directory; refresh it before running commands.
    #[error("working directory not verified")]
    CwdUnknown,
    /// A managed `cd` failed (no such directory, permission, ...). The cwd is unchanged.
    #[error("change directory failed")]
    CdFailed,
    /// Input refused before anything was sent (length, NUL, path rules, ...).
    #[error("invalid input")]
    Invalid,
    /// The registered log list does not contain this path.
    #[error("path not registered")]
    NotRegistered,
    /// The server refused a request on an open connection (exec, subsystem).
    #[error("remote request refused")]
    RequestRefused,
    /// An SFTP request failed (no such file, permission denied, ...). Status code only.
    #[error("sftp request failed")]
    Sftp,
    /// The server refused the `direct-tcpip` channel.
    #[error("tunnel refused")]
    TunnelDenied(TunnelRefusal),
    /// DB: the profile has no registered TLS trust, or the server does not offer TLS. Nothing
    /// was sent in plaintext (the credentials go only after a verified TLS handshake).
    #[error("db tls required")]
    DbTlsRequired,
    /// DB: the server certificate did not chain to the profile's anchor, or did not carry the
    /// expected name. Credentials were not sent.
    #[error("db certificate not trusted")]
    DbTlsUntrusted,
    /// DB: the server does not speak TLS 1.3 (a TLS 1.2-only server). Nothing was verified or
    /// sent; the server's TLS settings must change.
    #[error("db tls version unsupported")]
    DbTlsVersion,
    /// DB (PostgreSQL): the profile requires SCRAM channel binding and the server did not offer
    /// `SCRAM-SHA-256-PLUS` (a pooler or proxy that ends TLS, or a certificate whose binding
    /// cannot be computed). Refused before the SCRAM exchange started.
    #[error("db channel binding required")]
    DbChannelBindingRequired,
    /// DB: the server refused a request. Only the numeric MySQL error code is kept (no message).
    #[error("db request failed")]
    DbServer(u16),
    /// DB (PostgreSQL): the server refused a request. Only the SQLSTATE is kept (no message).
    #[error("db request failed")]
    DbSqlState(crate::db::pg::SqlState),
    /// DB: the statement cannot run as one prepared statement and is not an allow-listed read
    /// that may use the text protocol (multi-statements, BEGIN, LOCK TABLES, ...).
    #[error("db statement unsupported")]
    DbUnsupported,
    /// DB: after a statement the session was no longer autocommit / read-only as required.
    /// The session was closed.
    #[error("db session policy violated")]
    DbSessionPolicy,
    /// DB: the server asked for an authentication plugin this build does not support
    /// (`client_ed25519`, `parsec`, `sha256_password`, `mysql_clear_password`, old or unknown
    /// plugins). Refused before the password was used.
    #[error("db authentication plugin unsupported")]
    DbAuthUnsupported,
    /// DB (Oracle): the server refused a request. Only the ORA error number is kept (no
    /// message); listener refusals carry the TNS number (12514 unknown service, ...).
    #[error("db request failed")]
    DbOracle(u32),
    /// DB (Oracle): the listener answered with a redirect (RAC/SCAN, shared server). Following
    /// it would leave the SSH tunnel or the checked address, so the connection is refused
    /// before authentication.
    #[error("db listener redirect refused")]
    DbRedirectRefused,
    /// The SSH connection is gone.
    #[error("connection closed")]
    Closed,
    #[error("internal error")]
    Internal,
}

impl RemoteError {
    /// Wire error code (PROTOCOL.md §7, §10.6). `remote.unreachable` and `remote.failed` are
    /// new in S3 and still need a line in PROTOCOL §10.6 (S5), as does `hostkey.pending_full`.
    pub fn code(&self) -> &'static str {
        match self {
            RemoteError::ProfileNotFound => RoomError::ProfileNotFound.code(),
            RemoteError::ProfileMismatch | RemoteError::Invalid => RoomError::Invalid.code(),
            RemoteError::ForbiddenTarget => RoomError::ProfileForbiddenTarget.code(),
            RemoteError::Resolve | RemoteError::Unreachable => "remote.unreachable",
            RemoteError::HostKeyUnknown(_) | RemoteError::HostKeyUnsupported => "hostkey.unknown",
            RemoteError::HostKeyPendingFull(_) => "hostkey.pending_full",
            RemoteError::HostKeyMismatch(_) => "hostkey.mismatch",
            RemoteError::AuthFailed => "auth.remote_failed",
            RemoteError::KeyNotEncrypted
            | RemoteError::KeyUnsupported
            | RemoteError::KeyInvalid => RoomError::Invalid.code(),
            RemoteError::Busy => RoomError::Busy.code(),
            RemoteError::ShellUnsupported => RoomError::NotImplemented.code(),
            RemoteError::NotRegistered => RoomError::PermDenied.code(),
            RemoteError::CwdUnknown
            | RemoteError::CdFailed
            | RemoteError::RequestRefused
            | RemoteError::Sftp => "remote.failed",
            RemoteError::TunnelDenied(_) => "tunnel.denied",
            RemoteError::DbTlsRequired => "db.tls_required",
            RemoteError::DbTlsUntrusted => "db.tls_untrusted",
            RemoteError::DbTlsVersion => "db.tls_version",
            RemoteError::DbChannelBindingRequired => "db.channel_binding_required",
            RemoteError::DbServer(_) | RemoteError::DbSqlState(_) | RemoteError::DbOracle(_) => {
                "db.error"
            }
            RemoteError::DbRedirectRefused => "db.redirect_refused",
            RemoteError::DbUnsupported => RoomError::NotImplemented.code(),
            RemoteError::DbSessionPolicy => "db.session_policy",
            RemoteError::DbAuthUnsupported => "db.auth_unsupported",
            RemoteError::Closed => RoomError::Closed.code(),
            RemoteError::Internal => RoomError::Internal.code(),
        }
    }

    /// The database's own error number behind `db.error`, as a short code safe to show and to
    /// audit: `mysql:<n>` (MySQL/MariaDB error number), `sqlstate:<5 chars>` (PostgreSQL) or
    /// `ora:<n>` (Oracle). Built from the number only, never from a message, so it can't carry
    /// a value, a name or a secret. `None` for every other error.
    pub fn db_detail(&self) -> Option<String> {
        match self {
            RemoteError::DbServer(n) => Some(format!("mysql:{n}")),
            RemoteError::DbSqlState(s) => Some(format!("sqlstate:{}", s.as_str())),
            RemoteError::DbOracle(n) => Some(format!("ora:{n}")),
            _ => None,
        }
    }

    /// The room-core error with the same meaning, where one exists.
    pub fn room_error(&self) -> Option<RoomError> {
        Some(match self {
            RemoteError::ProfileNotFound => RoomError::ProfileNotFound,
            RemoteError::ProfileMismatch
            | RemoteError::Invalid
            | RemoteError::KeyNotEncrypted
            | RemoteError::KeyUnsupported
            | RemoteError::KeyInvalid => RoomError::Invalid,
            RemoteError::ForbiddenTarget => RoomError::ProfileForbiddenTarget,
            RemoteError::Busy => RoomError::Busy,
            RemoteError::ShellUnsupported | RemoteError::DbUnsupported => RoomError::NotImplemented,
            RemoteError::NotRegistered => RoomError::PermDenied,
            RemoteError::Closed => RoomError::Closed,
            RemoteError::Internal => RoomError::Internal,
            _ => return None,
        })
    }
}

impl From<RoomError> for RemoteError {
    fn from(e: RoomError) -> Self {
        match e {
            RoomError::ProfileNotFound => RemoteError::ProfileNotFound,
            RoomError::ProfileForbiddenTarget => RemoteError::ForbiddenTarget,
            RoomError::PermDenied => RemoteError::NotRegistered,
            RoomError::Busy => RemoteError::Busy,
            RoomError::Closed => RemoteError::Closed,
            RoomError::Internal => RemoteError::Internal,
            _ => RemoteError::Invalid,
        }
    }
}

/// Map a russh error on an established connection. Never includes remote text.
pub(crate) fn from_russh(e: &russh::Error) -> RemoteError {
    match e {
        russh::Error::ChannelOpenFailure(_) | russh::Error::RequestDenied => {
            RemoteError::RequestRefused
        }
        russh::Error::Disconnect
        | russh::Error::HUP
        | russh::Error::SendError
        | russh::Error::RecvError
        | russh::Error::ConnectionTimeout
        | russh::Error::KeepaliveTimeout
        | russh::Error::InactivityTimeout
        | russh::Error::IO(_) => RemoteError::Closed,
        _ => RemoteError::Internal,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::pg::SqlState;

    /// The detail is the number only: the same for every message the server could have sent.
    #[test]
    fn db_detail_is_a_bare_code() {
        assert_eq!(
            RemoteError::DbServer(1146).db_detail().as_deref(),
            Some("mysql:1146")
        );
        assert_eq!(
            RemoteError::DbSqlState(SqlState::QUERY_CANCELED)
                .db_detail()
                .as_deref(),
            Some("sqlstate:57014")
        );
        assert_eq!(
            RemoteError::DbOracle(942).db_detail().as_deref(),
            Some("ora:942")
        );
        for e in [
            RemoteError::AuthFailed,
            RemoteError::DbTlsRequired,
            RemoteError::DbUnsupported,
            RemoteError::Closed,
        ] {
            assert_eq!(e.db_detail(), None, "{e:?}");
        }
        // The wire code itself stays the one coarse `db.error`.
        assert_eq!(RemoteError::DbServer(1146).code(), "db.error");
    }
}
