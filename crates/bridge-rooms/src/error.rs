/// Room-core failure. Every variant means "do not execute / connect / extend".
///
/// The messages are static: no command text, target or key material is ever echoed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RoomError {
    #[error("invalid input")]
    Invalid,
    #[error("not implemented")]
    NotImplemented,
    #[error("permission denied")]
    PermDenied,
    #[error("room busy")]
    Busy,
    #[error("room closed")]
    Closed,
    #[error("room session expired")]
    Expired,
    #[error("not found")]
    NotFound,
    #[error("illegal state transition")]
    IllegalTransition,
    #[error("rate limited")]
    RateLimited,
    #[error("approval not found")]
    ApprovalNotFound,
    #[error("approval expired")]
    ApprovalExpired,
    #[error("approval stale")]
    ApprovalStale,
    #[error("approval already consumed")]
    ApprovalAlreadyConsumed,
    #[error("approval signature invalid")]
    ApprovalSignatureInvalid,
    #[error("approval key not enrolled")]
    ApprovalKeyNotEnrolled,
    /// No enabled connection profile with that id.
    #[error("profile not found")]
    ProfileNotFound,
    /// PC-side registration only: link-local or cloud-metadata target.
    #[error("profile target forbidden")]
    ProfileForbiddenTarget,
    /// The execution profile changed since the PC approved it (AI rooms, design §3.3): no new
    /// start until the PC owner approves it again.
    #[error("profile needs reapproval")]
    ProfileReapprovalRequired,
    /// PC-side update of an execution profile that loosens it (design §3.3) without the owner's
    /// confirmation of every loosening.
    #[error("profile change needs confirmation")]
    ProfileConfirmationRequired,
    /// Same `(deviceId, clientRequestId)` was resent with a different text.
    #[error("duplicate request with different text")]
    DuplicateMismatch,
    /// The text about to be executed is not the text that was prepared and authorized.
    #[error("executed text differs from prepared text")]
    TextMismatch,
    #[error("internal error")]
    Internal,
}

impl RoomError {
    /// Wire error code (PROTOCOL.md §7 and §10.6).
    pub fn code(self) -> &'static str {
        match self {
            RoomError::Invalid => "proto.invalid",
            RoomError::NotImplemented => "proto.not_implemented",
            RoomError::PermDenied => "perm.denied",
            RoomError::Busy => "room.busy",
            RoomError::Closed => "room.closed",
            RoomError::Expired => "room.expired",
            RoomError::NotFound => "room.not_found",
            RoomError::IllegalTransition => "command.illegal_state",
            RoomError::RateLimited => "rate.limited",
            RoomError::ApprovalNotFound => "approval.not_found",
            RoomError::ApprovalExpired => "approval.expired",
            RoomError::ApprovalStale => "approval.stale",
            RoomError::ApprovalAlreadyConsumed => "approval.already_consumed",
            RoomError::ApprovalSignatureInvalid => "approval.signature_invalid",
            RoomError::ApprovalKeyNotEnrolled => "approval.key_not_enrolled",
            RoomError::ProfileNotFound => "profile.not_found",
            RoomError::ProfileForbiddenTarget => "profile.forbidden_target",
            RoomError::ProfileReapprovalRequired => "profile.reapproval_required",
            RoomError::ProfileConfirmationRequired => "profile.confirmation_required",
            RoomError::DuplicateMismatch => "command.duplicate_mismatch",
            RoomError::TextMismatch => "command.text_mismatch",
            RoomError::Internal => "internal",
        }
    }
}
