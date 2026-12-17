//! The daemon's values and results as the admin protocol has them (design appendix A30.4).
//!
//! Every `match` here names every variant, with **no wildcard**: a new daemon value doesn't
//! compile until someone has decided what it means on the wire. Refusals **before** acceptance
//! become the immediate codes that `bridge_admin`'s rule table counts as "not run" (or, for a few,
//! "unclear"). Results **after** acceptance only ever become an [`Outcome`] with its
//! [`StoreErrorKind`], sent through `operationGet`: never a code that says "not run".

use bridge_admin::proto::{
    self as w, ApprovalStop, ApprovalStopped, CommandResult, DeviceId, DeviceRef, Empty, ErrorBody,
    ErrorCode, ForcePhase, LockInput, LockNumber as WireNumber, MissedRejections, NotRegistered,
    NotSaved as WireNotSaved, NotSavedReason, NotStarted, NotStartedReason, NotWithdrawn,
    NotWithdrawnSave, Outcome, PairingPhase, PairingStartFailed, PairingStartFailure, RetryHint,
    RevokeSave, SaveResult, SessionId, SessionRef, ShutdownConcerns, StoreErrorKind, UnlockSave,
    Unlocked, UnsavedInput, UnsavedState,
};
use bridge_security::pairing::{PairingError, SessionPhase};
use bridge_storage::{AuditEvent, RevokeResult, StoreError};
use tokio::time::Instant;

use crate::bridge::{
    ApproveFailure, ApproveRefusal, BeforeWrite, LockError, QrRefusal, RejectRefusal, RevokeError,
    StartFailure, StartRefusal, UnlockOutcome, UnlockRefusal, WithdrawCause,
};
use crate::saves::{AdminView, ExitBlocker, OperationKind, SaveItem, SaveState, ShutdownPhase};

pub(super) fn error(code: ErrorCode) -> CommandResult {
    CommandResult::Error(ErrorBody { code })
}

pub(super) fn not_started(reason: NotStartedReason) -> CommandResult {
    CommandResult::NotStarted(NotStarted { reason })
}

pub(super) fn internal() -> CommandResult {
    error(ErrorCode::Internal)
}

// ------------------------------------------------------------------ refusals before acceptance

pub(super) fn start_refusal(r: &StartRefusal) -> CommandResult {
    match r {
        StartRefusal::TooManyStarts => not_started(NotStartedReason::TooManyStarts),
        StartRefusal::EmergencyLocked => error(ErrorCode::EmergencyLocked),
        StartRefusal::ShuttingDown => error(ErrorCode::ShuttingDown),
        StartRefusal::SavingStopped(_) => not_started(NotStartedReason::SavingStopped),
        StartRefusal::PairingActive => error(ErrorCode::PairingActive),
        StartRefusal::Poisoned => internal(),
    }
}

/// Every refusal here changed nothing (A20, A31). `Changed` means that the pairing the owner was
/// shown is not the one pending now: the reservation runs only after the admission and the lock
/// check passed, under one `Saves` guard, so a refused admission or a lock never shows up as
/// `Changed`. It is sent as documented, and nothing retries it.
pub(super) fn approve_refusal(r: &ApproveRefusal) -> CommandResult {
    match r {
        ApproveRefusal::ShuttingDown => error(ErrorCode::ShuttingDown),
        ApproveRefusal::Busy => not_started(NotStartedReason::TooManyOperations),
        ApproveRefusal::EmergencyLocked => error(ErrorCode::EmergencyLocked),
        ApproveRefusal::Changed => error(ErrorCode::PairingChanged),
        ApproveRefusal::Poisoned => internal(),
    }
}

pub(super) fn unlock_refusal(r: UnlockRefusal) -> CommandResult {
    match r {
        UnlockRefusal::ShuttingDown => error(ErrorCode::ShuttingDown),
        UnlockRefusal::EpochMismatch => error(ErrorCode::LockEpochMismatch),
        UnlockRefusal::NotLocked => error(ErrorCode::NotLocked),
        UnlockRefusal::LockSavePending => error(ErrorCode::LockSavePending),
        UnlockRefusal::InProgress => not_started(NotStartedReason::InProgress),
        UnlockRefusal::Poisoned => internal(),
    }
}

pub(super) fn reject_refusal(r: RejectRefusal) -> CommandResult {
    match r {
        // Both are "unclear" for a reject: a repeat may follow one that ran.
        RejectRefusal::StaleSession => error(ErrorCode::StaleSession),
        RejectRefusal::Changed => error(ErrorCode::PairingChanged),
    }
}

pub(super) fn qr_refusal(r: QrRefusal) -> CommandResult {
    match r {
        QrRefusal::Stale => error(ErrorCode::StaleSession),
        QrRefusal::NotOpen => error(ErrorCode::SessionNotOpen),
        // The real reply can't be built. Nothing was made or used up by asking.
        QrRefusal::Unavailable => error(ErrorCode::ReplyUnavailable),
    }
}

/// `pairingCancel` only has `staleSession` (unclear, because a repeat may follow one that ran)
/// and `pairingFailed`. `close_session` itself only gives `NotFound` and `Closed`.
pub(super) fn cancel_error(e: &PairingError) -> CommandResult {
    match e {
        PairingError::NotFound | PairingError::Closed => error(ErrorCode::StaleSession),
        PairingError::Active
        | PairingError::NotDeliverable
        | PairingError::Expired
        | PairingError::Unauthorized
        | PairingError::AlreadyUsed
        | PairingError::LockedOut
        | PairingError::Invalid
        | PairingError::Csr(_)
        | PairingError::CommitmentMismatch
        | PairingError::NotPending
        | PairingError::NotRevealed
        | PairingError::Internal => error(ErrorCode::PairingFailed),
    }
}

// ------------------------------------------------------------------ results after acceptance

/// Only the kind is sent, never the text (it can contain paths). `Unknown` is a write whose
/// result isn't known.
pub(super) fn store_error(e: &StoreError) -> StoreErrorKind {
    if e.is_permanent() {
        return StoreErrorKind::Permanent;
    }
    match e {
        StoreError::Unknown(_) => StoreErrorKind::Unknown,
        StoreError::Refused(_)
        | StoreError::NotSaved(_)
        | StoreError::AnchorBehind(_)
        | StoreError::Closed => StoreErrorKind::NotPermanent,
    }
}

/// What a failed save of a lock or revocation left on disk, from the **inner** error, never from
/// the outer name (section 0, item 4): `NotPersisted` can wrap `AnchorBehind`, which was saved.
fn failed_save(e: &StoreError) -> SaveResult {
    let not_saved = |reason| SaveResult::NotSaved(WireNotSaved { reason });
    match e {
        StoreError::NotSaved(_) => not_saved(NotSavedReason::WriteFailed),
        StoreError::Refused(_) => not_saved(NotSavedReason::Refused),
        StoreError::Closed => not_saved(NotSavedReason::Closed),
        StoreError::Unknown(_) => SaveResult::Unknown(Empty {}),
        StoreError::AnchorBehind(_) => SaveResult::SavedRollbackProtectionBehind(Empty {}),
    }
}

fn lock_save(result: SaveResult) -> w::LockSaveResult {
    match result {
        SaveResult::Saved(e) => w::LockSaveResult::Saved(e),
        SaveResult::NotSaved(n) => w::LockSaveResult::NotSaved(n),
        SaveResult::Unknown(e) => w::LockSaveResult::Unknown(e),
        SaveResult::SavedRollbackProtectionBehind(e) => {
            w::LockSaveResult::SavedRollbackProtectionBehind(e)
        }
    }
}

pub(super) fn lock_outcome(
    epoch: w::LockEpoch,
    number: WireNumber,
    saved: Result<usize, LockError>,
) -> (Outcome, StoreErrorKind) {
    let (result, kind) = match saved {
        Ok(_) => (w::LockSaveResult::Saved(Empty {}), StoreErrorKind::None),
        Err(LockError::Superseded { .. }) => (
            w::LockSaveResult::Superseded(Empty {}),
            StoreErrorKind::None,
        ),
        Err(LockError::NotPersisted { source, .. }) => {
            (lock_save(failed_save(&source)), store_error(&source))
        }
        Err(LockError::RollbackProtectionBehind { source, .. }) => (
            w::LockSaveResult::SavedRollbackProtectionBehind(Empty {}),
            store_error(&source),
        ),
    };
    let outcome = Outcome::LockSave(w::LockSave {
        lock_epoch: epoch,
        lock_number: number,
        result,
    });
    (outcome, kind)
}

pub(super) fn revoke_outcome(
    device_id: DeviceId,
    newly_cut: bool,
    saved: Result<RevokeResult, RevokeError>,
) -> (Outcome, StoreErrorKind) {
    let saved_now = |save| RevokeSave { device_id, save };
    let as_kind = |save: RevokeSave| {
        if newly_cut {
            Outcome::Revoked(save)
        } else {
            Outcome::AlreadyRevoked(save)
        }
    };
    match saved {
        Ok(RevokeResult::Revoked) => (
            Outcome::Revoked(saved_now(SaveResult::Saved(Empty {}))),
            StoreErrorKind::None,
        ),
        // `NotFound` on disk: it can't come back either. Not newly cut, or `saved` would
        // have said `Revoked`.
        Ok(RevokeResult::AlreadyRevoked | RevokeResult::NotFound) => (
            Outcome::AlreadyRevoked(saved_now(SaveResult::Saved(Empty {}))),
            StoreErrorKind::None,
        ),
        Err(RevokeError::NotPersisted(e)) => (as_kind(saved_now(failed_save(&e))), store_error(&e)),
        Err(RevokeError::RollbackProtectionBehind(e)) => (
            as_kind(saved_now(SaveResult::SavedRollbackProtectionBehind(
                Empty {},
            ))),
            store_error(&e),
        ),
    }
}

pub(super) fn unlock_outcome(o: &UnlockOutcome) -> (Outcome, StoreErrorKind) {
    match o {
        // Only after a write that returned `Ok`.
        UnlockOutcome::Unlocked => (
            Outcome::Unlocked(Unlocked {
                save: UnlockSave::Saved,
            }),
            StoreErrorKind::None,
        ),
        UnlockOutcome::StillLocked(e) => (Outcome::StillLocked(Empty {}), store_error(e)),
        UnlockOutcome::LockMayBeLost(e) => (
            Outcome::StillLockedRestartUncertain(Empty {}),
            store_error(e),
        ),
        UnlockOutcome::Superseded => (Outcome::UnlockSuperseded(Empty {}), StoreErrorKind::None),
        UnlockOutcome::Internal => (Outcome::Internal(Empty {}), StoreErrorKind::Unknown),
    }
}

pub(super) fn start_outcome(r: &Result<uuid::Uuid, StartFailure>) -> (Outcome, StoreErrorKind) {
    let failed = |code| Outcome::PairingStartFailed(PairingStartFailed { code });
    match r {
        Ok(session) => (
            Outcome::PairingStarted(SessionRef {
                session_id: SessionId::from_uuid(*session),
            }),
            StoreErrorKind::None,
        ),
        Err(StartFailure::EmergencyLocked) => (
            failed(PairingStartFailure::LockedDuringStart),
            StoreErrorKind::None,
        ),
        Err(StartFailure::ShuttingDown) => (
            failed(PairingStartFailure::ShutdownDuringStart),
            StoreErrorKind::None,
        ),
        Err(StartFailure::SavingStopped(_)) => (
            failed(PairingStartFailure::NothingCanBeSaved),
            StoreErrorKind::Permanent,
        ),
        Err(StartFailure::PairingActive) => (
            failed(PairingStartFailure::OtherSessionActive),
            StoreErrorKind::None,
        ),
        Err(StartFailure::PortBusy) => (
            failed(PairingStartFailure::PreviousPortBusy),
            StoreErrorKind::None,
        ),
        Err(StartFailure::Setup(_)) => (
            failed(PairingStartFailure::SetupFailed),
            StoreErrorKind::None,
        ),
    }
}

/// Before the write, a pairing error means that the pairing ended or could no longer be
/// approved, except `Internal`: then the certificate couldn't be issued and the pairing may be
/// pending again, which isn't "ended". That one is `internal`.
fn ended_before_write(e: &PairingError) -> Option<ApprovalStop> {
    match e {
        PairingError::Internal => None,
        PairingError::Closed
        | PairingError::Active
        | PairingError::NotDeliverable
        | PairingError::Expired
        | PairingError::Unauthorized
        | PairingError::AlreadyUsed
        | PairingError::LockedOut
        | PairingError::Invalid
        | PairingError::Csr(_)
        | PairingError::CommitmentMismatch
        | PairingError::NotFound
        | PairingError::NotPending
        | PairingError::NotRevealed => Some(ApprovalStop::PairingEndedBeforeWrite),
    }
}

pub(super) fn approve_outcome(r: &Result<String, ApproveFailure>) -> (Outcome, StoreErrorKind) {
    let unknown = (Outcome::Internal(Empty {}), StoreErrorKind::Unknown);
    let stopped = |code| Outcome::ApprovalStopped(ApprovalStopped { code });
    match r {
        Ok(device) => match DeviceId::parse(device) {
            Ok(device_id) => (
                Outcome::RegisteredAwaitingCollection(DeviceRef { device_id }),
                StoreErrorKind::None,
            ),
            Err(_) => unknown,
        },
        Err(ApproveFailure::StoppedBeforeWrite(BeforeWrite::EmergencyLocked)) => (
            stopped(ApprovalStop::LockedBeforeWrite),
            StoreErrorKind::None,
        ),
        Err(ApproveFailure::StoppedBeforeWrite(BeforeWrite::Pairing(e))) => {
            match ended_before_write(e) {
                Some(code) => (stopped(code), StoreErrorKind::None),
                None => unknown,
            }
        }
        Err(ApproveFailure::NotRegistered(e)) => {
            let retry = if e.is_permanent() {
                RetryHint::Never
            } else {
                RetryHint::CheckSnapshot
            };
            (
                Outcome::NotRegistered(NotRegistered { retry }),
                store_error(e),
            )
        }
        Err(ApproveFailure::Withdrawn(cause)) => {
            let kind = match cause {
                WithdrawCause::Storage(e) => store_error(e),
                WithdrawCause::EmergencyLocked
                | WithdrawCause::Pairing(_)
                | WithdrawCause::Internal => StoreErrorKind::None,
            };
            (Outcome::EndedAndWithdrawn(Empty {}), kind)
        }
        Err(ApproveFailure::NotWithdrawn { device_id, source }) => {
            let persistence = match source {
                StoreError::Unknown(_) => NotWithdrawnSave::Unknown,
                StoreError::AnchorBehind(_) => NotWithdrawnSave::SavedRollbackProtectionBehind,
                StoreError::NotSaved(_) | StoreError::Refused(_) | StoreError::Closed => {
                    NotWithdrawnSave::NotSaved
                }
            };
            match DeviceId::parse(device_id) {
                Ok(device_id) => (
                    Outcome::NotWithdrawn(NotWithdrawn {
                        device_id,
                        persistence,
                    }),
                    store_error(source),
                ),
                Err(_) => unknown,
            }
        }
    }
}

// ------------------------------------------------------------------ state

pub(super) fn lifecycle(phase: ShutdownPhase) -> w::Lifecycle {
    match phase {
        ShutdownPhase::Running => w::Lifecycle::Running,
        ShutdownPhase::Draining => w::Lifecycle::Draining,
        ShutdownPhase::BlockedUnsaved => w::Lifecycle::BlockedUnsaved,
        ShutdownPhase::Closing => w::Lifecycle::Closing,
        ShutdownPhase::Closed => w::Lifecycle::Closed,
        ShutdownPhase::ClosedProtectionBehind => w::Lifecycle::ClosedProtectionBehind,
        ShutdownPhase::ClosedUnsaved => w::Lifecycle::ClosedUnsaved,
        ShutdownPhase::ClosedSavingFailed => w::Lifecycle::ClosedSavingFailed,
        ShutdownPhase::Forced => w::Lifecycle::Forced,
        ShutdownPhase::Abandoned => w::Lifecycle::Abandoned,
    }
}

/// The phase as the force gate computes it (`Saves::force_now`): a `Closing` view whose store
/// has closed is over.
pub(super) fn force_phase(view: &crate::saves::ShutdownView) -> ForcePhase {
    match view.phase {
        ShutdownPhase::Running => ForcePhase::Running,
        ShutdownPhase::Draining | ShutdownPhase::BlockedUnsaved => ForcePhase::ShuttingDown,
        ShutdownPhase::Closing if view.store_closed => ForcePhase::Over,
        ShutdownPhase::Closing => ForcePhase::ShuttingDown,
        ShutdownPhase::Closed
        | ShutdownPhase::ClosedProtectionBehind
        | ShutdownPhase::ClosedUnsaved
        | ShutdownPhase::ClosedSavingFailed
        | ShutdownPhase::Forced
        | ShutdownPhase::Abandoned => ForcePhase::Over,
    }
}

pub(super) fn save(state: SaveState) -> w::SaveState {
    match state {
        SaveState::Pending => w::SaveState::Pending,
        SaveState::Saved => w::SaveState::Saved,
        SaveState::RollbackProtectionBehind => w::SaveState::SavedRollbackProtectionBehind,
        SaveState::NotSaved => w::SaveState::NotSaved,
        SaveState::Unknown => w::SaveState::Unknown,
    }
}

/// `None`: it is on disk. Same as the force gate's.
fn unsaved_state(state: SaveState) -> Option<UnsavedState> {
    match state {
        SaveState::Pending => Some(UnsavedState::Pending),
        SaveState::NotSaved => Some(UnsavedState::NotSaved),
        SaveState::Unknown => Some(UnsavedState::Unknown),
        SaveState::Saved | SaveState::RollbackProtectionBehind => None,
    }
}

fn kind(kind: OperationKind) -> w::OperationKind {
    match kind {
        OperationKind::Approval => w::OperationKind::Approval,
        OperationKind::UpdateRecord => w::OperationKind::UpdateRecord,
        OperationKind::Unlock => w::OperationKind::Unlock,
        OperationKind::LockSave => w::OperationKind::LockSave,
        OperationKind::RevocationSave => w::OperationKind::RevocationSave,
        OperationKind::ShutdownRetry => w::OperationKind::ShutdownRetry,
        OperationKind::RejectionRecord => w::OperationKind::RejectionRecord,
        OperationKind::ConfigSave => w::OperationKind::ConfigSave,
    }
}

/// The same mapping as the abandon gate compares.
fn blocker(b: ExitBlocker) -> w::ExitBlocker {
    crate::saves::wire_blocker(b)
}

/// Remote-room events (S5-2) have no wire name in admin protocol v1 yet: they are sent as
/// unrecognized labels with a stable name, which older views show as unknown.
pub(super) fn audit_event(e: AuditEvent) -> bridge_admin::proto::Label<w::AuditEvent> {
    use bridge_admin::proto::Label;
    match e {
        AuditEvent::PairApproved => Label::from(w::AuditEvent::PairApproved),
        AuditEvent::PairRejected => Label::from(w::AuditEvent::PairRejected),
        AuditEvent::DeviceRevoked => Label::from(w::AuditEvent::DeviceRevoked),
        AuditEvent::EmergencyLocked => Label::from(w::AuditEvent::EmergencyLocked),
        AuditEvent::EmergencyUnlocked => Label::from(w::AuditEvent::EmergencyUnlocked),
        AuditEvent::ConfigChanged => Label::from_stored("configChanged"),
        AuditEvent::RoomCreated => Label::from_stored("roomCreated"),
        AuditEvent::RemoteConnect => Label::from_stored("remoteConnect"),
        AuditEvent::RemoteCommand => Label::from_stored("remoteCommand"),
        AuditEvent::RemoteDenied => Label::from_stored("remoteDenied"),
        AuditEvent::RoomDeleted => Label::from_stored("roomDeleted"),
        // AI CLI rooms (schema 5): no wire name in admin protocol v1 yet either.
        AuditEvent::ExecProfileCreated => Label::from_stored("execProfileCreated"),
        AuditEvent::ExecProfileUpdated => Label::from_stored("execProfileUpdated"),
        AuditEvent::ExecProfileApproved => Label::from_stored("execProfileApproved"),
        AuditEvent::ExecProfileDisabled => Label::from_stored("execProfileDisabled"),
        AuditEvent::ExecIdentityMismatch => Label::from_stored("execIdentityMismatch"),
        AuditEvent::AiRoomCreated => Label::from_stored("aiRoomCreated"),
        AuditEvent::AiRoomStarted => Label::from_stored("aiRoomStarted"),
        AuditEvent::AiRoomEnded => Label::from_stored("aiRoomEnded"),
        AuditEvent::LeaseTakeover => Label::from_stored("leaseTakeover"),
        AuditEvent::AiApproval => Label::from_stored("aiApproval"),
        AuditEvent::HistoryOrphanCleared => Label::from_stored("historyOrphanCleared"),
        AuditEvent::DeviceCertRenewed => Label::from_stored("deviceCertRenewed"),
        // PC admin additions (J2, H4, J4).
        AuditEvent::ConnectionRefused => Label::from_stored("connectionRefused"),
        AuditEvent::HistoryCleared => Label::from_stored("historyCleared"),
        AuditEvent::CliSessionsEnded => Label::from_stored("cliSessionsEnded"),
        // SEC-KEY-*: the server key and the Device CA.
        AuditEvent::ServerCertRenewed => Label::from_stored("serverCertRenewed"),
        AuditEvent::ServerKeyPrepared => Label::from_stored("serverKeyPrepared"),
        AuditEvent::ServerKeyCancelled => Label::from_stored("serverKeyCancelled"),
        AuditEvent::ServerKeyReplaced => Label::from_stored("serverKeyReplaced"),
        AuditEvent::DeviceCaReplaced => Label::from_stored("deviceCaReplaced"),
        // H4: a retention pass deleted old audit entries.
        AuditEvent::RetentionPruned => Label::from_stored("retentionPruned"),
        // AI talk group (ai-talk-group.md §1.3, §1.4).
        AuditEvent::AiGroupParticipantChanged => Label::from_stored("aiGroupParticipantChanged"),
        AuditEvent::AiSettingsChanged => Label::from_stored("aiSettingsChanged"),
        // MCP registration on the PC (P3g2).
        AuditEvent::McpFeatureChanged => Label::from_stored("mcpFeatureChanged"),
        AuditEvent::McpSettingsChanged => Label::from_stored("mcpSettingsChanged"),
        AuditEvent::CliVerifiedChanged => Label::from_stored("cliVerifiedChanged"),
        AuditEvent::McpRegistrationChanged => Label::from_stored("mcpRegistrationChanged"),
        AuditEvent::McpStaticTokenChanged => Label::from_stored("mcpStaticTokenChanged"),
        // AI talk group schedules on the PC (P4e).
        AuditEvent::ScheduleChanged => Label::from_stored("scheduleChanged"),
        // Phone attachments placed in a room folder (design `attachments.md` §5.2).
        AuditEvent::AttachPlaced => Label::from_stored("attachPlaced"),
        // The agent browser's saved logins (step 5).
        AuditEvent::BrowserCredentialFill => Label::from_stored("browserCredentialFill"),
        AuditEvent::BrowserCredentialApproval => Label::from_stored("browserCredentialApproval"),
        AuditEvent::BrowserRemoteControl => Label::from_stored("browserRemoteControl"),
    }
}

pub(super) fn pairing_phase(p: SessionPhase) -> PairingPhase {
    match p {
        SessionPhase::Open => PairingPhase::Open,
        SessionPhase::AwaitingReveal => PairingPhase::AwaitingReveal,
        SessionPhase::Pending => PairingPhase::Pending,
        SessionPhase::Approving => PairingPhase::Approving,
        SessionPhase::ApprovedNotCollected => PairingPhase::ApprovedNotCollected,
        SessionPhase::ResultReturned => PairingPhase::ResultReturned,
        SessionPhase::Rejected => PairingPhase::Rejected,
        SessionPhase::Ended => PairingPhase::Closed,
    }
}

/// The health check's report as `adminChannel` (A32). A report that isn't confirmed (no check
/// yet, or the last one didn't run) is `uncertain`, never `none`.
pub(super) fn admin_channel(report: super::ChannelReport) -> w::AdminChannel {
    use super::ChannelProblem;
    let (problem, lost) = match report.problem {
        None => (w::AdminChannelProblem::Uncertain, 0),
        Some(ChannelProblem::None) => (w::AdminChannelProblem::None, 0),
        Some(ChannelProblem::Uncertain) => (w::AdminChannelProblem::Uncertain, 0),
        Some(ChannelProblem::Proven { lost_instances }) => {
            // Proven always has at least one lost instance on the wire.
            let lost = u64::try_from(lost_instances).unwrap_or(u64::MAX).max(1);
            (w::AdminChannelProblem::Proven, lost)
        }
    };
    w::AdminChannel {
        problem,
        restart_advised: report.restart_advised,
        lost_instances: w::SafeU64::saturating(lost),
    }
}

/// Whether a state reply may be built from this view at all. `poisoned`, an exhausted `seq` or
/// an exhausted `devices_revision` is `internal` (A30.3 (b)).
pub(super) fn usable(av: &AdminView) -> bool {
    !av.poisoned && !av.view.poisoned && av.seq.is_some() && av.devices_revision.is_some()
}

/// The lock as one input, from the same view.
pub(super) fn lock_input(av: &AdminView) -> LockInput {
    LockInput {
        epoch: av.lock.epoch.to_wire(),
        number: av.lock.number.for_display(),
        save: av.lock.save.map(save),
    }
}

/// Everything of `av` that a state reply or a forced shutdown needs, from **one** critical
/// section (its `seq` was taken there). The revocations borrow their IDs from `av`.
pub(super) fn unsaved_input(av: &AdminView, now: Instant) -> UnsavedInput<'_> {
    let v = &av.view;
    let revocations = v
        .unsaved
        .iter()
        .filter_map(|(item, state)| match item {
            SaveItem::Revocation { device_id } => {
                unsaved_state(*state).map(|s| (device_id.as_str(), s))
            }
            SaveItem::EmergencyLock => None,
        })
        .collect();
    let since = |at: Instant| now.saturating_duration_since(at);
    UnsavedInput {
        revision: v.unsaved_revision,
        lock: lock_input(av),
        revocations,
        running: v
            .operations
            .iter()
            .map(|o| (kind(o.kind), o.count))
            .collect(),
        saving_stopped: v.saving_stopped,
        concerns: ShutdownConcerns {
            uncertain: v.uncertain,
            protection_behind: v.protection_behind,
            missed_rejections: MissedRejections::new(
                v.missed_rejections.missing,
                v.missed_rejections.uncertain,
            ),
            shutdown_failed: v.shutdown_failed,
        },
        store_closed: v.store_closed,
        oldest_operation: v.operations.iter().map(|o| since(o.oldest)).max(),
        oldest_read: v.oldest_read.map(since),
        exit_blockers: v.exit_blockers.iter().map(|b| blocker(*b)).collect(),
        // A33: from the same critical section, by the daemon's own clock.
        store_closing_for: v.store_closing_since.map(since),
    }
}

/// The save state of a revoked device, as the device list shows it.
pub(super) fn revocation_save(av: &AdminView, device_id: &str) -> w::SaveState {
    let is =
        |item: &SaveItem| matches!(item, SaveItem::Revocation { device_id: d } if d == device_id);
    if let Some((_, state)) = av.view.unsaved.iter().find(|(item, _)| is(item)) {
        return save(*state);
    }
    if av.view.warnings.iter().any(is) {
        return w::SaveState::SavedRollbackProtectionBehind;
    }
    w::SaveState::Saved
}

pub(super) fn count_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}
