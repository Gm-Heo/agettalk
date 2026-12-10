//! Texts for every value (design section 10): nothing unconfirmed reads as "not locked" or "not
//! run", nothing says "실패", unknown values are shown, and exit codes are explained.

use std::time::Instant;

use bridge_admin::proto::{
    ActionState, AppliedPersistence, ApprovalStop, ApprovalStopped, AttemptProblem, DeviceId,
    DeviceRef, Empty, ErrorCode, ExitBlocker, ForceRisk, FrozenPersistence, LockEpoch, LockNumber,
    LockPersistence, LockSave, LockSaveResult, NoDetails, NotRegistered, NotSaved, NotSavedReason,
    NotStartedReason, NotWithdrawn, NotWithdrawnSave, OperationKind, OperationStatus, Outcome,
    PairingPhase, PairingStartFailed, PairingStartFailure, ProtoError, Refusal, RefusedCode,
    RetryHint, RevokeSave, SaveResult, SaveState, SavingFailure, SavingStopped, SessionRef,
    ShutdownConcerns, ShutdownMeaning, StoreErrorKind, UnclearLock, UnlockSave, Unlocked,
    UnsavedKind, UnsavedState,
};
use bridge_admin::transport::{
    ConnError, ConnectError, FrameError, LastAttempt, NotSentReason, NothingThisTime, TimeoutKind,
    Unconfirmed, UntrustedReason,
};

use super::uuid;
use crate::actions::ConnState;
use crate::convert::{ChangeOutcome, ForceOutcome, LockNotConfirmed, LockOutcome};
use crate::dialog::DialogClosed;
use crate::exit::{DaemonExit, ExitKnowledge, daemon_exit, recover_exit};
use crate::force::ForceClosed;
use crate::freshness::Freshness;
use crate::health::{AdminChannelReport, ChannelProblem, Warning};
use crate::pairing::ClearReason;
use crate::status::{BlockerLine, LockLine, LockSaveLine, ModeLine, UnsavedLine};
use crate::text;

/// What an unconfirmed result must never say.
const NOT_DONE: [&str; 7] = [
    "차단 안 됨",
    "차단 안됨",
    "차단되지 않",
    "차단되어 있지 않",
    "해제됨",
    "실행되지 않",
    "실패",
];

fn refusals() -> Vec<Refusal> {
    let mut out: Vec<Refusal> = ErrorCode::ALL.iter().map(|c| Refusal::Error(*c)).collect();
    out.push(Refusal::Error(ErrorCode::Unrecognized));
    out.extend(
        NotStartedReason::ALL
            .iter()
            .map(|r| Refusal::NotStarted(*r)),
    );
    out.push(Refusal::NotStarted(NotStartedReason::Unrecognized));
    out
}

fn connect_errors() -> Vec<ConnectError> {
    vec![
        ConnectError::Unreachable(2),
        ConnectError::Busy,
        ConnectError::UntrustedServer(UntrustedReason::WrongOwner),
        ConnectError::UntrustedServer(UntrustedReason::OwnerUnreadable(5)),
        ConnectError::UntrustedServer(UntrustedReason::AccessDenied),
        ConnectError::DeadlinePassed,
        ConnectError::TooManyAttempts,
        ConnectError::Thread(8),
        ConnectError::Unsupported,
    ]
}

fn not_sent_reasons() -> Vec<NotSentReason> {
    let mut out: Vec<NotSentReason> = connect_errors()
        .into_iter()
        .map(NotSentReason::Connect)
        .collect();
    out.extend([
        NotSentReason::Encode(ProtoError::Invalid("x")),
        NotSentReason::Random(1),
        NotSentReason::DeadlinePassed,
        NotSentReason::SessionClosed,
        NotSentReason::WrongCall,
        NotSentReason::OtherAction,
        NotSentReason::WarningChanged,
        NotSentReason::OtherStateLog,
    ]);
    out
}

fn refused_codes() -> Vec<RefusedCode> {
    let mut out = RefusedCode::ALL.to_vec();
    out.push(RefusedCode::Unrecognized);
    out
}

fn unconfirmed() -> Vec<Unconfirmed> {
    let conn = ConnError::Frame(FrameError::TimedOut(TimeoutKind::Idle));
    let mut out = vec![
        Unconfirmed::WriteFailed(conn),
        Unconfirmed::ReadFailed(conn),
        Unconfirmed::NoReply,
        Unconfirmed::TimedOut,
        Unconfirmed::Unreadable(ProtoError::Invalid("x")),
        Unconfirmed::OtherRequest,
        Unconfirmed::OtherInstance,
        Unconfirmed::OperationLost,
        Unconfirmed::OldSeq,
        Unconfirmed::OtherReply,
        Unconfirmed::InvalidRequest,
    ];
    out.extend(refused_codes().into_iter().map(Unconfirmed::UnclearRefusal));
    out
}

fn attempt_problems() -> Vec<AttemptProblem> {
    let mut out = vec![
        AttemptProblem::NoId,
        AttemptProblem::OtherRequest,
        AttemptProblem::OtherInstance,
        AttemptProblem::SameInstanceChanged,
        AttemptProblem::WrongAnswer,
    ];
    for r in refusals() {
        out.push(AttemptProblem::NotAllowed(r));
        out.push(AttemptProblem::Refusal(r));
    }
    out
}

fn last_attempts() -> Vec<LastAttempt> {
    let mut out: Vec<LastAttempt> = not_sent_reasons()
        .into_iter()
        .map(LastAttempt::NotSent)
        .collect();
    out.extend(refusals().into_iter().map(LastAttempt::Refused));
    out.extend(unconfirmed().into_iter().map(LastAttempt::NoReply));
    out.extend(attempt_problems().into_iter().map(LastAttempt::Unclear));
    out
}

fn lock_not_confirmed() -> Vec<LockOutcome> {
    let mut out = Vec::new();
    for r in not_sent_reasons() {
        out.push(LockNotConfirmed::NothingThisTime(NothingThisTime::NotSent(
            r,
        )));
    }
    for c in refused_codes() {
        out.push(LockNotConfirmed::NothingThisTime(NothingThisTime::Refused(
            c,
        )));
    }
    for u in unconfirmed() {
        out.push(LockNotConfirmed::Unconfirmed(u));
    }
    out.push(LockNotConfirmed::NoReplyInTime);
    out.into_iter().map(LockOutcome::NotConfirmed).collect()
}

/// Every text that a result that isn't confirmed can have.
fn unconfirmed_texts() -> Vec<String> {
    let mut out = Vec::new();
    out.push(text::action_state(ActionState::Unconfirmed).to_owned());
    out.extend(lock_not_confirmed().iter().map(text::lock_outcome));
    for a in last_attempts() {
        out.push(text::change_outcome(&ChangeOutcome::Unconfirmed(a)));
        out.push(text::change_outcome(&ChangeOutcome::AnsweredEarlier(a)));
        out.push(text::force_outcome(&ForceOutcome::Unconfirmed(a)));
    }
    out.push(text::operation_status(&OperationStatus::Unknown));
    out.push(text::operation_status(&OperationStatus::Lost));
    for p in attempt_problems() {
        out.push(text::operation_status(&OperationStatus::NoAnswer(p)));
    }
    for e in StoreErrorKind::ALL {
        out.push(text::outcome(&Outcome::Internal(Empty {}), *e));
    }
    out.push(text::shutdown_meaning(ShutdownMeaning::Unclear).to_owned());
    out.push(text::freshness(Freshness::Unconfirmed, None));
    out.push(text::freshness(Freshness::NeverRead, None));
    out.push(text::lock_line(&LockLine::Unknown));
    for unclear in [None, Some(UnclearLock::Contradiction)] {
        out.push(text::lock_line(&LockLine::NotLocked {
            unclear,
            current: false,
        }));
    }
    out.push(text::conn_state(ConnState::DisconnectedOrStale).to_owned());
    out.push(text::warning(Warning::StateUnreadable));
    out
}

#[test]
fn unconfirmed_never_reads_as_not_locked_or_failed() {
    let texts = unconfirmed_texts();
    assert!(texts.len() > 300, "{}", texts.len());
    for t in &texts {
        for bad in NOT_DONE {
            assert!(!t.contains(bad), "{bad:?} in {t:?}");
        }
    }
    // The lock texts that aren't confirmed say so, and give the network advice.
    for o in lock_not_confirmed() {
        let t = text::lock_outcome(&o);
        assert!(t.contains("확인하지 못했습니다"), "{t}");
        assert!(t.contains("네트워크 연결을 끊으세요"), "{t}");
    }
}

fn outcomes() -> Vec<Outcome> {
    let device = DeviceId::parse(&uuid(0xd1)).unwrap();
    let lock_saves = [
        LockSaveResult::Saved(Empty {}),
        LockSaveResult::Superseded(Empty {}),
        LockSaveResult::NotSaved(NotSaved {
            reason: NotSavedReason::WriteFailed,
        }),
        LockSaveResult::Unknown(Empty {}),
        LockSaveResult::SavedRollbackProtectionBehind(Empty {}),
    ];
    let saves = [
        SaveResult::Saved(Empty {}),
        SaveResult::NotSaved(NotSaved {
            reason: NotSavedReason::Closed,
        }),
        SaveResult::Unknown(Empty {}),
        SaveResult::SavedRollbackProtectionBehind(Empty {}),
    ];
    let mut out = Vec::new();
    for result in lock_saves {
        out.push(Outcome::LockSave(LockSave {
            lock_epoch: LockEpoch::from_daemon(1),
            lock_number: LockNumber::from_daemon(1),
            result,
        }));
    }
    for save in saves {
        out.push(Outcome::Revoked(RevokeSave {
            device_id: device,
            save: save.clone(),
        }));
        out.push(Outcome::AlreadyRevoked(RevokeSave {
            device_id: device,
            save,
        }));
    }
    for save in UnlockSave::ALL {
        out.push(Outcome::Unlocked(Unlocked { save: *save }));
    }
    out.push(Outcome::StillLocked(Empty {}));
    out.push(Outcome::StillLockedRestartUncertain(Empty {}));
    out.push(Outcome::UnlockSuperseded(Empty {}));
    out.push(Outcome::PairingStarted(SessionRef {
        session_id: super::session(1),
    }));
    out.push(Outcome::RegisteredAwaitingCollection(DeviceRef {
        device_id: device,
    }));
    for retry in RetryHint::ALL {
        out.push(Outcome::NotRegistered(NotRegistered { retry: *retry }));
    }
    out.push(Outcome::EndedAndWithdrawn(Empty {}));
    for persistence in NotWithdrawnSave::ALL {
        out.push(Outcome::NotWithdrawn(NotWithdrawn {
            device_id: device,
            persistence: *persistence,
        }));
    }
    for code in ApprovalStop::ALL
        .iter()
        .copied()
        .chain([ApprovalStop::Unrecognized])
    {
        out.push(Outcome::ApprovalStopped(ApprovalStopped { code }));
    }
    for code in PairingStartFailure::ALL
        .iter()
        .copied()
        .chain([PairingStartFailure::Unrecognized])
    {
        out.push(Outcome::PairingStartFailed(PairingStartFailed { code }));
    }
    out.push(Outcome::Internal(Empty {}));
    out
}

/// Every text of every value that can be listed.
fn all_texts() -> Vec<String> {
    let mut out = unconfirmed_texts();
    out.extend(super::ai_group_tests::ai_texts());
    out.extend(super::mcp_tests::mcp_texts());
    out.extend(super::schedule_tests::schedule_texts());
    for s in [
        ActionState::NotSent,
        ActionState::NotRun,
        ActionState::Answered,
    ] {
        out.push(text::action_state(s).to_owned());
    }
    for r in refusals() {
        out.push(text::change_outcome(&ChangeOutcome::NotRun(r)));
        out.push(text::force_outcome(&ForceOutcome::Refused(r)));
    }
    for r in not_sent_reasons() {
        out.push(text::change_outcome(&ChangeOutcome::NotSent(r)));
        out.push(text::force_outcome(&ForceOutcome::NotSent(r)));
    }
    for a in last_attempts() {
        out.push(text::last_attempt(a));
    }
    for o in outcomes() {
        for e in StoreErrorKind::ALL {
            out.push(text::outcome(&o, *e));
        }
    }
    for p in FrozenPersistence::ALL
        .iter()
        .copied()
        .chain([FrozenPersistence::Unrecognized])
    {
        out.push(text::frozen_persistence(p).to_owned());
        let confirmed = LockOutcome::Confirmed {
            instance_id: super::inst(1),
            epoch: LockEpoch::from_daemon(1),
            persistence: p,
        };
        out.push(text::lock_outcome(&confirmed));
        out.push(text::lock_outcome(&LockOutcome::ConfirmedOtherRun {
            instance_id: super::inst(2),
            persistence: p,
        }));
    }
    for p in AppliedPersistence::ALL {
        out.push(text::applied_persistence(*p).to_owned());
    }
    for s in SaveState::ALL {
        for retry in [true, false] {
            out.push(text::lock_save_state(*s, retry));
        }
        out.push(text::lock_persistence(LockPersistence::Known(*s)));
    }
    out.push(text::lock_persistence(LockPersistence::NotLocked));
    for u in [
        UnclearLock::NoPersistence,
        UnclearLock::NoDetails,
        UnclearLock::InconsistentDetails,
        UnclearLock::Contradiction,
    ] {
        out.push(text::lock_persistence(LockPersistence::Unclear(u)));
        for current in [true, false] {
            out.push(text::lock_line(&LockLine::Locked {
                number: None,
                save: LockSaveLine::Unclear(u),
                retry_ok: false,
                current,
            }));
        }
    }
    for m in shutdown_meanings() {
        out.push(text::shutdown_meaning(m).to_owned());
    }
    for s in [
        SavingStopped::Stopped,
        SavingStopped::NotReported,
        SavingStopped::Unknown,
    ] {
        out.push(text::saving_stopped(s).to_owned());
    }
    for n in [NoDetails::Unknown, NoDetails::Inconsistent] {
        out.push(text::no_details(n).to_owned());
        out.push(text::unsaved_line(&UnsavedLine::NoDetails {
            why: n,
            reported: 3,
        }));
    }
    for b in ExitBlocker::ALL {
        out.push(text::exit_blocker(BlockerLine::Known(*b)).to_owned());
    }
    out.push(text::exit_blocker(BlockerLine::Other).to_owned());
    for k in OperationKind::ALL.iter().copied().map(Some).chain([None]) {
        out.push(text::operation_kind(k).to_owned());
    }
    for k in UnsavedKind::ALL.iter().copied().map(Some).chain([None]) {
        out.push(text::unsaved_kind(k).to_owned());
    }
    for s in UnsavedState::ALL {
        out.push(text::unsaved_state(*s).to_owned());
    }
    out.extend(text::concerns(&ShutdownConcerns::default()));
    for r in ForceRisk::ALL {
        out.push(text::force_risk(r).to_owned());
    }
    for c in [
        ForceClosed::StateChanged,
        ForceClosed::Stale,
        ForceClosed::Restarted,
        ForceClosed::Cancelled,
        ForceClosed::Confirmed,
    ] {
        out.push(text::force_closed(c).to_owned());
    }
    for c in [
        DialogClosed::StateChanged,
        DialogClosed::Stale,
        DialogClosed::Restarted,
        DialogClosed::Cancelled,
    ] {
        out.push(text::dialog_closed(c).to_owned());
    }
    for p in PairingPhase::ALL {
        out.push(text::pairing_phase(*p).to_owned());
    }
    for c in [
        ClearReason::SessionEnded,
        ClearReason::Locked,
        ClearReason::ShuttingDown,
        ClearReason::ContextChanged,
        ClearReason::LeftScreen,
        ClearReason::Minimized,
        ClearReason::PairingChanged,
        ClearReason::Stale,
    ] {
        out.push(text::clear_reason(c).to_owned());
    }
    for m in [ModeLine::Normal, ModeLine::Unrecognized, ModeLine::Unknown] {
        out.push(text::mode(m).to_owned());
    }
    for c in ConnState::ALL {
        out.push(text::conn_state(c).to_owned());
        out.push(text::tray_state(c).to_owned());
    }
    out.push(text::CONN_NOT_CONNECTED.to_owned());
    for connected in [false, true] {
        for problem in [false, true] {
            out.push(text::config_not_read(connected, problem).to_owned());
        }
    }
    out.push(text::SERVER_KEYS_NOTE.to_owned());
    for f in Freshness::ALL {
        out.push(text::freshness(f, Some(super::secs(3))));
    }
    for w in warnings_all() {
        out.push(text::warning(w));
    }
    for problem in [
        None,
        Some(ChannelProblem::None),
        Some(ChannelProblem::Uncertain),
    ] {
        out.push(text::channel_line(Some(&AdminChannelReport {
            problem,
            restart_advised: false,
        })));
    }
    for r in [
        UntrustedReason::WrongOwner,
        UntrustedReason::OwnerUnreadable(1),
        UntrustedReason::AccessDenied,
    ] {
        out.push(text::untrusted(r).to_owned());
    }
    for code in (0..=300).chain([0xC000_0409, u32::MAX]) {
        out.push(text::daemon_exit(daemon_exit(code, None)));
        out.push(text::recover_exit(recover_exit(code)));
    }
    out.push(text::exit_knowledge(ExitKnowledge::NotLaunched {
        expected: Some(5),
    }));
    out.push(text::exit_knowledge(ExitKnowledge::NotLaunched {
        expected: None,
    }));
    out.extend(
        [
            text::LOCK_BUTTON,
            text::LOCK_BUTTON_NOTE,
            text::LOCK_REQUESTING,
            text::RESTARTED_BANNER,
            text::CLOSE_WINDOW,
            text::CLOSE_TO_TRAY,
            text::TRAY_NAME,
            text::TRAY_OPEN,
            text::TRAY_LOCK,
            text::TRAY_QUIT,
            text::TRAY_LOCKED,
            text::TRAY_PAIRING,
            text::LOGOFF_NOTE,
            text::FORCE_TITLE,
            text::FORCE_COMMITTED,
            text::FORCE_OBSERVED_NOTE,
            text::STOP_BLOCKED,
            text::RECOVER_GUIDE,
            text::PAIRING_CHECKBOX,
            text::PAIRING_WARNING,
            text::PAIRING_CHANGED,
            text::PAIRING_APPROVED,
            text::BACKUP_TITLE,
            text::BACKUP_PATH_LABEL,
            text::BACKUP_PASSPHRASE_NOTE,
            text::BACKUP_CREATE_BUTTON,
            text::BACKUP_INSPECT_BUTTON,
            text::BACKUP_RESTORE_BUTTON,
            text::BACKUP_LOCKED_NOTE,
            text::BACKUP_RESTORE_NEEDS_INSPECT,
            text::BACKUP_RESTORE_OTHER_FILE,
            text::BACKUP_INSPECTED_TITLE,
            text::BACKUP_PASSPHRASE_PROMPT,
            text::BACKUP_RESTORE_PROMPT,
        ]
        .map(str::to_owned),
    );
    out.extend(text::BACKUP_CONTENT_NOTE.map(str::to_owned));
    out.extend(text::BACKUP_RESTORE_WARNING.map(str::to_owned));
    out.extend(text::PAIRING_STEPS.map(str::to_owned));
    out.extend(text::RESTART_STEPS.map(str::to_owned));
    out.extend(text::SAVING_STOPPED_STEPS.map(str::to_owned));
    out
}

fn shutdown_meanings() -> [ShutdownMeaning; 10] {
    [
        ShutdownMeaning::Running,
        ShutdownMeaning::InProgress,
        ShutdownMeaning::ShutdownFailed,
        ShutdownMeaning::ClosedClean,
        ShutdownMeaning::ClosedProtectionBehind,
        ShutdownMeaning::ClosedSavingFailed(SavingFailure::RecordsMayBeMissing),
        ShutdownMeaning::ClosedSavingFailed(SavingFailure::AuditEntriesOnly),
        ShutdownMeaning::ClosedUnsaved,
        ShutdownMeaning::Forced,
        ShutdownMeaning::Unclear,
    ]
}

fn warnings_all() -> [Warning; 10] {
    [
        Warning::StateUnreadable,
        Warning::PartialState,
        Warning::ModeUnknown,
        Warning::ChannelUncertain,
        Warning::ChannelLost { lost_instances: 3 },
        Warning::RestartAdvised,
        Warning::SavingStopped,
        Warning::ProtectionBehind,
        Warning::ShutdownFailed,
        Warning::StopNotFinished,
    ]
}

#[test]
fn no_text_says_failed() {
    let texts = all_texts();
    assert!(texts.len() > 1_000, "{}", texts.len());
    for t in &texts {
        assert!(!t.is_empty());
        assert!(!t.contains("실패"), "{t:?}");
        // Never "정상" as a promise; "정상 종료" and "정상 재시작" name an action, and "‘정상’이라는
        // 뜻이 아닙니다" denies it.
        let normal = t
            .replace("정상 종료", "")
            .replace("정상 재시작", "")
            .replace("‘정상’이라는 뜻이 아닙니다", "");
        assert!(!normal.contains("정상"), "{t:?}");
    }
}

/// Linux and macOS (unix-bridge.md S8, W28): no text names Windows or its folders. The Windows
/// texts themselves are unchanged (`cfg(windows)` constants).
#[cfg(not(windows))]
#[test]
fn texts_on_linux_and_macos_never_say_windows() {
    let mut texts = all_texts();
    texts.extend(text::LAN_WARNING.map(str::to_owned));
    texts.extend(text::LAN_DIALOG_WARNING.map(str::to_owned));
    texts.extend(
        [
            text::NETWORK_FIREWALL_NOTE,
            text::NO_TARGET_DATA_DIR,
            text::START_ELEVATION,
            text::LOGOFF_NOTE,
        ]
        .map(str::to_owned),
    );
    texts.push(text::start_failed(Some(13)));
    texts.push(text::network_running_line(
        &bridge_admin::proto::NetworkRunning::BindFailed(bridge_admin::proto::Empty {}),
        18443,
        18444,
    ));
    // S10: what the desktop says about starting the Bridge, and every exit code.
    texts.extend(
        [
            text::START_HOW_TO_SEE_WHY,
            text::RECOVER_GUIDE,
            text::NETWORK_FIREWALL_NOTE,
        ]
        .map(str::to_owned),
    );
    texts.push(text::start_not_found("/Applications/AGETTALK.app"));
    for code in [0, 1, 3, 4, 5, 6, 7, 101, 134, 137, 143, 42, 0xC000_0409] {
        texts.push(text::daemon_exit(daemon_exit(code, None)));
    }
    for t in &texts {
        assert!(
            !t.contains("Windows") && !t.contains("LOCALAPPDATA") && !t.contains("오류 740"),
            "{t:?}"
        );
        for word in [
            "시작 메뉴",
            "콘솔 창",
            "작업 관리자",
            "agettalk-bridge.exe",
            "로그오프",
        ] {
            assert!(!t.contains(word), "{word}: {t:?}");
        }
    }
}

/// Linux and macOS (S10): a code from a signal (`128 + signal`, the desktop's launcher) names
/// the signal; `SIGABRT` is an internal error like an aborting panic on Windows. Network first.
#[cfg(not(windows))]
#[test]
fn unix_signal_exits() {
    assert_eq!(daemon_exit(134, None), DaemonExit::Internal(134));
    assert_eq!(daemon_exit(137, None), DaemonExit::Unknown(137));
    let killed = text::daemon_exit(daemon_exit(137, None));
    assert!(killed.starts_with("137 · 신호 9로 끝났습니다"), "{killed}");
    let terminated = text::daemon_exit(daemon_exit(143, None));
    assert!(terminated.contains("신호 15로"), "{terminated}");
    for t in [killed, terminated] {
        assert!(t.contains("먼저 네트워크를 끊고"), "{t}");
    }
    let other = text::daemon_exit(daemon_exit(42, None));
    assert!(other.contains("알 수 없는 종료"), "{other}");
    assert_eq!(crate::exit::signal_of(128), None);
    assert_eq!(crate::exit::signal_of(193), None);
}

/// The help table names this system's code for an aborting panic: the NTSTATUS on Windows,
/// `SIGABRT` (134) on Linux and macOS, never the other system's.
#[test]
fn exit_table_shows_this_systems_abort_code() {
    let table = text::daemon_exit_table();
    let row = |prefix: &str| table.iter().any(|r| r.starts_with(prefix));
    assert!(row("101 · 내부 오류"), "{table:?}");
    if cfg!(windows) {
        assert!(row("0xC0000409 · 내부 오류"), "{table:?}");
        assert!(!table.iter().any(|r| r.starts_with("134 ")), "{table:?}");
    } else {
        assert!(row("134 · 내부 오류"), "{table:?}");
        assert!(!table.iter().any(|r| r.contains("0xC0000409")), "{table:?}");
    }
}

#[test]
fn exit_code_table() {
    use DaemonExit as D;
    let cases = [
        (0, D::Clean),
        (1, D::StartRefused),
        (3, D::Forced),
        (4, D::Unknown(4)),
        (5, D::Unsaved),
        (6, D::ProtectionBehind),
        (7, D::SavingFailed(None)),
        (101, D::Internal(101)),
        (0xC000_0409, D::Internal(0xC000_0409)),
        (2, D::Unknown(2)),
        (42, D::Unknown(42)),
    ];
    for (code, expected) in cases {
        assert_eq!(daemon_exit(code, None), expected, "{code}");
    }
    let audit = ShutdownMeaning::ClosedSavingFailed(SavingFailure::AuditEntriesOnly);
    assert_eq!(
        daemon_exit(7, Some(audit)),
        D::SavingFailed(Some(SavingFailure::AuditEntriesOnly))
    );
    // Network first wherever something may be lost.
    for code in [3, 4, 5, 101, 0xC000_0409, 42] {
        let t = text::daemon_exit(daemon_exit(code, None));
        assert!(t.contains("먼저 네트워크를 끊고"), "{code}: {t}");
    }
    let records = text::daemon_exit(daemon_exit(7, None));
    assert!(records.contains("먼저 네트워크를 끊고"), "{records}");
    let audit_only = text::daemon_exit(daemon_exit(7, Some(audit)));
    assert!(audit_only.contains("감사 기록 일부만"), "{audit_only}");
    assert!(text::daemon_exit(D::StartRefused).contains("agettalk-bridge recover"));
    assert!(text::daemon_exit(D::Clean).contains("보장은 아닙니다"));
    // The daemon's own expectation, when the GUI didn't launch it.
    let expected = ShutdownMeaning::ClosedUnsaved.daemon_exit_code();
    let t = text::exit_knowledge(ExitKnowledge::NotLaunched { expected });
    assert!(
        t.contains("종료 코드를 알 수 없음") && t.contains("예상 코드 5"),
        "{t}"
    );

    use crate::exit::RecoverExit as R;
    for (code, expected) in [
        (0, R::Forgotten),
        (1, R::Undecided),
        (2, R::NotConsole),
        (8, R::NotConfirmed),
        (9, R::ForgetUnfinished),
        (10, R::NothingToDo),
        (11, R::OwnerReview),
        (101, R::Internal),
        (3, R::Unknown(3)),
    ] {
        assert_eq!(recover_exit(code), expected, "{code}");
    }
}

#[test]
fn unknown_values_are_shown() {
    assert_eq!(text::exit_blocker(BlockerLine::Other), "다른 이유");
    assert_eq!(text::operation_kind(None), "알 수 없는 작업");
    assert_eq!(text::unsaved_kind(None), "알 수 없는 항목");
    assert!(text::mode(ModeLine::Unrecognized).contains("알 수 없는"));
    assert!(text::error_code(ErrorCode::Unrecognized).contains("알 수 없는"));
    assert!(text::lock_line(&LockLine::Unknown).contains("알 수 없음"));
    assert_eq!(text::unsaved_line(&UnsavedLine::Unknown), "알 수 없음");
    // A shutdown that can't be read says nothing about saving or exiting.
    let unclear = text::shutdown_meaning(ShutdownMeaning::Unclear);
    assert!(
        !unclear.contains("저장") && !unclear.contains("종료됨"),
        "{unclear}"
    );
    // `notLocked` as a refusal doesn't say that an earlier unlock didn't run.
    assert!(text::error_code(ErrorCode::NotLocked).contains("뜻은 아님"));
    let _ = Instant::now();
}

/// Windows (A5): the firewall rule is private and domain only, so the internet-mode status and
/// dialog, and the firewall note, say what a 'Public' network means and never suggest allowing it.
#[cfg(windows)]
#[test]
fn internet_mode_names_the_public_network_profile() {
    assert!(text::EXTERNAL_WARNING.contains(&text::PUBLIC_NETWORK));
    assert!(text::EXTERNAL_DIALOG_WARNING.contains(&text::PUBLIC_NETWORK));
    for t in [text::PUBLIC_NETWORK, text::NETWORK_FIREWALL_NOTE] {
        assert!(
            t.contains("'공용'") && t.contains("'개인'으로 바꾸세요"),
            "{t}"
        );
        assert!(t.contains("'공용'은 허용하지 마세요"), "{t}");
    }
    assert!(text::NETWORK_FIREWALL_NOTE.contains("netsh.exe만"));
}

/// The owner's own stop reads as off, not as a state that couldn't be confirmed.
#[test]
fn stopped_reads_as_off_not_as_unconfirmed() {
    for t in [
        text::conn_state(ConnState::Stopped),
        text::tray_state(ConnState::Stopped),
    ] {
        assert!(t.contains("Bridge 꺼짐"), "{t}");
        assert!(!t.contains("확인되지 않음"), "{t}");
        assert!(!t.contains("마지막으로 확인한"), "{t}");
        assert!(!t.contains("오래됨"), "{t}");
    }
    // Before the exit is seen it is ending, never "off", and never a promise.
    for t in [
        text::conn_state(ConnState::Stopping),
        text::tray_state(ConnState::Stopping),
    ] {
        assert!(t.contains("Bridge 종료 중"), "{t}");
        assert!(!t.contains("꺼짐"), "{t}");
        assert!(!t.contains("정상"), "{t}");
        assert!(!t.contains("실패"), "{t}");
    }
    assert!(text::conn_state(ConnState::Stopping).contains("프로세스가 끝나기를 기다리는 중"));
    // Past the grace without the exit: says that it hasn't ended, and that the lock still works.
    let late = text::warning(Warning::StopNotFinished);
    assert!(late.starts_with("Bridge가 아직 끝나지 않았습니다"), "{late}");
    assert!(late.contains("긴급 차단은 그대로 쓸 수 있습니다"), "{late}");
    for bad in NOT_DONE {
        assert!(!late.contains(bad), "{bad:?} in {late:?}");
    }
    assert!(!late.contains("정상"), "{late}");
    // A list is never "읽는 중" while no Bridge session can read it.
    assert_eq!(
        text::config_not_read(false, false),
        text::CONFIG_NEEDS_BRIDGE
    );
    assert_eq!(
        text::config_not_read(false, true),
        text::CONFIG_NEEDS_BRIDGE
    );
    assert_eq!(text::config_not_read(true, false), text::CONFIG_LOADING);
    assert!(text::config_not_read(true, true).contains(text::CONFIG_RELOAD));
    assert!(text::SERVER_KEYS_NOTE.contains("페어링"));
}
