//! Every Korean text of the GUI (design section 6, and the "Safety wording" table of
//! `admin-ipc-and-gui.md` section 5).
//!
//! Every `match` here is exhaustive with no wildcard, so a new value in bridge-admin doesn't
//! compile until its text is decided.
//!
//! Rules:
//! - Nothing that isn't confirmed is shown as "not done": no text for an unconfirmed result says
//!   "차단 안 됨" or anything like it. No text says "실패".
//! - Every advice to restart puts the network first: ① disconnect the network, ② check what is
//!   saved, ③ shut down gracefully and start again. Task Manager is never recommended.
//! - Unknown values are shown as "다른 이유" or "알 수 없음", never left out.

use std::time::Duration;

use bridge_admin::proto::{
    AbandonRisk, AbandonWhy, ActionState, AppliedPersistence, ApprovalKeyRef, ApprovalKeyStatus,
    ApprovalKeyView, ApprovalStop, AttemptProblem, AuditDevice, AuditEvent, AuthMethod, ConfigDone,
    ConfigSave, ConfigSaved, DbChannelBinding, DbDialect, Device, DeviceId, EndpointRef, EnvLabel,
    ErrorCode, ExitBlocker, ForceRisk, FrozenPersistence, HelloMismatch, HiddenRecords,
    HostKeyApprove, HostKeyView, Label, Lifecycle, LockPersistence, LockSaveResult, LogPath,
    NetworkRunning, NetworkSpec, NoDetails, NotStartedReason, NotWithdrawnSave, OkResult,
    OperationKind, OperationStatus, Outcome, PairingPhase, PairingStartFailure, Permission,
    Platform, ProfileId, ProfileKind, ProfileSpec, ProfileView, Refusal, RemoteHost, RemoteUser,
    RetryHint, Revocation, RoomId, RoomView, SaveResult, SaveState, SavingFailure, SavingStopped,
    ShutdownConcerns, ShutdownMeaning, SshKeyId, SshKeyImport, SshKeyView, StoreErrorKind,
    TlsAnchor, TunnelSpec, UnclearLock, UnixTime, UnlockSave, UnsavedKind, UnsavedObserved,
    UnsavedState,
};
use bridge_admin::transport::{
    ConnectError, LastAttempt, NotSentReason, NothingThisTime, RequestError, StopResult,
    UntrustedReason,
};

use crate::actions::ConnState;
use crate::app::LockResultAge;
use crate::config::{ConfigScreen, anchor_path, attempt_refusal, is_db};
use crate::convert::{AbandonOutcome, ChangeOutcome, ForceOutcome, LockNotConfirmed, LockOutcome};
use crate::dialog::DialogClosed;
use crate::exit::{DaemonExit, ExitKnowledge, RecoverExit};
use crate::force::ForceClosed;
use crate::freshness::Freshness;
use crate::health::{AdminChannelReport, ChannelProblem, Warning};
use crate::pairing::ClearReason;
use crate::profile_form::Loosening;
use crate::status::{BlockerLine, LockLine, LockSaveLine, ModeLine, UnsavedLine};

// ---------------------------------------------------------------------------------------------
// Network-first advice
// ---------------------------------------------------------------------------------------------

/// The order for every advice that involves a restart (section 6).
#[cfg(not(windows))]
pub const RESTART_STEPS: [&str; 3] = [
    "① 먼저 PC의 네트워크 연결을 끊으세요.",
    "② ‘종료’ 화면(agettalk-admin status)에서 저장 안 된 차단·폐기를 확인하세요.",
    "③ 그다음 Bridge를 정상 종료(agettalk-admin shutdown)하고 다시 시작하세요. kill -KILL 등으로 강제로 끝내지 마세요.",
];
/// The order for every advice that involves a restart (section 6).
#[cfg(windows)]
pub const RESTART_STEPS: [&str; 3] = [
    "① 먼저 PC의 네트워크 연결을 끊으세요.",
    "② ‘종료’ 화면에서 저장 안 된 차단·폐기를 확인하세요.",
    "③ 그다음 Bridge를 정상 종료하고 다시 시작하세요. 작업 관리자로 끝내지 마세요.",
];

/// "저장이 멈춘 경우" of RECOVERY.md, in short. The network always comes first.
#[cfg(not(windows))]
pub const SAVING_STOPPED_STEPS: [&str; 5] = [
    "1. 아무것도 종료하거나 다시 시작하기 전에 PC의 네트워크를 끊으세요(Wi-Fi 끄기, 랜선 뽑기). 실행 중인 CLI는 계속 동작할 수 있습니다. 네트워크를 끊어도 차단·폐기가 저장되지는 않습니다.",
    "2. 저장되지 않은 항목(차단, 폐기한 기기 ID)을 적어 두세요. 영구 오류가 아니면 원인(디스크 공간 등)을 해결한 뒤 Bridge를 켜 둔 채 같은 차단·폐기를 다시 하세요.",
    "3. 다시 시작해도 원인이 해결되거나 저장되지 않은 변경이 돌아오지는 않습니다. kill -KILL, 터미널 닫기, 로그아웃, 시스템 종료는 해결 방법이 아닙니다.",
    "4. Bridge가 끝났다면 네트워크를 끊은 채 다시 시작하세요. 시작이 거부되면 폴더를 그대로 두고 `agettalk-bridge recover`로 원인과 선택지를 확인하세요.",
    "5. 시작되면 네트워크를 연결하기 전에 기기 목록과 긴급 차단 상태를 확인하세요. 풀렸거나 다시 나타났으면 다시 차단·폐기하고 저장됐는지 확인하세요.",
];
/// "저장이 멈춘 경우" of RECOVERY.md, in short. The network always comes first.
#[cfg(windows)]
pub const SAVING_STOPPED_STEPS: [&str; 5] = [
    "1. 아무것도 종료하거나 다시 시작하기 전에 PC의 네트워크를 끊으세요(Wi-Fi 끄기, 랜선 뽑기). 실행 중인 CLI는 계속 동작할 수 있습니다. 네트워크를 끊어도 차단·폐기가 저장되지는 않습니다.",
    "2. 저장되지 않은 항목(차단, 폐기한 기기 ID)을 적어 두세요. 영구 오류가 아니면 원인(디스크 공간 등)을 해결한 뒤 Bridge를 켜 둔 채 같은 차단·폐기를 다시 하세요.",
    "3. 다시 시작해도 원인이 해결되거나 저장되지 않은 변경이 돌아오지는 않습니다. 작업 관리자, 콘솔 창 닫기, 로그오프, Windows 종료는 해결 방법이 아닙니다.",
    "4. Bridge가 끝났다면 네트워크를 끊은 채 다시 시작하세요. 시작이 거부되면 폴더를 그대로 두고 `agettalk-bridge recover`로 원인과 선택지를 확인하세요.",
    "5. 시작되면 네트워크를 연결하기 전에 기기 목록과 긴급 차단 상태를 확인하세요. 풀렸거나 다시 나타났으면 다시 차단·폐기하고 저장됐는지 확인하세요.",
];

// ---------------------------------------------------------------------------------------------
// Global bar
// ---------------------------------------------------------------------------------------------

pub const LOCK_BUTTON: &str = "■ 원격 접속 긴급 차단  Ctrl+Shift+L";
pub const LOCK_BUTTON_NOTE: &str = "실행 중인 CLI는 종료되지 않습니다";
pub const LOCK_REQUESTING: &str = "차단 요청 중… 아직 차단이 확인되지 않았습니다.";
pub const RESTARTED_BANNER: &str =
    "Bridge가 다시 시작되었습니다. 이전 실행의 결과는 확인할 수 없습니다.";
pub const CLOSE_WINDOW: &str =
    "이 창을 닫아도 Bridge는 계속 실행됩니다. 끝내려면 ‘Bridge 종료’를 선택하세요.";
#[cfg(windows)]
pub const LOGOFF_NOTE: &str =
    "로그오프하거나 Windows를 끄기 전에 ‘Bridge 종료’로 끝내고 저장을 확인하세요.";
#[cfg(not(windows))]
pub const LOGOFF_NOTE: &str =
    "로그아웃하거나 시스템을 끄기 전에 ‘Bridge 종료’로 끝내고 저장을 확인하세요.";
pub const NOT_YET_AVAILABLE: &str = "아직 제공되지 않음";
pub const UNKNOWN: &str = "알 수 없음";

pub fn freshness(f: Freshness, age: Option<Duration>) -> String {
    let secs = age.map(|a| a.as_secs());
    match (f, secs) {
        (Freshness::NeverRead, _) => "상태를 아직 확인하지 못함".to_owned(),
        (Freshness::Fresh, Some(s)) => format!("{s}초 전 확인"),
        (Freshness::Fresh, None) => "최신 상태".to_owned(),
        (Freshness::Delayed, Some(s)) => format!("확인 지연 ({s}초 전 확인)"),
        (Freshness::Delayed, None) => "확인 지연".to_owned(),
        (Freshness::Unconfirmed, Some(s)) => {
            format!("확인되지 않음 · 마지막으로 확인한 상태 ({s}초 전)")
        }
        (Freshness::Unconfirmed, None) => "확인되지 않음 · 마지막으로 확인한 상태".to_owned(),
    }
}

pub fn conn_state(c: ConnState) -> &'static str {
    match c {
        ConnState::Connected => "연결됨",
        ConnState::Starting => "Bridge 시작 중…",
        ConnState::DisconnectedOrStale => "연결 끊김 또는 상태가 오래됨 · 마지막으로 확인한 상태",
        ConnState::ShuttingDown => "종료 단계",
        ConnState::VersionMismatch => "버전이 다릅니다 · 긴급 차단과 정상 종료만 할 수 있습니다",
        ConnState::UntrustedServer => "이 PC의 다른 프로그램이 Bridge인 척할 수 있습니다",
        ConnState::ModeUnknown => "알 수 없는 상태 · 일반 기능을 숨겼습니다",
    }
}

pub fn version_mismatch(m: &HelloMismatch, gui_version: &str) -> String {
    let supported: Vec<String> = m
        .supported
        .as_slice()
        .iter()
        .map(|v| v.get().to_string())
        .collect();
    format!(
        "GUI {gui_version} (프로토콜 1) · Bridge {} (프로토콜 {})",
        m.daemon_version.as_str(),
        supported.join(", ")
    )
}

pub fn untrusted(r: UntrustedReason) -> &'static str {
    match r {
        UntrustedReason::WrongOwner => "관리 채널이 다른 계정의 것입니다.",
        UntrustedReason::OwnerUnreadable(_) => "관리 채널의 소유자를 확인할 수 없습니다.",
        UntrustedReason::AccessDenied => "관리 채널이 이 사용자를 거부합니다.",
        // Linux and macOS only.
        UntrustedReason::UnsafeFolder(_) => "관리 채널 폴더가 이 계정 전용이 아닙니다.",
    }
}

/// The daemon's `adminChannel` report (A32), for the global bar, the warnings screen and the
/// CLI. `none` is never "정상": only "알려진 이상 없음", with the reminder that it is no proof. A
/// label that this version doesn't know arrives as uncertain.
pub fn channel_line(report: Option<&AdminChannelReport>) -> String {
    let problem = match report.map(|r| r.problem) {
        None => "관리 채널: 알 수 없음 (Bridge 상태를 읽지 못함)".to_owned(),
        Some(None) => "관리 채널: 확인되지 않음 (상태가 오래됨)".to_owned(),
        Some(Some(ChannelProblem::None)) => CHANNEL_NO_KNOWN_PROBLEM.to_owned(),
        Some(Some(ChannelProblem::Uncertain)) => {
            "관리 채널: 느리거나 응답하지 않을 수 있음 (확인되지 않은 이상)".to_owned()
        }
        Some(Some(ChannelProblem::Proven { lost_instances })) => {
            format!("관리 채널: 연결 자리 {lost_instances}개를 영구히 잃음")
        }
    };
    if report.is_some_and(|r| r.restart_advised) {
        format!("{problem} · 정상 재시작 권고: {}", RESTART_STEPS[0])
    } else {
        problem
    }
}

pub const CHANNEL_NO_KNOWN_PROBLEM: &str =
    "관리 채널: 알려진 이상 없음 (이상이 없다는 보장은 아님)";

// ---------------------------------------------------------------------------------------------
// The lock
// ---------------------------------------------------------------------------------------------

fn lock_number(number: Option<u64>) -> String {
    match number {
        Some(n) => format!(" (#{n})"),
        None => String::new(),
    }
}

pub fn lock_line(line: &LockLine) -> String {
    match *line {
        LockLine::Unknown => "? 차단 여부 알 수 없음".to_owned(),
        LockLine::Locked {
            number,
            save,
            retry_ok,
            current,
        } => {
            let save = match save {
                LockSaveLine::Known(s) => lock_save_state(s, retry_ok),
                LockSaveLine::Unclear(why) => {
                    format!("저장 상태 알 수 없음 — {}", unclear_lock(why))
                }
            };
            let now = format!("■ 차단됨{} — {save}", lock_number(number));
            if current {
                now
            } else {
                format!("마지막으로 확인한 상태: {now}")
            }
        }
        LockLine::NotLocked { unclear, current } => {
            let mut text = "해제 상태".to_owned();
            if let Some(why) = unclear {
                text.push_str(&format!(" · 저장 상태 알 수 없음 — {}", unclear_lock(why)));
            }
            if current {
                text
            } else {
                format!("? 차단 여부 확인되지 않음 (마지막으로 확인한 상태: {text})")
            }
        }
    }
}

/// The save state of a lock that is in effect now.
pub fn lock_save_state(s: SaveState, retry_ok: bool) -> String {
    match s {
        SaveState::Pending => "지금 차단되었습니다. 디스크에 저장 중입니다. 저장이 확인되기 전에 재시작하면 차단이 풀릴 수 있습니다.".to_owned(),
        SaveState::Saved => "차단되었고, 디스크에도 저장되었습니다.".to_owned(),
        SaveState::NotSaved if retry_ok => "지금은 차단되어 있지만 저장하지 못했습니다. 재시작하면 풀릴 수 있습니다. 종료하지 말고 다시 시도하세요.".to_owned(),
        SaveState::NotSaved => "지금은 차단되어 있지만 저장하지 못했습니다. 재시작하면 풀릴 수 있습니다. 먼저 네트워크를 끊고 도움말의 ‘저장이 멈춘 경우’를 따르세요.".to_owned(),
        SaveState::Unknown => "지금은 차단되어 있습니다. 저장 여부는 확인할 수 없습니다. 재시작하면 풀릴 수 있습니다.".to_owned(),
        SaveState::SavedRollbackProtectionBehind => "차단되었고 디스크에 저장했지만, 이전 데이터 복원을 막는 보호 정보는 갱신하지 못했습니다.".to_owned(),
    }
}

pub fn unclear_lock(u: UnclearLock) -> &'static str {
    match u {
        UnclearLock::NoPersistence => "응답에 저장 상태가 없습니다",
        UnclearLock::NoDetails => "저장 안 된 항목을 알 수 없어 저장됐는지 확인할 수 없습니다",
        UnclearLock::InconsistentDetails => "저장 안 된 항목의 정보가 서로 맞지 않습니다",
        UnclearLock::Contradiction => "차단 여부와 저장 상태가 서로 맞지 않습니다",
    }
}

pub fn lock_persistence(p: LockPersistence) -> String {
    match p {
        LockPersistence::NotLocked => "저장할 차단 없음".to_owned(),
        LockPersistence::Known(s) => lock_save_state(s, false),
        LockPersistence::Unclear(why) => format!("저장 상태 알 수 없음 — {}", unclear_lock(why)),
    }
}

/// What the lock button reported.
pub fn lock_outcome(o: &LockOutcome) -> String {
    match o {
        LockOutcome::NotConfirmed(why) => {
            let reason = match why {
                LockNotConfirmed::NothingThisTime(_) | LockNotConfirmed::Unconfirmed(_) => "",
                LockNotConfirmed::NoReplyInTime => " (2초 안에 응답 없음)",
            };
            format!(
                "차단되었는지 확인하지 못했습니다.{reason} 다시 누르세요. 계속 확인되지 않으면 PC의 네트워크 연결을 끊으세요. 네트워크를 끊어도 실행 중인 CLI는 계속 동작하며, 차단이 저장되지는 않습니다."
            )
        }
        LockOutcome::Confirmed { persistence, .. } => frozen_persistence(*persistence).to_owned(),
        LockOutcome::ConfirmedOtherRun { persistence, .. } => format!(
            "이전 Bridge에서 확인됨: {} 지금 상태를 다시 읽습니다.",
            frozen_persistence(*persistence)
        ),
    }
}

/// When the lock result on the global bar came, and whether a newer state made it old.
pub fn lock_result_age(age: LockResultAge) -> String {
    let LockResultAge { secs, old } = age;
    if old {
        format!("{secs}초 전 결과 · 지난 결과입니다. 지금 차단 여부는 차단 상태줄을 보세요.")
    } else {
        format!("{secs}초 전 결과")
    }
}

/// The lock press wrote nothing: this PC can't reach the admin channel at all, for `reason`.
pub fn lock_not_sent_here(reason: &str) -> String {
    format!("이번 차단 요청은 보내지 않았습니다(아무것도 전송되지 않음): {reason}")
}

/// Why this GUI can't make a pipe target, so that nothing, not even a lock, is sent.
pub const NO_TARGET_PROCESS: &str =
    "이 프로그램이 관리 채널을 쓸 수 없는 방식으로 실행되었습니다(예: 관리자 권한)";
#[cfg(windows)]
pub const NO_TARGET_DATA_DIR: &str = "데이터 폴더(%LOCALAPPDATA%\\AGETTALK)를 알 수 없습니다";
#[cfg(target_os = "macos")]
pub const NO_TARGET_DATA_DIR: &str =
    "데이터 폴더(~/Library/Application Support/AGETTALK)를 알 수 없습니다";
#[cfg(not(any(windows, target_os = "macos")))]
pub const NO_TARGET_DATA_DIR: &str =
    "데이터 폴더($XDG_DATA_HOME/agettalk, 기본 ~/.local/share/agettalk)를 알 수 없습니다";

pub fn frozen_persistence(p: FrozenPersistence) -> &'static str {
    match p {
        FrozenPersistence::Pending => {
            "지금 차단되었습니다. 디스크에 저장 중입니다. 저장이 확인되기 전에 재시작하면 차단이 풀릴 수 있습니다."
        }
        FrozenPersistence::NotSaved => {
            "지금은 차단되어 있지만 저장하지 못했습니다. 재시작하면 풀릴 수 있습니다."
        }
        FrozenPersistence::Unrecognized => {
            "지금 차단되었습니다. 저장 여부는 확인할 수 없습니다. 재시작하면 풀릴 수 있습니다."
        }
    }
}

pub fn applied_persistence(p: AppliedPersistence) -> &'static str {
    match p {
        AppliedPersistence::Pending => frozen_persistence(FrozenPersistence::Pending),
        AppliedPersistence::NotSaved => frozen_persistence(FrozenPersistence::NotSaved),
    }
}

// ---------------------------------------------------------------------------------------------
// Actions and their results (section 6)
// ---------------------------------------------------------------------------------------------

pub fn action_state(s: ActionState) -> &'static str {
    match s {
        ActionState::NotSent => "보내지 못했습니다. 이 작업은 실행되지 않았습니다.",
        ActionState::NotRun => "Bridge가 이 작업을 실행하지 않았습니다.",
        ActionState::Answered => "응답을 받았습니다.",
        ActionState::Unconfirmed => UNCONFIRMED,
    }
}

/// For every result that may have run.
pub const UNCONFIRMED: &str =
    "결과 확인 안 됨. 실행됐을 수도 있습니다. 상태를 확인하세요. (자동으로 다시 보내지 않음)";

pub const ANSWERED_EARLIER: &str =
    "앞선 요청의 응답을 기준으로 표시합니다. 이번 요청은 아무 일도 하지 않았습니다.";

pub fn change_outcome(o: &ChangeOutcome) -> String {
    match o {
        ChangeOutcome::NotSent(reason) => {
            format!(
                "보내지 못했습니다. 이 작업은 실행되지 않았습니다. ({})",
                not_sent_reason(*reason)
            )
        }
        ChangeOutcome::NotRun(r) => {
            format!("Bridge가 이 작업을 실행하지 않았습니다: {}", refusal(*r))
        }
        ChangeOutcome::Answered {
            ok,
            earlier_unknown,
            ..
        } => {
            let mut text = ok_result(ok);
            if *earlier_unknown {
                text.push_str(" 앞선 요청의 결과는 확인되지 않았습니다.");
            }
            text
        }
        ChangeOutcome::AnsweredEarlier(_) => ANSWERED_EARLIER.to_owned(),
        ChangeOutcome::Unconfirmed(_) => UNCONFIRMED.to_owned(),
    }
}

/// For diagnostics only. Never as the result of an action.
pub fn last_attempt(a: LastAttempt) -> String {
    match a {
        LastAttempt::NotSent(r) => format!("마지막 요청은 보내지 못함: {}", not_sent_reason(r)),
        LastAttempt::Refused(r) => format!("마지막 요청은 거부됨: {}", refusal(r)),
        LastAttempt::NoReply(_) => "마지막 요청의 응답을 받지 못함".to_owned(),
        LastAttempt::Unclear(_) => "마지막 응답으로는 결과를 알 수 없음".to_owned(),
    }
}

pub fn not_sent_reason(r: NotSentReason) -> String {
    match r {
        NotSentReason::Connect(e) => connect_error(e).to_owned(),
        NotSentReason::Encode(_) => "요청을 만들 수 없었습니다".to_owned(),
        NotSentReason::Random(_) => "요청 번호에 쓸 난수를 얻지 못했습니다".to_owned(),
        NotSentReason::DeadlinePassed => "보내기 전에 시간이 지났습니다".to_owned(),
        NotSentReason::SessionClosed => "연결이 이미 닫혔습니다".to_owned(),
        NotSentReason::WrongCall => {
            "이 명령은 다른 방법으로 보내야 합니다(프로그램 오류)".to_owned()
        }
        NotSentReason::OtherAction => "다른 작업의 요청입니다(프로그램 오류)".to_owned(),
        NotSentReason::WarningChanged => {
            "표시한 상태가 바뀌었습니다. 새 상태를 확인하세요".to_owned()
        }
        NotSentReason::OtherStateLog => "상태 기록이 서로 다릅니다(프로그램 오류)".to_owned(),
    }
}

pub fn connect_error(e: ConnectError) -> &'static str {
    match e {
        ConnectError::Unreachable(_) => "Bridge에 연결할 수 없습니다(실행 중이 아닐 수 있음)",
        ConnectError::Busy => "Bridge가 바쁩니다",
        ConnectError::UntrustedServer(_) => conn_state(ConnState::UntrustedServer),
        ConnectError::DeadlinePassed => "연결하기 전에 시간이 지났습니다",
        ConnectError::TooManyAttempts => "앞선 연결 시도가 아직 끝나지 않았습니다",
        ConnectError::Thread(_) => "연결을 시도할 수 없었습니다",
        ConnectError::Unsupported => "이 운영체제에서는 지원하지 않습니다",
    }
}

/// The reason of a refusal. On its own it doesn't say whether anything ran.
pub fn refusal(r: Refusal) -> &'static str {
    match r {
        Refusal::Error(code) => error_code(code),
        Refusal::NotStarted(reason) => not_started(reason),
    }
}

pub fn error_code(c: ErrorCode) -> &'static str {
    match c {
        ErrorCode::InvalidRequest => "요청을 읽을 수 없었습니다",
        ErrorCode::PairingChanged => PAIRING_CHANGED,
        ErrorCode::PairingActive => "이미 진행 중인 페어링이 있습니다",
        ErrorCode::StaleSession => "지난 페어링 세션입니다",
        ErrorCode::SessionNotOpen => "페어링 세션이 QR 단계가 아닙니다",
        ErrorCode::EmergencyLocked => "긴급 차단 중입니다",
        ErrorCode::PairingFailed => "페어링을 진행하지 못했습니다",
        ErrorCode::DeviceNotFound => "그런 기기가 없습니다",
        ErrorCode::LockEpochMismatch => {
            "화면에 보인 차단이 지금의 차단과 다릅니다. 새 상태를 확인하세요"
        }
        ErrorCode::LockSavePending => "차단을 저장하는 중이라 지금은 해제할 수 없습니다",
        ErrorCode::NotLocked => "이미 해제된 상태(이전 요청이 실행되지 않았다는 뜻은 아님)",
        ErrorCode::IdConflict => "같은 요청 번호가 다른 내용으로 쓰였습니다",
        ErrorCode::InstanceChanged => "다른 Bridge 실행에 보낸 요청입니다",
        ErrorCode::Busy => "Bridge가 바쁩니다",
        ErrorCode::StorageBusy => "저장소가 바빠 지금 읽지 못했습니다",
        ErrorCode::RateLimited => "요청이 너무 잦습니다. 잠시 뒤에 하세요",
        ErrorCode::ShuttingDown => "Bridge가 종료 중입니다",
        ErrorCode::NotShuttingDown => {
            "정상 종료가 시작되지 않아 강제 종료나 확인 후 종료를 할 수 없습니다"
        }
        ErrorCode::UnsavedChanged => "표시한 상태가 바뀌었습니다. 새 상태를 확인하세요",
        ErrorCode::NothingUnsaved => "저장 안 된 차단·폐기가 없습니다",
        ErrorCode::ShutdownFinished => "종료가 이미 끝났습니다",
        ErrorCode::NotStuck => {
            "종료가 멈췄다는 근거가 없어 확인 후 종료하지 않았습니다(저장소 닫기는 30초가 지나야 멈춘 것으로 봅니다). 종료가 끝나기를 기다리세요"
        }
        ErrorCode::InvalidProfile => {
            "접속 프로필이 규칙에 맞지 않습니다(주소·계정·DB 이름·로그 경로·TLS 인증서 확인)"
        }
        ErrorCode::ForbiddenTarget => "링크 로컬·클라우드 메타데이터 주소는 등록할 수 없습니다",
        ErrorCode::ItemNotFound => "그런 항목이 없거나 이미 비활성화·삭제되었습니다",
        ErrorCode::FileUnreadable => {
            "파일을 읽을 수 없습니다(없음, 바로가기·링크, 파일이 아님, 너무 큼)"
        }
        ErrorCode::KeyNotEncrypted => {
            "암호화되지 않은 개인키는 등록하지 않습니다. 신뢰하는 도구(ssh-keygen -p)로 긴 암호를 걸어 다시 가져오세요"
        }
        ErrorCode::KeyUnsupported => {
            "지원하지 않는 키입니다(암호화된 OpenSSH ed25519·ecdsa p256/p384만, RSA 미지원)"
        }
        ErrorCode::KeyInUse => "사용 중인 키입니다. 이 키를 쓰는 프로필을 먼저 비활성화하세요",
        ErrorCode::AlreadyExists => "같은 키가 이미 등록되어 있습니다",
        ErrorCode::TooMany => "더 등록할 수 없습니다(개수 한도)",
        ErrorCode::NotPending => "그 주소에 승인 대기 중인 호스트 키가 없습니다",
        ErrorCode::FingerprintMismatch => {
            "대기 중인 호스트 키의 지문이 다릅니다. 신뢰하지 않았습니다"
        }
        ErrorCode::CodeMismatch => "6자리 코드가 다릅니다. 승인하지 않았습니다",
        ErrorCode::InvalidSetting => {
            "이 설정은 받을 수 없습니다(이 PC의 사설 주소가 아님, 1024 미만이거나 같은 포트, 쓸 수 없는 이름). 저장하지 않았습니다"
        }
        ErrorCode::ConfigLocked => {
            "긴급 차단 중이라 설정을 넓히는 변경(등록·완화하는 수정·신뢰·승인·키 가져오기)은 하지 않았습니다. 비활성화·지우기·잊기·폐기와 좁히기만 하는 수정은 됩니다. 차단을 해제한 뒤 다시 하세요"
        }
        ErrorCode::ConfigNotSaved => "저장하지 못해 적용하지 않았습니다",
        ErrorCode::ConfigSaveUnknown => {
            "저장되었는지 알 수 없습니다(끄기·삭제·잊기·폐기는 지금 적용됨). 목록으로 다시 확인하세요"
        }
        ErrorCode::ReplyUnavailable => "Bridge가 응답을 만들지 못했습니다",
        ErrorCode::Internal => "알 수 없는 내부 오류",
        ErrorCode::Unrecognized => "알 수 없는 이유",
    }
}

pub fn not_started(r: NotStartedReason) -> &'static str {
    match r {
        NotStartedReason::InProgress => "다른 해제가 진행 중입니다",
        NotStartedReason::TooManyOperations => "실행 중인 작업이 너무 많습니다",
        NotStartedReason::TooManyStarts => "페어링 시작 요청이 너무 많습니다",
        NotStartedReason::SavingStopped => "저장이 멈췄습니다",
        NotStartedReason::Unrecognized => "알 수 없는 이유",
    }
}

/// The answer to a change. Says what it says and nothing more: "accepted" isn't done.
pub fn ok_result(ok: &OkResult) -> String {
    match ok {
        OkResult::Accepted(_) => "접수됨 — 아직 끝나지 않았습니다.".to_owned(),
        OkResult::Snapshot(_) | OkResult::SnapshotMinimal(_) => "상태를 읽었습니다.".to_owned(),
        OkResult::Devices(_) => "기기 목록을 읽었습니다.".to_owned(),
        OkResult::Audit(_) => {
            "감사 기록을 읽었습니다. 기록되는 사건은 5종뿐이며 전체 접속 기록이 아닙니다."
                .to_owned()
        }
        OkResult::OperationRunning(_) => "실행 중 — 아직 끝나지 않았습니다.".to_owned(),
        OkResult::OperationUnknown(_) => {
            format!("Bridge가 이 작업을 기억하지 못합니다. {UNCONFIRMED}")
        }
        OkResult::OperationDone(done) => outcome(&done.outcome, done.store_error),
        OkResult::PairingQr(_) => "QR을 받았습니다.".to_owned(),
        OkResult::PairingCancelled(_) => "페어링을 취소했습니다.".to_owned(),
        OkResult::PairingRejected(_) => "거절했습니다.".to_owned(),
        OkResult::LockApplied(l) => applied_persistence(l.persistence).to_owned(),
        OkResult::RevokeApplied(_) => {
            "지금 이 기기의 접속을 끊었습니다. 폐기를 저장하는 중입니다.".to_owned()
        }
        OkResult::Shutdown(view) => {
            format!(
                "정상 종료를 요청했습니다: {}",
                shutdown_meaning(view.shutdown_meaning())
            )
        }
        OkResult::ShutdownForced(_) => FORCE_COMMITTED.to_owned(),
        OkResult::ShutdownAbandoned(_) => ABANDON_COMMITTED.to_owned(),
        OkResult::Profiles(_) => "접속 프로필 목록을 읽었습니다.".to_owned(),
        OkResult::SshKeys(_) => "SSH 키 목록을 읽었습니다.".to_owned(),
        OkResult::HostKeys(_) => "호스트 키 목록을 읽었습니다.".to_owned(),
        OkResult::ApprovalKeys(_) => "승인 키 목록을 읽었습니다.".to_owned(),
        OkResult::Rooms(_) => "방 목록을 읽었습니다.".to_owned(),
        OkResult::Network(_) => "네트워크 설정을 읽었습니다.".to_owned(),
        OkResult::ConfigSaved(s) => config_saved(s),
        OkResult::ExecProfiles(_) => "실행 프로필 목록을 읽었습니다.".to_owned(),
        // S5b shows the review itself (items, measured file, the word to type).
        OkResult::ExecProfileReview(r) => format!(
            "아직 바뀐 것은 없습니다. 내용을 확인한 뒤 확인 문구로 \"{}\" 입력이 필요합니다.",
            r.word.as_str()
        ),
    }
}

/// A configuration change (S5-1) that is in effect and on disk.
pub fn config_saved(s: &ConfigSaved) -> String {
    let what = match &s.change {
        ConfigDone::ProfileCreated(p) => {
            format!("접속 프로필을 등록했습니다: {}", p.profile_id.as_str())
        }
        ConfigDone::ProfileUpdated(p) => {
            format!("접속 프로필을 고쳤습니다: {}", p.profile_id.as_str())
        }
        ConfigDone::ProfileDisabled(p) => {
            format!("접속 프로필을 비활성화했습니다: {}", p.profile_id.as_str())
        }
        ConfigDone::SshKeyImported(k) => format!(
            "SSH 키를 가져왔습니다: {} ({}, {})",
            k.key_id.as_str(),
            k.algorithm.as_str(),
            k.fingerprint.as_str()
        ),
        ConfigDone::SshKeyRemoved(k) => format!(
            "SSH 키를 지웠습니다: {}. 원격 서버의 authorized_keys에서는 따로 지워야 합니다",
            k.key_id.as_str()
        ),
        ConfigDone::HostKeyApproved(h) => format!(
            "호스트 키를 신뢰합니다: {}:{} {}",
            h.host.as_str(),
            h.port,
            h.fingerprint.as_str()
        ),
        ConfigDone::HostKeyForgotten(e) => {
            format!("호스트 키를 잊었습니다: {}:{}", e.host.as_str(), e.port)
        }
        ConfigDone::ApprovalKeyApproved(a) => {
            format!("승인 키를 승인했습니다: 기기 {}", a.device_id)
        }
        ConfigDone::ApprovalKeyRevoked(a) => {
            format!("승인 키를 폐기했습니다: 기기 {}", a.device_id)
        }
        ConfigDone::RoomRemoved(r) => {
            format!(
                "방을 지웠습니다: {}. 그 방의 원격 세션은 끝났습니다",
                r.room_id.as_str()
            )
        }
        ConfigDone::NetworkSaved(n) => format!(
            "네트워크 설정을 저장했습니다(같은 네트워크 접속: {}). Bridge를 다시 시작해야 적용됩니다",
            if n.lan_access { "켬" } else { "끔" }
        ),
        ConfigDone::ExecProfileCreated(p) => {
            format!("실행 프로필을 등록했습니다: {}", p.profile_id.as_str())
        }
        ConfigDone::ExecProfileUpdated(p) => {
            format!("실행 프로필을 고쳤습니다: {}", p.profile_id.as_str())
        }
        ConfigDone::ExecProfileReapproved(p) => {
            format!("실행 프로필을 다시 승인했습니다: {}", p.profile_id.as_str())
        }
        ConfigDone::ExecProfileDisabled(p) => {
            format!("실행 프로필을 비활성화했습니다: {}", p.profile_id.as_str())
        }
        ConfigDone::ExecProfileCwdLabelsSaved(p) => format!(
            "작업 폴더 이름을 저장했습니다: {}. 재승인은 필요 없고, 휴대폰은 프로필 목록을 다시 읽을 때 새 이름을 봅니다",
            p.profile_id.as_str()
        ),
        ConfigDone::DevicePermissionSet(p) => format!(
            "기기 {}의 방 만들기 권한을 {}. 연결 중인 휴대폰에도 다음 요청부터 적용됩니다",
            p.device_id,
            if p.granted {
                "주었습니다"
            } else {
                "뺐습니다"
            }
        ),
    };
    let save = match s.save {
        ConfigSave::Saved => "저장됨",
        ConfigSave::SavedRollbackProtectionBehind => "저장됨, 되돌림 보호는 한 세대 뒤",
    };
    format!("{what} ({save})")
}

/// Whether a text may suggest trying again after this storage error.
fn retry_ok(e: StoreErrorKind) -> bool {
    match e {
        StoreErrorKind::None | StoreErrorKind::NotPermanent => true,
        StoreErrorKind::Permanent | StoreErrorKind::Unknown => false,
    }
}

const NO_RETRY: &str = "다시 시도해도 저장되지 않을 수 있습니다. 먼저 네트워크를 끊고 도움말의 ‘저장이 멈춘 경우’를 따르세요.";

/// How a finished operation ended.
pub fn outcome(o: &Outcome, store_error: StoreErrorKind) -> String {
    let again = retry_ok(store_error);
    match o {
        Outcome::LockSave(s) => lock_save_result(&s.result),
        Outcome::Revoked(r) => revoke_save(&r.save, again, false),
        Outcome::AlreadyRevoked(r) => revoke_save(&r.save, again, true),
        Outcome::Unlocked(u) => match u.save {
            UnlockSave::Saved => "해제됨(저장됨)".to_owned(),
            UnlockSave::SavedRollbackProtectionBehind => {
                "해제됨(저장됨) · 이전 데이터 복원을 막는 보호 정보는 갱신하지 못했습니다.".to_owned()
            }
        },
        Outcome::StillLocked(_) => "계속 차단됨".to_owned(),
        Outcome::StillLockedRestartUncertain(_) => {
            "지금은 차단돼 있지만 재시작하면 풀릴 수 있습니다. 다시 차단하세요.".to_owned()
        }
        Outcome::UnlockSuperseded(_) => "더 새로운 차단이 있어 이 해제는 아무것도 풀지 않았습니다. 지금 상태는 새로 읽은 상태를 확인하세요.".to_owned(),
        Outcome::PairingStarted(_) => "페어링을 시작했습니다.".to_owned(),
        Outcome::RegisteredAwaitingCollection(_) => PAIRING_APPROVED.to_owned(),
        Outcome::NotRegistered(n) => {
            let hint = match (n.retry, again) {
                (RetryHint::CheckSnapshot, true) => {
                    "새 상태에서 이 요청이 아직 대기 중이면 다시 승인할 수 있습니다."
                }
                (RetryHint::CheckSnapshot, false) | (RetryHint::Never, _) => {
                    "이 요청은 다시 승인할 수 없습니다."
                }
            };
            format!("등록되지 않았습니다. 승인은 실행되었지만 기록이 남지 않았습니다. {hint}")
        }
        Outcome::EndedAndWithdrawn(_) => {
            "페어링이 끝났고, 등록은 폐기되어 저장되었습니다.".to_owned()
        }
        Outcome::NotWithdrawn(n) => {
            let save = match (n.persistence, again) {
                (NotWithdrawnSave::SavedRollbackProtectionBehind, _) => {
                    "폐기는 저장되었지만 이전 데이터 복원을 막는 보호 정보는 갱신하지 못했습니다."
                }
                (NotWithdrawnSave::NotSaved | NotWithdrawnSave::Unknown, true) => {
                    "폐기가 저장되었는지 확실하지 않으니 이 기기를 다시 폐기하세요."
                }
                (NotWithdrawnSave::NotSaved | NotWithdrawnSave::Unknown, false) => {
                    "폐기가 저장되었는지 확실하지 않습니다. 먼저 네트워크를 끊고 도움말의 ‘저장이 멈춘 경우’를 따르세요."
                }
            };
            format!("승인이 끝나지 않았습니다. 이 등록은 지금 차단되어 있고 인증서를 받은 사람은 없습니다. {save}")
        }
        Outcome::ApprovalStopped(a) => match a.code {
            ApprovalStop::LockedBeforeWrite => "등록하기 전에 긴급 차단되어 승인을 멈췄습니다. 등록되지 않았습니다.",
            ApprovalStop::PairingEndedBeforeWrite => "등록하기 전에 페어링이 끝나 승인을 멈췄습니다. 등록되지 않았습니다.",
            ApprovalStop::Unrecognized => "승인이 멈췄습니다. 이유를 알 수 없습니다. 기기 목록을 확인하세요.",
        }
        .to_owned(),
        Outcome::PairingStartFailed(p) => format!(
            "새 페어링이 열리지 않았습니다: {} 상태와 기기 목록을 다시 확인하세요.",
            pairing_start_failure(p.code)
        ),
        Outcome::Internal(_) => {
            "작업은 끝났지만 무엇을 했는지 알 수 없습니다. 상태를 확인하세요.".to_owned()
        }
    }
}

fn lock_save_result(r: &LockSaveResult) -> String {
    match r {
        LockSaveResult::Saved(_) => "차단되었고, 디스크에도 저장되었습니다.".to_owned(),
        LockSaveResult::Superseded(_) => {
            "이 차단은 이후의 해제로 풀렸습니다. 지금 상태는 새로 읽은 상태를 확인하세요."
                .to_owned()
        }
        LockSaveResult::NotSaved(_) => lock_save_state(SaveState::NotSaved, false),
        LockSaveResult::Unknown(_) => lock_save_state(SaveState::Unknown, false),
        LockSaveResult::SavedRollbackProtectionBehind(_) => {
            lock_save_state(SaveState::SavedRollbackProtectionBehind, false)
        }
    }
}

fn revoke_save(s: &SaveResult, again: bool, already: bool) -> String {
    let head = if already {
        "이미 폐기된 기기입니다. "
    } else {
        ""
    };
    let tail = match (s, again) {
        (SaveResult::Saved(_), _) => "폐기했고, 저장되었습니다.",
        (SaveResult::SavedRollbackProtectionBehind(_), _) => {
            "폐기했고 저장했지만, 이전 데이터 복원을 막는 보호 정보는 갱신하지 못했습니다."
        }
        (SaveResult::NotSaved(_), true) => {
            "지금은 접속이 차단되어 있지만 폐기를 저장하지 못했습니다. 재시작하면 다시 접속할 수 있으니 다시 폐기하세요."
        }
        (SaveResult::Unknown(_), true) => {
            "지금은 접속이 차단되어 있지만 폐기가 저장되었는지 알 수 없습니다. 재시작하면 다시 접속할 수 있으니 다시 폐기하세요."
        }
        (SaveResult::NotSaved(_) | SaveResult::Unknown(_), false) => {
            "지금은 접속이 차단되어 있지만 폐기가 저장되었는지 확실하지 않습니다. 재시작하면 다시 접속할 수 있습니다."
        }
    };
    let mut text = format!("{head}{tail}");
    if !again && matches!(s, SaveResult::NotSaved(_) | SaveResult::Unknown(_)) {
        text.push(' ');
        text.push_str(NO_RETRY);
    }
    text
}

pub fn pairing_start_failure(f: PairingStartFailure) -> &'static str {
    match f {
        PairingStartFailure::LockedDuringStart => "시작하는 동안 긴급 차단되었습니다.",
        PairingStartFailure::OtherSessionActive => "다른 페어링이 진행 중입니다.",
        PairingStartFailure::PreviousPortBusy => "이전 페어링의 포트가 아직 비지 않았습니다.",
        PairingStartFailure::ShutdownDuringStart => "시작하는 동안 종료가 시작되었습니다.",
        PairingStartFailure::SetupFailed => "페어링을 준비할 수 없었습니다.",
        PairingStartFailure::NothingCanBeSaved => {
            "저장이 멈춰 페어링을 열 수 없습니다. 다시 시도하지 마세요."
        }
        PairingStartFailure::Unrecognized => "알 수 없는 이유.",
    }
}

pub fn operation_status(s: &OperationStatus) -> String {
    match s {
        OperationStatus::Running => "실행 중 — 아직 끝나지 않았습니다.".to_owned(),
        OperationStatus::Done(done) => outcome(&done.outcome, done.store_error),
        OperationStatus::Unknown => format!("Bridge가 이 작업을 기억하지 못합니다. {UNCONFIRMED}"),
        OperationStatus::Lost => format!("다른 Bridge 실행의 작업입니다. {UNCONFIRMED}"),
        OperationStatus::NoAnswer(_) => "작업 상태를 읽지 못했습니다. 다시 읽습니다.".to_owned(),
    }
}

// ---------------------------------------------------------------------------------------------
// Shutdown
// ---------------------------------------------------------------------------------------------

pub const SHUTDOWN_FAILED: &str = "종료 작업이 내부 오류로 멈췄습니다. Bridge는 스스로 끝나지 않습니다. 먼저 네트워크를 끊고 ‘확인 후 종료’를 하거나 도움말을 따르세요.";
pub const STOP_BLOCKED: &str = "원격 접속은 중지했지만 저장되지 않은 차단·폐기가 있습니다. 저장을 다시 시도하세요. 강제로 종료하면 변경 내용이 사라질 수 있습니다.";
pub const RETRY_USELESS: &str = "저장이 멈췄습니다(영구 오류). 다시 시도해도 저장되지 않습니다.";

pub fn shutdown_meaning(m: ShutdownMeaning) -> &'static str {
    match m {
        ShutdownMeaning::Running => "실행 중",
        ShutdownMeaning::InProgress => "종료 중 — 기다리는 이유를 확인하세요",
        ShutdownMeaning::ShutdownFailed => SHUTDOWN_FAILED,
        ShutdownMeaning::ClosedClean => {
            "종료됨 · 차단·폐기가 모두 저장되었습니다(다음 시작이 된다는 보장은 아님)"
        }
        ShutdownMeaning::ClosedProtectionBehind => {
            "종료됨 · 차단·폐기는 저장됐지만 보호 정보가 갱신되지 않았습니다. 다음 시작이 거부될 수 있습니다. 폴더를 그대로 두세요."
        }
        ShutdownMeaning::ClosedSavingFailed(SavingFailure::RecordsMayBeMissing) => {
            "종료됨 · 이 실행의 일부 기록이 저장되지 않았을 수 있습니다. 먼저 네트워크를 끊고, 다시 시작한 뒤 기기 목록과 차단 상태를 확인하세요."
        }
        ShutdownMeaning::ClosedSavingFailed(SavingFailure::AuditEntriesOnly) => {
            "종료됨 · 거절한 페어링의 감사 기록 일부만 빠졌습니다. 차단·폐기·승인은 저장되었습니다."
        }
        ShutdownMeaning::ClosedUnsaved => {
            "종료됨 · 저장되지 않았거나 저장 여부를 알 수 없는 변경이 있습니다. 먼저 네트워크를 끊고 ‘저장이 멈춘 경우’를 따르세요."
        }
        ShutdownMeaning::Forced => {
            "강제 종료가 확정되었습니다. 저장되지 않은 변경이 사라질 수 있습니다."
        }
        ShutdownMeaning::Abandoned => ABANDONED,
        ShutdownMeaning::Unclear => "종료 단계를 알 수 없음",
    }
}

pub fn saving_stopped(s: SavingStopped) -> &'static str {
    match s {
        SavingStopped::Stopped => RETRY_USELESS,
        SavingStopped::NotReported => "보고된 저장 중단 없음 (저장이 된다는 뜻은 아닙니다)",
        SavingStopped::Unknown => "저장 중단 여부 알 수 없음",
    }
}

pub fn no_details(n: NoDetails) -> &'static str {
    match n {
        NoDetails::Unknown => "알 수 없음 (Bridge가 보내지 않음)",
        NoDetails::Inconsistent => "알 수 없음 (정보가 서로 맞지 않음)",
    }
}

pub fn unsaved_line(u: &UnsavedLine) -> String {
    match *u {
        UnsavedLine::Unknown => UNKNOWN.to_owned(),
        UnsavedLine::Known {
            locks,
            revocations,
            pending,
            not_saved,
            unknown,
            omitted,
        } => {
            let mut text = format!(
                "차단 {locks}, 폐기 {revocations} (저장 중 {pending}, 저장 안 됨 {not_saved}, 알 수 없음 {unknown})"
            );
            if omitted > 0 {
                text.push_str(&format!(" · 목록에 없는 항목 {omitted}개"));
            }
            text
        }
        UnsavedLine::NoDetails { why, reported } => {
            if reported > 0 {
                format!("{} · 보고된 수 {reported}", no_details(why))
            } else {
                no_details(why).to_owned()
            }
        }
    }
}

pub fn exit_blocker(b: BlockerLine) -> &'static str {
    match b {
        BlockerLine::Known(ExitBlocker::OperationsRunning) => "실행 중인 작업",
        BlockerLine::Known(ExitBlocker::Unsaved) => "저장 안 된 변경",
        BlockerLine::Known(ExitBlocker::SavingStopped) => "저장이 멈춤(다시 시도해도 소용없음)",
        BlockerLine::Known(ExitBlocker::ShutdownFailed) => "종료 작업 오류",
        BlockerLine::Known(ExitBlocker::StoreClosing) => "저장소를 닫는 중",
        BlockerLine::Known(ExitBlocker::AuditEntriesRunning) => "감사 기록을 쓰는 중",
        BlockerLine::Known(ExitBlocker::WritesRunning) => "결과를 모르는 쓰기",
        BlockerLine::Known(ExitBlocker::StoreUnsettled) => "저장소 정리 중",
        BlockerLine::Other => "다른 이유",
    }
}

/// Never "종료할 수 있음": an empty list proves nothing.
pub fn blockers(list: Option<&[BlockerLine]>) -> String {
    match list {
        None => format!("기다리는 이유: {UNKNOWN}"),
        Some([]) => "기다리는 이유: 보고된 것 없음 (종료할 수 있다는 뜻은 아닙니다)".to_owned(),
        Some(list) => {
            let names: Vec<&str> = list.iter().map(|b| exit_blocker(*b)).collect();
            format!("기다리는 이유: {}", names.join(", "))
        }
    }
}

pub fn operation_kind(k: Option<OperationKind>) -> &'static str {
    match k {
        Some(OperationKind::Approval) => "승인",
        Some(OperationKind::UpdateRecord) => "기록 갱신",
        Some(OperationKind::Unlock) => "차단 해제",
        Some(OperationKind::LockSave) => "차단 저장",
        Some(OperationKind::RevocationSave) => "폐기 저장",
        Some(OperationKind::ShutdownRetry) => "종료 중 저장 재시도",
        Some(OperationKind::RejectionRecord) => "거절 기록",
        Some(OperationKind::ConfigSave) => "SSH·DB 설정 저장",
        None => "알 수 없는 작업",
    }
}

pub fn running_count(count: Option<u64>) -> String {
    match count {
        Some(n) => n.to_string(),
        None => "개수 알 수 없음".to_owned(),
    }
}

pub fn unsaved_kind(k: Option<UnsavedKind>) -> &'static str {
    match k {
        Some(UnsavedKind::Lock) => "차단",
        Some(UnsavedKind::Revocation) => "폐기",
        None => "알 수 없는 항목",
    }
}

pub fn unsaved_state(s: UnsavedState) -> &'static str {
    match s {
        UnsavedState::Pending => "저장 중",
        UnsavedState::NotSaved => "저장 안 됨",
        UnsavedState::Unknown => "저장 여부 알 수 없음",
    }
}

/// Each part, also when it is `false` or 0 (which proves nothing).
pub fn concerns(c: &ShutdownConcerns) -> [String; 4] {
    let yes_no = |b: bool, yes: &str, no: &str| if b { yes.to_owned() } else { no.to_owned() };
    [
        yes_no(
            c.uncertain,
            "결과 불확실: 있음",
            "결과 불확실: 보고되지 않음",
        ),
        yes_no(
            c.protection_behind,
            "보호 정보 지연: 있음",
            "보호 정보 지연: 보고되지 않음",
        ),
        format!(
            "거절 기록 누락 {} (+가능 {})",
            c.missed_rejections.missing(),
            c.missed_rejections.maybe_missing()
        ),
        yes_no(
            c.shutdown_failed,
            "종료 작업 오류: 있음",
            "종료 작업 오류: 보고되지 않음",
        ),
    ]
}

pub fn force_risk(r: ForceRisk) -> &'static str {
    match r {
        ForceRisk::LocksMayBeLifted => "▲ 저장되지 않은 차단이 풀릴 수 있습니다.",
        ForceRisk::RevokedDevicesMayReturn => "▲ 폐기한 기기가 다시 접속할 수 있습니다.",
        ForceRisk::RunningWritesUnknown => {
            "▲ 실행 중인 쓰기의 결과는 알 수 없습니다(종료 직전에 끝날 수도 있음)."
        }
        ForceRisk::NothingIsSaved => {
            "▲ 강제 종료는 아무것도 저장하지 않으며 감사 기록도 남지 않을 수 있습니다."
        }
    }
}

pub const FORCE_TITLE: &str = "강제 종료 — 저장되지 않은 변경이 사라질 수 있습니다";
pub const FORCE_OBSERVED_NOTE: &str = "참고(확인 대상 아님, 읽은 뒤 바뀌었을 수 있음)";
pub const FORCE_COMMITTED: &str =
    "강제 종료가 확정되었습니다. Bridge가 곧 종료 코드 3으로 끝납니다(아직 끝났다는 뜻은 아님).";

pub fn force_outcome(o: &ForceOutcome) -> String {
    match o {
        ForceOutcome::NotSent(reason) => {
            format!("보내지 못했습니다. 강제 종료되지 않았습니다. ({})", not_sent_reason(*reason))
        }
        ForceOutcome::Refused(r) => format!("강제 종료되지 않았습니다: {}", refusal(*r)),
        ForceOutcome::Unconfirmed(_) => {
            "강제 종료됐는지 확인하지 못했습니다. Bridge가 아직 응답하는지 확인하세요. (자동으로 다시 보내지 않음)".to_owned()
        }
        ForceOutcome::Committed { earlier: false, .. } => FORCE_COMMITTED.to_owned(),
        ForceOutcome::Committed { earlier: true, .. } => {
            format!("앞선 요청으로 {FORCE_COMMITTED}")
        }
    }
}

pub fn force_closed(c: ForceClosed) -> &'static str {
    match c {
        ForceClosed::StateChanged => "표시한 상태가 바뀌었습니다. 새 상태를 확인하세요.",
        ForceClosed::Stale => "상태를 확인하지 못해 대화상자를 닫았습니다.",
        ForceClosed::Restarted => RESTARTED_BANNER,
        ForceClosed::Cancelled => "취소했습니다.",
        ForceClosed::Confirmed => "확인했습니다. 한 번만 보냅니다.",
    }
}

// "확인 후 종료" (shutdownAbandon, A30-가).

/// `ShutdownMeaning::Abandoned`.
pub const ABANDONED: &str = "확인 후 종료됨 (코드 5) · 저장 여부를 알 수 없습니다. 상태를 읽을 수 없었다면 무엇이 저장되지 않았는지 아무도 모릅니다. 먼저 네트워크를 끊고, 다시 시작한 뒤 기기 목록과 차단 상태를 확인하세요.";
pub const ABANDON_TITLE: &str = "확인 후 종료 — 종료가 스스로 끝나지 않습니다";
pub const ABANDON_CONFIRM: &str = "확인 후 종료";
pub const ABANDON_COMMITTED: &str = "확인 후 종료가 확정되었습니다. Bridge가 곧 종료 코드 5(결과 불확실)로 끝납니다(아직 끝났다는 뜻은 아님). 실행 중인 쓰기의 결과는 알 수 없고, 상태를 읽을 수 없었다면 무엇이 저장되지 않았는지 아무도 모릅니다. 다시 시작하기 전에 먼저 PC의 네트워크 연결을 끊고, 시작한 뒤 기기 목록과 긴급 차단 상태를 확인하세요.";
pub const ABANDON_UNREADABLE: &str = "Bridge가 자신의 상태를 읽을 수 없습니다(내부 오류). 무엇이 저장되지 않았는지 모릅니다. Bridge는 지금 볼 수 있는 저장 안 된 차단·폐기가 있으면 거부합니다.";

/// A33: the store is being closed, but not for 30 s yet, so "확인 후 종료" isn't offered.
/// `left` is what is left, counted down from the state's read (`AppVm::abandon_wait`).
pub fn abandon_wait(left: Duration) -> String {
    let secs = left.as_millis().div_ceil(1000);
    format!(
        "저장소를 닫는 중입니다. 약 {secs}초 뒤에도 끝나지 않으면 '확인 후 종료'를 쓸 수 있습니다(저장소 닫기는 30초가 지나야 멈춘 것으로 봅니다)."
    )
}

pub fn abandon_risk(r: AbandonRisk) -> &'static str {
    match r {
        AbandonRisk::ResultUnknown => {
            "▲ Bridge가 종료 코드 5로 끝납니다: 모두 저장됐는지 알 수 없습니다. 저장 안 된 항목이 없다고 보고됐지만 그것이 보장은 아닙니다."
        }
        AbandonRisk::RunningWorkInterrupted => {
            "▲ 실행 중인 쓰기나 저장소 닫기가 중간에 끊길 수 있습니다. 다음 시작 때 처리되지만 소유자 검토가 필요할 수 있습니다."
        }
        AbandonRisk::NetworkFirst => {
            "▲ 다시 시작하기 전에 PC의 네트워크 연결을 끊고, 시작한 뒤 기기 목록과 긴급 차단 상태를 확인하세요."
        }
    }
}

fn abandon_lifecycle(l: Lifecycle) -> &'static str {
    match l {
        Lifecycle::Draining => "종료 중(작업 마무리)",
        Lifecycle::BlockedUnsaved => "종료 중(저장 대기)",
        Lifecycle::Closing => "종료 중(저장소 닫는 중)",
        Lifecycle::Running => "실행 중",
        Lifecycle::Closed
        | Lifecycle::ClosedProtectionBehind
        | Lifecycle::ClosedSavingFailed
        | Lifecycle::ClosedUnsaved => "종료됨",
        Lifecycle::Forced => "강제 종료 확정",
        Lifecycle::Abandoned => "확인 후 종료 확정",
    }
}

/// Why the shutdown is stuck, and everything the owner confirms with it (`AbandonWhy`): the
/// stage, every exit blocker, saving, and the four concerns. Or that the state can't be read.
pub fn abandon_why(why: &AbandonWhy) -> Vec<String> {
    match why {
        AbandonWhy::StateUnreadable => vec![
            ABANDON_UNREADABLE.to_owned(),
            format!("단계·기다리는 이유·저장 안 된 항목: {UNKNOWN}"),
        ],
        AbandonWhy::Shown {
            lifecycle,
            exit_blockers,
            saving,
            concerns: c,
        } => {
            let stuck = if exit_blockers.contains(ExitBlocker::ShutdownFailed) || c.shutdown_failed
            {
                "멈춘 이유: 종료 작업이 내부 오류로 멈췄습니다. 스스로 끝나지 않습니다."
            } else if exit_blockers.contains(ExitBlocker::StoreClosing) {
                "멈춘 이유: 저장소가 닫히기를 제한 없이 기다리고 있습니다."
            } else {
                "멈춘 이유: 다른 이유"
            };
            let list: Vec<BlockerLine> = exit_blockers.iter().map(BlockerLine::Known).collect();
            vec![
                stuck.to_owned(),
                format!("단계: {}", abandon_lifecycle(*lifecycle)),
                blockers(Some(&list)),
                "저장 안 된 차단·폐기: 0건으로 보고됨".to_owned(),
                format!("저장 중단: {}", saving_stopped(*saving)),
                format!("{} {}", FORCE_CONFIRMED_PARTS, concerns(c).join(" · ")),
            ]
        }
    }
}

pub fn abandon_outcome(o: &AbandonOutcome) -> String {
    match o {
        AbandonOutcome::NotSent(reason) => format!(
            "보내지 못했습니다. 확인 후 종료되지 않았습니다. ({})",
            not_sent_reason(*reason)
        ),
        AbandonOutcome::Refused(r) => format!("확인 후 종료되지 않았습니다: {}", refusal(*r)),
        AbandonOutcome::Unconfirmed(_) => {
            "확인 후 종료됐는지 확인하지 못했습니다. Bridge가 아직 응답하는지 확인하세요. (자동으로 다시 보내지 않음)".to_owned()
        }
        AbandonOutcome::Committed { earlier: false, .. } => ABANDON_COMMITTED.to_owned(),
        AbandonOutcome::Committed { earlier: true, .. } => {
            format!("앞선 요청으로 {ABANDON_COMMITTED}")
        }
    }
}

pub fn dialog_closed(c: DialogClosed) -> &'static str {
    match c {
        DialogClosed::StateChanged => "표시한 상태가 바뀌었습니다. 새 상태를 확인하세요.",
        DialogClosed::Stale => "상태를 확인하지 못해 대화상자를 닫았습니다.",
        DialogClosed::Restarted => RESTARTED_BANNER,
        DialogClosed::Cancelled => "취소했습니다.",
    }
}

// ---------------------------------------------------------------------------------------------
// Pairing
// ---------------------------------------------------------------------------------------------

pub const PAIRING_STEPS: [&str; 3] = [
    "① 이 코드를 휴대폰에 직접 입력하세요.",
    "② 휴대폰에 ‘일치’가 표시되는지 확인하세요.",
    "③ 일치할 때만 승인하세요.",
];
pub const PAIRING_CHECKBOX: &str = "내 휴대폰에 ‘일치’가 표시된 것을 직접 확인했습니다.";
pub const PAIRING_WARNING: &str = "휴대폰에서 확인하지 않고 승인하면 다른 사람의 기기가 등록될 수 있습니다. 일치하지 않거나 내 휴대폰이 아니면 거절하세요.";
pub const PAIRING_CHANGED: &str =
    "화면에 표시된 요청이 바뀌었거나 끝나 승인하지 않았습니다. 처음부터 다시 확인하세요.";
pub const PAIRING_APPROVED: &str = "기기를 등록했습니다. 휴대폰이 인증서를 받았는지는 아직 확인되지 않았습니다. 휴대폰에서 연결되지 않으면 이 기기를 폐기하세요.";
pub const PHONE_NAME_LABEL: &str = "휴대폰이 보낸 이름(확인되지 않음):";
pub const WAITING_FOR_PHONE: &str = "휴대폰 응답을 기다리는 중";

/// A name from a phone, on its own line and in quotes.
pub fn quoted_name(name: &str) -> String {
    format!("\"{name}\"")
}

pub fn platform(p: Platform) -> &'static str {
    match p {
        Platform::Android => "android",
        Platform::Ios => "ios",
    }
}

pub fn pairing_phase(p: PairingPhase) -> &'static str {
    match p {
        PairingPhase::Open => "QR 표시 중",
        PairingPhase::AwaitingReveal => WAITING_FOR_PHONE,
        PairingPhase::Pending => "코드 확인",
        PairingPhase::Approving => "승인 중",
        PairingPhase::ApprovedNotCollected => {
            "승인됨 — 휴대폰이 아직 인증서를 받지 않음(연결됨이라는 뜻은 아님)"
        }
        PairingPhase::ResultReturned => "휴대폰이 결과를 받음",
        PairingPhase::Rejected => "거절됨",
        PairingPhase::Closed => "끝남",
    }
}

pub fn clear_reason(c: ClearReason) -> &'static str {
    match c {
        ClearReason::SessionEnded => "페어링 요청이 끝났거나 바뀌었습니다.",
        ClearReason::Locked => "긴급 차단 중이라 페어링 정보를 지웠습니다.",
        ClearReason::ShuttingDown => "종료 중이라 페어링 정보를 지웠습니다.",
        ClearReason::ContextChanged => {
            "연결이 바뀌어 페어링 정보를 지웠습니다. 처음부터 다시 확인하세요."
        }
        ClearReason::LeftScreen => "다른 화면으로 이동해 페어링 정보를 지웠습니다.",
        ClearReason::Minimized => "창을 최소화해 페어링 정보를 지웠습니다.",
        ClearReason::PairingChanged => PAIRING_CHANGED,
        ClearReason::Stale => "상태를 확인하지 못해 페어링 정보를 지웠습니다.",
    }
}

pub fn mode(m: ModeLine) -> &'static str {
    match m {
        ModeLine::Normal => "일반",
        ModeLine::Unrecognized => "알 수 없는 실행 방식 · 일반 기능을 숨겼습니다",
        ModeLine::Unknown => UNKNOWN,
    }
}

// ---------------------------------------------------------------------------------------------
// Warnings (section 3.7)
// ---------------------------------------------------------------------------------------------

pub fn warning(w: Warning) -> String {
    match w {
        Warning::StateUnreadable => {
            "Bridge 상태를 확인하지 못했습니다. ‘정상’이라는 뜻이 아닙니다.".to_owned()
        }
        Warning::PartialState => "Bridge 상태의 일부를 읽지 못했습니다. 페어링·기기·서버 정보는 알 수 없습니다. 긴급 차단은 그대로 쓸 수 있습니다.".to_owned(),
        Warning::ModeUnknown => "이 Bridge의 실행 방식을 알 수 없어 일반 기능을 숨겼습니다. 긴급 차단은 그대로 쓸 수 있습니다.".to_owned(),
        Warning::ChannelUncertain => "관리 채널이 느리거나 응답하지 않을 수 있습니다. 긴급 차단이 확인되지 않으면 PC의 네트워크 연결을 끊으세요.".to_owned(),
        Warning::ChannelLost { lost_instances } => format!(
            "관리 채널 연결 자리 {lost_instances}개를 영구히 잃었습니다. 긴급 차단을 받지 못할 수 있습니다. 정상 재시작해야만 되찾을 수 있습니다. 재시작하기 전에 {} {}",
            RESTART_STEPS[0], RESTART_STEPS[1]
        ),
        Warning::RestartAdvised => format!(
            "5분 넘게 멈춰 있습니다. {} {} {}",
            RESTART_STEPS[0], RESTART_STEPS[1], RESTART_STEPS[2]
        ),
        Warning::SavingStopped => "저장이 멈췄습니다(영구 오류). 다시 시도하거나 재시작해도 해결되지 않습니다. 먼저 네트워크를 끊고 도움말의 ‘저장이 멈춘 경우’를 따르세요.".to_owned(),
        Warning::ProtectionBehind => {
            "저장은 했지만, 이전 데이터 복원을 막는 보호 정보는 갱신하지 못했습니다.".to_owned()
        }
        Warning::ShutdownFailed => SHUTDOWN_FAILED.to_owned(),
    }
}

// ---------------------------------------------------------------------------------------------
// Exit codes (section 3.8)
// ---------------------------------------------------------------------------------------------

pub fn daemon_exit(e: DaemonExit) -> String {
    match e {
        DaemonExit::Clean => "0 · 정상 종료. 차단·폐기가 모두 저장되었습니다. 다음 시작이 된다는 보장은 아닙니다.".to_owned(),
        DaemonExit::StartRefused => START_REFUSED.to_owned(),
        DaemonExit::Forced => "3 · 강제 종료되었습니다. 저장이 보장되지 않습니다. 먼저 네트워크를 끊고, 다시 시작한 뒤 기기 목록과 차단 상태를 확인하세요.".to_owned(),
        DaemonExit::Unsaved => "5 · 저장되지 않았거나 저장 여부를 알 수 없는 변경이 있습니다(확인 후 종료 포함). 먼저 네트워크를 끊고 ‘저장이 멈춘 경우’를 따르세요.".to_owned(),
        DaemonExit::ProtectionBehind => "6 · 차단·폐기는 저장됐지만 보호 정보가 갱신되지 않았습니다. 다음 시작이 거부될 수 있습니다. 폴더를 그대로 두고 이전 사본으로 바꾸지 마세요.".to_owned(),
        DaemonExit::SavingFailed(Some(SavingFailure::AuditEntriesOnly)) => "7 · 거절한 페어링의 감사 기록 일부만 빠졌습니다. 차단·폐기·승인은 저장되었습니다.".to_owned(),
        DaemonExit::SavingFailed(Some(SavingFailure::RecordsMayBeMissing) | None) => "7 · 이 실행의 일부 기록이 저장되지 않았을 수 있습니다. 먼저 네트워크를 끊고, 다시 시작한 뒤 기기 목록과 차단 상태를 확인하세요.".to_owned(),
        DaemonExit::Internal(code) => format!("{} · 내부 오류로 중단되었습니다. 저장 중이던 변경이 사라졌을 수 있습니다. 먼저 네트워크를 끊고 확인하세요.", exit_code_text(code)),
        DaemonExit::Unknown(code) => unknown_exit(code),
    }
}

#[cfg(windows)]
const START_REFUSED: &str = "1 · Bridge가 시작하지 못했습니다. 서비스와 페어링은 열리지 않았습니다. 원인은 콘솔에만 표시됩니다. 시작 메뉴의 ‘agettalk Bridge’(콘솔 창)로 다시 시작해 원인을 보거나 `agettalk-bridge recover`를 실행하세요.";
#[cfg(target_os = "macos")]
const START_REFUSED: &str = "1 · Bridge가 시작하지 못했습니다. 서비스와 페어링은 열리지 않았습니다. 원인은 터미널(LaunchAgent로 시작했다면 ~/Library/Logs/AGETTALK)에만 표시됩니다. 터미널에서 /Applications/AGETTALK.app/Contents/MacOS/agettalk-bridge 를 실행해 원인을 보거나 `agettalk-bridge recover`를 실행하세요.";
#[cfg(not(any(windows, target_os = "macos")))]
const START_REFUSED: &str = "1 · Bridge가 시작하지 못했습니다. 서비스와 페어링은 열리지 않았습니다. 원인은 터미널이나 서비스 기록(journalctl --user -u agettalk-bridge)에만 표시됩니다. 터미널에서 agettalk-bridge를 실행해 원인을 보거나 `agettalk-bridge recover`를 실행하세요.";

#[cfg(windows)]
fn unknown_exit(code: u32) -> String {
    format!(
        "{code} · 알 수 없는 종료입니다(작업 관리자 등 외부에서 끝냈을 수 있음). 저장이 보장되지 않습니다. 먼저 네트워크를 끊고, 다시 시작한 뒤 기기 목록과 차단 상태를 확인하세요."
    )
}

/// Linux and macOS: a code from a signal (`128 + signal`) names the signal.
#[cfg(not(windows))]
fn unknown_exit(code: u32) -> String {
    let how = match crate::exit::signal_of(code) {
        Some(signal) => format!("신호 {signal}로 끝났습니다(kill 등 외부에서 끝냈을 수 있음)"),
        None => "알 수 없는 종료입니다(kill 등 외부에서 끝냈을 수 있음)".to_owned(),
    };
    format!(
        "{code} · {how}. 저장이 보장되지 않습니다. 먼저 네트워크를 끊고, 다시 시작한 뒤 기기 목록과 차단 상태를 확인하세요."
    )
}

/// A code as Windows reports it: small codes in decimal, an NTSTATUS in hex.
fn exit_code_text(code: u32) -> String {
    if code > 0xFFFF {
        format!("0x{code:08X}")
    } else {
        code.to_string()
    }
}

pub fn exit_knowledge(k: ExitKnowledge) -> String {
    match k {
        ExitKnowledge::Known(e) => daemon_exit(e),
        ExitKnowledge::NotLaunched {
            expected: Some(code),
        } => {
            format!("종료 코드를 알 수 없음 · 예상 코드 {code}")
        }
        ExitKnowledge::NotLaunched { expected: None } => "종료 코드를 알 수 없음".to_owned(),
    }
}

#[cfg(windows)]
pub const RECOVER_GUIDE: &str = "시작이 거부되었습니다. 폴더를 그대로 두고 `agettalk-bridge recover`로 원인과 선택지를 확인하세요. 이 명령은 새 콘솔 창에서만 실행됩니다.";
#[cfg(not(windows))]
pub const RECOVER_GUIDE: &str = "시작이 거부되었습니다. 폴더를 그대로 두고 `agettalk-bridge recover`로 원인과 선택지를 확인하세요. 이 명령은 터미널에서만 실행됩니다.";

pub fn recover_exit(r: RecoverExit) -> String {
    match r {
        RecoverExit::Forgotten => "0 · FORGET 완료".to_owned(),
        RecoverExit::Undecided => "1 · 판단하지 못함, 또는 시작 때와 같은 거부".to_owned(),
        RecoverExit::NotConsole => "2 · 콘솔이 아님".to_owned(),
        RecoverExit::NotConfirmed => "8 · 확인 문구를 입력하지 않음".to_owned(),
        RecoverExit::ForgetUnfinished => {
            "9 · FORGET을 끝내지 못했거나 결과를 알 수 없음".to_owned()
        }
        RecoverExit::NothingToDo => "10 · 할 일 없음".to_owned(),
        RecoverExit::OwnerReview => {
            "11 · 소유자 검토 필요(최신 사본을 되돌리거나 처음부터 다시 시작)".to_owned()
        }
        RecoverExit::Internal => "101 · 내부 오류".to_owned(),
        RecoverExit::Unknown(code) => format!("{code} · 알 수 없는 종료 코드"),
    }
}

// ---------------------------------------------------------------------------------------------
// Screens and dialogs of slices G4 and G5
// ---------------------------------------------------------------------------------------------

/// A change that is on its way, with no result yet.
pub const SENDING: &str = "보내는 중… 아직 결과가 없습니다.";

/// A line of an earlier action of the same kind, kept until its result has been shown (and
/// always, if it is unconfirmed).
pub fn earlier_request(line: &str) -> String {
    format!("이전 요청: {line}")
}

/// The desktop's control worker wrote nothing of the action. Same meaning as `NotSent`.
pub fn worker_not_sent(reason: &str) -> String {
    format!("{} ({reason})", action_state(ActionState::NotSent))
}
pub const NO_SESSION: &str = "Bridge와 연결되어 있지 않습니다";
pub const OTHER_RUN: &str = "화면에 보인 Bridge 실행과 지금 연결된 실행이 다릅니다";
pub const UNBUILDABLE: &str = "요청을 만들 수 없었습니다";

/// The graceful stop with a version mismatch (`transport::stop_gracefully`).
pub fn stop_result(r: &StopResult) -> String {
    match r {
        StopResult::NothingThisTime(NothingThisTime::NotSent(reason)) => format!(
            "보내지 못했습니다. 이번 요청은 아무 일도 하지 않았습니다. ({})",
            not_sent_reason(*reason)
        ),
        StopResult::NothingThisTime(NothingThisTime::Refused(_)) => {
            "Bridge가 이번 요청은 처리하지 않았습니다. 앞선 요청의 결과는 상태로 확인하세요."
                .to_owned()
        }
        StopResult::Unconfirmed(_) => UNCONFIRMED.to_owned(),
        StopResult::Accepted(_) => {
            "종료를 시작했습니다. 아직 끝나지 않았으며 저장을 기다릴 수 있습니다.".to_owned()
        }
    }
}

/// A read (device list, QR) that brought no answer. Reading again is harmless.
pub fn read_error(what: &str, e: &RequestError) -> String {
    match e {
        RequestError::NotSent(reason) => {
            format!("{what}을(를) 읽지 못했습니다: {}", not_sent_reason(*reason))
        }
        RequestError::Unconfirmed(_) => {
            format!("{what}의 응답을 받지 못했습니다. 다시 읽으세요.")
        }
    }
}

// Status (section 3.2).

pub const EXTERNAL_ACCESS: &str = "차단됨 — 보안 검증(G4)이 끝나지 않아 켤 수 없습니다.";
pub const DEV_BUILD_NOTE: &str =
    "ⓘ 현재 개발 빌드는 이 PC 안에서만 연결됩니다. 일반 휴대폰 페어링은 아직 사용할 수 없습니다.";

pub fn devices_line(devices: Option<(u32, u32)>) -> String {
    match devices {
        Some((registered, connected)) => {
            format!("등록 기기 {registered} · 연결된 기기 {connected}  (마지막 접속 시각 아님)")
        }
        None => UNKNOWN.to_owned(),
    }
}

pub fn read_age(secs: u64) -> String {
    format!("({secs}초 전 기준)")
}

// The unlock dialog (section 3.2).

pub const UNLOCK_BUTTON: &str = "차단 해제…";
pub const UNLOCK_TITLE: &str = "긴급 차단 해제";
pub const UNLOCK_CHECKBOX: &str = "기기 목록을 확인했습니다";
pub const UNLOCK_CONFIRM: &str = "차단 해제";
pub const CANCEL: &str = "취소";
pub const DIALOG_KEYS: &str = "Esc: 취소 · Enter는 아무 일도 하지 않습니다";

pub fn unlock_body(number: Option<u64>) -> String {
    let which = match number {
        Some(n) => format!("화면에 보인 차단 #{n}"),
        None => "화면에 보인 차단(번호 알 수 없음)".to_owned(),
    };
    format!(
        "{which}을 해제합니다. 해제하면 등록된 기기가 다시 접속할 수 있습니다. 먼저 기기 목록에서 모르는 기기를 폐기하세요."
    )
}

// Devices (section 3.3).

pub const DEVICES_NOTE: &str = "이름은 휴대폰이 보낸 것이며 확인되지 않았습니다.";
pub const DEVICES_LOADING: &str = "기기 목록을 읽는 중…";
pub const DEVICES_MORE: &str = "다음 50개";
pub const DEVICES_RELOAD: &str = "처음부터 다시 읽기";
pub const DEVICES_END: &str = "목록의 끝입니다.";
/// The whole list was read and has no device.
pub const DEVICES_EMPTY: &str = "등록된 기기가 없습니다. 휴대폰은 ‘페어링’ 화면에서 추가합니다.";
pub const DEVICES_OUT_OF_ORDER: &str =
    "기기 목록의 순서가 맞지 않아 읽기를 멈췄습니다. 처음부터 다시 읽으세요.";
pub const REVOKE_BUTTON: &str = "폐기…";
pub const REVOKE_TITLE: &str = "기기 폐기";
pub const REVOKE_CONFIRM: &str = "폐기";
pub const REVOKE_BODY: &str = "이 기기의 접속을 지금 끊고 인증서를 폐기합니다. 확인은 아래의 기기 ID에 묶이며, 목록의 행이 바뀌어도 이 ID만 폐기합니다.";
pub const UNNAMED: &str = "표시할 수 없는 이름";

/// Whether `bridge_protocol::text::is_valid_name` rejects this character: controls, invisible
/// and direction-changing format characters, and emoji. A copy of those two lists (this crate
/// can only depend on bridge-admin); names were already checked when they were decoded, so
/// this only matters if that check ever misses one. It also has every other Unicode `Cf`
/// character, the combining grapheme joiner and the line/paragraph separators (the store's
/// `is_invisible_char` in `bridge-storage`), so that profile, key and room texts can't hide one.
fn rejected_name_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{0600}'..='\u{0605}'
                | '\u{06DD}'
                | '\u{070F}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08E2}'
                | '\u{110BD}'
                | '\u{110CD}'
                | '\u{13430}'..='\u{1343F}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{20E3}'
                | '\u{2300}'..='\u{23FF}'
                | '\u{25FD}'..='\u{25FE}'
                | '\u{2600}'..='\u{27BF}'
                | '\u{2B00}'..='\u{2BFF}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{1F000}'..='\u{1FAFF}'
                | '\u{1FC00}'..='\u{1FFFD}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

/// A name from a phone, checked again: every rejected character is shown as `U+XXXX`.
pub fn safe_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if rejected_name_char(c) {
            out.push_str(&format!("U+{:04X}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

/// The phone's name, for its own line, in quotes, checked again. `None`: the stored name
/// breaks the rules.
pub fn device_name(name: Option<&str>) -> String {
    match name {
        Some(n) => quoted_name(&safe_name(n)),
        None => UNNAMED.to_owned(),
    }
}

/// The first eight characters of an ID, for a list. The full one is in the dialogs.
pub fn short_id(full: &str) -> String {
    let short: String = full.chars().take(8).collect();
    format!("{short}…")
}

pub fn platform_label(p: &Label<Platform>) -> &'static str {
    match p.known() {
        Some(p) => platform(p),
        None => "알 수 없는 플랫폼",
    }
}

pub fn permission(p: &Label<Permission>) -> &'static str {
    match p.known() {
        Some(Permission::RoomRead) => "방 읽기",
        Some(Permission::RoomWrite) => "방 쓰기",
        Some(Permission::RoomApprove) => "방 승인",
        Some(Permission::RoomCreate) => "방 만들기",
        None => "알 수 없는 권한",
    }
}

pub fn permissions(d: &Device) -> String {
    let mut names: Vec<&str> = d.permissions.as_slice().iter().map(permission).collect();
    if names.is_empty() {
        names.push("권한 없음");
    }
    let mut text = format!("권한(읽기 전용): {}", names.join(", "));
    if d.permissions_omitted > 0 {
        text.push_str(&format!(" · 알 수 없는 권한 {}개", d.permissions_omitted));
    }
    text
}

/// Days since 1970-01-01 to a date (Howard Hinnant's `civil_from_days`).
fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// For display only, in UTC. `None` is a time that can't be shown, **not** "never".
pub fn unix_time(t: UnixTime) -> String {
    match t.seconds().and_then(|s| i64::try_from(s).ok()) {
        Some(s) => {
            let (y, m, d) = civil(s.div_euclid(86_400));
            let rest = s.rem_euclid(86_400);
            format!(
                "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
                rest / 3_600,
                rest % 3_600 / 60
            )
        }
        None => "표시할 수 없는 시각".to_owned(),
    }
}

/// How far a revocation is saved.
pub fn revocation_save(s: SaveState) -> &'static str {
    match s {
        SaveState::Pending => "저장 중 — 저장이 확인되기 전에 재시작하면 다시 접속할 수 있습니다",
        SaveState::Saved => "저장됨",
        SaveState::NotSaved => "저장 안 됨 — 재시작하면 다시 접속할 수 있습니다",
        SaveState::Unknown => "저장 여부 알 수 없음 — 재시작하면 다시 접속할 수 있습니다",
        SaveState::SavedRollbackProtectionBehind => "저장됨 · 보호 정보는 갱신하지 못함",
    }
}

pub fn revocation(r: &Revocation) -> String {
    match r {
        Revocation::NotRevoked(_) => "폐기하지 않은 기기".to_owned(),
        Revocation::Revoked(v) => {
            format!("■ 폐기됨 {} · {}", unix_time(v.at), revocation_save(v.save))
        }
    }
}

pub fn times(d: &Device) -> String {
    format!(
        "등록 {} · 만료 {}",
        unix_time(d.registered_at),
        unix_time(d.expires_at)
    )
}

pub fn connections(d: &Device) -> String {
    if d.connection_count_is_minimum {
        format!("연결 최소 {}", d.connection_count)
    } else {
        format!("연결 {}", d.connection_count)
    }
}

/// Hidden duplicates of one device: there should be none.
pub fn hidden(h: &HiddenRecords) -> Option<String> {
    let count = h.count.get();
    (count > 0).then(|| {
        let mut text = format!("▲ 같은 ID의 숨겨진 기록 {count}개");
        if h.any_active {
            text.push_str(" · 그중 폐기되지 않은 기록이 있음");
        }
        if h.any_unsaved {
            text.push_str(" · 그중 폐기가 저장되지 않은 기록이 있음");
        }
        text.push_str(" — 폐기가 이 기록들까지 덮는다고 볼 수 없습니다.");
        text
    })
}

pub fn devices_omitted(omitted: u32) -> Option<String> {
    (omitted > 0).then(|| {
        format!("▲ 목록에 표시하지 못한 기록 {omitted}개 (ID를 보낼 수 없거나 중복된 기록)")
    })
}

pub fn fingerprint_line(fingerprint: Option<&str>) -> String {
    match fingerprint {
        Some(f) => format!("기기 키 지문: {f}"),
        None => format!("기기 키 지문: {UNKNOWN} (Bridge가 이 기기의 키 지문을 보내지 않음)"),
    }
}

// Audit (section 3.5).

pub const AUDIT_LOAD: &str = "최근 기록 불러오기";
pub const AUDIT_NOTE: &str = "기록되는 사건은 5종뿐이며 전체 접속 기록이 아닙니다.";
pub const AUDIT_WRITE_NOTE: &str = "불러오기는 저장소를 복구하면서 쓰기를 할 수 있어, 누를 때마다 한 번만 요청합니다. 자동으로 읽지 않습니다.";

pub fn audit_event(e: &Label<AuditEvent>) -> &'static str {
    match e.known() {
        Some(AuditEvent::PairApproved) => "페어링 승인",
        Some(AuditEvent::PairRejected) => "페어링 거절",
        Some(AuditEvent::DeviceRevoked) => "기기 폐기",
        Some(AuditEvent::EmergencyLocked) => "긴급 차단",
        Some(AuditEvent::EmergencyUnlocked) => "긴급 차단 해제",
        None => "알 수 없는 사건",
    }
}

pub fn audit_device(d: &AuditDevice) -> String {
    match d {
        AuditDevice::None(_) => "-".to_owned(),
        AuditDevice::Device(r) => r.device_id.to_string(),
        AuditDevice::Unrecognized(_) => "알 수 없는 기기".to_owned(),
    }
}

pub fn audit_omitted(omitted: u32) -> Option<String> {
    (omitted > 0).then(|| format!("▲ 읽었지만 보낼 수 없는 기록 {omitted}개"))
}

// Warnings (section 3.7).

pub const NO_KNOWN_WARNINGS: &str = "알려진 경고 없음 (‘정상’이라는 뜻이 아닙니다)";
pub const WARNINGS_STAY: &str =
    "경고는 다음 상태에서 사라질 때까지 남습니다. 경고 때문에 자동으로 실행되는 것은 없습니다.";

// Help (section 3.8).

pub const EXIT_CODES_NOTE: &str = "실제 종료 코드는 이 창의 ‘Bridge 시작’으로 시작한 Bridge가 끝났을 때만 알 수 있습니다. 이미 실행 중이던 Bridge에 연결한 경우에는 마지막 상태가 예상한 코드만 보여 줍니다.";
pub const RECOVER_CONSOLE_NOTE: &str = "이 명령은 대화형 콘솔에서만 실행되며, 파이프나 파일로 연결하면 코드 2로 끝납니다. GUI는 이 명령을 직접 실행하지 않습니다.";

/// Every row of the daemon's exit code table.
pub fn daemon_exit_table() -> Vec<String> {
    use crate::exit::daemon_exit as code;
    // How an aborting panic ends the daemon: an NTSTATUS on Windows, `SIGABRT` elsewhere.
    #[cfg(not(windows))]
    use crate::exit::SIGNAL_ABORT as ABORT;
    #[cfg(windows)]
    use crate::exit::STATUS_STACK_BUFFER_OVERRUN as ABORT;
    let mut rows: Vec<String> = [0, 1, 3, 5, 6]
        .into_iter()
        .map(|c| daemon_exit(code(c, None)))
        .collect();
    rows.push(format!(
        "7 (마지막 상태가 RecordsMayBeMissing이거나 알 수 없을 때) — {}",
        daemon_exit(DaemonExit::SavingFailed(None))
    ));
    rows.push(format!(
        "7 (AuditEntriesOnly일 때) — {}",
        daemon_exit(DaemonExit::SavingFailed(Some(
            SavingFailure::AuditEntriesOnly
        )))
    ));
    rows.push(daemon_exit(DaemonExit::Internal(101)));
    rows.push(daemon_exit(DaemonExit::Internal(ABORT)));
    rows.push(format!(
        "4, 그 밖 — {}",
        daemon_exit(DaemonExit::Unknown(4))
    ));
    rows
}

pub fn recover_exit_table() -> Vec<String> {
    use crate::exit::recover_exit as code;
    [0, 1, 2, 8, 9, 10, 11, 101]
        .into_iter()
        .map(|c| recover_exit(code(c)))
        .collect()
}

// Shutdown (section 3.6).

pub const SHUTDOWN_BUTTON: &str = "Bridge 종료(정상)";
pub const SHUTDOWN_NOTE: &str = "Bridge가 네트워크를 먼저 끊고 저장을 기다립니다.";
pub const RETRY_BUTTON: &str = "저장 다시 시도";
pub const FORCE_BUTTON: &str = "강제 종료…";
pub const FORCE_CONFIRM: &str = "강제 종료";
pub const ABANDON_BUTTON: &str = "종료가 끝나지 않음: 확인 후 종료…";
pub const FORCE_TYPE: &str = "확인하려면 입력:";
pub const FORCE_CONFIRMED_PARTS: &str = "확인 대상:";

pub fn force_items_omitted(omitted: u64) -> Option<String> {
    (omitted > 0).then(|| format!("그 밖 {omitted}개"))
}

/// What the forced shutdown dialog shows apart, as "참고", with how old it is.
pub fn force_observed(observed: Option<&UnsavedObserved>, age_secs: u64) -> Vec<String> {
    let mut out = vec![format!("{FORCE_OBSERVED_NOTE} · {age_secs}초 전에 읽음")];
    let Some(o) = observed else {
        out.push(format!("관찰한 값: {UNKNOWN}"));
        return out;
    };
    let secs = |d: Option<Duration>| match d {
        Some(d) => format!("{}초", d.as_secs()),
        None => "없음 또는 알 수 없음".to_owned(),
    };
    out.push(format!("가장 오래된 작업: {}", secs(o.oldest_operation())));
    out.push(format!("가장 오래된 읽기: {}", secs(o.oldest_read())));
    let list: Vec<BlockerLine> = o
        .exit_blockers()
        .map(|b| b.map_or(BlockerLine::Other, BlockerLine::Known))
        .collect();
    out.push(blockers(Some(&list)));
    out
}

// ---------------------------------------------------------------------------------------------
// SSH/DB configuration (`ssh-db-rooms-and-mobile.md` §7). Every value from the daemon or typed
// by the owner goes through `safe_name`. The prompts and notes are the CLI's (`config_run.rs`).
// ---------------------------------------------------------------------------------------------

pub const CONFIG_PC_ONLY: &str = "접속 대상·키·신뢰는 이 PC에서만 등록합니다. 휴대폰은 등록된 프로필을 고르기만 합니다. 비밀번호와 키 암호는 여기서 묻지 않고 저장하지도 않습니다(연결할 때마다 휴대폰에서 입력).";
pub const CONFIG_RELOAD: &str = "다시 읽기";
pub const CONFIG_LOADING: &str = "읽는 중…";
/// A loosening change while the emergency lock is on: the daemon refuses it (`configLocked`).
pub const CONFIG_LOCKED_NOTE: &str = "긴급 차단 중에는 설정을 넓히는 변경(등록·완화하는 수정·신뢰·승인·키 가져오기)을 할 수 없습니다. 비활성화·지우기·잊기·폐기와 좁히기만 하는 수정은 됩니다.";
/// A list read from another daemon run than the one shown: its rows can't be acted on.
pub const CONFIG_OTHER_RUN: &str =
    "이 목록은 다른 Bridge 실행에서 읽은 것입니다. 다시 읽을 때까지 항목을 바꿀 수 없습니다.";
/// The screen's last change has no final result yet.
pub const CONFIG_BUSY: &str = "이 화면의 마지막 변경 결과를 아직 모릅니다(응답 대기 또는 확인되지 않음). 결과가 정해질 때까지 이 화면에서 새 변경을 받지 않습니다.";

pub fn config_list_name(screen: ConfigScreen) -> &'static str {
    match screen {
        ConfigScreen::Profiles => "프로필 목록",
        ConfigScreen::SshKeys => "SSH 키 목록",
        ConfigScreen::HostKeys => "호스트 키 목록",
        ConfigScreen::ApprovalKeys => "승인 키 목록",
        ConfigScreen::Rooms => "방 목록",
        ConfigScreen::Network => "네트워크 설정",
        ConfigScreen::DevicePermissions => "기기 권한",
        ConfigScreen::ExecProfiles => "AI CLI 프로필 목록",
    }
}

pub fn config_list_problem(what: &str, problem: AttemptProblem) -> String {
    match attempt_refusal(problem) {
        Some(r) => format!("{what}을(를) 읽지 못했습니다: {}", refusal(r)),
        None => format!("{what}의 응답을 이해하지 못했습니다. 다시 읽으세요."),
    }
}

pub fn config_list_unexpected(what: &str) -> String {
    format!("{what}의 응답을 이해하지 못했습니다. 다시 읽으세요.")
}

/// The result of a configuration change. `configSaved` is the only "done". After five wrong
/// approval codes the daemon refuses with `tooMany`: said here as what it means for that screen.
pub fn config_outcome(screen: ConfigScreen, o: &ChangeOutcome) -> String {
    match (screen, o) {
        (ConfigScreen::ApprovalKeys, ChangeOutcome::NotRun(Refusal::Error(ErrorCode::TooMany))) => {
            format!("Bridge가 이 작업을 실행하지 않았습니다: {APPROVAL_CODE_BLOCKED}")
        }
        (
            ConfigScreen::ApprovalKeys,
            ChangeOutcome::NotRun(Refusal::Error(ErrorCode::CodeMismatch)),
        ) => {
            format!(
                "Bridge가 이 작업을 실행하지 않았습니다: {} {APPROVAL_CODE_LIMIT}",
                error_code(ErrorCode::CodeMismatch)
            )
        }
        (ConfigScreen::ExecProfiles, ChangeOutcome::NotRun(Refusal::Error(code))) => {
            match exec_error(*code) {
                Some(why) => format!("Bridge가 이 작업을 실행하지 않았습니다: {why}"),
                None => change_outcome(o),
            }
        }
        _ => change_outcome(o),
    }
}

pub const APPROVAL_CODE_BLOCKED: &str = "코드를 5번 틀려 Bridge가 이 승인 키의 승인을 막았습니다. 휴대폰에서 승인 키를 다시 등록하면 새 코드가 나옵니다.";
pub const APPROVAL_CODE_LIMIT: &str =
    "틀린 횟수는 Bridge가 셉니다. 5번 틀리면 휴대폰에서 다시 등록해야 합니다.";

// Form problems, as the CLI words them.

pub fn bad_user(v: &str) -> String {
    format!("계정 형식이 맞지 않습니다: {}", safe_name(v))
}

pub fn bad_host(v: &str) -> String {
    format!("호스트 형식이 맞지 않습니다: {}", safe_name(v))
}

pub fn bad_port(v: &str) -> String {
    format!("포트는 1~65535입니다: {}", safe_name(v))
}

pub fn bad_database(v: &str) -> String {
    format!(
        "DB 이름 형식이 맞지 않습니다: {} (MySQL·MariaDB·PostgreSQL은 영문·숫자·_, Oracle 서비스 이름은 . $ # -도 가능)",
        safe_name(v)
    )
}

pub fn bad_log(v: &str) -> String {
    format!("로그 경로는 /로 시작하는 절대 경로입니다: {}", safe_name(v))
}

pub const TOO_MANY_LOGS: &str = "로그는 64개까지입니다";
pub const KEEP_TLS_UPDATE_ONLY: &str = "등록된 TLS 인증서 유지는 수정할 때만 씁니다";

pub fn path_not_absolute(v: &str) -> String {
    format!("파일은 절대 경로로 지정하세요: {}", safe_name(v))
}

pub fn path_unusable(v: &str) -> String {
    format!("경로를 쓸 수 없습니다: {}", safe_name(v))
}

pub fn key_name_unusable(v: &str) -> String {
    format!("키 이름을 쓸 수 없습니다: {}", safe_name(v))
}

/// The daemon's rules for a key file (and a TLS anchor file) on this PC.
pub const KEY_PATH_RULES: [&str; 5] = [
    "드라이브 문자로 시작하는 절대 경로만 받습니다(예: D:\\keys\\id_ed25519). ..는 쓸 수 없습니다.",
    "네트워크 경로(\\\\서버\\…), \\\\?\\·\\\\.\\ 경로, 네트워크 드라이브·subst 드라이브·8.3 짧은 이름은 거부합니다.",
    "경로 중간의 바로가기·심볼릭 링크·junction은 거부합니다. 파일의 실제 경로가 입력한 경로와 같아야 합니다.",
    "암호화된 OpenSSH 개인키(ed25519·ecdsa, aes256-ctr/gcm, bcrypt rounds 200 이하) 하나만 들어 있어야 합니다. 평문 키와 RSA는 거부합니다.",
    "가져온 뒤에는 Bridge 저장소에 암호화된 그대로 보관하며, 원래 파일은 다시 쓰지 않습니다.",
];

pub const KEY_IMPORT_NOTE: &str = "암호화된 OpenSSH 키만 가져옵니다. 키 암호는 묻지 않고 저장하지도 않습니다(연결할 때마다 휴대폰에서 입력).";
pub const KEY_REMOVE_NOTE: &str =
    "원격 서버의 authorized_keys에 등록된 공개키는 따로 지워야 합니다. 백업에는 남을 수 있습니다.";
pub const KEY_IN_USE: &str = "사용 중인 키입니다. 이 키를 쓰는 프로필을 먼저 비활성화하세요(비활성 프로필이 써도 지울 수 없습니다).";

/// Shown before a profile's PostgreSQL channel binding is relaxed (the CLI's warning).
pub const CHANNEL_BINDING_WARNING: [&str; 4] = [
    "경고: 채널 바인딩을 '제공될 때만'(if-offered)으로 완화합니다.",
    "PgBouncer·RDS Proxy·Cloud SQL Auth Proxy처럼 TLS를 중간에서 끝내는 중계(proxy)는 채널 바인딩을 제공하지 못합니다.",
    "완화하면 TLS를 끝내는 쪽이 DB 인증 사이에 끼어들어도 알아채지 못합니다. 인증서 검사는 그대로입니다.",
    "중계를 쓰지 않는 서버라면 완화하지 마세요(기본값 required).",
];

pub const CHANNEL_BINDING_PROMPT: &str = "채널 바인딩을 완화하려면 if-offered를 입력하세요:";
pub const PROFILE_YES_PROMPT: &str = "이 대상을 등록하려면 yes를 입력하세요:";
pub const PROFILE_ID_PROMPT: &str = "비활성화하려면 프로필 ID 전체를 입력하세요:";
pub const KEY_ID_PROMPT: &str = "지우려면 키 ID 전체를 입력하세요:";
pub const HOST_KEY_TAIL_PROMPT: &str = "같으면 위 지문의 마지막 8자를 입력하세요:";
pub const ENDPOINT_PROMPT: &str = "잊으려면 호스트:포트를 입력하세요:";
pub const APPROVAL_CODE_PROMPT: &str = "휴대폰에 표시된 6자리 코드를 입력하세요:";
pub const APPROVAL_YES_PROMPT: &str = "휴대폰의 코드를 그대로 입력했으면 yes를 입력하세요:";
pub const DEVICE_ID_PROMPT: &str = "폐기하려면 기기 ID 전체를 입력하세요:";
pub const ROOM_ID_PROMPT: &str = "지우려면 방 ID 전체를 입력하세요:";

fn env_label(e: EnvLabel) -> &'static str {
    match e {
        EnvLabel::Prod => "운영",
        EnvLabel::Dev => "개발",
    }
}

fn auth_method(a: AuthMethod) -> &'static str {
    match a {
        AuthMethod::Password => "비밀번호",
        AuthMethod::KeyboardInteractive => "keyboard-interactive",
        AuthMethod::Key => "SSH 키",
    }
}

pub fn dialect(d: DbDialect) -> &'static str {
    match d {
        DbDialect::Mysql => "MySQL",
        DbDialect::Mariadb => "MariaDB",
        DbDialect::Postgres => "PostgreSQL",
        DbDialect::Oracle => "Oracle",
    }
}

pub fn profile_kind(k: ProfileKind) -> &'static str {
    match k {
        ProfileKind::Ssh => "SSH",
        ProfileKind::Db => "DB",
    }
}

/// What the owner registers, in one line: kind, label and target (and the tunnel hop).
pub fn spec_line(spec: &ProfileSpec) -> String {
    let mut line = format!(
        "{} · {} · {}@{}:{}",
        profile_kind(spec.kind),
        env_label(spec.env_label),
        safe_name(spec.user.as_str()),
        safe_name(spec.host.as_str()),
        spec.port
    );
    if let Some(db) = &spec.database {
        line.push_str(&format!("/{}", safe_name(db.as_str())));
    }
    if let Some(t) = &spec.tunnel {
        line.push_str(&format!(
            " (터널 {}@{}:{})",
            safe_name(t.user.as_str()),
            safe_name(t.host.as_str()),
            t.port
        ));
    }
    line
}

/// The profile dialog, as the CLI prints it before it asks (`confirm_profile`).
pub fn profile_confirm_lines(update: Option<&ProfileId>, spec: &ProfileSpec) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(id) = update {
        out.push(format!("수정할 프로필: {}", safe_name(id.as_str())));
    }
    out.push(format!("등록할 대상: {}", spec_line(spec)));
    if let Some(d) = spec.dialect {
        out.push(format!("DB 종류: {}", dialect(d)));
    }
    out.push(format!(
        "인증: {}{}",
        auth_method(spec.auth_method),
        spec.key_id
            .as_ref()
            .map_or(String::new(), |k| format!(" ({})", safe_name(k.as_str())))
    ));
    if let Some(t) = &spec.tunnel {
        out.push(format!(
            "터널 인증: {}{}",
            auth_method(t.auth_method),
            t.key_id
                .as_ref()
                .map_or(String::new(), |k| format!(" ({})", safe_name(k.as_str())))
        ));
    }
    for log in spec.logs.as_slice() {
        out.push(format!("로그: {}", safe_name(log.as_str())));
    }
    if is_db(spec.kind) && spec.read_only {
        out.push("읽기 전용으로 표시합니다. DB 계정 자체도 읽기 전용이어야 안전합니다(Bridge는 계정 권한을 확인하지 못함).".to_owned());
    }
    if let Some(path) = anchor_path(spec) {
        out.push(format!("TLS 인증서 파일: {}", safe_name(path)));
    }
    if matches!(spec.tls_anchor, bridge_admin::proto::TlsAnchor::Keep(_)) {
        out.push("TLS 인증서: 지금 등록된 것을 유지".to_owned());
    }
    if let Some(name) = &spec.tls_server_name {
        out.push(format!("TLS 서버 이름: {}", safe_name(name.as_str())));
    }
    out.push("링크 로컬·클라우드 메타데이터 주소는 Bridge가 거부합니다.".to_owned());
    out
}

pub const LOOSENING_PROMPT: &str = "위의 완화 항목을 모두 확인했으면 완화를 입력하세요:";
pub const LOOSENING_WORD: &str = "완화";

/// One loosening of a profile update, by the daemon's rule (`bridge_rooms::profile::loosenings`).
pub fn loosening(l: Loosening) -> &'static str {
    match l {
        Loosening::ReadOnlyOff => "읽기 전용 해제",
        Loosening::LogAdded => "로그 추가",
        Loosening::ChannelBindingRelaxed => "채널 바인딩 완화(if-offered)",
        Loosening::TlsAnchorRemoved => "TLS 인증서 제거",
        Loosening::TlsAnchorAdded => "TLS 인증서 새로 등록(좁히는 변경으로 치지 않음)",
        Loosening::TlsAnchorChanged => "TLS 인증서 변경",
        Loosening::TlsServerNameChanged => "TLS 서버 이름 변경",
        Loosening::TunnelAdded => "터널 추가",
        Loosening::TunnelChanged => "터널 변경",
        Loosening::TunnelRemoved => "터널 제거",
        Loosening::KindChanged => "종류(SSH·DB) 변경",
        Loosening::EndpointChanged => "접속 대상(계정·호스트·포트) 변경",
        Loosening::DatabaseChanged => "DB 이름 변경",
        Loosening::DialectChanged => "DB 종류 변경",
        Loosening::AuthChanged => "인증 방식·키 변경",
        Loosening::EnvLabelChanged => "운영·개발 구분 변경",
    }
}

/// What an update loosens, each on its own line. `None`: the registered values aren't known,
/// which counts as loosening.
pub fn loosening_lines(found: Option<&[Loosening]>) -> Vec<String> {
    match found {
        None => vec!["▲ 완화로 봄: 지금 등록된 값을 알 수 없어 무엇이 넓어지는지 보일 수 없습니다. 목록을 다시 읽은 뒤 수정하면 바뀌는 항목이 보입니다.".to_owned()],
        Some([]) => vec!["좁히기만 하는 수정입니다(읽기 전용으로 바꾸기, 로그 빼기, 채널 바인딩을 required로).".to_owned()],
        Some(list) => {
            let mut out =
                vec!["▲ 이 수정은 프로필을 넓힙니다(Bridge가 쓰는 규칙 그대로). 긴급 차단 중에는 Bridge가 거부합니다:".to_owned()];
            out.extend(list.iter().map(|l| format!("▲ 완화: {}", loosening(*l))));
            out
        }
    }
}

fn or_none(v: Option<String>) -> String {
    v.unwrap_or_else(|| "없음".to_owned())
}

fn binding_text(b: Option<DbChannelBinding>, dialect: Option<DbDialect>) -> String {
    match (dialect, b) {
        (Some(DbDialect::Postgres), Some(DbChannelBinding::IfOffered)) => "if-offered".to_owned(),
        (Some(DbDialect::Postgres), _) => "required".to_owned(),
        (_, Some(DbChannelBinding::IfOffered)) => "if-offered".to_owned(),
        (_, _) => "해당 없음".to_owned(),
    }
}

fn key_text(auth: AuthMethod, key: Option<&SshKeyId>) -> String {
    format!(
        "{}{}",
        auth_method(auth),
        key.map_or(String::new(), |k| format!(" ({})", safe_name(k.as_str())))
    )
}

fn tunnel_text(t: Option<&TunnelSpec>) -> String {
    or_none(t.map(|t| {
        format!(
            "{}@{}:{} · {}",
            safe_name(t.user.as_str()),
            safe_name(t.host.as_str()),
            t.port,
            key_text(t.auth_method, t.key_id.as_ref())
        )
    }))
}

fn logs_text(logs: &[LogPath]) -> String {
    if logs.is_empty() {
        return "없음".to_owned();
    }
    logs.iter()
        .map(|l| safe_name(l.as_str()))
        .collect::<Vec<_>>()
        .join(", ")
}

/// A profile update: each field that changes, as now and after, then the notes. Without the
/// registered values only the new ones can be shown.
pub fn profile_update_lines(
    id: &ProfileId,
    old: Option<&ProfileView>,
    new: &ProfileSpec,
) -> Vec<String> {
    let Some(old) = old else {
        let mut out = vec![
            format!("수정할 프로필: {}", safe_name(id.as_str())),
            "지금 등록된 값을 읽지 못해 새 값만 보입니다.".to_owned(),
        ];
        out.extend(profile_confirm_lines(None, new));
        return out;
    };
    let target = |user: &RemoteUser, host: &RemoteHost, port: u16| {
        format!(
            "{}@{}:{}",
            safe_name(user.as_str()),
            safe_name(host.as_str()),
            port
        )
    };
    let old_anchor = or_none(
        old.tls_anchor_sha256
            .as_ref()
            .map(|a| safe_name(a.as_str())),
    );
    let new_anchor = match &new.tls_anchor {
        TlsAnchor::None(_) => "없음".to_owned(),
        TlsAnchor::Keep(_) => old_anchor.clone(),
        TlsAnchor::Path(p) => format!("새 파일 {}", safe_name(p.path.as_str())),
    };
    let yes_no = |b: bool| if b { "예" } else { "아니오" }.to_owned();
    let rows: [(&str, String, String); 12] = [
        (
            "종류",
            profile_kind(old.kind).to_owned(),
            profile_kind(new.kind).to_owned(),
        ),
        (
            "구분",
            env_label(old.env_label).to_owned(),
            env_label(new.env_label).to_owned(),
        ),
        (
            "대상",
            target(&old.user, &old.host, old.port),
            target(&new.user, &new.host, new.port),
        ),
        (
            "DB 이름",
            or_none(old.database.as_ref().map(|d| safe_name(d.as_str()))),
            or_none(new.database.as_ref().map(|d| safe_name(d.as_str()))),
        ),
        (
            "DB 종류",
            or_none(old.dialect.map(|d| dialect(d).to_owned())),
            or_none(new.dialect.map(|d| dialect(d).to_owned())),
        ),
        (
            "인증",
            key_text(old.auth_method, old.key_id.as_ref()),
            key_text(new.auth_method, new.key_id.as_ref()),
        ),
        ("읽기 전용", yes_no(old.read_only), yes_no(new.read_only)),
        (
            "터널",
            tunnel_text(old.tunnel.as_ref()),
            tunnel_text(new.tunnel.as_ref()),
        ),
        (
            "로그",
            logs_text(old.logs.as_slice()),
            logs_text(new.logs.as_slice()),
        ),
        ("TLS 인증서", old_anchor, new_anchor),
        (
            "TLS 서버 이름",
            or_none(old.tls_server_name.as_ref().map(|h| safe_name(h.as_str()))),
            or_none(new.tls_server_name.as_ref().map(|h| safe_name(h.as_str()))),
        ),
        (
            "채널 바인딩",
            binding_text(old.channel_binding, old.dialect),
            binding_text(new.channel_binding, new.dialect),
        ),
    ];
    let mut out = vec![format!("수정할 프로필: {}", safe_name(id.as_str()))];
    let changed: Vec<_> = rows.iter().filter(|(_, a, b)| a != b).collect();
    if changed.is_empty() {
        out.push("바뀌는 항목이 없습니다.".to_owned());
    } else {
        out.push("바뀌는 항목 (지금 → 수정 후):".to_owned());
        for (label, a, b) in changed {
            out.push(format!("· {label}: {a} → {b}"));
        }
    }
    if is_db(new.kind) && new.read_only {
        out.push("읽기 전용으로 표시합니다. DB 계정 자체도 읽기 전용이어야 안전합니다(Bridge는 계정 권한을 확인하지 못함).".to_owned());
    }
    out.push("링크 로컬·클라우드 메타데이터 주소는 Bridge가 거부합니다.".to_owned());
    out
}

/// Shown when a pending host key is rejected while its `host:port` also has a trusted key: the
/// daemon forgets every key of the endpoint.
pub const HOST_KEY_TRUSTED_TOO: &str = "▲ 신뢰된 기존 키도 함께 지워집니다. Bridge는 이 주소의 키를 모두 잊으므로, 다음 연결 때 지문을 다시 대조해 신뢰해야 합니다.";

/// Forgetting `host:port`: how many keys go, by the list the row was in.
pub fn host_key_forget_lines(e: &EndpointRef, trusted: usize, pending: usize) -> Vec<String> {
    let mut out = vec![host_key_forget_line(e)];
    out.push(format!(
        "Bridge는 이 주소의 키를 모두 잊습니다(목록 기준: 신뢰 {trusted}개, 승인 대기 {pending}개)."
    ));
    out
}

pub fn profile_disable_line(id: &ProfileId) -> String {
    format!(
        "비활성화: {} (되돌릴 수 없음. 이 프로필의 방은 연결·승인이 막힙니다)",
        safe_name(id.as_str())
    )
}

/// One row of the profile list: kind, dialect, host, user, read-only, enabled, env label.
pub fn profile_lines(p: &ProfileView) -> Vec<String> {
    let mut lines = vec![format!(
        "{} · {} · {} · {}@{}:{}{}",
        if p.enabled { "사용" } else { "비활성" },
        profile_kind(p.kind),
        env_label(p.env_label),
        safe_name(p.user.as_str()),
        safe_name(p.host.as_str()),
        p.port,
        p.database
            .as_ref()
            .map_or(String::new(), |d| format!("/{}", safe_name(d.as_str())))
    )];
    lines.push(format!("ID {}", safe_name(p.profile_id.as_str())));
    if let Some(d) = p.dialect {
        lines.push(format!(
            "DB 종류: {}{}",
            dialect(d),
            if p.read_only {
                " · 읽기 전용 계정"
            } else {
                " · 읽기 전용 아님"
            }
        ));
    }
    lines.push(format!(
        "인증: {}{}",
        auth_method(p.auth_method),
        p.key_id
            .as_ref()
            .map_or(String::new(), |k| format!(" ({})", safe_name(k.as_str())))
    ));
    if let Some(t) = &p.tunnel {
        lines.push(format!(
            "터널: {}@{}:{} ({})",
            safe_name(t.user.as_str()),
            safe_name(t.host.as_str()),
            t.port,
            auth_method(t.auth_method)
        ));
    }
    for log in p.logs.as_slice() {
        lines.push(format!("로그: {}", safe_name(log.as_str())));
    }
    if p.channel_binding == Some(DbChannelBinding::IfOffered) {
        lines.push("채널 바인딩: if-offered (완화됨, TLS를 끝내는 중계용)".to_owned());
    }
    if let Some(a) = &p.tls_anchor_sha256 {
        lines.push(format!("TLS 인증서: {}", safe_name(a.as_str())));
    }
    lines
}

pub fn ssh_key_line(k: &SshKeyView) -> String {
    format!(
        "{} · {} · {} · {} · {}{}",
        quoted_name(&safe_name(k.name.as_str())),
        safe_name(k.algorithm.as_str()),
        safe_name(k.cipher.as_str()),
        safe_name(k.fingerprint.as_str()),
        unix_time(k.imported_at),
        if k.in_use { " · 사용 중" } else { "" }
    )
}

pub fn key_import_lines(k: &SshKeyImport) -> Vec<String> {
    vec![
        format!("이름: {}", quoted_name(&safe_name(k.name.as_str()))),
        format!("PC의 키 파일: {}", safe_name(k.path.as_str())),
        KEY_IMPORT_NOTE.to_owned(),
    ]
}

pub fn key_remove_lines(id: &SshKeyId) -> Vec<String> {
    vec![
        format!("지울 키: {}", safe_name(id.as_str())),
        KEY_REMOVE_NOTE.to_owned(),
    ]
}

pub fn host_key_line(k: &HostKeyView) -> String {
    format!(
        "{}:{} · {} · {}",
        safe_name(k.host.as_str()),
        k.port,
        safe_name(k.algorithm.as_str()),
        safe_name(k.fingerprint.as_str())
    )
}

/// The fingerprint in full, never shortened.
pub fn host_key_approve_lines(h: &HostKeyApprove) -> Vec<String> {
    vec![
        format!(
            "신뢰할 키: {}:{}",
            safe_name(h.host.as_str()),
            h.port
        ),
        format!("지문(전체): {}", safe_name(h.fingerprint.as_str())),
        "이 지문을 서버 관리자에게 받은 지문(또는 서버에서 직접 확인한 지문)과 글자 하나까지 대조하세요.".to_owned(),
    ]
}

pub fn host_key_forget_line(e: &EndpointRef) -> String {
    format!(
        "잊을 주소: {}:{} (다음 연결 때 새로 승인해야 합니다)",
        safe_name(e.host.as_str()),
        e.port
    )
}

/// How long a pending approval key waits for the owner (the daemon's `PENDING_APPROVAL_TTL`).
pub const PENDING_APPROVAL_TTL_SECS: i64 = 24 * 60 * 60;

/// When a pending approval key expires, and how long is left at `now` (UNIX seconds, the PC's
/// clock). The daemon decides; this only tells the owner.
pub fn approval_expiry(enrolled_at: UnixTime, now: Option<i64>) -> String {
    let Some(at) = enrolled_at.seconds().and_then(|s| i64::try_from(s).ok()) else {
        return format!("만료 시각: {UNKNOWN} (대기 키는 등록 24시간 뒤 만료)");
    };
    let end = at.saturating_add(PENDING_APPROVAL_TTL_SECS);
    let mut line = format!(
        "등록 24시간 뒤 만료: {}",
        unix_time(UnixTime::from_seconds(end))
    );
    match now {
        Some(now) if now >= end => {
            line.push_str(" · 만료됨 — 휴대폰에서 다시 등록하세요");
        }
        Some(now) => {
            let left = end - now;
            line.push_str(&format!(
                " · 약 {}시간 {}분 남음",
                left / 3_600,
                left % 3_600 / 60
            ));
        }
        None => {}
    }
    line
}

pub fn approval_key_lines(k: &ApprovalKeyView, now: Option<i64>) -> Vec<String> {
    let status = match k.status {
        ApprovalKeyStatus::Pending => "승인 대기",
        ApprovalKeyStatus::Approved => "승인됨",
    };
    let mut lines = vec![
        format!("{status} · 기기 {}", k.device_id),
        format!("키 지문: {}", safe_name(k.key_fingerprint.as_str())),
        format!("등록: {}", unix_time(k.enrolled_at)),
    ];
    if k.status == ApprovalKeyStatus::Pending {
        lines.push(approval_expiry(k.enrolled_at, now));
    }
    lines
}

pub fn approval_approve_lines(r: &ApprovalKeyRef) -> Vec<String> {
    vec![
        format!(
            "기기 {} 의 승인 키 {}",
            r.device_id,
            safe_name(r.key_fingerprint.as_str())
        ),
        "휴대폰에 표시된 6자리 코드를 확인하세요. 입력한 코드는 가려서 보이고, 대화상자가 닫히면 GUI의 기억에서 지웁니다.".to_owned(),
        APPROVAL_CODE_LIMIT.to_owned(),
    ]
}

pub fn approval_revoke_line(r: &ApprovalKeyRef) -> String {
    format!(
        "폐기할 승인 키: 기기 {} {}",
        r.device_id,
        safe_name(r.key_fingerprint.as_str())
    )
}

pub fn room_line(v: &RoomView) -> String {
    format!(
        "{} · {} · 프로필 {} · 만든 기기 {}{}",
        quoted_name(&safe_name(v.name.as_str())),
        profile_kind(v.kind),
        safe_name(v.profile_id.as_str()),
        v.creator_device_id,
        if v.session { " · 세션 열림" } else { "" }
    )
}

pub fn room_remove_line(id: &RoomId) -> String {
    format!(
        "지울 방: {} (열린 원격 세션은 바로 끝납니다. 휴대폰은 같은 방을 다시 쓸 수 없습니다)",
        safe_name(id.as_str())
    )
}

pub fn config_omitted(omitted: u32) -> Option<String> {
    (omitted > 0).then(|| format!("표시할 수 없는 항목 {omitted}개는 빼고 보여 줍니다."))
}

// ---------------------------------------------------------------------------------------------
// Starting the Bridge from the GUI (section 5, option B)
// ---------------------------------------------------------------------------------------------

pub const START_BUTTON: &str = "Bridge 시작";
pub const START_NOTE: &str = "이 PC에서 Bridge를 시작합니다. 이 창을 닫아도 Bridge는 계속 실행됩니다. 끝내려면 ‘종료’ 화면의 ‘Bridge 종료’를 쓰세요.";
pub const START_REQUESTED: &str = "Bridge 시작을 요청했습니다…";
pub const STARTING: &str = "Bridge 시작 중… 연결을 기다립니다(최대 15초).";
pub const STILL_STARTING: &str = "Bridge가 15초 안에 연결되지 않았지만 아직 실행 중입니다. 시작이 끝나기를 기다리는 중이며, 두 번째 Bridge는 실행하지 않습니다.";
pub const START_CHILD_ALIVE: &str =
    "이 창이 시작한 Bridge가 아직 실행 중이라 다시 시작하지 않습니다.";
pub const START_NO_BREAKAWAY: &str = "Bridge를 시작했지만 이 창을 실행한 프로그램의 작업 그룹을 벗어나지 못했습니다. 그 프로그램이 끝나면 Bridge도 함께 끝날 수 있습니다.";
#[cfg(windows)]
pub const START_ELEVATION: &str = "Bridge를 시작하지 못했습니다: 관리자 권한을 요구합니다(Windows 오류 740). 관리자 권한으로는 실행하지 않습니다. 설치를 확인하세요. Bridge는 실행되지 않았습니다.";
#[cfg(not(windows))]
pub const START_ELEVATION: &str = "Bridge를 시작하지 못했습니다: 관리자 권한을 요구합니다. 관리자 권한으로는 실행하지 않습니다. 설치를 확인하세요. Bridge는 실행되지 않았습니다.";
pub const START_NO_DATA_DIR: &str = "데이터 폴더를 알 수 없어 Bridge를 시작할 수 없습니다.";
/// The GUI runs in a way that the admin channel refuses (for example, elevated): a Bridge
/// started from it would run the same way.
/// Closes the result of the last start in the banner.
pub const START_DISMISS: &str = "시작 결과 닫기";
pub const START_PROCESS_REFUSED: &str = "이 창은 관리 채널이 받지 않는 방식(예: 관리자 권한)으로 실행되어 Bridge를 시작하지 않습니다. 관리자 권한 없이 다시 여세요.";
/// A start that ended with code 1 is often refused because another Bridge already has the
/// folder; the GUI then connects to that one.
#[cfg(windows)]
pub const START_HOW_TO_SEE_WHY: &str = "원인을 보려면 시작 메뉴의 ‘agettalk Bridge’(콘솔 창)로 시작하세요. 이미 다른 Bridge가 이 폴더를 쓰고 있으면 이 창은 그 Bridge에 연결합니다.";
#[cfg(target_os = "macos")]
pub const START_HOW_TO_SEE_WHY: &str = "원인을 보려면 터미널에서 /Applications/AGETTALK.app/Contents/MacOS/agettalk-bridge 를 실행하세요. 이미 다른 Bridge가 이 폴더를 쓰고 있으면 이 창은 그 Bridge에 연결합니다.";
#[cfg(not(any(windows, target_os = "macos")))]
pub const START_HOW_TO_SEE_WHY: &str = "원인을 보려면 터미널에서 agettalk-bridge를 실행하세요. 이미 다른 Bridge가 이 폴더를 쓰고 있으면 이 창은 그 Bridge에 연결합니다.";

/// Where the daemon must be, in [`start_not_found`].
#[cfg(windows)]
const BRIDGE_BESIDE: &str = "이 관리 프로그램과 같은 폴더에 agettalk-bridge.exe가 있어야 합니다";
#[cfg(target_os = "macos")]
const BRIDGE_BESIDE: &str =
    "AGETTALK.app 안의 Contents/MacOS 폴더에 agettalk-bridge가 함께 있어야 합니다";
#[cfg(not(any(windows, target_os = "macos")))]
const BRIDGE_BESIDE: &str = "이 관리 프로그램과 같은 폴더에 agettalk-bridge가 있어야 합니다";

pub fn start_not_found(path: &str) -> String {
    format!(
        "Bridge 실행 파일을 찾지 못했습니다: {}. {BRIDGE_BESIDE}. 다시 설치하세요. Bridge는 실행되지 않았습니다.",
        safe_name(path)
    )
}

/// How an operating system error number is named.
#[cfg(windows)]
const OS_ERROR: &str = "Windows 오류";
#[cfg(not(windows))]
const OS_ERROR: &str = "시스템 오류";

pub fn start_failed(os_error: Option<i32>) -> String {
    match os_error {
        Some(code) => format!(
            "Bridge를 시작하지 못했습니다({OS_ERROR} {code}). Bridge는 실행되지 않았습니다."
        ),
        None => "Bridge를 시작하지 못했습니다. Bridge는 실행되지 않았습니다.".to_owned(),
    }
}

/// The Bridge that this window started has ended: its code and what that code means.
pub fn start_exited(code: Option<u32>, last: Option<ShutdownMeaning>) -> String {
    match code {
        Some(code) => format!(
            "이 창이 시작한 Bridge가 끝났습니다. 종료 코드 {}",
            daemon_exit(crate::exit::daemon_exit(code, last))
        ),
        None => "이 창이 시작한 Bridge가 끝났습니다. 종료 코드를 알 수 없습니다. 저장이 보장되지 않습니다. 먼저 네트워크를 끊고, 다시 시작한 뒤 기기 목록과 차단 상태를 확인하세요.".to_owned(),
    }
}

// ---------------------------------------------------------------------------------------------
// Network settings and device permissions
// ---------------------------------------------------------------------------------------------

/// Shown in the dialog that turns same-network access on, and on the network screen.
pub const LAN_WARNING: [&str; 4] = [
    "같은 네트워크 접속을 켜면 Bridge가 이 PC의 사설 주소에서 기다립니다. 같은 공유기에 연결된 다른 기기도 이 포트에 연결을 시도할 수 있습니다.",
    "사설·링크 로컬·루프백 주소에서 온 연결만 받고, 그 밖의 연결은 TLS 전에 끊습니다. 주소마다 연결 수와 빈도를 제한합니다.",
    "외부(인터넷) 접속은 여전히 막혀 있습니다. 공유기에서 포트 포워딩을 열지 마세요.",
    LAN_FIREWALL,
];
#[cfg(windows)]
const LAN_FIREWALL: &str = "다음 시작 때 Windows 방화벽이 agettalk-bridge의 '개인 네트워크' 허용을 물을 수 있습니다. 개인 네트워크만 허용하고 공용 네트워크는 허용하지 마세요.";
#[cfg(target_os = "macos")]
const LAN_FIREWALL: &str = "macOS 방화벽이 켜져 있으면 다음 시작 때 agettalk-bridge가 들어오는 연결을 받을지 물을 수 있습니다(서명 없는 개발 빌드는 다시 빌드할 때마다). 허용해도 Bridge는 사설 주소에서 온 연결만 받습니다. 공유기의 포트 포워딩은 열지 마세요.";
#[cfg(not(any(windows, target_os = "macos")))]
const LAN_FIREWALL: &str = "이 PC의 방화벽이 켜져 있으면 다음 시작부터 들어오는 연결을 허용해야 할 수 있습니다. 같은 네트워크(사설 주소)에서 오는 연결만 허용하고, 인터넷 쪽에는 열지 마세요.";
/// The same, short, for the dialog: it must fit the smallest window with its buttons.
pub const LAN_DIALOG_WARNING: [&str; 2] = [
    "같은 공유기에 연결된 다른 기기도 이 PC의 포트에 연결을 시도할 수 있습니다(사설 주소에서 온 연결만, 주소마다 한도).",
    LAN_DIALOG_FIREWALL,
];
#[cfg(windows)]
const LAN_DIALOG_FIREWALL: &str = "외부 접속은 여전히 막혀 있습니다. 포트 포워딩을 열지 말고, 방화벽은 개인 네트워크만 허용하세요.";
#[cfg(not(windows))]
const LAN_DIALOG_FIREWALL: &str = "외부 접속은 여전히 막혀 있습니다. 포트 포워딩을 열지 말고, 방화벽은 같은 네트워크만 허용하세요.";
/// Typed to open the PC to the home network.
pub const LAN_PROMPT: &str = "같은 네트워크에서 접속을 받으려면 다음 낱말을 그대로 입력하세요";
pub const LAN_WORD: &str = "같은 네트워크";

pub const NETWORK_NAME_BAD: &str =
    "서버 이름은 256바이트 이하로, 제어 문자나 줄바꿈 없이 쓰세요(비우면 기본 이름)";
pub const NETWORK_PORTS_SAME: &str = "서비스 포트와 페어링 포트는 달라야 합니다";
pub const NETWORK_ADDRESS_PICK: &str =
    "같은 네트워크 접속을 켜려면 아래 목록에서 이 PC의 사설 주소를 하나 고르세요";

pub fn network_port_bad(typed: &str) -> String {
    format!("포트는 1024~65535의 숫자여야 합니다: {}", safe_name(typed))
}

fn onoff(on: bool) -> &'static str {
    if on { "켬" } else { "끔" }
}

fn spec_name(s: &NetworkSpec) -> String {
    s.server_name
        .as_ref()
        .map_or_else(|| "(기본 이름)".to_owned(), |n| safe_name(n.as_str()))
}

fn spec_address(s: &NetworkSpec) -> String {
    s.lan_address
        .as_ref()
        .map_or_else(|| "(없음)".to_owned(), |a| safe_name(a.as_str()))
}

/// The network dialog: each value as saved and as it will be. Applied at the next start.
pub fn network_set_lines(old: &NetworkSpec, new: &NetworkSpec) -> Vec<String> {
    let mut out = Vec::new();
    let mut row = |what: &str, a: String, b: String| {
        if a == b {
            out.push(format!("{what}: {a} (그대로)"));
        } else {
            out.push(format!("{what}: {a} → {b}"));
        }
    };
    row("서버 이름", spec_name(old), spec_name(new));
    row(
        "같은 네트워크 접속",
        onoff(old.lan_access).to_owned(),
        onoff(new.lan_access).to_owned(),
    );
    row("사설 주소", spec_address(old), spec_address(new));
    row(
        "서비스 포트",
        old.service_port.to_string(),
        new.service_port.to_string(),
    );
    row(
        "페어링 포트",
        old.pairing_port.to_string(),
        new.pairing_port.to_string(),
    );
    out.push(NETWORK_RESTART_NOTE.to_owned());
    out
}

/// Saved settings apply only when Bridge starts.
pub const NETWORK_RESTART_NOTE: &str = "저장한 설정은 Bridge를 다시 시작해야 적용됩니다. 이미 페어링한 휴대폰은 주소가 바뀌면 다시 페어링해야 할 수 있습니다.";

/// Shown when giving a device `room.create`.
pub const ROOM_CREATE_WARNING: [&str; 2] = [
    "이 기기는 등록된 접속 프로필로 SSH·DB 방을 만들 수 있게 됩니다. 연결 중이면 다음 요청부터 바로 적용됩니다.",
    "휴대폰을 잃어버렸거나 믿을 수 없으면 주지 마세요. 언제든 이 화면에서 뺄 수 있습니다.",
];
pub const PERMISSION_PROMPT: &str = "방 만들기 권한을 주려면 yes를 입력하세요";

pub fn permission_lines(id: &DeviceId, name: &str, granted: bool) -> Vec<String> {
    vec![
        format!("기기: {name} ({id})"),
        if granted {
            "방 만들기(room.create) 권한을 줍니다.".to_owned()
        } else {
            "방 만들기(room.create) 권한을 뺍니다. 이미 만든 방은 그대로 있고, 새 방은 만들 수 없습니다."
                .to_owned()
        },
    ]
}

pub const NETWORK_INTRO: &str = "Bridge가 어디에서 휴대폰의 연결을 기다릴지 정합니다. 이 PC에서만 바꿀 수 있고, 바꿀 때마다 감사 기록에 남습니다. 기본은 이 PC 안(127.0.0.1)에서만 받는 것입니다.";
#[cfg(windows)]
pub const NETWORK_FIREWALL_NOTE: &str = "같은 네트워크 접속을 켠 뒤 처음 시작하면 Windows 방화벽이 agettalk-bridge를 허용할지 물을 수 있습니다. '개인 네트워크'만 허용하세요. 방화벽이나 공유기 설정은 이 프로그램이 바꾸지 않습니다.";
#[cfg(target_os = "macos")]
pub const NETWORK_FIREWALL_NOTE: &str = "같은 네트워크 접속을 켠 뒤 처음 시작하면 macOS 방화벽(시스템 설정 → 네트워크 → 방화벽, 켜져 있을 때)이 agettalk-bridge의 들어오는 연결을 허용할지 물을 수 있습니다. 서명 없는 개발 빌드는 다시 빌드할 때마다 다시 물을 수 있습니다. 방화벽이나 공유기 설정은 이 프로그램이 바꾸지 않습니다.";
#[cfg(not(any(windows, target_os = "macos")))]
pub const NETWORK_FIREWALL_NOTE: &str = "같은 네트워크 접속을 켠 뒤에는 이 PC의 방화벽(ufw, firewalld, macOS 방화벽 등)이 서비스·페어링 포트로 들어오는 연결을 막을 수 있습니다. 허용하려면 같은 네트워크(사설 주소)에서 오는 연결만 허용하세요. 방화벽이나 공유기 설정은 이 프로그램이 바꾸지 않습니다.";
pub const NETWORK_NAT_NOTE: &str = "공유기가 들어오는 연결의 출발 주소를 공유기 자신의 주소로 바꾸면(source NAT), 서로 다른 휴대폰이 한 출발지로 보여 연결 한도를 함께 씁니다.";
pub const NETWORK_RESTART_NEEDED: &str =
    "저장한 설정이 지금 실행 중인 Bridge와 다릅니다. Bridge를 다시 시작해야 적용됩니다.";
pub const NETWORK_NO_CANDIDATES: &str = "이 PC에서 쓸 수 있는 사설 주소를 찾지 못했습니다(유선·무선 연결 확인). 같은 네트워크 접속을 켤 수 없습니다.";
pub const NETWORK_FORM_UNCHANGED: &str = "저장된 설정과 같습니다.";

/// What the running Bridge does with the network now.
pub fn network_running_line(running: &NetworkRunning, service: u16, pairing: u16) -> String {
    let pairing = if pairing == 0 {
        "페어링 포트 닫힘".to_owned()
    } else {
        format!("페어링 포트 {pairing}")
    };
    match running {
        NetworkRunning::NotUsed(_) => format!(
            "지금: 실행 옵션의 주소를 씁니다(저장된 설정은 쓰지 않음). 서비스 포트 {service}, {pairing}"
        ),
        NetworkRunning::LoopbackOnly(_) => format!(
            "지금: 이 PC 안(127.0.0.1)에서만 받습니다. 서비스 포트 {service}, {pairing}"
        ),
        NetworkRunning::Lan(a) => format!(
            "지금: 같은 네트워크 접속 켬, {} 에서 받습니다. 서비스 포트 {service}, {pairing}",
            safe_name(a.as_str())
        ),
        NetworkRunning::AddressMissing(a) => format!(
            "지금: 저장된 주소 {}가 이 PC에 없어(공유기가 주소를 바꿨을 수 있음) 이 PC 안(127.0.0.1)에서만 받습니다. 아래에서 지금 주소를 골라 저장하고 다시 시작하세요",
            safe_name(a.as_str())
        ),
        NetworkRunning::Refused(_) => {
            "지금: 저장된 네트워크 설정이 규칙에 맞지 않아 쓰지 않고, 기본값(127.0.0.1, 기본 포트)으로 받습니다. 설정을 다시 저장하세요"
                .to_owned()
        }
        NetworkRunning::BindFailed(_) => format!(
            "지금: 저장된 주소·포트를 열지 못해(다른 프로그램이 쓰는 포트, {BLOCKED_PORTS}, 아직 준비되지 않은 주소) 이 PC 안(127.0.0.1)에서만 기본 포트로 받습니다. 서비스 포트 {service}, {pairing}. 다른 포트나 주소를 골라 저장하고 다시 시작하세요"
        ),
    }
}

/// Ports that the system keeps from programs, in [`network_running_line`].
#[cfg(windows)]
const BLOCKED_PORTS: &str = "Windows가 막아 둔 포트";
#[cfg(not(windows))]
const BLOCKED_PORTS: &str = "시스템이 막아 둔 포트";

/// Shown when the change turns same-network access off, and on the network screen while the
/// running Bridge still listens on the network.
pub const LAN_OFF_WARNING: [&str; 2] = [
    "같은 네트워크 접속을 끄는 설정은 Bridge를 다시 시작해야 적용됩니다. 그때까지 같은 공유기의 기기가 지금처럼 이 PC에 연결할 수 있습니다.",
    "지금 바로 막으려면 긴급 차단을 누르세요. 모든 연결을 즉시 끊고, 해제할 때까지 새 연결을 받지 않습니다.",
];

/// The newest network save's result is not known: the disk may hold either settings.
pub const NETWORK_SAVE_UNCLEAR: &str = "마지막 네트워크 설정 저장이 디스크에 기록됐는지 알 수 없습니다. 위의 '저장된 설정'은 그 전 값일 수 있고, 다음 시작 때 같은 네트워크 접속이 켜질 수도 있습니다. 끄려면 접속을 끈 채로 다시 저장하세요(끄기는 다시 보낼 수 있습니다).";

/// The newest room.create change of a device isn't known to be on disk.
pub const PERMISSION_UNCLEAR: &str = "마지막 방 만들기 권한 변경이 저장됐는지 알 수 없습니다. 지금은 꺼져 있어도 다시 시작하면 권한이 돌아올 수 있습니다. '권한 빼기'를 다시 보내세요.";
pub const PERMISSION_REMOVE_AGAIN: &str = "방 만들기 권한 다시 빼기…";

/// The room.create line of a device row.
pub fn room_create_line(granted: bool) -> &'static str {
    if granted {
        "방 만들기 권한: 있음"
    } else {
        "방 만들기 권한: 없음(기본)"
    }
}

// ---------------------------------------------------------------------------------------------
// AI CLI profiles (S5b, design `ai-cli-rooms.md` §3)
// ---------------------------------------------------------------------------------------------
//
// What a profile's access is is said as it is (`EXEC_ACCESS_LABEL`, AI-D10): the folder is a
// choice, not a wall. No text here uses the words that would say otherwise (SEC-ISO-LABEL, tested
// over this whole file).

use bridge_admin::proto::{
    EXEC_ACCESS_LABEL, EXEC_APPROVAL_LIMIT_LABEL, EXEC_REAPPROVE_WORD, EXEC_SHELL_LABEL,
    EXEC_SHELL_WORD, ExecApproval, ExecClass, ExecCwdLabelsSet, ExecDetectors, ExecLooseningCode,
    ExecProfileReview, ExecProfileSpec, ExecProfileView, ExecReadiness, ExecReviewAction,
    ExecState, ReapprovalCode,
};

pub const EXEC_NOTE: &str = "AI CLI 실행 파일은 이 PC에서만 등록합니다. 휴대폰은 등록된 프로필을 고르기만 하고 경로·인자·환경 변수를 보내지 않도록 되어 있습니다(AI 방 시작은 아직 연결 전). 파일의 해시·크기·실제 경로는 Bridge가 파일을 직접 읽어 잽니다.";
pub const EXEC_CWD_NONE: &str = "작업 폴더를 하나 이상 적으세요(한 줄에 하나, 절대 경로).";
pub const EXEC_PROFILE_INVALID: &str = "이 조합은 받을 수 없습니다(인터프리터가 아닌 프로그램에 진입 파일, 같은 값 중복, 개수 한도 등). Bridge가 한 번 더 검사합니다.";
pub const EXEC_NO_PROFILES: &str = "등록된 AI CLI 프로필이 없습니다.";
pub const EXEC_DISABLED_NOTE: &str = "비활성 프로필은 다시 켤 수 없습니다. 새로 등록하세요.";
pub const EXEC_MORE: &str = "더 읽을 프로필이 있습니다. 목록은 8개씩 이어서 읽습니다.";
pub const EXEC_PARTIAL: &str = "부분 확인: 진입 파일만 확인합니다. 그 파일이 읽어 들이는 다른 파일(패키지·설정)은 확인하지 않습니다.";
pub const EXEC_CANONICAL_NOTE: &str =
    "※ 폴더와 진입 파일은 Bridge가 실제 경로로 바꿔 저장하므로 입력과 다르게 보일 수 있습니다.";
pub const EXEC_MEASURE_NOTE: &str = "등록하면 Bridge가 이 파일을 열어 해시와 크기를 잽니다. 시작할 때마다 같은 파일인지 다시 확인하고, 바뀌었으면 새 시작을 막고 PC의 재승인을 기다리도록 되어 있습니다(AI 방 시작은 아직 연결 전).";
pub const EXEC_YES_PROMPT: &str = "이 내용으로 등록하려면 yes를 입력하세요:";
pub const EXEC_ID_PROMPT: &str = "비활성화하려면 프로필 ID 전체를 입력하세요:";
pub const EXEC_SHELL_PROMPT: &str = "셸을 등록하려면 ‘셸 실행’을 입력하세요:";
pub const EXEC_REAPPROVE_PROMPT: &str = "위 내용을 모두 확인했으면 ‘재승인’을 입력하세요:";
pub const EXEC_REVIEW_AGAIN: &str = "▲ 내용이 바뀌었습니다. 다시 확인하세요: 방금 확인한 내용과 Bridge가 지금 잰 내용이 다릅니다. 아직 아무것도 적용하지 않았습니다. 아래의 새 내용을 읽고 다시 입력하세요.";
pub const EXEC_REVIEW_TRUNCATED: &str = "▲ 일부 값(인자·환경 변수)이 한도 때문에 위 표에서 빠졌습니다. 모두 확인할 수 없으니 확인 단어를 입력하지 마세요.";
pub const EXEC_REVIEW_NOTHING: &str =
    "아직 아무것도 바뀌지 않았습니다. 아래 내용을 확인하고 확인 단어를 입력하면 적용합니다.";
pub const EXEC_SHELL_WARNING: &str = "▲ 셸은 휴대폰이 보낸 글을 명령으로 실행합니다. 이 PC 사용자 계정이 할 수 있는 모든 일이 그 대상입니다.";
pub const EXEC_DISABLE_WARNING: &str = "비활성화는 되돌릴 수 없습니다. 이 프로필로는 새 방을 시작할 수 없고, 다시 쓰려면 새로 등록해야 합니다.";
pub const EXEC_LABELS_NOTE: &str = "휴대폰에서 AI 방을 만들 때 작업 폴더를 이 이름으로 고릅니다(경로는 보내지 않음). 비워 두면 휴대폰에는 ‘폴더 1’, ‘폴더 2’처럼 보입니다. 이름만 바꾸는 것은 재승인이 필요 없고, 실행 중인 방도 그대로입니다.";
pub const EXEC_LABELS_WARNING: &str =
    "▲ 폴더 이름은 휴대폰에 그대로 보입니다. 비밀번호·토큰 같은 비밀이나 경로를 적지 마세요.";
pub const EXEC_LABELS_TOO_MANY: &str = "폴더 이름이 폴더 수보다 많습니다.";
pub const EXEC_REAPPROVE_INFO: &str = "다시 승인하려면 Bridge가 파일을 지금 다시 잰 뒤, 이전 값과 비교한 내용을 보여 줍니다. 이 단계에서는 아무것도 바뀌지 않습니다.";

/// A word that a review asks for → the prompt that asks for it.
pub fn exec_word_prompt(word: &str) -> &'static str {
    if word == EXEC_SHELL_WORD {
        EXEC_SHELL_PROMPT
    } else {
        EXEC_REAPPROVE_PROMPT
    }
}

pub fn exec_state(s: ExecState) -> &'static str {
    match s {
        ExecState::Approved => "승인됨",
        ExecState::NeedsReapproval => "재승인 필요",
        ExecState::Disabled => "비활성",
    }
}

pub fn reapproval_reason(r: ReapprovalCode) -> &'static str {
    match r {
        ReapprovalCode::FileHash => "실행 파일 내용이 바뀜",
        ReapprovalCode::CanonicalPath => "경로가 바뀜(링크가 다른 파일을 가리킴)",
        ReapprovalCode::SetidBit => "실행 파일에 setuid·setgid 비트가 생김",
        ReapprovalCode::EntryFileHash => "진입 파일 내용이 바뀜",
        ReapprovalCode::FileId => "실행 파일이 다른 파일로 바뀜(파일 식별 값이 다름)",
        ReapprovalCode::StoredRecord => {
            "저장된 기록이 승인 당시 값과 맞지 않음(Bridge가 시작할 때 발견)"
        }
    }
}

/// One line for each way a change does not only narrow a profile.
pub fn exec_loosening(l: ExecLooseningCode) -> &'static str {
    match l {
        ExecLooseningCode::NameChanged => "이름이 바뀝니다.",
        ExecLooseningCode::ClassChanged => "종류가 바뀝니다(일반 AI CLI와 셸 사이).",
        ExecLooseningCode::PathChanged => "실행 파일 경로가 바뀝니다.",
        ExecLooseningCode::FileChanged => "실행 파일의 내용(해시·크기·파일 식별 값)이 달라집니다.",
        ExecLooseningCode::EntryFilesChanged => "진입 파일이 추가·삭제되거나 내용이 달라집니다.",
        ExecLooseningCode::ArgsChanged => "인자가 바뀝니다.",
        ExecLooseningCode::ResumeArgsChanged => "이어서 시작 인자가 추가·삭제·변경됩니다.",
        ExecLooseningCode::CwdAdded => "전에 없던 작업 폴더가 추가됩니다.",
        ExecLooseningCode::CwdReordered => {
            "작업 폴더 순서가 바뀝니다(휴대폰이 번호로 고르는 폴더가 달라집니다)."
        }
        ExecLooseningCode::CwdIndexShifted => {
            "앞쪽 작업 폴더가 빠져 뒤 폴더의 번호가 당겨집니다(휴대폰이 기억한 번호가 다른 폴더를 가리킵니다)."
        }
        ExecLooseningCode::EnvSetChanged => "환경 변수 값이 추가·삭제·변경됩니다.",
        ExecLooseningCode::EnvPassAdded => "Bridge 환경에서 넘겨받는 변수 이름이 늘어납니다.",
        ExecLooseningCode::AccessChanged => "접근 방식 표시가 바뀝니다.",
        ExecLooseningCode::ConverterChanged => "출력 변환 방식이 바뀝니다.",
        ExecLooseningCode::SignAllowOff => {
            "허용 답에 서명을 요구하지 않게 됩니다(서명 없이도 허용할 수 있음)."
        }
        ExecLooseningCode::DetectorsOn => "승인 요청 감지기가 켜집니다.",
        ExecLooseningCode::InteractionTtlChanged => "승인 요청이 유효한 시간이 바뀝니다.",
        ExecLooseningCode::ReadinessChanged => "준비 확인 방식이 바뀝니다.",
        ExecLooseningCode::PtyDefaultChanged => "기본 화면 크기가 바뀝니다.",
    }
}

pub fn exec_detectors(d: ExecDetectors) -> &'static str {
    match d {
        ExecDetectors::Off => "끔",
        ExecDetectors::Basic => "기본",
    }
}

pub fn exec_readiness(r: ExecReadiness) -> &'static str {
    match r {
        ExecReadiness::UserConfirm => "직접 확인",
        ExecReadiness::FirstOutput => "첫 출력이 나오면",
    }
}

pub fn exec_class(c: ExecClass) -> &'static str {
    match c {
        ExecClass::Cli => "AI CLI",
        ExecClass::Shell => "셸",
    }
}

fn exec_args_text<'a>(args: impl Iterator<Item = &'a str>) -> String {
    let all: Vec<String> = args.map(|a| quoted_name(&safe_name(a))).collect();
    if all.is_empty() {
        "없음".to_owned()
    } else {
        all.join(" ")
    }
}

fn exec_list_text<'a>(items: impl Iterator<Item = &'a str>) -> String {
    let all: Vec<String> = items
        .enumerate()
        .map(|(i, p)| format!("{}) {}", i + 1, safe_name(p)))
        .collect();
    if all.is_empty() {
        "없음".to_owned()
    } else {
        all.join(" · ")
    }
}

fn exec_approval_text(a: &ExecApproval) -> String {
    format!(
        "허용 답 서명 {} · 감지기 {} · 승인 요청 유효 {}초",
        if a.sign_allow { "필요" } else { "불필요" },
        exec_detectors(a.detectors),
        a.interaction_ttl_sec
    )
}

/// The title of a profile's card.
pub fn exec_profile_title(p: &ExecProfileView) -> String {
    quoted_name(&safe_name(p.name.as_str()))
}

/// A card's lines under its title: everything that the daemon holds for the profile.
pub fn exec_profile_detail(p: &ExecProfileView) -> Vec<String> {
    let mut lines = vec![format!("ID {}", safe_name(p.profile_id.as_str()))];
    if p.class == ExecClass::Shell {
        lines.push(EXEC_SHELL_LABEL.to_owned());
    }
    lines.push(p.access.label().to_owned());
    lines.push(EXEC_APPROVAL_LIMIT_LABEL.to_owned());
    if p.state == ExecState::NeedsReapproval {
        let why: Vec<&str> = p
            .reapproval_reasons
            .as_slice()
            .iter()
            .map(|r| reapproval_reason(*r))
            .collect();
        lines.push(format!(
            "▲ 재승인 필요: {}. PC에서 다시 승인하기 전에는 새 시작을 하지 않습니다.",
            why.join(" · ")
        ));
    }
    lines.push(format!(
        "실행 파일: {}",
        safe_name(p.canonical_path.as_str())
    ));
    if p.requested_path != p.canonical_path {
        lines.push(format!(
            "등록할 때 입력한 경로: {}",
            safe_name(p.requested_path.as_str())
        ));
    }
    lines.push(format!(
        "SHA-256 앞 12자리 {} · 크기 {} 바이트",
        p.file_sha256_prefix.as_str(),
        p.file_size.get()
    ));
    if p.partial_check {
        lines.push(EXEC_PARTIAL.to_owned());
    }
    for e in p.entry_files.as_slice() {
        lines.push(format!(
            "진입 파일: {} (SHA-256 앞 12자리 {})",
            safe_name(e.path.as_str()),
            e.sha256_prefix.as_str()
        ));
    }
    lines.push(format!(
        "인자: {}",
        exec_args_text(p.args.as_slice().iter().map(|a| a.as_str()))
    ));
    if let Some(r) = &p.resume_args {
        lines.push(format!(
            "이어서 시작 인자: {}",
            exec_args_text(r.as_slice().iter().map(|a| a.as_str()))
        ));
    }
    lines.push(format!(
        "작업 폴더: {}",
        exec_list_text(p.cwd_choices.as_slice().iter().map(|c| c.as_str()))
    ));
    if p.cwd_labels
        .as_slice()
        .iter()
        .any(|l| !l.as_str().is_empty())
    {
        lines.push(format!(
            "휴대폰에 보이는 폴더 이름: {}",
            (0..p.cwd_choices.as_slice().len())
                .map(|i| cwd_label_text(i, p.cwd_labels.as_slice().get(i).map(|l| l.as_str())))
                .collect::<Vec<_>>()
                .join(" · ")
        ));
    }
    for v in p.env_set.as_slice() {
        lines.push(format!(
            "환경 변수: {}={}",
            safe_name(v.name.as_str()),
            safe_name(v.value.as_str())
        ));
    }
    if !p.env_pass.as_slice().is_empty() {
        lines.push(format!(
            "Bridge 환경에서 넘겨받는 변수(값은 저장하지 않음): {}",
            p.env_pass
                .as_slice()
                .iter()
                .map(|n| safe_name(n.as_str()))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    lines.push(exec_approval_text(&p.approval));
    lines.push(format!(
        "준비 확인: {} · 화면 크기 {}행 × {}열",
        exec_readiness(p.readiness),
        p.pty_default.rows,
        p.pty_default.cols
    ));
    lines
}

/// The whole card, for the command line.
pub fn exec_profile_lines(p: &ExecProfileView) -> Vec<String> {
    let mut lines = vec![format!(
        "{} · {}",
        exec_profile_title(p),
        exec_state(p.state)
    )];
    lines.extend(exec_profile_detail(p).into_iter().map(|l| format!("  {l}")));
    lines
}

pub fn exec_omitted(omitted: u32) -> Option<String> {
    (omitted > 0).then(|| format!("표시할 수 없는 AI CLI 프로필 {omitted}개는 빼고 보여 줍니다."))
}

/// What a spec holds, field by field: the text of each, from a spec or a listed profile, so
/// that an update can show what changes.
struct ExecFieldsIn<'a> {
    name: &'a str,
    path: &'a str,
    shell: bool,
    entries: Vec<&'a str>,
    args: Vec<&'a str>,
    resume: Option<Vec<&'a str>>,
    cwd: Vec<&'a str>,
    env_set: Vec<String>,
    env_pass: Vec<&'a str>,
    approval: &'a ExecApproval,
    readiness: ExecReadiness,
    pty: (u16, u16),
}

fn exec_fields(f: ExecFieldsIn<'_>) -> Vec<(&'static str, String)> {
    let names = |v: Vec<String>| {
        if v.is_empty() {
            "없음".to_owned()
        } else {
            v.join(", ")
        }
    };
    vec![
        ("이름", quoted_name(&safe_name(f.name))),
        ("실행 파일", safe_name(f.path)),
        (
            "셸로 등록",
            if f.shell { "예" } else { "아니오" }.to_owned(),
        ),
        ("진입 파일", exec_list_text(f.entries.into_iter())),
        ("인자", exec_args_text(f.args.into_iter())),
        (
            "이어서 시작 인자",
            f.resume.map_or("쓰지 않음".to_owned(), |r| {
                exec_args_text(r.into_iter())
            }),
        ),
        ("작업 폴더", exec_list_text(f.cwd.into_iter())),
        (
            "환경 변수",
            names(f.env_set.into_iter().map(|s| safe_name(&s)).collect()),
        ),
        (
            "넘겨받는 변수",
            names(f.env_pass.into_iter().map(safe_name).collect()),
        ),
        ("승인 정책", exec_approval_text(f.approval)),
        ("준비 확인", exec_readiness(f.readiness).to_owned()),
        ("화면 크기", format!("{}행 × {}열", f.pty.0, f.pty.1)),
    ]
}

fn spec_fields(s: &ExecProfileSpec) -> Vec<(&'static str, String)> {
    exec_fields(ExecFieldsIn {
        name: s.name.as_str(),
        path: s.path.as_str(),
        shell: s.shell,
        entries: s
            .entry_files
            .as_slice()
            .iter()
            .map(|e| e.as_str())
            .collect(),
        args: s.args.as_slice().iter().map(|a| a.as_str()).collect(),
        resume: s
            .resume_args
            .as_ref()
            .map(|r| r.as_slice().iter().map(|a| a.as_str()).collect()),
        cwd: s
            .cwd_choices
            .as_slice()
            .iter()
            .map(|c| c.as_str())
            .collect(),
        env_set: s
            .env_set
            .as_slice()
            .iter()
            .map(|v| format!("{}={}", v.name.as_str(), v.value.as_str()))
            .collect(),
        env_pass: s.env_pass.as_slice().iter().map(|n| n.as_str()).collect(),
        approval: &s.approval,
        readiness: s.readiness,
        pty: (s.pty_default.rows, s.pty_default.cols),
    })
}

fn view_fields(p: &ExecProfileView) -> Vec<(&'static str, String)> {
    exec_fields(ExecFieldsIn {
        name: p.name.as_str(),
        path: p.requested_path.as_str(),
        shell: p.class == ExecClass::Shell,
        entries: p
            .entry_files
            .as_slice()
            .iter()
            .map(|e| e.path.as_str())
            .collect(),
        args: p.args.as_slice().iter().map(|a| a.as_str()).collect(),
        resume: p
            .resume_args
            .as_ref()
            .map(|r| r.as_slice().iter().map(|a| a.as_str()).collect()),
        cwd: p
            .cwd_choices
            .as_slice()
            .iter()
            .map(|c| c.as_str())
            .collect(),
        env_set: p
            .env_set
            .as_slice()
            .iter()
            .map(|v| format!("{}={}", v.name.as_str(), v.value.as_str()))
            .collect(),
        env_pass: p.env_pass.as_slice().iter().map(|n| n.as_str()).collect(),
        approval: &p.approval,
        readiness: p.readiness,
        pty: (p.pty_default.rows, p.pty_default.cols),
    })
}

/// The first dialog of a registration: what will be sent.
pub fn exec_create_lines(spec: &ExecProfileSpec) -> Vec<String> {
    let mut lines = vec!["등록할 AI CLI 프로필:".to_owned()];
    lines.extend(
        spec_fields(spec)
            .into_iter()
            .map(|(label, value)| format!("{label}: {value}")),
    );
    lines.push(EXEC_ACCESS_LABEL.to_owned());
    lines.push(EXEC_APPROVAL_LIMIT_LABEL.to_owned());
    lines.push(EXEC_MEASURE_NOTE.to_owned());
    lines
}

/// The first dialog of an update: each changed field as now and after. `old`: the profile as
/// listed; without it, every field is shown as it will be sent.
pub fn exec_update_lines(
    id: &str,
    old: Option<&ExecProfileView>,
    spec: &ExecProfileSpec,
) -> Vec<String> {
    let mut lines = vec![format!("고칠 AI CLI 프로필: {}", safe_name(id))];
    let new = spec_fields(spec);
    let Some(old) = old else {
        lines.extend(new.into_iter().map(|(l, v)| format!("{l}: {v}")));
        return lines;
    };
    let before = view_fields(old);
    let mut same = 0;
    for ((label, was), (_, now)) in before.into_iter().zip(new) {
        if was == now {
            same += 1;
        } else {
            lines.push(format!("{label}: {was} → {now}"));
        }
    }
    if same > 0 {
        lines.push(format!("그대로인 항목 {same}개"));
    }
    lines.push(EXEC_CANONICAL_NOTE.to_owned());
    lines.push(EXEC_MEASURE_NOTE.to_owned());
    lines
}

pub fn exec_reapprove_lines(p: &ExecProfileView) -> Vec<String> {
    let mut lines = vec![format!(
        "다시 승인할 AI CLI 프로필: {} ({})",
        exec_profile_title(p),
        safe_name(p.profile_id.as_str())
    )];
    lines.push(format!("지금 상태: {}", exec_state(p.state)));
    for r in p.reapproval_reasons.as_slice() {
        lines.push(format!("사유: {}", reapproval_reason(*r)));
    }
    lines.push(EXEC_REAPPROVE_INFO.to_owned());
    lines
}

/// What the phone shows for folder `i` (0-based): its label, or "폴더 N".
fn cwd_label_text(i: usize, label: Option<&str>) -> String {
    match label.filter(|l| !l.is_empty()) {
        Some(l) => quoted_name(&safe_name(l)),
        None => format!("폴더 {}(이름 없음)", i + 1),
    }
}

/// The dialog of a label change: each folder with its label now and after.
pub fn exec_labels_lines(p: &ExecProfileView, set: &ExecCwdLabelsSet) -> Vec<String> {
    let mut lines = vec![format!(
        "작업 폴더 이름을 바꿀 AI CLI 프로필: {} ({})",
        exec_profile_title(p),
        safe_name(p.profile_id.as_str())
    )];
    let old = p.cwd_labels.as_slice();
    let new = set.cwd_labels.as_slice();
    for (i, folder) in p.cwd_choices.as_slice().iter().enumerate() {
        let was = old.get(i).map(|l| l.as_str());
        let now = new.get(i).map(|l| l.as_str());
        let (was, now) = (cwd_label_text(i, was), cwd_label_text(i, now));
        let change = if was == now {
            format!("{now} (그대로)")
        } else {
            format!("{was} → {now}")
        };
        lines.push(format!(
            "폴더 {} {}: {change}",
            i + 1,
            safe_name(folder.as_str())
        ));
    }
    lines.push(EXEC_LABELS_NOTE.to_owned());
    lines
}

pub fn exec_bad_cwd_label(i: usize, v: &str) -> String {
    format!(
        "폴더 {} 이름을 쓸 수 없습니다(64바이트까지, 줄바꿈·제어 문자·보이지 않는 문자·이모지·/ \\ : 는 안 됨): {}",
        i + 1,
        safe_name(v)
    )
}

/// Folder `i` (0-based) has the label of folder `first` already.
pub fn exec_same_cwd_label(first: usize, i: usize) -> String {
    format!(
        "폴더 {} 이름이 폴더 {}과 같습니다. 휴대폰에서 구별되도록 다른 이름을 적으세요.",
        i + 1,
        first + 1
    )
}

pub fn exec_disable_line(p: &ExecProfileView) -> String {
    format!(
        "비활성화할 AI CLI 프로필: {} ({})",
        exec_profile_title(p),
        safe_name(p.profile_id.as_str())
    )
}

pub fn exec_review_title(action: ExecReviewAction) -> &'static str {
    match action {
        ExecReviewAction::Create => "AI CLI 프로필 등록 확인",
        ExecReviewAction::Update => "AI CLI 프로필 수정 확인",
        ExecReviewAction::Reapprove => "AI CLI 프로필 재승인 확인",
    }
}

/// Lines that must stand out above a review.
pub fn exec_review_warnings(r: &ExecProfileReview, again: bool) -> Vec<String> {
    let mut out = Vec::new();
    if again {
        out.push(EXEC_REVIEW_AGAIN.to_owned());
    }
    if r.class == ExecClass::Shell {
        out.push(EXEC_SHELL_WARNING.to_owned());
    }
    if r.partial_check {
        out.push(EXEC_PARTIAL.to_owned());
    }
    if !r.loosenings.as_slice().is_empty() {
        out.push(
            "▲ 이 수정은 프로필을 넓힙니다. 아래 항목을 모두 읽으세요. 긴급 차단 중에는 Bridge가 거부합니다."
                .to_owned(),
        );
    }
    out
}

/// The review as a table: the registered values and the measured ones, then every item that
/// changes.
pub fn exec_review_lines(r: &ExecProfileReview) -> Vec<String> {
    let mut lines = vec![EXEC_REVIEW_NOTHING.to_owned()];
    lines.push(format!(
        "이름: {}",
        quoted_name(&safe_name(r.name.as_str()))
    ));
    lines.push(format!(
        "종류: {}{}",
        exec_class(r.class),
        if r.class == ExecClass::Shell {
            format!(" — {EXEC_SHELL_LABEL}")
        } else {
            String::new()
        }
    ));
    lines.push(EXEC_ACCESS_LABEL.to_owned());
    lines.push(EXEC_APPROVAL_LIMIT_LABEL.to_owned());
    if let Some(id) = &r.profile_id {
        lines.push(format!("프로필 ID: {}", safe_name(id.as_str())));
    }
    lines.push(format!(
        "입력한 경로: {}",
        safe_name(r.requested_path.as_str())
    ));
    lines.push("항목              이전                       지금(Bridge가 잰 값)".to_owned());
    let old_path = r.old_canonical_path.as_ref().map(|p| safe_name(p.as_str()));
    let old_hash = r.old_file_sha256.as_ref().map(|h| h.as_str().to_owned());
    let mark = |old: &Option<String>, now: &str| -> &'static str {
        match old {
            None => "",
            Some(o) if o == now => " (같음)",
            Some(_) => " (바뀜)",
        }
    };
    let now_path = safe_name(r.canonical_path.as_str());
    lines.push(format!(
        "실제 경로        이전: {}",
        old_path.as_deref().unwrap_or("없음(새 등록)")
    ));
    lines.push(format!(
        "                 지금: {now_path}{}",
        mark(&old_path, &now_path)
    ));
    lines.push(format!(
        "SHA-256 전체     이전: {}",
        old_hash.as_deref().unwrap_or("없음(새 등록)")
    ));
    lines.push(format!(
        "                 지금: {}{}",
        r.file_sha256.as_str(),
        mark(&old_hash, r.file_sha256.as_str())
    ));
    lines.push(format!(
        "크기             지금: {} 바이트",
        r.file_size.get()
    ));
    for e in r.entry_files.as_slice() {
        lines.push(format!(
            "진입 파일        {} (SHA-256 앞 12자리 {})",
            safe_name(e.path.as_str()),
            e.sha256_prefix.as_str()
        ));
    }
    lines.push(format!(
        "작업 폴더        {}",
        exec_list_text(r.cwd_choices.as_slice().iter().map(|c| c.as_str()))
    ));
    // What would be stored besides the files: the confirmation word below says that all of it
    // was read, so all of it is here.
    lines.push(format!(
        "인자             {}",
        exec_args_text(r.args.as_slice().iter().map(|a| a.as_str()))
    ));
    lines.push(format!(
        "이어서 시작 인자 {}",
        r.resume_args.as_ref().map_or("쓰지 않음".to_owned(), |a| {
            exec_args_text(a.as_slice().iter().map(|x| x.as_str()))
        })
    ));
    let env_set: Vec<String> = r
        .env_set
        .as_slice()
        .iter()
        .map(|v| safe_name(&format!("{}={}", v.name.as_str(), v.value.as_str())))
        .collect();
    lines.push(format!(
        "환경 변수        {}",
        if env_set.is_empty() {
            "없음".to_owned()
        } else {
            env_set.join(", ")
        }
    ));
    let env_pass: Vec<String> = r
        .env_pass
        .as_slice()
        .iter()
        .map(|n| safe_name(n.as_str()))
        .collect();
    lines.push(format!(
        "넘겨받는 변수    {}",
        if env_pass.is_empty() {
            "없음".to_owned()
        } else {
            env_pass.join(", ")
        }
    ));
    lines.push(format!(
        "승인 정책        {}",
        exec_approval_text(&r.approval)
    ));
    lines.push(format!("준비 확인        {}", exec_readiness(r.readiness)));
    lines.push(format!(
        "화면 크기        {}행 × {}열",
        r.pty_default.rows, r.pty_default.cols
    ));
    if r.truncated {
        lines.push(EXEC_REVIEW_TRUNCATED.to_owned());
    }
    if !r.reapproval_reasons.as_slice().is_empty() {
        lines.push("지금 재승인이 필요한 사유:".to_owned());
        lines.extend(
            r.reapproval_reasons
                .as_slice()
                .iter()
                .map(|x| format!("  - {}", reapproval_reason(*x))),
        );
    }
    if !r.loosenings.as_slice().is_empty() {
        lines.push(format!("바뀌는 항목 {}개:", r.loosenings.as_slice().len()));
        lines.extend(
            r.loosenings
                .as_slice()
                .iter()
                .map(|x| format!("  - {}", exec_loosening(*x))),
        );
    }
    lines.push(format!("확인 번호: {}", r.review.as_str()));
    lines
}

/// What the five errors of this screen mean for an AI CLI profile.
pub fn exec_error(code: ErrorCode) -> Option<&'static str> {
    Some(match code {
        ErrorCode::ConfigLocked => {
            "긴급 차단 중이라 AI CLI 프로필을 넓히는 변경(등록·재승인·완화하는 수정)과 작업 폴더 이름 저장은 하지 않았습니다. 비활성화와 좁히기만 하는 수정은 됩니다. 차단을 해제한 뒤 다시 하세요"
        }
        ErrorCode::FileUnreadable => {
            "실행 파일이나 진입 파일, 작업 폴더를 읽을 수 없습니다(없음, 파일이 아님, 512 MiB를 넘는 큰 파일, 다른 프로그램이 열어 둠, 재는 데 너무 오래 걸림, Linux·macOS에서 경로를 따라가는 도중 링크가 나타남). 링크는 실제 경로로 따라가며 그 자체로는 원인이 아닙니다. 경로를 확인하세요"
        }
        ErrorCode::ForbiddenTarget => {
            "이 실행 파일은 등록할 수 없습니다(Windows는 .exe만 가능하며 .cmd·.bat·.ps1·.lnk는 안 됨, sudo·runas 같은 권한 상승 도구도 안 됨). Linux·macOS에서는 setuid·setgid 파일, 그룹이나 다른 사용자가 쓸 수 있는 파일, 소유자가 맞지 않는 파일도 등록할 수 없습니다"
        }
        ErrorCode::InvalidProfile => {
            "AI CLI 프로필이 규칙에 맞지 않습니다(경로 모양, 인자·폴더·환경 변수 개수와 이름, 승인 시간, 화면 크기, 셸 표시, 폴더 이름). Bridge가 받지 않았습니다"
        }
        ErrorCode::ItemNotFound => {
            "그런 AI CLI 프로필이 없거나 이미 비활성화되었습니다. 작업 폴더 이름 저장이라면 목록을 읽은 뒤 프로필이 바뀌었을 수 있습니다: 목록을 다시 읽고 다시 적으세요"
        }
        _ => return None,
    })
}

pub fn exec_bad_name(v: &str) -> String {
    format!("이름을 쓸 수 없습니다: {}", safe_name(v))
}

pub fn exec_bad_path(v: &str) -> String {
    format!(
        "실행 파일은 절대 경로로 적으세요(Windows는 C:\\… 모양, 링크·장치 이름 불가): {}",
        safe_name(v)
    )
}

pub fn exec_path_forbidden(v: &str) -> String {
    format!(
        "이 파일은 등록할 수 없습니다(Windows는 .exe만, sudo·runas 같은 권한 상승 도구는 안 됨): {}",
        safe_name(v)
    )
}

pub fn exec_bad_item(label: &str, v: &str) -> String {
    format!("{label}을(를) 쓸 수 없습니다: {}", safe_name(v))
}

pub fn exec_duplicate(label: &str, v: &str) -> String {
    format!("{label}이(가) 두 번 있습니다: {}", safe_name(v))
}

pub fn exec_bad_env_set(v: &str) -> String {
    format!("환경 변수는 이름=값 모양으로 적으세요: {}", safe_name(v))
}

pub fn exec_bad_env_name(v: &str) -> String {
    format!(
        "환경 변수 이름을 쓸 수 없습니다(영문자·숫자·_만, AGETTALK_로 시작·PATH·LD_·NODE_OPTIONS 같은 실행에 영향을 주는 이름은 불가): {}",
        safe_name(v)
    )
}

pub fn exec_bad_ttl(v: &str) -> String {
    format!("승인 요청 유효 시간은 30~3600초입니다: {}", safe_name(v))
}

pub fn exec_bad_pty(rows: &str, cols: &str) -> String {
    format!(
        "화면 크기는 행 10~60, 열 40~200입니다: {}행 × {}열",
        safe_name(rows),
        safe_name(cols)
    )
}

pub fn exec_too_many(label: &str, n: usize, max: usize) -> String {
    format!("{label}은(는) {max}개까지입니다(지금 {n}개).")
}

/// The only two words that a review asks for.
pub const EXEC_WORDS: [&str; 2] = [EXEC_SHELL_WORD, EXEC_REAPPROVE_WORD];
