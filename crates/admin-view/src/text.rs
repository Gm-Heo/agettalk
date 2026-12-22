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

use bridge_admin::proto::GrantablePermission;
use bridge_admin::proto::{
    AbandonRisk, AbandonWhy, ActionState, AppliedPersistence, ApprovalKeyRef, ApprovalKeyStatus,
    ApprovalKeyView, ApprovalStop, AttemptProblem, AuditDevice, AuditEvent, AuthMethod, ConfigDone,
    ConfigSave, ConfigSaved, DbChannelBinding, DbDialect, Device, DeviceId, EndpointRef, EnvLabel,
    ErrorCode, ExitBlocker, ForceRisk, FrozenPersistence, HelloMismatch, HiddenRecords,
    HostKeyApprove, HostKeyView, Label, LastSeen, Lifecycle, LockPersistence, LockSaveResult,
    LogPath, NetworkRunning, NetworkSpec, NoDetails, NotStartedReason, NotWithdrawnSave, OkResult,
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
    "② ‘상태’ 화면(agettalk-admin status)에서 저장 안 된 차단·폐기를 확인하세요.",
    "③ 그다음 Bridge를 정상 종료(agettalk-admin shutdown)하고 다시 시작하세요. kill -KILL 등으로 강제로 끝내지 마세요.",
];
/// The order for every advice that involves a restart (section 6).
#[cfg(windows)]
pub const RESTART_STEPS: [&str; 3] = [
    "① 먼저 PC의 네트워크 연결을 끊으세요.",
    "② ‘상태’ 화면에서 저장 안 된 차단·폐기를 확인하세요.",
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
    "이 창을 닫아도 Bridge는 계속 실행됩니다. 끝내려면 위쪽 ‘Bridge’ 스위치를 끄세요.";
#[cfg(windows)]
pub const LOGOFF_NOTE: &str =
    "로그오프하거나 Windows를 끄기 전에 ‘Bridge’ 스위치를 끄고 저장을 확인하세요.";
#[cfg(not(windows))]
pub const LOGOFF_NOTE: &str =
    "로그아웃하거나 시스템을 끄기 전에 ‘Bridge’ 스위치를 끄고 저장을 확인하세요.";
/// Instead of [`CLOSE_WINDOW`] while the notification-area icon is there (B2, Windows).
pub const CLOSE_TO_TRAY: &str = "이 창을 닫으면 알림 영역(트레이)으로 숨기고, Bridge는 계속 실행됩니다. 관리 창을 끝내려면 트레이 메뉴의 ‘관리 창 끝내기’를, Bridge를 끝내려면 위쪽 ‘Bridge’ 스위치를 끄세요.";
pub const NOT_YET_AVAILABLE: &str = "아직 제공되지 않음";

// ---------------------------------------------------------------------------------------------
// Notification area (B2, Windows). The tray never sends anything: its lock item only opens the
// window, where the lock button is.
// ---------------------------------------------------------------------------------------------

pub const TRAY_NAME: &str = "AGETTALK 관리";
pub const TRAY_OPEN: &str = "관리 창 열기";
pub const TRAY_LOCK: &str = "■ 원격 접속 긴급 차단… (창을 엽니다)";
pub const TRAY_QUIT: &str = "관리 창 끝내기 (Bridge는 계속 실행됩니다)";
/// Only for a lock read within the last 5 s (`LockLine::Locked { current: true, .. }`).
pub const TRAY_LOCKED: &str = "■ 원격 접속 차단됨";
/// A phone's pairing request waits for the owner (`awaitingReveal` or `pending`).
pub const TRAY_PAIRING: &str = "▲ 페어링 요청이 기다립니다. 창을 여세요.";

/// The tooltip's state line. Short: the whole tooltip must fit in 127 UTF-16 units.
pub fn tray_state(c: ConnState) -> &'static str {
    match c {
        ConnState::Connected => "Bridge 실행 중",
        ConnState::Starting => "Bridge 시작 중…",
        ConnState::DisconnectedOrStale => "연결 끊김 또는 상태가 오래됨",
        ConnState::ShuttingDown => "Bridge 종료 단계",
        ConnState::VersionMismatch => "버전이 다릅니다 · 창에서 확인하세요",
        ConnState::UntrustedServer => "확인되지 않은 Bridge · 창에서 확인하세요",
        ConnState::ModeUnknown => "알 수 없는 상태 · 창에서 확인하세요",
        ConnState::Stopping => "Bridge 종료 중 · 끝나기를 기다림",
        ConnState::Stopped => "Bridge 꺼짐 (종료 요청대로)",
    }
}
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
        ConnState::Stopping => "Bridge 종료 중 · 프로세스가 끝나기를 기다리는 중",
        ConnState::Stopped => "Bridge 꺼짐 · 종료 요청대로 프로세스가 끝났습니다",
    }
}

/// The header's state words while no session is open and the owner didn't stop it (in place of
/// [`conn_state`] of [`ConnState::DisconnectedOrStale`], which also covers a connected but stale
/// state).
pub const CONN_NOT_CONNECTED: &str = "Bridge에 연결되지 않음 (꺼져 있거나 응답하지 않음)";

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
        ErrorCode::AlreadyExists => {
            "같은 항목이 이미 있습니다(같은 SSH 키, 이미 있는 백업 파일, 또는 내용이 다른 같은 ID의 프로필·키)"
        }
        ErrorCode::TooMany => "더 등록할 수 없습니다(개수 한도)",
        ErrorCode::NotPending => "그 주소에 승인 대기 중인 호스트 키가 없습니다",
        ErrorCode::FingerprintMismatch => {
            "확인한 지문·해시와 다릅니다(대기 중인 호스트 키가 다르거나, 백업 파일이 확인한 뒤 바뀌었습니다). 아무것도 신뢰·복원하지 않았습니다"
        }
        ErrorCode::CodeMismatch => "6자리 코드가 다릅니다. 승인하지 않았습니다",
        ErrorCode::InvalidSetting => {
            "이 설정은 받을 수 없습니다(이 PC의 사설 주소가 아님, 1024 미만이거나 같은 포트, 쓸 수 없는 이름). 저장하지 않았습니다"
        }
        ErrorCode::ConfigLocked => {
            "긴급 차단 중이라 설정을 넓히는 변경(등록·완화하는 수정·신뢰·승인·키 가져오기)은 하지 않았습니다. 비활성화·지우기·잊기·폐기와 좁히기만 하는 수정(민감한 열 이름을 더하는 것 포함)은 됩니다. 백업 만들기·복원과 민감한 열 이름을 빼는 변경은 차단 중에는 하지 않습니다. 차단을 해제한 뒤 다시 하세요"
        }
        ErrorCode::ConfigNotSaved => "저장하지 못해 적용하지 않았습니다",
        ErrorCode::ConfigSaveUnknown => {
            "저장되었는지 알 수 없습니다(끄기·삭제·잊기·폐기는 지금 적용됨). 목록으로 다시 확인하세요"
        }
        ErrorCode::RoomRunning => {
            "그 방의 CLI가 실행 중이라 기록을 지우지 않았습니다. 먼저 종료하세요"
        }
        ErrorCode::WrongPassphrase => {
            "백업 암호가 다르거나 파일이 바뀌었거나 손상되었습니다(둘은 구별되지 않습니다). 아무것도 바꾸지 않았습니다"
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
        OkResult::PcActivity(_) => "활동 현황을 읽었습니다.".to_owned(),
        OkResult::Retention(_) => "보관 기간을 읽었습니다.".to_owned(),
        OkResult::DesktopVm(_) => "VM 자동 끄기 설정을 읽었습니다.".to_owned(),
        OkResult::ServerKeys(_) => "서버 키 정보를 읽었습니다.".to_owned(),
        OkResult::AiSettings(_) => "AI 루트 폴더 설정을 읽었습니다.".to_owned(),
        OkResult::AiRootReview(r) => format!(
            "아직 저장되지 않았습니다. 이 폴더로 바꾸면 실행 중인 레인 {}개가 모두 끝납니다. 확인 문구로 \"{}\" 입력이 필요합니다.",
            r.running_lanes,
            r.word.as_str()
        ),
        OkResult::AiRootRefused(r) => ai_root_refusal(r.reason, r.forbidden),
        OkResult::ExecModelReview(r) => format!(
            "아직 바뀐 것은 없습니다. 모델·작업 폴더 방식이 바뀌면 이 프로필의 승인 대기와 AI 세션이 끝납니다. 확인 문구로 \"{}\" 입력이 필요합니다.",
            r.word.as_str()
        ),
        OkResult::AiModelCatalog(_) => {
            "모델 정보를 읽었습니다(확인되지 않은 값입니다. 모델 이름은 직접 입력하세요)."
                .to_owned()
        }
        OkResult::AiParticipants(_) => "AI 에이전트 목록을 읽었습니다.".to_owned(),
        OkResult::AiProjects(_) => "프로젝트 폴더 목록을 읽었습니다.".to_owned(),
        // S5b shows the review itself (items, measured file, the word to type).
        OkResult::ExecProfileReview(r) => format!(
            "아직 바뀐 것은 없습니다. 내용을 확인한 뒤 확인 문구로 \"{}\" 입력이 필요합니다.",
            r.word.as_str()
        ),
        OkResult::McpStatus(_) => "MCP 연결 상태를 읽었습니다.".to_owned(),
        OkResult::McpDetected(d) => mcp_detected_summary(d),
        // Also the answer to an `mcpApply` without a matching confirmation.
        OkResult::McpPreview(_) => MCP_PREVIEW_AGAIN.to_owned(),
        OkResult::McpManual(m) => mcp_manual_line(m),
        OkResult::McpRefused(r) => mcp_refused_line(r.reason),
        OkResult::McpReview(r) => format!(
            "아직 바뀐 것은 없습니다. 내용을 확인한 뒤 확인 문구로 \"{}\" 입력이 필요합니다.",
            safe_name(r.word.as_str())
        ),
        // P4e: the AI talk group's schedules.
        OkResult::ScheduleList(_) => "AI 예약 목록을 읽었습니다.".to_owned(),
        OkResult::BrowserSiteList(_) => "저장된 로그인 목록을 읽었습니다(값은 보이지 않습니다).".to_owned(),
        OkResult::ScheduleRefused(r) => format!(
            "Bridge가 이 작업을 실행하지 않았습니다(바뀐 것 없음): {} ({})",
            schedule_refusal(r.reason),
            safe_name(r.schedule_id.as_str())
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
            "네트워크 설정을 저장했습니다(같은 네트워크 접속: {}, 인터넷 접속: {}). Bridge를 다시 시작해야 적용됩니다",
            if n.lan_access { "켬" } else { "끔" },
            if n.external_access { "켬" } else { "끔" }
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
        ConfigDone::SshKeyReplaced(k) => format!(
            "SSH 키를 바꿨습니다: {} ({}, {}). 이 키를 쓰던 원격 세션은 끝났고, 원격 서버의 authorized_keys에 새 공개키를 넣어야 합니다",
            k.key_id.as_str(),
            k.algorithm.as_str(),
            k.fingerprint.as_str()
        ),
        ConfigDone::CliSessionsEnded(c) => format!(
            "AI CLI {}개를 종료했습니다. 방은 그대로이며 다시 시작할 수 있습니다",
            c.count
        ),
        ConfigDone::RetentionSaved(r) => format!(
            "보관 기간을 저장했습니다({}). 다음 정리(1시간 이내)부터 적용됩니다",
            retention_summary(r)
        ),
        ConfigDone::DesktopVmSaved(d) => format!(
            "VM 자동 끄기를 저장했습니다({}). 바로 적용됩니다",
            desktop_idle_label(d.idle_off_minutes)
        ),
        ConfigDone::HistoryCleared(r) => format!(
            "방 {}의 대화 기록을 지웠습니다. 감사 기록에 남았습니다",
            r.room_id.as_str()
        ),
        ConfigDone::ServerCertRenewed(c) => format!(
            "서버 인증서를 갱신했습니다(만료일 {}). 같은 키라서 휴대폰은 그대로 연결됩니다",
            unix_day(c.not_after)
        ),
        ConfigDone::ServerKeyPrepared(n) => format!(
            "다음 서버 키를 준비했습니다: {}. 휴대폰이 다음에 연결할 때 알립니다. {}까지 교체하세요",
            n.fingerprint.as_str(),
            unix_day(n.activate_by)
        ),
        ConfigDone::ServerKeyCancelled(k) => {
            format!("준비한 서버 키를 취소했습니다: {}", k.fingerprint.as_str())
        }
        ConfigDone::ServerKeyActivated(k) => format!(
            "서버 키를 교체했습니다. 새 서버 키: {}. 모든 연결이 끊겼고, 새 키를 확인하지 않은 휴대폰은 다시 페어링해야 합니다",
            k.fingerprint.as_str()
        ),
        ConfigDone::DeviceCaReplaced(c) => format!(
            "기기 CA를 새로 만들었습니다. 기기 {}대를 폐기했고 모든 연결이 끊겼습니다. 새 서버 키: {}. 모든 휴대폰을 다시 페어링하세요",
            c.revoked,
            c.fingerprint.as_str()
        ),
        ConfigDone::ProfileSensitiveSaved(p) => format!(
            "민감한 열 이름을 저장했습니다: 프로필 {}. 이 프로필의 열린 세션과 대기 중인 승인은 끝났습니다",
            p.profile_id.as_str()
        ),
        ConfigDone::BackupCreated(b) => format!(
            "백업 파일을 만들었습니다(프로필 {}개, SSH 키 {}개). 파일의 SHA-256: {}. 암호는 저장하지 않았습니다. 암호가 맞게 걸렸는지 `backup verify`로 확인하세요",
            b.profiles.as_slice().len(),
            b.ssh_keys.as_slice().len(),
            b.sha256.as_str()
        ),
        ConfigDone::BackupInspected(b) => backup_summary_lines(b).join("\n"),
        ConfigDone::AiSettingsSaved(a) => {
            if a.root_changed {
                format!(
                    "AI 루트 폴더를 저장했습니다(버전 {}). 실행 중이던 레인 {}개를 끝냈습니다",
                    a.revision.get(),
                    a.lanes_ended
                )
            } else {
                format!("AI 루트 폴더는 그대로입니다(버전 {})", a.revision.get())
            }
        }
        ConfigDone::ExecProfileAgentSaved(p) => format!(
            "에이전트 정보(핸들, 종류, 아이콘)를 바꿨습니다: {}. 승인과 세션은 그대로입니다",
            p.profile_id.as_str()
        ),
        ConfigDone::ExecProfileModelSaved(p) => format!(
            "에이전트의 모델·작업 폴더 방식을 바꿨습니다: {}. 이 프로필의 승인 대기와 AI 세션은 끝났습니다",
            p.profile_id.as_str()
        ),
        ConfigDone::AiAgentIconSaved(i) => format!(
            "에이전트 아이콘을 바꿨습니다: {} ({})",
            i.profile_id.as_str(),
            i.icon.as_str()
        ),
        ConfigDone::ExecProfileModelSavedSwitchesOff(s) => format!(
            "프로필은 저장됨, 기능 스위치는 켜지지 않음: {} (켜지지 않은 스위치: {}). MCP 화면에서 그 스위치를 켜거나, 같은 에이전트에서 ‘브라우저 켜기…’로 다시 저장하세요(다시 ‘재승인’을 묻습니다)",
            s.profile_id.as_str(),
            s.features_off
                .as_slice()
                .iter()
                .map(|f| format!("{}({})", mcp_feature_name(*f), f.as_str()))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        ConfigDone::AiAgentIconCleared(p) => {
            format!("에이전트 아이콘을 지웠습니다: {}", p.profile_id.as_str())
        }
        ConfigDone::McpFeatureSaved(f) => format!(
            "기능 스위치를 저장했습니다: {} {} (버전 {})",
            mcp_feature_name(f.feature),
            if f.on { "켬" } else { "끔" },
            f.revision.get()
        ),
        ConfigDone::McpPortSaved(p) => format!(
            "MCP 포트를 저장했습니다: {} (버전 {}). 다른 포트로 바꿔 열지는 않습니다",
            p.port,
            p.revision.get()
        ),
        ConfigDone::CliVerifiedSaved(v) => format!(
            "직접 확인한 버전에 더했습니다: {} {} (버전 {})",
            mcp_adapter_name(v.adapter),
            safe_name(v.version.as_str()),
            v.revision.get()
        ),
        ConfigDone::CliVerifiedRemoved(v) => format!(
            "직접 확인한 버전에서 뺐습니다: {} {} (버전 {}). 이 버전에는 Bridge가 설정 파일을 고치지 않습니다",
            mcp_adapter_name(v.adapter),
            safe_name(v.version.as_str()),
            v.revision.get()
        ),
        ConfigDone::McpApplied(w) => {
            mcp_written_line("CLI 설정 파일에 Bridge 항목을 넣었습니다", w)
        }
        ConfigDone::McpRemoved(w) => {
            mcp_written_line("CLI 설정 파일에서 Bridge가 쓴 항목을 지웠습니다", w)
        }
        ConfigDone::McpRestored(w) => mcp_written_line(
            "CLI 설정 파일을 Bridge가 마지막으로 쓰기 전으로 되돌렸습니다(되돌리기 전 파일도 백업함)",
            w,
        ),
        // Never the value: the desktop shows it once in its own window.
        ConfigDone::McpStaticTokenIssued(i) => format!(
            "조회용 토큰을 발급했습니다: {}. 값은 따로 열린 창에서 한 번만 보여 주며, Bridge와 이 PC 화면은 값을 보관하지 않습니다",
            safe_name(i.profile_id.as_str())
        ),
        ConfigDone::McpStaticTokenRevoked(p) => format!(
            "조회용 토큰을 폐기했습니다: {}. 그 토큰으로는 더 이상 접속할 수 없습니다",
            safe_name(p.profile_id.as_str())
        ),
        // P4e: the AI talk group's schedules (audited as `scheduleChanged`).
        ConfigDone::SchedulePaused(c) => format!(
            "예약을 일시정지했습니다: {}. 다시 시작할 때까지 실행되지 않습니다",
            safe_name(c.schedule_id.as_str())
        ),
        ConfigDone::ScheduleResumed(c) => format!(
            "예약을 다시 시작했습니다: {}. 다음 실행 시각부터 실행됩니다",
            safe_name(c.schedule_id.as_str())
        ),
        ConfigDone::ScheduleDeleted(c) => format!(
            "예약을 삭제했습니다: {}. 더 이상 실행되지 않습니다",
            safe_name(c.schedule_id.as_str())
        ),
        ConfigDone::BrowserSiteAdded(c) => format!(
            "로그인을 저장했습니다: {} (처음 쓸 때 휴대폰 승인이 필요합니다)",
            safe_name(c.site_id.as_str())
        ),
        ConfigDone::BrowserSiteEdited(c) => format!(
            "로그인을 바꿨습니다: {} (판 {})",
            safe_name(c.site_id.as_str()),
            c.revision
        ),
        ConfigDone::BrowserSiteRemoved(r) => format!(
            "로그인을 삭제했습니다: {}",
            safe_name(r.site_id.as_str())
        ),
        ConfigDone::BrowserApprovalRevoked(r) => format!(
            "로그인 사용 승인을 취소했습니다: {}",
            safe_name(r.approval_id.as_str())
        ),
        ConfigDone::BackupRestored(r) => format!(
            "백업을 복원했습니다: 프로필 {}개와 SSH 키 {}개를 더했고, 이미 같은 내용이 있던 {}개는 그대로 두었습니다. 복원한 프로필의 SSH 호스트 키는 처음 접속할 때 PC에서 다시 승인해야 합니다",
            r.profiles, r.ssh_keys, r.skipped
        ),
        ConfigDone::DevicePermissionSet(p) => format!(
            "기기 {}의 {} 권한을 {}. 연결 중인 휴대폰에도 다음 요청부터 적용됩니다",
            p.device_id,
            match p.permission {
                GrantablePermission::RoomCreate => "방 만들기",
                GrantablePermission::BrowserCredential => "로그인 승인",
            },
            if p.granted {
                "주었습니다"
            } else {
                "뺐습니다"
            }
        ),
    };
    // Opening a backup file writes nothing: no save to report.
    if matches!(s.change, ConfigDone::BackupInspected(_)) {
        return what;
    }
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

/// [`Warning::StopNotFinished`]: the session closed after the owner's stop, but the process
/// wasn't seen to end within `STOP_EXIT_GRACE`.
pub const STOP_NOT_FINISHED: &str = "Bridge가 아직 끝나지 않았습니다. 종료 요청 뒤 연결은 닫혔지만, 프로세스가 끝났다는 확인이 없습니다. 종료가 멈춰 있을 수 있습니다. 긴급 차단은 그대로 쓸 수 있습니다. 이 PC에 agettalk-bridge 프로세스가 남아 있는지 확인하세요.";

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
        Warning::StopNotFinished => STOP_NOT_FINISHED.to_owned(),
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

pub const EXTERNAL_ACCESS: &str =
    "네트워크 화면에서 켜고 끕니다(기본 꺼짐). 지금 상태와 접속 주소는 네트워크 화면에 나옵니다.";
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
        Some(Permission::BrowserCredential) => "로그인 승인",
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

/// When the device was last seen connected (J1).
pub fn last_seen(d: &Device) -> String {
    match &d.last_seen {
        LastSeen::NotRecorded(_) => "마지막 접속 기록 없음".to_owned(),
        LastSeen::At(a) => format!("마지막 접속 {}", unix_time(a.at)),
    }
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
        // Stored names without a wire name of their own (PC admin additions).
        None => match e.wire() {
            // SSH/DB rooms and approvals from the phone (S5-2). `remoteDenied` is also a refused
            // approval signature (`approval.sign code=...` in its detail).
            "configChanged" => "SSH·DB 설정 변경(PC)",
            "roomCreated" => "SSH·DB 방 만듦",
            "remoteConnect" => "원격 접속(SSH·DB)",
            "remoteCommand" => "원격 명령 실행",
            "remoteDenied" => "원격 요청 거부",
            "roomDeleted" => "SSH·DB 방 지움",
            // AI CLI rooms (schema 5).
            "execProfileCreated" => "실행 프로필 등록",
            "execProfileUpdated" => "실행 프로필 변경",
            "execProfileApproved" => "실행 프로필 다시 승인",
            "execProfileDisabled" => "실행 프로필 사용 중지",
            "execIdentityMismatch" => "실행 파일 확인 불일치",
            "aiRoomCreated" => "AI 방 만듦",
            "aiRoomStarted" => "AI 방 시작",
            "aiRoomEnded" => "AI 방 종료",
            "leaseTakeover" => "AI 방 조작권 가져옴",
            "aiApproval" => "AI CLI 질문에 답함",
            "historyOrphanCleared" => "주인 없는 대화 기록 정리",
            "deviceCertRenewed" => "기기 인증서 갱신",
            "connectionRefused" => "연결 거부(인증 실패)",
            "historyCleared" => "대화 기록 지움(PC)",
            "cliSessionsEnded" => "CLI 세션 모두 종료(PC)",
            "serverCertRenewed" => "서버 인증서 갱신",
            "serverKeyPrepared" => "다음 서버 키 준비",
            "serverKeyCancelled" => "다음 서버 키 취소",
            "serverKeyReplaced" => "서버 키 교체",
            "deviceCaReplaced" => "기기 CA 교체(모든 기기 폐기)",
            "retentionPruned" => "오래된 감사 기록 정리(보존 기간)",
            // AI talk group (G5). The detail never has the folder path.
            "aiSettingsChanged" => "AI 루트 폴더 변경",
            "aiGroupParticipantChanged" => "AI 그룹 참여 변경",
            // MCP connection on the PC (P3g2). The detail never has a path or a token.
            "mcpFeatureChanged" => "MCP 기능 스위치 변경",
            "mcpSettingsChanged" => "MCP 포트 변경",
            "cliVerifiedChanged" => "직접 확인한 CLI 버전 변경",
            "mcpRegistrationChanged" => "CLI 설정 파일의 MCP 항목 변경(적용·제거·복원)",
            "mcpStaticTokenChanged" => "MCP 읽기 토큰 발급·폐기",
            // AI talk group schedules on the PC (P4e). The detail never has the instruction.
            "scheduleChanged" => "예약 작업 변경(일시정지·재개·삭제)",
            // Phone attachments (design `attachments.md` §5.2): ids, kind, size and digest only.
            "attachPlaced" => "휴대폰 첨부를 방 폴더에 저장",
            "browserCredentialFill" => "저장된 로그인 입력(에이전트 브라우저·데스크톱 VM)",
            "browserCredentialApproval" => "저장된 로그인 사용 승인·취소",
            "browserRemoteControl" => "휴대폰에서 에이전트 브라우저 직접 조작 시작·끝",
            _ => "알 수 없는 사건",
        },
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

/// The hover of the Bridge switch while it is on: what turning it off does.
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
/// A list not read while no Bridge session is open: nothing is asked, so never "읽는 중".
pub const CONFIG_NEEDS_BRIDGE: &str = "Bridge가 켜져 있을 때 읽을 수 있습니다.";
/// A list whose newest read failed: it isn't read again until the owner asks.
pub const CONFIG_READ_AGAIN: &str = "읽지 못했습니다. 위의 \"다시 읽기\"를 누르면 다시 읽습니다.";

/// What a list without rows says: `connected` is a Bridge session, `problem` a failed newest
/// read (shown above it). "읽는 중" only when a read can be on its way.
pub fn config_not_read(connected: bool, problem: bool) -> &'static str {
    match (connected, problem) {
        (false, _) => CONFIG_NEEDS_BRIDGE,
        (true, true) => CONFIG_READ_AGAIN,
        (true, false) => CONFIG_LOADING,
    }
}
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
        ConfigScreen::Activity => "활동 현황",
        ConfigScreen::Retention => "보관 기간",
        ConfigScreen::DesktopVm => "VM 자동 끄기 설정",
        ConfigScreen::ServerKeys => "서버 키",
        ConfigScreen::AiChat => "AI 채팅 설정",
        ConfigScreen::AiSettings => "AI 루트 폴더 설정",
        ConfigScreen::AiProjects => "프로젝트 폴더 목록",
        ConfigScreen::AiParticipants => "AI 에이전트 목록",
        ConfigScreen::AiModels => "모델 정보",
        ConfigScreen::Mcp => "MCP 연결 상태",
        ConfigScreen::McpDetect => "버전 감지 결과",
        ConfigScreen::McpPreview => "설정 미리보기",
        ConfigScreen::Schedules => "AI 예약 목록",
        ConfigScreen::BrowserSites => "저장된 로그인 목록",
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
        (ConfigScreen::AiChat, ChangeOutcome::NotRun(Refusal::Error(code))) => {
            match ai_root_error(*code) {
                Some(why) => format!("Bridge가 이 작업을 실행하지 않았습니다: {why}"),
                None => change_outcome(o),
            }
        }
        (ConfigScreen::Mcp, ChangeOutcome::NotRun(Refusal::Error(code))) => {
            match mcp_error(*code) {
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
pub const KEY_REPLACE_PROMPT: &str = "바꾸려면 키 ID 전체를 입력하세요:";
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
        if k.in_use {
            format!(
                " · 사용 중(프로필 {}개)",
                k.profiles.as_slice().len() as u64 + u64::from(k.profiles_omitted)
            )
        } else {
            String::new()
        }
    )
}

pub fn key_import_lines(k: &SshKeyImport) -> Vec<String> {
    vec![
        format!("이름: {}", quoted_name(&safe_name(k.name.as_str()))),
        format!("PC의 키 파일: {}", safe_name(k.path.as_str())),
        KEY_IMPORT_NOTE.to_owned(),
    ]
}

pub fn key_remove_lines(k: &SshKeyView) -> Vec<String> {
    let mut lines = vec![format!("지울 키: {}", safe_name(k.key_id.as_str()))];
    lines.extend(key_impact_lines(k));
    lines.push(KEY_REMOVE_NOTE.to_owned());
    lines
}

/// What a key's removal or replacement touches (L4): the profiles that name it and the remote
/// sessions that end.
pub fn key_impact_lines(k: &SshKeyView) -> Vec<String> {
    let mut lines = Vec::new();
    if k.profiles.as_slice().is_empty() {
        lines.push("이 키를 쓰는 활성 프로필: 없음".to_owned());
    } else {
        let ids: Vec<String> = k
            .profiles
            .as_slice()
            .iter()
            .map(|p| safe_name(p.as_str()))
            .collect();
        let more = if k.profiles_omitted > 0 {
            format!(" 외 {}개", k.profiles_omitted)
        } else {
            String::new()
        };
        lines.push(format!(
            "이 키를 쓰는 활성 프로필: {}{more}",
            ids.join(", ")
        ));
    }
    lines.push(format!("끝나는 원격 세션: {}개", k.active_sessions));
    lines
}

pub fn key_replace_lines(k: &SshKeyView, path: &bridge_admin::proto::PcPath) -> Vec<String> {
    let mut lines = vec![
        format!(
            "바꿀 키: {} · {}",
            safe_name(k.key_id.as_str()),
            quoted_name(&safe_name(k.name.as_str()))
        ),
        format!("지금 지문: {}", safe_name(k.fingerprint.as_str())),
        format!("PC의 새 키 파일: {}", safe_name(path.as_str())),
    ];
    lines.extend(key_impact_lines(k));
    lines.push(KEY_IMPORT_NOTE.to_owned());
    lines
}

pub fn key_sessions_end(n: u32) -> String {
    format!("이 키를 쓰는 원격 세션 {n}개가 바로 끝납니다.")
}

pub fn key_replace_warnings(k: &SshKeyView) -> Vec<String> {
    let mut out = vec![
        "키를 바꾸면 지문이 바뀝니다. 원격 서버의 authorized_keys에 새 공개키를 넣어야 접속됩니다."
            .to_owned(),
        "옛 키로 받은 승인은 새 키에 쓰이지 않습니다.".to_owned(),
    ];
    if k.active_sessions > 0 {
        out.push(key_sessions_end(k.active_sessions));
    }
    out
}

// ------------------------------------------------------------------ activity (J2, J3, J4, B5, H4)

pub const CLI_END_ALL_PROMPT: &str = "모든 AI CLI를 종료하려면 \"모두 종료\"를 입력하세요:";
pub const CLI_END_ALL_WARNING: &str = "실행 중인 모든 AI CLI 프로세스를 바로 끝냅니다. 저장 안 된 CLI 작업은 잃을 수 있습니다. 긴급 차단과는 다르며 기기 접속은 그대로입니다.";
pub const HISTORY_CLEAR_PROMPT: &str = "기록을 지우려면 \"기록 삭제\"를 입력하세요:";
pub const HISTORY_CLEAR_WARNING: &str =
    "이 PC와 휴대폰에서 이 방의 대화 기록이 모두 사라지며 되돌릴 수 없습니다.";
pub const HISTORY_CLEAR_RUNNING: &str =
    "CLI가 실행 중인 방의 기록은 지울 수 없습니다. 먼저 CLI를 종료하세요.";
pub const RETENTION_PROMPT: &str = "보관 기간을 줄이려면 yes를 입력하세요:";
pub const RETENTION_SHORTER_WARNING: &str =
    "보관 기간보다 오래된 기록은 다음 정리(1시간 이내) 때 지워지며 되돌릴 수 없습니다.";
pub const RETENTION_NOTE: &str =
    "비워 두면 기본값입니다(크기·개수 한도만, 기간으로는 지우지 않음).";

pub fn cli_end_all_lines(running: usize) -> Vec<String> {
    vec![
        format!("실행 중인 AI CLI: {running}개 (목록을 읽은 때 기준)"),
        "방과 기록은 남고, 휴대폰에서 다시 시작할 수 있습니다.".to_owned(),
        "감사 기록에 먼저 남긴 뒤 종료합니다.".to_owned(),
    ]
}

pub fn history_clear_lines(room: &RoomId, name: &str) -> Vec<String> {
    vec![
        format!(
            "방: {} · {}",
            quoted_name(&safe_name(name)),
            safe_name(room.as_str())
        ),
        "감사 기록에 '대화 기록 지움(PC)'으로 남습니다.".to_owned(),
    ]
}

// ------------------------------------------------------------------ sensitive columns and backup (L8, L5)

pub const SENSITIVE_YES_PROMPT: &str = "민감한 열 이름을 저장하려면 yes를 입력하세요:";
pub const SENSITIVE_WARNING: [&str; 3] = [
    "이름이 맞는 열의 값은 Bridge가 휴대폰으로 보내기 전에 가립니다. SQL 문장에 그 이름이 나오면 결과의 모든 열을 가립니다.",
    "보안 경계가 아닙니다: 뷰·별칭처럼 이름을 바꾸는 SQL은 가리지 못합니다. 읽을 수 없게 하려면 DB 계정의 권한으로 막으세요.",
    "저장하면 이 프로필의 열린 세션과 대기 중인 승인이 끝납니다. 이름을 더하는 것은 긴급 차단 중에도 되고, 빼는 것은 되지 않습니다.",
];
pub const BACKUP_PASSPHRASE_PROMPT: &str = "백업 암호(12자 이상, 화면에 표시되지 않음):";
pub const BACKUP_PASSPHRASE_AGAIN_PROMPT: &str = "백업 암호를 한 번 더 입력하세요:";
pub const BACKUP_PASSPHRASE_DIFFERENT: &str =
    "두 번 입력한 암호가 다릅니다. 아무것도 만들지 않았습니다.";
pub const BACKUP_RESTORE_PROMPT: &str = "복원하려면 \"백업 복원\"을 입력하세요:";
/// What is and is not in a backup (shown with every backup dialog).
pub const BACKUP_CONTENT_NOTE: [&str; 3] = [
    "백업에 들어가는 것: 사용 중인 접속 프로필과 암호화된 SSH 키 파일뿐입니다(키 파일은 암호화된 그대로).",
    "들어가지 않는 것: 비밀번호, 등록된 휴대폰(기기), 승인 키, 감사 기록, 신뢰한 호스트 키, 방.",
    "암호는 이 PC에 저장하지 않습니다. 잃어버리면 백업을 열 수 없고 되살릴 방법이 없습니다.",
];
pub const BACKUP_RESTORE_WARNING: [&str; 3] = [
    "복원은 없는 프로필과 키를 더하기만 합니다. 같은 ID에 내용이 다른 항목이 있으면 아무것도 복원하지 않습니다.",
    "복원한 프로필의 SSH 호스트 키는 신뢰한 적이 없는 상태입니다. 처음 접속할 때 PC에서 호스트 키를 다시 승인해야 합니다.",
    "비밀번호, 휴대폰(기기), 승인 키, 감사 기록은 백업에 없으므로 복원되지 않습니다. 휴대폰은 다시 페어링하고 승인 키는 다시 승인해야 합니다.",
];

// The backup screen (L5): the file's path, the three buttons, what was last looked at.
pub const BACKUP_TITLE: &str = "암호화된 백업";
pub const BACKUP_PATH_LABEL: &str = "백업 파일(이 PC의 절대 경로)";
pub const BACKUP_PASSPHRASE_NOTE: &str = "암호는 버튼을 누르면 나오는 확인 창에서 입력합니다. 화면에 표시되지 않고, 쓴 뒤에 바로 지우며, 어디에도 기록하거나 저장하지 않습니다.";
pub const BACKUP_CREATE_BUTTON: &str = "백업 만들기…";
pub const BACKUP_INSPECT_BUTTON: &str = "파일 검사…";
pub const BACKUP_RESTORE_BUTTON: &str = "복원…";
pub const BACKUP_LOCKED_NOTE: &str = "긴급 차단 중에는 백업 만들기와 복원을 할 수 없습니다. 파일 검사는 됩니다. 차단을 해제한 뒤 다시 하세요.";
pub const BACKUP_RESTORE_NEEDS_INSPECT: &str = "복원하려면 먼저 같은 파일을 ‘파일 검사’로 열어 내용과 SHA-256을 확인하세요. 복원은 검사한 그 파일에만 합니다.";
pub const BACKUP_RESTORE_OTHER_FILE: &str =
    "마지막으로 검사한 파일과 경로가 다릅니다. 이 파일을 먼저 ‘파일 검사’로 확인하세요.";
pub const BACKUP_INSPECTED_TITLE: &str = "마지막으로 검사한 백업(복원은 이 내용에만 합니다)";

pub fn sensitive_too_many() -> String {
    format!(
        "민감한 열 이름은 {}개까지입니다.",
        bridge_admin::proto::SENSITIVE_PATTERNS_MAX
    )
}

pub fn sensitive_unusable(w: &str) -> String {
    format!(
        "민감한 열 이름으로 쓸 수 없습니다: {} (영문 소문자·숫자·_ $ #와 *만, 64자까지, *만으로 된 것과 **는 안 됨)",
        safe_name(w)
    )
}

pub fn sensitive_lines(
    profile: &ProfileId,
    patterns: &[bridge_admin::proto::SensitivePattern],
) -> Vec<String> {
    let shown = if patterns.is_empty() {
        "(없음: 가리는 열이 없어집니다)".to_owned()
    } else {
        patterns
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect::<Vec<_>>()
            .join(", ")
    };
    vec![
        format!("프로필: {}", safe_name(profile.as_str())),
        format!("민감한 열 이름: {shown}"),
    ]
}

pub fn backup_create_lines(path: &bridge_admin::proto::PcPath) -> Vec<String> {
    vec![
        format!("새 백업 파일: {}", safe_name(path.as_str())),
        "이미 있는 파일이면 만들지 않습니다. 파일은 이 PC 사용자만 읽을 수 있게 만듭니다."
            .to_owned(),
        "감사 기록에 '백업 만들기'가 먼저 남습니다.".to_owned(),
    ]
}

pub fn backup_inspect_lines(path: &bridge_admin::proto::PcPath) -> Vec<String> {
    vec![
        format!("백업 파일: {}", safe_name(path.as_str())),
        "열어서 내용만 보여 줍니다. 아무것도 바꾸지 않습니다.".to_owned(),
    ]
}

/// What a backup file holds and its SHA-256 (the restore is for exactly this file).
pub fn backup_summary_lines(b: &bridge_admin::proto::BackupSummaryView) -> Vec<String> {
    let mut lines = vec![
        format!("만든 때: {}", safe_name(b.created_at.as_str())),
        format!("파일의 SHA-256: {}", b.sha256.as_str()),
        format!("접속 프로필 {}개", b.profiles.as_slice().len()),
    ];
    for p in b.profiles.as_slice() {
        lines.push(format!(
            "  {} · {} · {}",
            safe_name(p.profile_id.as_str()),
            match p.kind {
                bridge_admin::proto::ProfileKind::Ssh => "SSH",
                bridge_admin::proto::ProfileKind::Db => "DB",
            },
            match p.env_label {
                bridge_admin::proto::EnvLabel::Prod => "운영",
                bridge_admin::proto::EnvLabel::Dev => "개발",
            }
        ));
    }
    lines.push(format!(
        "SSH 키 {}개(암호화된 채로)",
        b.ssh_keys.as_slice().len()
    ));
    for k in b.ssh_keys.as_slice() {
        lines.push(format!(
            "  {} · {} · {}",
            safe_name(k.key_id.as_str()),
            quoted_name(&safe_name(k.name.as_str())),
            safe_name(k.fingerprint.as_str())
        ));
    }
    lines
}

pub fn backup_restore_lines(
    path: &bridge_admin::proto::PcPath,
    b: &bridge_admin::proto::BackupSummaryView,
) -> Vec<String> {
    let mut lines = vec![format!("복원할 파일: {}", safe_name(path.as_str()))];
    lines.extend(backup_summary_lines(b));
    lines.push(
        "이 SHA-256의 파일만 복원합니다. 그사이 파일이 바뀌었으면 아무것도 복원하지 않습니다."
            .to_owned(),
    );
    lines
}

fn days_text(d: Option<u32>) -> String {
    d.map_or_else(|| "기본값".to_owned(), |d| format!("{d}일"))
}

/// One line: the history and the audit retention.
pub fn retention_summary(r: &bridge_admin::proto::RetentionSpec) -> String {
    format!(
        "대화 기록 {} · 감사 기록 {}",
        days_text(r.history_days),
        days_text(r.audit_days)
    )
}

pub fn retention_lines(
    old: Option<&bridge_admin::proto::RetentionSpec>,
    new: &bridge_admin::proto::RetentionSpec,
) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(old) = old {
        lines.push(format!("지금: {}", retention_summary(old)));
    }
    lines.push(format!("저장할 값: {}", retention_summary(new)));
    lines.push(RETENTION_NOTE.to_owned());
    lines
}

pub fn retention_days_unusable(t: &str) -> String {
    format!(
        "보관 기간은 {}~{}일 사이 숫자로 입력하세요(비우면 기본값): {}",
        bridge_admin::proto::RETENTION_DAYS_MIN,
        bridge_admin::proto::RETENTION_DAYS_MAX,
        safe_name(t)
    )
}

/// The desktop VM's idle time as the screen shows it.
pub fn desktop_idle_label(minutes: Option<u32>) -> String {
    match minutes {
        None => "끄지 않음".to_owned(),
        Some(m) if m >= 60 && m % 60 == 0 => format!("{}시간", m / 60),
        Some(m) => format!("{m}분"),
    }
}

/// Under the choice: what the time means.
pub const DESKTOP_IDLE_NOTE: &str = "에이전트·휴대폰·VM 창 어느 쪽도 쓰지 않은 시간이 이만큼 지나면 VM을 끕니다. 마지막으로 쓴 때부터 셉니다.";

pub fn desktop_vm_lines(
    old: Option<&bridge_admin::proto::DesktopVmSpec>,
    new: &bridge_admin::proto::DesktopVmSpec,
) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(old) = old {
        lines.push(format!(
            "지금: {}",
            desktop_idle_label(old.idle_off_minutes)
        ));
    }
    lines.push(format!(
        "바꿀 값: {}",
        desktop_idle_label(new.idle_off_minutes)
    ));
    lines.push(DESKTOP_IDLE_NOTE.to_owned());
    lines
}

pub fn failure_reason(r: bridge_admin::proto::ConnectionFailureReason) -> &'static str {
    use bridge_admin::proto::ConnectionFailureReason as F;
    match r {
        F::Tls => "TLS 실패(인증서 없음·다른 인증서)",
        F::TlsTimeout => "TLS 시간 초과",
        F::Revoked => "폐기된 기기",
        F::Expired => "만료된 인증서",
        F::UnknownDevice => "등록되지 않은 기기",
    }
}

/// One refused connection: when, why, from where, how many in a row.
pub fn failure_line(f: &bridge_admin::proto::ConnectionFailureView) -> String {
    let count = f.count.get();
    format!(
        "{} · {} · {}{}",
        unix_time(f.at),
        failure_reason(f.reason),
        safe_name(f.source.as_str()),
        if count > 1 {
            format!(" · {count}회")
        } else {
            String::new()
        }
    )
}

pub fn failure_totals_line(t: &bridge_admin::proto::ConnectionFailureTotals) -> String {
    format!(
        "시작 후 거부: TLS {} · 시간 초과 {} · 폐기 {} · 만료 {} · 미등록 {}",
        t.tls.get(),
        t.tls_timeout.get(),
        t.revoked.get(),
        t.expired.get(),
        t.unknown_device.get()
    )
}

pub fn ai_phase(p: bridge_admin::proto::AiRoomPhase) -> &'static str {
    use bridge_admin::proto::AiRoomPhase as A;
    match p {
        A::Validating => "확인 중",
        A::Starting => "시작 중",
        A::AwaitingReady => "준비 대기",
        A::Active => "실행 중",
        A::Ended => "종료됨",
        A::Interrupted => "중단됨(재시작 후)",
        A::Failed => "시작 실패",
    }
}

/// One AI room: name, profile, phase and since when, waiting approvals, control. No output.
pub fn ai_room_line(r: &bridge_admin::proto::AiRoomActivity) -> String {
    let profile = r.profile_name.as_ref().map_or_else(
        || format!("프로필 {} (없음)", short_id(r.profile_id.as_str())),
        |n| quoted_name(&safe_name(n.as_str())),
    );
    let since = if r.since.seconds().is_some() {
        format!(" · {}부터", unix_time(r.since))
    } else {
        String::new()
    };
    let lease = r.lease_holder.map_or_else(String::new, |d| {
        format!(" · 조작 기기 {}", short_id(&d.to_string()))
    });
    format!(
        "{} · {} · {}{} · 승인 대기 {}{}",
        quoted_name(&safe_name(r.name.as_str())),
        profile,
        ai_phase(r.phase),
        since,
        r.pending_approvals,
        lease
    )
}

pub fn ai_omitted_line(n: u32) -> String {
    format!("표시하지 못한 방 {n}개")
}

pub const AI_OFF: &str = "이 Bridge에서는 AI 방이 꺼져 있습니다.";
pub const NO_FAILURES: &str = "시작 후 거부된 연결이 없습니다.";
pub const ACTIVITY_NOTE: &str =
    "메모리에서 읽은 현황입니다. 출력·메시지·프로세스 번호는 보이지 않습니다.";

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

/// The words of the global bar's Bridge switch: one place that starts and stops it.
pub const POWER_ON: &str = "Bridge 켜짐";
pub const POWER_OFF: &str = "Bridge 꺼짐";
/// Off as far as this window can tell: no session, and the owner didn't stop it.
pub const POWER_NOT_CONNECTED: &str = "Bridge 연결 안 됨";
pub const POWER_STARTING: &str = "Bridge 켜는 중…";
pub const POWER_STOPPING: &str = "Bridge 끄는 중…";
/// Connected to something this window can't vouch for: neither start nor stop.
pub const POWER_UNKNOWN: &str = "Bridge 확인 필요";
/// The hover of the switch while it is off.
pub const START_NOTE: &str =
    "이 PC에서 Bridge를 시작합니다. 이 창을 닫아도 Bridge는 계속 실행됩니다.";
/// The inline confirmation's button, and its cancel is [`CANCEL`].
pub const STOP_CONFIRM: &str = "끄기";

/// What turning the Bridge off cuts, for the inline confirmation. Only the parts that are more
/// than zero; a count that is not known (`None`) asks too, because it may be more than zero.
/// `None` only when every count is known and zero.
pub fn stop_cuts(devices: Option<u32>, running: Option<u64>, ai_rooms: Option<usize>) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(n @ 1..) = devices {
        parts.push(format!("연결된 기기 {n}대"));
    }
    if let Some(n @ 1..) = ai_rooms {
        parts.push(format!("실행 중인 AI 방 {n}개"));
    }
    if let Some(n @ 1..) = running {
        parts.push(format!("진행 중인 작업 {n}개"));
    }
    let mut out = Vec::new();
    if !parts.is_empty() {
        out.push(format!("{}의 연결이 끊깁니다.", parts.join(" · ")));
    }
    if ai_rooms.is_none() {
        out.push(STOP_MAY_CUT_AI.to_owned());
    }
    if devices.is_none() || running.is_none() {
        out.push(STOP_MAY_CUT_OTHERS.to_owned());
    }
    (!out.is_empty()).then(|| out.join(" "))
}
/// The running AI rooms are not known (no activity list of this run was read).
pub const STOP_MAY_CUT_AI: &str = "실행 중인 AI 방이 있을 수 있습니다.";
/// The phones or the operations are not known.
pub const STOP_MAY_CUT_OTHERS: &str = "연결된 기기나 진행 중인 작업이 있을 수 있습니다.";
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
    "사설·링크 로컬·루프백·사설 VPN(100.64.0.0/10, Tailscale 등) 주소에서 온 연결만 받고, 그 밖의 연결은 TLS 전에 끊습니다. 주소마다 연결 수와 빈도를 제한합니다.",
    "인터넷 접속은 따로 켜야 합니다(아래 '인터넷 접속'). 켜지 않았으면 공유기에서 포트 포워딩을 열지 마세요.",
    LAN_FIREWALL,
];
#[cfg(windows)]
const LAN_FIREWALL: &str = "저장할 때 Windows가 관리자 권한을 한 번 물으면, 이 프로그램이 Windows 방화벽에 좁은 허용 규칙 하나(agettalk-bridge만, TCP, 서비스·페어링 포트만, 개인·도메인 네트워크만)를 만듭니다. 접속을 끄거나 포트를 바꾸면 규칙을 지우거나 고칩니다.";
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
const LAN_DIALOG_FIREWALL: &str = "저장 뒤 관리자 권한을 한 번 물으면 방화벽 허용 규칙(agettalk-bridge, 이 포트만)을 만듭니다. 거절해도 설정은 저장됩니다.";
#[cfg(not(windows))]
const LAN_DIALOG_FIREWALL: &str =
    "인터넷 접속을 켜지 않았으면 포트 포워딩을 열지 말고, 방화벽은 같은 네트워크만 허용하세요.";

/// Shown on the network screen while internet access is ticked (owner decision 2026-12-08).
/// Windows adds the network-profile line: the firewall rule is private and domain only.
#[cfg(windows)]
pub const EXTERNAL_WARNING: [&str; 5] = [
    EXTERNAL_LINES[0],
    EXTERNAL_LINES[1],
    EXTERNAL_LINES[2],
    EXTERNAL_LINES[3],
    PUBLIC_NETWORK,
];
#[cfg(not(windows))]
pub const EXTERNAL_WARNING: [&str; 4] = EXTERNAL_LINES;
/// The firewall rule (`bridge_admin::firewall`) is for private and domain networks only.
#[cfg(windows)]
pub const PUBLIC_NETWORK: &str = "Windows가 이 네트워크를 '공용'으로 표시하면 방화벽 규칙이 적용되지 않아 휴대폰이 연결할 수 없습니다. 네트워크를 '개인'으로 바꾸세요('공용'은 허용하지 마세요).";
const EXTERNAL_LINES: [&str; 4] = [
    "인터넷 접속을 켜면 Bridge가 이 PC의 모든 주소에서 기다리고, 공인 주소에서 온 연결도 받습니다. 인터넷에 노출하는 책임은 이 PC의 주인에게 있습니다.",
    "페어링은 계속 이 PC에서 주인이 승인해야 하고, 모든 연결은 상호 TLS(기기 인증서)로 확인합니다. 주소마다 연결 수·빈도·페어링 실패 한도도 그대로입니다.",
    "공유기의 포트 포워딩(서비스·페어링 포트를 이 PC로)은 이 프로그램이 하지 않습니다. 주인이 직접 하고, 필요 없으면 닫으세요.",
    "휴대폰은 아래 '외부 주소'(공인 IP나 DDNS 이름)로 접속합니다. 집 안에서도 그 주소를 쓰므로, 공유기가 NAT 루프백을 지원해야 할 수 있습니다.",
];
/// The same, short, for the dialog (Windows: with the network-profile line).
#[cfg(windows)]
pub const EXTERNAL_DIALOG_WARNING: [&str; 3] = [
    EXTERNAL_DIALOG_LINES[0],
    EXTERNAL_DIALOG_LINES[1],
    PUBLIC_NETWORK,
];
#[cfg(not(windows))]
pub const EXTERNAL_DIALOG_WARNING: [&str; 2] = EXTERNAL_DIALOG_LINES;
const EXTERNAL_DIALOG_LINES: [&str; 2] = [
    "인터넷의 누구나 이 PC의 포트에 연결을 시도할 수 있게 됩니다. 노출의 책임은 주인에게 있습니다(페어링 승인·상호 TLS·연결 한도는 그대로).",
    "포트 포워딩은 주인이 공유기에서 직접 합니다. 이 프로그램은 공유기를 바꾸지 않습니다.",
];
/// Shown when the change turns internet access off while the running Bridge still has it on.
pub const EXTERNAL_OFF_WARNING: [&str; 2] = [
    "인터넷 접속을 끄는 설정은 Bridge를 다시 시작해야 적용됩니다. 그때까지 인터넷에서 지금처럼 연결할 수 있습니다.",
    "지금 바로 막으려면 긴급 차단을 누르고, 공유기의 포트 포워딩도 닫으세요.",
];
/// Typed to open the PC to the internet.
pub const EXTERNAL_PROMPT: &str = "인터넷에서 접속을 받으려면 다음 낱말을 그대로 입력하세요";
pub const EXTERNAL_WORD: &str = "인터넷 접속";
pub const NETWORK_EXTERNAL_HOST_NEEDED: &str =
    "인터넷 접속을 켜려면 휴대폰이 쓸 외부 주소(공인 IP나 DDNS 이름)를 쓰세요";

pub fn network_external_host_bad(typed: &str) -> String {
    format!(
        "외부 주소는 호스트 이름(예: home.example.net)이나 IP 주소여야 합니다(127.0.0.1, 0.0.0.0, 대괄호, 포트 없이): {}",
        safe_name(typed)
    )
}

/// What the firewall step did (Windows), after a confirmed network save.
pub fn firewall_result(
    step: bridge_admin::firewall::FirewallStep,
    result: &Result<(), bridge_admin::firewall::FirewallError>,
) -> String {
    use bridge_admin::firewall::{FirewallError, FirewallStep};
    let what = match step {
        FirewallStep::Allow {
            service_port,
            pairing_port,
        } => format!(
            "방화벽 허용 규칙(agettalk-bridge, TCP {service_port}·{pairing_port})을 만들었습니다"
        ),
        FirewallStep::Remove => "방화벽 허용 규칙을 지웠습니다".to_owned(),
    };
    match result {
        Ok(()) => what,
        Err(FirewallError::Cancelled) => "관리자 권한을 거절해 방화벽 규칙을 바꾸지 않았습니다. 설정은 저장되었습니다. 나중에 '방화벽 규칙 다시 맞추기'를 누르세요".to_owned(),
        Err(FirewallError::Unsupported) => "이 운영체제에서는 방화벽 규칙을 만들지 않습니다".to_owned(),
        Err(e) => format!("방화벽 규칙을 바꾸지 못했습니다({e}). 설정은 저장되었습니다"),
    }
}
/// The connection address the Bridge listens on now and its TLS status: phones check the
/// Bridge by this server key fingerprint (pinned at pairing), and the Bridge checks each phone's
/// certificate (mutual TLS).
pub fn network_tls_line(addr: Option<&str>, fingerprint: Option<&str>) -> String {
    format!(
        "듣는 주소 {} · TLS: 상호 TLS(기기 인증서), 서버 키 지문 {}",
        addr.map_or_else(|| UNKNOWN.to_owned(), safe_name),
        fingerprint.map_or_else(|| UNKNOWN.to_owned(), safe_name),
    )
}
pub const FIREWALL_RUNNING: &str = "관리자 권한을 묻는 창에서 허용하면 방화벽 규칙을 맞춥니다…";
pub const FIREWALL_RETRY: &str = "방화벽 규칙 다시 맞추기…";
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

pub fn spec_external(s: &NetworkSpec) -> String {
    s.external_host
        .as_ref()
        .map_or_else(|| "(없음)".to_owned(), |h| safe_name(h.as_str()))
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
        "인터넷 접속",
        onoff(old.external_access).to_owned(),
        onoff(new.external_access).to_owned(),
    );
    row("외부 주소", spec_external(old), spec_external(new));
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
pub const BROWSER_CREDENTIAL_WARNING: [&str; 2] = [
    "이 기기에서 AI 에이전트의 저장된 로그인 사용을 승인할 수 있게 됩니다(승인은 최대 30일 기억). 연결 중이면 다음 요청부터 바로 적용됩니다.",
    "휴대폰을 잃어버렸거나 믿을 수 없으면 주지 마세요. 언제든 이 화면에서 뺄 수 있습니다.",
];
pub const BROWSER_CREDENTIAL_PROMPT: &str = "로그인 승인 권한을 주려면 yes를 입력하세요";

// Step 5: the saved logins.
pub const BROWSER_SITE_USERNAME_PROMPT: &str = "사용자 이름(가려서 입력)";
pub const BROWSER_SITE_PASSWORD_PROMPT: &str = "비밀번호(가려서 입력)";
pub const BROWSER_SITE_SAVE_PROMPT: &str = "저장하려면 다음 말을 그대로 입력하세요";
pub const BROWSER_SITE_REMOVE_PROMPT: &str = "삭제하려면 다음 말을 그대로 입력하세요";
pub const BROWSER_SITE_SAVE_WARNING: &str = "에이전트는 값을 보지 못하지만, 브라우저나 데스크톱 VM 사용이 켜진 에이전트는 누구나 휴대폰 승인 없이 이 주소의 로그인 칸에 입력하게 할 수 있습니다. VM 안에서는 에이전트가 관리자라 마음먹으면 입력된 값을 읽을 수 있습니다. 믿을 수 있는 사이트만 저장하세요.";
pub const BROWSER_SITES_TITLE: &str = "저장된 로그인";
pub const BROWSER_SITES_NOTES: [&str; 3] = [
    "에이전트 브라우저와 데스크톱 VM 안의 브라우저에 대신 입력할 로그인입니다. 값은 PC에서만 입력하고, 다시 보이지 않으며, 백업에 들어가지 않습니다.",
    "브라우저나 데스크톱 VM 사용이 켜진 에이전트는 누구나 휴대폰 승인 없이 쓸 수 있습니다. 등록한 https 주소의 로그인 칸에만 입력되고, 입력할 때마다 감사 기록에 남습니다.",
    "긴급 차단 중에는 입력·저장·수정이 되지 않고, 삭제만 됩니다.",
];
pub const BROWSER_SITES_EMPTY: &str = "저장된 로그인이 없습니다.";
pub const BROWSER_SITES_OFF: &str = "로그인 대신 입력 기능(browser_credentials)이 꺼져 있습니다: 저장은 되지만 입력은 되지 않습니다.";

/// A grantable permission's name in the dialogs.
pub fn permission_name(p: GrantablePermission) -> &'static str {
    match p {
        GrantablePermission::RoomCreate => "방 만들기(room.create)",
        GrantablePermission::BrowserCredential => "로그인 승인(browser.credential)",
    }
}

pub fn permission_title(p: GrantablePermission, granted: bool) -> &'static str {
    match (p, granted) {
        (GrantablePermission::RoomCreate, true) => "방 만들기 권한 주기",
        (GrantablePermission::RoomCreate, false) => "방 만들기 권한 빼기",
        (GrantablePermission::BrowserCredential, true) => "로그인 승인 권한 주기",
        (GrantablePermission::BrowserCredential, false) => "로그인 승인 권한 빼기",
    }
}

pub fn permission_warning(p: GrantablePermission) -> &'static [&'static str] {
    match p {
        GrantablePermission::RoomCreate => &ROOM_CREATE_WARNING,
        GrantablePermission::BrowserCredential => &BROWSER_CREDENTIAL_WARNING,
    }
}

pub fn permission_prompt(p: GrantablePermission) -> &'static str {
    match p {
        GrantablePermission::RoomCreate => PERMISSION_PROMPT,
        GrantablePermission::BrowserCredential => BROWSER_CREDENTIAL_PROMPT,
    }
}

pub fn permission_lines(
    id: &DeviceId,
    name: &str,
    p: GrantablePermission,
    granted: bool,
) -> Vec<String> {
    let what = match (p, granted) {
        (_, true) => format!("{} 권한을 줍니다.", permission_name(p)),
        (GrantablePermission::RoomCreate, false) => {
            "방 만들기(room.create) 권한을 뺍니다. 이미 만든 방은 그대로 있고, 새 방은 만들 수 없습니다."
                .to_owned()
        }
        (GrantablePermission::BrowserCredential, false) => {
            "로그인 승인(browser.credential) 권한을 뺍니다. 이 기기로는 새 로그인 요청을 승인할 수 없습니다(이미 기억된 승인은 저장된 로그인 화면에서 취소하세요)."
                .to_owned()
        }
    };
    vec![format!("기기: {name} ({id})"), what]
}

pub fn browser_credential_line(granted: bool) -> &'static str {
    if granted {
        "로그인 승인 권한: 있음"
    } else {
        "로그인 승인 권한: 없음(기본)"
    }
}

pub const NETWORK_INTRO: &str = "Bridge가 어디에서 휴대폰의 연결을 기다릴지 정합니다. 이 PC에서만 바꿀 수 있고, 바꿀 때마다 감사 기록에 남습니다. 기본은 이 PC 안(127.0.0.1)에서만 받는 것입니다.";
#[cfg(windows)]
pub const NETWORK_FIREWALL_NOTE: &str = "같은 네트워크나 인터넷 접속을 켜고 낱말을 입력해 저장하면, Windows가 관리자 권한을 한 번 묻고 방화벽에 좁은 허용 규칙(이름 AGETTALK-Bridge: agettalk-bridge만, TCP, 서비스·페어링 포트만, 개인·도메인 네트워크만)을 만듭니다. 접속을 끄거나 포트를 바꾸면 규칙을 지우거나 고치고, 제거할 때도 지웁니다. 설치나 Bridge 시작 때는 아무것도 만들지 않습니다. 관리자 권한은 Windows의 netsh.exe만 받습니다. Windows가 이 네트워크를 '공용'으로 표시하면 규칙이 적용되지 않아 휴대폰이 연결할 수 없습니다. 네트워크를 '개인'으로 바꾸세요('공용'은 허용하지 마세요). 공유기 설정(포트 포워딩)은 이 프로그램이 바꾸지 않습니다.";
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
        NetworkRunning::External(h) => format!(
            "지금: 인터넷 접속 켬, 이 PC의 모든 주소에서 받습니다(공인 주소 포함). 휴대폰 접속 주소 {}. 서비스 포트 {service}, {pairing}",
            safe_name(h.as_str())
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

// The registration form's simple part: what the PC app found, and the executable note.
pub const EXEC_DETECT_TITLE: &str = "자동으로 찾기";
pub const EXEC_DETECT_NOTE: &str = "이 PC에 설치된 Claude Code·Codex·Gemini CLI를 파일만 읽어서 찾습니다(실행하지 않음). 채운 뒤에도 등록 전에 내용을 한 번 더 보여 주고, Bridge가 파일을 직접 다시 잽니다.";
pub const EXEC_DETECT_RUNNING: &str = "찾는 중…";
pub const EXEC_DETECT_NONE: &str =
    "설치된 AI CLI를 찾지 못했습니다. 실행 파일 경로를 직접 적으세요.";
pub const EXEC_DETECT_FILL: &str = "이걸로 채우기";
pub const EXEC_DETECT_AGAIN: &str = "다시 찾기";
pub const EXEC_PATH_NOTE: &str =
    "AI CLI 프로그램 파일입니다. 위에서 채우면 들어갑니다. 바뀌면 다시 승인해야 합니다.";
pub const EXEC_ADVANCED_SHOW: &str = "▸ 고급 설정";
pub const EXEC_ADVANCED_HIDE: &str = "▾ 고급 설정";
pub const EXEC_ADVANCED_NOTE: &str =
    "보통은 바꿀 필요가 없습니다. 자동으로 찾은 값과 기본값이 들어 있습니다.";
pub const EXEC_ADVANCED_OPENED: &str = "고급 설정에 확인할 값이 있어 펼쳤습니다.";

// One line per advanced input: what it is and when it is needed.
pub const EXEC_HELP_ENTRY: &str = "npm으로 설치한 CLI는 node가 실행하는 .js 파일입니다. 자동으로 찾으면 채워집니다. 바뀌면 다시 승인해야 합니다.";
pub const EXEC_HELP_ARGS: &str =
    "시작할 때 붙는 값입니다. 진입 파일이 있으면 첫 줄은 그 파일이어야 합니다. 보통 그대로 둡니다.";
pub const EXEC_HELP_RESUME: &str =
    "지난 대화를 이어서 시작할 때 쓸 인자입니다. 쓰지 않으면 위 인자로 시작합니다.";
pub const EXEC_HELP_ENV_SET: &str =
    "프로필에 저장해 함께 넘겨줄 값입니다(예: 언어 설정). 비밀 값은 쓰지 마세요. 보통 비워 둡니다.";
pub const EXEC_HELP_ENV_PASS: &str = "API 키처럼 프로필에 저장하지 않고 Bridge 실행 환경에서 그대로 넘겨줄 변수 이름입니다. 보통 비워 둡니다.";
pub const EXEC_HELP_SHELL: &str =
    "cmd·PowerShell·bash 같은 셸을 등록할 때만 켭니다. AI CLI에는 켜지 않습니다.";
pub const EXEC_HELP_SIGN: &str = "AI가 묻는 ‘허용할까요?’에 휴대폰에서 허용으로 답할 때 휴대폰 키의 서명을 요구합니다. 켜 두는 것을 권합니다.";
pub const EXEC_HELP_DETECTORS: &str = "AI의 ‘허용할까요?’ 질문을 알아보고 휴대폰에 승인 요청으로 보여 줍니다. 요청은 휴대폰에서 답할 때까지 열려 있습니다(유효 시간 설정은 쓰지 않습니다).";
pub const EXEC_HELP_READINESS: &str = "AI CLI를 시작한 뒤 휴대폰에서 직접 준비됐다고 확인할지, 첫 출력이 나오면 준비된 것으로 볼지 정합니다. 보통 그대로 둡니다.";
pub const EXEC_HELP_PTY: &str =
    "AI CLI가 그리는 화면의 처음 크기(행·열)입니다. 보통 그대로 둡니다.";

/// One found AI CLI: its name and version, then what would be registered. Paths and the
/// version come from files on this PC, so they go through `safe_name`.
pub fn exec_detected_lines(cli: &crate::exec_profile::DetectedCli) -> [String; 2] {
    let version = cli.version.as_deref().map_or_else(
        || "버전 모름".to_owned(),
        |v| format!("버전 {}", safe_name(v)),
    );
    let how = match cli.entry {
        Some(_) => "npm 설치",
        None => "실행 파일",
    };
    let path = match &cli.entry {
        Some(entry) => format!("{} + {}", safe_name(&cli.executable), safe_name(entry)),
        None => safe_name(&cli.executable),
    };
    [format!("{} · {version} · {how}", cli.kind.name()), path]
}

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
        "허용 답 서명 {} · 감지기 {} · 승인 요청 만료 없음(유효 {}초 설정은 쓰지 않음)",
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
    // Only an older profile has folders (the group chat needs none): no line otherwise.
    if !p.cwd_choices.as_slice().is_empty() {
        lines.push(format!(
            "작업 폴더: {}",
            exec_list_text(p.cwd_choices.as_slice().iter().map(|c| c.as_str()))
        ));
    }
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

/// What the errors of this screen mean for an AI CLI profile.
pub fn exec_error(code: ErrorCode) -> Option<&'static str> {
    Some(match code {
        ErrorCode::ConfigLocked => {
            "긴급 차단 중이라 AI CLI 프로필을 넓히는 변경(등록·재승인·완화하는 수정)과 작업 폴더 이름 저장, 에이전트의 핸들·종류·아이콘·모델 변경은 하지 않았습니다. 비활성화와 좁히기만 하는 수정은 됩니다. 차단을 해제한 뒤 다시 하세요"
        }
        ErrorCode::FileUnreadable => {
            "실행 파일이나 진입 파일, 작업 폴더를 읽을 수 없습니다(없음, 파일이 아님, 512 MiB를 넘는 큰 파일, 다른 프로그램이 열어 둠, 재는 데 너무 오래 걸림, Linux·macOS에서 경로를 따라가는 도중 링크가 나타남). 링크는 실제 경로로 따라가며 그 자체로는 원인이 아닙니다. 경로를 확인하세요. 에이전트 아이콘 파일이라면: 읽을 수 없음, 바로가기·링크나 장치, 32 KiB 초과"
        }
        ErrorCode::ForbiddenTarget => {
            "이 실행 파일은 등록할 수 없습니다(Windows는 .exe만 가능하며 .cmd·.bat·.ps1·.lnk는 안 됨, sudo·runas 같은 권한 상승 도구도 안 됨). Linux·macOS에서는 setuid·setgid 파일, 그룹이나 다른 사용자가 쓸 수 있는 파일, 소유자가 맞지 않는 파일도 등록할 수 없습니다"
        }
        ErrorCode::InvalidProfile => {
            "AI CLI 프로필이 규칙에 맞지 않습니다(경로 모양, 인자·폴더·환경 변수 개수와 이름, 승인 시간, 화면 크기, 셸 표시, 폴더 이름, 핸들·모델 이름·인자 틀, 아이콘 파일은 32~256 픽셀 정사각형 PNG). Bridge가 받지 않았습니다"
        }
        ErrorCode::ItemNotFound => {
            "그런 AI CLI 프로필이 없거나 이미 비활성화되었습니다. 작업 폴더 이름 저장이라면 목록을 읽은 뒤 프로필이 바뀌었을 수 있습니다: 목록을 다시 읽고 다시 적으세요"
        }
        ErrorCode::AlreadyExists => {
            "이 핸들은 다른 에이전트가 이미 쓰고 있습니다(핸들은 프로필마다 달라야 합니다). 다른 핸들을 고르세요"
        }
        ErrorCode::TooMany => {
            "저장할 수 있는 에이전트 아이콘 개수 한도에 닿았습니다. 다른 아이콘을 쓰거나 기본 아이콘을 고르세요"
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

// ---------------------------------------------------------------------------------------------
// The server key and the Device CA (SEC-KEY-*)
// ---------------------------------------------------------------------------------------------

pub const SERVER_KEYS_TITLE: &str = "서버 키와 인증서";
/// What the section is for, under its heading.
pub const SERVER_KEYS_NOTE: &str = "휴대폰이 접속할 때 이 PC의 Bridge가 진짜인지 확인하는 TLS 서버 키·인증서와, 휴대폰 인증서를 발급하는 기기 CA입니다. 서버 키 지문은 페어링 때 휴대폰에 저장됩니다.";
pub const SERVER_CERT_RENEW_BUTTON: &str = "인증서 갱신";
pub const SERVER_KEY_PREPARE_BUTTON: &str = "다음 서버 키 준비";
pub const SERVER_KEY_CANCEL_BUTTON: &str = "준비한 키 취소";
pub const SERVER_KEY_ACTIVATE_BUTTON: &str = "서버 키 교체";
pub const DEVICE_CA_RESET_BUTTON: &str = "CA 분실 처리(모든 기기 다시 페어링)";
pub const SERVER_KEY_NONE_PENDING: &str = "준비된 다음 서버 키가 없습니다.";
pub const SERVER_KEY_ALREADY_PENDING: &str =
    "이미 준비된 다음 서버 키가 있습니다. 먼저 교체하거나 취소하세요.";
pub const SERVER_KEY_PREPARE_PROMPT: &str = "다음 서버 키를 준비하려면 yes를 입력하세요:";
pub const SERVER_KEY_ACTIVATE_PROMPT: &str = "서버 키를 교체하려면 \"서버 키 교체\"를 입력하세요:";
pub const DEVICE_CA_RESET_PROMPT: &str =
    "CA를 새로 만들고 모든 기기를 폐기하려면 \"모든 기기 다시 페어링\"을 입력하세요:";
pub const SERVER_KEY_ACTIVATE_WARNING: &str = "모든 연결과 진행 중인 페어링이 끊깁니다. 새 키를 확인하지 않은 휴대폰은 다시 페어링해야 합니다(되돌릴 수 없음).";
pub const DEVICE_CA_RESET_WARNING: &str = "모든 기기가 즉시 폐기되고 모든 연결이 끊깁니다. 새 기기 CA와 새 서버 키가 만들어지며, 모든 휴대폰을 다시 페어링해야 합니다. 되돌릴 수 없습니다.";

/// The certificate's validity, e.g. for the status line.
pub fn server_cert_line(cert: &bridge_admin::proto::ServerCertStatus) -> String {
    let mut line = format!("서버 인증서: {}일 남음", cert.days_left);
    if cert.renew_due {
        line.push_str(" (곧 만료: 갱신하세요)");
    }
    if cert.key_change_pending {
        line.push_str(" · 다음 서버 키 준비됨");
    }
    line
}

/// `YYYY-MM-DD` (UTC) of a unix time, without a date library (civil-from-days).
fn unix_day(t: bridge_admin::proto::UnixTime) -> String {
    let Some(secs) = t.seconds() else {
        return UNKNOWN.to_owned();
    };
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

/// What `serverKeysGet` said.
pub fn server_keys_lines(view: &bridge_admin::proto::ServerKeysView) -> Vec<String> {
    let mut lines = vec![
        format!("현재 서버 키: {}", view.fingerprint.as_str()),
        format!(
            "{} (만료일 {})",
            server_cert_line(&view.cert),
            unix_day(view.cert.not_after)
        ),
    ];
    match &view.next {
        None => lines.push(SERVER_KEY_NONE_PENDING.to_owned()),
        Some(n) => lines.extend(next_server_key_lines(n)),
    }
    lines
}

pub fn next_server_key_lines(n: &bridge_admin::proto::NextServerKeyView) -> Vec<String> {
    vec![
        format!("다음 서버 키: {}", n.fingerprint.as_str()),
        format!(
            "  준비 {} · 교체 기한 {} · 휴대폰 보관 기한 {}",
            unix_day(n.prepared_at),
            unix_day(n.activate_by),
            unix_day(n.until)
        ),
        format!(
            "  새 키를 확인한 기기: {} / {}",
            n.acked_devices, n.active_devices
        ),
    ]
}

pub fn server_cert_renew_lines(
    cert: Option<&bridge_admin::proto::ServerCertStatus>,
) -> Vec<String> {
    let mut lines = vec![
        "같은 서버 키로 새 인증서를 만듭니다. 휴대폰은 다시 페어링할 필요가 없습니다.".to_owned(),
        "감사 기록에 먼저 남긴 뒤 다음 연결부터 새 인증서를 씁니다.".to_owned(),
    ];
    if let Some(c) = cert {
        lines.insert(0, server_cert_line(c));
    }
    lines
}

pub fn server_key_prepare_lines() -> Vec<String> {
    vec![
        "새 서버 키를 만들어 저장하고, 휴대폰이 다음에 연결할 때 현재 키로 서명해 알립니다."
            .to_owned(),
        "지금 연결에는 영향이 없습니다. 알림을 받은 휴대폰은 새 키를 미리 보관합니다.".to_owned(),
        "60일 안에 \"서버 키 교체\"로 바꾸거나 취소하세요.".to_owned(),
    ]
}

pub fn server_key_cancel_lines(n: &bridge_admin::proto::NextServerKeyView) -> Vec<String> {
    let mut lines = next_server_key_lines(n);
    lines.push("휴대폰은 다음 연결 때 보관한 새 키를 지웁니다.".to_owned());
    lines
}

pub fn server_key_activate_lines(n: &bridge_admin::proto::NextServerKeyView) -> Vec<String> {
    let mut lines = next_server_key_lines(n);
    let missing = n.active_devices.saturating_sub(n.acked_devices);
    if missing > 0 {
        lines.push(format!(
            "새 키를 확인하지 않은 기기 {missing}대는 교체 뒤 다시 페어링해야 합니다."
        ));
    }
    lines
}

pub fn device_ca_reset_lines(active: Option<u64>) -> Vec<String> {
    vec![
        "기기 CA 키를 잃었거나 유출이 의심될 때만 쓰세요.".to_owned(),
        match active {
            Some(n) => format!("폐기될 기기: {n}대 (상태를 읽은 때 기준)"),
            None => "폐기될 기기: 모든 기기".to_owned(),
        },
        "새 기기 CA와 새 서버 키를 만들고, Bridge ID는 그대로 둡니다.".to_owned(),
        "감사 기록에 남깁니다.".to_owned(),
    ]
}

// ---------------------------------------------------------------------------------------------
// AI talk group settings (G6; `PROTOCOL.md` §12.5, design `ai-talk-group.md` §1): the AI root
// folder, the agents' handle, kind, icon and model, and the participants overview. Every value
// from the daemon or typed by the owner goes through `safe_name`.
// ---------------------------------------------------------------------------------------------

use crate::ai_group::{IconShown, MODEL_ARGS_MAX, icon_shown};
use bridge_admin::proto::{
    AI_PROJECTS_MAX, AI_ROOT_WORD, AgentHandle, AiAdapterKind, AiCwdPolicy, AiModelCatalog,
    AiParticipantState, AiParticipantView, AiProjectsPage, AiRootForbidden, AiRootRefusal,
    AiRootReview, AiRootWarning, ExecModelReview, ExecPath, ExecProfileAgentSet,
    ExecProfileModelSet, ModelArg, ModelName,
};

/// The label that stays on every screen that starts an agent (`EXEC_ACCESS_LABEL`).
pub const AI_ACCESS_LABEL: &str = bridge_admin::proto::EXEC_ACCESS_LABEL;

pub const AI_CHAT_NOTE: &str = "AI 채팅 그룹의 설정입니다. 에이전트(AI CLI 프로필)를 휴대폰의 AI 채팅에서 쓰려면 여기서 루트 폴더를 정하고 에이전트에 핸들을 붙입니다. 채팅방을 만들고 에이전트를 초대하는 일은 휴대폰에서 합니다.";

// The root folder.
pub const AI_ROOT_TITLE: &str = "AI 루트 폴더";
pub const AI_ROOT_NOTES: [&str; 3] = [
    "에이전트가 일하는 프로젝트 폴더들의 맨 위 폴더입니다. 휴대폰에는 그 바로 아래 폴더의 이름만 보이고, 경로는 보내지 않습니다.",
    "에이전트는 이 PC 사용자와 같은 권한으로 일합니다. 루트 폴더는 작업을 시작할 위치를 정할 뿐, 다른 폴더에 대한 접근을 막지 않습니다.",
    AI_ROOT_ENDS_NOTE,
];
pub const AI_ROOT_ENDS_NOTE: &str = "루트 폴더를 바꾸면 실행 중인 에이전트 세션이 모두 끝납니다.";
pub const AI_ROOT_NONE: &str = "AI 루트 폴더가 아직 정해지지 않았습니다.";
pub const AI_ROOT_PATH_LABEL: &str = "새 루트 폴더(이 PC의 절대 경로)";
pub const AI_ROOT_CHANGE_BUTTON: &str = "변경…";
pub const AI_ROOT_LOCKED_NOTE: &str =
    "긴급 차단 중에는 AI 루트 폴더를 바꿀 수 없습니다. 차단을 해제한 뒤 다시 하세요.";
pub const AI_ROOT_CHECK_TITLE: &str = "AI 루트 폴더 검사";
pub const AI_ROOT_CHECK_BUTTON: &str = "검사 요청";
pub const AI_ROOT_REVIEW_TITLE: &str = "AI 루트 폴더 변경 확인";
pub const AI_ROOT_REVIEW_BUTTON: &str = "루트 변경 확정";
pub const AI_ROOT_REVIEW_AGAIN: &str = "▲ 내용이 바뀌었습니다. 다시 확인하세요: 방금 확인한 내용과 Bridge가 지금 확인한 내용이 다릅니다. 아직 아무것도 저장하지 않았습니다. 아래의 새 내용을 읽고 다시 입력하세요.";
pub const AI_ROOT_WORD_PROMPT: &str = "위 내용을 확인했으면 ‘루트 변경’을 입력하세요:";
pub const AI_ROOT_WORD_PROMPT_OTHER: &str = "Bridge가 요구한 확인 문구를 그대로 입력하세요:";

pub fn ai_root_current(path: &str, revision: u64) -> String {
    format!("지금: {} (버전 {revision})", safe_name(path))
}

pub fn ai_root_word_prompt(word: &str) -> &'static str {
    if word == AI_ROOT_WORD {
        AI_ROOT_WORD_PROMPT
    } else {
        AI_ROOT_WORD_PROMPT_OTHER
    }
}

pub fn ai_root_not_absolute(v: &str) -> String {
    format!(
        "AI 루트 폴더는 이 PC의 절대 경로로 적으세요: {}",
        safe_name(v)
    )
}

pub fn ai_root_unusable(v: &str) -> String {
    format!("AI 루트 폴더 경로를 쓸 수 없습니다: {}", safe_name(v))
}

/// The first dialog of a root change: nothing is saved by it.
pub fn ai_root_set_lines(path: &ExecPath, current: Option<&ExecPath>) -> Vec<String> {
    vec![
        format!("AI 루트 폴더로 검사할 폴더: {}", safe_name(path.as_str())),
        format!(
            "지금의 루트 폴더: {}",
            current.map_or("없음".to_owned(), |p| safe_name(p.as_str()))
        ),
        "이 단계에서는 아무것도 저장하지 않습니다. Bridge가 폴더를 검사해 실제 경로와 경고, 끝나게 될 세션 수를 보여 줍니다.".to_owned(),
    ]
}

pub fn ai_root_warning(w: AiRootWarning) -> &'static str {
    match w {
        AiRootWarning::OwnerNotCurrentUser => "이 폴더의 소유자가 지금 사용자가 아닙니다.",
        AiRootWarning::CanonicalDiffers => {
            "실제 경로가 입력한 경로와 다릅니다(링크 등). 아래의 실제 경로를 확인하세요."
        }
        AiRootWarning::SensitiveFolder => {
            "키·인증 정보나 도구 설정이 있는 폴더(.ssh, .aws, .gnupg, .config, .kube, .docker, .npmrc, AppData\\Roaming, AppData\\Local, Library) 안입니다. AI가 그 안의 파일을 읽을 수 있습니다."
        }
    }
}

pub fn ai_root_review_lines(r: &AiRootReview) -> Vec<String> {
    vec![
        "아직 저장되지 않았습니다. 아래 내용을 확인하고 확인 문구를 입력하면 저장합니다."
            .to_owned(),
        format!("저장될 실제 경로: {}", safe_name(r.root_path.as_str())),
        format!("지금 실행 중인 에이전트 세션: {}개", r.running_lanes),
        format!("확인 번호: {}", r.review.as_str()),
    ]
}

/// Lines that stand out above a root review.
pub fn ai_root_review_warnings(r: &AiRootReview, again: bool) -> Vec<String> {
    let mut out = Vec::new();
    if again {
        out.push(AI_ROOT_REVIEW_AGAIN.to_owned());
    }
    out.extend(
        r.warnings
            .as_slice()
            .iter()
            .map(|w| format!("▲ {}", ai_root_warning(*w))),
    );
    if r.lanes_end {
        out.push(format!(
            "▲ 저장하면 실행 중인 에이전트 세션 {}개가 모두 끝납니다.",
            r.running_lanes
        ));
    }
    out
}

fn ai_root_forbidden(f: AiRootForbidden) -> &'static str {
    match f {
        AiRootForbidden::Device => "장치 경로",
        AiRootForbidden::Network => "네트워크 경로",
        AiRootForbidden::FilesystemRoot => "드라이브·파일 시스템의 맨 위 폴더",
        AiRootForbidden::Home => "사용자 홈 폴더 자체",
        AiRootForbidden::ContainsHome => "사용자 홈 폴더를 품고 있는 폴더",
        AiRootForbidden::DataDir => "Bridge 데이터 폴더",
        AiRootForbidden::InstallDir => "Bridge 설치 폴더",
        AiRootForbidden::SystemDir => "시스템 폴더",
        AiRootForbidden::Link => "바로가기·링크가 끼어 있는 경로",
        AiRootForbidden::AiCliConfig => {
            "AI CLI 자체의 설정 폴더(.claude, .codex, .gemini) 또는 그 안의 폴더"
        }
    }
}

/// Why a folder can't be the AI root, in plain words.
pub fn ai_root_reason(r: AiRootRefusal) -> &'static str {
    match r {
        AiRootRefusal::RootNotAbsolute => "절대 경로가 아닙니다",
        AiRootRefusal::RootNotDirectory => "폴더가 아니거나 없습니다",
        AiRootRefusal::RootForbidden => "루트로 쓸 수 없는 위치입니다",
        AiRootRefusal::RootUnsafeOwner => "소유자가 지금 사용자가 아니라 안전하지 않습니다",
        AiRootRefusal::RootUnsafeMode => "다른 사용자가 쓸 수 있는 권한이라 안전하지 않습니다",
        AiRootRefusal::RootChanged => "검사한 뒤 폴더가 다른 것으로 바뀌었습니다. 다시 시도하세요",
        AiRootRefusal::RootUnavailable => "지금은 폴더를 열 수 없습니다",
    }
}

/// `aiRootRefused`: the reason (and, for a forbidden place, which one), and that nothing was
/// saved.
pub fn ai_root_refusal(reason: AiRootRefusal, forbidden: Option<AiRootForbidden>) -> String {
    match forbidden {
        Some(f) => format!(
            "이 폴더는 AI 루트로 쓸 수 없습니다: {}: {}. 저장된 것은 없습니다.",
            ai_root_reason(reason),
            ai_root_forbidden(f)
        ),
        None => format!(
            "이 폴더는 AI 루트로 쓸 수 없습니다: {}. 저장된 것은 없습니다.",
            ai_root_reason(reason)
        ),
    }
}

/// What a refused or stale root change means on the AI chat screen.
pub fn ai_root_error(code: ErrorCode) -> Option<&'static str> {
    Some(match code {
        ErrorCode::ItemNotFound => {
            "AI 루트 폴더 설정이 그사이 바뀌었습니다. 아무것도 저장하지 않았습니다. 다시 읽은 뒤 다시 하세요"
        }
        ErrorCode::ConfigLocked => {
            "긴급 차단 중이라 AI 루트 폴더를 바꾸지 않았습니다. 차단을 해제한 뒤 다시 하세요"
        }
        ErrorCode::InvalidProfile => "AI 루트 폴더 경로가 규칙에 맞지 않아 받지 않았습니다",
        ErrorCode::FileUnreadable => "폴더를 읽을 수 없습니다. 경로를 확인하세요",
        _ => return None,
    })
}

// The projects under the root.
pub const AI_PROJECTS_TITLE: &str = "프로젝트 폴더";
pub const AI_PROJECTS_NOTE: &str = "루트 폴더 바로 아래의 폴더입니다. 이름만 보여 줍니다.";
pub const AI_PROJECTS_NO_ROOT: &str = "AI 루트 폴더가 없어서 프로젝트 폴더를 찾지 않았습니다.";
pub const AI_PROJECTS_EMPTY: &str = "루트 폴더 아래에 프로젝트 폴더가 없습니다.";

pub fn ai_projects_refused(r: AiRootRefusal) -> String {
    format!("AI 루트 폴더를 지금 열 수 없습니다: {}", ai_root_reason(r))
}

pub fn ai_projects_truncated() -> String {
    format!("일부만 보여 줍니다(이름 {AI_PROJECTS_MAX}개까지).")
}

/// The lines under the projects heading, one per name (each made safe), or why there is none.
pub fn ai_projects_lines(p: &AiProjectsPage) -> Vec<String> {
    if !p.root_set {
        return vec![AI_PROJECTS_NO_ROOT.to_owned()];
    }
    if let Some(r) = p.refused {
        return vec![ai_projects_refused(r)];
    }
    let mut lines: Vec<String> = p
        .names
        .as_slice()
        .iter()
        .map(|n| safe_name(n.as_str()))
        .collect();
    if lines.is_empty() {
        lines.push(AI_PROJECTS_EMPTY.to_owned());
    }
    if p.truncated {
        lines.push(ai_projects_truncated());
    }
    lines
}

// The participants overview (read only).
pub const AI_PARTICIPANTS_TITLE: &str = "에이전트 현황";
pub const AI_PARTICIPANTS_NOTE: &str =
    "채팅방을 만들고 에이전트를 초대하는 일은 휴대폰에서 합니다. 여기서는 읽기만 합니다.";
pub const AI_PARTICIPANTS_EMPTY: &str =
    "사용 중인 AI CLI 프로필이 없습니다. ‘AI CLI 프로필’ 화면에서 먼저 등록하세요.";

pub fn ai_participants_omitted(n: u32) -> Option<String> {
    (n > 0).then(|| format!("보여 주지 못한 프로필이 {n}개 있습니다."))
}

pub fn ai_participant_state(s: AiParticipantState) -> &'static str {
    match s {
        AiParticipantState::Unknown => "알 수 없음",
    }
}

pub fn ai_kind(k: AiAdapterKind) -> &'static str {
    match k {
        AiAdapterKind::Generic => "generic",
        AiAdapterKind::Claude => "claude",
        AiAdapterKind::Codex => "codex",
        AiAdapterKind::Gemini => "gemini",
    }
}

pub fn ai_cwd_policy(p: AiCwdPolicy) -> &'static str {
    match p {
        AiCwdPolicy::Choices => "등록한 작업 폴더 목록에서 고름",
        AiCwdPolicy::Root => "AI 루트 폴더 또는 그 바로 아래 프로젝트 폴더",
    }
}

fn ai_handle_text(h: Option<&AgentHandle>) -> String {
    h.map_or("핸들 없음".to_owned(), |h| format!("@{}", h.as_str()))
}

pub fn ai_icon_text(i: &IconShown) -> String {
    match i {
        IconShown::None => "기본(종류에 따름)".to_owned(),
        IconShown::Preset(id) => format!("기본 아이콘 {}", safe_name(id)),
        IconShown::Custom { hash_prefix } => {
            format!(
                "내 아이콘(PNG) 적용됨 · 해시 앞 8자리 {}",
                safe_name(hash_prefix)
            )
        }
        IconShown::Unknown => "알 수 없는 아이콘".to_owned(),
    }
}

pub fn ai_model_text(m: Option<&ModelName>) -> String {
    m.map_or("CLI 기본값".to_owned(), |m| safe_name(m.as_str()))
}

pub fn ai_model_args_text(a: Option<&[ModelArg]>) -> String {
    match a {
        None => "없음".to_owned(),
        Some(a) => a
            .iter()
            .map(|x| safe_name(x.as_str()))
            .collect::<Vec<_>>()
            .join(" "),
    }
}

/// An agent's heading: `@handle · "name"`, or the name with "핸들 없음".
pub fn ai_participant_title(p: &AiParticipantView) -> String {
    format!(
        "{} · {}",
        ai_handle_text(p.handle.as_ref()),
        quoted_name(&safe_name(p.name.as_str()))
    )
}

pub fn ai_participant_lines(p: &AiParticipantView) -> Vec<String> {
    vec![
        format!(
            "종류 {} · 상태 {} · {}",
            ai_kind(p.adapter_kind),
            ai_participant_state(p.state),
            if p.participant {
                "그룹에 초대됨"
            } else {
                "그룹에 초대 안 됨"
            }
        ),
        format!("아이콘: {}", ai_icon_text(&icon_shown(p.icon.as_ref()))),
        format!("작업 폴더 방식: {}", ai_cwd_policy(p.cwd_policy)),
        format!(
            "모델: {} · 인자 틀: {}",
            ai_model_text(p.model.as_ref()),
            ai_model_args_text(p.model_args.as_ref().map(|a| a.as_slice()))
        ),
        format!("MCP: {}", ai_mcp_text(p.mcp)),
        format!("프로필 ID {}", safe_name(p.profile_id.as_str())),
    ]
}

/// An agent's MCP permission: off, on, or on with the agent browser (`rw` has no effect: there
/// is no read-only mode).
pub fn ai_mcp_text(m: bridge_admin::proto::AiMcpAccess) -> &'static str {
    match (m.on, m.browser, m.desktop) {
        (false, _, _) => "꺼짐",
        (true, false, false) => "켜짐",
        (true, true, false) => "켜짐(브라우저 포함)",
        (true, false, true) => "켜짐(데스크톱 VM 포함)",
        (true, true, true) => "켜짐(브라우저·데스크톱 VM 포함)",
    }
}

pub const AI_MCP_ON_LABEL: &str = "MCP 사용";
/// An agent whose MCP is off, on its card, with [`AI_MCP_ON_BUTTON`] next to it.
pub const AI_MCP_OFF_NOTE: &str = "▲ MCP가 꺼져 있습니다. 이 에이전트는 다른 에이전트에게 일을 맡기거나 받을 수 없습니다. 새로 등록하는 CLI 프로필은 MCP가 켜진 채로 만들어집니다.";
/// One click to the reviewed `execProfileModelSet` with only MCP switched on.
pub const AI_MCP_ON_BUTTON: &str = "MCP 켜기…";
/// "브라우저 사용" (owner decision 2026-12-17): the agent browser's tools for this agent.
pub const AI_BROWSER_ON_LABEL: &str = "브라우저 사용";
/// One click to the reviewed `execProfileModelSet` with MCP and the browser switched on.
pub const AI_BROWSER_ON_BUTTON: &str = "브라우저 켜기…";
pub const AI_BROWSER_SWITCHES_OFF: &str = "브라우저 사용은 켜져 있지만 필요한 기능 스위치가 꺼져 있습니다. ‘브라우저 켜기…’로 다시 저장하면 확인 화면에서 함께 켭니다.";
pub const AI_BROWSER_NOTE: &str = "켜면 이 에이전트가 Bridge의 브라우저로 웹 페이지를 열고, 저장된 로그인으로 로그인할 수 있습니다(값은 에이전트에게 보이지 않습니다). 확인 화면에서 ‘재승인’을 입력하면 필요한 기능 스위치(MCP 서버, 에이전트 브라우저, 로그인 정보 입력, 화면 보기)도 함께 켜집니다. 원격 조작은 켜지지 않습니다. MCP를 켜야 쓸 수 있습니다.";
pub const AI_DESKTOP_ON_LABEL: &str = "데스크톱 VM 사용";
/// One click: MCP and the desktop VM on (a reviewed change that also turns on its switches).
pub const AI_DESKTOP_ON_BUTTON: &str = "데스크톱 VM 켜기…";
pub const AI_DESKTOP_SWITCHES_OFF: &str = "데스크톱 VM 사용은 켜져 있지만 필요한 기능 스위치가 꺼져 있습니다. ‘데스크톱 VM 켜기…’로 다시 저장하면 확인 화면에서 함께 켭니다.";
pub const AI_DESKTOP_NOTE: &str = "켜면 이 에이전트가 이 PC의 에이전트 데스크톱 VM(Windows 11) 화면을 보고 마우스·키보드로 조작할 수 있습니다. 브라우저를 막는 사이트(예: Google 로그인)는 VM 안의 브라우저로 하고, ‘저장된 로그인’의 아이디·비밀번호는 Bridge가 대신 입력합니다(기능 스위치 ‘로그인 정보 입력’이 켜져 있을 때; 에이전트에게 값은 보이지 않지만 VM 안에서는 관리자라 마음먹으면 읽을 수 있습니다). VM은 모든 에이전트가 함께 쓰고 한 번에 한 에이전트만 조작합니다. 한글 입력은 아직 안 됩니다. 확인 화면에서 ‘재승인’을 입력하면 필요한 기능 스위치(MCP 서버, 에이전트 데스크톱 VM, 데스크톱 VM 화면 보기·조작)도 함께 켜집니다. VM 설치와 도우미 설치는 ‘에이전트 데스크톱 VM’ 화면에서 합니다. MCP를 켜야 쓸 수 있습니다.";
pub const AI_MCP_NOTE: &str = "MCP를 켜면 승인 범위가 넓어지므로 확인 화면에서 ‘재승인’ 입력이 필요합니다. 끄는 것은 확인 문구 없이 바로 적용됩니다. MCP를 켠 에이전트는 프로젝트 폴더에 쓸 수 있습니다. 쓰기를 막는 것은 CLI 자체의 승인 요청(휴대폰으로 전달)이고, 같은 폴더에 두 에이전트가 동시에 쓰지 않도록 쓰기 잠금이 있습니다.";

// The agent area of the AI CLI profile screen.
pub const AI_AGENTS_TITLE: &str = "AI 채팅 에이전트";
pub const AI_AGENTS_NOTE: &str = "핸들·종류·아이콘은 재승인 없이 바꿉니다. 모델, 작업 폴더 방식, MCP 사용은 승인 범위에 들어가므로, 넓히면 이 프로필의 승인 대기와 AI 세션이 끝나고 확인 문구가 필요합니다(MCP를 끄는 것은 바로 적용).";
pub const AI_AGENTS_EMPTY: &str = "에이전트로 쓸 수 있는 승인된 프로필이 없습니다.";
pub const AI_HANDLE_LABEL: &str = "핸들";
pub const AI_HANDLE_HINT: &str = "영문 소문자로 시작, 소문자·숫자·_·- (32자까지)";
pub const AI_KIND_LABEL: &str = "종류";
pub const AI_ICON_LABEL: &str = "아이콘";
pub const AI_ICON_NONE_BUTTON: &str = "기본(종류에 따름)";
pub const AI_AGENT_EDIT_BUTTON: &str = "정보 수정…";
pub const AI_AGENT_SAVE_BUTTON: &str = "저장…";
pub const AI_AGENT_SAVE_TITLE: &str = "에이전트 정보 저장";
pub const AI_AGENT_SAVE_CONFIRM: &str = "저장";
pub const AI_AGENT_UNCHANGED: &str = "바뀐 것이 없습니다.";
pub const AI_AGENT_NO_REAPPROVAL: &str = "승인과 AI 세션은 그대로입니다(재승인이 필요 없습니다).";

pub fn ai_handle_bad(v: &str) -> String {
    format!(
        "핸들은 영문 소문자로 시작하는 32자 이하의 소문자·숫자·_·-입니다(all은 쓸 수 없음): {}",
        safe_name(v)
    )
}

pub fn ai_handle_taken(h: &str) -> String {
    format!(
        "핸들 @{}은(는) 다른 에이전트가 이미 쓰고 있습니다.",
        safe_name(h)
    )
}

pub fn ai_agent_set_lines(view: &AiParticipantView, set: &ExecProfileAgentSet) -> Vec<String> {
    vec![
        format!("에이전트: {}", ai_participant_title(view)),
        format!(
            "핸들: {} → {}",
            ai_handle_text(view.handle.as_ref()),
            ai_handle_text(set.handle.as_ref())
        ),
        format!(
            "종류: {} → {}",
            ai_kind(view.adapter_kind),
            ai_kind(set.adapter_kind)
        ),
        format!(
            "아이콘: {} → {}",
            ai_icon_text(&icon_shown(view.icon.as_ref())),
            ai_icon_text(&icon_shown(set.icon.as_ref()))
        ),
        AI_AGENT_NO_REAPPROVAL.to_owned(),
    ]
}

// The PNG icon.
pub const AI_ICON_PATH_LABEL: &str = "내 아이콘(PNG 파일, 이 PC의 절대 경로)";
pub const AI_ICON_APPLY_BUTTON: &str = "적용…";
pub const AI_ICON_FILE_TITLE: &str = "에이전트 아이콘 파일 적용";
pub const AI_ICON_FILE_CONFIRM: &str = "적용";
pub const AI_ICON_PATH_NOT_ABSOLUTE: &str = "아이콘 파일은 이 PC의 절대 경로로 적으세요.";
pub const AI_ICON_PATH_UNUSABLE: &str = "아이콘 파일 경로를 쓸 수 없습니다.";
pub const AI_ICON_FILE_RULES: &str = "Bridge가 파일을 한 번 읽습니다(32 KiB 이하, 32~256 픽셀의 정사각형 PNG, 링크·장치 불가). 그림 데이터만 보관하고 경로는 저장·기록하지 않으며 휴대폰에도 보내지 않습니다. PC는 이 그림을 그리지 않습니다.";

pub fn ai_icon_file_lines(view: &AiParticipantView, path: &ExecPath) -> Vec<String> {
    vec![
        format!("에이전트: {}", ai_participant_title(view)),
        format!("아이콘 파일: {}", safe_name(path.as_str())),
        AI_ICON_FILE_RULES.to_owned(),
        AI_AGENT_NO_REAPPROVAL.to_owned(),
    ]
}

// The model, the folder policy and the model catalog.
pub const AI_MODEL_TITLE: &str = "모델·실행 위치";
pub const AI_MODEL_BUTTON: &str = "모델·실행 위치 변경…";
pub const AI_MODEL_LABEL: &str = "모델 이름";
pub const AI_MODEL_HINT: &str = "비우면 CLI 기본값";
pub const AI_MODEL_NOTE: &str =
    "모델 이름은 직접 입력합니다. 이 PC는 CLI가 그 이름과 인자를 받는지 확인하지 못합니다.";
pub const AI_MODEL_UNVERIFIED: &str =
    "▲ 확인되지 않은 값입니다. 실제 CLI가 이 모델 이름과 인자 틀을 받는지 직접 확인하세요.";
pub const AI_MODEL_SUGGEST_NONE: &str = "추천 모델 이름이 없습니다.";
pub const AI_CWD_LABEL: &str = "작업 폴더 방식";
pub const AI_CATALOG_REFRESH_BUTTON: &str = "목록 새로 고침";
pub const AI_CATALOG_REFRESH_WHY: &str =
    "CLI 확인 대기 중: 실제 CLI로 모델 목록을 확인하는 기능은 아직 연결되지 않았습니다.";
pub const AI_ARGS_DEFAULT_LABEL: &str = "기본 인자 틀(읽기 전용)";
pub const AI_ARGS_GENERIC_LABEL: &str = "인자 틀(한 줄에 하나, {model}이 정확히 한 번, 4줄까지)";
pub const AI_ARGS_GENERIC_NEEDED: &str = "generic 종류에는 기본 인자 틀이 없습니다. 모델 이름을 쓰면 인자 틀을 직접 적어야 합니다(예: 한 줄에 --model, 다음 줄에 {model}).";
pub const AI_ARGS_MODEL_ONCE: &str = "인자 틀에 {model}이 정확히 한 번 들어 있어야 합니다.";
pub const AI_ARGS_MODEL_SHAPE: &str = "첫 줄은 -로 시작하는 옵션이어야 하고, -- 줄은 쓸 수 없으며, {model}은 옵션의 값으로만 쓸 수 있습니다(예: --model 다음 줄에 {model}, 또는 다른 옵션 뒤에 --model={model}).";
pub const AI_ARGS_KEPT_NOTE: &str = "모델 이름을 바꾸면 이 종류의 기본 인자 틀을 씁니다. 모델 이름이 그대로면 지금 인자 틀을 그대로 둡니다.";
pub const AI_MODEL_UNCHANGED: &str = "바뀐 것이 없습니다.";
pub const AI_MODEL_SET_TITLE: &str = "에이전트 모델·실행 위치 변경";
pub const AI_MODEL_SET_CONFIRM: &str = "확인 화면 열기";
pub const AI_MODEL_REVIEW_TITLE: &str = "에이전트 모델·실행 위치 변경 확인";
pub const AI_MODEL_REVIEW_CONFIRM: &str = "변경 확정";
pub const AI_MODEL_REAPPROVAL_WARNING: &str = "▲ 모델과 작업 폴더 방식은 승인 범위에 들어갑니다. 바꾸면 이 프로필의 승인 대기와 AI 세션이 끝납니다.";
pub const AI_MODEL_REVIEW_AGAIN: &str = "▲ 내용이 바뀌었습니다. 다시 확인하세요: 방금 확인한 내용과 Bridge가 지금 확인한 내용이 다릅니다. 아직 아무것도 바뀌지 않았습니다. 아래의 새 내용을 읽고 다시 입력하세요.";

pub fn ai_args_too_many(n: usize) -> String {
    format!("인자 틀은 {MODEL_ARGS_MAX}줄까지입니다(지금 {n}줄).")
}

pub fn ai_arg_bad(v: &str) -> String {
    format!(
        "인자 틀의 줄을 쓸 수 없습니다(1~64바이트, 제어 문자 없음): {}",
        safe_name(v)
    )
}

pub fn ai_model_bad(v: &str) -> String {
    format!(
        "모델 이름은 1~64자의 영문·숫자와 . _ : / @ - 만 쓸 수 있고, 영문이나 숫자로 시작하며 ..은 쓸 수 없습니다: {}",
        safe_name(v)
    )
}

/// The catalog for one kind, as the screen shows it under the model fields.
pub fn ai_catalog_lines(c: &AiModelCatalog) -> Vec<String> {
    let mut lines = vec![format!(
        "{}의 기본 인자 틀: {}",
        ai_kind(c.adapter_kind),
        match &c.default_model_args {
            None => "없음(직접 입력)".to_owned(),
            Some(a) => ai_model_args_text(Some(a.as_slice())),
        }
    )];
    if c.suggested_models.as_slice().is_empty() {
        lines.push(AI_MODEL_SUGGEST_NONE.to_owned());
    } else {
        lines.push(format!(
            "추천 모델 이름: {}",
            c.suggested_models
                .as_slice()
                .iter()
                .map(|m| safe_name(m.as_str()))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !c.verified {
        lines.push(AI_MODEL_UNVERIFIED.to_owned());
    }
    lines
}

pub fn ai_model_set_lines(view: &AiParticipantView, set: &ExecProfileModelSet) -> Vec<String> {
    vec![
        format!("에이전트: {}", ai_participant_title(view)),
        format!(
            "작업 폴더 방식: {} → {}",
            ai_cwd_policy(view.cwd_policy),
            ai_cwd_policy(set.cwd_policy)
        ),
        format!(
            "모델: {} → {}",
            ai_model_text(view.model.as_ref()),
            ai_model_text(set.model.as_ref())
        ),
        format!("MCP: {} → {}", ai_mcp_text(view.mcp), ai_mcp_text(set.mcp)),
        "이 단계에서는 아무것도 바뀌지 않습니다. Bridge가 바뀌는 내용을 확인 화면으로 보여 줍니다."
            .to_owned(),
    ]
}

pub fn ai_model_review_lines(r: &ExecModelReview) -> Vec<String> {
    let args = |a: &Option<bridge_admin::proto::Bounded<ModelArg, 4>>| {
        ai_model_args_text(a.as_ref().map(|a| a.as_slice()))
    };
    vec![
        EXEC_REVIEW_NOTHING.to_owned(),
        format!("이름: {}", quoted_name(&safe_name(r.name.as_str()))),
        format!("프로필 ID: {}", safe_name(r.profile_id.as_str())),
        format!(
            "작업 폴더 방식: {} → {}",
            ai_cwd_policy(r.old_cwd_policy),
            ai_cwd_policy(r.cwd_policy)
        ),
        format!(
            "모델: {} → {}",
            ai_model_text(r.old_model.as_ref()),
            ai_model_text(r.model.as_ref())
        ),
        format!(
            "인자 틀: {} → {}",
            args(&r.old_model_args),
            args(&r.model_args)
        ),
        format!("MCP: {} → {}", ai_mcp_text(r.old_mcp), ai_mcp_text(r.mcp)),
    ]
    .into_iter()
    .chain(ai_model_review_features_on(r))
    .chain([format!("확인 번호: {}", r.review.as_str())])
    .collect()
}

/// The owner switches a confirmed browser change also turns on (`featuresOn`, owner decision
/// 2026-12-17), one line; `None` when there are none. Shared with the console.
pub fn ai_model_review_features_on(r: &ExecModelReview) -> Option<String> {
    let names: Vec<String> = r
        .features_on
        .as_slice()
        .iter()
        .map(|f| format!("{}({})", mcp_feature_name(*f), f.as_str()))
        .collect();
    (!names.is_empty()).then(|| {
        format!(
            "함께 켜지는 기능 스위치: {}. 이 스위치는 전체 설정이라 브라우저를 켠 모든 에이전트에 적용됩니다",
            names.join(", ")
        )
    })
}

pub fn ai_model_review_warnings(r: &ExecModelReview, again: bool) -> Vec<String> {
    let mut out = Vec::new();
    if again {
        out.push(AI_MODEL_REVIEW_AGAIN.to_owned());
    }
    out.push(AI_MODEL_UNVERIFIED.to_owned());
    if r.sessions_end {
        out.push(AI_MODEL_REAPPROVAL_WARNING.to_owned());
    }
    out
}

// ---------------------------------------------------------------------------------------------
// MCP connection (P3g2; `PROTOCOL.md` §13.5, design `admin-gui.md` §3.15): the feature switches,
// the MCP port, the CLI versions that the owner checked, and each agent's CLI config file. Every
// value from the daemon goes through `safe_name` (`safe_lines` for text of several lines). No
// text here ever holds a token value.
// ---------------------------------------------------------------------------------------------

use crate::mcp::FeatureState;
use bridge_admin::proto::{
    MCP_APPLY_WORD, MCP_FEATURE_WORD, MCP_RESTORE_WORD, MCP_STATIC_TOKEN_WORD, McpAdapter,
    McpAgentView, McpChange, McpConnection, McpDetectSource, McpDetectedView, McpFeature,
    McpFeatureView, McpGuide, McpManualView, McpPreviewView, McpReason, McpReviewAction,
    McpReviewView, McpWritten,
};

/// The notes at the top of the screen (Korean, as the owner asked): what it does, that an
/// unverified version is changed only after the owner's review and typed word (with a warning,
/// owner decision 2026-12-10), that the real connection is not checked in this build, and that
/// the manual way is always there.
pub const MCP_NOTES: [&str; 4] = [
    "‘AI 방에서 자동 연결’인 CLI는 Bridge가 AI 방의 CLI를 시작할 때 그 프로세스에만 MCP 끝점을 알려 주므로 설정 파일에 넣을 것이 없습니다. 설정 파일에 예전 agettalk 항목이 남아 있으면 이 PC의 다른 세션이 토큰 없이 접속해 401 오류를 내니 지우세요. 그 밖의 CLI는 설정 파일을 관리하며, 감지와 미리보기는 파일을 읽기만 하고 아무것도 실행하지 않습니다.",
    "직접 확인하지 않은 버전도 미리보기를 확인하고 확인 문구를 입력하면 Bridge가 CLI 설정 파일을 고칩니다(‘확인 안 된 버전’ 경고 표시). 고치기 전에 백업하며 ‘복원’으로 되돌릴 수 있습니다. Bridge는 혼자서 고치지 않습니다.",
    "이 빌드에서는 실제 CLI와의 연결을 확인하지 않았습니다. 수동 안내와 호환 표는 문서를 바탕으로 한 것이며 확인되지 않은 값입니다.",
    MCP_GUIDE_ALWAYS,
];
pub const MCP_GUIDE_ALWAYS: &str = "수동 안내는 언제나 쓸 수 있습니다(미리보기에서 열림). Bridge는 안내의 단계를 대신 실행하지 않습니다.";
/// The connection of a CLI whose lanes get the server at their launch (`laneConfig`).
pub const MCP_LANE_CONNECTED: &str = "AI 방에서 자동 연결";
/// On a `laneConfig` agent's card when its file still has an old `agettalk` entry.
pub const MCP_LANE_LEFTOVER: &str = "▲ 설정 파일에 예전 agettalk 항목이 남아 있습니다. 이 PC의 다른 세션(직접 쓰는 CLI 포함)이 토큰 없이 접속해 401 오류를 냅니다. 지우세요.";
/// Above the removal command of an old entry the Bridge did not write (`manual`).
pub const MCP_LANE_REMOVE_BY_HAND: &str = "직접 넣은 항목이라 Bridge가 지우지 않습니다. 터미널에서 이 명령으로 지우세요(Bridge는 실행하지 않음, 확인되지 않은 안내):";
pub const MCP_SERVER_OFF_NOTE: &str = "▲ MCP 서버 기능이 지금 꺼져 있습니다(이 빌드에 없거나 스위치가 꺼짐). CLI 설정 파일에 항목을 넣어도 지금은 Bridge의 MCP 끝점에 연결되지 않습니다.";

// The agents.
pub const MCP_AGENTS_TITLE: &str = "에이전트 연결";
pub const MCP_AGENTS_EMPTY: &str =
    "MCP 연결을 관리할 에이전트가 없습니다(claude·codex·gemini 종류의 에이전트만 해당).";
pub const MCP_COLUMNS: [&str; 7] = [
    "에이전트",
    "CLI",
    "연결",
    "기록된 버전",
    "직접 확인",
    "레인",
    "읽기 토큰",
];
pub const MCP_DETECT_BUTTON: &str = "감지";
pub const MCP_PREVIEW_BUTTON: &str = "미리보기";
pub const MCP_APPLY_BUTTON: &str = "적용…";
pub const MCP_REMOVE_BUTTON: &str = "제거…";
pub const MCP_RESTORE_BUTTON: &str = "복원…";
pub const MCP_TOKEN_ISSUE_BUTTON: &str = "읽기 토큰 발급…";
pub const MCP_TOKEN_REVOKE_BUTTON: &str = "토큰 폐기…";
pub const MCP_COPY_BUTTON: &str = "복사";
pub const MCP_COPY_NOTE: &str =
    "복사한 값은 클립보드에 남습니다. 붙여 넣은 뒤 다른 내용을 복사해 덮어 두세요.";

// Detection and preview.
pub const MCP_DETECT_TITLE: &str = "버전 감지";
pub const MCP_DETECT_STATIC: &str =
    "승인된 파일과 그 옆의 정보만 읽었습니다. 아무것도 실행하지 않았습니다.";
pub const MCP_CAPABILITIES_UNVERIFIED: &str =
    "▲ CLI의 기능은 확인되지 않았습니다(호환 표는 문서를 바탕으로 한 것입니다).";
pub const MCP_PREVIEW_TITLE: &str = "설정 미리보기와 수동 안내";
pub const MCP_PREVIEW_NONE: &str = "에이전트의 ‘미리보기’를 누르면 바뀔 내용과 수동 안내가 나옵니다. 미리보기는 파일을 읽기만 하고 아무것도 쓰지 않습니다.";
pub const MCP_PREVIEW_AGAIN: &str = "설정 파일을 쓰지 않았습니다. 확인 문구가 맞지 않았거나 미리보기 뒤에 파일이 바뀌어, Bridge가 새 미리보기를 보냈습니다. 새 미리보기를 확인하고 다시 하세요.";
pub const MCP_DIFF_LABEL: &str = "넣을 항목(Bridge 항목만, 파일의 다른 부분은 보이지 않음):";
pub const MCP_NO_PLAN: &str = "바꿀 내용을 만들 수 없습니다. 아래 수동 안내를 따르세요.";
pub const MCP_APPLY_OFF_WHY: &str =
    "Bridge가 지금 자동 적용을 허락하지 않아 ‘적용’은 꺼져 있습니다. 아래 수동 안내를 따르세요.";
pub const MCP_MANUAL_TITLE: &str = "수동 안내";

// The feature switches.
pub const MCP_FEATURES_TITLE: &str = "기능 스위치";
pub const MCP_FEATURES_NOTE: &str = "켜려면 확인 문구 ‘기능 켜기’가 필요합니다. 끄기는 바로 저장됩니다. 실제로 쓰이려면 이 빌드에 들어 있고, 스위치가 켜져 있고, 필요한 다른 기능도 켜져 있어야 합니다.";
pub const MCP_FEATURE_ON_BUTTON: &str = "켜기…";
pub const MCP_FEATURE_OFF_BUTTON: &str = "끄기…";
pub const MCP_FEATURE_NOT_BUILT: &str = "이 빌드에는 이 기능이 들어 있지 않습니다(켤 수 없음).";
pub const MCP_FEATURE_NOT_LISTED: &str = "목록에 없는 기능입니다. 다시 읽으세요.";
pub const MCP_FEATURE_SAME: &str = "이미 그 상태입니다.";

// The port.
pub const MCP_PORT_SECTION: &str = "MCP 포트";
pub const MCP_PORT_NOTE: &str = "MCP 끝점은 이 PC 안(127.0.0.1)에서만 열립니다. 이 포트를 열 수 없으면 다른 포트를 시도하지 않고 MCP를 끕니다.";
pub const MCP_PORT_LABEL: &str = "새 포트(1024 이상)";
pub const MCP_PORT_BUTTON: &str = "포트 저장…";
pub const MCP_PORT_SAME: &str = "지금 저장된 포트와 같습니다.";

// The verified versions.
pub const MCP_VERIFIED_TITLE: &str = "직접 확인한 CLI 버전";
pub const MCP_VERIFIED_EMPTY: &str = "아직 직접 확인한 버전이 없습니다. 설정 파일 자동 수정은 되지만 ‘확인 안 된 버전’ 경고가 함께 나옵니다.";
pub const MCP_VERIFIED_ONLY_TRIED: &str = "▲ 실제 CLI로 직접 써 보고 확인한 버전만 표시하세요. 표시한 버전에는 ‘확인 안 된 버전’ 경고가 나오지 않습니다. 확인하지 않은 버전은 표시하지 마세요.";
pub const MCP_ADAPTER_LABEL: &str = "CLI";
pub const MCP_VERSION_LABEL: &str = "버전(예: 1.0.50)";
pub const MCP_VERIFIED_ADD_BUTTON: &str = "검증 버전 추가…";
pub const MCP_VERIFIED_REMOVE_BUTTON: &str = "삭제…";

// Dialogs.
pub const MCP_FEATURE_ON_TITLE: &str = "기능 켜기";
pub const MCP_FEATURE_OFF_TITLE: &str = "기능 끄기";
pub const MCP_PORT_TITLE: &str = "MCP 포트 저장";
pub const MCP_VERIFIED_ADD_TITLE: &str = "검증 버전 추가";
pub const MCP_VERIFIED_REMOVE_TITLE: &str = "검증 버전 삭제";
pub const MCP_APPLY_TITLE: &str = "CLI 설정 파일 수정";
pub const MCP_REMOVE_TITLE: &str = "Bridge 항목 제거";
pub const MCP_RESTORE_TITLE: &str = "CLI 설정 파일 복원";
pub const MCP_TOKEN_ISSUE_TITLE: &str = "읽기 토큰 발급";
pub const MCP_TOKEN_REVOKE_TITLE: &str = "읽기 토큰 폐기";
pub const MCP_REVIEW_OPEN: &str = "확인 화면 열기";
pub const MCP_FEATURE_OFF_CONFIRM: &str = "끄기";
pub const MCP_PORT_CONFIRM: &str = "저장";
pub const MCP_VERIFIED_REMOVE_CONFIRM: &str = "삭제";
pub const MCP_APPLY_CONFIRM: &str = "설정 파일 수정";
pub const MCP_REMOVE_CONFIRM: &str = "제거";
pub const MCP_RESTORE_CONFIRM: &str = "복원";
pub const MCP_TOKEN_REVOKE_CONFIRM: &str = "폐기";
pub const MCP_FIRST_SEND_NOTE: &str =
    "이 단계에서는 아무것도 바뀌지 않습니다. Bridge가 확인할 내용과 확인 문구를 보여 줍니다.";
pub const MCP_APPLY_WARNINGS: [&str; 3] = [
    "▲ Bridge가 이 CLI의 설정 파일을 고칩니다. 고치기 전에 지금 파일을 백업하고, 쓴 뒤 다시 읽어 확인합니다.",
    "▲ 미리보기 뒤에 파일이 바뀌었으면 쓰지 않고 새 미리보기를 보냅니다.",
    "▲ 설정 파일에는 토큰 값이 아니라 환경 변수 참조만 씁니다. 되돌리려면 ‘복원’을 쓰세요.",
];
pub const MCP_TOKEN_ONCE_WARNING: &str = "▲ 토큰 값은 발급할 때 한 번만 보여 줍니다. Bridge는 값을 보관하지 않고(해시만 남김) 이 PC 화면도 창을 닫으면 지웁니다. 읽기 도구만 쓸 수 있습니다.";
pub const MCP_TOKEN_REVOKE_WARNING: &str =
    "▲ 폐기하면 그 토큰을 넣어 둔 CLI는 더 이상 MCP에 접속할 수 없습니다.";
pub const MCP_REVIEW_AGAIN: &str = "▲ 내용이 바뀌었습니다. 다시 확인하세요: 방금 확인한 내용과 Bridge가 지금 확인한 내용이 다릅니다. 아직 아무것도 바뀌지 않았습니다. 아래의 새 내용을 읽고 다시 입력하세요.";
pub const MCP_WORD_PROMPT_FEATURE: &str = "위 내용을 확인했으면 ‘기능 켜기’를 입력하세요:";
/// Shown above a dialog's input field, before the exact words to type (every typed word).
pub const CONFIG_TYPE_EXACT_LABEL: &str = "아래 입력 칸에 그대로 입력할 문구:";
/// The empty input field's placeholder.
pub const CONFIG_TYPE_HINT: &str = "여기에 입력하세요";
/// The first "기능 켜기" dialog: where the typed word comes next.
pub const MCP_FEATURE_ON_NEXT: &str = "[확인 화면 열기]를 누르면 다음 확인 창이 열리고, 그 창의 입력 칸에 ‘기능 켜기’를 입력해 켭니다.";
pub const MCP_WORD_PROMPT_VERIFIED: &str =
    "실제 CLI로 직접 확인했으면 ‘실제 확인 완료’를 입력하세요:";
pub const MCP_WORD_PROMPT_APPLY: &str = "위 내용을 확인했으면 ‘설정 파일 수정’을 입력하세요:";
pub const MCP_WORD_PROMPT_RESTORE: &str = "위 내용을 확인했으면 ‘설정 복원’을 입력하세요:";
pub const MCP_WORD_PROMPT_TOKEN: &str = "위 내용을 확인했으면 ‘읽기 토큰 발급’을 입력하세요:";
pub const MCP_WORD_PROMPT_OTHER: &str = "Bridge가 요구한 확인 문구를 그대로 입력하세요:";

// Why a dialog is not offered.
pub const MCP_PREVIEW_OTHER_AGENT: &str = "이 미리보기는 다른 에이전트의 것입니다.";
pub const MCP_APPLY_NO_PLAN: &str = "바꿀 내용이 없는 미리보기입니다. 수동 안내를 따르세요.";
pub const MCP_APPLY_NOT_AUTO: &str =
    "Bridge가 지금 자동 적용을 허락하지 않습니다. 수동 안내를 따르세요.";
pub const MCP_APPLY_UNCHANGED: &str = "설정 파일에 이미 같은 항목이 있습니다. 바꿀 것이 없습니다.";
pub const MCP_REMOVE_NOT_AUTO: &str =
    "Bridge가 쓴 항목(연결: 자동)만 제거할 수 있습니다. 직접 넣은 항목은 직접 지우세요.";
pub const MCP_TOKEN_ALREADY: &str = "이 에이전트에는 이미 읽기 토큰이 있습니다. 먼저 폐기하세요.";
pub const MCP_TOKEN_NONE: &str = "이 에이전트에는 읽기 토큰이 없습니다.";

// The one-time token window.
pub const MCP_TOKEN_WINDOW_TITLE: &str = "읽기 토큰 (한 번만 보여 줌)";
pub const MCP_TOKEN_WINDOW_LINES: [&str; 3] = [
    "이 값은 지금 한 번만 보여 줍니다. 창을 닫으면 다시 볼 수 없고, Bridge도 이 PC 화면도 값을 보관하지 않습니다.",
    "CLI 설정에 직접 넣으세요. 이 토큰은 이 에이전트의 읽기 도구만 쓸 수 있습니다.",
    "잃어버렸으면 폐기한 뒤 새로 발급하세요.",
];
pub const MCP_TOKEN_COPY: &str = "토큰 복사";
pub const MCP_TOKEN_CLOSE: &str = "확인했습니다. 닫기";

// The model list step of the agent area (AI CLI profile screen).
pub const AI_MODEL_LIST_BUTTON: &str = "MCP 연결과 모델 목록…";
pub const AI_MODEL_LIST_TITLE: &str = "MCP 연결과 모델 목록";
pub const AI_MODEL_LIST_NOTES: [&str; 2] = [
    "모델 목록은 Bridge에 들어 있는 정적인 제안 목록이며, CLI에서 읽어 온 것이 아닙니다. 확인되지 않은 값입니다.",
    "CLI 설정 파일 연결(적용·수동 안내)은 ‘MCP 연결’ 화면에서 합니다.",
];
pub const AI_MODEL_LIST_NO_ADAPTER: &str =
    "generic 종류는 MCP 연결 대상이 아니어서 버전을 감지하지 않습니다.";
pub const AI_MODEL_LIST_DETECT_AGAIN: &str = "다시 감지";
pub const AI_MODEL_LIST_PICK: &str = "제안 목록에서 고르기";
pub const AI_MODEL_LIST_FREE: &str = "기본 모델(직접 입력, 비우면 CLI 기본값)";
pub const AI_MODEL_LIST_SAVE: &str = "기본 모델로 저장…";

/// Text of several lines from the daemon, each line made safe.
pub fn safe_lines(s: &str) -> String {
    s.split('\n').map(safe_name).collect::<Vec<_>>().join("\n")
}

pub fn mcp_feature_name(f: McpFeature) -> &'static str {
    match f {
        McpFeature::McpServer => "MCP 서버(이 PC 안의 끝점)",
        McpFeature::McpRead => "MCP 읽기 도구",
        McpFeature::McpPost => "MCP 메시지 보내기",
        McpFeature::Delegation => "작업 위임",
        McpFeature::McpScheduleDraft => "스케줄 초안",
        McpFeature::Scheduler => "스케줄 실행",
        McpFeature::SchedulerMonitor => "스케줄 감시",
        McpFeature::McpApprovalRequest => "MCP 승인 요청",
        McpFeature::StandingApprovals => "상시 승인",
        McpFeature::CliRegAutoApply => "CLI 설정 파일 자동 적용",
        McpFeature::McpBrowser => "에이전트 브라우저",
        McpFeature::BrowserCredentials => "브라우저 로그인 정보 입력",
        McpFeature::BrowserLiveView => "브라우저 화면 보기",
        McpFeature::BrowserRemoteControl => "브라우저 원격 조작",
        McpFeature::McpDesktop => "에이전트 데스크톱 VM",
        McpFeature::DesktopLiveView => "데스크톱 VM 화면 보기·조작",
        McpFeature::PhoneAttach => "휴대폰 첨부",
    }
}

pub fn mcp_feature_state(s: FeatureState) -> &'static str {
    match s {
        FeatureState::NotBuilt => "이 빌드에 포함되지 않음",
        FeatureState::Off => "꺼짐",
        FeatureState::OnWaiting => "스위치는 켜짐, 필요한 다른 기능이 꺼져 있어 아직 쓰이지 않음",
        FeatureState::On => "켜짐(쓰이는 중)",
    }
}

/// One feature's line: its name, its wire name and how it stands.
pub fn mcp_feature_line(v: &McpFeatureView) -> String {
    format!(
        "{} ({}) — {}",
        mcp_feature_name(v.feature),
        v.feature.as_str(),
        mcp_feature_state(crate::mcp::feature_state(v))
    )
}

pub fn mcp_adapter_name(a: McpAdapter) -> &'static str {
    match a {
        McpAdapter::Claude => "claude",
        McpAdapter::Codex => "codex",
        McpAdapter::Gemini => "gemini",
    }
}

pub fn mcp_connection(c: McpConnection) -> &'static str {
    match c {
        McpConnection::None => "연결 없음",
        McpConnection::Manual => "수동(직접 넣은 항목)",
        McpConnection::Auto => "자동(Bridge가 쓴 항목)",
        McpConnection::StaticRo => "조회용 토큰",
        McpConnection::StaticExpired => {
            "조회용 토큰 만료됨(Bridge 재시작이나 긴급 차단으로 끝남, 다시 발급하세요)"
        }
        McpConnection::Unknown => "알 수 없음(파일을 읽거나 해석할 수 없음)",
    }
}

pub fn mcp_detect_source(s: McpDetectSource) -> &'static str {
    match s {
        McpDetectSource::PackageJson => "package.json",
        McpDetectSource::VersionInfo => "실행 파일의 버전 정보",
        McpDetectSource::FolderName => "폴더 이름",
    }
}

pub fn mcp_change(c: McpChange) -> &'static str {
    match c {
        McpChange::Added => "새로 넣음",
        McpChange::Replaced => "Bridge 항목을 바꿈",
        McpChange::Unchanged => "이미 같음(바꿀 것 없음)",
    }
}

/// Why the Bridge does not (or did not) write the file. The manual guide stays the way.
pub fn mcp_reason(r: McpReason) -> &'static str {
    match r {
        McpReason::FeatureNotBuilt => "이 빌드에 포함되지 않은 기능입니다",
        McpReason::FeatureOff => "필요한 기능 스위치가 꺼져 있습니다",
        McpReason::ProfileNotApproved => {
            "프로필이 지금 승인된 상태가 아닙니다(재승인 필요 또는 비활성)"
        }
        McpReason::ProfileChanged => {
            "승인한 뒤 프로필의 파일이 바뀌어 아무것도 읽지 않았습니다. 다시 승인하세요"
        }
        McpReason::VersionUnknown => {
            "승인된 파일에서 버전을 알 수 없습니다(읽을 곳이 없거나 출처마다 다름). 이 CLI의 지금 설정 형식으로 씁니다"
        }
        McpReason::NotVerified => "이 버전은 직접 확인하지 않았습니다",
        McpReason::LaneRunning => {
            "이 CLI의 레인이 실행 중입니다. CLI가 파일을 직접 고칠 수 있어 건드리지 않습니다"
        }
        McpReason::ChangedSinceReview => "미리보기 뒤에 파일이 바뀌었습니다. 다시 미리보기 하세요",
        McpReason::BackupFailed => "백업을 쓸 수 없어 아무것도 하지 않았습니다",
        McpReason::FileRefused => "바로가기·링크이거나, 파일이 아니거나, 4 MiB를 넘습니다",
        McpReason::FileCorrupt => "파일 내용을 해석할 수 없습니다",
        McpReason::Unsupported => "Bridge가 고치지 않는 형식입니다(주석, 중복 키, 다른 구조)",
        McpReason::Collision => "Bridge가 관리하지 않는 agettalk 항목이 이미 있습니다",
        McpReason::ManualOnly => {
            "이 CLI는 환경 변수를 참조할 수 없습니다. 읽기 토큰을 발급해 직접 넣으세요"
        }
        McpReason::NotOwned => "agettalk 항목이 Bridge가 쓴 것이 아닙니다",
        McpReason::NothingRecorded => "Bridge가 이 CLI의 파일에 쓴 기록이 없습니다",
        McpReason::VerifyFailed => "다시 읽은 내용이 쓴 내용과 다릅니다",
        McpReason::LaneConfig => {
            "이 CLI는 AI 방에서 자동 연결됩니다. 설정 파일에는 쓰지 않습니다(남은 예전 항목은 ‘제거’로 지우세요)"
        }
    }
}

/// The connection of a CLI whose lanes get the server at their launch ([`McpAgentView`]'s
/// `laneConfig`): always "AI 방에서 자동 연결", and what is left of an old entry in its file.
pub fn mcp_lane_connection(c: McpConnection) -> &'static str {
    match c {
        McpConnection::None => MCP_LANE_CONNECTED,
        McpConnection::Auto => "AI 방에서 자동 연결 · 예전 등록이 남아 있음(‘제거’를 누르세요)",
        McpConnection::Manual => {
            "AI 방에서 자동 연결 · 직접 넣은 예전 항목이 남아 있음(직접 지우세요)"
        }
        McpConnection::StaticRo => "AI 방에서 자동 연결 · 조회용 토큰도 있음",
        McpConnection::StaticExpired => "AI 방에서 자동 연결 · 조회용 토큰 만료됨",
        McpConnection::Unknown => "AI 방에서 자동 연결 · 설정 파일을 읽을 수 없음",
    }
}

/// The command that takes an old user-scope `agettalk` entry out of a CLI's config by hand
/// (shown for a `laneConfig` agent whose entry the Bridge did not write; never run by it).
pub fn mcp_lane_remove_command(a: McpAdapter) -> &'static str {
    match a {
        McpAdapter::Claude => "claude mcp remove agettalk --scope user",
        McpAdapter::Codex => "codex mcp remove agettalk",
        McpAdapter::Gemini => "gemini mcp remove --scope user agettalk",
    }
}

/// The "연결" cell of an agent.
pub fn mcp_agent_connection(a: &McpAgentView) -> &'static str {
    if a.lane_config {
        mcp_lane_connection(a.connection)
    } else {
        mcp_connection(a.connection)
    }
}

pub fn mcp_review_title(a: McpReviewAction) -> &'static str {
    match a {
        McpReviewAction::FeatureOn => "기능 켜기 확인",
        McpReviewAction::CliVerified => "검증 버전 추가 확인",
        McpReviewAction::Restore => "CLI 설정 파일 복원 확인",
        McpReviewAction::StaticToken => "읽기 토큰 발급 확인",
    }
}

pub fn mcp_review_confirm(a: McpReviewAction) -> &'static str {
    match a {
        McpReviewAction::FeatureOn => "켜기 확정",
        McpReviewAction::CliVerified => "추가 확정",
        McpReviewAction::Restore => "복원 확정",
        McpReviewAction::StaticToken => "발급 확정",
    }
}

/// A word that an MCP review or preview asks for → the prompt that asks for it.
pub fn mcp_word_prompt(word: &str) -> &'static str {
    if word == MCP_FEATURE_WORD {
        MCP_WORD_PROMPT_FEATURE
    } else if word == bridge_admin::proto::CLI_VERIFIED_WORD {
        MCP_WORD_PROMPT_VERIFIED
    } else if word == MCP_APPLY_WORD {
        MCP_WORD_PROMPT_APPLY
    } else if word == MCP_RESTORE_WORD {
        MCP_WORD_PROMPT_RESTORE
    } else if word == MCP_STATIC_TOKEN_WORD {
        MCP_WORD_PROMPT_TOKEN
    } else {
        MCP_WORD_PROMPT_OTHER
    }
}

pub fn mcp_port_bad(v: &str) -> String {
    format!("포트는 1024~65535의 숫자입니다: {}", safe_name(v))
}

pub fn mcp_version_bad(v: &str) -> String {
    format!(
        "버전은 1~64자의 영문·숫자와 . + - 만 씁니다(예: 1.0.50): {}",
        safe_name(v)
    )
}

pub fn mcp_version_listed(a: McpAdapter, v: &str) -> String {
    format!(
        "이미 직접 확인한 버전입니다: {} {}",
        mcp_adapter_name(a),
        safe_name(v)
    )
}

pub fn mcp_omitted(n: u32) -> Option<String> {
    (n > 0).then(|| format!("보여 주지 못한 에이전트가 {n}개 있습니다."))
}

/// A refused MCP change on its screen.
pub fn mcp_error(code: ErrorCode) -> Option<&'static str> {
    Some(match code {
        ErrorCode::ConfigLocked => {
            "긴급 차단 중이라 넓히는 MCP 변경(기능 켜기, 포트, 검증 버전 추가, 설정 파일 수정, 읽기 토큰 발급)은 하지 않았습니다. 기능 끄기·버전 삭제·항목 제거·복원·토큰 폐기는 됩니다. 차단을 해제한 뒤 다시 하세요"
        }
        ErrorCode::ItemNotFound => {
            "목록을 읽은 뒤 설정이 바뀌었거나 그런 항목·에이전트가 없습니다. 아무것도 바꾸지 않았습니다. 다시 읽은 뒤 다시 하세요"
        }
        ErrorCode::InvalidSetting => {
            "받을 수 없는 값입니다(1024 미만 포트, 버전 형식). 저장하지 않았습니다"
        }
        ErrorCode::AlreadyExists => {
            "이미 있습니다(같은 검증 버전, 이 에이전트의 읽기 토큰, 또는 Bridge가 쓴 항목). 토큰은 먼저 폐기하세요"
        }
        ErrorCode::TooMany => "검증 버전은 32개까지입니다. 쓰지 않는 버전을 먼저 삭제하세요",
        ErrorCode::FileUnreadable => "설정 파일을 읽을 수 없습니다",
        _ => return None,
    })
}

/// An agent's heading: its name and CLI.
pub fn mcp_agent_title(a: &McpAgentView) -> String {
    format!(
        "{} · {}",
        quoted_name(&safe_name(a.name.as_str())),
        mcp_adapter_name(a.adapter)
    )
}

/// An agent's cells, in the order of [`MCP_COLUMNS`].
pub fn mcp_agent_cells(a: &McpAgentView) -> [String; 7] {
    let yes_no = |b: bool| if b { "예" } else { "아니요" };
    [
        safe_name(a.name.as_str()),
        mcp_adapter_name(a.adapter).to_owned(),
        mcp_agent_connection(a).to_owned(),
        // The version and the owner's check only matter for writing the file: not for a
        // `laneConfig` CLI.
        if a.lane_config {
            "—".to_owned()
        } else {
            a.detected_version
                .as_ref()
                .map_or("없음".to_owned(), |v| safe_name(v.as_str()))
        },
        if a.lane_config { "—" } else { yes_no(a.verified) }.to_owned(),
        if a.lane_running {
            "실행 중"
        } else {
            "없음"
        }
        .to_owned(),
        if a.static_token { "있음" } else { "없음" }.to_owned(),
    ]
}

pub fn mcp_port_current(port: u16, saved: bool) -> String {
    if saved {
        format!("지금 포트: {port}")
    } else {
        format!("지금 포트: {port} (저장된 값 없음, 기본값)")
    }
}

pub fn mcp_detected_summary(d: &McpDetectedView) -> String {
    format!(
        "버전 감지(실행 없음): {} · 직접 확인 {} · 자동 적용 {}",
        d.version
            .as_ref()
            .map_or("알 수 없음".to_owned(), |v| safe_name(v.as_str())),
        if d.verified { "예" } else { "아니요" },
        match (d.auto_apply, d.verified) {
            (true, true) => "가능",
            (true, false) => "가능(확인 안 된 버전)",
            (false, _) => "하지 않음",
        }
    )
}

pub fn mcp_detected_lines(d: &McpDetectedView) -> Vec<String> {
    let sources: Vec<&str> = d
        .sources
        .as_slice()
        .iter()
        .map(|s| mcp_detect_source(*s))
        .collect();
    let mut out = vec![
        MCP_DETECT_STATIC.to_owned(),
        format!(
            "감지한 버전: {}",
            d.version
                .as_ref()
                .map_or("알 수 없음".to_owned(), |v| safe_name(v.as_str()))
        ),
        format!(
            "읽은 곳: {}",
            if sources.is_empty() {
                "없음".to_owned()
            } else {
                sources.join(", ")
            }
        ),
        format!(
            "호환 표: {}",
            if d.compat_known {
                "이 버전을 다루는 줄이 있음(문서 기준)"
            } else {
                "이 버전을 다루는 줄이 없음"
            }
        ),
        format!(
            "직접 확인한 버전: {}",
            if d.verified { "예" } else { "아니요" }
        ),
        match (d.auto_apply, d.reason) {
            (true, Some(r)) => format!(
                "자동 적용: 가능(확인 안 된 버전, 미리보기와 확인 문구가 필요함) — ▲ {}",
                mcp_reason(r)
            ),
            (true, None) => "자동 적용: 가능(미리보기와 확인 문구가 필요함)".to_owned(),
            (false, Some(r)) => format!("자동 적용: 하지 않음 — {}", mcp_reason(r)),
            (false, None) => "자동 적용: 하지 않음".to_owned(),
        },
    ];
    if !d.capabilities_verified {
        out.push(MCP_CAPABILITIES_UNVERIFIED.to_owned());
    }
    out
}

/// The preview's summary lines (the diff and the guide are drawn on their own).
pub fn mcp_preview_lines(p: &McpPreviewView) -> Vec<String> {
    let mut out = vec![
        format!("대상 파일: {}", safe_name(p.target_file.as_str())),
        format!("지금 연결: {}", mcp_connection(p.connection)),
    ];
    match &p.plan {
        Some(plan) => {
            out.push(format!("바뀌는 것: {}", mcp_change(plan.change)));
            out.push(format!("지금 파일 해시: {}", plan.before_hash.as_str()));
            out.push(format!("바뀐 뒤 해시: {}", plan.after_hash.as_str()));
        }
        None => out.push(MCP_NO_PLAN.to_owned()),
    }
    out.push(match (p.auto_apply, p.reason) {
        (true, Some(r)) => format!(
            "자동 적용: 가능(확인 안 된 버전, 확인 문구가 필요함) — ▲ {}",
            mcp_reason(r)
        ),
        (true, None) => "자동 적용: 가능(확인 문구가 필요함)".to_owned(),
        (false, Some(r)) => format!("자동 적용: 하지 않음 — {}", mcp_reason(r)),
        (false, None) => "자동 적용: 하지 않음".to_owned(),
    });
    out
}

/// The guide's own label (the daemon says that it is unverified and not run by the Bridge).
pub fn mcp_guide_label(g: &McpGuide) -> String {
    format!(
        "{} 수동 안내: {}",
        mcp_adapter_name(g.adapter),
        safe_name(g.label.as_str())
    )
}

/// `mcpManual`: the Bridge did not do it (or, with `written`, wrote but read back something
/// else). Never "실패": the file and the guide say what to do.
pub fn mcp_manual_line(m: &McpManualView) -> String {
    if m.written {
        format!(
            "Bridge가 파일을 썼지만 다시 읽은 내용이 쓴 내용과 다릅니다({}). 파일을 확인하고, 필요하면 ‘복원’으로 되돌리세요. 수동 안내도 아래에 있습니다.",
            mcp_reason(m.reason)
        )
    } else {
        format!(
            "Bridge가 설정 파일을 고치지 않았습니다(파일은 그대로): {}. 아래 수동 안내를 따르세요.",
            mcp_reason(m.reason)
        )
    }
}

pub fn mcp_refused_line(r: McpReason) -> String {
    format!(
        "Bridge가 이 작업을 하지 않았습니다: {}. 바뀐 것은 없습니다.",
        mcp_reason(r)
    )
}

fn mcp_written_line(what: &str, w: &McpWritten) -> String {
    if !w.changed {
        return format!(
            "파일이 이미 그 상태라 쓰지 않았습니다: {} ({})",
            safe_name(w.profile_id.as_str()),
            mcp_adapter_name(w.adapter)
        );
    }
    format!(
        "{what}: {} ({}). 새 해시 {}{}",
        safe_name(w.profile_id.as_str()),
        mcp_adapter_name(w.adapter),
        w.after_hash.as_str(),
        match &w.backup {
            Some(b) => format!(", 백업 {}", safe_name(b.as_str())),
            None => String::new(),
        }
    )
}

pub fn mcp_feature_set_lines(v: &McpFeatureView, on: bool) -> Vec<String> {
    vec![
        format!(
            "기능: {} ({})",
            mcp_feature_name(v.feature),
            v.feature.as_str()
        ),
        format!("지금: {}", mcp_feature_state(crate::mcp::feature_state(v))),
        if on {
            format!("{MCP_FIRST_SEND_NOTE} {MCP_FEATURE_ON_NEXT}")
        } else {
            "끄면 바로 저장됩니다. 확인 문구는 필요 없습니다.".to_owned()
        },
    ]
}

pub fn mcp_port_lines(old: u16, saved: bool, new: u16) -> Vec<String> {
    vec![
        format!("{} → {new}", mcp_port_current(old, saved)),
        MCP_PORT_NOTE.to_owned(),
    ]
}

pub fn mcp_verified_add_lines(a: McpAdapter, version: &str) -> Vec<String> {
    vec![
        format!(
            "직접 확인한 버전으로 표시: {} {}",
            mcp_adapter_name(a),
            safe_name(version)
        ),
        MCP_FIRST_SEND_NOTE.to_owned(),
    ]
}

pub fn mcp_verified_remove_lines(a: McpAdapter, version: &str) -> Vec<String> {
    vec![
        format!(
            "직접 확인한 버전에서 뺌: {} {}",
            mcp_adapter_name(a),
            safe_name(version)
        ),
        "빼면 이 버전에는 Bridge가 설정 파일을 자동으로 고치지 않습니다. 확인 문구는 필요 없습니다."
            .to_owned(),
    ]
}

pub fn mcp_apply_lines(agent: &McpAgentView, p: &McpPreviewView) -> Vec<String> {
    let mut out = vec![format!("에이전트: {}", mcp_agent_title(agent))];
    out.extend(mcp_preview_lines(p));
    if let Some(plan) = &p.plan {
        out.push(MCP_DIFF_LABEL.to_owned());
        out.push(safe_lines(plan.diff_text.as_str()));
        out.push(format!("확인 번호: {}", plan.review.as_str()));
    }
    out
}

pub fn mcp_remove_lines(agent: &McpAgentView) -> Vec<String> {
    vec![
        format!("에이전트: {}", mcp_agent_title(agent)),
        format!("대상 파일: {}", safe_name(agent.target_file.as_str())),
        "Bridge가 쓴 agettalk 항목만 지웁니다. 파일의 다른 부분은 건드리지 않고, 지우기 전에 백업합니다. 확인 문구는 필요 없습니다.".to_owned(),
    ]
}

pub fn mcp_restore_lines(agent: &McpAgentView) -> Vec<String> {
    vec![
        format!("에이전트: {}", mcp_agent_title(agent)),
        format!("대상 파일: {}", safe_name(agent.target_file.as_str())),
        "Bridge가 마지막으로 쓰기 전의 파일로 되돌립니다. 되돌리기 전에 지금 파일도 백업합니다.".to_owned(),
        "파일이 Bridge가 쓴 그대로면 바로 되돌립니다. 그 뒤에 바뀌었으면 Bridge가 무엇이 다른지 보여 주고 ‘설정 복원’ 입력을 받습니다.".to_owned(),
    ]
}

pub fn mcp_token_issue_lines(agent: &McpAgentView) -> Vec<String> {
    vec![
        format!("에이전트: {}", mcp_agent_title(agent)),
        "환경 변수를 참조할 수 없는 CLI를 위해, 이 에이전트에 묶인 조회용 토큰을 만듭니다."
            .to_owned(),
        MCP_FIRST_SEND_NOTE.to_owned(),
    ]
}

pub fn mcp_token_revoke_lines(agent: &McpAgentView) -> Vec<String> {
    vec![
        format!("에이전트: {}", mcp_agent_title(agent)),
        "이 에이전트의 조회용 토큰을 폐기합니다. 확인 문구는 필요 없습니다.".to_owned(),
    ]
}

pub fn mcp_review_lines(r: &McpReviewView) -> Vec<String> {
    let mut out = vec![EXEC_REVIEW_NOTHING.to_owned()];
    if let Some(id) = &r.profile_id {
        out.push(format!("프로필 ID: {}", safe_name(id.as_str())));
    }
    out.push(safe_lines(r.detail.as_str()));
    out.push(format!("확인 번호: {}", r.review.as_str()));
    out
}

pub fn mcp_review_warnings(r: &McpReviewView, again: bool) -> Vec<String> {
    let mut out = Vec::new();
    if again {
        out.push(MCP_REVIEW_AGAIN.to_owned());
    }
    match r.action {
        McpReviewAction::CliVerified => out.push(MCP_VERIFIED_ONLY_TRIED.to_owned()),
        McpReviewAction::StaticToken => out.push(MCP_TOKEN_ONCE_WARNING.to_owned()),
        McpReviewAction::FeatureOn | McpReviewAction::Restore => {}
    }
    out
}

// ---------------------------------------------------------------------------------------------
// AI 예약 (P4e; design `admin-gui.md` §3.16). The PC lists, pauses, resumes and deletes; it never
// approves (the approval is signed on the phone).
// ---------------------------------------------------------------------------------------------

use crate::schedule::ScheduleAction;
use bridge_admin::proto::{ScheduleAdminView, ScheduleRefusal, ScheduleRunState, ScheduleState};

pub const SCHEDULE_TITLE: &str = "AI 예약";
pub const SCHEDULE_NOTES: [&str; 3] = [
    "AI 에이전트의 예약 작업 목록입니다. 이 PC에서는 일시정지·다시 시작·삭제만 할 수 있습니다.",
    "예약의 승인(만들기, 다시 승인)은 휴대폰에서만 합니다. 승인은 휴대폰의 승인 키로 서명하므로 PC는 승인할 수 없습니다.",
    "예약은 이 PC와 Bridge가 켜져 있을 때만 실행됩니다. 꺼져 있던 동안 놓친 실행은 나중에 하지 않습니다.",
];
pub const SCHEDULE_NOT_WIRED: &str = "이 Bridge에는 아직 PC용 예약 관리 명령이 없습니다. 목록을 읽거나 바꿀 수 없으며, 예약은 휴대폰의 단체방에서 관리합니다.";
pub const SCHEDULE_SCHEDULER_OFF: &str =
    "▲ 예약 실행 기능(scheduler)이 지금 꺼져 있습니다. 어떤 예약도 실행되지 않습니다.";
pub const SCHEDULE_EMPTY: &str = "예약이 없습니다.";
pub const SCHEDULE_COLUMNS: [&str; 7] = [
    "에이전트",
    "프로젝트",
    "규칙",
    "시간대",
    "다음 실행",
    "상태",
    "마지막 결과",
];
pub const SCHEDULE_PAUSE_BUTTON: &str = "일시정지…";
pub const SCHEDULE_RESUME_BUTTON: &str = "다시 시작…";
pub const SCHEDULE_DELETE_BUTTON: &str = "삭제…";
pub const SCHEDULE_PAUSE_ONLY_ACTIVE: &str = "실행 중(활성)인 예약만 일시정지할 수 있습니다.";
pub const SCHEDULE_RESUME_ONLY_PAUSED: &str = "일시정지한 예약만 다시 시작할 수 있습니다.";
pub const SCHEDULE_REAPPROVE_ON_PHONE: &str =
    "프로필·폴더·시간대 정보가 바뀌어 다시 승인해야 합니다. 승인은 휴대폰에서만 할 수 있습니다.";
pub const SCHEDULE_DELETE_NOT_LISTED: &str =
    "끝났거나 아직 승인되지 않은 예약은 삭제할 것이 없습니다.";
pub const SCHEDULE_WORD_PROMPT: &str = "삭제하려면 ‘예약 삭제’를 그대로 입력하세요:";
pub const SCHEDULE_RESUME_WARNING: &str = "▲ 다시 시작하면 다음 실행 시각부터 실행됩니다. 일시정지한 동안 놓친 실행은 하지 않습니다. 긴급 차단 중에는 다시 시작할 수 없습니다.";
pub const SCHEDULE_DELETE_WARNING: &str =
    "▲ 삭제한 예약은 되돌릴 수 없습니다. 다시 쓰려면 휴대폰에서 새로 만들고 승인하세요.";

pub fn schedule_state(s: ScheduleState) -> &'static str {
    match s {
        ScheduleState::Draft => "승인 전 초안",
        ScheduleState::Active => "활성",
        ScheduleState::Paused => "일시정지",
        ScheduleState::NeedsReapproval => "다시 승인 필요(휴대폰)",
        ScheduleState::Ended => "끝남",
    }
}

pub fn schedule_run_state(s: ScheduleRunState) -> &'static str {
    match s {
        ScheduleRunState::Fired => "실행 시작",
        ScheduleRunState::Skipped => "건너뜀",
        ScheduleRunState::Missed => "놓침",
        ScheduleRunState::Retry => "다시 시도 예정",
        ScheduleRunState::Failed => "실행되지 않음(오류)",
        ScheduleRunState::Done => "끝남",
        ScheduleRunState::NeedsConfirmation => "확인 필요(실행하지 않음)",
    }
}

pub fn schedule_refusal(r: ScheduleRefusal) -> &'static str {
    match r {
        ScheduleRefusal::FeatureOff => "예약 실행 기능이 꺼져 있어 다시 시작하지 않았습니다",
        ScheduleRefusal::NeedsReapproval => SCHEDULE_REAPPROVE_ON_PHONE,
        ScheduleRefusal::WrongState => {
            "지금 상태에서는 할 수 없거나 다른 변경이 먼저 처리되었습니다. 다시 읽으세요"
        }
        ScheduleRefusal::StoreUnavailable => "예약 저장소를 지금 읽거나 쓸 수 없습니다",
    }
}

pub fn schedule_action_title(a: ScheduleAction) -> &'static str {
    match a {
        ScheduleAction::Pause => "예약 일시정지",
        ScheduleAction::Resume => "예약 다시 시작",
        ScheduleAction::Delete => "예약 삭제",
    }
}

pub fn schedule_action_confirm(a: ScheduleAction) -> &'static str {
    match a {
        ScheduleAction::Pause => "일시정지",
        ScheduleAction::Resume => "다시 시작",
        ScheduleAction::Delete => "삭제",
    }
}

pub fn schedule_last_run(v: &ScheduleAdminView) -> String {
    match &v.last_run {
        None => "없음".to_owned(),
        Some(r) => {
            let mut s = format!("{} · {}", schedule_run_state(r.state), unix_time(r.due_at));
            if let Some(reason) = &r.reason {
                s.push_str(&format!(" ({})", safe_name(reason.as_str())));
            }
            s
        }
    }
}

/// One schedule's cells, in the order of [`SCHEDULE_COLUMNS`].
pub fn schedule_cells(v: &ScheduleAdminView) -> [String; 7] {
    let agent = match &v.handle {
        Some(h) => format!(
            "@{} {}",
            safe_name(h.as_str()),
            quoted_name(&safe_name(v.agent_name.as_str()))
        ),
        None => quoted_name(&safe_name(v.agent_name.as_str())),
    };
    [
        agent,
        safe_name(v.project.as_str()),
        safe_name(v.rule_text.as_str()),
        safe_name(v.tz.as_str()),
        v.next_run
            .as_ref()
            .map_or("없음".to_owned(), |n| safe_name(n.as_str())),
        match &v.reason {
            Some(r) => format!("{} ({})", schedule_state(v.state), safe_name(r.as_str())),
            None => schedule_state(v.state).to_owned(),
        },
        schedule_last_run(v),
    ]
}

pub fn schedule_dialog_lines(v: &ScheduleAdminView, a: ScheduleAction) -> Vec<String> {
    let [agent, project, rule, tz, next, state, last] = schedule_cells(v);
    let mut out = vec![
        format!("예약 ID: {}", safe_name(v.schedule_id.as_str())),
        format!("에이전트: {agent}"),
        format!("프로젝트: {project}"),
        format!("규칙: {rule} · 시간대 {tz}"),
        format!("다음 실행: {next}"),
        format!(
            "상태: {state} · 실행 {}회 · 마지막 결과: {last}",
            v.fired_count
        ),
    ];
    out.push(
        match a {
            ScheduleAction::Pause => "일시정지하면 다시 시작할 때까지 실행하지 않습니다. 확인 문구는 필요 없습니다.",
            ScheduleAction::Resume => "다시 시작은 승인한 내용이 그대로일 때만 됩니다(서명 없음). 바뀌었으면 휴대폰에서 다시 승인해야 합니다.",
            ScheduleAction::Delete => "예약을 끝내고 지웁니다. 실행 중인 작업은 그대로 끝까지 갑니다.",
        }
        .to_owned(),
    );
    out
}

pub fn schedule_dialog_warnings(a: ScheduleAction) -> Vec<String> {
    match a {
        ScheduleAction::Pause => Vec::new(),
        ScheduleAction::Resume => vec![SCHEDULE_RESUME_WARNING.to_owned()],
        ScheduleAction::Delete => vec![SCHEDULE_DELETE_WARNING.to_owned()],
    }
}

pub fn schedule_omitted(n: u32) -> Option<String> {
    (n > 0).then(|| format!("보여 주지 못한 예약이 {n}개 있습니다."))
}
