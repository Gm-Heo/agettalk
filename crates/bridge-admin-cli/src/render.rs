//! Every result into text and an exit code. The wording comes from `admin_view::text` wherever
//! it fits. Rules (design section 3 and A30.6):
//! - "Unconfirmed" is "결과 확인 안 됨 — 실행됐을 수도 있음", never "실패", "not locked" or "not run".
//! - Unknown values are "알 수 없음", never left out and never shown as safe.
//! - Only `NotSent` and `NotRun` of the **whole action** say that nothing ran.

use std::time::Instant;

use admin_view::convert::{AbandonOutcome, ChangeOutcome, ForceOutcome};
use admin_view::health::{AdminChannelReport, Warning};
use admin_view::status::{LastState, RunningLine, StatusVm, status_vm};
use admin_view::text;
use bridge_admin::proto::{
    AdminChannel, AuditPage, Device, ErrorCode, FrozenPersistence, LockSaveResult, OkResult,
    OperationStatus, Outcome, PairingView, Refusal, SaveResult, ShutdownMeaning, ShutdownView,
    UnsavedView,
};
use bridge_admin::transport::{
    ConnectError, LockNowResult, NotSentReason, NothingThisTime, OpenError, RequestError,
    StopResult,
};

use crate::codes::Code;

/// Lines to print, and what they come to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    pub lines: Vec<String>,
    pub code: Code,
}

impl Shown {
    pub fn new(code: Code, lines: Vec<String>) -> Self {
        Shown { lines, code }
    }

    pub fn one(code: Code, line: impl Into<String>) -> Self {
        Shown {
            lines: vec![line.into()],
            code,
        }
    }
}

/// The one text for a result that may have run.
pub const UNCONFIRMED: &str = "결과 확인 안 됨 — 실행됐을 수도 있음. `agettalk-admin status`로 상태를 확인하세요. 자동으로 다시 보내지 않습니다.";

// ---------------------------------------------------------------------------------------------
// Connecting
// ---------------------------------------------------------------------------------------------

/// The code for a request that wasn't sent: untrusted, unreachable, or only not run.
pub fn not_sent_code(reason: NotSentReason) -> Code {
    match reason {
        NotSentReason::Connect(ConnectError::UntrustedServer(_)) => Code::Untrusted,
        NotSentReason::Connect(
            ConnectError::Unreachable(_)
            | ConnectError::Busy
            | ConnectError::DeadlinePassed
            | ConnectError::TooManyAttempts
            | ConnectError::Thread(_)
            | ConnectError::Unsupported,
        ) => Code::Unconfirmed,
        NotSentReason::Encode(_)
        | NotSentReason::Random(_)
        | NotSentReason::DeadlinePassed
        | NotSentReason::SessionClosed
        | NotSentReason::WrongCall
        | NotSentReason::OtherAction
        | NotSentReason::WarningChanged
        | NotSentReason::OtherStateLog => Code::NotRun,
    }
}

fn not_sent_text(reason: NotSentReason) -> String {
    match reason {
        NotSentReason::Connect(ConnectError::UntrustedServer(why)) => format!(
            "{} ({})",
            text::conn_state(admin_view::actions::ConnState::UntrustedServer),
            text::untrusted(why)
        ),
        other => text::not_sent_reason(other),
    }
}

/// Hello failed. No command of this run was sent.
pub fn open_error(e: &OpenError, cli_version: &str) -> Shown {
    match e {
        OpenError::NotSent(reason) => Shown::one(
            not_sent_code(*reason),
            format!("{}. 이 명령은 보내지 않았습니다.", not_sent_text(*reason)),
        ),
        OpenError::Mismatch(m) => {
            Shown::new(
                Code::VersionMismatch,
                vec![
                format!("버전이 다릅니다: {}", text::version_mismatch(m, cli_version)),
                "긴급 차단(lock)과 정상 종료(stop)만 할 수 있습니다. 이 명령은 보내지 않았습니다."
                    .to_owned(),
            ],
            )
        }
        OpenError::Refused(_) => Shown::one(
            Code::Unconfirmed,
            "Bridge가 연결을 받지 않았습니다(바쁨 등). 이 명령은 보내지 않았습니다.",
        ),
        OpenError::NoReply(_) => Shown::one(
            Code::Unconfirmed,
            "Bridge의 응답을 확인하지 못했습니다. 이 명령은 보내지 않았습니다.",
        ),
    }
}

/// A read with no answer. Reading again is harmless, but this CLI doesn't do it by itself.
pub fn read_error(what: &str, e: &RequestError) -> Shown {
    let code = match e {
        RequestError::NotSent(reason) => match not_sent_code(*reason) {
            Code::Untrusted => Code::Untrusted,
            _ => Code::Unconfirmed,
        },
        RequestError::Unconfirmed(_) => Code::Unconfirmed,
    };
    Shown::one(code, text::read_error(what, e))
}

// ---------------------------------------------------------------------------------------------
// LockNow and the graceful stop (frozen first frames)
// ---------------------------------------------------------------------------------------------

pub fn lock_now(result: &LockNowResult) -> Shown {
    match result {
        LockNowResult::Confirmed(applied) => Shown::new(
            // A frozen reply never says "saved".
            Code::AppliedUnsaved,
            vec![
                format!(
                    "■ 차단됨 — {}",
                    text::frozen_persistence(applied.persistence)
                ),
                format!("끊은 연결: {}", applied.connections_cut),
                match applied.persistence {
                    FrozenPersistence::Pending | FrozenPersistence::Unrecognized => {
                        "저장됐는지는 `agettalk-admin status`로 확인하세요.".to_owned()
                    }
                    FrozenPersistence::NotSaved => text::RESTART_STEPS[0].to_owned(),
                },
            ],
        ),
        LockNowResult::NothingThisTime(nothing) => {
            let (code, why) = match nothing {
                NothingThisTime::NotSent(reason) => (not_sent_code(*reason), not_sent_text(*reason)),
                NothingThisTime::Refused(_) => (
                    Code::Unconfirmed,
                    "Bridge가 이번 요청은 처리하지 않았습니다".to_owned(),
                ),
            };
            Shown::new(
                // Even a request that wasn't sent says nothing about an earlier one.
                if code == Code::NotRun { Code::Unconfirmed } else { code },
                vec![
                    format!("차단되었는지 확인하지 못했습니다. ({why})"),
                    "이전 요청으로 이미 차단됐을 수 있습니다. `agettalk-admin lock`을 다시 실행하세요. 계속 확인되지 않으면 PC의 네트워크 연결을 끊으세요.".to_owned(),
                ],
            )
        }
        LockNowResult::Unconfirmed(_) => Shown::new(
            Code::Unconfirmed,
            vec![
                UNCONFIRMED.to_owned(),
                "차단되었는지 확인하지 못했습니다. `agettalk-admin lock`을 다시 실행해도 안전합니다. 계속 확인되지 않으면 PC의 네트워크 연결을 끊으세요.".to_owned(),
            ],
        ),
    }
}

pub fn stop(result: &StopResult) -> Shown {
    let code = match result {
        StopResult::Accepted(_) => Code::Done,
        StopResult::NothingThisTime(NothingThisTime::NotSent(reason)) => {
            match not_sent_code(*reason) {
                Code::Untrusted => Code::Untrusted,
                _ => Code::Unconfirmed,
            }
        }
        StopResult::NothingThisTime(NothingThisTime::Refused(_)) | StopResult::Unconfirmed(_) => {
            Code::Unconfirmed
        }
    };
    let line = match result {
        StopResult::Unconfirmed(_) => UNCONFIRMED.to_owned(),
        other => text::stop_result(other),
    };
    Shown::one(code, line)
}

// ---------------------------------------------------------------------------------------------
// Changes
// ---------------------------------------------------------------------------------------------

/// Every result of a change except an answer, which the command reads itself.
pub fn change_not_answered(o: &ChangeOutcome) -> Shown {
    match o {
        ChangeOutcome::NotSent(reason) => Shown::one(
            not_sent_code(*reason),
            format!(
                "보내지 못했습니다. 이 작업은 실행되지 않았습니다. ({})",
                not_sent_text(*reason)
            ),
        ),
        ChangeOutcome::NotRun(_) => Shown::one(Code::NotRun, text::change_outcome(o)),
        // One transmission per run: an earlier answer can't exist. If it ever does, it isn't
        // this run's to judge.
        ChangeOutcome::AnsweredEarlier(_) => Shown::new(
            Code::Unconfirmed,
            vec![text::change_outcome(o), UNCONFIRMED.to_owned()],
        ),
        ChangeOutcome::Unconfirmed(_) => Shown::one(Code::Unconfirmed, UNCONFIRMED),
        ChangeOutcome::Answered { ok, .. } => Shown::one(Code::Unconfirmed, text::ok_result(ok)),
    }
}

/// How an operation ended, and its code. No wildcard: a new outcome doesn't compile.
pub fn outcome_code(o: &Outcome) -> Code {
    let save = |s: &SaveResult| match s {
        SaveResult::Saved(_) => Code::Done,
        SaveResult::NotSaved(_)
        | SaveResult::Unknown(_)
        | SaveResult::SavedRollbackProtectionBehind(_) => Code::AppliedUnsaved,
    };
    match o {
        Outcome::LockSave(l) => match l.result {
            LockSaveResult::Saved(_) => Code::Done,
            LockSaveResult::NotSaved(_)
            | LockSaveResult::Unknown(_)
            | LockSaveResult::SavedRollbackProtectionBehind(_) => Code::AppliedUnsaved,
            LockSaveResult::Superseded(_) => Code::Unconfirmed,
        },
        Outcome::Revoked(r) | Outcome::AlreadyRevoked(r) => save(&r.save),
        Outcome::Unlocked(_) => Code::Done,
        Outcome::StillLocked(_) | Outcome::UnlockSuperseded(_) => Code::NotRun,
        Outcome::StillLockedRestartUncertain(_) => Code::AppliedUnsaved,
        Outcome::PairingStarted(_) | Outcome::RegisteredAwaitingCollection(_) => Code::Done,
        Outcome::PairingStartFailed(_)
        | Outcome::NotRegistered(_)
        | Outcome::EndedAndWithdrawn(_)
        | Outcome::ApprovalStopped(_) => Code::NotRun,
        Outcome::NotWithdrawn(_) => Code::AppliedUnsaved,
        Outcome::Internal(_) => Code::Unconfirmed,
    }
}

/// The end of waiting for an operation that was accepted.
pub fn operation(status: &OperationStatus) -> Shown {
    match status {
        OperationStatus::Done(done) => Shown::one(outcome_code(&done.outcome), text::operation_status(status)),
        OperationStatus::Running => Shown::new(
            Code::Unconfirmed,
            vec![
                "접수됐지만 아직 끝나지 않았습니다. 결과 확인 안 됨 — `agettalk-admin status`로 확인하세요.".to_owned(),
            ],
        ),
        OperationStatus::Unknown | OperationStatus::Lost | OperationStatus::NoAnswer(_) => Shown::new(
            Code::Unconfirmed,
            vec![text::operation_status(status), UNCONFIRMED.to_owned()],
        ),
    }
}

/// A forced shutdown. Only a commit is 3; the daemon's own code is printed apart.
pub fn force(o: &ForceOutcome) -> Shown {
    let code = match o {
        ForceOutcome::Committed { .. } => Code::AppliedUnsaved,
        ForceOutcome::Refused(_) => Code::NotRun,
        ForceOutcome::NotSent(reason) => not_sent_code(*reason),
        ForceOutcome::Unconfirmed(_) => Code::Unconfirmed,
    };
    let mut lines = vec![text::force_outcome(o)];
    match o {
        ForceOutcome::Committed { .. } => {
            if let Some(daemon) = ShutdownMeaning::Forced.daemon_exit_code() {
                lines.push(format!(
                    "Bridge의 예상 종료 코드: {daemon} (이 CLI의 종료 코드와 다름)"
                ));
            }
            lines.push(text::shutdown_meaning(ShutdownMeaning::Forced).to_owned());
        }
        ForceOutcome::Unconfirmed(_) => lines.push(UNCONFIRMED.to_owned()),
        ForceOutcome::Refused(_) | ForceOutcome::NotSent(_) => {}
    }
    lines.push(format!("agettalk-admin 종료 코드: {}", code.as_i32()));
    Shown::new(code, lines)
}

/// "확인 후 종료", with the same codes as a forced shutdown: only a commit is 3, and the
/// daemon's own code (5) is printed apart.
pub fn abandon(o: &AbandonOutcome) -> Shown {
    let code = match o {
        AbandonOutcome::Committed { .. } => Code::AppliedUnsaved,
        AbandonOutcome::Refused(_) => Code::NotRun,
        AbandonOutcome::NotSent(reason) => not_sent_code(*reason),
        AbandonOutcome::Unconfirmed(_) => Code::Unconfirmed,
    };
    let mut lines = vec![text::abandon_outcome(o)];
    match o {
        AbandonOutcome::Committed { .. } => {
            if let Some(daemon) = ShutdownMeaning::Abandoned.daemon_exit_code() {
                lines.push(format!(
                    "Bridge의 예상 종료 코드: {daemon} (이 CLI의 종료 코드와 다름)"
                ));
            }
            lines.push(text::shutdown_meaning(ShutdownMeaning::Abandoned).to_owned());
        }
        AbandonOutcome::Refused(Refusal::Error(ErrorCode::UnsavedChanged)) => {
            lines.push(ABANDON_UNSAVED_HINT.to_owned());
        }
        AbandonOutcome::Unconfirmed(_) => lines.push(UNCONFIRMED.to_owned()),
        AbandonOutcome::Refused(_) | AbandonOutcome::NotSent(_) => {}
    }
    lines.push(format!("agettalk-admin 종료 코드: {}", code.as_i32()));
    Shown::new(code, lines)
}

/// Abandoning never gives up on an unsaved lock or revocation: those need `--force`, whose
/// warning lists them.
pub const ABANDON_UNSAVED_HINT: &str = "저장 안 된 차단·폐기가 있으면 확인 후 종료할 수 없습니다. 먼저 `agettalk-admin status`로 그 항목을 확인하세요. 저장되지 않은 변경을 버리고 끝내려면 `agettalk-admin shutdown --force`를 쓰세요(경고 전체를 보고 FORCE 문구 입력 필요, Bridge 코드 3).";

// ---------------------------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------------------------

/// The daemon's own report (A32), read by admin-view: `none` is "알려진 이상 없음", never
/// "healthy", an unknown label is uncertain, and lost instances are always proven.
fn channel_lines(c: Option<&AdminChannel>) -> Vec<String> {
    let report = c.map(AdminChannelReport::from_wire);
    let mut lines = vec![text::channel_line(report.as_ref())];
    if report.is_some_and(|r| r.restart_advised) {
        lines.push(text::warning(Warning::RestartAdvised));
    }
    lines
}

fn running_line(running: Option<&[RunningLine]>) -> String {
    match running {
        None => format!("실행 중인 작업: {}", text::UNKNOWN),
        Some([]) => "실행 중인 작업: 보고된 것 없음".to_owned(),
        Some(list) => {
            let parts: Vec<String> = list
                .iter()
                .map(|r| {
                    format!(
                        "{} {}",
                        text::operation_kind(r.kind),
                        text::running_count(r.count)
                    )
                })
                .collect();
            format!("실행 중인 작업: {}", parts.join(", "))
        }
    }
}

fn unsaved_items(view: &UnsavedView) -> Vec<String> {
    let Ok(details) = view.details() else {
        return Vec::new();
    };
    let mut lines: Vec<String> = details
        .items()
        .iter()
        .map(|item| {
            let id = item
                .device_id()
                .map(|d| format!(" {d}"))
                .unwrap_or_default();
            format!(
                "  - {}{id}: {}",
                text::unsaved_kind(item.kind()),
                text::unsaved_state(item.state())
            )
        })
        .collect();
    if let Some(more) = text::force_items_omitted(details.items_omitted()) {
        lines.push(format!("  - {more}"));
    }
    lines
}

fn pairing_line(p: Option<&PairingView>) -> String {
    match p {
        None => "페어링: 진행 중인 페어링 없음".to_owned(),
        Some(v) => format!(
            "페어링: {} · 남은 시간 {}초 · 세션 {}",
            text::pairing_phase(v.phase),
            v.remaining_ms.get() / 1000,
            v.session_id
        ),
    }
}

/// Everything `status` prints. `last` is `None` if no state could be read: then every line
/// is "알 수 없음".
pub fn status(last: Option<&LastState>, now: Instant) -> Vec<String> {
    let vm: StatusVm = status_vm(last, now);
    let unknown = text::UNKNOWN;
    let mut lines = Vec::new();
    if last.is_none() {
        lines.push(format!("상태: {unknown} (Bridge 상태를 읽지 못했습니다)"));
    }
    lines.push(format!("차단: {}", text::lock_line(&vm.lock)));
    lines.push(format!(
        "종료 단계: {}",
        vm.shutdown.map_or(unknown, text::shutdown_meaning)
    ));
    lines.push(text::blockers(vm.blockers.as_deref()));
    lines.push(format!(
        "저장 안 된 항목: {}",
        text::unsaved_line(&vm.unsaved)
    ));
    if let Some(last) = last {
        lines.extend(unsaved_items(last.state.unsaved()));
    }
    lines.push(running_line(vm.running.as_deref()));
    lines.push(format!(
        "저장 중단: {}",
        vm.saving.map_or(unknown, text::saving_stopped)
    ));
    match vm.concerns {
        Some(c) => lines.push(format!("기타: {}", text::concerns(&c).join(" · "))),
        None => lines.push(format!("기타: {unknown}")),
    }
    lines.push(format!("기기: {}", text::devices_line(vm.devices)));
    let full = last.and_then(|l| l.state.full());
    let channel = last.map(|l| match &l.state {
        admin_view::status::StateKind::Full(s) => s.admin_channel,
        admin_view::status::StateKind::Minimal(s) => s.admin_channel,
    });
    lines.extend(channel_lines(channel.as_ref()));
    lines.push(match full {
        Some(s) => pairing_line(s.pairing.as_ref()),
        None => format!("페어링: {unknown}"),
    });
    lines.push(format!("실행 방식: {}", text::mode(vm.mode)));
    let or_unknown = |v: &Option<String>| v.clone().unwrap_or_else(|| unknown.to_owned());
    lines.push(format!(
        "서버: {} · {} · {}",
        or_unknown(&vm.server.name),
        or_unknown(&vm.server.addr),
        or_unknown(&vm.server.fingerprint)
    ));
    // SEC-KEY-02: the certificate's days left; it says when to renew.
    if let Some(cert) = &vm.server.cert {
        lines.push(text::server_cert_line(cert));
    }
    lines
}

/// The answer to `shutdown`: what the shutdown is waiting for.
pub fn shutdown_view(view: &ShutdownView) -> Vec<String> {
    let blockers: Option<Vec<_>> = view.unsaved.observed().map(|o| {
        o.exit_blockers()
            .map(|b| {
                b.map_or(
                    admin_view::status::BlockerLine::Other,
                    admin_view::status::BlockerLine::Known,
                )
            })
            .collect()
    });
    let mut lines = vec![
        format!(
            "종료 단계: {}",
            text::shutdown_meaning(view.shutdown_meaning())
        ),
        text::blockers(blockers.as_deref()),
        format!(
            "저장 안 된 항목: {}",
            text::unsaved_line(&admin_view::status::unsaved_line(&view.unsaved))
        ),
    ];
    lines.extend(unsaved_items(&view.unsaved));
    lines.extend(channel_lines(Some(&view.admin_channel)));
    lines
}

// ---------------------------------------------------------------------------------------------
// Lists
// ---------------------------------------------------------------------------------------------

pub fn device(d: &Device) -> Vec<String> {
    let mut lines = vec![
        format!("{}", d.device_id),
        format!(
            "  {} {}",
            text::PHONE_NAME_LABEL,
            text::device_name(d.name.as_ref().map(|n| n.as_str()))
        ),
        format!(
            "  {} · {} · {} · {}",
            text::platform_label(&d.platform),
            text::times(d),
            text::connections(d),
            text::last_seen(d)
        ),
        format!(
            "  {}",
            text::fingerprint_line(d.device_spki_fingerprint.as_ref().map(|f| f.as_str()))
        ),
        format!("  {}", text::revocation(&d.revocation)),
        format!("  {}", text::permissions(d)),
        // Given or taken with `device permission` (S8), as on the GUI's device list.
        format!(
            "  {}",
            text::room_create_line(crate::settings_run::has_room_create(d))
        ),
        format!(
            "  {}",
            text::browser_credential_line(crate::settings_run::has_permission(
                d,
                bridge_admin::proto::GrantablePermission::BrowserCredential
            ))
        ),
    ];
    if let Some(h) = text::hidden(&d.hidden) {
        lines.push(format!("  {h}"));
    }
    lines
}

pub fn audit(page: &AuditPage) -> Vec<String> {
    let mut lines = vec![text::AUDIT_NOTE.to_owned()];
    if page.entries.as_slice().is_empty() {
        lines.push("기록 없음".to_owned());
    }
    for e in page.entries.as_slice() {
        lines.push(format!(
            "#{} {} {} {}",
            e.seq.get(),
            text::unix_time(e.at),
            text::audit_event(&e.event),
            text::audit_device(&e.device)
        ));
    }
    if let Some(o) = text::audit_omitted(page.omitted) {
        lines.push(o);
    }
    lines
}

/// Only for answers that a command didn't expect. Never "done".
pub fn unexpected(ok: &OkResult) -> Shown {
    Shown::new(
        Code::Unconfirmed,
        vec![text::ok_result(ok), UNCONFIRMED.to_owned()],
    )
}
