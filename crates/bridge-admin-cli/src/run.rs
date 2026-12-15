//! The commands. Each one is a thin wrapper over bridge-admin's typed client:
//! - **One [`Action`] per run** for a command that can change anything, sent **once**. Nothing
//!   is ever sent again automatically, not after an error and not in a new session.
//! - Every session of this process uses the one [`StateLog`] in [`Ctx`].
//! - Risky commands (unlock, revoke, approve, forced and abandoned shutdown) check the console
//!   before they connect, and their confirmation checks it again before it reads.

use std::time::{Duration, Instant};

use admin_view::abandon::{AbandonScreenRecorder, abandon_digits, abandon_phrase};
use admin_view::convert::{ChangeOutcome, abandon_outcome, change_outcome, force_outcome};
use admin_view::force::{ForceScreenRecorder, force_phrase};
use admin_view::pairing::shown_of;
use admin_view::status::{LastState, StateKind};
use admin_view::text;
use bridge_admin::proto::{
    Action, AuditList, ClientKind, Command, DEVICES_PAGE_MAX, DeviceId, DeviceRef, DevicesList,
    EmergencyUnlock, Empty, ErrorCode, NoAbandon, NoWarning, OkResult, OperationHandle,
    OperationStatus, PageLimit, PairingApprove, PairingPhase, PairingReject, PairingView,
    ReadResult, Refusal, SessionRef, StateLog, Version,
};
use bridge_admin::transport::{
    AdminTarget, LOCK_NOW_TOTAL, OpenError, Reply, RequestError, Session, lock_now, stop_gracefully,
};
use zeroize::Zeroizing;

use crate::args::{Cmd, PairingCmd};
use crate::codes::Code;
use crate::console::{self, Console};
use crate::render::{self, Shown};

pub const CLI_VERSION: &str = env!("CARGO_PKG_VERSION");
/// One request, or Hello. bridge-admin caps it at `MAX_TOTAL`.
pub(crate) const T: Duration = Duration::from_secs(5);
/// How long to ask about an accepted operation. Asking is a read, never a new attempt.
const OPERATION_WAIT: Duration = Duration::from_secs(15);
const OPERATION_POLL: Duration = Duration::from_millis(200);

pub struct Ctx<'a> {
    pub target: &'a AdminTarget,
    /// The one log of this process, shared by every session (A25, A27).
    pub log: &'a StateLog,
    pub console: &'a mut dyn Console,
}

impl Ctx<'_> {
    pub(crate) fn show(&mut self, shown: &Shown) -> Code {
        for line in &shown.lines {
            self.console.print(line);
        }
        shown.code
    }

    pub(crate) fn print(&mut self, line: &str) {
        self.console.print(line);
    }

    pub(crate) async fn open(&mut self) -> Result<Session, Shown> {
        let client = ClientKind::new("cli").map_err(|_| internal())?;
        let version = Version::new(CLI_VERSION).map_err(|_| internal())?;
        Session::open(self.target, self.log, client, version, T)
            .await
            .map_err(|e| render::open_error(&e, CLI_VERSION))
    }
}

pub(crate) fn internal() -> Shown {
    Shown::one(Code::NotRun, text::UNBUILDABLE)
}

/// Whether the command needs a typed confirmation, and so an interactive console, checked
/// before it connects.
pub fn needs_console(cmd: &Cmd) -> bool {
    matches!(
        cmd,
        Cmd::Unlock { .. }
            | Cmd::Revoke(_)
            | Cmd::Pairing(PairingCmd::Approve)
            | Cmd::Shutdown { force: true }
            | Cmd::Abandon
    ) || crate::config_run::needs_console(cmd)
        || crate::settings_run::needs_console(cmd)
        || crate::activity_run::needs_console(cmd)
        || crate::backup_run::needs_console(cmd)
        || matches!(cmd, Cmd::BrowserSite(b) if crate::browser_site_run::needs_console(b))
}

/// Runs one command. `Help` is handled by the caller.
pub async fn run(cmd: &Cmd, ctx: &mut Ctx<'_>) -> Code {
    // The console first, before anything connects.
    if needs_console(cmd) && console::require_interactive(ctx.console).is_err() {
        ctx.print(console::NOT_INTERACTIVE);
        return Code::Usage;
    }
    // Without a session of their own.
    match cmd {
        Cmd::Help => return Code::Done,
        Cmd::Status => return status(ctx).await,
        Cmd::Lock => {
            let result = lock_now(ctx.target, LOCK_NOW_TOTAL).await;
            return ctx.show(&render::lock_now(&result));
        }
        Cmd::Stop => return stop(ctx).await,
        Cmd::Unlock { .. }
        | Cmd::Devices
        | Cmd::Revoke(_)
        | Cmd::Pairing(_)
        | Cmd::Audit { .. }
        | Cmd::Shutdown { .. }
        | Cmd::Abandon
        | Cmd::Profile(_)
        | Cmd::Key(_)
        | Cmd::HostKey(_)
        | Cmd::ApprovalKey(_)
        | Cmd::Room(_)
        | Cmd::ExecProfile(_)
        | Cmd::Network(_)
        | Cmd::Permission { .. }
        | Cmd::Activity
        | Cmd::CliEndAll
        | Cmd::HistoryClear(_)
        | Cmd::Retention(_)
        | Cmd::ServerKey(_)
        | Cmd::KeyReplace { .. }
        | Cmd::ProfileSensitive { .. }
        | Cmd::Backup { .. }
        | Cmd::Ai(_)
        | Cmd::Mcp(_)
        | Cmd::BrowserSite(_) => {}
        // `program` handles it before any admin target exists.
        #[cfg(target_os = "linux")]
        Cmd::UnlockKeys => return Code::Usage,
    }
    let mut s = match ctx.open().await {
        Ok(s) => s,
        Err(shown) => return ctx.show(&shown),
    };
    let s = &mut s;
    match cmd {
        Cmd::Unlock { number } => unlock(ctx, s, *number).await,
        Cmd::Devices => devices(ctx, s).await,
        Cmd::Revoke(id) => revoke(ctx, s, *id).await,
        Cmd::Pairing(p) => pairing(ctx, s, *p).await,
        Cmd::Audit { limit } => audit(ctx, s, *limit).await,
        Cmd::Shutdown { force: false } => shutdown(ctx, s).await,
        Cmd::Shutdown { force: true } => force(ctx, s).await,
        Cmd::Abandon => abandon(ctx, s).await,
        Cmd::Profile(_)
        | Cmd::Key(_)
        | Cmd::HostKey(_)
        | Cmd::ApprovalKey(_)
        | Cmd::Room(_)
        | Cmd::ExecProfile(_) => crate::config_run::run(cmd, ctx, s).await,
        Cmd::Network(_) | Cmd::Permission { .. } => crate::settings_run::run(cmd, ctx, s).await,
        Cmd::Activity
        | Cmd::CliEndAll
        | Cmd::HistoryClear(_)
        | Cmd::Retention(_)
        | Cmd::ServerKey(_)
        | Cmd::KeyReplace { .. } => crate::activity_run::run(cmd, ctx, s).await,
        Cmd::BrowserSite(b) => crate::browser_site_run::run(b, ctx, s).await,
        Cmd::ProfileSensitive { .. } | Cmd::Backup { .. } => {
            crate::backup_run::run(cmd, ctx, s).await
        }
        Cmd::Ai(a) => crate::ai_run::run(a, ctx, s).await,
        Cmd::Mcp(m) => crate::mcp_run::run(m, ctx, s).await,
        Cmd::Help | Cmd::Status | Cmd::Lock | Cmd::Stop => Code::Done,
        #[cfg(target_os = "linux")]
        Cmd::UnlockKeys => Code::Usage,
    }
}

// ---------------------------------------------------------------------------------------------
// Reads
// ---------------------------------------------------------------------------------------------

async fn read_snapshot(s: &mut Session) -> Result<Reply, Shown> {
    let request = s
        .request(Command::Snapshot(Empty {}))
        .map_err(|reason| render::read_error("상태", &RequestError::NotSent(reason)))?;
    request
        .send(T)
        .await
        .map_err(|e| render::read_error("상태", &e))
}

/// The state in the reply, as the view-model keeps it.
fn last_state(reply: Reply) -> Result<LastState, Shown> {
    let seq = reply.seq.get();
    let instance_id = reply.instance_id;
    let state = match reply.into_result() {
        ReadResult::Answered(OkResult::Snapshot(snapshot)) => StateKind::Full(Box::new(snapshot)),
        ReadResult::Answered(OkResult::SnapshotMinimal(minimal)) => StateKind::Minimal(minimal),
        ReadResult::Answered(other) => return Err(render::unexpected(&other)),
        ReadResult::NoAnswer(_) => {
            return Err(Shown::one(
                Code::Unconfirmed,
                "상태의 응답을 이해하지 못했습니다.",
            ));
        }
    };
    Ok(LastState {
        instance_id,
        conn_no: 1,
        seq,
        read_at: Instant::now(),
        state,
    })
}

pub(crate) async fn state(s: &mut Session) -> Result<LastState, Shown> {
    let reply = read_snapshot(s).await?;
    last_state(reply)
}

/// The pairing of a full snapshot. A minimal one doesn't say: that is "알 수 없음".
fn pairing_of(last: &LastState) -> Result<Option<&PairingView>, Shown> {
    match &last.state {
        StateKind::Full(s) => Ok(s.pairing.as_ref()),
        StateKind::Minimal(_) => Err(Shown::one(
            Code::Unconfirmed,
            format!(
                "페어링: {} (Bridge가 일부 상태만 보냈습니다)",
                text::UNKNOWN
            ),
        )),
    }
}

async fn status(ctx: &mut Ctx<'_>) -> Code {
    match ctx.open().await {
        Ok(s) => session_status(ctx, s).await,
        Err(why) => {
            for line in render::status(None, Instant::now()) {
                ctx.print(&line);
            }
            ctx.show(&why)
        }
    }
}

/// `status` while a Bridge of this data folder waits for its key file's passphrase (Linux):
/// `waiting` says so. The admin channel is tried too, and if it answers (the Bridge was unlocked
/// just now, or another Bridge run serves this data folder), its state is shown as well and
/// decides the code. Otherwise 4: the state can't be read.
pub async fn status_waiting(ctx: &mut Ctx<'_>, waiting: &[&str]) -> Code {
    for line in waiting {
        ctx.print(line);
    }
    match ctx.open().await {
        Ok(s) => {
            ctx.print(
                "그런데 관리 채널도 응답합니다(방금 잠금이 풀렸거나, 같은 데이터 폴더의 다른 Bridge 실행). 그 상태:",
            );
            session_status(ctx, s).await
        }
        Err(_) => Code::Unconfirmed,
    }
}

/// The header and the state of an open session.
async fn session_status(ctx: &mut Ctx<'_>, mut s: Session) -> Code {
    ctx.print(&format!(
        "Bridge {} · 실행 {}",
        s.hello().daemon_version.as_str(),
        s.hello().instance_id
    ));
    let result = state(&mut s).await;
    let now = Instant::now();
    match result {
        Ok(last) => {
            for line in render::status(Some(&last), now) {
                ctx.print(&line);
            }
            Code::Done
        }
        Err(why) => {
            for line in render::status(None, now) {
                ctx.print(&line);
            }
            ctx.show(&why)
        }
    }
}

async fn devices(ctx: &mut Ctx<'_>, s: &mut Session) -> Code {
    let limit = match PageLimit::<DEVICES_PAGE_MAX>::new(DEVICES_PAGE_MAX) {
        Ok(limit) => limit,
        Err(_) => return ctx.show(&internal()),
    };
    // Restart from the beginning when the list changes, at most twice.
    'again: for _ in 0..3 {
        let mut lines = vec![text::DEVICES_NOTE.to_owned()];
        let (mut after, mut revision) = (None, None);
        let omitted;
        loop {
            let cmd = Command::DevicesList(DevicesList { after, limit });
            let reply = match s.request(cmd) {
                Ok(request) => request.send(T).await,
                Err(reason) => Err(RequestError::NotSent(reason)),
            };
            let page = match reply.map(Reply::into_result) {
                Ok(ReadResult::Answered(OkResult::Devices(page))) => page,
                Ok(ReadResult::Answered(other)) => return ctx.show(&render::unexpected(&other)),
                Ok(ReadResult::NoAnswer(_)) => {
                    return ctx.show(&Shown::one(
                        Code::Unconfirmed,
                        "기기 목록의 응답을 이해하지 못했습니다.",
                    ));
                }
                Err(e) => return ctx.show(&render::read_error("기기 목록", &e)),
            };
            if page.check_follows(after).is_err() {
                return ctx.show(&Shown::one(Code::Unconfirmed, text::DEVICES_OUT_OF_ORDER));
            }
            match revision {
                Some(r) if r != page.devices_revision => {
                    ctx.print("기기 목록이 읽는 동안 바뀌어 처음부터 다시 읽습니다.");
                    continue 'again;
                }
                _ => revision = Some(page.devices_revision),
            }
            for d in page.items.as_slice() {
                lines.extend(render::device(d));
            }
            match page.next_after {
                Some(next) => after = Some(next),
                None => {
                    // Every page has the same number: the last one's is the list's.
                    omitted = page.omitted;
                    break;
                }
            }
        }
        if let Some(o) = text::devices_omitted(omitted) {
            lines.push(o);
        }
        lines.push(text::DEVICES_END.to_owned());
        return ctx.show(&Shown::new(Code::Done, lines));
    }
    ctx.show(&Shown::one(
        Code::Unconfirmed,
        "기기 목록이 계속 바뀌어 끝까지 읽지 못했습니다. 다시 실행하세요.",
    ))
}

// ---------------------------------------------------------------------------------------------
// Changes
// ---------------------------------------------------------------------------------------------

/// Sends `cmd` **once**, as the one transmission of a new action.
pub(crate) async fn send_once(
    s: &mut Session,
    cmd: Command,
) -> (ChangeOutcome, Option<OperationHandle>) {
    let mut action = Action::new(&cmd);
    let result = match s.change(cmd, &mut action) {
        Ok(prepared) => prepared.send(T).await,
        Err(result) => result,
    };
    let operation = action.operations().next();
    (change_outcome(result), operation)
}

/// Asks about an accepted operation until it ends or the time is up. Only reads.
async fn wait_operation(
    s: &mut Session,
    op: &OperationHandle,
) -> Result<OperationStatus, RequestError> {
    let end = Instant::now() + OPERATION_WAIT;
    loop {
        match s.operation(op, T).await? {
            OperationStatus::Running if Instant::now() < end => {
                tokio::time::sleep(OPERATION_POLL).await;
            }
            other => return Ok(other),
        }
    }
}

/// An answer that started an operation: show it, then how the operation ended.
async fn follow(
    ctx: &mut Ctx<'_>,
    s: &mut Session,
    ok: &OkResult,
    op: Option<OperationHandle>,
) -> Code {
    ctx.print(&text::ok_result(ok));
    let Some(op) = op else {
        return ctx.show(&Shown::one(Code::Unconfirmed, render::UNCONFIRMED));
    };
    match wait_operation(s, &op).await {
        Ok(status) => ctx.show(&render::operation(&status)),
        Err(e) => {
            ctx.print(&text::read_error("작업 결과", &e));
            ctx.show(&Shown::one(Code::Unconfirmed, render::UNCONFIRMED))
        }
    }
}

async fn unlock(ctx: &mut Ctx<'_>, s: &mut Session, number: u64) -> Code {
    let last = match state(s).await {
        Ok(last) => last,
        Err(why) => return ctx.show(&why),
    };
    let lock = last.state.lock();
    if !lock.locked {
        return ctx.show(&Shown::one(
            Code::NotRun,
            "지금 차단되어 있지 않습니다(해제 상태). 아무것도 보내지 않았습니다.",
        ));
    }
    if lock.number.for_display() != Some(number) {
        let now = lock
            .number
            .for_display()
            .map_or_else(|| text::UNKNOWN.to_owned(), |n| format!("#{n}"));
        return ctx.show(&Shown::one(
            Code::NotRun,
            format!("지금의 차단({now})이 입력한 #{number}와 다릅니다. 아무것도 보내지 않았습니다. status로 다시 확인하세요."),
        ));
    }
    ctx.print(text::UNLOCK_TITLE);
    ctx.print(&format!(
        "차단: {}",
        text::lock_line(&admin_view::status::lock_line(
            lock,
            last.state.unsaved().saving_stopped(),
            true
        ))
    ));
    ctx.print(&text::unlock_body(Some(number)));
    if let Err(code) = console::confirm_unlock(ctx.console, number) {
        return code;
    }
    // The state's own lock: the typed number only chose it.
    let cmd = Command::EmergencyUnlock(EmergencyUnlock {
        expected_lock_epoch: lock.epoch,
    });
    match send_once(s, cmd).await {
        (ChangeOutcome::Answered { ok, .. }, op) => follow(ctx, s, &ok, op).await,
        (other, _) => ctx.show(&render::change_not_answered(&other)),
    }
}

async fn revoke(ctx: &mut Ctx<'_>, s: &mut Session, id: DeviceId) -> Code {
    let id_text = id.to_string();
    ctx.print(text::REVOKE_TITLE);
    ctx.print(&format!("기기 ID: {id_text}"));
    // From the device list (a read): shown with the ID, or "알 수 없음".
    let fingerprint = device_fingerprint(s, id).await;
    ctx.print(&text::fingerprint_line(fingerprint.as_deref()));
    ctx.print(text::REVOKE_BODY);
    if let Err(code) = console::confirm_revoke(ctx.console, &id_text) {
        return code;
    }
    // A read that went unanswered closes its session: the revoke then has a new one.
    if !s.is_open() {
        match ctx.open().await {
            Ok(new) => *s = new,
            Err(shown) => return ctx.show(&shown),
        }
    }
    let cmd = Command::DeviceRevoke(DeviceRef { device_id: id });
    match send_once(s, cmd).await {
        (ChangeOutcome::Answered { ok, .. }, op) => follow(ctx, s, &ok, op).await,
        (other, _) => ctx.show(&render::change_not_answered(&other)),
    }
}

async fn pairing(ctx: &mut Ctx<'_>, s: &mut Session, p: PairingCmd) -> Code {
    if p == PairingCmd::Start {
        return match send_once(s, Command::PairingStart(Empty {})).await {
            (ChangeOutcome::Answered { ok, .. }, op) => {
                let code = follow(ctx, s, &ok, op).await;
                if code == Code::Done {
                    ctx.print("QR을 보려면: agettalk-admin pairing qr");
                }
                code
            }
            (other, _) => ctx.show(&render::change_not_answered(&other)),
        };
    }
    if p == PairingCmd::Qr && !ctx.console.stdout_is_terminal() {
        // The QR carries the pairing token: never into a pipe or a file.
        ctx.print("QR은 대화형 콘솔에만 표시합니다. 출력을 파이프나 파일로 연결하지 마세요.");
        return Code::Usage;
    }
    let last = match state(s).await {
        Ok(last) => last,
        Err(why) => return ctx.show(&why),
    };
    let view = match pairing_of(&last) {
        Ok(view) => view.cloned(),
        Err(why) => return ctx.show(&why),
    };
    match p {
        PairingCmd::Start => Code::Done,
        PairingCmd::Show => {
            let sas_ok = ctx.console.stdout_is_terminal();
            let lines = pairing_lines(view.as_ref(), sas_ok);
            ctx.show(&Shown::new(Code::Done, lines))
        }
        PairingCmd::Qr => qr(ctx, s, view.as_ref()).await,
        PairingCmd::Approve => approve(ctx, s, view.as_ref()).await,
        PairingCmd::Reject => {
            let Some((v, r)) = view
                .as_ref()
                .and_then(|v| v.request.as_ref().map(|r| (v, r)))
            else {
                return ctx.show(&Shown::one(
                    Code::NotRun,
                    "거절할 요청이 없습니다. 아무것도 보내지 않았습니다.",
                ));
            };
            ctx.print(&format!(
                "거절: {} {}",
                text::PHONE_NAME_LABEL,
                text::device_name(Some(r.device_name.as_str()))
            ));
            let cmd = Command::PairingReject(PairingReject {
                session_id: v.session_id,
                pairing_id: r.pairing_id,
            });
            answered_done(ctx, send_once(s, cmd).await.0)
        }
        PairingCmd::Cancel => {
            let Some(v) = view.as_ref() else {
                return ctx.show(&Shown::one(
                    Code::NotRun,
                    "진행 중인 페어링이 없습니다. 아무것도 보내지 않았습니다.",
                ));
            };
            let cmd = Command::PairingCancel(SessionRef {
                session_id: v.session_id,
            });
            answered_done(ctx, send_once(s, cmd).await.0)
        }
    }
}

/// A change whose answer is the whole result.
fn answered_done(ctx: &mut Ctx<'_>, outcome: ChangeOutcome) -> Code {
    match &outcome {
        ChangeOutcome::Answered { ok, .. } => {
            ctx.show(&Shown::one(Code::Done, text::ok_result(ok)))
        }
        other => ctx.show(&render::change_not_answered(other)),
    }
}

/// The pairing, for `pairing show`. The SAS only goes to a terminal.
pub fn pairing_lines(view: Option<&PairingView>, sas_ok: bool) -> Vec<String> {
    let Some(v) = view else {
        return vec!["진행 중인 페어링이 없습니다.".to_owned()];
    };
    let mut lines = vec![
        format!("세션: {}", v.session_id),
        format!("단계: {}", text::pairing_phase(v.phase)),
        format!("남은 시간: {}초", v.remaining_ms.get() / 1000),
    ];
    if let Some(r) = &v.request {
        lines.push(format!("페어링 ID: {}", r.pairing_id));
        lines.push(format!(
            "{} {}",
            text::PHONE_NAME_LABEL,
            text::device_name(Some(r.device_name.as_str()))
        ));
        lines.push(format!("플랫폼: {}", text::platform(r.platform)));
        lines.push(text::fingerprint_line(Some(
            r.device_spki_fingerprint.as_str(),
        )));
        match (&r.sas, sas_ok) {
            (Some(sas), true) => {
                lines.push(format!("코드: {}", sas.expose()));
                lines.extend(text::PAIRING_STEPS.iter().map(|s| (*s).to_owned()));
                lines.push("승인: agettalk-admin pairing approve".to_owned());
            }
            (Some(_), false) => lines.push("코드는 대화형 콘솔에만 표시합니다.".to_owned()),
            (None, _) => lines.push(format!("코드: 아직 없음 ({})", text::WAITING_FOR_PHONE)),
        }
    }
    lines
}

async fn qr(ctx: &mut Ctx<'_>, s: &mut Session, view: Option<&PairingView>) -> Code {
    let Some(v) = view.filter(|v| v.phase == PairingPhase::Open) else {
        return ctx.show(&Shown::one(
            Code::NotRun,
            "QR을 보여 줄 페어링이 없습니다(QR 단계가 아님). 먼저 agettalk-admin pairing start",
        ));
    };
    let reply = match s.request(Command::PairingQr(SessionRef {
        session_id: v.session_id,
    })) {
        Ok(request) => request.send(T).await,
        Err(reason) => Err(RequestError::NotSent(reason)),
    };
    let qr = match reply.map(Reply::into_result) {
        Ok(ReadResult::Answered(OkResult::PairingQr(qr))) => qr,
        Ok(ReadResult::Answered(other)) => return ctx.show(&render::unexpected(&other)),
        Ok(ReadResult::NoAnswer(problem)) => {
            let why = match problem {
                bridge_admin::proto::AttemptProblem::Refusal(r) => text::refusal(r),
                _ => text::UNKNOWN,
            };
            return ctx.show(&Shown::one(
                Code::NotRun,
                format!("QR을 받지 못했습니다: {why}"),
            ));
        }
        Err(e) => return ctx.show(&render::read_error("QR", &e)),
    };
    let rendered = qr.payload.to_qr_json().ok().and_then(|json| qr_text(&json));
    let Some(rendered) = rendered else {
        return ctx.show(&Shown::one(Code::NotRun, "QR을 만들 수 없었습니다."));
    };
    ctx.print("이 QR에는 페어링 토큰이 들어 있습니다. 화면 기록과 스크롤백에 남을 수 있으니 휴대폰으로 읽은 뒤 창을 지우세요.");
    ctx.print(&rendered);
    ctx.print(&format!("만료: {}", qr.payload.expires_at()));
    ctx.print("휴대폰이 요청하면: agettalk-admin pairing show");
    Code::Done
}

/// Unicode half blocks, light on a dark console, with the quiet zone.
pub fn qr_text(json: &[u8]) -> Option<Zeroizing<String>> {
    use qrcode::render::unicode::Dense1x2;
    let code = qrcode::QrCode::new(json).ok()?;
    let text = code
        .render::<Dense1x2>()
        .dark_color(Dense1x2::Light)
        .light_color(Dense1x2::Dark)
        .quiet_zone(true)
        .build();
    Some(Zeroizing::new(text))
}

async fn approve(ctx: &mut Ctx<'_>, s: &mut Session, view: Option<&PairingView>) -> Code {
    // Exactly the six values of this state, and they are what is sent.
    let Some(shown) = view.and_then(shown_of) else {
        return ctx.show(&Shown::one(
            Code::NotRun,
            "승인할 수 있는 요청이 없습니다(코드 확인 단계가 아님). 아무것도 보내지 않았습니다.",
        ));
    };
    ctx.print("승인할 요청 (여섯 값 모두):");
    ctx.print(&format!("  세션: {}", shown.session_id));
    ctx.print(&format!("  페어링 ID: {}", shown.pairing_id));
    ctx.print(&format!("  코드: {}", shown.sas.expose()));
    ctx.print(&format!(
        "  {}",
        text::fingerprint_line(Some(shown.device_spki_fingerprint.as_str()))
    ));
    ctx.print(&format!(
        "  {} {}",
        text::PHONE_NAME_LABEL,
        text::device_name(Some(shown.device_name.as_str()))
    ));
    ctx.print(&format!("  플랫폼: {}", text::platform(shown.platform)));
    for step in text::PAIRING_STEPS {
        ctx.print(step);
    }
    ctx.print(text::PAIRING_WARNING);
    let sas = Zeroizing::new(shown.sas.expose().to_owned());
    if let Err(code) = console::confirm_approve(ctx.console, &sas) {
        return code;
    }
    let cmd = Command::PairingApprove(PairingApprove { shown });
    match send_once(s, cmd).await {
        (ChangeOutcome::Answered { ok, .. }, op) => follow(ctx, s, &ok, op).await,
        (other, _) => ctx.show(&render::change_not_answered(&other)),
    }
}

async fn audit(ctx: &mut Ctx<'_>, s: &mut Session, limit: usize) -> Code {
    let Ok(limit) = PageLimit::new(limit) else {
        return ctx.show(&internal());
    };
    ctx.print(text::AUDIT_WRITE_NOTE);
    match send_once(s, Command::AuditList(AuditList { limit }))
        .await
        .0
    {
        ChangeOutcome::Answered {
            ok: OkResult::Audit(page),
            ..
        } => ctx.show(&Shown::new(Code::Done, render::audit(&page))),
        ChangeOutcome::Answered { ok, .. } => ctx.show(&render::unexpected(&ok)),
        ChangeOutcome::NotRun(Refusal::Error(ErrorCode::StorageBusy)) => ctx.show(&Shown::one(
            Code::AppliedUnsaved,
            text::error_code(ErrorCode::StorageBusy),
        )),
        other => ctx.show(&render::change_not_answered(&other)),
    }
}

async fn shutdown(ctx: &mut Ctx<'_>, s: &mut Session) -> Code {
    match send_once(s, Command::Shutdown(Empty {})).await.0 {
        ChangeOutcome::Answered {
            ok: OkResult::Shutdown(view),
            ..
        } => {
            let mut lines = vec![text::SHUTDOWN_NOTE.to_owned()];
            lines.extend(render::shutdown_view(&view));
            ctx.show(&Shown::new(Code::Done, lines))
        }
        ChangeOutcome::Answered { ok, .. } => ctx.show(&render::unexpected(&ok)),
        other => ctx.show(&render::change_not_answered(&other)),
    }
}

fn no_warning(n: NoWarning) -> String {
    let why = match n {
        NoWarning::NoState => "상태를 확인하지 못했습니다".to_owned(),
        NoWarning::WrongLifecycle => {
            "정상 종료가 시작되지 않았거나 이미 저장소가 닫혔습니다. 먼저 agettalk-admin shutdown"
                .to_owned()
        }
        NoWarning::NothingUnsaved => text::error_code(ErrorCode::NothingUnsaved).to_owned(),
        NoWarning::NoDetails(d) => text::no_details(d).to_owned(),
        NoWarning::UnclearLock(u) => text::unclear_lock(u).to_owned(),
        NoWarning::Inexact => "실행 중인 작업 수를 정확히 알 수 없습니다".to_owned(),
    };
    format!("강제 종료할 수 없습니다: {why}. 아무것도 보내지 않았습니다.")
}

/// All seven parts of the warning, in the order that `ForceWarning::show` gives them.
pub fn force_screen(rec: &ForceScreenRecorder, now: Instant) -> Vec<String> {
    let mut lines = vec![text::FORCE_TITLE.to_owned()];
    lines.extend(rec.risks.iter().map(|r| text::force_risk(*r).to_owned()));
    if let Some(c) = &rec.counts {
        lines.push(format!(
            "저장 안 된 항목: 차단 {}, 폐기 {} (저장 중 {}, 저장 안 됨 {}, 알 수 없음 {})",
            c.locks(),
            c.revocations(),
            c.pending(),
            c.not_saved(),
            c.unknown()
        ));
    }
    if let Some((items, omitted)) = &rec.items {
        for item in items {
            let id = item
                .device_id()
                .map(|d| format!(" {d}"))
                .unwrap_or_default();
            lines.push(format!(
                "  - {}{id}: {}",
                text::unsaved_kind(item.kind()),
                text::unsaved_state(item.state())
            ));
        }
        if let Some(more) = text::force_items_omitted(*omitted) {
            lines.push(format!("  - {more}"));
        }
    }
    if let Some(running) = &rec.running {
        if running.is_empty() {
            lines.push("실행 중인 작업: 없음".to_owned());
        }
        for r in running {
            lines.push(format!(
                "실행 중인 작업: {} {}",
                text::operation_kind(r.kind()),
                text::running_count(r.count())
            ));
        }
    }
    if let Some(saving) = rec.saving {
        lines.push(format!("저장 중단: {}", text::saving_stopped(saving)));
    }
    if let Some(c) = &rec.concerns {
        lines.push(format!(
            "{} {}",
            text::FORCE_CONFIRMED_PARTS,
            text::concerns(c).join(" · ")
        ));
    }
    if let Some((observed, read_at)) = &rec.observed {
        let age = now.saturating_duration_since(*read_at).as_secs();
        lines.extend(text::force_observed(observed.as_ref(), age));
    }
    lines
}

async fn force(ctx: &mut Ctx<'_>, s: &mut Session) -> Code {
    let reply = match read_snapshot(s).await {
        Ok(reply) => reply,
        Err(why) => return ctx.show(&why),
    };
    let warning = reply.force_warning();
    let last = match last_state(reply) {
        Ok(last) => last,
        Err(why) => return ctx.show(&why),
    };
    let warning = match warning {
        Ok(warning) => warning,
        Err(n) => return ctx.show(&Shown::one(Code::NotRun, no_warning(n))),
    };
    let mut screen = ForceScreenRecorder::new();
    let Ok(shown) = warning.show(&mut screen);
    if !screen.is_complete() {
        return ctx.show(&Shown::one(
            Code::NotRun,
            "경고를 모두 표시할 수 없어 취소했습니다.",
        ));
    }
    for line in force_screen(&screen, Instant::now()) {
        ctx.print(&line);
    }
    let phrase = force_phrase(last.state.unsaved().revision());
    if let Err(code) = console::confirm_force(ctx.console, &phrase) {
        return code;
    }
    // Checked against every state that this process received, right before it is sent.
    let shown = match shown.check(ctx.log) {
        Ok(shown) => shown,
        Err(_) => {
            return ctx.show(&Shown::one(
                Code::NotRun,
                "표시한 상태가 바뀌었습니다. 아무것도 보내지 않았습니다. 다시 실행해 새 상태를 확인하세요.",
            ));
        }
    };
    ctx.print(text::force_closed(
        admin_view::force::ForceClosed::Confirmed,
    ));
    let mut action = Action::force_shutdown();
    let result = s
        .force_shutdown(shown.confirm(), ctx.log, &mut action, T)
        .await;
    ctx.show(&render::force(&force_outcome(result)))
}

async fn stop(ctx: &mut Ctx<'_>) -> Code {
    // The run to stop. A version mismatch still names it. The session closes before the stop.
    let (Ok(client), Ok(version)) = (ClientKind::new("cli"), Version::new(CLI_VERSION)) else {
        return ctx.show(&internal());
    };
    let instance = match Session::open(ctx.target, ctx.log, client, version, T).await {
        Ok(s) => s.hello().instance_id,
        Err(OpenError::Mismatch(m)) => m.instance_id,
        Err(e) => return ctx.show(&render::open_error(&e, CLI_VERSION)),
    };
    let result = stop_gracefully(ctx.target, instance, T).await;
    let code = ctx.show(&render::stop(&result));
    // What the shutdown waits for, from a new state. Only reads.
    if code == Code::Done
        && let Ok(mut s) = ctx.open().await
        && let Ok(last) = state(&mut s).await
    {
        let now = Instant::now();
        for line in render::status(Some(&last), now).into_iter().skip(1).take(2) {
            ctx.print(&line);
        }
    }
    code
}

/// Why "확인 후 종료" isn't offered. With something unsaved, it points to `--force`.
pub fn no_abandon(n: NoAbandon) -> String {
    let why = match n {
        NoAbandon::NoState => "상태를 확인하지 못했습니다".to_owned(),
        NoAbandon::WrongLifecycle => {
            "정상 종료가 시작되지 않았거나 이미 저장소가 닫혔습니다. 먼저 agettalk-admin shutdown"
                .to_owned()
        }
        NoAbandon::SomethingUnsaved => {
            return format!(
                "확인 후 종료할 수 없습니다: 저장 안 된 차단·폐기가 있습니다. 아무것도 보내지 않았습니다.\n{}",
                render::ABANDON_UNSAVED_HINT
            );
        }
        NoAbandon::NoDetails(d) => text::no_details(d).to_owned(),
        NoAbandon::UnclearLock(u) => text::unclear_lock(u).to_owned(),
        NoAbandon::Inexact => {
            "알 수 없는 기다리는 이유가 있거나 상태를 정확히 알 수 없습니다".to_owned()
        }
        NoAbandon::NotStuck => {
            "종료가 멈췄다는 근거가 없습니다(스스로 끝날 수 있음). 종료가 끝나기를 기다리세요"
                .to_owned()
        }
        // A33: the store's close counts as stuck only after 30 s.
        NoAbandon::NotStuckYet(left) => text::abandon_wait(left),
    };
    format!("확인 후 종료할 수 없습니다: {why}. 아무것도 보내지 않았습니다.")
}

/// Every part of the abandon warning, in the order that `AbandonWarning::show` gives them.
pub fn abandon_screen(rec: &AbandonScreenRecorder, now: Instant) -> Vec<String> {
    let mut lines = vec![text::ABANDON_TITLE.to_owned()];
    lines.extend(rec.risks.iter().map(|r| text::abandon_risk(*r).to_owned()));
    if let Some(why) = &rec.why {
        lines.extend(text::abandon_why(why));
    }
    if let Some((observed, read_at)) = &rec.observed {
        let age = now.saturating_duration_since(*read_at).as_secs();
        lines.extend(text::force_observed(observed.as_ref(), age));
    }
    lines
}

/// `stop --abandon`: the warning of one `snapshot` reply (or of its `internal`, when the daemon
/// can't read its own state), the typed phrase from the console, and **one** transmission.
async fn abandon(ctx: &mut Ctx<'_>, s: &mut Session) -> Code {
    let reply = match read_snapshot(s).await {
        Ok(reply) => reply,
        Err(why) => return ctx.show(&why),
    };
    let warning = reply.abandon_warning();
    let seq = reply.seq.get();
    // `internal` has no state: its digits come from the reply's `seq`.
    let revision = last_state(reply)
        .ok()
        .map(|last| last.state.unsaved().revision());
    let warning = match warning {
        Ok(warning) => warning,
        Err(n) => return ctx.show(&Shown::one(Code::NotRun, no_abandon(n))),
    };
    let mut screen = AbandonScreenRecorder::new();
    let Ok(shown) = warning.show(&mut screen);
    if !screen.is_complete() {
        return ctx.show(&Shown::one(
            Code::NotRun,
            "경고를 모두 표시할 수 없어 취소했습니다.",
        ));
    }
    for line in abandon_screen(&screen, Instant::now()) {
        ctx.print(&line);
    }
    let phrase = abandon_phrase(abandon_digits(revision, seq));
    if let Err(code) = console::confirm_abandon(ctx.console, &phrase) {
        return code;
    }
    // Checked against every state that this process received, right before it is sent.
    let shown = match shown.check(ctx.log) {
        Ok(shown) => shown,
        Err(_) => {
            return ctx.show(&Shown::one(
                Code::NotRun,
                "표시한 상태가 바뀌었습니다. 아무것도 보내지 않았습니다. 다시 실행해 새 상태를 확인하세요.",
            ));
        }
    };
    ctx.print(text::force_closed(
        admin_view::force::ForceClosed::Confirmed,
    ));
    let mut action = Action::abandon_shutdown();
    let result = s
        .abandon_shutdown(shown.confirm(), ctx.log, &mut action, T)
        .await;
    ctx.show(&render::abandon(&abandon_outcome(result)))
}

/// The fingerprint of one device, from the device list (reads only). `None` if the list doesn't
/// have it for this ID, or can't be read: the confirmation then says "알 수 없음".
async fn device_fingerprint(s: &mut Session, id: DeviceId) -> Option<String> {
    let limit = PageLimit::<DEVICES_PAGE_MAX>::new(DEVICES_PAGE_MAX).ok()?;
    let mut after = None;
    // Pages always move forward; this only bounds a list that keeps changing.
    for _ in 0..1_000 {
        let cmd = Command::DevicesList(DevicesList { after, limit });
        let reply = s.request(cmd).ok()?.send(T).await.ok()?;
        let ReadResult::Answered(OkResult::Devices(page)) = reply.into_result() else {
            return None;
        };
        page.check_follows(after).ok()?;
        let items = page.items.as_slice();
        if let Some(d) = items.iter().find(|d| d.device_id == id) {
            return d
                .device_spki_fingerprint
                .as_ref()
                .map(|f| f.as_str().to_owned());
        }
        // Sorted by ID: it isn't in the rest either.
        if items.last().is_some_and(|d| d.device_id > id) {
            return None;
        }
        after = Some(page.next_after?);
    }
    None
}
