//! The PC's activity and housekeeping commands, through the GUI's own dialog
//! (`admin_view::config::ConfigDialog`): its lines and warnings are printed and its typed
//! confirmations asked in the same order, exactly.
//!
//! - `activity`: refused connections, and every AI room with its phase, since when and waiting
//!   approvals (J2, J3, B5). A read.
//! - `cli end-all`: end every AI CLI process (J4); `모두 종료` typed. Not the emergency lock.
//! - `room history-clear <방 ID>`: delete one AI room's history (H4); `기록 삭제` typed.
//! - `retention` / `retention set --history N|default --audit N|default` (H4).
//! - `key replace <키 ID> <PC의 새 키 파일>` (L4): the key's impact is shown first.
//! - `server-key [show|cert-renew|prepare|cancel|activate]` and `ca-reset` (SEC-KEY-*): the
//!   words `yes`, `서버 키 교체` and `모든 기기 다시 페어링`.
//!
//! Like every change here: **one** transmission per run, never again automatically.

use admin_view::config::{ConfigDialog, ConfigTarget, Expect};
use admin_view::convert::ChangeOutcome;
use admin_view::status::LastState;
use admin_view::text;
use bridge_admin::proto::{
    Command, ConfigSave, Empty, OkResult, PcActivity, ReadResult, RetentionSpec, RoomId,
    ServerKeysView, SshKeyId, SshKeyView,
};
use bridge_admin::transport::{Reply, RequestError, Session};
use zeroize::Zeroizing;

use crate::args::{Cmd, RetentionChange, ServerKeyCmd};
use crate::codes::Code;
use crate::console;
use crate::render::{self, Shown};
use crate::run::{Ctx, T, internal, send_once, state};

const NOTHING_SENT: &str = "아무것도 보내지 않았습니다.";

/// Every change here asks for a typed word (a retention set only when it shortens; that one is
/// checked again once the saved periods are read).
pub fn needs_console(cmd: &Cmd) -> bool {
    matches!(
        cmd,
        Cmd::CliEndAll
            | Cmd::HistoryClear(_)
            | Cmd::KeyReplace { .. }
            | Cmd::ServerKey(
                ServerKeyCmd::Prepare | ServerKeyCmd::Activate | ServerKeyCmd::CaReset
            )
    )
}

pub async fn run(cmd: &Cmd, ctx: &mut Ctx<'_>, s: &mut Session) -> Code {
    match cmd {
        Cmd::Activity => show_activity(ctx, s).await,
        Cmd::CliEndAll => cli_end_all(ctx, s).await,
        Cmd::HistoryClear(id) => history_clear(ctx, s, id).await,
        Cmd::Retention(None) => show_retention(ctx, s).await,
        Cmd::Retention(Some(change)) => retention_set(ctx, s, change).await,
        Cmd::KeyReplace { id, path } => key_replace(ctx, s, id, path).await,
        Cmd::ServerKey(k) => server_key(ctx, s, *k).await,
        _ => ctx.show(&internal()),
    }
}

fn not_run(lines: Vec<String>) -> Shown {
    let mut lines = lines;
    lines.push(NOTHING_SENT.to_owned());
    Shown::new(Code::NotRun, lines)
}

async fn read(
    ctx: &mut Ctx<'_>,
    s: &mut Session,
    cmd: Command,
    what: &str,
) -> Result<OkResult, Code> {
    let reply = match s.request(cmd) {
        Ok(request) => request.send(T).await,
        Err(reason) => Err(RequestError::NotSent(reason)),
    };
    match reply.map(Reply::into_result) {
        Ok(ReadResult::Answered(ok)) => Ok(ok),
        Ok(ReadResult::NoAnswer(_)) => Err(ctx.show(&Shown::one(
            Code::Unconfirmed,
            format!("{what}의 응답을 이해하지 못했습니다."),
        ))),
        Err(e) => Err(ctx.show(&render::read_error(what, &e))),
    }
}

async fn activity(ctx: &mut Ctx<'_>, s: &mut Session) -> Result<PcActivity, Code> {
    match read(ctx, s, Command::PcActivity(Empty {}), "활동 현황").await? {
        OkResult::PcActivity(a) => Ok(a),
        other => Err(ctx.show(&render::unexpected(&other))),
    }
}

async fn retention(ctx: &mut Ctx<'_>, s: &mut Session) -> Result<RetentionSpec, Code> {
    match read(ctx, s, Command::RetentionGet(Empty {}), "보관 기간").await? {
        OkResult::Retention(r) => Ok(r),
        other => Err(ctx.show(&render::unexpected(&other))),
    }
}

/// The activity as text (the GUI's activity screen shows the same lines).
pub fn activity_lines(a: &PcActivity) -> Vec<String> {
    let mut lines = vec![text::ACTIVITY_NOTE.to_owned(), "[AI 방]".to_owned()];
    if !a.ai_enabled {
        lines.push(text::AI_OFF.to_owned());
    } else if a.ai_rooms.as_slice().is_empty() {
        lines.push("AI 방이 없습니다.".to_owned());
    }
    for r in a.ai_rooms.as_slice().iter() {
        lines.push(format!("{} {}", r.room_id.as_str(), text::ai_room_line(r)));
    }
    if a.ai_omitted > 0 {
        lines.push(text::ai_omitted_line(a.ai_omitted));
    }
    lines.push("[거부된 연결]".to_owned());
    lines.push(text::failure_totals_line(&a.failure_totals));
    if a.failures.as_slice().is_empty() {
        lines.push(text::NO_FAILURES.to_owned());
    }
    lines.extend(a.failures.as_slice().iter().map(text::failure_line));
    lines
}

async fn show_activity(ctx: &mut Ctx<'_>, s: &mut Session) -> Code {
    match activity(ctx, s).await {
        Ok(a) => ctx.show(&Shown::new(Code::Done, activity_lines(&a))),
        Err(code) => code,
    }
}

async fn show_retention(ctx: &mut Ctx<'_>, s: &mut Session) -> Code {
    match retention(ctx, s).await {
        Ok(r) => ctx.show(&Shown::new(
            Code::Done,
            vec![
                text::retention_summary(&r),
                text::RETENTION_NOTE.to_owned(),
                "바꾸려면: agettalk-admin retention set --history <일>|default --audit <일>|default"
                    .to_owned(),
            ],
        )),
        Err(code) => code,
    }
}

async fn cli_end_all(ctx: &mut Ctx<'_>, s: &mut Session) -> Code {
    let a = match activity(ctx, s).await {
        Ok(a) => a,
        Err(code) => return code,
    };
    let run = s.hello().instance_id;
    let target = ConfigTarget::cli_end_all(&a, Some(run));
    confirm_and_send(ctx, s, target).await
}

async fn history_clear(ctx: &mut Ctx<'_>, s: &mut Session, id: &RoomId) -> Code {
    let a = match activity(ctx, s).await {
        Ok(a) => a,
        Err(code) => return code,
    };
    let Some(room) = a.ai_rooms.as_slice().iter().find(|r| &r.room_id == id) else {
        return ctx.show(&not_run(vec![format!(
            "AI 방 목록에 {} 방이 없습니다.",
            text::safe_name(id.as_str())
        )]));
    };
    let run = s.hello().instance_id;
    match ConfigTarget::history_clear(room, Some(run)) {
        Ok(target) => confirm_and_send(ctx, s, target).await,
        Err(why) => ctx.show(&not_run(vec![why.to_owned()])),
    }
}

async fn retention_set(ctx: &mut Ctx<'_>, s: &mut Session, change: &RetentionChange) -> Code {
    let old = match retention(ctx, s).await {
        Ok(r) => r,
        Err(code) => return code,
    };
    let days = |c: &Option<Option<u32>>, o: Option<u32>| match c {
        None => o.map(|d| d.to_string()).unwrap_or_default(),
        Some(None) => String::new(),
        Some(Some(d)) => d.to_string(),
    };
    let history = days(&change.history, old.history_days);
    let audit = days(&change.audit, old.audit_days);
    let run = s.hello().instance_id;
    let target = match ConfigTarget::retention_set(&history, &audit, Some(&old), Some(run)) {
        Ok(t) => t,
        Err(why) => return ctx.show(&Shown::new(Code::Usage, vec![why, NOTHING_SENT.to_owned()])),
    };
    let new = RetentionSpec {
        history_days: admin_view::config::retention_days(&history).ok().flatten(),
        audit_days: admin_view::config::retention_days(&audit).ok().flatten(),
    };
    if new == old {
        return ctx.show(&not_run(vec!["보관 기간이 지금과 같습니다.".to_owned()]));
    }
    if admin_view::config::retention_shortens(Some(&old), &new)
        && console::require_interactive(ctx.console).is_err()
    {
        ctx.print(console::NOT_INTERACTIVE);
        return Code::Usage;
    }
    confirm_and_send(ctx, s, target).await
}

async fn key_replace(ctx: &mut Ctx<'_>, s: &mut Session, id: &SshKeyId, path: &str) -> Code {
    let keys: Vec<SshKeyView> =
        match read(ctx, s, Command::SshKeysList(Empty {}), "SSH 키 목록").await {
            Ok(OkResult::SshKeys(page)) => page.items.into_vec(),
            Ok(other) => return ctx.show(&render::unexpected(&other)),
            Err(code) => return code,
        };
    let Some(view) = keys.iter().find(|k| &k.key_id == id) else {
        return ctx.show(&not_run(vec![format!(
            "SSH 키 목록에 {} 키가 없습니다.",
            text::safe_name(id.as_str())
        )]));
    };
    let run = s.hello().instance_id;
    match ConfigTarget::key_replace(view, path, Some(run)) {
        Ok(target) => confirm_and_send(ctx, s, target).await,
        Err(why) => ctx.show(&Shown::new(Code::Usage, vec![why, NOTHING_SENT.to_owned()])),
    }
}

/// The dialog's lines and warnings, its typed confirmations, a new state of the same run that
/// still allows it, then the one transmission.
async fn confirm_and_send(ctx: &mut Ctx<'_>, s: &mut Session, target: ConfigTarget) -> Code {
    confirm_and_send_with(ctx, s, target, None).await
}

/// [`confirm_and_send`] with a passphrase that was already typed (and, for a new backup,
/// typed twice): the dialog's passphrase field takes it instead of asking again.
pub(crate) async fn confirm_and_send_with(
    ctx: &mut Ctx<'_>,
    s: &mut Session,
    target: ConfigTarget,
    passphrase: Option<&Zeroizing<String>>,
) -> Code {
    let last: LastState = match state(s).await {
        Ok(last) => last,
        Err(why) => return ctx.show(&why),
    };
    let Some(mut dialog) = ConfigDialog::open(&last, target) else {
        return ctx.show(&not_run(vec![
            "지금 상태에서는 이 변경을 열 수 없습니다(긴급 차단 중이거나 Bridge가 다시 시작함)."
                .to_owned(),
        ]));
    };
    ctx.print(&format!("[{}]", dialog.title()));
    for line in dialog.lines() {
        ctx.print(&line);
    }
    for line in dialog.warnings() {
        ctx.print(&format!("▲ {line}"));
    }
    for (i, prompt) in dialog.prompts().iter().enumerate() {
        match &prompt.expect {
            Expect::Exact(expected) => {
                if let Err(code) = console::confirm_text(ctx.console, prompt.label, expected) {
                    return code;
                }
                dialog.set_typed(i, expected);
            }
            Expect::Passphrase => {
                let typed = match passphrase {
                    Some(p) => p.clone(),
                    None => match console::read_passphrase(ctx.console, prompt.label) {
                        Ok(p) => p,
                        Err(code) => return code,
                    },
                };
                dialog.set_typed(i, &typed);
            }
            // A saved login's value: typed masked here only, never an argument.
            Expect::SiteSecret => {
                if let Err(code) = console::require_interactive(ctx.console) {
                    return code;
                }
                match ctx.console.read_secret(prompt.label) {
                    Some(v) if Expect::SiteSecret.met(&v) => dialog.set_typed(i, &v),
                    Some(_) => {
                        return ctx.show(&not_run(vec![
                            "값은 1~1024바이트이고 제어 문자가 없어야 합니다.".to_owned(),
                        ]));
                    }
                    None => return ctx.show(&not_run(vec!["취소했습니다.".to_owned()])),
                }
            }
            // The approval code has its own command.
            Expect::SixDigits => return ctx.show(&internal()),
        }
    }
    if !s.is_open() {
        match ctx.open().await {
            Ok(new) => *s = new,
            Err(shown) => return ctx.show(&shown),
        }
    }
    let fresh = match state(s).await {
        Ok(fresh) => fresh,
        Err(why) => return ctx.show(&why),
    };
    if dialog.still_valid(&fresh).is_err() {
        return ctx.show(&not_run(vec![
            "그사이 상태가 바뀌었습니다(Bridge가 다시 시작했거나 긴급 차단이 켜짐). 다시 실행해 새 상태를 확인하세요."
                .to_owned(),
        ]));
    }
    let Some(change) = dialog.confirm() else {
        return ctx.show(&internal());
    };
    match &send_once(s, change.into_command()).await.0 {
        ChangeOutcome::Answered {
            ok: ok @ OkResult::ConfigSaved(c),
            ..
        } => {
            let code = if c.save == ConfigSave::Saved {
                Code::Done
            } else {
                Code::AppliedUnsaved
            };
            ctx.show(&Shown::one(code, text::ok_result(ok)))
        }
        ChangeOutcome::Answered { ok, .. } => ctx.show(&render::unexpected(ok)),
        other => ctx.show(&render::change_not_answered(other)),
    }
}

async fn server_keys(ctx: &mut Ctx<'_>, s: &mut Session) -> Result<ServerKeysView, Code> {
    match read(ctx, s, Command::ServerKeysGet(Empty {}), "서버 키").await? {
        OkResult::ServerKeys(v) => Ok(v),
        other => Err(ctx.show(&render::unexpected(&other))),
    }
}

/// `server-key …` and `ca-reset` (SEC-KEY-*): the GUI's dialogs, their words, one send.
async fn server_key(ctx: &mut Ctx<'_>, s: &mut Session, cmd: ServerKeyCmd) -> Code {
    let view = match server_keys(ctx, s).await {
        Ok(v) => v,
        Err(code) => return code,
    };
    let run = Some(s.hello().instance_id);
    let target = match cmd {
        ServerKeyCmd::Show => {
            return ctx.show(&Shown::new(Code::Done, text::server_keys_lines(&view)));
        }
        ServerKeyCmd::CertRenew => Ok(ConfigTarget::server_cert_renew(Some(&view), run)),
        ServerKeyCmd::Prepare => ConfigTarget::server_key_prepare(&view, run),
        ServerKeyCmd::Cancel => ConfigTarget::server_key_cancel(&view, run),
        ServerKeyCmd::Activate => ConfigTarget::server_key_activate(&view, run),
        ServerKeyCmd::CaReset => Ok(ConfigTarget::device_ca_reset(None, run)),
    };
    match target {
        Ok(target) => confirm_and_send(ctx, s, target).await,
        Err(why) => ctx.show(&not_run(vec![why.to_owned()])),
    }
}
