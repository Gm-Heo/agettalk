//! The sensitive column patterns of a DB profile (L8) and the encrypted backup (L5), through the
//! GUI's own dialog (`admin_view::config::ConfigDialog`): its lines and warnings are printed and
//! its typed confirmations asked in the same order.
//!
//! - `profile sensitive set <프로필 ID> <패턴>...|--none`: `yes` typed.
//! - `backup create --file <절대 경로>`: the passphrase is typed twice, masked.
//! - `backup verify --file <절대 경로>`: opens the file and shows what it holds and its SHA-256.
//! - `backup restore --file <절대 경로>`: shows the same, then `백업 복원` typed; the command
//!   carries the SHA-256 that was shown, so only that file is restored.
//!
//! The passphrase is read from the terminal without echo only (never an argument, a file or the
//! environment), is wiped when dropped, and is never printed. A restore sends two requests
//! (the check, then the restore after the owner's word); the check changes nothing.

use admin_view::config::ConfigTarget;
use admin_view::convert::ChangeOutcome;
use admin_view::text;
use bridge_admin::proto::{BackupFileRef, BackupPassphrase, Command, ConfigDone, OkResult, PcPath};
use bridge_admin::transport::Session;
use zeroize::Zeroizing;

use crate::activity_run::confirm_and_send_with;
use crate::args::{BackupCmd, Cmd};
use crate::codes::Code;
use crate::config_run::listed_profile;
use crate::console;
use crate::render::{self, Shown};
use crate::run::{Ctx, internal, send_once};

const NOTHING_SENT: &str = "아무것도 보내지 않았습니다.";

/// Every command here asks for a typed answer: a passphrase or a word.
pub fn needs_console(cmd: &Cmd) -> bool {
    matches!(cmd, Cmd::ProfileSensitive { .. } | Cmd::Backup { .. })
}

pub async fn run(cmd: &Cmd, ctx: &mut Ctx<'_>, s: &mut Session) -> Code {
    match cmd {
        Cmd::ProfileSensitive { id, patterns } => profile_sensitive(ctx, s, id, patterns).await,
        Cmd::Backup { cmd, file } => backup(ctx, s, *cmd, file).await,
        _ => ctx.show(&internal()),
    }
}

fn usage(why: String) -> Shown {
    Shown::new(Code::Usage, vec![why, NOTHING_SENT.to_owned()])
}

async fn profile_sensitive(
    ctx: &mut Ctx<'_>,
    s: &mut Session,
    id: &bridge_admin::proto::ProfileId,
    patterns: &[String],
) -> Code {
    let view = match listed_profile(ctx, s, id).await {
        Ok(Some(v)) => v,
        Ok(None) => {
            return ctx.show(&usage(format!(
                "프로필 목록에 {} 프로필이 없습니다.",
                text::safe_name(id.as_str())
            )));
        }
        Err(code) => return code,
    };
    if !view.enabled || !admin_view::config::is_db(view.kind) {
        return ctx.show(&usage(
            "민감한 열은 사용 중인 DB 프로필에만 지정할 수 있습니다.".to_owned(),
        ));
    }
    let run = Some(s.hello().instance_id);
    match ConfigTarget::profile_sensitive_set(id, patterns, run) {
        Ok(target) => confirm_and_send_with(ctx, s, target, None).await,
        Err(why) => ctx.show(&usage(why)),
    }
}

async fn backup(ctx: &mut Ctx<'_>, s: &mut Session, cmd: BackupCmd, file: &str) -> Code {
    let run = Some(s.hello().instance_id);
    match cmd {
        BackupCmd::Create => {
            let target = match ConfigTarget::backup_create(file, run) {
                Ok(t) => t,
                Err(why) => return ctx.show(&usage(why)),
            };
            let pass = match console::read_passphrase(ctx.console, text::BACKUP_PASSPHRASE_PROMPT) {
                Ok(p) => p,
                Err(code) => return code,
            };
            let again =
                match console::read_passphrase(ctx.console, text::BACKUP_PASSPHRASE_AGAIN_PROMPT) {
                    Ok(p) => p,
                    Err(code) => return code,
                };
            if *pass != *again {
                ctx.print(text::BACKUP_PASSPHRASE_DIFFERENT);
                return Code::NotRun;
            }
            drop(again);
            confirm_and_send_with(ctx, s, target, Some(&pass)).await
        }
        BackupCmd::Verify => {
            let target = match ConfigTarget::backup_inspect(file, run) {
                Ok(t) => t,
                Err(why) => return ctx.show(&usage(why)),
            };
            let pass = match console::read_passphrase(ctx.console, text::BACKUP_PASSPHRASE_PROMPT) {
                Ok(p) => p,
                Err(code) => return code,
            };
            confirm_and_send_with(ctx, s, target, Some(&pass)).await
        }
        BackupCmd::Restore => restore(ctx, s, file).await,
    }
}

/// Check the file (nothing changes), then restore exactly the file that was shown.
async fn restore(ctx: &mut Ctx<'_>, s: &mut Session, file: &str) -> Code {
    let path = match admin_view::config::pc_path(file) {
        Ok(p) => p,
        Err(why) => return ctx.show(&usage(why)),
    };
    let pass = match console::read_passphrase(ctx.console, text::BACKUP_PASSPHRASE_PROMPT) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let view = match inspect(ctx, s, &path, &pass).await {
        Ok(view) => view,
        Err(code) => return code,
    };
    let run = Some(s.hello().instance_id);
    match ConfigTarget::backup_restore(file, &view, run) {
        Ok(target) => confirm_and_send_with(ctx, s, target, Some(&pass)).await,
        Err(why) => ctx.show(&usage(why)),
    }
}

/// `backupInspect`: what the file holds and its SHA-256. Nothing is changed by it.
async fn inspect(
    ctx: &mut Ctx<'_>,
    s: &mut Session,
    path: &PcPath,
    pass: &Zeroizing<String>,
) -> Result<bridge_admin::proto::BackupSummaryView, Code> {
    let Ok(passphrase) = BackupPassphrase::new(pass) else {
        return Err(ctx.show(&internal()));
    };
    let cmd = Command::BackupInspect(BackupFileRef {
        path: path.clone(),
        passphrase,
    });
    match send_once(s, cmd).await.0 {
        ChangeOutcome::Answered {
            ok: OkResult::ConfigSaved(saved),
            ..
        } => match saved.change {
            ConfigDone::BackupInspected(view) => Ok(view),
            _ => Err(ctx.show(&internal())),
        },
        ChangeOutcome::Answered { ok, .. } => Err(ctx.show(&render::unexpected(&ok))),
        other => Err(ctx.show(&render::change_not_answered(&other))),
    }
}
