//! The agent browser's saved logins (step 5), through the GUI's own dialog
//! (`admin_view::config::ConfigDialog`): its lines and warnings are printed and its prompts
//! asked in the same order.
//!
//! - `browser-site list`: every saved login (never a value) and the remembered phone approvals.
//! - `browser-site add --label <이름> --origin <주소>... --agent <프로필 ID>... [--also-allow
//!   <주소>...] [--headed] --tos-checked`: the user name and the password are typed masked
//!   (never an argument, a file or the environment), then `로그인 저장`.
//! - `browser-site edit <사이트 ID> [the same options] [--new-username] [--new-password]`: an
//!   option that is not given keeps the listed value; a value is typed only when asked to.
//! - `browser-site remove <사이트 ID>`: `로그인 삭제` typed.
//! - `browser-site revoke <승인 ID>`: a remembered approval, ended at once.

use admin_view::browser_site::{self, SiteForm};
use admin_view::config::ConfigTarget;
use admin_view::text;
use bridge_admin::proto::{
    BrowserSiteId, BrowserSiteListView, Command, Empty, ExecProfileId, OkResult, ReadResult,
};
use bridge_admin::transport::{Reply, RequestError, Session};

use crate::activity_run::confirm_and_send_with;
use crate::codes::Code;
use crate::render::{self, Shown};
use crate::run::{Ctx, T};

const NOTHING_SENT: &str = "아무것도 보내지 않았습니다.";
pub const USAGE: &str = "browser-site list | add --label <이름> --origin <주소>... --agent <프로필 ID>... [--also-allow <주소>...] [--headed] --tos-checked | edit <사이트 ID> [같은 옵션] [--new-username] [--new-password] | remove <사이트 ID> | revoke <승인 ID>";

/// What `edit` changes: `None` keeps the listed value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SiteOptions {
    pub label: Option<String>,
    pub origins: Vec<String>,
    pub also_allow: Vec<String>,
    pub agents: Vec<ExecProfileId>,
    pub headed: Option<bool>,
    pub tos_checked: bool,
    pub new_username: bool,
    pub new_password: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowserSiteCmd {
    List,
    Add(SiteOptions),
    Edit(BrowserSiteId, SiteOptions),
    Remove(BrowserSiteId),
    Revoke(String),
}

fn options(words: &[&str], edit: bool) -> Result<SiteOptions, String> {
    let mut o = SiteOptions::default();
    let mut i = 0;
    while i < words.len() {
        let value = |i: usize| {
            words
                .get(i + 1)
                .map(|s| (*s).to_owned())
                .ok_or_else(|| format!("{} 뒤에 값이 없습니다", words[i]))
        };
        match words[i] {
            "--label" => {
                o.label = Some(value(i)?);
                i += 1;
            }
            "--origin" => {
                o.origins.push(value(i)?);
                i += 1;
            }
            "--also-allow" => {
                o.also_allow.push(value(i)?);
                i += 1;
            }
            "--agent" => {
                let v = value(i)?;
                o.agents
                    .push(ExecProfileId::new(v).map_err(|_| "에이전트는 AI CLI 프로필 ID입니다")?);
                i += 1;
            }
            "--headed" => o.headed = Some(true),
            "--headless" => o.headed = Some(false),
            "--tos-checked" => o.tos_checked = true,
            "--new-username" if edit => o.new_username = true,
            "--new-password" if edit => o.new_password = true,
            // A value on the command line would stay in the shell's history.
            "--username" | "--password" => {
                return Err(
                    "사용자 이름과 비밀번호는 명령줄에 쓰지 않습니다: 실행 중에 가려서 입력합니다"
                        .to_owned(),
                );
            }
            other => return Err(format!("알 수 없는 옵션: {other}")),
        }
        i += 1;
    }
    Ok(o)
}

pub fn parse(words: &[&str]) -> Result<BrowserSiteCmd, String> {
    let site = |s: &str| {
        BrowserSiteId::new(s.to_owned()).map_err(|_| "사이트 ID는 site-로 시작합니다".to_owned())
    };
    Ok(match words {
        [] | ["list"] => BrowserSiteCmd::List,
        ["add", rest @ ..] => BrowserSiteCmd::Add(options(rest, false)?),
        ["edit", id, rest @ ..] => BrowserSiteCmd::Edit(site(id)?, options(rest, true)?),
        ["remove", id] => BrowserSiteCmd::Remove(site(id)?),
        ["revoke", id] => BrowserSiteCmd::Revoke((*id).to_owned()),
        _ => return Err(USAGE.to_owned()),
    })
}

/// Every change asks for typed values or a word; the list doesn't.
pub fn needs_console(cmd: &BrowserSiteCmd) -> bool {
    !matches!(cmd, BrowserSiteCmd::List)
}

fn not_run(lines: Vec<String>) -> Shown {
    let mut lines = lines;
    lines.push(NOTHING_SENT.to_owned());
    Shown::new(Code::NotRun, lines)
}

async fn list(ctx: &mut Ctx<'_>, s: &mut Session) -> Result<BrowserSiteListView, Code> {
    let what = "저장된 로그인 목록";
    let reply = match s.request(Command::BrowserSiteList(Empty {})) {
        Ok(request) => request.send(T).await,
        Err(reason) => Err(RequestError::NotSent(reason)),
    };
    match reply.map(Reply::into_result) {
        Ok(ReadResult::Answered(OkResult::BrowserSiteList(v))) => Ok(v),
        Ok(ReadResult::Answered(other)) => Err(ctx.show(&render::unexpected(&other))),
        Ok(ReadResult::NoAnswer(_)) => Err(ctx.show(&Shown::one(
            Code::Unconfirmed,
            format!("{what}의 응답을 이해하지 못했습니다."),
        ))),
        Err(e) => Err(ctx.show(&render::read_error(what, &e))),
    }
}

/// The list as printed: never a value, only whether one is set.
pub fn list_lines(v: &BrowserSiteListView) -> Vec<String> {
    let mut out: Vec<String> = text::BROWSER_SITES_NOTES
        .iter()
        .map(|l| (*l).to_owned())
        .collect();
    if !v.credentials_on {
        out.push(format!("▲ {}", text::BROWSER_SITES_OFF));
    }
    out.push(format!("[{}]", text::BROWSER_SITES_TITLE));
    if v.sites.as_slice().is_empty() {
        out.push(text::BROWSER_SITES_EMPTY.to_owned());
    }
    for site in v.sites.as_slice() {
        out.push(format!(
            "{} {} (판 {}){}",
            site.site_id.as_str(),
            text::safe_name(site.label.as_str()),
            site.revision,
            if site.headed { " · 창 띄움" } else { "" }
        ));
        for o in site.origins.as_slice() {
            out.push(format!("  주소 {}", o.as_str()));
        }
        for o in site.also_allow_origins.as_slice() {
            out.push(format!("  입력 뒤 허용 {}", o.as_str()));
        }
        out.push(format!(
            "  에이전트 {}",
            site.allowed_agents
                .as_slice()
                .iter()
                .map(|a| a.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
        out.push(format!(
            "  사용자 이름 {} · 비밀번호 {}",
            if site.has_username {
                "있음"
            } else {
                "없음"
            },
            if site.has_password {
                "있음"
            } else {
                "없음"
            }
        ));
    }
    out.push(format!("[{}]", text::BROWSER_APPROVALS_TITLE));
    for a in v.approvals.as_slice() {
        out.push(format!(
            "{} 사이트 {} 에이전트 {} 기기 {} 만료 {}",
            a.approval_id.as_str(),
            a.site_id.as_str(),
            a.agent_id.as_str(),
            a.device_id,
            text::unix_time(a.expires_at)
        ));
    }
    out
}

pub async fn run(cmd: &BrowserSiteCmd, ctx: &mut Ctx<'_>, s: &mut Session) -> Code {
    let run = Some(s.hello().instance_id);
    match cmd {
        BrowserSiteCmd::List => match list(ctx, s).await {
            Ok(v) => ctx.show(&Shown::new(Code::Done, list_lines(&v))),
            Err(code) => code,
        },
        BrowserSiteCmd::Add(o) => {
            let form = SiteForm {
                label: o.label.clone().unwrap_or_default(),
                origins: o.origins.join("\n"),
                also_allow: o.also_allow.join("\n"),
                agents: o.agents.clone(),
                headed: o.headed.unwrap_or(false),
                tos_checked: o.tos_checked,
            };
            match browser_site::check(&form) {
                Ok(draft) => {
                    let target = ConfigTarget::browser_site_add(draft, Vec::new(), run);
                    confirm_and_send_with(ctx, s, target, None).await
                }
                Err(problems) => ctx.show(&not_run(problems)),
            }
        }
        BrowserSiteCmd::Edit(id, o) => {
            let listed = match list(ctx, s).await {
                Ok(v) => v,
                Err(code) => return code,
            };
            let Some(view) = listed.sites.as_slice().iter().find(|v| v.site_id == *id) else {
                return ctx.show(&not_run(vec![format!(
                    "저장된 로그인에 {} 이 없습니다.",
                    id.as_str()
                )]));
            };
            let mut form = SiteForm::of(view);
            if let Some(l) = &o.label {
                form.label = l.clone();
            }
            if !o.origins.is_empty() {
                form.origins = o.origins.join("\n");
            }
            if !o.also_allow.is_empty() {
                form.also_allow = o.also_allow.join("\n");
            }
            if !o.agents.is_empty() {
                form.agents = o.agents.clone();
            }
            if let Some(h) = o.headed {
                form.headed = h;
            }
            form.tos_checked = o.tos_checked;
            match browser_site::check(&form) {
                Ok(draft) => {
                    let target = ConfigTarget::browser_site_edit(
                        view,
                        draft,
                        Vec::new(),
                        o.new_username,
                        o.new_password,
                        run,
                    );
                    confirm_and_send_with(ctx, s, target, None).await
                }
                Err(problems) => ctx.show(&not_run(problems)),
            }
        }
        BrowserSiteCmd::Remove(id) => {
            let listed = match list(ctx, s).await {
                Ok(v) => v,
                Err(code) => return code,
            };
            match listed.sites.as_slice().iter().find(|v| v.site_id == *id) {
                Some(view) => {
                    let target = ConfigTarget::browser_site_remove(view, run);
                    confirm_and_send_with(ctx, s, target, None).await
                }
                None => ctx.show(&not_run(vec![format!(
                    "저장된 로그인에 {} 이 없습니다.",
                    id.as_str()
                )])),
            }
        }
        BrowserSiteCmd::Revoke(id) => {
            let listed = match list(ctx, s).await {
                Ok(v) => v,
                Err(code) => return code,
            };
            match listed
                .approvals
                .as_slice()
                .iter()
                .find(|a| a.approval_id.as_str() == id)
            {
                Some(view) => {
                    let target = ConfigTarget::browser_approval_revoke(view, run);
                    confirm_and_send_with(ctx, s, target, None).await
                }
                None => ctx.show(&not_run(vec![format!(
                    "기억된 승인에 {} 이 없습니다.",
                    text::safe_name(id)
                )])),
            }
        }
    }
}
