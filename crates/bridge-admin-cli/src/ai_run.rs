//! The AI talk group's PC settings (G5, PROTOCOL §12.5, design ai-talk-group.md §1.2-§1.5):
//!
//! - `ai root` / `ai root set <절대 경로>`: the root folder. Bridge checks the folder and shows
//!   its canonical path, warnings and how many lanes end; `루트 변경` typed (or `--confirm` and
//!   `--review` from a script).
//! - `ai agents`: every AI CLI profile as an agent (handle, kind, icon, model, digest).
//! - `ai agent set --profile <ID> [--handle <h>|--no-handle] [--kind <종류>]
//!   [--icon preset:<id>|file:<PNG 절대 경로>|none]`: outside the digest, no new approval.
//! - `ai agent model set --profile <ID> [--model <이름>|--no-model] [--model-arg <a>]...
//!   [--cwd-policy choices|root] [--mcp off|on|browser|desktop|browser-desktop]`: inside the digest; reviewed with `재승인`
//!   unless it only narrows. Without `--mcp` the listed permission is sent back unchanged.
//! - `ai models <종류>`: the built-in, **unverified** model table.
//! - `ai projects`: the project folders under the root, names only.
//!
//! Like every change here: one transmission per confirmation, never again automatically. **An
//! icon file's path is sent to the local Bridge only, and never printed back.**

use admin_view::convert::ChangeOutcome;
use admin_view::text;
use bridge_admin::proto::{
    AgentHandle, AgentIconFile, AgentIconPreset, AgentIconRef, AgentIconSource, AiAdapterKind,
    AiAgentIconClear, AiAgentIconSet, AiCwdPolicy, AiMcpAccess, AiModelCatalogGet,
    AiParticipantView, AiRootWarning, AiSettingsSet, Bounded, Command, ConfigDone, ConfigSave, ConfigSaved,
    ConfirmText,
    Empty, ExecConfirm, ExecPath, ExecProfileAgentSet, ExecProfileModelSet, ModelArg, ModelName,
    OkResult, PresetIconId, ReadResult, Refusal, Sha256Hex,
};
use bridge_admin::transport::{RequestError, Session};

use crate::codes::Code;
use crate::console;
use crate::render::{self, Shown};
use crate::run::{Ctx, T, internal, send_once};

pub const USAGE: &str = "\
AI 대화 그룹(PC 전용):
  ai root                    AI 루트 폴더와 버전 보기
  ai root set <절대 경로>     AI 루트 폴더 지정. Bridge가 폴더를 검사해 실제 경로·경고·끝날 레인
                             수를 보여 줌. ‘루트 변경’ 입력 시 저장되고 실행 중인 레인은 모두 끝남
  ai agents                  에이전트(AI CLI 프로필)의 핸들·종류·아이콘·모델 보기
  ai agent set --profile <ID> [--handle <핸들>|--no-handle] [--kind generic|claude|codex|gemini]
               [--icon preset:<id>|file:<PNG 절대 경로>|none]
                             에이전트 정보 바꾸기. 승인·세션은 그대로. 아이콘 파일은 32 KiB 이하
                             정사각형 PNG만, Bridge가 한 번 읽고 경로는 저장하지 않음
  ai agent model set --profile <ID> [--model <이름>|--no-model] [--model-arg <인자>]...
               [--cwd-policy choices|root] [--mcp off|on|browser|desktop|browser-desktop]
                             모델, 작업 폴더 방식, MCP 권한(off 끔·on 켬·browser 브라우저까지).
                             browser로 켜면 필요한 기능 스위치(MCP 서버·에이전트 브라우저·
                             로그인 정보 입력·화면 보기)도 같은 ‘재승인’으로 함께 켜짐.
                             승인 범위가 넓어지면 ‘재승인’ 입력 필요(MCP 켜기·쓰기 허용 포함).
                             --model-arg가 없으면 종류의 기본 틀을 씀(generic은 직접 입력),
                             --mcp가 없으면 지금 값 그대로
  ai models <종류>            종류별 모델 정보(확인되지 않은 값)
  ai projects                AI 루트 아래 프로젝트 폴더 이름";

const NOTHING_SENT: &str = "아무것도 보내지 않았습니다.";

/// An icon as given on the command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IconArg {
    Preset(String),
    /// An absolute path on this PC.
    File(String),
    None,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AiCmd {
    RootShow,
    RootSet {
        path: String,
        /// `--confirm <word> --review <sha256:…>` from a script.
        confirm: Option<(String, String)>,
    },
    Agents,
    AgentSet {
        profile: String,
        /// `None`: as it is; `Some(None)`: `--no-handle`.
        handle: Option<Option<String>>,
        kind: Option<String>,
        icon: Option<IconArg>,
    },
    ModelSet {
        profile: String,
        /// `None`: as it is; `Some(None)`: `--no-model`.
        model: Option<Option<String>>,
        model_args: Vec<String>,
        cwd_policy: Option<String>,
        /// `--mcp off|on`; `None`: as it is.
        mcp: Option<String>,
        confirm: Option<(String, String)>,
    },
    Models(String),
    Projects,
}

const ROOT_SET_USAGE: &str = "ai root set <절대 경로> [--confirm <문구> --review <sha256:…>]";
const AGENT_SET_USAGE: &str = "ai agent set --profile <ID> [--handle <핸들>|--no-handle] [--kind <종류>] [--icon preset:<id>|file:<경로>|none]";
const MODEL_SET_USAGE: &str = "ai agent model set --profile <ID> [--model <이름>|--no-model] [--model-arg <인자>]... [--cwd-policy choices|root] [--mcp off|on|browser|desktop|browser-desktop] [--confirm <문구> --review <sha256:…>]";

fn set_once<V>(slot: &mut Option<V>, value: V, flag: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("{flag}가 두 번 있습니다"));
    }
    *slot = Some(value);
    Ok(())
}

/// `ai …` after the word `ai`.
pub fn parse(words: &[&str]) -> Result<AiCmd, String> {
    Ok(match words {
        ["root"] | ["root", "show"] => AiCmd::RootShow,
        ["root", "set", path, rest @ ..] => {
            let mut confirm_word = None;
            let mut review = None;
            let mut r = rest;
            while let [flag, value, tail @ ..] = r {
                match *flag {
                    "--confirm" => set_once(&mut confirm_word, (*value).to_owned(), flag)?,
                    "--review" => set_once(&mut review, (*value).to_owned(), flag)?,
                    _ => return Err(ROOT_SET_USAGE.to_owned()),
                }
                r = tail;
            }
            if !r.is_empty() {
                return Err(ROOT_SET_USAGE.to_owned());
            }
            AiCmd::RootSet {
                path: (*path).to_owned(),
                confirm: match (confirm_word, review) {
                    (None, None) => None,
                    (Some(w), Some(r)) => Some((w, r)),
                    _ => return Err(ROOT_SET_USAGE.to_owned()),
                },
            }
        }
        ["root", ..] => return Err(ROOT_SET_USAGE.to_owned()),
        ["agents"] => AiCmd::Agents,
        ["agent", "model", "set", rest @ ..] => {
            let (mut profile, mut model, mut policy, mut mcp) = (None, None, None, None);
            let (mut confirm_word, mut review) = (None, None);
            let mut model_args = Vec::new();
            let mut r = rest;
            loop {
                match r {
                    ["--no-model", tail @ ..] => {
                        set_once(&mut model, None, "--no-model")?;
                        r = tail;
                    }
                    [flag, value, tail @ ..] => {
                        match *flag {
                            "--profile" => set_once(&mut profile, (*value).to_owned(), flag)?,
                            "--model" => set_once(&mut model, Some((*value).to_owned()), flag)?,
                            "--model-arg" => model_args.push((*value).to_owned()),
                            "--cwd-policy" => set_once(&mut policy, (*value).to_owned(), flag)?,
                            "--mcp" => set_once(&mut mcp, (*value).to_owned(), flag)?,
                            "--confirm" => set_once(&mut confirm_word, (*value).to_owned(), flag)?,
                            "--review" => set_once(&mut review, (*value).to_owned(), flag)?,
                            _ => return Err(MODEL_SET_USAGE.to_owned()),
                        }
                        r = tail;
                    }
                    [] => break,
                    _ => return Err(MODEL_SET_USAGE.to_owned()),
                }
            }
            AiCmd::ModelSet {
                profile: profile.ok_or(MODEL_SET_USAGE)?,
                model,
                model_args,
                cwd_policy: policy,
                mcp,
                confirm: match (confirm_word, review) {
                    (None, None) => None,
                    (Some(w), Some(r)) => Some((w, r)),
                    _ => return Err(MODEL_SET_USAGE.to_owned()),
                },
            }
        }
        ["agent", "set", rest @ ..] => {
            let (mut profile, mut handle, mut kind, mut icon) = (None, None, None, None);
            let mut r = rest;
            loop {
                match r {
                    ["--no-handle", tail @ ..] => {
                        set_once(&mut handle, None, "--no-handle")?;
                        r = tail;
                    }
                    [flag, value, tail @ ..] => {
                        match *flag {
                            "--profile" => set_once(&mut profile, (*value).to_owned(), flag)?,
                            "--handle" => set_once(&mut handle, Some((*value).to_owned()), flag)?,
                            "--kind" => set_once(&mut kind, (*value).to_owned(), flag)?,
                            "--icon" => {
                                let v = *value;
                                let arg = if v == "none" {
                                    IconArg::None
                                } else if let Some(p) = v.strip_prefix("file:") {
                                    IconArg::File(p.to_owned())
                                } else if v.starts_with("preset:") {
                                    IconArg::Preset(v.to_owned())
                                } else {
                                    return Err(AGENT_SET_USAGE.to_owned());
                                };
                                set_once(&mut icon, arg, flag)?;
                            }
                            _ => return Err(AGENT_SET_USAGE.to_owned()),
                        }
                        r = tail;
                    }
                    [] => break,
                    _ => return Err(AGENT_SET_USAGE.to_owned()),
                }
            }
            if handle.is_none() && kind.is_none() && icon.is_none() {
                return Err(AGENT_SET_USAGE.to_owned());
            }
            AiCmd::AgentSet {
                profile: profile.ok_or(AGENT_SET_USAGE)?,
                handle,
                kind,
                icon,
            }
        }
        ["agent", ..] => return Err(format!("{AGENT_SET_USAGE}\n{MODEL_SET_USAGE}")),
        ["models", kind] => AiCmd::Models((*kind).to_owned()),
        ["projects"] => AiCmd::Projects,
        _ => return Err(USAGE.to_owned()),
    })
}

fn kind_of(s: &str) -> Option<AiAdapterKind> {
    AiAdapterKind::ALL.iter().copied().find(|k| k.as_str() == s)
}

/// `--mcp off|on`. There is no read-only mode (2026-12-10): the old `ro` and `rw` still parse
/// and both mean `on`.
fn mcp_arg(s: &str) -> Option<AiMcpAccess> {
    match s {
        "off" => Some(AiMcpAccess::OFF),
        "on" | "rw" | "ro" => Some(AiMcpAccess::RW),
        // MCP with the agent browser tools (design agent-browser.md; reviewed with 재승인).
        "browser" => Some(AiMcpAccess::RW_BROWSER),
        // MCP with the desktop VM tools (design agent-desktop-vm.md; reviewed with 재승인).
        "desktop" => Some(AiMcpAccess {
            desktop: true,
            ..AiMcpAccess::RW
        }),
        "browser-desktop" => Some(AiMcpAccess {
            desktop: true,
            ..AiMcpAccess::RW_BROWSER
        }),
        _ => None,
    }
}

/// An MCP permission as shown: `off` or `on` (`rw` has no effect).
fn mcp_text(m: &AiMcpAccess) -> &'static str {
    match (m.on, m.browser, m.desktop) {
        (false, _, _) => "off",
        (true, false, false) => "on",
        (true, true, false) => "browser",
        (true, false, true) => "desktop",
        (true, true, true) => "browser-desktop",
    }
}

fn not_run(lines: Vec<String>) -> Shown {
    let mut lines = lines;
    lines.push(NOTHING_SENT.to_owned());
    Shown::new(Code::NotRun, lines)
}

fn usage(why: impl Into<String>) -> Shown {
    Shown::new(Code::Usage, vec![why.into(), NOTHING_SENT.to_owned()])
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
    match reply.map(|r| r.into_result()) {
        Ok(ReadResult::Answered(ok)) => Ok(ok),
        Ok(ReadResult::NoAnswer(_)) => Err(ctx.show(&Shown::one(
            Code::Unconfirmed,
            format!("{what}의 응답을 이해하지 못했습니다."),
        ))),
        Err(e) => Err(ctx.show(&render::read_error(what, &e))),
    }
}

/// What one send ended in.
enum Sent {
    Done(Code),
    /// Nothing was changed: the owner must confirm (word, review digest, lines to show).
    Review(String, Sha256Hex, Vec<String>),
}

async fn send(ctx: &mut Ctx<'_>, s: &mut Session, cmd: Command) -> Sent {
    if !s.is_open() {
        match ctx.open().await {
            Ok(new) => *s = new,
            Err(shown) => return Sent::Done(ctx.show(&shown)),
        }
    }
    let shown = match send_once(s, cmd).await {
        (ChangeOutcome::Answered { ok, .. }, _) => match &ok {
            OkResult::AiRootReview(r) => {
                let mut lines = vec![
                    "[AI 루트 폴더 바꾸기]".to_owned(),
                    format!("실제 경로: {}", text::safe_name(r.root_path.as_str())),
                ];
                for w in r.warnings.as_slice() {
                    lines.push(format!("▲ {}", root_warning(*w)));
                }
                lines.push(format!(
                    "▲ 저장하면 실행 중인 레인 {}개가 모두 끝납니다.",
                    r.running_lanes
                ));
                return Sent::Review(r.word.as_str().to_owned(), r.review.clone(), lines);
            }
            OkResult::ExecModelReview(r) => {
                let args = |a: &Option<Bounded<ModelArg, 4>>| match a {
                    None => "-".to_owned(),
                    Some(a) => a
                        .as_slice()
                        .iter()
                        .map(|x| text::safe_name(x.as_str()))
                        .collect::<Vec<_>>()
                        .join(" "),
                };
                let model = |m: &Option<ModelName>| {
                    m.as_ref().map_or("(CLI 기본값)".to_owned(), |m| {
                        text::safe_name(m.as_str())
                    })
                };
                let mut lines = vec![
                    format!(
                        "[에이전트 모델 바꾸기: {}]",
                        text::safe_name(r.name.as_str())
                    ),
                    format!(
                        "작업 폴더 방식: {} → {}",
                        r.old_cwd_policy.as_str(),
                        r.cwd_policy.as_str()
                    ),
                    format!("모델: {} → {}", model(&r.old_model), model(&r.model)),
                    format!(
                        "모델 인자 틀: {} → {}",
                        args(&r.old_model_args),
                        args(&r.model_args)
                    ),
                    format!("MCP 권한: {} → {}", mcp_text(&r.old_mcp), mcp_text(&r.mcp)),
                    "▲ 모델 이름과 인자 틀은 확인되지 않은 값입니다. CLI가 받는지 직접 확인하세요."
                        .to_owned(),
                ];
                if r.sessions_end {
                    lines.push("▲ 바꾸면 이 프로필의 승인 대기와 AI 세션이 끝납니다.".to_owned());
                }
                lines.extend(text::ai_model_review_features_on(r));
                return Sent::Review(r.word.as_str().to_owned(), r.review.clone(), lines);
            }
            OkResult::AiRootRefused(_) => Shown::one(Code::NotRun, text::ok_result(&ok)),
            // Saved, but the browser's switches are still off: said with a mark.
            OkResult::ConfigSaved(ConfigSaved {
                change: ConfigDone::ExecProfileModelSavedSwitchesOff(_),
                ..
            }) => Shown::one(Code::Done, format!("▲ {}", text::ok_result(&ok))),
            OkResult::ConfigSaved(c) if c.save == ConfigSave::Saved => {
                Shown::one(Code::Done, text::ok_result(&ok))
            }
            OkResult::ConfigSaved(_) => Shown::one(Code::AppliedUnsaved, text::ok_result(&ok)),
            _ => render::unexpected(&ok),
        },
        (o @ ChangeOutcome::NotRun(Refusal::Error(_)), _) => Shown::one(
            Code::NotRun,
            text::config_outcome(admin_view::config::ConfigScreen::ExecProfiles, &o),
        ),
        (other, _) => render::change_not_answered(&other),
    };
    Sent::Done(ctx.show(&shown))
}

/// The console prints the canonical path above the warnings ("위의"); the folder list of a
/// sensitive folder is admin-view's, so the PC screen and the console name the same folders.
fn root_warning(w: AiRootWarning) -> &'static str {
    match w {
        AiRootWarning::OwnerNotCurrentUser => "이 폴더의 소유자가 지금 사용자가 아닙니다.",
        AiRootWarning::CanonicalDiffers => {
            "실제 경로가 입력한 경로와 다릅니다. 위의 실제 경로를 확인하세요."
        }
        AiRootWarning::SensitiveFolder => text::ai_root_warning(w),
    }
}

fn confirm_of(word: &str, review: &str) -> Option<ExecConfirm> {
    Some(ExecConfirm {
        word: ConfirmText::new(word).ok()?,
        review: Sha256Hex::new(review).ok()?,
    })
}

/// Send `first(None)`; a review is shown and its word taken at the console (or the script's
/// `--confirm` used once), then `first(Some(confirm))` is sent once. A second review means the
/// content changed in between: nothing applied.
async fn reviewed(
    ctx: &mut Ctx<'_>,
    s: &mut Session,
    given: &Option<(String, String)>,
    make: impl Fn(Option<ExecConfirm>) -> Command,
) -> Code {
    let first = match given {
        None => make(None),
        Some((w, r)) => match confirm_of(w, r) {
            Some(c) => make(Some(c)),
            None => return ctx.show(&usage("--confirm/--review 값이 맞지 않습니다")),
        },
    };
    let (word, review, lines) = match send(ctx, s, first).await {
        Sent::Done(code) => return code,
        Sent::Review(w, r, l) => (w, r, l),
    };
    for line in &lines {
        ctx.print(line);
    }
    let hint = format!(
        "적용하려면 같은 명령 끝에 붙여 다시 실행하세요: --confirm \"{word}\" --review {}",
        review.as_str()
    );
    if given.is_some() || console::require_interactive(ctx.console).is_err() {
        // A script's confirmation that no longer matches, or no console: nothing applied.
        ctx.print(&hint);
        return Code::NotRun;
    }
    let prompt = format!("적용하려면 \"{word}\"를 입력하세요");
    if let Err(code) = console::confirm_text(ctx.console, &prompt, &word) {
        ctx.print(&hint);
        return code;
    }
    let Some(confirm) = confirm_of(&word, review.as_str()) else {
        return ctx.show(&internal());
    };
    match send(ctx, s, make(Some(confirm))).await {
        Sent::Done(code) => code,
        Sent::Review(_, _, again) => {
            for line in &again {
                ctx.print(line);
            }
            ctx.show(&not_run(vec![
                "그사이 내용이 바뀌어 적용하지 않았습니다. 다시 실행해 새 내용을 확인하세요."
                    .to_owned(),
            ]))
        }
    }
}

async fn agents(ctx: &mut Ctx<'_>, s: &mut Session) -> Result<Vec<AiParticipantView>, Code> {
    match read(
        ctx,
        s,
        Command::AiParticipantsList(Empty {}),
        "에이전트 목록",
    )
    .await?
    {
        OkResult::AiParticipants(p) => Ok(p.items.into_vec()),
        other => Err(ctx.show(&render::unexpected(&other))),
    }
}

async fn agent(
    ctx: &mut Ctx<'_>,
    s: &mut Session,
    profile: &str,
) -> Result<AiParticipantView, Code> {
    let all = agents(ctx, s).await?;
    all.into_iter()
        .find(|a| a.profile_id.as_str() == profile)
        .ok_or_else(|| {
            ctx.show(&not_run(vec![format!(
                "사용 중인 AI CLI 프로필 중에 {}이(가) 없습니다.",
                text::safe_name(profile)
            )]))
        })
}

fn agent_lines(a: &AiParticipantView) -> Vec<String> {
    let opt = |v: Option<&str>| v.map_or("-".to_owned(), text::safe_name);
    vec![
        format!(
            "{} {} @{} [{}]{}",
            a.profile_id.as_str(),
            text::safe_name(a.name.as_str()),
            opt(a.handle.as_ref().map(AgentHandle::as_str)),
            a.adapter_kind.as_str(),
            if a.participant { " 그룹 참여" } else { "" }
        ),
        format!(
            "  아이콘 {} · 작업 폴더 {} · 모델 {} · MCP {} · digest {}",
            opt(a.icon.as_ref().map(AgentIconRef::as_str)),
            a.cwd_policy.as_str(),
            opt(a.model.as_ref().map(ModelName::as_str)),
            mcp_text(&a.mcp),
            a.digest.as_str()
        ),
    ]
}

pub async fn run(cmd: &AiCmd, ctx: &mut Ctx<'_>, s: &mut Session) -> Code {
    match cmd {
        AiCmd::RootShow => match read(ctx, s, Command::AiSettingsGet(Empty {}), "AI 루트").await {
            Ok(OkResult::AiSettings(v)) => {
                let line = match &v.root_path {
                    None => "AI 루트 폴더가 아직 없습니다(버전 0).".to_owned(),
                    Some(p) => format!(
                        "AI 루트 폴더: {} (버전 {})",
                        text::safe_name(p.as_str()),
                        v.revision.get()
                    ),
                };
                ctx.show(&Shown::one(Code::Done, line))
            }
            Ok(other) => ctx.show(&render::unexpected(&other)),
            Err(code) => code,
        },
        AiCmd::RootSet { path, confirm } => {
            let Ok(root_path) = ExecPath::new(path.clone()) else {
                return ctx.show(&usage("AI 루트 폴더는 이 PC의 절대 경로여야 합니다"));
            };
            let revision = match read(ctx, s, Command::AiSettingsGet(Empty {}), "AI 루트").await {
                Ok(OkResult::AiSettings(v)) => v.revision,
                Ok(other) => return ctx.show(&render::unexpected(&other)),
                Err(code) => return code,
            };
            reviewed(ctx, s, confirm, |confirm| {
                Command::AiSettingsSet(AiSettingsSet {
                    root_path: root_path.clone(),
                    expected_revision: revision,
                    confirm,
                })
            })
            .await
        }
        AiCmd::Agents => match agents(ctx, s).await {
            Ok(all) => {
                let mut lines: Vec<String> = all.iter().flat_map(agent_lines).collect();
                if lines.is_empty() {
                    lines.push("사용 중인 AI CLI 프로필이 없습니다.".to_owned());
                }
                ctx.show(&Shown::new(Code::Done, lines))
            }
            Err(code) => code,
        },
        AiCmd::AgentSet {
            profile,
            handle,
            kind,
            icon,
        } => agent_set(ctx, s, profile, handle, kind, icon).await,
        AiCmd::ModelSet {
            profile,
            model,
            model_args,
            cwd_policy,
            mcp,
            confirm,
        } => {
            let a = match agent(ctx, s, profile).await {
                Ok(a) => a,
                Err(code) => return code,
            };
            let policy = match cwd_policy.as_deref() {
                None => a.cwd_policy,
                Some("choices") => AiCwdPolicy::Choices,
                Some("root") => AiCwdPolicy::Root,
                Some(_) => return ctx.show(&usage("--cwd-policy는 choices 또는 root입니다")),
            };
            // Without `--mcp`: as listed, so a model change never switches MCP off.
            let mcp = match mcp.as_deref() {
                None => a.mcp,
                Some(m) => match mcp_arg(m) {
                    Some(v) => v,
                    None => return ctx.show(&usage("--mcp는 off, on, browser 중 하나입니다")),
                },
            };
            let model = match model {
                None => a.model.clone(),
                Some(None) => None,
                Some(Some(m)) => match ModelName::new(m.clone()) {
                    Ok(m) => Some(m),
                    Err(_) => {
                        return ctx.show(&usage(
                            "모델 이름은 1~64자의 영문·숫자와 . _ : / @ - 만 됩니다",
                        ));
                    }
                },
            };
            // No `--model-arg`: the kind's template (Bridge fills it), or the one in use for
            // the same model.
            let model_args = if model_args.is_empty() {
                if model == a.model {
                    a.model_args.clone()
                } else {
                    None
                }
            } else {
                let parsed: Option<Vec<ModelArg>> = model_args
                    .iter()
                    .map(|x| ModelArg::new(x.clone()).ok())
                    .collect();
                match parsed.and_then(|v| Bounded::new(v).ok()) {
                    Some(b) => Some(b),
                    None => return ctx.show(&usage("--model-arg 값이 맞지 않습니다(최대 4개)")),
                }
            };
            if model.is_some() && model_args.is_none() && a.adapter_kind == AiAdapterKind::Generic {
                return ctx.show(&usage(
                    "generic 종류에는 기본 인자 틀이 없습니다. --model-arg로 직접 주세요(예: --model-arg --model --model-arg {model})",
                ));
            }
            let (id, digest) = (a.profile_id.clone(), a.digest.clone());
            reviewed(ctx, s, confirm, |confirm| {
                Command::ExecProfileModelSet(ExecProfileModelSet {
                    profile_id: id.clone(),
                    cwd_policy: policy,
                    model: model.clone(),
                    model_args: model_args.clone(),
                    mcp,
                    expected_digest: digest.clone(),
                    confirm,
                })
            })
            .await
        }
        AiCmd::Models(kind) => {
            let Some(adapter_kind) = kind_of(kind) else {
                return ctx.show(&usage(
                    "종류는 generic, claude, codex, gemini 중 하나입니다",
                ));
            };
            let cmd = Command::AiModelCatalogGet(AiModelCatalogGet { adapter_kind });
            match read(ctx, s, cmd, "모델 정보").await {
                Ok(OkResult::AiModelCatalog(c)) => {
                    let mut lines = vec![format!(
                        "{}: 기본 인자 틀 {}",
                        c.adapter_kind.as_str(),
                        c.default_model_args.as_ref().map_or(
                            "없음(직접 입력)".to_owned(),
                            |a| a
                                .as_slice()
                                .iter()
                                .map(|x| text::safe_name(x.as_str()))
                                .collect::<Vec<_>>()
                                .join(" ")
                        )
                    )];
                    if c.suggested_models.as_slice().is_empty() {
                        lines.push(
                            "추천 모델 이름은 없습니다. 모델 이름은 직접 입력하세요.".to_owned(),
                        );
                    } else {
                        for m in c.suggested_models.as_slice() {
                            lines.push(format!("  {}", text::safe_name(m.as_str())));
                        }
                    }
                    if !c.verified {
                        lines.push(
                            "▲ 확인되지 않은 값입니다. 실제 CLI가 이 인자를 받는지 확인하세요."
                                .to_owned(),
                        );
                    }
                    ctx.show(&Shown::new(Code::Done, lines))
                }
                Ok(other) => ctx.show(&render::unexpected(&other)),
                Err(code) => code,
            }
        }
        AiCmd::Projects => match read(ctx, s, Command::AiProjectsList(Empty {}), "프로젝트 목록")
            .await
        {
            Ok(OkResult::AiProjects(p)) => {
                let mut lines = Vec::new();
                if !p.root_set {
                    lines.push(
                        "AI 루트 폴더가 아직 없습니다. `ai root set`으로 지정하세요.".to_owned(),
                    );
                } else if let Some(r) = p.refused {
                    lines.push(format!("AI 루트 폴더를 열 수 없습니다: {}", r.as_str()));
                } else {
                    for n in p.names.as_slice() {
                        lines.push(text::safe_name(n.as_str()));
                    }
                    if lines.is_empty() {
                        lines.push("프로젝트 폴더가 없습니다.".to_owned());
                    }
                    if p.truncated {
                        lines.push("(일부만 보여 줍니다)".to_owned());
                    }
                }
                ctx.show(&Shown::new(Code::Done, lines))
            }
            Ok(other) => ctx.show(&render::unexpected(&other)),
            Err(code) => code,
        },
    }
}

/// `ai agent set`: the handle and kind (and a preset icon) in one `execProfileAgentSet`; a file
/// icon in its own `aiAgentIconSet` after it (the digest does not change in between).
async fn agent_set(
    ctx: &mut Ctx<'_>,
    s: &mut Session,
    profile: &str,
    handle: &Option<Option<String>>,
    kind: &Option<String>,
    icon: &Option<IconArg>,
) -> Code {
    let a = match agent(ctx, s, profile).await {
        Ok(a) => a,
        Err(code) => return code,
    };
    let handle = match handle {
        None => a.handle.clone(),
        Some(None) => None,
        Some(Some(h)) => match AgentHandle::new(h.clone()) {
            Ok(h) => Some(h),
            Err(_) => {
                return ctx.show(&usage(
                    "핸들은 영문 소문자로 시작하는 32자 이하의 소문자·숫자·_·- 입니다(all 제외)",
                ));
            }
        },
    };
    let adapter_kind = match kind {
        None => a.adapter_kind,
        Some(k) => match kind_of(k) {
            Some(k) => k,
            None => {
                return ctx.show(&usage(
                    "종류는 generic, claude, codex, gemini 중 하나입니다",
                ));
            }
        },
    };
    let (icon_now, file) = match icon {
        None => (a.icon.clone(), None),
        Some(IconArg::None) => (None, None),
        Some(IconArg::Preset(p)) => match AgentIconRef::new(p.clone()) {
            Ok(i) if PresetIconId::new(p.clone()).is_ok() => (Some(i), None),
            _ => {
                return ctx.show(&usage(format!(
                    "기본 아이콘은 {} 중 하나입니다",
                    bridge_admin::proto::PRESET_ICON_IDS.join(", ")
                )));
            }
        },
        Some(IconArg::File(path)) => match ExecPath::new(path.clone()) {
            Ok(p) => (a.icon.clone(), Some(p)),
            // The path is not printed back.
            Err(_) => return ctx.show(&usage("아이콘 파일은 이 PC의 절대 경로여야 합니다")),
        },
    };
    let (id, digest) = (a.profile_id.clone(), a.digest.clone());
    let meta_changes = handle != a.handle || adapter_kind != a.adapter_kind || icon_now != a.icon;
    if meta_changes {
        // `aiAgentIconClear` for "none" only, when nothing else changes.
        let cmd = if handle == a.handle && adapter_kind == a.adapter_kind && icon_now.is_none() {
            Command::AiAgentIconClear(AiAgentIconClear {
                profile_id: id.clone(),
                expected_digest: digest.clone(),
            })
        } else {
            Command::ExecProfileAgentSet(ExecProfileAgentSet {
                profile_id: id.clone(),
                handle,
                adapter_kind,
                icon: icon_now,
                expected_digest: digest.clone(),
            })
        };
        let code = match send(ctx, s, cmd).await {
            Sent::Done(code) => code,
            Sent::Review(..) => return ctx.show(&internal()),
        };
        if code != Code::Done || file.is_none() {
            return code;
        }
    }
    let Some(absolute_path) = file else {
        if !meta_changes {
            return ctx.show(&not_run(vec!["바뀌는 것이 없습니다.".to_owned()]));
        }
        return Code::Done;
    };
    let cmd = Command::AiAgentIconSet(AiAgentIconSet {
        profile_id: id,
        source: AgentIconSource::File(AgentIconFile { absolute_path }),
        expected_digest: digest,
    });
    match send(ctx, s, cmd).await {
        Sent::Done(code) => code,
        Sent::Review(..) => ctx.show(&internal()),
    }
}

/// A preset icon from the command line as its wire value (tests and the GUI use the same rule).
pub fn preset_source(id: &str) -> Option<AgentIconSource> {
    Some(AgentIconSource::Preset(AgentIconPreset {
        id: PresetIconId::new(id).ok()?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every root warning has its own line; the sensitive-folder list is the PC screen's.
    #[test]
    fn every_root_warning_is_worded() {
        for w in AiRootWarning::ALL {
            let line = root_warning(*w);
            assert!(!line.is_empty());
            assert!(!line.contains("알 수 없는"), "{line}");
        }
        let line = root_warning(AiRootWarning::SensitiveFolder);
        assert_eq!(line, text::ai_root_warning(AiRootWarning::SensitiveFolder));
        for folder in [".ssh", ".config", ".docker", "AppData\\Local", "Library"] {
            assert!(line.contains(folder), "{folder}: {line}");
        }
    }

    /// A refusal for an AI CLI's own settings folder is shown in words, not as the raw code.
    #[test]
    fn an_ai_cli_config_refusal_is_worded() {
        use bridge_admin::proto::{AiRootForbidden, AiRootRefusal, AiRootRefused};
        let line = text::ok_result(&OkResult::AiRootRefused(AiRootRefused {
            reason: AiRootRefusal::RootForbidden,
            forbidden: Some(AiRootForbidden::AiCliConfig),
        }));
        assert!(line.contains("AI CLI 자체의 설정 폴더"), "{line}");
        assert!(!line.contains("ai_cli_config"), "{line}");
    }

    #[test]
    fn the_ai_commands_parse() {
        assert_eq!(parse(&["root"]), Ok(AiCmd::RootShow));
        assert_eq!(
            parse(&["root", "set", r"D:\ai"]),
            Ok(AiCmd::RootSet {
                path: r"D:\ai".to_owned(),
                confirm: None
            })
        );
        assert_eq!(
            parse(&[
                "root",
                "set",
                r"D:\ai",
                "--confirm",
                "루트 변경",
                "--review",
                "sha256:ab"
            ]),
            Ok(AiCmd::RootSet {
                path: r"D:\ai".to_owned(),
                confirm: Some(("루트 변경".to_owned(), "sha256:ab".to_owned()))
            })
        );
        // A word without its review digest is no confirmation.
        assert!(parse(&["root", "set", r"D:\ai", "--confirm", "루트 변경"]).is_err());
        assert_eq!(
            parse(&[
                "agent",
                "set",
                "--profile",
                "exec-1",
                "--handle",
                "claude",
                "--kind",
                "claude",
                "--icon",
                "preset:claude"
            ]),
            Ok(AiCmd::AgentSet {
                profile: "exec-1".to_owned(),
                handle: Some(Some("claude".to_owned())),
                kind: Some("claude".to_owned()),
                icon: Some(IconArg::Preset("preset:claude".to_owned())),
            })
        );
        assert_eq!(
            parse(&[
                "agent",
                "set",
                "--profile",
                "exec-1",
                "--no-handle",
                "--icon",
                r"file:D:\a.png"
            ]),
            Ok(AiCmd::AgentSet {
                profile: "exec-1".to_owned(),
                handle: Some(None),
                kind: None,
                icon: Some(IconArg::File(r"D:\a.png".to_owned())),
            })
        );
        // Nothing to change, an unknown icon form, a repeated flag.
        assert!(parse(&["agent", "set", "--profile", "exec-1"]).is_err());
        assert!(parse(&["agent", "set", "--profile", "exec-1", "--icon", r"D:\a.png"]).is_err());
        assert!(
            parse(&[
                "agent",
                "set",
                "--profile",
                "a",
                "--handle",
                "x",
                "--handle",
                "y"
            ])
            .is_err()
        );
        assert_eq!(
            parse(&[
                "agent",
                "model",
                "set",
                "--profile",
                "exec-1",
                "--model",
                "sonnet",
                "--model-arg",
                "--model",
                "--model-arg",
                "{model}",
                "--cwd-policy",
                "root"
            ]),
            Ok(AiCmd::ModelSet {
                profile: "exec-1".to_owned(),
                model: Some(Some("sonnet".to_owned())),
                model_args: vec!["--model".to_owned(), "{model}".to_owned()],
                cwd_policy: Some("root".to_owned()),
                mcp: None,
                confirm: None,
            })
        );
        assert_eq!(
            parse(&["agent", "model", "set", "--profile", "exec-1", "--no-model"]),
            Ok(AiCmd::ModelSet {
                profile: "exec-1".to_owned(),
                model: Some(None),
                model_args: Vec::new(),
                cwd_policy: None,
                mcp: None,
                confirm: None,
            })
        );
        assert_eq!(
            parse(&[
                "agent",
                "model",
                "set",
                "--profile",
                "exec-1",
                "--mcp",
                "rw"
            ]),
            Ok(AiCmd::ModelSet {
                profile: "exec-1".to_owned(),
                model: None,
                model_args: Vec::new(),
                cwd_policy: None,
                mcp: Some("rw".to_owned()),
                confirm: None,
            })
        );
        assert!(
            parse(&[
                "agent",
                "model",
                "set",
                "--profile",
                "a",
                "--mcp",
                "ro",
                "--mcp",
                "rw"
            ])
            .is_err()
        );
        assert_eq!(mcp_arg("off"), Some(AiMcpAccess::OFF));
        assert_eq!(mcp_arg("on"), Some(AiMcpAccess::RW));
        // The old words still parse: there is no read-only mode, both mean on.
        assert_eq!(mcp_arg("ro"), Some(AiMcpAccess::RW));
        assert_eq!(mcp_arg("rw"), Some(AiMcpAccess::RW));
        assert_eq!(mcp_arg("all"), None);
        assert_eq!(mcp_arg("browser"), Some(AiMcpAccess::RW_BROWSER));
        assert_eq!(mcp_text(&AiMcpAccess::RW_BROWSER), "browser");
        let both = mcp_arg("browser-desktop").unwrap();
        assert!(both.on && both.browser && both.desktop);
        assert_eq!(mcp_text(&both), "browser-desktop");
        assert_eq!(mcp_text(&mcp_arg("desktop").unwrap()), "desktop");
        assert_eq!(mcp_text(&AiMcpAccess::RW), "on");
        assert_eq!(
            mcp_text(&AiMcpAccess {
                on: true,
                rw: false,
                browser: false,
                desktop: false,
            }),
            "on"
        );
        assert_eq!(mcp_text(&AiMcpAccess::OFF), "off");
        assert!(parse(&["agent", "model", "set", "--model", "x"]).is_err());
        assert_eq!(
            parse(&["models", "codex"]),
            Ok(AiCmd::Models("codex".to_owned()))
        );
        assert_eq!(parse(&["projects"]), Ok(AiCmd::Projects));
        assert_eq!(parse(&["agents"]), Ok(AiCmd::Agents));
        assert!(parse(&["nothing"]).is_err());
    }

    #[test]
    fn only_the_24_presets_are_icons() {
        assert!(preset_source("preset:claude").is_some());
        assert!(preset_source("preset:20").is_some());
        assert!(preset_source("preset:21").is_none());
        assert!(kind_of("gemini").is_some());
        assert!(kind_of("Gemini").is_none());
    }
}
