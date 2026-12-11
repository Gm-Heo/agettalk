//! Connecting the AI CLIs to the Bridge's MCP endpoint (P3g2, PROTOCOL §13.5, design
//! ai-talk-orchestration.md §9). PC only:
//!
//! - `mcp status`: the features (built / owner / effective), the port, the versions the owner
//!   checked by hand, and each agent's connection.
//! - `mcp feature set <기능> on|off`: the owner's toggle; on needs `기능 켜기`. A feature this
//!   build does not have can't be turned on.
//! - `mcp port set <포트>`, `mcp verified add|remove <claude|codex|gemini> <버전>` (add needs
//!   `실제 확인 완료`).
//! - `mcp detect|preview --profile <ID>`: the CLI's version, read statically from the approved
//!   files (**nothing is run**), and the change to its config file with a manual guide.
//! - `mcp apply --profile <ID>`: only if every gate holds (in this build automatic changes are
//!   off, so the manual guide is shown and nothing is sent); `설정 파일 수정` typed.
//! - `mcp remove|restore --profile <ID>`: only the Bridge's own entry / only what it wrote.
//! - `mcp token issue|revoke --profile <ID>`: a read-only token bound to the agent, shown once.
//!
//! Like every change here: one transmission per confirmation, never again automatically.

use admin_view::convert::ChangeOutcome;
use admin_view::text;
use bridge_admin::proto::{
    CliVerifiedRemove, CliVerifiedSet, Command, ConfigDone, ConfigSave, ConfirmText, Empty,
    ExecConfirm, ExecProfileId, ExecProfileRef, McpAdapter, McpApply, McpConnection, McpFeature,
    McpFeatureSet, McpGuide, McpPortSet, McpPreviewView, McpReason, McpRestore,
    McpStaticTokenIssue, McpStatusView, McpVersionText, OkResult, ReadResult, Refusal, Sha256Hex,
};
use bridge_admin::transport::{RequestError, Session};

use crate::codes::Code;
use crate::console;
use crate::render::{self, Shown};
use crate::run::{Ctx, T, internal, send_once};

pub const USAGE: &str = "\
AI CLI의 MCP 연결(PC 전용):
  mcp status                 기능·포트·확인한 버전·에이전트별 연결 상태 보기
  mcp feature set <기능> on|off
                             기능 켜고 끄기. 켤 때 ‘기능 켜기’ 입력. 이 빌드에 없는 기능은 켤 수 없음
  mcp port set <포트>         MCP 포트(1024 이상)
  mcp verified add <claude|codex|gemini> <버전>
                             실제 CLI로 직접 확인한 버전 기록. ‘실제 확인 완료’ 입력
  mcp verified remove <claude|codex|gemini> <버전>
  mcp detect --profile <ID>  CLI 버전 확인. 승인된 파일만 읽고 아무것도 실행하지 않음
  mcp preview --profile <ID> 설정 파일 변경 미리보기와 수동 설정 안내(확인되지 않은 안내)
  mcp apply --profile <ID>   설정 파일 자동 수정. 모든 조건이 맞을 때만, ‘설정 파일 수정’ 입력.
                             cli_reg_auto_apply 기능이 켜져 있어야 함. 직접 확인하지 않은
                             버전도 됨(경고만 표시)
                             (‘AI 방에서 자동 연결’인 CLI는 detect·preview·apply가 할 일 없음)
  mcp remove --profile <ID>  Bridge가 넣은 항목만 지움
  mcp restore --profile <ID> Bridge가 쓰기 전으로 되돌림. 그 뒤 바뀌었으면 ‘설정 복원’ 입력
  mcp token issue --profile <ID>
                             에이전트 전용 읽기 토큰 발급. ‘읽기 토큰 발급’ 입력. 값은 한 번만 보임
  mcp token revoke --profile <ID>
  (확인 문구가 필요한 명령은 스크립트에서 --confirm <문구> --review <sha256:…>를 붙일 수 있음)";

const NOTHING_SENT: &str = "아무것도 보내지 않았습니다.";

/// `mcp detect|preview|apply` for a CLI whose lanes get the server at their launch (the daemon
/// answers `laneConfig`): nothing to apply, nothing more sent.
const LANE_CONFIG_SKIP: &str = "AI 방에서 자동 연결 — 적용할 필요 없음";

/// The daemon's reason says this CLI is `laneConfig`: the short line instead of the answer.
fn lane_config_skip(ctx: &mut Ctx<'_>, reason: Option<McpReason>) -> Option<Code> {
    (reason == Some(McpReason::LaneConfig))
        .then(|| ctx.show(&Shown::one(Code::Done, LANE_CONFIG_SKIP)))
}

/// `--confirm <word> --review <sha256:…>` from a script.
type Given = Option<(String, String)>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpCmd {
    Status,
    FeatureSet {
        feature: String,
        on: bool,
        confirm: Given,
    },
    PortSet(String),
    VerifiedAdd {
        adapter: String,
        version: String,
        confirm: Given,
    },
    VerifiedRemove {
        adapter: String,
        version: String,
    },
    Detect(String),
    Preview(String),
    Apply {
        profile: String,
        confirm: Given,
    },
    Remove(String),
    Restore {
        profile: String,
        confirm: Given,
    },
    TokenIssue {
        profile: String,
        confirm: Given,
    },
    TokenRevoke(String),
}

/// `--profile`, `--confirm` and `--review`, each at most once; `profile` required when asked
/// for, a confirmation only where `confirmable`.
fn flags(
    words: &[&str],
    want_profile: bool,
    confirmable: bool,
) -> Result<(Option<String>, Given), ()> {
    let (mut profile, mut word, mut review) = (None, None, None);
    let mut r = words;
    while let [flag, value, tail @ ..] = r {
        let slot = match *flag {
            "--profile" if want_profile => &mut profile,
            "--confirm" if confirmable => &mut word,
            "--review" if confirmable => &mut review,
            _ => return Err(()),
        };
        if slot.is_some() {
            return Err(());
        }
        *slot = Some((*value).to_owned());
        r = tail;
    }
    if !r.is_empty() || (want_profile && profile.is_none()) {
        return Err(());
    }
    let confirm = match (word, review) {
        (None, None) => None,
        (Some(w), Some(r)) => Some((w, r)),
        _ => return Err(()),
    };
    Ok((profile, confirm))
}

/// `mcp …` after the word `mcp`.
pub fn parse(words: &[&str]) -> Result<McpCmd, String> {
    let usage = || USAGE.to_owned();
    let profile_only = |rest: &[&str]| -> Result<String, String> {
        match flags(rest, true, false) {
            Ok((Some(p), None)) => Ok(p),
            _ => Err(usage()),
        }
    };
    let profile_confirm = |rest: &[&str]| -> Result<(String, Given), String> {
        match flags(rest, true, true) {
            Ok((Some(p), c)) => Ok((p, c)),
            _ => Err(usage()),
        }
    };
    let confirm_only = |rest: &[&str]| -> Result<Given, String> {
        flags(rest, false, true)
            .map(|(_, c)| c)
            .map_err(|_| usage())
    };
    Ok(match words {
        ["status"] => McpCmd::Status,
        ["feature", "set", feature, on, rest @ ..] => McpCmd::FeatureSet {
            feature: (*feature).to_owned(),
            on: match *on {
                "on" => true,
                "off" => false,
                _ => return Err(usage()),
            },
            confirm: confirm_only(rest)?,
        },
        ["port", "set", port] => McpCmd::PortSet((*port).to_owned()),
        ["verified", "add", adapter, version, rest @ ..] => McpCmd::VerifiedAdd {
            adapter: (*adapter).to_owned(),
            version: (*version).to_owned(),
            confirm: confirm_only(rest)?,
        },
        ["verified", "remove", adapter, version] => McpCmd::VerifiedRemove {
            adapter: (*adapter).to_owned(),
            version: (*version).to_owned(),
        },
        ["detect", rest @ ..] => McpCmd::Detect(profile_only(rest)?),
        ["preview", rest @ ..] => McpCmd::Preview(profile_only(rest)?),
        ["apply", rest @ ..] => {
            let (profile, confirm) = profile_confirm(rest)?;
            McpCmd::Apply { profile, confirm }
        }
        ["remove", rest @ ..] => McpCmd::Remove(profile_only(rest)?),
        ["restore", rest @ ..] => {
            let (profile, confirm) = profile_confirm(rest)?;
            McpCmd::Restore { profile, confirm }
        }
        ["token", "issue", rest @ ..] => {
            let (profile, confirm) = profile_confirm(rest)?;
            McpCmd::TokenIssue { profile, confirm }
        }
        ["token", "revoke", rest @ ..] => McpCmd::TokenRevoke(profile_only(rest)?),
        _ => return Err(usage()),
    })
}

fn feature_of(s: &str) -> Option<McpFeature> {
    McpFeature::ALL.iter().copied().find(|f| f.as_str() == s)
}

fn adapter_of(s: &str) -> Option<McpAdapter> {
    McpAdapter::ALL.iter().copied().find(|a| a.as_str() == s)
}

pub fn reason_text(r: McpReason) -> &'static str {
    match r {
        McpReason::FeatureNotBuilt => "이 빌드에는 없는 기능입니다",
        McpReason::FeatureOff => "필요한 기능이 꺼져 있습니다(`mcp status`)",
        McpReason::ProfileNotApproved => "프로필이 승인되지 않았습니다",
        McpReason::ProfileChanged => "승인한 파일이 바뀌었습니다. 다시 승인하세요",
        McpReason::VersionUnknown => {
            "CLI 버전을 알 수 없습니다. 이 CLI의 현재 설정 형식으로 씁니다(직접 확인하지 않았습니다)"
        }
        McpReason::NotVerified => "이 버전은 직접 확인하지 않았습니다(`mcp verified add`)",
        McpReason::LaneRunning => "이 CLI가 실행 중입니다. 끝난 뒤 다시 하세요",
        McpReason::ChangedSinceReview => "미리보기 뒤 설정 파일이 바뀌었습니다",
        McpReason::BackupFailed => "백업을 만들지 못했습니다",
        McpReason::FileRefused => "설정 파일을 열 수 없습니다(링크이거나 너무 큼)",
        McpReason::FileCorrupt => "설정 파일을 읽을 수 없습니다(형식 오류)",
        McpReason::Unsupported => "이 설정 파일 형식은 지원하지 않습니다",
        McpReason::Collision => "같은 이름의 다른 항목이 이미 있습니다",
        McpReason::ManualOnly => "이 방식은 수동 설정만 됩니다",
        McpReason::NotOwned => "Bridge가 넣은 항목이 아닙니다",
        McpReason::NothingRecorded => "Bridge가 기록한 설정이 없습니다",
        McpReason::VerifyFailed => "쓴 뒤 다시 읽어 확인하지 못했습니다",
        McpReason::LaneConfig => {
            "AI 방에서 자동 연결되는 CLI라 설정 파일에 쓰지 않습니다. 남은 예전 항목은 `mcp remove`로 지우세요"
        }
    }
}

fn connection_text(c: McpConnection) -> &'static str {
    match c {
        McpConnection::None => "연결 안 됨",
        McpConnection::Manual => "수동 설정",
        McpConnection::Auto => "Bridge가 설정",
        McpConnection::StaticRo => "읽기 토큰",
        McpConnection::StaticExpired => "읽기 토큰 만료됨(다시 발급하세요)",
        McpConnection::Unknown => "알 수 없음",
    }
}

/// Text that came from the Bridge, line by line, checked again.
fn push_text(lines: &mut Vec<String>, indent: &str, s: &str) {
    for l in s.lines() {
        lines.push(format!("{indent}{}", text::safe_name(l)));
    }
}

fn guide_lines(g: &McpGuide) -> Vec<String> {
    let mut lines = vec![format!(
        "[수동 설정 안내 · {}] {}",
        g.adapter.as_str(),
        text::safe_name(g.label.as_str())
    )];
    for (i, step) in g.steps.as_slice().iter().enumerate() {
        lines.push(format!(
            "{}. {}",
            i + 1,
            text::safe_name(step.title.as_str())
        ));
        push_text(&mut lines, "    ", step.snippet.as_str());
    }
    lines.push("▲ 확인되지 않은 안내입니다. 실제 CLI의 문서와 함께 확인하세요.".to_owned());
    lines
}

fn preview_lines(p: &McpPreviewView) -> Vec<String> {
    let mut lines = vec![format!(
        "{} [{}] {} · {}",
        p.profile_id.as_str(),
        p.adapter.as_str(),
        text::safe_name(p.target_file.as_str()),
        connection_text(p.connection)
    )];
    match &p.plan {
        Some(plan) => {
            lines.push(format!(
                "변경: {} ({} → {})",
                plan.change.as_str(),
                plan.before_hash.as_str(),
                plan.after_hash.as_str()
            ));
            push_text(&mut lines, "  ", plan.diff_text.as_str());
        }
        None => lines.push("변경 내용을 만들 수 없습니다.".to_owned()),
    }
    if let Some(r) = p.reason {
        lines.push(reason_line(p.auto_apply, r));
    }
    lines
}

/// The reason under a preview or a detection. With `autoApply` it is a warning only (an unknown
/// or unverified version, owner decision 2026-12-10).
fn reason_line(auto_apply: bool, r: McpReason) -> String {
    if auto_apply {
        format!(
            "▲ 자동 수정 가능(확인 안 된 버전): {}",
            reason_text(r)
        )
    } else {
        format!("▲ 자동 수정 불가: {}", reason_text(r))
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

fn profile_id(ctx: &mut Ctx<'_>, p: &str) -> Result<ExecProfileId, Code> {
    ExecProfileId::new(p.to_owned()).map_err(|_| ctx.show(&usage("프로필 ID가 맞지 않습니다")))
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

async fn status(ctx: &mut Ctx<'_>, s: &mut Session) -> Result<McpStatusView, Code> {
    match read(ctx, s, Command::McpStatus(Empty {}), "MCP 상태").await? {
        OkResult::McpStatus(v) => Ok(v),
        other => Err(ctx.show(&render::unexpected(&other))),
    }
}

fn status_lines(v: &McpStatusView) -> Vec<String> {
    let mut lines = vec![format!(
        "MCP 포트 {}{} · http://127.0.0.1:{}/mcp",
        v.port,
        if v.port_saved { "" } else { " (기본값)" },
        v.port
    )];
    lines.push(format!("기능 (버전 {}):", v.features_revision.get()));
    for f in v.features.as_slice() {
        lines.push(format!(
            "  {:<22} {} · 켬 {} · 적용 {}",
            f.feature.as_str(),
            if f.built {
                "빌드 있음"
            } else {
                "빌드 없음"
            },
            if f.owner_on { "예" } else { "아니오" },
            if f.effective { "예" } else { "아니오" }
        ));
    }
    lines.push(format!(
        "직접 확인한 버전 (버전 {}):",
        v.verified_revision.get()
    ));
    if v.verified.as_slice().is_empty() {
        lines.push("  없음".to_owned());
    }
    for x in v.verified.as_slice() {
        lines.push(format!("  {} {}", x.adapter.as_str(), x.version.as_str()));
    }
    lines.push("에이전트:".to_owned());
    for a in v.agents.as_slice() {
        lines.push(format!(
            "  {} {} [{}] {} · {} · 버전 {}{}{}{}",
            a.profile_id.as_str(),
            text::safe_name(a.name.as_str()),
            a.adapter.as_str(),
            text::safe_name(a.target_file.as_str()),
            // Its lanes get the server at their launch: "연결 안 됨" would be wrong.
            if a.lane_config {
                text::mcp_lane_connection(a.connection)
            } else {
                connection_text(a.connection)
            },
            a.detected_version
                .as_ref()
                .map_or("알 수 없음", McpVersionText::as_str),
            if a.verified { " (확인됨)" } else { "" },
            if a.static_token {
                " · 읽기 토큰"
            } else {
                ""
            },
            if a.lane_running { " · 실행 중" } else { "" },
        ));
    }
    if v.agents.as_slice().is_empty() {
        lines.push("  CLI 종류가 정해진 에이전트가 없습니다.".to_owned());
    }
    if v.omitted > 0 {
        lines.push(format!("  (그 밖에 {}개는 생략)", v.omitted));
    }
    lines
}

fn saved_lines(done: &ConfigDone) -> Option<Vec<String>> {
    let written = |what: &str, w: &bridge_admin::proto::McpWritten| {
        let mut l = vec![format!(
            "{what}: {} [{}] {}",
            w.profile_id.as_str(),
            w.adapter.as_str(),
            if w.changed {
                "파일을 바꿨습니다"
            } else {
                "바뀐 것이 없습니다"
            }
        )];
        if let Some(b) = &w.backup {
            l.push(format!("백업: {}", b.as_str()));
        }
        l
    };
    Some(match done {
        ConfigDone::McpFeatureSaved(f) => vec![format!(
            "{} {} (버전 {})",
            f.feature.as_str(),
            if f.on { "켬" } else { "끔" },
            f.revision.get()
        )],
        ConfigDone::McpPortSaved(p) => {
            vec![format!(
                "MCP 포트 {} (버전 {}). 다음 시작부터 적용됩니다.",
                p.port,
                p.revision.get()
            )]
        }
        ConfigDone::CliVerifiedSaved(v) => vec![format!(
            "확인한 버전 기록: {} {}",
            v.adapter.as_str(),
            v.version.as_str()
        )],
        ConfigDone::CliVerifiedRemoved(v) => vec![format!(
            "확인한 버전 삭제: {} {}",
            v.adapter.as_str(),
            v.version.as_str()
        )],
        ConfigDone::McpApplied(w) => written("설정 추가", w),
        ConfigDone::McpRemoved(w) => written("설정 삭제", w),
        ConfigDone::McpRestored(w) => written("설정 복원", w),
        ConfigDone::McpStaticTokenIssued(t) => vec![
            format!("읽기 토큰 ({}):", t.profile_id.as_str()),
            format!("  {}", t.token.expose()),
            "▲ 이 값은 다시 볼 수 없습니다. CLI의 환경 변수 AGETTALK_MCP_TOKEN에만 넣으세요."
                .to_owned(),
        ],
        ConfigDone::McpStaticTokenRevoked(r) => {
            vec![format!("읽기 토큰 폐기: {}", r.profile_id.as_str())]
        }
        _ => return None,
    })
}

/// What one send ended in.
enum Sent {
    Done(Code),
    /// Nothing was changed: the owner must confirm (word, review digest, lines to show).
    Review(String, Sha256Hex, Vec<String>),
    /// `mcpApply`'s plan again: the file changed in between.
    Preview(Box<McpPreviewView>),
}

async fn send(ctx: &mut Ctx<'_>, s: &mut Session, cmd: Command) -> Sent {
    if !s.is_open() {
        match ctx.open().await {
            Ok(new) => *s = new,
            Err(shown) => return Sent::Done(ctx.show(&shown)),
        }
    }
    let shown = match send_once(s, cmd).await {
        (ChangeOutcome::Answered { ok, .. }, _) => match ok {
            OkResult::McpReview(r) => {
                let mut lines = Vec::new();
                push_text(&mut lines, "", r.detail.as_str());
                return Sent::Review(r.word.as_str().to_owned(), r.review, lines);
            }
            OkResult::McpPreview(p) => return Sent::Preview(Box::new(p)),
            OkResult::McpRefused(r) => Shown::one(
                Code::NotRun,
                format!("하지 않았습니다: {}", reason_text(r.reason)),
            ),
            OkResult::McpManual(m) => {
                let mut lines = if m.written {
                    vec![format!(
                        "▲ 파일을 썼지만 확인하지 못했습니다: {}. 파일을 직접 확인하세요.",
                        reason_text(m.reason)
                    )]
                } else {
                    vec![format!(
                        "자동으로 하지 않았습니다: {}",
                        reason_text(m.reason)
                    )]
                };
                lines.extend(guide_lines(&m.guide));
                Shown::new(
                    if m.written {
                        Code::Unconfirmed
                    } else {
                        Code::NotRun
                    },
                    lines,
                )
            }
            OkResult::ConfigSaved(c) => match saved_lines(&c.change) {
                Some(lines) if c.save == ConfigSave::Saved => Shown::new(Code::Done, lines),
                Some(mut lines) => {
                    lines.push("▲ 적용했지만 저장되지 않았을 수 있습니다.".to_owned());
                    Shown::new(Code::AppliedUnsaved, lines)
                }
                None => render::unexpected(&OkResult::ConfigSaved(c)),
            },
            other => render::unexpected(&other),
        },
        (ChangeOutcome::NotRun(Refusal::Error(code)), _) => Shown::one(
            Code::NotRun,
            format!("하지 않았습니다: {}", text::error_code(code)),
        ),
        (other, _) => render::change_not_answered(&other),
    };
    Sent::Done(ctx.show(&shown))
}

fn confirm_of(word: &str, review: &str) -> Option<ExecConfirm> {
    Some(ExecConfirm {
        word: ConfirmText::new(word).ok()?,
        review: Sha256Hex::new(review).ok()?,
    })
}

/// The word at the console, or the script's `--confirm`/`--review` if they are this review's.
fn take_word(
    ctx: &mut Ctx<'_>,
    given: &Given,
    word: &str,
    review: &Sha256Hex,
) -> Result<ExecConfirm, Code> {
    let hint = format!(
        "적용하려면 같은 명령 끝에 붙여 다시 실행하세요: --confirm \"{word}\" --review {}",
        review.as_str()
    );
    if let Some((w, r)) = given {
        if w == word && r == review.as_str() {
            return confirm_of(w, r).ok_or_else(|| ctx.show(&internal()));
        }
        ctx.print(&hint);
        return Err(Code::NotRun);
    }
    if console::require_interactive(ctx.console).is_err() {
        ctx.print(&hint);
        return Err(Code::NotRun);
    }
    let prompt = format!("적용하려면 \"{word}\"를 입력하세요");
    if let Err(code) = console::confirm_text(ctx.console, &prompt, word) {
        ctx.print(&hint);
        return Err(code);
    }
    confirm_of(word, review.as_str()).ok_or_else(|| ctx.show(&internal()))
}

/// Send `make(given)`; a review is shown and its word taken, then `make(Some(confirm))` is sent
/// once. A second review means the content changed in between: nothing applied.
async fn reviewed(
    ctx: &mut Ctx<'_>,
    s: &mut Session,
    given: &Given,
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
        Sent::Preview(_) => return ctx.show(&internal()),
    };
    for line in &lines {
        ctx.print(line);
    }
    // A script's confirmation was sent with the first transmission; a review now means it is not
    // this review's (an empty one never matches): the hint, nothing applied.
    let spent: Given = given.as_ref().map(|_| (String::new(), String::new()));
    let confirm = match take_word(ctx, &spent, &word, &review) {
        Ok(c) => c,
        Err(code) => return code,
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
        Sent::Preview(_) => ctx.show(&internal()),
    }
}

async fn preview(
    ctx: &mut Ctx<'_>,
    s: &mut Session,
    id: ExecProfileId,
) -> Result<McpPreviewView, Code> {
    let cmd = Command::McpPreview(ExecProfileRef { profile_id: id });
    match read(ctx, s, cmd, "설정 미리보기").await? {
        OkResult::McpPreview(p) => Ok(p),
        other => Err(ctx.show(&render::unexpected(&other))),
    }
}

/// `mcp apply`: the preview's plan, the word, one `mcpApply`. Without every gate (always, in
/// this build) the guide is shown and nothing is sent.
async fn apply(ctx: &mut Ctx<'_>, s: &mut Session, id: ExecProfileId, given: &Given) -> Code {
    let p = match preview(ctx, s, id.clone()).await {
        Ok(p) => p,
        Err(code) => return code,
    };
    if let Some(code) = lane_config_skip(ctx, p.reason) {
        return code;
    }
    for line in preview_lines(&p) {
        ctx.print(&line);
    }
    let plan = match (&p.plan, p.auto_apply) {
        (Some(plan), true) => plan.clone(),
        _ => {
            let mut lines = guide_lines(&p.guide);
            lines.push("자동으로 고치지 않았습니다. 위 안내대로 직접 설정하세요.".to_owned());
            return ctx.show(&not_run(lines));
        }
    };
    let confirm = match take_word(ctx, given, plan.word.as_str(), &plan.review) {
        Ok(c) => c,
        Err(code) => return code,
    };
    let cmd = Command::McpApply(McpApply {
        profile_id: id,
        expected_before_hash: plan.before_hash,
        confirm: Some(confirm),
    });
    match send(ctx, s, cmd).await {
        Sent::Done(code) => code,
        Sent::Preview(again) => {
            for line in preview_lines(&again) {
                ctx.print(&line);
            }
            ctx.show(&not_run(vec![
                "그사이 설정 파일이 바뀌어 적용하지 않았습니다. 다시 실행해 새 내용을 확인하세요."
                    .to_owned(),
            ]))
        }
        Sent::Review(..) => ctx.show(&internal()),
    }
}

pub async fn run(cmd: &McpCmd, ctx: &mut Ctx<'_>, s: &mut Session) -> Code {
    match cmd {
        McpCmd::Status => match status(ctx, s).await {
            Ok(v) => ctx.show(&Shown::new(Code::Done, status_lines(&v))),
            Err(code) => code,
        },
        McpCmd::FeatureSet {
            feature,
            on,
            confirm,
        } => {
            let Some(feature) = feature_of(feature) else {
                let names: Vec<&str> = McpFeature::ALL.iter().map(|f| f.as_str()).collect();
                return ctx.show(&usage(format!("기능은 {} 중 하나입니다", names.join(", "))));
            };
            let revision = match status(ctx, s).await {
                Ok(v) => v.features_revision,
                Err(code) => return code,
            };
            let on = *on;
            reviewed(ctx, s, confirm, |confirm| {
                Command::McpFeatureSet(McpFeatureSet {
                    feature,
                    on,
                    expected_revision: revision,
                    confirm,
                })
            })
            .await
        }
        McpCmd::PortSet(port) => {
            let Some(port) = port.parse::<u16>().ok().filter(|p| *p >= 1024) else {
                return ctx.show(&usage("포트는 1024~65535입니다"));
            };
            let revision = match status(ctx, s).await {
                Ok(v) => v.settings_revision,
                Err(code) => return code,
            };
            let cmd = Command::McpPortSet(McpPortSet {
                port,
                expected_revision: revision,
            });
            match send(ctx, s, cmd).await {
                Sent::Done(code) => code,
                _ => ctx.show(&internal()),
            }
        }
        McpCmd::VerifiedAdd {
            adapter,
            version,
            confirm,
        } => {
            let (Some(adapter), Ok(version)) =
                (adapter_of(adapter), McpVersionText::new(version.clone()))
            else {
                return ctx.show(&usage(
                    "종류는 claude, codex, gemini 중 하나, 버전은 1.2.3 같은 형식입니다",
                ));
            };
            let revision = match status(ctx, s).await {
                Ok(v) => v.verified_revision,
                Err(code) => return code,
            };
            ctx.print("▲ 실제 CLI로 MCP 연결을 직접 해 보고 된 버전만 기록하세요.");
            reviewed(ctx, s, confirm, |confirm| {
                Command::CliVerifiedSet(CliVerifiedSet {
                    adapter,
                    version: version.clone(),
                    expected_revision: revision,
                    confirm,
                })
            })
            .await
        }
        McpCmd::VerifiedRemove { adapter, version } => {
            let (Some(adapter), Ok(version)) =
                (adapter_of(adapter), McpVersionText::new(version.clone()))
            else {
                return ctx.show(&usage(
                    "종류는 claude, codex, gemini 중 하나, 버전은 1.2.3 같은 형식입니다",
                ));
            };
            let revision = match status(ctx, s).await {
                Ok(v) => v.verified_revision,
                Err(code) => return code,
            };
            let cmd = Command::CliVerifiedRemove(CliVerifiedRemove {
                adapter,
                version,
                expected_revision: revision,
            });
            match send(ctx, s, cmd).await {
                Sent::Done(code) => code,
                _ => ctx.show(&internal()),
            }
        }
        McpCmd::Detect(p) => {
            let id = match profile_id(ctx, p) {
                Ok(id) => id,
                Err(code) => return code,
            };
            let cmd = Command::McpDetect(ExecProfileRef { profile_id: id });
            match read(ctx, s, cmd, "CLI 버전 확인").await {
                Ok(OkResult::McpDetected(d)) => {
                    if let Some(code) = lane_config_skip(ctx, d.reason) {
                        return code;
                    }
                    let sources: Vec<&str> =
                        d.sources.as_slice().iter().map(|x| x.as_str()).collect();
                    let mut lines = vec![format!(
                        "{} [{}] 버전 {} ({})",
                        d.profile_id.as_str(),
                        d.adapter.as_str(),
                        d.version
                            .as_ref()
                            .map_or("알 수 없음", McpVersionText::as_str),
                        if sources.is_empty() {
                            "근거 없음".to_owned()
                        } else {
                            sources.join(", ")
                        }
                    )];
                    lines.push(format!(
                        "직접 확인함 {} · 호환표 {} · 기능 확인 {} · 자동 수정 {}",
                        if d.verified { "예" } else { "아니오" },
                        if d.compat_known { "있음" } else { "없음" },
                        if d.capabilities_verified {
                            "됨"
                        } else {
                            "안 됨"
                        },
                        match (d.auto_apply, d.verified) {
                            (true, true) => "가능",
                            (true, false) => "가능(확인 안 된 버전)",
                            (false, _) => "불가",
                        }
                    ));
                    if let Some(r) = d.reason {
                        lines.push(reason_line(d.auto_apply, r));
                    }
                    ctx.show(&Shown::new(Code::Done, lines))
                }
                Ok(other) => ctx.show(&render::unexpected(&other)),
                Err(code) => code,
            }
        }
        McpCmd::Preview(p) => {
            let id = match profile_id(ctx, p) {
                Ok(id) => id,
                Err(code) => return code,
            };
            match preview(ctx, s, id).await {
                Ok(p) => {
                    if let Some(code) = lane_config_skip(ctx, p.reason) {
                        return code;
                    }
                    let mut lines = preview_lines(&p);
                    lines.extend(guide_lines(&p.guide));
                    ctx.show(&Shown::new(Code::Done, lines))
                }
                Err(code) => code,
            }
        }
        McpCmd::Apply { profile, confirm } => match profile_id(ctx, profile) {
            Ok(id) => apply(ctx, s, id, confirm).await,
            Err(code) => code,
        },
        McpCmd::Remove(p) => {
            let id = match profile_id(ctx, p) {
                Ok(id) => id,
                Err(code) => return code,
            };
            match send(
                ctx,
                s,
                Command::McpRemove(ExecProfileRef { profile_id: id }),
            )
            .await
            {
                Sent::Done(code) => code,
                _ => ctx.show(&internal()),
            }
        }
        McpCmd::Restore { profile, confirm } => {
            let id = match profile_id(ctx, profile) {
                Ok(id) => id,
                Err(code) => return code,
            };
            reviewed(ctx, s, confirm, |confirm| {
                Command::McpRestore(McpRestore {
                    profile_id: id.clone(),
                    confirm,
                })
            })
            .await
        }
        McpCmd::TokenIssue { profile, confirm } => {
            let id = match profile_id(ctx, profile) {
                Ok(id) => id,
                Err(code) => return code,
            };
            reviewed(ctx, s, confirm, |confirm| {
                Command::McpStaticTokenIssue(McpStaticTokenIssue {
                    profile_id: id.clone(),
                    confirm,
                })
            })
            .await
        }
        McpCmd::TokenRevoke(p) => {
            let id = match profile_id(ctx, p) {
                Ok(id) => id,
                Err(code) => return code,
            };
            let cmd = Command::McpStaticTokenRevoke(ExecProfileRef { profile_id: id });
            match send(ctx, s, cmd).await {
                Sent::Done(code) => code,
                _ => ctx.show(&internal()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mcp_commands_parse() {
        assert_eq!(parse(&["status"]), Ok(McpCmd::Status));
        assert_eq!(
            parse(&["feature", "set", "mcp_read", "on"]),
            Ok(McpCmd::FeatureSet {
                feature: "mcp_read".to_owned(),
                on: true,
                confirm: None
            })
        );
        assert_eq!(
            parse(&[
                "feature",
                "set",
                "mcp_read",
                "on",
                "--confirm",
                "기능 켜기",
                "--review",
                "sha256:ab"
            ]),
            Ok(McpCmd::FeatureSet {
                feature: "mcp_read".to_owned(),
                on: true,
                confirm: Some(("기능 켜기".to_owned(), "sha256:ab".to_owned()))
            })
        );
        assert!(parse(&["feature", "set", "mcp_read", "yes"]).is_err());
        // A word without its review digest is no confirmation.
        assert!(parse(&["feature", "set", "mcp_read", "on", "--confirm", "기능 켜기"]).is_err());
        assert_eq!(
            parse(&["port", "set", "47200"]),
            Ok(McpCmd::PortSet("47200".to_owned()))
        );
        assert_eq!(
            parse(&["verified", "add", "claude", "1.0.50"]),
            Ok(McpCmd::VerifiedAdd {
                adapter: "claude".to_owned(),
                version: "1.0.50".to_owned(),
                confirm: None
            })
        );
        assert_eq!(
            parse(&["verified", "remove", "codex", "0.46.0"]),
            Ok(McpCmd::VerifiedRemove {
                adapter: "codex".to_owned(),
                version: "0.46.0".to_owned()
            })
        );
        assert_eq!(
            parse(&["detect", "--profile", "exec-1"]),
            Ok(McpCmd::Detect("exec-1".to_owned()))
        );
        assert_eq!(
            parse(&["apply", "--profile", "exec-1"]),
            Ok(McpCmd::Apply {
                profile: "exec-1".to_owned(),
                confirm: None
            })
        );
        assert_eq!(
            parse(&["token", "revoke", "--profile", "exec-1"]),
            Ok(McpCmd::TokenRevoke("exec-1".to_owned()))
        );
        // No profile, a repeated flag, a confirmation where none is taken.
        assert!(parse(&["preview"]).is_err());
        assert!(parse(&["remove", "--profile", "a", "--profile", "b"]).is_err());
        assert!(
            parse(&[
                "remove",
                "--profile",
                "a",
                "--confirm",
                "x",
                "--review",
                "y"
            ])
            .is_err()
        );
        assert!(parse(&["nothing"]).is_err());
    }

    #[test]
    fn names_are_the_wire_names() {
        assert_eq!(
            feature_of("cli_reg_auto_apply"),
            Some(McpFeature::CliRegAutoApply)
        );
        assert_eq!(feature_of("CliRegAutoApply"), None);
        assert_eq!(adapter_of("gemini"), Some(McpAdapter::Gemini));
        assert_eq!(adapter_of("generic"), None);
    }

    #[test]
    fn the_token_is_shown_once_and_only_in_its_own_answer() {
        let token = "agt_ro_0123456789abcdefABCDEF";
        let done = ConfigDone::McpStaticTokenIssued(bridge_admin::proto::McpStaticTokenIssued {
            profile_id: ExecProfileId::new("exec-0123456789abcdef0123456789abcdef".to_owned())
                .unwrap(),
            token: bridge_admin::proto::McpStaticToken::new(token).unwrap(),
        });
        let lines = saved_lines(&done).unwrap();
        assert_eq!(lines.iter().filter(|l| l.contains(token)).count(), 1);
        assert!(!format!("{done:?}").contains(token));
    }
}
