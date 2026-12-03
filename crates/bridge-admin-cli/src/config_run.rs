//! The SSH/DB configuration commands (S5-1). Like every change here: one [`Action`] per run,
//! sent once, never again automatically. Risky ones are confirmed at an interactive console
//! first (see [`needs_console`]); the console was checked before connecting.

use admin_view::convert::ChangeOutcome;
use admin_view::profile_form::update_loosenings;
use admin_view::text;
use bridge_admin::proto::{
    ApprovalKeyApprove, ApprovalKeyStatus, Command, ConfigSave, DbChannelBinding, Empty, OkResult,
    PROFILES_PAGE_MAX, PageLimit, ProfileId, ProfileKind, ProfileRef, ProfileSpec, ProfileUpdate,
    ProfileView, ProfilesList, ReadResult, RoomRef, Sas, SshKeyImport, SshKeyRef, TlsAnchor,
};
use bridge_admin::transport::{RequestError, Session};

use crate::args::{ApprovalKeyCmd, Cmd, HostKeyCmd, KeyCmd, ProfileCmd, RoomCmd};
use crate::codes::Code;
use crate::console::{self, Console};
use crate::render::{self, Shown};
use crate::run::{Ctx, T, internal, send_once};

/// Whether a configuration command needs a typed confirmation. Lists and key imports don't.
pub fn needs_console(cmd: &Cmd) -> bool {
    match cmd {
        Cmd::Profile(p) => !matches!(p, ProfileCmd::List),
        Cmd::Key(k) => matches!(k, KeyCmd::Remove(_)),
        Cmd::HostKey(h) => !matches!(h, HostKeyCmd::List),
        Cmd::ApprovalKey(a) => !matches!(a, ApprovalKeyCmd::List),
        Cmd::Room(r) => matches!(r, RoomCmd::Remove(_)),
        _ => false,
    }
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

/// Sends a change once and shows its result. `saved` is the only success.
async fn change(ctx: &mut Ctx<'_>, s: &mut Session, cmd: Command) -> Code {
    if !s.is_open() {
        match ctx.open().await {
            Ok(new) => *s = new,
            Err(shown) => return ctx.show(&shown),
        }
    }
    match send_once(s, cmd).await {
        (ChangeOutcome::Answered { ok, .. }, _) => {
            let code = match &ok {
                OkResult::ConfigSaved(c) if c.save == ConfigSave::Saved => Code::Done,
                OkResult::ConfigSaved(_) => Code::AppliedUnsaved,
                _ => return ctx.show(&render::unexpected(&ok)),
            };
            ctx.show(&Shown::one(code, text::ok_result(&ok)))
        }
        (other, _) => ctx.show(&render::change_not_answered(&other)),
    }
}

pub async fn run(cmd: &Cmd, ctx: &mut Ctx<'_>, s: &mut Session) -> Code {
    match cmd {
        Cmd::Profile(p) => profile(ctx, s, p).await,
        Cmd::Key(k) => key(ctx, s, k).await,
        Cmd::HostKey(h) => host_key(ctx, s, h).await,
        Cmd::ApprovalKey(a) => approval_key(ctx, s, a).await,
        Cmd::Room(r) => room(ctx, s, r).await,
        _ => ctx.show(&internal()),
    }
}

// ------------------------------------------------------------------ profiles

/// Shown before a profile's PostgreSQL channel binding is relaxed (`--channel-binding if-offered`).
pub const CHANNEL_BINDING_WARNING: [&str; 4] = [
    "경고: 채널 바인딩을 '제공될 때만'(if-offered)으로 완화합니다.",
    "PgBouncer·RDS Proxy·Cloud SQL Auth Proxy처럼 TLS를 중간에서 끝내는 중계(proxy)는 채널 바인딩을 제공하지 못합니다.",
    "완화하면 TLS를 끝내는 쪽이 DB 인증 사이에 끼어들어도 알아채지 못합니다. 인증서 검사는 그대로입니다.",
    "중계를 쓰지 않는 서버라면 완화하지 마세요(기본값 required).",
];

/// Shows what `profile create`/`update` registers and asks for `yes`. Relaxing PostgreSQL channel
/// binding first shows [`CHANNEL_BINDING_WARNING`] and needs `if-offered` typed as well.
pub fn confirm_profile(c: &mut dyn Console, spec: &ProfileSpec) -> Result<(), Code> {
    c.print(&format!("등록할 대상: {}", spec_line(spec)));
    if spec.kind == ProfileKind::Db && spec.read_only {
        c.print("읽기 전용으로 표시합니다. DB 계정 자체도 읽기 전용이어야 안전합니다(Bridge는 계정 권한을 확인하지 못함).");
    }
    if let TlsAnchor::Path(p) = &spec.tls_anchor {
        c.print(&format!(
            "TLS 인증서 파일: {}",
            text::safe_name(p.path.as_str())
        ));
    }
    c.print("링크 로컬·클라우드 메타데이터 주소는 Bridge가 거부합니다.");
    if spec.channel_binding == Some(DbChannelBinding::IfOffered) {
        for line in CHANNEL_BINDING_WARNING {
            c.print(line);
        }
        console::confirm_text(
            c,
            "채널 바인딩을 완화하려면 if-offered를 입력하세요:",
            "if-offered",
        )?;
    }
    console::confirm_yes(c, "이 대상을 등록하려면 yes를 입력하세요:")
}

/// `profile update`: each changed field as now → after, every loosening by the daemon's own
/// rule (`bridge_rooms::profile::loosenings`, through `admin_view::profile_form`), then the
/// questions. Any loosening (or registered values that couldn't be read: `old` is `None`) needs
/// `완화` typed, besides `if-offered` for relaxed channel binding and `yes`.
pub fn confirm_profile_update(
    c: &mut dyn Console,
    id: &ProfileId,
    old: Option<&ProfileView>,
    spec: &ProfileSpec,
) -> Result<(), Code> {
    for line in text::profile_update_lines(id, old, spec) {
        c.print(&line);
    }
    let found = old.and_then(|old| update_loosenings(old, spec));
    for line in text::loosening_lines(found.as_deref()) {
        c.print(&line);
    }
    if spec.channel_binding == Some(DbChannelBinding::IfOffered) {
        for line in CHANNEL_BINDING_WARNING {
            c.print(line);
        }
        console::confirm_text(c, text::CHANNEL_BINDING_PROMPT, "if-offered")?;
    }
    if found.is_none_or(|l| !l.is_empty()) {
        console::confirm_text(c, text::LOOSENING_PROMPT, text::LOOSENING_WORD)?;
    }
    console::confirm_yes(c, "이 대상을 등록하려면 yes를 입력하세요:")
}

/// The registered profile `id` as listed now, or `None` if it isn't in the list.
async fn listed_profile(
    ctx: &mut Ctx<'_>,
    s: &mut Session,
    id: &ProfileId,
) -> Result<Option<ProfileView>, Code> {
    let mut after = None;
    loop {
        let Ok(limit) = PageLimit::<PROFILES_PAGE_MAX>::new(PROFILES_PAGE_MAX) else {
            return Err(ctx.show(&internal()));
        };
        let cmd = Command::ProfilesList(ProfilesList { after, limit });
        let page = match read(ctx, s, cmd, "프로필 목록").await {
            Ok(OkResult::Profiles(page)) => page,
            Ok(other) => return Err(ctx.show(&render::unexpected(&other))),
            Err(code) => return Err(code),
        };
        if let Some(v) = page.items.as_slice().iter().find(|v| &v.profile_id == id) {
            return Ok(Some(v.clone()));
        }
        match page.next_after {
            Some(next) => after = Some(next),
            None => return Ok(None),
        }
    }
}

/// What the owner registers, in one line: kind, label and target (and the tunnel hop).
pub fn spec_line(spec: &ProfileSpec) -> String {
    let env = match spec.env_label {
        bridge_admin::proto::EnvLabel::Prod => "운영",
        bridge_admin::proto::EnvLabel::Dev => "개발",
    };
    let mut line = format!(
        "{} · {env} · {}@{}:{}",
        spec.kind.as_str(),
        spec.user.as_str(),
        spec.host.as_str(),
        spec.port
    );
    if let Some(db) = &spec.database {
        line.push_str(&format!("/{}", db.as_str()));
    }
    if let Some(t) = &spec.tunnel {
        line.push_str(&format!(
            " (터널 {}@{}:{})",
            t.user.as_str(),
            t.host.as_str(),
            t.port
        ));
    }
    line
}

fn profile_lines(p: &ProfileView) -> Vec<String> {
    let mut lines = vec![format!(
        "{} {} · {} · {}@{}:{}{}",
        p.profile_id.as_str(),
        if p.enabled { "사용" } else { "비활성" },
        p.kind.as_str(),
        p.user.as_str(),
        p.host.as_str(),
        p.port,
        p.database
            .as_ref()
            .map_or(String::new(), |d| format!("/{}", d.as_str()))
    )];
    if let Some(d) = p.dialect {
        lines.push(format!(
            "  DB 종류: {}{}",
            d.as_str(),
            if p.read_only {
                " · 읽기 전용 계정"
            } else {
                ""
            }
        ));
    }
    lines.push(format!(
        "  인증: {}{}",
        p.auth_method.as_str(),
        p.key_id
            .as_ref()
            .map_or(String::new(), |k| format!(" ({})", k.as_str()))
    ));
    if let Some(t) = &p.tunnel {
        lines.push(format!(
            "  터널: {}@{}:{} ({})",
            t.user.as_str(),
            t.host.as_str(),
            t.port,
            t.auth_method.as_str()
        ));
    }
    for log in p.logs.as_slice() {
        lines.push(format!("  로그: {}", text::safe_name(log.as_str())));
    }
    if p.channel_binding == Some(DbChannelBinding::IfOffered) {
        lines.push("  채널 바인딩: if-offered (완화됨, TLS를 끝내는 중계용)".into());
    }
    if let Some(a) = &p.tls_anchor_sha256 {
        lines.push(format!("  TLS 인증서: {}", a.as_str()));
    }
    lines.push(format!("  digest: {}", p.digest.as_str()));
    lines
}

async fn profile(ctx: &mut Ctx<'_>, s: &mut Session, p: &ProfileCmd) -> Code {
    match p {
        ProfileCmd::List => {
            let mut lines = Vec::new();
            let mut after = None;
            loop {
                let Ok(limit) = PageLimit::<PROFILES_PAGE_MAX>::new(PROFILES_PAGE_MAX) else {
                    return ctx.show(&internal());
                };
                let cmd = Command::ProfilesList(ProfilesList { after, limit });
                let page = match read(ctx, s, cmd, "프로필 목록").await {
                    Ok(OkResult::Profiles(page)) => page,
                    Ok(other) => return ctx.show(&render::unexpected(&other)),
                    Err(code) => return code,
                };
                for v in page.items.as_slice() {
                    lines.extend(profile_lines(v));
                }
                if page.omitted > 0 {
                    lines.push(format!("표시할 수 없는 프로필 {}개", page.omitted));
                }
                match page.next_after {
                    Some(next) => after = Some(next),
                    None => break,
                }
            }
            if lines.is_empty() {
                lines.push("등록된 접속 프로필이 없습니다.".into());
            }
            ctx.show(&Shown::new(Code::Done, lines))
        }
        ProfileCmd::Create(spec) | ProfileCmd::Update(_, spec) => {
            let confirmed = match p {
                // The registered values first, to show what changes and what loosens.
                ProfileCmd::Update(id, _) => match listed_profile(ctx, s, id).await {
                    Ok(old) => confirm_profile_update(ctx.console, id, old.as_ref(), spec),
                    Err(code) => return code,
                },
                _ => confirm_profile(ctx.console, spec),
            };
            if let Err(code) = confirmed {
                return code;
            }
            let cmd = match p {
                ProfileCmd::Update(id, _) => Command::ProfileUpdate(ProfileUpdate {
                    profile_id: id.clone(),
                    spec: spec.clone(),
                }),
                _ => Command::ProfileCreate(spec.clone()),
            };
            change(ctx, s, cmd).await
        }
        ProfileCmd::Disable(id) => {
            ctx.print(&format!(
                "비활성화: {} (되돌릴 수 없음. 이 프로필의 방은 연결·승인이 막힙니다)",
                id.as_str()
            ));
            if let Err(code) = console::confirm_text(
                ctx.console,
                "비활성화하려면 프로필 ID 전체를 입력하세요:",
                id.as_str(),
            ) {
                return code;
            }
            let cmd = Command::ProfileDisable(ProfileRef {
                profile_id: ProfileId::clone(id),
            });
            change(ctx, s, cmd).await
        }
    }
}

// ------------------------------------------------------------------ SSH keys

async fn key(ctx: &mut Ctx<'_>, s: &mut Session, k: &KeyCmd) -> Code {
    match k {
        KeyCmd::List => match read(ctx, s, Command::SshKeysList(Empty {}), "SSH 키 목록").await {
            Ok(OkResult::SshKeys(page)) => {
                let mut lines: Vec<String> = page
                    .items
                    .as_slice()
                    .iter()
                    .map(|k| {
                        format!(
                            "{} {} · {} · {} · {}{}",
                            k.key_id.as_str(),
                            text::quoted_name(k.name.as_str()),
                            k.algorithm.as_str(),
                            k.fingerprint.as_str(),
                            text::unix_time(k.imported_at),
                            if k.in_use { " · 사용 중" } else { "" }
                        )
                    })
                    .collect();
                if lines.is_empty() {
                    lines.push("가져온 SSH 키가 없습니다.".into());
                }
                ctx.show(&Shown::new(Code::Done, lines))
            }
            Ok(other) => ctx.show(&render::unexpected(&other)),
            Err(code) => code,
        },
        KeyCmd::Import { name, path } => {
            ctx.print("암호화된 OpenSSH 키만 가져옵니다. 키 암호는 묻지 않고 저장하지도 않습니다(연결할 때마다 휴대폰에서 입력).");
            let cmd = Command::SshKeyImport(SshKeyImport {
                name: name.clone(),
                path: path.clone(),
            });
            change(ctx, s, cmd).await
        }
        KeyCmd::Remove(id) => {
            ctx.print("원격 서버의 authorized_keys에 등록된 공개키는 따로 지워야 합니다. 백업에는 남을 수 있습니다.");
            if let Err(code) = console::confirm_text(
                ctx.console,
                "지우려면 키 ID 전체를 입력하세요:",
                id.as_str(),
            ) {
                return code;
            }
            let cmd = Command::SshKeyRemove(SshKeyRef { key_id: id.clone() });
            change(ctx, s, cmd).await
        }
    }
}

// ------------------------------------------------------------------ host keys

async fn host_key(ctx: &mut Ctx<'_>, s: &mut Session, h: &HostKeyCmd) -> Code {
    match h {
        HostKeyCmd::List => {
            match read(ctx, s, Command::HostKeysList(Empty {}), "호스트 키 목록").await {
                Ok(OkResult::HostKeys(page)) => {
                    let line = |state: &str, k: &bridge_admin::proto::HostKeyView| {
                        format!(
                            "{state} {}:{} {} {}",
                            k.host.as_str(),
                            k.port,
                            k.algorithm.as_str(),
                            k.fingerprint.as_str()
                        )
                    };
                    let mut lines: Vec<String> = page
                        .trusted
                        .as_slice()
                        .iter()
                        .map(|k| line("신뢰", k))
                        .collect();
                    lines.extend(page.pending.as_slice().iter().map(|k| line("대기", k)));
                    if lines.is_empty() {
                        lines.push("호스트 키가 없습니다.".into());
                    }
                    ctx.show(&Shown::new(Code::Done, lines))
                }
                Ok(other) => ctx.show(&render::unexpected(&other)),
                Err(code) => code,
            }
        }
        HostKeyCmd::Approve(a) => {
            ctx.print(&format!(
                "신뢰할 키: {}:{} {}",
                a.host.as_str(),
                a.port,
                a.fingerprint.as_str()
            ));
            ctx.print("이 지문을 서버 관리자에게 받은 지문(또는 서버에서 직접 확인한 지문)과 글자 하나까지 대조하세요.");
            if let Err(code) = console::confirm_yes(ctx.console, "같으면 yes를 입력하세요:")
            {
                return code;
            }
            change(ctx, s, Command::HostKeyApprove(a.clone())).await
        }
        HostKeyCmd::Forget(e) => {
            let endpoint = format!("{}:{}", e.host.as_str(), e.port);
            ctx.print(&format!(
                "잊을 주소: {endpoint} (다음 연결 때 새로 승인해야 합니다)"
            ));
            if let Err(code) =
                console::confirm_text(ctx.console, "잊으려면 호스트:포트를 입력하세요:", &endpoint)
            {
                return code;
            }
            change(ctx, s, Command::HostKeyForget(e.clone())).await
        }
    }
}

// ------------------------------------------------------------------ approval keys

async fn approval_key(ctx: &mut Ctx<'_>, s: &mut Session, a: &ApprovalKeyCmd) -> Code {
    match a {
        ApprovalKeyCmd::List => {
            match read(ctx, s, Command::ApprovalKeysList(Empty {}), "승인 키 목록").await {
                Ok(OkResult::ApprovalKeys(page)) => {
                    let mut lines: Vec<String> = page
                        .items
                        .as_slice()
                        .iter()
                        .map(|k| {
                            let status = match k.status {
                                ApprovalKeyStatus::Pending => "대기",
                                ApprovalKeyStatus::Approved => "승인",
                            };
                            format!(
                                "{status} {} {} {}",
                                k.device_id,
                                k.key_fingerprint.as_str(),
                                text::unix_time(k.enrolled_at)
                            )
                        })
                        .collect();
                    if lines.is_empty() {
                        lines.push("승인 키가 없습니다.".into());
                    }
                    ctx.show(&Shown::new(Code::Done, lines))
                }
                Ok(other) => ctx.show(&render::unexpected(&other)),
                Err(code) => code,
            }
        }
        ApprovalKeyCmd::Approve(r) => {
            ctx.print(&format!(
                "기기 {} 의 승인 키 {}",
                r.device_id,
                r.key_fingerprint.as_str()
            ));
            ctx.print("휴대폰에 표시된 6자리 코드를 확인하세요. 코드는 이 PC에 표시하지 않습니다.");
            let code = match console::read_code(ctx.console) {
                Ok(code) => code,
                Err(code) => return code,
            };
            if let Err(code) = console::confirm_yes(
                ctx.console,
                "휴대폰의 코드를 그대로 입력했으면 yes를 입력하세요:",
            ) {
                return code;
            }
            let Ok(code) = Sas::new(&code) else {
                return ctx.show(&internal());
            };
            let cmd = Command::ApprovalKeyApprove(ApprovalKeyApprove {
                device_id: r.device_id,
                key_fingerprint: r.key_fingerprint.clone(),
                code,
            });
            change(ctx, s, cmd).await
        }
        ApprovalKeyCmd::Revoke(r) => {
            let id = r.device_id.to_string();
            ctx.print(&format!(
                "폐기할 승인 키: 기기 {id} {}",
                r.key_fingerprint.as_str()
            ));
            if let Err(code) =
                console::confirm_text(ctx.console, "폐기하려면 기기 ID 전체를 입력하세요:", &id)
            {
                return code;
            }
            change(ctx, s, Command::ApprovalKeyRevoke(r.clone())).await
        }
    }
}

// ------------------------------------------------------------------ rooms

async fn room(ctx: &mut Ctx<'_>, s: &mut Session, r: &RoomCmd) -> Code {
    match r {
        RoomCmd::List => match read(ctx, s, Command::RoomsList(Empty {}), "방 목록").await {
            Ok(OkResult::Rooms(page)) => {
                let mut lines: Vec<String> = page
                    .items
                    .as_slice()
                    .iter()
                    .map(|v| {
                        let kind = match v.kind {
                            ProfileKind::Ssh => "ssh",
                            ProfileKind::Db => "db",
                        };
                        format!(
                            "{} {} · {kind} · 프로필 {} · 만든 기기 {}{}",
                            v.room_id.as_str(),
                            text::quoted_name(v.name.as_str()),
                            v.profile_id.as_str(),
                            v.creator_device_id,
                            if v.session { " · 세션 열림" } else { "" }
                        )
                    })
                    .collect();
                if lines.is_empty() {
                    lines.push("방이 없습니다.".into());
                }
                if page.omitted > 0 {
                    lines.push(format!(
                        "표시할 수 없는 방 {}개는 빼고 보여 줍니다.",
                        page.omitted
                    ));
                }
                ctx.show(&Shown::new(Code::Done, lines))
            }
            Ok(other) => ctx.show(&render::unexpected(&other)),
            Err(code) => code,
        },
        RoomCmd::Remove(id) => {
            ctx.print(&format!(
                "지울 방: {} (열린 원격 세션은 바로 끝납니다. 휴대폰은 같은 방을 다시 쓸 수 없습니다)",
                id.as_str()
            ));
            if let Err(code) = console::confirm_text(
                ctx.console,
                "지우려면 방 ID 전체를 입력하세요:",
                id.as_str(),
            ) {
                return code;
            }
            change(
                ctx,
                s,
                Command::RoomRemove(RoomRef {
                    room_id: id.clone(),
                }),
            )
            .await
        }
    }
}
