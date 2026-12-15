//! The network settings and the `room.create` permission (unix-bridge.md S8): the GUI's network
//! screen and the permission buttons of its device list, through the GUI's own dialog
//! (`admin_view::config::ConfigDialog`): its lines and warnings are printed, and its typed
//! confirmations are asked in the same order, exactly. Like every change here: **one**
//! transmission per run, never again automatically.
//!
//! The GUI's rules, checked here before anything is sent (the daemon checks the values, the lock
//! and the device again):
//! - the values follow the daemon's rules (`NetworkForm::validate`); with same-network access on,
//!   the address must be one of this PC's private addresses that the Bridge lists now;
//! - nothing is sent if nothing would change;
//! - during the emergency lock, same-network access can't be turned on or kept on, and
//!   `room.create` can't be given;
//! - after an unclear result of the same kind of change in this daemon run ([`crate::note`]), a
//!   loosening is refused until a save of it is confirmed or the Bridge restarts. A tightening
//!   (access off, the permission taken) may always be sent again, and the network dialog then
//!   counts the listed values as possibly not on disk;
//! - right before the one transmission, a new state must still allow it: another daemon run, or
//!   an emergency lock that came on meanwhile, cancels a loosening;
//! - after the typed confirmations, the note is locked ([`note::lock`]) and read again, and its
//!   rules are applied again ([`recheck`]); then, **before** the transmission, the change is
//!   marked as unclear, so that a run ended by a signal or a closed terminal while it waits for
//!   the answer leaves the mark. A loosening is not sent if the note can't be locked or marked;
//!   a tightening is, with a warning. A confirmed save clears the mark; a change that was not
//!   sent or was refused takes back only the mark made for it ([`note_step`]). The lock is held
//!   until then, so another run's check and mark can't come in between.

use std::time::Duration;

use admin_view::config::{ConfigDialog, ConfigTarget, Expect, NetworkForm, locked};
use admin_view::convert::ChangeOutcome;
use admin_view::status::LastState;
use admin_view::text;
use bridge_admin::proto::GrantablePermission;
use bridge_admin::proto::{
    Command, ConfigSave, DEVICES_PAGE_MAX, Device, DeviceId, DevicesList, Empty, InstanceId,
    NetworkRunning, NetworkSpec, NetworkView, OkResult, PageLimit, Permission, ReadResult,
};
use bridge_admin::transport::{Reply, RequestError, Session};

use crate::args::{Cmd, NetworkChange, NetworkCmd};
use crate::codes::Code;
use crate::console;
use crate::note::{self, Earlier, Locking, Tracked};
use crate::render::{self, Shown};
use crate::run::{Ctx, T, internal, send_once, state};

/// Typed confirmations that are always needed, so the console is checked before connecting.
/// Others (keeping same-network access on while its address or a port changes) are found once
/// the saved settings are read, and the console is checked again then.
pub fn needs_console(cmd: &Cmd) -> bool {
    matches!(
        cmd,
        Cmd::Network(NetworkCmd::Set(NetworkChange {
            lan: Some(true),
            ..
        })) | Cmd::Network(NetworkCmd::Set(NetworkChange {
            internet: Some(true),
            ..
        })) | Cmd::Permission { granted: true, .. }
    )
}

/// Whether the device has `room.create`, as its row shows it.
pub fn has_room_create(d: &Device) -> bool {
    has_permission(d, GrantablePermission::RoomCreate)
}

/// Whether the device has a grantable permission, as its row shows it.
pub fn has_permission(d: &Device, which: GrantablePermission) -> bool {
    let want = match which {
        GrantablePermission::RoomCreate => Permission::RoomCreate,
        GrantablePermission::BrowserCredential => Permission::BrowserCredential,
    };
    d.permissions
        .as_slice()
        .iter()
        .any(|p| p.known() == Some(want))
}

pub async fn run(cmd: &Cmd, ctx: &mut Ctx<'_>, s: &mut Session) -> Code {
    match cmd {
        Cmd::Network(NetworkCmd::Show) => show(ctx, s).await,
        Cmd::Network(NetworkCmd::Set(change)) => set(ctx, s, change).await,
        Cmd::Permission {
            device,
            permission: which,
            granted,
        } => permission(ctx, s, *device, *which, *granted).await,
        _ => ctx.show(&internal()),
    }
}

const NOTHING_SENT: &str = "아무것도 보내지 않았습니다.";

const NETWORK_BLOCKED: &str = "마지막 네트워크 설정 저장의 결과를 확인하지 못해, 같은 네트워크 접속을 켜거나 켜 둔 채 바꾸는 저장은 보내지 않습니다. 먼저 --lan off로 다시 저장해 결과를 확인하거나, Bridge를 다시 시작한 뒤 하세요.";
const PERMISSION_BLOCKED: &str = "결과를 확인하지 못한 방 만들기 권한 변경이 있어, 권한을 주는 변경은 보내지 않습니다. 먼저 그 기기의 권한 빼기를 다시 보내 결과를 확인하거나, Bridge를 다시 시작한 뒤 하세요.";
const NEWLY_UNCLEAR: &str = "그사이 다른 실행이 이 설정의 결과를 확인하지 못한 변경을 기록했습니다. 다시 실행해 새 상태를 확인하세요.";
const NOTE_BUSY: &str =
    "다른 agettalk-admin 실행이 설정을 바꾸는 중이라 결과 기록을 잠그지 못했습니다";
/// How long a run waits for another run's change to end (its reads and its one transmission).
const NOTE_LOCK_WAIT: Duration = Duration::from_secs(30);

fn not_run(lines: Vec<String>) -> Shown {
    let mut lines = lines;
    lines.push(NOTHING_SENT.to_owned());
    Shown::new(Code::NotRun, lines)
}

// ------------------------------------------------------------------ network

async fn network_view(ctx: &mut Ctx<'_>, s: &mut Session) -> Result<NetworkView, Code> {
    let reply = match s.request(Command::NetworkGet(Empty {})) {
        Ok(request) => request.send(T).await,
        Err(reason) => Err(RequestError::NotSent(reason)),
    };
    match reply.map(Reply::into_result) {
        Ok(ReadResult::Answered(OkResult::Network(view))) => Ok(view),
        Ok(ReadResult::Answered(other)) => Err(ctx.show(&render::unexpected(&other))),
        Ok(ReadResult::NoAnswer(_)) => Err(ctx.show(&Shown::one(
            Code::Unconfirmed,
            "네트워크 설정의 응답을 이해하지 못했습니다.",
        ))),
        Err(e) => Err(ctx.show(&render::read_error("네트워크 설정", &e))),
    }
}

fn saved_lines(s: &NetworkSpec) -> Vec<String> {
    let name = s
        .server_name
        .as_ref()
        .map_or_else(|| "(기본 이름)".to_owned(), |n| text::safe_name(n.as_str()));
    let address = s
        .lan_address
        .as_ref()
        .map_or_else(|| "(없음)".to_owned(), |a| text::safe_name(a.as_str()));
    vec![
        "저장된 설정 (Bridge를 다시 시작하면 적용):".to_owned(),
        format!("  서버 이름: {name}"),
        format!(
            "  같은 네트워크 접속: {}",
            if s.lan_access { "켬" } else { "끔" }
        ),
        format!("  사설 주소: {address}"),
        format!("  서비스 포트: {}", s.service_port),
        format!("  페어링 포트: {}", s.pairing_port),
        format!(
            "  인터넷 접속: {}",
            if s.external_access { "켬" } else { "끔" }
        ),
        format!("  외부 주소: {}", text::spec_external(s)),
    ]
}

/// The connection address and the TLS status, from the newest state: what phones pin.
fn tls_lines(last: &LastState) -> Vec<String> {
    let full = last.state.full();
    let addr = full
        .and_then(|s| s.service_addr.as_ref())
        .map(|a| a.get().to_string());
    let key = full.and_then(|s| s.server_key_fingerprint.as_ref());
    vec![text::network_tls_line(
        addr.as_deref(),
        key.map(|f| f.as_str()),
    )]
}

/// This PC's private addresses, to pick with `--address`, and a saved one that it lacks.
fn candidate_lines(view: &NetworkView) -> Vec<String> {
    let candidates = view.candidates.as_slice();
    let mut lines = Vec::new();
    if candidates.is_empty() {
        lines.push(text::NETWORK_NO_CANDIDATES.to_owned());
    } else {
        lines.push("이 PC의 사설 주소 (--address로 고름):".to_owned());
        lines.extend(
            candidates
                .iter()
                .map(|a| format!("  {}", text::safe_name(a.as_str()))),
        );
    }
    if let Some(saved) = &view.saved.lan_address
        && !candidates.contains(saved)
    {
        lines.push(format!(
            "  {} (저장된 주소, 지금 이 PC에 없음)",
            text::safe_name(saved.as_str())
        ));
    }
    lines
}

/// The running line, red flags and an unclear newest save, as on top of the GUI's screen.
fn running_lines(view: &NetworkView, earlier: &Earlier) -> Vec<String> {
    let mut lines = vec![text::network_running_line(
        &view.running,
        view.service_port,
        view.pairing_port,
    )];
    if view.restart_needed {
        lines.push(text::NETWORK_RESTART_NEEDED.to_owned());
    }
    match earlier {
        Earlier::Unclear(_) if earlier.has(Tracked::Network) => {
            lines.push(format!("▲ {}", text::NETWORK_SAVE_UNCLEAR));
        }
        Earlier::Unclear(_) => {}
        Earlier::Unreadable(why) => lines.push(format!("▲ {why}")),
    }
    lines
}

async fn show(ctx: &mut Ctx<'_>, s: &mut Session) -> Code {
    let view = match network_view(ctx, s).await {
        Ok(view) => view,
        Err(code) => return code,
    };
    let earlier = note::read(ctx.target, s.hello().instance_id);
    let mut lines = vec![text::NETWORK_INTRO.to_owned()];
    lines.extend(running_lines(&view, &earlier));
    if let Ok(last) = state(s).await {
        lines.extend(tls_lines(&last));
    }
    lines.extend(saved_lines(&view.saved));
    lines.extend(candidate_lines(&view));
    if view.saved.external_access {
        lines.extend(text::EXTERNAL_WARNING.iter().map(|l| format!("▲ {l}")));
    } else if matches!(view.running, NetworkRunning::External(_)) {
        lines.extend(text::EXTERNAL_OFF_WARNING.iter().map(|l| format!("▲ {l}")));
    }
    if view.saved.lan_access {
        lines.extend(text::LAN_WARNING.iter().map(|l| format!("▲ {l}")));
    } else if matches!(view.running, NetworkRunning::Lan(_)) {
        lines.extend(text::LAN_OFF_WARNING.iter().map(|l| format!("▲ {l}")));
    }
    lines.push(text::NETWORK_FIREWALL_NOTE.to_owned());
    lines.push(text::NETWORK_NAT_NOTE.to_owned());
    lines.push(text::NETWORK_RESTART_NOTE.to_owned());
    lines.push(
        "바꾸려면: agettalk-admin network set --lan on|off --address <주소> --internet on|off --external-host <주소> ..."
            .to_owned(),
    );
    ctx.show(&Shown::new(Code::Done, lines))
}

/// The form filled from the saved settings, with the changes on top.
pub fn changed_form(saved: &NetworkSpec, change: &NetworkChange) -> NetworkForm {
    let mut form = NetworkForm::from_saved(saved);
    if let Some(on) = change.lan {
        form.lan_access = on;
    }
    if let Some(a) = &change.address {
        form.lan_address = Some(a.clone());
    }
    if let Some(p) = &change.service_port {
        form.service_port = p.clone();
    }
    if let Some(p) = &change.pairing_port {
        form.pairing_port = p.clone();
    }
    if let Some(name) = &change.name {
        form.server_name = name.clone().unwrap_or_default();
    }
    if let Some(on) = change.internet {
        form.external_access = on;
    }
    if let Some(h) = &change.external_host {
        form.external_host = h.clone();
    }
    form
}

async fn set(ctx: &mut Ctx<'_>, s: &mut Session, change: &NetworkChange) -> Code {
    let view = match network_view(ctx, s).await {
        Ok(view) => view,
        Err(code) => return code,
    };
    let last = match state(s).await {
        Ok(last) => last,
        Err(why) => return ctx.show(&why),
    };
    let run = s.hello().instance_id;
    let earlier = note::read(ctx.target, run);
    let unclear = earlier.has(Tracked::Network);
    for line in running_lines(&view, &earlier) {
        ctx.print(&line);
    }
    let form = changed_form(&view.saved, change);
    let target = match ConfigTarget::network_set(&form, &view, Some(run)) {
        Ok(target) => target,
        Err(problem) => {
            let mut lines = vec![format!("▲ {problem}")];
            lines.extend(candidate_lines(&view));
            lines.push(NOTHING_SENT.to_owned());
            return ctx.show(&Shown::new(Code::Usage, lines));
        }
    };
    // After an unclear save, the listed values may not be on disk: saving with access off is
    // sent again even if they look the same.
    let opens = form.lan_access || form.external_access;
    let unchanged = form.validate(&view).ok().as_ref() == Some(&view.saved) && !(unclear && !opens);
    if unchanged {
        return ctx.show(&not_run(vec![text::NETWORK_FORM_UNCHANGED.to_owned()]));
    }
    if opens && locked(&last) {
        return ctx.show(&not_run(vec![
            "긴급 차단 중에는 같은 네트워크·인터넷 접속을 켜거나 켜 둔 채 저장할 수 없습니다. 끄는 저장은 할 수 있습니다."
                .to_owned(),
        ]));
    }
    if opens && earlier.blocks(true) {
        return ctx.show(&not_run(vec![NETWORK_BLOCKED.to_owned()]));
    }
    let target = if unclear {
        target.saved_unclear()
    } else {
        target
    };
    let firewall = target.firewall_step();
    let code = confirm_and_send(ctx, s, &last, target, (run, Tracked::Network, unclear)).await;
    // Only after a confirmed save: the one administrator prompt for the firewall rule (Windows).
    if matches!(code, Code::Done | Code::AppliedUnsaved)
        && let Some(step) = firewall
    {
        firewall_after_save(ctx, step);
    }
    code
}

/// The firewall step of a confirmed network save: one administrator prompt for Windows' own
/// `netsh.exe`, with the command line computed here, unelevated
/// (`bridge_admin::firewall::apply_with_prompt`); never this program as administrator. Its
/// result is printed; the saved settings stay whatever it does.
fn firewall_after_save(ctx: &mut Ctx<'_>, step: bridge_admin::firewall::FirewallStep) {
    // Unit tests never ask for administrator rights or touch the firewall.
    if !cfg!(windows) || cfg!(test) {
        return;
    }
    ctx.print(text::FIREWALL_RUNNING);
    let result = bridge_admin::firewall::apply_with_prompt(step);
    ctx.print(&text::firewall_result(step, &result));
}

// ------------------------------------------------------------------ room.create

/// One device as the device list shows it, read page by page (reads only). `None`: not listed.
async fn find_device(
    ctx: &mut Ctx<'_>,
    s: &mut Session,
    id: DeviceId,
) -> Result<Option<Device>, Code> {
    let Ok(limit) = PageLimit::<DEVICES_PAGE_MAX>::new(DEVICES_PAGE_MAX) else {
        return Err(ctx.show(&internal()));
    };
    let mut after = None;
    // Pages always move forward; this only bounds a list that keeps changing.
    for _ in 0..1_000 {
        let reply = match s.request(Command::DevicesList(DevicesList { after, limit })) {
            Ok(request) => request.send(T).await,
            Err(reason) => Err(RequestError::NotSent(reason)),
        };
        let page = match reply.map(Reply::into_result) {
            Ok(ReadResult::Answered(OkResult::Devices(page))) => page,
            Ok(ReadResult::Answered(other)) => return Err(ctx.show(&render::unexpected(&other))),
            Ok(ReadResult::NoAnswer(_)) => {
                return Err(ctx.show(&Shown::one(
                    Code::Unconfirmed,
                    "기기 목록의 응답을 이해하지 못했습니다.",
                )));
            }
            Err(e) => return Err(ctx.show(&render::read_error("기기 목록", &e))),
        };
        if page.check_follows(after).is_err() {
            return Err(ctx.show(&Shown::one(Code::Unconfirmed, text::DEVICES_OUT_OF_ORDER)));
        }
        let items = page.items.as_slice();
        if let Some(d) = items.iter().find(|d| d.device_id == id) {
            return Ok(Some(d.clone()));
        }
        // Sorted by ID: it isn't in the rest either.
        if items.last().is_some_and(|d| d.device_id > id) {
            return Ok(None);
        }
        match page.next_after {
            Some(next) => after = Some(next),
            None => return Ok(None),
        }
    }
    Err(ctx.show(&Shown::one(
        Code::Unconfirmed,
        "기기 목록이 계속 바뀌어 끝까지 읽지 못했습니다. 다시 실행하세요.",
    )))
}

async fn permission(
    ctx: &mut Ctx<'_>,
    s: &mut Session,
    id: DeviceId,
    which: GrantablePermission,
    granted: bool,
) -> Code {
    let device = match find_device(ctx, s, id).await {
        Ok(Some(device)) => device,
        Ok(None) => {
            return ctx.show(&not_run(vec![format!("기기 목록에 {id} 기기가 없습니다.")]));
        }
        Err(code) => return code,
    };
    let last = match state(s).await {
        Ok(last) => last,
        Err(why) => return ctx.show(&why),
    };
    let run = s.hello().instance_id;
    let earlier = note::read(ctx.target, run);
    let has = has_permission(&device, which);
    let name = match which {
        GrantablePermission::RoomCreate => "방 만들기",
        GrantablePermission::BrowserCredential => "로그인 승인",
    };
    let unclear = earlier.has(Tracked::Permission(id));
    ctx.print(&format!(
        "{} {} ({id})",
        text::PHONE_NAME_LABEL,
        text::device_name(device.name.as_ref().map(|n| n.as_str()))
    ));
    ctx.print(match which {
        GrantablePermission::RoomCreate => text::room_create_line(has),
        GrantablePermission::BrowserCredential => text::browser_credential_line(has),
    });
    if let Earlier::Unreadable(why) = &earlier {
        ctx.print(&format!("▲ {why}"));
    } else if unclear {
        ctx.print(&format!("▲ {}", text::PERMISSION_UNCLEAR));
    }
    if granted && has {
        return ctx.show(&not_run(vec![format!(
            "이 기기에는 이미 {name} 권한이 있습니다."
        )]));
    }
    // Taking it again is offered only after an unclear change: it may come back at a restart.
    if !granted && !has && !unclear {
        return ctx.show(&not_run(vec![format!(
            "이 기기에는 {name} 권한이 없습니다."
        )]));
    }
    if granted && locked(&last) {
        return ctx.show(&not_run(vec![format!(
            "긴급 차단 중에는 {name} 권한을 줄 수 없습니다. 빼기는 할 수 있습니다."
        )]));
    }
    if granted && earlier.blocks(false) {
        return ctx.show(&not_run(vec![PERMISSION_BLOCKED.to_owned()]));
    }
    let Some(target) = ConfigTarget::permission_set(&device, which, granted, Some(run)) else {
        return ctx.show(&not_run(vec![
            "폐기된 기기의 권한은 바꿀 수 없습니다.".to_owned(),
        ]));
    };
    confirm_and_send(
        ctx,
        s,
        &last,
        target,
        (run, Tracked::Permission(id), unclear),
    )
    .await
}

// ------------------------------------------------------------------ the note around the send

/// The note read again under its lock, after the typed confirmations, right before the
/// transmission: the rules checked before the dialog, applied again. `was_unclear`: whether this
/// setting's change counted as unclear when the dialog was built. Refused: a loosening that is
/// held back now, or a setting that became unclear since (the dialog, and whether it is sent at
/// all, could differ: the owner runs it again to see the new state).
pub(crate) fn recheck(
    earlier: &Earlier,
    tracked: Tracked,
    loosens: bool,
    was_unclear: bool,
) -> Result<(), &'static str> {
    let network = tracked == Tracked::Network;
    if loosens && earlier.blocks(network) {
        return Err(if network {
            NETWORK_BLOCKED
        } else {
            PERMISSION_BLOCKED
        });
    }
    if earlier.has(tracked) && !was_unclear {
        return Err(NEWLY_UNCLEAR);
    }
    Ok(())
}

/// What the note does after the transmission, whose change was marked before it was sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoteStep {
    /// Confirmed on disk: the mark goes (also an older one).
    Clear,
    /// Not sent, or refused with nothing written: only the mark made for this transmission goes.
    TakeBack,
    /// May be on disk or not: the mark stays.
    Keep,
}

/// As the GUI's model: confirmed on disk clears it, refused changes nothing, anything else may
/// be on disk or not.
pub(crate) fn note_step(outcome: &ChangeOutcome) -> NoteStep {
    match outcome {
        ChangeOutcome::Answered {
            ok: OkResult::ConfigSaved(_),
            ..
        } => NoteStep::Clear,
        ChangeOutcome::NotSent(_) | ChangeOutcome::NotRun(_) => NoteStep::TakeBack,
        ChangeOutcome::Answered { .. }
        | ChangeOutcome::AnsweredEarlier(_)
        | ChangeOutcome::Unconfirmed(_) => NoteStep::Keep,
    }
}

// ------------------------------------------------------------------ the dialog

/// The dialog's lines and warnings, its typed confirmations, the note locked and checked again,
/// a new state that still allows it, the mark, then the one transmission, and what it means for
/// the note of unclear results.
async fn confirm_and_send(
    ctx: &mut Ctx<'_>,
    s: &mut Session,
    last: &LastState,
    target: ConfigTarget,
    (run, tracked, was_unclear): (InstanceId, Tracked, bool),
) -> Code {
    let Some(mut dialog) = ConfigDialog::open(last, target) else {
        return ctx.show(&internal());
    };
    ctx.print(&format!("[{}]", dialog.title()));
    for line in dialog.lines() {
        ctx.print(&line);
    }
    for line in dialog.warnings() {
        ctx.print(&format!("▲ {line}"));
    }
    for (i, prompt) in dialog.prompts().iter().enumerate() {
        let Expect::Exact(expected) = &prompt.expect else {
            return ctx.show(&internal());
        };
        let question = format!("{}: {expected}\n>", prompt.label);
        if let Err(code) = console::confirm_text(ctx.console, &question, expected) {
            return code;
        }
        dialog.set_typed(i, expected);
    }
    let loosens = dialog.loosens();
    // The note's lock, held until the note says what the transmission means.
    let held = match note::lock(ctx.target, Duration::ZERO) {
        Err(Locking::Busy) => {
            ctx.print("다른 agettalk-admin 실행이 설정을 바꾸는 중입니다. 끝나기를 기다립니다…");
            note::lock(ctx.target, NOTE_LOCK_WAIT)
        }
        other => other,
    };
    let (held, earlier, mut note_problem) = match held {
        Ok(held) => {
            let earlier = held.read(run);
            (Some(held), earlier, None)
        }
        Err(locking) => {
            let why = match locking {
                Locking::Busy => NOTE_BUSY.to_owned(),
                Locking::Failed(why) => why,
            };
            if loosens {
                return ctx.show(&not_run(vec![
                    format!("▲ {why}."),
                    "결과를 기록할 수 없으면 같은 네트워크 접속을 켜거나 권한을 주는 변경은 보내지 않습니다."
                        .to_owned(),
                ]));
            }
            (None, note::read(ctx.target, run), Some(why))
        }
    };
    if let Err(why) = recheck(&earlier, tracked, loosens, was_unclear) {
        return ctx.show(&not_run(vec![why.to_owned()]));
    }
    // Right before the transmission: a new state of the same run that still allows it.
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
    // Marked before it is sent: a run that ends while it waits for the answer leaves the mark.
    let mut marked = None;
    if let Some(held) = &held {
        match held.mark(run, tracked) {
            Ok(already) => marked = Some(already),
            Err(why) if loosens => {
                return ctx.show(&not_run(vec![
                    format!("▲ {why}."),
                    "결과를 기록할 수 없으면 같은 네트워크 접속을 켜거나 권한을 주는 변경은 보내지 않습니다."
                        .to_owned(),
                ]));
            }
            Err(why) => note_problem = Some(why),
        }
    }
    if let Some(why) = &note_problem {
        ctx.print(&format!(
            "▲ {why}. 줄이는 변경이라 보내지만, 결과를 확인하지 못하면 다음 실행은 그것을 모릅니다."
        ));
    }
    let outcome = send_once(s, change.into_command()).await.0;
    let step = note_step(&outcome);
    let noted = match (&held, marked) {
        (Some(held), Some(already)) => match step {
            NoteStep::Clear => held.clear(run, tracked),
            NoteStep::TakeBack if !already => held.clear(run, tracked),
            NoteStep::TakeBack | NoteStep::Keep => Ok(()),
        },
        // Not marked: an unclear result is not in the note.
        _ => match (step, note_problem) {
            (NoteStep::Keep, Some(why)) => Err(why),
            _ => Ok(()),
        },
    };
    let shown = match &outcome {
        ChangeOutcome::Answered {
            ok: ok @ OkResult::ConfigSaved(c),
            ..
        } => {
            let code = if c.save == ConfigSave::Saved {
                Code::Done
            } else {
                Code::AppliedUnsaved
            };
            Shown::one(code, text::ok_result(ok))
        }
        ChangeOutcome::Answered { ok, .. } => render::unexpected(ok),
        other => {
            let mut shown = render::change_not_answered(other);
            if !matches!(other, ChangeOutcome::NotSent(_) | ChangeOutcome::NotRun(_)) {
                shown.lines.push(match tracked {
                    Tracked::Network => text::NETWORK_SAVE_UNCLEAR.to_owned(),
                    Tracked::Permission(_) => text::PERMISSION_UNCLEAR.to_owned(),
                });
            }
            shown
        }
    };
    let code = ctx.show(&shown);
    if let Err(why) = noted {
        ctx.print(&format!(
            "▲ {why}. 다음 실행은 이 결과를 모를 수 있습니다: 결과를 확인하기 전에는 같은 네트워크 접속을 켜거나 권한을 주지 마세요."
        ));
    }
    code
}
