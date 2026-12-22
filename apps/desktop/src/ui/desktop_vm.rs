//! The "데스크톱 VM" screen (docs/design/agent-desktop-vm.md, slice 1): Hyper-V, the VM helper
//! service, the unattended Windows 11 install from the owner's ISO, and the VM's on/off and
//! window. Only drawing; the work is [`crate::desktop_vm::VmPanel`]'s.
//!
//! Starting the VM is possible only while Hyper-V is on (checked when the screen reads the PC's
//! state). Deleting the VM or removing the helper needs a confirmation here and then the
//! administrator prompt, so that no other program of this user can do it through the helper.
//!
//! The idle time after which the Bridge shuts the VM down is a Bridge setting (`desktopVmGet`,
//! `desktopVmSet`): read and saved through the admin channel like the other settings.

use std::time::Instant;

use bridge_vm::check;
use bridge_vm::host::HyperV;
use bridge_vm::proto::{Problem, ProblemKind, Stage, Status};
use eframe::egui::{self, ComboBox, DragValue, ProgressBar, RichText, TextEdit, Ui};

use admin_view::config::{ConfigScreen, ConfigTarget};
use admin_view::text;
use bridge_admin::proto::DESKTOP_IDLE_OFF_CHOICES;

use super::config::{can_change, not_read, open, results, same_run};
use super::pick::{Pick, browse};
use super::{Frame, Probe, theme};
use crate::desktop_vm::{Form, GuestLink, VmPanel};
use crate::model::Model;

pub const LAN_WARNING: &str = "▲ 격리 단계 전까지 이 VM은 PC와 같은 공유기 네트워크(공유기 설정 화면, NAS, 다른 PC)에 \
     접속할 수 있습니다. 중요한 기기가 있는 네트워크라면 VM을 켜 두지 마세요.";
pub const ISO_GENUINE_LINE: &str = "서명 확인은 ISO의 부팅 파일만 봅니다. ISO 전체가 정품이라는 보증은 아니니, 위 SHA-256을 \
     Microsoft 다운로드 페이지에 나온 값과 비교해 보세요. 설치는 이 해시의 ISO로만 진행됩니다.";
pub const HELPER_TRUST_LINE: &str = "도우미 파일은 이 프로그램에 기록된 해시와 같을 때만 설치합니다. 다만 서명 인증서가 없어, \
     이 프로그램 자체가 바뀌었다면 막지 못합니다.";
pub const LICENSE_LINE: &str = "인증하지 않아도 동작하지만 워터마크와 개인 설정 제한이 있고, 라이선스 약관상으로는 정품 키가 필요합니다.";

pub fn stage_name(s: Stage) -> &'static str {
    match s {
        Stage::Empty => "시작 전",
        Stage::Importing => "ISO 복사",
        Stage::Verifying => "서명 확인·에디션 읽기",
        Stage::IsoReady => "설치 준비",
        Stage::Building => "응답 파일 만들기",
        Stage::Creating => "VM 만들기",
        Stage::Booting => "첫 부팅",
        Stage::Installing => "Windows 설치",
        Stage::Ready => "완료",
    }
}

pub fn problem_text(p: &Problem) -> String {
    let what = stage_name(p.at);
    match p.kind {
        ProblemKind::Failed => format!("{what} 실패: {}", p.detail),
        ProblemKind::TooLong => format!("{what}이(가) 예상보다 오래 걸립니다. 멈췄을 수 있습니다."),
        ProblemKind::Interrupted => {
            format!("{what} 중에 도우미나 PC가 다시 시작되어 중단되었습니다.")
        }
        ProblemKind::VmOff => "Windows 설치 중에 VM이 꺼졌습니다.".to_owned(),
    }
}

/// The helper accepts "다시 시도" for these (see `bridge_vm::job`).
pub fn can_retry(st: &Status) -> bool {
    st.problem.as_ref().is_some_and(|p| {
        p.at == Stage::Verifying
            || (matches!(p.at, Stage::Booting | Stage::Installing) && st.vm.is_some())
    })
}

/// The ISO form is shown (a first import, a new ISO, or after a failed import).
pub fn shows_import(st: &Status) -> bool {
    st.vm.is_none()
        && match st.stage {
            Stage::Empty | Stage::IsoReady => true,
            Stage::Importing | Stage::Verifying => st.problem.is_some(),
            _ => false,
        }
}

/// The install form is shown.
pub fn shows_install(st: &Status) -> bool {
    st.vm.is_none()
        && ((st.stage == Stage::IsoReady && st.problem.is_none())
            || (matches!(st.stage, Stage::Building | Stage::Creating) && st.problem.is_some()))
}

fn gib(bytes: u64) -> String {
    format!("{:.1} GB", bytes as f64 / f64::from(1u32 << 30))
}

pub fn draw(ui: &mut Ui, panel: &mut VmPanel, model: &Model, now: Instant, frame: &mut Frame) {
    theme::caption(
        ui,
        "AI 에이전트가 쓸 Windows 11 VM(Hyper-V)을 만들고, 켜고, 끕니다. 이 단계에는 에이전트 도구와 \
         휴대폰 화면이 아직 없습니다.",
    );
    ui.label(theme::attention(ui, LAN_WARNING));
    ui.add_space(6.0);
    if !panel.available() {
        ui.weak("이 기능은 Windows에서만 쓸 수 있습니다.");
        return;
    }
    vm_sections(ui, panel, now);
    idle_off_section(ui, &mut panel.form, model, now, frame);
}

/// The idle times offered, in order; `None`: never.
const IDLE_CHOICES: [Option<u32>; 5] = [
    Some(DESKTOP_IDLE_OFF_CHOICES[0]),
    Some(DESKTOP_IDLE_OFF_CHOICES[1]),
    Some(DESKTOP_IDLE_OFF_CHOICES[2]),
    Some(DESKTOP_IDLE_OFF_CHOICES[3]),
    None,
];

/// The Bridge's idle time for the VM (`desktopVmGet`, `desktopVmSet`): a Bridge setting, so it
/// is read and saved like the other ones, through the confirmation dialog. It needs the Bridge;
/// the VM helper is not asked.
pub(super) fn idle_off_section(
    ui: &mut Ui,
    form: &mut Form,
    model: &Model,
    now: Instant,
    frame: &mut Frame,
) {
    let screen = ConfigScreen::DesktopVm;
    results(ui, model, screen, frame);
    let change = can_change(model, now, screen);
    let list = &model.config.desktop_vm;
    if let Some(saved) = &list.page
        && form.idle_seen.as_ref() != Some(saved)
    {
        form.idle_seen = Some(*saved);
        form.idle_choice = Some(saved.idle_off_minutes);
    }
    theme::section(ui, "자동 끄기", |ui| {
        if let Some(problem) = &list.problem {
            ui.label(theme::attention(ui, problem));
        }
        let Some(saved) = list.page else {
            not_read(ui, model, list);
            return;
        };
        theme::caption(ui, text::DESKTOP_IDLE_NOTE);
        let mut choice = form.idle_choice.unwrap_or(saved.idle_off_minutes);
        ui.horizontal(|ui| {
            ui.label("쓰지 않으면 끄기");
            ComboBox::from_id_salt("vm-idle-off")
                .selected_text(text::desktop_idle_label(choice))
                .show_ui(ui, |ui| {
                    for m in IDLE_CHOICES {
                        ui.selectable_value(&mut choice, m, text::desktop_idle_label(m));
                    }
                });
        });
        form.idle_choice = Some(choice);
        let checked = ConfigTarget::desktop_vm_set(choice, Some(&saved), list.instance);
        let fresh = same_run(model, list);
        let r = ui.add_enabled(
            change && fresh && choice != saved.idle_off_minutes && checked.is_ok(),
            theme::primary(ui, "저장…"),
        );
        frame.probe(Probe::DesktopIdleSave, &r);
        if r.clicked()
            && let Ok(target) = checked
        {
            open(frame, target);
        }
    });
}

fn vm_sections(ui: &mut Ui, panel: &mut VmPanel, now: Instant) {
    let ctx = ui.ctx().clone();
    panel.poll(&ctx, now);

    let (check, status, running, message, guest) = {
        let s = panel.lock();
        (
            s.check.clone(),
            s.status.clone(),
            s.running,
            s.message.clone(),
            s.guest.clone(),
        )
    };
    if let Some(what) = running {
        ui.horizontal(|ui| {
            ui.spinner();
            ui.label(format!("{what} 중… (관리자 확인 창이 뜨면 확인하세요)"));
        });
        ctx.request_repaint_after(std::time::Duration::from_millis(500));
    } else if let Some((ok, text)) = &message
        && !text.is_empty()
    {
        if *ok {
            ui.label(format!("✓ {text}"));
        } else {
            ui.label(theme::attention(ui, format!("▲ {text}")));
        }
    }
    let idle = running.is_none();

    // 1. Hyper-V
    let hv = match &check {
        None => None,
        Some(Err(e)) => {
            ui.label(theme::attention(
                ui,
                format!("▲ PC 상태를 읽지 못했습니다: {e}"),
            ));
            None
        }
        Some(Ok(c)) => Some(c.hyper_v()),
    };
    theme::section(ui, "Hyper-V", |ui| match (hv, &check) {
        (None, _) => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.weak("확인 중…");
            });
        }
        (Some(HyperV::Unsupported), _) => {
            ui.label(theme::attention(
                ui,
                "▲ 이 Windows(Home)에서는 Hyper-V를 쓸 수 없습니다. Windows Pro 이상이 필요합니다.",
            ));
        }
        (Some(HyperV::Off), _) => {
            ui.label("Hyper-V가 꺼져 있습니다. 켜려면 관리자 확인 창이 한 번 뜨고, 그 뒤 PC를 다시 시작해야 합니다.");
            if ui
                .add_enabled(idle, theme::button("Hyper-V 켜기…"))
                .clicked()
            {
                panel.enable_hyper_v(&ctx);
            }
        }
        (Some(HyperV::NeedsRestart), _) => {
            ui.label(theme::attention(
                ui,
                "▲ Hyper-V를 켰지만 아직 PC를 다시 시작하지 않았습니다. 다시 시작한 뒤에 쓸 수 있습니다.",
            ));
        }
        (Some(HyperV::On), Some(Ok(c))) => {
            ui.label(format!(
                "✓ 켜짐 · PC 메모리 {} GB (여유 {} GB)",
                c.ram_mb / 1024,
                c.free_ram_mb / 1024
            ));
            if c.ram_mb <= 16 * 1024 {
                theme::caption(
                    ui,
                    "메모리가 16 GB 이하입니다. VM이 켜져 있는 동안(기본 4 GB) 빌드 같은 큰 작업이 느려질 수 있습니다.",
                );
            }
        }
        (Some(HyperV::On), _) => {}
    });
    let hyper_v_on = hv == Some(HyperV::On);
    let Some(Ok(host)) = check else {
        return;
    };

    // 2. The helper
    theme::section(ui, "VM 도우미", |ui| {
        theme::caption(
            ui,
            "Hyper-V 작업에는 관리자 권한이 필요해서, 이 일만 하는 작은 Windows 서비스(도우미)를 설치합니다. \
             설치할 때 관리자 확인 창이 한 번 뜹니다. Bridge와 AI CLI는 계속 일반 권한으로 실행됩니다. \
             도우미는 Program Files에 복사되어 실행되고, 이 계정만 연결할 수 있습니다.",
        );
        theme::caption(ui, HELPER_TRUST_LINE);
        let can_install = crate::desktop_vm::can_install_helper();
        if !can_install {
            ui.label(theme::attention(
                ui,
                "▲ 이 빌드에는 도우미 확인값이 없어 도우미를 설치할 수 없습니다 (installers/windows/build.ps1로 빌드).",
            ));
        }
        let state = if running == Some("도우미 설치") {
            "설치 중… (관리자 확인 창을 확인하세요)".to_owned()
        } else if running == Some("도우미 제거") {
            "제거 중…".to_owned()
        } else if !host.helper_installed() {
            "설치 안 됨".to_owned()
        } else if host.helper_running() {
            "실행 중".to_owned()
        } else {
            format!("멈춤 ({})", host.helper)
        };
        theme::row(ui, "상태", |ui| ui.label(state));
        ui.horizontal_wrapped(|ui| {
            let label = if host.helper_installed() {
                "도우미 다시 설치(업데이트)…"
            } else {
                "도우미 설치…"
            };
            if ui
                .add_enabled(idle && hyper_v_on && can_install, theme::button(label))
                .clicked()
            {
                panel.install_helper(&ctx);
            }
            if host.helper_installed() {
                let has_vm = matches!(&status, Some(Ok(st)) if st.vm.is_some());
                if panel.form.confirm_remove {
                    if ui
                        .add_enabled(idle && !has_vm, theme::danger(ui, "도우미 제거 확인…"))
                        .clicked()
                    {
                        panel.remove_helper(&ctx);
                    }
                    if ui.button("취소").clicked() {
                        panel.form.confirm_remove = false;
                    }
                } else if ui
                    .add_enabled(idle && !has_vm, theme::button("도우미 제거…"))
                    .clicked()
                {
                    panel.form.confirm_remove = true;
                }
                if has_vm {
                    theme::caption(
                        ui,
                        "VM이 있는 동안에는 도우미를 제거할 수 없습니다. 먼저 VM을 삭제하세요.",
                    );
                }
            }
        });
    });
    // With Hyper-V off (or waiting for a restart) the VM stays shown, with "켜기" disabled.
    if !host.helper_running() {
        return;
    }
    let st = match status {
        None => {
            ui.weak("도우미 상태를 읽는 중…");
            return;
        }
        Some(Err(e)) => {
            ui.label(theme::attention(ui, format!("▲ {e}")));
            return;
        }
        Some(Ok(st)) => st,
    };

    // 3. Windows install
    if hyper_v_on {
        theme::section(ui, "Windows 설치", |ui| {
            install_section(ui, panel, &ctx, &host, &st, idle);
        });
    }

    // 4. The VM
    if let Some(vm) = &st.vm {
        theme::section(ui, "VM", |ui| {
            theme::row(ui, "이름", |ui| ui.label(bridge_vm::proto::VM_NAME));
            theme::row(ui, "상태", |ui| {
                ui.label(format!(
                    "{} · 메모리 {} GB · 디스크 사용 {}",
                    vm_state_name(&vm.state),
                    vm.memory_mb / 1024,
                    gib(vm.vhd_bytes)
                ))
            });
            let off = vm.state.eq_ignore_ascii_case("off");
            let ready = st.stage == Stage::Ready;
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        idle && ready && off && hyper_v_on && !st.busy,
                        theme::primary(ui, "켜기"),
                    )
                    .clicked()
                {
                    panel.start(&ctx);
                }
                if ui
                    .add_enabled(idle && !off && !st.busy, theme::button("끄기"))
                    .clicked()
                {
                    panel.stop(&ctx);
                }
                if ui.add_enabled(idle, theme::button("VM 창 열기")).clicked() {
                    panel.open_window(&ctx, vm.id.clone(), false);
                }
                if ui
                    .add_enabled(idle, theme::button("관리자 권한으로 창 열기…"))
                    .clicked()
                {
                    panel.open_window(&ctx, vm.id.clone(), true);
                }
            });
            if !hyper_v_on {
                ui.label(theme::attention(
                    ui,
                    "▲ Hyper-V가 켜져 있지 않아 VM을 켤 수 없습니다.",
                ));
            }
            theme::caption(
                ui,
                "VM 창이 권한 오류로 열리지 않으면 \"관리자 권한으로 창 열기\"를 쓰세요. \
                 VM 안에서 로그인한 계정과 저장한 내용은 나중에 에이전트도 쓸 수 있으니, 중요한 계정은 로그인하지 마세요.",
            );
            if ready {
                ui.add_space(4.0);
                guest_rows(ui, panel, &ctx, &st, guest.as_ref(), idle);
            }
        });
    }
    if st.vm.is_some() || st.stage != Stage::Empty {
        delete_section(ui, panel, &ctx, idle);
    }
    if st.busy || st.stage.working() {
        ctx.request_repaint_after(std::time::Duration::from_secs(2));
    }
}

pub const GUEST_TOOLS_LINE: &str = "VM 안 프로그램(한글 입력, 프로그램 실행·파일 편집)용 게스트 도우미입니다. 새로 설치한 VM에는 \
     자동으로 들어갑니다. 이전에 만든 VM이면 \"게스트 도우미 넣기\"를 누른 뒤, VM 창에서 DVD 드라이브(AGT_TOOLS)의 \
     INSTALL.CMD를 한 번 실행하세요. 설치하면 VM 안의 관리자 확인(UAC) 창이 더는 뜨지 않습니다.";

/// The guest program's status line and the tools disc button (an installed VM).
fn guest_rows(
    ui: &mut Ui,
    panel: &mut VmPanel,
    ctx: &egui::Context,
    st: &Status,
    guest: Option<&GuestLink>,
    idle: bool,
) {
    let line = match guest {
        Some(g) => g.text(),
        None if st.version < 3 => "도우미가 이전 버전이라 확인할 수 없음".to_owned(),
        None => "VM이 켜져 있을 때 확인합니다".to_owned(),
    };
    let line = if st.tools_attached {
        format!("{line} · 설치 디스크 넣음")
    } else {
        line
    };
    theme::row(ui, "게스트 도우미", |ui| ui.label(line));
    theme::caption(ui, GUEST_TOOLS_LINE);
    let connected = matches!(guest, Some(GuestLink::Connected { .. }));
    if ui
        .add_enabled(
            idle && !st.busy && !connected && st.version >= 4,
            theme::button("게스트 도우미 넣기"),
        )
        .clicked()
    {
        panel.attach_guest_tools(ctx);
    }
}

fn vm_state_name(s: &str) -> String {
    match s.to_ascii_lowercase().as_str() {
        "running" => "켜짐".into(),
        "off" => "꺼짐".into(),
        "starting" => "켜는 중".into(),
        "stopping" => "끄는 중".into(),
        "saved" => "저장됨".into(),
        "paused" => "일시 정지".into(),
        other => other.chars().take(40).collect(),
    }
}

fn install_section(
    ui: &mut Ui,
    panel: &mut VmPanel,
    ctx: &egui::Context,
    host: &bridge_vm::host::HostCheck,
    st: &Status,
    idle: bool,
) {
    let free_ok = idle && !st.busy;
    // Protocol 1 has no screen or input for the agents; 2 has them but no relay to the in-VM
    // program (Korean text, programs, files).
    if st.version < 2 {
        ui.label(theme::attention(
            ui,
            "도우미가 이전 버전입니다. 에이전트가 VM을 조작하려면 ‘도우미 다시 설치(업데이트)…’를 누르세요.",
        ));
    } else if st.version < bridge_vm::proto::PROTOCOL_VERSION {
        ui.label(theme::attention(
            ui,
            "도우미가 이전 버전입니다. 한글 입력 등 VM 안 프로그램 기능을 쓰려면 ‘도우미 다시 설치(업데이트)…’를 누르세요.",
        ));
    }
    // The stages, with the current one marked.
    let order = [
        Stage::Importing,
        Stage::Verifying,
        Stage::IsoReady,
        Stage::Building,
        Stage::Creating,
        Stage::Booting,
        Stage::Installing,
        Stage::Ready,
    ];
    let pos = order.iter().position(|s| *s == st.stage);
    ui.horizontal_wrapped(|ui| {
        for (i, s) in order.iter().enumerate() {
            let name = stage_name(*s);
            let text = match pos {
                Some(p) if i < p || (i == p && *s == Stage::Ready) => format!("✓ {name}"),
                Some(p) if i == p => format!("▶ {name}"),
                _ => name.to_owned(),
            };
            if Some(i) == pos {
                ui.label(RichText::new(text).strong());
            } else {
                ui.weak(text);
            }
        }
    });
    if st.stage.working() {
        let elapsed = st.now_unix.saturating_sub(st.since_unix);
        let limit = st.stage.time_limit().unwrap_or(0);
        ui.horizontal(|ui| {
            if st.busy || st.stage == Stage::Installing {
                ui.spinner();
            }
            ui.label(format!(
                "{} · {}분 {}초 지남 (제한 {}분)",
                stage_name(st.stage),
                elapsed / 60,
                elapsed % 60,
                limit / 60
            ));
        });
        if let Some((done, total)) = st.progress
            && total > 0
        {
            let f = (done as f32 / total as f32).clamp(0.0, 1.0);
            let text = if st.stage == Stage::Installing {
                format!("약 {}% (디스크 크기로 추정)", (f * 100.0) as u32)
            } else {
                format!("{} / {}", gib(done), gib(total))
            };
            ui.add(ProgressBar::new(f).text(text));
        }
        if st.stage == Stage::Installing {
            theme::caption(
                ui,
                "Windows 설치는 보통 20~40분 걸리고 VM이 몇 번 다시 시작됩니다. 끝나면 VM 안에서 신호를 보내 \
                 자동으로 \"완료\"가 됩니다. VM 창에서 로그인 화면이 보이는데도 계속 이 단계라면 아래 버튼을 쓰세요.",
            );
            if ui
                .add_enabled(free_ok, theme::button("설치 완료로 표시"))
                .clicked()
            {
                panel.confirm_installed(ctx);
            }
        }
    }
    if let Some(p) = &st.problem {
        ui.label(theme::attention(ui, format!("▲ {}", problem_text(p))));
        if can_retry(st)
            && ui
                .add_enabled(free_ok, theme::button("다시 시도"))
                .clicked()
        {
            panel.retry(ctx);
        }
    }
    if st.stage == Stage::Ready {
        ui.label("✓ Windows가 설치되었습니다. 설치 파일(ISO)과 응답 파일은 지웠습니다.");
    }

    if shows_import(st) {
        ui.add_space(6.0);
        ui.label(RichText::new("Windows 11 ISO 가져오기").strong());
        theme::caption(
            ui,
            "Microsoft에서 받은 Windows 11 ISO 파일의 전체 경로를 붙여 넣으세요. 파일은 VM 폴더(<드라이브>:\\AGETTALK-VM, \
             관리자만 접근)로 복사되고, 부팅 파일의 Microsoft 서명을 확인한 뒤 에디션을 읽습니다.",
        );
        let drives = host.vm_drives();
        if panel.form.drive.is_none() {
            panel.form.drive = st.drive.or_else(|| host.default_drive());
        }
        ui.horizontal(|ui| {
            ui.label("VM을 둘 드라이브");
            let shown = panel
                .form
                .drive
                .map_or("선택".to_owned(), |d| format!("{d}:"));
            ComboBox::from_id_salt("vm-drive")
                .selected_text(shown)
                .show_ui(ui, |ui| {
                    for d in &drives {
                        let letter = d.letter.chars().next().unwrap_or('C');
                        ui.selectable_value(
                            &mut panel.form.drive,
                            Some(letter),
                            format!("{letter}: (여유 {})", gib(d.free_bytes)),
                        );
                    }
                });
        });
        ui.label("ISO 파일 경로");
        ui.horizontal(|ui| {
            ui.add(
                TextEdit::singleline(&mut panel.form.iso_path)
                    .hint_text(r"D:\Downloads\Win11_Korean_x64.iso")
                    .desired_width(460.0),
            );
            let kind = Pick::File {
                name: "ISO 파일",
                exts: &["iso"],
            };
            browse(ui, "iso", &mut panel.form.iso_path, kind);
        });
        let path = panel.form.iso_path.trim().trim_matches('"').to_owned();
        let path_ok = check::iso_path(&path).is_ok();
        if !path.is_empty() && !path_ok {
            theme::caption(
                ui,
                "X:\\...\\파일이름.iso 형태의 로컬 경로여야 합니다 (네트워크 경로 불가).",
            );
        }
        if ui
            .add_enabled(
                free_ok && path_ok && panel.form.drive.is_some(),
                theme::primary(ui, "ISO 가져오기"),
            )
            .clicked()
        {
            panel.import_iso(ctx);
        }
    }

    if shows_install(st) {
        ui.add_space(6.0);
        ui.label(RichText::new("설치 설정").strong());
        theme::row(ui, "가져온 ISO", |ui| {
            ui.label(format!("{} · {}", st.iso_name, gib(st.iso_bytes)))
        });
        theme::row(ui, "SHA-256", |ui| {
            ui.label(RichText::new(&st.iso_sha256).monospace().small())
        });
        theme::caption(ui, ISO_GENUINE_LINE);
        if !st.signatures_ok {
            ui.label(theme::attention(
                ui,
                "▲ 부팅 파일 서명이 확인되지 않았습니다.",
            ));
        }
        let f = &mut panel.form;
        if f.edition
            .is_none_or(|e| !st.editions.iter().any(|x| x.index == e))
        {
            f.edition = check::default_edition(&st.editions);
        }
        ui.horizontal(|ui| {
            ui.label("에디션");
            let shown = st
                .editions
                .iter()
                .find(|e| Some(e.index) == f.edition)
                .map_or("선택".to_owned(), |e| e.name.clone());
            ComboBox::from_id_salt("vm-edition")
                .selected_text(shown)
                .show_ui(ui, |ui| {
                    for e in &st.editions {
                        ui.selectable_value(
                            &mut f.edition,
                            Some(e.index),
                            format!("{} ({})", e.name, e.language),
                        );
                    }
                });
        });
        ui.horizontal(|ui| {
            ui.label("VM 계정 이름");
            ui.add(TextEdit::singleline(&mut f.account).desired_width(160.0));
        });
        ui.horizontal(|ui| {
            ui.label("비밀번호");
            ui.add(
                TextEdit::singleline(&mut f.password)
                    .password(!f.show_password)
                    .desired_width(200.0),
            );
            if ui.button("만들기").clicked()
                && let Ok(p) = bridge_vm::secret::generate_password()
            {
                f.password = p.expose().to_owned();
                f.password2 = p.expose().to_owned();
                f.show_password = true;
            }
            ui.checkbox(&mut f.show_password, "보기");
        });
        ui.horizontal(|ui| {
            ui.label("비밀번호 확인");
            ui.add(
                TextEdit::singleline(&mut f.password2)
                    .password(!f.show_password)
                    .desired_width(200.0),
            );
        });
        theme::caption(
            ui,
            "이 비밀번호는 PC에 저장되지 않습니다. 적어 두세요. 잊으면 VM에 로그인할 수 없습니다.",
        );
        ui.horizontal(|ui| {
            ui.label("제품 키 (선택)");
            ui.add(
                TextEdit::singleline(&mut f.product_key)
                    .password(true)
                    .hint_text("XXXXX-XXXXX-XXXXX-XXXXX-XXXXX")
                    .desired_width(260.0),
            );
        });
        theme::caption(ui, LICENSE_LINE);
        ui.horizontal(|ui| {
            ui.label("메모리 (GB)");
            ui.add(
                DragValue::new(&mut f.ram_gb).range(
                    check::RAM_MIN_MB / 1024
                        ..=u32::try_from(host.ram_mb / 2 / 1024)
                            .unwrap_or(u32::MAX)
                            .clamp(check::RAM_MIN_MB / 1024, check::RAM_MAX_MB / 1024),
                ),
            );
            ui.label("디스크 (GB)");
            ui.add(DragValue::new(&mut f.disk_gb).range(check::DISK_MIN_GB..=512));
        });
        theme::caption(
            ui,
            "디스크는 쓴 만큼만 커집니다. 한국어 키보드·형식, 이 PC의 시간대로 설치하고 관리자 계정 하나를 만듭니다. \
             브라우저는 기본 Edge를 씁니다.",
        );
        let mut problems = Vec::new();
        if check::account(f.account.trim()).is_err() {
            problems.push("계정 이름: 영문·숫자·-_. 1~20자, Administrator 같은 기본 이름 불가");
        }
        if check::password(&f.password, f.account.trim()).is_err() {
            problems.push("비밀번호: 8자 이상, 계정 이름과 달라야 함");
        } else if f.password != f.password2 {
            problems.push("비밀번호 확인이 다릅니다");
        }
        if !f.product_key.trim().is_empty() && check::product_key(&f.product_key).is_err() {
            problems.push("제품 키 형식이 다릅니다");
        }
        for p in &problems {
            ui.weak(*p);
        }
        let edition = f.edition;
        if ui
            .add_enabled(
                free_ok && problems.is_empty() && edition.is_some(),
                theme::primary(ui, "설치 시작"),
            )
            .clicked()
            && let Some(e) = edition
        {
            panel.install(ctx, e, st.iso_sha256.clone());
        }
    }
}

fn delete_section(ui: &mut Ui, panel: &mut VmPanel, ctx: &egui::Context, idle: bool) {
    theme::section(ui, "VM 삭제", |ui| {
        theme::caption(
            ui,
            "VM과 그 디스크, VM 폴더(가져온 ISO 포함)를 모두 지우고 처음 단계로 돌아갑니다. 되돌릴 수 없습니다. \
             관리자 확인 창이 한 번 뜹니다.",
        );
        ui.checkbox(
            &mut panel.form.confirm_delete,
            "VM 안의 모든 프로그램과 파일이 지워지는 것을 확인했습니다",
        );
        if ui
            .add_enabled(
                idle && panel.form.confirm_delete,
                theme::danger(ui, "VM 삭제…"),
            )
            .clicked()
        {
            panel.delete_vm(ctx);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use bridge_vm::proto::VmView;

    fn status(stage: Stage, problem: Option<(Stage, ProblemKind)>, vm: bool) -> Status {
        Status {
            stage,
            problem: problem.map(|(at, kind)| Problem {
                at,
                kind,
                detail: "x".into(),
            }),
            vm: vm.then(|| VmView {
                id: "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0".into(),
                state: "Running".into(),
                uptime_s: 0,
                memory_mb: 4096,
                vhd_bytes: 0,
            }),
            ..Status::default()
        }
    }

    #[test]
    fn forms_follow_the_stage() {
        assert!(shows_import(&status(Stage::Empty, None, false)));
        assert!(shows_import(&status(Stage::IsoReady, None, false)));
        assert!(!shows_import(&status(Stage::Importing, None, false)));
        assert!(shows_import(&status(
            Stage::Importing,
            Some((Stage::Importing, ProblemKind::Failed)),
            false
        )));
        assert!(!shows_import(&status(Stage::Ready, None, true)));
        assert!(shows_install(&status(Stage::IsoReady, None, false)));
        assert!(shows_install(&status(
            Stage::Creating,
            Some((Stage::Creating, ProblemKind::Failed)),
            false
        )));
        assert!(!shows_install(&status(Stage::Installing, None, true)));
        assert!(can_retry(&status(
            Stage::Verifying,
            Some((Stage::Verifying, ProblemKind::Failed)),
            false
        )));
        assert!(can_retry(&status(
            Stage::Installing,
            Some((Stage::Installing, ProblemKind::VmOff)),
            true
        )));
        assert!(!can_retry(&status(
            Stage::Creating,
            Some((Stage::Creating, ProblemKind::Failed)),
            false
        )));
    }

    #[test]
    fn texts() {
        let p = Problem {
            at: Stage::Installing,
            kind: ProblemKind::TooLong,
            detail: String::new(),
        };
        assert!(problem_text(&p).contains("Windows 설치"));
        assert!(LICENSE_LINE.contains("정품 키가 필요합니다"));
        assert!(!LICENSE_LINE.contains("계속 쓰려면"));
        assert!(ISO_GENUINE_LINE.contains("정품이라는 보증은 아니"));
        assert!(HELPER_TRUST_LINE.contains("막지 못합니다"));
    }

    #[test]
    fn screen_without_a_backend_draws_and_starts_nothing() {
        let ctx = theme::test_context();
        let mut panel = VmPanel::with_backend(None);
        let model = Model::new(bridge_admin::proto::StateLog::new());
        let mut frame = Frame::default();
        let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
            draw(ui, &mut panel, &model, Instant::now(), &mut frame)
        });
        assert!(frame.actions.is_empty());
        out.textures_delta.clear();
        assert!(panel.lock().check.is_none());
        assert!(panel.lock().running.is_none());
    }
}
