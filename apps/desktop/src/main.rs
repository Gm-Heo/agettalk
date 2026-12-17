//! `agettalk-desktop`: the PC admin GUI (docs/design/admin-gui.md).
//!
//! It only attaches to a Bridge that is already running (section 5, option A). Closing the
//! window only disconnects: the Bridge keeps running. On Windows, with the notification-area
//! icon, closing only hides the window; the icon's "Quit" ends this program (`tray`).
//!
//! Start-up, in order: the process token check, the data folder (never created), the Korean
//! font, the one `StateLog` of this process, both workers, then the window.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
#[cfg(windows)]
mod autostart;
mod cli_detect;
mod desktop_vm;
mod fonts;
mod launch;
mod model;
mod single_instance;
#[cfg(test)]
mod test_support;
mod tray;
mod ui;
mod worker;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use bridge_admin::process_token::check_current_process;
use bridge_admin::proto::{ClientKind, StateLog, Version};
use eframe::egui;

use crate::fonts::Lang;
use crate::model::Model;
use crate::worker::Workers;
use crate::worker::real::{NoTarget, RealPort};

/// The window icon: a 256 px copy of the repository's `icon.png`, made once with Windows
/// PowerShell (System.Drawing, high-quality bicubic). See `assets/README.md`.
const ICON_PNG: &[u8] = include_bytes!("../assets/icon-256.png");

const TITLE: &str = "AGETTALK 관리";

/// `--data-dir <folder>`, else the daemon's default (`bridge_admin::paths::default_data_dir`:
/// `%LOCALAPPDATA%\AGETTALK` on Windows, `~/Library/Application Support/AGETTALK` on macOS).
/// Only read.
fn data_dir() -> Option<PathBuf> {
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--data-dir" {
            return args.next().map(PathBuf::from).filter(|p| p.is_absolute());
        }
    }
    bridge_admin::paths::default_data_dir()
}

/// How the notes name the default data folder.
#[cfg(windows)]
const DATA_DIR: &str = "%LOCALAPPDATA%\\AGETTALK";
#[cfg(target_os = "macos")]
const DATA_DIR: &str = "~/Library/Application Support/AGETTALK";
#[cfg(not(any(windows, target_os = "macos")))]
const DATA_DIR: &str = "$XDG_DATA_HOME/agettalk";

fn note(problem: NoTarget, lang: Lang) -> String {
    match (problem, lang) {
        (NoTarget::ProcessRefused, Lang::Korean) => "이 프로그램은 관리 채널을 쓸 수 없는 방식으로 실행되었습니다(예: 관리자 권한). 긴급 차단도 보낼 수 없습니다. 일반 권한으로 다시 실행하거나, 차단이 필요하면 PC의 네트워크 연결을 끊으세요.".to_owned(),
        (NoTarget::ProcessRefused, Lang::English) => "This program runs in a way that can't use the admin channel (for example, elevated). Even the emergency lock can't be sent. Run it again without elevation, or disconnect this PC from the network if you need to lock.".to_owned(),
        (NoTarget::NoDataDir, Lang::Korean) => format!("데이터 폴더({DATA_DIR})를 알 수 없습니다. 긴급 차단도 보낼 수 없습니다. 차단이 필요하면 PC의 네트워크 연결을 끊으세요."),
        (NoTarget::NoDataDir, Lang::English) => format!("The data folder ({DATA_DIR}) is unknown. Even the emergency lock can't be sent. Disconnect this PC from the network if you need to lock."),
    }
}

/// Section 6: without a Korean font, the safety texts are English, and Windows says so first.
#[cfg(windows)]
#[allow(unsafe_code)]
fn font_message_box(details: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONWARNING, MB_OK, MessageBoxW};
    let wide = |s: &str| {
        s.encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<u16>>()
    };
    let text = wide(&format!("{}\n\n{details}", ui::english::FONT_MISSING));
    let caption = wide("AGETTALK");
    // SAFETY: both pointers are to NUL-terminated UTF-16 buffers that live until the call
    // returns. A null owner window is allowed.
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            caption.as_ptr(),
            MB_OK | MB_ICONWARNING,
        );
    }
}

#[cfg(not(windows))]
fn font_message_box(details: &str) {
    eprintln!("{}\n{details}", ui::english::FONT_MISSING);
}

fn main() -> ExitCode {
    // Before anything else: a second copy only asks the first to show its window.
    if single_instance::acquire() == single_instance::Start::Other {
        return ExitCode::SUCCESS;
    }
    let (Ok(client), Ok(version)) = (
        ClientKind::new("gui"),
        Version::new(env!("CARGO_PKG_VERSION")),
    ) else {
        eprintln!("agettalk-desktop: invalid client name or version");
        return ExitCode::FAILURE;
    };
    let dir = data_dir();
    // The owner's "움직임" choice, next to the data folder (never inside it).
    let motion_file = dir.as_deref().and_then(ui::motion::prefs_file);
    let port = RealPort::new(check_current_process().ok(), dir.clone(), client, version);
    // Section 5, option B: only the daemon next to this exe, with this GUI's folder.
    let bridge_exe = launch::bridge_exe();

    let fonts = fonts::load();
    let lang = match &fonts {
        Ok(_) => Lang::Korean,
        Err(problem) => {
            font_message_box(&problem.describe());
            Lang::English
        }
    };
    let mut notes = Vec::new();
    if let Err(problem) = &fonts {
        notes.push(format!(
            "{} {}",
            ui::english::FONT_MISSING,
            problem.describe()
        ));
    }
    if let Some(problem) = port.problem() {
        notes.push(note(problem, lang));
    }

    let mut viewport = egui::ViewportBuilder::default()
        .with_title(TITLE)
        .with_inner_size([1000.0, 700.0])
        .with_min_inner_size([720.0, 480.0]);
    if let Ok(icon) = eframe::icon_data::from_png_bytes(ICON_PNG) {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions {
        viewport,
        // The Korean font is loaded above and JetBrains Mono is bundled. No other font is
        // looked for.
        system_font_fallback: false,
        ..Default::default()
    };

    // One per process, shared by every session (design section 2).
    let log = StateLog::new();
    let result = eframe::run_native(
        "agettalk-desktop",
        options,
        Box::new(move |cc| {
            // The bundled fixed-width font always, with the Korean font when there is one.
            let defs = fonts.unwrap_or_default();
            cc.egui_ctx.set_fonts(fonts::with_mono(defs));
            ui::theme::apply(&cc.egui_ctx);
            single_instance::set_context(&cc.egui_ctx);
            let ctx = cc.egui_ctx.clone();
            let wake: worker::Wake = Arc::new(move || ctx.request_repaint());
            let no_target = port.problem().map(NoTarget::reason);
            // Not without a folder, and not from a process that the admin channel refuses (for
            // example, an elevated one): the daemon would inherit that.
            let start_unavailable = match (port.problem(), &dir) {
                (Some(_), _) => Some(admin_view::text::START_PROCESS_REFUSED),
                (None, None) => Some(admin_view::text::START_NO_DATA_DIR),
                (None, Some(_)) => None,
            };
            let launcher = match (port.problem(), dir) {
                (None, Some(dir)) => Some(launch::Launcher::spawn(
                    launch::Supervisor::new(launch::RealSpawner, bridge_exe, dir),
                    Arc::clone(&wake),
                )?),
                _ => None,
            };
            let workers = Workers::start(Arc::new(port), log.clone(), wake)?;
            // On the UI thread, whose loop pumps the icon's messages (B2, Windows only).
            let tray = tray::create(&cc.egui_ctx, lang);
            Ok(Box::new(
                app::DesktopApp::new(
                    Model::new(log),
                    workers,
                    launcher,
                    start_unavailable,
                    lang,
                    notes,
                    no_target,
                )
                .with_tray(tray)
                .with_motion_file(motion_file),
            ))
        }),
    );
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("agettalk-desktop: {e}");
            ExitCode::FAILURE
        }
    }
}
