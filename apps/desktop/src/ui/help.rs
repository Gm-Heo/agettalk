//! Help and recovery (design section 3.8): the daemon's exit codes, `recover` and what to do
//! when saving has stopped. The network always comes first.

use admin_view::exit::ExitKnowledge;
use admin_view::text;
use eframe::egui::{RichText, Ui};

use crate::model::Model;

pub fn draw(ui: &mut Ui, model: &Model) {
    ui.strong("Bridge 종료 코드");
    ui.label(text::EXIT_CODES_NOTE);
    // The GUI doesn't launch the daemon yet (G6): only the code that the last state expected.
    let expected = model
        .vm
        .last_state()
        .and_then(|l| l.state.shutdown_meaning().daemon_exit_code());
    ui.label(text::exit_knowledge(ExitKnowledge::NotLaunched {
        expected,
    }));
    for row in text::daemon_exit_table() {
        ui.label(format!("• {row}"));
    }
    ui.separator();

    ui.strong("시작이 거부되면");
    ui.label(text::RECOVER_GUIDE);
    ui.label(text::RECOVER_CONSOLE_NOTE);
    ui.label(format!(
        "[콘솔에서 recover 열기] — {}",
        text::NOT_YET_AVAILABLE
    ));
    ui.label("recover 종료 코드:");
    for row in text::recover_exit_table() {
        ui.label(format!("• {row}"));
    }
    ui.separator();

    ui.strong("저장이 멈춘 경우");
    for step in text::SAVING_STOPPED_STEPS {
        ui.label(step);
    }
    ui.separator();

    ui.strong("재시작이 필요할 때");
    for step in text::RESTART_STEPS {
        ui.label(RichText::new(step));
    }
}
