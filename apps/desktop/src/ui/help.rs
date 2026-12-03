//! Help and recovery (design section 3.8): the daemon's exit codes, `recover` and what to do
//! when saving has stopped. The network always comes first.

use admin_view::exit::ExitKnowledge;
use admin_view::text;
use eframe::egui::Ui;

use super::theme;
use crate::model::{ChildExit, Model};

/// A list item: a dot column, then the wrapping text.
fn item(ui: &mut Ui, text: &str) {
    ui.horizontal_top(|ui| {
        ui.weak("•");
        ui.vertical(|ui| {
            ui.label(text);
        });
    });
}

pub fn draw(ui: &mut Ui, model: &Model) {
    theme::section(ui, "Bridge 종료 코드", |ui| {
        ui.label(text::EXIT_CODES_NOTE);
        // The real code when this window started the run shown and saw it end; otherwise only
        // the code that the last state expected.
        let last = model.vm.last_state();
        let knowledge =
            match ChildExit::known_for(model.child_exit.as_ref(), last.map(|l| l.instance_id)) {
                Some(exit) => ExitKnowledge::Known(exit),
                None => ExitKnowledge::NotLaunched {
                    expected: last.and_then(|l| l.state.shutdown_meaning().daemon_exit_code()),
                },
            };
        ui.strong(text::exit_knowledge(knowledge));
        ui.spacing_mut().item_spacing.y = 6.0;
        for row in text::daemon_exit_table() {
            item(ui, &row);
        }
    });

    theme::section(ui, "시작이 거부되면", |ui| {
        ui.label(text::RECOVER_GUIDE);
        ui.label(text::RECOVER_CONSOLE_NOTE);
        ui.weak(format!(
            "[콘솔에서 recover 열기] — {}",
            text::NOT_YET_AVAILABLE
        ));
        theme::caption(ui, "recover 종료 코드:");
        ui.spacing_mut().item_spacing.y = 6.0;
        for row in text::recover_exit_table() {
            item(ui, &row);
        }
    });

    theme::section(ui, "저장이 멈춘 경우", |ui| {
        for step in text::SAVING_STOPPED_STEPS {
            ui.label(step);
        }
    });

    theme::section(ui, "재시작이 필요할 때", |ui| {
        for step in text::RESTART_STEPS {
            ui.label(step);
        }
    });
}
