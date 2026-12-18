//! "찾아보기…" buttons: pick a file or folder in the system dialog instead of typing its path.
//!
//! The dialog runs on its own thread so the window keeps drawing; the chosen path lands in the
//! text field on a later frame. Only Windows and macOS have a dialog (`rfd`, no default
//! features); elsewhere the button is not shown and the path is typed as before.

use eframe::egui::Ui;

/// What the dialog picks.
#[derive(Clone, Copy)]
pub enum Pick {
    /// An existing file; `name` and `exts` form the filter (an empty `exts` = any file).
    File {
        name: &'static str,
        exts: &'static [&'static str],
    },
    /// An existing folder.
    Folder,
    /// A file that may not exist yet (a new backup); `exts` is the suggested extension.
    Save {
        name: &'static str,
        exts: &'static [&'static str],
    },
}

#[cfg(any(windows, target_os = "macos"))]
mod imp {
    use super::Pick;
    use eframe::egui::Ui;
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    #[derive(Default)]
    enum Slot {
        #[default]
        Idle,
        Waiting,
        Done(Option<String>),
    }

    type Shared = Arc<Mutex<Slot>>;

    fn dialog(kind: Pick, start: &str) -> Option<String> {
        let mut d = rfd::FileDialog::new();
        // Open in the folder of what is typed now, when it exists.
        let typed = Path::new(start.trim().trim_matches('"'));
        let dir = if typed.is_dir() {
            Some(typed)
        } else {
            typed.parent().filter(|p| p.is_dir())
        };
        if let Some(dir) = dir {
            d = d.set_directory(dir);
        }
        let path = match kind {
            Pick::File { name, exts } => {
                if !exts.is_empty() {
                    d = d.add_filter(name, exts);
                }
                d.pick_file()
            }
            Pick::Folder => d.pick_folder(),
            Pick::Save { name, exts } => {
                if !exts.is_empty() {
                    d = d.add_filter(name, exts);
                }
                d.save_file()
            }
        }?;
        Some(path.to_string_lossy().into_owned())
    }

    pub fn button(ui: &mut Ui, salt: &str, target: &mut String, kind: Pick) {
        let id = ui.make_persistent_id(("pick", salt));
        let shared: Shared = ui
            .ctx()
            .data_mut(|d| d.get_temp::<Shared>(id))
            .unwrap_or_default();
        ui.ctx().data_mut(|d| d.insert_temp(id, shared.clone()));

        // A finished dialog hands its path over here, on the UI thread.
        let waiting = {
            let mut slot = shared.lock().unwrap_or_else(|p| p.into_inner());
            if let Slot::Done(path) = &mut *slot {
                if let Some(path) = path.take() {
                    *target = path;
                }
                *slot = Slot::Idle;
            }
            matches!(*slot, Slot::Waiting)
        };
        if ui
            .add_enabled(!waiting, crate::ui::theme::button("찾아보기…"))
            .clicked()
        {
            *shared.lock().unwrap_or_else(|p| p.into_inner()) = Slot::Waiting;
            let start = target.clone();
            let ctx = ui.ctx().clone();
            std::thread::spawn(move || {
                let path = dialog(kind, &start);
                *shared.lock().unwrap_or_else(|p| p.into_inner()) = Slot::Done(path);
                ctx.request_repaint();
            });
        }
    }
}

/// Draws "찾아보기…" and writes the chosen path into `target`. `salt` tells apart several buttons
/// on one screen.
pub fn browse(ui: &mut Ui, salt: &str, target: &mut String, kind: Pick) {
    #[cfg(any(windows, target_os = "macos"))]
    imp::button(ui, salt, target, kind);
    #[cfg(not(any(windows, target_os = "macos")))]
    let _ = (ui, salt, target, kind);
}
