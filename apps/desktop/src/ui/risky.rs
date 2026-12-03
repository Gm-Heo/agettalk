//! Keys in the risky dialogs (design section 7): unlock, revoke, the forced shutdown and the
//! pairing approval.
//!
//! - **Enter does nothing.** egui turns Enter (and Space) on a focused button or checkbox into a
//!   click; here a click in a frame with Enter pressed counts for nothing. A mouse click, Space
//!   and an AccessKit click still work, so the keyboard and a screen reader can use them.
//! - Esc cancels.
//! - Nothing asks for the focus.

use eframe::egui::{Key, Response, Ui, WidgetText};

fn enter(ui: &Ui) -> bool {
    ui.input(|i| i.key_pressed(Key::Enter))
}

/// The owner's click, never Enter.
pub fn clicked(ui: &Ui, response: &Response) -> bool {
    response.clicked() && !enter(ui)
}

/// A checkbox that Enter doesn't change. Returns the response and the new value, if the
/// owner changed it.
pub fn checkbox(
    ui: &mut Ui,
    checked: bool,
    text: impl Into<WidgetText>,
) -> (Response, Option<bool>) {
    let mut value = checked;
    let response = ui.checkbox(&mut value, text);
    let changed = (value != checked && !enter(ui)).then_some(value);
    (response, changed)
}

/// Esc in this frame.
pub fn escape(ui: &Ui) -> bool {
    ui.input(|i| i.key_pressed(Key::Escape))
}
