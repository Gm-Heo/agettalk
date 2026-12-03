//! The pairing QR as a grid of modules, drawn as shapes (design section 3.4; the screen is
//! slice G5). Never an image file, never on the clipboard, and its content never goes to
//! AccessKit: [`paint`] draws rectangles only.

use eframe::egui::{self, Color32, Rect, Response, Sense, Ui, Vec2};
use qrcode::{Color, QrCode};

/// Light modules around the code, as the QR standard asks.
pub const QUIET_ZONE: usize = 4;

pub struct QrModules {
    width: usize,
    dark: Vec<bool>,
}

impl QrModules {
    pub fn width(&self) -> usize {
        self.width
    }

    /// Outside the code is light.
    pub fn is_dark(&self, x: usize, y: usize) -> bool {
        x < self.width && y < self.width && self.dark[y * self.width + x]
    }
}

/// `None` if the payload doesn't fit in a QR code.
pub fn modules(payload: &[u8]) -> Option<QrModules> {
    let code = QrCode::new(payload).ok()?;
    let width = code.width();
    let dark = code
        .to_colors()
        .into_iter()
        .map(|c| match c {
            Color::Dark => true,
            Color::Light => false,
        })
        .collect();
    Some(QrModules { width, dark })
}

/// Black on white in both themes, `side` points square, quiet zone included.
pub fn paint(ui: &mut Ui, qr: &QrModules, side: f32) -> Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(side), Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 0.0, Color32::WHITE);
    let cells = (qr.width() + 2 * QUIET_ZONE) as f32;
    let cell = side / cells;
    for y in 0..qr.width() {
        for x in 0..qr.width() {
            if qr.is_dark(x, y) {
                let min = rect.min
                    + egui::vec2(
                        (x + QUIET_ZONE) as f32 * cell,
                        (y + QUIET_ZONE) as f32 * cell,
                    );
                painter.rect_filled(
                    Rect::from_min_size(min, Vec2::splat(cell)),
                    0.0,
                    Color32::BLACK,
                );
            }
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use super::modules;

    #[test]
    fn a_payload_becomes_modules_with_a_finder_pattern() {
        let qr = modules(b"agettalk-pair:example").expect("fits");
        assert!(qr.width() >= 21);
        // The top-left finder pattern starts dark.
        assert!(qr.is_dark(0, 0));
        assert!(!qr.is_dark(qr.width(), 0));
    }
}
