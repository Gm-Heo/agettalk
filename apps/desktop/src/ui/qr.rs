//! The pairing QR as a grid of modules, drawn as shapes (design section 3.4; the screen is
//! slice G5). Never an image file, never on the clipboard, and its content never goes to
//! AccessKit: [`paint`] draws rectangles only.
//!
//! Phones read it with the camera, so it is drawn for that in both themes: dark modules on
//! white, the standard's quiet zone of four modules, and modules of a whole number of physical
//! pixels, so that no module edge is blurred or uneven.

use eframe::egui::{self, Color32, CornerRadius, Rect, Response, Sense, Ui, Vec2};
use qrcode::{Color, QrCode};

/// Light modules around the code, as the QR standard asks.
pub const QUIET_ZONE: usize = 4;

/// The dark modules: near-black, the most contrast on white.
const DARK: Color32 = Color32::from_rgb(0x0A, 0x0C, 0x10);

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

/// The side of one module in points: the largest whole number of physical pixels for which
/// `cells` modules fit in `side` points, and never less than one pixel.
pub fn module_side(side: f32, pixels_per_point: f32, cells: usize) -> f32 {
    let ppp = if pixels_per_point > 0.0 {
        pixels_per_point
    } else {
        1.0
    };
    let px = ((side * ppp) / cells.max(1) as f32).floor().max(1.0);
    px / ppp
}

/// The fewest physical pixels per module that phone cameras read well from a screen.
pub const MIN_MODULE_PX: f32 = 3.0;
/// The QR is never drawn larger than this, in points.
pub const MAX_SIDE: f32 = 340.0;

/// The side to draw the QR at: `preferred`, or larger (up to [`MAX_SIDE`] and `room`) when that
/// gives too few pixels per module. A real pairing payload (about 380 bytes, with a LAN
/// address and a server name) is 81 to 85 cells with the quiet zone: at 240 points on a 100 %
/// display that would be only 2 pixels per module.
pub fn side_for(cells: usize, pixels_per_point: f32, preferred: f32, room: f32) -> f32 {
    let ppp = if pixels_per_point > 0.0 {
        pixels_per_point
    } else {
        1.0
    };
    // Half a pixel more, so that rounding never floors it to one pixel less.
    let needed = (MIN_MODULE_PX * cells as f32 + 0.5) / ppp;
    preferred.max(needed).min(MAX_SIDE).min(room.max(0.0))
}

/// Dark on white in both themes, at most [`side_for`] points square, quiet zone included. The white
/// square's corners are rounded only inside the quiet zone.
pub fn paint(ui: &mut Ui, qr: &QrModules, preferred: f32, room: f32) -> Response {
    let cells = qr.width() + 2 * QUIET_ZONE;
    let ppp = ui.ctx().pixels_per_point();
    let cell = module_side(side_for(cells, ppp, preferred, room), ppp, cells);
    let total = cell * cells as f32;
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(total), Sense::hover());
    // On the physical pixel grid, so that every module edge is sharp.
    let origin = egui::pos2(
        (rect.min.x * ppp).round() / ppp,
        (rect.min.y * ppp).round() / ppp,
    );
    let painter = ui.painter_at(rect.expand(1.0));
    let radius = (cell * QUIET_ZONE as f32 / 2.0).min(12.0) as u8;
    painter.rect_filled(
        Rect::from_min_size(origin, Vec2::splat(total)),
        CornerRadius::same(radius),
        Color32::WHITE,
    );
    for y in 0..qr.width() {
        // One rectangle per run of dark modules: no seams between neighbours.
        let mut x = 0;
        while x < qr.width() {
            if !qr.is_dark(x, y) {
                x += 1;
                continue;
            }
            let start = x;
            while x < qr.width() && qr.is_dark(x, y) {
                x += 1;
            }
            let min = origin
                + egui::vec2(
                    (start + QUIET_ZONE) as f32 * cell,
                    (y + QUIET_ZONE) as f32 * cell,
                );
            painter.rect_filled(
                Rect::from_min_size(min, egui::vec2((x - start) as f32 * cell, cell)),
                0.0,
                DARK,
            );
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use super::{MAX_SIDE, MIN_MODULE_PX, QUIET_ZONE, module_side, modules, side_for};

    #[test]
    fn a_payload_becomes_modules_with_a_finder_pattern() {
        let qr = modules(b"agettalk-pair:example").expect("fits");
        assert!(qr.width() >= 21);
        // The top-left finder pattern starts dark.
        assert!(qr.is_dark(0, 0));
        assert!(!qr.is_dark(qr.width(), 0));
    }

    /// Modules are whole physical pixels at any scale, and the code with its quiet zone fits.
    #[test]
    fn modules_are_whole_pixels_and_fit() {
        let cells = 33 + 2 * QUIET_ZONE;
        for ppp in [1.0_f32, 1.25, 1.5, 2.0, 3.0] {
            let cell = module_side(240.0, ppp, cells);
            let px = cell * ppp;
            assert!((px - px.round()).abs() < 1e-3, "{ppp}: {px} px");
            assert!(px >= 1.0);
            assert!(cell * cells as f32 <= 240.0 + 1e-3, "{ppp}: doesn't fit");
        }
        // Even when the space is too small, a module is one pixel.
        assert!((module_side(10.0, 1.0, cells) - 1.0).abs() < 1e-6);
    }

    /// A realistic payload (a LAN address, a long server name, the 43-character token and
    /// fingerprint): at least 3 pixels per module whenever 340 points are free.
    #[test]
    fn a_real_payload_gets_three_pixels_per_module_when_there_is_room() {
        let payload = concat!(
            r#"{"v":1,"bridgeId":"brg_01HZY3K9V7Q2M8N4P6R0S1T2U3","serverName":"#,
            r#""거실 데스크톱 PC (agettalk Bridge)","endpoint":"wss://192.168.123.234:18443/v1/ws","#,
            r#""pairingEndpoint":"https://192.168.123.234:18444/pair/v1","#,
            r#""serverKeyFingerprint":"sha256:3q2-7wABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_a","#,
            r#""pairingToken":"Zx9-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-Q","#,
            r#""expiresAt":"2026-12-03T12:34:56Z"}"#
        );
        assert!((340..=400).contains(&payload.len()), "{}", payload.len());
        let qr = modules(payload.as_bytes()).expect("fits");
        let cells = qr.width() + 2 * QUIET_ZONE;
        assert!((77..=93).contains(&cells), "{cells}");
        for ppp in [1.0_f32, 1.25, 1.5, 1.75, 2.0] {
            // The old fixed 240 points gave 2 pixels at 100 %.
            let side = side_for(cells, ppp, 240.0, 600.0);
            assert!(side <= MAX_SIDE + 1e-3);
            let px = module_side(side, ppp, cells) * ppp;
            assert!(px >= MIN_MODULE_PX, "{ppp}: {px} px at {side}");
            assert!(module_side(side, ppp, cells) * cells as f32 <= side + 1e-3);
        }
        // Never more than the room there is.
        assert!(side_for(cells, 1.0, 240.0, 200.0) <= 200.0);
        // Enough already: the preferred size stays.
        assert!((side_for(41, 2.0, 240.0, 600.0) - 240.0).abs() < 1e-3);
    }
}
