//! The 24 preset agent icons (design `ai-talk-group.md` §1.5), drawn with egui's painter: a
//! plain shape in a muted colour for each preset ID, stable across runs. No file, no image
//! decoder. The apps draw their own version of the same 24 IDs; this one is only the PC's
//! preview. A custom PNG is **not** drawn here (the PC shows that one is set, and its hash
//! prefix).
//!
//! [`PRESET_LOOKS`] mirrors `bridge_admin::proto::PRESET_ICON_IDS` (same IDs, same order; a test
//! checks it). No colour is green: colours never mean "safe" (`ui-style.md`).

use bridge_admin::proto::AiAdapterKind;
use eframe::egui::{Color32, Pos2, Rect, Response, Sense, Shape, Stroke, Ui, Vec2};

/// The shapes of the presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Glyph {
    Circle,
    Square,
    Diamond,
    Triangle,
    Hexagon,
    Ring,
}

/// How one preset looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresetLook {
    pub id: &'static str,
    pub glyph: Glyph,
    pub rgb: [u8; 3],
}

const CORAL: [u8; 3] = [210, 120, 96];
const BLUE: [u8; 3] = [84, 140, 214];
const VIOLET: [u8; 3] = [140, 110, 206];
const AMBER: [u8; 3] = [212, 160, 60];
const ROSE: [u8; 3] = [206, 98, 146];
const CYAN: [u8; 3] = [70, 164, 190];
const SLATE: [u8; 3] = [124, 134, 152];
const SAND: [u8; 3] = [186, 166, 128];

const fn look(id: &'static str, glyph: Glyph, rgb: [u8; 3]) -> PresetLook {
    PresetLook { id, glyph, rgb }
}

/// The 24 presets, in the order of `PRESET_ICON_IDS`: the four kinds, then `preset:1` to
/// `preset:20` (shape = number mod 6, colour = number mod 8, so no two numbered ones look
/// alike).
pub const PRESET_LOOKS: [PresetLook; 24] = [
    look("preset:claude", Glyph::Hexagon, CORAL),
    look("preset:codex", Glyph::Square, BLUE),
    look("preset:gemini", Glyph::Diamond, VIOLET),
    look("preset:generic", Glyph::Circle, SLATE),
    look("preset:1", Glyph::Circle, CORAL),
    look("preset:2", Glyph::Square, BLUE),
    look("preset:3", Glyph::Diamond, VIOLET),
    look("preset:4", Glyph::Triangle, AMBER),
    look("preset:5", Glyph::Hexagon, ROSE),
    look("preset:6", Glyph::Ring, CYAN),
    look("preset:7", Glyph::Circle, SLATE),
    look("preset:8", Glyph::Square, SAND),
    look("preset:9", Glyph::Diamond, CORAL),
    look("preset:10", Glyph::Triangle, BLUE),
    look("preset:11", Glyph::Hexagon, VIOLET),
    look("preset:12", Glyph::Ring, AMBER),
    look("preset:13", Glyph::Circle, ROSE),
    look("preset:14", Glyph::Square, CYAN),
    look("preset:15", Glyph::Diamond, SLATE),
    look("preset:16", Glyph::Triangle, SAND),
    look("preset:17", Glyph::Hexagon, CORAL),
    look("preset:18", Glyph::Ring, BLUE),
    look("preset:19", Glyph::Circle, VIOLET),
    look("preset:20", Glyph::Square, AMBER),
];

/// The look of a preset (`preset:<id>`). `None` for an ID that isn't one of the 24.
pub fn look_of(id: &str) -> Option<&'static PresetLook> {
    PRESET_LOOKS.iter().find(|l| l.id == id)
}

/// The preset that an agent without an icon shows: one for each kind.
pub fn default_for(kind: AiAdapterKind) -> &'static str {
    match kind {
        AiAdapterKind::Generic => "preset:generic",
        AiAdapterKind::Claude => "preset:claude",
        AiAdapterKind::Codex => "preset:codex",
        AiAdapterKind::Gemini => "preset:gemini",
    }
}

fn polygon(center: Pos2, radius: f32, corners: usize, turn: f32) -> Vec<Pos2> {
    (0..corners)
        .map(|i| {
            let a = turn + std::f32::consts::TAU * (i as f32) / (corners as f32);
            center + Vec2::new(a.cos(), a.sin()) * radius
        })
        .collect()
}

/// The shapes of one look inside `rect`.
pub fn shapes(rect: Rect, look: &PresetLook) -> Vec<Shape> {
    let color = Color32::from_rgb(look.rgb[0], look.rgb[1], look.rgb[2]);
    let c = rect.center();
    let r = rect.width().min(rect.height()) * 0.42;
    let up = -std::f32::consts::FRAC_PI_2;
    match look.glyph {
        Glyph::Circle => vec![Shape::circle_filled(c, r, color)],
        Glyph::Ring => vec![Shape::circle_stroke(
            c,
            r * 0.8,
            Stroke::new(r * 0.35, color),
        )],
        Glyph::Square => vec![Shape::rect_filled(
            Rect::from_center_size(c, Vec2::splat(r * 1.6)),
            eframe::egui::CornerRadius::same(3),
            color,
        )],
        Glyph::Diamond => vec![Shape::convex_polygon(
            polygon(c, r * 1.1, 4, up),
            color,
            Stroke::NONE,
        )],
        Glyph::Triangle => vec![Shape::convex_polygon(
            polygon(c + Vec2::new(0.0, r * 0.1), r * 1.1, 3, up),
            color,
            Stroke::NONE,
        )],
        Glyph::Hexagon => vec![Shape::convex_polygon(
            polygon(c, r * 1.05, 6, 0.0),
            color,
            Stroke::NONE,
        )],
    }
}

/// An icon of `size` points: a preset's shape, or a hollow grey ring for one that this PC
/// doesn't know. The hover text is the ID.
pub fn draw(ui: &mut Ui, id: &str, size: f32) -> Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let unknown = PresetLook {
        id: "",
        glyph: Glyph::Ring,
        rgb: SLATE,
    };
    let look = look_of(id).unwrap_or(&unknown);
    for shape in shapes(rect, look) {
        ui.painter().add(shape);
    }
    response.on_hover_text(id)
}

/// A grey ring for an icon that the PC doesn't draw (a custom PNG, or one it doesn't know):
/// `hover` says what it is.
pub fn placeholder(ui: &mut Ui, size: f32, hover: &str) -> Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let unknown = PresetLook {
        id: "",
        glyph: Glyph::Ring,
        rgb: SLATE,
    };
    for shape in shapes(rect, &unknown) {
        ui.painter().add(shape);
    }
    response.on_hover_text(hover)
}

/// One preset as a button of the picker: the selected one has a ring around it. The words (the
/// ID) are the hover text and the accessible label.
pub fn pick(ui: &mut Ui, id: &str, size: f32, selected: bool) -> Response {
    let pad = 4.0;
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(size + 2.0 * pad), Sense::click());
    let p = super::theme::palette(ui);
    if selected {
        ui.painter().rect_stroke(
            rect,
            eframe::egui::CornerRadius::same(6),
            Stroke::new(1.5, p.accent),
            eframe::egui::StrokeKind::Inside,
        );
    } else if response.hovered() {
        ui.painter()
            .rect_filled(rect, eframe::egui::CornerRadius::same(6), p.raised);
    }
    let inner = rect.shrink(pad);
    if let Some(look) = look_of(id) {
        for shape in shapes(inner, look) {
            ui.painter().add(shape);
        }
    }
    let enabled = ui.is_enabled();
    response.widget_info(|| {
        eframe::egui::WidgetInfo::selected(eframe::egui::Role::Button, enabled, selected, id)
    });
    response.on_hover_text(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bridge_admin::proto::PRESET_ICON_IDS;

    /// The table is the protocol's list: same IDs, same order, so that none is missing or drawn
    /// twice.
    #[test]
    fn the_table_mirrors_the_protocol_list() {
        let ids: Vec<&str> = PRESET_LOOKS.iter().map(|l| l.id).collect();
        assert_eq!(ids, PRESET_ICON_IDS.to_vec());
        for id in PRESET_ICON_IDS {
            assert!(look_of(id).is_some(), "{id}");
        }
        assert!(look_of("preset:21").is_none());
        assert!(look_of("custom:abc").is_none());
    }

    /// Stable and told apart: the numbered presets differ in shape or colour, and no colour is
    /// green (colours never mean "safe").
    #[test]
    fn looks_are_distinct_and_never_green() {
        let numbered = &PRESET_LOOKS[4..];
        for (i, a) in numbered.iter().enumerate() {
            for b in &numbered[i + 1..] {
                assert!(a.glyph != b.glyph || a.rgb != b.rgb, "{} {}", a.id, b.id);
            }
        }
        for l in PRESET_LOOKS {
            let [r, g, b] = l.rgb;
            assert!(!(g > r && g > b), "{} is green", l.id);
        }
    }

    #[test]
    fn every_kind_has_a_default_preset() {
        for kind in AiAdapterKind::ALL {
            assert!(look_of(default_for(*kind)).is_some());
        }
    }

    #[test]
    fn every_look_makes_a_shape() {
        let rect = Rect::from_min_size(Pos2::ZERO, Vec2::splat(24.0));
        for l in PRESET_LOOKS {
            assert_eq!(shapes(rect, &l).len(), 1, "{}", l.id);
        }
    }
}
