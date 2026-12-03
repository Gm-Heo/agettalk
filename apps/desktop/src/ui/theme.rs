//! The look of the GUI (`docs/design/ui-style.md`, "Futuristic Minimalism"): one palette per
//! theme, 1 px borders instead of shadows, rounded corners (cards 16, inputs and buttons 12),
//! spacing in multiples of 4, and one accent colour.
//!
//! Only looks are decided here. What is shown, and when a button is enabled, stays with the
//! screens and `admin_view`. Colours never carry a meaning alone (design section 7): every state
//! also has its shape and its words, and there is no green that could read as "safe".

use eframe::egui::{
    self, Button, Color32, CornerRadius, FontFamily, FontId, Frame, Margin, Response, RichText,
    Sense, Shadow, Stroke, Style, TextStyle, Theme, ThemePreference, Ui, Vec2, Visuals, WidgetInfo,
    WidgetText,
};

/// The colours of one theme (`ui-style.md`, "색").
#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub bg: Color32,
    /// Cards, dialogs and input fields.
    pub surface: Color32,
    /// A hovered row or button: a step from the surface. Not a meaning.
    pub raised: Color32,
    pub border: Color32,
    /// The 1 px outline of a control (button, input, checkbox, radio): a step stronger than
    /// [`Self::border`], so that an empty checkbox or radio button is still visible (3:1).
    pub control: Color32,
    pub text: Color32,
    pub muted: Color32,
    /// The one accent.
    pub accent: Color32,
    /// The selected menu row's text, on [`tint`]: the accent, darker where the tint is light.
    pub selected_text: Color32,
    /// Text and shapes on an accent fill.
    pub on_accent: Color32,
    pub warning: Color32,
    pub danger: Color32,
}

pub const DARK: Palette = Palette {
    bg: Color32::from_rgb(0x0A, 0x0C, 0x10),
    surface: Color32::from_rgb(0x12, 0x15, 0x1C),
    raised: Color32::from_rgb(0x1A, 0x1E, 0x27),
    border: Color32::from_rgb(0x23, 0x28, 0x33),
    control: Color32::from_rgb(0x5C, 0x65, 0x77),
    text: Color32::from_rgb(0xE8, 0xEB, 0xF2),
    muted: Color32::from_rgb(0x8A, 0x93, 0xA6),
    accent: Color32::from_rgb(0x6E, 0xA8, 0xFF),
    selected_text: Color32::from_rgb(0x6E, 0xA8, 0xFF),
    on_accent: Color32::from_rgb(0x0A, 0x0C, 0x10),
    warning: Color32::from_rgb(0xFF, 0xB8, 0x6B),
    danger: Color32::from_rgb(0xFF, 0x6B, 0x7A),
};

pub const LIGHT: Palette = Palette {
    bg: Color32::from_rgb(0xF6, 0xF7, 0xF9),
    surface: Color32::from_rgb(0xFF, 0xFF, 0xFF),
    raised: Color32::from_rgb(0xEE, 0xF0, 0xF4),
    border: Color32::from_rgb(0xE3, 0xE6, 0xEC),
    control: Color32::from_rgb(0x85, 0x8E, 0x9F),
    text: Color32::from_rgb(0x12, 0x15, 0x1C),
    muted: Color32::from_rgb(0x5C, 0x65, 0x77),
    accent: Color32::from_rgb(0x2F, 0x6B, 0xE0),
    selected_text: Color32::from_rgb(0x1F, 0x4E, 0xA8),
    on_accent: Color32::WHITE,
    warning: Color32::from_rgb(0x9A, 0x48, 0x00),
    danger: Color32::from_rgb(0xC0, 0x2B, 0x3C),
};

/// Corner radii (`ui-style.md`, "형태").
pub const CARD_RADIUS: u8 = 16;
pub const CONTROL_RADIUS: u8 = 12;
/// Space between cards, and the padding inside one.
pub const GAP: f32 = 12.0;
pub const CARD_PADDING: i8 = 16;
/// The screen's side margins (16–20).
pub const SCREEN_MARGIN: i8 = 20;
/// The height of a button, a menu row and an input.
pub const CONTROL_HEIGHT: f32 = 32.0;

/// The palette of the theme that `ui` is drawn with.
pub fn palette(ui: &Ui) -> &'static Palette {
    of(ui.visuals())
}

pub fn of(visuals: &Visuals) -> &'static Palette {
    if visuals.dark_mode { &DARK } else { &LIGHT }
}

fn widget(fill: Color32, stroke: Color32, text: Color32) -> egui::style::WidgetVisuals {
    egui::style::WidgetVisuals {
        bg_fill: fill,
        weak_bg_fill: fill,
        bg_stroke: Stroke::new(1.0, stroke),
        corner_radius: CornerRadius::same(CONTROL_RADIUS),
        fg_stroke: Stroke::new(1.0, text),
        expansion: 0.0,
    }
}

fn visuals(theme: Theme) -> Visuals {
    let p = match theme {
        Theme::Dark => &DARK,
        Theme::Light => &LIGHT,
    };
    let mut v = match theme {
        Theme::Dark => Visuals::dark(),
        Theme::Light => Visuals::light(),
    };
    v.override_text_color = None;
    v.weak_text_color = Some(p.muted);
    // Labels, separators and frames that can't be clicked.
    v.widgets.noninteractive = widget(p.surface, p.border, p.text);
    // Buttons, checkboxes and inputs: a 1 px border on the surface. The box of a checkbox or a
    // radio button is the background colour, so it reads as a hole.
    v.widgets.inactive = widget(p.surface, p.control, p.text);
    v.widgets.inactive.bg_fill = p.bg;
    v.widgets.hovered = widget(p.raised, p.accent, p.text);
    v.widgets.active = widget(p.raised, p.accent, p.text);
    v.widgets.open = widget(p.raised, p.border, p.text);
    v.selection.bg_fill = p.accent.gamma_multiply(0.35);
    v.selection.stroke = Stroke::new(1.0, p.accent);
    v.hyperlink_color = p.accent;
    v.faint_bg_color = p.raised;
    v.extreme_bg_color = p.bg;
    v.text_edit_bg_color = Some(p.bg);
    v.code_bg_color = p.raised;
    v.warn_fg_color = p.warning;
    v.error_fg_color = p.danger;
    // No shadows, no glow: a border only.
    v.window_corner_radius = CornerRadius::same(CARD_RADIUS);
    v.window_shadow = Shadow::NONE;
    v.window_fill = p.surface;
    v.window_stroke = Stroke::new(1.0, p.border);
    v.window_highlight_topmost = false;
    v.menu_corner_radius = CornerRadius::same(CONTROL_RADIUS);
    v.popup_shadow = Shadow::NONE;
    v.panel_fill = p.bg;
    v.indent_has_left_vline = false;
    v.striped = false;
    v
}

fn style(theme: Theme) -> Style {
    let mut s = Style {
        visuals: visuals(theme),
        ..Style::default()
    };
    s.text_styles = [
        (
            TextStyle::Heading,
            FontId::new(20.0, FontFamily::Proportional),
        ),
        (TextStyle::Body, FontId::new(14.0, FontFamily::Proportional)),
        (
            TextStyle::Button,
            FontId::new(14.0, FontFamily::Proportional),
        ),
        (
            TextStyle::Small,
            FontId::new(12.0, FontFamily::Proportional),
        ),
        (
            TextStyle::Monospace,
            FontId::new(13.0, FontFamily::Monospace),
        ),
    ]
    .into();
    let sp = &mut s.spacing;
    sp.item_spacing = Vec2::new(8.0, 8.0);
    sp.button_padding = Vec2::new(12.0, 6.0);
    sp.interact_size = Vec2::new(40.0, CONTROL_HEIGHT - 4.0);
    sp.window_margin = Margin::same(20);
    sp.menu_margin = Margin::same(8);
    sp.indent = 16.0;
    sp.icon_width = 16.0;
    sp.icon_width_inner = 8.0;
    sp.icon_spacing = 8.0;
    sp.combo_width = 200.0;
    sp.text_edit_width = 240.0;
    // The style's 150–200 ms rule, for egui's own fades.
    s.animation_time = 0.16;
    s
}

/// Both themes. The system's theme is followed (eframe reports it), dark when it is unknown;
/// the owner can choose one in the menu ([`theme_choice`]).
pub fn apply(ctx: &egui::Context) {
    ctx.set_style_of(Theme::Dark, style(Theme::Dark));
    ctx.set_style_of(Theme::Light, style(Theme::Light));
    ctx.options_mut(|o| o.fallback_theme = Theme::Dark);
}

/// A context with the app's look, so that the frame tests lay out what the window draws.
#[cfg(test)]
pub fn test_context() -> egui::Context {
    let ctx = egui::Context::default();
    apply(&ctx);
    ctx
}

/// System / dark / light, small, for the foot of the menu.
pub fn theme_choice(ui: &mut Ui, names: [&str; 3]) {
    let current = ui.ctx().options(|o| o.theme_preference);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        // Three in a row even in the narrow menu.
        ui.spacing_mut().button_padding = Vec2::new(6.0, 3.0);
        for (pref, name) in [
            ThemePreference::System,
            ThemePreference::Dark,
            ThemePreference::Light,
        ]
        .into_iter()
        .zip(names)
        {
            let r = ui.add(
                Button::selectable(current == pref, RichText::new(name).small())
                    .corner_radius(CornerRadius::same(8)),
            );
            if r.clicked() {
                ui.ctx().set_theme(pref);
            }
        }
    });
}

// ------------------------------------------------------------------ building blocks

/// A card: the surface, a 1 px border, radius 16, the full width. Followed by [`GAP`].
pub fn card<R>(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    let p = palette(ui);
    let r = Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(CARD_RADIUS))
        .inner_margin(Margin::same(CARD_PADDING))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui)
        })
        .inner;
    ui.add_space(GAP);
    r
}

/// A card with a title.
pub fn section<R>(ui: &mut Ui, title: &str, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    card(ui, |ui| {
        ui.label(section_title(title));
        ui.add_space(4.0);
        add_contents(ui)
    })
}

/// The title of a card: a step above the body text.
pub fn section_title(title: &str) -> RichText {
    RichText::new(title).size(16.0).strong()
}

/// A small, muted line above a value or a group ("휴대폰이 보낸 이름…").
pub fn caption(ui: &mut Ui, text: impl Into<String>) -> Response {
    ui.label(RichText::new(text).small().color(palette(ui).muted))
}

/// The key column of a key–value grid.
pub fn key(ui: &mut Ui, text: &str) -> Response {
    ui.label(RichText::new(text).color(palette(ui).muted))
}

/// One key–value row: the muted key in a fixed column, the value wrapping beside it.
pub fn row<R>(ui: &mut Ui, key_text: &str, add_value: impl FnOnce(&mut Ui) -> R) -> R {
    let key_width = (ui.available_width() * 0.3).clamp(72.0, 136.0);
    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(
            Vec2::new(key_width, 0.0),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ui.set_width(key_width);
                key(ui, key_text);
            },
        );
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 4.0;
            ui.set_width(ui.available_width());
            add_value(ui)
        })
        .inner
    })
    .inner
}

/// A line that needs attention: the warning colour, with the shape or words that the caller
/// already wrote ("▲ …").
pub fn attention(ui: &Ui, text: impl Into<String>) -> RichText {
    RichText::new(text).color(palette(ui).warning)
}

/// A line about a risk that can't be undone: the danger colour.
pub fn risk(ui: &Ui, text: impl Into<String>) -> RichText {
    RichText::new(text).color(palette(ui).danger)
}

/// The main action of a card or a dialog: the accent, solid, no gradient.
pub fn primary(ui: &Ui, text: impl Into<String>) -> Button<'static> {
    let p = palette(ui);
    Button::new(RichText::new(text).color(p.on_accent).strong())
        .fill(p.accent)
        .stroke(Stroke::new(1.0, p.accent))
        .min_size(Vec2::new(0.0, CONTROL_HEIGHT))
}

/// An action that removes or ends something: outlined in the danger colour.
pub fn danger(ui: &Ui, text: impl Into<String>) -> Button<'static> {
    let p = palette(ui);
    Button::new(RichText::new(text).color(p.danger))
        .stroke(Stroke::new(1.0, p.danger))
        .min_size(Vec2::new(0.0, CONTROL_HEIGHT))
}

/// Any other button, at the common height.
pub fn button(text: impl Into<WidgetText>) -> Button<'static> {
    Button::new(text).min_size(Vec2::new(0.0, CONTROL_HEIGHT))
}

/// The selected menu row's fill: the accent over the background, faint. Solid (no alpha), so
/// that its contrast with [`Palette::selected_text`] is the one the tests check.
pub fn tint(p: &Palette) -> Color32 {
    let mix = |bg: u8, accent: u8| {
        let v = f32::from(bg) * (1.0 - TINT) + f32::from(accent) * TINT;
        v.round().clamp(0.0, 255.0) as u8
    };
    Color32::from_rgb(
        mix(p.bg.r(), p.accent.r()),
        mix(p.bg.g(), p.accent.g()),
        mix(p.bg.b(), p.accent.b()),
    )
}

const TINT: f32 = 0.16;

/// One row of the left menu: full width, a clear selected state (accent tint, accent bar and
/// accent-coloured text), a hover step, and a focus ring for the keyboard. Read as a selected
/// button.
pub fn nav_item(ui: &mut Ui, selected: bool, text: &str) -> Response {
    let p = *palette(ui);
    let size = Vec2::new(ui.available_width(), 30.0);
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    response
        .widget_info(|| WidgetInfo::selected(egui::Role::Button, ui.is_enabled(), selected, text));
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        let radius = CornerRadius::same(10);
        if selected {
            painter.rect_filled(rect, radius, tint(&p));
            let bar = egui::Rect::from_min_size(
                rect.left_top() + Vec2::new(0.0, 8.0),
                Vec2::new(3.0, rect.height() - 16.0),
            );
            painter.rect_filled(bar, CornerRadius::same(2), p.accent);
        } else if response.hovered() {
            painter.rect_filled(rect, radius, p.raised);
        }
        if response.has_focus() {
            painter.rect_stroke(
                rect.shrink(1.0),
                radius,
                Stroke::new(1.0, p.accent),
                egui::StrokeKind::Inside,
            );
        }
        let color = if selected { p.selected_text } else { p.text };
        let font = FontId::proportional(14.0);
        let galley = painter.layout_no_wrap(text.to_owned(), font, color);
        let pos = egui::pos2(rect.left() + 14.0, rect.center().y - galley.size().y / 2.0);
        painter.galley(pos, galley, color);
    }
    response
}

/// A small filled or hollow dot before a state's words (`ui-style.md`: "상태 점과 글자").
/// The words always say the state; the dot only repeats it.
pub fn dot(ui: &mut Ui, color: Color32, filled: bool) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
    let c = rect.center();
    if filled {
        ui.painter().circle_filled(c, 4.0, color);
    } else {
        ui.painter().circle_stroke(c, 3.5, Stroke::new(1.5, color));
    }
}

#[cfg(test)]
mod tests {
    use super::{DARK, LIGHT, Palette, tint};
    use eframe::egui::Color32;

    /// WCAG relative luminance.
    fn luminance(c: Color32) -> f64 {
        let ch = |v: u8| {
            let v = f64::from(v) / 255.0;
            if v <= 0.039_28 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * ch(c.r()) + 0.7152 * ch(c.g()) + 0.0722 * ch(c.b())
    }

    fn contrast(a: Color32, b: Color32) -> f64 {
        let (x, y) = (luminance(a), luminance(b));
        (x.max(y) + 0.05) / (x.min(y) + 0.05)
    }

    /// Design section 7: 4.5:1 or more in both themes, for every text colour on every
    /// background it is drawn on.
    #[test]
    fn text_colours_have_enough_contrast_in_both_themes() {
        for (name, p) in [("dark", &DARK), ("light", &LIGHT)] {
            let p: &Palette = p;
            let check = |what: &str, fg: Color32, on: &str, bg: Color32| {
                let c = contrast(fg, bg);
                assert!(c >= 4.5, "{name}: {what} on {on} is {c:.2}:1");
            };
            // Body text and buttons are also drawn on a hovered (raised) fill.
            for (what, fg) in [("text", p.text), ("muted", p.muted)] {
                for (on, bg) in [("bg", p.bg), ("surface", p.surface), ("raised", p.raised)] {
                    check(what, fg, on, bg);
                }
            }
            // The coloured texts sit on the background, a card or a dialog only.
            for (what, fg) in [
                ("accent", p.accent),
                ("warning", p.warning),
                ("danger", p.danger),
            ] {
                for (on, bg) in [("bg", p.bg), ("surface", p.surface)] {
                    check(what, fg, on, bg);
                }
            }
            check("text", p.on_accent, "the accent", p.accent);
            // A control's outline is not text: 3:1 (WCAG 1.4.11).
            for (on, bg) in [("bg", p.bg), ("surface", p.surface)] {
                let c = contrast(p.control, bg);
                assert!(c >= 3.0, "{name}: a control's outline on {on} is {c:.2}:1");
            }
            check("the selected row", p.selected_text, "its tint", tint(p));
        }
    }

    /// Design section 7: nothing in the palette is a green that could read as "safe".
    #[test]
    fn no_colour_is_green() {
        for p in [&DARK, &LIGHT] {
            for c in [p.accent, p.warning, p.danger, p.text, p.muted] {
                let (r, g, b) = (i32::from(c.r()), i32::from(c.g()), i32::from(c.b()));
                assert!(!(g > r + 24 && g > b + 24), "{c:?} reads as green");
            }
        }
    }
}
