//! The look of the GUI (`docs/design/ui-style.md`: "Futuristic Minimalism", then "Mono Dusk" and
//! "인터랙티브 애니메이션"): black and white, white as the one accent, colour only for warning
//! and danger, 1 px borders instead of shadows, rounded corners (cards 16, inputs and buttons
//! 12), spacing in multiples of 4, fixed-width titles, states, numbers and section labels.
//!
//! Only looks are decided here. What is shown, and when a button is enabled, stays with the
//! screens and `admin_view`. Colours never carry a meaning alone (design section 7): every state
//! also has its shape and its words, and there is no green that could read as "safe".

use admin_view::look;
use eframe::egui::{
    self, Button, Color32, CornerRadius, FontFamily, FontId, Frame, Id, Margin, Response, RichText,
    Sense, Shadow, Shape, Stroke, Style, TextStyle, Theme, ThemePreference, Ui, Vec2, Visuals,
    WidgetInfo, WidgetText, pos2, text::LayoutJob,
};

use super::motion::{self, MotionPrefs};
use crate::fonts::title_family;

/// The colours of one theme (`ui-style.md`, "Mono Dusk").
#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub bg: Color32,
    /// Cards, dialogs and input fields.
    pub surface: Color32,
    /// A hovered row or button: a step from the surface. Not a meaning.
    pub raised: Color32,
    /// A pressed button: a step beyond [`Self::raised`].
    pub pressed: Color32,
    pub border: Color32,
    /// The 1 px outline of a control (button, input, checkbox, radio): a step stronger than
    /// [`Self::border`], so that an empty checkbox or radio button is still visible (3:1).
    pub control: Color32,
    pub text: Color32,
    pub muted: Color32,
    /// Fainter still: decoration only, never a text that has to be read.
    pub dim: Color32,
    /// The words of a big headline that aren't the bright one. Large text only (3:1).
    pub headline_dim: Color32,
    /// The one accent: white on dark, black on light.
    pub accent: Color32,
    /// The accent fill of a hovered and of a pressed main button.
    pub accent_hover: Color32,
    pub accent_press: Color32,
    /// The selected menu row's text, on [`tint`].
    pub selected_text: Color32,
    /// Text and shapes on an accent fill.
    pub on_accent: Color32,
    pub warning: Color32,
    pub danger: Color32,
    /// The danger fill of the hovered and of the pressed emergency lock button.
    pub danger_hover: Color32,
    pub danger_press: Color32,
    /// Text on a danger fill (the emergency lock button).
    pub on_danger: Color32,
}

pub const DARK: Palette = Palette {
    bg: Color32::from_rgb(0x0B, 0x0B, 0x0C),
    surface: Color32::from_rgb(0x12, 0x12, 0x13),
    raised: Color32::from_rgb(0x1A, 0x1A, 0x1C),
    pressed: Color32::from_rgb(0x24, 0x24, 0x26),
    border: Color32::from_rgb(0x24, 0x24, 0x26),
    control: Color32::from_rgb(0x6E, 0x6E, 0x73),
    text: Color32::from_rgb(0xED, 0xED, 0xED),
    muted: Color32::from_rgb(0x8C, 0x8C, 0x90),
    dim: Color32::from_rgb(0x5A, 0x5A, 0x5E),
    headline_dim: Color32::from_rgb(0x6E, 0x6E, 0x73),
    accent: Color32::WHITE,
    accent_hover: Color32::from_rgb(0xE4, 0xE4, 0xE4),
    accent_press: Color32::from_rgb(0xCC, 0xCC, 0xCC),
    selected_text: Color32::WHITE,
    on_accent: Color32::from_rgb(0x0B, 0x0B, 0x0C),
    warning: Color32::from_rgb(0xFF, 0xB8, 0x6B),
    danger: Color32::from_rgb(0xFF, 0x6B, 0x7A),
    danger_hover: Color32::from_rgb(0xFF, 0x82, 0x8F),
    danger_press: Color32::from_rgb(0xE8, 0x5E, 0x6D),
    on_danger: Color32::from_rgb(0x0B, 0x0B, 0x0C),
};

/// The dark theme's black and white turned over; the accent is black.
pub const LIGHT: Palette = Palette {
    bg: Color32::from_rgb(0xF6, 0xF6, 0xF6),
    surface: Color32::from_rgb(0xFF, 0xFF, 0xFF),
    raised: Color32::from_rgb(0xEF, 0xEF, 0xEF),
    pressed: Color32::from_rgb(0xE4, 0xE4, 0xE4),
    border: Color32::from_rgb(0xE0, 0xE0, 0xE0),
    control: Color32::from_rgb(0x8A, 0x8A, 0x8F),
    text: Color32::from_rgb(0x12, 0x12, 0x13),
    muted: Color32::from_rgb(0x5F, 0x5F, 0x63),
    dim: Color32::from_rgb(0xA0, 0xA0, 0xA4),
    headline_dim: Color32::from_rgb(0x86, 0x86, 0x8B),
    accent: Color32::from_rgb(0x0B, 0x0B, 0x0C),
    accent_hover: Color32::from_rgb(0x2A, 0x2A, 0x2C),
    accent_press: Color32::from_rgb(0x3A, 0x3A, 0x3D),
    selected_text: Color32::from_rgb(0x0B, 0x0B, 0x0C),
    on_accent: Color32::WHITE,
    warning: Color32::from_rgb(0x9A, 0x48, 0x00),
    danger: Color32::from_rgb(0xC0, 0x2B, 0x3C),
    danger_hover: Color32::from_rgb(0xA8, 0x24, 0x33),
    danger_press: Color32::from_rgb(0x92, 0x1E, 0x2C),
    on_danger: Color32::WHITE,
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
/// A screen's big headline. 24 px or more, so that its dim words count as large text (3:1).
pub const HEADLINE_SIZE: f32 = 26.0;
/// A section label: small, fixed-width, upper case, wide.
pub const LABEL_SIZE: f32 = 11.5;
pub const LABEL_SPACING: f32 = 1.6;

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
    // Buttons, checkboxes and inputs: a 1 px outline on the surface. The box of a checkbox or a
    // radio button is the background colour, so it reads as a hole.
    v.widgets.inactive = widget(p.surface, p.control, p.text);
    v.widgets.inactive.bg_fill = p.bg;
    // Hover: a step up and a stronger outline. Pressed: a step more, the outline in the text
    // colour. No accent colour: white is the accent, and it is already the text.
    v.widgets.hovered = widget(p.raised, p.muted, p.text);
    v.widgets.active = widget(p.pressed, p.text, p.text);
    v.widgets.open = widget(p.raised, p.border, p.text);
    // Selected text, a selected toggle and a focused input: solid, so that the contrast of the
    // text on it is the one the tests check.
    v.selection.bg_fill = tint(p);
    v.selection.stroke = Stroke::new(1.0, p.selected_text);
    v.hyperlink_color = p.text;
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
        // Titles are fixed-width (Mono Dusk); the body stays sans-serif.
        (TextStyle::Heading, FontId::new(20.0, title_family())),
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
    // egui's own fades; 0 while motion is off (`motion::set`).
    s.animation_time = motion::EGUI;
    s
}

/// Both themes. The system's theme is followed (eframe reports it), dark when it is unknown;
/// the owner can choose one in the foot ([`theme_choice`]). The fonts must already include
/// [`crate::fonts::with_mono`].
pub fn apply(ctx: &egui::Context) {
    ctx.set_style_of(Theme::Dark, style(Theme::Dark));
    ctx.set_style_of(Theme::Light, style(Theme::Light));
    ctx.options_mut(|o| o.fallback_theme = Theme::Dark);
}

/// A context with the app's fonts and look, so that the frame tests lay out what the window
/// draws.
#[cfg(test)]
pub fn test_context() -> egui::Context {
    let ctx = egui::Context::default();
    ctx.set_fonts(crate::fonts::with_mono(egui::FontDefinitions::default()));
    apply(&ctx);
    ctx
}

/// System / dark / light, small, for the foot of the window.
pub fn theme_choice(ui: &mut Ui, names: [&str; 3]) {
    let current = ui.ctx().options(|o| o.theme_preference);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        // Three in a row even in a narrow window.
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

/// The "움직임" switch, beside the theme choice. On by default; only the owner's press turns it
/// off (the system setting is ignored).
pub fn motion_choice(ui: &mut Ui, prefs: &mut MotionPrefs, names: MotionNames) {
    ui.spacing_mut().button_padding = Vec2::new(6.0, 3.0);
    let on = prefs.allowed();
    let label = if on { names.on } else { names.off };
    let button =
        Button::selectable(on, RichText::new(label).small()).corner_radius(CornerRadius::same(8));
    let r = ui.add(button);
    if r.clicked() {
        prefs.toggle();
    }
}

/// The words of [`motion_choice`] in one language.
#[derive(Debug, Clone, Copy)]
pub struct MotionNames {
    pub on: &'static str,
    pub off: &'static str,
}

pub const MOTION_KOREAN: MotionNames = MotionNames {
    on: "움직임 켬",
    off: "움직임 끔",
};

pub const MOTION_ENGLISH: MotionNames = MotionNames {
    on: "Motion on",
    off: "Motion off",
};

// ------------------------------------------------------------------ building blocks

/// A card: the surface, a 1 px border, radius 16, no shadow, the full width. Followed by
/// [`GAP`].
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

/// An empty list's card: its muted line and, when `backdrop` (never for security lists and
/// never under a dialog), a faint stippled wave under it.
pub fn empty_state(ui: &mut Ui, line: &str, backdrop: bool) {
    card(ui, |ui| {
        ui.weak(line);
        if backdrop {
            let size = Vec2::new(ui.available_width(), EMPTY_BACKDROP);
            let (_, rect) = ui.allocate_space(size);
            let look = super::grain::Look {
                shape: admin_view::grain::GrainShape::Wave,
                seed: 11,
                intensity: 1.0,
            };
            let shapes = super::grain::shapes(ui, rect, Id::unique(("agettalk-empty", line)), look);
            ui.painter().with_clip_rect(rect).extend(shapes);
        }
    });
}

/// The height of an empty list's backdrop.
const EMPTY_BACKDROP: f32 = 56.0;

/// A card with a section label.
pub fn section<R>(ui: &mut Ui, title: &str, add_contents: impl FnOnce(&mut Ui) -> R) -> R {
    card(ui, |ui| {
        section_label(ui, title);
        ui.add_space(2.0);
        add_contents(ui)
    })
}

/// The title of a form: fixed-width, a step above the body text.
pub fn section_title(title: &str) -> RichText {
    RichText::new(title).font(FontId::new(16.0, title_family()))
}

/// A section label's text: small, fixed-width, upper case, wide letter spacing, muted
/// (`ROOMS`, `HELP CENTER`).
pub fn label_text(ui: &Ui, text: &str) -> RichText {
    RichText::new(look::section_label(text))
        .font(FontId::new(LABEL_SIZE, title_family()))
        .extra_letter_spacing(LABEL_SPACING)
        .color(palette(ui).muted)
}

/// A section label.
pub fn section_label(ui: &mut Ui, text: &str) -> Response {
    let label = label_text(ui, text);
    ui.label(label)
}

/// A big fixed-width headline: its last word bright, the others dim (`admin_view::look`). Only
/// for the app's own titles.
pub fn dim_headline(ui: &mut Ui, text: &str, size: f32) -> Response {
    let p = palette(ui);
    let mut job = LayoutJob::default();
    for (piece, bright) in look::headline_parts(text) {
        job.append(
            piece,
            0.0,
            egui::TextFormat {
                font_id: FontId::new(size, title_family()),
                extra_letter_spacing: -size * 0.02,
                color: if bright { p.text } else { p.headline_dim },
                ..Default::default()
            },
        );
    }
    ui.label(job)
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

/// `a` towards `b` by `t` (0..1), for opaque colours.
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let m = |x: u8, y: u8| {
        let v = f32::from(x) + (f32::from(y) - f32::from(x)) * t;
        v.round().clamp(0.0, 255.0) as u8
    };
    Color32::from_rgb(m(a.r(), b.r()), m(a.g(), b.g()), m(a.b(), b.b()))
}

/// How hovered (0..1, eased over [`motion::FAST`]) and whether pressed the next widget of `ui`
/// was in the last frame. Only for its fill: never for whether it can be clicked.
fn live(ui: &Ui) -> (f32, bool) {
    let id = ui.next_auto_id();
    let ctx = ui.ctx();
    let (hovered, down) = ctx.read_response(id).map_or((false, false), |r| {
        let on = r.enabled();
        (on && r.hovered(), on && r.is_pointer_button_down_on())
    });
    let t = ctx.animate_bool_with_time_and_easing(
        id.with("agettalk-hover"),
        hovered,
        motion::time(ctx, motion::FAST),
        egui::emath::easing::cubic_out,
    );
    (t, down)
}

/// A solid fill that answers hover and press: `base`, towards `hover`, `press` while held.
fn live_fill(ui: &Ui, base: Color32, hover: Color32, press: Color32) -> Color32 {
    let (t, down) = live(ui);
    if down { press } else { mix(base, hover, t) }
}

/// The main action of a card or a dialog: white (the accent) with black text, solid, no
/// gradient. Must be added to `ui` right away (`ui.add(theme::primary(ui, …))`).
pub fn primary(ui: &Ui, text: impl Into<String>) -> Button<'static> {
    let p = palette(ui);
    let fill = live_fill(ui, p.accent, p.accent_hover, p.accent_press);
    Button::new(RichText::new(text).color(p.on_accent).strong())
        .fill(fill)
        .stroke(Stroke::new(1.0, fill))
        .min_size(Vec2::new(0.0, CONTROL_HEIGHT))
}

/// The faint danger fill of a hovered danger button.
pub fn danger_soft(p: &Palette) -> Color32 {
    let amount = if p.text.r() > p.bg.r() { 0.13 } else { 0.08 };
    mix(p.surface, p.danger, amount)
}

/// An action that removes or ends something: outlined in the danger colour. Must be added to
/// `ui` right away.
pub fn danger(ui: &Ui, text: impl Into<String>) -> Button<'static> {
    let p = palette(ui);
    let soft = danger_soft(p);
    let fill = live_fill(ui, p.surface, soft, soft);
    Button::new(RichText::new(text).color(p.danger))
        .fill(fill)
        .stroke(Stroke::new(1.0, p.danger))
        .min_size(Vec2::new(0.0, CONTROL_HEIGHT))
}

/// The emergency lock: solid in the danger colour, the most visible control of the window.
/// Only its look: the shell adds it with `ui.add` (never disabled). Must be added to `ui` right
/// away.
pub fn lock_button(ui: &Ui, text: impl Into<String>) -> Button<'static> {
    let p = palette(ui);
    let fill = live_fill(ui, p.danger, p.danger_hover, p.danger_press);
    Button::new(RichText::new(text).strong().color(p.on_danger))
        .fill(fill)
        .stroke(Stroke::new(1.0, fill))
        .corner_radius(CornerRadius::same(CONTROL_RADIUS))
        .min_size(Vec2::new(0.0, 40.0))
}

/// Any other button, at the common height.
pub fn button(text: impl Into<WidgetText>) -> Button<'static> {
    Button::new(text).min_size(Vec2::new(0.0, CONTROL_HEIGHT))
}

/// The selected menu row's fill: the accent over the background, faint. Solid (no alpha), so
/// that its contrast with [`Palette::selected_text`] is the one the tests check.
pub fn tint(p: &Palette) -> Color32 {
    mix(p.bg, p.accent, TINT)
}

const TINT: f32 = 0.16;

/// The height of a menu row.
pub const NAV_HEIGHT: f32 = 30.0;

/// One row of the left menu: full width, a hover step that fades in, the text brightening when
/// selected, and a focus ring for the keyboard. Read as a selected button. The selection's mark
/// (a tint and a bar) is drawn by [`nav_mark`], so that it can move from row to row.
pub fn nav_item(ui: &mut Ui, selected: bool, text: &str) -> Response {
    let p = *palette(ui);
    let size = Vec2::new(ui.available_width(), NAV_HEIGHT);
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    response
        .widget_info(|| WidgetInfo::selected(egui::Role::Button, ui.is_enabled(), selected, text));
    if ui.is_rect_visible(rect) {
        let ctx = ui.ctx();
        let hover = ctx.animate_bool_with_time(
            response.id.with("hover"),
            response.hovered() && !selected,
            motion::time(ctx, motion::FAST),
        );
        let lit = ctx.animate_bool_with_time(
            response.id.with("selected"),
            selected,
            motion::time(ctx, motion::NORMAL),
        );
        let painter = ui.painter();
        let radius = CornerRadius::same(10);
        if hover > 0.0 {
            painter.rect_filled(rect, radius, p.raised.gamma_multiply(hover));
        }
        if response.has_focus() {
            painter.rect_stroke(
                rect.shrink(1.0),
                radius,
                Stroke::new(1.0, p.accent),
                egui::StrokeKind::Inside,
            );
        }
        let color = mix(p.muted, p.selected_text, lit.max(hover * 0.6));
        let font = FontId::proportional(14.0);
        let galley = painter.layout_no_wrap(text.to_owned(), font, color);
        let pos = egui::pos2(rect.left() + 14.0, rect.center().y - galley.size().y / 2.0);
        painter.galley(pos, galley, color);
    }
    response
}

/// The selected menu row's mark (a tint and an accent bar), at `top` (screen y) over a row of
/// `width` starting at `left`. Painted into a place reserved before the rows, so it is behind
/// them.
pub fn nav_mark(p: &Palette, left: f32, top: f32, width: f32) -> Shape {
    let rect = egui::Rect::from_min_size(pos2(left, top), Vec2::new(width, NAV_HEIGHT));
    let bar = egui::Rect::from_min_size(
        rect.left_top() + Vec2::new(0.0, 8.0),
        Vec2::new(3.0, NAV_HEIGHT - 16.0),
    );
    Shape::Vec(vec![
        Shape::rect_filled(rect, CornerRadius::same(10), tint(p)),
        Shape::rect_filled(bar, CornerRadius::same(2), p.accent),
    ])
}

/// The shape of a state's dot: it changes with the state, never only its colour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// Known and as expected.
    Filled,
    /// Not known (not connected, starting).
    Hollow,
    /// Needs attention (▲).
    Triangle,
    /// Something is wrong (◆).
    Diamond,
}

#[derive(Debug, Clone, Copy)]
struct DotAnim {
    from: (Mark, Color32),
    to: (Mark, Color32),
    since: f64,
}

fn mark_shapes(c: egui::Pos2, mark: Mark, color: Color32) -> Shape {
    match mark {
        Mark::Filled => Shape::circle_filled(c, 4.0, color),
        Mark::Hollow => Shape::circle_stroke(c, 3.5, Stroke::new(1.5, color)),
        Mark::Triangle => Shape::convex_polygon(
            vec![
                c + Vec2::new(0.0, -4.5),
                c + Vec2::new(4.5, 3.5),
                c + Vec2::new(-4.5, 3.5),
            ],
            color,
            Stroke::NONE,
        ),
        Mark::Diamond => Shape::convex_polygon(
            vec![
                c + Vec2::new(0.0, -4.5),
                c + Vec2::new(4.5, 0.0),
                c + Vec2::new(0.0, 4.5),
                c + Vec2::new(-4.5, 0.0),
            ],
            color,
            Stroke::NONE,
        ),
    }
}

/// A small mark before a state's words (`ui-style.md`: "상태 점과 글자"). The words always say
/// the state; the mark repeats it with its shape and colour, and cross-fades over
/// [`motion::NORMAL`] when the state changes (at once with motion off).
pub fn dot(ui: &mut Ui, id: Id, color: Color32, mark: Mark) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
    let ctx = ui.ctx().clone();
    let now = ctx.input(|i| i.time);
    let anim = ctx.data_mut(|d| {
        let a = d.get_temp_mut_or_insert_with(id, || DotAnim {
            from: (mark, color),
            to: (mark, color),
            since: f64::NEG_INFINITY,
        });
        if a.to != (mark, color) {
            a.from = a.to;
            a.to = (mark, color);
            a.since = now;
        }
        *a
    });
    let time = motion::time(&ctx, motion::NORMAL);
    let t = if time <= 0.0 {
        1.0
    } else {
        (((now - anim.since) as f32) / time).clamp(0.0, 1.0)
    };
    if t < 1.0 {
        ctx.request_repaint();
    }
    let c = rect.center();
    let painter = ui.painter();
    if t < 1.0 {
        let (m, col) = anim.from;
        painter.add(mark_shapes(c, m, col.gamma_multiply(1.0 - t)));
    }
    let (m, col) = anim.to;
    painter.add(mark_shapes(c, m, col.gamma_multiply(t)));
}

/// An on/off switch with its words after it: a 1 px pill whose knob slides (over
/// [`motion::FAST`], at once with motion off). On: the accent fills the track. `busy`: the knob
/// sits in the middle, hollow, while the words say what is happening. The words always carry
/// the state; the knob only repeats it. Enabled or not as `ui` is.
pub fn switch(ui: &mut Ui, on: bool, busy: bool, words: &str) -> Response {
    let p = *palette(ui);
    let track = Vec2::new(36.0, 20.0);
    let font = FontId::new(13.0, title_family());
    let enabled = ui.is_enabled();
    let color = if enabled { p.text } else { p.muted };
    let galley = ui.painter().layout_no_wrap(words.to_owned(), font, color);
    let size = Vec2::new(
        track.x + 8.0 + galley.size().x,
        CONTROL_HEIGHT.max(galley.size().y),
    );
    let (rect, response) = ui.allocate_exact_size(size, Sense::click());
    response.widget_info(|| WidgetInfo::selected(egui::Role::Switch, enabled, on, words));
    if ui.is_rect_visible(rect) {
        let ctx = ui.ctx();
        let target = if busy {
            0.5
        } else if on {
            1.0
        } else {
            0.0
        };
        let x = ctx.animate_value_with_time(
            response.id.with("knob"),
            target,
            motion::time(ctx, motion::FAST),
        );
        let painter = ui.painter();
        let track_rect =
            egui::Rect::from_min_size(pos2(rect.left(), rect.center().y - track.y / 2.0), track);
        let radius = CornerRadius::same((track.y / 2.0) as u8);
        let lit = on && !busy;
        let (fill, knob) = if lit {
            (p.accent, p.on_accent)
        } else {
            (p.surface, p.control)
        };
        let hover = response.hovered() && enabled;
        painter.rect(
            track_rect,
            radius,
            if hover && !lit { p.raised } else { fill },
            Stroke::new(1.0, if lit { p.accent } else { p.control }),
            egui::StrokeKind::Inside,
        );
        if response.has_focus() {
            painter.rect_stroke(
                track_rect.expand(2.0),
                radius,
                Stroke::new(1.0, p.accent),
                egui::StrokeKind::Outside,
            );
        }
        let r = track.y / 2.0 - 4.0;
        let c = pos2(
            track_rect.left() + 4.0 + r + x * (track.x - 8.0 - 2.0 * r),
            track_rect.center().y,
        );
        if busy {
            painter.circle_stroke(c, r - 0.5, Stroke::new(1.5, p.muted));
        } else {
            painter.circle_filled(c, r, knob);
        }
        let pos = pos2(
            track_rect.right() + 8.0,
            rect.center().y - galley.size().y / 2.0,
        );
        painter.galley(pos, galley, color);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::{DARK, LIGHT, Palette, danger_soft, tint};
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

    /// The Mono Dusk values of `ui-style.md`, so that a change to them is a change to the design.
    #[test]
    fn the_dark_theme_is_mono_dusk() {
        let rgb = |c: Color32| (c.r(), c.g(), c.b());
        assert_eq!(rgb(DARK.bg), (0x0B, 0x0B, 0x0C));
        assert_eq!(rgb(DARK.surface), (0x12, 0x12, 0x13));
        assert_eq!(rgb(DARK.border), (0x24, 0x24, 0x26));
        assert_eq!(rgb(DARK.text), (0xED, 0xED, 0xED));
        assert_eq!(rgb(DARK.muted), (0x8C, 0x8C, 0x90));
        assert_eq!(rgb(DARK.dim), (0x5A, 0x5A, 0x5E));
        assert_eq!(rgb(DARK.accent), (0xFF, 0xFF, 0xFF));
        assert_eq!(rgb(DARK.warning), (0xFF, 0xB8, 0x6B));
        assert_eq!(rgb(DARK.danger), (0xFF, 0x6B, 0x7A));
        // Everything but warning and danger is grey (the tone of `#0B0B0C` at most): the
        // accent is white or black.
        for p in [&DARK, &LIGHT] {
            for c in [
                p.bg,
                p.surface,
                p.raised,
                p.pressed,
                p.border,
                p.control,
                p.text,
                p.muted,
                p.dim,
                p.headline_dim,
                p.accent,
                p.accent_hover,
                p.accent_press,
                p.selected_text,
                p.on_accent,
                super::tint(p),
            ] {
                let (lo, hi) = (c.r().min(c.g()).min(c.b()), c.r().max(c.g()).max(c.b()));
                assert!(hi - lo <= 5, "{c:?} isn't grey");
            }
        }
    }

    /// WCAG AA in both themes: 4.5:1 for every text colour on every background it is drawn on,
    /// 3:1 for large text and for the outlines of controls.
    #[test]
    fn text_colours_have_enough_contrast_in_both_themes() {
        for (name, p) in [("dark", &DARK), ("light", &LIGHT)] {
            let p: &Palette = p;
            let check = |what: &str, fg: Color32, on: &str, bg: Color32| {
                let c = contrast(fg, bg);
                assert!(c >= 4.5, "{name}: {what} on {on} is {c:.2}:1");
            };
            // Body text and buttons are also drawn on a hovered or pressed fill.
            for (what, fg) in [("text", p.text), ("muted", p.muted)] {
                for (on, bg) in [
                    ("bg", p.bg),
                    ("surface", p.surface),
                    ("raised", p.raised),
                    ("pressed", p.pressed),
                ] {
                    check(what, fg, on, bg);
                }
            }
            // The coloured texts sit on the background, a card or a dialog.
            for (what, fg) in [
                ("accent", p.accent),
                ("warning", p.warning),
                ("danger", p.danger),
            ] {
                for (on, bg) in [("bg", p.bg), ("surface", p.surface)] {
                    check(what, fg, on, bg);
                }
            }
            // The main button, at rest, hovered and pressed.
            for (on, fill) in [
                ("the accent", p.accent),
                ("the hovered accent", p.accent_hover),
                ("the pressed accent", p.accent_press),
            ] {
                check("text", p.on_accent, on, fill);
            }
            // The emergency lock button, at rest, hovered and pressed.
            for (on, fill) in [
                ("danger", p.danger),
                ("the hovered danger", p.danger_hover),
                ("the pressed danger", p.danger_press),
            ] {
                check("the lock button's text", p.on_danger, on, fill);
            }
            // A hovered danger button.
            check("danger", p.danger, "its hover fill", danger_soft(p));
            // A control's outline and the lock button's shape are not text: 3:1 (WCAG 1.4.11).
            for (on, bg) in [("bg", p.bg), ("surface", p.surface)] {
                let c = contrast(p.control, bg);
                assert!(c >= 3.0, "{name}: a control's outline on {on} is {c:.2}:1");
                let c = contrast(p.danger, bg);
                assert!(c >= 3.0, "{name}: the lock button on {on} is {c:.2}:1");
                // The dim words of a headline: large text only (super::HEADLINE_SIZE ≥ 24).
                let c = contrast(p.headline_dim, bg);
                assert!(
                    c >= 3.0,
                    "{name}: a headline's dim words on {on} are {c:.2}:1"
                );
            }
            check("the selected row", p.selected_text, "its tint", tint(p));
            check("text", p.text, "the selection", tint(p));
        }
        const { assert!(super::HEADLINE_SIZE >= 24.0) };
    }

    /// Design section 7: nothing in the palette is a green that could read as "safe".
    #[test]
    fn no_colour_is_green() {
        for p in [&DARK, &LIGHT] {
            for c in [
                p.bg,
                p.surface,
                p.raised,
                p.pressed,
                p.border,
                p.control,
                p.text,
                p.muted,
                p.dim,
                p.headline_dim,
                p.accent,
                p.accent_hover,
                p.accent_press,
                p.selected_text,
                p.warning,
                p.danger,
                p.danger_hover,
                p.danger_press,
                tint(p),
                danger_soft(p),
            ] {
                let (r, g, b) = (i32::from(c.r()), i32::from(c.g()), i32::from(c.b()));
                assert!(!(g > r + 24 && g > b + 24), "{c:?} reads as green");
            }
        }
    }
}
