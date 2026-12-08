//! Motion (`docs/design/ui-style.md`, "인터랙티브 애니메이션"): the durations, and whether
//! anything may move at all.
//!
//! Motion is off when the owner turns "움직임" off (the foot of the window, kept for this run
//! only) or when the operating system asks for less animation (Windows: "애니메이션 효과" off,
//! read once at start). Off, every transition is immediate, egui's own fades included, and the
//! stippled backdrops stay still.
//!
//! Nothing that a safety rule depends on is timed here: the approval delays and the typed
//! confirmations run on their own clocks, and the dialogs never fade.

use eframe::egui::{self, Id};

/// Hover and press feedback.
pub const FAST: f32 = 0.15;
/// Selection, the status dot, the menu's selection mark.
pub const NORMAL: f32 = 0.2;
/// A screen's content fading in.
pub const PAGE: f32 = 0.25;
/// egui's own fades (collapsing, scroll bars), when motion is on.
pub const EGUI: f32 = 0.16;

/// The owner's choice and the system's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MotionPrefs {
    /// The "움직임" switch.
    pub enabled: bool,
    /// The operating system asks for less animation.
    pub os_reduced: bool,
}

impl Default for MotionPrefs {
    fn default() -> Self {
        MotionPrefs {
            enabled: true,
            os_reduced: false,
        }
    }
}

impl MotionPrefs {
    pub fn allowed(self) -> bool {
        self.enabled && !self.os_reduced
    }
}

fn key() -> Id {
    Id::unique("agettalk-motion-allowed")
}

/// Records for this frame whether anything may move, and sets egui's own animation time to
/// match. Called by the shell before anything is drawn.
pub fn set(ctx: &egui::Context, allowed: bool) {
    let before = ctx.data(|d| d.get_temp::<bool>(key()));
    if before != Some(allowed) {
        ctx.data_mut(|d| d.insert_temp(key(), allowed));
        let time = if allowed { EGUI } else { 0.0 };
        ctx.all_styles_mut(|s| s.animation_time = time);
    }
}

/// Whether anything may move. On until the shell says otherwise.
pub fn allowed(ctx: &egui::Context) -> bool {
    ctx.data(|d| d.get_temp::<bool>(key())).unwrap_or(true)
}

/// `secs`, or 0 (immediate) when motion is off.
pub fn time(ctx: &egui::Context, secs: f32) -> f32 {
    if allowed(ctx) { secs } else { 0.0 }
}

/// Whether the operating system asks for less animation. Windows: `SPI_GETCLIENTAREAANIMATION`
/// ("Show animations in Windows" off). Elsewhere it isn't read (macOS and Linux would need
/// libraries this program doesn't have): `false`, and the "움직임" switch is the way.
#[cfg(windows)]
#[allow(unsafe_code)]
pub fn os_reduced() -> bool {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SPI_GETCLIENTAREAANIMATION, SystemParametersInfoW,
    };
    let mut on: windows_sys::core::BOOL = 1;
    // SAFETY: SPI_GETCLIENTAREAANIMATION writes one BOOL to the pointer, which points to `on`
    // and lives until the call returns. No update flags.
    let ok =
        unsafe { SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, (&raw mut on).cast(), 0) };
    ok != 0 && on == 0
}

#[cfg(not(windows))]
pub fn os_reduced() -> bool {
    false
}
