//! Motion (`docs/design/ui-style.md`, "인터랙티브 애니메이션"): the durations, and whether
//! anything may move at all.
//!
//! The owner's "움직임" switch (the foot of the window) decides, and it wins over the operating
//! system. Until the owner has pressed it, motion follows the system: off when the system asks
//! for less animation (Windows: "애니메이션 효과" off, read once at start), on otherwise. The
//! owner's choice is kept across runs in a small file of this GUI's own ([`prefs_file`]), never
//! in the Bridge's database. Off, every transition is immediate, egui's own fades included, and
//! the stippled backdrops stay still.
//!
//! Nothing that a safety rule depends on is timed here: the approval delays and the typed
//! confirmations run on their own clocks, and the dialogs never fade.

use std::path::{Path, PathBuf};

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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MotionPrefs {
    /// The "움직임" switch: `None` until the owner presses it (follow the system), then the
    /// owner's choice, whatever the system says.
    pub choice: Option<bool>,
    /// The operating system asks for less animation.
    pub os_reduced: bool,
}

impl MotionPrefs {
    pub fn allowed(self) -> bool {
        self.choice.unwrap_or(!self.os_reduced)
    }

    /// Off only because the system asks for it (the owner hasn't chosen).
    pub fn system_off(self) -> bool {
        self.choice.is_none() && self.os_reduced
    }

    /// The owner's press: the opposite of what is shown, from now on whatever the system says.
    pub fn toggle(&mut self) {
        self.choice = Some(!self.allowed());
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

// ------------------------------------------------------------------ the saved choice

/// Where the owner's choice is kept: `prefs.txt` in a folder next to the data folder, with
/// `-gui` added to its name (`%LOCALAPPDATA%\AGETTALK-gui` for the default one), like the
/// Bridge's `-logs` folder. Not inside the data folder, which is the Bridge's. `None` for a
/// folder without a name (a drive root): then the choice lasts for this run only.
pub fn prefs_file(data_dir: &Path) -> Option<PathBuf> {
    let name = data_dir.file_name()?;
    let mut gui = name.to_os_string();
    gui.push("-gui");
    Some(data_dir.with_file_name(gui).join("prefs.txt"))
}

const MOTION_KEY: &str = "motion=";

/// The saved choice, if the file has one (`motion=on` or `motion=off`). Anything else, or no
/// file: `None`, follow the system. Read once at start, before the window.
pub fn load_choice(file: &Path) -> Option<bool> {
    parse_choice(&std::fs::read_to_string(file).ok()?)
}

fn parse_choice(text: &str) -> Option<bool> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix(MOTION_KEY))
        .map(|v| match v.trim() {
            "on" => Some(true),
            "off" => Some(false),
            _ => None,
        })
        .last()
        .flatten()
}

/// Writes the owner's choice, creating the `-gui` folder if needed.
pub fn save_choice(file: &Path, on: bool) -> std::io::Result<()> {
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let value = if on { "on" } else { "off" };
    std::fs::write(file, format!("{MOTION_KEY}{value}\n"))
}

/// A thread that writes each choice sent to it, in order, so that the UI thread does no I/O.
/// A failed write is dropped: the choice still holds for this run.
pub fn spawn_saver(file: PathBuf) -> std::sync::mpsc::Sender<bool> {
    let (tx, rx) = std::sync::mpsc::channel::<bool>();
    std::thread::spawn(move || {
        while let Ok(on) = rx.recv() {
            let _ = save_choice(&file, on);
        }
    });
    tx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn motion_follows_the_system_until_the_owner_chooses() {
        let mut p = MotionPrefs::default();
        assert!(p.allowed() && !p.system_off());
        p.os_reduced = true;
        assert!(!p.allowed() && p.system_off(), "following the system: still");
    }

    #[test]
    fn motion_the_owners_choice_wins_over_the_system() {
        let mut p = MotionPrefs {
            choice: None,
            os_reduced: true,
        };
        p.toggle();
        assert_eq!(p.choice, Some(true));
        assert!(p.allowed() && !p.system_off(), "on although the system reduces");
        p.toggle();
        assert_eq!(p.choice, Some(false));
        assert!(!p.allowed() && !p.system_off());
        p.os_reduced = false;
        assert!(!p.allowed(), "off although the system allows");
    }

    #[test]
    fn motion_prefs_file_is_next_to_the_data_folder() {
        let data = Path::new("base").join("AGETTALK");
        assert_eq!(
            prefs_file(&data),
            Some(Path::new("base").join("AGETTALK-gui").join("prefs.txt"))
        );
        assert_eq!(prefs_file(Path::new("/")), None);
    }

    #[test]
    fn motion_choice_parses_on_and_off_only() {
        assert_eq!(parse_choice("motion=on\n"), Some(true));
        assert_eq!(parse_choice("motion=off\r\n"), Some(false));
        assert_eq!(parse_choice("motion=maybe"), None);
        assert_eq!(parse_choice(""), None);
        assert_eq!(parse_choice("other=on"), None);
    }

    #[test]
    fn motion_choice_survives_a_restart() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("target")
            .join("tmp-tests")
            .join(format!("motion-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let file = prefs_file(&dir.join("AGETTALK")).unwrap();
        assert_eq!(load_choice(&file), None, "no file: follow the system");
        save_choice(&file, true).unwrap();
        assert_eq!(load_choice(&file), Some(true));
        save_choice(&file, false).unwrap();
        assert_eq!(load_choice(&file), Some(false));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
