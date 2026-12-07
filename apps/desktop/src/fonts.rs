//! The Korean font (design sections 6 and 7).
//!
//! egui's own fonts have no Hangul. The GUI reads a system font at start and checks with egui
//! itself that every probe character has a glyph, including the shapes ■ ▲ that the states use
//! (section 7). It only reads the font, and nothing is copied into the repository.
//!
//! - Windows: Malgun Gothic, else Gulim, from `%SystemRoot%\Fonts`.
//! - macOS (design W27): Apple SD Gothic Neo (`/System/Library/Fonts/AppleSDGothicNeo.ttc`, the
//!   first face of the collection), else AppleGothic, else Arial Unicode.
//!
//! If that fails, the safety texts switch to English ([`Lang::English`]) and `main` says so (a
//! message box on Windows, standard error elsewhere).
//!
//! # The fixed-width font (Mono Dusk, `docs/design/ui-style.md`)
//! Titles, states, numbers and section labels are JetBrains Mono (SIL OFL 1.1, bundled in
//! `assets/fonts` with its licence, the same files as the phone app's). It has no Hangul: the
//! Korean font above follows it in each fixed-width family, so Korean words in a title are drawn
//! with the system font. [`with_mono`] adds it to any definitions, with or without the Korean
//! font, so the English fallback has it too.

use std::path::PathBuf;
use std::sync::Arc;

use eframe::egui::{self, FontData, FontDefinitions, FontFamily, FontId};

/// Which texts the shell can show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Korean,
    /// No usable Korean font: only the safety texts, in English.
    English,
}

/// Every character class that the safety texts use (section 7: also ■ and ▲).
pub const PROBE: &str = "원격 접속 긴급 차단 확인하지 못했습니다 ■▲?!·…‘’①②③—#0123456789";

/// The system fonts to try, in order (file names in `%SystemRoot%\Fonts`).
#[cfg(not(target_os = "macos"))]
const CANDIDATES: [&str; 2] = ["malgun.ttf", "gulim.ttc"];

/// The system fonts to try, in order. A collection (`.ttc`) gives its first face, the regular
/// weight of Apple SD Gothic Neo.
#[cfg(target_os = "macos")]
const CANDIDATES: [&str; 4] = [
    "/System/Library/Fonts/AppleSDGothicNeo.ttc",
    "/System/Library/Fonts/Supplemental/AppleGothic.ttf",
    "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
    "/Library/Fonts/Arial Unicode.ttf",
];

const FONT_NAME: &str = "agettalk-korean";

const MONO_REGULAR: &str = "jetbrains-mono-regular";
const MONO_MEDIUM: &str = "jetbrains-mono-medium";

/// JetBrains Mono v2.304 (SIL OFL 1.1, `assets/fonts/JetBrainsMono-OFL.txt`).
const MONO_REGULAR_TTF: &[u8] = include_bytes!("../assets/fonts/JetBrainsMono-Regular.ttf");
const MONO_MEDIUM_TTF: &[u8] = include_bytes!("../assets/fonts/JetBrainsMono-Medium.ttf");

/// The family of titles, states, numbers and section labels: JetBrains Mono Medium, then the
/// proportional fonts (the Korean one first, when there is one) for what it has no glyph for.
pub const TITLE_FAMILY: &str = "agettalk-title";

pub fn title_family() -> FontFamily {
    FontFamily::Name(TITLE_FAMILY.into())
}

#[derive(Debug, Clone)]
pub enum FontProblem {
    /// None of the files could be read.
    NotFound(Vec<PathBuf>),
    /// A file was read, but egui has no glyph for part of [`PROBE`] with it.
    MissingGlyphs(PathBuf),
}

impl FontProblem {
    pub fn describe(&self) -> String {
        match self {
            FontProblem::NotFound(tried) => {
                let tried: Vec<String> = tried.iter().map(|p| p.display().to_string()).collect();
                format!("No Korean font found (tried {}).", tried.join(", "))
            }
            FontProblem::MissingGlyphs(path) => {
                format!("{} lacks glyphs for the safety texts.", path.display())
            }
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn candidates() -> Vec<PathBuf> {
    let root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("windir"))
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let dir = root.join("Fonts");
    CANDIDATES.iter().map(|name| dir.join(name)).collect()
}

#[cfg(target_os = "macos")]
fn candidates() -> Vec<PathBuf> {
    CANDIDATES.iter().map(PathBuf::from).collect()
}

/// The definitions with `bytes` first for text and as a fallback for monospace.
pub fn definitions(bytes: Vec<u8>) -> FontDefinitions {
    let mut defs = FontDefinitions::default();
    defs.font_data
        .insert(FONT_NAME.to_owned(), Arc::new(FontData::from_owned(bytes)));
    defs.families
        .entry(FontFamily::Proportional)
        .or_default()
        .insert(0, FONT_NAME.to_owned());
    defs.families
        .entry(FontFamily::Monospace)
        .or_default()
        .push(FONT_NAME.to_owned());
    defs
}

/// `defs` with JetBrains Mono: Regular first in [`FontFamily::Monospace`] (code, fingerprints),
/// Medium first in [`TITLE_FAMILY`]. The fonts that were there stay behind it as fallbacks.
/// Every context that draws the GUI must have these: [`TITLE_FAMILY`] is used by the theme.
pub fn with_mono(mut defs: FontDefinitions) -> FontDefinitions {
    defs.font_data.insert(
        MONO_REGULAR.to_owned(),
        Arc::new(FontData::from_static(MONO_REGULAR_TTF)),
    );
    defs.font_data.insert(
        MONO_MEDIUM.to_owned(),
        Arc::new(FontData::from_static(MONO_MEDIUM_TTF)),
    );
    let proportional = defs
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    defs.families
        .entry(FontFamily::Monospace)
        .or_default()
        .insert(0, MONO_REGULAR.to_owned());
    let mut title = vec![MONO_MEDIUM.to_owned()];
    title.extend(proportional);
    defs.families.insert(title_family(), title);
    defs
}

/// Whether egui has a glyph for every character of [`PROBE`] with these definitions. Lays out
/// nothing on the real context: uses a scratch one.
pub fn covers_probe(defs: &FontDefinitions) -> bool {
    let ctx = egui::Context::default();
    ctx.set_fonts(defs.clone());
    // Headless: nothing uploads the font atlas, so its delta is dropped on purpose.
    ctx.run_ui(egui::RawInput::default(), |_| {})
        .textures_delta
        .clear();
    ctx.fonts_mut(|fonts| fonts.has_glyphs(&FontId::proportional(14.0), PROBE))
}

/// Finds and checks a Korean font. Doesn't touch any context.
pub fn load() -> Result<FontDefinitions, FontProblem> {
    let mut tried = Vec::new();
    let mut lacking = None;
    for path in candidates() {
        let Ok(bytes) = std::fs::read(&path) else {
            tried.push(path);
            continue;
        };
        let defs = definitions(bytes);
        if covers_probe(&defs) {
            return Ok(defs);
        }
        lacking = Some(FontProblem::MissingGlyphs(path));
    }
    Err(lacking.unwrap_or(FontProblem::NotFound(tried)))
}

#[cfg(test)]
mod tests {
    use eframe::egui::{self, FontDefinitions, FontFamily, FontId};

    use super::{MONO_MEDIUM, MONO_REGULAR, PROBE, candidates, load, title_family, with_mono};

    fn ready(defs: FontDefinitions) -> egui::Context {
        let ctx = egui::Context::default();
        ctx.set_fonts(defs);
        ctx.run_ui(egui::RawInput::default(), |_| {})
            .textures_delta
            .clear();
        ctx
    }

    /// The bundled font comes first for titles and code, and Hangul and the state shapes still
    /// have glyphs there (from the Korean font behind it) wherever the Korean font is.
    #[test]
    fn titles_and_code_use_the_bundled_mono_font_with_a_korean_fallback() {
        let defs = with_mono(FontDefinitions::default());
        assert_eq!(
            defs.families[&FontFamily::Monospace]
                .first()
                .map(String::as_str),
            Some(MONO_REGULAR)
        );
        assert_eq!(
            defs.families[&title_family()].first().map(String::as_str),
            Some(MONO_MEDIUM)
        );
        let ctx = ready(defs);
        let latin = "AGETTALK STATUS 0123456789 #4";
        for family in [FontFamily::Monospace, title_family()] {
            assert!(ctx.fonts_mut(|f| f.has_glyphs(&FontId::new(14.0, family.clone()), latin)));
        }
        if let Ok(korean) = load() {
            let ctx = ready(with_mono(korean));
            for family in [FontFamily::Monospace, title_family()] {
                assert!(
                    ctx.fonts_mut(|f| f.has_glyphs(&FontId::new(14.0, family.clone()), PROBE)),
                    "{family:?} lacks glyphs for the safety texts"
                );
            }
        }
    }

    /// Reads the system font (never copies it). Skipped where Windows has no Korean font. Every
    /// macOS has Apple SD Gothic Neo, so there it always runs.
    #[test]
    fn the_system_korean_font_covers_every_probe_character() {
        if !cfg!(target_os = "macos") && !candidates().iter().any(|path| path.is_file()) {
            return;
        }
        if let Err(problem) = load() {
            panic!("{}", problem.describe());
        }
    }
}
