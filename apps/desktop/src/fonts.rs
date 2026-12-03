//! The Korean font (design sections 6 and 7).
//!
//! egui's own fonts have no Hangul. The GUI reads a Windows system font at start (Malgun
//! Gothic, else Gulim) from `%SystemRoot%\Fonts`. It only reads it, and nothing is copied into
//! the repository. Then it checks with egui itself that every probe character has a glyph,
//! including the shapes ■ ▲ that the states use (section 7).
//!
//! If that fails, the safety texts switch to English ([`Lang::English`]) and `main` shows a
//! Windows message box (section 6, "글꼴을 불러오지 못함").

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

/// The system fonts to try, in order.
const CANDIDATES: [&str; 2] = ["malgun.ttf", "gulim.ttc"];

const FONT_NAME: &str = "agettalk-korean";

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

fn fonts_dir() -> PathBuf {
    let root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("windir"))
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("Fonts")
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
    let dir = fonts_dir();
    let mut tried = Vec::new();
    let mut lacking = None;
    for name in CANDIDATES {
        let path = dir.join(name);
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
    use super::{CANDIDATES, fonts_dir, load};

    /// Reads the system font (never copies it). Skipped where Windows has no Korean font.
    #[test]
    fn the_system_korean_font_covers_every_probe_character() {
        if !CANDIDATES
            .iter()
            .any(|name| fonts_dir().join(name).is_file())
        {
            return;
        }
        if let Err(problem) = load() {
            panic!("{}", problem.describe());
        }
    }
}
