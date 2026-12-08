# Desktop assets

- `icon-256.png`: the window icon. Made once from the repository's `icon.png` (1254x1254) with
  Windows PowerShell 5.1 and `System.Drawing` (no download): a 256x256 32bpp ARGB bitmap, drawn
  with `HighQualityBicubic` interpolation and `HighQuality` smoothing, pixel offset and
  compositing, saved as PNG. The ICO (16 to 256 px) and the exe resources come in slice G8.
- `tray-32.png`: the notification-area icon (B2, Windows). Made once from the repository's
  `icon.png` the same way as `icon-256.png` (Windows PowerShell 5.1, `System.Drawing`, a 32x32
  32bpp ARGB bitmap cleared to transparent, `HighQualityBicubic` interpolation and
  `HighQuality` smoothing, pixel offset and compositing, saved as PNG). Windows scales it to
  16 px at 100 %. The state marks (grey, ■, ▲) are drawn on it at run time (`src/tray/mod.rs`),
  so there is one file. Built into the exe with `include_bytes!` and decoded with eframe's own
  PNG reader.
- `fonts/JetBrainsMono-Regular.ttf`, `fonts/JetBrainsMono-Medium.ttf`: JetBrains Mono v2.304,
  the fixed-width font of titles, states, numbers and section labels (`docs/design/ui-style.md`,
  "Mono Dusk"). Copied unchanged from `apps/mobile/assets/fonts`, under the SIL Open Font
  License 1.1 (`fonts/JetBrainsMono-OFL.txt`, shipped with them). Built into the exe with
  `include_bytes!` (`src/fonts.rs`).
