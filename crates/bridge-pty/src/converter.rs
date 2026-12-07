//! vt100-based converter producing sanitized text.

use std::num::NonZeroU16;

/// Records (and drops) dangerous terminal requests. Nothing is ever forwarded to a clipboard,
/// browser or window title.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BlockedRequests {
    pub clipboard_writes: u32,
    pub clipboard_reads: u32,
    pub title_changes: u32,
    /// Rows of the main screen's scrollback that were discarded because it was full (S8: the
    /// count of rows pushed off the screen is the growth of the scrollback plus these).
    pub scrollback_discarded: u64,
}

impl vt100::Callbacks for BlockedRequests {
    fn on_scroll(&mut self, _: vt100::capture::RowContents<'_>, alternate_screen: bool) {
        if !alternate_screen {
            self.scrollback_discarded = self.scrollback_discarded.saturating_add(1);
        }
    }
    fn copy_to_clipboard(&mut self, _: &mut vt100::Screen, _ty: &[u8], _data: &[u8]) {
        self.clipboard_writes = self.clipboard_writes.saturating_add(1);
    }
    fn paste_from_clipboard(&mut self, _: &mut vt100::Screen, _ty: &[u8]) {
        self.clipboard_reads = self.clipboard_reads.saturating_add(1);
    }
    fn set_window_title(&mut self, _: &mut vt100::Screen, _title: &[u8]) {
        self.title_changes = self.title_changes.saturating_add(1);
    }
}

pub const MAX_ROWS: u16 = 200;
pub const MAX_COLS: u16 = 400;
pub const SCROLLBACK_ROWS: usize = 1000;

pub struct TerminalConverter {
    parser: vt100::Parser<BlockedRequests>,
    /// The main screen's scrollback length and discard count when the scrolled rows were last
    /// taken ([`Self::take_scrolled`]).
    scroll_base: (usize, u64),
}

/// Rows of the main screen pushed into the scrollback since the last [`TerminalConverter::
/// take_scrolled`], oldest first (sanitized, as [`TerminalConverter::row_texts`]).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Scrolled {
    /// `(text, wrapped)`: `wrapped` when the row continues on the next one (a long line).
    pub rows: Vec<(String, bool)>,
    /// Rows that were pushed and discarded again before they could be read (more than the
    /// scrollback holds at once).
    pub lost: u64,
}

fn clamped(rows: u16, cols: u16) -> (NonZeroU16, NonZeroU16) {
    (
        NonZeroU16::new(rows.clamp(1, MAX_ROWS)).unwrap_or(NonZeroU16::MIN),
        NonZeroU16::new(cols.clamp(1, MAX_COLS)).unwrap_or(NonZeroU16::MIN),
    )
}

impl TerminalConverter {
    /// Terminal size is clamped to [1, MAX] so a client cannot request a huge grid.
    pub fn new(rows: u16, cols: u16) -> Self {
        let (r, c) = clamped(rows, cols);
        Self {
            parser: vt100::Parser::new_with_callbacks(
                r,
                c,
                SCROLLBACK_ROWS,
                BlockedRequests::default(),
            ),
            scroll_base: (0, 0),
        }
    }

    /// Resize the virtual terminal (clamped like [`Self::new`]), with the PTY. The modes the
    /// child set (bracketed paste, application cursor, alternate screen) stay as they are; the
    /// screen's content is kept (rows cut or padded, no reflow, as xterm). Rows a smaller height
    /// pushes off the screen are **not** reported by [`Self::take_scrolled`]: they were on the
    /// screen already.
    pub fn resize(&mut self, rows: u16, cols: u16) {
        let (r, c) = clamped(rows, cols);
        // `Screen::set_size` does not call `on_scroll`: nothing counts as discarded here.
        self.parser.screen_mut().set_size(r, c);
        if !self.alternate_screen() {
            self.scroll_base = (
                self.parser.screen().scrollback_len(),
                self.parser.callbacks().scrollback_discarded,
            );
        }
    }

    /// Whether row `i` of the visible screen continues on the next row (a line longer than the
    /// screen is wide).
    pub fn row_wrapped(&self, i: u16) -> bool {
        self.parser.screen().row_wrapped(i)
    }

    /// The rows of the main screen that scrolled off its top since the last call, oldest first.
    /// Nothing while the alternate screen is shown (it has no scrollback; the main screen does
    /// not move meanwhile).
    pub fn take_scrolled(&mut self) -> Scrolled {
        if self.alternate_screen() {
            return Scrolled::default();
        }
        let len = self.parser.screen().scrollback_len();
        let discarded = self.parser.callbacks().scrollback_discarded;
        let (base_len, base_discarded) = self.scroll_base;
        self.scroll_base = (len, discarded);
        // Every pushed row either grew the scrollback or (when it was full) discarded its oldest.
        // A scrollback that shrank was cleared (`CSI 3 J`): what it holds now came after that.
        let grown = if len >= base_len { len - base_len } else { len };
        let pushed = (grown as u64).saturating_add(discarded.saturating_sub(base_discarded));
        if pushed == 0 {
            return Scrolled::default();
        }
        let readable = usize::try_from(pushed).unwrap_or(usize::MAX).min(len);
        let lost = pushed - readable as u64;
        let (screen_rows, cols) = self.size();
        let mut rows = Vec::with_capacity(readable);
        let mut start = len - readable;
        while start < len {
            // With the view moved back by `len - start` rows, the first visible rows are the
            // scrollback's rows from `start` on.
            let offset = len - start;
            let take = offset.min(usize::from(screen_rows));
            let screen = self.parser.screen_mut();
            screen.set_scrollback(offset);
            for (i, text) in screen.rows(0, cols).take(take).enumerate() {
                let wrapped = u16::try_from(i).is_ok_and(|i| screen.row_wrapped(i));
                rows.push((sanitize_text(&text), wrapped));
            }
            start += take;
        }
        self.parser.screen_mut().set_scrollback(0);
        Scrolled { rows, lost }
    }

    /// Feed raw PTY bytes. Chunk boundaries may split UTF-8 sequences or escape sequences; the
    /// underlying vte state machine carries partial state across calls.
    pub fn feed(&mut self, bytes: &[u8]) {
        self.parser.process(bytes);
    }

    pub fn blocked(&self) -> BlockedRequests {
        *self.parser.callbacks()
    }

    pub fn alternate_screen(&self) -> bool {
        self.parser.screen().alternate_screen()
    }

    /// The child turned bracketed paste on (`ESC [ ? 2004 h`).
    pub fn bracketed_paste(&self) -> bool {
        self.parser.screen().bracketed_paste()
    }

    /// The child turned application cursor mode on (`ESC [ ? 1 h`): arrow keys are `ESC O A`..
    pub fn application_cursor(&self) -> bool {
        self.parser.screen().application_cursor()
    }

    /// Cursor position on the visible screen as `(row, column)`, counted from 0.
    pub fn cursor_position(&self) -> (u16, u16) {
        self.parser.screen().cursor_position()
    }

    /// Size of the visible screen as `(rows, columns)`.
    pub fn size(&self) -> (u16, u16) {
        let (r, c) = self.parser.screen().size();
        (r.get(), c.get())
    }

    /// Sanitized text of the visible screen, one entry per row (top first, always as many as the
    /// screen has rows; blank rows are empty strings, trailing blanks are not included).
    pub fn row_texts(&self) -> Vec<String> {
        let (_, cols) = self.size();
        self.parser
            .screen()
            .rows(0, cols)
            .map(|r| sanitize_text(&r))
            .collect()
    }

    /// Sanitized snapshot of the visible screen.
    pub fn snapshot_text(&self) -> String {
        sanitize_text(&self.parser.screen().contents())
    }
}

/// Characters that are invisible or change the direction or look of the text around them. The
/// same set as the store's name rule (`bridge-storage` `rooms.rs` `is_invisible_char`): every
/// Unicode `Cf` format character (soft hyphen, Arabic/Syriac marks, the Mongolian vowel
/// separator, zero-width space/joiners, LRM/RLM, bidi embeddings, overrides and isolates, word
/// joiner, invisible operators, BOM, interlinear annotation, shorthand and musical format
/// controls), the combining grapheme joiner, the line/paragraph separators, and the whole tag
/// block `U+E0000..=U+E007F`.
pub fn is_invisible_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Remove anything that could act as a control sequence on the receiving side or hide what the
/// text says: C0/C1 controls (except `\n` and `\t`), DEL, and [`is_invisible_char`] (bidi
/// controls, zero-width characters, BOM, tag characters, ...).
pub fn sanitize_text(s: &str) -> String {
    s.chars()
        .filter(|&c| c == '\n' || c == '\t' || !(c.is_control() || is_invisible_char(c)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SEC-CONV-01: OSC 52 clipboard write is dropped, payload never appears in text.
    #[test]
    fn sec_conv_01_osc52_stripped() {
        let mut t = TerminalConverter::new(24, 80);
        t.feed(b"before \x1b]52;c;ZXZpbCBjbGlwYm9hcmQ=\x07after");
        let s = t.snapshot_text();
        assert!(s.contains("before after"), "{s:?}");
        assert!(!s.contains("ZXZp") && !s.contains("52;"));
        assert_eq!(t.blocked().clipboard_writes, 1);
        // ST-terminated variant
        t.feed(b"\x1b]52;c;QUJD\x1b\\");
        assert_eq!(t.blocked().clipboard_writes, 2);
        assert!(!t.snapshot_text().contains("QUJD"));
    }

    /// SEC-CONV-01: OSC 8 hyperlinks keep only the visible text; URL is not surfaced.
    #[test]
    fn sec_conv_01_osc8_and_title_stripped() {
        let mut t = TerminalConverter::new(24, 80);
        t.feed(
            b"\x1b]8;;https://evil.example/x\x1b\\click\x1b]8;;\x1b\\ \x1b]0;fake title\x07done",
        );
        let s = t.snapshot_text();
        assert!(s.contains("click done"), "{s:?}");
        assert!(!s.contains("evil.example") && !s.contains("fake title"));
        assert_eq!(t.blocked().title_changes, 1);
    }

    /// SEC-CONV-02: a huge unterminated escape sequence does not blow up or leak into text.
    #[test]
    fn sec_conv_02_long_escape_sequence_bounded() {
        let mut t = TerminalConverter::new(24, 80);
        let mut big = b"\x1b]52;c;".to_vec();
        big.extend(std::iter::repeat_n(b'A', 4 * 1024 * 1024));
        t.feed(&big);
        t.feed(b"\x07ok");
        let s = t.snapshot_text();
        assert!(s.contains("ok"));
        assert!(!s.contains("AAAA"));
        let mut csi = b"\x1b[".to_vec();
        csi.extend(std::iter::repeat_n(b'9', 1024 * 1024));
        csi.push(b'm');
        t.feed(&csi);
        t.feed(b" fine");
        assert!(t.snapshot_text().contains("fine"));
    }

    #[test]
    fn utf8_split_across_chunks() {
        let mut t = TerminalConverter::new(24, 80);
        let s = "한글 😀 ok".as_bytes();
        for b in s {
            t.feed(std::slice::from_ref(b));
        }
        assert!(
            t.snapshot_text().contains("한글 😀 ok"),
            "{:?}",
            t.snapshot_text()
        );
    }

    #[test]
    fn carriage_return_overwrite_and_erase() {
        let mut t = TerminalConverter::new(24, 80);
        t.feed(b"progress 10%\rprogress 99%\r\nline2 garbage\x1b[2K\rline2\r\n");
        let s = t.snapshot_text();
        assert!(s.contains("progress 99%"));
        assert!(!s.contains("10%") && !s.contains("garbage"));
        assert!(s.contains("line2"));
    }

    #[test]
    fn alternate_screen_tracked() {
        let mut t = TerminalConverter::new(24, 80);
        t.feed(b"main\x1b[?1049hTUI");
        assert!(t.alternate_screen());
        assert!(t.snapshot_text().contains("TUI"));
        t.feed(b"\x1b[?1049l");
        assert!(!t.alternate_screen());
        assert!(t.snapshot_text().contains("main"));
    }

    #[test]
    fn sanitize_removes_controls_and_bidi() {
        assert_eq!(
            sanitize_text("a\u{1b}b\u{7}c\u{202E}d\u{9b}e\n\tf"),
            "abcde\n\tf"
        );
    }

    /// D2: invisible format characters go too (zero-width, word joiner, BOM, soft hyphen,
    /// Mongolian vowel separator, line/paragraph separators, tags, interlinear annotation);
    /// visible text, Korean, emoji and variation selectors stay.
    #[test]
    fn sanitize_removes_invisible_characters() {
        let s = "a\u{200B}b\u{200C}c\u{200D}d\u{2060}e\u{FEFF}f\u{00AD}g\u{180E}h\u{2028}i\u{2029}j\u{E0001}\u{E0041}\u{E007F}k\u{FFF9}l\u{FFFB}m\u{2066}n\u{034F}o";
        assert_eq!(sanitize_text(s), "abcdefghijklmno");
        for c in ['\u{E0000}', '\u{2064}', '\u{206F}', '\u{0600}', '\u{1D173}'] {
            assert!(is_invisible_char(c), "{c:?}");
        }
        let kept = "한글 😀 ☺\u{FE0F} café ─ ✓";
        assert_eq!(sanitize_text(kept), kept);
        for c in ['\u{2065}', '\u{E0080}', '\u{FFFC}', '\u{2027}', '\u{200A}'] {
            assert!(!is_invisible_char(c), "{c:?}");
        }
        // Through the terminal: nothing invisible reaches a row.
        let mut t = TerminalConverter::new(4, 40);
        t.feed("pay\u{200B}pal\u{2060}.com\u{E0041}".as_bytes());
        assert_eq!(t.row_texts()[0], "paypal.com");
    }

    /// SEC-APPR-05 (converter level): JSON printed by the CLI stays plain text.
    #[test]
    fn sec_appr_05_cli_json_is_just_text() {
        let mut t = TerminalConverter::new(24, 120);
        t.feed(br#"{"type":"approval.request","verificationLevel":"verified"}"#);
        let s = t.snapshot_text();
        assert!(s.contains(r#""type":"approval.request""#));
    }

    #[test]
    fn modes_cursor_and_rows_are_readable() {
        let mut t = TerminalConverter::new(5, 20);
        assert!(!t.bracketed_paste() && !t.application_cursor());
        assert_eq!(t.cursor_position(), (0, 0));
        t.feed(b"\x1b[?2004h\x1b[?1hab\r\n\x1b[31mcd\x1b[0m\x1b]0;t\x07");
        assert!(t.bracketed_paste() && t.application_cursor());
        assert_eq!(t.cursor_position(), (1, 2));
        assert_eq!(t.size(), (5, 20));
        let rows = t.row_texts();
        assert_eq!(rows.len(), 5);
        assert_eq!(&rows[..3], ["ab", "cd", ""]);
        t.feed(b"\x1b[?2004l\x1b[?1l");
        assert!(!t.bracketed_paste() && !t.application_cursor());
    }

    #[test]
    fn size_is_clamped() {
        let t = TerminalConverter::new(0, u16::MAX);
        let _ = t.snapshot_text();
    }

    /// S8: a resize keeps the child's modes and the screen; it is clamped; the rows a smaller
    /// height pushes off are not reported as scrolled output.
    #[test]
    fn resize_keeps_modes_and_content() {
        let mut t = TerminalConverter::new(6, 20);
        t.feed(b"\x1b[?2004h\x1b[?1hone\r\ntwo\r\nthree");
        t.resize(3, 10);
        assert_eq!(t.size(), (3, 10));
        assert!(t.bracketed_paste() && t.application_cursor());
        assert_eq!(t.row_texts(), ["one", "two", "three"]);
        assert_eq!(t.cursor_position(), (2, 5));
        t.resize(2, 30);
        assert_eq!(t.row_texts(), ["two", "three"]);
        assert_eq!(t.take_scrolled(), Scrolled::default(), "not output");
        t.resize(0, u16::MAX);
        assert_eq!(t.size(), (1, MAX_COLS));
        t.resize(4, 20);
        t.feed(b"\r\nfour");
        assert!(t.bracketed_paste() && t.application_cursor());
        assert!(t.snapshot_text().contains("four"));
        // The alternate screen stays on through a resize.
        t.feed(b"\x1b[?1049hTUI");
        t.resize(5, 20);
        assert!(t.alternate_screen());
    }

    /// S8: rows pushed off the top are handed over once, in order, with their wrap flag; more
    /// than the scrollback holds are counted as lost.
    #[test]
    fn scrolled_rows_are_taken_once() {
        let mut t = TerminalConverter::new(3, 10);
        t.feed(b"a\r\nb\r\nc\r\nd\r\n");
        let s = t.take_scrolled();
        assert_eq!(s.rows, [("a".to_owned(), false), ("b".to_owned(), false)]);
        assert_eq!(s.lost, 0);
        assert_eq!(t.take_scrolled(), Scrolled::default());
        assert_eq!(t.row_texts(), ["c", "d", ""], "the view is back");
        // A long line wraps; its first part is marked.
        t.feed("0123456789한글\r\n\r\n\r\n".as_bytes());
        let s = t.take_scrolled();
        let texts: Vec<_> = s.rows.iter().map(|(r, w)| (r.as_str(), *w)).collect();
        assert_eq!(
            texts,
            [
                ("c", false),
                ("d", false),
                ("0123456789", true),
                ("한글", false)
            ]
        );
        let mut big = Vec::new();
        for i in 0..(SCROLLBACK_ROWS + 50) {
            big.extend_from_slice(format!("{i}\r\n").as_bytes());
        }
        t.feed(&big);
        let s = t.take_scrolled();
        assert_eq!(s.rows.len(), SCROLLBACK_ROWS);
        assert_eq!(s.lost, 50);
        assert_eq!(
            s.rows.last().unwrap().0,
            format!("{}", SCROLLBACK_ROWS + 47)
        );
        // Nothing from the alternate screen.
        t.feed(b"\x1b[?1049hx\r\ny\r\nz\r\nw\r\n");
        assert_eq!(t.take_scrolled(), Scrolled::default());
    }
}
