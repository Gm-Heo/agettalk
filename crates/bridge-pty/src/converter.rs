//! vt100-based converter producing sanitized text.

use std::num::NonZeroU16;

/// Records (and drops) dangerous terminal requests. Nothing is ever forwarded to a clipboard,
/// browser or window title.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BlockedRequests {
    pub clipboard_writes: u32,
    pub clipboard_reads: u32,
    pub title_changes: u32,
}

impl vt100::Callbacks for BlockedRequests {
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
}

impl TerminalConverter {
    /// Terminal size is clamped to [1, MAX] so a client cannot request a huge grid.
    pub fn new(rows: u16, cols: u16) -> Self {
        let r = NonZeroU16::new(rows.clamp(1, MAX_ROWS)).unwrap_or(NonZeroU16::MIN);
        let c = NonZeroU16::new(cols.clamp(1, MAX_COLS)).unwrap_or(NonZeroU16::MIN);
        Self {
            parser: vt100::Parser::new_with_callbacks(
                r,
                c,
                SCROLLBACK_ROWS,
                BlockedRequests::default(),
            ),
        }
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

/// Remove anything that could act as a control sequence on the receiving side: C0/C1 controls
/// (except `\n` and `\t`), DEL, and Unicode bidi embedding/override/isolate characters.
pub fn sanitize_text(s: &str) -> String {
    s.chars()
        .filter(|&c| {
            if c == '\n' || c == '\t' {
                return true;
            }
            if c.is_control() {
                return false;
            }
            !matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}')
        })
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
}
