//! Output assembly: CLI response blocks from the virtual screen (design `ai-cli-rooms.md` §6.1,
//! slice S8).
//!
//! # Modes (with hysteresis)
//! * **line**: rows that scrolled off the top ([`TerminalConverter::take_scrolled`]) and rows
//!   above the cursor that did not change for [`LINE_SETTLE`] are *taken* into the open block,
//!   in screen order. Rows that wrap are joined into one line. The block is announced as it grows
//!   ([`Piece::Delta`], never stored) and closed ([`Piece::Output`], stored by the caller) when
//!   the output was quiet for [`QUIET_CLOSE`], when the cursor row shows a prompt again
//!   ([`detect::is_prompt`]), when the user sends input, before a resize, or when the process
//!   ends. A block holds at most [`MAX_BLOCK_BYTES`]; what does not fit opens the next block.
//! * **screen**: the alternate screen is on, or one row other than the cursor's was redrawn more
//!   than [`REDRAW_LIMIT`] times within [`REDRAW_WINDOW`] (a TUI). No messages are made (the
//!   caller's `screen.snapshot` carries the screen). It ends when neither holds for
//!   [`SCREEN_LEAVE_AFTER`]; then the last screen becomes one block (`screen: true`) and line
//!   mode starts over below what is on the screen.
//!
//! # What a block never holds
//! * Terminal controls of any kind: only [`crate::converter::sanitize_text`]ed screen text is used
//!   (no escape sequences, no OSC 8 link targets, no OSC 52 clipboard data, no titles, no bidi
//!   overrides). It is plain text; a client renders Markdown from it only with its own safe
//!   subset.
//! * The echo of what the user sent ([`Assembler::user_input`]): a line that ends with the next
//!   expected line of the input, after nothing or a short prompt, is left out.
//! * Spinner frames and progress bars ([`is_noise`]).
//! * Masked text: a row the caller's `mask` names (what a `secret` made the child echo) is taken
//!   as an empty line and the block is marked `masked`.
//!
//! The rules are heuristics over a screen. A wrong guess costs a split, a merged or a missing
//! line in a message, never a byte written to the child: nothing here produces input.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::converter::TerminalConverter;
use crate::detect;

/// A row above the cursor that did not change for this long is taken (line mode).
pub const LINE_SETTLE: Duration = Duration::from_millis(700);
/// No output for this long closes the open block (quiet is not "done": the caller says so).
pub const QUIET_CLOSE: Duration = Duration::from_millis(1500);
/// The most text (UTF-8 bytes) of one block.
pub const MAX_BLOCK_BYTES: usize = 32 * 1024;
/// A row other than the cursor's redrawn more often than this within [`REDRAW_WINDOW`] means a
/// full-screen program.
pub const REDRAW_LIMIT: u32 = 4;
pub const REDRAW_WINDOW: Duration = Duration::from_secs(1);
/// Screen mode ends once nothing kept it for this long.
pub const SCREEN_LEAVE_AFTER: Duration = Duration::from_secs(3);
/// An expected echo is looked for in this many taken lines after the input, at most this long.
const ECHO_LINES: usize = 4;
const ECHO_FOR: Duration = Duration::from_secs(10);
/// At most this many lines of one input are expected back.
const ECHO_MAX: usize = 16;
/// The most characters before an echoed line (a prompt such as `> ` or `user@host:~$ `).
const ECHO_PREFIX: usize = 32;

/// How the room's output is read now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Line,
    Screen,
}

/// The open block grew: `text` replaces what the client has from character `replace_from` on
/// (Unicode scalar values). Never stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delta {
    pub message_id: String,
    pub text: String,
    pub replace_from: usize,
}

/// A closed block (`message.output`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub message_id: String,
    /// Plain text, at most [`MAX_BLOCK_BYTES`].
    pub text: String,
    /// Output was lost before or inside it (more rows scrolled at once than could be read).
    pub truncated: bool,
    /// Some lines were masked (they are empty here).
    pub masked: bool,
    /// The last screen of a full-screen program (the client shows it folded, `confidence:low`).
    pub screen: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Piece {
    Delta(Delta),
    Output(Block),
}

struct Open {
    n: u64,
    text: String,
    /// Characters in `text`.
    chars: usize,
    /// Characters announced by a delta that got through.
    sent: usize,
    truncated: bool,
    masked: bool,
}

/// Is this a row the caller masks? Called with sanitized row text.
pub type Mask<'a> = &'a dyn Fn(&str) -> bool;

/// The assembly state of one generation of a room. See the module docs.
pub struct Assembler {
    prefix: String,
    next: u64,
    open: Option<Open>,
    /// The visible rows as last seen, their wrap flags and when each last changed.
    rows: Vec<String>,
    wraps: Vec<bool>,
    changed: Vec<Instant>,
    cursor: (u16, u16),
    alt: bool,
    /// Visible rows `[0, taken)` are in a block already (or were left out).
    taken: usize,
    /// A line whose rows wrap and whose end was not taken yet.
    partial: String,
    partial_masked: bool,
    /// Rows were lost while no block was open: the next block is `truncated`.
    lost: bool,
    last_output: Option<Instant>,
    mode: Mode,
    /// Per row: start of its redraw window and the redraws in it.
    redraws: Vec<(Instant, u32)>,
    last_burst: Option<Instant>,
    /// The last screen seen in screen mode (masked rows empty) and whether any was masked.
    screen: Vec<String>,
    screen_masked: bool,
    echo: VecDeque<String>,
    echo_since: Option<Instant>,
    echo_looked: usize,
}

impl Assembler {
    /// Message ids are `<prefix>-<n>`; the caller gives a prefix unique to the generation.
    pub fn new(prefix: impl Into<String>) -> Self {
        Self {
            prefix: prefix.into(),
            next: 1,
            open: None,
            rows: Vec::new(),
            wraps: Vec::new(),
            changed: Vec::new(),
            cursor: (0, 0),
            alt: false,
            taken: 0,
            partial: String::new(),
            partial_masked: false,
            lost: false,
            last_output: None,
            mode: Mode::Line,
            redraws: Vec::new(),
            last_burst: None,
            screen: Vec::new(),
            screen_masked: false,
            echo: VecDeque::new(),
            echo_since: None,
            echo_looked: 0,
        }
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// The id of the open block, if any.
    pub fn open_id(&self) -> Option<String> {
        self.open.as_ref().map(|o| self.id(o.n))
    }

    fn id(&self, n: u64) -> String {
        format!("{}-{n}", self.prefix)
    }

    /// Output was fed to `conv`: take what scrolled off, follow the screen, maybe close.
    pub fn on_output(
        &mut self,
        conv: &mut TerminalConverter,
        now: Instant,
        mask: Mask<'_>,
    ) -> Vec<Piece> {
        let mut out = Vec::new();
        self.last_output = Some(now);
        let scrolled = conv.take_scrolled();
        let rows = conv.row_texts();
        let wraps: Vec<bool> = (0..rows.len())
            .map(|i| u16::try_from(i).is_ok_and(|i| conv.row_wrapped(i)))
            .collect();
        let cursor = conv.cursor_position();
        let alt = conv.alternate_screen();
        let pushed = scrolled.lost + scrolled.rows.len() as u64;
        let pushed = usize::try_from(pushed).unwrap_or(usize::MAX);
        if self.mode == Mode::Line {
            // Pushed row `p` (0 = the old top row) was taken iff `p < taken`. The lost ones were
            // the first `lost`, the readable ones the rest.
            let lost = usize::try_from(scrolled.lost).unwrap_or(usize::MAX);
            if lost > self.taken {
                self.mark_lost();
            }
            for (r, (text, wrapped)) in scrolled.rows.iter().enumerate() {
                if lost.saturating_add(r) >= self.taken {
                    self.take_row(text, *wrapped, now, mask, &mut out);
                }
            }
        }
        self.taken = self.taken.saturating_sub(pushed);
        // The old view, moved up by what scrolled off.
        let shift = pushed.min(self.rows.len());
        self.rows.drain(..shift);
        self.wraps.drain(..shift);
        self.changed.drain(..shift);
        self.redraws.drain(..shift.min(self.redraws.len()));
        let mut burst = false;
        for (i, row) in rows.iter().enumerate() {
            let old = self.rows.get(i);
            if old == Some(row) {
                continue;
            }
            if let Some(t) = self.changed.get_mut(i) {
                *t = now;
            }
            if i < self.taken {
                // A row already taken shows something else: it is read again from there.
                self.taken = i;
            }
            let redraw = old.is_some_and(|o| !o.trim().is_empty()) && i != usize::from(cursor.0);
            if redraw {
                burst |= self.count_redraw(i, now);
            }
        }
        self.changed.resize(rows.len(), now);
        self.rows = rows;
        self.wraps = wraps;
        self.cursor = cursor;
        self.alt = alt;
        if burst {
            self.last_burst = Some(now);
        }
        match self.mode {
            Mode::Line if alt || burst => {
                // What was taken is closed; the rest belongs to the full-screen program.
                self.close(now, &mut out);
                self.mode = Mode::Screen;
                self.capture_screen(mask);
            }
            Mode::Line => {
                self.settle(now, false, mask, &mut out);
                let at = usize::from(cursor.0);
                let prompt = self
                    .rows
                    .get(at)
                    .is_some_and(|r| detect::is_prompt(r, cursor.1));
                if prompt && self.has_pending() {
                    self.settle(now, true, mask, &mut out);
                    self.close(now, &mut out);
                }
            }
            Mode::Screen => {
                if !self.leave_screen(now, &mut out) {
                    self.capture_screen(mask);
                }
            }
        }
        self.delta(&mut out);
        out
    }

    /// Time passed (no output): settle rows, close a quiet block, leave screen mode.
    pub fn tick(&mut self, now: Instant, mask: Mask<'_>) -> Vec<Piece> {
        let mut out = Vec::new();
        match self.mode {
            Mode::Screen => {
                self.leave_screen(now, &mut out);
            }
            Mode::Line => {
                self.settle(now, false, mask, &mut out);
                let quiet = self
                    .last_output
                    .is_some_and(|t| now.saturating_duration_since(t) >= QUIET_CLOSE);
                if quiet && self.has_pending() {
                    self.settle(now, true, mask, &mut out);
                    self.close(now, &mut out);
                }
            }
        }
        self.delta(&mut out);
        out
    }

    /// The user sent input: the open block is closed (rows above the cursor taken), and if it
    /// was text, its lines are expected back as an echo and left out.
    pub fn user_input(&mut self, now: Instant, echo: Option<&str>, mask: Mask<'_>) -> Vec<Piece> {
        let mut out = Vec::new();
        if self.mode == Mode::Line {
            self.settle(now, true, mask, &mut out);
            self.close(now, &mut out);
        }
        if let Some(text) = echo {
            // After what an earlier input still expects (two messages sent quickly).
            for line in text.split('\n').map(str::trim).filter(|l| !l.is_empty()) {
                if self.echo.len() >= ECHO_MAX {
                    break;
                }
                self.echo.push_back(line.to_owned());
            }
            self.echo_looked = 0;
            self.echo_since = Some(now);
        }
        out
    }

    /// Close the open block now, with every row above the cursor (a message of the user is on
    /// its way: what the CLI said before it comes before it). Expected echoes stay expected.
    pub fn close_block(&mut self, now: Instant, mask: Mask<'_>) -> Vec<Piece> {
        let mut out = Vec::new();
        if self.mode == Mode::Line {
            self.settle(now, true, mask, &mut out);
            self.close(now, &mut out);
        }
        out
    }

    /// Before the terminal is resized: [`Self::close_block`].
    pub fn before_resize(&mut self, now: Instant, mask: Mask<'_>) -> Vec<Piece> {
        self.close_block(now, mask)
    }

    /// After [`TerminalConverter::resize`]: what is on the screen above the cursor counts as
    /// taken (the rows were cut or padded, not new output).
    pub fn after_resize(&mut self, conv: &TerminalConverter, now: Instant) {
        self.rebase(conv, now);
    }

    /// The process ended: everything still on the screen is taken (the cursor row too) and the
    /// block closed; in screen mode the last screen is the block.
    pub fn finish(&mut self, now: Instant, mask: Mask<'_>) -> Vec<Piece> {
        let mut out = Vec::new();
        match self.mode {
            Mode::Screen => self.screen_card(&mut out),
            Mode::Line => {
                let end = self
                    .rows
                    .iter()
                    .rposition(|r| !r.trim().is_empty())
                    .map_or(0, |i| i + 1);
                while self.taken < end {
                    let i = self.taken;
                    let (text, wrapped) = (self.rows[i].clone(), self.wraps[i]);
                    self.take_row(&text, wrapped && i + 1 < end, now, mask, &mut out);
                    self.taken += 1;
                }
                self.close(now, &mut out);
            }
        }
        out
    }

    /// A delta of the open block `message_id` from `replace_from` on was not delivered: the
    /// next one starts there again.
    pub fn delta_lost(&mut self, message_id: &str, replace_from: usize) {
        let id = self.open_id();
        if let Some(o) = self.open.as_mut()
            && id.as_deref() == Some(message_id)
        {
            o.sent = o.sent.min(replace_from);
        }
    }

    /// The next moment [`Self::tick`] has something to do, if any.
    pub fn next_deadline(&self) -> Option<Instant> {
        match self.mode {
            Mode::Screen => (!self.alt)
                .then(|| self.last_burst.map(|t| t + SCREEN_LEAVE_AFTER))
                .flatten(),
            Mode::Line => {
                let settle = (self.taken < usize::from(self.cursor.0))
                    .then(|| self.changed.get(self.taken).map(|t| *t + LINE_SETTLE))
                    .flatten();
                let quiet = self
                    .has_pending()
                    .then(|| self.last_output.map(|t| t + QUIET_CLOSE))
                    .flatten();
                [settle, quiet].into_iter().flatten().min()
            }
        }
    }

    // ------------------------------------------------------------------ internals

    /// Something is not in a closed block yet.
    fn has_pending(&self) -> bool {
        let end = usize::from(self.cursor.0).min(self.rows.len());
        self.open.is_some()
            || !self.partial.is_empty()
            || self.partial_masked
            || self
                .rows
                .get(self.taken..end)
                .is_some_and(|r| r.iter().any(|r| !r.trim().is_empty()))
    }

    /// One more redraw of row `i`; true if that makes a burst.
    fn count_redraw(&mut self, i: usize, now: Instant) -> bool {
        if self.redraws.len() <= i {
            self.redraws.resize(i + 1, (now, 0));
        }
        let (start, n) = &mut self.redraws[i];
        if now.saturating_duration_since(*start) >= REDRAW_WINDOW {
            *start = now;
            *n = 0;
        }
        *n += 1;
        *n > REDRAW_LIMIT
    }

    fn capture_screen(&mut self, mask: Mask<'_>) {
        let mut masked = false;
        self.screen = self
            .rows
            .iter()
            .map(|r| {
                if !r.trim().is_empty() && mask(r) {
                    masked = true;
                    String::new()
                } else {
                    r.clone()
                }
            })
            .collect();
        self.screen_masked = masked;
    }

    /// Leave screen mode if nothing keeps it; true if it was left (the card is in `out`).
    fn leave_screen(&mut self, now: Instant, out: &mut Vec<Piece>) -> bool {
        let calm = self
            .last_burst
            .is_none_or(|t| now.saturating_duration_since(t) >= SCREEN_LEAVE_AFTER);
        if self.alt || !calm {
            return false;
        }
        self.screen_card(out);
        self.mode = Mode::Line;
        self.last_burst = None;
        self.redraws.clear();
        // What the screen shows above the cursor now was part of the program's screen.
        self.taken = usize::from(self.cursor.0).min(self.rows.len());
        self.changed.fill(now);
        true
    }

    /// The last full screen as one block.
    fn screen_card(&mut self, out: &mut Vec<Piece>) {
        let text = self
            .screen
            .iter()
            .map(|r| r.trim_end())
            .collect::<Vec<_>>()
            .join("\n");
        let text = text.trim_matches('\n');
        if text.trim().is_empty() && !self.screen_masked {
            return;
        }
        let n = self.next;
        self.next += 1;
        let mut cut = text.len().min(MAX_BLOCK_BYTES);
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        out.push(Piece::Output(Block {
            message_id: self.id(n),
            text: text[..cut].to_owned(),
            truncated: cut < text.len(),
            masked: self.screen_masked,
            screen: true,
        }));
        self.screen.clear();
        self.screen_masked = false;
    }

    /// A new view as the base (nothing on it is new output).
    fn rebase(&mut self, conv: &TerminalConverter, now: Instant) {
        self.rows = conv.row_texts();
        self.wraps = (0..self.rows.len())
            .map(|i| u16::try_from(i).is_ok_and(|i| conv.row_wrapped(i)))
            .collect();
        self.changed = vec![now; self.rows.len()];
        self.redraws.clear();
        self.cursor = conv.cursor_position();
        self.alt = conv.alternate_screen();
        self.taken = usize::from(self.cursor.0).min(self.rows.len());
        self.partial.clear();
        self.partial_masked = false;
    }

    /// Take the rows above the cursor in order: those that settled (or all, `force`).
    fn settle(&mut self, now: Instant, force: bool, mask: Mask<'_>, out: &mut Vec<Piece>) {
        let end = usize::from(self.cursor.0).min(self.rows.len());
        while self.taken < end {
            let i = self.taken;
            let settled = self
                .changed
                .get(i)
                .is_some_and(|t| now.saturating_duration_since(*t) >= LINE_SETTLE);
            if !(force || settled) {
                break;
            }
            let (text, wrapped) = (self.rows[i].clone(), self.wraps[i]);
            self.take_row(&text, wrapped, now, mask, out);
            self.taken += 1;
        }
    }

    fn take_row(
        &mut self,
        text: &str,
        wrapped: bool,
        now: Instant,
        mask: Mask<'_>,
        out: &mut Vec<Piece>,
    ) {
        if !text.trim().is_empty() && mask(text) {
            self.partial_masked = true;
        } else {
            self.partial.push_str(text);
        }
        if !wrapped {
            self.finish_line(now, out);
        }
    }

    fn finish_line(&mut self, now: Instant, out: &mut Vec<Piece>) {
        let line = std::mem::take(&mut self.partial);
        if std::mem::take(&mut self.partial_masked) {
            // A masked line is an empty line in a block marked `masked`.
            self.add_line("", true, out);
            return;
        }
        let line = line.trim_end();
        if line.trim().is_empty() {
            self.add_line("", false, out);
            return;
        }
        if self.is_echo(line, now) || is_noise(line) || only_prompt(line) {
            return;
        }
        self.add_line(line, false, out);
    }

    /// The line is the expected echo of the user's input (and is consumed as such).
    fn is_echo(&mut self, line: &str, now: Instant) -> bool {
        let expired = self
            .echo_since
            .is_some_and(|t| now.saturating_duration_since(t) > ECHO_FOR);
        if expired || self.echo_looked >= ECHO_LINES {
            self.echo.clear();
        }
        if self.echo.is_empty() {
            return false;
        }
        let echoes = |expected: &String| {
            line.strip_suffix(expected.as_str()).is_some_and(|prefix| {
                let short = prefix.chars().count() <= ECHO_PREFIX;
                let separate = prefix.is_empty()
                    || prefix.ends_with(|c: char| {
                        c.is_whitespace() || matches!(c, '>' | '$' | '#' | ':' | '❯' | '›' | '»')
                    });
                short && separate
            })
        };
        // The first expected line it echoes; the ones before it were not seen and are dropped.
        if let Some(k) = self.echo.iter().position(echoes) {
            self.echo.drain(..=k);
            self.echo_looked = 0;
            return true;
        }
        self.echo_looked += 1;
        false
    }

    fn mark_lost(&mut self) {
        match self.open.as_mut() {
            Some(o) => o.truncated = true,
            None => self.lost = true,
        }
    }

    fn add_line(&mut self, line: &str, masked: bool, out: &mut Vec<Piece>) {
        if self.open.is_none() {
            // A block starts with text (or a masked line), never with blank lines.
            if line.is_empty() && !masked {
                return;
            }
            self.open_block();
        }
        if masked && let Some(o) = self.open.as_mut() {
            o.masked = true;
        }
        // At most one blank line in a row.
        if line.is_empty() && !masked && self.open.as_ref().is_some_and(|o| o.text.ends_with('\n'))
        {
            return;
        }
        let mut needs_newline = self.open.as_ref().is_some_and(|o| !o.text.is_empty());
        let full = self
            .open
            .as_ref()
            .is_some_and(|o| o.text.len() + line.len() + 1 > MAX_BLOCK_BYTES);
        if needs_newline && full {
            // Blocks end at a line's end where they can; only a line longer than a whole block
            // is cut (in `append`).
            self.emit_open(out);
            self.open_block();
            if masked && let Some(o) = self.open.as_mut() {
                o.masked = true;
            }
            needs_newline = false;
        }
        if needs_newline {
            self.append("\n", out);
        }
        self.append(line, out);
    }

    fn open_block(&mut self) {
        let n = self.next;
        self.next += 1;
        self.open = Some(Open {
            n,
            text: String::new(),
            chars: 0,
            sent: 0,
            truncated: std::mem::take(&mut self.lost),
            masked: false,
        });
    }

    /// Append to the open block; what does not fit closes it and goes on in the next one.
    fn append(&mut self, mut s: &str, out: &mut Vec<Piece>) {
        while !s.is_empty() {
            let Some(o) = self.open.as_mut() else {
                self.open_block();
                continue;
            };
            let room = MAX_BLOCK_BYTES - o.text.len();
            let mut take = s.len().min(room);
            while !s.is_char_boundary(take) {
                take -= 1;
            }
            if take == 0 {
                // Full: closed as it is, the rest goes into the next block.
                self.emit_open(out);
                self.open_block();
                // A continued line does not start with the newline that separated it.
                s = s.strip_prefix('\n').unwrap_or(s);
                continue;
            }
            o.text.push_str(&s[..take]);
            o.chars += s[..take].chars().count();
            s = &s[take..];
        }
    }

    /// Close the open block (the line in progress included).
    fn close(&mut self, now: Instant, out: &mut Vec<Piece>) {
        if !self.partial.is_empty() || self.partial_masked {
            self.finish_line(now, out);
        }
        self.emit_open(out);
    }

    fn emit_open(&mut self, out: &mut Vec<Piece>) {
        let Some(o) = self.open.take() else {
            return;
        };
        let text = o.text.trim_end();
        if text.is_empty() && !o.masked {
            return;
        }
        out.push(Piece::Output(Block {
            message_id: self.id(o.n),
            text: text.to_owned(),
            truncated: o.truncated,
            masked: o.masked,
            screen: false,
        }));
    }

    /// The open block's text not announced yet.
    fn delta(&mut self, out: &mut Vec<Piece>) {
        let id = self.open_id();
        let Some(o) = self.open.as_mut() else {
            return;
        };
        if o.chars <= o.sent {
            return;
        }
        let text: String = o.text.chars().skip(o.sent).collect();
        let from = o.sent;
        o.sent = o.chars;
        if let Some(message_id) = id {
            out.push(Piece::Delta(Delta {
                message_id,
                text,
                replace_from: from,
            }));
        }
    }
}

/// Characters that spinners cycle through, shown before a short status.
fn spinner_glyph(c: char) -> bool {
    ('\u{2800}'..='\u{28FF}').contains(&c) || "◐◓◑◒◴◵◶◷✶✸✹✺✻✼✽✢".contains(c)
}

fn bar_glyph(c: char) -> bool {
    matches!(
        c,
        '\u{2588}'..='\u{258F}' | '▓' | '▒' | '░' | '■' | '□' | '━' | '─' | '═' | '#' | '='
    )
}

/// `<digits>/<digits>` somewhere in the line.
fn has_fraction(t: &str) -> bool {
    let c: Vec<char> = t.chars().collect();
    c.windows(3)
        .any(|w| w[0].is_ascii_digit() && w[1] == '/' && w[2].is_ascii_digit())
}

/// A spinner frame (`⠋ Thinking…`, `✻ Working`) or a progress bar (`[█████░░░░░] 50%`,
/// `#####----- 3/10`): left out of blocks. Bullets such as `- item` or `* item` are not spinners.
pub fn is_noise(line: &str) -> bool {
    let t = line.trim();
    let Some(first) = t.chars().next() else {
        return false;
    };
    if spinner_glyph(first) && t.chars().count() <= 80 {
        let rest = &t[first.len_utf8()..];
        if rest.is_empty() || rest.starts_with(' ') {
            return true;
        }
    }
    let bar = t.chars().filter(|c| bar_glyph(*c)).count();
    let visible = t.chars().filter(|c| !c.is_whitespace()).count();
    bar >= 10 && bar * 10 >= visible * 4 && (t.contains('%') || has_fraction(t))
}

/// A line that is nothing but a prompt (`>`, `$`, `❯`): the prompt row of an empty input.
fn only_prompt(line: &str) -> bool {
    let t = line.trim();
    !t.is_empty()
        && t.chars().count() <= 2
        && t.chars()
            .all(|c| matches!(c, '>' | '$' | '#' | '❯' | '›' | '»'))
}

#[cfg(test)]
mod tests;
