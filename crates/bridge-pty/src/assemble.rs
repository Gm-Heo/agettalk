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
//!   caller's `screen.snapshot` carries the screen). When the alternate screen comes, what the
//!   main screen shows above its cursor and was not taken yet is taken first (it is hidden
//!   then). It ends when neither holds for [`SCREEN_LEAVE_AFTER`]; then the last
//!   screen becomes one block (`screen: true`) and line mode starts over below what is on the
//!   screen.
//!
//! # Secret masking (one gate)
//! While the caller says a `secret` is being answered ([`Assembler::set_masking`]), every row
//! whose text changes, or that scrolls through unseen, is **marked** by its position (screen row,
//! moved along as the screen scrolls; a row pushed off the top is judged by the mark it had).
//! A marked row is masked everywhere: in blocks and deltas (an empty line, the block `masked`),
//! in [`Assembler::masked_rows`] (the caller's `screen.snapshot` and prompt detection), and in the
//! last screen of screen mode. Once the masking ends a mark stays while its row still shows what
//! it showed (appended text included) and is not blank, for at most [`MARK_TTL`]; a row that is
//! cleared, rewritten or scrolls away loses it. A resize, rows that scrolled while the alternate
//! screen was shown, or more than [`MAX_MARKS`] marks make positions untrustworthy: then every
//! non-blank row is marked (fail closed), each until it changes. Nothing is ever kept or dropped
//! first-in-first-out.
//!
//! # What a block never holds
//! * Terminal controls of any kind: only [`crate::converter::sanitize_text`]ed screen text is used
//!   (no escape sequences, no OSC 8 link targets, no OSC 52 clipboard data, no titles, no bidi
//!   overrides, no invisible format characters). It is plain text; a client renders Markdown from
//!   it only with its own safe subset.
//! * The echo of what the user sent ([`Assembler::user_input`]): a line that starts on the row
//!   the cursor was on when the input was sent (and the rows right after it, for the next lines)
//!   and ends with the next expected line of the input, after nothing or a short prompt, is left
//!   out. An input of [`ECHO_SHORT`] characters or fewer counts only as a whole line (after a bare
//!   prompt). In an agent CLI's room also, until the reply starts, a line that is a line of a
//!   text sent or a wrapped piece of one, wherever it shows ([`Assembler::set_strip_typed`]).
//! * Spinner frames and progress bars ([`is_noise`]).
//! * In an agent CLI's room ([`Assembler::set_strip_typed`]), the CLI's own status lines and
//!   the indented lines under them ([`StatusBlock`]), except its error lines.
//! * Masked rows (see above).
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
/// After a masking ends, a row it marked stays masked at most this long (while it shows the same).
pub const MARK_TTL: Duration = Duration::from_secs(60);
/// More marked rows than this (both screens together): every non-blank row is masked instead.
pub const MAX_MARKS: usize = 256;
/// An input this short (characters) is an echo only as a whole line after a bare prompt.
pub const ECHO_SHORT: usize = 3;
/// An expected echo is looked for in this many taken lines after the input, at most this long.
const ECHO_LINES: usize = 4;
const ECHO_FOR: Duration = Duration::from_secs(10);
/// At most this many lines of one input are expected back.
const ECHO_MAX: usize = 16;
/// The most characters before an echoed line (a prompt such as `> ` or `user@host:~$ `).
const ECHO_PREFIX: usize = 32;
/// Characters a prompt is made of.
const PROMPT_CHARS: [char; 7] = ['>', '$', '#', ':', '❯', '›', '»'];
/// What a CLI puts before the lines of an input it shows back (a prompt, a quote bar), besides
/// spaces: skipped before a line is compared with what was typed ([`Assembler::set_strip_typed`]).
const TYPED_MARKS: [char; 6] = ['>', '❯', '›', '│', '┃', '|'];
/// A screen line (marks skipped, spaces folded) this long or longer that is a typed line or a
/// wrapped piece of one is left out ([`Assembler::set_strip_typed`]); a shorter one is kept.
pub const TYPED_MIN_CHARS: usize = 8;
/// The texts sent last whose lines are kept for that, and the most of each (bytes).
const TYPED_KEEP: usize = 2;
const TYPED_MAX_BYTES: usize = 64 * 1024;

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

/// `None` while the masking lasts, then the end of the mark.
type Until = Option<Instant>;

/// A masked row (see the module docs). Its text stays in memory only, like the screen's.
#[derive(Clone)]
struct Mark {
    /// What the row showed when it was marked.
    text: String,
    until: Until,
}

impl Mark {
    fn live(&self, now: Instant) -> bool {
        self.until.is_none_or(|u| now < u)
    }
}

/// The main screen's rows and marks while the alternate screen is shown.
struct Saved {
    rows: Vec<String>,
    marks: Vec<Option<Mark>>,
    /// Positions cannot be trusted any more: on the way back every non-blank row is marked,
    /// until this.
    blanket: Option<Until>,
}

/// The assembly state of one generation of a room. See the module docs.
pub struct Assembler {
    prefix: String,
    next: u64,
    open: Option<Open>,
    /// The visible rows as last seen, their wrap flags, when each last changed, their marks.
    rows: Vec<String>,
    wraps: Vec<bool>,
    changed: Vec<Instant>,
    marks: Vec<Option<Mark>>,
    saved_main: Option<Saved>,
    /// A secret is being answered: rows that change are marked.
    masking: bool,
    cursor: (u16, u16),
    alt: bool,
    /// Visible rows `[0, taken)` are in a block already (or were left out).
    taken: usize,
    /// A line whose rows wrap and whose end was not taken yet, its first row and its row count.
    partial: String,
    partial_masked: bool,
    line_start: Option<i64>,
    line_rows: i64,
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
    /// The row where the next expected echo line starts (moved along with the screen).
    echo_row: Option<i64>,
    /// Lines that are part of a text sent are left out wherever they show
    /// ([`Self::set_strip_typed`]).
    strip_typed: bool,
    /// The lines of the last texts sent (not secrets), each with spaces folded, newest last.
    typed: VecDeque<Vec<String>>,
    /// The echo phase of the last text sent ends at this (or at the first line of the reply).
    typed_until: Option<Instant>,
    /// The CLI status block the taken lines are in, if any.
    status: StatusBlock,
    #[cfg(test)]
    max_marks: usize,
}

fn pos(i: usize) -> i64 {
    i64::try_from(i).unwrap_or(i64::MAX)
}

/// Candidates for what a row was before: `(text, mark)`.
type Before<'a> = (Option<&'a String>, Option<&'a Mark>);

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
            marks: Vec::new(),
            saved_main: None,
            masking: false,
            cursor: (0, 0),
            alt: false,
            taken: 0,
            partial: String::new(),
            partial_masked: false,
            line_start: None,
            line_rows: 0,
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
            echo_row: None,
            strip_typed: false,
            typed: VecDeque::new(),
            typed_until: None,
            status: StatusBlock::default(),
            #[cfg(test)]
            max_marks: MAX_MARKS,
        }
    }

    /// An agent CLI's room (not a shell's): besides the echo where it was typed, in the echo
    /// phase of a text sent (from the write until the first line of the reply that is not
    /// typed text, at most [`ECHO_FOR`]) a line is left out of blocks and of the last screen
    /// wherever it shows if it is a line of one of the last texts sent ([`TYPED_KEEP`]) or a
    /// wrapped piece of one (between spaces), [`TYPED_MIN_CHARS`] or longer, the CLI's prompt
    /// or quote bar before it skipped and spaces folded. A CLI shows a long input its own way (a
    /// TUI wraps it at its width, indents it, keeps the frame's blank lines): the echo rule
    /// alone left most of a relay frame in the reply (the owner's PC, 2026-12-11). After the
    /// echo phase a reply that repeats a typed line (a pasted code line) keeps it. The same
    /// switch leaves out the CLI's status lines and blocks ([`StatusBlock`]; 2026-12-21), which
    /// a shell or SSH room keeps.
    pub fn set_strip_typed(&mut self, on: bool) {
        self.strip_typed = on;
        if !on {
            self.typed.clear();
            self.typed_until = None;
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

    // ------------------------------------------------------------------ masking

    /// A secret is being answered (`true`) or no longer (`false`, its marks get [`MARK_TTL`]
    /// from `now`). Call it right after the secret's [`Self::user_input`].
    pub fn set_masking(&mut self, on: bool, now: Instant) {
        if on || !self.masking {
            self.masking |= on;
            return;
        }
        self.masking = false;
        let until = Some(now + MARK_TTL);
        let saved = self.saved_main.as_mut().map(|s| s.marks.iter_mut());
        for m in self
            .marks
            .iter_mut()
            .chain(saved.into_iter().flatten())
            .flatten()
        {
            if m.until.is_none() {
                m.until = until;
            }
        }
        if let Some(s) = &mut self.saved_main
            && s.blanket == Some(None)
        {
            s.blanket = Some(until);
        }
    }

    pub fn masking(&self) -> bool {
        self.masking
    }

    /// **The** masking gate of a visible row (its index on the screen as last seen).
    pub fn row_masked(&self, i: usize, now: Instant) -> bool {
        self.rows.get(i).is_some_and(|r| !r.trim().is_empty())
            && self
                .marks
                .get(i)
                .is_some_and(|m| m.as_ref().is_some_and(|m| m.live(now)))
    }

    /// [`Self::row_masked`] of every visible row.
    pub fn masked_rows(&self, now: Instant) -> Vec<bool> {
        (0..self.rows.len())
            .map(|i| self.row_masked(i, now))
            .collect()
    }

    /// Drop marks that ran out; true if a visible row is no longer masked because of it.
    pub fn prune_marks(&mut self, now: Instant) -> bool {
        let mut shown = false;
        for m in &mut self.marks {
            if m.as_ref().is_some_and(|m| !m.live(now)) {
                *m = None;
                shown = true;
            }
        }
        if let Some(s) = &mut self.saved_main {
            for m in &mut s.marks {
                if m.as_ref().is_some_and(|m| !m.live(now)) {
                    *m = None;
                }
            }
            if s.blanket.is_some_and(|u| u.is_some_and(|u| now >= u)) {
                s.blanket = None;
            }
        }
        shown
    }

    /// The mark a row showing `new` has, given what it was before (`before`).
    fn derive(&self, new: &str, before: &[Before<'_>], now: Instant) -> Option<Mark> {
        if new.trim().is_empty() {
            return None;
        }
        let kept = before
            .iter()
            .filter_map(|b| b.1)
            .find(|m| m.live(now) && new.contains(m.text.trim()));
        if self.masking {
            let changed = before.iter().all(|b| b.0.is_none_or(|t| t != new));
            return (changed || kept.is_some()).then(|| Mark {
                text: new.to_owned(),
                until: None,
            });
        }
        kept.cloned()
    }

    /// The mark of a row when positions cannot be trusted (`until` of the blanket).
    fn blanket_mark(&self, row: &str, until: Until, now: Instant) -> Option<Mark> {
        let until = if self.masking { None } else { until };
        let mark = Mark {
            text: row.to_owned(),
            until,
        };
        (!row.trim().is_empty() && mark.live(now)).then_some(mark)
    }

    /// What a blanket over these marks must last: `Some(None)` while masking, the latest end of
    /// a live mark otherwise, `None` if nothing is masked.
    fn blanket_of<'a>(
        &self,
        marks: impl Iterator<Item = &'a Option<Mark>>,
        now: Instant,
    ) -> Option<Until> {
        if self.masking {
            return Some(None);
        }
        marks
            .flatten()
            .filter(|m| m.live(now))
            .filter_map(|m| m.until)
            .max()
            .map(Some)
    }

    fn old(&self, i: usize) -> Before<'_> {
        (self.rows.get(i), self.marks.get(i).and_then(Option::as_ref))
    }

    /// The marks of the new view `rows` (the old view is moved already).
    fn new_marks(
        &mut self,
        rows: &[String],
        alt: bool,
        pushed: usize,
        unmoved: Option<&(Vec<String>, Vec<Option<Mark>>)>,
        now: Instant,
    ) -> Vec<Option<Mark>> {
        if alt && !self.alt {
            // The main screen stays behind the alternate one: its marks wait for it.
            self.saved_main = Some(Saved {
                rows: self.rows.clone(),
                marks: std::mem::take(&mut self.marks),
                blanket: None,
            });
            return rows.iter().map(|r| self.derive(r, &[], now)).collect();
        }
        if !alt && self.alt {
            let Some(mut s) = self.saved_main.take() else {
                return rows.iter().map(|r| self.derive(r, &[], now)).collect();
            };
            if pushed > 0 && s.blanket.is_none() {
                // Rows scrolled before the alternate screen came: the positions moved.
                s.blanket = self.blanket_of(s.marks.iter(), now);
            }
            return match s.blanket {
                Some(until) => rows
                    .iter()
                    .map(|r| self.blanket_mark(r, until, now))
                    .collect(),
                None => rows
                    .iter()
                    .enumerate()
                    .map(|(i, r)| {
                        let before = (s.rows.get(i), s.marks.get(i).and_then(Option::as_ref));
                        self.derive(r, &[before], now)
                    })
                    .collect(),
            };
        }
        rows.iter()
            .enumerate()
            .map(|(i, r)| {
                let mut before = vec![self.old(i)];
                if let Some((ur, um)) = unmoved {
                    before.push((ur.get(i), um.get(i).and_then(Option::as_ref)));
                }
                self.derive(r, &before, now)
            })
            .collect()
    }

    /// More than [`MAX_MARKS`] marks: the hidden main screen's become a blanket (fail closed).
    fn limit_marks(&mut self, now: Instant) {
        #[cfg(test)]
        let max = self.max_marks;
        #[cfg(not(test))]
        let max = MAX_MARKS;
        let count = |m: &[Option<Mark>]| m.iter().flatten().filter(|m| m.live(now)).count();
        let saved = self.saved_main.as_ref().map_or(0, |s| count(&s.marks));
        if count(&self.marks) + saved <= max {
            return;
        }
        if let Some(s) = self.saved_main.take() {
            let blanket = s.blanket.or_else(|| self.blanket_of(s.marks.iter(), now));
            self.saved_main = Some(Saved {
                rows: s.rows,
                marks: Vec::new(),
                blanket,
            });
        }
        if count(&self.marks) > max {
            // More rows than the cap on one screen: every non-blank one (they are all bounded by
            // the screen's height anyway).
            if let Some(until) = self.blanket_of(self.marks.iter(), now) {
                self.marks = self
                    .rows
                    .iter()
                    .map(|r| self.blanket_mark(r, until, now))
                    .collect();
            }
        }
    }

    #[cfg(test)]
    fn set_max_marks(&mut self, n: usize) {
        self.max_marks = n;
    }

    // ------------------------------------------------------------------ output

    /// Output was fed to `conv`: take what scrolled off, follow the screen, maybe close.
    pub fn on_output(&mut self, conv: &mut TerminalConverter, now: Instant) -> Vec<Piece> {
        let mut out = Vec::new();
        self.last_output = Some(now);
        let scrolled = conv.take_scrolled();
        let rows = conv.row_texts();
        let wraps: Vec<bool> = (0..rows.len())
            .map(|i| u16::try_from(i).is_ok_and(|i| conv.row_wrapped(i)))
            .collect();
        let cursor = conv.cursor_position();
        let alt = conv.alternate_screen();
        let lost = usize::try_from(scrolled.lost).unwrap_or(usize::MAX);
        let pushed = lost.saturating_add(scrolled.rows.len());
        if self.mode == Mode::Line {
            // Pushed row `p` (0 = the old top row) was taken iff `p < taken`. The lost ones were
            // the first `lost`, the readable ones the rest. Each is masked by its old row's mark
            // (or as new, while masking).
            if lost > self.taken {
                self.mark_lost();
            }
            for (r, (text, wrapped)) in scrolled.rows.iter().enumerate() {
                let p = lost.saturating_add(r);
                if p >= self.taken {
                    let masked = self.derive(text, &[self.old(p)], now).is_some();
                    self.take_row(text, *wrapped, pos(p), masked, now, &mut out);
                }
            }
        }
        // The old view, moved up by what scrolled off. Rows that did not move (below a scroll
        // region) are compared with the unmoved view too.
        let unmoved = (pushed > 0).then(|| (self.rows.clone(), self.marks.clone()));
        let old_cursor = usize::from(self.cursor.0).saturating_sub(pushed);
        self.taken = self.taken.saturating_sub(pushed);
        let shift = pushed.min(self.rows.len());
        self.rows.drain(..shift);
        self.wraps.drain(..shift.min(self.wraps.len()));
        self.changed.drain(..shift.min(self.changed.len()));
        self.redraws.drain(..shift.min(self.redraws.len()));
        self.marks.drain(..shift.min(self.marks.len()));
        let by = pos(pushed);
        self.echo_row = self.echo_row.map(|r| r.saturating_sub(by));
        self.line_start = self.line_start.map(|r| r.saturating_sub(by));
        let mut burst = false;
        for (i, row) in rows.iter().enumerate() {
            let old = self.rows.get(i);
            if old == Some(row) {
                continue;
            }
            let redraw = old.is_some_and(|o| !o.trim().is_empty()) && i != usize::from(cursor.0);
            if redraw {
                burst |= self.count_redraw(i, now);
            }
        }
        if burst {
            self.last_burst = Some(now);
        }
        let to_screen = self.mode == Mode::Line && (alt || burst);
        if to_screen && alt {
            // The alternate screen hides what the main one shows above its cursor: what was not
            // taken yet is taken now, from the old view. (Redraws keep the rows on the screen:
            // the screen block has them.)
            self.take_until(old_cursor.min(self.rows.len()), now, &mut out);
        }
        let marks = self.new_marks(&rows, alt, pushed, unmoved.as_ref(), now);
        for (i, row) in rows.iter().enumerate() {
            if self.rows.get(i) == Some(row) {
                continue;
            }
            if let Some(t) = self.changed.get_mut(i) {
                *t = now;
            }
            if i < self.taken {
                // A row already taken shows something else: it is read again from there.
                self.taken = i;
            }
        }
        self.changed.resize(rows.len(), now);
        self.rows = rows;
        self.wraps = wraps;
        self.marks = marks;
        self.cursor = cursor;
        self.alt = alt;
        self.limit_marks(now);
        match self.mode {
            Mode::Line if to_screen => {
                // What was taken is closed; the rest belongs to the full-screen program.
                self.close(now, &mut out);
                self.mode = Mode::Screen;
                self.capture_screen(now);
            }
            Mode::Line => {
                self.settle(now, false, &mut out);
                let at = usize::from(cursor.0);
                let prompt = self
                    .rows
                    .get(at)
                    .is_some_and(|r| detect::is_prompt(r, cursor.1));
                if prompt && self.has_pending() {
                    self.settle(now, true, &mut out);
                    self.close(now, &mut out);
                }
            }
            Mode::Screen => {
                if !self.leave_screen(now, &mut out) {
                    self.capture_screen(now);
                }
            }
        }
        self.delta(&mut out);
        out
    }

    /// Time passed (no output): settle rows, close a quiet block, leave screen mode.
    pub fn tick(&mut self, now: Instant) -> Vec<Piece> {
        let mut out = Vec::new();
        match self.mode {
            Mode::Screen => {
                self.leave_screen(now, &mut out);
            }
            Mode::Line => {
                self.settle(now, false, &mut out);
                let quiet = self
                    .last_output
                    .is_some_and(|t| now.saturating_duration_since(t) >= QUIET_CLOSE);
                if quiet && self.has_pending() {
                    self.settle(now, true, &mut out);
                    self.close(now, &mut out);
                }
            }
        }
        self.delta(&mut out);
        out
    }

    /// The user sent input: the open block is closed (rows above the cursor taken), and if it
    /// was text, its lines are expected back as an echo, from the cursor's row on, and left out.
    pub fn user_input(&mut self, now: Instant, echo: Option<&str>) -> Vec<Piece> {
        let mut out = Vec::new();
        if self.mode == Mode::Line {
            self.settle(now, true, &mut out);
            self.close(now, &mut out);
        }
        self.status = StatusBlock::default();
        if let Some(text) = echo {
            // After what an earlier input still expects if nothing moved since (two messages sent
            // quickly); otherwise from the cursor's row on.
            let here = Some(i64::from(self.cursor.0));
            let stale = self
                .echo_since
                .is_some_and(|t| now.saturating_duration_since(t) > ECHO_FOR);
            if stale || self.echo.is_empty() || self.echo_row != here {
                self.echo.clear();
                self.echo_row = here;
            }
            for line in text.split('\n').map(str::trim).filter(|l| !l.is_empty()) {
                if self.echo.len() >= ECHO_MAX {
                    break;
                }
                self.echo.push_back(line.to_owned());
            }
            self.echo_looked = 0;
            self.echo_since = Some(now);
            if self.strip_typed {
                let mut lines = Vec::new();
                let mut bytes = 0;
                for line in text.split('\n').map(fold) {
                    if line.chars().count() < TYPED_MIN_CHARS {
                        continue;
                    }
                    bytes += line.len();
                    if bytes > TYPED_MAX_BYTES {
                        break;
                    }
                    lines.push(line);
                }
                if self.typed.len() >= TYPED_KEEP {
                    self.typed.pop_front();
                }
                self.typed.push_back(lines);
                self.typed_until = Some(now + ECHO_FOR);
            }
        }
        out
    }

    /// In the echo phase, the line is a line of a text sent or a wrapped piece of one
    /// ([`Self::set_strip_typed`]).
    fn is_typed(&self, line: &str, now: Instant) -> bool {
        if self.typed_until.is_none_or(|t| now > t) {
            return false;
        }
        let t = line.trim_start_matches(|c: char| c.is_whitespace() || TYPED_MARKS.contains(&c));
        let t = fold(t);
        if t.chars().count() < TYPED_MIN_CHARS {
            return false;
        }
        self.typed.iter().flatten().any(|l| wrap_piece(l, &t))
    }

    /// A line of the reply came: the echo phase of the texts sent is over.
    fn end_typed(&mut self) {
        self.typed.clear();
        self.typed_until = None;
    }

    /// Close the open block now, with every row above the cursor (a message of the user is on
    /// its way: what the CLI said before it comes before it). Expected echoes stay expected.
    pub fn close_block(&mut self, now: Instant) -> Vec<Piece> {
        let mut out = Vec::new();
        if self.mode == Mode::Line {
            self.settle(now, true, &mut out);
            self.close(now, &mut out);
        }
        out
    }

    /// Before the terminal is resized: [`Self::close_block`].
    pub fn before_resize(&mut self, now: Instant) -> Vec<Piece> {
        self.close_block(now)
    }

    /// After [`TerminalConverter::resize`] (and once at the start): what is on the screen above
    /// the cursor counts as taken (the rows were cut or padded, not new output). If anything was
    /// masked, every non-blank row is masked now, each until it changes.
    pub fn after_resize(&mut self, conv: &TerminalConverter, now: Instant) {
        self.rebase(conv, now);
    }

    /// The process ended: everything still on the screen is taken (the cursor row too) and the
    /// block closed; in screen mode the last screen is the block.
    pub fn finish(&mut self, now: Instant) -> Vec<Piece> {
        let mut out = Vec::new();
        match self.mode {
            Mode::Screen => self.screen_card(now, &mut out),
            Mode::Line => {
                let end = self
                    .rows
                    .iter()
                    .rposition(|r| !r.trim().is_empty())
                    .map_or(0, |i| i + 1);
                while self.taken < end {
                    let i = self.taken;
                    self.take_visible(i, self.wraps[i] && i + 1 < end, now, &mut out);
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

    /// The next moment [`Self::tick`] (or [`Self::prune_marks`]) has something to do, if any.
    pub fn next_deadline(&self) -> Option<Instant> {
        let mark = self.marks.iter().flatten().filter_map(|m| m.until).min();
        let mode = match self.mode {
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
        };
        [mode, mark].into_iter().flatten().min()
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

    fn capture_screen(&mut self, now: Instant) {
        let mut masked = false;
        self.screen = (0..self.rows.len())
            .map(|i| {
                if self.row_masked(i, now) {
                    masked = true;
                    String::new()
                } else {
                    self.rows[i].clone()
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
        self.screen_card(now, out);
        self.mode = Mode::Line;
        self.last_burst = None;
        self.redraws.clear();
        // What the screen shows above the cursor now was part of the program's screen.
        self.taken = usize::from(self.cursor.0).min(self.rows.len());
        self.changed.fill(now);
        true
    }

    /// The last full screen as one block, without the CLI's chrome ([`is_screen_chrome`]:
    /// spinner and status lines, rules, the empty input box, footers; 2026-12-14).
    fn screen_card(&mut self, now: Instant, out: &mut Vec<Piece>) {
        let mut status = StatusBlock::default();
        let text = self
            .screen
            .iter()
            .map(|r| r.trim_end())
            // Before the chrome filter: it has to see the status lines.
            .filter(|r| {
                !(self.strip_typed && (is_claude_spinner(r) || status.drops(r)))
                    && !is_screen_chrome(r)
            })
            .filter(|r| !self.is_typed(r, now))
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

    /// A new view as the base (nothing on it is new output; its positions are new).
    fn rebase(&mut self, conv: &TerminalConverter, now: Instant) {
        let saved = self.saved_main.as_ref().map(|s| s.marks.iter());
        let blanket = self.blanket_of(self.marks.iter().chain(saved.into_iter().flatten()), now);
        self.rows = conv.row_texts();
        self.wraps = (0..self.rows.len())
            .map(|i| u16::try_from(i).is_ok_and(|i| conv.row_wrapped(i)))
            .collect();
        self.marks = match blanket {
            Some(until) => self
                .rows
                .iter()
                .map(|r| self.blanket_mark(r, until, now))
                .collect(),
            None => vec![None; self.rows.len()],
        };
        if let Some(s) = &mut self.saved_main
            && let Some(until) = blanket.or(s.blanket)
        {
            s.blanket = Some(until);
            s.marks.clear();
        }
        self.changed = vec![now; self.rows.len()];
        self.redraws.clear();
        self.cursor = conv.cursor_position();
        self.alt = conv.alternate_screen();
        self.taken = usize::from(self.cursor.0).min(self.rows.len());
        self.partial.clear();
        self.partial_masked = false;
        self.line_start = None;
        self.line_rows = 0;
        self.echo_row = None;
    }

    /// Take the rows above the cursor in order: those that settled (or all, `force`).
    fn settle(&mut self, now: Instant, force: bool, out: &mut Vec<Piece>) {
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
            self.take_visible(i, self.wraps[i], now, out);
            self.taken += 1;
        }
    }

    /// Take every visible row up to `end` (exclusive).
    fn take_until(&mut self, end: usize, now: Instant, out: &mut Vec<Piece>) {
        while self.taken < end {
            let i = self.taken;
            self.take_visible(i, self.wraps.get(i).copied().unwrap_or(false), now, out);
            self.taken += 1;
        }
    }

    fn take_visible(&mut self, i: usize, wrapped: bool, now: Instant, out: &mut Vec<Piece>) {
        let text = self.rows[i].clone();
        let masked = self.row_masked(i, now);
        self.take_row(&text, wrapped, pos(i), masked, now, out);
    }

    /// One row into the line in progress; `at` is its position (for the echo).
    fn take_row(
        &mut self,
        text: &str,
        wrapped: bool,
        at: i64,
        masked: bool,
        now: Instant,
        out: &mut Vec<Piece>,
    ) {
        if self.line_start.is_none() {
            self.line_start = Some(at);
            self.line_rows = 0;
        }
        self.line_rows += 1;
        if masked && !text.trim().is_empty() {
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
        let start = self.line_start.take();
        let rows = std::mem::take(&mut self.line_rows);
        if std::mem::take(&mut self.partial_masked) {
            // A masked line is an empty line in a block marked `masked`.
            self.add_line("", true, out);
            return;
        }
        let line = line.trim_end();
        if line.trim().is_empty() {
            if self.strip_typed {
                self.status.drops(line);
            }
            self.add_line("", false, out);
            return;
        }
        if self.is_echo(line, start, rows, now)
            || self.is_typed(line, now)
            || is_noise(line)
            || only_prompt(line)
            || (self.strip_typed
                && (is_claude_spinner(line) || is_long_rule(line) || self.status.drops(line)))
        {
            return;
        }
        if line.chars().any(char::is_alphanumeric) {
            // The reply (not a border or a rule): what it repeats of the input is its own.
            self.end_typed();
        }
        self.add_line(line, false, out);
    }

    /// The line (starting on row `start`, `rows` rows long) is the expected echo of the user's
    /// input (and is consumed as such).
    fn is_echo(&mut self, line: &str, start: Option<i64>, rows: i64, now: Instant) -> bool {
        let expired = self
            .echo_since
            .is_some_and(|t| now.saturating_duration_since(t) > ECHO_FOR);
        if expired || self.echo_looked >= ECHO_LINES {
            self.echo.clear();
            self.echo_row = None;
        }
        if self.echo.is_empty() {
            return false;
        }
        // Only where the input was typed (and the rows right after it).
        if start.is_some() && start == self.echo_row {
            // The first expected line it echoes; the ones before it were not seen and are
            // dropped.
            if let Some(k) = self.echo.iter().position(|e| echoes(line, e)) {
                self.echo.drain(..=k);
                self.echo_looked = 0;
                self.echo_row = start.map(|s| s.saturating_add(rows));
                return true;
            }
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
        self.line_start = None;
        self.line_rows = 0;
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

/// Spaces folded, ends trimmed.
fn fold(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `piece` is the typed `line` (both folded) or a piece of it a CLI's wrapping makes: it starts
/// and ends where `line` does or at a space of it.
fn wrap_piece(line: &str, piece: &str) -> bool {
    line == piece
        || line.match_indices(piece).any(|(p, _)| {
            let end = p + piece.len();
            (p == 0 || line[..p].ends_with(' '))
                && (end == line.len() || line[end..].starts_with(' '))
        })
}

/// `line` ends with the expected input line, after nothing or a prompt (see the module docs).
fn echoes(line: &str, expected: &str) -> bool {
    line.strip_suffix(expected).is_some_and(|prefix| {
        if expected.chars().count() <= ECHO_SHORT {
            // `1` must not eat `Choose option 1`: only a bare prompt may come before it.
            return prefix
                .chars()
                .all(|c| c.is_whitespace() || PROMPT_CHARS.contains(&c));
        }
        let short = prefix.chars().count() <= ECHO_PREFIX;
        let separate = prefix.is_empty()
            || prefix.ends_with(|c: char| c.is_whitespace() || PROMPT_CHARS.contains(&c));
        short && separate
    })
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

/// Claude Code's own spinner frames: `· Combobulating…`, `* Combobulating…`,
/// `✳ Compacting conversation… (0s)`: one word (or `Compacting conversation`), an ellipsis and at
/// most a parenthesis. Used in an agent CLI's room only ([`Assembler::set_strip_typed`]): in a
/// shell room `* Loading…` may be a list item.
fn is_claude_spinner(line: &str) -> bool {
    let t = line.trim();
    let Some(first) = t.chars().next() else {
        return false;
    };
    if !matches!(first, '·' | '*' | '✳') || t.chars().count() > 80 {
        return false;
    }
    let Some(word) = t[first.len_utf8()..].strip_prefix(' ') else {
        return false;
    };
    let Some((verb, tail)) = word.split_once('…') else {
        return false;
    };
    let tail = tail.trim();
    (!verb.is_empty() && !verb.contains(' ') || verb == "Compacting conversation")
        && (tail.is_empty() || tail.starts_with('('))
}

/// A horizontal rule of an agent CLI's screen (`──────…`, at least 20): not a table border,
/// which has corners and joints.
fn is_long_rule(line: &str) -> bool {
    let t = line.trim();
    t.chars().count() >= 20 && t.chars().all(|c| matches!(c, '─' | '━' | '═'))
}

/// A line of a full-screen CLI's own UI, never part of what it answered (2026-12-14: a Claude
/// Code screen was posted whole): a spinner or status line ([`is_noise`], e.g.
/// `✻ Worked for 45s · done`), a rule only (`────`, `╭───╮`), the empty input box (`❯`,
/// `│ >   │`), and the footers of Claude Code and Codex (`⏵⏵ auto mode on (shift+tab to
/// cycle)`, `? for shortcuts`, `esc to interrupt`). Blank lines are kept (they separate text).
/// An agent CLI's status lines and blocks ([`StatusBlock`]) are left out separately, in an
/// agent CLI's room only ([`Assembler::set_strip_typed`]), so a shell or SSH room keeps them.
pub fn is_screen_chrome(line: &str) -> bool {
    let t = line.trim();
    if t.is_empty() {
        return false;
    }
    if is_noise(t) {
        return true;
    }
    let boxy = |c: char| ('\u{2500}'..='\u{257F}').contains(&c);
    // Rules and box edges only.
    if t.chars().all(|c| boxy(c) || c.is_whitespace()) {
        return true;
    }
    // The empty input box: its sides and a prompt, or nothing, between them.
    let inner = t.trim_matches(|c: char| boxy(c) || c.is_whitespace());
    if t.chars().next().is_some_and(boxy) && (inner.is_empty() || only_prompt(inner)) {
        return true;
    }
    if only_prompt(t) {
        return true;
    }
    let lower = t.to_lowercase();
    t.starts_with('⏵')
        || lower.contains("shift+tab to cycle")
        || lower == "? for shortcuts"
        || lower.contains("esc to interrupt")
}

/// The kinds of status line an agent CLI prints between its replies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    /// `Compacted while idle, before the prompt cache expired · …`, then the summary.
    Compacted,
    /// `Called agettalk 22 times · 7 failed (ctrl+o to expand)`.
    Tools,
    /// `← for agents · ? for shortcuts`, `⚠ 3 warnings · f2 to view`.
    Footer,
}

/// `line` as a CLI's status line (2026-12-21: posted as agent messages after a restart, since
/// they read as errors). Matched by the CLI's own wording and its place in the line, so prose
/// that says `failed` or `warning` is not one.
fn status_line(line: &str) -> Option<Status> {
    let lower = line.trim().to_lowercase();
    if lower
        .trim_start_matches(|c: char| !c.is_alphanumeric())
        .starts_with("compacted while idle, before")
    {
        return Some(Status::Compacted);
    }
    if lower.ends_with("(ctrl+o to expand)") {
        return Some(Status::Tools);
    }
    // `⎿ Tip: You haven't used the frontend-design plugin lately…` under the spinner, and the
    // tool result lines `⎿ Referenced file …`, `⎿ Read 20 lines`: lines under them that are
    // indented deeper go with them. A real error stays.
    if let Some(rest) = lower.strip_prefix('⎿') {
        if !is_cli_error(rest) {
            return Some(Status::Tools);
        }
    }
    if let Some(rest) = lower.strip_prefix('└') {
        if rest.trim_start().starts_with("tip:") {
            return Some(Status::Tools);
        }
    }
    // A footer's parts are set apart by `·` or a wide gap.
    let parts = || {
        lower
            .split('·')
            .flat_map(|p| p.split("  "))
            .map(str::trim)
            .filter(|p| !p.is_empty())
    };
    let shortcuts = parts().any(|p| p == "? for shortcuts" || p == "← for agents");
    let warnings = parts().last().is_some_and(|p| p == "f2 to view")
        && parts().any(|p| p.ends_with("warning") || p.ends_with("warnings"));
    (shortcuts || warnings).then_some(Status::Footer)
}

/// Follows lines in screen order and says which belong to a status block: a status line and,
/// for a compaction or tool summary, the lines indented deeper than it.
#[derive(Debug, Default)]
struct StatusBlock {
    /// The open block's kind and its first line's indent.
    open: Option<(Status, usize)>,
}

impl StatusBlock {
    fn drops(&mut self, line: &str) -> bool {
        let t = line.trim_start();
        if t.is_empty() {
            // A compaction summary has blank lines of its own.
            if !matches!(self.open, Some((Status::Compacted, _))) {
                self.open = None;
            }
            return false;
        }
        let indent = line.chars().count() - t.chars().count();
        if let Some(kind) = status_line(t) {
            // A footer has nothing under it; inside a block it does not end it.
            if kind != Status::Footer {
                self.open = Some((kind, indent));
            }
            return true;
        }
        let Some((_, head)) = self.open else {
            return false;
        };
        if indent <= head {
            self.open = None;
            return false;
        }
        // A real error under a status header is shown (it stays in the block: the lines after
        // it are still the block's).
        !is_cli_error(t)
    }
}

/// The agent CLIs' error lines that must reach the owner even when they show indented under a
/// status line (`API Error: 529 …`, `Invalid API key · Please run /login`, `Claude usage limit
/// reached`, a timeout). Lower-case words of the CLIs' messages, anywhere in the line.
const CLI_ERRORS: &[&str] = &[
    "api error",
    "invalid api key",
    "login required",
    "please run /login",
    "not logged in",
    "usage limit",
    "rate limit",
    "timed out",
    "timeout error",
    "request timeout",
    "api timeout",
    "etimedout",
    // A tool's failure under a `⎿` result line.
    "error:",
    "permission denied",
    "no such file",
    "command failed",
    "exit code",
];

fn is_cli_error(line: &str) -> bool {
    let lower = line.to_lowercase();
    CLI_ERRORS.iter().any(|e| lower.contains(e))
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
