//! The output side of a room's actor (design §6.1, §6.2; slice S8): the limits on what one room
//! may store, and the prompt candidates' bookkeeping (no repeats, stale when gone or answered).
//!
//! The text rules themselves are bridge-pty's (`assemble`, `detect`); this is what the daemon
//! adds around them. Nothing here writes to the child.

use std::time::{Duration, Instant};

use bridge_pty::detect::{Candidate, InteractionKind, display_width};

/// What one room may store of its output (`message.output`), on average and at once. Past it the
/// block is not stored: `stream.gap{droppedBytes, messageIds}` and the next stored block is
/// `truncated`.
pub const OUTPUT_BYTES_PER_SEC: u64 = 64 * 1024;
pub const OUTPUT_BYTES_BURST: u64 = 512 * 1024;
/// `message.output` events one room may store, on average and at once.
pub const OUTPUTS_PER_SEC: u64 = 8;
pub const OUTPUTS_BURST: u64 = 32;
/// `interaction.detected` events one room may store per minute (and at once). Past it a
/// candidate is not announced: `stream.gap{reason:"interaction_limit"}`.
pub const INTERACTIONS_PER_MIN: u64 = 12;
/// The screen is looked at for a new prompt once the output was quiet for this long (a prompt
/// shown already goes stale at once when its region changes).
pub const DETECT_SETTLE: Duration = Duration::from_millis(500);
/// At most this many ids of blocks that were not stored ride on one `stream.gap`.
pub const GAP_IDS: usize = 64;
/// After an answer was written: a change of the prompt's region within this time is `handled`,
/// none `unconfirmed` (S9, display only).
pub const ANSWER_WATCH: Duration = Duration::from_secs(5);
/// A yes/no answer is written in two steps (S9 review): its letter, then, only if the screen
/// shows the letter echoed right after the question (a line read up to Enter), its Enter. The
/// screen is judged this long after the letter's write at the earliest (room clock) ...
pub const CONFIRM_WINDOW: Duration = Duration::from_millis(250);
/// ... and at least this long after the last output since the letter was handed over (a CLI
/// that reads single keys has time to draw its next question) ...
pub const CONFIRM_QUIET: Duration = Duration::from_millis(100);
/// ... and no later than this after the letter's write (no output at all by then: no Enter).
pub const CONFIRM_MAX: Duration = Duration::from_secs(1);

/// The options of a prompt candidate the server can answer, with the bytes of each (S9). The
/// bytes are the server's, decided from what the screen shows, conservatively; where it is not
/// sure, the option is left out (none left: the phone offers typed text only).
///
/// * `yes_no`: only when the cursor stands right after the `(y/n)` question on its own row (a
///   line read up to Enter; cells, a wide character takes two): `y` + Enter, `n` + Enter. The
///   actor writes them in two steps, the Enter only after [`echo_shown`]. Elsewhere (a
///   full-screen program, the cursor on another row) none.
/// * `press_enter`: Enter.
/// * `menu`: the item's number alone (1-8), no Enter: a menu that does not take numbers ends
///   `unconfirmed`, and no extra Enter can reach whatever comes next. A menu is a candidate only
///   as the end of the screen with the cursor at or below its selected row
///   (`bridge_pty::detect`).
///
/// * `menu` without numbers (a cursor menu): the item the cursor stands on is Enter alone; any
///   other is the arrow key towards it as many times as items lie between (in the child's
///   cursor key mode now), then Enter. The arrows and the Enter are written in two steps: the
///   Enter only after [`selector_on`] (the screen shows the cursor on that item, the items
///   unchanged; else no Enter: `unconfirmed`).
///
/// A shell room has no candidates at all (the actor does not look for them there).
pub fn answer_bytes(
    c: &Candidate,
    rows: &[String],
    cursor: (u16, u16),
    application_cursor: bool,
) -> Vec<(String, String, Vec<u8>)> {
    let opt = |id: &str, bytes: &[u8]| {
        c.options
            .iter()
            .find(|o| o.id == id)
            .map(|o| (o.id.clone(), o.label.clone(), bytes.to_vec()))
    };
    match c.kind {
        InteractionKind::YesNo => {
            let at_cursor = cursor.0 >= c.rows.0
                && cursor.0 <= c.rows.1
                && rows.get(usize::from(cursor.0)).is_some_and(|row| {
                    let t = row.trim_end();
                    let asked = c.title.trim_start_matches('…');
                    !asked.is_empty()
                        && t.ends_with(asked)
                        && usize::from(cursor.1) >= display_width(t)
                });
            if !at_cursor {
                return Vec::new();
            }
            [opt("yes", b"y\r"), opt("no", b"n\r")]
                .into_iter()
                .flatten()
                .collect()
        }
        InteractionKind::PressEnter => opt("enter", b"\r").into_iter().collect(),
        InteractionKind::Menu => c
            .options
            .iter()
            .filter(|o| o.id.len() == 1 && matches!(o.id.as_bytes()[0], b'1'..=b'8'))
            .map(|o| {
                let mut bytes = o.id.as_bytes().to_vec();
                if o.id == "1" && o.label == CODEX_TRUST_LABEL {
                    bytes.push(b'\r');
                }
                (o.id.clone(), o.label.clone(), bytes)
            })
            .collect(),
        InteractionKind::CursorMenu { selected } => {
            let (up, down): (&[u8], &[u8]) = if application_cursor {
                (b"\x1bOA", b"\x1bOB")
            } else {
                (b"\x1b[A", b"\x1b[B")
            };
            c.options
                .iter()
                .enumerate()
                .map(|(k, o)| {
                    let (key, n) = if k >= selected {
                        (down, k - selected)
                    } else {
                        (up, selected - k)
                    };
                    let mut bytes = key.repeat(n);
                    bytes.push(b'\r');
                    (o.id.clone(), o.label.clone(), bytes)
                })
                .collect()
        }
    }
}

/// The first step of a two-step answer; its Enter follows only once the screen shows it took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TwoStep {
    /// A yes/no answer's letter (`y\r`, `n\r`): the Enter only after [`echo_shown`].
    Letter(u8),
    /// A cursor menu's arrows: `count` times up or down, then the Enter only after
    /// [`selector_on`].
    Arrows { up: bool, count: usize },
    /// Codex's folder trust screen: `1` only highlights "Trust and continue", the Enter only
    /// after [`trust_highlighted`].
    TrustNumber,
}

/// Item 1 of Codex's folder trust screen (0.175: the number highlights, Enter confirms). Only
/// this screen gets an Enter after its number: elsewhere a left-over Enter could approve the
/// next question.
const CODEX_TRUST_LABEL: &str = "Trust and continue";

/// How `bytes` (an answer's) are written in two steps. `None`: in one step (Enter alone, a menu
/// number).
pub(super) fn two_step(bytes: &[u8]) -> Option<TwoStep> {
    if let [letter, b'\r'] = bytes
        && letter.is_ascii_alphabetic()
    {
        return Some(TwoStep::Letter(*letter));
    }
    if bytes == b"1\r" {
        return Some(TwoStep::TrustNumber);
    }
    let keys = bytes.strip_suffix(b"\r")?;
    if keys.is_empty() || keys.len() % 3 != 0 {
        return None;
    }
    let first: [u8; 3] = keys[..3].try_into().ok()?;
    let up = match first {
        [0x1b, b'[' | b'O', b'A'] => true,
        [0x1b, b'[' | b'O', b'B'] => false,
        _ => return None,
    };
    keys.chunks(3)
        .all(|k| k == first)
        .then_some(TwoStep::Arrows {
            up,
            count: keys.len() / 3,
        })
}

/// Whether the screen, after the arrows of a cursor menu answer were written, shows the menu of
/// `before` (the question's region as it was, its rows trimmed) with the same items and the
/// selection cursor on item `target` now, in the same region (`region`, rows of `rows_now`).
/// Anything else (no menu, other items, the cursor elsewhere, the menu gone) is no Enter.
pub fn selector_on(
    before: &[String],
    region: (u16, u16),
    target: usize,
    rows_now: &[String],
) -> bool {
    let (a, b) = (usize::from(region.0), usize::from(region.1));
    let Some(now) = rows_now.get(a..=b) else {
        return false;
    };
    match (
        bridge_pty::detect::cursor_menu(before),
        bridge_pty::detect::cursor_menu(now),
    ) {
        (Some((top0, _, was)), Some((top1, sel, items))) => {
            top0 == top1 && was == items && sel == target
        }
        _ => false,
    }
}

/// Whether the question's region (`region`, rows of `rows_now`) still shows Codex's folder
/// trust screen with "1. Trust and continue" highlighted (the `›` in front of it). Anything else
/// (the screen gone, the highlight elsewhere) is no Enter.
pub(super) fn trust_highlighted(region: (u16, u16), rows_now: &[String]) -> bool {
    let (a, b) = (usize::from(region.0), usize::from(region.1));
    rows_now.get(a..=b).is_some_and(|rows| {
        rows.iter().any(|row| {
            row.trim()
                .strip_prefix('›')
                .and_then(|r| r.trim_start().strip_prefix("1. "))
                .is_some_and(|label| label.trim() == CODEX_TRUST_LABEL)
        })
    })
}

/// The item a cursor menu answer's arrows lead to from the menu shown in `before` (the
/// question's region): `None` when there is no such menu there or the arrows lead out of it.
pub(super) fn arrow_target(before: &[String], up: bool, count: usize) -> Option<usize> {
    let (_, sel, items) = bridge_pty::detect::cursor_menu(before)?;
    let t = if up {
        sel.checked_sub(count)?
    } else {
        sel.checked_add(count)?
    };
    (t < items.len()).then_some(t)
}

/// Whether the screen, after the letter of a yes/no answer was written, shows a line read up to
/// Enter that has the letter: the question's region as it was (`before`, its rows trimmed, from
/// row `region.0`), except that the cursor's row now ends with the letter right where the cursor
/// stood, and the cursor stands right after it. Anything else (the question gone, a new question
/// drawn, the cursor on another row, no echo) is a CLI that took the key alone or moved on: no
/// Enter (S9 review: a left-over Enter would answer the next question unsigned).
pub fn echo_shown(
    before: &[String],
    region: (u16, u16),
    cursor_before: (u16, u16),
    letter: u8,
    rows_now: &[String],
    cursor_now: (u16, u16),
) -> bool {
    if cursor_now != (cursor_before.0, cursor_before.1.saturating_add(1))
        || !(region.0..=region.1).contains(&cursor_before.0)
        || region.1.checked_sub(region.0).map(|d| usize::from(d) + 1) != Some(before.len())
    {
        return false;
    }
    before.iter().enumerate().all(|(k, was)| {
        let i = usize::from(region.0) + k;
        let Some(now) = rows_now.get(i).map(|r| r.trim_end()) else {
            return false;
        };
        if i != usize::from(cursor_before.0) {
            return now == was.trim_end();
        }
        let was = was.trim_end();
        let Some(pad) = usize::from(cursor_before.1).checked_sub(display_width(was)) else {
            return false;
        };
        let mut want = String::with_capacity(was.len() + pad + 1);
        want.push_str(was);
        want.extend(std::iter::repeat_n(' ', pad));
        want.push(char::from(letter));
        now == want
    })
}

/// A token bucket over bytes and events (room clock).
pub(super) struct Budget {
    bytes: f64,
    events: f64,
    at: Instant,
}

impl Budget {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            bytes: OUTPUT_BYTES_BURST as f64,
            events: OUTPUTS_BURST as f64,
            at: now,
        }
    }

    /// Whether a block of `len` bytes may be stored now (and count it if so).
    pub(super) fn take(&mut self, now: Instant, len: usize) -> bool {
        let dt = now.saturating_duration_since(self.at).as_secs_f64();
        if now > self.at {
            self.at = now;
        }
        self.bytes = (self.bytes + dt * OUTPUT_BYTES_PER_SEC as f64).min(OUTPUT_BYTES_BURST as f64);
        self.events = (self.events + dt * OUTPUTS_PER_SEC as f64).min(OUTPUTS_BURST as f64);
        let need = len.max(1) as f64;
        if self.bytes >= need && self.events >= 1.0 {
            self.bytes -= need;
            self.events -= 1.0;
            true
        } else {
            false
        }
    }
}

/// A token bucket over prompt candidates: [`INTERACTIONS_PER_MIN`] a minute, as many at once.
pub(super) struct PromptBudget {
    tokens: f64,
    at: Instant,
}

impl PromptBudget {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            tokens: INTERACTIONS_PER_MIN as f64,
            at: now,
        }
    }

    pub(super) fn take(&mut self, now: Instant) -> bool {
        let dt = now.saturating_duration_since(self.at).as_secs_f64();
        if now > self.at {
            self.at = now;
        }
        let max = INTERACTIONS_PER_MIN as f64;
        self.tokens = (self.tokens + dt * max / 60.0).min(max);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// `sha256:<hex>` of the screen region `[first, last]` (`rows` as the converter gives them) and
/// the room's input count `epoch` (one more for every input written): what a later answer is
/// checked against (S9: stale when the region changed or input came in between). The same text
/// asked again after an input has another digest.
pub fn region_digest(rows: &[String], first: u16, last: u16, epoch: u64) -> String {
    let (a, b) = (usize::from(first), usize::from(last));
    let mut data = format!("{epoch}:{first}:{last}\n").into_bytes();
    for r in rows
        .get(a..=b.min(rows.len().saturating_sub(1)))
        .unwrap_or(&[])
    {
        data.extend_from_slice(r.trim_end().as_bytes());
        data.push(b'\n');
    }
    let d = bridge_security::rng::sha256(&data);
    let mut s = String::with_capacity(7 + 64);
    s.push_str("sha256:");
    for b in d {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// What changed about the prompt on the screen.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct PromptChange {
    /// The request that is no longer on the screen.
    pub(super) stale: Option<String>,
    /// A new request: its id, the candidate and its region digest.
    pub(super) new: Option<(String, Candidate, String)>,
}

struct Shown {
    id: String,
    digest: String,
    rows: (u16, u16),
    /// It went out (`interaction.detected`); one over the limit did not, and never goes stale.
    announced: bool,
    /// The server can answer it (its card has options): no chat text is written while it is
    /// shown ([`Prompts::holds_text`]).
    holds_text: bool,
}

/// The prompt candidate shown now (at most one per room). The same region (same digest) is
/// never reported twice in a row; a changed or vanished one is stale, and so is the one shown
/// when input is written (the same text asked again is a new request).
#[derive(Default)]
pub(super) struct Prompts {
    current: Option<Shown>,
}

impl Prompts {
    /// The screen was looked at: `found` is what is there now (with its digest).
    pub(super) fn seen(
        &mut self,
        found: Option<(Candidate, String)>,
        new_id: impl FnOnce() -> String,
    ) -> PromptChange {
        let mut change = PromptChange::default();
        match (found, self.current.take()) {
            (Some((_, digest)), Some(s)) if s.digest == digest => {
                // Still the same prompt: nothing new.
                self.current = Some(s);
            }
            (found, previous) => {
                change.stale = previous.filter(|s| s.announced).map(|s| s.id);
                if let Some((c, digest)) = found {
                    let id = new_id();
                    self.current = Some(Shown {
                        id: id.clone(),
                        digest: digest.clone(),
                        rows: c.rows,
                        announced: true,
                        holds_text: false,
                    });
                    change.new = Some((id, c, digest));
                }
            }
        }
        change
    }

    /// The new prompt was not announced (over the room's limit): it is not reported again while
    /// it stays, and never reported stale.
    pub(super) fn unannounced(&mut self) {
        if let Some(s) = &mut self.current {
            s.announced = false;
        }
    }

    /// The announced prompt shown now: its id and digest (what an answer is checked against).
    pub(super) fn current(&self) -> Option<(String, String)> {
        self.current
            .as_ref()
            .filter(|s| s.announced)
            .map(|s| (s.id.clone(), s.digest.clone()))
    }

    /// An answer to the prompt shown now is written (S9): it ends without going stale, and its
    /// region is returned (to watch it). `None`: `id` is not the prompt shown now (nothing ends).
    pub(super) fn answered(&mut self, id: &str) -> Option<(u16, u16)> {
        if self
            .current
            .as_ref()
            .is_some_and(|s| s.announced && s.id == id)
        {
            return self.current.take().map(|s| s.rows);
        }
        None
    }

    /// Whether a prompt is shown.
    pub(super) fn shown(&self) -> bool {
        self.current.is_some()
    }

    /// The prompt shown now has answers the server made (a menu, `Press Enter`, a yes/no at the
    /// cursor): set right after it was seen.
    pub(super) fn set_holds_text(&mut self, holds: bool) {
        if let Some(s) = &mut self.current {
            s.holds_text = holds;
        }
    }

    /// SEC-PROC-12: a chat text must not be typed into the prompt shown now (its Enter would
    /// choose a menu's default item). Announced or not: one over the limit is on the screen too.
    pub(super) fn holds_text(&self) -> bool {
        self.current.as_ref().is_some_and(|s| s.holds_text)
    }

    /// The screen changed: the prompt shown is stale at once (no quiet needed, a spinner
    /// elsewhere does not hold it up) if `digest` of its region is another now.
    pub(super) fn recheck(&mut self, digest: impl FnOnce(u16, u16) -> String) -> Option<String> {
        let s = self.current.as_ref()?;
        if digest(s.rows.0, s.rows.1) == s.digest {
            return None;
        }
        self.end()
    }

    /// Input is written to the child: the prompt shown is used up (stale); the same text asked
    /// again is a new request.
    pub(super) fn consume(&mut self) -> Option<String> {
        self.end()
    }

    /// The process ended: the prompt shown, if any, is stale.
    pub(super) fn end(&mut self) -> Option<String> {
        self.current.take().filter(|s| s.announced).map(|s| s.id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bridge_pty::detect::InteractionKind;

    fn cand(title: &str) -> Candidate {
        Candidate {
            kind: InteractionKind::YesNo,
            title: title.into(),
            excerpt: title.into(),
            options: vec![],
            rows: (0, 0),
        }
    }

    #[test]
    fn the_budget_refills_with_time() {
        let t0 = Instant::now();
        let mut b = Budget::new(t0);
        assert!(b.take(t0, OUTPUT_BYTES_BURST as usize));
        assert!(!b.take(t0, 1), "empty");
        assert!(b.take(t0 + Duration::from_secs(1), 60 * 1024));
        // The count too: at most the burst of events at once.
        let mut b = Budget::new(t0);
        for _ in 0..OUTPUTS_BURST {
            assert!(b.take(t0, 1));
        }
        assert!(!b.take(t0, 1));
        assert!(b.take(t0 + Duration::from_millis(200), 1));
    }

    /// T1: the byte limit alone (few, large blocks) stops a block while events are left.
    #[test]
    fn the_byte_limit_alone_stops_a_block() {
        let t0 = Instant::now();
        let mut b = Budget::new(t0);
        let block = 32 * 1024;
        for _ in 0..(OUTPUT_BYTES_BURST as usize / block) {
            assert!(b.take(t0, block));
        }
        // 16 events used of 32: still refused, for the bytes.
        assert!(!b.take(t0, block));
        assert!(!b.take(t0 + Duration::from_millis(100), block));
        // Six tenths of a second refill more than 32 KiB.
        assert!(b.take(t0 + Duration::from_millis(600), block));
    }

    #[test]
    fn the_prompt_budget_is_twelve_a_minute() {
        let t0 = Instant::now();
        let mut b = PromptBudget::new(t0);
        for _ in 0..INTERACTIONS_PER_MIN {
            assert!(b.take(t0));
        }
        assert!(!b.take(t0));
        assert!(!b.take(t0 + Duration::from_secs(4)));
        assert!(b.take(t0 + Duration::from_secs(6)));
    }

    #[test]
    fn a_prompt_is_reported_once_and_goes_stale() {
        let mut p = Prompts::default();
        let mut n = 0;
        let mut id = || {
            n += 1;
            format!("int-{n}")
        };
        let c = p.seen(Some((cand("a"), "d1".into())), &mut id);
        assert_eq!(c.new.as_ref().map(|x| x.0.as_str()), Some("int-1"));
        assert_eq!(c.stale, None);
        // The same region again: nothing.
        assert_eq!(
            p.seen(Some((cand("a"), "d1".into())), &mut id),
            PromptChange::default()
        );
        // Another one: the first is stale, the second new.
        let c = p.seen(Some((cand("b"), "d2".into())), &mut id);
        assert_eq!(c.stale.as_deref(), Some("int-1"));
        assert_eq!(c.new.as_ref().map(|x| x.0.as_str()), Some("int-2"));
        // Gone from the screen: stale.
        let c = p.seen(None, &mut id);
        assert_eq!((c.stale.as_deref(), c.new.is_none()), (Some("int-2"), true));
        assert_eq!(p.seen(None, &mut id), PromptChange::default());
        p.seen(Some((cand("c"), "d3".into())), &mut id);
        assert_eq!(p.end().as_deref(), Some("int-3"));
        assert_eq!(p.end(), None);
    }

    /// D3: input used the prompt up: the same region asked again is a new request; a change of
    /// the region is stale at once; one over the limit is never stale.
    #[test]
    fn input_uses_a_prompt_up() {
        let mut p = Prompts::default();
        let mut n = 0;
        let mut id = || {
            n += 1;
            format!("int-{n}")
        };
        p.seen(Some((cand("a"), "d1".into())), &mut id);
        assert_eq!(p.consume().as_deref(), Some("int-1"));
        assert!(!p.shown());
        let c = p.seen(Some((cand("a"), "d1".into())), &mut id);
        assert_eq!(c.new.as_ref().map(|x| x.0.as_str()), Some("int-2"));
        assert_eq!(c.stale, None);
        assert_eq!(p.recheck(|_, _| "d1".into()), None);
        assert_eq!(p.recheck(|_, _| "other".into()).as_deref(), Some("int-2"));
        p.seen(Some((cand("b"), "d2".into())), &mut id);
        p.unannounced();
        assert_eq!(
            p.seen(Some((cand("b"), "d2".into())), &mut id),
            PromptChange::default()
        );
        assert_eq!(p.recheck(|_, _| "gone".into()), None);
        assert!(!p.shown());
    }

    /// S9: an answer ends the prompt without a stale; only the prompt shown now.
    #[test]
    fn an_answer_ends_only_the_prompt_shown() {
        let mut p = Prompts::default();
        let mut n = 0;
        let mut id = || {
            n += 1;
            format!("int-{n}")
        };
        p.seen(Some((cand("a"), "d1".into())), &mut id);
        assert_eq!(p.current(), Some(("int-1".into(), "d1".into())));
        assert_eq!(p.answered("int-0"), None);
        assert!(p.shown());
        assert_eq!(p.answered("int-1"), Some((0, 0)));
        assert_eq!((p.current(), p.end()), (None, None));
        p.seen(Some((cand("b"), "d2".into())), &mut id);
        p.unannounced();
        assert_eq!((p.current(), p.answered("int-2")), (None, None));
    }

    /// S9: the server's bytes per kind; a yes/no away from the cursor has none.
    #[test]
    fn answers_are_mapped_conservatively() {
        use bridge_pty::detect::detect;
        let rows = |lines: &[&str]| -> Vec<String> {
            let mut v: Vec<String> = lines.iter().map(|s| (*s).to_owned()).collect();
            v.resize(6, String::new());
            v
        };
        let blank = |_: usize| false;
        let map = |r: &[String], cur: (u16, u16)| {
            let c = detect(r, cur, &blank).expect("a candidate");
            answer_bytes(&c, r, cur, false)
                .into_iter()
                .map(|(id, _, b)| (id, b))
                .collect::<Vec<_>>()
        };
        let r = rows(&["work", "Overwrite a.txt? [y/N] "]);
        assert_eq!(
            map(&r, (1, 23)),
            [
                ("yes".to_string(), b"y\r".to_vec()),
                ("no".to_string(), b"n\r".to_vec())
            ]
        );
        // The cursor not after the question (on the row below, or before its end): none.
        assert!(map(&r, (2, 0)).is_empty());
        assert!(map(&r, (1, 3)).is_empty());
        let r = rows(&["Press Enter to continue"]);
        assert_eq!(map(&r, (0, 23)), [("enter".to_string(), b"\r".to_vec())]);
        let r = rows(&["Pick one", "❯ 1. Yes", "  2. No, and tell me"]);
        assert_eq!(
            map(&r, (1, 0)),
            [
                ("1".to_string(), b"1".to_vec()),
                ("2".to_string(), b"2".to_vec())
            ]
        );
    }

    /// S9 review [8]: the cursor is compared in cells (a wide character takes two); [4]: a menu
    /// left in earlier output is no candidate, so it has no options to answer.
    #[test]
    fn widths_are_cells_and_an_old_menu_is_no_candidate() {
        use bridge_pty::detect::detect;
        let blank = |_: usize| false;
        let mut r: Vec<String> = vec!["덮어쓸까요? [y/N] ".into()];
        r.resize(4, String::new());
        let c = detect(&r, (0, 18), &blank).expect("a candidate");
        assert_eq!(
            answer_bytes(&c, &r, (0, 18), false).len(),
            2,
            "after it, in cells"
        );
        // Inside the question in cells, though past it in characters (12 characters).
        assert!(answer_bytes(&c, &r, (0, 13), false).is_empty());
        let mut r: Vec<String> = ["Pick", "❯ 1. Yes", "  2. No", "picked 1", "$ "]
            .map(String::from)
            .to_vec();
        r.resize(8, String::new());
        assert_eq!(detect(&r, (4, 2), &blank), None);
    }

    /// S9 review [1]: the Enter of a yes/no answer only for a line read up to Enter: the
    /// question as it was, the letter echoed where the cursor stood, the cursor right after it.
    #[test]
    fn the_enter_needs_the_echo_on_the_question_row() {
        let before: Vec<String> = ["work", "Overwrite a.txt? [y/N]"]
            .map(String::from)
            .to_vec();
        let screen = |lines: &[&str]| -> Vec<String> {
            let mut v: Vec<String> = lines.iter().map(|s| (*s).to_owned()).collect();
            v.resize(6, String::new());
            v
        };
        let seen =
            |now: &[String], cur: (u16, u16)| echo_shown(&before, (0, 1), (1, 23), b'y', now, cur);
        // A line editor: echoed after the space, the cursor right behind.
        let echoed = screen(&["work", "Overwrite a.txt? [y/N] y"]);
        assert!(seen(&echoed, (1, 24)));
        // The cursor moved on (a raw CLI that took the key and printed a newline): no Enter.
        assert!(!seen(&echoed, (2, 0)));
        // A new question right away (raw CLI): no Enter.
        let next = screen(&["work", "Overwrite a.txt? [y/N] y", "Delete b.txt? [Y/n] "]);
        assert!(!seen(&next, (2, 20)));
        // No echo, another letter, the question redrawn or gone, a row above changed.
        assert!(!seen(&screen(&["work", "Overwrite a.txt? [y/N]"]), (1, 23)));
        assert!(!seen(
            &screen(&["work", "Overwrite a.txt? [y/N] n"]),
            (1, 24)
        ));
        assert!(!seen(&screen(&["work", "Delete b.txt? [Y/n] y"]), (1, 24)));
        assert!(!seen(&screen(&["work", ""]), (1, 24)));
        assert!(!seen(
            &screen(&["other", "Overwrite a.txt? [y/N] y"]),
            (1, 24)
        ));
        // A wide question: the pad is counted in cells.
        let before = vec!["덮어쓸까요? [y/N]".to_owned()];
        let now = screen(&["덮어쓸까요? [y/N] y"]);
        assert!(echo_shown(&before, (0, 0), (0, 18), b'y', &now, (0, 19)));
        assert!(!echo_shown(&before, (0, 0), (0, 13), b'y', &now, (0, 14)));
        // Two-step bytes: a letter and Enter only.
        assert_eq!(two_step(b"y\r"), Some(TwoStep::Letter(b'y')));
        assert_eq!(two_step(b"\r"), None);
        assert_eq!(two_step(b"1"), None);
        assert_eq!(two_step(b"yes\r"), None);
    }

    /// Codex's folder trust screen: item 1 is `1` then a checked Enter; item 2 and every other
    /// numbered menu stay the number alone.
    #[test]
    fn codex_trust_screen_gets_an_enter_after_its_number() {
        use bridge_pty::detect::detect;
        let blank = |_: usize| false;
        let screen = |lines: &[&str]| -> Vec<String> {
            let mut v: Vec<String> = lines.iter().map(|s| (*s).to_owned()).collect();
            v.resize(10, String::new());
            v
        };
        let r = screen(&[
            "  Folder access",
            "",
            "› 1. Trust and continue",
            "  2. Quit",
            "",
            "  enter continue · esc quit",
        ]);
        let c = detect(&r, (9, 0), &blank).expect("a candidate");
        let b: Vec<_> = answer_bytes(&c, &r, (9, 0), false)
            .into_iter()
            .map(|(_, _, b)| b)
            .collect();
        assert_eq!(b, [b"1\r".to_vec(), b"2".to_vec()]);
        assert_eq!(two_step(&b[0]), Some(TwoStep::TrustNumber));
        assert!(trust_highlighted(c.rows, &r));
        let moved = screen(&["  Folder access", "", "  1. Trust and continue", "› 2. Quit"]);
        assert!(!trust_highlighted(c.rows, &moved));
        assert!(!trust_highlighted(c.rows, &screen(&["> ready"])));
        let other = screen(&["› 1. Yes", "  2. No", "", "  enter continue"]);
        let c = detect(&other, (9, 0), &blank).expect("a candidate");
        for (_, _, bytes) in answer_bytes(&c, &other, (9, 0), false) {
            assert_eq!(two_step(&bytes), None);
        }
    }

    /// A cursor menu (no numbers): the selected item is Enter alone, another one the arrows
    /// towards it (in the cursor key mode) and Enter, written in two steps; the Enter only once
    /// the menu shows its cursor on the chosen item with the same items.
    #[test]
    fn a_cursor_menu_is_answered_with_arrows_then_a_checked_enter() {
        use bridge_pty::detect::detect;
        let blank = |_: usize| false;
        let screen = |lines: &[&str]| -> Vec<String> {
            let mut v: Vec<String> = lines.iter().map(|s| (*s).to_owned()).collect();
            v.resize(10, String::new());
            v
        };
        let r = screen(&[
            " Security guide",
            "",
            " ❯ No, exit",
            "   Yes, I trust this folder",
            "",
            " Enter to confirm · Esc to cancel",
        ]);
        let c = detect(&r, (6, 0), &blank).expect("a candidate");
        let map = |app: bool| {
            answer_bytes(&c, &r, (6, 0), app)
                .into_iter()
                .map(|(id, _, b)| (id, b))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            map(false),
            [
                ("1".to_string(), b"\r".to_vec()),
                ("2".to_string(), b"\x1b[B\r".to_vec())
            ]
        );
        assert_eq!(map(true)[1].1, b"\x1bOB\r".to_vec());
        // Up from the third of three, twice.
        let r3 = screen(&["Pick", "  a", "  b", "› c"]);
        let c3 = detect(&r3, (4, 0), &blank).expect("a candidate");
        let b = answer_bytes(&c3, &r3, (4, 0), false);
        assert_eq!(b[0].2, b"\x1b[A\x1b[A\r".to_vec());
        assert_eq!(
            two_step(&b[0].2),
            Some(TwoStep::Arrows { up: true, count: 2 })
        );
        assert_eq!(
            two_step(b"\x1bOB\r"),
            Some(TwoStep::Arrows {
                up: false,
                count: 1
            })
        );
        // Mixed or other keys, or no Enter: one step (never written by the server anyway).
        assert_eq!(two_step(b"\x1b[A\x1b[B\r"), None);
        assert_eq!(two_step(b"\x1b[C\r"), None);
        assert_eq!(two_step(b"\x1b[B"), None);
        // Where the arrows lead, from the region as it was.
        let region = (0u16, 5u16);
        let before = region_texts(&r, region);
        assert_eq!(arrow_target(&before, false, 1), Some(1));
        assert_eq!(arrow_target(&before, false, 2), None);
        assert_eq!(arrow_target(&before, true, 1), None);
        // The cursor moved to the chosen item: Enter. Not moved, other items, gone: none.
        let moved = screen(&[
            " Security guide",
            "",
            "   No, exit",
            " ❯ Yes, I trust this folder",
            "",
            " Enter to confirm · Esc to cancel",
        ]);
        assert!(selector_on(&before, region, 1, &moved));
        assert!(!selector_on(&before, region, 1, &r));
        let other = screen(&[
            " Security guide",
            "",
            "   No, exit",
            " ❯ Yes, delete everything",
            "",
            " Enter to confirm · Esc to cancel",
        ]);
        assert!(!selector_on(&before, region, 1, &other));
        assert!(!selector_on(
            &before,
            region,
            1,
            &screen(&["Welcome", "> "])
        ));
    }

    fn region_texts(rows: &[String], r: (u16, u16)) -> Vec<String> {
        rows[usize::from(r.0)..=usize::from(r.1)]
            .iter()
            .map(|t| t.trim_end().to_owned())
            .collect()
    }

    #[test]
    fn the_digest_covers_the_region_and_the_input_count() {
        let rows: Vec<String> = ["x", "Continue? (y/n)", "  "].map(String::from).to_vec();
        let a = region_digest(&rows, 1, 1, 0);
        assert!(a.starts_with("sha256:") && a.len() == 71);
        let mut other = rows.clone();
        other[0] = "changed above".into();
        assert_eq!(region_digest(&other, 1, 1, 0), a);
        assert_ne!(region_digest(&rows, 1, 1, 1), a, "after an input");
        other[1] = "Continue? [y/N]".into();
        assert_ne!(region_digest(&other, 1, 1, 0), a);
        // Out of range: no panic.
        let _ = region_digest(&rows, 5, 9, 0);
    }
}
