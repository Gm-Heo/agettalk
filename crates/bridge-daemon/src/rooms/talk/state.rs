//! A lane's estimated activity for `participant.state` (design §5). Estimates only: `idle` is
//! "the prompt came back and 1.5 s were quiet", never "done"; `no_reply` is "nothing came 120 s
//! after the input was written", whatever the cause. Limits and logins are guessed from the
//! closed output block after the last write (`bridge_pty::signals`) and never take the agent out
//! of routing.
//!
//! "The prompt came back" is approximated by the room's own `quiet` (no output for
//! `QUIET_AFTER`) after output was seen: the PTY layer has no prompt detector for every CLI.
//!
//! **A lane with a tied session log** (`ReplyMark::Bound`, design `ai-cli-rooms.md` §6.1a) does
//! not settle on the quiet: its log's turn end does ([`LaneTrack::turn_end`]), once every
//! write since it last settled has had one. Two writes the CLI answers in one turn leave one
//! open: then a turn end and [`TURN_END_QUIET`] of quiet settle it. A log that never shows the
//! turn end (a missed line, a CLI that wrote none) does not hold the lane forever: after output
//! and [`BOUND_QUIET_FALLBACK`] with no output at all (log or screen) it settles too.
//!
//! **The relay's timers** (design §6.1): a lane whose turn is not over lets its folder go after
//! [`STALL`] without progress (no output since the write or the last output: `Stalled`) and
//! [`HARD_CAP`] after the write at the latest (`Timeout`); `NoReply` lets it go too. An open
//! interaction card of the lane pauses only the `Stalled` and `NoReply` clocks
//! ([`LaneTrack::pause`]: the lane waits for its owner, not for itself); the quiet still settles
//! it and [`HARD_CAP`] still runs, so a card left open never holds the folder for good.

use std::time::{Duration, Instant};

use bridge_pty::signals::{AdapterKindHint, SignalKind, detect_signal};

use super::{MAX_EXCERPT_BYTES, excerpt};

/// Quiet time after the prompt came back before a lane counts as `idle`.
pub(crate) const IDLE_QUIET: Duration = Duration::from_millis(1500);
/// No output this long after a write: `no_reply`.
pub(crate) const NO_REPLY: Duration = Duration::from_secs(120);
/// A lane whose turn is not over and that showed no progress (output) this long lets its folder
/// go (`relay.step{skipped, reason:"stalled"}`).
pub(crate) const STALL: Duration = Duration::from_secs(30 * 60);
/// A lane's turn lets its folder go this long after the write at the latest
/// (`relay.step{skipped, reason:"timeout"}`).
pub(crate) const HARD_CAP: Duration = Duration::from_secs(4 * 60 * 60);
/// A lane with a tied log that saw a turn end while another write is still open (the CLI took
/// both in one turn) settles after this much quiet.
pub(crate) const TURN_END_QUIET: Duration = Duration::from_secs(10);
/// A lane with a tied log whose turn end never came settles after output and this long with no
/// output at all (no log reply, no screen change).
pub(crate) const BOUND_QUIET_FALLBACK: Duration = Duration::from_secs(60);
/// After a secret message is written to a lane, a limit or login guess from the lane's output
/// shows no excerpt until the lane next settles (`idle`: the CLI is done with that input, its
/// echo included), and at most this long: the CLI may echo the secret, and a secret is never
/// kept as the echo to strip. The cap only ends a hold whose lane never settles (a CLI that
/// keeps printing, or prints nothing: `no_reply` comes at the same time).
pub(crate) const SECRET_EXCERPT_MAX_HOLD: Duration = Duration::from_secs(120);

/// What a lane is doing, as far as the server can tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Activity {
    /// Nothing written since it became active.
    Idle,
    /// Input written, waiting for output or for the quiet.
    Running,
    /// Output came, then the quiet (an estimate), or its log's turn end.
    Settled,
    /// Nothing came [`NO_REPLY`] after the write.
    NoReply,
}

/// The estimated limit or login prompt of the last block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Guess {
    pub(crate) login: bool,
    pub(crate) excerpt: String,
}

/// One running lane's activity.
#[derive(Debug, Clone)]
pub(crate) struct LaneTrack {
    pub(crate) activity: Activity,
    written_at: Option<Instant>,
    output_at: Option<Instant>,
    quiet_at: Option<Instant>,
    /// The last write or output ([`STALL`]).
    progress_at: Option<Instant>,
    /// The write plus [`HARD_CAP`].
    cap_at: Option<Instant>,
    /// The text last written (for the echo check of the signal), never a secret's: only its
    /// last `bridge_pty::signals::MAX_WINDOW_BYTES`, all the check looks at (the caller cuts).
    echo: Option<String>,
    /// A secret was written and the lane has not settled since: a guess shows no excerpt until
    /// then, or until this time at the latest ([`SECRET_EXCERPT_MAX_HOLD`] after the write).
    secret_until: Option<Instant>,
    pub(crate) guess: Option<Guess>,
    /// Unix ms of the last change shown.
    pub(crate) since_ms: u64,
    /// A session log is tied: its turn ends settle the lane, the quiet does not.
    bound: bool,
    /// Writes since the lane last settled that its log has not shown a turn end for.
    turns_open: u32,
    /// A turn end came while another write was still open ([`TURN_END_QUIET`]).
    turn_ended_at: Option<Instant>,
    /// This turn's folder was let go already (`NoReply`, `Stalled`, `Timeout`): the timers do
    /// not fire again until the next write.
    released: bool,
    /// An interaction card of the lane is open: the `Stalled` and `NoReply` clocks wait
    /// ([`Self::pause`]).
    paused: bool,
    last_tick: Option<Instant>,
}

/// What [`LaneTrack::tick`] changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tick {
    Nothing,
    /// Became [`Activity::Settled`]: its folder may go to the next lane.
    Settled,
    /// Became [`Activity::NoReply`]: its folder goes to the next lane too.
    NoReply,
    /// No progress for [`STALL`]: its folder goes on (the lane still shows `running`).
    Stalled,
    /// [`HARD_CAP`] after the write: its folder goes on (the lane still shows `running`).
    Timeout,
}

impl LaneTrack {
    pub(crate) fn new(now_ms: u64) -> Self {
        Self {
            activity: Activity::Idle,
            written_at: None,
            output_at: None,
            quiet_at: None,
            progress_at: None,
            cap_at: None,
            echo: None,
            secret_until: None,
            guess: None,
            since_ms: now_ms,
            bound: false,
            turns_open: 0,
            turn_ended_at: None,
            released: false,
            paused: false,
            last_tick: None,
        }
    }

    /// The input was written to the child (`message.delivery{sent}`).
    pub(crate) fn written(&mut self, now: Instant, now_ms: u64, echo: Option<String>) {
        self.activity = Activity::Running;
        self.written_at = Some(now);
        self.output_at = None;
        self.quiet_at = None;
        self.progress_at = Some(now);
        self.cap_at = Some(now + HARD_CAP);
        self.echo = echo;
        self.since_ms = now_ms;
        self.turns_open = self.turns_open.saturating_add(1);
        self.released = false;
    }

    /// A secret message was written: no echo is kept, and guesses show no excerpt until the
    /// lane next settles ([`Self::tick`]), at most [`SECRET_EXCERPT_MAX_HOLD`]. A later write
    /// does not end the hold (the settle after it does: the CLI went through both).
    pub(crate) fn written_secret(&mut self, now: Instant, now_ms: u64) {
        self.written(now, now_ms, None);
        self.secret_until = Some(now + SECRET_EXCERPT_MAX_HOLD);
    }

    /// The emergency lock or a history lock: the kept echo text goes.
    pub(crate) fn forget_echo(&mut self) {
        self.echo = None;
    }

    /// Output (a delta, a block, a screen change) came.
    pub(crate) fn output(&mut self, now: Instant) {
        self.output_at = Some(now);
        self.progress_at = Some(now);
        self.quiet_at = None;
        if self.activity == Activity::NoReply {
            self.activity = Activity::Running;
        }
    }

    /// The room went quiet.
    pub(crate) fn quiet(&mut self, now: Instant) {
        if self.output_at.is_some() {
            self.quiet_at = Some(now);
        }
    }

    /// A session log is tied (`true`) or no longer followed (`false`).
    pub(crate) fn bind(&mut self, on: bool) {
        self.bound = on;
        if !on {
            self.turn_ended_at = None;
        }
    }

    /// An interaction card of the lane is open (`true`) or none is: while one is, the
    /// [`STALL`] and [`NO_REPLY`] clocks stand still (they go on from where they were once it
    /// closes), and so do the quiet references: the quiet never settles a lane with a card
    /// open (the CLI waits for the owner), and after it closes a fresh quiet is needed.
    /// [`HARD_CAP`] after the write still lets its folder go: a card nobody answers never
    /// holds the folder for good.
    pub(crate) fn pause(&mut self, on: bool) {
        self.paused = on;
    }

    /// Its log showed a turn end: [`Tick::Settled`] once every write since the last settle had
    /// one (and the lane was running).
    pub(crate) fn turn_end(&mut self, now: Instant, now_ms: u64) -> Tick {
        self.turns_open = self.turns_open.saturating_sub(1);
        if self.activity == Activity::Idle || self.activity == Activity::Settled {
            return Tick::Nothing;
        }
        if self.turns_open == 0 {
            self.settle(now_ms);
            return Tick::Settled;
        }
        self.turn_ended_at = Some(now);
        Tick::Nothing
    }

    fn settle(&mut self, now_ms: u64) {
        self.activity = Activity::Settled;
        self.since_ms = now_ms;
        self.turns_open = 0;
        self.turn_ended_at = None;
        // The CLI is done with its input (the secret's echo included): the next block's
        // guess may show its excerpt again. One already shown stays without.
        self.secret_until = None;
    }

    /// A closed output block after the last write: the limit/login guess. A block without a
    /// pattern is a normal reply and lifts an earlier guess (not a manual limit). True if the
    /// guess changed. After a secret write, until the lane settles (at most
    /// [`SECRET_EXCERPT_MAX_HOLD`]), the guess has no excerpt (empty: [`Self::shown`] gives
    /// none).
    pub(crate) fn block(&mut self, kind: AdapterKindHint, text: &str, now: Instant) -> bool {
        if self.written_at.is_none() {
            return false;
        }
        let hidden = self.secret_until.is_some_and(|u| now < u);
        let guess = detect_signal(kind, text, self.echo.as_deref()).map(|s| Guess {
            login: s.kind == SignalKind::LoginNeeded,
            excerpt: if hidden {
                String::new()
            } else {
                excerpt(&s.excerpt, MAX_EXCERPT_BYTES)
            },
        });
        let changed = guess != self.guess;
        self.guess = guess;
        changed
    }

    /// Time passed: `idle` after the quiet (or, with a tied log, its turn end; without one for
    /// [`BOUND_QUIET_FALLBACK`]), `no_reply` without output, the relay's [`STALL`] and
    /// [`HARD_CAP`]. Paused: the `no_reply`, stall and quiet reference times move on with the
    /// clock (none of them fires, no settle); only the cap works as ever.
    pub(crate) fn tick(&mut self, now: Instant, now_ms: u64) -> Tick {
        let last = self.last_tick.replace(now);
        if self.paused
            && let Some(l) = last
        {
            let d = now.saturating_duration_since(l);
            for t in [
                &mut self.written_at,
                &mut self.progress_at,
                &mut self.quiet_at,
                &mut self.output_at,
            ]
            .into_iter()
            .flatten()
            {
                *t += d;
            }
        }
        if self.activity != Activity::Running {
            return Tick::Nothing;
        }
        let quiet_for = |q: Option<Instant>, d: Duration| {
            q.is_some_and(|q| now.saturating_duration_since(q) >= d)
        };
        let settles = if self.bound {
            // Only its log's turn ends; one that came with a write still open: after the quiet.
            // No turn end at all: after a long quiet with no output of any kind since the last
            // (set by output after the write; a pause shifts it like the quiet).
            (self.turn_ended_at.is_some()
                && self.output_at.is_some()
                && quiet_for(self.quiet_at, TURN_END_QUIET))
                || quiet_for(self.output_at, BOUND_QUIET_FALLBACK)
        } else {
            self.output_at.is_some() && quiet_for(self.quiet_at, IDLE_QUIET)
        };
        // A card waits for the owner: the CLI is quiet by design, so the quiet never settles
        // the lane then (the next agent must not start while it waits); the cap still runs.
        if settles && !self.paused {
            self.settle(now_ms);
            return Tick::Settled;
        }
        if self.released {
            return Tick::Nothing;
        }
        if self.output_at.is_none()
            && let Some(w) = self.written_at
            && now.saturating_duration_since(w) >= NO_REPLY
        {
            self.activity = Activity::NoReply;
            self.since_ms = now_ms;
            self.released = true;
            return Tick::NoReply;
        }
        if self.cap_at.is_some_and(|c| now >= c) {
            self.released = true;
            return Tick::Timeout;
        }
        if self
            .progress_at
            .is_some_and(|p| now.saturating_duration_since(p) >= STALL)
        {
            self.released = true;
            return Tick::Stalled;
        }
        Tick::Nothing
    }

    /// Whether the lane's turn still holds its folder by the estimate (running, not let go by
    /// a timer yet): the folder's own backstop wait does not apply to it.
    pub(crate) fn holds_turn(&self) -> bool {
        self.activity == Activity::Running && !self.released
    }

    /// **Tests only**: every reference time moved `d` into the past (as if `d` passed with
    /// nothing new).
    #[cfg(test)]
    pub(crate) fn age(&mut self, d: Duration) {
        for t in [
            &mut self.written_at,
            &mut self.output_at,
            &mut self.quiet_at,
            &mut self.progress_at,
            &mut self.cap_at,
            &mut self.turn_ended_at,
            &mut self.last_tick,
        ]
        .into_iter()
        .flatten()
        {
            if let Some(x) = t.checked_sub(d) {
                *t = x;
            }
        }
    }

    /// `(state, reason, excerpt)` of a running lane (`manual`: the user's limit holds).
    pub(crate) fn shown(&self, manual: bool) -> (&'static str, Option<&'static str>, Option<&str>) {
        if manual {
            return ("limited_manual", None, None);
        }
        // The `?` is part of the value: an estimate (PROTOCOL §12.3).
        if let Some(g) = &self.guess {
            let state = if g.login { "login_needed?" } else { "limited?" };
            let ex = (!g.excerpt.is_empty()).then_some(g.excerpt.as_str());
            return (state, None, ex);
        }
        match self.activity {
            Activity::Idle | Activity::Settled => ("idle", None, None),
            Activity::Running => ("running", None, None),
            Activity::NoReply => ("idle", Some("no_reply"), None),
        }
    }
}

/// The signal table's hint for an adapter kind.
pub(crate) fn hint(adapter_kind: &str) -> AdapterKindHint {
    match adapter_kind {
        "claude" => AdapterKindHint::Claude,
        "codex" => AdapterKindHint::Codex,
        "gemini" => AdapterKindHint::Gemini,
        _ => AdapterKindHint::Generic,
    }
}
