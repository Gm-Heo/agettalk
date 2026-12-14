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
//! **The relay's timers** (design §6.1): since 2026-12-14 (owner decision: development tasks
//! run for hours) a turn that is not over is never let go by time: the former 30-minute stall
//! and 4-hour cap are gone. A turn ends by its settle (the quiet, its log's turn end, or a
//! fallback with no output at all, see above: a working CLI keeps drawing its screen), by
//! `NoReply` (nothing at all after the write), by the owner (`participant.next`, a stop), or
//! by the lane's end (its process exit, a revocation, the emergency lock). An open interaction
//! card of the lane pauses the `no_reply` and fallback clocks ([`LaneTrack::pause`]: the lane
//! waits for its owner, not for itself; the owner may answer hours later), and the quiet never
//! settles it then. A card left open holds the folder until it is answered, goes stale (the
//! prompt left the screen, the session ended), or the emergency lock ends it.

use std::time::{Duration, Instant};

use bridge_pty::signals::{AdapterKindHint, SignalKind, detect_signal};

use super::{MAX_EXCERPT_BYTES, excerpt};

/// Quiet time after the prompt came back before a lane counts as `idle`.
pub(crate) const IDLE_QUIET: Duration = Duration::from_millis(1500);
/// No output at all this long after a write: `no_reply` (a working CLI echoes and draws; any
/// later output makes the lane `running` again).
pub(crate) const NO_REPLY: Duration = Duration::from_secs(120);
/// A lane with a tied log that saw a turn end while another write is still open (the CLI took
/// both in one turn) settles after this much quiet.
pub(crate) const TURN_END_QUIET: Duration = Duration::from_secs(10);
/// A lane with a tied log whose turn end never came settles after output and this long with no
/// output at all (no log reply, no screen change).
pub(crate) const BOUND_QUIET_FALLBACK: Duration = Duration::from_secs(60);
/// A lane without a tied log settles after output and this long with no output at all, even
/// when the room's quiet signal never came (2026-12-14: a late screen card cleared the quiet
/// and no new one followed, so the relay waited for the former 30-minute stall). A CLI still
/// working redraws its screen (spinner, elapsed time) far more often than this. 60 s since
/// 2026-12-14 review (was 15 s): a CLI that thinks without a redraw is not let go early.
pub(crate) const UNBOUND_QUIET_FALLBACK: Duration = Duration::from_secs(60);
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
    /// The text last written (for the echo check of the signal), never a secret's: only its
    /// last `bridge_pty::signals::MAX_WINDOW_BYTES`, all the check looks at (the caller cuts).
    echo: Option<String>,
    /// A secret was written and the lane has not settled since: a guess shows no excerpt until
    /// then, or until this time at the latest ([`SECRET_EXCERPT_MAX_HOLD`] after the write).
    secret_until: Option<Instant>,
    pub(crate) guess: Option<Guess>,
    /// Unix ms of the last change shown.
    pub(crate) since_ms: u64,
    /// Unix ms the lane last went from not running to running: `since` of `running` (a later
    /// write while it runs, or output after `no_reply`, does not restart the phone's clock; a
    /// write after `no_reply` does).
    run_since_ms: u64,
    /// A session log is tied: its turn ends settle the lane, the quiet does not.
    bound: bool,
    /// Writes since the lane last settled that its log has not shown a turn end for.
    turns_open: u32,
    /// A turn end came while another write was still open ([`TURN_END_QUIET`]).
    turn_ended_at: Option<Instant>,
    /// This turn's folder was let go already (`NoReply`): it does not fire again until the
    /// next write.
    released: bool,
    /// An interaction card of the lane is open: the `NoReply` and fallback clocks wait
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
}

impl LaneTrack {
    pub(crate) fn new(now_ms: u64) -> Self {
        Self {
            activity: Activity::Idle,
            written_at: None,
            output_at: None,
            quiet_at: None,
            echo: None,
            secret_until: None,
            guess: None,
            since_ms: now_ms,
            run_since_ms: now_ms,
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
        if self.activity != Activity::Running {
            self.run_since_ms = now_ms;
        }
        self.activity = Activity::Running;
        self.written_at = Some(now);
        self.output_at = None;
        self.quiet_at = None;
        self.echo = echo;
        self.since_ms = self.run_since_ms;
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
        self.quiet_at = None;
        if self.activity == Activity::NoReply {
            self.activity = Activity::Running;
            self.since_ms = self.run_since_ms;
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
    /// [`NO_REPLY`] and no-output fallback clocks stand still (they go on from where they
    /// were once it closes), and so do the quiet references: the quiet never settles a lane with
    /// a card open (the CLI waits for the owner), and after it closes a fresh quiet is needed.
    /// The owner may answer hours later (the card does not expire), and the time it waited does
    /// not count against the lane's turn.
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

    /// Time passed: `idle` after the quiet or [`UNBOUND_QUIET_FALLBACK`] with no output (or,
    /// with a tied log, its turn end; without one for [`BOUND_QUIET_FALLBACK`]), `no_reply`
    /// without any output. Nothing else ends a turn by time (2026-12-14). Paused: the
    /// `no_reply` and quiet reference times move on with the clock (none fires, no settle).
    pub(crate) fn tick(&mut self, now: Instant, now_ms: u64) -> Tick {
        let last = self.last_tick.replace(now);
        if self.paused
            && let Some(l) = last
        {
            let d = now.saturating_duration_since(l);
            for t in [
                &mut self.written_at,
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
            // The room's quiet signal, or (it may never come) no output at all for a while.
            (self.output_at.is_some() && quiet_for(self.quiet_at, IDLE_QUIET))
                || quiet_for(self.output_at, UNBOUND_QUIET_FALLBACK)
        };
        // A card waits for the owner: the CLI is quiet by design, so the quiet never settles
        // the lane then (the next agent must not start while it waits).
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
        Tick::Nothing
    }

    /// Whether the lane's turn still holds its folder by the estimate (running, not let go by
    /// `no_reply`): the folder's own backstop wait does not apply to it.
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
