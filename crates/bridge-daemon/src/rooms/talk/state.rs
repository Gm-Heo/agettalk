//! A lane's estimated activity for `participant.state` (design §5). Estimates only: `idle` is
//! "the prompt came back and 1.5 s were quiet", never "done"; `no_reply` is "nothing came 120 s
//! after the input was written", whatever the cause. Limits and logins are guessed from the
//! closed output block after the last write (`bridge_pty::signals`) and never take the agent out
//! of routing.
//!
//! "The prompt came back" is approximated by the room's own `quiet` (no output for
//! `QUIET_AFTER`) after output was seen: the PTY layer has no prompt detector for every CLI.

use std::time::{Duration, Instant};

use bridge_pty::signals::{AdapterKindHint, SignalKind, detect_signal};

use super::{MAX_EXCERPT_BYTES, excerpt};

/// Quiet time after the prompt came back before a lane counts as `idle`.
pub(crate) const IDLE_QUIET: Duration = Duration::from_millis(1500);
/// No output this long after a write: `no_reply`.
pub(crate) const NO_REPLY: Duration = Duration::from_secs(120);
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
    /// Output came, then the quiet (an estimate).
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
}

/// What [`LaneTrack::tick`] changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tick {
    Nothing,
    /// Became [`Activity::Settled`]: its folder may go to the next lane.
    Settled,
    /// Became [`Activity::NoReply`].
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
        }
    }

    /// The input was written to the child (`message.delivery{sent}`).
    pub(crate) fn written(&mut self, now: Instant, now_ms: u64, echo: Option<String>) {
        self.activity = Activity::Running;
        self.written_at = Some(now);
        self.output_at = None;
        self.quiet_at = None;
        self.echo = echo;
        self.since_ms = now_ms;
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
        }
    }

    /// The room went quiet.
    pub(crate) fn quiet(&mut self, now: Instant) {
        if self.output_at.is_some() {
            self.quiet_at = Some(now);
        }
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

    /// Time passed: `idle` after the quiet, `no_reply` without output.
    pub(crate) fn tick(&mut self, now: Instant, now_ms: u64) -> Tick {
        if self.activity != Activity::Running {
            return Tick::Nothing;
        }
        if let (Some(_), Some(q)) = (self.output_at, self.quiet_at)
            && now.saturating_duration_since(q) >= IDLE_QUIET
        {
            self.activity = Activity::Settled;
            self.since_ms = now_ms;
            // The CLI is done with its input (the secret's echo included): the next block's
            // guess may show its excerpt again. One already shown stays without.
            self.secret_until = None;
            return Tick::Settled;
        }
        if self.output_at.is_none()
            && let Some(w) = self.written_at
            && now.saturating_duration_since(w) >= NO_REPLY
        {
            self.activity = Activity::NoReply;
            self.since_ms = now_ms;
            return Tick::NoReply;
        }
        Tick::Nothing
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
