//! Command state machine and per-session serialisation (design §3.8, request §8).
//!
//! `prepared → (auto) authorized | awaiting_auth → authorized → executing →
//! completed | failed | cancelled | unknown`, plus `rejected` and `expired`.
//!
//! - One non-terminal command per remote session; a second submission gets `room.busy`
//!   (no queue, so no stale approvals waiting in line).
//! - `(deviceId, clientRequestId)` is deduplicated: a resend with the same text returns the
//!   existing request and never creates or executes a second one; a resend with a different
//!   text is refused (`command.duplicate_mismatch`). `clientRequestId` is the envelope's
//!   `clientRequestId` (PROTOCOL §3, §10.4); there is no payload field for it.
//! - A `prepared` command must be classified within [`PREPARED_WINDOW`] or it expires.
//! - `authorized → executing` is a compare-and-set, so an approval is consumed once, and it
//!   re-checks that the text about to run is the text that was prepared.
//! - `unknown` is terminal. There is no retry API: running the same text again needs a new
//!   submission, a new requestId and (if required) a new approval.
//! - Ended commands are forgotten [`DEDUP_RETENTION`] after they end, so the per-session
//!   table cannot fill up for good. The daemon's envelope-level `(deviceId, clientRequestId)`
//!   store (24 h, PROTOCOL §3) remains the primary guard against a late resend.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bridge_protocol::validate::check_id;

use crate::challenge::ApprovedChallenge;
use crate::clock::Clock;
use crate::error::RoomError;
use crate::random;
use crate::route::{CLASSIFIER_VERSION, Classification};

/// An auto-allowed (read-only) command must start within this window, like a signed approval.
pub const AUTHORIZED_WINDOW: Duration = Duration::from_secs(30);
/// A `prepared` command must be classified (auto-authorized or sent for approval) within this.
pub const PREPARED_WINDOW: Duration = Duration::from_secs(30);
/// How long an ended command stays for deduplication.
pub const DEDUP_RETENTION: Duration = Duration::from_secs(10 * 60);
/// Commands remembered per session (live plus recently ended). Full => refuse (fail closed).
pub const MAX_COMMANDS_PER_SESSION: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandState {
    Prepared,
    AwaitingAuth,
    Authorized,
    Executing,
    Completed,
    Failed,
    Cancelled,
    /// Sent, but the outcome was lost (response lost, WS gone, crash). Never retried.
    Unknown,
    /// Policy, permission or audit failure.
    Rejected,
    /// The approval or authorization window ran out.
    Expired,
}

impl CommandState {
    pub const ALL: [CommandState; 10] = [
        CommandState::Prepared,
        CommandState::AwaitingAuth,
        CommandState::Authorized,
        CommandState::Executing,
        CommandState::Completed,
        CommandState::Failed,
        CommandState::Cancelled,
        CommandState::Unknown,
        CommandState::Rejected,
        CommandState::Expired,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            CommandState::Prepared => "prepared",
            CommandState::AwaitingAuth => "awaiting_auth",
            CommandState::Authorized => "authorized",
            CommandState::Executing => "executing",
            CommandState::Completed => "completed",
            CommandState::Failed => "failed",
            CommandState::Cancelled => "cancelled",
            CommandState::Unknown => "unknown",
            CommandState::Rejected => "rejected",
            CommandState::Expired => "expired",
        }
    }

    pub fn is_terminal(self) -> bool {
        match self {
            CommandState::Prepared
            | CommandState::AwaitingAuth
            | CommandState::Authorized
            | CommandState::Executing => false,
            CommandState::Completed
            | CommandState::Failed
            | CommandState::Cancelled
            | CommandState::Unknown
            | CommandState::Rejected
            | CommandState::Expired => true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandEvent {
    /// Classifier said `AutoReadOnly` (S2) and the room is not strict.
    AutoAuthorize,
    RequireAuth,
    /// A verified, consumed approval for this request.
    Approve,
    Reject,
    Expire,
    Cancel,
    Start,
    Complete,
    Fail,
    /// Outcome lost after sending.
    Lost,
}

impl CommandEvent {
    pub const ALL: [CommandEvent; 10] = [
        CommandEvent::AutoAuthorize,
        CommandEvent::RequireAuth,
        CommandEvent::Approve,
        CommandEvent::Reject,
        CommandEvent::Expire,
        CommandEvent::Cancel,
        CommandEvent::Start,
        CommandEvent::Complete,
        CommandEvent::Fail,
        CommandEvent::Lost,
    ];
}

/// The only legal transitions. Everything else is refused.
pub fn next_command_state(from: CommandState, ev: CommandEvent) -> Option<CommandState> {
    use CommandEvent as E;
    use CommandState as S;
    match from {
        S::Prepared => match ev {
            E::AutoAuthorize => Some(S::Authorized),
            E::RequireAuth => Some(S::AwaitingAuth),
            E::Reject => Some(S::Rejected),
            E::Cancel => Some(S::Cancelled),
            E::Expire => Some(S::Expired),
            E::Approve | E::Start | E::Complete | E::Fail | E::Lost => None,
        },
        S::AwaitingAuth => match ev {
            E::Approve => Some(S::Authorized),
            E::Reject => Some(S::Rejected),
            E::Expire => Some(S::Expired),
            E::Cancel => Some(S::Cancelled),
            E::AutoAuthorize | E::RequireAuth | E::Start | E::Complete | E::Fail | E::Lost => None,
        },
        S::Authorized => match ev {
            E::Start => Some(S::Executing),
            E::Reject => Some(S::Rejected),
            E::Expire => Some(S::Expired),
            E::Cancel => Some(S::Cancelled),
            E::AutoAuthorize | E::RequireAuth | E::Approve | E::Complete | E::Fail | E::Lost => {
                None
            }
        },
        S::Executing => match ev {
            E::Complete => Some(S::Completed),
            E::Fail => Some(S::Failed),
            E::Cancel => Some(S::Cancelled),
            E::Lost => Some(S::Unknown),
            E::AutoAuthorize | E::RequireAuth | E::Approve | E::Reject | E::Expire | E::Start => {
                None
            }
        },
        S::Completed | S::Failed | S::Cancelled | S::Unknown | S::Rejected | S::Expired => match ev
        {
            E::AutoAuthorize
            | E::RequireAuth
            | E::Approve
            | E::Reject
            | E::Expire
            | E::Cancel
            | E::Start
            | E::Complete
            | E::Fail
            | E::Lost => None,
        },
    }
}

/// Wire `command.prepared.policy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecPolicy {
    AutoReadOnly,
    ApprovalRequired,
}

impl ExecPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            ExecPolicy::AutoReadOnly => "auto_readonly",
            ExecPolicy::ApprovalRequired => "approval_required",
        }
    }
}

/// How a running command ended, as reported by the remote adapter (S3/S4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Completed,
    Failed,
    Cancelled,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelOutcome {
    /// Never started; it is now `cancelled`.
    Cancelled,
    /// Running: signal the remote, then report `Outcome::Cancelled` or `Outcome::Unknown`.
    SignalRemote,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Submitted {
    New {
        request_id: String,
    },
    /// Same `(deviceId, clientRequestId)` again: nothing new was created.
    Duplicate {
        request_id: String,
        state: CommandState,
    },
}

#[derive(Debug, Clone)]
struct Command {
    device_id: String,
    client_request_id: String,
    state: CommandState,
    text_digest: [u8; 32],
    challenge_id: Option<String>,
    deadline: Option<Instant>,
    /// When it reached a terminal state (for [`DEDUP_RETENTION`]).
    ended_at: Option<Instant>,
    /// Set by [`CommandBook::auto_authorize`]: the classifier version that rated it
    /// `AutoReadOnly`. Such a command starts only through [`crate::route::start_direct`],
    /// which classifies the text again with the current rules.
    auto_version: Option<u32>,
}

/// Commands of one remote session (one generation).
pub struct CommandBook {
    clock: Arc<dyn Clock>,
    commands: HashMap<String, Command>,
    by_client: HashMap<(String, String), String>,
    active: Option<String>,
}

impl std::fmt::Debug for CommandBook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommandBook")
            .field("commands", &self.commands.len())
            .field("active", &self.active)
            .finish_non_exhaustive()
    }
}

impl CommandBook {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            commands: HashMap::new(),
            by_client: HashMap::new(),
            active: None,
        }
    }

    pub fn state(&self, request_id: &str) -> Option<CommandState> {
        self.commands.get(request_id).map(|c| c.state)
    }

    pub fn active(&self) -> Option<&str> {
        self.active.as_deref()
    }

    /// SHA-256 of the command text this request was prepared with (for challenge binding).
    pub fn text_digest(&self, request_id: &str) -> Option<[u8; 32]> {
        self.commands.get(request_id).map(|c| c.text_digest)
    }

    /// Forget commands that ended more than [`DEDUP_RETENTION`] ago, in both maps.
    fn prune_ended(&mut self, now: Instant) {
        let old: Vec<String> = self
            .commands
            .iter()
            .filter(|(_, c)| c.ended_at.is_some_and(|t| now >= t + DEDUP_RETENTION))
            .map(|(id, _)| id.clone())
            .collect();
        for id in old {
            if let Some(c) = self.commands.remove(&id) {
                self.by_client.remove(&(c.device_id, c.client_request_id));
            }
        }
    }

    /// New `input.submit` in direct mode. The caller has already checked the ACL and the
    /// session state, and hashes the original text (the text itself is not kept here).
    /// `client_request_id` is the envelope's `clientRequestId`.
    pub fn prepare(
        &mut self,
        device_id: &str,
        client_request_id: &str,
        text_digest: [u8; 32],
    ) -> Result<Submitted, RoomError> {
        check_id(device_id).map_err(|_| RoomError::Invalid)?;
        check_id(client_request_id).map_err(|_| RoomError::Invalid)?;
        self.expire_overdue();
        let now = self.clock.now();
        self.prune_ended(now);
        let key = (device_id.to_owned(), client_request_id.to_owned());
        if let Some(rid) = self.by_client.get(&key) {
            let cmd = self.commands.get(rid).ok_or(RoomError::Internal)?;
            if cmd.text_digest != text_digest {
                return Err(RoomError::DuplicateMismatch);
            }
            return Ok(Submitted::Duplicate {
                request_id: rid.clone(),
                state: cmd.state,
            });
        }
        if self.active.is_some() {
            return Err(RoomError::Busy);
        }
        if self.commands.len() >= MAX_COMMANDS_PER_SESSION {
            return Err(RoomError::RateLimited);
        }
        let request_id = random::id("req-")?;
        self.commands.insert(
            request_id.clone(),
            Command {
                device_id: device_id.to_owned(),
                client_request_id: client_request_id.to_owned(),
                state: CommandState::Prepared,
                text_digest,
                challenge_id: None,
                deadline: Some(now + PREPARED_WINDOW),
                ended_at: None,
                auto_version: None,
            },
        );
        self.by_client.insert(key, request_id.clone());
        self.active = Some(request_id.clone());
        Ok(Submitted::New { request_id })
    }

    fn step(&mut self, request_id: &str, ev: CommandEvent) -> Result<CommandState, RoomError> {
        let cmd = self
            .commands
            .get_mut(request_id)
            .ok_or(RoomError::NotFound)?;
        let next = next_command_state(cmd.state, ev).ok_or(RoomError::IllegalTransition)?;
        cmd.state = next;
        if next.is_terminal() {
            cmd.ended_at = Some(self.clock.now());
        }
        if next.is_terminal() && self.active.as_deref() == Some(request_id) {
            self.active = None;
        }
        Ok(next)
    }

    /// Classifier result `AutoReadOnly`: no approval, but it must start within 30 s.
    pub fn auto_authorize(&mut self, request_id: &str) -> Result<(), RoomError> {
        self.step(request_id, CommandEvent::AutoAuthorize)?;
        let deadline = self.clock.now() + AUTHORIZED_WINDOW;
        if let Some(c) = self.commands.get_mut(request_id) {
            c.deadline = Some(deadline);
            c.auto_version = Some(CLASSIFIER_VERSION);
        }
        Ok(())
    }

    /// Approval needed. `challenge_id`/`deadline` come from the issued challenge.
    pub fn require_auth(
        &mut self,
        request_id: &str,
        challenge_id: &str,
        deadline: Instant,
    ) -> Result<(), RoomError> {
        self.step(request_id, CommandEvent::RequireAuth)?;
        if let Some(c) = self.commands.get_mut(request_id) {
            c.challenge_id = Some(challenge_id.to_owned());
            c.deadline = Some(deadline);
        }
        Ok(())
    }

    /// Apply a verified and consumed approval. It must be for this request, this challenge and
    /// the same device and text.
    pub fn authorize_signed(&mut self, approval: &ApprovedChallenge) -> Result<(), RoomError> {
        self.expire_overdue();
        let cmd = self
            .commands
            .get(approval.request_id())
            .ok_or(RoomError::NotFound)?;
        if cmd.challenge_id.as_deref() != Some(approval.challenge_id())
            || cmd.device_id != approval.device_id()
            || cmd.text_digest != approval.text_digest()
        {
            return Err(RoomError::ApprovalStale);
        }
        match cmd.state {
            CommandState::AwaitingAuth => {}
            CommandState::Expired => return Err(RoomError::ApprovalExpired),
            CommandState::Prepared
            | CommandState::Authorized
            | CommandState::Executing
            | CommandState::Completed
            | CommandState::Failed
            | CommandState::Cancelled
            | CommandState::Unknown
            | CommandState::Rejected => return Err(RoomError::IllegalTransition),
        }
        let rid = approval.request_id().to_owned();
        self.step(&rid, CommandEvent::Approve).map(|_| ())
    }

    /// `authorized → executing`, exactly once.
    ///
    /// - `executed_text_digest`: SHA-256 of the exact text the adapter is about to send. It
    ///   must equal the digest stored at `prepare` (and bound into the approval); otherwise
    ///   the command is rejected and nothing runs (`command.text_mismatch`).
    /// - `audit_written` must be true: the audit record is written before execution, and a
    ///   failed write rejects the command (request §8).
    ///
    /// Only for commands with a signed approval. An auto-authorized command is refused here
    /// (`command.illegal_state`, nothing changes): it must start through
    /// [`crate::route::start_direct`], which re-classifies the text with the current rules.
    pub fn start(
        &mut self,
        request_id: &str,
        executed_text_digest: [u8; 32],
        audit_written: bool,
    ) -> Result<(), RoomError> {
        self.start_inner(request_id, executed_text_digest, None, audit_written)
    }

    /// [`CommandBook::start`] with the classification of the executed text under the current
    /// rules (computed by [`crate::route::start_direct`]). An auto-authorized command whose
    /// recorded classifier version differs, or whose text no longer classifies as
    /// `AutoReadOnly`, is rejected (`approval.stale`) and nothing runs; the user resubmits and
    /// gets a challenge. Commands with a signed approval ignore `current`.
    pub(crate) fn start_rechecked(
        &mut self,
        request_id: &str,
        executed_text_digest: [u8; 32],
        current: Classification,
        audit_written: bool,
    ) -> Result<(), RoomError> {
        self.start_inner(
            request_id,
            executed_text_digest,
            Some(current),
            audit_written,
        )
    }

    fn start_inner(
        &mut self,
        request_id: &str,
        executed_text_digest: [u8; 32],
        current: Option<Classification>,
        audit_written: bool,
    ) -> Result<(), RoomError> {
        self.expire_overdue();
        let state = self.state(request_id).ok_or(RoomError::NotFound)?;
        match state {
            CommandState::Authorized => {}
            CommandState::Expired => return Err(RoomError::ApprovalExpired),
            CommandState::Executing
            | CommandState::Completed
            | CommandState::Failed
            | CommandState::Cancelled
            | CommandState::Unknown => return Err(RoomError::ApprovalAlreadyConsumed),
            CommandState::Prepared | CommandState::AwaitingAuth | CommandState::Rejected => {
                return Err(RoomError::IllegalTransition);
            }
        }
        if self.text_digest(request_id) != Some(executed_text_digest) {
            self.step(request_id, CommandEvent::Reject)?;
            return Err(RoomError::TextMismatch);
        }
        let auto_version = self.commands.get(request_id).and_then(|c| c.auto_version);
        if let Some(recorded) = auto_version {
            let Some(current) = current else {
                return Err(RoomError::IllegalTransition);
            };
            if current.for_version(recorded) != Classification::AutoReadOnly {
                self.step(request_id, CommandEvent::Reject)?;
                return Err(RoomError::ApprovalStale);
            }
        }
        if !audit_written {
            self.step(request_id, CommandEvent::Reject)?;
            return Err(RoomError::Internal);
        }
        self.step(request_id, CommandEvent::Start).map(|_| ())
    }

    /// Result from the remote adapter for a running command.
    pub fn finish(&mut self, request_id: &str, outcome: Outcome) -> Result<(), RoomError> {
        let ev = match outcome {
            Outcome::Completed => CommandEvent::Complete,
            Outcome::Failed => CommandEvent::Fail,
            Outcome::Cancelled => CommandEvent::Cancel,
            Outcome::Unknown => CommandEvent::Lost,
        };
        if self.state(request_id) != Some(CommandState::Executing) {
            return Err(RoomError::IllegalTransition);
        }
        self.step(request_id, ev).map(|_| ())
    }

    /// Policy/permission refusal before execution.
    pub fn reject(&mut self, request_id: &str) -> Result<(), RoomError> {
        self.step(request_id, CommandEvent::Reject).map(|_| ())
    }

    /// `command.cancel` from the phone.
    pub fn request_cancel(&mut self, request_id: &str) -> Result<CancelOutcome, RoomError> {
        let state = self.state(request_id).ok_or(RoomError::NotFound)?;
        match state {
            CommandState::Executing => Ok(CancelOutcome::SignalRemote),
            CommandState::Prepared | CommandState::AwaitingAuth | CommandState::Authorized => {
                self.step(request_id, CommandEvent::Cancel)?;
                Ok(CancelOutcome::Cancelled)
            }
            CommandState::Completed
            | CommandState::Failed
            | CommandState::Cancelled
            | CommandState::Unknown
            | CommandState::Rejected
            | CommandState::Expired => Err(RoomError::IllegalTransition),
        }
    }

    /// Expire commands whose approval/authorization window ran out. Returns their ids.
    pub fn expire_overdue(&mut self) -> Vec<String> {
        let now = self.clock.now();
        let overdue: Vec<String> = self
            .commands
            .iter()
            .filter(|(_, c)| match c.state {
                CommandState::Prepared | CommandState::AwaitingAuth | CommandState::Authorized => {
                    c.deadline.is_none_or(|d| now >= d)
                }
                CommandState::Executing
                | CommandState::Completed
                | CommandState::Failed
                | CommandState::Cancelled
                | CommandState::Unknown
                | CommandState::Rejected
                | CommandState::Expired => false,
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in &overdue {
            let _ = self.step(id, CommandEvent::Expire);
        }
        overdue
    }

    /// WS lost, session closed, crash recovery: anything running becomes `unknown` (never
    /// re-run), anything not yet running is cancelled. Returns `(requestId, newState)`.
    pub fn connection_lost(&mut self) -> Vec<(String, CommandState)> {
        let ids: Vec<(String, CommandState)> = self
            .commands
            .iter()
            .map(|(id, c)| (id.clone(), c.state))
            .collect();
        let mut changed = Vec::new();
        for (id, state) in ids {
            let ev = match state {
                CommandState::Executing => CommandEvent::Lost,
                CommandState::Prepared | CommandState::AwaitingAuth | CommandState::Authorized => {
                    CommandEvent::Cancel
                }
                CommandState::Completed
                | CommandState::Failed
                | CommandState::Cancelled
                | CommandState::Unknown
                | CommandState::Rejected
                | CommandState::Expired => continue,
            };
            if let Ok(s) = self.step(&id, ev) {
                changed.push((id, s));
            }
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;

    fn book() -> (Arc<ManualClock>, CommandBook) {
        let clock = Arc::new(ManualClock::new(0));
        (clock.clone(), CommandBook::new(clock))
    }

    fn new_id(s: Submitted) -> String {
        match s {
            Submitted::New { request_id } => request_id,
            Submitted::Duplicate { .. } => panic!("unexpected duplicate"),
        }
    }

    /// Start an auto-authorized command whose text still classifies `AutoReadOnly`.
    fn start_auto(
        b: &mut CommandBook,
        rid: &str,
        digest: [u8; 32],
        audit_written: bool,
    ) -> Result<(), RoomError> {
        b.start_rechecked(rid, digest, Classification::AutoReadOnly, audit_written)
    }

    /// An auto-authorized command starts only with a fresh `AutoReadOnly` classification under
    /// the version it was authorized with; otherwise it is rejected and nothing runs.
    #[test]
    fn auto_start_requires_current_classification() {
        let (_c, mut b) = book();
        let rid = new_id(b.prepare("dev-a", "c-1", [1; 32]).unwrap());
        b.auto_authorize(&rid).unwrap();
        // The plain start (signed-approval path) refuses it and changes nothing.
        assert_eq!(
            b.start(&rid, [1; 32], true),
            Err(RoomError::IllegalTransition)
        );
        assert_eq!(b.state(&rid), Some(CommandState::Authorized));
        // The current rules now say approval: rejected.
        let now_needs = Classification::NeedsApproval { reason: "x" };
        assert_eq!(
            b.start_rechecked(&rid, [1; 32], now_needs, true),
            Err(RoomError::ApprovalStale)
        );
        assert_eq!(b.state(&rid), Some(CommandState::Rejected));

        // Authorized under another classifier version: rejected even if still auto.
        let rid = new_id(b.prepare("dev-a", "c-2", [1; 32]).unwrap());
        b.auto_authorize(&rid).unwrap();
        b.commands.get_mut(&rid).unwrap().auto_version = Some(CLASSIFIER_VERSION - 1);
        assert_eq!(
            start_auto(&mut b, &rid, [1; 32], true),
            Err(RoomError::ApprovalStale)
        );
        assert_eq!(b.state(&rid), Some(CommandState::Rejected));
    }

    #[test]
    fn every_illegal_command_transition_refused() {
        use CommandEvent as E;
        use CommandState as S;
        let legal = [
            (S::Prepared, E::AutoAuthorize, S::Authorized),
            (S::Prepared, E::RequireAuth, S::AwaitingAuth),
            (S::Prepared, E::Reject, S::Rejected),
            (S::Prepared, E::Cancel, S::Cancelled),
            (S::Prepared, E::Expire, S::Expired),
            (S::AwaitingAuth, E::Approve, S::Authorized),
            (S::AwaitingAuth, E::Reject, S::Rejected),
            (S::AwaitingAuth, E::Expire, S::Expired),
            (S::AwaitingAuth, E::Cancel, S::Cancelled),
            (S::Authorized, E::Start, S::Executing),
            (S::Authorized, E::Reject, S::Rejected),
            (S::Authorized, E::Expire, S::Expired),
            (S::Authorized, E::Cancel, S::Cancelled),
            (S::Executing, E::Complete, S::Completed),
            (S::Executing, E::Fail, S::Failed),
            (S::Executing, E::Cancel, S::Cancelled),
            (S::Executing, E::Lost, S::Unknown),
        ];
        let mut refused = 0;
        for from in CommandState::ALL {
            for ev in CommandEvent::ALL {
                let expected = legal
                    .iter()
                    .find(|(f, e, _)| *f == from && *e == ev)
                    .map(|(_, _, to)| *to);
                assert_eq!(next_command_state(from, ev), expected, "{from:?} --{ev:?}");
                if expected.is_none() {
                    refused += 1;
                }
            }
        }
        assert_eq!(refused, 100 - legal.len());
    }

    #[test]
    fn auto_path_runs_once() {
        let (_c, mut b) = book();
        let rid = new_id(b.prepare("dev-a", "c-1", [1; 32]).unwrap());
        b.auto_authorize(&rid).unwrap();
        start_auto(&mut b, &rid, [1; 32], true).unwrap();
        assert_eq!(
            start_auto(&mut b, &rid, [1; 32], true),
            Err(RoomError::ApprovalAlreadyConsumed),
            "double consumption"
        );
        b.finish(&rid, Outcome::Completed).unwrap();
        assert_eq!(b.state(&rid), Some(CommandState::Completed));
        assert_eq!(b.active(), None);
    }

    #[test]
    fn one_command_per_session_and_dedup() {
        let (_c, mut b) = book();
        let rid = new_id(b.prepare("dev-a", "c-1", [1; 32]).unwrap());
        assert_eq!(
            b.prepare("dev-a", "c-1", [1; 32]).unwrap(),
            Submitted::Duplicate {
                request_id: rid.clone(),
                state: CommandState::Prepared
            }
        );
        assert_eq!(
            b.prepare("dev-a", "c-1", [9; 32]),
            Err(RoomError::DuplicateMismatch),
            "same clientRequestId, different text"
        );
        assert_eq!(b.prepare("dev-a", "c-2", [2; 32]), Err(RoomError::Busy));
        b.reject(&rid).unwrap();
        new_id(b.prepare("dev-a", "c-2", [2; 32]).unwrap());
    }

    #[test]
    fn start_with_different_text_rejected() {
        let (_c, mut b) = book();
        let rid = new_id(b.prepare("dev-a", "c-1", [1; 32]).unwrap());
        b.auto_authorize(&rid).unwrap();
        assert_eq!(
            start_auto(&mut b, &rid, [2; 32], true),
            Err(RoomError::TextMismatch)
        );
        assert_eq!(b.state(&rid), Some(CommandState::Rejected));
        assert!(
            start_auto(&mut b, &rid, [1; 32], true).is_err(),
            "nothing runs afterwards"
        );
    }

    #[test]
    fn prepared_expires() {
        let (clock, mut b) = book();
        let rid = new_id(b.prepare("dev-a", "c-1", [1; 32]).unwrap());
        clock.advance(PREPARED_WINDOW);
        assert_eq!(b.expire_overdue(), vec![rid.clone()]);
        assert_eq!(b.state(&rid), Some(CommandState::Expired));
        assert_eq!(b.active(), None);
        assert!(b.auto_authorize(&rid).is_err());
    }

    #[test]
    fn ended_commands_are_forgotten_after_retention() {
        let (clock, mut b) = book();
        let mut first = None;
        for i in 0..MAX_COMMANDS_PER_SESSION {
            let rid = new_id(b.prepare("dev-a", &format!("c-{i}"), [1; 32]).unwrap());
            b.reject(&rid).unwrap();
            first.get_or_insert(rid);
        }
        assert_eq!(
            b.prepare("dev-a", "c-full", [1; 32]),
            Err(RoomError::RateLimited)
        );
        // Within retention a resend is still deduplicated.
        assert!(matches!(
            b.prepare("dev-a", "c-0", [1; 32]).unwrap(),
            Submitted::Duplicate { .. }
        ));
        clock.advance(DEDUP_RETENTION);
        new_id(b.prepare("dev-a", "c-full", [1; 32]).unwrap());
        assert_eq!(b.state(&first.unwrap()), None);
        assert_eq!(b.by_client.len(), 1, "by_client shrank with the commands");
    }

    #[test]
    fn audit_failure_blocks_execution() {
        let (_c, mut b) = book();
        let rid = new_id(b.prepare("dev-a", "c-1", [1; 32]).unwrap());
        b.auto_authorize(&rid).unwrap();
        assert_eq!(
            start_auto(&mut b, &rid, [1; 32], false),
            Err(RoomError::Internal)
        );
        assert_eq!(b.state(&rid), Some(CommandState::Rejected));
        assert!(start_auto(&mut b, &rid, [1; 32], true).is_err());
    }

    #[test]
    fn stale_authorization_expires() {
        let (clock, mut b) = book();
        let rid = new_id(b.prepare("dev-a", "c-1", [1; 32]).unwrap());
        b.auto_authorize(&rid).unwrap();
        clock.advance(AUTHORIZED_WINDOW);
        assert_eq!(
            start_auto(&mut b, &rid, [1; 32], true),
            Err(RoomError::ApprovalExpired)
        );
        assert_eq!(b.state(&rid), Some(CommandState::Expired));

        let rid = new_id(b.prepare("dev-a", "c-2", [1; 32]).unwrap());
        let deadline = clock.now() + Duration::from_secs(30);
        b.require_auth(&rid, "ch-1", deadline).unwrap();
        clock.advance(Duration::from_secs(30));
        assert_eq!(b.expire_overdue(), vec![rid.clone()]);
        assert_eq!(b.state(&rid), Some(CommandState::Expired));
    }

    #[test]
    fn unknown_is_never_retried() {
        let (_c, mut b) = book();
        let rid = new_id(b.prepare("dev-a", "c-1", [1; 32]).unwrap());
        b.auto_authorize(&rid).unwrap();
        start_auto(&mut b, &rid, [1; 32], true).unwrap();
        assert_eq!(
            b.connection_lost(),
            vec![(rid.clone(), CommandState::Unknown)]
        );

        // Nothing moves it out of unknown: not start, not cancel, not finish, not a resend.
        assert!(start_auto(&mut b, &rid, [1; 32], true).is_err());
        assert!(b.request_cancel(&rid).is_err());
        assert!(b.finish(&rid, Outcome::Completed).is_err());
        assert!(b.reject(&rid).is_err());
        assert!(b.auto_authorize(&rid).is_err());
        assert!(b.connection_lost().is_empty());
        assert!(b.expire_overdue().is_empty());
        assert_eq!(
            b.prepare("dev-a", "c-1", [1; 32]).unwrap(),
            Submitted::Duplicate {
                request_id: rid.clone(),
                state: CommandState::Unknown
            }
        );
        for ev in CommandEvent::ALL {
            assert_eq!(
                next_command_state(CommandState::Unknown, ev),
                None,
                "{ev:?}"
            );
        }
        assert_eq!(b.state(&rid), Some(CommandState::Unknown));
    }

    #[test]
    fn cancel_paths() {
        let (_c, mut b) = book();
        let rid = new_id(b.prepare("dev-a", "c-1", [1; 32]).unwrap());
        assert_eq!(b.request_cancel(&rid), Ok(CancelOutcome::Cancelled));
        let rid = new_id(b.prepare("dev-a", "c-2", [1; 32]).unwrap());
        b.auto_authorize(&rid).unwrap();
        start_auto(&mut b, &rid, [1; 32], true).unwrap();
        assert_eq!(b.request_cancel(&rid), Ok(CancelOutcome::SignalRemote));
        assert_eq!(b.state(&rid), Some(CommandState::Executing));
        b.finish(&rid, Outcome::Unknown).unwrap();
        assert_eq!(b.state(&rid), Some(CommandState::Unknown));
    }
}
