//! [`AppVm`]: the whole view-model of the app (design sections 2 to 4).
//!
//! The UI thread feeds it what the workers report and what the owner does, and draws what it
//! gives back. It holds no I/O and reads no clock.
//!
//! **Only the owner's methods return changes**: [`AppVm::press_lock`],
//! [`AppVm::confirm_unlock`], [`AppVm::confirm_revoke`], [`AppVm::confirm_force`],
//! [`AppVm::confirm_abandon`],
//! [`AppVm::approve_pairing`], [`AppVm::reject_pairing`], [`AppVm::start_pairing`],
//! [`AppVm::cancel_pairing`], [`AppVm::shutdown`], [`AppVm::load_audit`] and
//! [`AppVm::confirm_config`]. Everything else,
//! [`AppVm::tick`] above all, returns reads at most.

use std::time::{Duration, Instant};

use bridge_admin::proto::{
    AbandonWarning, DeviceId, ForceWarning, InstanceId, PairingQr, PairingView, SavingStopped,
    StateLog, UnsavedRevision,
};

use crate::abandon::{AbandonDialog, AbandonOffer};
use crate::actions::{
    ButtonState, ConnState, DialogKind, Link, UserAction, conn_state, is_allowed, lock_button,
};
use crate::config::{self, ConfigDialog, ConfigTarget};
use crate::convert::{LockNotConfirmed, LockOutcome};
use crate::dialog::{Dialog, DialogClosed, RevokeDialog, UnlockDialog};
use crate::force::{ForceClosed, ForceDialog, ForceRefusal};
use crate::freshness::{Freshness, UNCONFIRMED_AFTER, freshness};
use crate::health::{AdminChannelReport, Warning, warnings};
use crate::intent::{ChangeIntent, Intent, ReadIntent};
use crate::pairing::{ClearReason, GateContext, PairingGate, PairingScreen, Visibility};
use crate::status::{LastState, StateKind, StatusVm, status_vm};

/// Snapshot polling while the window is active (design section 4).
pub const POLL_ACTIVE: Duration = Duration::from_millis(500);
/// While minimised.
pub const POLL_MINIMIZED: Duration = Duration::from_secs(2);
/// A lock without a result after this long is shown as "확인하지 못함".
pub const LOCK_REPLY_WAIT: Duration = Duration::from_secs(2);
/// How long [`ConnState::Stopping`] waits for evidence that the process ended before it warns
/// ([`Warning::StopNotFinished`]). Until then its unreadable state is no warning.
pub const STOP_EXIT_GRACE: Duration = Duration::from_secs(15);
/// Failed connects in a row that found no admin endpoint at all
/// ([`AppVm::on_connect_failed`]) before that counts as the stopped process being gone. More
/// than one, so that a moment between two pipe instances isn't taken for it.
pub const ENDPOINT_ABSENT_IN_A_ROW: u32 = 2;
/// Reconnect pauses after a session closed: 0.5 s, 1 s, 2 s, then at most 5 s.
pub const RECONNECT_STEPS: [Duration; 4] = [
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(5),
];

/// Why a state reply was dropped (design section 4, "순서").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dropped {
    OldConnection,
    /// Same daemon run, `seq` not newer.
    OldSeq,
    /// Another daemon run on the same connection: can't be.
    OtherInstance,
}

/// What the lock area of the global bar shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockResultView {
    None,
    /// "차단 요청 중…".
    Requesting,
    Outcome(LockOutcome),
}

/// How old the lock result on the global bar is, for "N초 전".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockResultAge {
    pub secs: u64,
    /// A newer state shows `locked == false` or another daemon run: the result says nothing
    /// about now. The lock line says what is now.
    pub old: bool,
}

#[derive(Debug, Clone, Copy)]
struct LockResult {
    outcome: LockOutcome,
    at: Instant,
    old: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Notice {
    /// "Bridge가 다시 시작되었습니다…".
    Restarted,
    DialogClosed(DialogClosed),
    ForceClosed(ForceClosed),
}

#[derive(Debug)]
pub struct AppVm {
    link: Link,
    last: Option<LastState>,
    /// The newest connection number seen, from either worker.
    conn_no: u64,
    minimized: bool,
    /// The pairing screen is the selected one. Off until the app says so.
    pairing_screen: bool,
    next_poll: Option<Instant>,
    /// `(step, due)`.
    reconnect: Option<(usize, Instant)>,
    lock_pressed: Option<Instant>,
    lock_result: Option<LockResult>,
    pairing: PairingGate,
    dialog: Option<Dialog>,
    notice: Option<Notice>,
    /// The newest `snapshot` reply of the current session offered an abandon. Only replies
    /// set it, also the `internal` of a daemon whose state can't be read.
    abandon_offer: Option<AbandonOffer>,
    /// The daemon run that the owner's own "Bridge 종료(정상)" was sent to, until it was
    /// refused or another run answers.
    owner_stop: Option<InstanceId>,
    /// When the session closed after that stop ([`ConnState::Stopping`]). Cleared by any new
    /// connection.
    stopping_since: Option<Instant>,
    /// Positive evidence that the process of that stop has ended: the child this GUI started
    /// exited ([`AppVm::on_bridge_exited`]), or no admin endpoint exists any more
    /// ([`AppVm::on_connect_failed`]). With `stopping_since`, [`ConnState::Stopped`]. Cleared by
    /// any new connection.
    stop_exited: bool,
    /// Failed connects in a row, since the session closed, that found no admin endpoint.
    absent_in_a_row: u32,
}

impl Default for AppVm {
    fn default() -> Self {
        Self::new()
    }
}

impl AppVm {
    pub fn new() -> Self {
        AppVm {
            link: Link::NotConnected,
            last: None,
            conn_no: 0,
            minimized: false,
            pairing_screen: false,
            next_poll: None,
            reconnect: None,
            lock_pressed: None,
            lock_result: None,
            pairing: PairingGate::new(),
            dialog: None,
            notice: None,
            abandon_offer: None,
            owner_stop: None,
            stopping_since: None,
            stop_exited: false,
            absent_in_a_row: 0,
        }
    }

    // -----------------------------------------------------------------------------------------
    // Views
    // -----------------------------------------------------------------------------------------

    pub fn freshness(&self, now: Instant) -> Freshness {
        freshness(self.last.as_ref().map(|l| l.read_at), now)
    }

    pub fn conn_state(&self, now: Instant) -> ConnState {
        // The owner's stop: "off" only once the process was seen to end, not when the session
        // closed (a shutdown can hang after that).
        if self.stopping_since.is_some() && self.link == Link::NotConnected {
            return if self.stop_exited {
                ConnState::Stopped
            } else {
                ConnState::Stopping
            };
        }
        conn_state(&self.link, self.last.as_ref(), self.freshness(now))
    }

    pub fn status(&self, now: Instant) -> StatusVm {
        status_vm(self.last.as_ref(), now)
    }

    pub fn last_state(&self) -> Option<&LastState> {
        self.last.as_ref()
    }

    pub fn link(&self) -> &Link {
        &self.link
    }

    /// Never disabled.
    pub fn lock_button(&self, now: Instant) -> ButtonState {
        lock_button(self.conn_state(now), self.open_dialog())
    }

    /// Whether the owner may start this now: the connection state, and for changes other than
    /// the lock, a state that isn't stale.
    pub fn allowed(&self, action: UserAction, now: Instant) -> bool {
        is_allowed(self.conn_state(now), action)
    }

    pub fn open_dialog(&self) -> Option<DialogKind> {
        match &self.dialog {
            Some(d) => Some(d.kind()),
            None if self.pairing.has_values() => Some(DialogKind::PairingApproval),
            None => None,
        }
    }

    pub fn dialog(&self) -> Option<&Dialog> {
        self.dialog.as_ref()
    }

    pub fn warnings(&self, now: Instant) -> Vec<Warning> {
        let mut out = warnings(
            self.last.as_ref(),
            self.freshness(now),
            self.channel(now).as_ref(),
        );
        match self.conn_state(now) {
            // Off as the owner asked: that its state can't be read is expected, not a warning.
            ConnState::Stopped => out.retain(|w| *w != Warning::StateUnreadable),
            // Ending as asked: expected for a while. After the grace, the specific warning that
            // its end wasn't seen, in place of the general one.
            ConnState::Stopping => {
                out.retain(|w| *w != Warning::StateUnreadable);
                if self
                    .stopping_since
                    .is_some_and(|at| now.saturating_duration_since(at) >= STOP_EXIT_GRACE)
                {
                    out.insert(0, Warning::StopNotFinished);
                }
            }
            ConnState::Connected
            | ConnState::Starting
            | ConnState::DisconnectedOrStale
            | ConnState::ShuttingDown
            | ConnState::VersionMismatch
            | ConnState::UntrustedServer
            | ConnState::ModeUnknown => {}
        }
        out
    }

    /// The daemon's own `adminChannel` report, from the newest state. `None`: no state was
    /// read. See [`AdminChannelReport::from_state`] for a state that is too old.
    pub fn channel(&self, now: Instant) -> Option<AdminChannelReport> {
        AdminChannelReport::from_state(self.last.as_ref(), self.freshness(now))
    }

    pub fn notice(&self) -> Option<Notice> {
        self.notice
    }

    pub fn dismiss_notice(&mut self) {
        self.notice = None;
    }

    pub fn lock_result(&self, now: Instant) -> LockResultView {
        match (self.lock_pressed, self.lock_result) {
            (Some(at), _) if now.saturating_duration_since(at) >= LOCK_REPLY_WAIT => {
                LockResultView::Outcome(LockOutcome::NotConfirmed(LockNotConfirmed::NoReplyInTime))
            }
            (Some(_), _) => LockResultView::Requesting,
            (None, Some(result)) => LockResultView::Outcome(result.outcome),
            (None, None) => LockResultView::None,
        }
    }

    /// The age of what [`lock_result`](Self::lock_result) shows as an outcome: "N초 전", and
    /// whether a newer state has made it old. `None` while nothing or "요청 중" is shown.
    pub fn lock_result_age(&self, now: Instant) -> Option<LockResultAge> {
        let (at, old) = match (self.lock_pressed, self.lock_result) {
            (Some(at), _) if now.saturating_duration_since(at) >= LOCK_REPLY_WAIT => (at, false),
            (Some(_), _) | (None, None) => return None,
            (None, Some(result)) => (result.at, result.old),
        };
        Some(LockResultAge {
            secs: now.saturating_duration_since(at).as_secs(),
            old,
        })
    }

    pub fn pairing(&self, now: Instant) -> PairingScreen<'_> {
        self.pairing.screen(self.fresh(now), now)
    }

    fn fresh(&self, now: Instant) -> bool {
        self.freshness(now).allows_changes()
    }

    fn instance(&self) -> Option<InstanceId> {
        self.last.as_ref().map(|l| l.instance_id)
    }

    // -----------------------------------------------------------------------------------------
    // What the workers report. None of these returns a change.
    // -----------------------------------------------------------------------------------------

    /// The control worker's connection.
    pub fn on_link(&mut self, link: Link, now: Instant) {
        match &link {
            Link::Connected { conn_no, .. } => {
                self.conn_no = self.conn_no.max(*conn_no);
                self.reconnect = None;
                self.next_poll = Some(now);
            }
            Link::NotConnected => {
                if self.reconnect.is_none() {
                    self.reconnect = Some((0, now + RECONNECT_STEPS[0]));
                }
                self.next_poll = None;
            }
            Link::Starting { .. } | Link::VersionMismatch(_) | Link::Untrusted(_) => {
                self.next_poll = None;
            }
        }
        // The owner's stop: "Bridge 종료 중" once the session closes, "꺼짐" once the process
        // was seen to end; any new connection ends both, and only the run it was sent to keeps
        // the stop pending.
        let run = match &link {
            Link::NotConnected => {
                if self.owner_stop.is_some() && self.stopping_since.is_none() {
                    self.stopping_since = Some(now);
                }
                None
            }
            Link::Connected { instance_id, .. } => Some(*instance_id),
            Link::VersionMismatch(m) => Some(m.instance_id),
            Link::Starting { .. } | Link::Untrusted(_) => None,
        };
        if !matches!(link, Link::NotConnected) {
            self.stopping_since = None;
            self.stop_exited = false;
            self.absent_in_a_row = 0;
            if run.is_none() || self.owner_stop != run {
                self.owner_stop = None;
            }
        }
        self.link = link;
    }

    /// The owner's "Bridge 종료(정상)" was refused or never sent: nothing was stopped. Not for
    /// an unconfirmed answer, which may have stopped it.
    pub fn on_shutdown_not_run(&mut self) {
        self.owner_stop = None;
        self.stopping_since = None;
        self.stop_exited = false;
        self.absent_in_a_row = 0;
    }

    /// Evidence that the Bridge run `instance_id` has ended: the child that this GUI started,
    /// and that served as that run, exited. Only the run of the owner's stop counts; any other
    /// exit says nothing about it. May come before the session is seen to close.
    pub fn on_bridge_exited(&mut self, instance_id: InstanceId) {
        if self.owner_stop == Some(instance_id) {
            self.stop_exited = true;
        }
    }

    /// One failed connect of the control worker. `endpoint_absent`: it found no admin endpoint
    /// at all (no pipe of that name; Unix: no socket, or nothing listens on it). The daemon
    /// keeps its listener until its process ends, so after the owner's stop
    /// [`ENDPOINT_ABSENT_IN_A_ROW`] of these in a row are the evidence that the process ended,
    /// for a Bridge that this GUI didn't start too. Any other failure breaks the row. Nothing
    /// else uses it: an absent endpoint without the owner's stop stays "not connected".
    ///
    /// Not proof in every case: a daemon whose accept loop died could have no endpoint while
    /// its process still runs. It is the best that the GUI can see without opening the data
    /// folder's lock, which a probe must never take from a starting Bridge.
    pub fn on_connect_failed(&mut self, endpoint_absent: bool) {
        if !endpoint_absent {
            self.absent_in_a_row = 0;
            return;
        }
        if self.link != Link::NotConnected || self.stopping_since.is_none() {
            return;
        }
        self.absent_in_a_row = self.absent_in_a_row.saturating_add(1);
        if self.absent_in_a_row >= ENDPOINT_ABSENT_IN_A_ROW {
            self.stop_exited = true;
        }
    }

    /// A state reply. Every session's state must also be in the shared `log` already (the
    /// session does that), so that the forced shutdown dialog can be checked against it.
    pub fn on_state(
        &mut self,
        state: LastState,
        log: &StateLog,
        now: Instant,
    ) -> Result<(), Dropped> {
        if state.conn_no < self.conn_no {
            return Err(Dropped::OldConnection);
        }
        let restarted = match &self.last {
            Some(last) if last.instance_id == state.instance_id => {
                if state.seq <= last.seq {
                    return Err(Dropped::OldSeq);
                }
                false
            }
            Some(last) if last.conn_no == state.conn_no => return Err(Dropped::OtherInstance),
            Some(_) => true,
            None => false,
        };
        self.conn_no = state.conn_no;
        if self.owner_stop.is_some_and(|id| id != state.instance_id) {
            self.owner_stop = None;
        }
        if restarted {
            self.notice = Some(Notice::Restarted);
            self.pairing.clear(ClearReason::ContextChanged);
            self.close_dialog_for_restart();
        }
        // A lock result that a newer state contradicts, or that came from another run, says
        // nothing about now. It stays, marked old: an unconfirmed lock must not disappear.
        if let Some(result) = &mut self.lock_result
            && state.read_at >= result.at
            && (restarted || !state.state.lock().locked)
        {
            result.old = true;
        }
        self.last = Some(state);
        self.revalidate(log, now);
        Ok(())
    }

    /// From the safety worker, converted with `convert::lock_outcome(result, current)`, where
    /// `current` is the run of [`last_state`](Self::last_state).
    pub fn on_lock_result(&mut self, outcome: LockOutcome, now: Instant) {
        self.lock_pressed = None;
        self.lock_result = Some(LockResult {
            outcome,
            at: now,
            old: false,
        });
        if matches!(outcome, LockOutcome::ConfirmedOtherRun { .. }) {
            // Read the state again: a read, never a change.
            self.next_poll = Some(now);
        }
    }

    /// A QR payload that `pairingQr` returned.
    pub fn on_pairing_qr(&mut self, qr: PairingQr) {
        self.pairing.set_qr(qr);
    }

    /// `pairingChanged`: clear the values, and ask again from the beginning.
    pub fn on_pairing_changed(&mut self) {
        self.pairing.clear(ClearReason::PairingChanged);
    }

    pub fn on_minimized(&mut self, minimized: bool, now: Instant) {
        let changed = self.minimized != minimized;
        self.minimized = minimized;
        if minimized {
            self.pairing.clear(ClearReason::Minimized);
        } else if changed {
            // Restored: from the newest state, with the delay starting at the next drawing.
            self.observe_pairing(now);
        }
        if self.next_poll.is_some() {
            self.next_poll = Some(now);
        }
    }

    /// Whether the pairing screen is the selected one, every frame before drawing. Entering
    /// takes the values from the newest state again, and their delay starts when drawn.
    pub fn set_pairing_screen(&mut self, shown: bool, now: Instant) {
        if self.pairing_screen == shown {
            return;
        }
        self.pairing_screen = shown;
        if shown {
            self.observe_pairing(now);
        } else {
            self.pairing.clear(ClearReason::LeftScreen);
        }
    }

    /// The owner went to another screen than pairing.
    pub fn on_left_pairing(&mut self) {
        self.pairing_screen = false;
        self.pairing.clear(ClearReason::LeftScreen);
    }

    /// A frame drew the six pairing values: the first one starts the 1 s delay.
    pub fn on_pairing_drawn(&mut self, now: Instant) {
        if self.pairing_visibility() == Visibility::Shown {
            self.pairing.drawn(now);
        }
    }

    fn pairing_visibility(&self) -> Visibility {
        match (self.minimized, self.pairing_screen) {
            (true, _) => Visibility::Minimized,
            (false, false) => Visibility::OtherScreen,
            (false, true) => Visibility::Shown,
        }
    }

    /// Once per frame. Closes what a stale state can't support, and returns the reads that are
    /// due. **Never a change.**
    pub fn tick(&mut self, now: Instant) -> Vec<Intent> {
        let mut out = Vec::new();
        // The abandon dialog doesn't need a current state: a daemon whose state can't be read
        // never sends one. It needs a current offer instead.
        let abandon = matches!(self.dialog, Some(Dialog::Abandon(_)));
        if abandon && !self.abandon_allowed(now) {
            self.close_dialog(DialogClosed::Stale, ForceClosed::Stale);
        }
        if !self.fresh(now) {
            if !abandon {
                self.close_dialog(DialogClosed::Stale, ForceClosed::Stale);
            }
            if self.last.is_some() {
                self.pairing.clear(ClearReason::Stale);
            }
        }
        if let Some((step, due)) = self.reconnect
            && now >= due
        {
            out.push(Intent::Read(ReadIntent::Reconnect));
            let next = (step + 1).min(RECONNECT_STEPS.len() - 1);
            self.reconnect = Some((next, now + RECONNECT_STEPS[next]));
        }
        if let Some(due) = self.next_poll
            && now >= due
            && matches!(self.link, Link::Connected { .. })
        {
            out.push(Intent::Read(ReadIntent::Snapshot));
            let every = if self.minimized {
                POLL_MINIMIZED
            } else {
                POLL_ACTIVE
            };
            self.next_poll = Some(now + every);
        }
        out
    }

    // -----------------------------------------------------------------------------------------
    // The owner's actions. Each returns at most one intent, for one click.
    // -----------------------------------------------------------------------------------------

    /// The lock button or Ctrl+Shift+L. Always works.
    pub fn press_lock(&mut self, now: Instant) -> Intent {
        self.lock_pressed = Some(now);
        Intent::EmergencyLock
    }

    pub fn open_unlock(&mut self, now: Instant) -> bool {
        if self.dialog.is_some() || !self.allowed(UserAction::Unlock, now) {
            return false;
        }
        match self.last.as_ref().and_then(UnlockDialog::open) {
            Some(d) => {
                self.dialog = Some(Dialog::Unlock(d));
                true
            }
            None => false,
        }
    }

    pub fn set_unlock_checked(&mut self, checked: bool) {
        if let Some(Dialog::Unlock(d)) = &mut self.dialog {
            d.set_checked(checked);
        }
    }

    /// The button, not Enter.
    pub fn confirm_unlock(&mut self, now: Instant) -> Option<Intent> {
        if !self.allowed(UserAction::Unlock, now) {
            return None;
        }
        let Some(Dialog::Unlock(d)) = &self.dialog else {
            return None;
        };
        let intent = d.confirm()?;
        self.dialog = None;
        Some(Intent::Change(intent))
    }

    pub fn open_revoke(
        &mut self,
        device_id: DeviceId,
        fingerprint: Option<String>,
        now: Instant,
    ) -> bool {
        if self.dialog.is_some() || !self.allowed(UserAction::Revoke, now) {
            return false;
        }
        let Some(last) = &self.last else {
            return false;
        };
        self.dialog = Some(Dialog::Revoke(RevokeDialog::open(
            last,
            device_id,
            fingerprint,
        )));
        true
    }

    pub fn confirm_revoke(&mut self, now: Instant) -> Option<Intent> {
        if !self.allowed(UserAction::Revoke, now) {
            return None;
        }
        let Some(Dialog::Revoke(d)) = &self.dialog else {
            return None;
        };
        let intent = d.confirm();
        self.dialog = None;
        Some(Intent::Change(intent))
    }

    /// `warning` and `revision` from the same reply the owner asked for (a `snapshot` or the
    /// answer to `shutdown`).
    pub fn open_force(
        &mut self,
        warning: ForceWarning,
        revision: UnsavedRevision,
        log: &StateLog,
        now: Instant,
    ) -> bool {
        if self.dialog.is_some() || !self.allowed(UserAction::ForceShutdown, now) {
            return false;
        }
        let dialog = ForceDialog::open(warning, revision, log);
        if let Some(why) = dialog.closed() {
            self.notice = Some(Notice::ForceClosed(why));
            return false;
        }
        self.dialog = Some(Dialog::Force(dialog));
        true
    }

    pub fn set_force_typed(&mut self, text: &str) {
        if let Some(Dialog::Force(d)) = &mut self.dialog {
            d.set_typed(text);
        }
    }

    /// Sends nothing unless the phrase is exact and the log still has the shown state.
    pub fn confirm_force(&mut self, log: &StateLog, now: Instant) -> Option<Intent> {
        if !self.allowed(UserAction::ForceShutdown, now) {
            return None;
        }
        let Some(Dialog::Force(d)) = &mut self.dialog else {
            return None;
        };
        match d.confirm(log) {
            Ok(confirmation) => {
                self.dialog = None;
                Some(Intent::Change(ChangeIntent::ForceShutdown(confirmation)))
            }
            Err(ForceRefusal::WrongPhrase) => None,
            Err(ForceRefusal::Closed(why)) => {
                self.dialog = None;
                self.notice = Some(Notice::ForceClosed(why));
                None
            }
        }
    }

    /// What the newest `snapshot` reply offered for "확인 후 종료".
    pub fn abandon_offer(&self) -> Option<AbandonOffer> {
        self.abandon_offer
    }

    /// Whether "확인 후 종료" can be offered now: the newest `snapshot` reply of the current
    /// session offered it (bridge-admin's `abandon_warning` was `Ok`: nothing unsaved, a
    /// shutdown under way, and stuck), less than 5 s ago, and the connection state allows it.
    /// **Nothing else shows the button**: no state of this crate's own is a reason.
    pub fn abandon_allowed(&self, now: Instant) -> bool {
        let Some(offer) = self.abandon_offer else {
            return false;
        };
        let same_session = matches!(
            &self.link,
            Link::Connected { instance_id, conn_no }
                if *instance_id == offer.instance_id && *conn_no == offer.conn_no
        );
        same_session
            && now.saturating_duration_since(offer.read_at) < UNCONFIRMED_AFTER
            && self.abandon_wait(now).is_none()
            && self.allowed(UserAction::AbandonShutdown, now)
    }

    /// A33: how much longer the store's close must last before it counts as stuck, so that
    /// "확인 후 종료" can be offered: what the newest state said (`stuckAfterMs`), counted down
    /// from when it arrived. The same 30 s rule as the offer (bridge-admin's `abandon_warning`)
    /// and the daemon's gate. Show it with [`crate::text::abandon_wait`]. `None`: nothing to
    /// wait for (no store close, not known, or already 30 s), or an offer that arrived after
    /// that state (a daemon whose state can't be read) decides instead.
    pub fn abandon_wait(&self, now: Instant) -> Option<Duration> {
        let last = self.last.as_ref()?;
        if self.abandon_offer.is_some_and(|o| o.read_at > last.read_at) {
            return None;
        }
        let observed = last.state.unsaved().observed()?;
        let left = observed.stuck_after_at(last.read_at, now)?;
        (!left.is_zero()).then_some(left)
    }

    /// What a `snapshot` reply of connection `conn_no` offered for an abandon: `Some` only when
    /// its `abandon_warning()` was `Ok`. Call it for every snapshot reply that
    /// [`on_state`](Self::on_state) accepted, right after it, and for every `internal` answer to
    /// `snapshot` (a daemon whose state can't be read). **Never a change.** An open abandon
    /// dialog is checked against the log again, and closes when the offer is gone.
    pub fn on_abandon_offer(
        &mut self,
        conn_no: u64,
        offer: Option<AbandonOffer>,
        log: &StateLog,
        now: Instant,
    ) {
        if conn_no < self.conn_no {
            return;
        }
        if let (Some(new), Some(old)) = (offer, self.abandon_offer)
            && new.instance_id == old.instance_id
            && new.conn_no == old.conn_no
            && new.read_at < old.read_at
        {
            return;
        }
        self.abandon_offer = offer;
        let allowed = self.abandon_allowed(now);
        let Some(Dialog::Abandon(d)) = &mut self.dialog else {
            return;
        };
        d.check(log);
        let why = match (d.closed(), offer) {
            (Some(why), _) => Some(why),
            (None, None) => Some(ForceClosed::StateChanged),
            (None, Some(o)) if Some(o.instance_id) != d.instance_id() => {
                Some(ForceClosed::Restarted)
            }
            (None, Some(_)) if !allowed => Some(ForceClosed::Stale),
            (None, Some(_)) => None,
        };
        if let Some(why) = why {
            self.close_dialog(DialogClosed::StateChanged, why);
        }
    }

    /// `warning` from the reply whose offer is [`abandon_offer`](Self::abandon_offer).
    pub fn open_abandon(&mut self, warning: AbandonWarning, log: &StateLog, now: Instant) -> bool {
        if self.dialog.is_some() || !self.abandon_allowed(now) {
            return false;
        }
        let Some(offer) = self.abandon_offer else {
            return false;
        };
        let dialog = AbandonDialog::open(warning, offer.digits, log);
        let why = match dialog.closed() {
            Some(why) => Some(why),
            None if dialog.instance_id() != Some(offer.instance_id) => Some(ForceClosed::Restarted),
            None => None,
        };
        if let Some(why) = why {
            self.notice = Some(Notice::ForceClosed(why));
            return false;
        }
        self.dialog = Some(Dialog::Abandon(dialog));
        true
    }

    pub fn set_abandon_typed(&mut self, text: &str) {
        if let Some(Dialog::Abandon(d)) = &mut self.dialog {
            d.set_typed(text);
        }
    }

    /// Sends nothing unless the phrase is exact, the offer is current and the log still has
    /// what the owner was shown.
    pub fn confirm_abandon(&mut self, log: &StateLog, now: Instant) -> Option<Intent> {
        if !self.abandon_allowed(now) {
            return None;
        }
        let Some(Dialog::Abandon(d)) = &mut self.dialog else {
            return None;
        };
        match d.confirm(log) {
            Ok(confirmation) => {
                self.dialog = None;
                Some(Intent::Change(ChangeIntent::AbandonShutdown(confirmation)))
            }
            Err(ForceRefusal::WrongPhrase) => None,
            Err(ForceRefusal::Closed(why)) => {
                self.dialog = None;
                self.notice = Some(Notice::ForceClosed(why));
                None
            }
        }
    }

    /// Cancel or Esc.
    pub fn cancel_dialog(&mut self) {
        self.close_dialog(DialogClosed::Cancelled, ForceClosed::Cancelled);
        self.notice = None;
    }

    pub fn set_pairing_checked(&mut self, checked: bool) {
        self.pairing.set_checked(checked);
    }

    pub fn approve_pairing(&mut self, now: Instant) -> Option<Intent> {
        if !self.allowed(UserAction::PairingApprove, now) {
            return None;
        }
        let fresh = self.fresh(now);
        self.pairing.approve(fresh, now).map(Intent::Change)
    }

    pub fn reject_pairing(&mut self, now: Instant) -> Option<Intent> {
        if !self.allowed(UserAction::PairingReject, now) {
            return None;
        }
        let fresh = self.fresh(now);
        self.pairing.reject(fresh).map(Intent::Change)
    }

    pub fn start_pairing(&mut self, now: Instant) -> Option<Intent> {
        if !self.allowed(UserAction::PairingStart, now) {
            return None;
        }
        let instance_id = self.instance()?;
        Some(Intent::Change(ChangeIntent::PairingStart { instance_id }))
    }

    pub fn cancel_pairing(&mut self, now: Instant) -> Option<Intent> {
        if !self.allowed(UserAction::PairingCancel, now) {
            return None;
        }
        let instance_id = self.instance()?;
        let full = self.last.as_ref()?.state.full()?;
        let session_id = full.pairing.as_ref()?.session_id;
        self.pairing.clear(ClearReason::SessionEnded);
        Some(Intent::Change(ChangeIntent::PairingCancel {
            instance_id,
            session_id,
        }))
    }

    /// "Bridge 종료(정상)" or "저장 다시 시도". Hidden once saving has stopped for good.
    pub fn shutdown(&mut self, now: Instant) -> Option<Intent> {
        let action = match self.conn_state(now) {
            ConnState::ShuttingDown => UserAction::ShutdownRetry,
            ConnState::Connected
            | ConnState::Starting
            | ConnState::DisconnectedOrStale
            | ConnState::VersionMismatch
            | ConnState::UntrustedServer
            | ConnState::ModeUnknown
            | ConnState::Stopping
            | ConnState::Stopped => UserAction::ShutdownGraceful,
        };
        if !self.allowed(action, now) || !self.retry_shown(action) {
            return None;
        }
        let instance_id = match &self.link {
            Link::Connected { instance_id, .. } => *instance_id,
            Link::VersionMismatch(m) => m.instance_id,
            Link::NotConnected | Link::Starting { .. } | Link::Untrusted(_) => return None,
        };
        // When this session closes, the Bridge is ending as asked; off once its end is seen.
        self.owner_stop = Some(instance_id);
        Some(Intent::Change(ChangeIntent::Shutdown { instance_id }))
    }

    /// "저장 다시 시도" is hidden after a permanent error.
    pub fn retry_shown(&self, action: UserAction) -> bool {
        if action != UserAction::ShutdownRetry {
            return true;
        }
        match self
            .last
            .as_ref()
            .map(|l| l.state.unsaved().saving_stopped())
        {
            Some(SavingStopped::Stopped) => false,
            Some(SavingStopped::NotReported | SavingStopped::Unknown) | None => true,
        }
    }

    /// "최근 기록 불러오기": a change, because it can repair the store (A24).
    pub fn load_audit(&mut self, now: Instant) -> Option<Intent> {
        if !self.allowed(UserAction::AuditLoad, now) {
            return None;
        }
        let instance_id = self.instance()?;
        Some(Intent::Change(ChangeIntent::AuditLoad { instance_id }))
    }

    /// Opens the dialog of one SSH/DB configuration change, bound to the daemon run of the
    /// newest state. Sends nothing. Refused for a list row of another run, and for a change
    /// that the emergency lock refuses while it is on (`configLocked`).
    pub fn open_config(&mut self, target: ConfigTarget, now: Instant) -> bool {
        if self.dialog.is_some() || !self.allowed(UserAction::ConfigChange, now) {
            return false;
        }
        let Some(last) = &self.last else {
            return false;
        };
        if target.loosens() && config::locked(last) {
            return false;
        }
        match ConfigDialog::open(last, target) {
            Some(d) => {
                self.dialog = Some(Dialog::Config(d));
                true
            }
            None => false,
        }
    }

    /// Whether the newest state has the emergency lock on (or doesn't say): the changes that
    /// loosen the configuration are off.
    pub fn config_locked(&self) -> bool {
        self.last.as_ref().is_none_or(config::locked)
    }

    /// A frame drew the configuration dialog.
    pub fn on_config_drawn(&mut self, now: Instant) {
        if let Some(Dialog::Config(d)) = &mut self.dialog {
            d.on_drawn(now);
        }
    }

    /// What the owner typed into field `i` of the configuration dialog.
    pub fn set_config_typed(&mut self, i: usize, text: &str) {
        if let Some(Dialog::Config(d)) = &mut self.dialog {
            d.set_typed(i, text);
        }
    }

    /// **The owner's click** on the configuration dialog's button, not Enter. Nothing unless
    /// every field is typed as asked, the dialog is armed, and the lock doesn't refuse it; then
    /// the dialog closes, and its typed text is wiped with it.
    pub fn confirm_config(&mut self, now: Instant) -> Option<Intent> {
        if !self.allowed(UserAction::ConfigChange, now) {
            return None;
        }
        let Some(Dialog::Config(d)) = &self.dialog else {
            return None;
        };
        if !d.armed(now) || (d.loosens() && self.config_locked()) {
            return None;
        }
        let change = d.confirm()?;
        let instance_id = d.instance_id();
        self.dialog = None;
        Some(Intent::Change(ChangeIntent::Config {
            instance_id,
            change,
        }))
    }

    // -----------------------------------------------------------------------------------------
    // Invalidation
    // -----------------------------------------------------------------------------------------

    fn revalidate(&mut self, log: &StateLog, now: Instant) {
        let Some(last) = &self.last else {
            return;
        };
        // Every dialog: the state it was opened with.
        let verdict = self.dialog.as_ref().map(|d| d.still_valid(last));
        if let Some(Err(why)) = verdict {
            let force_why = match why {
                DialogClosed::Restarted => ForceClosed::Restarted,
                DialogClosed::Stale => ForceClosed::Stale,
                DialogClosed::Cancelled => ForceClosed::Cancelled,
                DialogClosed::StateChanged => ForceClosed::StateChanged,
            };
            self.close_dialog(why, force_why);
        }
        let closed = match &mut self.dialog {
            Some(Dialog::Force(d)) => {
                d.check(log);
                d.closed()
            }
            Some(Dialog::Abandon(d)) => {
                d.check(log);
                d.closed()
            }
            Some(Dialog::Unlock(_) | Dialog::Revoke(_) | Dialog::Config(_)) | None => None,
        };
        if let Some(why) = closed {
            self.dialog = None;
            self.notice = Some(Notice::ForceClosed(why));
        }
        self.observe_pairing(now);
    }

    /// The pairing gate, from the newest state and whether the screen can be seen.
    fn observe_pairing(&mut self, now: Instant) {
        let Some(last) = &self.last else {
            return;
        };
        let ctx = GateContext {
            instance_id: last.instance_id,
            conn_no: last.conn_no,
        };
        let (view, blocked): (Option<&PairingView>, Option<ClearReason>) = match &last.state {
            StateKind::Full(s) => {
                let blocked = if s.lock().locked {
                    Some(ClearReason::Locked)
                } else {
                    match self.conn_state(now) {
                        ConnState::Connected => None,
                        ConnState::ShuttingDown => Some(ClearReason::ShuttingDown),
                        ConnState::Starting
                        | ConnState::DisconnectedOrStale
                        | ConnState::VersionMismatch
                        | ConnState::UntrustedServer
                        | ConnState::ModeUnknown
                        | ConnState::Stopping
                        | ConnState::Stopped => Some(ClearReason::Stale),
                    }
                };
                (s.pairing.as_ref(), blocked)
            }
            // Pairing is unknown: hide approval.
            StateKind::Minimal(_) => (None, Some(ClearReason::SessionEnded)),
        };
        let visibility = self.pairing_visibility();
        self.pairing.observe(view, ctx, visibility, blocked);
    }

    fn close_dialog_for_restart(&mut self) {
        self.close_dialog(DialogClosed::Restarted, ForceClosed::Restarted);
    }

    fn close_dialog(&mut self, why: DialogClosed, force_why: ForceClosed) {
        let Some(dialog) = self.dialog.take() else {
            return;
        };
        self.notice = Some(match dialog {
            Dialog::Force(mut d) => {
                d.close(force_why);
                Notice::ForceClosed(d.closed().unwrap_or(force_why))
            }
            Dialog::Abandon(mut d) => {
                d.close(force_why);
                Notice::ForceClosed(d.closed().unwrap_or(force_why))
            }
            Dialog::Unlock(_) | Dialog::Revoke(_) | Dialog::Config(_) => Notice::DialogClosed(why),
        });
        if why == DialogClosed::Restarted {
            self.notice = Some(Notice::Restarted);
        }
    }
}
