//! "확인 후 종료": the abandon warning and dialog (design section 3.6, A30-가, A31).
//!
//! It works like the forced shutdown dialog ([`crate::force`]), with a screen of its own:
//! [`AbandonScreenRecorder`] takes every part of an `AbandonWarning` (the three risks, why the
//! shutdown is stuck, and what was observed apart), and [`AbandonDialog`] holds the
//! `ShownAbandon`, checks it against the shared `StateLog` for every state that arrives and
//! again just before the confirmation, and only gives a confirmation for the exact phrase
//! `ABANDON <4 digits>`.
//!
//! Whether to offer it at all is bridge-admin's decision (`Reply::abandon_warning`): never with
//! anything unsaved, never while running, and only when the shutdown can't finish by itself.
//! The warning can also come from the `internal` answer of a daemon whose state can't be read
//! ([`AbandonWhy::StateUnreadable`]).

use std::convert::Infallible;
use std::time::Instant;

use bridge_admin::proto::{
    AbandonConfirmation, AbandonRisk, AbandonWarning, AbandonWarningScreen, AbandonWhy, InstanceId,
    ShownAbandon, StateLog, UnsavedObserved, UnsavedRevision,
};

use crate::force::{ForceClosed, ForceRefusal};

/// Everything that `AbandonWarning::show` passed. egui and the CLI draw only this.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AbandonScreenRecorder {
    pub risks: Vec<AbandonRisk>,
    /// Part of what the owner confirms.
    pub why: Option<AbandonWhy>,
    /// **Not** part of what the owner confirms: show it apart, with when it was read. The inner
    /// `None` is "unknown" (always for a state that can't be read).
    pub observed: Option<(Option<UnsavedObserved>, Instant)>,
}

impl AbandonScreenRecorder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether every part arrived (and every risk once). A dialog that isn't complete is never
    /// shown.
    pub fn is_complete(&self) -> bool {
        AbandonRisk::ALL.iter().all(|r| self.risks.contains(r))
            && self.why.is_some()
            && self.observed.is_some()
    }
}

impl AbandonWarningScreen for AbandonScreenRecorder {
    type Error = Infallible;

    fn risk(&mut self, risk: AbandonRisk) -> Result<(), Infallible> {
        if !self.risks.contains(&risk) {
            self.risks.push(risk);
        }
        Ok(())
    }

    fn why(&mut self, why: AbandonWhy) -> Result<(), Infallible> {
        self.why = Some(why);
        Ok(())
    }

    fn observed(
        &mut self,
        observed: Option<&UnsavedObserved>,
        read_at: Instant,
    ) -> Result<(), Infallible> {
        self.observed = Some((observed.cloned(), read_at));
        Ok(())
    }
}

/// The four digits of the phrase, from the reply that the warning came from: the revision of
/// its state, like `FORCE`, or the reply's `seq` when the state couldn't be read (`internal`
/// has no revision). Either way they are bound to that one reply.
pub fn abandon_digits(revision: Option<UnsavedRevision>, seq: u64) -> u64 {
    revision.map_or(seq, UnsavedRevision::get)
}

/// The phrase that the owner types: `ABANDON` and four digits (see [`abandon_digits`]), the
/// same in the GUI and the CLI.
pub fn abandon_phrase(digits: u64) -> String {
    format!("ABANDON {:04}", digits % 10_000)
}

/// The one rule for the confirm button: an open dialog, every part shown, and **exactly** the
/// phrase typed. [`AbandonDialog::confirm_enabled`] and the egui dialog both use it.
pub fn confirm_allowed(
    open: bool,
    screen: &AbandonScreenRecorder,
    phrase: &str,
    typed: &str,
) -> bool {
    open && screen.is_complete() && !phrase.is_empty() && typed == phrase
}

/// That the newest `snapshot` reply of a session offered an abandon (`Reply::abandon_warning`
/// was `Ok`). Plain values, so that the view-model can decide about the button without the
/// warning itself, which only the reply can make.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbandonOffer {
    pub instance_id: InstanceId,
    pub conn_no: u64,
    /// When the reply arrived.
    pub read_at: Instant,
    /// See [`abandon_digits`].
    pub digits: u64,
}

/// The dialog. Its closing reasons and refusals are those of the forced shutdown dialog.
#[derive(Debug)]
pub struct AbandonDialog {
    shown: Option<ShownAbandon>,
    screen: AbandonScreenRecorder,
    phrase: String,
    typed: String,
    closed: Option<ForceClosed>,
}

impl AbandonDialog {
    /// `warning` and `digits` must come from the same reply. The warning is checked against the
    /// log at once.
    pub fn open(warning: AbandonWarning, digits: u64, log: &StateLog) -> Self {
        let mut screen = AbandonScreenRecorder::new();
        // The recorder can't fail.
        let Ok(shown) = warning.show(&mut screen);
        let mut dialog = AbandonDialog {
            shown: Some(shown),
            screen,
            phrase: abandon_phrase(digits),
            typed: String::new(),
            closed: None,
        };
        dialog.check(log);
        dialog
    }

    pub fn screen(&self) -> &AbandonScreenRecorder {
        &self.screen
    }

    pub fn phrase(&self) -> &str {
        &self.phrase
    }

    pub fn instance_id(&self) -> Option<InstanceId> {
        self.shown.as_ref().map(ShownAbandon::instance_id)
    }

    pub fn typed(&self) -> &str {
        &self.typed
    }

    pub fn set_typed(&mut self, text: &str) {
        self.typed.clear();
        self.typed.push_str(text);
    }

    pub fn closed(&self) -> Option<ForceClosed> {
        self.closed
    }

    pub fn is_open(&self) -> bool {
        self.closed.is_none() && self.shown.is_some()
    }

    pub fn confirm_enabled(&self) -> bool {
        confirm_allowed(self.is_open(), &self.screen, &self.phrase, &self.typed)
    }

    /// Call it after every state that any session receives, and for every reply that offers an
    /// abandon. Closes the dialog if a newer state has replaced what the owner was shown.
    pub fn check(&mut self, log: &StateLog) {
        if let Some(shown) = self.shown.take() {
            match shown.check(log) {
                Ok(shown) => self.shown = Some(shown),
                Err(_) => self.close(ForceClosed::StateChanged),
            }
        }
    }

    pub fn close(&mut self, why: ForceClosed) {
        self.shown = None;
        self.typed.clear();
        if self.closed.is_none() {
            self.closed = Some(why);
        }
    }

    /// **The owner's click.** Checks the phrase, then the log once more, and gives the
    /// confirmation for one transmission. Never call it again for the same dialog.
    pub fn confirm(&mut self, log: &StateLog) -> Result<AbandonConfirmation, ForceRefusal> {
        if let Some(why) = self.closed {
            return Err(ForceRefusal::Closed(why));
        }
        if !self.confirm_enabled() {
            return Err(ForceRefusal::WrongPhrase);
        }
        self.check(log);
        let shown = match (self.closed, self.shown.take()) {
            (None, Some(shown)) => shown,
            (closed, _) => {
                return Err(ForceRefusal::Closed(
                    closed.unwrap_or(ForceClosed::StateChanged),
                ));
            }
        };
        self.close(ForceClosed::Confirmed);
        Ok(shown.confirm())
    }
}
