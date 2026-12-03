//! The forced shutdown warning and dialog (design section 3.6, A14, A15, A28).
//!
//! [`ForceScreenRecorder`] takes all seven parts of a `ForceWarning` and keeps them for egui
//! to draw. [`ForceDialog`] holds the `ShownWarning`, checks it against the shared `StateLog`
//! for every state that arrives and again just before the confirmation, and only gives a
//! confirmation for the exact phrase `FORCE <last 4 digits of the revision>`.

use std::convert::Infallible;
use std::time::Instant;

use bridge_admin::proto::{
    ForceConfirmation, ForceRisk, ForceWarning, ForceWarningScreen, InstanceId, RunningOperations,
    SavingStopped, ShownWarning, ShutdownConcerns, StateLog, UnsavedCounts, UnsavedItem,
    UnsavedObserved, UnsavedRevision,
};

/// Everything that `ForceWarning::show` passed. egui draws only this.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ForceScreenRecorder {
    pub risks: Vec<ForceRisk>,
    pub counts: Option<UnsavedCounts>,
    pub items: Option<(Vec<UnsavedItem>, u64)>,
    pub running: Option<Vec<RunningOperations>>,
    pub saving: Option<SavingStopped>,
    /// Part of what the owner confirms.
    pub concerns: Option<ShutdownConcerns>,
    /// **Not** part of what the owner confirms: show it apart, with when it was read. The inner
    /// `None` is "unknown".
    pub observed: Option<(Option<UnsavedObserved>, Instant)>,
}

impl ForceScreenRecorder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether every one of the seven parts arrived (and every risk once). A dialog that isn't
    /// complete is never shown.
    pub fn is_complete(&self) -> bool {
        ForceRisk::ALL.iter().all(|r| self.risks.contains(r))
            && self.counts.is_some()
            && self.items.is_some()
            && self.running.is_some()
            && self.saving.is_some()
            && self.concerns.is_some()
            && self.observed.is_some()
    }
}

impl ForceWarningScreen for ForceScreenRecorder {
    type Error = Infallible;

    fn risk(&mut self, risk: ForceRisk) -> Result<(), Infallible> {
        if !self.risks.contains(&risk) {
            self.risks.push(risk);
        }
        Ok(())
    }

    fn counts(&mut self, counts: &UnsavedCounts) -> Result<(), Infallible> {
        self.counts = Some(*counts);
        Ok(())
    }

    fn items(&mut self, items: &[UnsavedItem], omitted: u64) -> Result<(), Infallible> {
        self.items = Some((items.to_vec(), omitted));
        Ok(())
    }

    fn running(&mut self, running: &[RunningOperations]) -> Result<(), Infallible> {
        self.running = Some(running.to_vec());
        Ok(())
    }

    fn saving(&mut self, saving: SavingStopped) -> Result<(), Infallible> {
        self.saving = Some(saving);
        Ok(())
    }

    fn concerns(&mut self, concerns: &ShutdownConcerns) -> Result<(), Infallible> {
        self.concerns = Some(*concerns);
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

/// The phrase that the owner types: `FORCE` and the last four digits of the revision, as the CLI
/// asks for it.
pub fn force_phrase(revision: UnsavedRevision) -> String {
    format!("FORCE {:04}", revision.get() % 10_000)
}

/// The one rule for the confirm button of the forced shutdown dialog: an open dialog, all
/// seven parts shown, and **exactly** the phrase typed. [`ForceDialog::confirm_enabled`] and
/// the egui dialog both use it, so that a frame test can check it without a daemon's
/// `ForceWarning` (which only a session's reply can make).
pub fn confirm_allowed(
    open: bool,
    screen: &ForceScreenRecorder,
    phrase: &str,
    typed: &str,
) -> bool {
    open && screen.is_complete() && typed == phrase
}

/// Why the dialog closed or refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForceClosed {
    /// "표시한 상태가 바뀌었습니다. 새 상태를 확인하세요."
    StateChanged,
    /// The state is older than 5 s.
    Stale,
    /// Another daemon run.
    Restarted,
    Cancelled,
    /// The confirmation was given. The dialog is gone with it.
    Confirmed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForceRefusal {
    /// The typed text isn't the phrase. Nothing is sent, and the dialog stays.
    WrongPhrase,
    /// The dialog has closed. See [`ForceDialog::closed`].
    Closed(ForceClosed),
}

#[derive(Debug)]
pub struct ForceDialog {
    shown: Option<ShownWarning>,
    screen: ForceScreenRecorder,
    phrase: String,
    typed: String,
    closed: Option<ForceClosed>,
}

impl ForceDialog {
    /// `warning` and `revision` must come from the same state reply (`Reply::force_warning` and
    /// that reply's `unsaved.revision()`). The warning is checked against the log at once.
    pub fn open(warning: ForceWarning, revision: UnsavedRevision, log: &StateLog) -> Self {
        let mut screen = ForceScreenRecorder::new();
        // The recorder can't fail.
        let Ok(shown) = warning.show(&mut screen);
        let mut dialog = ForceDialog {
            shown: Some(shown),
            screen,
            phrase: force_phrase(revision),
            typed: String::new(),
            closed: None,
        };
        dialog.check(log);
        dialog
    }

    pub fn screen(&self) -> &ForceScreenRecorder {
        &self.screen
    }

    pub fn phrase(&self) -> &str {
        &self.phrase
    }

    pub fn instance_id(&self) -> Option<InstanceId> {
        self.shown.as_ref().map(ShownWarning::instance_id)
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

    /// The confirm button: only with the exact phrase, and only while open.
    pub fn confirm_enabled(&self) -> bool {
        confirm_allowed(self.is_open(), &self.screen, &self.phrase, &self.typed)
    }

    /// Call it after every state that any session receives. Closes the dialog if the state
    /// that the owner was shown has changed.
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
    pub fn confirm(&mut self, log: &StateLog) -> Result<ForceConfirmation, ForceRefusal> {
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
