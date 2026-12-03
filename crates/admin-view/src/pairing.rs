//! The pairing approval gate (design section 3.4).
//!
//! - All six values of [`Shown`] are on the screen, and an approval sends exactly the values of
//!   the frame in which the owner clicked.
//! - If any of the six changes, or the session, the connection or the daemon run does, the
//!   checkbox goes off and the 1 s delay starts again.
//! - The 1 s delay counts from the first frame that **drew** the values ([`PairingGate::drawn`]),
//!   not from the state that brought them.
//! - Values are only kept while the pairing screen is shown and the window isn't minimised
//!   ([`Visibility`]). Anything else counts as blocked: nothing is kept, and a later state
//!   doesn't bring them back until the screen is shown again.
//! - The QR is only kept in `open`, the SAS only in `pending`. Both go on expiry, a lock, a
//!   cancel, a shutdown, a new connection or run, another screen, or a minimised window.
//! - Nothing here approves by itself: only [`PairingGate::approve`], the owner's click, returns
//!   an intent.

use std::time::{Duration, Instant};

use bridge_admin::proto::{InstanceId, PairingPhase, PairingQr, PairingView, SessionId, Shown};

use crate::intent::ChangeIntent;

/// The approve button stays off this long after a frame first drew the values: after they
/// appear, change, or come back with a screen entry or a restore.
pub const APPROVE_DELAY: Duration = Duration::from_secs(1);

/// Whether the owner can see the pairing screen now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Visibility {
    /// The pairing screen is selected and the window isn't minimised.
    Shown,
    /// Another screen is selected.
    OtherScreen,
    Minimized,
}

/// Where the values came from. A change of either resets the gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateContext {
    pub instance_id: InstanceId,
    pub conn_no: u64,
}

/// Why the gate let go of everything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClearReason {
    /// Expired, cancelled, ended or rejected: the session isn't in `open` or `pending` any more.
    SessionEnded,
    Locked,
    ShuttingDown,
    ContextChanged,
    LeftScreen,
    Minimized,
    /// `pairingChanged`: start the check again from the beginning.
    PairingChanged,
    /// The state is older than 5 s.
    Stale,
}

#[derive(Debug, Default)]
pub struct PairingGate {
    ctx: Option<GateContext>,
    /// The session and phase of the newest state.
    phase: Option<(SessionId, PairingPhase)>,
    remaining_ms: Option<u64>,
    /// The six values on the screen, only in `pending`.
    shown: Option<Shown>,
    /// The first frame that drew `shown` as it is now. `None` until a frame draws it.
    shown_since: Option<Instant>,
    checked: bool,
    /// Only in `open`, for the same session.
    qr: Option<PairingQr>,
    last_clear: Option<ClearReason>,
}

/// What the pairing screen draws.
#[derive(Debug)]
pub struct PairingScreen<'a> {
    pub phase: Option<(SessionId, PairingPhase)>,
    pub remaining_ms: Option<u64>,
    /// All six, or none.
    pub shown: Option<&'a Shown>,
    pub qr: Option<&'a PairingQr>,
    pub checked: bool,
    pub approve_enabled: bool,
    /// Why the values were last cleared, for a notice.
    pub last_clear: Option<ClearReason>,
}

impl PairingGate {
    pub fn new() -> Self {
        Self::default()
    }

    /// For every accepted state, and when the screen is shown again. `blocked` is the reason if
    /// the bridge is locked or shutting down, or the state can't be used for an approval. A
    /// `visibility` other than [`Visibility::Shown`] blocks too. Blocked, everything is cleared
    /// and nothing is kept.
    pub fn observe(
        &mut self,
        view: Option<&PairingView>,
        ctx: GateContext,
        visibility: Visibility,
        blocked: Option<ClearReason>,
    ) {
        if self.ctx != Some(ctx) {
            if self.ctx.is_some() {
                self.clear(ClearReason::ContextChanged);
            }
            self.ctx = Some(ctx);
        }
        let blocked = match visibility {
            Visibility::Shown => blocked,
            Visibility::OtherScreen => Some(ClearReason::LeftScreen),
            Visibility::Minimized => Some(ClearReason::Minimized),
        };
        if let Some(why) = blocked {
            self.clear(why);
            self.phase = view.map(|v| (v.session_id, v.phase));
            self.remaining_ms = view.map(|v| v.remaining_ms.get());
            return;
        }
        self.phase = view.map(|v| (v.session_id, v.phase));
        self.remaining_ms = view.map(|v| v.remaining_ms.get());

        // The QR belongs to one session in `open`.
        let qr_ok = matches!(view, Some(v) if v.phase == PairingPhase::Open);
        let qr_same = match (&self.qr, view) {
            (Some(qr), Some(v)) => qr.session_id == v.session_id,
            _ => false,
        };
        if !(qr_ok && qr_same) {
            self.qr = None;
        }

        let next = view.and_then(shown_of);
        match (&self.shown, &next) {
            (None, None) => {}
            (Some(old), Some(new)) if !differs(old, new) => {}
            (_, None) => {
                self.shown = None;
                self.shown_since = None;
                self.checked = false;
                if !matches!(view, Some(v) if v.phase == PairingPhase::Approving) {
                    self.last_clear = Some(ClearReason::SessionEnded);
                }
            }
            (_, Some(_)) => {
                // The delay starts when a frame draws them (`drawn`).
                self.shown = next;
                self.shown_since = None;
                self.checked = false;
            }
        }
    }

    /// A frame drew the six values. The first such frame starts the 1 s delay.
    pub fn drawn(&mut self, now: Instant) {
        if self.shown.is_some() && self.shown_since.is_none() {
            self.shown_since = Some(now);
        }
    }

    /// The QR payload from `pairingQr`. Kept only while the newest state has that session in
    /// `open`.
    pub fn set_qr(&mut self, qr: PairingQr) {
        if self.phase == Some((qr.session_id, PairingPhase::Open)) {
            self.qr = Some(qr);
        }
    }

    /// Lets go of the QR, the SAS, the six values and the checkbox.
    pub fn clear(&mut self, why: ClearReason) {
        self.qr = None;
        self.shown = None;
        self.shown_since = None;
        self.checked = false;
        self.last_clear = Some(why);
    }

    /// Whether the six values are on the screen.
    pub fn has_values(&self) -> bool {
        self.shown.is_some()
    }

    /// The owner's checkbox. It can only be on while values are shown.
    pub fn set_checked(&mut self, checked: bool) {
        self.checked = checked && self.shown.is_some();
    }

    pub fn approve_enabled(&self, fresh: bool, now: Instant) -> bool {
        let waited = self
            .shown_since
            .is_some_and(|since| now.saturating_duration_since(since) >= APPROVE_DELAY);
        fresh && self.checked && self.shown.is_some() && waited && self.ctx.is_some()
    }

    /// **The owner's click.** Returns exactly what is on the screen in this frame, or nothing
    /// if the button isn't enabled. The checkbox goes off, so a second click sends nothing.
    pub fn approve(&mut self, fresh: bool, now: Instant) -> Option<ChangeIntent> {
        if !self.approve_enabled(fresh, now) {
            return None;
        }
        let (ctx, shown) = (self.ctx?, self.shown.clone()?);
        self.checked = false;
        Some(ChangeIntent::PairingApprove {
            instance_id: ctx.instance_id,
            shown,
        })
    }

    /// **The owner's click** on "거절". Needs a request on the screen.
    pub fn reject(&mut self, fresh: bool) -> Option<ChangeIntent> {
        let ctx = self.ctx?;
        let shown = self.shown.as_ref()?;
        if !fresh {
            return None;
        }
        let intent = ChangeIntent::PairingReject {
            instance_id: ctx.instance_id,
            session_id: shown.session_id,
            pairing_id: shown.pairing_id,
        };
        self.checked = false;
        Some(intent)
    }

    pub fn screen(&self, fresh: bool, now: Instant) -> PairingScreen<'_> {
        PairingScreen {
            phase: self.phase,
            remaining_ms: self.remaining_ms,
            shown: self.shown.as_ref(),
            qr: self.qr.as_ref(),
            checked: self.checked,
            approve_enabled: self.approve_enabled(fresh, now),
            last_clear: self.last_clear,
        }
    }
}

/// The six values, if the state can be approved: `pending` with a SAS.
pub fn shown_of(view: &PairingView) -> Option<Shown> {
    if view.phase != PairingPhase::Pending {
        return None;
    }
    let request = view.request.as_ref()?;
    Some(Shown {
        session_id: view.session_id,
        pairing_id: request.pairing_id,
        sas: request.sas.clone()?,
        device_spki_fingerprint: request.device_spki_fingerprint.clone(),
        device_name: request.device_name.clone(),
        platform: request.platform,
    })
}

/// Whether any of the six values differs. Destructured, so that a seventh field doesn't compile
/// until someone has decided about it.
pub fn differs(a: &Shown, b: &Shown) -> bool {
    let Shown {
        session_id,
        pairing_id,
        sas,
        device_spki_fingerprint,
        device_name,
        platform,
    } = a;
    *session_id != b.session_id
        || *pairing_id != b.pairing_id
        || *sas != b.sas
        || *device_spki_fingerprint != b.device_spki_fingerprint
        || *device_name != b.device_name
        || *platform != b.platform
}
