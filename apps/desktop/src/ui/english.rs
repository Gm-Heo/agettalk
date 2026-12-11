//! The safety texts in English, only for when no Korean font can be loaded (design section 6,
//! "글꼴을 불러오지 못함"). egui's own fonts have no ■ or ▲, so the shapes are ASCII here:
//! `[#]` for locked, `/!\` for warnings, `?` for unknown. The same rules as `admin_view::text`:
//! exhaustive matches, nothing unconfirmed is ever called "not locked" or "failed", and the
//! network always comes first.

use admin_view::actions::ConnState;
use admin_view::app::LockResultView;
use admin_view::convert::{LockNotConfirmed, LockOutcome};
use admin_view::status::{LockLine, LockSaveLine};
use bridge_admin::proto::{FrozenPersistence, SaveState};

pub const LOCK_BUTTON: &str = "[#] Emergency remote lock  Ctrl+Shift+L";
pub const FONT_MISSING: &str = "The Korean font could not be loaded. Only the safety texts are \
     shown, in English. The other screens can't be shown.";
pub const NOT_AVAILABLE: &str = "Not available without the Korean font.";
pub const RESTARTED: &str = "The Bridge has restarted. The results of the earlier run can't be \
     confirmed.";

pub fn conn_state(c: ConnState) -> &'static str {
    match c {
        ConnState::Connected => "Connected",
        ConnState::Starting => "Bridge starting…",
        ConnState::DisconnectedOrStale => "Not connected, or the state is old · last known state",
        ConnState::ShuttingDown => "Shutting down",
        ConnState::VersionMismatch => {
            "Different versions · only the emergency lock and a graceful stop are possible"
        }
        ConnState::UntrustedServer => "Another program on this PC may be posing as the Bridge",
        ConnState::ModeUnknown => "Unknown state · normal controls are hidden",
        ConnState::Stopping => "Bridge stopping · waiting for its process to end",
        ConnState::Stopped => "Bridge off · it ended after your stop request",
    }
}

fn save_state(s: SaveState) -> &'static str {
    match s {
        SaveState::Pending => {
            "locked now, being saved to disk; a restart before it is saved may undo it"
        }
        SaveState::Saved => "locked, and saved to disk",
        SaveState::NotSaved => "locked now, but not saved; a restart may undo it",
        SaveState::Unknown => "locked now; whether it is saved is unknown; a restart may undo it",
        SaveState::SavedRollbackProtectionBehind => {
            "locked and saved, but the rollback protection wasn't updated"
        }
    }
}

pub fn lock_line(line: &LockLine) -> String {
    match *line {
        LockLine::Unknown => "? Lock state unknown".to_owned(),
        LockLine::Locked {
            number,
            save,
            retry_ok: _,
            current,
        } => {
            let number = number.map(|n| format!(" (#{n})")).unwrap_or_default();
            let save = match save {
                LockSaveLine::Known(s) => save_state(s),
                LockSaveLine::Unclear(_) => "save state unknown",
            };
            let text = format!("[#] Locked{number} — {save}");
            if current {
                text
            } else {
                format!("Last known state: {text}")
            }
        }
        LockLine::NotLocked { unclear, current } => {
            let mut text = "Unlocked".to_owned();
            if unclear.is_some() {
                text.push_str(" · save state unknown");
            }
            if current {
                text
            } else {
                format!("? Lock state not confirmed (last known: {text})")
            }
        }
    }
}

fn frozen(p: FrozenPersistence) -> &'static str {
    match p {
        FrozenPersistence::Pending => {
            "Locked now. Being saved to disk; a restart before it is saved may undo it."
        }
        FrozenPersistence::NotSaved => "Locked now, but not saved. A restart may undo it.",
        FrozenPersistence::Unrecognized => {
            "Locked now. Whether it is saved is unknown. A restart may undo it."
        }
    }
}

pub fn lock_result(view: LockResultView) -> Option<String> {
    match view {
        LockResultView::None => None,
        LockResultView::Requesting => Some("Lock requested… not confirmed yet.".to_owned()),
        LockResultView::Outcome(LockOutcome::NotConfirmed(why)) => {
            let reason = match why {
                LockNotConfirmed::NothingThisTime(_) | LockNotConfirmed::Unconfirmed(_) => "",
                LockNotConfirmed::NoReplyInTime => " (no reply within 2 s)",
            };
            Some(format!(
                "Could not confirm the lock.{reason} Press again. If it stays unconfirmed, \
                 disconnect this PC from the network. Running CLIs keep running, and the lock \
                 isn't saved by that."
            ))
        }
        LockResultView::Outcome(LockOutcome::Confirmed { persistence, .. }) => {
            Some(frozen(persistence).to_owned())
        }
        LockResultView::Outcome(LockOutcome::ConfirmedOtherRun { persistence, .. }) => {
            Some(format!(
                "Confirmed by an earlier Bridge run: {} Reading the state again.",
                frozen(persistence)
            ))
        }
    }
}

pub fn warnings(n: usize) -> String {
    format!("/!\\ Warnings {n}")
}

// The Bridge switch (turning the Bridge off cuts remote access: a safety control).
pub const SHUTDOWN_NOTE: &str = "The Bridge cuts the network first and waits for its saves.";
pub const START_NOTE: &str =
    "Starts the Bridge on this PC. It keeps running when this window is closed.";
pub const START_UNAVAILABLE: &str = "This window can't start the Bridge.";
pub const CANCEL: &str = "Cancel";
pub const STOP_CONFIRM: &str = "Turn off";

/// The switch's words (`admin_view::text::POWER_*`) in English; ASCII only (no `…`).
pub fn power_words(korean: &str) -> &'static str {
    use admin_view::text as t;
    match korean {
        k if k == t::POWER_ON => "Bridge on",
        k if k == t::POWER_OFF => "Bridge off",
        k if k == t::POWER_NOT_CONNECTED => "Bridge not connected",
        k if k == t::POWER_STARTING => "Bridge starting...",
        k if k == t::POWER_STOPPING => "Bridge stopping...",
        _ => "Bridge: check needed",
    }
}

/// [`admin_view::text::stop_cuts`] in English.
pub fn stop_cuts(
    devices: Option<u32>,
    running: Option<u64>,
    ai_rooms: Option<usize>,
) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(n @ 1..) = devices {
        parts.push(format!("{n} connected device(s)"));
    }
    if let Some(n @ 1..) = ai_rooms {
        parts.push(format!("{n} running AI room(s)"));
    }
    if let Some(n @ 1..) = running {
        parts.push(format!("{n} operation(s) in progress"));
    }
    let mut out = Vec::new();
    if !parts.is_empty() {
        out.push(format!("This cuts {}.", parts.join(", ")));
    }
    if ai_rooms.is_none() {
        out.push("AI rooms may be running.".to_owned());
    }
    if devices.is_none() || running.is_none() {
        out.push("Devices may be connected or operations in progress.".to_owned());
    }
    (!out.is_empty()).then(|| out.join(" "))
}

// The notification area (B2, Windows). The OS draws these with its own font, but a PC without
// the Korean font may have no Korean glyphs at all.
pub const TRAY_NAME: &str = "AGETTALK admin";
pub const TRAY_OPEN: &str = "Open the admin window";
pub const TRAY_LOCK: &str = "[#] Emergency remote lock… (opens the window)";
pub const TRAY_QUIT: &str = "Quit the admin window (the Bridge keeps running)";
pub const TRAY_LOCKED: &str = "[#] Remote access locked";
pub const TRAY_PAIRING: &str = "/!\\ A pairing request is waiting. Open the window.";

pub fn tray_state(c: ConnState) -> &'static str {
    match c {
        ConnState::Connected => "Bridge running",
        ConnState::Starting => "Bridge starting…",
        ConnState::DisconnectedOrStale => "Not connected, or the state is old",
        ConnState::ShuttingDown => "Bridge shutting down",
        ConnState::VersionMismatch => "Different versions · check the window",
        ConnState::UntrustedServer => "Bridge not trusted · check the window",
        ConnState::ModeUnknown => "Unknown state · check the window",
        ConnState::Stopping => "Bridge stopping…",
        ConnState::Stopped => "Bridge off (as requested)",
    }
}
