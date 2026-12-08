//! The state that the home screen and the global bar show (design sections 3.1, 3.2 and 4).
//!
//! Everything is built from the newest accepted state reply ([`LastState`]) and the time.
//! Whatever the reply doesn't say is "알 수 없음", never "none", "0", "saved" or "healthy".

use std::time::Instant;

use bridge_admin::proto::{
    AdminChannel, ExitBlocker, InstanceId, Lifecycle, LockPersistence, LockView, MinimalSnapshot,
    Mode, NoDetails, OperationKind, SaveState, SavingStopped, ShutdownConcerns, ShutdownMeaning,
    Snapshot, UnclearLock, UnsavedView,
};

use crate::freshness::{Freshness, freshness};

/// A state reply that the control worker received, with where it came from. Built only from a
/// `ReadResult::Answered` of a `snapshot` (or `snapshotMinimal`).
#[derive(Debug, Clone)]
pub struct LastState {
    pub instance_id: InstanceId,
    /// The connection number, which goes up across both workers (design section 4).
    pub conn_no: u64,
    /// The reply's `seq`.
    pub seq: u64,
    /// When the reply arrived.
    pub read_at: Instant,
    pub state: StateKind,
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)] // one newest state is kept
pub enum StateKind {
    Full(Box<Snapshot>),
    /// The daemon couldn't build the full snapshot. Mode, pairing, devices and the server are
    /// unknown, not "none".
    Minimal(MinimalSnapshot),
}

impl StateKind {
    pub fn lock(&self) -> LockView {
        match self {
            StateKind::Full(s) => s.lock(),
            StateKind::Minimal(s) => s.lock(),
        }
    }

    pub fn shutdown_meaning(&self) -> ShutdownMeaning {
        match self {
            StateKind::Full(s) => s.shutdown_meaning(),
            StateKind::Minimal(s) => s.shutdown_meaning(),
        }
    }

    pub fn unsaved(&self) -> &UnsavedView {
        match self {
            StateKind::Full(s) => &s.unsaved,
            StateKind::Minimal(s) => &s.unsaved,
        }
    }

    /// The daemon's own report on its admin channel. Read it with
    /// [`AdminChannelReport::from_wire`](crate::health::AdminChannelReport::from_wire).
    pub fn admin_channel(&self) -> AdminChannel {
        match self {
            StateKind::Full(s) => s.admin_channel,
            StateKind::Minimal(s) => s.admin_channel,
        }
    }

    /// `None`: a lifecycle that this version doesn't know. Never show it on its own.
    pub fn lifecycle(&self) -> Option<Lifecycle> {
        match self {
            StateKind::Full(s) => s.lifecycle.known(),
            StateKind::Minimal(s) => s.lifecycle.known(),
        }
    }

    pub fn mode(&self) -> ModeLine {
        match self {
            StateKind::Full(s) => match s.mode {
                Mode::Normal => ModeLine::Normal,
                Mode::Unrecognized => ModeLine::Unrecognized,
            },
            StateKind::Minimal(_) => ModeLine::Unknown,
        }
    }

    pub fn full(&self) -> Option<&Snapshot> {
        match self {
            StateKind::Full(s) => Some(s),
            StateKind::Minimal(_) => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeLine {
    Normal,
    /// A mode from a newer daemon: hide the normal controls, keep the lock.
    Unrecognized,
    /// The reply had no mode (minimal snapshot), or there is no state.
    Unknown,
}

/// The lock line. `current` is false when the state is older than
/// [`UNCONFIRMED_AFTER`](crate::freshness::UNCONFIRMED_AFTER): then it is only "마지막으로 확인한
/// 상태", and never a claim about now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockLine {
    /// No state was ever read: "차단 여부 알 수 없음".
    Unknown,
    Locked {
        /// For display only. `None`: the daemon couldn't send it.
        number: Option<u64>,
        save: LockSaveLine,
        /// Whether "다시 시도하세요" may be shown (saving isn't known to have stopped).
        retry_ok: bool,
        current: bool,
    },
    NotLocked {
        /// The values didn't fit together. Only `locked` decides, but say that it's unclear.
        unclear: Option<UnclearLock>,
        current: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockSaveLine {
    Known(SaveState),
    Unclear(UnclearLock),
}

/// What a restart might undo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsavedLine {
    /// No state.
    Unknown,
    /// The details fit together and the count.
    Known {
        locks: u64,
        revocations: u64,
        pending: u64,
        not_saved: u64,
        unknown: u64,
        /// Not listed, but counted.
        omitted: u64,
    },
    /// "알 수 없음", **also if `reported` is 0**.
    NoDetails { why: NoDetails, reported: u64 },
}

/// One reason why the daemon can't exit yet. An unknown reason is kept, as "다른 이유".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockerLine {
    Known(ExitBlocker),
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunningLine {
    /// `None`: an operation that this version doesn't know ("알 수 없는 작업").
    pub kind: Option<OperationKind>,
    /// `None`: some are running, the number isn't known. Never 0.
    pub count: Option<u64>,
}

/// The server line. Every `None` is "알 수 없음".
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServerLine {
    pub name: Option<String>,
    pub addr: Option<String>,
    pub fingerprint: Option<String>,
    /// The server certificate (SEC-KEY-02): days left and whether to renew.
    pub cert: Option<bridge_admin::proto::ServerCertStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusVm {
    pub freshness: Freshness,
    /// When the shown state was read. `None`: never.
    pub read_at: Option<Instant>,
    pub lock: LockLine,
    /// `None`: no state. Never show a lifecycle on its own.
    pub shutdown: Option<ShutdownMeaning>,
    pub unsaved: UnsavedLine,
    /// `None`: not known (no state, or the reply didn't say). `Some(empty)` is **not** "can
    /// exit".
    pub blockers: Option<Vec<BlockerLine>>,
    /// `None`: not known.
    pub running: Option<Vec<RunningLine>>,
    /// `None`: no state.
    pub saving: Option<SavingStopped>,
    /// `None`: no state.
    pub concerns: Option<ShutdownConcerns>,
    pub mode: ModeLine,
    /// `(registered, connected)`. `None`: not known.
    pub devices: Option<(u32, u32)>,
    pub server: ServerLine,
    /// `firstRun` from the full snapshot.
    pub first_run: Option<bool>,
}

/// The view of the home screen and the global bar for the newest accepted state.
pub fn status_vm(last: Option<&LastState>, now: Instant) -> StatusVm {
    let fresh = freshness(last.map(|l| l.read_at), now);
    let Some(last) = last else {
        return StatusVm {
            freshness: fresh,
            read_at: None,
            lock: LockLine::Unknown,
            shutdown: None,
            unsaved: UnsavedLine::Unknown,
            blockers: None,
            running: None,
            saving: None,
            concerns: None,
            mode: ModeLine::Unknown,
            devices: None,
            server: ServerLine::default(),
            first_run: None,
        };
    };
    let current = fresh != Freshness::Unconfirmed;
    let state = &last.state;
    let unsaved = state.unsaved();
    let saving = unsaved.saving_stopped();
    let full = state.full();
    StatusVm {
        freshness: fresh,
        read_at: Some(last.read_at),
        lock: lock_line(state.lock(), saving, current),
        shutdown: Some(state.shutdown_meaning()),
        unsaved: unsaved_line(unsaved),
        blockers: unsaved.observed().map(|o| {
            o.exit_blockers()
                .map(|b| b.map_or(BlockerLine::Other, BlockerLine::Known))
                .collect()
        }),
        running: unsaved.details().ok().map(|d| {
            d.running_operations()
                .iter()
                .map(|r| RunningLine {
                    kind: r.kind(),
                    count: r.count(),
                })
                .collect()
        }),
        saving: Some(saving),
        concerns: Some(unsaved.concerns()),
        mode: state.mode(),
        devices: full.map(|s| (s.device_count, s.connected_device_count)),
        server: full.map_or_else(ServerLine::default, |s| ServerLine {
            name: s.server_name.as_ref().map(|n| n.as_str().to_owned()),
            addr: s.service_addr.as_ref().map(|a| a.get().to_string()),
            fingerprint: s
                .server_key_fingerprint
                .as_ref()
                .map(|f| f.as_str().to_owned()),
            cert: s.server_cert,
        }),
        first_run: full.map(|s| s.first_run),
    }
}

/// Only `locked` says whether the bridge is locked. The save state only says how sure that is.
pub fn lock_line(lock: LockView, saving: SavingStopped, current: bool) -> LockLine {
    let retry_ok = match saving {
        SavingStopped::NotReported => true,
        SavingStopped::Stopped | SavingStopped::Unknown => false,
    };
    match (lock.locked, lock.persistence) {
        (true, LockPersistence::Known(save)) => LockLine::Locked {
            number: lock.number.for_display(),
            save: LockSaveLine::Known(save),
            retry_ok,
            current,
        },
        (true, LockPersistence::Unclear(why)) => LockLine::Locked {
            number: lock.number.for_display(),
            save: LockSaveLine::Unclear(why),
            retry_ok,
            current,
        },
        // `locked` says so, but the save state says "not locked": contradictory, but locked.
        (true, LockPersistence::NotLocked) => LockLine::Locked {
            number: lock.number.for_display(),
            save: LockSaveLine::Unclear(UnclearLock::Contradiction),
            retry_ok,
            current,
        },
        (false, LockPersistence::NotLocked) => LockLine::NotLocked {
            unclear: None,
            current,
        },
        (false, LockPersistence::Unclear(why)) => LockLine::NotLocked {
            unclear: Some(why),
            current,
        },
        (false, LockPersistence::Known(_)) => LockLine::NotLocked {
            unclear: Some(UnclearLock::Contradiction),
            current,
        },
    }
}

pub fn unsaved_line(view: &UnsavedView) -> UnsavedLine {
    match view.details() {
        Ok(d) => {
            let c = d.counts();
            UnsavedLine::Known {
                locks: c.locks(),
                revocations: c.revocations(),
                pending: c.pending(),
                not_saved: c.not_saved(),
                unknown: c.unknown(),
                omitted: d.items_omitted(),
            }
        }
        Err(why) => UnsavedLine::NoDetails {
            why,
            reported: view.reported_count(),
        },
    }
}
