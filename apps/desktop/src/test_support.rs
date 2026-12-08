//! States for the tests, built with the server's own helper (`OkResult::snapshot`), like the
//! view-model's tests.

use std::cell::{Cell, RefCell};
use std::time::Instant;

use admin_view::status::{LastState, StateKind};
use bridge_admin::proto::{
    InstanceId, Lifecycle, LockInput, Mode, OkResult, PairingInput, PairingPhase,
    PairingRequestInput, SaveState, SessionId, Snapshot, SnapshotInput, UnsavedInput, UnsavedState,
};

use crate::model::Dispatch;
use crate::worker::control::ControlCmd;

pub fn uuid(n: u64) -> String {
    format!("00000000-0000-4000-8000-{n:012x}")
}

pub fn inst(n: u64) -> InstanceId {
    InstanceId::parse(&uuid(n)).expect("valid uuid")
}

pub fn session(n: u64) -> SessionId {
    SessionId::parse(&uuid(0x5e55_0000 + n)).expect("valid uuid")
}

/// A fingerprint whose first character varies.
pub fn fingerprint(c: char) -> String {
    format!("sha256:{c}{}", "A".repeat(42))
}

/// The six values of a pairing request, and its phase.
#[derive(Clone)]
pub struct PairingSpec {
    pub session: SessionId,
    pub phase: PairingPhase,
    pub pairing_id: String,
    pub name: String,
    pub platform: String,
    pub fingerprint: String,
    pub sas: String,
}

impl PairingSpec {
    pub fn pending() -> Self {
        PairingSpec {
            session: session(1),
            phase: PairingPhase::Pending,
            pairing_id: uuid(0x9c1d),
            name: "Pixel".to_owned(),
            platform: "android".to_owned(),
            fingerprint: fingerprint('A'),
            sas: "012345".to_owned(),
        }
    }
}

/// Everything that a test state varies.
#[derive(Clone)]
pub struct Spec {
    pub lifecycle: Lifecycle,
    pub lock: Option<SaveState>,
    pub epoch: u64,
    pub number: u64,
    pub revocations: Vec<(String, UnsavedState)>,
    pub pairing: Option<PairingSpec>,
}

impl Default for Spec {
    fn default() -> Self {
        Spec {
            lifecycle: Lifecycle::Running,
            lock: None,
            epoch: 3,
            number: 4,
            revocations: Vec::new(),
            pairing: None,
        }
    }
}

impl Spec {
    pub fn ok(&self) -> OkResult {
        let fingerprint = fingerprint('Q');
        let pairing = self.pairing.as_ref().map(|p| PairingInput {
            session_id: p.session,
            phase: p.phase,
            remaining_ms: 71_000,
            request: matches!(
                p.phase,
                PairingPhase::AwaitingReveal | PairingPhase::Pending
            )
            .then(|| PairingRequestInput {
                pairing_id: &p.pairing_id,
                device_name: &p.name,
                platform: &p.platform,
                device_spki_fingerprint: &p.fingerprint,
                sas: (p.phase == PairingPhase::Pending).then_some(p.sas.as_str()),
            }),
        });
        let input = SnapshotInput {
            lifecycle: self.lifecycle,
            mode: Mode::Normal,
            server_name: "거실 PC",
            service_addr: Some("127.0.0.1:18443".parse().expect("addr")),
            server_key_fingerprint: &fingerprint,
            server_cert: None,
            first_run: false,
            pairing,
            device_count: 2,
            connected_device_count: 1,
            devices_revision: 7,
            unsaved: UnsavedInput {
                revision: 412,
                lock: LockInput {
                    epoch: self.epoch,
                    number: self.number,
                    save: self.lock,
                },
                revocations: self
                    .revocations
                    .iter()
                    .map(|(id, s)| (id.as_str(), *s))
                    .collect(),
                running: Vec::new(),
                saving_stopped: false,
                concerns: Default::default(),
                store_closed: false,
                oldest_operation: None,
                oldest_read: None,
                exit_blockers: Vec::new(),
                store_closing_for: None,
            },
        };
        OkResult::snapshot(&input)
    }

    pub fn snapshot(&self) -> Snapshot {
        match self.ok() {
            OkResult::Snapshot(s) => s,
            other => panic!("not a full snapshot: {other:?}"),
        }
    }

    pub fn kind(&self) -> StateKind {
        StateKind::Full(Box::new(self.snapshot()))
    }
}

pub fn ok_snapshot(lifecycle: Lifecycle, locked: bool) -> OkResult {
    Spec {
        lifecycle,
        lock: locked.then_some(SaveState::Saved),
        ..Spec::default()
    }
    .ok()
}

pub fn snapshot(lifecycle: Lifecycle, locked: bool) -> Snapshot {
    match ok_snapshot(lifecycle, locked) {
        OkResult::Snapshot(s) => s,
        other => panic!("not a full snapshot: {other:?}"),
    }
}

pub fn last(kind: StateKind, instance: u64, conn_no: u64, seq: u64, at: Instant) -> LastState {
    LastState {
        instance_id: inst(instance),
        conn_no,
        seq,
        read_at: at,
        state: kind,
    }
}

pub fn full(lifecycle: Lifecycle, locked: bool) -> StateKind {
    StateKind::Full(Box::new(snapshot(lifecycle, locked)))
}

/// Records what would go to the workers.
#[derive(Default)]
pub struct Sent {
    pub locks: Cell<u32>,
    pub cmds: RefCell<Vec<ControlCmd>>,
}

impl Dispatch for Sent {
    fn press_lock(&self) {
        self.locks.set(self.locks.get() + 1);
    }

    fn send(&self, cmd: ControlCmd) {
        self.cmds.borrow_mut().push(cmd);
    }
}

impl Sent {
    /// The changes sent so far.
    pub fn changes(&self) -> usize {
        self.cmds
            .borrow()
            .iter()
            .filter(|c| matches!(c, ControlCmd::Change { .. }))
            .count()
    }
}
