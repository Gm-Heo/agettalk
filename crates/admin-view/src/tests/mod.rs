//! Tests of the view-model. States are built with the server's own helpers
//! (`OkResult::snapshot`), or decoded from JSON with `decode_response` where a value can't be
//! made otherwise (unknown labels).

mod abandon_tests;
mod actions_tests;
mod ai_group_tests;
mod config_tests;
mod exec_tests;
mod force_tests;
mod health_tests;
mod lock_button_tests;
mod look_tests;
mod mcp_tests;
mod no_auto_change_tests;
mod pairing_tests;
mod schedule_tests;
mod screen_text_tests;
mod status_tests;
mod wording_tests;

use std::time::{Duration, Instant};

use bridge_admin::proto::{
    AdminChannel, CommandResult, ExitBlocker, InstanceId, Lifecycle, LockInput, Mode, OkResult,
    PairingInput, PairingPhase, PairingRequestInput, RequestId, Response, SafeU64, SaveState,
    SessionId, ShutdownConcerns, Snapshot, SnapshotInput, UnsavedInput, UnsavedState,
    decode_response,
};

use crate::status::{LastState, StateKind};

pub(crate) fn uuid(n: u64) -> String {
    format!("00000000-0000-4000-8000-{n:012x}")
}

pub(crate) fn inst(n: u64) -> InstanceId {
    InstanceId::parse(&uuid(n)).unwrap()
}

pub(crate) fn session(n: u64) -> SessionId {
    SessionId::parse(&uuid(0x5e55_0000 + n)).unwrap()
}

/// A fingerprint whose first character varies.
pub(crate) fn fingerprint(c: char) -> String {
    format!("sha256:{c}{}", "A".repeat(42))
}

/// Everything needed to build a state.
#[derive(Clone)]
pub(crate) struct Spec {
    pub lifecycle: Lifecycle,
    pub lock: Option<SaveState>,
    pub epoch: u64,
    pub number: u64,
    pub revocations: Vec<(String, UnsavedState)>,
    pub saving_stopped: bool,
    pub concerns: ShutdownConcerns,
    pub store_closed: bool,
    pub exit_blockers: Vec<ExitBlocker>,
    pub pairing: Option<PairingSpec>,
    /// The daemon's `adminChannel` report.
    pub channel: AdminChannel,
    /// How long the store has been closing (A33), sent as `stuckAfterMs` with `storeClosing`.
    pub closing_for: Option<std::time::Duration>,
}

#[derive(Clone)]
pub(crate) struct PairingSpec {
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

impl Default for Spec {
    fn default() -> Self {
        Spec {
            lifecycle: Lifecycle::Running,
            lock: None,
            epoch: 3,
            number: 4,
            revocations: Vec::new(),
            saving_stopped: false,
            concerns: ShutdownConcerns::default(),
            store_closed: false,
            exit_blockers: Vec::new(),
            pairing: None,
            channel: AdminChannel::NOT_CONFIRMED,
            closing_for: None,
        }
    }
}

impl Spec {
    pub fn ok(&self) -> OkResult {
        let revocations = self
            .revocations
            .iter()
            .map(|(id, s)| (id.as_str(), *s))
            .collect();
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
            service_addr: Some("127.0.0.1:18443".parse().unwrap()),
            server_key_fingerprint: &fingerprint('Q'),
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
                revocations,
                running: Vec::new(),
                saving_stopped: self.saving_stopped,
                concerns: self.concerns,
                store_closed: self.store_closed,
                oldest_operation: None,
                oldest_read: None,
                exit_blockers: self.exit_blockers.clone(),
                store_closing_for: self.closing_for,
            },
        };
        OkResult::snapshot_with_channel(&input, self.channel)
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

pub(crate) fn last(
    kind: StateKind,
    instance: u64,
    conn_no: u64,
    seq: u64,
    at: Instant,
) -> LastState {
    LastState {
        instance_id: inst(instance),
        conn_no,
        seq,
        read_at: at,
        state: kind,
    }
}

/// Encodes a reply, replaces text in its JSON and decodes it again, as a client would.
pub(crate) fn via_json(ok: OkResult, from: &str, to: &str) -> OkResult {
    let response = Response {
        id: Some(RequestId::parse(&uuid(0xabc)).unwrap()),
        instance_id: inst(1),
        seq: SafeU64::new(9).unwrap(),
        result: CommandResult::Ok(ok),
    };
    let json = serde_json::to_string(&response).unwrap();
    assert!(json.contains(from), "{from} not in the reply");
    let json = json.replace(from, to);
    match decode_response(json.as_bytes()).unwrap().result {
        CommandResult::Ok(ok) => ok,
        other => panic!("{other:?}"),
    }
}

pub(crate) fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

pub(crate) fn ms(m: u64) -> Duration {
    Duration::from_millis(m)
}
