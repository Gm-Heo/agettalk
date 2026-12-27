//! AI rooms on the service WebSocket (slice S6b): commands, authorization, events, store and
//! hooks, over the real `Live` and `RoomsState` with a fake terminal and launcher, and (at the
//! end) one real bridge with the bridge-pty fixture.
//!
//! Everything here but [`real`] runs on every platform (no terminal, no process, no Windows
//! path is opened: the profile's paths are only checked as strings); `real` needs the Windows
//! fixture binary.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bridge_protocol::{RoomFrame, ServerEvent, parse_client_frame};
use bridge_pty::{PtyError, PtyEvent};
use bridge_rooms::clock::ManualClock;
use bridge_rooms::exec_profile::{
    ApprovalPolicy, Converter, ExecAccess, ExecClass, ExecProfileRegistry, ExecProfileSpec,
    ExecProfileState, FileId, PtySize, Readiness, ReapprovalReason,
};
use bridge_security::registry::{DeviceRecord, perm};
use bridge_storage::AuditNote;
use bridge_storage::exec_profiles::ExecProfiles;
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::sync::mpsc;

use super::ai_log::mem::MemLog;
use super::ai_rooms::AiStream;
use super::*;
use crate::rooms::ai::{
    CreateFailed, FailCode, LaunchPlan, Launched, Launcher, PTY_CHANNEL, Phase, Prepared, Stage,
    Terminal,
};
use crate::rooms::exec::{ExecBook, record_of};
use crate::rooms::{FileInput, Rooms, RoomsState};

const T: Duration = Duration::from_secs(10);
const A: &str = "dev-a";
const B: &str = "dev-b";

// ------------------------------------------------------------------------------------ fakes

struct FakeTerminal {
    written: Mutex<Vec<Vec<u8>>>,
    kills: AtomicUsize,
    events: Mutex<Option<mpsc::Sender<PtyEvent>>>,
    /// Every write from now on fails (its delivery is `delivery_unknown`).
    fail_writes: std::sync::atomic::AtomicBool,
}

impl FakeTerminal {
    fn child_exits(&self, code: u32) {
        if let Some(tx) = self.events.lock().unwrap().take() {
            let _ = tx.try_send(PtyEvent::Exited {
                code,
                success: code == 0,
            });
        }
    }
    fn written(&self) -> Vec<Vec<u8>> {
        self.written.lock().unwrap().clone()
    }
    /// What the child prints.
    fn output(&self, bytes: &[u8]) {
        if let Some(tx) = self.events.lock().unwrap().as_ref() {
            tx.try_send(PtyEvent::Output(bytes.to_vec())).unwrap();
        }
    }
    fn kills(&self) -> usize {
        self.kills.load(Ordering::SeqCst)
    }
}

impl Terminal for FakeTerminal {
    fn write_input(&self, bytes: &[u8]) -> Result<(), PtyError> {
        if self.fail_writes.load(Ordering::SeqCst) {
            return Err(PtyError::Io(std::io::Error::other("test")));
        }
        self.written.lock().unwrap().push(bytes.to_vec());
        Ok(())
    }
    fn resize(&self, _: u16, _: u16) -> Result<(), PtyError> {
        Ok(())
    }
    fn kill(&self) {
        self.kills.fetch_add(1, Ordering::SeqCst);
        self.child_exits(u32::MAX);
    }
}

#[derive(Default)]
struct Launch {
    prepares: AtomicUsize,
    fail_prepare: Mutex<Option<CreateFailed>>,
    terminals: Mutex<Vec<Arc<FakeTerminal>>>,
    /// Every plan `prepare` was given, in order.
    plans: Mutex<Vec<LaunchPlan>>,
}

impl Launch {
    fn last(&self) -> Arc<FakeTerminal> {
        self.terminals.lock().unwrap().last().unwrap().clone()
    }
}

struct FakeLauncher(Arc<Launch>);
struct FakePrepared(Arc<Launch>);

impl Launcher for FakeLauncher {
    fn prepare(&self, plan: &LaunchPlan) -> Result<Box<dyn Prepared>, CreateFailed> {
        self.0.plans.lock().unwrap().push(plan.clone());
        self.0.prepares.fetch_add(1, Ordering::SeqCst);
        if let Some(f) = self.0.fail_prepare.lock().unwrap().clone() {
            return Err(f);
        }
        Ok(Box::new(FakePrepared(self.0.clone())))
    }
}

impl Prepared for FakePrepared {
    fn spawn(self: Box<Self>) -> Result<Launched, CreateFailed> {
        let (tx, events) = mpsc::channel(PTY_CHANNEL);
        let terminal = Arc::new(FakeTerminal {
            written: Mutex::new(Vec::new()),
            kills: AtomicUsize::new(0),
            events: Mutex::new(Some(tx)),
            fail_writes: Default::default(),
        });
        self.0.terminals.lock().unwrap().push(terminal.clone());
        Ok(Launched { terminal, events })
    }
}

#[derive(Default)]
struct Fake {
    fail_store: AtomicBool,
    /// The store write reaches memory but is reported as unknown (`SaveUnknown`).
    unknown_after_apply: AtomicBool,
    /// The Bridge's emergency lock as the backend reports it.
    emergency: AtomicBool,
    revoked: Mutex<BTreeSet<String>>,
    /// Devices without device permission `room.read` (the others have it).
    no_read: Mutex<BTreeSet<String>>,
    /// `request.audit()` of every change that reached the "disk".
    commits: Mutex<Vec<(bridge_storage::AuditEvent, Option<String>, String)>>,
    audits: Mutex<Vec<AuditNote>>,
    /// `audit` fails (nothing is written).
    fail_audit: AtomicBool,
    /// Runs once inside the next `audit`, before it is written (something that happens while
    /// an audit entry is on its way).
    #[allow(clippy::type_complexity)]
    on_audit: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    mismatches: Mutex<Vec<(String, String, Vec<ReapprovalReason>)>>,
    /// The profiles `exec_vendor_update` was asked about, in order.
    vendor_checks: Mutex<Vec<String>>,
    /// Set: the next `exec_vendor_update` loads these records (as an approval after the
    /// vendor's own update would leave the profiles).
    vendor_approves: Mutex<Option<ExecProfiles>>,
    /// The AI talk group's store (`group` tests); `None`: the group is not wired.
    talk: Mutex<Option<Arc<group::FakeTalk>>>,
}

impl Fake {
    fn audits_of(&self, event: bridge_storage::AuditEvent) -> Vec<String> {
        self.audits
            .lock()
            .unwrap()
            .iter()
            .filter(|n| n.event == event)
            .filter_map(|n| n.detail.clone())
            .collect()
    }
}

/// Changes go through the real plan and apply of `Rooms`, without a store.
struct FakeBackend {
    fake: Arc<Fake>,
    rooms: Arc<Rooms>,
}

impl Backend for FakeBackend {
    fn change(&self, request: ChangeRequest) -> BoxFut<Result<ChangeDone, ChangeError>> {
        let (fake, rooms) = (self.fake.clone(), self.rooms.clone());
        Box::pin(async move {
            if fake.fail_store.load(Ordering::SeqCst) {
                return Err(ChangeError::SaveUnknown("test".into()));
            }
            let revoked = fake.revoked.lock().unwrap().clone();
            let active = |id: &str| !revoked.contains(id);
            let audit = request.audit();
            let plan = rooms.plan(request, &FileInput::None, &active)?;
            let outcome = plan.outcome.clone();
            rooms.apply(plan, &active);
            fake.commits.lock().unwrap().push(audit);
            if fake.unknown_after_apply.load(Ordering::SeqCst) {
                return Err(ChangeError::SaveUnknown("test".into()));
            }
            Ok(ChangeDone {
                outcome,
                protection_behind: false,
            })
        })
    }
    fn audit(&self, note: AuditNote) -> BoxFut<Result<(), ()>> {
        let fake = self.fake.clone();
        Box::pin(async move {
            if fake.fail_audit.load(Ordering::SeqCst) {
                return Err(());
            }
            let hook = fake.on_audit.lock().unwrap().take();
            if let Some(f) = hook {
                f();
            }
            fake.audits.lock().unwrap().push(note);
            Ok(())
        })
    }
    fn device_active(&self, id: &str) -> bool {
        !self.fake.revoked.lock().unwrap().contains(id)
    }
    fn emergency_locked(&self) -> bool {
        self.fake.emergency.load(Ordering::SeqCst)
    }
    fn device_name(&self, id: &str) -> Option<String> {
        Some(format!("name-{id}"))
    }
    fn device_has(&self, id: &str, permission: &str) -> bool {
        self.device_active(id)
            && !(permission == perm::ROOM_READ && self.fake.no_read.lock().unwrap().contains(id))
    }
    fn exec_mismatch(
        &self,
        profile_id: String,
        room_id: String,
        reasons: Vec<ReapprovalReason>,
    ) -> BoxFut<()> {
        let (fake, rooms) = (self.fake.clone(), self.rooms.clone());
        Box::pin(async move {
            rooms.exec_mark(&profile_id, &reasons);
            fake.mismatches
                .lock()
                .unwrap()
                .push((profile_id, room_id, reasons));
        })
    }
    fn exec_vendor_update(&self, profile_id: String) -> BoxFut<()> {
        let (fake, rooms) = (self.fake.clone(), self.rooms.clone());
        Box::pin(async move {
            fake.vendor_checks.lock().unwrap().push(profile_id);
            let approve = fake.vendor_approves.lock().unwrap().take();
            if let Some(records) = approve
                && let Some(mut g) = rooms.lock()
            {
                g.exec = ExecBook::load(records, &|_| false);
            }
        })
    }
    fn talk_store(&self) -> Option<Arc<dyn crate::rooms::talk::TalkStore>> {
        self.fake
            .talk
            .lock()
            .unwrap()
            .clone()
            .map(|t| t as Arc<dyn crate::rooms::talk::TalkStore>)
    }
}

struct NoKeys;

impl bridge_remote::hostkey::HostKeyStore for NoKeys {
    fn check(
        &self,
        _: &str,
        _: u16,
        _: &bridge_remote::hostkey::HostKey,
    ) -> bridge_remote::hostkey::HostKeyVerdict {
        bridge_remote::hostkey::HostKeyVerdict::Mismatch
    }
    fn record_pending(&self, _: &str, _: u16, _: &bridge_remote::hostkey::HostKey) -> bool {
        false
    }
    fn trusted(&self, _: &str, _: u16) -> Vec<bridge_remote::hostkey::HostKey> {
        Vec::new()
    }
}

// -------------------------------------------------------------------------------------- rig

fn spec(class: ExecClass) -> ExecProfileSpec {
    ExecProfileSpec {
        name: "AI".into(),
        class,
        requested_path: r"D:\t\tool.exe".into(),
        canonical_path: r"\\?\D:\t\tool.exe".into(),
        file_sha256: [1; 32],
        file_size: 10,
        file_id: FileId::Windows {
            volume_serial: 1,
            file_id: [2; 16],
        },
        entry_files: vec![],
        args: vec!["--x".into()],
        resume_args: None,
        cwd_choices: vec![r"\\?\D:\w".into(), r"\\?\D:\v".into()],
        env_set: vec![],
        env_pass: vec![],
        access: ExecAccess::Workdir,
        converter: Converter::Universal,
        approval: ApprovalPolicy::default(),
        readiness: Readiness::UserConfirm,
        pty_default: PtySize::default(),
    }
}

struct Rig {
    live: Arc<Live>,
    log: Arc<MemLog>,
    fake: Arc<Fake>,
    launch: Arc<Launch>,
    clock: Arc<ManualClock>,
    profile: String,
}

impl Rig {
    fn ai(&self) -> &Arc<ai_rooms::AiLive> {
        self.live.ai.get().unwrap()
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        if let Some(ai) = self.live.ai.get() {
            ai.rooms.on_bridge_shutdown();
        }
    }
}

async fn rig_with(class: ExecClass) -> Rig {
    rig_on(class, None).await
}

/// A rig whose AI rooms use `history` (`None`: [`Rig::log`]).
async fn rig_on(class: ExecClass, history: Option<Arc<dyn ai_log::EventLog>>) -> Rig {
    let mut registry = ExecProfileRegistry::new();
    let profile = registry.create(spec(class), |_| false).unwrap();
    let records =
        ExecProfiles::from([(profile.clone(), record_of(registry.get(&profile).unwrap()))]);
    let mut st = RoomsState::load(
        Default::default(),
        &[],
        "00000000-0000-4000-8000-000000000001",
    );
    st.exec = ExecBook::load(records, &|_| false);
    let rooms = Arc::new(Rooms::new(st));
    let fake = Arc::new(Fake::default());
    let live = Live::start(
        rooms.clone(),
        Arc::new(FakeBackend {
            fake: fake.clone(),
            rooms,
        }),
        Arc::new(NoKeys),
    );
    let launch = Arc::new(Launch::default());
    let clock = Arc::new(ManualClock::new(1_000_000));
    let log = MemLog::new();
    let history = history.unwrap_or_else(|| Arc::new(log.clone()));
    assert!(
        live.enable_ai(
            Arc::new(FakeLauncher(launch.clone())),
            clock.clone(),
            Arc::new(|_: &str| None),
            history,
        )
        .await
    );
    Rig {
        live,
        log,
        fake,
        launch,
        clock,
        profile,
    }
}

async fn rig() -> Rig {
    rig_with(ExecClass::Cli).await
}

/// `room.ready` for the start that waits now (its generation and session).
fn ready_p(r: &Rig, room: &str, generation: u32) -> Value {
    let session = r
        .ai()
        .rooms
        .get(room)
        .and_then(|h| h.session_id())
        .unwrap_or_else(|| "ses-none".into());
    json!({"roomId": room, "generation": generation, "sessionId": session})
}

fn device(id: &str, perms: &[&str]) -> DeviceRecord {
    let now = OffsetDateTime::now_utc();
    DeviceRecord {
        device_id: id.into(),
        name: "phone".into(),
        platform: "android".into(),
        cert_serial_hex: "0a".into(),
        not_after: now + time::Duration::days(30),
        registered_at: now,
        revoked_at: None,
        permissions: perms.iter().map(|p| (*p).to_owned()).collect(),
        device_spki_fingerprint: None,
    }
}

fn owner(id: &str) -> DeviceRecord {
    device(id, &[perm::ROOM_READ, perm::ROOM_WRITE, perm::ROOM_CREATE])
}

fn create(r: &Rig, rec: &DeviceRecord, payload: Value, crid: &str) -> ServerEvent {
    let raw = serde_json::to_vec(&json!({"type": "room.create", "payload": payload})).unwrap();
    let frame = RoomFrame {
        kind: "room.create".into(),
        payload,
    };
    r.live
        .handle(rec, &raw, frame, None, crid)
        .expect("an answer")
}

/// One AI command, parsed like the service does.
fn cmd(
    r: &Rig,
    rec: &DeviceRecord,
    kind: &str,
    payload: Value,
    envelope_room: Option<&str>,
    crid: &str,
) -> ServerEvent {
    let mut env = json!({"protocolVersion": 1, "eventId": "e-1", "type": kind,
        "clientRequestId": crid, "payload": payload});
    if let Some(room) = envelope_room {
        env["roomId"] = json!(room);
    }
    let raw = serde_json::to_vec(&env).unwrap();
    let p = parse_client_frame(&raw).unwrap();
    r.live
        .ai_command(rec, &raw, p.command, p.room_id.as_deref(), crid)
        .expect("AI rooms are on")
}

fn code(ev: &ServerEvent) -> String {
    assert_eq!(ev.kind, "error", "{} {:?}", ev.kind, ev.payload);
    ev.payload["code"].as_str().unwrap().to_owned()
}

async fn next(
    rx: &mut mpsc::Receiver<ServerEvent>,
    f: impl Fn(&ServerEvent) -> bool,
) -> ServerEvent {
    tokio::time::timeout(T, async {
        loop {
            let ev = rx.recv().await.expect("queue open");
            if f(&ev) {
                return ev;
            }
        }
    })
    .await
    .expect("event in time")
}

fn phase_is(phase: &'static str) -> impl Fn(&ServerEvent) -> bool {
    move |e| e.kind == "room.state" && e.payload["phase"] == phase
}

async fn until(mut f: impl FnMut() -> bool) {
    tokio::time::timeout(T, async {
        while !f() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("in time");
}

/// An active room of [`A`]: created, confirmed with `room.ready`, stored.
async fn active(r: &Rig, rx: &mut mpsc::Receiver<ServerEvent>) -> String {
    let ev = create(
        r,
        &owner(A),
        json!({"profileId": r.profile, "name": "ai"}),
        "c-create",
    );
    assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
    assert_eq!(ev.payload["kind"], "ai");
    assert_eq!(ev.client_request_id.as_deref(), Some("c-create"));
    let room = ev.payload["roomId"].as_str().unwrap().to_owned();
    next(rx, phase_is("awaiting_ready")).await;
    let ok = cmd(
        r,
        &owner(A),
        "room.ready",
        ready_p(r, &room, 1),
        None,
        "c-ready",
    );
    assert_eq!(ok.kind, "room.state", "{:?}", ok.payload);
    next(rx, phase_is("active")).await;
    room
}

// ------------------------------------------------------------------------------------ tests

/// A room is stored only once it is active (`kind:"ai"`, the folder by index, creator-only ACL),
/// with `aiRoomCreated` in that commit and `aiRoomStarted` after it; `room.list` shows it and
/// `hello` announces `ai.v1`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_room_is_stored_when_it_becomes_active() {
    let r = rig().await;
    let (_g, mut rx) = r.live.register(A);
    assert!(r.live.capabilities().contains(&"ai.v1"));
    let ev = create(
        &r,
        &owner(A),
        json!({"profileId": r.profile, "name": "ai", "cwdIndex": 1}),
        "c-1",
    );
    let room = ev.payload["roomId"].as_str().unwrap().to_owned();
    next(&mut rx, phase_is("awaiting_ready")).await;
    // Nothing is stored before `active`.
    assert!(r.live.rooms.lock().unwrap().ai_rooms().is_empty());
    assert!(r.fake.commits.lock().unwrap().is_empty());
    cmd(
        &r,
        &owner(A),
        "room.ready",
        ready_p(&r, &room, 1),
        None,
        "c-2",
    );
    let st = next(&mut rx, phase_is("active")).await;
    assert_eq!(st.payload["access"], "workdir");
    assert_eq!(st.payload["shell"], false);
    assert_eq!(st.payload["lease"]["mine"], false);
    {
        let g = r.live.rooms.lock().unwrap();
        let e = g.ai_rooms().get(&room).expect("stored");
        assert_eq!(e.record.kind, "ai");
        assert_eq!(e.record.profile_id, r.profile);
        assert_eq!(e.record.cwd_index, Some(1));
        assert_eq!(e.record.cwd_canonical.as_deref(), Some(r"\\?\D:\v"));
        assert!(!e.record.strict);
        assert_eq!(e.record.acl.keys().collect::<Vec<_>>(), [A]);
        // The record counts for the room limits of every kind.
        assert_eq!(g.room_counts(A), (1, 1));
    }
    assert_eq!(
        *r.fake.commits.lock().unwrap(),
        [(
            bridge_storage::AuditEvent::AiRoomCreated,
            Some(A.to_owned()),
            format!("room={room} profile={} cwd=1", r.profile)
        )]
    );
    until(|| {
        !r.fake
            .audits_of(bridge_storage::AuditEvent::AiRoomStarted)
            .is_empty()
    })
    .await;
    assert_eq!(
        r.fake.audits_of(bridge_storage::AuditEvent::AiRoomStarted),
        [format!("room={room} generation=1 resume=0")]
    );
    let list = r.live.room_list(&owner(A), "c-3");
    let rooms = list.payload["rooms"].as_array().unwrap();
    assert_eq!(rooms.len(), 1);
    assert_eq!(rooms[0]["kind"], "ai");
    assert_eq!(rooms[0]["phase"], "active");
    // Another device sees nothing of it.
    let list = r.live.room_list(&owner(B), "c-4");
    assert!(list.payload["rooms"].as_array().unwrap().is_empty());

    // The child ends: `session.ended` and `aiRoomEnded` (codes only).
    r.launch.last().child_exits(3);
    let ended = next(&mut rx, |e| e.kind == "session.ended").await;
    assert_eq!(ended.payload["reason"], "exited");
    assert_eq!(ended.payload["exitCode"], 3);
    until(|| {
        !r.fake
            .audits_of(bridge_storage::AuditEvent::AiRoomEnded)
            .is_empty()
    })
    .await;
    assert_eq!(
        r.fake.audits_of(bridge_storage::AuditEvent::AiRoomEnded),
        [format!("room={room} generation=1 reason=exited exit=3")]
    );
}

/// SEC-AUTHZ-02/04/07 (design §6.4): device permission, then room ACL, for every command; an
/// unknown room looks like no right; the lease belongs to one device and a takeover needs
/// `exec`, is audited and tells the previous holder.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_authorization_table_is_enforced() {
    let r = rig().await;
    let (_ga, mut rx_a) = r.live.register(A);
    let room = active(&r, &mut rx_a).await;
    let room_cmds = |room: &str| {
        vec![
            ("message.send", json!({"roomId": room, "text": "x"})),
            ("message.key", json!({"roomId": room, "key": "enter"})),
            (
                "room.resize",
                json!({"roomId": room, "rows": 40, "cols": 100}),
            ),
            ("lease.acquire", json!({"roomId": room, "takeover": true})),
            ("lease.release", json!({"roomId": room})),
            ("room.ready", ready_p(&r, room, 1)),
            ("room.start", json!({"roomId": room, "resume": false})),
            ("room.stop", json!({"roomId": room})),
            (
                "interaction.input",
                json!({"roomId": room, "interactionId": "i-1", "text": "y"}),
            ),
        ]
    };
    // No `room.write`: refused before the room is looked at.
    let reader = device(A, &[perm::ROOM_READ, perm::ROOM_CREATE]);
    // Another device with `room.write` but no grant in the room; and an unknown room.
    for (who, room_id) in [
        (&reader, room.as_str()),
        (&owner(B), room.as_str()),
        (&owner(A), "room-none"),
    ] {
        for (i, (kind, p)) in room_cmds(room_id).into_iter().enumerate() {
            let ev = cmd(&r, who, kind, p, None, &format!("c-{i}"));
            assert_eq!(code(&ev), "perm.denied", "{} {kind}", who.device_id);
        }
    }
    // `room.create` needs `room.create`.
    let ev = create(
        &r,
        &device(B, &[perm::ROOM_WRITE]),
        json!({"profileId": r.profile, "name": "x"}),
        "c-x",
    );
    assert_eq!(code(&ev), "perm.denied");

    // B may see the room only: still no command.
    let grant = |p: RoomPermission| {
        let mut g = r.live.rooms.lock().unwrap();
        g.ai_rooms.get_mut(&room).unwrap().acl.grant(B, p).unwrap();
    };
    grant(RoomPermission::View);
    for (kind, p) in room_cmds(&room) {
        assert_eq!(
            code(&cmd(&r, &owner(B), kind, p, None, "c-v")),
            "perm.denied",
            "{kind}"
        );
    }
    // With `exec`, not `connect`: input yes (lease rules), start/stop/ready no.
    grant(RoomPermission::Exec);
    for kind in ["room.stop", "room.start", "room.ready"] {
        let p = room_cmds(&room)
            .into_iter()
            .find(|(k, _)| *k == kind)
            .unwrap()
            .1;
        assert_eq!(
            code(&cmd(&r, &owner(B), kind, p, None, "c-e")),
            "perm.denied",
            "{kind}"
        );
    }
    // A takes the lease by sending; B is refused by name, then takes it over.
    let ev = cmd(
        &r,
        &owner(A),
        "message.send",
        json!({"roomId": room, "text": "hi"}),
        None,
        "c-a1",
    );
    assert_eq!(ev.kind, "message.accepted", "{:?}", ev.payload);
    let ev = cmd(
        &r,
        &owner(B),
        "message.send",
        json!({"roomId": room, "text": "no"}),
        None,
        "c-b1",
    );
    assert_eq!(code(&ev), "lease.not_held");
    assert_eq!(ev.payload["holder"], format!("name-{A}"));
    let ev = cmd(
        &r,
        &owner(B),
        "lease.acquire",
        json!({"roomId": room}),
        None,
        "c-b2",
    );
    assert_eq!(code(&ev), "lease.not_held");
    let ev = cmd(
        &r,
        &owner(B),
        "lease.acquire",
        json!({"roomId": room, "takeover": true}),
        None,
        "c-b3",
    );
    assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
    assert_eq!(ev.payload["lease"]["mine"], true);
    let lost = next(&mut rx_a, |e| e.kind == "lease.lost").await;
    assert_eq!(lost.payload["byDeviceName"], format!("name-{B}"));
    until(|| {
        !r.fake
            .audits_of(bridge_storage::AuditEvent::LeaseTakeover)
            .is_empty()
    })
    .await;
    assert_eq!(
        r.fake.audits_of(bridge_storage::AuditEvent::LeaseTakeover),
        [format!("room={room} previous={A}")]
    );
    let ev = cmd(
        &r,
        &owner(A),
        "message.key",
        json!({"roomId": room, "key": "enter"}),
        None,
        "c-a2",
    );
    assert_eq!(code(&ev), "lease.not_held");
    // Only the holder releases.
    assert_eq!(
        code(&cmd(
            &r,
            &owner(A),
            "lease.release",
            json!({"roomId": room}),
            None,
            "c-a3"
        )),
        "lease.not_held"
    );
    let ev = cmd(
        &r,
        &owner(B),
        "lease.release",
        json!({"roomId": room}),
        None,
        "c-b4",
    );
    assert_eq!(ev.kind, "room.state");
    // S9: an option answers a detected prompt; one that is not one is not found, and both an
    // option and text (or neither) is invalid.
    let ev = cmd(
        &r,
        &owner(A),
        "interaction.input",
        json!({"roomId": room, "interactionId": "i", "optionId": "y"}),
        None,
        "c-a4",
    );
    assert_eq!(code(&ev), "approval.not_found");
    // Both: refused while parsing (proto.invalid), before any room.
    let both = json!({"protocolVersion": 1, "eventId": "e-1", "type": "interaction.input",
        "clientRequestId": "c-a5", "payload": {"roomId": room, "interactionId": "i",
        "optionId": "y", "text": "y"}});
    let err = parse_client_frame(&serde_json::to_vec(&both).unwrap()).unwrap_err();
    assert_eq!(err.code.as_str(), "proto.invalid");
}

/// SEC-AUTHZ-07 and PROTOCOL §11.1: envelope and payload must name the same room, one of them
/// must name it, no key may repeat, and an AI `room.create` takes no `strict`, path or room.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn room_ids_must_agree_and_frames_must_be_strict() {
    let r = rig().await;
    let (_g, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let a = owner(A);
    let ev = cmd(
        &r,
        &a,
        "message.send",
        json!({"roomId": room, "text": "x"}),
        Some("room-other"),
        "c-1",
    );
    assert_eq!(code(&ev), "proto.invalid");
    let ev = cmd(&r, &a, "message.send", json!({"text": "x"}), None, "c-2");
    assert_eq!(code(&ev), "proto.invalid");
    let ev = cmd(
        &r,
        &a,
        "room.stop",
        json!({"roomId": room}),
        Some("room-other"),
        "c-3",
    );
    assert_eq!(code(&ev), "proto.invalid");
    // The envelope alone is enough where the payload has no room.
    let ev = cmd(
        &r,
        &a,
        "message.send",
        json!({"text": "x"}),
        Some(&room),
        "c-4",
    );
    assert_eq!(ev.kind, "message.accepted", "{:?}", ev.payload);
    // A repeated key anywhere in the frame.
    let raw = format!(
        r#"{{"protocolVersion":1,"eventId":"e","type":"room.stop","clientRequestId":"c-5","payload":{{"roomId":"{room}","roomId":"{room}"}}}}"#
    );
    let p = parse_client_frame(raw.as_bytes()).unwrap();
    let ev = r
        .live
        .ai_command(&a, raw.as_bytes(), p.command, None, "c-5")
        .unwrap();
    assert_eq!(code(&ev), "proto.invalid");
    // `room.create` of an execution profile.
    for bad in [
        json!({"profileId": r.profile, "name": "x", "strict": true}),
        json!({"profileId": r.profile, "name": "x", "cwd": "D:\\"}),
        json!({"profileId": r.profile, "name": "x", "executable": "C:\\Windows\\System32\\cmd.exe"}),
        json!({"profileId": r.profile, "name": "x", "args": ["/c"]}),
        json!({"profileId": r.profile, "name": "x", "env": {}}),
    ] {
        assert_eq!(
            code(&create(&r, &a, bad.clone(), "c-6")),
            "proto.invalid",
            "{bad}"
        );
    }
    let ev = create(
        &r,
        &a,
        json!({"profileId": r.profile, "name": "x", "cwdIndex": 9}),
        "c-7",
    );
    assert_eq!(ev.kind, "room.create.failed");
    assert_eq!(ev.payload["code"], "exec.cwd");
    assert_eq!(
        r.launch.prepares.load(Ordering::SeqCst),
        1,
        "nothing more was started"
    );
}

/// Design §4.1: a start that fails leaves no room. The identity check's reasons mark the
/// profile `needs_reapproval` (then a create is refused at once); a store write that fails ends
/// the process at `active`, and nothing is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_creation_stores_nothing() {
    let r = rig().await;
    let (_g, mut rx) = r.live.register(A);
    let mut f = CreateFailed::new(Stage::Validating, FailCode::ExecIdentity);
    f.reasons = vec![ReapprovalReason::FileHashMismatch];
    *r.launch.fail_prepare.lock().unwrap() = Some(f);
    let ev = create(
        &r,
        &owner(A),
        json!({"profileId": r.profile, "name": "ai"}),
        "c-1",
    );
    let room = ev.payload["roomId"].as_str().unwrap().to_owned();
    let failed = next(&mut rx, |e| e.kind == "room.create.failed").await;
    assert_eq!(failed.client_request_id.as_deref(), Some("c-1"));
    assert_eq!(failed.payload["stage"], "validating");
    assert_eq!(failed.payload["code"], "exec.identity");
    assert_eq!(failed.room_id.as_deref(), Some(room.as_str()));
    until(|| !r.fake.mismatches.lock().unwrap().is_empty()).await;
    assert_eq!(
        *r.fake.mismatches.lock().unwrap(),
        [(
            r.profile.clone(),
            room.clone(),
            vec![ReapprovalReason::FileHashMismatch]
        )]
    );
    {
        let g = r.live.rooms.lock().unwrap();
        assert!(g.ai_rooms().is_empty());
        assert!(matches!(
            g.exec().registry().get(&r.profile).unwrap().state(),
            ExecProfileState::NeedsReapproval(_)
        ));
    }
    assert!(r.ai().rooms.get(&room).is_none());
    let ev = create(
        &r,
        &owner(A),
        json!({"profileId": r.profile, "name": "ai"}),
        "c-2",
    );
    assert_eq!(ev.kind, "room.create.failed");
    assert_eq!(ev.payload["code"], "profile.reapproval_required");
    assert!(r.fake.commits.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_store_failure_ends_the_process_and_stores_nothing() {
    let r = rig().await;
    let (_g, mut rx) = r.live.register(A);
    r.fake.fail_store.store(true, Ordering::SeqCst);
    let ev = create(
        &r,
        &owner(A),
        json!({"profileId": r.profile, "name": "ai"}),
        "c-1",
    );
    let room = ev.payload["roomId"].as_str().unwrap().to_owned();
    next(&mut rx, phase_is("awaiting_ready")).await;
    cmd(
        &r,
        &owner(A),
        "room.ready",
        ready_p(&r, &room, 1),
        None,
        "c-2",
    );
    let failed = next(&mut rx, |e| e.kind == "room.create.failed").await;
    assert_eq!(failed.payload["stage"], "active");
    assert_eq!(failed.payload["code"], "store.failed");
    assert!(r.launch.last().kills() >= 1);
    assert!(r.live.rooms.lock().unwrap().ai_rooms().is_empty());
    assert!(r.ai().rooms.get(&room).is_none());
    assert!(
        r.fake
            .audits_of(bridge_storage::AuditEvent::AiRoomStarted)
            .is_empty()
    );
}

/// SEC-PROC-06: the emergency lock refuses input and restarts and drops the lease, but the CLI
/// keeps running (and `room.state` says so); after the lock is lifted a restart works again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_emergency_lock_refuses_input_but_keeps_the_process() {
    let r = rig().await;
    let (_g, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let a = owner(A);
    cmd(
        &r,
        &a,
        "message.send",
        json!({"roomId": room, "text": "hi"}),
        None,
        "c-1",
    );
    // The Bridge is locked (the ticker brings the rooms to the backend's state).
    r.fake.emergency.store(true, Ordering::SeqCst);
    r.ai().rooms.on_emergency_lock();
    // `emergency` is read when an event goes out, `inputLocked` is the event's own: wait for
    // the state that the lock itself made.
    let st = next(&mut rx, |e| {
        e.kind == "room.state" && e.payload["emergency"] == true && e.payload["inputLocked"] == true
    })
    .await;
    assert_eq!(st.payload["phase"], "active");
    assert_eq!(st.payload["inputLocked"], true);
    assert_eq!(st.payload["lease"]["mine"], false);
    for (i, (kind, p)) in [
        ("message.send", json!({"roomId": room, "text": "x"})),
        ("message.key", json!({"roomId": room, "key": "enter"})),
        ("lease.acquire", json!({"roomId": room})),
        (
            "interaction.input",
            json!({"roomId": room, "interactionId": "i", "text": "y"}),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            code(&cmd(&r, &a, kind, p, None, &format!("c-l{i}"))),
            "emergency.locked",
            "{kind}"
        );
    }
    assert_eq!(r.launch.last().kills(), 0, "the CLI keeps running");
    assert_eq!(r.ai().rooms.get(&room).unwrap().phase(), Phase::Active);
    // Stopped on the PC's word (here: the room's own stop), it can't be started again.
    cmd(&r, &a, "room.stop", json!({"roomId": room}), None, "c-2");
    next(&mut rx, phase_is("ended")).await;
    let ev = cmd(
        &r,
        &a,
        "room.start",
        json!({"roomId": room, "resume": false}),
        None,
        "c-3",
    );
    assert_eq!(code(&ev), "emergency.locked");
    // And no new room either.
    let ev = create(&r, &a, json!({"profileId": r.profile, "name": "ai"}), "c-4");
    assert_eq!(ev.payload["code"], "emergency.locked");
    r.fake.emergency.store(false, Ordering::SeqCst);
    r.ai().rooms.on_emergency_cleared();
    let ev = cmd(
        &r,
        &a,
        "room.start",
        json!({"roomId": room, "resume": false}),
        None,
        "c-5",
    );
    assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
    next(&mut rx, |e| {
        e.kind == "room.state" && e.payload["generation"] == 2
    })
    .await;
}

/// SEC-AUTHZ-04: a revoked device's lease goes at once; the process stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoked_device_loses_its_lease_and_the_process_stays() {
    let r = rig().await;
    let (_g, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    cmd(
        &r,
        &owner(A),
        "message.send",
        json!({"roomId": room, "text": "hi"}),
        None,
        "c-1",
    );
    let h = r.ai().rooms.get(&room).unwrap();
    assert_eq!(h.lease_holder().as_deref(), Some(A));
    r.ai().rooms.on_device_revoked(A);
    assert_eq!(h.lease_holder(), None);
    assert_eq!(h.phase(), Phase::Active);
    assert_eq!(r.launch.last().kills(), 0);
}

/// Design §7, AI-D6: a secret's text is delivered to the CLI but never echoed: `message.user` is
/// `redacted` for the sender and for every other viewer, and no audit entry holds it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secret_input_is_delivered_but_never_echoed() {
    let r = rig().await;
    let (_ga, mut rx_a) = r.live.register(A);
    let room = active(&r, &mut rx_a).await;
    {
        let mut g = r.live.rooms.lock().unwrap();
        let acl = &mut g.ai_rooms.get_mut(&room).unwrap().acl;
        acl.grant(B, RoomPermission::View).unwrap();
    }
    let (_gb, mut rx_b) = r.live.register(B);
    const SECRET: &str = "hunter2-very-secret";
    let ev = cmd(
        &r,
        &owner(A),
        "message.send",
        json!({"roomId": room, "text": SECRET, "secret": true}),
        None,
        "c-1",
    );
    assert_eq!(ev.kind, "message.accepted", "{:?}", ev.payload);
    assert!(!ev.payload.to_string().contains(SECRET));
    for rx in [&mut rx_a, &mut rx_b] {
        let seen = next(rx, |e| e.kind == "message.user").await;
        assert_eq!(seen.payload["redacted"], true);
        assert!(seen.sequence.is_some());
        assert!(!seen.payload.to_string().contains(SECRET));
    }
    next(&mut rx_a, |e| {
        e.kind == "message.delivery" && e.payload["state"] == "sent"
    })
    .await;
    let written = r.launch.last().written();
    assert_eq!(written, [format!("{SECRET}\r").into_bytes()]);
    let audits = format!("{:?}", r.fake.audits.lock().unwrap());
    assert!(!audits.contains(SECRET));
    // A plain message is shown to the viewers as typed.
    let ev = cmd(
        &r,
        &owner(A),
        "message.send",
        json!({"roomId": room, "text": "plain"}),
        None,
        "c-2",
    );
    assert_eq!(ev.kind, "message.accepted", "{:?}", ev.payload);
    let seen = next(&mut rx_b, |e| e.kind == "message.user").await;
    assert_eq!(seen.payload["text"], "plain");
    // S7: the history holds the secret as `redacted`, without its text; the plain one as typed.
    let stored = r.log.events();
    let users: Vec<_> = stored.iter().filter(|e| e.kind == "message.user").collect();
    assert_eq!(users.len(), 2);
    assert!(users[0].redacted);
    assert!(!users[1].redacted);
    for e in &stored {
        assert!(!String::from_utf8_lossy(&e.body).contains(SECRET), "{e:?}");
    }
}

/// A restart is explicit (`room.start`), needs `connect`, and runs in the folder stored with the
/// room only if the profile still has it at that index.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_checks_the_stored_folder() {
    let r = rig().await;
    let (_g, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    r.launch.last().child_exits(0);
    next(&mut rx, phase_is("ended")).await;
    {
        let mut g = r.live.rooms.lock().unwrap();
        g.ai_rooms.get_mut(&room).unwrap().record.cwd_canonical = Some(r"\\?\D:\elsewhere".into());
    }
    let ev = cmd(
        &r,
        &owner(A),
        "room.start",
        json!({"roomId": room, "resume": false}),
        None,
        "c-1",
    );
    assert_eq!(code(&ev), "exec.cwd");
    assert_eq!(r.launch.prepares.load(Ordering::SeqCst), 1);
    {
        let mut g = r.live.rooms.lock().unwrap();
        g.ai_rooms.get_mut(&room).unwrap().record.cwd_canonical = Some(r"\\?\D:\w".into());
    }
    // `resume` without resume arguments in the profile.
    // Refused before anything starts: the reply itself.
    let failed = cmd(
        &r,
        &owner(A),
        "room.start",
        json!({"roomId": room, "resume": true}),
        None,
        "c-2",
    );
    assert_eq!(failed.kind, "room.create.failed", "{:?}", failed.payload);
    assert_eq!(failed.client_request_id.as_deref(), Some("c-2"));
    assert_eq!(failed.payload["code"], "profile.invalid");
    let ev = cmd(
        &r,
        &owner(A),
        "room.start",
        json!({"roomId": room, "resume": false}),
        None,
        "c-3",
    );
    assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
    next(&mut rx, |e| {
        e.kind == "room.state" && e.payload["phase"] == "awaiting_ready"
    })
    .await;
    assert_eq!(r.launch.prepares.load(Ordering::SeqCst), 2);
}

/// A deleted room (by its creator) ends its process and leaves the table and the list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_room_ends_and_leaves() {
    let r = rig().await;
    let (_g, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let raw =
        serde_json::to_vec(&json!({"type": "room.delete", "payload": {"roomId": room}})).unwrap();
    let frame = RoomFrame {
        kind: "room.delete".into(),
        payload: json!({"roomId": room}),
    };
    // Not the creator: looks like no room.
    let ev = r
        .live
        .handle(&owner(B), &raw, frame.clone(), None, "c-0")
        .unwrap();
    assert_eq!(code(&ev), "perm.denied");
    assert!(r.live.handle(&owner(A), &raw, frame, None, "c-1").is_none());
    next(&mut rx, |e| e.kind == "room.deleted").await;
    assert!(r.launch.last().kills() >= 1);
    assert!(r.ai().rooms.get(&room).is_none());
    assert!(r.live.rooms.lock().unwrap().ai_rooms().is_empty());
    let list = r.live.room_list(&owner(A), "c-2");
    assert!(list.payload["rooms"].as_array().unwrap().is_empty());
}

/// A shell profile's room says so, and takes one line at a time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shell_room_is_marked_and_takes_one_line() {
    let r = rig_with(ExecClass::Shell).await;
    let (_g, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let list = r.live.room_list(&owner(A), "c-1");
    assert_eq!(list.payload["rooms"][0]["shell"], true);
    let ev = cmd(
        &r,
        &owner(A),
        "message.send",
        json!({"roomId": room, "text": "a\nb"}),
        None,
        "c-2",
    );
    assert_eq!(code(&ev), "proto.invalid");
}

// ------------------------------------------------------------- delivery, ACL, hooks (S6b review)

fn acl_edit(r: &Rig, room: &str, f: impl FnOnce(&mut bridge_rooms::acl::RoomAcl)) {
    let mut g = r.live.rooms.lock().unwrap();
    f(&mut g.ai_rooms.get_mut(room).unwrap().acl);
}

fn send(r: &Rig, who: &str, room: &str, text: &str, crid: &str) -> ServerEvent {
    cmd(
        r,
        &owner(who),
        "message.send",
        json!({"roomId": room, "text": text}),
        None,
        crid,
    )
}

fn drain(rx: &mut mpsc::Receiver<ServerEvent>) -> Vec<ServerEvent> {
    let mut v = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        v.push(ev);
    }
    v
}

/// One WebSocket that nobody reads (its queue full) must not delay the room's other viewers: the
/// events of each device go through a task and queue of that device's own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_that_reads_nothing_does_not_hold_up_the_others() {
    let r = rig().await;
    let (_ga, mut rx_a) = r.live.register(A);
    let room = active(&r, &mut rx_a).await;
    acl_edit(&r, &room, |a| a.grant(B, RoomPermission::View).unwrap());
    let (_gb, _rx_b_never_read) = r.live.register(B);
    for _ in 0..EVENT_QUEUE {
        r.live.outbox.try_send(
            B,
            ai_event_for_test(&room, "room.activity", json!({"v": 1})),
        );
    }
    drain(&mut rx_a);
    let sent = send(&r, A, &room, "hi", "c-1");
    assert_eq!(sent.kind, "message.accepted", "{:?}", sent.payload);
    let id = sent.payload["messageId"].as_str().unwrap().to_owned();
    // Well inside the outbox's own 5 s wait for the stuck device, for `queued` and for `sent`.
    tokio::time::timeout(
        Duration::from_secs(2),
        next(&mut rx_a, |e| {
            e.kind == "message.delivery"
                && e.payload["messageId"] == id.as_str()
                && e.payload["state"] == "sent"
        }),
    )
    .await
    .expect("another device's slow socket held the room's events up");
}

fn ai_event_for_test(room: &str, kind: &str, payload: Value) -> ServerEvent {
    let mut ev = raw_event(kind, None, payload);
    ev.room_id = Some(room.to_owned());
    ev
}

/// A viewer whose `view` was taken back gets nothing more; `lease.lost` goes to the previous
/// holder only, and not to one that may no longer see the room.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_follow_the_view_right_and_lease_lost_goes_to_the_holder_only() {
    let r = rig().await;
    let (_ga, mut rx_a) = r.live.register(A);
    let room = active(&r, &mut rx_a).await;
    const C: &str = "dev-c";
    acl_edit(&r, &room, |a| {
        a.grant(B, RoomPermission::View).unwrap();
        a.grant(B, RoomPermission::Exec).unwrap();
        a.grant(C, RoomPermission::View).unwrap();
    });
    let (_gb, mut rx_b) = r.live.register(B);
    let (_gc, mut rx_c) = r.live.register(C);
    // A has the lease; B takes it over: A (and only A) is told.
    send(&r, A, &room, "one", "c-1");
    next(&mut rx_b, |e| e.kind == "message.user").await;
    next(&mut rx_c, |e| e.kind == "message.user").await;
    let ev = cmd(
        &r,
        &owner(B),
        "lease.acquire",
        json!({"roomId": room, "takeover": true}),
        None,
        "c-2",
    );
    assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
    next(&mut rx_a, |e| e.kind == "lease.lost").await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(drain(&mut rx_b).iter().all(|e| e.kind != "lease.lost"));
    assert!(drain(&mut rx_c).iter().all(|e| e.kind != "lease.lost"));
    assert!(drain(&mut rx_a).iter().all(|e| e.kind != "lease.lost"));

    // B loses `view` (it still holds the lease and has `exec`): no more events for it, and no
    // `lease.lost` when A takes the lease back.
    acl_edit(&r, &room, |a| a.revoke(B, RoomPermission::View));
    drain(&mut rx_b);
    let ev = cmd(
        &r,
        &owner(A),
        "lease.acquire",
        json!({"roomId": room, "takeover": true}),
        None,
        "c-3",
    );
    assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
    let sent = send(&r, A, &room, "two", "c-4");
    let id = sent.payload["messageId"].as_str().unwrap().to_owned();
    for rx in [&mut rx_a, &mut rx_c] {
        next(rx, |e| {
            e.kind == "message.delivery"
                && e.payload["messageId"] == id.as_str()
                && e.payload["state"] == "sent"
        })
        .await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        drain(&mut rx_b).is_empty(),
        "B saw an event after its view was taken back"
    );
}

/// `connect` alone gives no input: `exec` is needed for everything but `room.ready/start/stop`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_without_exec_takes_no_input() {
    let r = rig().await;
    let (_ga, mut rx_a) = r.live.register(A);
    let room = active(&r, &mut rx_a).await;
    acl_edit(&r, &room, |a| {
        a.grant(B, RoomPermission::View).unwrap();
        a.grant(B, RoomPermission::Connect).unwrap();
    });
    for (kind, p) in [
        ("message.send", json!({"roomId": room, "text": "x"})),
        ("message.key", json!({"roomId": room, "key": "enter"})),
        (
            "room.resize",
            json!({"roomId": room, "rows": 40, "cols": 100}),
        ),
        ("lease.acquire", json!({"roomId": room, "takeover": true})),
        ("lease.release", json!({"roomId": room})),
        (
            "interaction.input",
            json!({"roomId": room, "interactionId": "i", "text": "y"}),
        ),
    ] {
        assert_eq!(
            code(&cmd(&r, &owner(B), kind, p, None, "c-x")),
            "perm.denied",
            "{kind}"
        );
    }
    // `connect` is what start and ready need: past the ACL (the room's own state answers).
    for (kind, p) in [
        ("room.start", json!({"roomId": room, "resume": false})),
        ("room.ready", ready_p(&r, &room, 1)),
    ] {
        let ev = cmd(&r, &owner(B), kind, p, None, "c-y");
        assert!(ev.kind != "error" || code(&ev) != "perm.denied", "{kind}");
    }
}

/// A room being created answers its creator only; a stored room that is gone from the rooms
/// (deleted on the PC, not reconciled yet) answers nobody, and is audited when it ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_room_is_closed_to_everyone_before_it_is_reconciled() {
    let r = rig().await;
    let (_ga, mut rx_a) = r.live.register(A);
    let ev = create(
        &r,
        &owner(A),
        json!({"profileId": r.profile, "name": "ai"}),
        "c-1",
    );
    let room = ev.payload["roomId"].as_str().unwrap().to_owned();
    next(&mut rx_a, phase_is("awaiting_ready")).await;
    // Being created: not stored, so only its creator.
    let ready = ready_p(&r, &room, 1);
    assert_eq!(
        code(&cmd(
            &r,
            &owner(B),
            "room.ready",
            ready.clone(),
            None,
            "c-2"
        )),
        "perm.denied"
    );
    assert!(
        r.live.room_list(&owner(B), "c-3").payload["rooms"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        r.live.room_list(&owner(A), "c-4").payload["rooms"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    cmd(&r, &owner(A), "room.ready", ready, None, "c-5");
    next(&mut rx_a, phase_is("active")).await;

    // Deleted on the PC: the record is gone, the room is still in the table.
    r.live.rooms.lock().unwrap().ai_rooms.remove(&room);
    assert!(r.ai().rooms.get(&room).is_some());
    for (kind, p) in [
        ("room.start", json!({"roomId": room, "resume": false})),
        ("message.send", json!({"roomId": room, "text": "x"})),
        ("room.stop", json!({"roomId": room})),
        ("room.ready", ready_p(&r, &room, 1)),
    ] {
        assert_eq!(
            code(&cmd(&r, &owner(A), kind, p, None, "c-6")),
            "perm.denied",
            "{kind}"
        );
    }
    assert!(
        r.live.room_list(&owner(A), "c-7").payload["rooms"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    // The ticker reconciles: the process ends, and `aiRoomEnded` still names the creator.
    r.live.tick();
    assert!(r.ai().rooms.get(&room).is_none());
    until(|| {
        r.fake
            .audits_of(bridge_storage::AuditEvent::AiRoomEnded)
            .iter()
            .any(|d| d.contains(&room) && d.contains("reason=killed"))
    })
    .await;
    assert!(r.launch.last().kills() >= 1);
}

/// The Bridge's lock and the rooms' flag are brought together by the ticker, whatever raced.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_ticker_brings_the_rooms_to_the_bridges_emergency_state() {
    let r = rig().await;
    let (_ga, mut rx_a) = r.live.register(A);
    let room = active(&r, &mut rx_a).await;
    assert!(!r.ai().rooms.emergency());
    r.fake.emergency.store(true, Ordering::SeqCst);
    r.live.tick();
    assert!(r.ai().rooms.emergency());
    assert_eq!(code(&send(&r, A, &room, "x", "c-1")), "emergency.locked");
    // The rooms were left locked by a lock that overtook its unlock: the ticker clears it.
    r.fake.emergency.store(false, Ordering::SeqCst);
    r.live.tick();
    assert!(!r.ai().rooms.emergency());
    assert_eq!(send(&r, A, &room, "y", "c-2").kind, "message.accepted");
    // The hooks of the lock and the unlock read the Bridge's state when they apply it.
    assert!(r.ai().rooms.sync_emergency(|| true));
    assert!(r.ai().rooms.emergency());
    assert!(!r.ai().rooms.sync_emergency(|| false));
    assert!(!r.ai().rooms.emergency());
}

/// The first WebSocket of a device and its last one are what the lease counts (design §4.3):
/// the lease goes 30 s after the last one closed, and not if one came back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_lease_follows_the_devices_first_and_last_websocket() {
    let r = rig().await;
    let (g1, mut rx_a) = r.live.register(A);
    let room = active(&r, &mut rx_a).await;
    assert_eq!(send(&r, A, &room, "x", "c-1").kind, "message.accepted");
    let h = r.ai().rooms.get(&room).unwrap();
    until(|| r.launch.last().written().len() == 1).await;
    let (g2, _rx2) = r.live.register(A);
    // One of two closing is not a disconnection.
    drop(g1);
    r.clock.advance(Duration::from_secs(60));
    assert_eq!(h.lease_holder().as_deref(), Some(A));
    // The last one closing starts the 30 s; a new first WebSocket cancels it.
    drop(g2);
    r.clock.advance(Duration::from_secs(29));
    assert_eq!(h.lease_holder().as_deref(), Some(A));
    let (g3, _rx3) = r.live.register(A);
    // (The lease also lapses 120 s after the last write: renew it.)
    let y = send(&r, A, &room, "y", "c-2");
    assert_eq!(y.kind, "message.accepted", "{:?}", y.payload);
    until(|| r.launch.last().written().len() == 2).await;
    r.clock.advance(Duration::from_secs(60));
    assert_eq!(h.lease_holder().as_deref(), Some(A));
    drop(g3);
    r.clock.advance(Duration::from_secs(31));
    assert_eq!(h.lease_holder(), None);
}

/// A store write that is reported unknown ends the process and the room fails; the record that
/// did reach memory comes back as `interrupted` through the reconciliation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_store_write_leaves_an_interrupted_room_after_reconcile() {
    let r = rig().await;
    let (_ga, mut rx_a) = r.live.register(A);
    r.fake.unknown_after_apply.store(true, Ordering::SeqCst);
    let ev = create(
        &r,
        &owner(A),
        json!({"profileId": r.profile, "name": "ai"}),
        "c-1",
    );
    let room = ev.payload["roomId"].as_str().unwrap().to_owned();
    next(&mut rx_a, phase_is("awaiting_ready")).await;
    cmd(
        &r,
        &owner(A),
        "room.ready",
        ready_p(&r, &room, 1),
        None,
        "c-2",
    );
    let failed = next(&mut rx_a, |e| e.kind == "room.create.failed").await;
    assert_eq!(failed.payload["code"], "store.failed");
    // (The real ticker may reconcile first: the room is gone, or already `interrupted`.)
    until(|| {
        r.ai()
            .rooms
            .get(&room)
            .is_none_or(|h| h.phase() == Phase::Interrupted)
    })
    .await;
    assert!(r.live.rooms.lock().unwrap().ai_rooms().contains_key(&room));
    r.live.tick();
    // S7: brought back by a task of its own (its history is read first).
    until(|| r.ai().rooms.get(&room).is_some()).await;
    let h = r.ai().rooms.get(&room).expect("restored");
    assert_eq!(h.phase(), Phase::Interrupted);
    let list = r.live.room_list(&owner(A), "c-3");
    assert_eq!(list.payload["rooms"][0]["phase"], "interrupted");
}

/// `room.state` shows when the lease runs out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reply_shows_when_the_lease_runs_out() {
    let r = rig().await;
    let (_ga, mut rx_a) = r.live.register(A);
    let room = active(&r, &mut rx_a).await;
    send(&r, A, &room, "x", "c-1");
    let list = r.live.room_list(&owner(A), "c-2");
    let lease = &list.payload["rooms"][0]["lease"];
    assert_eq!(lease["mine"], true);
    assert!(lease["expiresAt"].as_str().is_some(), "{lease}");
}

// ------------------------------------------------------------------ S7: sequence and history

fn delivered<'a>(id: &'a str, state: &'static str) -> impl Fn(&ServerEvent) -> bool + 'a {
    move |e| {
        e.kind == "message.delivery" && e.payload["messageId"] == id && e.payload["state"] == state
    }
}

/// Everything a `sync.request` answers, until its stream ends.
async fn sync(r: &Rig, who: &str, after: u64, epoch: Option<String>) -> Vec<ServerEvent> {
    let req = bridge_protocol::messages::SyncRequest {
        after_sequence: after,
        history_epoch: epoch,
    };
    let raw = serde_json::to_vec(&json!({"type": "sync.request"})).unwrap();
    let mut s = r
        .live
        .ai_sync(&owner(who), &raw, req, "c-sync")
        .unwrap()
        .unwrap();
    let mut out = Vec::new();
    while let Some(ev) = tokio::time::timeout(T, s.events.recv()).await.unwrap() {
        out.push(ev);
    }
    out
}

/// The answer to `history.page`.
async fn page(r: &Rig, rec: &DeviceRecord, payload: Value, envelope: Option<&str>) -> ServerEvent {
    let raw = serde_json::to_vec(&json!({"type": "history.page", "payload": payload})).unwrap();
    let req: bridge_protocol::messages::HistoryPage = serde_json::from_value(payload).unwrap();
    match r.live.ai_history_page(rec, &raw, req, envelope, "c-page") {
        Err(ev) => *ev,
        Ok(mut s) => tokio::time::timeout(T, s.events.recv())
            .await
            .unwrap()
            .unwrap(),
    }
}

fn snapshots(out: &[ServerEvent]) -> Vec<&Value> {
    out.iter()
        .filter(|e| e.kind == "sync.snapshot")
        .map(|e| &e.payload["rooms"][0])
        .collect()
}

fn complete(out: &[ServerEvent]) -> u64 {
    let last = out.last().unwrap();
    assert_eq!(last.kind, "sync.complete", "{out:?}");
    last.payload["sequence"].as_u64().unwrap()
}

/// S7 (design §5.2): nothing is sent before its commit; `message.user` comes before its `queued`
/// and the text reaches the child only after both are on disk. A commit that fails sends
/// nothing, locks the room's input (`history_unavailable`, not `consumer_stalled`) and keeps
/// the process; the viewers are told `history.unavailable` once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_sent_or_written_before_its_commit() {
    let r = rig().await;
    let (_ga, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    drain(&mut rx);
    r.log.hold.store(true, Ordering::SeqCst);
    let id = send(&r, A, &room, "one", "c-1").payload["messageId"]
        .as_str()
        .unwrap()
        .to_owned();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let early = drain(&mut rx);
    assert!(
        early
            .iter()
            .all(|e| e.kind != "message.user" && e.kind != "message.delivery"),
        "{early:?}"
    );
    assert!(
        r.launch.last().written().is_empty(),
        "written before its commit"
    );
    r.log.hold.store(false, Ordering::SeqCst);
    r.log.release.notify_waiters();
    let user = next(&mut rx, |e| e.kind == "message.user").await;
    let queued = next(&mut rx, delivered(&id, "queued")).await;
    let sent = next(&mut rx, delivered(&id, "sent")).await;
    let (u, q, s) = (
        user.sequence.unwrap(),
        queued.sequence.unwrap(),
        sent.sequence.unwrap(),
    );
    assert!(u < q && q < s, "{u} {q} {s}");
    assert_eq!(user.payload["text"], "one");
    assert_eq!(user.payload["clientRequestId"], "c-1");
    assert_eq!(r.launch.last().written(), [b"one\r".to_vec()]);
    // Every sent event is in the history, with the same sequence.
    let stored: BTreeSet<u64> = r.log.events().iter().map(|e| e.seq).collect();
    assert!([u, q, s].iter().all(|x| stored.contains(x)));

    // The history fails: nothing goes out, nothing is written, input locks, the process stays.
    r.log.fail.store(true, Ordering::SeqCst);
    let id2 = send(&r, A, &room, "two", "c-2").payload["messageId"]
        .as_str()
        .unwrap()
        .to_owned();
    let un = next(&mut rx, |e| e.kind == "history.unavailable").await;
    assert_eq!(un.payload["roomId"], room.as_str());
    assert_eq!(un.sequence, None);
    let h = r.ai().rooms.get(&room).unwrap();
    until(|| h.input_locked()).await;
    assert!(h.history_blocked());
    tokio::time::sleep(Duration::from_millis(200)).await;
    let later = drain(&mut rx);
    assert!(
        later.iter().all(|e| e.payload["messageId"] != id2.as_str()),
        "{later:?}"
    );
    assert_eq!(
        later
            .iter()
            .filter(|e| e.kind == "history.unavailable")
            .count(),
        0
    );
    assert_eq!(r.launch.last().written(), [b"one\r".to_vec()]);
    assert_eq!(h.phase(), Phase::Active);
    assert_eq!(r.launch.last().kills(), 0);
    assert_eq!(
        code(&send(&r, A, &room, "three", "c-3")),
        "room.input_locked"
    );
    // The duplicate of the failed message shows its end.
    let dup = r.live.ai_duplicate(&owner(A), "c-2").unwrap();
    assert_eq!(dup.payload["messageId"], id2.as_str());
    assert_eq!(dup.payload["state"], "failed");
    assert_eq!(dup.payload["reason"], "history_unavailable");
}

/// S7: a reconnect replays exactly what was missed, in order, without duplicates; the live
/// events up to the watermark were in the replay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnect_replays_what_was_missed_in_order() {
    let r = rig().await;
    let (_ga, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    for (i, t) in ["a", "b", "c"].iter().enumerate() {
        let id = send(&r, A, &room, t, &format!("c-{i}")).payload["messageId"]
            .as_str()
            .unwrap()
            .to_owned();
        next(&mut rx, delivered(&id, "sent")).await;
    }
    let epoch = r.log.epoch_hex();
    let all: Vec<u64> = r.log.events().iter().map(|e| e.seq).collect();
    let k = all[2];
    let out = sync(&r, A, k, Some(epoch.clone())).await;
    let seqs: Vec<u64> = out.iter().filter_map(|e| e.sequence).collect();
    assert_eq!(seqs, all[3..], "{out:?}");
    assert!(snapshots(&out).is_empty());
    assert_eq!(complete(&out), r.log.last());
    assert_eq!(out.last().unwrap().payload["historyEpoch"], epoch.as_str());
    // Every replayed event is what was sent live (kind, payload), the lease made for A.
    let replayed: Vec<&str> = out
        .iter()
        .filter(|e| e.sequence.is_some())
        .map(|e| e.kind.as_str())
        .collect();
    assert!(replayed.contains(&"message.user") && replayed.contains(&"message.delivery"));
    for e in out.iter().filter(|e| e.kind == "room.state") {
        assert_eq!(e.payload["lease"]["mine"], true, "{e:?}");
    }
    // Up to date: nothing to replay.
    let out = sync(&r, A, r.log.last(), Some(epoch)).await;
    assert_eq!(out.len(), 1);
    assert_eq!(complete(&out), r.log.last());
}

/// S7: another epoch, none, a sequence beyond the last one, or one before the room's floor:
/// a snapshot (state now, newest events, `gap`) instead of a replay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_epoch_or_a_lost_range_gets_a_snapshot() {
    let r = rig().await;
    let (_ga, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let id = send(&r, A, &room, "a", "c-1").payload["messageId"]
        .as_str()
        .unwrap()
        .to_owned();
    next(&mut rx, delivered(&id, "sent")).await;
    let epoch = r.log.epoch_hex();
    let last = r.log.last();
    let cases = [
        (0, None),
        (0, Some("ff".repeat(16))),
        (last + 5, Some(epoch.clone())),
    ];
    for (after, ep) in cases {
        let out = sync(&r, A, after, ep.clone()).await;
        let snaps = snapshots(&out);
        assert_eq!(snaps.len(), 1, "{after} {ep:?} {out:?}");
        assert_eq!(snaps[0]["roomId"], room.as_str());
        assert_eq!(snaps[0]["state"]["phase"], "active");
        assert_eq!(snaps[0]["history"], "ok");
        let n = snaps[0]["events"].as_array().unwrap().len() as u64;
        assert_eq!(n, last);
        assert!(out.iter().all(|e| e.sequence.is_none()));
        let snap = out.iter().find(|e| e.kind == "sync.snapshot").unwrap();
        assert_eq!(snap.payload["gap"], true);
        assert_eq!(snap.payload["sequence"], last);
        assert_eq!(complete(&out), last);
    }
    // The room's own floor is above the client's next sequence (trimmed, cleared).
    r.log.state.lock().unwrap().floors.insert(room.clone(), 3);
    let out = sync(&r, A, 1, Some(epoch.clone())).await;
    assert_eq!(snapshots(&out).len(), 1, "{out:?}");
    assert!(out.iter().all(|e| e.sequence.is_none()));
    // Right at the floor: a replay.
    let out = sync(&r, A, 2, Some(epoch)).await;
    assert!(snapshots(&out).is_empty());
    assert_eq!(
        out.iter().filter(|e| e.sequence.is_some()).count() as u64,
        last - 2
    );
}

/// S7: a replay holds only rooms the device may `view` now; one whose `view` was taken back
/// gets neither its events nor a snapshot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_replay_after_view_is_taken_back() {
    let r = rig().await;
    let (_ga, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let id = send(&r, A, &room, "a", "c-1").payload["messageId"]
        .as_str()
        .unwrap()
        .to_owned();
    next(&mut rx, delivered(&id, "sent")).await;
    let epoch = r.log.epoch_hex();
    acl_edit(&r, &room, |a| a.grant(B, RoomPermission::View).unwrap());
    let out = sync(&r, B, 0, Some(epoch.clone())).await;
    assert_eq!(
        out.iter().filter(|e| e.sequence.is_some()).count() as u64,
        r.log.last()
    );
    acl_edit(&r, &room, |a| a.revoke(B, RoomPermission::View));
    for (after, ep) in [(0, Some(epoch.clone())), (0, None)] {
        let out = sync(&r, B, after, ep).await;
        assert_eq!(out.len(), 1, "{out:?}");
        complete(&out);
    }
    // Nor a page.
    let ev = page(&r, &owner(B), json!({"roomId": room, "limit": 10}), None).await;
    assert_eq!(code(&ev), "perm.denied");
}

/// S7 (S4b L3): a damaged row costs its room only: that room gets a snapshot marked `damaged`,
/// the other room is replayed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_row_is_replaced_by_its_rooms_snapshot() {
    let r = rig().await;
    let (_ga, mut rx) = r.live.register(A);
    let one = active(&r, &mut rx).await;
    let two = active(&r, &mut rx).await;
    for (room, crid) in [(&one, "c-1"), (&two, "c-2")] {
        let id = send(&r, A, room, "x", crid).payload["messageId"]
            .as_str()
            .unwrap()
            .to_owned();
        next(&mut rx, delivered(&id, "sent")).await;
    }
    let bad = r
        .log
        .events()
        .iter()
        .find(|e| e.room_id == one && e.kind == "message.user")
        .unwrap()
        .seq;
    r.log.state.lock().unwrap().corrupt.insert(bad);
    let out = sync(&r, A, 0, Some(r.log.epoch_hex())).await;
    let snaps = snapshots(&out);
    assert_eq!(snaps.len(), 1, "{out:?}");
    assert_eq!(snaps[0]["roomId"], one.as_str());
    assert_eq!(snaps[0]["history"], "damaged");
    let replayed: Vec<&ServerEvent> = out.iter().filter(|e| e.sequence.is_some()).collect();
    assert!(!replayed.is_empty());
    assert!(
        replayed
            .iter()
            .all(|e| e.room_id.as_deref() == Some(two.as_str()))
    );
    let n = r.log.events().iter().filter(|e| e.room_id == two).count();
    assert_eq!(replayed.len(), n);
    complete(&out);
    let ev = page(&r, &owner(A), json!({"roomId": one, "limit": 100}), None).await;
    assert_eq!(code(&ev), "history.damaged");
}

/// S7: `history.page` needs `room.read` and `view`, is bounded (1 to 100), pages back with
/// `beforeSeq`, and checks envelope and payload rooms.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn history_pages_are_bounded_and_need_view() {
    let r = rig().await;
    let (_ga, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    for i in 0..3 {
        let id = send(&r, A, &room, "x", &format!("c-{i}")).payload["messageId"]
            .as_str()
            .unwrap()
            .to_owned();
        next(&mut rx, delivered(&id, "sent")).await;
    }
    let total = r.log.events().len();
    let ev = page(&r, &owner(A), json!({"roomId": room, "limit": 4}), None).await;
    assert_eq!(ev.kind, "history.page.result", "{:?}", ev.payload);
    assert_eq!(ev.client_request_id.as_deref(), Some("c-page"));
    let events = ev.payload["events"].as_array().unwrap();
    assert_eq!(events.len(), 4);
    assert_eq!(ev.payload["more"], true);
    let seqs: Vec<u64> = events.iter().map(|e| e["seq"].as_u64().unwrap()).collect();
    assert!(seqs.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(*seqs.last().unwrap(), r.log.last());
    assert!(
        events
            .iter()
            .all(|e| e["timestamp"].is_string() && e["type"].is_string())
    );
    let ev = page(
        &r,
        &owner(A),
        json!({"roomId": room, "beforeSeq": seqs[0], "limit": 100}),
        None,
    )
    .await;
    let older = ev.payload["events"].as_array().unwrap();
    assert_eq!(older.len(), total - 4);
    assert_eq!(ev.payload["more"], false);
    // Permissions and room checks.
    let reader_less = device(A, &[perm::ROOM_WRITE]);
    let ev = page(&r, &reader_less, json!({"roomId": room, "limit": 1}), None).await;
    assert_eq!(code(&ev), "perm.denied");
    let ev = page(&r, &owner(B), json!({"roomId": room, "limit": 1}), None).await;
    assert_eq!(code(&ev), "perm.denied");
    let ev = page(
        &r,
        &owner(A),
        json!({"roomId": "room-none", "limit": 1}),
        None,
    )
    .await;
    assert_eq!(code(&ev), "perm.denied");
    let ev = page(
        &r,
        &owner(A),
        json!({"roomId": room, "limit": 1}),
        Some("room-x"),
    )
    .await;
    assert_eq!(code(&ev), "proto.invalid");
    // Reads share a few slots (the history has one worker).
    let mut tasks = Vec::new();
    for _ in 0..12 {
        let live = r.live.clone();
        let raw = serde_json::to_vec(&json!({"type": "history.page"})).unwrap();
        let req = bridge_protocol::messages::HistoryPage {
            room_id: room.clone(),
            before_seq: None,
            limit: 100,
        };
        let mut s = live
            .ai_history_page(&owner(A), &raw, req, None, "c-p")
            .unwrap();
        tasks.push(tokio::spawn(async move { s.events.recv().await.unwrap() }));
    }
    for t in tasks {
        let ev = t.await.unwrap();
        assert!(
            ev.kind == "history.page.result" || code(&ev) == "rate.limited",
            "{ev:?}"
        );
    }
    assert!(r.log.reads.lock().unwrap().1 <= 4);
}

/// The answer to `history.clear` (H3).
async fn clear(r: &Rig, rec: &DeviceRecord, room: &str, envelope: Option<&str>) -> ServerEvent {
    let payload = json!({"roomId": room});
    let raw = serde_json::to_vec(&json!({"type": "history.clear", "payload": payload})).unwrap();
    let req: bridge_protocol::messages::HistoryClear = serde_json::from_value(payload).unwrap();
    match r.live.ai_history_clear(rec, &raw, req, envelope, "c-clear") {
        Err(ev) => *ev,
        Ok(mut s) => tokio::time::timeout(T, s.events.recv())
            .await
            .unwrap()
            .unwrap(),
    }
}

/// H3: `history.clear` needs `room.write` and ACL `connect`, is refused while the process runs,
/// deletes the room's events (a failure keeps them: `history.unavailable`), and records
/// `room.history_cleared` and the room's state (its generation kept for a restart), sent to the
/// viewers with a sequence. Nothing is written to the CLI again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_user_clears_a_rooms_history_only_when_it_does_not_run() {
    let r = rig().await;
    let (_ga, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let id = send(&r, A, &room, "hello", "c-1").payload["messageId"]
        .as_str()
        .unwrap()
        .to_owned();
    next(&mut rx, delivered(&id, "sent")).await;
    // Running: refused, nothing deleted.
    let before = r.log.events().len();
    let ev = clear(&r, &owner(A), &room, None).await;
    assert_eq!(code(&ev), "command.illegal_state");
    assert_eq!(r.log.events().len(), before);
    cmd(
        &r,
        &owner(A),
        "room.stop",
        json!({"roomId": room}),
        None,
        "c-2",
    );
    next(&mut rx, phase_is("ended")).await;
    until(|| {
        r.log
            .events()
            .iter()
            .any(|e| e.room_id == room && e.kind == "session.ended")
    })
    .await;
    // Permissions and room checks.
    let ev = clear(&r, &device(A, &[perm::ROOM_READ]), &room, None).await;
    assert_eq!(code(&ev), "perm.denied");
    let ev = clear(&r, &owner(B), &room, None).await;
    assert_eq!(code(&ev), "perm.denied");
    let ev = clear(&r, &owner(A), "room-none", None).await;
    assert_eq!(code(&ev), "perm.denied");
    let ev = clear(&r, &owner(A), &room, Some("room-x")).await;
    assert_eq!(code(&ev), "proto.invalid");
    // A failed deletion keeps everything.
    r.log.fail_clear.store(true, Ordering::SeqCst);
    let kept = r.log.events().len();
    let ev = clear(&r, &owner(A), &room, None).await;
    assert_eq!(code(&ev), "history.unavailable");
    assert_eq!(r.log.events().len(), kept);
    r.log.fail_clear.store(false, Ordering::SeqCst);
    // Cleared: only the marker and the state are left, in that order.
    let ev = clear(&r, &owner(A), &room, None).await;
    assert_eq!(ev.kind, "history.clear.result", "{:?}", ev.payload);
    assert_eq!(ev.payload["roomId"], room.as_str());
    let marker = next(&mut rx, |e| e.kind == "room.history_cleared").await;
    assert!(marker.sequence.is_some());
    let state = next(&mut rx, phase_is("ended")).await;
    assert!(state.sequence > marker.sequence);
    until(|| r.log.events().iter().filter(|e| e.room_id == room).count() == 2).await;
    let left: Vec<_> = r
        .log
        .events()
        .into_iter()
        .filter(|e| e.room_id == room)
        .collect();
    assert_eq!(left[0].kind, "room.history_cleared");
    assert_eq!(left[1].kind, "room.state");
    let body: Value = serde_json::from_slice(&left[1].body).unwrap();
    assert_eq!(body["p"]["generation"], 1);
    assert_eq!(body["p"]["phase"], "ended");
    // The message is gone from the history and was written once only.
    assert!(!left.iter().any(|e| e.kind == "message.user"));
    assert_eq!(r.launch.last().written().len(), 1);
    // Review B2: a restart counts the generation on from the stored state.
    drop((_ga, rx));
    let r2 = reopen(&r).await;
    assert_eq!(r2.ai().rooms.get(&room).unwrap().generation(), 1);
}

/// Like [`active`], for another room of A (its own request ids).
async fn active_again(r: &Rig, rx: &mut mpsc::Receiver<ServerEvent>, tag: &str) -> String {
    let ev = create(
        r,
        &owner(A),
        json!({"profileId": r.profile, "name": "ai"}),
        &format!("c-create-{tag}"),
    );
    assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
    let room = ev.payload["roomId"].as_str().unwrap().to_owned();
    next(rx, |e| {
        phase_is("awaiting_ready")(e) && e.payload["roomId"] == room.as_str()
    })
    .await;
    let ok = cmd(
        r,
        &owner(A),
        "room.ready",
        ready_p(r, &room, 1),
        None,
        &format!("c-ready-{tag}"),
    );
    assert_eq!(ok.kind, "room.state", "{:?}", ok.payload);
    next(rx, |e| {
        phase_is("active")(e) && e.payload["roomId"] == room.as_str()
    })
    .await;
    room
}

/// Stop `room` and wait until its end is stored.
async fn stopped(r: &Rig, rx: &mut mpsc::Receiver<ServerEvent>, room: &str, crid: &str) {
    let ends = || {
        r.log
            .events()
            .iter()
            .filter(|e| e.room_id == room && e.kind == "session.ended")
            .count()
    };
    let before = ends();
    cmd(
        r,
        &owner(A),
        "room.stop",
        json!({"roomId": room}),
        None,
        crid,
    );
    next(rx, |e| phase_is("ended")(e) && e.payload["roomId"] == room).await;
    until(|| ends() > before).await;
}

fn start(r: &Rig, room: &str, crid: &str) {
    let ev = cmd(
        r,
        &owner(A),
        "room.start",
        json!({"roomId": room, "resume": false}),
        None,
        crid,
    );
    assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
}

/// Review B3: the process may start between the request's check and the deletion. The sequencer
/// checks again in queue order: a room that runs by then is refused (`command.illegal_state`)
/// and loses nothing; a start after that check queues its events after the clear, so they are
/// kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_room_started_after_the_clear_was_checked_is_not_cleared() {
    let r = rig().await;
    let (_ga, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let x = mid(&send(&r, A, &room, "x", "c-1"));
    next(&mut rx, delivered(&x, "sent")).await;
    stopped(&r, &mut rx, &room, "c-2").await;
    let other = active_again(&r, &mut rx, "2").await;
    let of_room = |r: &Rig| -> Vec<u64> {
        r.log
            .events()
            .iter()
            .filter(|e| e.room_id == room)
            .map(|e| e.seq)
            .collect()
    };
    let kept = of_room(&r);
    // (1) The sequencer is busy with another room's commit; the clear is checked (the room has
    // ended) and queued behind it; then the room starts.
    r.log.hold.store(true, Ordering::SeqCst);
    let busy = r.log.appends_started.load(Ordering::SeqCst);
    mid(&send(&r, A, &other, "y", "c-3"));
    until(|| r.log.appends_started.load(Ordering::SeqCst) > busy).await;
    let payload = json!({"roomId": room});
    let raw = serde_json::to_vec(&json!({"type": "history.clear", "payload": payload})).unwrap();
    let req: bridge_protocol::messages::HistoryClear =
        serde_json::from_value(payload.clone()).unwrap();
    let mut answer = r
        .live
        .ai_history_clear(&owner(A), &raw, req, None, "c-clear-1")
        .expect("checked: the room has ended");
    start(&r, &room, "c-4");
    let h = r.ai().rooms.get(&room).unwrap();
    assert!(h.phase().is_running());
    r.log.release_hold();
    let ev = tokio::time::timeout(T, answer.events.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(code(&ev), "command.illegal_state");
    let now = of_room(&r);
    assert!(now.starts_with(&kept), "nothing deleted: {kept:?} {now:?}");
    assert_eq!(r.log.clears_started.load(Ordering::SeqCst), 0);
    // (2) Ended again; the clear is under way (checked, its commit held) when the room starts:
    // what the start records comes after the clear and stays.
    let ready = cmd(
        &r,
        &owner(A),
        "room.ready",
        ready_p(&r, &room, 2),
        None,
        "c-5",
    );
    assert_eq!(ready.kind, "room.state", "{:?}", ready.payload);
    stopped(&r, &mut rx, &room, "c-6").await;
    r.log.hold.store(true, Ordering::SeqCst);
    let req: bridge_protocol::messages::HistoryClear = serde_json::from_value(payload).unwrap();
    let mut answer = r
        .live
        .ai_history_clear(&owner(A), &raw, req, None, "c-clear-2")
        .expect("checked: the room has ended");
    until(|| r.log.clears_started.load(Ordering::SeqCst) == 1).await;
    start(&r, &room, "c-7");
    r.log.release_hold();
    let ev = tokio::time::timeout(T, answer.events.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ev.kind, "history.clear.result", "{:?}", ev.payload);
    next(&mut rx, |e| {
        e.kind == "room.state"
            && e.payload["roomId"] == room.as_str()
            && e.payload["generation"] == 3
    })
    .await;
    until(|| {
        r.log.events().iter().any(|e| {
            e.room_id == room
                && e.kind == "room.state"
                && serde_json::from_slice::<Value>(&e.body).unwrap()["p"]["generation"] == 3
        })
    })
    .await;
    let left: Vec<_> = r
        .log
        .events()
        .into_iter()
        .filter(|e| e.room_id == room)
        .collect();
    assert_eq!(left[0].kind, "room.history_cleared", "{left:?}");
    assert_eq!(left[1].kind, "room.state");
    let gen_of = |e: &bridge_storage::history::HistoryEvent| {
        serde_json::from_slice::<Value>(&e.body).unwrap()["p"]["generation"].clone()
    };
    assert_eq!(gen_of(&left[1]), 2, "the state at the clear");
    assert!(
        left[2..].iter().any(|e| gen_of(e) == 3),
        "the start's events are kept"
    );
    assert!(!left.iter().any(|e| e.kind == "message.user"));
}

/// Review B2: over a real `history.db`, a clear that fails after its deletion was written but
/// before its commit leaves every event (and so the generation) as it was and uses no sequence;
/// one that works leaves exactly the marker and the room's state (its generation), in order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_clear_over_a_real_history_keeps_events_and_generation() {
    use bridge_storage::history::{
        History, HistoryFault, HistoryFaultHook, HistoryKey, HistoryOptions,
    };
    let root = bridge_storage::test_support::TestRoot::new();
    let failing = Arc::new(AtomicBool::new(false));
    let f = failing.clone();
    let hook: HistoryFaultHook = Arc::new(move |p| {
        if p == HistoryFault::BeforeCommit && f.load(Ordering::SeqCst) {
            Err(std::io::Error::other("injected"))
        } else {
            Ok(())
        }
    });
    let mut o = HistoryOptions::new(root.data(), HistoryKey::for_tests(6), None);
    o.fault_hook = Some(hook);
    let (history, _) = History::open_with(o).await.unwrap();
    let r = rig_on(ExecClass::Cli, Some(Arc::new(history.clone()))).await;
    quick(&r, |_| {});
    let (_ga, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let x = mid(&send(&r, A, &room, "x", "c-1"));
    next(&mut rx, delivered(&x, "sent")).await;
    cmd(
        &r,
        &owner(A),
        "room.stop",
        json!({"roomId": room}),
        None,
        "c-2",
    );
    next(&mut rx, phase_is("ended")).await;
    async fn stored(h: &History, room: &str) -> Vec<(u64, String)> {
        h.page(room, None, 100)
            .await
            .unwrap()
            .events
            .into_iter()
            .map(|e| (e.seq, e.kind))
            .collect()
    }
    tokio::time::timeout(T, async {
        while !stored(&history, &room)
            .await
            .iter()
            .any(|(_, k)| k == "session.ended")
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let before = stored(&history, &room).await;
    let last = history.progress().unwrap().seq;
    failing.store(true, Ordering::SeqCst);
    let ev = clear(&r, &owner(A), &room, None).await;
    assert_eq!(code(&ev), "history.unavailable");
    assert_eq!(stored(&history, &room).await, before, "nothing deleted");
    assert_eq!(history.progress().unwrap().seq, last, "no sequence used");
    failing.store(false, Ordering::SeqCst);
    // A probe finds the history writable again and unlocks the room.
    let h = r.ai().rooms.get(&room).unwrap();
    until(|| !h.history_blocked()).await;
    let ev = clear(&r, &owner(A), &room, None).await;
    assert_eq!(ev.kind, "history.clear.result", "{:?}", ev.payload);
    let left = history.page(&room, None, 100).await.unwrap().events;
    let kinds: Vec<&str> = left.iter().map(|e| e.kind.as_str()).collect();
    assert_eq!(kinds, ["room.history_cleared", "room.state"]);
    assert_eq!(left[1].seq, left[0].seq + 1, "one commit, in order");
    let state: Value = serde_json::from_slice(&left[1].body).unwrap();
    assert_eq!(state["p"]["generation"], 1);
    assert_eq!(state["p"]["phase"], "ended");
}

/// S7 (S6a note 3): a WebSocket that takes nothing is told `sync.gap` for the events it lost,
/// once it takes events again (here: the ticker's flush).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_websocket_that_lost_events_is_told_the_gap() {
    let r = rig().await;
    let (_ga, mut rx_a) = r.live.register(A);
    let room = active(&r, &mut rx_a).await;
    acl_edit(&r, &room, |a| a.grant(B, RoomPermission::View).unwrap());
    let (_gb, mut rx_b) = r.live.register(B);
    for _ in 0..EVENT_QUEUE {
        r.live.outbox.try_send(
            B,
            ai_event_for_test(&room, "room.activity", json!({"v": 1})),
        );
    }
    let first = r.log.last() + 1;
    let id = send(&r, A, &room, "hi", "c-1").payload["messageId"]
        .as_str()
        .unwrap()
        .to_owned();
    next(&mut rx_a, delivered(&id, "sent")).await;
    let last = r.log.last();
    // The device's own task may still be moving the queued events into its channel, which can
    // be full again when the flush tries: so empty the channel and flush again until the gap
    // arrives (no fixed pause, so no dependence on how busy the machine is).
    let gap = tokio::time::timeout(T, async {
        loop {
            if let Some(g) = drain(&mut rx_b).into_iter().find(|e| e.kind == "sync.gap") {
                return g;
            }
            r.live.outbox.flush_ai_gaps();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("gap in time");
    assert_eq!(gap.payload["fromSequence"], first);
    assert_eq!(gap.payload["toSequence"], last);
    // Told once.
    r.live.outbox.flush_ai_gaps();
    assert!(drain(&mut rx_b).iter().all(|e| e.kind != "sync.gap"));
}

/// S7 (PROTOCOL §11.1): a repeated `message.send` gets the message it made and its state now,
/// not a second message; a device that can't see the room any more gets nothing from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_duplicate_send_gets_the_existing_message() {
    let r = rig().await;
    let (_ga, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let ev = send(&r, A, &room, "once", "c-1");
    assert_eq!(ev.payload["duplicate"], false);
    assert_eq!(ev.payload["state"], "accepted");
    let id = ev.payload["messageId"].as_str().unwrap().to_owned();
    next(&mut rx, delivered(&id, "sent")).await;
    let dup = r.live.ai_duplicate(&owner(A), "c-1").unwrap();
    assert_eq!(dup.kind, "message.accepted");
    assert_eq!(dup.client_request_id.as_deref(), Some("c-1"));
    assert_eq!(dup.payload["messageId"], id.as_str());
    assert_eq!(dup.payload["state"], "sent");
    assert_eq!(dup.payload["duplicate"], true);
    assert_eq!(r.launch.last().written(), [b"once\r".to_vec()]);
    assert!(r.live.ai_duplicate(&owner(A), "c-other").is_none());
    assert!(r.live.ai_duplicate(&owner(B), "c-1").is_none());
    acl_edit(&r, &room, |a| a.revoke(A, RoomPermission::View));
    assert!(r.live.ai_duplicate(&owner(A), "c-1").is_none());
}

/// The same rooms and history behind a new `Live` (a Bridge restart).
async fn reopen(r: &Rig) -> Rig {
    reopen_with(r, || {}).await
}

/// [`reopen`], with `between` run once the old rooms are gone and before the new ones start.
async fn reopen_with(r: &Rig, between: impl FnOnce()) -> Rig {
    // As the Bridge shuts down: processes ended, their last events recorded.
    r.ai().rooms.on_bridge_shutdown();
    let ai = r.ai().clone();
    let ended = tokio::task::spawn_blocking(move || ai.rooms.shutdown_and_wait(T))
        .await
        .unwrap();
    assert!(ended);
    r.ai().flush().await;
    between();
    let rooms = r.live.rooms.clone();
    let live = Live::start(
        rooms.clone(),
        Arc::new(FakeBackend {
            fake: r.fake.clone(),
            rooms,
        }),
        Arc::new(NoKeys),
    );
    let launch = Arc::new(Launch::default());
    let clock = Arc::new(ManualClock::new(1_000_000));
    assert!(
        live.enable_ai(
            Arc::new(FakeLauncher(launch.clone())),
            clock.clone(),
            Arc::new(|_: &str| None),
            Arc::new(r.log.clone()),
        )
        .await
    );
    let r2 = Rig {
        live,
        log: r.log.clone(),
        fake: r.fake.clone(),
        launch,
        clock,
        profile: r.profile.clone(),
    };
    // What the restart records goes through the sequencer: it is handled before this returns.
    r2.ai().flush().await;
    r2
}

/// S7: after a restart the room is `interrupted` with the generation its history recorded, its
/// inputs without an end are recorded `delivery_unknown`, and a start has a new session: a
/// `room.ready` of the old session (same generation number or not) never confirms it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_keeps_the_generation_and_binds_ready_to_the_session() {
    let r = rig().await;
    let (_ga, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let old = r.ai().rooms.get(&room).unwrap().session_id().unwrap();
    // A message the child never got (the Bridge stopped first).
    let body = |p: Value| serde_json::to_vec(&json!({"t": "x", "p": p, "l": null})).unwrap();
    let open = vec![
        bridge_storage::history::NewEvent::new(
            room.clone(),
            "message.user",
            body(json!({"roomId": room, "messageId": "msg-open", "text": "t"})),
        ),
        bridge_storage::history::NewEvent::new(
            room.clone(),
            "message.delivery",
            body(json!({"roomId": room, "messageId": "msg-open", "state": "queued"})),
        ),
    ];
    use crate::rooms::live::ai_log::EventLog;
    assert!(
        Arc::new(r.log.clone())
            .append_many(open)
            .await
            .iter()
            .all(Result::is_ok)
    );
    drop(_ga);
    drop(rx);
    let r2 = reopen(&r).await;
    let h = r2.ai().rooms.get(&room).expect("restored");
    assert_eq!(
        (h.phase(), h.generation(), h.session_id()),
        (Phase::Interrupted, 1, None)
    );
    let events = r.log.events();
    let unknown = events
        .iter()
        .rev()
        .find(|e| e.kind == "message.delivery")
        .unwrap();
    let p: Value = serde_json::from_slice(&unknown.body).unwrap();
    assert_eq!(p["p"]["messageId"], "msg-open");
    assert_eq!(p["p"]["state"], "delivery_unknown");
    let state: Value = serde_json::from_slice(&events.last().unwrap().body).unwrap();
    assert_eq!(state["p"]["phase"], "interrupted");
    assert_eq!(state["p"]["generation"], 1);

    let (_g2, mut rx2) = r2.live.register(A);
    let st = cmd(
        &r2,
        &owner(A),
        "room.start",
        json!({"roomId": room, "resume": false}),
        None,
        "c-s",
    );
    assert_eq!(st.kind, "room.state", "{:?}", st.payload);
    let waiting = next(&mut rx2, phase_is("awaiting_ready")).await;
    assert_eq!(waiting.payload["generation"], 2);
    let new = waiting.payload["sessionId"].as_str().unwrap().to_owned();
    assert_ne!(new, old);
    for stale in [
        json!({"roomId": room, "generation": 2, "sessionId": old}),
        json!({"roomId": room, "generation": 1, "sessionId": old}),
        json!({"roomId": room, "generation": 1, "sessionId": new}),
    ] {
        let ev = cmd(&r2, &owner(A), "room.ready", stale, None, "c-r");
        assert_eq!(code(&ev), "proto.invalid");
    }
    assert_eq!(h.phase(), Phase::AwaitingReady);
    let ok = cmd(
        &r2,
        &owner(A),
        "room.ready",
        ready_p(&r2, &room, 2),
        None,
        "c-r2",
    );
    assert_eq!(ok.kind, "room.state", "{:?}", ok.payload);
    let active = next(&mut rx2, phase_is("active")).await;
    assert_eq!(active.payload["sessionId"], new.as_str());
    assert!(active.sequence.is_some());
}

// ------------------------------------------------------------------ S7 review: slow and failing history

/// Short time limits for the sequencer (probes every 100 ms) and the reads, changed by `f`.
fn quick(r: &Rig, f: impl FnOnce(&mut ai_rooms::Times)) {
    let mut t = ai_rooms::Times {
        probe_every: Duration::from_millis(100),
        ..Default::default()
    };
    f(&mut t);
    r.ai().set_times(t);
}

fn mid(ev: &ServerEvent) -> String {
    assert_eq!(ev.kind, "message.accepted", "{:?}", ev.payload);
    ev.payload["messageId"].as_str().unwrap().to_owned()
}

fn failed_delivery<'a>(id: &'a str) -> impl Fn(&ServerEvent) -> bool + 'a {
    move |e| {
        e.kind == "message.delivery"
            && e.payload["messageId"] == id
            && e.payload["state"] == "failed"
    }
}

/// Everything a stream answers, until it ends.
async fn collect(mut s: AiStream) -> Vec<ServerEvent> {
    let mut out = Vec::new();
    while let Some(ev) = tokio::time::timeout(T, s.events.recv()).await.unwrap() {
        out.push(ev);
    }
    out
}

fn sync_req(
    after: u64,
    epoch: Option<String>,
) -> (Vec<u8>, bridge_protocol::messages::SyncRequest) {
    let raw = serde_json::to_vec(&json!({"type": "sync.request"})).unwrap();
    let req = bridge_protocol::messages::SyncRequest {
        after_sequence: after,
        history_epoch: epoch,
    };
    (raw, req)
}

fn terminal(r: &Rig, i: usize) -> Arc<FakeTerminal> {
    r.launch.terminals.lock().unwrap()[i].clone()
}

/// S7 review (1): a commit not answered within `commit_wait` locks its room at once (what waits
/// fails, nothing is written to the child) and is still awaited, not given up: when it then
/// succeeds, its events are sent in order with their sequences, and that write unlocks the room.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_commit_answered_late_is_sent_in_order_and_writes_nothing() {
    let r = rig().await;
    let (_ga, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    quick(&r, |t| t.commit_wait = Duration::from_millis(300));
    drain(&mut rx);
    let h = r.ai().rooms.get(&room).unwrap();
    r.log.hold.store(true, Ordering::SeqCst);
    let id = mid(&send(&r, A, &room, "one", "c-1"));
    let un = next(&mut rx, |e| e.kind == "history.unavailable").await;
    assert_eq!(un.payload["roomId"], room.as_str());
    assert!(h.history_blocked() && h.input_locked());
    let early = drain(&mut rx);
    assert!(early.iter().all(|e| e.sequence.is_none()), "{early:?}");
    let before = r.log.last();
    r.log.release_hold();
    let user = next(&mut rx, |e| e.kind == "message.user").await;
    let queued = next(&mut rx, delivered(&id, "queued")).await;
    let failed = next(&mut rx, failed_delivery(&id)).await;
    assert_eq!(failed.payload["reason"], "history_unavailable");
    let (u, q, f) = (
        user.sequence.unwrap(),
        queued.sequence.unwrap(),
        failed.sequence.unwrap(),
    );
    assert!(before < u && u < q && q < f, "{before} {u} {q} {f}");
    // The late commit worked: the room is unlocked, and nothing was written for "one".
    until(|| !h.history_blocked()).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        r.launch.last().written().is_empty(),
        "written although its commit's outcome was unknown"
    );
    assert_eq!(r.launch.last().kills(), 0);
    assert_eq!(send(&r, A, &room, "two", "c-2").kind, "message.accepted");
    until(|| r.launch.last().written() == [b"two\r".to_vec()]).await;
}

/// S7 review (1), (2): a late commit that fails sends nothing and keeps the room locked; while
/// the history refuses, probes fail too; once it records again, a probe unlocks the room and its
/// viewers get `room.state` (input open, `historyUnavailable: false`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_commit_that_fails_late_sends_nothing_and_a_probe_unlocks() {
    let r = rig().await;
    let (_ga, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    quick(&r, |t| t.commit_wait = Duration::from_millis(300));
    drain(&mut rx);
    let h = r.ai().rooms.get(&room).unwrap();
    r.log.hold.store(true, Ordering::SeqCst);
    let id = mid(&send(&r, A, &room, "one", "c-1"));
    next(&mut rx, |e| e.kind == "history.unavailable").await;
    r.log.fail.store(true, Ordering::SeqCst);
    r.log.release_hold();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let out = drain(&mut rx);
    assert!(
        out.iter().all(|e| e.payload["messageId"] != id.as_str()),
        "{out:?}"
    );
    assert!(h.history_blocked());
    assert!(
        r.log.probes.load(Ordering::SeqCst) >= 1,
        "probes while locked"
    );
    assert_eq!(code(&send(&r, A, &room, "x", "c-x")), "room.input_locked");
    let dup = r.live.ai_duplicate(&owner(A), "c-1").unwrap();
    assert_eq!(dup.payload["state"], "failed");
    assert_eq!(dup.payload["reason"], "history_unavailable");
    r.log.fail.store(false, Ordering::SeqCst);
    let st = next(&mut rx, |e| {
        e.kind == "room.state"
            && e.payload["historyUnavailable"] == false
            && e.payload["inputLocked"] == false
    })
    .await;
    assert_eq!(st.sequence, None);
    assert!(!h.history_blocked());
    assert!(
        r.log
            .events()
            .iter()
            .all(|e| !String::from_utf8_lossy(&e.body).contains(&id)),
        "the message was recorded after all"
    );
    assert!(r.launch.last().written().is_empty());
    assert_eq!(send(&r, A, &room, "two", "c-2").kind, "message.accepted");
    until(|| r.launch.last().written() == [b"two\r".to_vec()]).await;
}

/// S7 review (1): a commit not answered within `hard_wait` makes the sequencer unavailable: every
/// AI room locks, and later persistent events are neither appended nor sent. When the commit
/// ends after all, its events are sent and the sequencer appends again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_commit_never_answered_makes_the_sequencer_unavailable() {
    let r = rig().await;
    let (_ga, mut rx) = r.live.register(A);
    let one = active(&r, &mut rx).await;
    let two = active(&r, &mut rx).await;
    quick(&r, |t| {
        t.commit_wait = Duration::from_millis(200);
        t.hard_wait = Duration::from_millis(600);
    });
    drain(&mut rx);
    let (h1, h2) = (
        r.ai().rooms.get(&one).unwrap(),
        r.ai().rooms.get(&two).unwrap(),
    );
    r.log.hold.store(true, Ordering::SeqCst);
    let id = mid(&send(&r, A, &one, "a", "c-1"));
    until(|| h1.history_blocked()).await;
    assert!(!h2.history_blocked(), "only the late commit's room, first");
    until(|| h2.history_blocked()).await;
    // Unavailable: the stop's events are not appended (the history still holds the commit).
    let ev = cmd(
        &r,
        &owner(A),
        "room.stop",
        json!({"roomId": two}),
        None,
        "c-s",
    );
    assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
    until(|| h2.phase() == Phase::Ended).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(drain(&mut rx).iter().all(|e| e.sequence.is_none()));
    r.log.release_hold();
    let user = next(&mut rx, |e| e.kind == "message.user").await;
    assert_eq!(user.payload["messageId"], id.as_str());
    assert!(user.sequence.is_some());
    until(|| !h1.history_blocked() && !h2.history_blocked()).await;
    assert!(
        !r.log
            .events()
            .iter()
            .any(|e| e.room_id == two && e.kind == "session.ended"),
        "recorded while unavailable"
    );
    let b = mid(&send(&r, A, &one, "b", "c-2"));
    next(&mut rx, delivered(&b, "sent")).await;
    assert_eq!(terminal(&r, 0).written(), [b"b\r".to_vec()]);
}

/// S7 review (7): one batch with events of two rooms, one of which the history refuses: the
/// other room's events are committed, sent and written; the refused room's are neither, it is
/// locked (and not unlocked by that batch), and a probe unlocks it later.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_batch_that_fails_in_part_sends_only_what_was_committed() {
    let r = rig().await;
    let (_ga, mut rx) = r.live.register(A);
    let one = active(&r, &mut rx).await;
    let two = active(&r, &mut rx).await;
    // No probe here: the next commit that works unlocks.
    quick(&r, |t| t.probe_every = Duration::from_secs(600));
    drain(&mut rx);
    r.log.hold.store(true, Ordering::SeqCst);
    let _a = mid(&send(&r, A, &one, "a", "c-1"));
    tokio::time::sleep(Duration::from_millis(100)).await;
    r.log.fail_rooms.lock().unwrap().insert(two.clone());
    // Both wait behind the held commit, and go in the next batch together.
    let b = mid(&send(&r, A, &two, "b", "c-2"));
    let c = mid(&send(&r, A, &one, "c", "c-3"));
    tokio::time::sleep(Duration::from_millis(200)).await;
    // The commit after this mixed batch waits, so the state right after it can be looked at.
    r.log.hold_after_failure.store(true, Ordering::SeqCst);
    r.log.release_hold();
    let mut seen: Vec<ServerEvent> = Vec::new();
    let mut unavailable = None;
    let is_c = |e: &ServerEvent| e.kind == "message.user" && e.payload["messageId"] == c.as_str();
    tokio::time::timeout(T, async {
        while unavailable.is_none() || !seen.iter().any(&is_c) {
            let e = rx.recv().await.unwrap();
            if e.kind == "history.unavailable" {
                unavailable = Some(e.payload["roomId"].clone());
            }
            seen.push(e);
        }
    })
    .await
    .expect("in time");
    assert_eq!(unavailable.unwrap(), two.as_str());
    until(|| terminal(&r, 0).written().len() == 2).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    seen.extend(drain(&mut rx));
    // Verifies: right after the mixed batch the failed room's events were not sent and the
    // other room's were (with a sequence), and the failed room is locked while the other is not.
    assert!(
        seen.iter()
            .filter(|e| e.payload["messageId"] == b.as_str())
            .all(|e| e.sequence.is_none()),
        "{seen:?}"
    );
    assert!(
        seen.iter()
            .any(|e| is_c(e) && e.sequence.is_some() && e.payload["roomId"] == one.as_str()),
        "{seen:?}"
    );
    let (h1, h2) = (
        r.ai().rooms.get(&one).unwrap(),
        r.ai().rooms.get(&two).unwrap(),
    );
    assert!(h2.history_blocked() && !h1.history_blocked());
    assert_eq!(
        terminal(&r, 0).written(),
        [b"a\r".to_vec(), b"c\r".to_vec()]
    );
    assert!(terminal(&r, 1).written().is_empty());
    assert!(
        !r.log
            .events()
            .iter()
            .any(|e| e.room_id == two && String::from_utf8_lossy(&e.body).contains(&b))
    );
    // S7 rule: the next commit that works unlocks it; let the held commits go.
    r.log.release_hold();
    r.log.fail_rooms.lock().unwrap().clear();
    let d = mid(&send(&r, A, &one, "d", "c-4"));
    next(&mut rx, delivered(&d, "sent")).await;
    until(|| !h2.history_blocked()).await;
    assert_eq!(r.log.probes.load(Ordering::SeqCst), 0);
}

/// S7 review (7): with no history at all (`history.db` could not be opened) everything fails
/// closed: a room reaches `active` but its input is locked and stays so (probes fail), nothing is
/// sent with a sequence, a sync is a snapshot marked `unavailable`, a page is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_history_everything_fails_closed() {
    let r = rig_on(ExecClass::Cli, Some(Arc::new(ai_log::Unavailable))).await;
    quick(&r, |_| {});
    let (_ga, mut rx) = r.live.register(A);
    let ev = create(
        &r,
        &owner(A),
        json!({"profileId": r.profile, "name": "ai"}),
        "c-1",
    );
    let room = ev.payload["roomId"].as_str().unwrap().to_owned();
    next(&mut rx, phase_is("awaiting_ready")).await;
    let ok = cmd(
        &r,
        &owner(A),
        "room.ready",
        ready_p(&r, &room, 1),
        None,
        "c-2",
    );
    assert_eq!(ok.kind, "room.state", "{:?}", ok.payload);
    let un = next(&mut rx, |e| e.kind == "history.unavailable").await;
    assert_eq!(un.payload["roomId"], room.as_str());
    let h = r.ai().rooms.get(&room).unwrap();
    until(|| h.phase() == Phase::Active && h.history_blocked()).await;
    assert_eq!(code(&send(&r, A, &room, "x", "c-3")), "room.input_locked");
    assert_eq!(r.live.ai_history_mark(), Some((0, None)));
    let out = sync(&r, A, 0, None).await;
    let snaps = snapshots(&out);
    assert_eq!(snaps.len(), 1, "{out:?}");
    assert_eq!(snaps[0]["history"], "unavailable");
    assert_eq!(snaps[0]["state"]["historyUnavailable"], true);
    assert_eq!(complete(&out), 0);
    let done = out.last().unwrap();
    assert_eq!(done.payload["historyEpoch"], Value::Null);
    assert_eq!(done.payload["historyUnavailable"], json!([room]));
    let ev = page(&r, &owner(A), json!({"roomId": room, "limit": 10}), None).await;
    assert_eq!(code(&ev), "history.unavailable");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(h.history_blocked(), "a probe that fails unlocks nothing");
    assert!(drain(&mut rx).iter().all(|e| e.sequence.is_none()));
    let list = r.live.room_list(&owner(A), "c-4");
    assert_eq!(list.payload["rooms"][0]["historyUnavailable"], true);
    assert_eq!(list.payload["rooms"][0]["inputLocked"], true);
}

/// S7 review (3): `sync.request` needs device permission `room.read`, a frame without repeated
/// keys and room in the device's frame limit; live AI events go only to devices with
/// `room.read` (and ACL `view`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_and_live_events_need_room_read() {
    let r = rig().await;
    let (_ga, mut rx_a) = r.live.register(A);
    let room = active(&r, &mut rx_a).await;
    acl_edit(&r, &room, |a| a.grant(B, RoomPermission::View).unwrap());
    r.fake.no_read.lock().unwrap().insert(B.to_owned());
    let (_gb, mut rx_b) = r.live.register(B);
    let x = mid(&send(&r, A, &room, "x", "c-1"));
    next(&mut rx_a, delivered(&x, "sent")).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(drain(&mut rx_b).is_empty(), "an event without room.read");

    let refused = |rec: &DeviceRecord, raw: &[u8]| {
        let (_, req) = sync_req(0, None);
        match r.live.ai_sync(rec, raw, req, "c-s").unwrap() {
            Err(ev) => code(&ev),
            Ok(_) => "streamed".to_owned(),
        }
    };
    let (raw, _) = sync_req(0, None);
    assert_eq!(
        refused(&device(B, &[perm::ROOM_WRITE]), &raw),
        "perm.denied"
    );
    let twice = br#"{"type":"sync.request","type":"sync.request"}"#;
    assert_eq!(refused(&owner(A), twice), "proto.invalid");
    let c = owner("dev-c");
    let limited = (0..=100).any(|_| refused(&c, &raw) == "rate.limited");
    assert!(limited, "sync.request is not frame limited");

    r.fake.no_read.lock().unwrap().clear();
    let y = mid(&send(&r, A, &room, "y", "c-2"));
    next(&mut rx_b, delivered(&y, "sent")).await;
}

/// S7 review (4): every read has a time limit; a replay or page that runs out of it ends with
/// `history.unavailable` and gives its slot back; while all slots are taken, more are
/// `rate.limited`; a whole replay is bounded too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_reads_end_and_give_their_slot_back() {
    let r = rig().await;
    let (_ga, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let x = mid(&send(&r, A, &room, "x", "c-1"));
    next(&mut rx, delivered(&x, "sent")).await;
    let epoch = r.log.epoch_hex();
    quick(&r, |t| {
        t.read_wait = Duration::from_millis(200);
        t.read_each = Duration::from_secs(1);
    });
    r.log.hold_reads.store(true, Ordering::SeqCst);
    let stream = || {
        let (raw, req) = sync_req(0, Some(epoch.clone()));
        r.live
            .ai_sync(&owner(A), &raw, req, "c-s")
            .unwrap()
            .unwrap()
    };
    let held: Vec<AiStream> = (0..4).map(|_| stream()).collect();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let out = collect(stream()).await;
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(code(&out[0]), "rate.limited");
    for s in held {
        let out = collect(s).await;
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(code(&out[0]), "history.unavailable");
    }
    // The slots are free again.
    r.log.release_reads();
    let out = collect(stream()).await;
    assert_eq!(complete(&out), r.log.last());

    // A whole replay is bounded, also when each read is not.
    quick(&r, |t| {
        t.read_each = Duration::from_secs(30);
        t.stream_max = Duration::from_millis(300);
    });
    r.log.hold_reads.store(true, Ordering::SeqCst);
    let at = std::time::Instant::now();
    let out = collect(stream()).await;
    assert_eq!(code(&out[0]), "history.unavailable");
    assert!(at.elapsed() < Duration::from_secs(5));
    // And a page.
    quick(&r, |t| t.read_each = Duration::from_millis(300));
    let ev = page(&r, &owner(A), json!({"roomId": room, "limit": 10}), None).await;
    assert_eq!(code(&ev), "history.unavailable");
    r.log.release_reads();
    let ev = page(&r, &owner(A), json!({"roomId": room, "limit": 10}), None).await;
    assert_eq!(ev.kind, "history.page.result");
}

/// S7 review (5): a restart whose room history fails its seal: the room is `interrupted` with a
/// generation the history cannot hold yet (its last sequence + 1), its input stays locked (a
/// write that works does not unlock it), its replay is a snapshot marked `damaged`; a start
/// unlocks it and counts on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_whose_history_cannot_be_read_stays_locked() {
    let r = rig().await;
    let (ga, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let x = mid(&send(&r, A, &room, "x", "c-1"));
    next(&mut rx, delivered(&x, "sent")).await;
    drop((ga, rx));
    let mut last = 0;
    let r2 = reopen_with(&r, || {
        let mut s = r.log.state.lock().unwrap();
        let bad = s
            .events
            .iter()
            .rev()
            .find(|e| e.room_id == room && (e.kind == "room.state" || e.kind == "session.ended"))
            .unwrap()
            .seq;
        s.corrupt.insert(bad);
        last = s.last;
    })
    .await;
    let h = r2.ai().rooms.get(&room).expect("restored");
    let generation = u32::try_from(last + 1).unwrap();
    assert_eq!(
        (h.phase(), h.generation()),
        (Phase::Interrupted, generation)
    );
    assert!(h.history_blocked());
    // Its `interrupted` state is recorded with that generation; that write unlocks nothing.
    until(|| {
        r.log.events().iter().any(|e| {
            e.room_id == room
                && e.kind == "room.state"
                && serde_json::from_slice::<Value>(&e.body).unwrap()["p"]["generation"]
                    == generation
        })
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(h.history_blocked());
    let out = sync(&r2, A, 0, Some(r.log.epoch_hex())).await;
    let snaps = snapshots(&out);
    assert_eq!(snaps.len(), 1, "{out:?}");
    assert_eq!(snaps[0]["history"], "damaged");
    assert!(out.iter().all(|e| e.sequence.is_none()));
    let (_g2, mut rx2) = r2.live.register(A);
    let st = cmd(
        &r2,
        &owner(A),
        "room.start",
        json!({"roomId": room, "resume": false}),
        None,
        "c-s",
    );
    assert_eq!(st.kind, "room.state", "{:?}", st.payload);
    let waiting = next(&mut rx2, phase_is("awaiting_ready")).await;
    assert_eq!(waiting.payload["generation"], generation + 1);
    assert!(!h.history_blocked());
}

/// S7 review (7): a device whose `view` is taken back while its replay waits for the history
/// gets nothing of that room (neither events nor a snapshot).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_view_taken_back_during_a_replay_ends_it_for_that_room() {
    let r = rig().await;
    let (_ga, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let x = mid(&send(&r, A, &room, "x", "c-1"));
    next(&mut rx, delivered(&x, "sent")).await;
    acl_edit(&r, &room, |a| a.grant(B, RoomPermission::View).unwrap());
    r.log.hold_reads.store(true, Ordering::SeqCst);
    let (raw, req) = sync_req(0, Some(r.log.epoch_hex()));
    let s = r
        .live
        .ai_sync(&owner(B), &raw, req, "c-s")
        .unwrap()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    acl_edit(&r, &room, |a| a.revoke(B, RoomPermission::View));
    r.log.release_reads();
    let out = collect(s).await;
    assert_eq!(out.len(), 1, "{out:?}");
    complete(&out);
}

/// S7 review (6): a room trimmed while it is replayed (its floor rose past the client's point)
/// gets a snapshot after its replayed events.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_room_trimmed_during_its_replay_gets_a_snapshot_after_it() {
    let r = rig().await;
    let (_ga, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let x = mid(&send(&r, A, &room, "x", "c-1"));
    next(&mut rx, delivered(&x, "sent")).await;
    let last = r.log.last();
    let trimmed = room.clone();
    *r.log.on_range.lock().unwrap() = Some(Box::new(move |s| {
        s.floors.insert(trimmed, last);
    }));
    let out = sync(&r, A, 0, Some(r.log.epoch_hex())).await;
    let at = out
        .iter()
        .position(|e| e.kind == "sync.snapshot")
        .expect("a snapshot");
    assert!(out[..at].iter().any(|e| e.sequence.is_some()), "{out:?}");
    assert_eq!(out[at].payload["rooms"][0]["roomId"], room.as_str());
    assert_eq!(complete(&out), last);
}

/// A room with history (one message sent), then the rig is dropped from it.
async fn room_with_history(r: &Rig) -> String {
    let (ga, mut rx) = r.live.register(A);
    let room = active(r, &mut rx).await;
    let x = mid(&send(r, A, &room, "x", "c-1"));
    next(&mut rx, delivered(&x, "sent")).await;
    drop((ga, rx));
    room
}

/// The room is deleted on the PC as `RoomsState::apply` does it: its record row and its entry go.
fn delete_record(r: &Rig, room: &str) {
    let mut g = r.live.rooms.lock().unwrap();
    g.ai_rooms.remove(room);
    g.records.rooms.retain(|_, rec| rec.room_id != room);
}

fn has_history(r: &Rig, room: &str) -> bool {
    r.log.events().iter().any(|e| e.room_id == room)
}

/// The sweep of noted orphans, with no grace. What it decides it decides at once (a deletion
/// starts only after an audit entry, in a task).
fn sweep_now(r: &Rig) {
    quick(r, |t| t.orphan_grace = Duration::ZERO);
    r.live.tick();
}

/// A deleted room whose history could not be deleted (the try is over and failed).
async fn deleted_with_history_left(r: &Rig, room: &str) {
    r.log.fail_clear.store(true, Ordering::SeqCst);
    delete_record(r, room);
    r.live.tick();
    until(|| r.ai().rooms.get(room).is_none()).await;
    until(|| r.ai().clearing_failed(room)).await;
    assert!(has_history(r, room));
    r.log.fail_clear.store(false, Ordering::SeqCst);
}

/// S7 review (6), S8 item 0: the history of a deleted room whose clearing failed is not deleted
/// at the next start: it is noted, kept for the grace (24 h), and deleted only then, if still no
/// record names it, after its audit entry `historyOrphanCleared room=<id>`. No entry, no
/// deletion. (T2: every "kept" is decided, not waited for.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_history_of_a_deleted_room_is_cleared_after_a_grace_with_an_audit() {
    let r = rig().await;
    let room = room_with_history(&r).await;
    deleted_with_history_left(&r, &room).await;
    let r2 = reopen(&r).await;
    // Noted at the start; within the grace the sweep leaves it noted (nothing started).
    assert_eq!(r2.ai().suspect_ids(), std::slice::from_ref(&room));
    r2.live.tick();
    assert_eq!(r2.ai().suspect_ids(), std::slice::from_ref(&room));
    assert!(has_history(&r, &room));
    // The audit entry cannot be written: kept, and noted again once that is known.
    r.fake.fail_audit.store(true, Ordering::SeqCst);
    sweep_now(&r2);
    until(|| r2.ai().suspect_ids() == [room.clone()]).await;
    assert!(has_history(&r, &room));
    let cleared = || {
        r.fake
            .audits_of(bridge_storage::AuditEvent::HistoryOrphanCleared)
    };
    assert!(cleared().is_empty());
    // Then it can: the entry first, then the deletion.
    r.fake.fail_audit.store(false, Ordering::SeqCst);
    sweep_now(&r2);
    until(|| !has_history(&r, &room)).await;
    assert_eq!(cleared(), [format!("room={room}")]);
}

/// O1: a room named again (or in use) between the audit entry and the deletion keeps its
/// history.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_orphan_named_again_before_its_deletion_is_kept() {
    let r = rig().await;
    let room = room_with_history(&r).await;
    deleted_with_history_left(&r, &room).await;
    let r2 = reopen(&r).await;
    assert_eq!(r2.ai().suspect_ids(), std::slice::from_ref(&room));
    // While the audit entry is written, a record of the room shows up that did not load (the
    // store is not known in full any more).
    let rooms = r2.live.rooms.clone();
    let named = room.clone();
    *r.fake.on_audit.lock().unwrap() = Some(Box::new(move || {
        rooms.lock().unwrap().unloaded_rooms.insert(named);
    }));
    sweep_now(&r2);
    until(|| r2.ai().audit_followups_done() == 1).await;
    assert_eq!(
        r.fake
            .audits_of(bridge_storage::AuditEvent::HistoryOrphanCleared),
        [format!("room={room}")]
    );
    // Decided: kept, and no deletion started.
    assert!(has_history(&r, &room));
    assert!(!r2.ai().deletion_started(&room));
}

/// S8 item 0: a room whose record did not load at the start (a restore failure) is never
/// taken for an orphan, nor is any room while some record did not load (partial loading).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_history_is_deleted_while_a_record_did_not_load() {
    for (tag, unloaded_is_the_room) in [("restore failure", true), ("partial load", false)] {
        let r = rig().await;
        let room = room_with_history(&r).await;
        // Deleted while its clearing failed (as above): an orphan at the next start.
        deleted_with_history_left(&r, &room).await;
        let r2 = reopen_with(&r, || {
            let other = if unloaded_is_the_room {
                room.clone()
            } else {
                "room-other".to_owned()
            };
            r.live.rooms.lock().unwrap().unloaded_rooms.insert(other);
        })
        .await;
        // Nothing was noted at the start, so no sweep can start a deletion.
        assert!(r2.ai().suspect_ids().is_empty(), "{tag}");
        sweep_now(&r2);
        assert!(r2.ai().suspect_ids().is_empty(), "{tag}");
        assert!(!r2.ai().deletion_started(&room), "{tag}");
        assert!(has_history(&r, &room), "{tag}");
        assert!(
            r.fake
                .audits_of(bridge_storage::AuditEvent::HistoryOrphanCleared)
                .is_empty(),
            "{tag}"
        );
    }
}

/// S8: a closed output block is `message.output`, stored with its sequence and found again in a
/// replay and a page; the open block's `message.delta` is never stored; after a secret the rows
/// are masked and the secret is recorded nowhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn output_blocks_are_stored_and_deltas_are_not() {
    let r = rig().await;
    let (_ga, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let t = r.launch.last();
    // More lines than the screen has: the ones that scroll off are taken at once (a delta).
    let mut bytes = Vec::new();
    for i in 0..45 {
        bytes.extend_from_slice(format!("line {i}\r\n").as_bytes());
    }
    t.output(&bytes);
    let d = next(&mut rx, |e| e.kind == "message.delta").await;
    assert!(d.sequence.is_none());
    assert_eq!(d.payload["replaceFrom"], 0);
    assert!(d.payload["text"].as_str().unwrap().starts_with("line 0\n"));
    // A prompt closes the block.
    t.output(b"> ");
    let out = next(&mut rx, |e| e.kind == "message.output").await;
    let seq = out.sequence.expect("stored");
    let p = &out.payload;
    assert_eq!(p["messageId"], d.payload["messageId"]);
    assert_eq!(
        (&p["origin"], &p["format"], &p["confidence"]),
        (&json!("cli"), &json!("plain"), &json!("normal"))
    );
    assert_eq!(
        (&p["truncated"], &p["masked"]),
        (&json!(false), &json!(false))
    );
    let text = p["text"].as_str().unwrap();
    assert!(
        text.starts_with("line 0\n") && text.ends_with("line 44"),
        "{text}"
    );
    let kinds: Vec<String> = r
        .log
        .events()
        .iter()
        .filter(|e| e.room_id == room)
        .map(|e| e.kind.clone())
        .collect();
    assert!(kinds.iter().any(|k| k == "message.output"));
    assert!(kinds.iter().all(|k| k != "message.delta"));
    let replay = sync(&r, A, 0, Some(r.log.epoch_hex())).await;
    assert!(replay.iter().any(|e| e.kind == "message.output"
        && e.sequence == Some(seq)
        && e.payload["text"] == text));
    let pg = page(&r, &owner(A), json!({"roomId": room, "limit": 100}), None).await;
    assert!(
        pg.payload["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["type"] == "message.output" && e["seq"] == seq)
    );
    // A secret: what the child shows after it is masked; the secret is stored nowhere.
    const SECRET: &str = "pw-s3cret-phrase";
    let ev = cmd(
        &r,
        &owner(A),
        "message.send",
        json!({"roomId": room, "text": SECRET, "secret": true}),
        None,
        "c-s",
    );
    let id = mid(&ev);
    next(&mut rx, delivered(&id, "sent")).await;
    t.output(format!("{SECRET}\r\naccepted\r\n> ").as_bytes());
    let out = next(&mut rx, |e| e.kind == "message.output").await;
    assert!(out.sequence.is_some());
    assert_eq!(out.payload["masked"], true);
    assert!(!out.payload.to_string().contains(SECRET));
    assert!(
        r.log
            .events()
            .iter()
            .all(|e| !String::from_utf8_lossy(&e.body).contains(SECRET))
    );
}

/// S8 item 0: the history of a stored AI room is never deleted by the sweep, even when it is
/// not running here (any record of it keeps it).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stored_room_s_history_is_kept() {
    let r = rig().await;
    let room = room_with_history(&r).await;
    let r2 = reopen(&r).await;
    assert!(r2.ai().suspect_ids().is_empty());
    sweep_now(&r2);
    assert!(!r2.ai().deletion_started(&room));
    assert!(has_history(&r, &room));
    assert!(r.live.rooms.lock().unwrap().may_be_stored(&room));
}

/// S7 review (6): a `history.unavailable` that a WebSocket did not take (its queue was full) is
/// sent again (it has no sequence, so no `sync.gap` covers it), and `room.list` shows it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_history_unavailable_not_taken_is_sent_again() {
    let r = rig().await;
    let (_ga, mut rx_a) = r.live.register(A);
    let room = active(&r, &mut rx_a).await;
    acl_edit(&r, &room, |a| a.grant(B, RoomPermission::View).unwrap());
    let (_gb, mut rx_b) = r.live.register(B);
    for _ in 0..EVENT_QUEUE {
        r.live.outbox.try_send(
            B,
            ai_event_for_test(&room, "room.activity", json!({"v": 1})),
        );
    }
    r.log.fail.store(true, Ordering::SeqCst);
    send(&r, A, &room, "x", "c-1");
    next(&mut rx_a, |e| e.kind == "history.unavailable").await;
    // Sent to A, then (not taken) to B: kept for B.
    until(|| {
        r.live
            .outbox
            .lock()
            .ai_unavailable
            .values()
            .any(|s| s.contains(&room))
    })
    .await;
    // Room again: the next AI event to B (or the ticker's flush) sends it first.
    let drained = drain(&mut rx_b);
    let ev = match drained
        .into_iter()
        .find(|e| e.kind == "history.unavailable")
    {
        Some(ev) => ev,
        None => {
            r.live.outbox.flush_ai_gaps();
            next(&mut rx_b, |e| e.kind == "history.unavailable").await
        }
    };
    assert_eq!(ev.payload["roomId"], room.as_str());
    let list = r.live.room_list(&owner(B), "c-2");
    assert_eq!(list.payload["rooms"][0]["historyUnavailable"], true);
}

/// S7 review (7): the sequencer over a real `history.db`: what is sent is what was committed
/// (same sequence, same order); a commit that fails locks the room, and once the history
/// records again a probe unlocks it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sequencer_over_a_real_history() {
    use bridge_storage::history::{
        History, HistoryFault, HistoryFaultHook, HistoryKey, HistoryOptions,
    };
    let root = bridge_storage::test_support::TestRoot::new();
    let failing = Arc::new(AtomicBool::new(false));
    let f = failing.clone();
    let hook: HistoryFaultHook = Arc::new(move |p| {
        if p == HistoryFault::BeforeCommit && f.load(Ordering::SeqCst) {
            Err(std::io::Error::other("injected"))
        } else {
            Ok(())
        }
    });
    let mut o = HistoryOptions::new(root.data(), HistoryKey::for_tests(5), None);
    o.fault_hook = Some(hook);
    let (history, _) = History::open_with(o).await.unwrap();
    let r = rig_on(ExecClass::Cli, Some(Arc::new(history.clone()))).await;
    quick(&r, |_| {});
    let (_ga, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let x = mid(&send(&r, A, &room, "x", "c-1"));
    let user = next(&mut rx, |e| e.kind == "message.user").await;
    let queued = next(&mut rx, delivered(&x, "queued")).await;
    let sent = next(&mut rx, delivered(&x, "sent")).await;
    let page = history.page(&room, None, 100).await.unwrap();
    let stored: Vec<(u64, String)> = page
        .events
        .iter()
        .map(|e| (e.seq, e.kind.clone()))
        .collect();
    for (ev, kind) in [
        (&user, "message.user"),
        (&queued, "message.delivery"),
        (&sent, "message.delivery"),
    ] {
        assert!(
            stored.contains(&(ev.sequence.unwrap(), kind.to_owned())),
            "{stored:?}"
        );
    }
    assert_eq!(
        r.live.ai_history_mark().unwrap().0,
        history.progress().unwrap().seq
    );
    let h = r.ai().rooms.get(&room).unwrap();
    failing.store(true, Ordering::SeqCst);
    let y = mid(&send(&r, A, &room, "y", "c-2"));
    next(&mut rx, |e| e.kind == "history.unavailable").await;
    until(|| h.history_blocked()).await;
    failing.store(false, Ordering::SeqCst);
    next(&mut rx, |e| {
        e.kind == "room.state" && e.payload["historyUnavailable"] == false
    })
    .await;
    assert!(!h.history_blocked());
    let z = mid(&send(&r, A, &room, "z", "c-3"));
    next(&mut rx, delivered(&z, "sent")).await;
    assert_eq!(
        r.launch.last().written(),
        [b"x\r".to_vec(), b"z\r".to_vec()]
    );
    // Of "y" at most its end state (`failed`, recorded once the history worked again).
    let page = history.page(&room, None, 100).await.unwrap();
    let with_y: Vec<String> = page
        .events
        .iter()
        .map(|e| String::from_utf8_lossy(&e.body).into_owned())
        .filter(|b| b.contains(&y))
        .collect();
    assert!(
        with_y.iter().all(|b| b.contains("\"state\":\"failed\"")),
        "{with_y:?}"
    );
    drop(r);
    history.close().await.unwrap();
}

/// S8 review (M): over a real `history.db`, a secret and its echo (scrolled off with more rows
/// than the screen has, and shown again) are in no stored event read back, and in no byte of the
/// files on disk.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_secret_is_in_no_byte_of_a_real_history() {
    use bridge_storage::history::{History, HistoryKey, HistoryOptions};
    const SECRET: &str = "pw-Zq7-s3cret-phrase";
    let root = bridge_storage::test_support::TestRoot::new();
    let o = HistoryOptions::new(root.data(), HistoryKey::for_tests(6), None);
    let (history, _) = History::open_with(o).await.unwrap();
    let r = rig_on(ExecClass::Cli, Some(Arc::new(history.clone()))).await;
    let (_ga, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    let t = r.launch.last();
    let ev = cmd(
        &r,
        &owner(A),
        "message.send",
        json!({"roomId": room, "text": SECRET, "secret": true}),
        None,
        "c-s",
    );
    let id = mid(&ev);
    next(&mut rx, delivered(&id, "sent")).await;
    assert_eq!(t.written(), [format!("{SECRET}\r").into_bytes()]);
    let mut b = format!("Password: {SECRET}\r\n").into_bytes();
    for i in 0..60 {
        b.extend_from_slice(format!("line {i}\r\n").as_bytes());
    }
    b.extend_from_slice(format!("echo {SECRET}\r\n> ").as_bytes());
    t.output(&b);
    let out = next(&mut rx, |e| e.kind == "message.output").await;
    assert_eq!(out.payload["masked"], true);
    assert!(!out.payload.to_string().contains(SECRET));
    let page = history.page(&room, None, 100).await.unwrap();
    assert!(page.events.iter().any(|e| e.kind == "message.output"));
    assert!(
        page.events
            .iter()
            .any(|e| e.kind == "message.user" && e.redacted)
    );
    for e in &page.events {
        assert!(!String::from_utf8_lossy(&e.body).contains(SECRET), "{e:?}");
    }
    drop(r);
    history.close().await.unwrap();
    let mut files = 0;
    for entry in std::fs::read_dir(root.data()).unwrap() {
        let p = entry.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        if name.starts_with(bridge_storage::history::HISTORY_FILE) {
            files += 1;
            let bytes = std::fs::read(&p).unwrap();
            assert!(
                !bytes.windows(SECRET.len()).any(|w| w == SECRET.as_bytes()),
                "{name}"
            );
        }
    }
    assert!(files >= 1);
}

// ---------------------------------------------------------------- one real bridge, real child

mod approve;
mod group;
mod profiles;

#[cfg(windows)]
mod real {
    use super::*;
    use crate::rooms::exec::{ExecConfirm, ExecDone, ExecInput, ExecOutcome, ExecRequest};
    use crate::{Bridge, BridgeConfig, BridgeHandle};
    use bridge_rooms::exec_profile::PtySize;
    use bridge_storage::test_support::TestRoot;

    const DA: &str = "88888888-8888-4888-8888-888888888888";

    fn config(root: &TestRoot) -> BridgeConfig {
        BridgeConfig {
            data_dir: Some(root.data()),
            record_root: Some(root.record_root()),
            service_addr: "127.0.0.1:0".parse().unwrap(),
            pairing_addr: "127.0.0.1:0".parse().unwrap(),
            ..BridgeConfig::default()
        }
    }

    async fn start(root: &TestRoot) -> BridgeHandle {
        tokio::time::timeout(T * 6, Bridge::start(config(root)))
            .await
            .unwrap()
            .unwrap()
    }

    fn live(h: &BridgeHandle) -> Arc<Live> {
        h.state().live.get().unwrap().clone()
    }

    /// The bridge-pty fixture next to this test binary (`cargo build -p bridge-pty --bin
    /// agettalk-pty-fixture`).
    fn fixture() -> std::path::PathBuf {
        std::env::current_exe()
            .unwrap()
            .ancestors()
            .skip(1)
            .map(|d| d.join("agettalk-pty-fixture.exe"))
            .find(|f| f.is_file())
            .expect("build the fixture first: cargo build -p bridge-pty --bin agettalk-pty-fixture")
    }

    async fn exec(h: &BridgeHandle, request: ExecRequest) -> ExecOutcome {
        let change = h.exec_measure(request).await.unwrap();
        match h.exec_change(change).await.unwrap() {
            ExecDone::Changed { outcome, .. } => outcome,
            ExecDone::Review(r) => panic!("{r:?}"),
        }
    }

    /// End to end with a real child: created and stored at `active` (`aiRoomCreated`), text
    /// reaches it; the bridge's shutdown ends it, and after the restart the room is back
    /// `interrupted` and nothing runs until `room.start`; disabling the profile ends the new
    /// session (S6 required (a)) and refuses the next start.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_real_room_survives_a_restart_as_interrupted() {
        let root = TestRoot::new();
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::create_dir_all(root.join("work")).unwrap();
        let exe = root.join("bin").join("agettalk-pty-fixture.exe");
        std::fs::copy(fixture(), &exe).unwrap();
        let h = start(&root).await;
        h.seed_device(owner(DA)).await.unwrap();
        let ExecOutcome::Created(profile) = exec(
            &h,
            ExecRequest::Create {
                input: ExecInput {
                    name: "Fixture".into(),
                    path: exe.to_string_lossy().into_owned(),
                    shell: false,
                    entry_files: vec![],
                    args: vec!["echo-stdin".into()],
                    resume_args: None,
                    cwd_choices: vec![root.join("work").to_string_lossy().into_owned()],
                    env_set: vec![],
                    env_pass: vec![],
                    approval: Default::default(),
                    readiness: bridge_rooms::exec_profile::Readiness::FirstOutput,
                    pty_default: PtySize::default(),
                },
                confirm: None,
            },
        )
        .await
        else {
            panic!("not created")
        };
        let l = live(&h);
        assert!(l.capabilities().contains(&"ai.v1"));
        let (guard, mut rx) = l.register(DA);
        let raw = br#"{"type":"room.create"}"#;
        let ev = l
            .handle(
                &owner(DA),
                raw,
                RoomFrame {
                    kind: "room.create".into(),
                    payload: json!({"profileId": profile, "name": "fixture"}),
                },
                None,
                "c-1",
            )
            .unwrap();
        assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
        let room = ev.payload["roomId"].as_str().unwrap().to_owned();
        next(&mut rx, phase_is("active")).await;
        let send = |text: &str, crid: &str| {
            let raw = serde_json::to_vec(&json!({"protocolVersion": 1, "eventId": "e",
                "type": "message.send", "clientRequestId": crid,
                "payload": {"roomId": room, "text": text}}))
            .unwrap();
            let p = parse_client_frame(&raw).unwrap();
            l.ai_command(&owner(DA), &raw, p.command, None, crid)
                .unwrap()
        };
        assert_eq!(send("hello", "c-2").kind, "message.accepted");
        next(&mut rx, |e| {
            e.kind == "screen.snapshot" && e.payload["rows"].to_string().contains("got:hello")
        })
        .await;
        // S8: the answer is a stored `message.output` (closed after 1.5 s of quiet), without the
        // console's echo of the input.
        let out = next(&mut rx, |e| {
            e.kind == "message.output" && e.payload["text"].to_string().contains("got:hello")
        })
        .await;
        assert!(out.sequence.is_some());
        let text = out.payload["text"].as_str().unwrap();
        assert!(text.lines().all(|l| l.trim() != "hello"), "{text:?}");
        // S7: a secret goes to the child, and into the history only as `redacted`.
        const SECRET: &str = "s3cr3t-pass-phrase";
        let raw = serde_json::to_vec(&json!({"protocolVersion": 1, "eventId": "e",
            "type": "message.send", "clientRequestId": "c-s",
            "payload": {"roomId": room, "text": SECRET, "secret": true}}))
        .unwrap();
        let p = parse_client_frame(&raw).unwrap();
        let ev = l
            .ai_command(&owner(DA), &raw, p.command, None, "c-s")
            .unwrap();
        assert_eq!(ev.kind, "message.accepted", "{:?}", ev.payload);
        next(&mut rx, |e| {
            e.kind == "message.delivery" && e.payload["state"] == "sent" && e.sequence.is_some()
        })
        .await;
        let log = h.audit_log(100).await.unwrap();
        let created: Vec<_> = log
            .iter()
            .filter(|e| e.event == bridge_storage::AuditEvent::AiRoomCreated)
            .filter_map(|e| e.detail.clone())
            .collect();
        assert_eq!(created, [format!("room={room} profile={profile} cwd=0")]);
        assert!(
            !format!("{log:?}").contains("hello"),
            "no message text in the log"
        );

        // The bridge ends: so does the child.
        drop(guard);
        drop(rx);
        drop(l);
        tokio::time::timeout(T * 6, h.shutdown()).await.unwrap();
        drop(h);
        let h = start(&root).await;
        let l = live(&h);
        let (_guard, mut rx) = l.register(DA);
        let ai = l.ai.get().unwrap().clone();
        let r = ai.rooms.get(&room).expect("restored");
        // S7: the generation comes back from the history; there is no session until a start.
        assert_eq!((r.phase(), r.generation()), (Phase::Interrupted, 1));
        assert_eq!(r.session_id(), None);
        // The history: the secret only `redacted`; neither text in the (encrypted) file.
        let page = ai.log.page(room.clone(), None, 100).await.unwrap();
        let users: Vec<_> = page
            .events
            .iter()
            .filter(|e| e.kind == "message.user")
            .collect();
        assert_eq!(users.len(), 2, "{:?}", page.events);
        assert!(!users[0].redacted && users[1].redacted);
        for e in &page.events {
            assert!(!String::from_utf8_lossy(&e.body).contains(SECRET));
        }
        assert_eq!(page.events.last().unwrap().kind, "room.state");
        let file = std::fs::read(root.data().join("history.db")).unwrap();
        for needle in [SECRET.as_bytes(), b"got:hello", b"message.user"] {
            assert!(!file.windows(needle.len()).any(|w| w == needle));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(r.phase(), Phase::Interrupted, "nothing starts by itself");
        let list = l.room_list(&owner(DA), "c-3");
        assert_eq!(list.payload["rooms"][0]["phase"], "interrupted");
        assert_eq!(code(&send_on(&l, &room, "x")), "room.input_locked");

        // An explicit start runs it again; disabling the profile ends that session.
        let start_cmd = |crid: &str| {
            let raw = serde_json::to_vec(&json!({"protocolVersion": 1, "eventId": "e",
                "type": "room.start", "clientRequestId": crid,
                "payload": {"roomId": room, "resume": false}}))
            .unwrap();
            let p = parse_client_frame(&raw).unwrap();
            l.ai_command(&owner(DA), &raw, p.command, None, crid)
                .unwrap()
        };
        assert_eq!(start_cmd("c-4").kind, "room.state");
        next(&mut rx, |e| {
            e.kind == "room.state" && e.payload["phase"] == "active" && e.payload["generation"] == 2
        })
        .await;
        exec(
            &h,
            ExecRequest::Disable {
                id: profile.clone(),
            },
        )
        .await;
        let ended = next(&mut rx, |e| e.kind == "session.ended").await;
        assert_eq!(ended.payload["reason"], "identity");
        assert_eq!(ended.payload["generation"], 2);
        let refused = start_cmd("c-5");
        assert_eq!(refused.kind, "room.create.failed", "{:?}", refused.payload);
        assert!(
            refused.payload["code"]
                .as_str()
                .unwrap()
                .starts_with("profile.")
        );
        tokio::time::timeout(T * 6, h.shutdown()).await.unwrap();
    }

    /// A change that the owner confirms when it asks for it.
    async fn exec_confirmed(h: &BridgeHandle, request: ExecRequest) -> ExecOutcome {
        let change = h.exec_measure(request.clone()).await.unwrap();
        match h.exec_change(change).await.unwrap() {
            ExecDone::Changed { outcome, .. } => outcome,
            ExecDone::Review(r) => {
                let confirm = Some(ExecConfirm {
                    word: r.word.to_owned(),
                    review: r.review,
                });
                let request = match request {
                    ExecRequest::Update { id, input, .. } => {
                        ExecRequest::Update { id, input, confirm }
                    }
                    ExecRequest::Reapprove { id, .. } => ExecRequest::Reapprove { id, confirm },
                    other => other,
                };
                exec(h, request).await
            }
        }
    }

    fn input(root: &TestRoot, exe: &std::path::Path, name: &str) -> ExecInput {
        ExecInput {
            name: name.into(),
            path: exe.to_string_lossy().into_owned(),
            shell: false,
            entry_files: vec![],
            args: vec!["echo-stdin".into()],
            resume_args: None,
            cwd_choices: vec![root.join("work").to_string_lossy().into_owned()],
            env_set: vec![],
            env_pass: vec![],
            approval: Default::default(),
            readiness: bridge_rooms::exec_profile::Readiness::FirstOutput,
            pty_default: PtySize::default(),
        }
    }

    /// S6 required (a), through the real bridge: an update, a reapproval and a mark (identity
    /// check) each end the running session of the profile with `session.ended{identity}`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_update_a_reapproval_and_a_mark_each_end_the_session() {
        let root = TestRoot::new();
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::create_dir_all(root.join("work")).unwrap();
        let exe = root.join("bin").join("agettalk-pty-fixture.exe");
        std::fs::copy(fixture(), &exe).unwrap();
        let h = start(&root).await;
        h.seed_device(owner(DA)).await.unwrap();
        let ExecOutcome::Created(profile) = exec(
            &h,
            ExecRequest::Create {
                input: input(&root, &exe, "Fixture"),
                confirm: None,
            },
        )
        .await
        else {
            panic!("not created")
        };
        let l = live(&h);
        let (_guard, mut rx) = l.register(DA);
        let ev = l
            .handle(
                &owner(DA),
                br#"{"type":"room.create"}"#,
                RoomFrame {
                    kind: "room.create".into(),
                    payload: json!({"profileId": profile, "name": "fixture"}),
                },
                None,
                "c-1",
            )
            .unwrap();
        assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
        let room = ev.payload["roomId"].as_str().unwrap().to_owned();
        next(&mut rx, phase_is("active")).await;
        let ai_cmd = |kind: &str, payload: Value, crid: &str| {
            let raw = serde_json::to_vec(&json!({"protocolVersion": 1, "eventId": "e",
                "type": kind, "clientRequestId": crid, "payload": payload}))
            .unwrap();
            let p = parse_client_frame(&raw).unwrap();
            l.ai_command(&owner(DA), &raw, p.command, None, crid)
                .unwrap()
        };
        // 1. Update (another name).
        let ExecOutcome::Updated(_) = exec_confirmed(
            &h,
            ExecRequest::Update {
                id: profile.clone(),
                input: input(&root, &exe, "Fixture 2"),
                confirm: None,
            },
        )
        .await
        else {
            panic!("not updated")
        };
        let e = next(&mut rx, |e| e.kind == "session.ended").await;
        assert_eq!(e.payload["reason"], "identity");
        assert_eq!(e.payload["generation"], 1);
        next(&mut rx, phase_is("ended")).await;

        // 2. Reapproval.
        let start_it =
            |crid: &str| ai_cmd("room.start", json!({"roomId": room, "resume": false}), crid);
        let st = start_it("c-2");
        assert_eq!(st.kind, "room.state", "{:?}", st.payload);
        next(&mut rx, |e| {
            e.kind == "room.state" && e.payload["phase"] == "active" && e.payload["generation"] == 2
        })
        .await;
        exec_confirmed(
            &h,
            ExecRequest::Reapprove {
                id: profile.clone(),
                confirm: None,
            },
        )
        .await;
        let e = next(&mut rx, |e| e.kind == "session.ended").await;
        assert_eq!(e.payload["reason"], "identity");
        assert_eq!(e.payload["generation"], 2);
        next(&mut rx, phase_is("ended")).await;

        // 3. A mark: the executable was replaced by another file (a running one can be renamed).
        let moved = root.join("bin").join("moved.exe");
        let st = start_it("c-3");
        assert_eq!(st.kind, "room.state", "{:?}", st.payload);
        next(&mut rx, |e| {
            e.kind == "room.state" && e.payload["phase"] == "active" && e.payload["generation"] == 3
        })
        .await;
        std::fs::rename(&exe, &moved).unwrap();
        std::fs::copy(fixture(), &exe).unwrap();
        let reasons = h.exec_identity_check(&profile).await.unwrap();
        assert!(!reasons.is_empty());
        let e = next(&mut rx, |e| e.kind == "session.ended").await;
        assert_eq!(e.payload["reason"], "identity");
        assert_eq!(e.payload["generation"], 3);
        tokio::time::timeout(T * 6, h.shutdown()).await.unwrap();
    }

    /// SEC-PROF-11 through the real bridge (owner decision 2026-12-27): the CLI is replaced in
    /// place below the home folder while a session of it runs (a vendor's update). Another
    /// room's start fails its identity check; that difference is a vendor update, so the
    /// profile is approved again (audited `auto_reapprove`), nothing is marked and the running
    /// session goes on (it still answers); the next start runs the new file. An owner's
    /// reapproval still ends the sessions.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_vendor_update_keeps_the_session_and_an_owner_reapproval_ends_it() {
        use bridge_storage::AuditEvent;
        let root = TestRoot::new();
        let home = root.join("home");
        let bin = home.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(root.join("work")).unwrap();
        let exe = bin.join("agettalk-pty-fixture.exe");
        std::fs::copy(fixture(), &exe).unwrap();
        let h = start(&root).await;
        h.set_vendor_home_for_test(home.clone());
        h.seed_device(owner(DA)).await.unwrap();
        let ExecOutcome::Created(profile) = exec(
            &h,
            ExecRequest::Create {
                input: input(&root, &exe, "Fixture"),
                confirm: None,
            },
        )
        .await
        else {
            panic!("not created")
        };
        let l = live(&h);
        let (_guard, mut rx) = l.register(DA);
        let create = |name: &str, crid: &str| {
            l.handle(
                &owner(DA),
                br#"{"type":"room.create"}"#,
                RoomFrame {
                    kind: "room.create".into(),
                    payload: json!({"profileId": profile, "name": name}),
                },
                None,
                crid,
            )
            .unwrap()
        };
        let active_in = |room: String| {
            move |e: &ServerEvent| {
                e.kind == "room.state"
                    && e.room_id.as_deref() == Some(room.as_str())
                    && e.payload["phase"] == "active"
            }
        };
        let ev = create("one", "c-1");
        assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
        let one = ev.payload["roomId"].as_str().unwrap().to_owned();
        next(&mut rx, active_in(one.clone())).await;
        let approved_before = h
            .audit_log(100)
            .await
            .unwrap()
            .iter()
            .filter(|e| e.event == AuditEvent::ExecProfileApproved)
            .count();

        // The vendor's update: the running file renamed, a new one in its place.
        std::fs::rename(&exe, bin.join("old.exe")).unwrap();
        std::fs::copy(fixture(), &exe).unwrap();
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().append(true).open(&exe).unwrap();
            f.write_all(&[0]).unwrap();
        }
        // A second room's start compares the files and fails; the vendor check approves.
        let ev = create("two", "c-2");
        let failed = if ev.kind == "room.create.failed" {
            ev
        } else {
            next(&mut rx, |e| e.kind == "room.create.failed").await
        };
        assert_eq!(failed.payload["code"], "exec.identity", "{:?}", failed.payload);
        let mut log = Vec::new();
        for _ in 0..300 {
            log = h.audit_log(100).await.unwrap();
            let approved = log
                .iter()
                .filter(|e| e.event == AuditEvent::ExecProfileApproved)
                .count();
            if approved > approved_before && h.vendor_checks_idle_for_test() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let detail = format!("profile={profile} change=auto_reapprove reason=vendor_update");
        assert!(
            log.iter().any(|e| e.event == AuditEvent::ExecProfileApproved
                && e.detail.as_deref() == Some(detail.as_str())),
            "{log:?}"
        );
        assert!(
            !log.iter().any(|e| e.event == AuditEvent::ExecIdentityMismatch),
            "nothing is marked: {log:?}"
        );
        // The running session goes on: it still answers.
        let ai_cmd = |kind: &str, payload: Value, crid: &str| {
            let raw = serde_json::to_vec(&json!({"protocolVersion": 1, "eventId": "e",
                "type": kind, "clientRequestId": crid, "payload": payload}))
            .unwrap();
            let p = parse_client_frame(&raw).unwrap();
            l.ai_command(&owner(DA), &raw, p.command, None, crid)
                .unwrap()
        };
        let sent = ai_cmd(
            "message.send",
            json!({"roomId": one, "text": "still"}),
            "c-3",
        );
        assert_eq!(sent.kind, "message.accepted", "{:?}", sent.payload);
        next(&mut rx, |e| {
            e.kind == "screen.snapshot"
                && e.room_id.as_deref() == Some(one.as_str())
                && e.payload["rows"].to_string().contains("got:still")
        })
        .await;
        // The next start runs the new file.
        let ev = create("three", "c-4");
        assert_eq!(ev.kind, "room.state", "{:?}", ev.payload);
        let three = ev.payload["roomId"].as_str().unwrap().to_owned();
        next(&mut rx, active_in(three)).await;

        // The owner's reapproval ends the sessions of the profile, the first one included.
        exec_confirmed(
            &h,
            ExecRequest::Reapprove {
                id: profile.clone(),
                confirm: None,
            },
        )
        .await;
        let e = next(&mut rx, |e| {
            e.kind == "session.ended" && e.room_id.as_deref() == Some(one.as_str())
        })
        .await;
        assert_eq!(e.payload["reason"], "identity");
        tokio::time::timeout(T * 6, h.shutdown()).await.unwrap();
    }

    fn send_on(l: &Arc<Live>, room: &str, text: &str) -> ServerEvent {
        let raw = serde_json::to_vec(&json!({"protocolVersion": 1, "eventId": "e",
            "type": "message.send", "clientRequestId": "c-x",
            "payload": {"roomId": room, "text": text}}))
        .unwrap();
        let p = parse_client_frame(&raw).unwrap();
        l.ai_command(&owner(DA), &raw, p.command, None, "c-x")
            .unwrap()
    }
}
