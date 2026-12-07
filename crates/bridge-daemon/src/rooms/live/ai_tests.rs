//! AI rooms on the service WebSocket (slice S6b): commands, authorization, events, store and
//! hooks, over the real `Live` and `RoomsState` with a fake terminal and launcher, and (at the
//! end) one real bridge with the bridge-pty fixture.

#![cfg(windows)]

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
}

impl FakeTerminal {
    fn exit(&self, code: u32) {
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
    fn kills(&self) -> usize {
        self.kills.load(Ordering::SeqCst)
    }
}

impl Terminal for FakeTerminal {
    fn write_input(&self, bytes: &[u8]) -> Result<(), PtyError> {
        self.written.lock().unwrap().push(bytes.to_vec());
        Ok(())
    }
    fn resize(&self, _: u16, _: u16) -> Result<(), PtyError> {
        Ok(())
    }
    fn kill(&self) {
        self.kills.fetch_add(1, Ordering::SeqCst);
        self.exit(u32::MAX);
    }
}

#[derive(Default)]
struct Launch {
    prepares: AtomicUsize,
    fail_prepare: Mutex<Option<CreateFailed>>,
    terminals: Mutex<Vec<Arc<FakeTerminal>>>,
}

impl Launch {
    fn last(&self) -> Arc<FakeTerminal> {
        self.terminals.lock().unwrap().last().unwrap().clone()
    }
}

struct FakeLauncher(Arc<Launch>);
struct FakePrepared(Arc<Launch>);

impl Launcher for FakeLauncher {
    fn prepare(&self, _: &LaunchPlan) -> Result<Box<dyn Prepared>, CreateFailed> {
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
    /// `request.audit()` of every change that reached the "disk".
    commits: Mutex<Vec<(bridge_storage::AuditEvent, Option<String>, String)>>,
    audits: Mutex<Vec<AuditNote>>,
    mismatches: Mutex<Vec<(String, String, Vec<ReapprovalReason>)>>,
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

fn rig_with(class: ExecClass) -> Rig {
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
    assert!(live.enable_ai(
        Arc::new(FakeLauncher(launch.clone())),
        clock.clone(),
        Arc::new(|_: &str| None),
    ));
    Rig {
        live,
        fake,
        launch,
        clock,
        profile,
    }
}

fn rig() -> Rig {
    rig_with(ExecClass::Cli)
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
        json!({"roomId": room, "generation": 1}),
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
    let r = rig();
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
        json!({"roomId": room, "generation": 1}),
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
    r.launch.last().exit(3);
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
    let r = rig();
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
            ("room.ready", json!({"roomId": room, "generation": 1})),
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
    assert_eq!(ev.kind, "message.user", "{:?}", ev.payload);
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
    // Option answers wait for S9.
    let ev = cmd(
        &r,
        &owner(A),
        "interaction.input",
        json!({"roomId": room, "interactionId": "i", "optionId": "y"}),
        None,
        "c-a4",
    );
    assert_eq!(code(&ev), "proto.not_implemented");
}

/// SEC-AUTHZ-07 and PROTOCOL §11.1: envelope and payload must name the same room, one of them
/// must name it, no key may repeat, and an AI `room.create` takes no `strict`, path or room.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn room_ids_must_agree_and_frames_must_be_strict() {
    let r = rig();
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
    assert_eq!(ev.kind, "message.user", "{:?}", ev.payload);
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
    let r = rig();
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
    let r = rig();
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
        json!({"roomId": room, "generation": 1}),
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
    let r = rig();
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
    let r = rig();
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
    let r = rig();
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
    assert_eq!(ev.kind, "message.user", "{:?}", ev.payload);
    assert_eq!(ev.payload["redacted"], true);
    assert!(ev.payload.get("text").is_none());
    let seen = next(&mut rx_b, |e| e.kind == "message.user").await;
    assert_eq!(seen.payload["redacted"], true);
    assert!(!seen.payload.to_string().contains(SECRET));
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
    assert_eq!(ev.payload["text"], "plain");
}

/// A restart is explicit (`room.start`), needs `connect`, and runs in the folder stored with the
/// room only if the profile still has it at that index.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_checks_the_stored_folder() {
    let r = rig();
    let (_g, mut rx) = r.live.register(A);
    let room = active(&r, &mut rx).await;
    r.launch.last().exit(0);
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
    let r = rig();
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
    let r = rig_with(ExecClass::Shell);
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
    let r = rig();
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
    assert_eq!(sent.kind, "message.user", "{:?}", sent.payload);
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
    let r = rig();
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
    let r = rig();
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
        ("room.ready", json!({"roomId": room, "generation": 1})),
    ] {
        let ev = cmd(&r, &owner(B), kind, p, None, "c-y");
        assert!(ev.kind != "error" || code(&ev) != "perm.denied", "{kind}");
    }
}

/// A room being created answers its creator only; a stored room that is gone from the rooms
/// (deleted on the PC, not reconciled yet) answers nobody, and is audited when it ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_room_is_closed_to_everyone_before_it_is_reconciled() {
    let r = rig();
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
    let ready = json!({"roomId": room, "generation": 1});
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
        ("room.ready", json!({"roomId": room, "generation": 1})),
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
    let r = rig();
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
    assert_eq!(send(&r, A, &room, "y", "c-2").kind, "message.user");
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
    let r = rig();
    let (g1, mut rx_a) = r.live.register(A);
    let room = active(&r, &mut rx_a).await;
    assert_eq!(send(&r, A, &room, "x", "c-1").kind, "message.user");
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
    assert_eq!(y.kind, "message.user", "{:?}", y.payload);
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
    let r = rig();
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
        json!({"roomId": room, "generation": 1}),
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
    let h = r.ai().rooms.get(&room).expect("restored");
    assert_eq!(h.phase(), Phase::Interrupted);
    let list = r.live.room_list(&owner(A), "c-3");
    assert_eq!(list.payload["rooms"][0]["phase"], "interrupted");
}

/// `room.state` shows when the lease runs out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reply_shows_when_the_lease_runs_out() {
    let r = rig();
    let (_ga, mut rx_a) = r.live.register(A);
    let room = active(&r, &mut rx_a).await;
    send(&r, A, &room, "x", "c-1");
    let list = r.live.room_list(&owner(A), "c-2");
    let lease = &list.payload["rooms"][0]["lease"];
    assert_eq!(lease["mine"], true);
    assert!(lease["expiresAt"].as_str().is_some(), "{lease}");
}

// ---------------------------------------------------------------- one real bridge, real child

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
        assert_eq!(send("hello", "c-2").kind, "message.user");
        next(&mut rx, |e| {
            e.kind == "screen.snapshot" && e.payload["rows"].to_string().contains("got:hello")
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
        // The generation is not stored (S7 keeps the event order): it counts again from 0.
        assert_eq!((r.phase(), r.generation()), (Phase::Interrupted, 0));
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
            e.kind == "room.state" && e.payload["phase"] == "active" && e.payload["generation"] == 1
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
        assert_eq!(ended.payload["generation"], 1);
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
