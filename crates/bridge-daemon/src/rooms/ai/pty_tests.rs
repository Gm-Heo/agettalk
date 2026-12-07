//! The AI room core with real processes (Windows): the bridge-pty test fixture, copied into a
//! temporary folder, measured and registered like an approved profile. Needs the fixture built
//! (`cargo build -p bridge-pty --bin agettalk-pty-fixture`) and `TMP` on D: (`.work/env.sh`).

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bridge_os::exe_identity::{self, HeldDir};
use bridge_rooms::clock::SystemClock;
use bridge_rooms::exec_profile::{
    ApprovalPolicy, Converter, ExecAccess, ExecClass, ExecProfileRegistry, ExecProfileSpec,
    ExecProfileState, FileId, PtySize, Readiness, ReapprovalReason,
};
use tokio::sync::mpsc;

use super::tests::SendText;
use super::*;

const T: Duration = Duration::from_secs(20);
const PROFILE: &str = "exec-fixture";

struct Persist(AtomicUsize);

impl RoomPersist for Persist {
    fn persist_ai_room(&self, _record: &AiRoomRecord) -> Result<(), PersistError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// A folder of its own under `TMP`, removed at the end.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The fixture in the profile's output folder (`target/debug`), an ancestor of this test binary.
fn fixture() -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    exe.ancestors()
        .skip(1)
        .map(|d| d.join("agettalk-pty-fixture.exe"))
        .find(|f| f.is_file())
        .expect("build the fixture first: cargo build -p bridge-pty --bin agettalk-pty-fixture")
}

fn scratch(tag: &str) -> Scratch {
    static N: AtomicUsize = AtomicUsize::new(0);
    let base = std::env::temp_dir();
    let drive = base.to_string_lossy().to_ascii_uppercase();
    assert!(
        !drive.starts_with("C:") && !drive.starts_with(r"\\?\C:"),
        "TMP must not be on C: (source .work/env.sh)"
    );
    let dir = base.join(format!(
        "agettalk-ai-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(dir.join("bin")).unwrap();
    std::fs::create_dir_all(dir.join("work")).unwrap();
    Scratch(dir)
}

fn file_id(id: exe_identity::FileId) -> FileId {
    match id {
        exe_identity::FileId::Windows {
            volume_serial,
            file_id,
        } => FileId::Windows {
            volume_serial,
            file_id,
        },
        exe_identity::FileId::Unix { dev, ino } => FileId::Unix { dev, ino },
    }
}

/// The fixture copied and measured as the PC would register it.
fn measured(s: &Scratch, args: &[&str]) -> ExecProfileSpec {
    let exe = s.0.join("bin").join("agettalk-pty-fixture.exe");
    std::fs::copy(fixture(), &exe).unwrap();
    let snap = exe_identity::measure(&exe).unwrap().snapshot().clone();
    let work = HeldDir::open(&s.0.join("work"))
        .unwrap()
        .canonical_path()
        .to_string_lossy()
        .into_owned();
    ExecProfileSpec {
        name: "Fixture".into(),
        class: ExecClass::Cli,
        requested_path: exe.to_string_lossy().into_owned(),
        canonical_path: snap.canonical_path.to_string_lossy().into_owned(),
        file_sha256: snap.sha256,
        file_size: snap.size,
        file_id: file_id(snap.file_id),
        entry_files: vec![],
        args: args.iter().map(|a| (*a).to_owned()).collect(),
        resume_args: None,
        cwd_choices: vec![work],
        env_set: vec![],
        env_pass: vec![],
        access: ExecAccess::Workdir,
        converter: Converter::Universal,
        approval: ApprovalPolicy::default(),
        readiness: Readiness::FirstOutput,
        pty_default: PtySize::default(),
    }
}

/// The rooms of one test. No real child outlives its test, even one that fails: dropped, they
/// end every process and wait for it (as the `Rig` of `tests.rs` does).
struct Rooms(AiRooms);

impl std::ops::Deref for Rooms {
    type Target = AiRooms;
    fn deref(&self) -> &AiRooms {
        &self.0
    }
}

impl Drop for Rooms {
    fn drop(&mut self) {
        self.0.shutdown_and_wait(T);
    }
}

/// Rooms over a registry that holds `spec` as restored from the store (`approved`).
fn rooms(spec: ExecProfileSpec) -> (Rooms, Arc<Persist>) {
    let mut registry = ExecProfileRegistry::new();
    registry
        .restore(PROFILE, spec, ExecProfileState::Approved, |_| false)
        .unwrap();
    let persist = Arc::new(Persist(AtomicUsize::new(0)));
    let rooms = AiRooms::new(AiDeps {
        clock: Arc::new(SystemClock),
        launcher: Arc::new(PtyLauncher),
        profiles: Arc::new(Mutex::new(registry)),
        persist: persist.clone(),
        limits: Arc::new(Mutex::new(AiLimits::new())),
        env: bridge_environment(),
        recorded_input: false,
    });
    (Rooms(rooms), persist)
}

fn req(room: &str) -> CreateRequest {
    CreateRequest {
        room_id: room.into(),
        name: "fixture".into(),
        profile_id: PROFILE.into(),
        cwd_index: None,
        device_id: "dev-a".into(),
        counts: RoomCounts::default(),
    }
}

async fn next_where(
    rx: &mut mpsc::Receiver<AiEvent>,
    mut f: impl FnMut(&AiEvent) -> bool,
) -> AiEvent {
    tokio::time::timeout(T, async {
        loop {
            let ev = rx.recv().await.expect("events open");
            if f(&ev) {
                return ev;
            }
        }
    })
    .await
    .expect("event in time")
}

fn screen_has(s: &'static str) -> impl FnMut(&AiEvent) -> bool {
    move |e| matches!(e, AiEvent::ScreenSnapshot { rows, .. } if rows.iter().any(|r| r.text.contains(s)))
}

/// A real child: started after the identity check, text reaches it and its answer comes back
/// as a `message.output` block without the console's echo of the input (S8), and its own end
/// locks the room (SEC-PROC-03 path end to end, §4.4).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_real_cli_round_trip_then_its_end_locks_the_room() {
    let s = scratch("rt");
    let (rooms, persist) = rooms(measured(&s, &["echo-stdin"]));
    let st = rooms.create_ai_room(req("r1")).unwrap();
    let mut rx = st.events;
    tokio::time::timeout(T, st.done)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(persist.0.load(Ordering::SeqCst), 1);
    let h = st.handle;
    next_where(&mut rx, screen_has("ready")).await;
    h.text("dev-a", "m1", "hello\x1b[201~").unwrap();
    let mut seen = Vec::new();
    next_where(&mut rx, |e| {
        seen.push(e.clone());
        matches!(e, AiEvent::MessageOutput { text, .. } if text.contains("got:hello[201~"))
    })
    .await;
    assert!(seen.iter().any(|e| matches!(
        e,
        AiEvent::MessageDelivery {
            state: DeliveryState::Sent,
            ..
        }
    )));
    for e in &seen {
        if let AiEvent::MessageOutput { text, .. } | AiEvent::MessageDelta { text, .. } = e {
            assert!(
                text.lines().all(|l| l.trim() != "hello[201~"),
                "the echo is not output: {text:?}"
            );
        }
    }
    h.text("dev-a", "m2", "quit").unwrap();
    let ended = next_where(&mut rx, |e| matches!(e, AiEvent::SessionEnded { .. })).await;
    assert!(
        matches!(
            ended,
            AiEvent::SessionEnded {
                exit_code: Some(0),
                reason: EndReason::Exited,
                ..
            }
        ),
        "{ended:?}"
    );
    assert_eq!(h.phase(), Phase::Ended);
    assert_eq!(h.text("dev-a", "m3", "x"), Err(AiError::InputLocked));
}

/// S9: a real CLI's `[y/N]` question is detected with the server's bytes (`y` + Enter, the
/// cursor stands right after the question); the answer, checked and queued through the handle,
/// is written once (S9 review: `y`, then, once the console echoed it on the question's row, the
/// Enter), the CLI reads it as its line, and the change of the region is `handled`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_real_cli_question_is_answered_with_the_servers_bytes() {
    let s = scratch("confirm");
    let (rooms, _) = rooms(measured(&s, &["confirm"]));
    let st = rooms.create_ai_room(req("r1")).unwrap();
    let mut rx = st.events;
    tokio::time::timeout(T, st.done)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let h = st.handle;
    let det = next_where(&mut rx, |e| {
        matches!(e, AiEvent::InteractionDetected { .. })
    })
    .await;
    let AiEvent::InteractionDetected {
        request_id,
        options,
        answers,
        kind,
        ..
    } = det
    else {
        unreachable!()
    };
    assert_eq!(kind, "yes_no");
    assert_eq!(
        options.iter().map(|o| o.0.as_str()).collect::<Vec<_>>(),
        ["yes", "no"]
    );
    assert_eq!(answers[0], b"y\r");
    let queued = h.answer("dev-a", &request_id, "yes", |_, _, screen| {
        assert!(screen.is_some(), "the prompt is the one shown");
        Ok::<_, ()>(Some(answers[0].clone()))
    });
    assert_eq!(queued, Ok(true));
    let mut seen = Vec::new();
    next_where(&mut rx, |e| {
        seen.push(e.clone());
        matches!(e, AiEvent::InteractionOutcome { .. })
    })
    .await;
    assert!(seen.iter().any(|e| matches!(
        e,
        AiEvent::InteractionDelivery {
            state: DeliveryState::Sent,
            answer: true,
            ..
        }
    )));
    assert!(
        matches!(
            seen.last(),
            Some(AiEvent::InteractionOutcome { handled: true, .. })
        ),
        "{seen:?}"
    );
    // The CLI read `y` as its line.
    let read_y = |e: &AiEvent| match e {
        AiEvent::ScreenSnapshot { rows, .. } => rows.iter().any(|r| r.text.contains("answer:y")),
        AiEvent::MessageOutput { text, .. } | AiEvent::MessageDelta { text, .. } => {
            text.contains("answer:y")
        }
        _ => false,
    };
    if !seen.iter().any(read_y) {
        next_where(&mut rx, read_y).await;
    }
    h.text("dev-a", "m-q", "quit").unwrap();
    let ended = next_where(&mut rx, |e| matches!(e, AiEvent::SessionEnded { .. })).await;
    assert!(matches!(
        ended,
        AiEvent::SessionEnded {
            exit_code: Some(0),
            ..
        }
    ));
}

/// Whether `e` shows `s` (the screen, a block or a delta).
fn shows(e: &AiEvent, s: &str) -> bool {
    match e {
        AiEvent::ScreenSnapshot { rows, .. } => rows.iter().any(|r| r.text.contains(s)),
        AiEvent::MessageOutput { text, .. } | AiEvent::MessageDelta { text, .. } => {
            text.contains(s)
        }
        _ => false,
    }
}

/// The next `interaction.detected`: `(requestId, title, answers)`; `seen` gets every event up to
/// it. `None` if the screen shows `stop` first.
async fn detected_or(
    rx: &mut mpsc::Receiver<AiEvent>,
    stop: &str,
    seen: &mut Vec<AiEvent>,
) -> Option<(String, String, Vec<Vec<u8>>)> {
    let ev = next_where(rx, |e| {
        seen.push(e.clone());
        matches!(e, AiEvent::InteractionDetected { .. }) || shows(e, stop)
    })
    .await;
    match ev {
        AiEvent::InteractionDetected {
            request_id,
            title,
            answers,
            ..
        } => Some((request_id, title, answers)),
        _ => None,
    }
}

/// S9 review [1], real ConPTY: a CLI that reads single keys (raw mode) takes the answer's letter
/// and asks its next question at once. No Enter is left over for that question: it is detected
/// as a request of its own and gets its own answer's key (`second:n`), never an Enter
/// (`second:ENTER`, what `y\r` in one write did).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_raw_cli_gets_no_left_over_enter() {
    let s = scratch("raw");
    let (rooms, _) = rooms(measured(&s, &["raw-confirm"]));
    let st = rooms.create_ai_room(req("r1")).unwrap();
    let mut rx = st.events;
    tokio::time::timeout(T, st.done)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let h = st.handle;
    let mut seen = Vec::new();
    let (first, title, answers) = detected_or(&mut rx, "second:", &mut seen)
        .await
        .expect("the first question");
    assert_eq!(title, "Overwrite a.txt? [y/N]");
    assert_eq!(answers[0], b"y\r");
    let queued = h.answer("dev-a", &first, "yes", |_, _, screen| {
        assert!(screen.is_some(), "the prompt is the one shown");
        Ok::<_, ()>(Some(answers[0].clone()))
    });
    assert_eq!(queued, Ok(true));
    let mut seen = Vec::new();
    let second = detected_or(&mut rx, "second:", &mut seen).await;
    assert!(
        !seen.iter().any(|e| shows(e, "second:")),
        "an Enter was left over for the next question: {seen:?}"
    );
    let (second, title, answers) = second.expect("the second question");
    assert_eq!(title, "Delete b.txt? [Y/n]");
    assert!(seen.iter().any(|e| matches!(
        e,
        AiEvent::InteractionDelivery {
            state: DeliveryState::Sent,
            answer: true,
            request_id,
            ..
        } if *request_id == first
    )));
    assert!(seen.iter().any(|e| shows(e, "first:y")));
    let queued = h.answer("dev-a", &second, "no", |_, _, screen| {
        assert!(screen.is_some(), "the prompt is the one shown");
        Ok::<_, ()>(Some(answers[1].clone()))
    });
    assert_eq!(queued, Ok(true));
    let mut after = Vec::new();
    next_where(&mut rx, |e| {
        after.push(e.clone());
        shows(e, "second:")
    })
    .await;
    assert!(after.iter().any(|e| shows(e, "second:n")), "{after:?}");
    assert!(!after.iter().any(|e| shows(e, "second:ENTER")), "{after:?}");
    let ended = next_where(&mut rx, |e| matches!(e, AiEvent::SessionEnded { .. })).await;
    assert!(matches!(
        ended,
        AiEvent::SessionEnded {
            exit_code: Some(0),
            ..
        }
    ));
}

/// `room.stop` ends a real child (ConPTY closed) and the room is `ended`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_real_cli_is_stopped() {
    let s = scratch("stop");
    let (rooms, _) = rooms(measured(&s, &["echo-stdin"]));
    let st = rooms.create_ai_room(req("r1")).unwrap();
    let mut rx = st.events;
    tokio::time::timeout(T, st.done)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    st.handle.stop().unwrap();
    let ended = next_where(&mut rx, |e| matches!(e, AiEvent::SessionEnded { .. })).await;
    assert!(matches!(
        ended,
        AiEvent::SessionEnded {
            reason: EndReason::Killed,
            ..
        }
    ));
    next_where(&mut rx, |e| {
        matches!(
            e,
            AiEvent::RoomState {
                phase: Phase::Ended,
                ..
            }
        )
    })
    .await;
}

/// SEC-PROF-02 and S6 required (b): the file changed after the approval; a profile restored as
/// `approved` is refused before the spawn (no process, no input, no room).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sec_prof_02_a_changed_binary_is_refused_before_the_spawn() {
    let s = scratch("changed");
    let mut spec = measured(&s, &["echo-stdin"]);
    // Same size, another hash: as if the file was rewritten after the approval.
    spec.file_sha256[0] ^= 0xff;
    let (rooms, persist) = rooms(spec);
    let st = rooms.create_ai_room(req("r1")).unwrap();
    let f = tokio::time::timeout(T, st.done)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(
        (f.stage, f.code),
        (Stage::Validating, FailCode::ExecIdentity)
    );
    assert_eq!(f.reasons, [ReapprovalReason::FileHashMismatch]);
    assert_eq!(persist.0.load(Ordering::SeqCst), 0);
    assert!(rooms.get("r1").is_none());
}
