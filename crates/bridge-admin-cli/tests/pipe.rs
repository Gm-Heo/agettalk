//! `status` and `lock` over a real pipe, in this process, against a small server built from
//! bridge-admin's own server API (`AdminListener`, `FirstRequest`, `ServerSession`). The pipe is
//! named after a new folder below `AGETTALK_ADMIN_TEST_ROOT`, which must be on D (there is no
//! default).
//!
//! Linux and macOS: the same over the admin socket. The folder is below `AGETTALK_TEST_ROOT`,
//! and the socket goes where the Bridge puts it (Linux: `$XDG_RUNTIME_DIR`, which the Linux
//! check sets to a private folder).

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bridge_admin::process_token::check_current_process;
use bridge_admin::proto::Lifecycle;
use bridge_admin::proto::{
    BridgeId, Command, CommandResult, FirstFrame, FirstReply, FrozenPersistence, HelloOk,
    InstanceId, LockAppliedFrame, LockEpoch, LockInput, Mode, OkResult, ProtocolVersion, SafeU64,
    SaveState, ShutdownConcerns, SnapshotInput, StateLog, UnsavedInput, Version,
};
use bridge_admin::transport::{AdminListener, AdminTarget};
use bridge_admin_cli::args::Cmd;
use bridge_admin_cli::codes::Code;
use bridge_admin_cli::console::Console;
use bridge_admin_cli::run::{Ctx, run};
use zeroize::Zeroizing;

struct Out(Vec<String>);

impl Console for Out {
    fn stdin_is_terminal(&self) -> bool {
        false
    }
    fn stdout_is_terminal(&self) -> bool {
        false
    }
    fn print(&mut self, line: &str) {
        self.0.push(line.to_owned());
    }
    fn read_line(&mut self, _: &str) -> Option<Zeroizing<String>> {
        panic!("status and lock read nothing");
    }
}

struct PipeDir(PathBuf);

#[cfg(windows)]
const ROOT: &str = "AGETTALK_ADMIN_TEST_ROOT";
#[cfg(not(windows))]
const ROOT: &str = "AGETTALK_TEST_ROOT";

impl PipeDir {
    fn new() -> Self {
        let root = std::env::var_os(ROOT)
            .filter(|r| !r.is_empty())
            .unwrap_or_else(|| panic!("{ROOT} is not set (source .work/env.sh)"));
        let root = PathBuf::from(root);
        let upper = root.to_string_lossy().to_ascii_uppercase();
        assert!(
            root.is_absolute() && !upper.starts_with("C:"),
            "must be a full path on D"
        );
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = root.join(format!("cli-{}-{nanos}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        PipeDir(dir)
    }
}

impl Drop for PipeDir {
    fn drop(&mut self) {
        for _ in 0..100 {
            if std::fs::remove_dir_all(&self.0).is_ok() || !self.0.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn snapshot(locked: bool) -> OkResult {
    let save = locked.then_some(SaveState::Pending);
    OkResult::snapshot(&SnapshotInput {
        lifecycle: Lifecycle::Running,
        mode: Mode::Normal,
        server_name: "테스트 PC",
        service_addr: None,
        server_key_fingerprint: "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        server_cert: None,
        first_run: false,
        pairing: None,
        device_count: 0,
        connected_device_count: 0,
        devices_revision: 1,
        unsaved: UnsavedInput {
            revision: 1 + u64::from(locked),
            lock: LockInput {
                epoch: 1 + u64::from(locked),
                number: u64::from(locked),
                save,
            },
            revocations: Vec::new(),
            running: Vec::new(),
            saving_stopped: false,
            concerns: ShutdownConcerns::default(),
            store_closed: false,
            oldest_operation: None,
            oldest_read: None,
            exit_blockers: Vec::new(),
            store_closing_for: None,
        },
    })
}

/// Hello with snapshots, and LockNow, until the listener is dropped with the task.
async fn serve(mut listener: AdminListener, run: InstanceId, locked: Arc<AtomicBool>) {
    let seq = Arc::new(std::sync::atomic::AtomicU64::new(10));
    let next = move || SafeU64::new(seq.fetch_add(1, Ordering::SeqCst)).unwrap();
    while let Ok(pending) = listener.accept().await {
        let (locked, next) = (locked.clone(), next.clone());
        tokio::spawn(async move {
            let Ok(first) = pending.verify_after_first_read().await else {
                return;
            };
            match first.frame() {
                Ok(FirstFrame::LockNow(lock)) => {
                    let reply = FirstReply::LockApplied(LockAppliedFrame {
                        request_id: lock.request_id,
                        instance_id: run,
                        seq: next(),
                        lock_epoch: LockEpoch::from_daemon(2),
                        connections_cut: 0,
                        persistence: FrozenPersistence::Pending,
                    });
                    locked.store(true, Ordering::SeqCst);
                    let _ = first.reply_as(run, &reply).await;
                }
                Ok(FirstFrame::Hello(_)) => {
                    let hello = HelloOk {
                        protocol: ProtocolVersion::V1,
                        daemon_version: Version::new("0.1.0").unwrap(),
                        instance_id: run,
                        bridge_id: BridgeId::parse("11111111-2222-4333-8444-555555555555").unwrap(),
                        seq: next(),
                    };
                    let Ok(mut s) = first.start_session(hello).await else {
                        return;
                    };
                    while let Ok(Some(request)) = s.next_request().await {
                        let Command::Snapshot(_) = request.cmd else {
                            return;
                        };
                        let state = snapshot(locked.load(Ordering::SeqCst));
                        if s.reply(next(), CommandResult::Ok(state)).await.is_err() {
                            return;
                        }
                    }
                }
                Ok(_) | Err(_) => {}
            }
        });
    }
}

async fn cli(cmd: Cmd, target: &AdminTarget, log: &StateLog) -> (Code, String) {
    let mut out = Out(Vec::new());
    let mut ctx = Ctx {
        target,
        log,
        console: &mut out,
    };
    let code = run(&cmd, &mut ctx).await;
    (code, out.0.join("\n"))
}

#[tokio::test]
async fn status_then_lock_then_status() {
    let pipe = PipeDir::new();
    let process = check_current_process().unwrap();
    let dir = pipe.0.clone();
    let listener = tokio::task::spawn_blocking(move || AdminListener::bind(&dir, &process))
        .await
        .unwrap()
        .unwrap();
    let run_id = InstanceId::parse("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee").unwrap();
    let locked = Arc::new(AtomicBool::new(false));
    let server = tokio::spawn(serve(listener, run_id, locked.clone()));
    let target = AdminTarget::for_existing_dir(&pipe.0, &check_current_process().unwrap()).unwrap();
    let log = StateLog::new();
    let within = |f| tokio::time::timeout(Duration::from_secs(30), f);

    let (code, text) = within(cli(Cmd::Status, &target, &log)).await.unwrap();
    assert_eq!(code, Code::Done, "{text}");
    assert!(text.contains("차단: 해제 상태"), "{text}");
    assert!(text.contains("종료 단계: 실행 중"), "{text}");

    // LockNow needs no session and no console.
    let (code, text) = within(cli(Cmd::Lock, &target, &log)).await.unwrap();
    assert_eq!(code, Code::AppliedUnsaved, "{text}");
    assert!(text.contains("■ 차단됨"), "{text}");
    assert!(locked.load(Ordering::SeqCst));

    let (code, text) = within(cli(Cmd::Status, &target, &log)).await.unwrap();
    assert_eq!(code, Code::Done, "{text}");
    assert!(text.contains("■ 차단됨 (#1)"), "{text}");
    assert!(text.contains("저장 중"), "{text}");

    // A risky command from a pipe sends nothing and doesn't even connect.
    let (code, _) = within(cli(Cmd::Unlock { number: 1 }, &target, &log))
        .await
        .unwrap();
    assert_eq!(code, Code::Usage);
    assert!(locked.load(Ordering::SeqCst));

    server.abort();
    let _ = server.await;
    drop(target);
    // The listener closes the folder from its own threads: wait without blocking the runtime.
    for _ in 0..100 {
        if std::fs::remove_dir_all(&pipe.0).is_ok() || !pipe.0.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!pipe.0.exists(), "the pipe folder is still there");
}
