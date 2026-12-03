//! `agettalk-bridge recover` through [`run`], with real stores, real DPAPI and the real registry
//! (a [`TestRoot`] each). Input and Ctrl-C are injected; a real console cannot be tested here.
//! Every path is checked for its exit code, its text, and that nothing listens on the configured
//! ports while it waits for the owner and afterwards.

use std::io::Cursor;
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};

use bridge_storage::test_support::{TestRoot, plant_record, save_record};

use super::*;

/// Two loopback ports that were free a moment ago. `recover` is configured with them, and must
/// never bind them.
fn free_ports() -> [SocketAddr; 2] {
    let a = TcpListener::bind("127.0.0.1:0").unwrap();
    let b = TcpListener::bind("127.0.0.1:0").unwrap();
    [a.local_addr().unwrap(), b.local_addr().unwrap()]
}

/// Nothing listens on either port: both can be bound, and are released again at once.
#[track_caller]
fn nobody_listens(ports: &[SocketAddr; 2]) {
    for port in ports {
        let bound = TcpListener::bind(port);
        assert!(bound.is_ok(), "something listens on {port}: {bound:?}");
    }
}

fn config(root: &TestRoot, data: std::path::PathBuf, ports: [SocketAddr; 2]) -> BridgeConfig {
    BridgeConfig {
        data_dir: Some(data),
        record_root: Some(root.record_root()),
        service_addr: ports[0],
        pairing_addr: ports[1],
        ..BridgeConfig::default()
    }
}

/// What the owner does when asked.
#[derive(Clone)]
enum Answer {
    /// Types this line (already without its line ending).
    Line(String),
    /// Ends the input.
    End,
    /// Presses Ctrl-C while the question waits.
    CtrlC,
    /// Presses Ctrl-C while the directory is inspected, before the question.
    CtrlCEarly,
}

struct Ran {
    code: u8,
    out: String,
    err: String,
    /// Whether the question was asked, and nothing listened on the ports then.
    asked: bool,
}

/// Run `recover` once, as the owner would, with `answer` to its question.
async fn recover(config: BridgeConfig, answer: Answer) -> Ran {
    let ports = [config.service_addr, config.pairing_addr];
    let (interrupt, interrupts) = mpsc::channel(4);
    if matches!(answer, Answer::CtrlCEarly) {
        interrupt.send(()).await.unwrap();
    }
    let asked = Arc::new(Mutex::new(false));
    let read: ReadLine = {
        let asked = asked.clone();
        let interrupt = interrupt.clone();
        let answer = answer.clone();
        Box::new(move || {
            // While the question waits for the owner, nothing may listen.
            nobody_listens(&ports);
            *asked.lock().unwrap() = true;
            let (tx, rx) = oneshot::channel();
            match answer {
                Answer::Line(line) => drop(tx.send(Some(line))),
                Answer::End => drop(tx.send(None)),
                Answer::CtrlC => {
                    interrupt.try_send(()).unwrap();
                    // The line never comes.
                    std::mem::forget(tx);
                }
                Answer::CtrlCEarly => panic!("asked after an early Ctrl-C"),
            }
            rx
        })
    };
    let (out, err) = (
        Arc::new(Mutex::new(String::new())),
        Arc::new(Mutex::new(String::new())),
    );
    let (o, e) = (out.clone(), err.clone());
    let code = run(
        config,
        true,
        interrupts,
        read,
        move |t| *o.lock().unwrap() += &format!("{t}\n"),
        move |t| *e.lock().unwrap() += &format!("{t}\n"),
    )
    .await;
    nobody_listens(&ports);
    let asked = *asked.lock().unwrap();
    let out = out.lock().unwrap().clone();
    let err = err.lock().unwrap().clone();
    Ran {
        code,
        out,
        err,
        asked,
    }
}

/// A store with one saved change after its first run (the emergency lock), so it is past
/// generation 1. Opens the network only here, before `recover` runs, on ports of its own.
async fn store(root: &TestRoot, data: std::path::PathBuf) {
    let c = config(root, data, ["127.0.0.1:0".parse().unwrap(); 2]);
    let h = Bridge::start(c).await.unwrap();
    h.lock_now().saved().await.unwrap();
    h.shutdown().await;
}

/// The data directory, moved away whole, as the owner must before `FORGET`.
fn move_away(data: &std::path::Path) -> std::path::PathBuf {
    let moved = data.with_extension("moved");
    std::fs::rename(data, &moved).unwrap();
    moved
}

/// The header comes first on every path that opened anything, and every path says that the
/// network stays off.
#[track_caller]
fn check_header(ran: &Ran) {
    assert!(ran.out.starts_with("RECOVER: "), "{}", ran.out);
    assert!(ran.out.contains("never opens the network"), "{}", ran.out);
    assert!(ran.out.contains("SQLite may roll back"), "{}", ran.out);
}

// ------------------------------------------------------------------ console and confirmation

/// Not a console: refused before anything is opened, so not even the data directory is created.
#[tokio::test]
async fn without_a_console_nothing_is_opened() {
    let root = TestRoot::new();
    let ports = free_ports();
    let (_interrupt, interrupts) = mpsc::channel(4);
    let read: ReadLine = Box::new(|| panic!("asked without a console"));
    let mut err = String::new();
    let code = run(
        config(&root, root.data(), ports),
        false,
        interrupts,
        read,
        |t| panic!("said {t}"),
        |t| err += &t,
    )
    .await;
    assert_eq!(code, crate::exit::USAGE);
    assert!(err.contains("interactive console"), "{err}");
    assert!(!root.data().exists(), "recover created the data directory");
    nobody_listens(&ports);
}

#[test]
fn a_confirmation_is_one_exact_line() {
    let read = |bytes: &[u8]| read_confirmation(Cursor::new(bytes.to_vec()));
    assert_eq!(
        read(b"FORGET 0a1b2c3d\r\n").as_deref(),
        Some("FORGET 0a1b2c3d")
    );
    assert_eq!(
        read(b"FORGET 0a1b2c3d\n").as_deref(),
        Some("FORGET 0a1b2c3d")
    );
    // Nothing is trimmed, and the case is kept. Only the one line ending goes.
    assert_eq!(read(b" FORGET x \r\n").as_deref(), Some(" FORGET x "));
    assert_eq!(read(b"forget x\n").as_deref(), Some("forget x"));
    assert_eq!(read(b"FORGET x\r\r\n").as_deref(), Some("FORGET x\r"));
    assert_eq!(read(b"\n").as_deref(), Some(""));
    // The end of input, also after text, is no confirmation.
    assert_eq!(read(b""), None);
    assert_eq!(read(b"FORGET 0a1b2c3d"), None);
    // At most MAX_LINE bytes.
    let long = |n: usize| [vec![b'x'; n], b"\r\n".to_vec()].concat();
    assert_eq!(read(&long(MAX_LINE)).map(|l| l.len()), Some(MAX_LINE));
    assert_eq!(read(&long(MAX_LINE + 1)), None);
    assert_eq!(read(&[vec![b'x'; 10_000], b"\n".to_vec()].concat()), None);
    // Not UTF-8.
    assert_eq!(read(b"FORGET \xff\n"), None);
}

/// Typed-ahead lines: the discard runs first, and the input is opened and read only after it
/// succeeded. If it fails, nothing is read and the answer is no confirmation. (Whether
/// `FlushConsoleInputBuffer` really empties a console cannot be tested without one.)
#[tokio::test]
async fn earlier_input_is_discarded_before_the_answer_is_read() {
    for discarded in [true, false] {
        let log = Arc::new(Mutex::new(Vec::new()));
        let (l1, l2) = (log.clone(), log.clone());
        let line = read_line_after(
            move || {
                l1.lock().unwrap().push("discard");
                discarded
            },
            move || {
                l2.lock().unwrap().push("open");
                Cursor::new(b"FORGET 0a1b2c3d\r\n".to_vec())
            },
        )
        .await
        .unwrap();
        let log = log.lock().unwrap().clone();
        if discarded {
            assert_eq!(line.as_deref(), Some("FORGET 0a1b2c3d"));
            assert_eq!(log, ["discard", "open"]);
        } else {
            assert_eq!(line, None);
            assert_eq!(log, ["discard"]);
        }
    }
}

/// The real call, on handles that are no console input: it fails, so `recover` would read
/// nothing. The production path calls it with the standard input handle, which is not done here:
/// in a console that would throw away what the person running the tests typed.
#[cfg(windows)]
#[test]
fn discarding_fails_without_a_console_input() {
    use std::os::windows::io::AsRawHandle;
    let file = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
    assert!(!discard_console_input(file.as_raw_handle()));
    assert!(!discard_console_input(std::ptr::null_mut()));
    // INVALID_HANDLE_VALUE
    assert!(!discard_console_input(std::ptr::without_provenance_mut(
        usize::MAX
    )));
}

// ------------------------------------------------------------------ every path of the table

/// Nothing to recover: an empty directory (no store is created), and a store that matches.
#[tokio::test]
async fn nothing_to_recover_changes_nothing() {
    let root = TestRoot::new();
    let ports = free_ports();
    let ran = recover(config(&root, root.data(), ports), Answer::End).await;
    check_header(&ran);
    assert_eq!(ran.code, crate::exit::NOTHING_TO_DO, "{}", ran.out);
    assert!(!ran.asked);
    assert!(ran.out.contains("NOTHING TO RECOVER"), "{}", ran.out);
    assert!(ran.out.contains("created no store"), "{}", ran.out);
    let names: Vec<_> = std::fs::read_dir(root.data())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["bridge.lock"]);

    store(&root, root.data()).await;
    let before = save_record(&root.data(), &root.record_root());
    let ran = recover(config(&root, root.data(), ports), Answer::End).await;
    assert_eq!(ran.code, crate::exit::NOTHING_TO_DO, "{}", ran.out);
    assert!(
        ran.out.contains("matches its rollback record"),
        "{}",
        ran.out
    );
    assert!(ran.out.contains("emergency lock on"), "{}", ran.out);
    assert!(!ran.out.contains("FORGET"), "{}", ran.out);
    assert_eq!(save_record(&root.data(), &root.record_root()), before);
}

/// Reviews: the newest copy only (a copy at another path), and FORGET only (an unreadable
/// record). Neither asks anything, and neither offers to accept the store.
#[tokio::test]
async fn a_review_only_explains() {
    let root = TestRoot::new();
    let ports = free_ports();
    store(&root, root.data()).await;
    let copy = root.join("copy");
    std::fs::create_dir(&copy).unwrap();
    let marker = "initialized";
    std::fs::copy(root.data().join(marker), copy.join(marker)).unwrap();
    copy_dir(&root.data().join("store"), &copy.join("store"));
    let ran = recover(config(&root, copy, ports), Answer::End).await;
    check_header(&ran);
    assert_eq!(ran.code, crate::exit::REVIEW_REQUIRED, "{}", ran.out);
    assert!(!ran.asked);
    for part in [
        "AN OWNER'S REVIEW IS REQUIRED",
        "Put the newest copy back",
        "move the whole data directory",
        "EVERY PHONE MUST BE PAIRED AGAIN",
        "Nothing was changed",
    ] {
        assert!(ran.out.contains(part), "{part}: {}", ran.out);
    }
    assert!(!ran.out.contains("REVOKE ALL"), "{}", ran.out);

    for slot in [0, 1] {
        plant_record(&root.data(), &root.record_root(), slot, b"torn");
    }
    let before = save_record(&root.data(), &root.record_root());
    let ran = recover(config(&root, root.data(), ports), Answer::End).await;
    assert_eq!(ran.code, crate::exit::REVIEW_REQUIRED, "{}", ran.out);
    assert!(
        ran.out.contains("No copy can pass this check"),
        "{}",
        ran.out
    );
    assert!(
        !ran.out.contains("1. Put the newest copy back"),
        "{}",
        ran.out
    );
    assert!(ran.out.contains("value A: damaged"), "{}", ran.out);
    assert_eq!(save_record(&root.data(), &root.record_root()), before);
}

/// A refusal: the same error as a start, and the advice to install the newest Bridge for a record
/// that a newer version may have written. Never to delete it.
#[tokio::test]
async fn a_refusal_shows_the_start_error() {
    let root = TestRoot::new();
    let ports = free_ports();
    store(&root, root.data()).await;
    plant_record(&root.data(), &root.record_root(), 0, b"AGTREC02 newer");
    let before = save_record(&root.data(), &root.record_root());
    let ran = recover(config(&root, root.data(), ports), Answer::End).await;
    assert_eq!(ran.code, crate::exit::FAILED, "{}", ran.out);
    assert!(ran.out.contains("CANNOT START"), "{}", ran.out);
    assert!(
        ran.out.contains("install the newest AGETTALK Bridge"),
        "{}",
        ran.out
    );
    assert!(ran.out.contains("Do not delete"), "{}", ran.out);
    assert!(!ran.out.contains("FORGET "), "{}", ran.out);
    assert_eq!(save_record(&root.data(), &root.record_root()), before);
}

/// A running Bridge holds the lock: `recover` says so and changes nothing.
#[tokio::test]
async fn a_running_bridge_is_never_touched() {
    let root = TestRoot::new();
    let ports = free_ports();
    let c = config(&root, root.data(), ["127.0.0.1:0".parse().unwrap(); 2]);
    let running = Bridge::start(c).await.unwrap();
    let ran = recover(config(&root, root.data(), ports), Answer::End).await;
    assert_eq!(ran.code, crate::exit::FAILED, "{}", ran.out);
    assert!(ran.err.contains("already using"), "{}", ran.err);
    assert!(
        ran.out.contains("Stop the Bridge that is running"),
        "{}",
        ran.out
    );
    running.shutdown().await;
}

// ------------------------------------------------------------------ FORGET

/// The store was moved away: FORGET is offered, with what it deletes and what that means. Only the
/// exact line deletes the record; anything else, the end of input and Ctrl-C (before or during
/// the question) end with 8 and change nothing. Afterwards the old folder is still refused.
#[tokio::test]
async fn forget_needs_the_exact_line_from_the_console() {
    let root = TestRoot::new();
    let ports = free_ports();
    store(&root, root.data()).await;
    let moved = move_away(&root.data());
    let before = save_record(&root.path().join("data"), &root.record_root());
    assert!(!before.is_empty());
    let ran = recover(config(&root, root.data(), ports), Answer::End).await;
    check_header(&ran);
    let code = ran
        .out
        .lines()
        .find_map(|l| l.strip_prefix("  FORGET "))
        .map(|hex| format!("FORGET {hex}"))
        .unwrap_or_else(|| panic!("no code in {}", ran.out));
    for part in [
        "THE STORE OF THIS DATA DIRECTORY WAS REMOVED",
        "Put the newest copy back",
        "exactly the two values A and B",
        "no file, no folder",
        "not the Windows (DPAPI) keys",
        "EVERY PHONE MUST BE PAIRED AGAIN",
        "must already have been moved away",
        "type exactly this line",
    ] {
        assert!(ran.out.contains(part), "{part}: {}", ran.out);
    }
    let hex = &code["FORGET ".len()..];
    let mut wrong = vec![
        Answer::End,
        Answer::CtrlC,
        Answer::CtrlCEarly,
        Answer::Line(String::new()),
        Answer::Line(format!("{code} ")),
        Answer::Line(format!(" {code}")),
        Answer::Line(format!("{code}\r")),
        Answer::Line(code.to_lowercase()),
        Answer::Line(format!("FORGET  {hex}")),
        Answer::Line(format!("REVOKE ALL {hex}")),
    ];
    if hex.bytes().any(|b| b.is_ascii_alphabetic()) {
        wrong.push(Answer::Line(format!("FORGET {}", hex.to_uppercase())));
    }
    for answer in wrong {
        let ran = recover(config(&root, root.data(), ports), answer).await;
        assert_eq!(ran.code, crate::exit::NOT_CONFIRMED, "{}", ran.out);
        assert!(
            ran.out.ends_with(&format!("{NOT_CONFIRMED}\n")),
            "{}",
            ran.out
        );
        assert_eq!(save_record(&root.data(), &root.record_root()), before);
    }
    let ran = recover(
        config(&root, root.data(), ports),
        Answer::Line(code.clone()),
    )
    .await;
    assert!(ran.asked);
    assert_eq!(ran.code, crate::exit::OK, "{}", ran.out);
    assert!(ran.out.contains("FORGET FINISHED"), "{}", ran.out);
    assert!(save_record(&root.data(), &root.record_root()).is_empty());
    // Nothing else: the moved folder is as it was, and the data directory has only its lock.
    assert!(moved.join("store").join("bridge.db").exists());
    let names: Vec<_> = std::fs::read_dir(root.data())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["bridge.lock"]);
    // Again: nothing left to forget.
    let ran = recover(config(&root, root.data(), ports), Answer::Line(code)).await;
    assert_eq!(ran.code, crate::exit::NOTHING_TO_DO, "{}", ran.out);
    assert!(!ran.asked);

    // The old folder put back is refused by a start, and `recover` only explains.
    std::fs::remove_dir_all(root.data()).unwrap();
    std::fs::rename(&moved, root.data()).unwrap();
    let start = Bridge::start(config(
        &root,
        root.data(),
        ["127.0.0.1:0".parse().unwrap(); 2],
    ))
    .await;
    let e = start
        .err()
        .expect("an old store after FORGET must be refused");
    assert!(
        e.to_string().contains("AN OWNER'S REVIEW IS REQUIRED"),
        "{e}"
    );
    let ran = recover(config(&root, root.data(), ports), Answer::End).await;
    assert_eq!(ran.code, crate::exit::REVIEW_REQUIRED, "{}", ran.out);
}

/// FORGET refuses values that changed between the question and the answer, and says that it is
/// not finished.
#[tokio::test]
async fn forget_refuses_a_record_that_changed_meanwhile() {
    let root = TestRoot::new();
    let ports = free_ports();
    store(&root, root.data()).await;
    let _moved = move_away(&root.data());
    let saved = save_record(&root.path().join("data"), &root.record_root());
    let ran = recover(config(&root, root.data(), ports), Answer::End).await;
    let code = ran
        .out
        .lines()
        .find_map(|l| l.strip_prefix("  FORGET "))
        .map(|hex| format!("FORGET {hex}"))
        .unwrap();
    // The answer changes the record before it is returned, as another program could.
    let (data, record_root) = (root.data(), root.record_root());
    let (interrupt, interrupts) = mpsc::channel(4);
    let read: ReadLine = Box::new(move || {
        let other = saved.slot(1).unwrap().to_vec();
        plant_record(&data, &record_root, 0, &other);
        let (tx, rx) = oneshot::channel();
        tx.send(Some(code)).unwrap();
        rx
    });
    let mut out = String::new();
    let got = run(
        config(&root, root.data(), ports),
        true,
        interrupts,
        read,
        |t| out += &format!("{t}\n"),
        |_| {},
    )
    .await;
    drop(interrupt);
    assert_eq!(got, crate::exit::NOT_FINISHED, "{out}");
    assert!(out.contains("FORGET IS NOT FINISHED"), "{out}");
    assert!(out.contains("Nothing was deleted"), "{out}");
    assert!(!save_record(&root.data(), &root.record_root()).is_empty());
}

/// Ctrl-C once the right line was read (when `recover` says that it checks the answer) changes
/// nothing: the record is deleted, and the run ends with 0.
#[tokio::test]
async fn ctrl_c_after_the_confirmation_is_ignored() {
    let root = TestRoot::new();
    let ports = free_ports();
    store(&root, root.data()).await;
    let _moved = move_away(&root.data());
    let ran = recover(config(&root, root.data(), ports), Answer::End).await;
    let code = ran
        .out
        .lines()
        .find_map(|l| l.strip_prefix("  FORGET "))
        .map(|hex| format!("FORGET {hex}"))
        .unwrap();
    let (interrupt, interrupts) = mpsc::channel(4);
    let read: ReadLine = Box::new(move || {
        let (tx, rx) = oneshot::channel();
        tx.send(Some(code)).unwrap();
        rx
    });
    let mut out = String::new();
    let mut pressed = false;
    let got = run(
        config(&root, root.data(), ports),
        true,
        interrupts,
        read,
        |t| {
            if t.starts_with("Checking the answer") {
                interrupt.try_send(()).unwrap();
                pressed = true;
            }
            out += &format!("{t}\n");
        },
        |_| {},
    )
    .await;
    assert!(pressed, "{out}");
    assert_eq!(got, crate::exit::OK, "{out}");
    assert!(out.contains("FORGET FINISHED"), "{out}");
    assert!(!out.contains(NOT_CONFIRMED), "{out}");
    assert!(save_record(&root.data(), &root.record_root()).is_empty());
    nobody_listens(&ports);
}

// ------------------------------------------------------------------ never the network

/// Only a scan of the text of `recover.rs` for names of network and start APIs. It proves
/// nothing about code that `recover` calls. The behaviour is checked by [`recover`], which every
/// test here uses: the configured ports are bound while the question waits and after every run.
#[test]
fn recover_source_names_no_network_api() {
    let src = include_str!("recover.rs");
    let code: String = src
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    for banned in [
        "TcpListener",
        "TcpStream",
        "UdpSocket",
        "bind(",
        "Bridge::start",
        "Bridge::open",
        "start_network",
        "start_pairing",
        "pairing_http",
        "server::",
        "service::",
        "StoreHandle",
    ] {
        assert!(!code.contains(banned), "recover.rs uses {banned}");
    }
}

fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let target = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &target);
        } else {
            std::fs::copy(e.path(), target).unwrap();
        }
    }
}
