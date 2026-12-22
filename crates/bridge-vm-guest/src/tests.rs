//! The dispatcher over an in-memory connection, with a fake session (no keystrokes, no shell).
//! Files and commands are real, in a folder under the repository's `.work\tmp` (on D:) that each
//! test deletes; only processes the tests start are ended.

use std::cell::{Cell, RefCell};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use bridge_vm::guest_proto::{
    self, ExecState, GuestErrorCode, GuestRequest, GuestResponse, MAX_REQUEST, Shell,
};
use sha2::{Digest, Sha256};

use crate::dispatch::{Guest, Then};
use crate::exec::{self, CodePage, Ring};
use crate::serve::{self, Conn, KNOWN_OPS};
use crate::stage::Stage;
use crate::sys::{Fault, System};
use crate::{fsops, ui, win};

// ---------------------------------------------------------------- harness

/// A test folder, deleted on drop.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(r"..\..\.work\tmp\guest-tests");
        let p = base.join(format!("{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        assert!(
            p.to_string_lossy().to_ascii_uppercase().starts_with("D:"),
            "{p:?}"
        );
        Dir(p)
    }

    fn path(&self, rel: &str) -> String {
        self.0.join(rel).to_string_lossy().into_owned()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct Session {
    secure: Cell<bool>,
    typed: RefCell<Vec<String>>,
    opened: RefCell<Vec<String>>,
}

struct FakeSystem(Rc<Session>);

impl System for FakeSystem {
    fn elevated(&self) -> bool {
        true
    }
    fn secure_desktop(&self) -> bool {
        self.0.secure.get()
    }
    fn type_text(&mut self, text: &str) -> Result<u32, Fault> {
        self.0.typed.borrow_mut().push(text.to_owned());
        Ok(u32::try_from(text.chars().count()).unwrap())
    }
    fn open(&mut self, target: &str) -> Result<(), Fault> {
        self.0.opened.borrow_mut().push(target.to_owned());
        Ok(())
    }
}

struct Mem {
    input: Cursor<Vec<u8>>,
    output: Vec<u8>,
    deadlines: usize,
}

impl Read for Mem {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.input.read(buf)
    }
}

impl Write for Mem {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.output.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Conn for Mem {
    fn set_deadline(&mut self, _at: Instant) {
        self.deadlines += 1;
    }
}

fn frame(body: &[u8]) -> Vec<u8> {
    let mut f = u32::try_from(body.len()).unwrap().to_le_bytes().to_vec();
    f.extend_from_slice(body);
    f
}

struct T {
    guest: Guest,
    session: Rc<Session>,
    dir: Dir,
}

impl T {
    fn new(name: &str) -> T {
        let dir = Dir::new(name);
        let exe = dir.0.join("agettalk-vm-guest.exe");
        std::fs::write(&exe, b"MZ old program").unwrap();
        let session = Rc::new(Session::default());
        let guest = Guest::new(
            Box::new(FakeSystem(session.clone())),
            Box::new(ui::NotYet),
            Stage::for_exe(&exe),
        );
        T {
            guest,
            session,
            dir,
        }
    }

    /// Sends raw bytes as the connection's input: the answer (if any) and what follows.
    fn raw(&mut self, input: Vec<u8>) -> (Option<GuestResponse>, Option<Then>) {
        let mut conn = Mem {
            input: Cursor::new(input),
            output: Vec::new(),
            deadlines: 0,
        };
        let then = serve::serve_one(&mut conn, &mut self.guest);
        if conn.output.is_empty() {
            return (None, then);
        }
        assert_eq!(conn.deadlines, 2, "one deadline to read, one to answer");
        let len = u32::from_le_bytes(conn.output[..4].try_into().unwrap()) as usize;
        assert_eq!(conn.output.len(), len + 4);
        let text = std::str::from_utf8(&conn.output[4..]).unwrap();
        // The host's own check of an answer.
        (Some(guest_proto::decode_response(text).unwrap()), then)
    }

    fn ask(&mut self, req: &GuestRequest) -> GuestResponse {
        let body = guest_proto::encode_request(req).unwrap();
        self.raw(frame(body.as_bytes())).0.unwrap()
    }

    fn ask_json(&mut self, json: &str) -> GuestResponse {
        self.raw(frame(json.as_bytes())).0.unwrap()
    }

    fn exec(&mut self, req: &GuestRequest) -> ExecState {
        match self.ask(req) {
            GuestResponse::Exec(e) => e,
            other => panic!("{other:?}"),
        }
    }

    /// Reads a job until it has ended and its output is complete.
    fn finish(&mut self, mut st: ExecState) -> (ExecState, String) {
        let mut out = std::mem::take(&mut st.output);
        let until = Instant::now() + Duration::from_secs(30);
        while st.running || !st.output.is_empty() || out.is_empty() {
            if Instant::now() > until {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
            st = self.exec(&GuestRequest::ExecRead {
                job_id: st.job_id,
                since: st.next,
            });
            out.push_str(&st.output);
            if !st.running && st.output.is_empty() {
                break;
            }
        }
        (st, out)
    }
}

fn error_code(r: &GuestResponse) -> GuestErrorCode {
    match r {
        GuestResponse::Error { code, .. } => *code,
        other => panic!("not an error: {other:?}"),
    }
}

// ---------------------------------------------------------------- protocol

#[test]
fn hello_reports_version_hash_and_session() {
    let mut t = T::new("hello");
    let want = hex::encode(Sha256::digest(b"MZ old program"));
    match t.ask(&GuestRequest::Hello {}) {
        GuestResponse::Hello(h) => {
            assert_eq!(h.version, guest_proto::VERSION);
            assert_eq!(h.exe_sha256, want);
            assert!(h.elevated);
            assert!(!h.secure_desktop);
        }
        other => panic!("{other:?}"),
    }
    t.session.secure.set(true);
    assert!(matches!(
        t.ask(&GuestRequest::Hello {}),
        GuestResponse::Hello(h) if h.secure_desktop
    ));
}

#[test]
fn unreadable_requests_get_an_answer() {
    let mut t = T::new("bad");
    let r = t.ask_json("not json");
    assert_eq!(error_code(&r), GuestErrorCode::BadRequest);
    // An operation of a later protocol: unsupported, not bad.
    let r = t.ask_json(r#"{"op":"teleport"}"#);
    assert_eq!(error_code(&r), GuestErrorCode::Unsupported);
    // Unknown field, bad enum value, a value out of its limits.
    for j in [
        r#"{"op":"hello","x":1}"#,
        r#"{"op":"exec.start","command":"a","shell":"bash","waitMs":0}"#,
        r#"{"op":"type","text":""}"#,
        r#"{"op":"fs.read","path":"C:\\x","offset":0,"limit":0}"#,
        r#"{"op":"fs.op","kind":"move","path":"C:\\x"}"#,
    ] {
        assert_eq!(
            error_code(&t.ask_json(j)),
            GuestErrorCode::BadRequest,
            "{j}"
        );
    }
    // Too large: answered without reading the body.
    let mut big = u32::try_from(MAX_REQUEST + 1)
        .unwrap()
        .to_le_bytes()
        .to_vec();
    big.extend_from_slice(b"{}");
    let (r, then) = t.raw(big);
    assert_eq!(error_code(&r.unwrap()), GuestErrorCode::TooLarge);
    assert_eq!(then, None);
    // A connection that closes early: nothing to answer.
    assert_eq!(t.raw(Vec::new()).0, None);
    assert_eq!(t.raw(frame(b"{\"op\"")[..6].to_vec()).0, None);
}

#[test]
fn known_ops_match_the_protocol() {
    let reqs = [
        r#"{"op":"hello"}"#,
        r#"{"op":"type","text":"a"}"#,
        r#"{"op":"exec.start","command":"a","shell":"cmd","waitMs":0}"#,
        r#"{"op":"exec.read","jobId":1,"since":0}"#,
        r#"{"op":"exec.kill","jobId":1}"#,
        r#"{"op":"exec.killAll"}"#,
        r#"{"op":"open","target":"a"}"#,
        r#"{"op":"proc.list"}"#,
        r#"{"op":"proc.kill","pid":1}"#,
        r#"{"op":"fs.read","path":"a","offset":0,"limit":1}"#,
        r#"{"op":"fs.write","path":"a","content":"","append":false}"#,
        r#"{"op":"fs.edit","path":"a","old":"a","new":"","replaceAll":false}"#,
        r#"{"op":"fs.list","path":"a"}"#,
        r#"{"op":"fs.op","kind":"delete","path":"a"}"#,
        r#"{"op":"win.list"}"#,
        r#"{"op":"win.act","window":1,"action":"focus"}"#,
        r#"{"op":"ui.tree","window":1,"depth":1}"#,
        r#"{"op":"ui.act","window":1,"ref":"e1","action":"invoke"}"#,
        r#"{"op":"page.read","mode":"text"}"#,
        r#"{"op":"xfer.put","path":"a","offset":0,"data":""}"#,
        r#"{"op":"xfer.get","path":"a","offset":0,"limit":1}"#,
        r#"{"op":"stage.write","offset":0,"data":""}"#,
        r#"{"op":"stage.apply","sha256":"00"}"#,
        r#"{"op":"cred.fill","field":"password","sites":["https://a.example"],"value":"x"}"#,
    ];
    assert_eq!(reqs.len(), KNOWN_OPS.len());
    for (j, op) in reqs.iter().zip(KNOWN_OPS) {
        let _: GuestRequest = serde_json::from_str(j).unwrap_or_else(|e| panic!("{j}: {e}"));
        assert!(j.contains(&format!("\"{op}\"")), "{j}");
    }
}

#[test]
fn an_answer_too_large_becomes_an_error() {
    let big = GuestResponse::Exec(ExecState {
        job_id: 1,
        running: false,
        exit_code: None,
        output: "\u{1}".repeat(guest_proto::MAX_ANSWER / 4),
        next: 0,
        dropped: false,
    });
    let f = serve::answer_frame(&big);
    let r = guest_proto::decode_response(std::str::from_utf8(&f[4..]).unwrap()).unwrap();
    assert_eq!(error_code(&r), GuestErrorCode::TooLarge);
}

// ---------------------------------------------------------------- input, open, UI seam

#[test]
fn typing_needs_the_normal_desktop() {
    let mut t = T::new("type");
    let r = t.ask(&GuestRequest::Type {
        text: "한글 abc".into(),
    });
    assert_eq!(r, GuestResponse::Typed { chars: 6 });
    assert_eq!(*t.session.typed.borrow(), vec!["한글 abc".to_owned()]);
    t.session.secure.set(true);
    let r = t.ask(&GuestRequest::Type { text: "x".into() });
    assert_eq!(error_code(&r), GuestErrorCode::SecureDesktop);
    assert_eq!(t.session.typed.borrow().len(), 1, "nothing typed");

    assert_eq!(
        t.ask(&GuestRequest::Open {
            target: "https://example.com".into()
        }),
        GuestResponse::Done {}
    );
    assert_eq!(*t.session.opened.borrow(), vec!["https://example.com"]);
}

/// `cred.fill` goes to UI Automation only (its checks, then its typing), never to the session's
/// plain typing; with the secure desktop up it is refused before that. The value never comes
/// back in an answer.
#[test]
fn a_saved_login_is_never_typed_the_plain_way() {
    let mut t = T::new("credfill");
    let req = GuestRequest::CredFill {
        field: guest_proto::CredKind::Password,
        sites: vec!["https://accounts.google.com".into()],
        value: guest_proto::Secret::new("Pw-secret-1"),
    };
    // The test's UI seam answers `unsupported` (as a program without UI Automation would).
    let r = t.ask(&req);
    assert_eq!(error_code(&r), GuestErrorCode::Unsupported);
    t.session.secure.set(true);
    let r = t.ask(&req);
    assert_eq!(error_code(&r), GuestErrorCode::SecureDesktop);
    assert!(!format!("{r:?}").contains("Pw-secret-1"));
    assert!(t.session.typed.borrow().is_empty(), "never the plain typing");
    // Control characters (Tab, Enter would move on or send the form) are refused at the door.
    let r = t.ask_json(
        r#"{"op":"cred.fill","field":"username","sites":["https://a.example"],"value":"a\tb"}"#,
    );
    assert_eq!(error_code(&r), GuestErrorCode::BadRequest);
}

/// The key events of a saved login: every character as a Unicode key, never Enter or Tab.
#[test]
#[allow(unsafe_code)]
fn secret_events_are_unicode_keys_only() {
    use windows::Win32::UI::Input::KeyboardAndMouse::{KEYEVENTF_UNICODE, VIRTUAL_KEY};
    let ev = win::secret_events("aé가😀");
    assert_eq!(ev.len(), 4);
    // The emoji is two UTF-16 units: four events.
    assert_eq!(ev.iter().map(Vec::len).collect::<Vec<_>>(), vec![2, 2, 2, 4]);
    for e in ev.iter().flatten() {
        // SAFETY: the keyboard member is the one written.
        let ki = unsafe { e.Anonymous.ki };
        assert_eq!(ki.wVk, VIRTUAL_KEY(0));
        assert!(ki.dwFlags.contains(KEYEVENTF_UNICODE));
    }
}

/// A short `SendInput` is the secure desktop only when nothing at all went in; once part of the
/// text is typed it is `failed` (the Bridge must not type it again with the VM keyboard).
#[test]
fn a_short_send_is_the_secure_desktop_only_before_any_input() {
    use windows::Win32::UI::Input::KeyboardAndMouse::INPUT;
    // 40 characters: a batch of 32, then 8.
    let chars = win::key_events(&"a".repeat(40));
    let code = |send: &mut dyn FnMut(&[INPUT]) -> u32, secure: bool| {
        win::send_batches(&chars, send, || secure, Duration::ZERO).map_err(|f| f.code)
    };
    assert_eq!(code(&mut |_| 0, true), Err(GuestErrorCode::SecureDesktop));
    // Nothing went in, but the normal desktop shows.
    assert_eq!(code(&mut |_| 0, false), Err(GuestErrorCode::Failed));
    // Part of the first batch went in.
    assert_eq!(
        code(&mut |i| (i.len() / 2) as u32, true),
        Err(GuestErrorCode::Failed)
    );
    // The first batch went in, the second was blocked.
    let mut calls = 0;
    let mut second_blocked = |i: &[INPUT]| {
        calls += 1;
        if calls == 1 { i.len() as u32 } else { 0 }
    };
    assert_eq!(code(&mut second_blocked, true), Err(GuestErrorCode::Failed));
    // All of it.
    let mut sent = 0;
    assert_eq!(
        code(
            &mut |i| {
                sent += i.len();
                i.len() as u32
            },
            true
        ),
        Ok(())
    );
    assert_eq!(sent, 80, "a press and a release per character");
}

#[test]
fn unicode_key_events() {
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, VK_RETURN,
    };
    let ev = win::key_events("한\r\nb\t😀");
    assert_eq!(ev.len(), 5, "한, Enter, b, Tab, 😀");
    // SAFETY: test reads of the keyboard member the events were made with.
    #[allow(unsafe_code)]
    let ki = |i: usize, j: usize| unsafe { ev[i][j].Anonymous.ki };
    assert_eq!(ki(0, 0).wScan, 0xD55C);
    assert_eq!(ki(0, 0).dwFlags, KEYEVENTF_UNICODE);
    assert_eq!(ki(0, 1).dwFlags, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP);
    assert_eq!(ki(1, 0).wVk, VK_RETURN);
    assert_eq!(ev[1].len(), 2);
    assert_eq!(ev[4].len(), 4, "a surrogate pair is two units");
}

#[test]
fn ui_automation_is_not_supported_yet() {
    let mut t = T::new("ui");
    for j in [
        r#"{"op":"win.list"}"#,
        r#"{"op":"win.act","window":1,"action":"close"}"#,
        r#"{"op":"ui.tree","window":1,"depth":3}"#,
        r#"{"op":"ui.act","window":1,"ref":"e1","action":"setValue","value":"x"}"#,
        r#"{"op":"page.read","mode":"links"}"#,
    ] {
        match t.ask_json(j) {
            GuestResponse::Error { code, message } => {
                assert_eq!(code, GuestErrorCode::Unsupported, "{j}");
                assert_eq!(message, ui::NOT_YET);
            }
            other => panic!("{j}: {other:?}"),
        }
    }
}

// ---------------------------------------------------------------- files

#[test]
fn files_read_write_edit() {
    let mut t = T::new("fs");
    let p = t.dir.path(r"sub\deeper\a.txt");
    let w = t.ask(&GuestRequest::FsWrite {
        path: p.clone(),
        content: "한글 줄\nsecond\n".into(),
        append: false,
    });
    let len = "한글 줄\nsecond\n".len() as u64;
    assert_eq!(w, GuestResponse::Wrote { size: len });
    let w = t.ask(&GuestRequest::FsWrite {
        path: p.clone(),
        content: "third\n".into(),
        append: true,
    });
    assert_eq!(w, GuestResponse::Wrote { size: len + 6 });

    // A limit inside 글 (bytes 3..6): the cut moves back to the character's start.
    match t.ask(&GuestRequest::FsRead {
        path: p.clone(),
        offset: 0,
        limit: 4,
    }) {
        GuestResponse::File(f) => {
            assert_eq!(f.content, "한");
            assert_eq!(f.next, 3);
            assert!(!f.eof);
        }
        other => panic!("{other:?}"),
    }
    match t.ask(&GuestRequest::FsRead {
        path: p.clone(),
        offset: 3,
        limit: 1000,
    }) {
        GuestResponse::File(f) => {
            assert_eq!(f.content, "글 줄\nsecond\nthird\n");
            assert!(f.eof);
            assert_eq!(f.next, f.size);
        }
        other => panic!("{other:?}"),
    }

    // Edit: unique, not unique, replaceAll, missing.
    let edit = |old: &str, new: &str, all: bool| GuestRequest::FsEdit {
        path: p.clone(),
        old: old.into(),
        new: new.into(),
        replace_all: all,
    };
    assert_eq!(
        t.ask(&edit("second", "둘째", false)),
        GuestResponse::Edited { replacements: 1 }
    );
    assert_eq!(
        error_code(&t.ask(&edit("\n", "|", false))),
        GuestErrorCode::Conflict
    );
    assert_eq!(
        error_code(&t.ask(&edit("nope", "x", false))),
        GuestErrorCode::Conflict
    );
    assert_eq!(
        t.ask(&edit("\n", "|", true)),
        GuestResponse::Edited { replacements: 3 }
    );
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "한글 줄|둘째|third|");
    // Not UTF-8: refused, untouched.
    let bin = t.dir.path("bin.dat");
    std::fs::write(&bin, [0xC7u8, 0xD1, b'a']).unwrap();
    let r = t.ask(&GuestRequest::FsEdit {
        path: bin.clone(),
        old: "a".into(),
        new: "b".into(),
        replace_all: false,
    });
    assert_eq!(error_code(&r), GuestErrorCode::BadRequest);
    assert_eq!(std::fs::read(&bin).unwrap(), [0xC7, 0xD1, b'a']);

    let r = t.ask(&GuestRequest::FsRead {
        path: t.dir.path("missing.txt"),
        offset: 0,
        limit: 10,
    });
    assert_eq!(error_code(&r), GuestErrorCode::NotFound);
}

#[test]
fn files_list_and_ops() {
    let mut t = T::new("fsop");
    let base = t.dir.0.clone();
    let d = |r: &str| base.join(r).to_string_lossy().into_owned();
    std::fs::create_dir_all(d(r"src\inner")).unwrap();
    std::fs::write(d(r"src\one.txt"), "1").unwrap();
    std::fs::write(d(r"src\Two.TXT"), "22").unwrap();
    std::fs::write(d(r"src\three.md"), "333").unwrap();
    std::fs::write(d(r"src\inner\deep.txt"), "4").unwrap();

    match t.ask(&GuestRequest::FsList {
        path: d("src"),
        pattern: Some("*.txt".into()),
    }) {
        GuestResponse::Listing { entries, truncated } => {
            let names: Vec<_> = entries.iter().map(|e| e.name.as_str()).collect();
            assert_eq!(names, ["one.txt", "Two.TXT"]);
            assert_eq!(entries[1].size, 2);
            assert!(entries[0].modified_unix > 1_700_000_000);
            assert!(!truncated);
        }
        other => panic!("{other:?}"),
    }
    match t.ask(&GuestRequest::FsList {
        path: d("src"),
        pattern: None,
    }) {
        GuestResponse::Listing { entries, .. } => {
            assert_eq!(entries.len(), 4);
            assert!(
                entries
                    .iter()
                    .any(|e| e.name == "inner" && e.dir && e.size == 0)
            );
        }
        other => panic!("{other:?}"),
    }
    let r = t.ask(&GuestRequest::FsList {
        path: d("src"),
        pattern: Some(r"..\*".into()),
    });
    assert_eq!(error_code(&r), GuestErrorCode::BadRequest);

    let op = |kind, path: String, to: Option<String>| GuestRequest::FsOp { kind, path, to };
    use bridge_vm::guest_proto::FsOpKind::{Copy, Delete, Mkdir, Move};
    assert_eq!(
        t.ask(&op(Copy, d("src"), Some(d(r"copy\of\src")))),
        GuestResponse::Done {}
    );
    assert_eq!(
        std::fs::read_to_string(d(r"copy\of\src\inner\deep.txt")).unwrap(),
        "4"
    );
    assert_eq!(
        error_code(&t.ask(&op(Copy, d("src"), Some(d(r"copy\of\src"))))),
        GuestErrorCode::Exists
    );
    assert_eq!(
        t.ask(&op(Move, d(r"src\one.txt"), Some(d("moved.txt")))),
        GuestResponse::Done {}
    );
    assert!(!Path::new(&d(r"src\one.txt")).exists());
    assert_eq!(std::fs::read_to_string(d("moved.txt")).unwrap(), "1");
    assert_eq!(
        t.ask(&op(Mkdir, d(r"new\a\b"), None)),
        GuestResponse::Done {}
    );
    assert!(Path::new(&d(r"new\a\b")).is_dir());
    assert_eq!(t.ask(&op(Delete, d("copy"), None)), GuestResponse::Done {});
    assert!(!Path::new(&d("copy")).exists());
    assert_eq!(
        t.ask(&op(Delete, d("moved.txt"), None)),
        GuestResponse::Done {}
    );
    assert_eq!(
        error_code(&t.ask(&op(Delete, d("moved.txt"), None))),
        GuestErrorCode::NotFound
    );
}

#[test]
fn transfers_in_chunks() {
    let mut t = T::new("xfer");
    let p = t.dir.path(r"in\data.bin");
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let put = |offset, data: &[u8]| GuestRequest::XferPut {
        path: p.clone(),
        offset,
        data: b64(data),
    };
    assert_eq!(t.ask(&put(0, &[1, 2, 3])), GuestResponse::Wrote { size: 3 });
    assert_eq!(t.ask(&put(3, &[4, 5])), GuestResponse::Wrote { size: 5 });
    assert_eq!(error_code(&t.ask(&put(4, &[9]))), GuestErrorCode::Conflict);
    assert_eq!(
        t.ask(&put(0, &[7])),
        GuestResponse::Wrote { size: 1 },
        "offset 0 starts again"
    );
    assert_eq!(
        t.ask(&put(1, &[8, 9, 10])),
        GuestResponse::Wrote { size: 4 }
    );
    match t.ask(&GuestRequest::XferGet {
        path: p.clone(),
        offset: 1,
        limit: 2,
    }) {
        GuestResponse::Chunk(c) => {
            assert_eq!(c.data, b64(&[8, 9]));
            assert_eq!(c.size, 4);
            assert!(!c.eof);
        }
        other => panic!("{other:?}"),
    }
    match t.ask(&GuestRequest::XferGet {
        path: p.clone(),
        offset: 3,
        limit: 100,
    }) {
        GuestResponse::Chunk(c) => {
            assert_eq!(c.data, b64(&[10]));
            assert!(c.eof);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn helpers() {
    assert!(fsops::wildcard("*.txt", "A.TXT"));
    assert!(fsops::wildcard("a?c*", "abcdef"));
    assert!(fsops::wildcard("*", ""));
    assert!(fsops::wildcard("*a*b", "xxaxxb"));
    assert!(!fsops::wildcard("*.txt", "a.txt.bak"));
    assert!(!fsops::wildcard("a?", "a"));
    assert!(fsops::wildcard("한*", "한글.txt"));

    let k = "a한".as_bytes(); // 61 ED 95 9C
    assert_eq!(fsops::utf8_cut(k), 4);
    assert_eq!(fsops::utf8_cut(&k[..3]), 1);
    assert_eq!(fsops::utf8_cut(&k[..2]), 1);
    assert_eq!(
        fsops::utf8_cut(&k[1..3]),
        2,
        "nothing would be left: no cut"
    );
    assert_eq!(fsops::utf8_cut(b""), 0);

    let mut s = String::new();
    for a in [
        "plain",
        "with space",
        "q\"uote",
        r"tail\",
        r"a\\b",
        "",
        r"c d\",
    ] {
        s.push(' ');
        exec::quote_arg(a, &mut s);
    }
    assert_eq!(s, r#" plain "with space" "q\"uote" tail\ a\\b "" "c d\\""#);
}

// ---------------------------------------------------------------- exec

struct Fake949;

impl CodePage for Fake949 {
    fn decode(&self, b: &[u8]) -> String {
        format!("<{}>", b.len())
    }
    fn complete_len(&self, b: &[u8]) -> usize {
        b.len() - usize::from(b.last().is_some_and(|&x| x >= 0x81))
    }
}

#[test]
fn ring_and_decoding() {
    let mut r = Ring::default();
    r.push(b"abc");
    assert_eq!(r.from(1, 10), (1, b"bc".to_vec(), false));
    assert_eq!(r.from(9, 10), (3, Vec::new(), false));
    r.push(&vec![b'x'; exec::RING]);
    assert_eq!(r.total(), exec::RING as u64 + 3);
    let (from, bytes, dropped) = r.from(0, 4);
    assert_eq!((from, bytes.len(), dropped), (3, 4, true));

    // UTF-8, a character cut at the end (kept for later unless complete), other bytes.
    let k = "가".as_bytes();
    assert_eq!(exec::decode(k, false, &Fake949), ("가".into(), 3));
    assert_eq!(exec::decode(&k[..2], false, &Fake949), (String::new(), 0));
    assert_eq!(
        exec::decode(&k[..2], true, &Fake949),
        ("\u{FFFD}".into(), 2)
    );
    assert_eq!(
        exec::decode(&[b'a', 0xC7, 0xD1, 0xB1], false, &Fake949),
        ("<3>".into(), 3)
    );
    assert_eq!(
        exec::decode(&[b'a', 0xC7, 0xD1, 0xB1], true, &Fake949),
        ("<4>".into(), 4)
    );

    // The real OEM code page of this PC (949 on a Korean Windows).
    let oem = win::process::OemCodePage::current();
    if oem.0 == 949 {
        let b = [0xC7, 0xD1, 0xB1, 0xDB]; // 한글
        assert_eq!(oem.decode(&b), "한글");
        assert_eq!(oem.complete_len(&b[..3]), 2);
        assert_eq!(exec::decode(&b, true, &oem), ("한글".into(), 4));
    }
}

#[test]
fn text_from_fits_the_answer() {
    struct Grow;
    impl CodePage for Grow {
        fn decode(&self, b: &[u8]) -> String {
            "가".repeat(b.len()) // 3 bytes of text per byte
        }
        fn complete_len(&self, b: &[u8]) -> usize {
            b.len()
        }
    }
    let mut r = Ring::default();
    r.push(&vec![0xFFu8; 200 * 1024]);
    let (text, next, _) = exec::text_from(&r, 0, true, &Grow);
    assert!(text.len() <= guest_proto::MAX_EXEC_OUTPUT);
    assert_eq!(next, (text.len() / 3) as u64);
    assert!(next > 50 * 1024);
}

#[test]
fn exec_shells_print_korean() {
    let mut t = T::new("exec");
    let st = t.exec(&GuestRequest::ExecStart {
        command: "echo 한글 cmd& exit /b 3".into(),
        shell: Shell::Cmd,
        args: vec![],
        cwd: Some(t.dir.path("")),
        wait_ms: 5000,
    });
    let (st, out) = t.finish(st);
    assert!(out.contains("한글 cmd"), "{out:?}");
    assert_eq!(st.exit_code, Some(3));
    assert!(!st.running);

    let st = t.exec(&GuestRequest::ExecStart {
        command: "Write-Output '한글 ps'; (Get-Location).Path; exit 5".into(),
        shell: Shell::Powershell,
        args: vec![],
        cwd: Some(t.dir.path("")),
        wait_ms: 6000,
    });
    let (st, out) = t.finish(st);
    assert!(out.contains("한글 ps"), "{out:?}");
    assert!(out.contains("guest-tests"), "cwd: {out:?}");
    assert!(!out.contains(exec::PS_COMMAND_VAR));
    assert_eq!(st.exit_code, Some(5));

    // The command's variable is gone from its environment.
    let st = t.exec(&GuestRequest::ExecStart {
        command: "\"[$env:AGETTALK_GUEST_COMMAND]\"".into(),
        shell: Shell::Powershell,
        args: vec![],
        cwd: None,
        wait_ms: 6000,
    });
    let (_, out) = t.finish(st);
    assert_eq!(out.trim(), "[]");

    // A program with arguments (no shell).
    let cmd = format!(r"{}\cmd.exe", win::process::system_dir().unwrap());
    let st = t.exec(&GuestRequest::ExecStart {
        command: cmd,
        shell: Shell::None,
        args: vec!["/c".into(), "echo".into(), "two words".into()],
        cwd: None,
        wait_ms: 5000,
    });
    let (st, out) = t.finish(st);
    assert!(out.contains("\"two words\""), "{out:?}");
    assert_eq!(st.exit_code, Some(0));

    let r = t.ask(&GuestRequest::ExecStart {
        command: "dir".into(),
        shell: Shell::Cmd,
        args: vec!["x".into()],
        cwd: None,
        wait_ms: 0,
    });
    assert_eq!(error_code(&r), GuestErrorCode::BadRequest);
    let r = t.ask(&GuestRequest::ExecStart {
        command: "dir".into(),
        shell: Shell::Cmd,
        args: vec![],
        cwd: Some(t.dir.path("no-such-folder")),
        wait_ms: 0,
    });
    assert_eq!(error_code(&r), GuestErrorCode::NotFound);
    let r = t.ask(&GuestRequest::ExecStart {
        command: "agettalk-no-such-program-xyz".into(),
        shell: Shell::None,
        args: vec![],
        cwd: None,
        wait_ms: 0,
    });
    assert_eq!(error_code(&r), GuestErrorCode::NotFound);
    let r = t.ask(&GuestRequest::ExecRead {
        job_id: 999,
        since: 0,
    });
    assert_eq!(error_code(&r), GuestErrorCode::NotFound);
}

fn long_job(t: &mut T) -> ExecState {
    t.exec(&GuestRequest::ExecStart {
        command: "ping -n 30 127.0.0.1 >nul".into(),
        shell: Shell::Cmd,
        args: vec![],
        cwd: None,
        wait_ms: 0,
    })
}

#[test]
fn exec_kill_ends_the_tree() {
    let mut t = T::new("kill");
    let st = long_job(&mut t);
    assert!(st.running);
    let id = st.job_id;
    // cmd, its ping (and the hidden console host).
    let until = Instant::now() + Duration::from_secs(5);
    while t.guest.jobs().active_processes(id) < Some(2) && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(t.guest.jobs().active_processes(id) >= Some(2));
    let st = t.exec(&GuestRequest::ExecKill { job_id: id });
    assert!(!st.running);
    assert_eq!(st.exit_code, Some(1));
    assert_eq!(t.guest.jobs().active_processes(id), Some(0));
}

#[test]
fn at_most_eight_jobs() {
    let mut t = T::new("jobs");
    for _ in 0..exec::MAX_JOBS {
        assert!(long_job(&mut t).running);
    }
    let r = t.ask(&GuestRequest::ExecStart {
        command: "echo x".into(),
        shell: Shell::Cmd,
        args: vec![],
        cwd: None,
        wait_ms: 0,
    });
    assert_eq!(error_code(&r), GuestErrorCode::Failed);
    assert_eq!(t.ask(&GuestRequest::ExecKillAll {}), GuestResponse::Done {});
    std::thread::sleep(Duration::from_millis(300));
    let st = t.exec(&GuestRequest::ExecStart {
        command: "echo x".into(),
        shell: Shell::Cmd,
        args: vec![],
        cwd: None,
        wait_ms: 5000,
    });
    assert_eq!(st.job_id, exec::MAX_JOBS as u32 + 1, "ids are not reused");
    assert_eq!(t.guest.jobs().len(), exec::MAX_JOBS);
    // The oldest ended job made room.
    let r = t.ask(&GuestRequest::ExecRead {
        job_id: 1,
        since: 0,
    });
    assert_eq!(error_code(&r), GuestErrorCode::NotFound);
}

// ---------------------------------------------------------------- processes

#[test]
fn processes_list_and_kill_only_what_was_started_here() {
    use std::os::windows::process::CommandExt as _;
    let mut t = T::new("proc");
    let mut child =
        std::process::Command::new(format!(r"{}\PING.EXE", win::process::system_dir().unwrap()))
            .args(["-n", "30", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
            .spawn()
            .unwrap();
    let pid = child.id();
    match t.ask(&GuestRequest::ProcList {}) {
        GuestResponse::Procs { procs } => {
            let me = std::process::id();
            assert!(procs.iter().any(|p| p.pid == me));
            assert!(
                procs
                    .iter()
                    .any(|p| p.pid == pid && p.name.eq_ignore_ascii_case("PING.EXE"))
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        t.ask(&GuestRequest::ProcKill { pid }),
        GuestResponse::Done {}
    );
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(1));
    let r = t.ask(&GuestRequest::ProcKill {
        pid: std::process::id(),
    });
    assert_eq!(error_code(&r), GuestErrorCode::Denied);
    // No such process (process ids are multiples of 4).
    let r = t.ask(&GuestRequest::ProcKill { pid: 0xFFFF_FFF1 });
    assert_eq!(error_code(&r), GuestErrorCode::NotFound);
}

// ---------------------------------------------------------------- self-update

#[test]
fn stage_and_apply_swap_the_program() {
    let mut t = T::new("stage");
    let exe = t.dir.0.join("agettalk-vm-guest.exe");
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let new_exe = b"MZ new program, version 2";
    let sha = hex::encode(Sha256::digest(new_exe));
    let write = |offset, data: &[u8]| GuestRequest::StageWrite {
        offset,
        data: b64(data),
    };
    assert_eq!(
        t.ask(&write(0, &new_exe[..10])),
        GuestResponse::Wrote { size: 10 }
    );
    assert_eq!(
        error_code(&t.ask(&write(5, &new_exe[10..]))),
        GuestErrorCode::Conflict
    );
    assert_eq!(
        t.ask(&write(10, &new_exe[10..])),
        GuestResponse::Wrote {
            size: new_exe.len() as u64
        }
    );
    // A wrong hash changes nothing.
    let (r, then) = t.raw(frame(
        guest_proto::encode_request(&GuestRequest::StageApply {
            sha256: "0".repeat(64),
        })
        .unwrap()
        .as_bytes(),
    ));
    assert_eq!(error_code(&r.unwrap()), GuestErrorCode::Conflict);
    assert_eq!(then, None);
    assert_eq!(std::fs::read(&exe).unwrap(), b"MZ old program");

    let (r, then) = t.raw(frame(
        guest_proto::encode_request(&GuestRequest::StageApply {
            sha256: sha.clone(),
        })
        .unwrap()
        .as_bytes(),
    ));
    assert_eq!(r, Some(GuestResponse::Done {}));
    assert_eq!(then, Some(Then::Restart));
    assert_eq!(std::fs::read(&exe).unwrap(), new_exe);
    let stage = Stage::for_exe(&exe);
    assert_eq!(std::fs::read(stage.old()).unwrap(), b"MZ old program");
    assert!(!stage.staged().exists());
    match t.ask(&GuestRequest::Hello {}) {
        GuestResponse::Hello(h) => assert_eq!(h.exe_sha256, sha),
        other => panic!("{other:?}"),
    }
    stage.remove_old();
    assert!(!stage.old().exists());

    // Not a program: refused.
    t.ask(&write(0, b"#!/bin/sh"));
    let r = t.ask(&GuestRequest::StageApply {
        sha256: hex::encode(Sha256::digest(b"#!/bin/sh")),
    });
    assert_eq!(error_code(&r), GuestErrorCode::Conflict);
    assert_eq!(std::fs::read(&exe).unwrap(), new_exe);
}

/// The restart of an update would end every job (kill on close): refused `busy` while one runs.
#[test]
fn no_update_while_a_job_runs() {
    let mut t = T::new("stagejobs");
    let exe = t.dir.0.join("agettalk-vm-guest.exe");
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let new_exe = b"MZ new program, version 3";
    let sha = hex::encode(Sha256::digest(new_exe));
    let write = GuestRequest::StageWrite {
        offset: 0,
        data: b64(new_exe),
    };
    assert_eq!(
        t.ask(&write),
        GuestResponse::Wrote {
            size: new_exe.len() as u64
        }
    );
    let apply = || {
        frame(
            guest_proto::encode_request(&GuestRequest::StageApply {
                sha256: sha.clone(),
            })
            .unwrap()
            .as_bytes(),
        )
    };
    let st = long_job(&mut t);
    assert!(st.running);
    assert_eq!(error_code(&t.ask(&write)), GuestErrorCode::Busy);
    let (r, then) = t.raw(apply());
    assert_eq!(error_code(&r.unwrap()), GuestErrorCode::Busy);
    assert_eq!(then, None);
    assert_eq!(std::fs::read(&exe).unwrap(), b"MZ old program");
    // The job ended (still held, no process left): the update goes.
    assert!(
        !t.exec(&GuestRequest::ExecKill { job_id: st.job_id })
            .running
    );
    let (r, then) = t.raw(apply());
    assert_eq!(r, Some(GuestResponse::Done {}));
    assert_eq!(then, Some(Then::Restart));
    assert_eq!(std::fs::read(&exe).unwrap(), new_exe);
    Stage::for_exe(&exe).remove_old();
}

#[test]
fn a_restart_that_fails_puts_the_old_program_back() {
    let mut t = T::new("rollback");
    let exe = t.dir.0.join("agettalk-vm-guest.exe");
    let stage = Stage::for_exe(&exe);
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let old_sha = hex::encode(Sha256::digest(b"MZ old program"));
    for round in 0..2 {
        let new_exe = format!("MZ broken program {round}");
        let sha = hex::encode(Sha256::digest(new_exe.as_bytes()));
        t.ask(&GuestRequest::StageWrite {
            offset: 0,
            data: b64(new_exe.as_bytes()),
        });
        let (r, then) = t.raw(frame(
            guest_proto::encode_request(&GuestRequest::StageApply {
                sha256: sha.clone(),
            })
            .unwrap()
            .as_bytes(),
        ));
        assert_eq!(r, Some(GuestResponse::Done {}), "round {round}");
        assert_eq!(then, Some(Then::Restart));
        // The restarter could not be started (or was not ready): back to the old program.
        t.guest.restart_failed().unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"MZ old program");
        assert!(
            !stage.old().exists(),
            "nothing for the next apply to trip on"
        );
        assert_eq!(std::fs::read(stage.bad()).unwrap(), new_exe.as_bytes());
        match t.ask(&GuestRequest::Hello {}) {
            GuestResponse::Hello(h) => assert_eq!(h.exe_sha256, old_sha),
            other => panic!("{other:?}"),
        }
    }
    stage.remove_old();
    assert!(!stage.bad().exists());
    // Nothing to go back to: an error, the program stays.
    assert!(t.guest.restart_failed().is_err());
    assert_eq!(std::fs::read(&exe).unwrap(), b"MZ old program");
}

#[test]
fn the_restarter_must_report_ready() {
    use std::process::{Command, Stdio};
    let cmd = |script: &str| {
        let mut c = Command::new("cmd")
            .args(["/d", "/c", script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let out = c.stdout.take().unwrap();
        (c, out)
    };
    let wait = Duration::from_secs(10);
    let (mut c, out) = cmd(&format!("echo {}", win::restart::READY_LINE));
    assert!(win::restart::wait_ready(&mut c, out, wait).is_ok());
    let _ = c.wait();
    let (mut c, out) = cmd("exit 1");
    assert!(win::restart::wait_ready(&mut c, out, wait).is_err());
    let (mut c, out) = cmd("echo something else");
    assert!(win::restart::wait_ready(&mut c, out, wait).is_err());
    // Silent and still running: ended after the wait.
    let (mut c, out) = cmd("ping -n 30 127.0.0.1 >nul");
    let at = Instant::now();
    assert!(win::restart::wait_ready(&mut c, out, Duration::from_millis(500)).is_err());
    assert!(at.elapsed() < Duration::from_secs(10));
    assert!(
        c.try_wait().unwrap().is_some(),
        "the silent child was ended"
    );
}

fn junction(link: &str, target: &str) {
    let out = std::process::Command::new("cmd")
        .args(["/d", "/c", "mklink", "/J", link, target])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
}

#[test]
fn folder_links_are_never_followed() {
    use bridge_vm::guest_proto::FsOpKind::{Copy, Delete, Move};
    let mut t = T::new("links");
    let base = t.dir.0.clone();
    let d = |r: &str| base.join(r).to_string_lossy().into_owned();
    let op = |kind, path: String, to: Option<String>| GuestRequest::FsOp { kind, path, to };
    std::fs::create_dir_all(d(r"target\keep")).unwrap();
    std::fs::write(d(r"target\keep\file.txt"), "kept").unwrap();
    std::fs::create_dir_all(d("tree")).unwrap();
    std::fs::write(d(r"tree\a.txt"), "a").unwrap();
    junction(&d(r"tree\link"), &d("target"));
    junction(&d("toplink"), &d("target"));

    // A link to a folder as the thing copied: refused.
    assert_eq!(
        error_code(&t.ask(&op(Copy, d("toplink"), Some(d("copy1"))))),
        GuestErrorCode::BadRequest
    );
    assert!(!Path::new(&d("copy1")).exists());
    // Inside a tree: left out.
    assert_eq!(
        t.ask(&op(Copy, d("tree"), Some(d("copy2")))),
        GuestResponse::Done {}
    );
    assert!(Path::new(&d(r"copy2\a.txt")).exists());
    assert!(std::fs::symlink_metadata(d(r"copy2\link")).is_err());
    // What a move to another drive checks before it copies and deletes anything.
    assert!(fsops::has_dir_link(Path::new(&d("tree"))).unwrap());
    assert!(fsops::has_dir_link(Path::new(&d("toplink"))).unwrap());
    assert!(!fsops::has_dir_link(Path::new(&d("copy2"))).unwrap());
    // A move on the same drive moves the link itself.
    assert_eq!(
        t.ask(&op(Move, d("toplink"), Some(d("moved")))),
        GuestResponse::Done {}
    );
    assert_eq!(
        std::fs::read_to_string(d(r"moved\keep\file.txt")).unwrap(),
        "kept"
    );

    // Deleting a link, even written with a trailing separator, leaves what it points to.
    for p in [
        format!("{}\\", d("moved")),
        format!("{}\\\\", d(r"tree\link")),
    ] {
        assert_eq!(
            t.ask(&op(Delete, p.clone(), None)),
            GuestResponse::Done {},
            "{p}"
        );
    }
    assert!(std::fs::symlink_metadata(d("moved")).is_err());
    assert!(std::fs::symlink_metadata(d(r"tree\link")).is_err());
    assert_eq!(
        std::fs::read_to_string(d(r"target\keep\file.txt")).unwrap(),
        "kept"
    );
    // A real folder with a trailing separator is still deleted as a folder.
    assert_eq!(
        t.ask(&op(Delete, format!("{}\\", d("copy2")), None)),
        GuestResponse::Done {}
    );
    assert!(!Path::new(&d("copy2")).exists());

    assert_eq!(fsops::trim_separators(r"C:\a\b\\"), r"C:\a\b");
    assert_eq!(fsops::trim_separators(r"C:\"), r"C:\");
    assert_eq!(fsops::trim_separators("C:/"), "C:/");
    assert_eq!(fsops::trim_separators(r"\\srv\share\"), r"\\srv\share\");
    assert_eq!(
        fsops::trim_separators(r"\\srv\share\dir\"),
        r"\\srv\share\dir"
    );
    assert_eq!(fsops::trim_separators(r"\\?\C:\"), r"\\?\C:\");
    assert_eq!(fsops::trim_separators(r"\\?\C:\x\"), r"\\?\C:\x");
}

#[test]
fn a_folder_is_not_copied_or_moved_into_itself() {
    use bridge_vm::guest_proto::FsOpKind::{Copy, Move};
    let mut t = T::new("intoself");
    let base = t.dir.0.clone();
    let d = |r: &str| base.join(r).to_string_lossy().into_owned();
    let op = |kind, path: String, to: Option<String>| GuestRequest::FsOp { kind, path, to };
    std::fs::create_dir_all(d(r"src\sub")).unwrap();
    std::fs::write(d(r"src\sub\f.txt"), "f").unwrap();
    for (kind, to) in [
        (Copy, d(r"src\sub\copy")),
        (Copy, d(r"SRC\new\deeper\copy")),
        (Move, d(r"Src\moved")),
    ] {
        assert_eq!(
            error_code(&t.ask(&op(kind, d("src"), Some(to.clone())))),
            GuestErrorCode::BadRequest,
            "{to}"
        );
    }
    assert!(!Path::new(&d(r"src\sub\copy")).exists());
    assert!(!Path::new(&d(r"src\new")).exists());
    // Through a link to the folder: still inside.
    junction(&d("alias"), &d("src"));
    assert_eq!(
        error_code(&t.ask(&op(Copy, d("src"), Some(d(r"alias\copy"))))),
        GuestErrorCode::BadRequest
    );
    // A sibling whose name starts the same is not inside.
    assert_eq!(
        t.ask(&op(Copy, d("src"), Some(d("src2")))),
        GuestResponse::Done {}
    );
    assert_eq!(std::fs::read_to_string(d(r"src2\sub\f.txt")).unwrap(), "f");
    std::fs::remove_dir(d("alias")).unwrap();
}

#[test]
fn dropped_output_does_not_start_inside_a_character() {
    let mut r = Ring::default();
    r.push(b"a");
    // RING % 3 == 1: the oldest kept byte is the last byte of a "가".
    r.push("가".repeat(exec::RING / 3 + 1).as_bytes());
    let start = r.total() - exec::RING as u64;
    let (text, next, dropped) = exec::text_from(&r, 0, true, &Fake949);
    assert!(dropped);
    assert!(
        text.starts_with('가'),
        "{:?}",
        text.chars().take(4).collect::<String>()
    );
    assert!(!text.contains('<') && !text.contains('\u{FFFD}'));
    assert_eq!(next, start + 1 + text.len() as u64);

    // Not UTF-8 after the skip either: left to the code page as before.
    let mut r = Ring::default();
    r.push(b"z");
    let mut b = vec![0x80u8];
    b.extend(std::iter::repeat_n([0xC7u8, 0xD1], exec::RING / 2 - 1).flatten());
    b.push(b'q');
    r.push(&b);
    let (text, _, dropped) = exec::text_from(&r, 0, true, &Fake949);
    assert!(dropped);
    assert!(text.starts_with('<'), "{text}");
}
