#![allow(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bridge_vm::guest_proto::{
    self, GuestErrorCode, GuestRequest, GuestResponse, MAX_LABEL_BYTES, MAX_PAGE_TEXT,
    MAX_PATH_BYTES, Rect, UiAction, UiNode, WinAction,
};

use super::model::{self, Flags, RefCache, RefMiss};
use super::offload::{self, Offload};
use super::{Automation, Live};
use crate::sys::Fault;
use crate::win::toplevel;

// ---------------------------------------------------------------- plain parts

#[test]
fn roles_cover_the_control_types() {
    assert_eq!(model::role(50000), "button");
    assert_eq!(model::role(50004), "edit");
    assert_eq!(model::role(50030), "document");
    assert_eq!(model::role(50032), "window");
    assert_eq!(model::role(50033), "pane");
    assert_eq!(model::role(50040), "appBar");
    assert_eq!(model::role(50041), "unknown");
    assert_eq!(model::role(0), "unknown");
    assert_eq!(model::role(-1), "unknown");
}

#[test]
fn states_from_flags() {
    let plain = Flags {
        enabled: true,
        ..Flags::default()
    };
    assert!(model::states(&plain).is_empty());
    let all = Flags {
        enabled: false,
        focused: true,
        offscreen: true,
        password: true,
        toggle: Some(1),
        expand: Some(0),
        selected: Some(true),
        read_only: Some(true),
    };
    assert_eq!(
        model::states(&all),
        [
            "focused",
            "disabled",
            "offscreen",
            "password",
            "checked",
            "collapsed",
            "selected",
            "readOnly"
        ]
    );
    let f = |toggle, expand| {
        model::states(&Flags {
            enabled: true,
            toggle,
            expand,
            ..Flags::default()
        })
    };
    assert_eq!(f(Some(0), Some(1)), ["unchecked", "expanded"]);
    assert_eq!(f(Some(2), Some(2)), ["mixed", "partiallyExpanded"]);
    // A leaf node and unknown values say nothing.
    assert!(f(Some(7), Some(3)).is_empty());
}

#[test]
fn rectangles() {
    assert_eq!(
        model::rect(-8, 10, 100, 60),
        Some(Rect {
            x: -8,
            y: 10,
            w: 108,
            h: 50
        })
    );
    assert_eq!(model::rect(5, 5, 5, 9), None);
    assert_eq!(model::rect(5, 5, 4, 9), None);
    assert!(model::rect(i32::MIN, i32::MIN, i32::MAX, i32::MAX).is_some());
}

#[test]
fn refs_and_their_cache() {
    assert_eq!(model::node_ref(0), "e1");
    assert_eq!(model::ref_index("e1"), Some(0));
    assert_eq!(model::ref_index("e400"), Some(399));
    assert_eq!(model::ref_index("e401"), None);
    assert_eq!(model::ref_index("e0"), None);
    assert_eq!(model::ref_index("x1"), None);

    let mut c = RefCache::new(2);
    assert_eq!(c.get(1, "e1"), Err(RefMiss::NoTree));
    c.put(1, vec!["a", "b"]);
    assert_eq!(c.get(1, "e2"), Ok(&"b"));
    assert_eq!(c.get(1, "e3"), Err(RefMiss::NoNode));
    // A new tree of the same window replaces the old one.
    c.put(1, vec!["c"]);
    assert_eq!(c.get(1, "e1"), Ok(&"c"));
    assert_eq!(c.get(1, "e2"), Err(RefMiss::NoNode));
    // The oldest window goes past the limit.
    c.put(2, vec!["d"]);
    c.put(3, vec!["e"]);
    assert_eq!(c.get(1, "e1"), Err(RefMiss::NoTree));
    assert_eq!(c.get(2, "e1"), Ok(&"d"));
    assert_eq!(c.get(3, "e1"), Ok(&"e"));
    c.forget(3);
    assert_eq!(c.get(3, "e1"), Err(RefMiss::NoTree));
}

#[test]
fn page_text_and_links_fit_the_answer() {
    let (t, cut) = model::page_text("hello".into(), 5);
    assert_eq!((t.as_str(), cut), ("hello", false));
    // The page had more than was asked.
    let (_, cut) = model::page_text("x".into(), model::PAGE_TEXT_ASK as usize);
    assert!(cut);
    // Korean is 3 bytes a character: cut at a character boundary.
    let ko = "가".repeat(MAX_PAGE_TEXT / 3 + 10);
    let units = ko.encode_utf16().count();
    let (t, cut) = model::page_text(ko, units);
    assert!(cut && t.len() <= MAX_PAGE_TEXT && t.chars().all(|c| c == '가'));

    let l = model::link("  Home \n".into(), "https://example.com/".into()).unwrap();
    assert_eq!(
        (l.name.as_str(), l.url.as_str()),
        ("Home", "https://example.com/")
    );
    assert!(model::link("x".into(), "u".repeat(MAX_PATH_BYTES + 1)).is_none());
    let l = model::link("n".repeat(MAX_LABEL_BYTES + 5), String::new()).unwrap();
    assert_eq!(l.name.len(), MAX_LABEL_BYTES);
    assert_eq!(model::page_url(String::new()), None);
    assert_eq!(model::page_url("u".repeat(MAX_PATH_BYTES + 1)), None);
    assert_eq!(
        model::page_url("about:blank".into()).as_deref(),
        Some("about:blank")
    );
}

#[test]
fn which_windows_are_listed() {
    const TOOL: u32 = 0x80;
    const APP: u32 = 0x4_0000;
    assert!(toplevel::listed(true, false, "Notepad", 0));
    assert!(!toplevel::listed(false, false, "Notepad", 0));
    assert!(!toplevel::listed(true, true, "Settings", 0));
    assert!(!toplevel::listed(true, false, "  ", 0));
    assert!(!toplevel::listed(true, false, "palette", TOOL));
    assert!(toplevel::listed(true, false, "palette", TOOL | APP));
}

// ---------------------------------------------------------------- the worker

fn tree_of(n: usize) -> GuestResponse {
    GuestResponse::Tree(guest_proto::UiTree {
        nodes: (0..n)
            .map(|i| UiNode {
                node: model::node_ref(i),
                depth: 0,
                role: "button".into(),
                name: String::new(),
                value: None,
                states: vec![],
                rect: None,
            })
            .collect(),
        truncated: false,
    })
}

/// A worker whose `ui.tree` sleeps `depth` × 100 ms and answers how many requests this worker
/// has served (its own state); `starts` counts the workers made.
fn fake(starts: Arc<AtomicUsize>) -> offload::Start {
    Arc::new(move || {
        starts.fetch_add(1, Ordering::SeqCst);
        let mut served = 0usize;
        Ok(Box::new(move |req: &GuestRequest| {
            served += 1;
            if let GuestRequest::UiTree { depth, .. } = req {
                std::thread::sleep(Duration::from_millis(u64::from(*depth) * 100));
            }
            tree_of(served)
        }))
    })
}

fn tree(depth: u32) -> GuestRequest {
    GuestRequest::UiTree { window: 1, depth }
}

fn served(r: &GuestResponse) -> usize {
    match r {
        GuestResponse::Tree(t) => t.nodes.len(),
        other => panic!("{other:?}"),
    }
}

fn code(r: &GuestResponse) -> GuestErrorCode {
    match r {
        GuestResponse::Error { code, .. } => *code,
        other => panic!("not an error: {other:?}"),
    }
}

#[test]
fn a_stuck_worker_is_left_behind_and_the_wait_is_bounded() {
    let starts = Arc::new(AtomicUsize::new(0));
    let mut o = Offload::new(fake(starts.clone()), Duration::from_millis(250), 2);
    // One worker keeps its state across requests.
    assert_eq!(served(&o.run(tree(0))), 1);
    assert_eq!(served(&o.run(tree(0))), 2);
    assert_eq!(starts.load(Ordering::SeqCst), 1);

    // Stuck for 1.2 s: the caller is answered after the wait, not after the work.
    let t = Instant::now();
    let r = o.run(tree(12));
    assert_eq!(code(&r), GuestErrorCode::Timeout);
    assert!(
        t.elapsed() < Duration::from_millis(900),
        "{:?}",
        t.elapsed()
    );

    // The next request goes to a new worker (fresh state).
    assert_eq!(served(&o.run(tree(0))), 1);
    assert_eq!(starts.load(Ordering::SeqCst), 2);
    assert_eq!(o.live(), 2);

    // Stuck again: now two workers are alive (the limit), so the next is refused at once.
    assert_eq!(code(&o.run(tree(12))), GuestErrorCode::Timeout);
    let t = Instant::now();
    match o.run(tree(0)) {
        GuestResponse::Error { code, message } => {
            assert_eq!(code, GuestErrorCode::Timeout);
            assert_eq!(message, offload::STILL_STUCK);
        }
        other => panic!("{other:?}"),
    }
    assert!(t.elapsed() < Duration::from_millis(100));

    // The stuck ones end by themselves; then work goes on.
    let until = Instant::now() + Duration::from_secs(10);
    while o.live() > 0 && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(o.live(), 0);
    assert_eq!(served(&o.run(tree(0))), 1);
}

#[test]
fn a_worker_that_cannot_start_or_panics_answers_an_error() {
    let mut o = Offload::new(
        Arc::new(|| Err(Fault::failed("no automation"))),
        Duration::from_secs(5),
        2,
    );
    match o.run(tree(0)) {
        GuestResponse::Error { code, message } => {
            assert_eq!(code, GuestErrorCode::Failed);
            assert_eq!(message, "no automation");
        }
        other => panic!("{other:?}"),
    }

    let mut o = Offload::new(
        Arc::new(|| {
            Ok(Box::new(|req: &GuestRequest| {
                assert!(
                    !matches!(req, GuestRequest::UiTree { depth: 9, .. }),
                    "boom"
                );
                tree_of(1)
            }) as offload::Handler)
        }),
        Duration::from_secs(5),
        2,
    );
    assert_eq!(code(&o.run(tree(9))), GuestErrorCode::Failed);
    let until = Instant::now() + Duration::from_secs(5);
    while o.live() > 0 && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(o.live(), 0, "the panicked worker is not counted");
    assert_eq!(served(&o.run(tree(0))), 1);
}

#[test]
fn ui_requests_name_a_window_that_exists() {
    let mut live = Live::new();
    for req in [
        GuestRequest::WinAct {
            window: 0,
            action: WinAction::Close,
        },
        GuestRequest::UiTree {
            window: 0x7FFF_FFF0,
            depth: 2,
        },
        GuestRequest::UiAct {
            window: u64::MAX,
            node: "e1".into(),
            action: UiAction::Invoke,
            value: None,
        },
        GuestRequest::PageRead {
            window: Some(0x7FFF_FFF0),
            mode: guest_proto::PageMode::Text,
        },
    ] {
        assert_eq!(
            code(&live.handle(&req)),
            GuestErrorCode::NoWindow,
            "{req:?}"
        );
    }
}

// ---------------------------------------------------------------- live (own windows only)

mod own_window {
    use std::sync::mpsc;
    use std::time::Duration;

    use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{
        BS_AUTOCHECKBOX, BS_PUSHBUTTON, CreateWindowExW, DispatchMessageW, ES_AUTOHSCROLL,
        GetWindowTextW, HMENU, IsWindow, MSG, PM_REMOVE, PeekMessageW, SW_SHOWNOACTIVATE,
        ShowWindow, TranslateMessage, WINDOW_EX_STYLE, WINDOW_STYLE, WM_CLOSE, WS_CHILD,
        WS_EX_NOACTIVATE, WS_OVERLAPPEDWINDOW, WS_VISIBLE,
    };
    use windows::core::w;

    /// A window of this test process (never anyone else's), far off the screen and never
    /// activated: a push button, a check box and an edit box. Its thread pumps messages, or
    /// stops pumping for `hang` once the window is made.
    pub struct Own {
        pub main: u64,
        pub edit: u64,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    fn id(h: HWND) -> u64 {
        h.0 as usize as u64
    }

    fn hwnd(v: u64) -> HWND {
        HWND(v as usize as *mut core::ffi::c_void)
    }

    impl Own {
        pub fn open(title: &str, hang: Option<Duration>) -> Own {
            let title: Vec<u16> = title.encode_utf16().chain(Some(0)).collect();
            let (tx, rx) = mpsc::channel();
            let thread = std::thread::spawn(move || {
                // SAFETY: plain window creation with predefined classes; strings outlive it.
                unsafe {
                    let main = CreateWindowExW(
                        WS_EX_NOACTIVATE,
                        w!("STATIC"),
                        windows::core::PCWSTR(title.as_ptr()),
                        WS_OVERLAPPEDWINDOW,
                        -20000,
                        -20000,
                        400,
                        200,
                        None,
                        None,
                        None,
                        None,
                    )
                    .unwrap();
                    let child = |class, text, style: i32, x, id: isize| {
                        CreateWindowExW(
                            WINDOW_EX_STYLE(0),
                            class,
                            text,
                            WS_CHILD | WS_VISIBLE | WINDOW_STYLE(style as u32),
                            x,
                            10,
                            110,
                            30,
                            Some(main),
                            Some(HMENU(id as *mut core::ffi::c_void)),
                            None,
                            None,
                        )
                        .unwrap()
                    };
                    child(w!("BUTTON"), w!("Press"), BS_PUSHBUTTON, 10, 1);
                    child(w!("BUTTON"), w!("Check"), BS_AUTOCHECKBOX, 130, 2);
                    let edit = child(w!("EDIT"), w!(""), ES_AUTOHSCROLL, 250, 3);
                    let _ = ShowWindow(main, SW_SHOWNOACTIVATE);
                    tx.send((id(main), id(edit))).unwrap();
                    if let Some(h) = hang {
                        std::thread::sleep(h);
                    }
                    let mut msg = MSG::default();
                    while IsWindow(Some(main)).as_bool() {
                        if PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {
                            let _ = TranslateMessage(&msg);
                            DispatchMessageW(&msg);
                        } else {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                    }
                }
            });
            let (main, edit) = rx.recv().unwrap();
            Own {
                main,
                edit,
                thread: Some(thread),
            }
        }

        pub fn exists(&self) -> bool {
            // SAFETY: any value is accepted.
            unsafe { IsWindow(Some(hwnd(self.main))) }.as_bool()
        }

        pub fn edit_text(&self) -> String {
            let mut buf = [0u16; 256];
            // SAFETY: `buf` is writable; the window's thread pumps messages.
            let n = unsafe { GetWindowTextW(hwnd(self.edit), &mut buf) };
            String::from_utf16_lossy(&buf[..usize::try_from(n).unwrap_or(0)])
        }
    }

    impl Drop for Own {
        fn drop(&mut self) {
            // Closed by the test, or here; the thread ends once the window is gone.
            if self.exists() {
                // SAFETY: a window of this process.
                unsafe {
                    let _ = windows::Win32::UI::WindowsAndMessaging::PostMessageW(
                        Some(hwnd(self.main)),
                        WM_CLOSE,
                        WPARAM(0),
                        LPARAM(0),
                    );
                }
            }
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }
}

fn find<'a>(nodes: &'a [UiNode], role: &str, name: &str) -> &'a UiNode {
    nodes
        .iter()
        .find(|n| n.role == role && n.name == name)
        .unwrap_or_else(|| panic!("no {role} {name:?} in {nodes:#?}"))
}

fn tree_now(live: &mut Live, window: u64) -> Vec<UiNode> {
    match live.handle(&GuestRequest::UiTree { window, depth: 4 }) {
        GuestResponse::Tree(t) => {
            // The host's own check of the answer.
            GuestResponse::Tree(t.clone()).check().unwrap();
            t.nodes
        }
        other => panic!("{other:?}"),
    }
}

fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let until = Instant::now() + Duration::from_secs(5);
    while !f() {
        assert!(Instant::now() < until, "{what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Live UI Automation against a window this test makes (off the screen, never activated).
#[test]
#[ignore = "live UI Automation on a window of this test; run alone with --ignored"]
fn live_tree_and_actions_on_an_own_window() {
    use windows::Win32::UI::WindowsAndMessaging::IsIconic;
    let title = format!("agettalk uia test {}", std::process::id());
    let own = own_window::Own::open(&title, None);
    let mut live = Live::new();

    let listed = match live.handle(&GuestRequest::WinList {}) {
        GuestResponse::Windows { windows } => windows,
        other => panic!("{other:?}"),
    };
    let me = listed.iter().find(|w| w.id == own.main).expect("listed");
    assert_eq!(me.title, title);
    assert_eq!(me.pid, std::process::id());
    assert!(!me.process.is_empty());
    assert!(!me.focused);

    let nodes = tree_now(&mut live, own.main);
    assert_eq!(nodes[0].node, "e1");
    assert_eq!(nodes[0].depth, 0);
    let check = find(&nodes, "checkBox", "Check").clone();
    assert!(check.states.iter().any(|s| s == "unchecked"), "{check:?}");
    find(&nodes, "button", "Press");
    let edit = nodes.iter().find(|n| n.role == "edit").unwrap().clone();
    assert!(edit.value.is_some());

    let act = |live: &mut Live, node: &str, action, value: Option<&str>| {
        live.handle(&GuestRequest::UiAct {
            window: own.main,
            node: node.into(),
            action,
            value: value.map(str::to_owned),
        })
    };
    assert_eq!(
        act(&mut live, &check.node, UiAction::Toggle, None),
        GuestResponse::Done {}
    );
    assert_eq!(
        act(&mut live, &edit.node, UiAction::SetValue, Some("안녕 UIA")),
        GuestResponse::Done {}
    );
    assert_eq!(own.edit_text(), "안녕 UIA");
    let press = find(&nodes, "button", "Press").node.clone();
    assert_eq!(
        act(&mut live, &press, UiAction::Invoke, None),
        GuestResponse::Done {}
    );
    // A push button cannot be toggled.
    assert_eq!(
        code(&act(&mut live, &press, UiAction::Toggle, None)),
        GuestErrorCode::Failed
    );
    assert_eq!(
        code(&act(&mut live, "e399", UiAction::Invoke, None)),
        GuestErrorCode::NoElement
    );

    // A new tree shows the changes; the earlier refs give way to the new ones.
    let nodes = tree_now(&mut live, own.main);
    assert!(
        find(&nodes, "checkBox", "Check")
            .states
            .iter()
            .any(|s| s == "checked")
    );
    assert_eq!(
        nodes
            .iter()
            .find(|n| n.role == "edit")
            .unwrap()
            .value
            .as_deref(),
        Some("안녕 UIA")
    );
    // Depth 0: the window alone, and the rest is said to be left out.
    match live.handle(&GuestRequest::UiTree {
        window: own.main,
        depth: 0,
    }) {
        GuestResponse::Tree(t) => assert!(t.nodes.len() == 1 && t.truncated, "{t:?}"),
        other => panic!("{other:?}"),
    }
    // Not a web page.
    assert_eq!(
        code(&live.handle(&GuestRequest::PageRead {
            window: Some(own.main),
            mode: guest_proto::PageMode::Text
        })),
        GuestErrorCode::NoElement
    );

    let win = |live: &mut Live, action| {
        live.handle(&GuestRequest::WinAct {
            window: own.main,
            action,
        })
    };
    assert_eq!(win(&mut live, WinAction::Minimize), GuestResponse::Done {});
    // SAFETY: any value is accepted.
    let iconic = || unsafe { IsIconic(super::super::win::uia::hwnd(own.main).unwrap()) }.as_bool();
    wait_until("minimized", iconic);
    assert_eq!(win(&mut live, WinAction::Close), GuestResponse::Done {});
    wait_until("closed", || !own.exists());
    assert_eq!(
        code(&win(&mut live, WinAction::Restore)),
        GuestErrorCode::NoWindow
    );
}

/// A window whose thread stops answering must not hold the serving thread past the wait.
#[test]
#[ignore = "live UI Automation on a hung window of this test; run alone with --ignored"]
fn a_hung_own_window_does_not_hold_the_serving_thread() {
    let title = format!("agettalk uia hung test {}", std::process::id());
    let own = own_window::Own::open(&title, Some(Duration::from_secs(12)));
    let mut live = Live::new();
    let t = Instant::now();
    let r = live.handle(&GuestRequest::UiTree {
        window: own.main,
        depth: 6,
    });
    let took = t.elapsed();
    eprintln!("hung window: {took:?}, answer {r:?}");
    assert!(
        took < super::UIA_WAIT + Duration::from_millis(500),
        "{took:?}"
    );
    // The listing never waits on a window.
    let t = Instant::now();
    assert!(matches!(
        live.handle(&GuestRequest::WinList {}),
        GuestResponse::Windows { .. }
    ));
    assert!(t.elapsed() < Duration::from_secs(1));
    drop(own);
}

/// A job knows when its caller stops waiting (`cred.fill` types nothing after that).
#[test]
fn a_job_knows_its_callers_deadline() {
    assert_eq!(offload::job_deadline(), None);
    let seen: Arc<std::sync::Mutex<Option<Instant>>> = Arc::default();
    let s = seen.clone();
    let mut o = Offload::new(
        Arc::new(move || {
            let s = s.clone();
            Ok(Box::new(move |_req: &GuestRequest| {
                *s.lock().unwrap() = offload::job_deadline();
                tree_of(1)
            }) as offload::Handler)
        }),
        Duration::from_secs(5),
        2,
    );
    let before = Instant::now();
    assert_eq!(served(&o.run(tree(0))), 1);
    let d = seen.lock().unwrap().expect("set on the worker");
    assert!(d >= before + Duration::from_secs(5) && d <= Instant::now() + Duration::from_secs(5));
}
