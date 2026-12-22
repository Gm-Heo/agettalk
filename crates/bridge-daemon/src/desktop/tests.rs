//! The desktop manager with a fake helper: the driver rule, coordinates, text, the VM off, the
//! phone's control.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};

use serde_json::Value;

use super::*;
use crate::browser::live::ViewPort;

/// The fake helper: answers by request, records what came.
#[derive(Default)]
struct Fake {
    seen: Mutex<Vec<Request>>,
    off: AtomicBool,
    helper_off: AtomicBool,
    old: AtomicBool,
    /// Every call takes this long (ms).
    delay_ms: AtomicU64,
    /// `start` takes this long (ms).
    start_ms: AtomicU64,
    /// `start` is refused (the VM is not set up).
    no_start: AtomicBool,
    /// Changes the screen (a different JPEG).
    screen: AtomicU8,
    /// Calls running now.
    running: AtomicUsize,
    /// How long the VM has run (`status`), in seconds.
    uptime_s: AtomicU64,
    /// `stop` takes this long (ms).
    stop_ms: AtomicU64,
    /// The guest program (`tests::guest`); unset: a helper older than protocol 3.
    guest: Mutex<Option<GuestFn>>,
    /// `status`: the helper's protocol and its copy of the guest program.
    version: std::sync::atomic::AtomicU32,
    guest_sha: Mutex<String>,
    /// `guestUpdate` is refused `busy` (the guest's jobs still run).
    update_busy: AtomicBool,
}

/// What the fake guest program answers (the VM is on).
type GuestFn = Arc<
    dyn Fn(&bridge_vm::guest_proto::GuestRequest) -> Result<Response, CallError> + Send + Sync,
>;

const JPEG: [u8; 8] = [0xff, 0xd8, 0xff, 0xe0, 0, 0, 0xff, 0xd9];

/// A screen: [`JPEG`] with byte 4 set to `n`.
fn jpeg(n: u8) -> Vec<u8> {
    let mut j = JPEG.to_vec();
    j[4] = n;
    j
}

impl VmClient for Fake {
    fn call(&self, req: &Request) -> Result<Response, CallError> {
        self.seen.lock().unwrap().push(req.clone());
        self.running.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(self.delay_ms.load(Ordering::SeqCst)));
        if matches!(req, Request::Start {}) {
            std::thread::sleep(Duration::from_millis(self.start_ms.load(Ordering::SeqCst)));
        }
        if matches!(req, Request::Stop {}) {
            std::thread::sleep(Duration::from_millis(self.stop_ms.load(Ordering::SeqCst)));
        }
        self.running.fetch_sub(1, Ordering::SeqCst);
        if self.helper_off.load(Ordering::SeqCst) {
            return Err(CallError::HelperOff);
        }
        if self.old.load(Ordering::SeqCst) {
            return Ok(Response::Refused {
                reason: Refusal::BadRequest,
            });
        }
        let off = self.off.load(Ordering::SeqCst);
        Ok(match req {
            Request::Start {} if self.no_start.load(Ordering::SeqCst) => Response::Refused {
                reason: Refusal::WrongStage,
            },
            Request::Start {} => {
                self.off.store(false, Ordering::SeqCst);
                Response::Done
            }
            Request::Status {} => Response::Status(Box::new(Status {
                stage: Stage::Ready,
                vm: Some(bridge_vm::proto::VmView {
                    id: "vm".into(),
                    state: if off { "Off" } else { "Running" }.into(),
                    uptime_s: if off {
                        0
                    } else {
                        self.uptime_s.load(Ordering::SeqCst)
                    },
                    memory_mb: 4096,
                    vhd_bytes: 0,
                }),
                version: self.version.load(Ordering::SeqCst),
                guest_sha256: self.guest_sha.lock().unwrap().clone(),
                ..Status::default()
            })),
            Request::Stop {} => {
                self.off.store(true, Ordering::SeqCst);
                Response::Done
            }
            Request::Guest { body } => {
                let g = self.guest.lock().unwrap().clone();
                match g {
                    // A helper older than protocol 3 can't read it.
                    None => Response::Refused {
                        reason: Refusal::BadRequest,
                    },
                    Some(_) if off => Response::Refused {
                        reason: Refusal::Guest(bridge_vm::proto::GuestFault::Unreachable),
                    },
                    Some(g) => return g(&serde_json::from_str(body).unwrap()),
                }
            }
            Request::GuestUpdate {} if self.update_busy.load(Ordering::SeqCst) => {
                Response::Refused {
                    reason: Refusal::Busy,
                }
            }
            Request::GuestUpdate {} => Response::Done,
            _ if off => Response::Refused {
                reason: Refusal::VmOff,
            },
            Request::Screen { max_width, .. } => Response::Screen(Box::new(Screen {
                w: (*max_width).min(640),
                h: 480,
                guest_w: 1280,
                guest_h: 960,
                jpeg: base64::engine::general_purpose::STANDARD
                    .encode(jpeg(self.screen.load(Ordering::SeqCst))),
            })),
            Request::Input(_) => Response::Done,
            _ => Response::Refused {
                reason: Refusal::BadRequest,
            },
        })
    }
}

impl Fake {
    fn inputs(&self) -> Vec<DesktopInput> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter_map(|r| match r {
                Request::Input(i) => Some(i.clone()),
                _ => None,
            })
            .collect()
    }
}

fn caller(lane: &str, agent: &str) -> Arc<Binding> {
    Arc::new(Binding {
        lane_room_id: lane.into(),
        session_id: "s".into(),
        generation: 1,
        agent_id: agent.into(),
        project_id: "p".into(),
        allowed_tools: BTreeSet::new(),
        current_task_id: None,
        root_task_id: None,
        depth: 0,
        expires_at: time::OffsetDateTime::now_utc() + time::Duration::hours(1),
    })
}

fn code(o: &ToolOutcome) -> Option<&str> {
    o.structured.as_ref()?.get("error")?.as_str()
}

async fn run(m: &Arc<DesktopManager>, who: &Arc<Binding>, call: DesktopCall) -> ToolOutcome {
    m.call(who.clone(), call).await
}

fn click(x: u32, y: u32) -> DesktopCall {
    DesktopCall::Click {
        x,
        y,
        action: ClickAction::Click,
        to: None,
    }
}

#[tokio::test]
async fn a_screenshot_then_a_click_in_its_pixels() {
    let fake = Arc::new(Fake::default());
    let m = DesktopManager::new(fake.clone());
    let a = caller("lane-a", "agent-a");
    // Points need a screenshot first.
    let o = run(&m, &a, click(10, 10)).await;
    assert_eq!(code(&o), Some("desktop.no_screenshot"));
    let o = run(&m, &a, DesktopCall::Screenshot).await;
    assert!(!o.is_error, "{o:?}");
    let img = o.image.as_ref().expect("an image");
    assert_eq!(img.mime, "image/jpeg");
    assert_eq!(o.structured, Some(json!({"w": 640, "h": 480})));
    // 640x480 of a 1280x960 guest: twice (rounded, inside the screen).
    let o = run(&m, &a, click(100, 50)).await;
    assert!(!o.is_error, "{o:?}");
    let o = run(
        &m,
        &a,
        DesktopCall::Click {
            x: 639,
            y: 479,
            action: ClickAction::Double,
            to: None,
        },
    )
    .await;
    assert!(!o.is_error);
    let o = run(
        &m,
        &a,
        DesktopCall::Click {
            x: 0,
            y: 0,
            action: ClickAction::Drag,
            to: Some((320, 240)),
        },
    )
    .await;
    assert!(!o.is_error);
    assert_eq!(
        fake.inputs(),
        vec![
            DesktopInput::Click {
                x: 200,
                y: 100,
                button: MouseButton::Left,
                count: 1
            },
            DesktopInput::Click {
                x: 1278,
                y: 958,
                button: MouseButton::Left,
                count: 2
            },
            DesktopInput::Drag {
                x: 0,
                y: 0,
                to_x: 640,
                to_y: 480
            },
        ]
    );
}

#[tokio::test]
async fn one_agent_drives_at_a_time() {
    let fake = Arc::new(Fake::default());
    let m = DesktopManager::with_lease(fake.clone(), Duration::from_millis(200));
    let a = caller("lane-a", "agent-a");
    let b = caller("lane-b", "agent-b");
    assert!(!run(&m, &a, DesktopCall::Screenshot).await.is_error);
    let o = run(&m, &b, DesktopCall::Screenshot).await;
    assert_eq!(code(&o), Some("desktop.busy"));
    // Waiting needs no lease.
    assert!(!run(&m, &b, DesktopCall::Wait { ms: 1 }).await.is_error);
    assert_eq!(
        m.holder_for_test(),
        Some(("lane-a".into(), "agent-a".into()))
    );
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(!run(&m, &b, DesktopCall::Screenshot).await.is_error);
    assert_eq!(
        m.holder_for_test(),
        Some(("lane-b".into(), "agent-b".into()))
    );
    // The new driver's points come from its own screenshot: the old one's is gone.
    let o = run(&m, &a, click(1, 1)).await;
    assert_eq!(code(&o), Some("desktop.busy"));
}

/// Without the guest program (here: a helper older than protocol 3), Korean is refused and
/// never typed; ASCII goes to the VM keyboard.
#[tokio::test]
async fn korean_text_is_refused_never_typed() {
    let fake = Arc::new(Fake::default());
    let m = DesktopManager::new(fake.clone());
    let a = caller("lane-a", "agent-a");
    let o = run(
        &m,
        &a,
        DesktopCall::Type {
            text: "안녕하세요".into(),
        },
    )
    .await;
    assert_eq!(code(&o), Some("desktop.text_not_ascii"));
    assert!(o.text.contains("newer VM helper"), "{o:?}");
    assert!(fake.inputs().is_empty());
    let o = run(
        &m,
        &a,
        DesktopCall::Type {
            text: "hello\n".into(),
        },
    )
    .await;
    assert!(!o.is_error);
    assert_eq!(
        fake.inputs(),
        vec![DesktopInput::Text {
            text: "hello\n".into()
        }]
    );
}

/// The start runs in the background: the agent hears `desktop.starting` at once, even when the
/// start takes longer than a helper call may.
#[tokio::test]
async fn a_vm_that_is_off_is_started() {
    let fake = Arc::new(Fake::default());
    fake.off.store(true, Ordering::SeqCst);
    fake.start_ms.store(600, Ordering::SeqCst);
    let m = DesktopManager::with_timing(fake.clone(), LEASE_IDLE, Duration::from_millis(300));
    let a = caller("lane-a", "agent-a");
    let t = Instant::now();
    let o = run(&m, &a, DesktopCall::Screenshot).await;
    assert_eq!(code(&o), Some("desktop.starting"));
    assert!(
        t.elapsed() < Duration::from_millis(500),
        "{:?}",
        t.elapsed()
    );
    until(|| matches!(fake.seen.lock().unwrap().last(), Some(Request::Start {}))).await;
    until(|| !m.lock().starting).await;
    assert!(!fake.off.load(Ordering::SeqCst));
    assert_eq!(m.lock().start_failed, None);
    assert!(!run(&m, &a, DesktopCall::Screenshot).await.is_error);
}

/// A start that failed is told to the next agent that finds the VM off; then it is tried again.
#[tokio::test]
async fn a_failed_start_is_told_next_time() {
    let fake = Arc::new(Fake::default());
    fake.off.store(true, Ordering::SeqCst);
    fake.no_start.store(true, Ordering::SeqCst);
    let m = DesktopManager::new(fake.clone());
    let a = caller("lane-a", "agent-a");
    let o = run(&m, &a, DesktopCall::Screenshot).await;
    assert_eq!(code(&o), Some("desktop.starting"));
    until(|| !m.lock().starting).await;
    let o = run(&m, &a, DesktopCall::Screenshot).await;
    assert_eq!(code(&o), Some("desktop.not_ready"));
    let o = run(&m, &a, DesktopCall::Screenshot).await;
    assert_eq!(code(&o), Some("desktop.starting"));
    until(|| !m.lock().starting).await;
    let starts = fake
        .seen
        .lock()
        .unwrap()
        .iter()
        .filter(|r| matches!(r, Request::Start {}))
        .count();
    assert_eq!(starts, 2);
}

#[tokio::test]
async fn points_outside_the_screenshot_are_refused() {
    let fake = Arc::new(Fake::default());
    let m = DesktopManager::new(fake.clone());
    let a = caller("lane-a", "agent-a");
    assert!(!run(&m, &a, DesktopCall::Screenshot).await.is_error);
    // The screenshot is 640x480.
    for call in [
        click(640, 0),
        click(0, 480),
        DesktopCall::Click {
            x: 10,
            y: 10,
            action: ClickAction::Drag,
            to: Some((700, 10)),
        },
        DesktopCall::Scroll {
            x: 9999,
            y: 1,
            notches: 1,
        },
    ] {
        let o = run(&m, &a, call).await;
        assert_eq!(code(&o), Some("desktop.bad_argument"), "{o:?}");
    }
    assert!(fake.inputs().is_empty());
    assert!(!run(&m, &a, click(639, 479)).await.is_error);
}

/// A call whose caller stopped waiting (its time-out) is never sent when its turn comes later.
#[tokio::test]
async fn a_timed_out_input_is_not_sent_later() {
    let fake = Arc::new(Fake::default());
    let m = DesktopManager::with_timing(fake.clone(), LEASE_IDLE, Duration::from_millis(150));
    let a = caller("lane-a", "agent-a");
    assert!(!run(&m, &a, DesktopCall::Screenshot).await.is_error);
    fake.delay_ms.store(400, Ordering::SeqCst);
    let (m1, a1) = (m.clone(), a.clone());
    let first = tokio::spawn(async move { run(&m1, &a1, click(1, 1)).await });
    until(|| fake.running.load(Ordering::SeqCst) == 1).await;
    // Waits behind the first, past its own time-out.
    let o = run(&m, &a, click(2, 2)).await;
    assert_eq!(code(&o), Some("desktop.failed"));
    assert!(o.text.contains("nothing was done"), "{o:?}");
    let o = first.await.unwrap();
    assert_eq!(code(&o), Some("desktop.failed"));
    assert!(o.text.contains("may have been done"), "{o:?}");
    until(|| fake.running.load(Ordering::SeqCst) == 0).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Only the first click reached the VM.
    assert_eq!(fake.inputs().len(), 1);
}

/// Calls made while the VM starts are answered `desktop.starting` and do not wait for the start.
#[tokio::test]
async fn calls_during_a_start_hear_starting() {
    let fake = Arc::new(Fake::default());
    fake.off.store(true, Ordering::SeqCst);
    fake.start_ms.store(600, Ordering::SeqCst);
    let m = DesktopManager::with_timing(fake.clone(), LEASE_IDLE, Duration::from_millis(300));
    let a = caller("lane-a", "agent-a");
    assert_eq!(
        code(&run(&m, &a, DesktopCall::Screenshot).await),
        Some("desktop.starting")
    );
    until(|| fake.running.load(Ordering::SeqCst) == 1).await;
    for call in [
        DesktopCall::Screenshot,
        DesktopCall::Type { text: "a".into() },
    ] {
        assert_eq!(code(&run(&m, &a, call).await), Some("desktop.starting"));
    }
    // The phone's frames are not held back by the start.
    let r = m
        .helper(
            Request::Screen {
                max_width: 1,
                max_bytes: 1,
            },
            Who::Phone,
        )
        .await;
    assert!(matches!(r, Ok(Response::Refused { .. })), "{r:?}");
    assert!(fake.inputs().is_empty());
    until(|| !m.lock().starting).await;
}

/// A phone input that waited is not sent once its control ended or the lock came on.
#[tokio::test]
async fn a_waiting_phone_input_is_checked_again() {
    let fake = Arc::new(Fake::default());
    let m = DesktopManager::new(fake.clone());
    let locked = Arc::new(AtomicBool::new(false));
    let l = locked.clone();
    m.set_lock_probe(Arc::new(move || l.load(Ordering::SeqCst)));
    let input = || Request::Input(DesktopInput::Move { x: 1, y: 1 });
    // No such control.
    let who = Who::Control {
        lane: LANE.into(),
        session: "room-1".into(),
        id: 1,
    };
    assert_eq!(
        m.helper(input(), who.clone()).await,
        Err(CallError::Expired)
    );
    locked.store(true, Ordering::SeqCst);
    assert_eq!(m.helper(input(), who).await, Err(CallError::Locked));
    assert!(fake.inputs().is_empty());
}

/// An old start error is forgotten once the VM answers.
#[tokio::test]
async fn an_answer_clears_the_start_error() {
    let fake = Arc::new(Fake::default());
    let m = DesktopManager::new(fake);
    let a = caller("lane-a", "agent-a");
    m.lock().start_failed = Some(StartFailure::Other);
    assert!(!run(&m, &a, DesktopCall::Screenshot).await.is_error);
    assert_eq!(m.lock().start_failed, None);
}

/// The emergency lock and the owner's control are looked at again when a waiting agent call
/// gets its turn.
#[tokio::test]
async fn a_waiting_agent_call_checks_the_lock_again() {
    let fake = Arc::new(Fake::default());
    let m = DesktopManager::with_timing(fake.clone(), LEASE_IDLE, Duration::from_secs(5));
    let locked = Arc::new(AtomicBool::new(false));
    let l = locked.clone();
    m.set_lock_probe(Arc::new(move || l.load(Ordering::SeqCst)));
    let a = caller("lane-a", "agent-a");
    assert!(!run(&m, &a, DesktopCall::Screenshot).await.is_error);
    fake.delay_ms.store(300, Ordering::SeqCst);
    let (m1, a1) = (m.clone(), a.clone());
    let first = tokio::spawn(async move { run(&m1, &a1, click(1, 1)).await });
    until(|| fake.running.load(Ordering::SeqCst) == 1).await;
    let (m2, a2) = (m.clone(), a.clone());
    let second = tokio::spawn(async move {
        run(
            &m2,
            &a2,
            DesktopCall::Type {
                text: "secret".into(),
            },
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    locked.store(true, Ordering::SeqCst);
    assert!(!first.await.unwrap().is_error);
    assert_eq!(code(&second.await.unwrap()), Some("emergency.locked"));
    assert_eq!(fake.inputs().len(), 1);
}

/// The rooms' contexts show the agent while any agent call runs, also in a context opened
/// meanwhile, and not after the calls end or their futures are dropped.
#[tokio::test]
async fn the_driver_mark_follows_the_calls() {
    let fake = Arc::new(Fake::default());
    let m = DesktopManager::with_timing(fake.clone(), LEASE_IDLE, Duration::from_secs(5));
    let driver = |room: &str| m.live_hub().driver_for_test(LANE, room);
    m.ensure_room("room-1");
    let a = caller("lane-a", "agent-a");
    assert!(!run(&m, &a, DesktopCall::Screenshot).await.is_error);
    assert_eq!(driver("room-1"), Some(Driver::None));
    fake.delay_ms.store(300, Ordering::SeqCst);
    // Two overlapping calls of the driving agent: the first to end does not clear the mark.
    let (m1, a1) = (m.clone(), a.clone());
    let first = tokio::spawn(async move { run(&m1, &a1, click(1, 1)).await });
    until(|| fake.running.load(Ordering::SeqCst) == 1).await;
    assert_eq!(driver("room-1"), Some(Driver::Agent));
    let (m2, a2) = (m.clone(), a.clone());
    let second = tokio::spawn(async move { run(&m2, &a2, click(2, 2)).await });
    until(|| m.lock().agent_calls == 2).await;
    // A room opened during the call shows it too.
    m.ensure_room("room-2");
    assert_eq!(driver("room-2"), Some(Driver::Agent));
    assert!(!first.await.unwrap().is_error);
    assert_eq!(driver("room-1"), Some(Driver::Agent));
    assert!(!second.await.unwrap().is_error);
    assert_eq!(driver("room-1"), Some(Driver::None));
    assert_eq!(driver("room-2"), Some(Driver::None));
    // A call whose future is dropped (the MCP request went away) clears it too.
    let (m3, a3) = (m.clone(), a.clone());
    let third = tokio::spawn(async move { run(&m3, &a3, click(3, 3)).await });
    until(|| driver("room-1") == Some(Driver::Agent)).await;
    third.abort();
    until(|| driver("room-1") == Some(Driver::None)).await;
    assert_eq!(m.lock().agent_calls, 0);
}

#[tokio::test]
async fn a_sideways_swipe_does_not_scroll() {
    let fake = Arc::new(Fake::default());
    let m = DesktopManager::new(fake);
    m.lock().view_guest = Some((1280, 960));
    let scroll = |dx: f64, dy: f64| ControlInput::Scroll {
        x: 0.5,
        y: 0.5,
        dx,
        dy,
    };
    assert_eq!(m.control_request(scroll(0.8, 0.0)), Ok(None));
    assert_eq!(m.control_request(scroll(0.8, 0.1)), Ok(None));
    assert_eq!(
        m.control_request(scroll(0.0, 0.3)),
        Ok(Some(Request::Input(DesktopInput::Scroll {
            x: 640,
            y: 480,
            notches: 3
        })))
    );
    assert_eq!(
        m.control_request(scroll(0.0, -0.01)),
        Ok(Some(Request::Input(DesktopInput::Scroll {
            x: 640,
            y: 480,
            notches: -1
        })))
    );
}

#[tokio::test]
async fn helper_problems_have_their_own_codes() {
    let fake = Arc::new(Fake::default());
    let m = DesktopManager::new(fake.clone());
    let a = caller("lane-a", "agent-a");
    fake.helper_off.store(true, Ordering::SeqCst);
    let o = run(&m, &a, DesktopCall::Screenshot).await;
    assert_eq!(code(&o), Some("desktop.helper_off"));
    fake.helper_off.store(false, Ordering::SeqCst);
    fake.old.store(true, Ordering::SeqCst);
    let o = run(&m, &a, DesktopCall::Screenshot).await;
    assert_eq!(code(&o), Some("desktop.helper_outdated"));
}

/// The rooms' side for the hub: everyone may view, nothing is sent anywhere.
struct OpenPort;

impl ViewPort for OpenPort {
    fn enabled(&self) -> bool {
        true
    }
    fn may_view(&self, _: &str, _: &str) -> bool {
        true
    }
    fn state_watchers(&self, _: &str) -> Vec<String> {
        Vec::new()
    }
    fn send(&self, _: &str, _: &'static str, _: &str, _: Value) -> bool {
        true
    }
    fn online(&self, _: &str) -> bool {
        true
    }
}

async fn until(mut f: impl FnMut() -> bool) {
    for _ in 0..100 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out");
}

#[tokio::test]
async fn the_owner_controls_from_the_phone_and_agents_wait() {
    let fake = Arc::new(Fake::default());
    let m = DesktopManager::new(fake.clone());
    m.live_hub().set_port(Arc::new(OpenPort));
    m.ensure_room("room-1");
    assert!(m.live_hub().open("phone", "room-1", VIEW_AGENT).is_some());
    // The view streams: a frame was taken.
    until(|| m.lock().view_guest.is_some()).await;
    m.control_start("phone", "room-1").unwrap();
    assert!(m.human_driving());
    let a = caller("lane-a", "agent-a");
    let o = run(&m, &a, DesktopCall::Screenshot).await;
    assert_eq!(code(&o), Some("desktop.human_driving"));
    // A tap in the middle of the frame is the guest's middle.
    m.live_hub()
        .control_input(
            "phone",
            "room-1",
            VIEW_AGENT,
            ControlInput::Tap { x: 0.5, y: 0.5 },
        )
        .unwrap();
    until(|| !fake.inputs().is_empty()).await;
    assert_eq!(
        fake.inputs(),
        vec![DesktopInput::Click {
            x: 640,
            y: 480,
            button: MouseButton::Left,
            count: 1
        }]
    );
    // Korean from the phone is refused too (the phone is told, nothing is typed).
    assert_eq!(
        m.control_request(ControlInput::Text(zeroize::Zeroizing::new("한글".into()))),
        Err("desktop.text_not_ascii")
    );
    // A second room's view can't take the VM while the first controls it.
    m.ensure_room("room-2");
    assert!(m.live_hub().open("tablet", "room-2", VIEW_AGENT).is_some());
    assert_eq!(
        m.control_start("tablet", "room-2"),
        Err("browser.control_busy")
    );
    m.live_hub().control_end("phone", "room-1", VIEW_AGENT);
    assert!(!m.human_driving());
    assert!(!run(&m, &a, DesktopCall::Screenshot).await.is_error);
}

/// Like [`OpenPort`], and keeps the frames sent: (device, frameId).
#[derive(Default)]
struct FramePort {
    frames: Mutex<Vec<(String, u64)>>,
}

impl ViewPort for FramePort {
    fn enabled(&self) -> bool {
        true
    }
    fn may_view(&self, _: &str, _: &str) -> bool {
        true
    }
    fn state_watchers(&self, _: &str) -> Vec<String> {
        Vec::new()
    }
    fn send(&self, device: &str, kind: &'static str, _: &str, payload: Value) -> bool {
        if kind == crate::browser::live::FRAME_EVENT {
            let id = payload["frameId"].as_u64().unwrap();
            self.frames.lock().unwrap().push((device.to_owned(), id));
        }
        true
    }
    fn online(&self, _: &str) -> bool {
        true
    }
}

/// A screen that did not change is not sent again; a view opened later still gets it; a
/// changed screen goes out.
#[tokio::test]
async fn an_unchanged_screen_is_not_sent_again() {
    let fake = Arc::new(Fake::default());
    let m = DesktopManager::new(fake.clone());
    let port = Arc::new(FramePort::default());
    m.live_hub().set_port(port.clone());
    let sent = |d: &str| -> Vec<u64> {
        port.frames
            .lock()
            .unwrap()
            .iter()
            .filter(|(x, _)| x == d)
            .map(|(_, id)| *id)
            .collect()
    };
    m.ensure_room("room-1");
    assert!(m.live_hub().open("phone", "room-1", VIEW_AGENT).is_some());
    until(|| sent("phone").len() == 1).await;
    let first = sent("phone")[0];
    m.live_hub().ack("phone", "room-1", VIEW_AGENT, first);
    // Several frames were taken meanwhile; none was new.
    let shots = |f: &Fake| {
        f.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|r| matches!(r, Request::Screen { .. }))
            .count()
    };
    let before = shots(&fake);
    until(|| shots(&fake) >= before + 3).await;
    assert_eq!(sent("phone"), vec![first]);
    // A second device opening the view gets the current screen.
    assert!(m.live_hub().open("tablet", "room-1", VIEW_AGENT).is_some());
    until(|| sent("tablet").len() == 1).await;
    // The screen changes: the phone gets it.
    fake.screen.store(1, Ordering::SeqCst);
    until(|| sent("phone").len() == 2).await;
}

// ------------------------------------------------------------------ the idle watch

fn count(f: &Fake, which: fn(&Request) -> bool) -> usize {
    f.seen.lock().unwrap().iter().filter(|r| which(r)).count()
}

fn is_status(r: &Request) -> bool {
    matches!(r, Request::Status {})
}

fn is_stop(r: &Request) -> bool {
    matches!(r, Request::Stop {})
}

/// A manager whose VM has run two hours, last used now, with no VM window open.
fn idle_setup() -> (Arc<Fake>, Arc<DesktopManager>, Arc<AtomicBool>) {
    let fake = Arc::new(Fake::default());
    fake.uptime_s.store(2 * 3600, Ordering::SeqCst);
    let m = DesktopManager::new(fake.clone());
    let window = Arc::new(AtomicBool::new(false));
    let w = window.clone();
    let _ = m
        .window_probe
        .set(Arc::new(move || w.load(Ordering::SeqCst)));
    m.used();
    (fake, m, window)
}

fn later(minutes: u64) -> Instant {
    Instant::now() + Duration::from_secs(minutes * 60)
}

/// An hour without use: the VM is shut down; then the helper is not asked every minute while
/// the VM is off; the next agent call starts it again.
#[tokio::test]
async fn an_idle_vm_is_shut_down_and_not_polled_while_off() {
    let (fake, m, _) = idle_setup();
    // Not yet an hour.
    m.idle_tick(later(59)).await;
    assert_eq!(count(&fake, is_status), 0);
    m.idle_tick(later(61)).await;
    assert_eq!(count(&fake, is_stop), 1);
    assert!(fake.off.load(Ordering::SeqCst));
    assert!(!m.lock().stopping);
    // Off: the next minutes do not ask the helper.
    for min in 62..100 {
        m.idle_tick(later(min)).await;
    }
    assert_eq!(count(&fake, is_status), 1);
    // Much later it is asked again (the owner may have started it from the PC app).
    m.idle_tick(later(122)).await;
    assert_eq!(count(&fake, is_status), 2);
    // The next agent call starts it.
    let a = caller("lane-a", "agent-a");
    let o = run(&m, &a, DesktopCall::Screenshot).await;
    assert_eq!(code(&o), Some("desktop.starting"));
    until(|| !m.lock().starting).await;
    assert!(!fake.off.load(Ordering::SeqCst));
}

/// Agent calls, a `desktop_wait`, an open phone view, the owner's VM window and a VM that has
/// not run an hour yet keep it on.
#[tokio::test]
async fn uses_keep_the_vm_on() {
    let (fake, m, window) = idle_setup();
    let a = caller("lane-a", "agent-a");
    // A desktop_wait is a use.
    m.lock().last_use = Some(Instant::now() - Duration::from_secs(1));
    let before = m.lock().last_use;
    assert!(!run(&m, &a, DesktopCall::Wait { ms: 1 }).await.is_error);
    assert!(m.lock().last_use > before);
    // An agent call under way.
    m.lock().agent_calls = 1;
    m.idle_tick(later(61)).await;
    m.lock().agent_calls = 0;
    assert_eq!(count(&fake, is_status), 0);
    // An open view.
    m.lock().streaming.insert("room-1".into());
    m.idle_tick(later(122)).await;
    m.lock().streaming.clear();
    assert_eq!(count(&fake, is_status), 0);
    // The owner's VM window.
    window.store(true, Ordering::SeqCst);
    m.idle_tick(later(183)).await;
    assert_eq!(count(&fake, is_status), 1);
    window.store(false, Ordering::SeqCst);
    // Started 10 minutes ago (from the PC app): asked again when it has run an hour.
    fake.uptime_s.store(600, Ordering::SeqCst);
    m.idle_tick(later(244)).await;
    assert_eq!(count(&fake, is_status), 2);
    m.idle_tick(later(250)).await;
    assert_eq!(count(&fake, is_status), 2);
    fake.uptime_s.store(2 * 3600, Ordering::SeqCst);
    m.idle_tick(later(295)).await;
    assert_eq!(count(&fake, is_status), 3);
    assert_eq!(count(&fake, is_stop), 1);
}

/// A use while the helper is asked keeps the VM on.
#[tokio::test]
async fn a_use_during_the_look_keeps_the_vm_on() {
    let (fake, m, _) = idle_setup();
    fake.delay_ms.store(300, Ordering::SeqCst);
    let m1 = m.clone();
    let tick = tokio::spawn(async move { m1.idle_tick(later(61)).await });
    until(|| fake.running.load(Ordering::SeqCst) == 1).await;
    // A phone view opens meanwhile, and closes again before the last look.
    m.set_streaming("room-1", true);
    m.lock().streaming.clear();
    tick.await.unwrap();
    assert_eq!(count(&fake, is_status), 1);
    assert_eq!(count(&fake, is_stop), 0);
    assert!(!fake.off.load(Ordering::SeqCst));
}

/// Agent calls while the VM goes down hear `desktop.stopping` and start nothing; after it, the
/// next call starts it.
#[tokio::test]
async fn calls_during_the_shutdown_hear_stopping() {
    let (fake, m, _) = idle_setup();
    fake.stop_ms.store(500, Ordering::SeqCst);
    let m1 = m.clone();
    let tick = tokio::spawn(async move { m1.idle_tick(later(61)).await });
    until(|| m.lock().stopping).await;
    let a = caller("lane-a", "agent-a");
    for call in [DesktopCall::Screenshot, click(1, 1)] {
        assert_eq!(code(&run(&m, &a, call).await), Some("desktop.stopping"));
    }
    tick.await.unwrap();
    assert!(!m.lock().stopping);
    assert_eq!(count(&fake, |r| matches!(r, Request::Start {})), 0);
    assert!(fake.inputs().is_empty());
    assert_eq!(m.lock().start_failed, None);
    let o = run(&m, &a, DesktopCall::Screenshot).await;
    assert_eq!(code(&o), Some("desktop.starting"));
    until(|| !m.lock().starting).await;
    assert!(!run(&m, &a, DesktopCall::Screenshot).await.is_error);
}

/// The owner's VM window is looked for on every tick while the VM runs: closed after the hour has
/// nearly passed, the VM stays on until an hour after the last tick that saw it open. Once the VM
/// is off, it is not looked for.
#[tokio::test]
async fn a_closed_vm_window_counts_until_it_was_last_seen() {
    let fake = Arc::new(Fake::default());
    fake.uptime_s.store(2 * 3600, Ordering::SeqCst);
    let m = DesktopManager::new(fake.clone());
    let window = Arc::new(AtomicBool::new(true));
    let looks = Arc::new(AtomicUsize::new(0));
    let (w, l) = (window.clone(), looks.clone());
    let _ = m.window_probe.set(Arc::new(move || {
        l.fetch_add(1, Ordering::SeqCst);
        w.load(Ordering::SeqCst)
    }));
    // A screenshot shows that the VM runs.
    let a = caller("lane-a", "agent-a");
    assert!(!run(&m, &a, DesktopCall::Screenshot).await.is_error);
    m.idle_tick(later(30)).await;
    m.idle_tick(later(55)).await;
    assert_eq!(looks.load(Ordering::SeqCst), 2);
    window.store(false, Ordering::SeqCst);
    for min in [56, 61, 114] {
        m.idle_tick(later(min)).await;
    }
    assert_eq!(count(&fake, is_status), 0);
    assert_eq!(count(&fake, is_stop), 0);
    m.idle_tick(later(116)).await;
    assert_eq!(count(&fake, is_stop), 1);
    let seen = looks.load(Ordering::SeqCst);
    m.idle_tick(later(117)).await;
    assert_eq!(looks.load(Ordering::SeqCst), seen);
}

/// The owner's idle time is read on every look: a shorter time takes effect without a restart
/// but still counts from the last use, and a wait set under the old time is dropped.
#[tokio::test]
async fn the_owners_idle_time_counts_from_the_last_use() {
    let (fake, m, _) = idle_setup();
    let idle = Arc::new(IdleOff::new(Some(120)));
    m.set_idle_off(idle.clone());
    m.idle_tick(later(70)).await;
    assert_eq!(count(&fake, is_status), 0);
    // A use at minute 60, then the owner picks 15 minutes: not before minute 75.
    m.lock().last_use = Some(later(60));
    idle.set(Some(15));
    m.idle_tick(later(70)).await;
    assert_eq!(count(&fake, is_status), 0);
    m.idle_tick(later(76)).await;
    assert_eq!(count(&fake, is_stop), 1);
    // Off: asked again after the time in effect, and at once after the owner changes it.
    m.idle_tick(later(80)).await;
    assert_eq!(count(&fake, is_status), 1);
    // The wait set under 15 minutes ends at minute 91; under 30 it is asked at minute 90.
    idle.set(Some(30));
    m.idle_tick(later(90)).await;
    assert_eq!(count(&fake, is_status), 2);
    m.idle_tick(later(100)).await;
    assert_eq!(count(&fake, is_status), 2);
}

/// "Never": nothing is asked or shut down, but the uses are still noted, so a time chosen later
/// counts from the last use.
#[tokio::test]
async fn never_shuts_nothing_down_but_notes_the_uses() {
    let (fake, m, _) = idle_setup();
    let idle = Arc::new(IdleOff::new(None));
    assert_eq!(idle.minutes(), None);
    m.set_idle_off(idle.clone());
    for min in [61, 200, 1000] {
        m.idle_tick(later(min)).await;
    }
    assert_eq!(count(&fake, is_status), 0);
    assert_eq!(count(&fake, is_stop), 0);
    // An open phone view at minute 1000 is a use.
    m.lock().streaming.insert("room-1".into());
    m.idle_tick(later(1000)).await;
    m.lock().streaming.clear();
    idle.set(Some(30));
    assert_eq!(idle.minutes(), Some(30));
    m.idle_tick(later(1020)).await;
    assert_eq!(count(&fake, is_status), 0);
    m.idle_tick(later(1031)).await;
    assert_eq!(count(&fake, is_stop), 1);
}

mod cred;
mod guest;
