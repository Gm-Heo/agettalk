//! The live-view hub over a fake port and a fake page: who gets what, one frame in flight,
//! the size cap, the switch, the screencast's start and stop.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde_json::Value;

use super::engine::{PageState, PageView, ViewAction, ViewFrame};
use super::live::{FRAME_EVENT, LiveHub, MAX_FRAME_BYTES, STATE_EVENT, ViewLimits, ViewPort};
use super::manager::Driver;

const G: &str = "grp-1";
const AG: &str = "agent-1";
const LANE: &str = "lane-1";
const SES: &str = "ses-1";

#[derive(Default)]
struct Port {
    off: AtomicBool,
    viewers: Mutex<HashSet<String>>,
    watchers: Mutex<Vec<String>>,
    /// Devices whose queue is full.
    full: Mutex<HashSet<String>>,
    sent: Mutex<Vec<(String, &'static str, Value)>>,
    /// Devices with a WebSocket open.
    online: Mutex<HashSet<String>>,
    /// Remote control starts and ends told to the port (the audit): (device, started, reason).
    changes: Mutex<Vec<(String, bool, String)>>,
}

impl Port {
    fn take(&self) -> Vec<(String, &'static str, Value)> {
        std::mem::take(&mut *self.sent.lock().unwrap())
    }
    fn frames_to(&self, d: &str) -> Vec<Value> {
        self.take()
            .into_iter()
            .filter(|(to, k, _)| to == d && *k == FRAME_EVENT)
            .map(|(_, _, p)| p)
            .collect()
    }
}

impl ViewPort for Port {
    fn enabled(&self) -> bool {
        !self.off.load(Ordering::SeqCst)
    }
    fn may_view(&self, device: &str, group: &str) -> bool {
        group == G && self.viewers.lock().unwrap().contains(device)
    }
    fn state_watchers(&self, group: &str) -> Vec<String> {
        self.watchers
            .lock()
            .unwrap()
            .iter()
            .filter(|d| self.may_view(d, group))
            .cloned()
            .collect()
    }
    fn send(&self, device: &str, kind: &'static str, _group: &str, payload: Value) -> bool {
        if self.full.lock().unwrap().contains(device) {
            return false;
        }
        self.sent
            .lock()
            .unwrap()
            .push((device.to_owned(), kind, payload));
        true
    }
    fn online(&self, device: &str) -> bool {
        self.online.lock().unwrap().contains(device)
    }
    fn control_changed(&self, device: &str, _g: &str, _a: &str, started: bool, reason: &str) {
        self.changes
            .lock()
            .unwrap()
            .push((device.to_owned(), started, reason.to_owned()));
    }
}

/// The only events sent: one `browser.state` `off` with nothing of the page, to `d`.
fn assert_only_off(sent: Vec<(String, &'static str, Value)>, d: &str) {
    assert_eq!(sent.len(), 1, "{sent:?}");
    let (to, k, p) = &sent[0];
    assert_eq!((to.as_str(), *k), (d, STATE_EVENT));
    assert_eq!(p["state"], "off");
    assert!(p.get("origin").is_none() && p.get("title").is_none());
}

#[derive(Default)]
struct View(Mutex<Vec<bool>>);

impl PageView for View {
    fn set_streaming(&self, on: bool) {
        self.0.lock().unwrap().push(on);
    }
}

impl View {
    fn calls(&self) -> Vec<bool> {
        self.0.lock().unwrap().clone()
    }
}

struct Fx {
    hub: Arc<LiveHub>,
    port: Arc<Port>,
    view: Arc<View>,
}

fn fx() -> Fx {
    let hub = LiveHub::new(ViewLimits {
        // The ticker never runs by itself here: `tick_for_test` is called by hand.
        tick: Duration::from_secs(3600),
        ..ViewLimits::default()
    });
    let port = Arc::new(Port::default());
    port.viewers.lock().unwrap().insert("dev-a".into());
    hub.set_port(port.clone());
    let view = Arc::new(View::default());
    hub.context_opened(LANE, SES, Some(G), AG);
    hub.page_attached(LANE, SES, Some(view.clone() as Arc<dyn PageView>));
    Fx { hub, port, view }
}

/// A well-formed JPEG of `n` bytes (only its markers are looked at).
fn jpeg(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n.max(4)];
    v[..3].copy_from_slice(&[0xff, 0xd8, 0xff]);
    let l = v.len();
    v[l - 2..].copy_from_slice(&[0xff, 0xd9]);
    v
}

fn frame(n: usize, masked: bool) -> ViewFrame {
    ViewFrame {
        jpeg: jpeg(n),
        w: 400,
        h: 300,
        masked,
        css_w: 800,
        css_h: 600,
    }
}

#[tokio::test]
async fn state_goes_to_viewers_that_asked_only() {
    let f = fx();
    f.port.take();
    // Not asked: an old phone gets nothing, whatever happens.
    f.hub.driver(LANE, SES, Driver::Agent);
    assert!(f.port.take().is_empty());

    // Asked, and a viewer: each change once (no repeats of the same state).
    f.port.watchers.lock().unwrap().push("dev-a".into());
    f.port.watchers.lock().unwrap().push("dev-b".into());
    f.hub.page_state(
        LANE,
        SES,
        PageState {
            loading: false,
            url: "https://example.com/private/path?q=secret".into(),
            title: "Hello\n\u{202e}World".into(),
            tabs: 2,
        },
    );
    let sent = f.port.take();
    assert_eq!(sent.len(), 1, "{sent:?}");
    let (to, kind, p) = &sent[0];
    assert_eq!((to.as_str(), *kind), ("dev-a", STATE_EVENT));
    assert_eq!(p["state"], "agent");
    assert_eq!(p["roomId"], G);
    assert_eq!(p["agentId"], AG);
    assert_eq!(p["tabs"], 2);
    // The origin only: no path, no query.
    assert_eq!(p["origin"], "https://example.com");
    assert_eq!(p["title"], "Hello World");
    assert!(p.get("laneId").is_none());
    f.hub.page_state(
        LANE,
        SES,
        PageState {
            loading: false,
            url: "https://example.com/other".into(),
            title: "Hello World".into(),
            tabs: 2,
        },
    );
    assert!(f.port.take().is_empty(), "the same state is not sent again");

    // The agent's call ended: `agent` lingers, then `idle`.
    f.hub.driver(LANE, SES, Driver::None);
    assert!(f.port.take().is_empty());
    f.hub.tick_for_test(Instant::now() + Duration::from_secs(5));
    let sent = f.port.take();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].2["state"], "idle");

    // The context closed: `off`.
    f.hub.context_closed(LANE, SES);
    let sent = f.port.take();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].2["state"], "off");
    assert!(sent[0].2.get("origin").is_none());
}

#[tokio::test]
async fn frames_only_to_an_open_view_one_in_flight() {
    let f = fx();
    assert!(
        !f.hub.streaming_for_test(LANE, SES),
        "no view: no screencast"
    );
    f.hub.frame(LANE, SES, frame(100, false));
    assert!(f.port.frames_to("dev-a").is_empty(), "no view open");

    let st = f.hub.open("dev-a", G, AG).unwrap();
    assert_eq!(st["state"], "idle");
    assert!(f.hub.streaming_for_test(LANE, SES));
    assert_eq!(f.view.calls(), [true]);
    // The cached frame at once.
    let got = f.port.frames_to("dev-a");
    assert_eq!(got.len(), 1);
    let id1 = got[0]["frameId"].as_u64().unwrap();
    assert_eq!(got[0]["w"], 400);
    assert_eq!(got[0]["masked"], false);
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(got[0]["jpeg"].as_str().unwrap())
        .unwrap();
    assert_eq!(bytes, jpeg(100));

    // Not acked yet: newer frames wait (latest wins), even past the rate.
    f.hub.frame(LANE, SES, frame(110, false));
    f.hub.frame(LANE, SES, frame(120, true));
    f.hub
        .tick_for_test(Instant::now() + Duration::from_millis(500));
    assert!(f.port.frames_to("dev-a").is_empty());

    // Acked: the newest goes after the rate's gap.
    f.hub.ack("dev-a", G, AG, id1);
    f.hub
        .tick_for_test(Instant::now() + Duration::from_millis(400));
    let got = f.port.frames_to("dev-a");
    assert_eq!(got.len(), 1);
    assert_eq!(got[0]["masked"], true);
    let id2 = got[0]["frameId"].as_u64().unwrap();
    assert!(id2 > id1);
    // An ack of a frame never sent, or of another agent, does nothing.
    f.hub.ack("dev-a", G, AG, id2 + 10);
    f.hub.ack("dev-a", G, "agent-2", id2);
    f.hub.frame(LANE, SES, frame(130, false));
    f.hub
        .tick_for_test(Instant::now() + Duration::from_millis(400));
    assert!(f.port.frames_to("dev-a").is_empty());

    // No ack within the wait: the next one goes anyway; no ack for long: the view closes.
    f.hub.tick_for_test(Instant::now() + Duration::from_secs(3));
    assert_eq!(f.port.frames_to("dev-a").len(), 1);
    f.hub
        .tick_for_test(Instant::now() + Duration::from_secs(31));
    assert!(!f.hub.has_view_for_test("dev-a"));
    assert!(
        !f.hub.streaming_for_test(LANE, SES),
        "stopped with the last view"
    );
    assert_eq!(f.view.calls(), [true, false]);
}

#[tokio::test]
async fn a_full_queue_drops_and_retries_the_newest() {
    let f = fx();
    f.port.full.lock().unwrap().insert("dev-a".into());
    f.hub.open("dev-a", G, AG).unwrap();
    f.hub.frame(LANE, SES, frame(100, false));
    assert!(f.port.take().is_empty());
    f.hub.frame(LANE, SES, frame(140, false));
    f.port.full.lock().unwrap().clear();
    f.hub
        .tick_for_test(Instant::now() + Duration::from_millis(400));
    let got = f.port.frames_to("dev-a");
    assert_eq!(got.len(), 1, "one frame, the newest");
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(got[0]["jpeg"].as_str().unwrap())
        .unwrap();
    assert_eq!(bytes.len(), 140);
}

#[tokio::test]
async fn oversized_or_wrong_frames_are_dropped() {
    let f = fx();
    f.hub.open("dev-a", G, AG).unwrap();
    f.port.take();
    // Too big for one WebSocket frame once in base64.
    f.hub.frame(LANE, SES, frame(MAX_FRAME_BYTES, false));
    // Not a JPEG.
    let mut png = frame(100, false);
    png.jpeg[..4].copy_from_slice(&[0x89, b'P', b'N', b'G']);
    f.hub.frame(LANE, SES, png);
    // No size.
    let mut empty = frame(100, false);
    empty.w = 0;
    f.hub.frame(LANE, SES, empty);
    f.hub.tick_for_test(Instant::now() + Duration::from_secs(1));
    assert!(f.port.take().is_empty());
    // The largest allowed one fits a frame.
    f.hub
        .frame(LANE, SES, frame(super::live::MAX_JPEG_BYTES, false));
    let got = f.port.frames_to("dev-a");
    assert_eq!(got.len(), 1);
    assert!(serde_json::to_vec(&got[0]).unwrap().len() < MAX_FRAME_BYTES);
}

#[tokio::test]
async fn rights_and_the_switch_are_read_for_every_frame() {
    let f = fx();
    f.hub.open("dev-a", G, AG).unwrap();
    f.port.take();
    // `view` taken away: no frame, the view ends (a last `off`), the screencast stops.
    f.port.viewers.lock().unwrap().clear();
    f.hub.frame(LANE, SES, frame(100, false));
    assert_only_off(f.port.take(), "dev-a");
    assert!(!f.hub.has_view_for_test("dev-a"));
    assert!(!f.hub.streaming_for_test(LANE, SES));

    // The switch off: views close, nothing is sent.
    f.port.viewers.lock().unwrap().insert("dev-a".into());
    f.hub.open("dev-a", G, AG).unwrap();
    assert!(f.hub.streaming_for_test(LANE, SES));
    // (the cached frame came with the open)
    assert_eq!(f.port.frames_to("dev-a").len(), 1);
    f.port.off.store(true, Ordering::SeqCst);
    f.hub.frame(LANE, SES, frame(100, false));
    f.hub.tick_for_test(Instant::now());
    assert!(!f.hub.has_view_for_test("dev-a"));
    assert!(!f.hub.streaming_for_test(LANE, SES));
    assert_only_off(f.port.take(), "dev-a");
}

#[tokio::test]
async fn a_view_that_loses_its_rights_while_idle_ends_with_off() {
    // A static page sends no frames: the tick reads the rights of every open view.
    let f = fx();
    f.hub.open("dev-a", G, AG).unwrap();
    f.port.take();
    f.port.viewers.lock().unwrap().clear();
    f.hub.tick_for_test(Instant::now());
    assert!(!f.hub.has_view_for_test("dev-a"));
    assert!(!f.hub.streaming_for_test(LANE, SES));
    assert_only_off(f.port.take(), "dev-a");
}

#[tokio::test]
async fn no_ack_for_long_ends_the_view_with_off() {
    let f = fx();
    f.hub.open("dev-a", G, AG).unwrap();
    f.hub.frame(LANE, SES, frame(100, false));
    assert_eq!(f.port.frames_to("dev-a").len(), 1);
    f.hub
        .tick_for_test(Instant::now() + Duration::from_secs(31));
    assert!(!f.hub.has_view_for_test("dev-a"));
    let sent: Vec<_> = f
        .port
        .take()
        .into_iter()
        .filter(|(_, k, _)| *k == STATE_EVENT)
        .collect();
    assert_only_off(sent, "dev-a");
}

#[tokio::test]
async fn an_open_view_gets_its_state_again_as_a_keepalive() {
    let f = fx();
    f.hub.driver(LANE, SES, Driver::Agent);
    f.hub.open("dev-a", G, AG).unwrap();
    f.port.take();
    f.hub.tick_for_test(Instant::now() + Duration::from_secs(1));
    assert!(f.port.take().is_empty(), "not yet");
    f.hub.tick_for_test(Instant::now() + Duration::from_secs(6));
    let sent = f.port.take();
    let states: Vec<_> = sent.iter().filter(|(_, k, _)| *k == STATE_EVENT).collect();
    assert_eq!(states.len(), 1);
    assert_eq!(states[0].0, "dev-a");
    assert_eq!(states[0].2["state"], "agent");
    assert!(f.hub.has_view_for_test("dev-a"));
}

#[tokio::test]
async fn device_gone_keeps_a_view_of_a_device_that_is_back() {
    let f = fx();
    f.hub.open("dev-a", G, AG).unwrap();
    f.port.online.lock().unwrap().insert("dev-a".into());
    f.hub.device_gone("dev-a");
    assert!(f.hub.has_view_for_test("dev-a"));
    f.port.online.lock().unwrap().clear();
    f.hub.device_gone("dev-a");
    assert!(!f.hub.has_view_for_test("dev-a"));
}

#[tokio::test]
async fn an_action_from_before_the_open_is_not_shown() {
    let f = fx();
    f.hub
        .action(LANE, SES, ViewAction::Click { x: 1.0, y: 1.0 });
    f.hub.frame(LANE, SES, frame(100, false));
    f.hub.open("dev-a", G, AG).unwrap();
    let got = f.port.frames_to("dev-a");
    assert_eq!(got.len(), 1);
    assert!(got[0].get("action").is_none());
}

#[tokio::test]
async fn one_view_per_device_and_close_stops_the_screencast() {
    let f = fx();
    f.port.viewers.lock().unwrap().insert("dev-b".into());
    f.hub.open("dev-a", G, AG).unwrap();
    f.hub.open("dev-b", G, AG).unwrap();
    // A second open by the same device replaces its view (here: another agent).
    f.hub.open("dev-a", G, "agent-2").unwrap();
    assert!(f.hub.streaming_for_test(LANE, SES), "dev-b still views it");
    // Closing a view the device does not have does nothing.
    f.hub.close("dev-b", G, "agent-2");
    assert!(f.hub.streaming_for_test(LANE, SES));
    let st = f.hub.close("dev-b", G, AG);
    assert_eq!(st["agentId"], AG);
    assert!(!f.hub.streaming_for_test(LANE, SES));
    f.hub.device_gone("dev-a");
    assert!(!f.hub.has_view_for_test("dev-a"));
    assert_eq!(f.view.calls(), [true, false]);
}

#[tokio::test]
async fn the_action_overlay_is_scaled_and_cleaned() {
    let f = fx();
    f.hub.open("dev-a", G, AG).unwrap();
    f.port.take();
    f.hub
        .action(LANE, SES, ViewAction::Click { x: 400.0, y: 300.0 });
    f.hub.frame(LANE, SES, frame(100, false));
    let got = f.port.frames_to("dev-a");
    let a = &got[0]["action"];
    assert_eq!(a["kind"], "click");
    // CSS 800x600 shown as 400x300.
    assert_eq!((a["x"].as_u64(), a["y"].as_u64()), (Some(200), Some(150)));
    assert!(a["at"].as_str().is_some_and(|s| s.ends_with('Z')));
    f.hub
        .ack("dev-a", G, AG, got[0]["frameId"].as_u64().unwrap());

    f.hub.action(
        LANE,
        SES,
        ViewAction::Type {
            text: format!("line1\nline2{}", "x".repeat(200)),
        },
    );
    f.hub.frame(LANE, SES, frame(100, false));
    f.hub
        .tick_for_test(Instant::now() + Duration::from_millis(400));
    let got = f.port.frames_to("dev-a");
    let t = got[0]["action"]["text"].as_str().unwrap();
    assert!(t.starts_with("line1 line2"));
    assert_eq!(t.chars().count(), 80);
    f.hub
        .ack("dev-a", G, AG, got[0]["frameId"].as_u64().unwrap());

    // Shown once: the next frame has no action.
    f.hub.frame(LANE, SES, frame(100, false));
    f.hub
        .tick_for_test(Instant::now() + Duration::from_millis(800));
    let got = f.port.frames_to("dev-a");
    assert!(got[0].get("action").is_none());
    // A fill has no text ever.
    f.hub
        .ack("dev-a", G, AG, got[0]["frameId"].as_u64().unwrap());
    f.hub.action(LANE, SES, ViewAction::Fill);
    f.hub.frame(LANE, SES, frame(100, false));
    f.hub
        .tick_for_test(Instant::now() + Duration::from_millis(1200));
    let got = f.port.frames_to("dev-a");
    assert_eq!(got[0]["action"]["kind"], "fill");
    assert!(got[0]["action"].get("text").is_none());
}

/// A room's context is shared by its agents (owner decision 2026-12-17): a view of any agent
/// that used it shows it, with the context's one driver state.
#[tokio::test]
async fn a_shared_context_shows_for_every_agent_that_used_it() {
    let f = fx();
    let states = |f: &Fx| -> Vec<String> {
        f.hub
            .states_for(G)
            .iter()
            .map(|s| s["agentId"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(states(&f), [AG]);
    // Not used by agent-2 yet: nothing to show for it.
    assert_eq!(f.hub.open("dev-a", G, "agent-2").unwrap()["state"], "off");
    assert!(!f.hub.streaming_for_test(LANE, SES));
    f.hub.agent_joined(LANE, SES, "agent-2");
    f.hub.agent_joined(LANE, SES, "agent-2");
    assert_eq!(states(&f), [AG, "agent-2"]);
    // The view of agent-2 that was open now streams the same context.
    assert!(f.hub.streaming_for_test(LANE, SES));
    f.hub.driver(LANE, SES, Driver::Agent);
    for s in f.hub.states_for(G) {
        assert_eq!(s["state"], "agent", "{s}");
    }
    f.hub.context_closed(LANE, SES);
    assert!(states(&f).is_empty());
    assert!(!f.hub.streaming_for_test(LANE, SES));
}

// ---------------------------------------------------------------------- remote control

use super::engine::{ControlInput, ControlKey};
use super::live::{CONTROL_EVENT, ControlBegin, ControlGrant};

fn begin(f: &Fx, d: &str) -> ControlGrant {
    match f.hub.control_begin(d, G, AG) {
        Ok(ControlBegin::New(g)) => g,
        Ok(ControlBegin::Already) => panic!("already"),
        Err(e) => panic!("{e}"),
    }
}

/// The `browser.control` notices sent to `d`: (active, reason).
fn control_notices(sent: &[(String, &'static str, Value)], d: &str) -> Vec<(bool, String)> {
    sent.iter()
        .filter(|(to, k, _)| to == d && *k == CONTROL_EVENT)
        .map(|(_, _, p)| {
            (
                p["active"].as_bool().unwrap(),
                p["reason"].as_str().unwrap_or("").to_owned(),
            )
        })
        .collect()
}

#[tokio::test]
async fn control_needs_the_open_view_and_one_device_at_a_time() {
    let f = fx();
    f.port.viewers.lock().unwrap().insert("dev-b".into());
    f.port.watchers.lock().unwrap().push("dev-b".into());
    // No view open: refused, nothing changes.
    assert_eq!(f.hub.control_begin("dev-a", G, AG).err(), Some("browser.not_viewing"));
    f.hub.open("dev-a", G, AG).unwrap();
    // A view of an agent that never used the browser has no page to control.
    f.hub.open("dev-b", G, "agent-2").unwrap();
    assert_eq!(f.hub.control_begin("dev-b", G, "agent-2").err(), Some("browser.no_page"));
    f.port.take();
    let mut g = begin(&f, "dev-a");
    assert!(f.hub.controlled(LANE, SES));
    assert!(f.hub.control_live(LANE, SES, g.id));
    // Every viewer sees the owner driving.
    let sent = f.port.take();
    assert!(
        sent.iter()
            .any(|(to, k, p)| to == "dev-b" && *k == STATE_EVENT && p["state"] == "human"),
        "{sent:?}"
    );
    assert_eq!(f.port.changes.lock().unwrap().as_slice(), [("dev-a".to_owned(), true, "start".to_owned())]);
    // Again by the same device: nothing new; by another: busy.
    assert!(matches!(f.hub.control_begin("dev-a", G, AG), Ok(ControlBegin::Already)));
    f.hub.open("dev-b", G, AG).unwrap();
    assert_eq!(f.hub.control_begin("dev-b", G, AG).err(), Some("browser.control_busy"));
    assert_eq!(
        f.hub.control_input("dev-b", G, AG, ControlInput::Key(ControlKey::Enter)).err(),
        Some("browser.not_controlling")
    );
    // Inputs reach the worker in order.
    f.hub
        .control_input("dev-a", G, AG, ControlInput::Tap { x: 0.5, y: 0.25 })
        .unwrap();
    f.hub
        .control_input("dev-a", G, AG, ControlInput::Text("안녕".to_owned().into()))
        .unwrap();
    assert_eq!(g.inputs.recv().await, Some(ControlInput::Tap { x: 0.5, y: 0.25 }));
    assert_eq!(g.inputs.recv().await, Some(ControlInput::Text("안녕".to_owned().into())));
    // At most 20 a second.
    let mut refused = 0;
    for _ in 0..25 {
        if f.hub
            .control_input("dev-a", G, AG, ControlInput::Key(ControlKey::Tab))
            .is_err()
        {
            refused += 1;
        }
    }
    assert_eq!(refused, 7, "18 more fit this second");
    // The phone ends it: no notice (the answer says it), the audit has it, agents may go on.
    let p = f.hub.control_end("dev-a", G, AG);
    assert_eq!(p["active"], false);
    assert_eq!(p["reason"], "ended");
    assert!(!f.hub.controlled(LANE, SES));
    assert!(control_notices(&f.port.take(), "dev-a").is_empty());
    assert_eq!(f.port.changes.lock().unwrap()[1], ("dev-a".to_owned(), false, "ended".to_owned()));
    // The worker's channel closes once the queued inputs are taken.
    while g.inputs.recv().await.is_some() {}
    assert_eq!(
        f.hub.control_input("dev-a", G, AG, ControlInput::Key(ControlKey::Enter)).err(),
        Some("browser.not_controlling")
    );
    // Now the other device may.
    begin(&f, "dev-b");
}

#[tokio::test]
async fn control_ends_with_the_view_the_switch_idle_time_and_the_context() {
    // The view closes.
    let f = fx();
    f.hub.open("dev-a", G, AG).unwrap();
    begin(&f, "dev-a");
    f.port.take();
    f.hub.close("dev-a", G, AG);
    assert!(!f.hub.controlled(LANE, SES));
    assert_eq!(control_notices(&f.port.take(), "dev-a"), [(false, "view".to_owned())]);

    // Another view opens (a new view starts as view only), also of the same agent.
    f.hub.open("dev-a", G, AG).unwrap();
    begin(&f, "dev-a");
    f.port.take();
    f.hub.open("dev-a", G, AG).unwrap();
    assert!(!f.hub.controlled(LANE, SES));
    assert_eq!(control_notices(&f.port.take(), "dev-a"), [(false, "view".to_owned())]);

    // The device's connection goes (even if it is back already).
    begin(&f, "dev-a");
    f.port.online.lock().unwrap().insert("dev-a".into());
    f.hub.device_gone("dev-a");
    assert!(!f.hub.controlled(LANE, SES));
    assert!(f.hub.has_view_for_test("dev-a"), "the view of its new connection stays");

    // No input for a while.
    begin(&f, "dev-a");
    f.port.take();
    f.hub.tick_for_test(Instant::now() + Duration::from_secs(60));
    assert!(f.hub.controlled(LANE, SES));
    f.hub.tick_for_test(Instant::now() + Duration::from_secs(3 * 60 + 1));
    assert!(!f.hub.controlled(LANE, SES));
    assert!(control_notices(&f.port.take(), "dev-a").contains(&(false, "idle".to_owned())));

    // The feature goes off (or the emergency lock): view and control end at once.
    f.hub.open("dev-a", G, AG).unwrap();
    begin(&f, "dev-a");
    f.port.take();
    f.port.off.store(true, Ordering::SeqCst);
    f.hub.tick_for_test(Instant::now());
    assert!(!f.hub.controlled(LANE, SES));
    assert_eq!(control_notices(&f.port.take(), "dev-a"), [(false, "off".to_owned())]);
    f.port.off.store(false, Ordering::SeqCst);
    assert_eq!(f.hub.control_begin("dev-a", G, AG).err(), Some("browser.not_viewing"));

    // The rights go.
    f.hub.open("dev-a", G, AG).unwrap();
    begin(&f, "dev-a");
    f.port.take();
    f.port.viewers.lock().unwrap().remove("dev-a");
    f.hub.tick_for_test(Instant::now());
    assert!(!f.hub.controlled(LANE, SES));
    assert_eq!(control_notices(&f.port.take(), "dev-a"), [(false, "view".to_owned())]);
    f.port.viewers.lock().unwrap().insert("dev-a".into());

    // The context closes (idle, `browser_close`, revocation).
    f.hub.open("dev-a", G, AG).unwrap();
    begin(&f, "dev-a");
    f.port.take();
    f.hub.context_closed(LANE, SES);
    assert!(!f.hub.controlled(LANE, SES));
    assert_eq!(control_notices(&f.port.take(), "dev-a"), [(false, "closed".to_owned())]);

    // Every context closes (emergency lock).
    f.hub.context_opened(LANE, "ses-2", Some(G), AG);
    f.hub.open("dev-a", G, AG).unwrap();
    begin(&f, "dev-a");
    f.port.take();
    f.hub.all_closed();
    assert!(!f.hub.controlled(LANE, "ses-2"));
    assert_eq!(control_notices(&f.port.take(), "dev-a"), [(false, "closed".to_owned())]);
    // Each start was audited with its end.
    let ch = f.port.changes.lock().unwrap().clone();
    assert_eq!(ch.iter().filter(|c| c.1).count(), ch.iter().filter(|c| !c.1).count(), "{ch:?}");
}

#[tokio::test]
async fn the_controlling_view_gets_frames_faster() {
    let f = fx();
    f.hub.set_fps(2);
    f.hub.open("dev-a", G, AG).unwrap();
    f.hub.frame(LANE, SES, frame(100, false));
    let id = f.port.frames_to("dev-a")[0]["frameId"].as_u64().unwrap();
    f.hub.ack("dev-a", G, AG, id);
    // 2 fps: nothing 250 ms later.
    f.hub.frame(LANE, SES, frame(101, false));
    assert!(f.port.frames_to("dev-a").is_empty());
    begin(&f, "dev-a");
    f.port.take();
    f.hub.tick_for_test(Instant::now() + Duration::from_millis(250));
    assert_eq!(f.port.frames_to("dev-a").len(), 1, "5 fps while controlling");
}
