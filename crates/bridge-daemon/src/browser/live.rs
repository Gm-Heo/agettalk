//! The live view of an agent's browser on the phone (design `agent-browser.md` step 6, PROTOCOL
//! §13.10, capability `browser.view.v1`, gate `browser_live_view`).
//!
//! * **`browser.state`** `{v, roomId, agentId, state: off|idle|agent|human|loading, origin?,
//!   title?, tabs}` for each (chat room, agent) that used the room's browser context (one per
//!   room, shared by its agents: every agent of it shows the same page): sent when it changes to
//!   the devices that asked for it (`activity.watch{…, browser:true}`) and are viewers of the
//!   room now, and to a device with the view open. `origin` is the origin only (no path, no
//!   query); `title` at most [`MAX_TITLE_CHARS`] characters, cleaned, value-scanned.
//! * **`browser.frame`** `{v, roomId, agentId, frameId, w, h, jpeg, masked, action?}` only to
//!   the device that opened the view (`browser.view.open{roomId, agentId}`; one open view per
//!   device; `browser.view.close`, the device's last WebSocket closing, the room's `view` taken
//!   away, the feature turned off, or [`ViewLimits::no_ack_close`] without an ack end it; when
//!   the Bridge ends it, the device gets a last `browser.state` `off` with no origin or title).
//!   An open view gets its state again every [`ViewLimits::keepalive`] (the phone's watchdog).
//!   **One frame in flight** per device: the next goes after `browser.view.ack{…, frameId}` or
//!   [`ViewLimits::ack_wait`], at most [`ViewLimits::fps`] a second, newest only (a frame that
//!   came meanwhile replaces the waiting one). Sent through the outbox without waiting: a full
//!   queue drops it (the same frame is tried again later). A frame never exceeds the WebSocket
//!   frame limit ([`MAX_FRAME_BYTES`]; the engine lowers the quality, then the size).
//! * Frames are masked by the engine **before** they reach this hub (password inputs with a
//!   value, the fields the Bridge filled, text holding a filled value: `bridge_browser::mask`);
//!   the action overlay's text is masked there too (`••••`, nothing for a credential fill).
//! * **Memory only**: no sequence, never stored, replayed or audited. The last frame of each
//!   context is kept (a static page sends nothing, so a view opened later still gets one) and
//!   goes with the context.
//! * The screencast runs only while at least one view is open on the context
//!   ([`PageView::set_streaming`]).
//!
//! **Remote control** (`browser.control.v1`, owner decision 2026-12-17: whoever may view may
//! control, no extra permission): the device with a view open may take control of the context
//! it shows (`control_begin`; one device per context). While it controls, the context's state is
//! `human` and every agent call on it is refused with `browser.human_driving` (the manager looks
//! at [`LiveHub::controlled`] once a call's turn in the queue comes, so calls queued before are
//! refused too). Its inputs go through a bounded channel to the manager's worker, which runs them
//! one at a time in the context's queue (never between an agent call's steps). Control ends on
//! `browser.control.end`, the device's view ending for any reason (close, another view, its last
//! WebSocket, rights, the switch, no ack), the context closing (emergency lock included), or
//! [`ViewLimits::control_idle`] without input; the device gets `browser.control{active:false,
//! reason}` (unless it asked), and the port audits start and end (ids only). The controlling
//! view gets up to 5 frames a second.
//!
//! A leaf mutex: the port (rooms, outbox) and the pages are called outside it.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use super::engine::{ControlInput, PageState, PageView, ViewAction, ViewFrame};
use super::manager::Driver;

/// Announced while the feature is in effect (needs `ai.activity.v1`).
pub const VIEW_CAPABILITY: &str = "browser.view.v1";
/// Remote control of a viewed context; announced with [`VIEW_CAPABILITY`].
pub const CONTROL_CAPABILITY: &str = "browser.control.v1";
pub const STATE_EVENT: &str = "browser.state";
pub const FRAME_EVENT: &str = "browser.frame";
/// `browser.control{v, roomId, agentId, active, reason?, error?}`: only to the controlling device.
pub const CONTROL_EVENT: &str = "browser.control";
/// Inputs waiting for the page at most (more are refused `rate.limited`).
const CONTROL_QUEUE: usize = 32;
/// Inputs taken per device per second.
const INPUTS_PER_SEC: u32 = 20;
/// The controlling view's frame rate.
const CONTROL_FPS: u32 = 5;

/// Why control ended (`browser.control.reason`), fixed words.
pub mod end_reason {
    /// The phone asked (`browser.control.end`).
    pub const ENDED: &str = "ended";
    /// No input for [`super::ViewLimits::control_idle`].
    pub const IDLE: &str = "idle";
    /// The device's view ended (closed, another view, its connection, its rights, no ack).
    pub const VIEW: &str = "view";
    /// The feature was turned off or the emergency lock is on.
    pub const OFF: &str = "off";
    /// The browser context closed (idle, revocation, emergency lock, `browser_close`).
    pub const CLOSED: &str = "closed";
}
/// One WebSocket frame at most (PROTOCOL §9).
pub const MAX_FRAME_BYTES: usize = bridge_protocol::limits::MAX_FRAME_BYTES;
/// A frame's JPEG at most: its Base64 and the rest of the event fit in [`MAX_FRAME_BYTES`].
pub const MAX_JPEG_BYTES: usize = 180 * 1024;
/// Room for the envelope and the other fields of a `browser.frame`.
const FRAME_OVERHEAD: usize = 4 * 1024;
pub const MAX_TITLE_CHARS: usize = 80;
pub const MAX_ACTION_TEXT_CHARS: usize = 80;
/// Largest frame side accepted.
const MAX_SIDE: u32 = 4096;
/// Open views at most (one per device).
const MAX_VIEWS: usize = 64;
/// Acks taken per device per second (more are ignored).
const ACKS_PER_SEC: u32 = 20;

/// The live view's times and rate (tests shorten them).
#[derive(Debug, Clone, Copy)]
pub struct ViewLimits {
    /// Frames per second per device at most (2..=5).
    pub fps: u32,
    /// The next frame goes this long after one that was not acked.
    pub ack_wait: Duration,
    /// A view whose frames are not acked for this long is closed.
    pub no_ack_close: Duration,
    /// How often pacing, time-outs and the state's linger are looked at.
    pub tick: Duration,
    /// `agent` stays this long after a tool call (no flicker between calls).
    pub agent_linger: Duration,
    /// An open view gets its `browser.state` again at least this often (the phone's watchdog
    /// tells a static page from a lost link).
    pub keepalive: Duration,
    /// Remote control ends after this long without input.
    pub control_idle: Duration,
}

impl Default for ViewLimits {
    fn default() -> Self {
        Self {
            fps: 4,
            ack_wait: Duration::from_secs(2),
            no_ack_close: Duration::from_secs(30),
            tick: Duration::from_millis(100),
            agent_linger: Duration::from_secs(2),
            keepalive: Duration::from_secs(5),
            control_idle: Duration::from_secs(3 * 60),
        }
    }
}

impl ViewLimits {
    /// `fps` within 2..=5 (the owner's setting).
    pub fn with_fps(mut self, fps: u32) -> Self {
        self.fps = fps.clamp(2, 5);
        self
    }
}

/// What the hub needs from the rooms: the ACL (the chat room's; a lane has no ACL of its own),
/// the feature switch and the outbox.
pub trait ViewPort: Send + Sync {
    /// `browser_live_view` is in effect.
    fn enabled(&self) -> bool;
    /// `device` is, now, a viewer (`view` + `room.read`) of the chat room.
    fn may_view(&self, device: &str, group: &str) -> bool;
    /// The devices that asked for `browser.state` of the chat room and are viewers now.
    fn state_watchers(&self, group: &str) -> Vec<String>;
    /// A volatile event (no sequence) to `device`, never waiting. `false`: not taken.
    fn send(&self, device: &str, kind: &'static str, group: &str, payload: Value) -> bool;
    /// `device` has a WebSocket open now.
    fn online(&self, device: &str) -> bool;
    /// Remote control of (group, agent)'s context started or ended (`reason`: an
    /// [`end_reason`] word, or `start`), for the audit (ids only, never an input).
    fn control_changed(
        &self,
        _device: &str,
        _group: &str,
        _agent: &str,
        _started: bool,
        _reason: &str,
    ) {
    }
}

/// A started remote control: the context's id in the hub, its number, and the inputs for the
/// manager's worker.
pub struct ControlGrant {
    pub lane: String,
    pub session: String,
    pub id: u64,
    pub inputs: mpsc::Receiver<ControlInput>,
}

/// What `control_begin` did.
pub enum ControlBegin {
    New(ControlGrant),
    /// The device controls that context already.
    Already,
}

/// One context's remote control.
struct Ctl {
    device: String,
    group: String,
    agent: String,
    id: u64,
    last_input: Instant,
    inputs: (Instant, u32),
    tx: mpsc::Sender<ControlInput>,
}

/// A control the hub ended, told after its lock: (device, group, agent, the lane's pairs,
/// whether the device is told).
struct Ended {
    device: String,
    group: String,
    agent: String,
    pairs: Vec<(String, String)>,
    tell: bool,
    reason: &'static str,
}

/// A context's id as the manager gives it: `(chat room, n)` for a room's shared context,
/// `(lane, session#n)` for a lane of no room. `n` is new for each context, so a late call of a
/// closed one never reaches its successor.
type Key = (String, String);

struct Frame {
    id: u64,
    w: u32,
    h: u32,
    masked: bool,
    css_w: u32,
    css_h: u32,
    b64: Arc<str>,
}

struct Act {
    seq: u64,
    at: String,
    action: ViewAction,
}

struct LaneSt {
    group: Option<String>,
    /// The agents that used the context (a room's context is shared by its agents): a view
    /// of any of them shows it.
    agents: Vec<String>,
    order: u64,
    driver: Driver,
    agent_until: Option<Instant>,
    page: PageState,
    view: Option<Arc<dyn PageView>>,
    streaming: bool,
    frame: Option<Arc<Frame>>,
    act: Option<Arc<Act>>,
}

impl LaneSt {
    /// (chat room, agent) of each agent of the context; none without a room.
    fn pairs(&self) -> Vec<(String, String)> {
        let Some(g) = &self.group else {
            return Vec::new();
        };
        self.agents.iter().map(|a| (g.clone(), a.clone())).collect()
    }
}

struct ViewSt {
    group: String,
    agent: String,
    /// The newest frame id handed to the outbox.
    sent: u64,
    in_flight: Option<(u64, Instant)>,
    /// Since when a frame waits for an ack.
    unacked_since: Option<Instant>,
    last_sent: Option<Instant>,
    act_sent: u64,
    acks: (Instant, u32),
    /// When its `browser.state` is sent again (keepalive).
    keepalive_at: Instant,
}

#[derive(Default)]
struct HubSt {
    lanes: HashMap<Key, LaneSt>,
    views: HashMap<String, ViewSt>,
    /// (chat room, agent) → the last `browser.state` sent.
    last_state: HashMap<Key, Value>,
    next_frame: u64,
    next_order: u64,
    next_act: u64,
    ticking: bool,
    /// Remote control per context (one device each).
    controls: HashMap<Key, Ctl>,
    next_control: u64,
}

impl HubSt {
    /// Take out the controls `pred` picks (the caller tells them, outside the lock).
    fn take_controls(
        &mut self,
        tell: bool,
        reason: &'static str,
        pred: impl Fn(&Key, &Ctl) -> bool,
    ) -> Vec<Ended> {
        let keys: Vec<Key> = self
            .controls
            .iter()
            .filter(|(k, c)| pred(k, c))
            .map(|(k, _)| k.clone())
            .collect();
        keys.into_iter()
            .filter_map(|k| {
                let c = self.controls.remove(&k)?;
                let pairs = self.lanes.get(&k).map(LaneSt::pairs).unwrap_or_default();
                Some(Ended {
                    device: c.device,
                    group: c.group,
                    agent: c.agent,
                    pairs,
                    tell,
                    reason,
                })
            })
            .collect()
    }

    /// The controls of `device` (its view ended).
    fn take_controls_of(&mut self, device: &str, reason: &'static str) -> Vec<Ended> {
        self.take_controls(true, reason, |_, c| c.device == device)
    }

    /// The context a view of (group, agent) shows: the newest the agent used in the room (the
    /// room's one shared context).
    fn lane_for(&self, group: &str, agent: &str) -> Option<&Key> {
        self.lanes
            .iter()
            .filter(|(_, l)| {
                l.group.as_deref() == Some(group) && l.agents.iter().any(|a| a == agent)
            })
            .max_by_key(|(_, l)| l.order)
            .map(|(k, _)| k)
    }
}

/// See the module docs.
pub struct LiveHub {
    port: OnceLock<Arc<dyn ViewPort>>,
    st: Mutex<HubSt>,
    limits: Mutex<ViewLimits>,
    rt: tokio::runtime::Handle,
    me: Weak<LiveHub>,
}

impl std::fmt::Debug for LiveHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = self.lock();
        f.debug_struct("LiveHub")
            .field("lanes", &s.lanes.len())
            .field("views", &s.views.len())
            .finish_non_exhaustive()
    }
}

/// A delivery worked out under the lock, made after it.
struct Send1 {
    device: String,
    group: String,
    agent: String,
    frame: Arc<Frame>,
    act: Option<Arc<Act>>,
    prev_sent: u64,
    prev_act: u64,
    prev_unacked: Option<Instant>,
}

impl LiveHub {
    /// Call inside the runtime.
    pub fn new(limits: ViewLimits) -> Arc<Self> {
        Arc::new_cyclic(|me| Self {
            port: OnceLock::new(),
            st: Mutex::new(HubSt::default()),
            limits: Mutex::new(limits),
            rt: tokio::runtime::Handle::current(),
            me: me.clone(),
        })
    }

    /// The rooms' side (once). Until set, nothing is viewable.
    pub fn set_port(&self, port: Arc<dyn ViewPort>) {
        let _ = self.port.set(port);
    }

    /// The frame rate per device (clamped to 2..=5).
    pub fn set_fps(&self, fps: u32) {
        let mut l = self.limits.lock().unwrap_or_else(PoisonError::into_inner);
        *l = l.with_fps(fps);
    }

    fn lock(&self) -> MutexGuard<'_, HubSt> {
        self.st.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn limits(&self) -> ViewLimits {
        *self.limits.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn enabled(&self) -> bool {
        self.port.get().is_some_and(|p| p.enabled())
    }

    fn ensure_ticker(&self, s: &mut HubSt) {
        if s.ticking {
            return;
        }
        s.ticking = true;
        let weak = self.me.clone();
        let every = self.limits().tick;
        self.rt.spawn(async move {
            loop {
                tokio::time::sleep(every).await;
                let Some(h) = weak.upgrade() else {
                    return;
                };
                if !h.tick(Instant::now()) {
                    return;
                }
            }
        });
    }

    // ------------------------------------------------------------------ the manager's side

    /// A context was made (`group`: its chat room, `None` for a lane of no room, which is not
    /// viewable; `agent` from the caller's token).
    pub fn context_opened(&self, lane: &str, session: &str, group: Option<&str>, agent: &str) {
        let group = group.map(str::to_owned);
        {
            let mut s = self.lock();
            s.next_order += 1;
            let order = s.next_order;
            s.lanes.insert(
                (lane.to_owned(), session.to_owned()),
                LaneSt {
                    group: group.clone(),
                    agents: vec![agent.to_owned()],
                    order,
                    driver: Driver::None,
                    agent_until: None,
                    page: PageState::default(),
                    view: None,
                    streaming: false,
                    frame: None,
                    act: None,
                },
            );
            self.ensure_ticker(&mut s);
        }
        if let Some(g) = group {
            self.publish(&g, agent);
        }
    }

    /// Another agent uses the context (a room's shared one): its view shows it from now on.
    pub fn agent_joined(&self, lane: &str, session: &str, agent: &str) {
        let pair = {
            let mut s = self.lock();
            let Some(l) = s.lanes.get_mut(&(lane.to_owned(), session.to_owned())) else {
                return;
            };
            if l.agents.iter().any(|a| a == agent) {
                return;
            }
            l.agents.push(agent.to_owned());
            l.group.clone().map(|g| (g, agent.to_owned()))
        };
        if let Some((g, a)) = pair {
            self.publish(&g, &a);
            // A view of this agent opened before may show it now.
            self.sync_streaming();
            self.pump(Instant::now());
        }
    }

    /// The context closed (its page goes with it): `off` for each of its agents unless another
    /// context of the agent remains.
    pub fn context_closed(&self, lane: &str, session: &str) {
        let key = (lane.to_owned(), session.to_owned());
        let (gone, ended) = {
            let mut s = self.lock();
            let mut ended = s.take_controls(true, end_reason::CLOSED, |k, _| *k == key);
            // Its states are sent below (off).
            ended.iter_mut().for_each(|e| e.pairs.clear());
            (s.lanes.remove(&key), ended)
        };
        self.tell_ended(ended);
        let pairs = gone.map(|l| l.pairs()).unwrap_or_default();
        if pairs.is_empty() {
            return;
        }
        for (g, a) in pairs {
            self.publish(&g, &a);
        }
        self.sync_streaming();
    }

    /// Every context closed (the emergency lock, the Bridge's exit).
    pub fn all_closed(&self) {
        let (gone, ended): (Vec<LaneSt>, Vec<Ended>) = {
            let mut s = self.lock();
            s.last_state.clear();
            let mut ended = s.take_controls(true, end_reason::CLOSED, |_, _| true);
            ended.iter_mut().for_each(|e| e.pairs.clear());
            (s.lanes.drain().map(|(_, l)| l).collect(), ended)
        };
        self.tell_ended(ended);
        let pairs: HashSet<(String, String)> = gone
            .into_iter()
            .flat_map(|l| l.pairs())
            .collect();
        for (g, a) in pairs {
            self.publish(&g, &a);
        }
    }

    /// The context's page exists now (`view`: its live view, if it has one).
    pub fn page_attached(&self, lane: &str, session: &str, view: Option<Arc<dyn PageView>>) {
        {
            let mut s = self.lock();
            let Some(l) = s.lanes.get_mut(&(lane.to_owned(), session.to_owned())) else {
                return;
            };
            l.view = view;
            l.streaming = false;
            l.frame = None;
        }
        self.sync_streaming();
    }

    /// The context's page is gone (its browser died); a new one may come.
    pub fn page_detached(&self, lane: &str, session: &str) {
        let pair = {
            let mut s = self.lock();
            let Some(l) = s.lanes.get_mut(&(lane.to_owned(), session.to_owned())) else {
                return;
            };
            l.view = None;
            l.streaming = false;
            l.frame = None;
            l.page = PageState::default();
            l.pairs()
        };
        for (g, a) in pair {
            self.publish(&g, &a);
        }
    }

    /// Who acts in the context now.
    pub fn driver(&self, lane: &str, session: &str, driver: Driver) {
        let linger = self.limits().agent_linger;
        let pair = {
            let mut s = self.lock();
            let Some(l) = s.lanes.get_mut(&(lane.to_owned(), session.to_owned())) else {
                return;
            };
            if l.driver == Driver::Agent && driver != Driver::Agent {
                l.agent_until = Some(Instant::now() + linger);
            }
            l.driver = driver;
            l.pairs()
        };
        for (g, a) in pair {
            self.publish(&g, &a);
        }
    }

    /// A frame of the context's current tab (masked already). Checked here once more: a JPEG,
    /// within the size limits; anything else is dropped.
    pub fn frame(&self, lane: &str, session: &str, f: ViewFrame) {
        if !is_jpeg(&f.jpeg)
            || f.jpeg.len() > MAX_JPEG_BYTES
            || f.w == 0
            || f.h == 0
            || f.w > MAX_SIDE
            || f.h > MAX_SIDE
        {
            tracing::debug!("a live-view frame was refused");
            return;
        }
        let b64: Arc<str> = base64::engine::general_purpose::STANDARD
            .encode(&f.jpeg)
            .into();
        if b64.len() + FRAME_OVERHEAD > MAX_FRAME_BYTES {
            return;
        }
        let key = (lane.to_owned(), session.to_owned());
        {
            let mut s = self.lock();
            s.next_frame += 1;
            let id = s.next_frame;
            let Some(l) = s.lanes.get_mut(&key) else {
                return;
            };
            l.frame = Some(Arc::new(Frame {
                id,
                w: f.w,
                h: f.h,
                masked: f.masked,
                css_w: f.css_w.max(1),
                css_h: f.css_h.max(1),
                b64,
            }));
        }
        self.pump(Instant::now());
    }

    /// The current tab's state changed.
    pub fn page_state(&self, lane: &str, session: &str, st: PageState) {
        let pair = {
            let mut s = self.lock();
            let Some(l) = s.lanes.get_mut(&(lane.to_owned(), session.to_owned())) else {
                return;
            };
            l.page = st;
            l.pairs()
        };
        for (g, a) in pair {
            self.publish(&g, &a);
        }
    }

    /// What the agent did (shown with the next frame).
    pub fn action(&self, lane: &str, session: &str, action: ViewAction) {
        let at = now_rfc3339();
        let mut s = self.lock();
        s.next_act += 1;
        let seq = s.next_act;
        if let Some(l) = s.lanes.get_mut(&(lane.to_owned(), session.to_owned())) {
            l.act = Some(Arc::new(Act { seq, at, action }));
        }
    }

    // ------------------------------------------------------------------ the phone's side

    /// `browser.view.open{roomId, agentId}` (the caller checked `room.read`, the room's `view`,
    /// the feature): `device`'s one view from now on (an earlier one of the device ends). The
    /// answer is the current `browser.state`; the last frame follows at once if there is one.
    /// `None`: too many views.
    /// A remote control of the device ends (a new view starts as view only).
    pub fn open(&self, device: &str, group: &str, agent: &str) -> Option<Value> {
        let ended = self.lock().take_controls_of(device, end_reason::VIEW);
        self.tell_ended(ended);
        let state = {
            let mut s = self.lock();
            if !s.views.contains_key(device) && s.views.len() >= MAX_VIEWS {
                return None;
            }
            let now = Instant::now();
            // An action from before the view opened is not shown over its first frame.
            let act_sent = s
                .lane_for(group, agent)
                .and_then(|k| s.lanes.get(k))
                .and_then(|l| l.act.as_ref())
                .map_or(0, |a| a.seq);
            let keepalive_at = now + self.limits().keepalive;
            s.views.insert(
                device.to_owned(),
                ViewSt {
                    group: group.to_owned(),
                    agent: agent.to_owned(),
                    sent: 0,
                    in_flight: None,
                    unacked_since: None,
                    last_sent: None,
                    act_sent,
                    acks: (now, 0),
                    keepalive_at,
                },
            );
            self.ensure_ticker(&mut s);
            state_payload(&s, group, agent, now)
        };
        self.sync_streaming();
        self.pump(Instant::now());
        Some(state)
    }

    /// `browser.view.close{roomId, agentId}`: the device's view of that agent ends. The answer
    /// is the current `browser.state`.
    pub fn close(&self, device: &str, group: &str, agent: &str) -> Value {
        let ended = {
            let mut s = self.lock();
            if s.views
                .get(device)
                .is_some_and(|v| v.group == group && v.agent == agent)
            {
                s.views.remove(device);
                s.take_controls_of(device, end_reason::VIEW)
            } else {
                Vec::new()
            }
        };
        self.tell_ended(ended);
        let state = state_payload(&self.lock(), group, agent, Instant::now());
        self.sync_streaming();
        state
    }

    /// `browser.view.ack{roomId, agentId, frameId}`: the device showed that frame. Unknown or
    /// too many acks are ignored (no answer either way).
    pub fn ack(&self, device: &str, group: &str, agent: &str, frame_id: u64) {
        let now = Instant::now();
        {
            let mut s = self.lock();
            let Some(v) = s.views.get_mut(device) else {
                return;
            };
            if v.group != group || v.agent != agent || frame_id == 0 || frame_id > v.sent {
                return;
            }
            if now.saturating_duration_since(v.acks.0) >= Duration::from_secs(1) {
                v.acks = (now, 0);
            }
            if v.acks.1 >= ACKS_PER_SEC {
                return;
            }
            v.acks.1 += 1;
            match v.in_flight {
                Some((id, _)) if frame_id >= id => {
                    v.in_flight = None;
                    v.unacked_since = None;
                }
                None if frame_id == v.sent => v.unacked_since = None,
                _ => {}
            }
        }
        self.pump(now);
    }

    /// The device's last WebSocket closed: its view ends, unless the device is back already
    /// (this runs on a task; a view opened on its new WebSocket stays).
    /// Its remote control ends either way (a phone drops it with its connection; it is never
    /// carried to a new WebSocket).
    pub fn device_gone(&self, device: &str) {
        let ended = self.lock().take_controls_of(device, end_reason::VIEW);
        self.tell_ended(ended);
        if self.port.get().is_some_and(|p| p.online(device)) {
            return;
        }
        let had = self.lock().views.remove(device).is_some();
        if had {
            self.sync_streaming();
        }
    }

    // ------------------------------------------------------------------ remote control

    /// `browser.control.start{roomId, agentId}` (the caller checked the view rights, the feature
    /// and the lock): `device` takes control of the context its open view of (group, agent)
    /// shows. Refusals: `browser.not_viewing` (no such view open), `browser.no_page` (no context
    /// yet), `browser.control_busy` (another device controls it).
    pub fn control_begin(
        &self,
        device: &str,
        group: &str,
        agent: &str,
    ) -> Result<ControlBegin, &'static str> {
        if !self.enabled() {
            return Err("feature.disabled");
        }
        let (grant, pairs) = {
            let mut s = self.lock();
            if !s
                .views
                .get(device)
                .is_some_and(|v| v.group == group && v.agent == agent)
            {
                return Err("browser.not_viewing");
            }
            let Some(key) = s.lane_for(group, agent).cloned() else {
                return Err("browser.no_page");
            };
            let now = Instant::now();
            if let Some(c) = s.controls.get_mut(&key) {
                if c.device != device {
                    return Err("browser.control_busy");
                }
                c.last_input = now;
                return Ok(ControlBegin::Already);
            }
            s.next_control += 1;
            let id = s.next_control;
            let (tx, rx) = mpsc::channel(CONTROL_QUEUE);
            s.controls.insert(
                key.clone(),
                Ctl {
                    device: device.to_owned(),
                    group: group.to_owned(),
                    agent: agent.to_owned(),
                    id,
                    last_input: now,
                    inputs: (now, 0),
                    tx,
                },
            );
            self.ensure_ticker(&mut s);
            let pairs = s.lanes.get(&key).map(LaneSt::pairs).unwrap_or_default();
            (
                ControlGrant {
                    lane: key.0,
                    session: key.1,
                    id,
                    inputs: rx,
                },
                pairs,
            )
        };
        if let Some(p) = self.port.get() {
            p.control_changed(device, group, agent, true, "start");
        }
        for (g, a) in pairs {
            self.publish(&g, &a);
        }
        Ok(ControlBegin::New(grant))
    }

    /// `browser.control.end{roomId, agentId}`: the device's control of the context its view
    /// of (group, agent) shows ends (nothing if it has none). The device is not told again: the
    /// answer is [`control_payload`] `active:false`.
    pub fn control_end(&self, device: &str, group: &str, agent: &str) -> Value {
        let ended = {
            let mut s = self.lock();
            let key = s.lane_for(group, agent).cloned();
            s.take_controls(false, end_reason::ENDED, |k, c| {
                c.device == device && Some(k) == key.as_ref()
            })
        };
        self.tell_ended(ended);
        control_payload(group, agent, false, Some(end_reason::ENDED), None)
    }

    /// `browser.control.input{…}`: one input of the controlling device, queued for the page.
    /// Refusals: `browser.not_controlling`, `rate.limited` (more than 20 a second or 32
    /// waiting). Never logged.
    pub fn control_input(
        &self,
        device: &str,
        group: &str,
        agent: &str,
        input: ControlInput,
    ) -> Result<(), &'static str> {
        let now = Instant::now();
        let mut s = self.lock();
        if !s
            .views
            .get(device)
            .is_some_and(|v| v.group == group && v.agent == agent)
        {
            return Err("browser.not_controlling");
        }
        let Some(key) = s.lane_for(group, agent).cloned() else {
            return Err("browser.not_controlling");
        };
        // An agent call that began before control is still running: refused now (the phone keeps
        // the typed text), never run later on a page that changed meanwhile.
        if s.lanes.get(&key).is_some_and(|l| l.driver == Driver::Agent)
            && s.controls.get(&key).is_some_and(|c| c.device == device)
        {
            return Err("browser.agent_busy");
        }
        let Some(c) = s.controls.get_mut(&key).filter(|c| c.device == device) else {
            return Err("browser.not_controlling");
        };
        if now.saturating_duration_since(c.inputs.0) >= Duration::from_secs(1) {
            c.inputs = (now, 0);
        }
        if c.inputs.1 >= INPUTS_PER_SEC {
            return Err("rate.limited");
        }
        match c.tx.try_send(input) {
            Ok(()) => {
                c.inputs.1 += 1;
                c.last_input = now;
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(_)) => Err("rate.limited"),
            Err(mpsc::error::TrySendError::Closed(_)) => Err("browser.not_controlling"),
        }
    }

    /// The context is under the owner's remote control now (agent calls are refused).
    pub fn controlled(&self, lane: &str, session: &str) -> bool {
        self.lock()
            .controls
            .contains_key(&(lane.to_owned(), session.to_owned()))
    }

    /// Control number `id` of the context still runs (the worker looks before each input).
    pub fn control_live(&self, lane: &str, session: &str, id: u64) -> bool {
        self.lock()
            .controls
            .get(&(lane.to_owned(), session.to_owned()))
            .is_some_and(|c| c.id == id)
    }

    /// Control number `id` ends now (its worker found the context gone).
    pub fn control_lost(&self, lane: &str, session: &str, id: u64) {
        let key = (lane.to_owned(), session.to_owned());
        let ended = self
            .lock()
            .take_controls(true, end_reason::CLOSED, |k, c| *k == key && c.id == id);
        self.tell_ended(ended);
    }

    /// An input of control `id` could not be done (`code`, a fixed word): the controlling device
    /// is told; control goes on.
    pub fn control_error(&self, lane: &str, session: &str, id: u64, code: &'static str) {
        let to = self
            .lock()
            .controls
            .get(&(lane.to_owned(), session.to_owned()))
            .filter(|c| c.id == id)
            .map(|c| (c.device.clone(), c.group.clone(), c.agent.clone()));
        if let (Some((d, g, a)), Some(p)) = (to, self.port.get()) {
            p.send(&d, CONTROL_EVENT, &g, control_payload(&g, &a, true, None, Some(code)));
        }
    }

    /// Tell ended controls: the device (unless it asked), the audit, and the states.
    fn tell_ended(&self, ended: Vec<Ended>) {
        let port = self.port.get().cloned();
        for e in ended {
            if let Some(p) = &port {
                if e.tell {
                    p.send(
                        &e.device,
                        CONTROL_EVENT,
                        &e.group,
                        control_payload(&e.group, &e.agent, false, Some(e.reason), None),
                    );
                }
                p.control_changed(&e.device, &e.group, &e.agent, false, e.reason);
            }
            for (g, a) in e.pairs {
                self.publish(&g, &a);
            }
        }
    }

    /// The current `browser.state` of each agent of `group` that has a browser (for a device
    /// that just asked for them).
    pub fn states_for(&self, group: &str) -> Vec<Value> {
        let s = self.lock();
        let now = Instant::now();
        let agents: HashSet<&str> = s
            .lanes
            .values()
            .filter(|l| l.group.as_deref() == Some(group))
            .flat_map(|l| l.agents.iter().map(String::as_str))
            .collect();
        let mut out: Vec<Value> = agents
            .into_iter()
            .map(|a| state_payload(&s, group, a, now))
            .collect();
        out.sort_by(|a, b| a["agentId"].as_str().cmp(&b["agentId"].as_str()));
        out
    }

    // ------------------------------------------------------------------ inside

    /// Send (group, agent)'s state if it changed: to the room's state watchers and to the
    /// devices with its view open, each a viewer of the room now.
    fn publish(&self, group: &str, agent: &str) {
        let Some(port) = self.port.get() else {
            return;
        };
        if !port.enabled() {
            // Nothing went out: the next state after the switch is back is sent whatever it is.
            self.lock().last_state.clear();
            return;
        }
        let (payload, viewers) = {
            let mut s = self.lock();
            let p = state_payload(&s, group, agent, Instant::now());
            let k = (group.to_owned(), agent.to_owned());
            if s.last_state.get(&k) == Some(&p) {
                return;
            }
            if p["state"] == "off" {
                s.last_state.remove(&k);
            } else {
                s.last_state.insert(k, p.clone());
            }
            let viewers: Vec<String> = s
                .views
                .iter()
                .filter(|(_, v)| v.group == group && v.agent == agent)
                .map(|(d, _)| d.clone())
                .collect();
            (p, viewers)
        };
        let mut to: Vec<String> = port.state_watchers(group);
        for d in viewers {
            if !to.contains(&d) && port.may_view(&d, group) {
                to.push(d);
            }
        }
        for d in to {
            port.send(&d, STATE_EVENT, group, payload.clone());
        }
    }

    /// The screencast of each context runs exactly while a view of it is open (and the feature
    /// is on).
    fn sync_streaming(&self) {
        let enabled = self.enabled();
        let changes: Vec<(Arc<dyn PageView>, bool)> = {
            let mut s = self.lock();
            let wanted: HashSet<Key> = if enabled {
                s.views
                    .values()
                    .filter_map(|v| s.lane_for(&v.group, &v.agent).cloned())
                    .collect()
            } else {
                HashSet::new()
            };
            s.lanes
                .iter_mut()
                .filter_map(|(k, l)| {
                    let want = wanted.contains(k) && l.view.is_some();
                    if want == l.streaming {
                        return None;
                    }
                    l.streaming = want;
                    l.view.clone().map(|v| (v, want))
                })
                .collect()
        };
        for (v, on) in changes {
            v.set_streaming(on);
        }
    }

    /// Hand each view its context's newest frame when it may have one now (one in flight,
    /// the rate).
    fn pump(&self, now: Instant) {
        let Some(port) = self.port.get().cloned() else {
            return;
        };
        if !port.enabled() {
            return;
        }
        let limits = self.limits();
        let gap = Duration::from_millis(1000 / u64::from(limits.fps.clamp(2, 5)));
        // The controlling view: as many frames as the screencast gives, up to 5 a second.
        let control_gap = Duration::from_millis(1000 / u64::from(CONTROL_FPS)).min(gap);
        let todo: Vec<Send1> = {
            let mut s = self.lock();
            let mut picks: Vec<(String, Arc<Frame>, Option<Arc<Act>>)> = Vec::new();
            for (d, v) in &s.views {
                let Some(key) = s.lane_for(&v.group, &v.agent) else {
                    continue;
                };
                let Some(l) = s.lanes.get(key) else {
                    continue;
                };
                let gap = if s.controls.get(key).is_some_and(|c| c.device == *d) {
                    control_gap
                } else {
                    gap
                };
                let Some(f) = l.frame.clone() else {
                    continue;
                };
                if f.id <= v.sent
                    || v.in_flight
                        .is_some_and(|(_, t)| now.saturating_duration_since(t) < limits.ack_wait)
                    || v.last_sent
                        .is_some_and(|t| now.saturating_duration_since(t) < gap)
                {
                    continue;
                }
                let act = l.act.clone().filter(|a| a.seq > v.act_sent);
                picks.push((d.clone(), f, act));
            }
            picks
                .into_iter()
                .filter_map(|(d, f, act)| {
                    let v = s.views.get_mut(&d)?;
                    let one = Send1 {
                        device: d,
                        group: v.group.clone(),
                        agent: v.agent.clone(),
                        frame: f.clone(),
                        act: act.clone(),
                        prev_sent: v.sent,
                        prev_act: v.act_sent,
                        prev_unacked: v.unacked_since,
                    };
                    v.sent = f.id;
                    v.in_flight = Some((f.id, now));
                    v.last_sent = Some(now);
                    v.unacked_since.get_or_insert(now);
                    if let Some(a) = &act {
                        v.act_sent = a.seq;
                    }
                    Some(one)
                })
                .collect()
        };
        let mut ended = Vec::new();
        let mut lost = Vec::new();
        for x in todo {
            if !port.may_view(&x.device, &x.group) {
                let mut s = self.lock();
                if s.views
                    .get(&x.device)
                    .is_some_and(|v| v.group == x.group && v.agent == x.agent)
                {
                    s.views.remove(&x.device);
                    ended.push((x.device.clone(), x.group.clone(), x.agent.clone()));
                    lost.extend(s.take_controls_of(&x.device, end_reason::VIEW));
                }
                continue;
            }
            let p = frame_payload(&x.group, &x.agent, &x.frame, x.act.as_deref());
            if !port.send(&x.device, FRAME_EVENT, &x.group, p) {
                // Not taken (its queue is full): the same frame is tried again later.
                let mut s = self.lock();
                if let Some(v) = s.views.get_mut(&x.device)
                    && v.in_flight.is_some_and(|(id, _)| id == x.frame.id)
                {
                    v.sent = x.prev_sent;
                    v.act_sent = x.prev_act;
                    v.in_flight = None;
                    v.unacked_since = x.prev_unacked;
                }
            }
        }
        self.tell_ended(lost);
        if !ended.is_empty() {
            self.sync_streaming();
            self.send_off(&port, ended);
        }
    }

    /// Views the Bridge ended by itself (rights, switch, emergency lock, no ack): each device
    /// gets a last `browser.state` `off` (nothing of the page in it), so its last frame does not
    /// stay up. Sent whatever the switch says; the device's rights are not needed for `off`.
    fn send_off(&self, port: &Arc<dyn ViewPort>, ended: Vec<(String, String, String)>) {
        for (d, g, a) in ended {
            port.send(&d, STATE_EVENT, &g, off_payload(&g, &a));
        }
    }

    /// Pacing, time-outs, the state's linger, the feature switch. `false`: nothing left to
    /// look after (the ticker stops; the next context or view starts it again).
    fn tick(&self, now: Instant) -> bool {
        let enabled = self.enabled();
        let limits = self.limits();
        // The rights of each open view, read outside the lock (the rooms' mutexes).
        let open: Vec<(String, String)> = self
            .lock()
            .views
            .iter()
            .map(|(d, v)| (d.clone(), v.group.clone()))
            .collect();
        let port = self.port.get().cloned();
        let denied: HashSet<String> = match &port {
            Some(p) if enabled => open
                .into_iter()
                .filter(|(d, g)| !p.may_view(d, g))
                .map(|(d, _)| d)
                .collect(),
            _ => HashSet::new(),
        };
        let (pairs, keep, ended, alive, lost) = {
            let mut s = self.lock();
            let mut ended: Vec<(String, String, String)> = Vec::new();
            let mut alive = Vec::new();
            if !enabled {
                s.last_state.clear();
            }
            s.views.retain(|d, v| {
                let stay = enabled
                    && !denied.contains(d)
                    && v.unacked_since
                        .is_none_or(|t| now.saturating_duration_since(t) < limits.no_ack_close);
                if !stay {
                    ended.push((d.clone(), v.group.clone(), v.agent.clone()));
                } else if now >= v.keepalive_at {
                    v.keepalive_at = now + limits.keepalive;
                    alive.push((d.clone(), v.group.clone(), v.agent.clone()));
                }
                stay
            });
            // Remote control goes with its view, the switch and its idle time; a control whose
            // device has no view of it any more ends too.
            let reason = if enabled { end_reason::VIEW } else { end_reason::OFF };
            let gone: HashSet<String> = ended.iter().map(|(d, _, _)| d.clone()).collect();
            let mut lost = s.take_controls(true, reason, |_, c| gone.contains(&c.device));
            let views = &s.views;
            let orphan: HashSet<String> = s
                .controls
                .values()
                .filter(|c| {
                    !views
                        .get(&c.device)
                        .is_some_and(|v| v.group == c.group && v.agent == c.agent)
                })
                .map(|c| c.device.clone())
                .collect();
            lost.extend(s.take_controls(true, end_reason::VIEW, |_, c| orphan.contains(&c.device)));
            lost.extend(s.take_controls(true, end_reason::IDLE, |_, c| {
                now.saturating_duration_since(c.last_input) >= limits.control_idle
            }));
            let alive: Vec<(String, String, Value)> = alive
                .into_iter()
                .map(|(d, g, a)| {
                    let p = state_payload(&s, &g, &a, now);
                    (d, g, p)
                })
                .collect();
            let mut pairs = Vec::new();
            for l in s.lanes.values_mut() {
                if l.agent_until.is_some_and(|t| t <= now) {
                    l.agent_until = None;
                    pairs.extend(l.pairs());
                }
            }
            let keep = !s.lanes.is_empty() || !s.views.is_empty();
            if !keep {
                s.ticking = false;
            }
            (pairs, keep, ended, alive, lost)
        };
        self.tell_ended(lost);
        if let Some(p) = &port {
            // Rights were read just above (a view still here passed them).
            for (d, g, payload) in alive {
                p.send(&d, STATE_EVENT, &g, payload);
            }
            if !ended.is_empty() {
                self.send_off(p, ended);
            }
        }
        for (g, a) in pairs {
            self.publish(&g, &a);
        }
        self.sync_streaming();
        self.pump(now);
        keep
    }

    /// **Tests only**: whether the context's screencast is wanted now.
    #[cfg(test)]
    pub(crate) fn streaming_for_test(&self, lane: &str, session: &str) -> bool {
        self.lock()
            .lanes
            .get(&(lane.to_owned(), session.to_owned()))
            .is_some_and(|l| l.streaming)
    }

    /// **Tests only**: who acts in the context (`None`: no such context).
    #[cfg(test)]
    pub(crate) fn driver_for_test(&self, lane: &str, session: &str) -> Option<Driver> {
        self.lock()
            .lanes
            .get(&(lane.to_owned(), session.to_owned()))
            .map(|l| l.driver)
    }

    /// **Tests only**: whether `device` has a view open.
    #[cfg(test)]
    pub(crate) fn has_view_for_test(&self, device: &str) -> bool {
        self.lock().views.contains_key(device)
    }

    /// **Tests only**: one tick now.
    #[cfg(test)]
    pub(crate) fn tick_for_test(&self, now: Instant) {
        self.tick(now);
    }
}

fn is_jpeg(b: &[u8]) -> bool {
    b.len() >= 4 && b[..3] == [0xff, 0xd8, 0xff] && b[b.len() - 2..] == [0xff, 0xd9]
}

fn now_rfc3339() -> String {
    let now = time::OffsetDateTime::now_utc();
    let ms = now.replace_nanosecond(now.millisecond() as u32 * 1_000_000);
    ms.ok()
        .and_then(|t| {
            t.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_owned())
}

/// One line for the phone: line breaks and tabs as spaces, other control characters and the
/// characters that hide or reorder text removed, at most `max` characters, trimmed.
pub fn clean_line(s: &str, max: usize) -> String {
    let hiding = |c: char| {
        matches!(c,
            '\u{00ad}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}')
    };
    let mut out = String::new();
    for c in s.chars() {
        if out.chars().count() >= max {
            break;
        }
        if c == '\n' || c == '\r' || c == '\t' {
            out.push(' ');
        } else if !c.is_control() && !hiding(c) {
            out.push(c);
        }
    }
    out.trim().to_owned()
}

/// `browser.state` `off` with nothing of the page (a view the Bridge ended).
fn off_payload(group: &str, agent: &str) -> Value {
    json!({
        "v": bridge_rooms::wire::EVENT_VERSION,
        "roomId": group,
        "agentId": agent,
        "state": "off",
        "tabs": 0,
    })
}

/// The `browser.state` of (group, agent) as the hub has it now.
fn state_payload(s: &HubSt, group: &str, agent: &str, now: Instant) -> Value {
    let key = s.lane_for(group, agent);
    let lane = key.and_then(|k| s.lanes.get(k));
    let controlled = key.is_some_and(|k| s.controls.contains_key(k));
    let mut p = json!({
        "v": bridge_rooms::wire::EVENT_VERSION,
        "roomId": group,
        "agentId": agent,
        "state": "off",
        "tabs": 0,
    });
    let Some(l) = lane else {
        return p;
    };
    let state = if l.driver == Driver::Human || controlled {
        "human"
    } else if l.page.loading {
        "loading"
    } else if l.driver == Driver::Agent || l.agent_until.is_some_and(|t| t > now) {
        "agent"
    } else {
        "idle"
    };
    p["state"] = json!(state);
    p["tabs"] = json!(l.page.tabs);
    if let Ok(o) = bridge_browser::origin::Origin::of_page(&l.page.url) {
        p["origin"] = json!(o.to_string());
    }
    let title = clean_line(&l.page.title, MAX_TITLE_CHARS);
    if !title.is_empty() {
        p["title"] = json!(title);
    }
    p
}

fn frame_payload(group: &str, agent: &str, f: &Frame, act: Option<&Act>) -> Value {
    let mut p = json!({
        "v": bridge_rooms::wire::EVENT_VERSION,
        "roomId": group,
        "agentId": agent,
        "frameId": f.id,
        "w": f.w,
        "h": f.h,
        "jpeg": &*f.b64,
        "masked": f.masked,
    });
    if let Some(a) = act {
        let mut v = json!({ "at": a.at });
        match &a.action {
            ViewAction::Click { x, y } => {
                v["kind"] = json!("click");
                let sx = (x * f64::from(f.w) / f64::from(f.css_w)).round();
                let sy = (y * f64::from(f.h) / f64::from(f.css_h)).round();
                if sx.is_finite() && sy.is_finite() {
                    v["x"] = json!(sx.clamp(0.0, f64::from(f.w)) as u32);
                    v["y"] = json!(sy.clamp(0.0, f64::from(f.h)) as u32);
                }
            }
            ViewAction::Type { text } => {
                v["kind"] = json!("type");
                let t = clean_line(text, MAX_ACTION_TEXT_CHARS);
                if !t.is_empty() {
                    v["text"] = json!(t);
                }
            }
            ViewAction::Key { name } => {
                v["kind"] = json!("key");
                if let Some(n) = name.as_deref().map(|n| clean_line(n, 24))
                    && !n.is_empty()
                {
                    v["text"] = json!(n);
                }
            }
            ViewAction::Scroll => v["kind"] = json!("scroll"),
            ViewAction::Navigate => v["kind"] = json!("navigate"),
            ViewAction::Fill => v["kind"] = json!("fill"),
        }
        p["action"] = v;
    }
    p
}

/// `browser.control{v, roomId, agentId, active, reason?, error?}`.
pub fn control_payload(
    group: &str,
    agent: &str,
    active: bool,
    reason: Option<&str>,
    error: Option<&str>,
) -> Value {
    let mut p = json!({
        "v": bridge_rooms::wire::EVENT_VERSION,
        "roomId": group,
        "agentId": agent,
        "active": active,
    });
    if let Some(r) = reason {
        p["reason"] = json!(r);
    }
    if let Some(e) = error {
        p["error"] = json!(e);
    }
    p
}
