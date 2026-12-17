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
//! A leaf mutex: the port (rooms, outbox) and the pages are called outside it.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde_json::{Value, json};

use super::engine::{PageState, PageView, ViewAction, ViewFrame};
use super::manager::Driver;

/// Announced while the feature is in effect (needs `ai.activity.v1`).
pub const VIEW_CAPABILITY: &str = "browser.view.v1";
pub const STATE_EVENT: &str = "browser.state";
pub const FRAME_EVENT: &str = "browser.frame";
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
}

impl HubSt {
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
        let gone = self
            .lock()
            .lanes
            .remove(&(lane.to_owned(), session.to_owned()));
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
        let gone: Vec<LaneSt> = {
            let mut s = self.lock();
            s.last_state.clear();
            s.lanes.drain().map(|(_, l)| l).collect()
        };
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
    pub fn open(&self, device: &str, group: &str, agent: &str) -> Option<Value> {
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
        let state = {
            let mut s = self.lock();
            if s.views
                .get(device)
                .is_some_and(|v| v.group == group && v.agent == agent)
            {
                s.views.remove(device);
            }
            state_payload(&s, group, agent, Instant::now())
        };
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
    pub fn device_gone(&self, device: &str) {
        if self.port.get().is_some_and(|p| p.online(device)) {
            return;
        }
        let had = self.lock().views.remove(device).is_some();
        if had {
            self.sync_streaming();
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
        let todo: Vec<Send1> = {
            let mut s = self.lock();
            let mut picks: Vec<(String, Arc<Frame>, Option<Arc<Act>>)> = Vec::new();
            for (d, v) in &s.views {
                let Some(l) = s.lane_for(&v.group, &v.agent).and_then(|k| s.lanes.get(k)) else {
                    continue;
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
        for x in todo {
            if !port.may_view(&x.device, &x.group) {
                let mut s = self.lock();
                if s.views
                    .get(&x.device)
                    .is_some_and(|v| v.group == x.group && v.agent == x.agent)
                {
                    s.views.remove(&x.device);
                    ended.push((x.device.clone(), x.group.clone(), x.agent.clone()));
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
        let (pairs, keep, ended, alive) = {
            let mut s = self.lock();
            let mut ended = Vec::new();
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
            (pairs, keep, ended, alive)
        };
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
    let lane = s.lane_for(group, agent).and_then(|k| s.lanes.get(k));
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
    let state = if l.driver == Driver::Human {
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
