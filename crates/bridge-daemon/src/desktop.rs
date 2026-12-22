//! The agent desktop VM for room agents and the phone (design `agent-desktop-vm.md` §7, §8).
//!
//! * **Agents** (`desktop_*` MCP tools, `crate::mcp::desktop_tools`): screenshots and input go to
//!   the VM helper (`bridge_vm`, a SYSTEM service; its pipe takes only this Windows user) which
//!   works on the one VM it made. Inert unless `mcp_desktop` is in effect and the lane's
//!   execution profile has `mcp.desktop` (the token's tool list), and refused while the emergency
//!   lock is on (`mcp::tools::run`).
//! * **One driver at a time**: the VM is shared by every agent of the PC. The agent that used it
//!   holds it until [`LEASE_IDLE`] passes without a call; another agent gets `desktop.busy`.
//!   While the owner controls it from the phone, every agent call gets `desktop.human_driving`.
//!   Helper calls run one at a time (but the background start of the VM, which does not take a
//!   turn). A call whose caller stopped waiting (its time-out, a dropped MCP request) is never
//!   sent later; an agent's call checks the emergency lock and the owner's control again right
//!   before it is sent, a phone input the emergency lock and its control.
//! * **Points**: an agent's points are pixels of its latest `desktop_screenshot`; they are mapped
//!   to the guest screen here. A new driver must take a screenshot first; a point outside that
//!   screenshot is `desktop.bad_argument`.
//! * **A VM that is off** is started in the background; the agent gets `desktop.starting` at once,
//!   and so do its screen and input calls until the start has ended.
//! * **An idle VM** is shut down after the owner's idle time ([`IdleOff`], an hour until set; or
//!   never) without agent calls, phone views or control, and a VM window of the owner
//!   ([`DesktopManager::watch_idle`]); agent calls made while it goes down hear
//!   `desktop.stopping`.
//! * **Text**: through the guest program (any Unicode, [`guest`]); while it does not answer or the
//!   secure desktop shows, printable ASCII through Hyper-V's synthetic keyboard, anything else
//!   refused with `desktop.text_not_ascii`, never typed as something else.
//! * **The guest program** (`desktop_run`, `desktop_file_*`, `desktop_ui_*`, ..., [`guest`]):
//!   `Request::Guest` through the same pipe, queue, lease and checks as the screen and input;
//!   its answers are untrusted data, shown to agents between nonce markers. Kept at the
//!   helper's copy by `Request::GuestUpdate` (rate-limited, from the idle watch only while
//!   nobody uses the VM, never while the guest's jobs run). File transfer ([`xfer`]): only the
//!   calling room's `vm-exchange` folder, through [`VmExchange`]. Saved site logins ([`cred`]):
//!   the PC's store, typed by the guest program after its own checks, masked afterwards.
//! * **The phone** (`desktop.view.v1`, gate `desktop_live_view`): the browser live view's hub
//!   (`crate::browser::live`), a second instance with its own port: one context per chat room
//!   (lane [`LANE`], session = the room's id) shown as the pseudo agent [`VIEW_AGENT`]. Frames
//!   are taken only while a view is open, memory only; a frame equal to the room's previous one
//!   is not sent again. Remote control (`browser.control.*` on [`VIEW_AGENT`]) goes through the
//!   same hub; one device controls the VM at a time.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU8, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};

use base64::Engine as _;
use bridge_vm::proto::{
    DesktopInput, MouseButton, Refusal, Request, Response, Screen, Stage, Status,
};
use serde_json::json;

use crate::browser::Driver;
use crate::browser::engine::{
    ControlInput, ControlKey, PageState, PageView, ViewAction, ViewFrame,
};
use crate::browser::live::{ControlBegin, ControlGrant, LiveHub, MAX_JPEG_BYTES, ViewLimits};
use crate::mcp::auth::Binding;
use crate::mcp::desktop_tools::{ClickAction, DesktopCall, DesktopTools};
use crate::mcp::tools::{ToolFuture, ToolImage, ToolOutcome};

/// The pseudo agent id of the VM in `browser.*` events and commands.
pub const VIEW_AGENT: &str = "desktop-vm";
/// Announced while `desktop_live_view` is in effect (with `browser.view.v1`'s events).
pub const VIEW_CAPABILITY: &str = "desktop.view.v1";
/// The hub's lane of every desktop context (the session is the chat room's id).
pub const LANE: &str = "desktop";
/// The driving agent keeps the VM this long after its last call.
pub const LEASE_IDLE: Duration = Duration::from_secs(60);
/// One helper call at most (the MCP call ends at 10 s).
const CALL_TIMEOUT: Duration = Duration::from_secs(8);
/// An agent's screenshot.
const SHOT_WIDTH: u32 = 1280;
const SHOT_BYTES: u32 = 300 * 1024;
/// A live-view frame (within the hub's limit).
const VIEW_WIDTH: u32 = 1024;
const VIEW_BYTES: u32 = (MAX_JPEG_BYTES - 8 * 1024) as u32;
/// Live frames at most this often.
const VIEW_GAP: Duration = Duration::from_millis(300);
/// After an error or with the VM off, the next try.
const VIEW_RETRY: Duration = Duration::from_secs(2);
/// The rooms' contexts are dropped this long after the last view closed.
const VIEW_LINGER: Duration = Duration::from_secs(60);

/// The VM is shut down after this long without use until the owner chooses another time
/// (owner, 2026-12-18: the memory it holds; first 30 minutes, then one hour, then a setting).
const IDLE_OFF_DEFAULT_MINUTES: u32 = 60;
/// How often the idle watch looks.
const IDLE_TICK: Duration = Duration::from_secs(60);

/// The owner's idle time ([`IdleOff::minutes`]; `None`: never), shared by the PC's admin setting
/// (`desktopVmSet`) and the manager, which reads it on every look of the idle watch. The time is
/// always counted from the last use, so a shorter one never cuts a use short.
#[derive(Debug)]
pub struct IdleOff(AtomicU32);

/// [`IdleOff`]'s value for "never".
const IDLE_NEVER: u32 = 0;

impl IdleOff {
    /// `None`: the VM is never shut down for being idle.
    pub fn new(minutes: Option<u32>) -> Self {
        IdleOff(AtomicU32::new(minutes.unwrap_or(IDLE_NEVER)))
    }

    pub fn set(&self, minutes: Option<u32>) {
        self.0
            .store(minutes.unwrap_or(IDLE_NEVER), Ordering::SeqCst);
    }

    /// The minutes, `None` for never.
    pub fn minutes(&self) -> Option<u32> {
        Some(self.0.load(Ordering::SeqCst)).filter(|m| *m != IDLE_NEVER)
    }

    fn duration(&self) -> Option<Duration> {
        self.minutes()
            .map(|m| Duration::from_secs(u64::from(m) * 60))
    }
}

impl Default for IdleOff {
    fn default() -> Self {
        IdleOff::new(Some(IDLE_OFF_DEFAULT_MINUTES))
    }
}

/// Whether a set-up, running VM that nothing used for `idle_off` is to be shut down.
fn idle_off_due(s: &Status, idle_off: Duration) -> bool {
    s.stage == Stage::Ready
        && !s.busy
        && s.vm.as_ref().is_some_and(|v| {
            v.state.eq_ignore_ascii_case("running") && v.uptime_s >= idle_off.as_secs()
        })
}

/// Whether `s` shows a set-up VM that runs.
fn vm_runs(s: &Status) -> bool {
    s.stage == Stage::Ready
        && s.vm
            .as_ref()
            .is_some_and(|v| v.state.eq_ignore_ascii_case("running"))
}

/// When the helper is to be asked again after `s` was not [`idle_off_due`] (off, not set up:
/// after `idle_off`).
fn idle_recheck(s: &Status, idle_off: Duration) -> Duration {
    let running = vm_runs(s);
    match s.vm.as_ref() {
        // A job of the helper runs: look again soon.
        _ if s.busy => IDLE_TICK,
        // Running for a short time (started from the PC app): when it has run long enough.
        Some(v) if running => idle_off
            .saturating_sub(Duration::from_secs(v.uptime_s))
            .max(IDLE_TICK),
        _ => idle_off,
    }
}

/// Whether the owner has a VM window (`vmconnect.exe`) open: then the VM is in use. An unknown
/// answer counts as open (never shut down under the owner's hands).
#[cfg(windows)]
fn vm_window_open() -> bool {
    use std::os::windows::process::CommandExt as _;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    let tasklist = std::path::Path::new(&root)
        .join("System32")
        .join("tasklist.exe");
    std::process::Command::new(tasklist)
        .args(["/NH", "/FI", "IMAGENAME eq vmconnect.exe"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_or(true, |o| {
            !o.status.success()
                || String::from_utf8_lossy(&o.stdout)
                    .to_ascii_lowercase()
                    .contains("vmconnect.exe")
        })
}

#[cfg(not(windows))]
fn vm_window_open() -> bool {
    false
}

/// Why a helper call did not get an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    /// The helper service is not installed or not running.
    HelperOff,
    /// Anything else (a short, value-free text).
    Failed(String),
    /// Not sent: its caller stopped waiting before its turn came.
    Expired,
    /// An input that was sent and not answered in time: it may have been done.
    Unanswered,
    /// Not sent (an agent's call or a phone input): the emergency lock came on while it waited.
    Locked,
    /// Not sent (an agent's call): the owner took control from the phone while it waited.
    HumanDriving,
}

/// Whose helper call it is (what is checked again right before it is sent).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Who {
    /// An agent's tool call: its deadline, the emergency lock, the owner's control.
    Agent,
    /// A live frame: its deadline.
    Phone,
    /// The phone's input: its deadline, the emergency lock, its control still live.
    Control {
        lane: String,
        session: String,
        id: u64,
    },
    /// Turning the VM on, in the background: always sent, and takes no turn (`op`).
    Background,
}

/// A helper call's state: waiting for its turn, then either sent or given up (never both).
const WAITING: u8 = 0;
const SENT: u8 = 1;
const GIVEN_UP: u8 = 2;

/// Moves a waiting call to `to`; `false`: it already left that state.
fn leave_waiting(state: &AtomicU8, to: u8) -> bool {
    state
        .compare_exchange(WAITING, to, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
}

/// Gives up a waiting helper call when the future waiting for it is dropped.
struct Abandon(Arc<AtomicU8>);

impl Drop for Abandon {
    fn drop(&mut self) {
        leave_waiting(&self.0, GIVEN_UP);
    }
}

/// The helper's pipe (blocking; tests use a fake).
pub trait VmClient: Send + Sync {
    fn call(&self, req: &Request) -> Result<Response, CallError>;
}

/// The real pipe client (`bridge_vm::host::call`).
#[cfg(windows)]
pub struct HelperClient;

#[cfg(windows)]
impl VmClient for HelperClient {
    fn call(&self, req: &Request) -> Result<Response, CallError> {
        use bridge_vm::host::ClientError;
        bridge_vm::host::call(req).map_err(|e| match e {
            ClientError::NotRunning => CallError::HelperOff,
            other => CallError::Failed(other.to_string()),
        })
    }
}

/// The latest agent screenshot: its size and the guest's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Dims {
    w: u32,
    h: u32,
    gw: u32,
    gh: u32,
}

impl Dims {
    /// A screenshot point in guest pixels; `None`: outside the screenshot.
    fn guest(self, x: u32, y: u32) -> Option<(u32, u32)> {
        if x >= self.w || y >= self.h {
            return None;
        }
        let map = |v: u32, from: u32, to: u32| {
            let g = (u64::from(v) * u64::from(to) + u64::from(from) / 2) / u64::from(from.max(1));
            (g as u32).min(to.saturating_sub(1))
        };
        Some((map(x, self.w, self.gw), map(y, self.h, self.gh)))
    }
}

/// A point outside the agent's latest screenshot.
fn outside(d: Dims) -> ToolOutcome {
    err(
        "desktop.bad_argument",
        &format!(
            "the point is outside your latest desktop_screenshot ({}x{} pixels): use x 0..{} and \
             y 0..{}",
            d.w,
            d.h,
            d.w.saturating_sub(1),
            d.h.saturating_sub(1)
        ),
    )
}

struct Lease {
    /// (lane, agent) of the token.
    holder: (String, String),
    until: Instant,
    shot: Option<Dims>,
}

#[derive(Default)]
struct St {
    lease: Option<Lease>,
    /// The guest's size in the latest live frame (the phone's points are fractions of it).
    view_guest: Option<(u32, u32)>,
    /// Chat rooms with a context in the hub.
    rooms: HashSet<String>,
    /// Rooms whose context streams now (a view is open).
    streaming: HashSet<String>,
    pumping: bool,
    /// Agent helper calls under way (the rooms' contexts show `Driver::Agent` while > 0).
    agent_calls: usize,
    /// The JPEG last handed to each room's context (an equal frame is not sent again).
    last_frame: HashMap<String, Arc<Vec<u8>>>,
    /// An agent action was shown since the last frame (the next frame goes out whatever it is).
    action_pending: bool,
    /// A background start of the VM is under way.
    starting: bool,
    /// Why the last background start failed (told to the next agent that finds the VM off).
    start_failed: Option<StartFailure>,
    /// The last use of the VM by an agent or the phone (see [`DesktopManager::watch_idle`]).
    last_use: Option<Instant>,
    /// The idle watch is shutting the VM down: agent calls are answered `desktop.stopping`
    /// and nothing starts it meanwhile. Set together with the last look at the uses.
    stopping: bool,
    /// The idle watch asks the helper again only from then on.
    idle_next: Option<Instant>,
    /// The idle time `idle_next` was set under: another one (the owner changed it) asks again
    /// at once.
    idle_next_for: Option<Duration>,
    /// A helper answer showed the VM running and none since showed it off: the idle watch looks
    /// for the owner's VM window on every tick.
    vm_running: bool,
    /// The guest program as last seen (hello, updates, not answering).
    guest: guest::GuestSt,
    /// A file transfer that ran out of its call's time and goes on with the next same call.
    xfer: Option<xfer::Xfer>,
    /// A file transfer call runs (one at a time).
    xfer_running: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StartFailure {
    Refused(Refusal),
    Call(CallError),
    Other,
}

/// See the module docs.
pub struct DesktopManager {
    client: Arc<dyn VmClient>,
    hub: Arc<LiveHub>,
    /// One helper call at a time (held by the blocking call itself, so a call whose MCP request
    /// timed out still keeps the next one waiting).
    op: Arc<Mutex<()>>,
    st: Mutex<St>,
    /// Opening and dropping the rooms' contexts and setting their driver (never two at once; the
    /// hub is called under it, never the other way round).
    rooms_op: Mutex<()>,
    /// `control_start`'s check and take (one controlling device for the whole VM).
    control_op: Mutex<()>,
    /// The emergency lock (unset: off).
    locked: OnceLock<crate::pairing_http::LockProbe>,
    /// Whether the owner has a VM window open (unset: [`vm_window_open`]; tests set a fake).
    window_probe: OnceLock<Arc<dyn Fn() -> bool + Send + Sync>>,
    /// The owner's idle time (unset: [`IdleOff::default`], an hour).
    idle_off: OnceLock<Arc<IdleOff>>,
    /// The rooms' `vm-exchange` folders (unset: every file transfer is refused).
    exchange: OnceLock<Arc<dyn VmExchange>>,
    /// The PC's saved logins (unset: none; [`cred`]).
    cred: OnceLock<Arc<dyn crate::browser::cred::CredBackend>>,
    /// Every value of a site filled into the VM: masked in every guest text an agent gets from
    /// then on, until the Bridge ends ([`cred`]).
    filled: Mutex<bridge_browser::redact::Redactor>,
    lease_idle: Duration,
    /// [`CALL_TIMEOUT`] (shorter in tests).
    call_timeout: Duration,
    rt: tokio::runtime::Handle,
    me: Weak<DesktopManager>,
}

impl std::fmt::Debug for DesktopManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DesktopManager").finish_non_exhaustive()
    }
}

fn err(code: &str, text: &str) -> ToolOutcome {
    ToolOutcome::error(code, text)
}

/// A refusal of the helper as the agent's error.
fn refusal(r: &Refusal) -> ToolOutcome {
    match r {
        Refusal::VmOff => err("desktop.vm_off", "the desktop VM is off"),
        Refusal::WrongStage => err(
            "desktop.not_ready",
            "the desktop VM is not set up yet: ask the owner to install it in the PC app \
             (Agent desktop VM)",
        ),
        Refusal::BadRequest => err(
            "desktop.helper_outdated",
            "the VM helper is too old for this: ask the owner to update it in the PC app \
             (Agent desktop VM, install helper)",
        ),
        Refusal::BadArgument(name) => err(
            "desktop.bad_argument",
            &format!(
                "{} is outside the VM's screen: take a new desktop_screenshot",
                name.chars()
                    .filter(char::is_ascii_alphanumeric)
                    .take(20)
                    .collect::<String>()
            ),
        ),
        Refusal::Busy => err("desktop.busy", "the VM helper is busy; try again shortly"),
        Refusal::NotAllowed => err(
            "desktop.not_allowed",
            "the VM helper refused this Windows user",
        ),
        Refusal::Failed(_) => err(
            "desktop.failed",
            "the VM did not do it; take a desktop_screenshot and try again",
        ),
        // Guest requests map their faults themselves (`guest::DesktopManager::guest_ask`).
        Refusal::Guest(_) => guest::guest_unavailable(),
    }
}

fn call_error(e: &CallError) -> ToolOutcome {
    match e {
        CallError::HelperOff => err(
            "desktop.helper_off",
            "the VM helper service is not running: ask the owner to install or start it in the \
             PC app (Agent desktop VM)",
        ),
        CallError::Failed(_) => err(
            "desktop.failed",
            "the Bridge could not reach the VM helper; try again",
        ),
        CallError::Expired => err(
            "desktop.failed",
            "the VM was busy too long and nothing was done; take a desktop_screenshot and try again",
        ),
        CallError::Unanswered => err(
            "desktop.failed",
            "the VM did not answer in time, but the input was sent and may have been done: take a \
             desktop_screenshot and check before you try again",
        ),
        CallError::Locked => ToolOutcome::emergency_locked(),
        CallError::HumanDriving => human_driving(),
    }
}

fn starting() -> ToolOutcome {
    err(
        "desktop.starting",
        "the desktop VM was off and is starting now: wait about 30 seconds (desktop_wait), then \
         take a desktop_screenshot. If Windows asks to sign in, ask the owner in the chat to sign \
         in to the VM.",
    )
}

fn stopping() -> ToolOutcome {
    err(
        "desktop.stopping",
        "the desktop VM was idle and is shutting down now: wait about a minute (desktop_wait), \
         then try again (it starts again then)",
    )
}

fn human_driving() -> ToolOutcome {
    err(
        "desktop.human_driving",
        "the owner is controlling the desktop VM from the phone; wait and try again",
    )
}

/// A request whose guest text is wiped when it is dropped (after its helper call, or when the
/// call was not made).
struct WipeGuestBody(Request);

impl Drop for WipeGuestBody {
    fn drop(&mut self) {
        if let Request::Guest { body } = &mut self.0 {
            zeroize::Zeroize::zeroize(body);
        }
    }
}

/// While alive: an agent's helper call is under way (see [`DesktopManager::agent_call`]).
struct AgentCall<'a>(&'a DesktopManager);

impl Drop for AgentCall<'_> {
    fn drop(&mut self) {
        let m = self.0;
        let _one = m.rooms_op.lock().unwrap_or_else(PoisonError::into_inner);
        let last = {
            let mut s = m.lock();
            s.agent_calls = s.agent_calls.saturating_sub(1);
            s.agent_calls == 0
        };
        if last {
            m.set_driver(Driver::None);
        }
    }
}

impl DesktopManager {
    /// Call inside the runtime.
    pub fn new(client: Arc<dyn VmClient>) -> Arc<Self> {
        Self::with_lease(client, LEASE_IDLE)
    }

    /// With another lease time (tests).
    pub fn with_lease(client: Arc<dyn VmClient>, lease_idle: Duration) -> Arc<Self> {
        Self::with_timing(client, lease_idle, CALL_TIMEOUT)
    }

    /// With another lease time and helper-call limit (tests).
    pub(crate) fn with_timing(
        client: Arc<dyn VmClient>,
        lease_idle: Duration,
        call_timeout: Duration,
    ) -> Arc<Self> {
        Arc::new_cyclic(|me| Self {
            client,
            hub: LiveHub::new(ViewLimits::default()),
            op: Arc::new(Mutex::new(())),
            st: Mutex::new(St::default()),
            rooms_op: Mutex::new(()),
            control_op: Mutex::new(()),
            locked: OnceLock::new(),
            window_probe: OnceLock::new(),
            idle_off: OnceLock::new(),
            exchange: OnceLock::new(),
            cred: OnceLock::new(),
            filled: Mutex::new(bridge_browser::redact::Redactor::new()),
            lease_idle,
            call_timeout,
            rt: tokio::runtime::Handle::current(),
            me: me.clone(),
        })
    }

    /// The live view's hub (its port is the rooms').
    pub fn live_hub(&self) -> &Arc<LiveHub> {
        &self.hub
    }

    fn lock(&self) -> MutexGuard<'_, St> {
        self.st.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The owner's idle time, as the PC's admin setting holds it (set once when the rooms are
    /// wired; the setting changes it in place).
    pub fn set_idle_off(&self, idle_off: Arc<IdleOff>) {
        let _ = self.idle_off.set(idle_off);
    }

    /// The rooms' `vm-exchange` folders for `desktop_file_transfer` (set once when the rooms are
    /// wired).
    pub fn set_exchange(&self, exchange: Arc<dyn VmExchange>) {
        let _ = self.exchange.set(exchange);
    }

    /// The PC's saved logins for `desktop_list_sites` and `desktop_fill_credential` (set once
    /// when the rooms are wired).
    pub fn set_cred_backend(&self, cred: Arc<dyn crate::browser::cred::CredBackend>) {
        let _ = self.cred.set(cred);
    }

    /// The idle time in effect now; `None`: never.
    fn idle_off(&self) -> Option<Duration> {
        match self.idle_off.get() {
            Some(i) => i.duration(),
            None => IdleOff::default().duration(),
        }
    }

    /// Shuts the VM down (through the guest) once the owner's idle time passes with no agent
    /// call (a `desktop_wait` counts), no phone view or control, and no VM window of the owner.
    /// The uses are tracked the same way while the time is "never", so a time chosen later
    /// still counts from the last use. The next `desktop_*` call starts it again. Call inside
    /// the runtime.
    pub fn watch_idle(&self) {
        self.lock().last_use = Some(Instant::now());
        let me = self.me.clone();
        self.rt.spawn(async move {
            loop {
                tokio::time::sleep(IDLE_TICK).await;
                let Some(me) = me.upgrade() else {
                    return;
                };
                me.idle_tick(Instant::now()).await;
            }
        });
    }

    /// Marks the VM as used now.
    fn used(&self) {
        self.lock().last_use = Some(Instant::now());
    }

    /// What the helper's answer to `req` says about whether the VM runs.
    fn note_running(&self, req: &Request, r: &Result<Response, CallError>) {
        let running = match (req, r) {
            (Request::Stop {}, Ok(Response::Done | Response::Accepted)) => false,
            (Request::Status {}, Ok(Response::Status(s))) => vm_runs(s),
            // Unknown: not looked for until an answer shows it running.
            (Request::Status {}, _) => false,
            (
                _,
                Ok(Response::Refused {
                    reason: Refusal::VmOff,
                }),
            ) => false,
            (Request::Stop {}, _) => return,
            (_, Ok(Response::Screen(_) | Response::Done | Response::Guest { .. })) => true,
            _ => return,
        };
        self.lock().vm_running = running;
    }

    /// Asks, off the async thread, whether the owner has a VM window open.
    async fn window_open(&self) -> bool {
        let probe = self.window_probe.get().cloned();
        tokio::task::spawn_blocking(move || match probe {
            Some(p) => p(),
            None => vm_window_open(),
        })
        .await
        .unwrap_or(true)
    }

    /// One look of the idle watch at `now` (tests pass a later time).
    async fn idle_tick(&self, now: Instant) {
        if self.human_driving() {
            self.lock().last_use = Some(now);
            return;
        }
        // A pending update of the guest program, while nobody uses the VM (its own checks).
        self.update_when_idle(now).await;
        let running = {
            let mut s = self.lock();
            if s.agent_calls > 0 || !s.streaming.is_empty() {
                s.last_use = Some(now);
                return;
            }
            s.vm_running
        };
        // Every tick while the VM runs: a window closed later still counted until now.
        if running && self.window_open().await {
            self.lock().last_use = Some(now);
            return;
        }
        // Never: the uses above are still noted, nothing is asked or shut down.
        let Some(idle_off) = self.idle_off() else {
            return;
        };
        let seen = {
            let mut s = self.lock();
            // The owner chose another time: the wait set under the old one no longer holds.
            if s.idle_next_for != Some(idle_off) {
                s.idle_next = None;
                s.idle_next_for = Some(idle_off);
            }
            let idle = s
                .last_use
                .is_some_and(|t| now.saturating_duration_since(t) >= idle_off);
            if !idle || s.stopping || s.idle_next.is_some_and(|t| now < t) {
                return;
            }
            s.last_use
        };
        let status = match self.helper(Request::Status {}, Who::Background).await {
            Ok(Response::Status(status)) => status,
            // The helper is off or old: asked again later.
            _ => {
                self.lock().idle_next = Some(now + idle_off);
                return;
            }
        };
        if !idle_off_due(&status, idle_off) {
            self.lock().idle_next = Some(now + idle_recheck(&status, idle_off));
            return;
        }
        // The status was the first to show the VM running: the window was not looked for yet.
        if !running && self.window_open().await {
            self.lock().last_use = Some(now);
            return;
        }
        // The last look at the uses and the stop mark as one step: a use that came in while the
        // helper and the window were asked keeps the VM on; an agent call after this hears
        // `desktop.stopping` (it set `last_use` before it looks at the mark).
        {
            let mut s = self.lock();
            if s.last_use != seen
                || s.agent_calls > 0
                || !s.streaming.is_empty()
                || s.starting
                || s.stopping
                // A time saved while we asked: the next look goes by the new one.
                || self.idle_off() != Some(idle_off)
            {
                return;
            }
            s.stopping = true;
        }
        let r = self.helper(Request::Stop {}, Who::Background).await;
        {
            let mut s = self.lock();
            s.stopping = false;
            // Done or not: not tried again before then.
            s.idle_next = Some(now + idle_off);
        }
        match r {
            Ok(Response::Done | Response::Accepted) => {
                tracing::info!(
                    minutes = idle_off.as_secs() / 60,
                    "the desktop VM was idle: shut it down"
                );
            }
            _ => tracing::warn!("the idle desktop VM could not be shut down"),
        }
    }

    /// The owner controls the VM from a phone now.
    pub fn human_driving(&self) -> bool {
        let rooms: Vec<String> = self.lock().rooms.iter().cloned().collect();
        rooms.iter().any(|r| self.hub.controlled(LANE, r))
    }

    /// The emergency lock (the MCP state's probe; set once when the rooms are wired).
    pub fn set_lock_probe(&self, probe: crate::pairing_http::LockProbe) {
        let _ = self.locked.set(probe);
    }

    fn is_locked(&self) -> bool {
        self.locked.get().is_some_and(|p| p())
    }

    /// One helper call, at most [`CALL_TIMEOUT`], one at a time. The blocking call can't be
    /// cancelled, so whether it is still wanted is decided once it has its turn (`op`): not past
    /// its deadline and not abandoned; for an agent, also not under the emergency lock and not
    /// while the owner controls the VM; for a phone input, not under the lock and only while its
    /// control is live. [`Who::Background`] is sent at once, without a turn.
    async fn helper(&self, req: Request, who: Who) -> Result<Response, CallError> {
        self.helper_for(req, who, self.call_timeout).await
    }

    /// [`Self::helper`] with its own limit (a file transfer's chunk within the call's time left).
    async fn helper_for(
        &self,
        req: Request,
        who: Who,
        limit: Duration,
    ) -> Result<Response, CallError> {
        let client = self.client.clone();
        let op = self.op.clone();
        let me = self.me.clone();
        let deadline = Instant::now() + limit;
        // A background call waits for its answer (the pipe client has its own limit).
        if who == Who::Background {
            let asked = req.clone();
            let r = tokio::task::spawn_blocking(move || client.call(&asked))
                .await
                .unwrap_or_else(|_| Err(CallError::Failed("the call ended".into())));
            self.note_running(&req, &r);
            return r;
        }
        // A guest request may run, write or type something: like an input, once sent it may
        // have been done.
        let input = matches!(req, Request::Input(_) | Request::Guest { .. });
        let state = Arc::new(AtomicU8::new(WAITING));
        let _abandon = Abandon(state.clone());
        let turn = state.clone();
        let job = tokio::task::spawn_blocking(move || {
            // A guest request's text (a saved login's value, typed text) is wiped once done.
            let req = WipeGuestBody(req);
            let req = &req.0;
            let _one = op.lock().unwrap_or_else(PoisonError::into_inner);
            if Instant::now() >= deadline {
                return Err(CallError::Expired);
            }
            let Some(m) = me.upgrade() else {
                return Err(CallError::Expired);
            };
            match &who {
                Who::Agent => {
                    if m.is_locked() {
                        return Err(CallError::Locked);
                    }
                    if m.human_driving() {
                        return Err(CallError::HumanDriving);
                    }
                }
                Who::Control { lane, session, id } => {
                    if m.is_locked() {
                        return Err(CallError::Locked);
                    }
                    if !m.hub.control_live(lane, session, *id) {
                        return Err(CallError::Expired);
                    }
                }
                Who::Phone | Who::Background => {}
            }
            if !leave_waiting(&turn, SENT) {
                return Err(CallError::Expired);
            }
            let r = client.call(req);
            m.note_running(req, &r);
            // The VM answers: an old start error is no longer true.
            if matches!(
                r,
                Ok(Response::Screen(_) | Response::Done | Response::Guest { .. })
            ) {
                m.lock().start_failed = None;
            }
            r
        });
        match tokio::time::timeout(limit, job).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => Err(CallError::Failed("the call ended".into())),
            Err(_) if leave_waiting(&state, GIVEN_UP) => Err(CallError::Expired),
            Err(_) if input => Err(CallError::Unanswered),
            Err(_) => Err(CallError::Failed("time-out".into())),
        }
    }

    /// An agent's helper call is under way until the guard drops (also when the tool's future
    /// is dropped): every room's context shows `Driver::Agent` while at least one is.
    fn agent_call(&self) -> AgentCall<'_> {
        let _one = self.rooms_op.lock().unwrap_or_else(PoisonError::into_inner);
        let first = {
            let mut s = self.lock();
            s.agent_calls += 1;
            s.agent_calls == 1
        };
        if first {
            self.set_driver(Driver::Agent);
        }
        AgentCall(self)
    }

    /// Who drives the VM, in every room's context (under `rooms_op`).
    fn set_driver(&self, d: Driver) {
        let rooms: Vec<String> = self.lock().rooms.iter().cloned().collect();
        for r in rooms {
            self.hub.driver(LANE, &r, d);
        }
    }

    fn show_action(&self, a: &ViewAction) {
        let rooms: Vec<String> = {
            let mut s = self.lock();
            s.action_pending = true;
            s.rooms.iter().cloned().collect()
        };
        for r in rooms {
            self.hub.action(LANE, &r, a.clone());
        }
    }

    /// Takes or refreshes the lease of `holder`; `false`: another agent drives.
    fn take_lease(&self, holder: &(String, String), now: Instant) -> bool {
        let mut s = self.lock();
        s.last_use = Some(now);
        match &mut s.lease {
            Some(l) if l.holder == *holder => {
                l.until = now + self.lease_idle;
                true
            }
            Some(l) if l.until > now => false,
            slot => {
                *slot = Some(Lease {
                    holder: holder.clone(),
                    until: now + self.lease_idle,
                    shot: None,
                });
                true
            }
        }
    }

    fn shot_of(&self, holder: &(String, String)) -> Option<Dims> {
        self.lock()
            .lease
            .as_ref()
            .filter(|l| l.holder == *holder)
            .and_then(|l| l.shot)
    }

    async fn handle(&self, caller: &Binding, call: DesktopCall) -> ToolOutcome {
        match call {
            DesktopCall::Wait { ms } => {
                // An agent waiting for the VM uses it (the idle watch).
                self.used();
                tokio::time::sleep(Duration::from_millis(u64::from(ms))).await;
                self.used();
                return ToolOutcome::ok(format!("waited {ms} ms"), None);
            }
            DesktopCall::Guest(req) => return self.guest_tool(caller, req).await,
            DesktopCall::Transfer(t) => return self.transfer(caller, t).await,
            DesktopCall::ListSites => return self.list_sites(caller).await,
            DesktopCall::FillCredential { site, field } => {
                return self.fill_credential(caller, site, field).await;
            }
            _ => {}
        }
        let holder = match self.admit(caller) {
            Ok(h) => h,
            Err(o) => return o,
        };
        let (req, action) = match call {
            DesktopCall::Screenshot => (
                Request::Screen {
                    max_width: SHOT_WIDTH,
                    max_bytes: SHOT_BYTES,
                },
                None,
            ),
            DesktopCall::Type { text } => return self.type_text(&holder, text).await,
            DesktopCall::PressKey(k) => (
                Request::Input(DesktopInput::Keys {
                    modifiers: k.modifiers,
                    key: k.key,
                }),
                Some(ViewAction::Key { name: Some(k.name) }),
            ),
            DesktopCall::Click { x, y, action, to } => {
                let Some(d) = self.shot_of(&holder) else {
                    return no_shot();
                };
                let Some((gx, gy)) = d.guest(x, y) else {
                    return outside(d);
                };
                let input = match (action, to) {
                    (ClickAction::Move, _) => DesktopInput::Move { x: gx, y: gy },
                    (ClickAction::Drag, Some((tx, ty))) => {
                        let Some((tx, ty)) = d.guest(tx, ty) else {
                            return outside(d);
                        };
                        DesktopInput::Drag {
                            x: gx,
                            y: gy,
                            to_x: tx,
                            to_y: ty,
                        }
                    }
                    (ClickAction::Drag, None) => return err("desktop.bad_argument", "toX, toY"),
                    (a, _) => DesktopInput::Click {
                        x: gx,
                        y: gy,
                        button: match a {
                            ClickAction::Right => MouseButton::Right,
                            ClickAction::Middle => MouseButton::Middle,
                            _ => MouseButton::Left,
                        },
                        count: if a == ClickAction::Double { 2 } else { 1 },
                    },
                };
                let a = ViewAction::Click {
                    x: f64::from(gx),
                    y: f64::from(gy),
                };
                (Request::Input(input), Some(a))
            }
            DesktopCall::Scroll { x, y, notches } => {
                let Some(d) = self.shot_of(&holder) else {
                    return no_shot();
                };
                let Some((gx, gy)) = d.guest(x, y) else {
                    return outside(d);
                };
                (
                    Request::Input(DesktopInput::Scroll {
                        x: gx,
                        y: gy,
                        notches,
                    }),
                    Some(ViewAction::Scroll),
                )
            }
            DesktopCall::Wait { .. }
            | DesktopCall::Guest(_)
            | DesktopCall::Transfer(_)
            | DesktopCall::ListSites
            | DesktopCall::FillCredential { .. } => {
                unreachable!("answered above")
            }
        };
        self.send(&holder, req, action).await
    }

    /// The checks of every agent call that uses the VM, in this order: the owner does not
    /// control it from the phone, the caller holds (or takes) the lease (a use, for the idle
    /// watch), and the VM is neither starting nor being shut down. `Ok`: the lease's holder.
    fn admit(&self, caller: &Binding) -> Result<(String, String), ToolOutcome> {
        if self.human_driving() {
            return Err(human_driving());
        }
        let holder = (caller.lane_room_id.clone(), caller.agent_id.clone());
        if !self.take_lease(&holder, Instant::now()) {
            return Err(err(
                "desktop.busy",
                "another agent is using the desktop VM; try again in a minute or do other work",
            ));
        }
        // Nothing reaches a VM that is still starting or is being shut down (`take_lease` marked
        // the use first, so the idle watch can't set `stopping` after this look).
        let s = self.lock();
        if s.stopping {
            return Err(stopping());
        }
        if s.starting {
            return Err(starting());
        }
        Ok(holder)
    }

    /// A screen or input request of the lease's holder, and its answer for the agent.
    async fn send(
        &self,
        holder: &(String, String),
        req: Request,
        action: Option<ViewAction>,
    ) -> ToolOutcome {
        let screen = matches!(req, Request::Screen { .. });
        let r = {
            let _driving = self.agent_call();
            self.helper(req, Who::Agent).await
        };
        // The owner may have taken control while the call ran: its answer still counts.
        let _ = self.take_lease(holder, Instant::now());
        match r {
            Ok(Response::Screen(s)) if screen => self.screenshot(holder, &s),
            Ok(Response::Done) => {
                if let Some(a) = &action {
                    self.show_action(a);
                }
                ToolOutcome::ok("done; take a desktop_screenshot to see the result", None)
            }
            Ok(Response::Refused {
                reason: Refusal::VmOff,
            }) => self.start_vm(),
            Ok(Response::Refused { reason }) => refusal(&reason),
            Ok(_) => err("desktop.failed", "the VM helper answered something else"),
            Err(e) => call_error(&e),
        }
    }

    fn screenshot(&self, holder: &(String, String), s: &Screen) -> ToolOutcome {
        let valid = s.w > 0 && s.h > 0 && s.guest_w > 0 && s.guest_h > 0;
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&s.jpeg)
            .is_ok_and(|j| j.starts_with(&[0xff, 0xd8, 0xff]));
        if !valid || !decoded {
            return err("desktop.failed", "the VM's screen could not be read");
        }
        if let Some(l) = self.lock().lease.as_mut().filter(|l| l.holder == *holder) {
            l.shot = Some(Dims {
                w: s.w,
                h: s.h,
                gw: s.guest_w,
                gh: s.guest_h,
            });
        }
        let mut o = ToolOutcome::ok(
            format!(
                "The desktop VM's screen ({}x{} pixels; the VM's own screen is {}x{}). Points \
                 for desktop_click and desktop_scroll are pixels of this image.",
                s.w, s.h, s.guest_w, s.guest_h
            ),
            Some(json!({"w": s.w, "h": s.h})),
        );
        o.image = Some(ToolImage {
            mime: "image/jpeg",
            base64: s.jpeg.clone(),
        });
        o
    }

    /// The VM was off: turned on in the background (the helper's `start`, only when it is
    /// installed; it can take longer than an MCP call may), so the agent is answered at once.
    /// If the previous background start failed, that is the answer instead (and the next call
    /// tries again).
    fn start_vm(&self) -> ToolOutcome {
        let (spawn, failed) = {
            let mut s = self.lock();
            let failed = if s.starting {
                None
            } else {
                s.start_failed.take()
            };
            let spawn = failed.is_none() && !s.starting;
            if spawn {
                s.starting = true;
            }
            (spawn, failed)
        };
        match failed {
            Some(StartFailure::Refused(r)) => return refusal(&r),
            Some(StartFailure::Call(e)) => return call_error(&e),
            Some(StartFailure::Other) => {
                return err("desktop.vm_off", "the desktop VM is off and did not start");
            }
            None => {}
        }
        if spawn {
            match self.me.upgrade() {
                Some(me) => {
                    self.rt.spawn(async move {
                        let failure = match me.helper(Request::Start {}, Who::Background).await {
                            Ok(Response::Done | Response::Accepted) => None,
                            Ok(Response::Refused { reason }) if reason != Refusal::VmOff => {
                                Some(StartFailure::Refused(reason))
                            }
                            Ok(_) => Some(StartFailure::Other),
                            Err(CallError::HelperOff) => {
                                Some(StartFailure::Call(CallError::HelperOff))
                            }
                            // No answer in time (the helper may still be starting it): the
                            // next call sees the VM's state.
                            Err(_) => None,
                        };
                        let mut s = me.lock();
                        s.starting = false;
                        s.start_failed = failure;
                    });
                }
                None => self.lock().starting = false,
            }
        }
        starting()
    }

    // ------------------------------------------------------------------ the phone's side

    /// The chat room's context exists in the hub (a view of [`VIEW_AGENT`] shows it).
    pub fn ensure_room(&self, room: &str) {
        let _one = self.rooms_op.lock().unwrap_or_else(PoisonError::into_inner);
        if !self.lock().rooms.insert(room.to_owned()) {
            return;
        }
        self.hub.context_opened(LANE, room, Some(room), VIEW_AGENT);
        let view: Arc<dyn PageView> = Arc::new(RoomStream {
            mgr: self.me.clone(),
            room: room.to_owned(),
        });
        self.hub.page_attached(LANE, room, Some(view));
        self.hub.page_state(LANE, room, page("Windows 11 VM"));
        // An agent call under way shows in a context opened meanwhile too.
        if self.lock().agent_calls > 0 {
            self.hub.driver(LANE, room, Driver::Agent);
        }
    }

    fn set_streaming(&self, room: &str, on: bool) {
        let start = {
            let mut s = self.lock();
            // A view opened or closed is a use (the idle watch looks at both under this lock).
            s.last_use = Some(Instant::now());
            if on {
                s.streaming.insert(room.to_owned());
            } else {
                s.streaming.remove(room);
            }
            let start = !s.pumping && !s.streaming.is_empty();
            if start {
                s.pumping = true;
            }
            start
        };
        if start && let Some(me) = self.me.upgrade() {
            self.rt.spawn(async move { me.pump().await });
        }
    }

    /// Frames while a view is open; the rooms' contexts are dropped [`VIEW_LINGER`] after the
    /// last view closed.
    async fn pump(self: Arc<Self>) {
        let mut idle_since: Option<Instant> = None;
        loop {
            let rooms: Vec<String> = self.lock().streaming.iter().cloned().collect();
            if rooms.is_empty() {
                let since = *idle_since.get_or_insert_with(Instant::now);
                if since.elapsed() >= VIEW_LINGER {
                    let _one = self.rooms_op.lock().unwrap_or_else(PoisonError::into_inner);
                    let gone: Vec<String> = {
                        let mut s = self.lock();
                        if !s.streaming.is_empty() {
                            continue;
                        }
                        s.pumping = false;
                        s.view_guest = None;
                        s.last_frame.clear();
                        s.rooms.drain().collect()
                    };
                    for r in gone {
                        self.hub.context_closed(LANE, &r);
                    }
                    return;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
            idle_since = None;
            let wait = match self.view_frame(&rooms).await {
                true => VIEW_GAP,
                false => VIEW_RETRY,
            };
            tokio::time::sleep(wait).await;
        }
    }

    /// One frame to `rooms`. `false`: none (the VM is off, an error).
    async fn view_frame(&self, rooms: &[String]) -> bool {
        let r = self
            .helper(
                Request::Screen {
                    max_width: VIEW_WIDTH,
                    max_bytes: VIEW_BYTES,
                },
                Who::Phone,
            )
            .await;
        let (title, frame) = match r {
            Ok(Response::Screen(s)) => {
                match base64::engine::general_purpose::STANDARD.decode(&s.jpeg) {
                    Ok(jpeg) => {
                        self.lock().view_guest = Some((s.guest_w, s.guest_h));
                        (
                            "Windows 11 VM",
                            Some(ViewFrame {
                                jpeg,
                                w: s.w,
                                h: s.h,
                                masked: false,
                                // The overlay's points are guest pixels.
                                css_w: s.guest_w,
                                css_h: s.guest_h,
                            }),
                        )
                    }
                    Err(_) => ("Windows 11 VM", None),
                }
            }
            Ok(Response::Refused {
                reason: Refusal::VmOff,
            }) => ("VM이 꺼져 있습니다", None),
            Ok(Response::Refused {
                reason: Refusal::WrongStage,
            }) => ("VM이 아직 준비되지 않았습니다", None),
            Ok(Response::Refused {
                reason: Refusal::BadRequest,
            }) => ("VM 도우미를 업데이트해야 합니다", None),
            Err(CallError::HelperOff) => ("VM 도우미가 꺼져 있습니다", None),
            _ => ("VM 화면을 읽지 못했습니다", None),
        };
        // A frame equal to what the room's context has is not handed over again (the hub would
        // send it to every view once more); a context that has none gets it. After an agent's
        // action it goes out anyway (the action is shown with it).
        let fresh: Vec<&String> = match &frame {
            Some(f) => {
                let mut s = self.lock();
                let force = std::mem::take(&mut s.action_pending);
                let shared = Arc::new(f.jpeg.clone());
                rooms
                    .iter()
                    .filter(|r| {
                        let same = s
                            .last_frame
                            .get(r.as_str())
                            .is_some_and(|p| p.as_slice() == shared.as_slice());
                        if same && !force {
                            return false;
                        }
                        s.last_frame.insert((*r).clone(), shared.clone());
                        true
                    })
                    .collect()
            }
            None => Vec::new(),
        };
        for r in rooms {
            self.hub.page_state(LANE, r, page(title));
        }
        if let Some(f) = &frame {
            for r in fresh {
                self.hub.frame(LANE, r, f.clone());
            }
        }
        frame.is_some()
    }

    /// `browser.control.start` on [`VIEW_AGENT`]: the device's open view of the room's context
    /// takes control of the VM. One device at a time for the whole VM.
    pub fn control_start(&self, device: &str, room: &str) -> Result<(), &'static str> {
        // The check and the take as one step: two devices starting in two rooms at once can't
        // both pass the check.
        let _one = self
            .control_op
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let others: Vec<String> = self
            .lock()
            .rooms
            .iter()
            .filter(|r| r.as_str() != room)
            .cloned()
            .collect();
        if others.iter().any(|r| self.hub.controlled(LANE, r)) {
            return Err("browser.control_busy");
        }
        let g = match self.hub.control_begin(device, room, VIEW_AGENT)? {
            ControlBegin::Already => return Ok(()),
            ControlBegin::New(g) => g,
        };
        if let Some(me) = self.me.upgrade() {
            self.rt.spawn(async move { me.control_worker(g).await });
        }
        Ok(())
    }

    /// Runs control `g`'s inputs until it ends (the hub drops its sender).
    async fn control_worker(self: Arc<Self>, g: ControlGrant) {
        let ControlGrant {
            lane,
            session,
            id,
            mut inputs,
        } = g;
        while let Some(input) = inputs.recv().await {
            if !self.hub.control_live(&lane, &session, id) {
                return;
            }
            let req = match self.control_request(input) {
                Ok(Some(r)) => r,
                // Nothing to do on the VM (a sideways swipe).
                Ok(None) => continue,
                Err(code) => {
                    self.hub.control_error(&lane, &session, id, code);
                    continue;
                }
            };
            let who = Who::Control {
                lane: lane.clone(),
                session: session.clone(),
                id,
            };
            let code = match self.helper(req, who).await {
                Ok(Response::Done) => None,
                Ok(Response::Refused {
                    reason: Refusal::VmOff,
                }) => Some("desktop.vm_off"),
                Ok(Response::Refused {
                    reason: Refusal::BadArgument(_),
                }) => Some("desktop.bad_argument"),
                Err(CallError::HelperOff) => Some("desktop.helper_off"),
                _ => Some("desktop.failed"),
            };
            if let Some(c) = code {
                self.hub.control_error(&lane, &session, id, c);
            }
        }
    }

    /// A phone input in guest pixels. `Ok(None)`: nothing to do (a swipe that is mostly
    /// sideways: the VM's mouse has no horizontal wheel). `Err`: text that is not ASCII, or no
    /// frame yet.
    fn control_request(&self, input: ControlInput) -> Result<Option<Request>, &'static str> {
        self.used();
        let guest = self.lock().view_guest;
        let at = |x: f64, y: f64| -> Result<(u32, u32), &'static str> {
            let (gw, gh) = guest.ok_or("desktop.no_frame")?;
            let px = |f: f64, n: u32| ((f * f64::from(n)) as u32).min(n.saturating_sub(1));
            Ok((px(x, gw), px(y, gh)))
        };
        Ok(Some(Request::Input(match input {
            ControlInput::Tap { x, y } => {
                let (x, y) = at(x, y)?;
                DesktopInput::Click {
                    x,
                    y,
                    button: MouseButton::Left,
                    count: 1,
                }
            }
            ControlInput::Scroll { x, y, dx, dy } => {
                let (x, y) = at(x, y)?;
                if dy.abs() < 1e-3 || dy.abs() < dx.abs() {
                    return Ok(None);
                }
                let max = bridge_vm::desktop::MAX_NOTCHES;
                let mut n = (dy * 10.0).round() as i32;
                if n == 0 {
                    n = if dy < 0.0 { -1 } else { 1 };
                }
                DesktopInput::Scroll {
                    x,
                    y,
                    notches: n.clamp(-max, max),
                }
            }
            ControlInput::Text(t) => {
                if !bridge_vm::desktop::text_ok(&t) {
                    return Err("desktop.text_not_ascii");
                }
                DesktopInput::Text {
                    text: t.as_str().to_owned(),
                }
            }
            ControlInput::Key(k) => DesktopInput::Keys {
                modifiers: Vec::new(),
                key: match k {
                    ControlKey::Enter => 0x0D,
                    ControlKey::Backspace => 0x08,
                    ControlKey::Tab => 0x09,
                },
            },
        })))
    }

    /// The device's last WebSocket closed.
    pub fn device_gone(&self, device: &str) {
        self.hub.device_gone(device);
    }

    /// **Tests only**: the saved-login backend the rooms set.
    #[cfg(test)]
    pub(crate) fn cred_backend_for_test(
        &self,
    ) -> Option<Arc<dyn crate::browser::cred::CredBackend>> {
        self.cred.get().cloned()
    }

    /// **Tests only**: the lease's holder.
    #[cfg(test)]
    pub(crate) fn holder_for_test(&self) -> Option<(String, String)> {
        self.lock().lease.as_ref().map(|l| l.holder.clone())
    }
}

fn no_shot() -> ToolOutcome {
    err(
        "desktop.no_screenshot",
        "take a desktop_screenshot first: points are pixels of your latest screenshot",
    )
}

fn page(title: &str) -> PageState {
    PageState {
        loading: false,
        url: String::new(),
        title: title.to_owned(),
        tabs: 1,
    }
}

/// A room's context as the hub sees its page: streaming on and off.
struct RoomStream {
    mgr: Weak<DesktopManager>,
    room: String,
}

impl PageView for RoomStream {
    fn set_streaming(&self, on: bool) {
        if let Some(m) = self.mgr.upgrade() {
            m.set_streaming(&self.room, on);
        }
    }
}

impl DesktopTools for Arc<DesktopManager> {
    fn call(&self, caller: Arc<Binding>, call: DesktopCall) -> ToolFuture<'_> {
        Box::pin(async move { self.handle(&caller, call).await })
    }
}

mod cred;
mod guest;
mod xfer;

pub use xfer::{ExchangeFault, ExchangeFuture, ExchangeSeen, VM_EXCHANGE_DIR, VmExchange};

#[cfg(test)]
mod tests;
