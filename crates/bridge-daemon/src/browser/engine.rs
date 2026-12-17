//! What the manager needs from a browser: start one, give each lane session an isolated page
//! context, run one tool operation in it. The real one is [`super::cdp_engine`] (system Edge
//! over a CDP pipe); the tests use a fake.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use bridge_browser::origin::SitePattern;
use bridge_browser::policy::{OwnerListed, Refusal};
use bridge_browser::proxy::ContextLock;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::mcp::BrowserCall;
use crate::mcp::browser_tools::CredField;

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Why an operation failed. The texts are ours; nothing from the page is in them.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EngineError {
    /// No usable browser (not installed, not trusted, did not start).
    #[error("no usable browser: {0}")]
    Unavailable(String),
    /// The page or a request was refused by the URL rules.
    #[error("refused")]
    Refused(Refusal),
    /// The browser exited or the pipe closed.
    #[error("the browser is gone")]
    Gone,
    #[error("no such element (take a new browser_snapshot)")]
    NoElement,
    #[error("no such tab")]
    NoTab,
    #[error("too many tabs")]
    TooManyTabs,
    /// A browser call failed (a short, fixed text).
    #[error("{0}")]
    Failed(&'static str),
}

/// One tab as the agent sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TabInfo {
    pub url: String,
    pub title: String,
}

/// What an operation gives back. Every string but `Done` is page data: the manager scans it
/// for filled values and frames it before it reaches the agent.
#[derive(Debug, Clone, PartialEq)]
pub enum OpResult {
    /// The current page after a navigation or an action.
    Page {
        url: String,
        title: String,
    },
    /// `browser_snapshot`: the page and its a11y lines or text.
    Snapshot {
        url: String,
        title: String,
        body: String,
    },
    /// `browser_script`'s JSON result.
    Value(Value),
    /// A screenshot: a JPEG, or a PNG when filled or password fields were masked.
    Image {
        mime: &'static str,
        bytes: Vec<u8>,
    },
    Tabs {
        tabs: Vec<TabInfo>,
        current: usize,
    },
    /// `browser_wait` for a text: whether it appeared.
    Waited {
        found: bool,
    },
    Done,
}

/// The rules one context's requests follow (shared with the browser's request hook and the
/// context's own egress proxy). `lock` becomes filled after a credential fill (step 5) and
/// never goes back.
#[derive(Debug, Clone, Default)]
pub struct ContextRules {
    pub lock: Arc<ContextLock>,
    pub owner: Arc<OwnerListed>,
}

/// What a credential fill must find on the live page before anything is typed (design C.3).
#[derive(Debug, Clone)]
pub struct FillCheck {
    /// The site's origin entries: the main frame's committed origin must match one.
    pub sites: Vec<SitePattern>,
    pub field: CredField,
    /// `http` is accepted (only for a site whose origins the owner listed as local test
    /// origins); otherwise https only.
    pub http_ok: bool,
}

/// The field found by [`Page::fill_check`]: typed into by [`Page::fill_type`] only if it is
/// still the focused element of the same document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FillTarget {
    /// The page's origin (ASCII), for the audit entry.
    pub origin: String,
    /// The field's `backendNodeId`.
    pub node: u64,
    /// The main frame's URL when checked.
    pub frame_url: String,
    pub frame_id: String,
}

/// Why a fill was refused (one code each; nothing of the value or the page in it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FillRefusal {
    /// The main frame's origin is not one of the site's.
    Origin,
    /// Not https (or a certificate problem).
    Insecure,
    /// The page is still loading or navigating.
    Loading,
    /// No focused input field.
    NoField,
    /// The focus is inside a frame.
    Frame,
    /// The field is hidden, transparent, outside the view or covered by something else.
    Hidden,
    /// Not a password field (for a password) or not a text field (for a user name).
    FieldType,
    /// Read-only or disabled.
    ReadOnly,
    /// The page changed between the check and the typing.
    Changed,
    /// The typed value could not be confirmed.
    Verify,
    /// The browser failed.
    Engine,
}

impl FillRefusal {
    pub fn code(self) -> &'static str {
        match self {
            Self::Origin => "browser.cred_origin",
            Self::Insecure => "browser.cred_insecure",
            Self::Loading => "browser.cred_loading",
            Self::NoField => "browser.cred_no_field",
            Self::Frame => "browser.cred_frame",
            Self::Hidden => "browser.cred_hidden",
            Self::FieldType => "browser.cred_field_type",
            Self::ReadOnly => "browser.cred_readonly",
            Self::Changed => "browser.cred_changed",
            Self::Verify => "browser.cred_verify",
            Self::Engine => "browser.cred_failed",
        }
    }

    pub fn text(self) -> &'static str {
        match self {
            Self::Origin => "the page is not one of the site's origins",
            Self::Insecure => "the page is not a secure https page",
            Self::Loading => "the page is still loading; wait and try again",
            Self::NoField => "focus the login field first (browser_focus)",
            Self::Frame => "the focused field is inside a frame; open the login page itself",
            Self::Hidden => "the focused field is not visible (hidden, transparent or covered)",
            Self::FieldType => "the focused field is not the right kind for this value",
            Self::ReadOnly => "the focused field is read-only or disabled",
            Self::Changed => "the page changed before the value was typed; try again",
            Self::Verify => "the value could not be confirmed in the field",
            Self::Engine => "the browser could not fill the field",
        }
    }
}

/// One frame of the live view (step 6): a JPEG already masked where needed (the engine applies
/// `bridge_browser::mask` before it gets here).
#[derive(Clone, PartialEq, Eq)]
pub struct ViewFrame {
    pub jpeg: Vec<u8>,
    pub w: u32,
    pub h: u32,
    /// Something was painted over.
    pub masked: bool,
    /// The page's view in CSS pixels (for the action overlay's coordinates).
    pub css_w: u32,
    pub css_h: u32,
}

impl std::fmt::Debug for ViewFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ViewFrame({}x{}, {} B, masked {})",
            self.w,
            self.h,
            self.jpeg.len(),
            self.masked
        )
    }
}

/// What the current tab shows, for `browser.state` (the title already value-scanned).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PageState {
    pub loading: bool,
    pub url: String,
    pub title: String,
    pub tabs: u32,
}

/// What the agent just did, for the live view's overlay. Text is already cleaned and masked
/// (`••••` for a password or filled field); a credential fill never has text.
#[derive(Debug, Clone, PartialEq)]
pub enum ViewAction {
    /// CSS pixels of the view.
    Click { x: f64, y: f64 },
    Type { text: String },
    /// A named key (`Enter`, `Tab`, …); a character key has no text.
    Key { name: Option<String> },
    Scroll,
    Navigate,
    Fill,
}

/// Where a page reports for the live view (the manager's, per context).
pub trait ViewSink: Send + Sync {
    fn frame(&self, frame: ViewFrame);
    fn page_state(&self, state: PageState);
    fn action(&self, action: ViewAction);
}

/// A key the owner may press while controlling the page from the phone (no character key, no
/// clipboard chord).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlKey {
    Enter,
    Backspace,
    Tab,
}

impl ControlKey {
    pub fn name(self) -> &'static str {
        match self {
            Self::Enter => "Enter",
            Self::Backspace => "Backspace",
            Self::Tab => "Tab",
        }
    }
}

/// One input of the owner's remote control (PROTOCOL §13.10, `browser.control.v1`). Points are
/// fractions (0..=1) of the frame the phone shows, which is the whole view of the current tab:
/// the engine maps them to the page's CSS pixels. `Debug` never shows typed text.
#[derive(Clone, PartialEq)]
pub enum ControlInput {
    Tap { x: f64, y: f64 },
    /// A wheel at (`x`, `y`) by (`dx`, `dy`) fractions of the view (positive: down / right).
    Scroll { x: f64, y: f64, dx: f64, dy: f64 },
    /// Text to insert at the focus (the phone's keyboard composed it, Korean included).
    Text(Zeroizing<String>),
    Key(ControlKey),
}

impl std::fmt::Debug for ControlInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tap { .. } => f.write_str("Tap"),
            Self::Scroll { .. } => f.write_str("Scroll"),
            Self::Text(_) => f.write_str("Text(..)"),
            Self::Key(k) => write!(f, "Key({})", k.name()),
        }
    }
}

/// The live view's control of one page: stream its current tab or not.
pub trait PageView: Send + Sync {
    /// Start (`true`) or stop the screencast of the current tab. Idempotent, never waits.
    fn set_streaming(&self, on: bool);
}

pub trait Engine: Send + Sync {
    /// The origins the owner listed (the egress proxy lets them reach a local address).
    fn set_owner_listed(&self, _owner: &bridge_browser::policy::OwnerListed) {}
    /// Start a browser with `profile_dir` (fresh, empty, made by the manager).
    fn launch(&self, profile_dir: PathBuf) -> BoxFut<'_, Result<Arc<dyn Browser>, EngineError>>;
    /// Start a **visible** browser (a saved-login site the owner marked "창을 띄워 열기"), with
    /// every protection of [`Self::launch`]. By default the same as [`Self::launch`].
    fn launch_headed(
        &self,
        profile_dir: PathBuf,
    ) -> BoxFut<'_, Result<Arc<dyn Browser>, EngineError>> {
        self.launch(profile_dir)
    }
    /// Whether [`Self::launch_headed`] shows a window on this host (a host without a display
    /// starts it headless, so a context never moves there).
    fn headed_supported(&self) -> bool {
        true
    }
}

/// What a context takes along when it moves to the visible browser: its cookies and the URL of
/// its current tab. Cookies are login state: never in a log or a `Debug` output.
#[derive(Default)]
pub struct CarriedState {
    /// The browser's own cookie records (opaque to the manager).
    pub cookies: Vec<Value>,
    /// The current tab's URL (`None`: unknown or blank).
    pub url: Option<String>,
}

impl std::fmt::Debug for CarriedState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CarriedState")
            .field("cookies", &self.cookies.len())
            .finish_non_exhaustive()
    }
}

pub trait Browser: Send + Sync {
    /// A new isolated context (own cookies and storage, nothing on disk) with one blank tab.
    fn new_page(&self, rules: ContextRules) -> BoxFut<'_, Result<Box<dyn Page>, EngineError>>;
    fn has_exited(&self) -> bool;
    /// Kill the whole process tree now (emergency lock). Idempotent.
    fn kill(&self);
    /// Ask it to exit, then kill what is left.
    fn shutdown(&self) -> BoxFut<'_, ()>;
}

pub trait Page: Send {
    /// One operation (never `ListSites`, `Close` or `FillCredential`, the manager answers
    /// those).
    fn run(&mut self, call: BrowserCall) -> BoxFut<'_, Result<OpResult, EngineError>>;
    /// The checks of a credential fill on the live page; nothing is typed.
    fn fill_check(&mut self, _check: FillCheck) -> BoxFut<'_, Result<FillTarget, FillRefusal>> {
        Box::pin(std::future::ready(Err(FillRefusal::Engine)))
    }
    /// Type `value` into `target` (still focused, same document), confirm it, and mask the
    /// field in screenshots from now on. The manager has locked the context before.
    fn fill_type(
        &mut self,
        _target: FillTarget,
        _value: Zeroizing<String>,
    ) -> BoxFut<'_, Result<(), FillRefusal>> {
        Box::pin(std::future::ready(Err(FillRefusal::Engine)))
    }
    /// The live view of this page (step 6): it reports to `sink` from now on; `secrets` is the
    /// context's value scan (frames and overlay text are masked with it). `None`: no live view.
    fn attach_view(
        &mut self,
        _sink: Arc<dyn ViewSink>,
        _secrets: Arc<std::sync::Mutex<bridge_browser::redact::Redactor>>,
    ) -> Option<Arc<dyn PageView>> {
        None
    }
    /// One input of the owner's remote control on the current tab (a popup or new tab the input
    /// opened becomes the current tab). Text typed into a password, one-time-code or card field
    /// (or one the Bridge filled) joins `secrets`, so no page text an agent gets shows it. The
    /// same input checks as an agent's (certificate and error pages refused); requests keep the
    /// context's rules. No action overlay, nothing logged.
    fn control(
        &mut self,
        _input: ControlInput,
        _secrets: Arc<std::sync::Mutex<bridge_browser::redact::Redactor>>,
    ) -> BoxFut<'_, Result<(), EngineError>> {
        Box::pin(std::future::ready(Err(EngineError::Failed(
            "remote control is not supported here",
        ))))
    }
    /// The context's cookies and current URL, to move it to another browser (nothing by
    /// default). An error: the cookies could not be read.
    fn carry_out(&mut self) -> BoxFut<'_, Result<CarriedState, EngineError>> {
        Box::pin(std::future::ready(Ok(CarriedState::default())))
    }
    /// Put cookies taken by [`Self::carry_out`] into this (new, empty) context.
    fn carry_in(&mut self, _cookies: Vec<Value>) -> BoxFut<'_, Result<(), EngineError>> {
        Box::pin(std::future::ready(Ok(())))
    }
    /// Dispose of the context (its tabs, cookies and storage).
    fn close(self: Box<Self>) -> BoxFut<'static, ()>;
}
