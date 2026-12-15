//! What the manager needs from a browser: start one, give each lane session an isolated page
//! context, run one tool operation in it. The real one is [`super::cdp_engine`] (system Edge
//! over a CDP pipe); the tests use a fake.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use bridge_browser::policy::{FillGuard, OwnerListed, Refusal};
use serde_json::Value;

use crate::mcp::BrowserCall;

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
    /// A JPEG.
    Image(Vec<u8>),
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

/// The rules one context's requests follow (shared with the browser's request hook). `guard`
/// becomes `filled` after a credential fill (step 5) and never goes back.
#[derive(Debug, Clone, Default)]
pub struct ContextRules {
    pub guard: Arc<Mutex<FillGuard>>,
    pub owner: Arc<OwnerListed>,
}

pub trait Engine: Send + Sync {
    /// The origins the owner listed (the egress proxy lets them reach a local address).
    fn set_owner_listed(&self, _owner: &bridge_browser::policy::OwnerListed) {}
    /// Start a browser with `profile_dir` (fresh, empty, made by the manager).
    fn launch(&self, profile_dir: PathBuf) -> BoxFut<'_, Result<Arc<dyn Browser>, EngineError>>;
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
    /// One operation (never `ListSites` or `Close`, the manager answers those).
    fn run(&mut self, call: BrowserCall) -> BoxFut<'_, Result<OpResult, EngineError>>;
    /// Dispose of the context (its tabs, cookies and storage).
    fn close(self: Box<Self>) -> BoxFut<'static, ()>;
}
