//! The agent browser (design `docs/design/agent-browser.md`): a headless system Edge the lane
//! runs drive through the MCP `browser_*` tools (`crate::mcp::browser_tools`).
//!
//! Inert unless the `mcp_browser` build gate and owner switch are on **and** the lane's
//! execution profile has `mcp.browser` (inside its digest): only then does a run token list the
//! tools, and only a tool call starts the browser.
//!
//! * [`engine`]: what the manager needs from a browser (a trait; the tests use a fake).
//! * [`cdp_engine`]: the real one over `bridge_browser` (launch, CDP, request policy).
//! * [`manager`]: lifetime, per-lane contexts, idle and emergency shutdown, result framing.
//! * [`cred`]: the credential fill's backend contract (step 5).
//! * [`live`]: the phone's live view of a context (step 6): `browser.state`, `browser.frame`.

pub mod cdp_engine;
pub mod cred;
pub mod engine;
pub mod live;
pub mod manager;

pub use manager::{BrowserManager, Driver, Limits};

#[cfg(test)]
mod tests;
#[cfg(test)]
mod live_tests;
