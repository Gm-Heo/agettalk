//! The agent browser core (docs/design/agent-browser.md): a headless system Microsoft Edge
//! started as a child of the Bridge and driven over the Chrome DevTools Protocol on a pipe.
//!
//! Module map:
//! - [`origin`] which page origin may receive which stored site credential (pure)
//! - [`proxy`] the egress proxy every browser connection goes through (resolves and checks
//!   addresses).
//! - [`policy`] which URLs and requests a context may load (scheme, private hosts, the
//!   cross-origin block after a credential fill) (pure)
//! - [`redact`] value scan that masks filled credentials in everything handed back to an agent
//!   (pure)
//! - [`cdp`]    CDP framing, request ids, events, thin typed commands; secret payloads in wiped
//!   buffers and never logged
//! - [`mask`]   paints over password and filled fields in a screenshot (PNG in, PNG out) and in a
//!   live-view frame (PNG in, JPEG out)
//! - [`jpeg`]   a small baseline JPEG encoder for those masked frames (encoder only)
//! - [`launch`] finding and checking the system Edge, its flags, the start with a CDP pipe
//!   (Windows Job Object / Unix fd 3 and 4), the version floor and the user-agent override
//!
//! Elsewhere: the browser manager, the MCP tools and the credential fill are the daemon's
//! (`bridge-daemon` `browser/`), the sealed saved logins the store's (`bridge-storage`
//! `browser.rs`); the live view's hub is the daemon's too (`browser/live.rs`). The feature gates `mcp_browser` and below in
//! bridge-rooms `features.rs` are off.
//!
//! `unsafe` is denied crate-wide except in `launch/windows.rs` and `launch/unix.rs`, where it is
//! limited to single system calls with `SAFETY` comments.

pub mod cdp;
pub mod jpeg;
pub mod launch;
pub mod mask;
pub mod origin;
pub mod policy;
pub mod proxy;
pub mod redact;
