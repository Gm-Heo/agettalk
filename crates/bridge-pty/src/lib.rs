//! PTY session wrapper and terminal output converter.
//!
//! * [`session::PtySession`] spawns `executable + args` directly (no shell string concatenation),
//!   reads the PTY on a dedicated blocking thread into a *bounded* channel, and locks input as
//!   soon as the child exits so later messages can never reach a leftover parent shell.
//! * [`converter::TerminalConverter`] feeds bytes into a vt100 state machine and exposes
//!   sanitized plain text (no escape sequences, no OSC 52 clipboard, no hyperlinks, no bidi
//!   overrides). CLI output is only ever data: it is never parsed into protocol events here.

pub mod converter;
pub mod session;

pub use converter::TerminalConverter;
pub use session::{PtyError, PtyEvent, PtySession, SpawnSpec};
