//! PTY session wrapper and terminal output converter.
//!
//! * [`session::PtySession`] spawns `executable + args` directly (no shell string concatenation),
//!   with exactly the environment it is given (nothing inherited), reads the PTY on a dedicated
//!   blocking thread into a *bounded* channel, and locks input as soon as the child exits so
//!   later messages can never reach a leftover parent shell.
//! * [`converter::TerminalConverter`] feeds bytes into a vt100 state machine and exposes
//!   sanitized plain text (no escape sequences, no OSC 52 clipboard, no hyperlinks, no bidi
//!   overrides). CLI output is only ever data: it is never parsed into protocol events here.
//! * [`env`], [`keys`] and [`input`] are the pure rules for the child's environment, key buttons
//!   and user text (docs/design/ai-cli-rooms.md 3.1 and 4.2).
//! * [`assemble`] turns the virtual screen into CLI response blocks (line / screen mode, echo,
//!   spinners, size bound) and [`detect`] finds prompt candidates on it (design §6.1, S8). Both
//!   are pure text rules: they never produce input for the child.

pub mod assemble;
pub mod converter;
pub mod detect;
pub mod env;
pub mod input;
pub mod keys;
pub mod session;
pub mod signals;

pub use converter::TerminalConverter;
pub use env::base_environment;
pub use session::{
    IdentityCheck, IdentityError, PtyError, PtyEvent, PtySession, SpawnOptions, SpawnSpec,
};
