//! AGETTALK local admin IPC: wire protocol v1, framing, Windows pipe transport and process
//! token checks. Design: `docs/design/admin-ipc-and-gui.md`, sections 1 to 3 and appendix A.
//! Linux and macOS: `docs/design/unix-bridge.md` 2.4 (a Unix domain socket) and W14.
//!
//! - [`proto`]: strict, validated message types and their decoders.
//! - [`process_token`]: which processes may run the daemon or talk to it.
//! - [`transport`]: the named pipe (Windows) or the Unix socket (Linux, macOS), with the owner
//!   check (client) and the peer check (server) built into its types, and the typed calls of
//!   both sides.
//! - `frame` (private): `u32 LE length || UTF-8 JSON` framing with size limits and end times.
//! - [`paths`]: where the Bridge keeps its data directory, rollback records and key, per OS.
//! - [`firewall`]: the one narrow Windows Firewall rule for the Bridge, made or removed by an
//!   elevated helper at the owner's confirmation (owner decision 2026-12-07).
//! - `unlock` (Linux): the socket that carries the key file's passphrase to a Bridge that waits
//!   for it (design unix-bridge.md 2.1), separate from the admin protocol.
//!
//! It has no admin server and no CLI. This crate must not depend on `bridge-daemon`,
//! `bridge-security` or `bridge-storage`.
//!
//! # Clients
//! [`transport::lock_now`] and [`transport::stop_gracefully`] each do everything from connecting
//! to the reply, within one time limit. No result of theirs ever says "not locked" or "not
//! stopping". [`transport::Session`] does the same for Hello, and then for one request at a
//! time. A reply can only be judged together with its request.
//!
//! A change may have run although its reply was lost. So only reads can be sent on their own,
//! and their results have no "not run". Every command that can change something needs a
//! [`proto::Action`], which follows **all** transmissions of one action by the owner, and the
//! result covers all of them. A new `Action` is only for a new action by the owner. This
//! prevents mistakes. It isn't a security boundary.
//!
//! A forced shutdown can lose locks and revocations. It needs a complete warning, which must be
//! shown, and a confirmation, which is sent at most once, with the [`proto::StateLog`] that all
//! sessions share. See [`proto`]. That prevents mistakes, but **it isn't a security boundary**.
//! The CLI and the GUI must do everything else that appendix A14 requires.
//!
//! # What the checks mean
//! The client checks the pipe's owner. The server checks an identity for the first frame only,
//! not who wrote every byte or who sends later frames (see [`transport`]). Neither check
//! identifies a program: code running as the same user can still connect or pretend to be the
//! server.
//!
//! # Nothing raw is public
//! Outside this crate, nobody can make, send or read a raw frame, connect without a typed call,
//! or encode a first frame. This prevents mistakes. It can't stop same-user code that opens the
//! pipe itself.
//!
//! Each example below has a control with the same modules and neighbouring names, so the path
//! itself works. **Stable rustdoc only checks that the failing examples don't compile. It ignores
//! their error codes; only nightly checks them.** An example would therefore also "pass" if a
//! private name were renamed or removed. `private_paths` in this file makes sure that each name
//! still exists inside the crate. It doesn't compile otherwise, so the two only pass together
//! while the names exist and are private.
//!
//! Control for the module with the frame code:
//! ```
//! use bridge_admin::transport::{FrameError, TimeoutKind};
//! # let _ = FrameError::TimedOut(TimeoutKind::Idle);
//! ```
//! ```compile_fail,E0603
//! use bridge_admin::frame::{FrameError, TimeoutKind};
//! # let _ = FrameError::TimedOut(TimeoutKind::Idle);
//! ```
//! Control for connecting:
//! ```
//! use bridge_admin::transport::{AdminTarget, lock_now};
//! # let _: Option<AdminTarget> = None;
//! # let _ = lock_now;
//! ```
//! ```compile_fail,E0603
//! use bridge_admin::transport::{AdminTarget, connect};
//! # let _: Option<AdminTarget> = None;
//! # let _ = connect;
//! ```
//! ```compile_fail,E0603
//! use bridge_admin::transport::{AdminTarget, Conn};
//! # let _: Option<AdminTarget> = None;
//! # let _: Option<Conn> = None;
//! ```
//! ```compile_fail,E0603
//! use bridge_admin::transport::{AdminTarget, FramedIo};
//! # let _: Option<AdminTarget> = None;
//! # let _: Option<FramedIo<()>> = None;
//! ```
//! Control for encoding: decoding is public, because it can't send anything.
//! ```
//! use bridge_admin::proto::{FirstFrame, decode_first_frame};
//! # let _: Option<FirstFrame> = None;
//! # let _ = decode_first_frame;
//! ```
//! ```compile_fail,E0603
//! use bridge_admin::proto::{FirstFrame, encode_first_frame};
//! # let _: Option<FirstFrame> = None;
//! # let _ = encode_first_frame;
//! ```
//! ```compile_fail,E0603
//! use bridge_admin::proto::{FirstFrame, encode_request};
//! # let _: Option<FirstFrame> = None;
//! # let _ = encode_request;
//! ```
//! Nor can a reply be judged without the typed session, and what one transmission says never
//! comes out. The control is for what does:
//! ```
//! use bridge_admin::proto::{ReadResult, Response};
//! # let _: Option<(ReadResult, Response)> = None;
//! ```
//! ```compile_fail,E0603
//! use bridge_admin::proto::{ReadResult, Response, judge_reply};
//! # let _: Option<(ReadResult, Response)> = None;
//! # let _ = judge_reply;
//! ```
//! ```compile_fail,E0603
//! use bridge_admin::proto::{Attempt, ReadResult, Response};
//! # let _: Option<(Attempt, ReadResult, Response)> = None;
//! ```
//! A read's result has no "not run" either:
//! ```
//! use bridge_admin::proto::ReadResult;
//! fn no_answer(r: &ReadResult) -> bool { matches!(r, ReadResult::NoAnswer(_)) }
//! ```
//! ```compile_fail,E0599
//! use bridge_admin::proto::ReadResult;
//! fn not_run(r: &ReadResult) -> bool { matches!(r, ReadResult::NotRun(_)) }
//! ```
//! Nor can a server make a state from totals alone. The control is for the only input:
//! ```
//! use bridge_admin::proto::{LockInput, UnsavedInput};
//! # let _: Option<(LockInput, UnsavedInput<'_>)> = None;
//! ```
//! ```compile_fail,E0432
//! use bridge_admin::proto::{LockInput, Unsaved};
//! # let _: Option<(LockInput, Unsaved)> = None;
//! ```

// `test-support` makes test-only constructors public. It must never be in a build that ships.
// Feature unification could turn it on for a workspace build, so a release profile refuses it
// (same rule and the same limits as the daemon's `test-hooks`: it relies on `debug_assertions`).
#[cfg(all(feature = "test-support", not(debug_assertions)))]
compile_error!(
    "bridge-admin: the `test-support` feature must not be enabled in a release build \
     (debug_assertions is off). Run tests without --release"
);

#[cfg(windows)]
pub mod console_secret;
pub mod firewall;
mod frame;
pub mod paths;
pub mod process_token;
pub mod proto;
pub mod transport;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod unclear;
#[cfg(target_os = "linux")]
pub mod unlock;

/// The permanent control for the examples above: every name that they expect to be private
/// exists. If one is renamed, this doesn't compile, and the example must change too.
#[cfg(test)]
mod private_paths {
    #[allow(unused_imports)]
    use crate::frame::{Frame, FrameError, FrameReader, FrameWriter, ReadDeadline, TimeoutKind};
    #[allow(unused_imports)]
    use crate::proto::{
        Attempt, encode_first_frame, encode_first_reply, encode_request, encode_response,
        encode_response_or_fallback, judge_reply,
    };
}
