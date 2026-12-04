//! Pipe transport for the admin IPC. Design: section 2 and appendices A3, A6 to A18.
//!
//! Windows: a named pipe (`windows.rs`). Linux and macOS: a Unix domain socket in a folder
//! private to the user (`unix.rs`, `docs/design/unix-bridge.md` 2.4). Both have the same public
//! API and the same order of checks. Everywhere else, every entry point returns `Unsupported`
//! and no other transport is used instead. "Pipe" below means either.
//!
//! # What can be done with it
//! There are only typed, complete calls. Outside this crate there is no raw connection, no raw
//! frame and no way to encode a first frame. **Both sides** need an
//! [`AllowedProcess`](crate::process_token::AllowedProcess): the process token policy has run.
//!
//! - **Client:** [`lock_now`] and [`stop_gracefully`] do one request on a connection of their
//!   own. [`Session`] says Hello, and then sends one request at a time. The pipe's owner is
//!   always checked before any byte is written. A session can't send a first-frame LockNow.
//!   A reply can only be read together with its request. Only reads can be sent on their own.
//!   Everything that can change something needs the owner's
//!   [`Action`](crate::proto::Action), and its result covers all that was sent for it. A
//!   forced shutdown also needs a confirmation that can be used once.
//! - **Server:** [`AdminListener::accept`] returns a [`PendingConn`]. All it can do is
//!   [`verify_after_first_read`](PendingConn::verify_after_first_read): read the first frame,
//!   check the peer, and only then return the decoded frame as a [`FirstRequest`]. That can
//!   only send a reply that fits the frame, or become a [`ServerSession`], which only sends
//!   what the command can have as a reply. The success reply to a forced shutdown can only be
//!   sent after its commit. Nothing here exits the process.
//!
//! The peer check never looks at what the frame says. It covers **only the first frame**. With
//! static tracking, the identity belongs to whoever opened the handle; with dynamic tracking,
//! to whoever wrote the last bytes that were read. Neither proves who wrote the whole frame,
//! or who sends later frames.
//!
//! # Frames
//! Frames are read and written whole. If one fails, times out, panics or is cancelled partway
//! through, the connection closes at once (see [`FramedIo`]). Every time limit is an end time
//! that is computed once. A successful write only means that the pipe took the bytes.
//!
//! # Health
//! [`HealthMonitor::health`] reports known problems of the channel. **It never proves that an
//! emergency lock will work** (see [`Health`]). **Nothing here ever locks, unlocks or restarts
//! anything by itself**, whatever the health is.
//!
//! # What this doesn't prove
//! - Any code running as the same user can connect, take the name first, fake replies or fill
//!   every instance. **This is not a boundary against same-user malware**, nor against
//!   SYSTEM or administrators. Such code can also write its own bytes to the pipe. Keeping raw
//!   frames private prevents mistakes, not attacks.
//! - The pipe name isn't a secret or a security boundary.
//! - Process IDs are never used.

// Elsewhere, only tests use the frame code here.
#![cfg_attr(
    not(any(windows, target_os = "linux", target_os = "macos")),
    allow(dead_code, unused_imports)
)]

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::time::{Instant, timeout_at};

pub use crate::frame::{
    AUDIT_REPLY_WRITE_TIMEOUT, CONTROL_IDLE_TIMEOUT, FIRST_FRAME_TIMEOUT, FrameError,
    REPLY_WRITE_TIMEOUT, REST_OF_FRAME_TIMEOUT, TimeoutKind,
};
use crate::frame::{Direction, Frame, FrameReader, FrameWriter, ReadDeadline};

mod client;
mod server;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) mod unix;
#[cfg(windows)]
mod windows;

pub use client::{
    AbandonResult, ChangeAnswer, ChangeResult, ForceResult, LOCK_NOW_TOTAL, LastAttempt,
    LockNowResult, MAX_TOTAL, NotSent, NotSentReason, NothingThisTime, OpenError, PreparedChange,
    PreparedRequest, Reply, RequestError, Session, StopResult, Unconfirmed, lock_now,
    stop_gracefully,
};
pub use server::{
    CommittedForce, FirstRequest, PreparedAbandon, PreparedForce, ReplyError, ServerSession,
    SessionReadError,
};
#[cfg(windows)]
pub use windows::{AdminListener, AdminTarget, HealthMonitor, PendingConn};
#[cfg(windows)]
use windows::{connect, os_random};

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use unix::{AdminListener, AdminTarget, HealthMonitor, PendingConn};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use unix::{connect, os_random};

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub use unsupported::{AdminListener, AdminTarget, HealthMonitor, PendingConn};
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
use unsupported::{connect, os_random};

/// Pipe instances: the most clients that can be connected at once.
///
/// Why 16 (design appendices A12 and A18): a connection that closes keeps its instance until its
/// cleanup has finished. If a peer check or a cleanup gets stuck, it costs only that instance,
/// so more instances mean that more of them can get stuck before none is left. Each has a worker
/// thread. It can have a read and a write running. That is at most 32 operations, and the I/O
/// thread can wait for 63 (so 32 instances would not fit).
pub const PIPE_INSTANCES: usize = 16;
/// Connections that may have said Hello at the same time. The admin server must refuse more
/// with `busy`. The other instances are kept for first frames, such as LockNow. Nobody can know
/// what a first frame is before reading it, so the reserve can't be held for LockNow only: it
/// helps against ordinary stuck clients, not against same-user malware.
pub const MAX_CONTROL_CONNECTIONS: usize = 5;
/// The instances that control connections never use. See [`MAX_CONTROL_CONNECTIONS`].
pub const RESERVED_INSTANCES: usize = PIPE_INSTANCES - MAX_CONTROL_CONNECTIONS;
/// How long the server waits after its last reply for the client to close first.
pub const CLOSE_WAIT: Duration = Duration::from_secs(1);

/// A thread that hasn't answered for this long is slow, and the channel isn't healthy. It is
/// also the longest that [`HealthMonitor::health`] waits. A working thread answers within
/// microseconds, or at its next step.
pub const SLOW_AFTER: Duration = Duration::from_millis(500);
/// A thread that hasn't answered for this long is stuck. Every thread answers between any two
/// steps, and no step that has a time limit takes more than 2 s. So anything that takes longer
/// than this has no limit of its own, which means a Windows call that doesn't return. (A PC
/// that was paused, or is extremely overloaded, can look the same for a moment. Being stuck
/// can end: ask again.)
pub const STUCK_AFTER: Duration = Duration::from_secs(5);
/// With fewer instances listening than this, capacity is low. A few clients at once could fill
/// the rest, and LockNow has no place of its own.
pub const LOW_LISTENING: usize = 4;

/// Why no [`AdminTarget`] or listener could be made from a data directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TargetError {
    /// Missing, not a directory, or it can't be opened. It is never created.
    #[cfg_attr(
        windows,
        error("the data directory can't be opened (Windows error {0})")
    )]
    #[cfg_attr(not(windows), error("the data directory can't be opened (error {0})"))]
    Directory(u32),
    /// Some file systems have no usable file IDs. There is no other way to make the name.
    #[cfg_attr(
        windows,
        error("the data directory's ID can't be read (Windows error {0})")
    )]
    #[cfg_attr(
        not(windows),
        error("the data directory's ID can't be read (error {0})")
    )]
    DirectoryId(u32),
    #[cfg_attr(windows, error("the pipe name can't be calculated (NTSTATUS {0:#x})"))]
    #[cfg_attr(
        not(windows),
        error("the socket name can't be calculated (error {0:#x})")
    )]
    Hash(u32),
    #[error("not supported on this platform")]
    Unsupported,
    /// Linux and macOS: the per-user folder for the admin socket can't be used. Linux:
    /// `$XDG_RUNTIME_DIR` (there is no fallback to `/tmp`). macOS: the per-user temporary folder.
    /// Or the `agettalk` folder inside it. Never on Windows.
    #[error("the per-user folder of the admin socket can't be used: {0}")]
    RuntimeDir(FolderProblem),
    /// Linux and macOS: the socket's path is longer than a socket address can hold. Never on
    /// Windows.
    #[error("the admin socket's path is too long")]
    PathTooLong,
}

/// Linux and macOS: what is wrong with the admin socket's folder, or with the per-user folder
/// that holds it. Never on Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FolderProblem {
    /// `$XDG_RUNTIME_DIR` isn't set, or is empty.
    #[error("XDG_RUNTIME_DIR is not set")]
    NotSet,
    /// Not an absolute path of plain names (`..` included).
    #[error("not an absolute path of plain names")]
    NotAbsolute,
    /// A symbolic link somewhere on the path. It is never followed.
    #[error("a symbolic link is on the path")]
    Link,
    /// Something other than a folder.
    #[error("not a folder")]
    NotAFolder,
    /// Owned by another account, or a folder on the way is.
    #[error("owned by uid {0}")]
    Owner(u32),
    /// Another account can get in: the folder isn't private (mode below), or a folder on the
    /// way is writable by others.
    #[error("other accounts have access (mode {0:o})")]
    NotPrivate(u32),
    /// macOS: the folder has an extended ACL, which may let other accounts in whatever the mode
    /// says. Never on Linux.
    #[error("the folder has an access control list")]
    ExtendedAcl,
    /// Anything else, with its error number (`ENOENT`: it doesn't exist).
    #[error("error {0}")]
    Os(i32),
}

/// Why the listener couldn't be created. There is no fallback. Everything is closed again
/// before `bind` returns, unless Windows or the I/O thread doesn't finish that in time. Then the
/// name may stay taken **by this process** until it does, or until the process ends.
///
/// # Rules for the admin server (S4)
/// - **Never call `bind` again in a loop** after an error, and above all not after
///   [`IoThreadSlow`](Self::IoThreadSlow): this process may still hold the name, so every new
///   attempt fails with [`NameInUse`](Self::NameInUse) and only adds threads. Report the error,
///   and leave a further attempt to the owner (or to a graceful restart of the daemon).
/// - `bind`'s own waits stay bounded (see `AdminListener::bind`). Don't wrap it in a retry that
///   makes them unbounded.
/// - Nothing here locks, unlocks or restarts anything (design appendix A21).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BindError {
    #[error(transparent)]
    Target(#[from] TargetError),
    /// Something else has the name: another daemon, an earlier Bridge on this PC that hasn't
    /// fully ended yet (it can keep the name until its last instance is closed), an earlier
    /// failed `bind` of **this** process that still holds it (see
    /// [`IoThreadSlow`](Self::IoThreadSlow)), or something squatting on it. Don't suggest ending
    /// processes with Task Manager: that can lose unsaved locks and revocations.
    #[cfg_attr(
        windows,
        error(
            "the admin channel name is in use or couldn't be created (Windows error {0}). Another \
         Bridge may be running for this data directory, an earlier one on this PC may not have \
         fully ended yet, or an earlier failed attempt of this process may still hold the name"
        )
    )]
    #[cfg_attr(
        not(windows),
        error(
            "the socket's name is in use (error {0}). Another Bridge may be running for this data \
             directory, or something else is at the name; it is removed only if it is a socket \
             of this account that nothing listens on"
        )
    )]
    NameInUse(u32),
    /// One of the [`PIPE_INSTANCES`] instances couldn't be created, or Windows refused to let it
    /// listen.
    #[cfg_attr(
        windows,
        error("pipe instance {index} couldn't be created (Windows error {code})")
    )]
    #[cfg_attr(
        not(windows),
        error("the admin socket couldn't be created or set to listen (error {code})")
    )]
    Instance { index: usize, code: u32 },
    /// The instance was created, but the pipe's I/O thread didn't answer its request to listen
    /// within the start limit (2 s). It may still be starting it, so that instance, and with it
    /// the name and the data directory, **stay held by this process until the I/O thread
    /// answers**, maybe until the process ends. `bind` doesn't wait for that. Binding again
    /// meanwhile fails with [`NameInUse`](Self::NameInUse). Don't retry in a loop (see above).
    #[error(
        "the pipe's I/O thread didn't answer in time while instance {index} started to listen. \
         This process may still hold the admin channel name until it answers"
    )]
    IoThreadSlow { index: usize },
    /// The I/O thread or a worker couldn't be created. No instance had listened, and all of
    /// them are closed again. A thread that had been created and doesn't end in time doesn't
    /// use any instance.
    #[cfg_attr(
        windows,
        error("a pipe thread couldn't be created (Windows error {0})")
    )]
    #[cfg_attr(not(windows), error("a thread couldn't be created (error {0})"))]
    Thread(u32),
    /// The security descriptor couldn't be built, or couldn't be read back.
    #[cfg_attr(
        windows,
        error("the pipe's security descriptor can't be built or read (Windows error {0})")
    )]
    #[cfg_attr(
        not(windows),
        error("the socket's mode can't be set or read (error {0})")
    )]
    Descriptor(u32),
    /// The owner or DACL that was read back isn't exactly what was requested.
    #[cfg_attr(
        windows,
        error("the pipe's owner or access list isn't the requested one")
    )]
    #[cfg_attr(
        not(windows),
        error(
            "the socket at the name isn't the one just bound, or not with the requested owner and mode"
        )
    )]
    WrongDescriptor,
    /// The integrity label that was read back isn't exactly what was requested.
    #[error("the pipe's integrity label isn't the requested one")]
    WrongLabel,
}

/// Why [`AdminListener::accept`] failed. Both are final: the admin channel is gone. **Only warn**
/// (design appendices A21 and A30-가): log it, and report it as a proven problem, saying that the
/// bridge can't be locked through this channel and that a graceful restart is advised after
/// disconnecting the network and checking what is saved. Don't stop, lock or restart anything
/// automatically, and keep the listener, so that the name stays taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AcceptError {
    /// No instance can ever take a client again. Connections that have passed their peer check
    /// may still work. Keep the listener until the daemon has stopped, so that the name stays
    /// taken.
    #[cfg_attr(windows, error("every pipe instance is broken"))]
    #[cfg_attr(not(windows), error("the admin socket can't take a client any more"))]
    AllInstancesBroken,
    /// Without the I/O thread, nothing can be read, written or accepted any more.
    #[cfg_attr(windows, error("the pipe's I/O thread has ended"))]
    #[cfg_attr(not(windows), error("the admin socket can't be used any more"))]
    IoThreadDead,
}

/// Why no connection could be made. No byte was sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConnectError {
    /// No such pipe (the daemon isn't running), or it can't be opened.
    #[cfg_attr(windows, error("the daemon can't be reached (Windows error {0})"))]
    #[cfg_attr(not(windows), error("the daemon can't be reached (error {0})"))]
    Unreachable(u32),
    /// The pipe exists, but every instance was in use until the deadline.
    #[error("the daemon is busy")]
    Busy,
    /// Something has the name, but it isn't a server we trust.
    #[error("the server isn't trusted: {0}")]
    UntrustedServer(UntrustedReason),
    /// The deadline passed first. A connection that still opens later is closed unused.
    #[error("the connection deadline passed")]
    DeadlinePassed,
    /// Too many earlier attempts of this kind are still stuck in Windows. LockNow has its own
    /// limit, so other calls can't use it up.
    #[error("too many earlier connection attempts are stuck")]
    TooManyAttempts,
    /// The thread that opens the pipe couldn't be created, or ended without a result.
    #[cfg_attr(
        windows,
        error("the connection attempt couldn't run (Windows error {0})")
    )]
    #[cfg_attr(not(windows), error("the connection attempt couldn't run (error {0})"))]
    Thread(u32),
    #[error("not supported on this platform")]
    Unsupported,
}

/// Why a server isn't trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UntrustedReason {
    /// The pipe belongs to another account.
    #[cfg_attr(windows, error("the pipe belongs to another account"))]
    #[cfg_attr(
        not(windows),
        error("the socket or its server belongs to another account")
    )]
    WrongOwner,
    /// The owner can't be read, so it can't be checked.
    #[cfg_attr(windows, error("the pipe owner can't be read (Windows error {0})"))]
    #[cfg_attr(not(windows), error("the server's account can't be read (error {0})"))]
    OwnerUnreadable(u32),
    /// The pipe exists but refuses us. Our own daemon lets its user in.
    #[cfg_attr(windows, error("the pipe refuses this user"))]
    #[cfg_attr(not(windows), error("the socket refuses this user"))]
    AccessDenied,
    /// Linux and macOS: the socket's folder, or the per-user folder above it, isn't private to
    /// this account, so the socket in it could be anyone's. Nothing was opened. Never on Windows.
    #[error("the admin socket's folder isn't private to this account: {0}")]
    UnsafeFolder(FolderProblem),
}

/// Why the peer check failed. The frame was wiped, and nothing can use the connection any more.
/// Its client is disconnected once the instance's worker gets to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PeerError {
    /// The first frame didn't arrive properly or in time.
    #[error(transparent)]
    Frame(#[from] FrameError),
    /// The client closed before sending a frame.
    #[error("the client closed before its first frame")]
    Closed,
    /// The number of bytes read isn't exactly the first frame, or an operation is still pending
    /// or may be running. With dynamic tracking, the identity could belong to other bytes. Only
    /// a bug can cause this.
    #[error("more than the first frame was read")]
    ReadTooFar,
    /// The client's token couldn't be opened (this includes Anonymous clients) or read.
    #[cfg_attr(
        windows,
        error("the client's identity can't be read: {what} (Windows error {code})")
    )]
    #[cfg_attr(
        not(windows),
        error("the client's identity can't be read: {what} (error {code})")
    )]
    IdentityUnreadable { what: &'static str, code: u32 },
    /// The peer check hadn't finished, or hadn't been looked at, by the first frame's deadline.
    /// **Its result is never used**, even if it passes later. The instance is cleaned up once
    /// the check has really ended, and stays unusable if it never does.
    #[error("the peer check didn't finish in time")]
    CheckTimedOut,
    /// The instance's worker has ended, before or during the check. The instance is lost, and
    /// its client isn't disconnected, because only that worker could do it.
    #[error("the worker that checks this client has ended")]
    WorkerGone,
    /// The thread was already impersonating. Reverting would also end that impersonation.
    #[error("the server thread is already impersonating someone")]
    AlreadyImpersonating,
    #[error("the client was refused: {0}")]
    Refused(PeerRefusal),
}

/// Why the peer policy refused a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PeerRefusal {
    #[error("not an impersonation token, or below the Identification level")]
    ImpersonationLevel,
    #[error("another user")]
    WrongUser,
    /// The user SID can only be used to deny access.
    #[error("the user identity is disabled in the token")]
    UserDisabled,
    /// The token has a list of restricting SIDs, even if it contains the user's SID.
    #[error("the client's token has restricting SIDs")]
    RestrictedToken,
    #[error("the integrity level is below medium")]
    IntegrityTooLow,
    #[error("the client runs in an AppContainer")]
    AppContainer,
}

/// Information about a checked client. **For diagnostics only: never use it to allow or
/// refuse anything.**
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerInfo {
    /// The client's Windows session. `None` if it couldn't be read. Neither a value nor `None`
    /// may ever be used to allow or refuse access: approving a pairing and unlocking are
    /// allowed over RDP too, and an emergency lock always is (appendix A14, decision 2).
    ///
    /// This isn't proof that anyone is at the PC. The session may be remote (RDP), locked or
    /// disconnected, and remote-control software or malware can act inside a local session.
    pub session_id: Option<u32>,
}

/// Whether the I/O thread answers. Only that thread itself can answer, and asking takes no
/// place that its work needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadHealth {
    /// It answered a question that was asked just now, or answered one during this check.
    Responsive,
    /// No answer yet, or busy with one step, for this long. Less than [`STUCK_AFTER`].
    Slow(Duration),
    /// The same for at least [`STUCK_AFTER`]. It can still recover.
    Stuck(Duration),
    /// It has ended, normally (the listener is gone) or not. It never comes back.
    Dead,
}

/// What one instance's worker is doing. Only the worker itself can answer. It checks the
/// instance's peers and cleans up, and it can't hold up another instance's worker, unless both
/// wait for the same thing inside Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerHealth {
    /// It answered, and is waiting for work. (Its instance may be listening, in use, waiting
    /// for its next attempt, or broken.)
    Idle,
    /// Busy with one step for less than [`SLOW_AFTER`]. This is normal.
    Working,
    /// Busy with one step, or without an answer, for this long. Less than [`STUCK_AFTER`].
    Slow(Duration),
    /// The same for at least [`STUCK_AFTER`]. Its instance can't be used, cleaned up or closed.
    /// It can still recover.
    Stuck(Duration),
    /// It has ended, normally (the listener is gone) or not. It never comes back, and neither
    /// does its instance.
    Dead,
}

/// What can bring back the capacity that is missing. **Nothing here does it automatically.**
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recovery {
    /// Nothing known is missing.
    NotNeeded,
    /// Something is slow, stuck or being tried again. It may recover by itself, or never: **this
    /// can last forever**. If it doesn't recover, only a graceful restart helps. See "Rules for
    /// the admin server" at [`Health`] for when to recommend one.
    MayRecover,
    /// Some or all capacity is lost for good. **Only a graceful restart of the daemon brings it
    /// back.** A thread that is stuck inside Windows may also hold up the end of the process.
    /// Then the restart can't finish by itself.
    OnlyRestart,
}

/// What is known about the channel. See [`HealthMonitor::health`].
///
/// **It only shows known problems, and never promises that a LockNow will work.** It can't see
/// - the admin server's **accept loop**, or the code that applies a lock. If that has stopped,
///   everything here can look fine. The server must check it separately;
/// - a client that has **connected but hasn't been accepted**. Its instance still counts as
///   `listening`, so `listening` can be too high, and even all of it can be taken already;
/// - a **kernel lock** or another fault inside Windows that no thread here is waiting for right
///   now. It shows up only once a call gets stuck. The next connect, read, check or reply can
///   be the first;
/// - clients, such as one that can't open the pipe;
/// - anything that happens after the check, not even a moment later.
///
/// Every instance is in exactly one of the counts. A stuck or dead worker counts more than what
/// its instance was doing.
///
/// # Rules for the admin server (S4)
/// Health checks can be wrong for a moment, so tell **proven** problems from **uncertain**
/// ones. This type only gives the facts. The admin server does the rest:
/// - **Proven, and final:** [`lost_for_good`](Self::lost_for_good) `> 0`, which is the same as
///   [`recovery`](Self::recovery) `== OnlyRestart`. A dead thread or an instance that is lost
///   for good never comes back, so one check proves it. Warn at once, and recommend a graceful
///   restart. (After the listener was dropped, everything ends and this means nothing.)
/// - **Uncertain:** everything else, including
///   [`cannot_serve_new_clients`](Self::cannot_serve_new_clients), `Slow`, and even `Stuck`.
///   [`HealthMonitor::health`] waits only [`SLOW_AFTER`] for answers, so on a busy PC, or right
///   after the PC resumes from sleep, a thread that works can look slow or stuck. All instances
///   can also be in use by clients for a moment. Warn only after **at least two checks in a
///   row** show the problem.
/// - **Keep a warning** that was shown until a later check no longer shows that problem. A check
///   that didn't run, or a channel that can't be asked, proves nothing. Show "not confirmed"
///   then, never "healthy". **No warning never means healthy** (see above for what this can't
///   see).
/// - **Stuck for a long time:** [`MayRecover`](Recovery::MayRecover) can last forever, because
///   nothing can end a Windows call that doesn't return. If **every** check for **5 minutes** in
///   a row shows the I/O thread as `Stuck`, or the same instance as [`stuck`](Self::stuck) (its
///   worker `Stuck`, or waiting for the I/O thread's answer), add to the warning a
///   recommendation to restart the daemon **gracefully**. It must say to **disconnect the
///   network first**, then check what is saved, before any restart. The owner must check
///   what is saved: a restart can lose locks and revocations that aren't saved yet. Never say
///   to end it with Task Manager. Shorter stalls, such as a busy PC or the minutes right after
///   it resumes from sleep, get only the uncertain warning above, never this recommendation.
///   This is a display rule, **not a guarantee**: a stall can still end after it, and a channel
///   that is broken in a way this can't see never shows it.
/// - Never lock, unlock or restart anything because of it (design appendix A21), also not after
///   those 5 minutes. The restart is only recommended, and only the owner starts it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "an unhealthy channel may not be able to take an emergency lock"]
pub struct Health {
    /// Starts every connect, read and write of the server, for all instances.
    pub io_thread: ThreadHealth,
    /// Of each instance.
    pub workers: Vec<WorkerHealth>,
    /// Waiting for a client. One may have connected already.
    pub listening: usize,
    /// In use by a connection, also during its peer check.
    pub in_use: usize,
    /// Waiting for cleanup, or being cleaned up, normally for less than a millisecond. Also if
    /// the requester of a peer check has given up and the check hasn't ended.
    pub cleaning: usize,
    /// Disconnected or listening failed for certain, so it is tried again, with growing pauses
    /// of up to 5 s.
    pub retrying: usize,
    /// Its worker is [`Stuck`](WorkerHealth::Stuck), or it waits for the I/O thread to answer a
    /// start that it took more than 2 s ago. It can't be used until that ends, and comes back
    /// then. It isn't lost.
    pub stuck: usize,
    /// **Lost for good**, because an operation may still be running on it, or its worker is
    /// dead. It is never used again, and its slot stays taken. (If a connection that has passed
    /// its check is using it, that can go on until it is dropped.)
    pub broken: usize,
    /// After the listener was dropped: won't be used again. It is really closed once no
    /// connection, worker or instance holds up the others.
    pub closed: usize,
    /// The Windows error code of the last failed attempt, if an instance is being tried again.
    pub last_retry_error: Option<u32>,
}

impl Health {
    /// **If true**, no new client can be served now, as far as this check can tell: the I/O
    /// thread doesn't answer, or nothing is listening. Warn that emergency locks may not arrive
    /// through this channel. Don't lock, unlock or restart because of it.
    ///
    /// **This can be true for a short time** although nothing is wrong: when
    /// [`HealthMonitor::health`] waited [`SLOW_AFTER`] for the I/O thread's answer on a busy PC,
    /// or after the PC resumed from sleep, and when all [`PIPE_INSTANCES`] instances are in use.
    /// So it is uncertain, unless [`lost_for_good`](Self::lost_for_good) is also above 0. See
    /// "Rules for the admin server" at [`Health`].
    ///
    /// **If false, that proves nothing.** It isn't a promise that LockNow will work. See
    /// [`Health`] for what it can't see.
    pub fn cannot_serve_new_clients(&self) -> bool {
        self.io_thread != ThreadHealth::Responsive || self.listening == 0
    }

    /// Fewer than [`LOW_LISTENING`] instances are listening, for whatever reason. This can also
    /// be many clients at once. [`recovery`](Self::recovery) says whether something is wrong.
    pub fn is_capacity_low(&self) -> bool {
        self.listening < LOW_LISTENING
    }

    /// How many instances are lost for good: the broken ones, or all of them if the I/O thread
    /// is dead. **Above 0 is proven, and final.** Nothing counted here can come back, and an
    /// instance that may still come back (see [`stuck`](Self::stuck)) is never counted here.
    pub fn lost_for_good(&self) -> usize {
        match self.io_thread {
            ThreadHealth::Dead => self.workers.len(),
            _ => self.broken,
        }
    }

    /// What can bring back what is missing. Meaningless after the listener was dropped.
    pub fn recovery(&self) -> Recovery {
        let slow = |w: &WorkerHealth| matches!(w, WorkerHealth::Slow(_) | WorkerHealth::Stuck(_));
        if self.lost_for_good() > 0 {
            Recovery::OnlyRestart
        } else if self.io_thread != ThreadHealth::Responsive
            || self.retrying > 0
            || self.stuck > 0
            || self.workers.iter().any(slow)
        {
            Recovery::MayRecover
        } else {
            Recovery::NotNeeded
        }
    }

    /// Whether nothing is known to be wrong. **Not a promise that LockNow will work** (see
    /// [`Health`]). If it's false, warn, and say which of the problems above it is.
    pub fn is_healthy(&self) -> bool {
        !self.cannot_serve_new_clients()
            && !self.is_capacity_low()
            && self.recovery() == Recovery::NotNeeded
    }
}

/// Why reading or writing a frame failed. The connection is closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConnError {
    #[error(transparent)]
    Frame(#[from] FrameError),
    /// Closed earlier, after an error, an end of stream, a panic or a cancelled frame.
    #[error("the connection is already closed")]
    Closed,
}

/// Which limit a connection attempt counts towards, so that stuck attempts of one kind can't
/// use up another kind's. LockNow has the most.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lane {
    LockNow,
    Stop,
    Session,
}

/// Any stream that a connection can use. A trait object, so the typed API is the same for both
/// sides, for in-memory tests and for every platform.
trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Stream for S {}

/// A client connection whose owner was checked, or a server connection whose peer was checked.
type Conn = FramedIo<Box<dyn Stream>>;

/// The only place that moves frames over a stream.
///
/// It owns the stream. As soon as the [`FrameReader`] or the [`FrameWriter`] is poisoned (an
/// error, the end of the stream, a panic, or an operation cancelled partway), it **drops the
/// stream**, which closes it in both directions, even if the future was only dropped. From then
/// on it only returns [`ConnError::Closed`]. A read that is cancelled before its first byte
/// changes nothing, **unless this thread is panicking**. A drop during a panic can't tell whether
/// the panic has anything to do with this connection, so it closes it. The worst case is that
/// a working connection closes. Then the client reports "not confirmed" and connects again.
struct FramedIo<S> {
    stream: Option<S>,
    reader: FrameReader,
    writer: FrameWriter,
}

/// Holds the connection during one operation. However the operation ends, dropping this
/// closes a poisoned connection.
struct Operation<'a, S>(&'a mut FramedIo<S>);

impl<S> Drop for Operation<'_, S> {
    fn drop(&mut self) {
        let poisoned = self.0.reader.is_poisoned() || self.0.writer.is_poisoned();
        if poisoned || std::thread::panicking() {
            self.0.stream = None;
        }
    }
}

/// Windows `ERROR_PIPE_NOT_CONNECTED`: what a client reads after the server disconnected it.
const ERROR_PIPE_NOT_CONNECTED: i32 = 233;

/// Reads from a pipe, with "the other side disconnected" as the end of the stream (appendix
/// A6). That makes it a clean close before the first byte of a frame, and
/// [`FrameError::Truncated`] inside one. Every other error stays an error.
///
/// This must look at the Windows error code: the error kind is `Uncategorized`, which many
/// other errors share. (mio already turns a *closed* pipe into an end of stream.)
struct PipeReader<'a, S>(&'a mut S);

impl<S: AsyncRead + Unpin> AsyncRead for PipeReader<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let result = Pin::new(&mut *self.0).poll_read(cx, buf);
        result.map(|result| match result {
            Err(e) if cfg!(windows) && e.raw_os_error() == Some(ERROR_PIPE_NOT_CONNECTED) => Ok(()),
            result => result,
        })
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> FramedIo<S> {
    fn new(stream: S) -> Self {
        FramedIo {
            stream: Some(stream),
            reader: FrameReader::new(),
            writer: FrameWriter::new(),
        }
    }

    /// The same connection, in the same state, with its stream's type hidden.
    fn boxed(self) -> Conn
    where
        S: Send + 'static,
    {
        FramedIo {
            stream: self.stream.map(|s| Box::new(s) as Box<dyn Stream>),
            reader: self.reader,
            writer: self.writer,
        }
    }

    /// The stream, unless it is closed. Only for the peer check and tests. It is private, so
    /// only this module and its children can use it.
    fn stream_mut(&mut self) -> Option<&mut S> {
        self.stream.as_mut()
    }

    fn is_open(&self) -> bool {
        self.stream.is_some()
    }

    fn close(&mut self) {
        self.stream = None;
    }

    /// Reads one frame. `Ok(None)` if the other side closed before its first byte.
    async fn read(
        &mut self,
        direction: Direction,
        deadline: ReadDeadline,
    ) -> Result<Option<Frame>, ConnError> {
        let op = Operation(self);
        let FramedIo { stream, reader, .. } = &mut *op.0;
        let mut stream = PipeReader(stream.as_mut().ok_or(ConnError::Closed)?);
        Ok(reader.read(&mut stream, direction, deadline).await?)
    }

    /// Writes one frame before `end`. Cancelling this once it has been polled closes the stream.
    async fn write(
        &mut self,
        frame: &Frame,
        direction: Direction,
        end: Instant,
    ) -> Result<(), ConnError> {
        let op = Operation(self);
        let FramedIo { stream, writer, .. } = &mut *op.0;
        let stream = stream.as_mut().ok_or(ConnError::Closed)?;
        Ok(writer.write(stream, frame, direction, end).await?)
    }

    /// Discards whatever arrives until the other side closes, for at most `total`, then closes.
    async fn close_after_peer(self, total: Duration) {
        let Some(mut stream) = self.stream else {
            return;
        };
        let deadline = Instant::now() + total;
        let mut discard = [0u8; 1024];
        while Instant::now() < deadline {
            match timeout_at(deadline, stream.read(&mut discard)).await {
                Ok(Ok(n)) if n > 0 => {}
                _ => break,
            }
        }
    }
}

/// Neither Windows nor Linux nor macOS: the entry points return `Unsupported`. The other types
/// have no values, so their methods can never run. They exist only so that shared code compiles.
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod unsupported {
    use std::convert::Infallible;
    use std::path::Path;

    use tokio::time::Instant;

    use super::{
        AcceptError, BindError, Conn, ConnectError, FirstRequest, Health, Lane, PeerError,
        TargetError,
    };
    use crate::process_token::AllowedProcess;

    #[derive(Debug, Clone)]
    pub struct AdminTarget(Infallible);
    pub struct AdminListener(Infallible);
    pub struct PendingConn(Infallible);
    #[derive(Clone)]
    pub struct HealthMonitor(Infallible);

    impl AdminTarget {
        pub fn for_existing_dir(_: &Path, _: &AllowedProcess) -> Result<Self, TargetError> {
            Err(TargetError::Unsupported)
        }
    }

    impl AdminListener {
        pub fn bind(_: &Path, _: &AllowedProcess) -> Result<Self, BindError> {
            Err(TargetError::Unsupported.into())
        }

        pub fn usable_instances(&self) -> usize {
            match self.0 {}
        }

        pub fn monitor(&self) -> HealthMonitor {
            match self.0 {}
        }

        pub async fn accept(&mut self) -> Result<PendingConn, AcceptError> {
            match self.0 {}
        }
    }

    impl HealthMonitor {
        pub async fn health(&self) -> Health {
            match self.0 {}
        }
    }

    impl PendingConn {
        pub async fn verify_after_first_read(self) -> Result<FirstRequest, PeerError> {
            match self.0 {}
        }
    }

    pub(super) async fn connect(
        _: &AdminTarget,
        _: Lane,
        _: Instant,
    ) -> Result<Conn, ConnectError> {
        Err(ConnectError::Unsupported)
    }

    pub(super) fn os_random(_: &mut [u8; 16]) -> Result<(), u32> {
        Err(0)
    }
}

/// Like `private_paths` in `lib.rs`, for this module's private names.
#[cfg(test)]
#[allow(unused_imports)]
mod private_paths {
    use super::{Conn, FramedIo, connect};
}

#[cfg(test)]
mod framed_tests;
