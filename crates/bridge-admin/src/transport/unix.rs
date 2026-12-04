//! Linux and macOS: a Unix domain socket (`docs/design/unix-bridge.md` 2.4). See the parent
//! module for what the typed API allows, and for what no check here can prove.
//!
//! # Where
//! `<base>/agettalk/admin-<dev>-<ino>.sock`:
//! - `<base>` is `$XDG_RUNTIME_DIR` on Linux (there is **no fallback** to `/tmp`: without it,
//!   nothing is bound or connected), and the per-user temporary folder on macOS
//!   (`confstr(_CS_DARWIN_USER_TEMP_DIR)`, canonical).
//! - `<dev>` and `<ino>` (hexadecimal) identify the data folder, so every spelling of one folder,
//!   links included, gives the same name, as the Windows pipe name does. The account is implied
//!   by `<base>`, which is private to it. The name is not a hash: it can't collide, and it keeps
//!   the path short (macOS socket paths can only have 103 bytes, and its temporary folder already
//!   takes about 60).
//!
//! # Who can get in, and whom a client trusts
//! - `<base>` is walked from `/` without following any link (bridge-os `Dir::open_checked`):
//!   every folder on the way belongs to root or to this account, and nobody else may write in it
//!   (except a root-owned sticky folder such as `/tmp`). `<base>` itself and `agettalk` must
//!   belong to this account, with no access at all for group or other, and (macOS) no extended
//!   ACL. A loose mode or an ACL is refused, never repaired. Both sides check this on every bind and every connection. So **no other
//!   account can reach the socket, or put anything at its name**.
//! - The socket is made 0600 right after `bind` (not through the process-wide umask, which other
//!   threads share; the folder keeps everyone else out meanwhile), and checked.
//! - **Server:** the peer's uid (`SO_PEERCRED` on Linux, `getpeereid` on macOS, through
//!   `bridge_os::ids::peer_uid`; not Tokio's `peer_cred`, which on macOS also asks for the peer's
//!   process ID and fails once the peer has closed) must equal this process's uid, **before the
//!   first byte is read**. A refused
//!   client is disconnected unread. Unix credentials are fixed when the client connects, so the
//!   race of the Windows pipe (whose bytes were read last) doesn't exist here. Root is another
//!   uid, so it is refused too. Process IDs are never used.
//! - **Client:** before connecting, the folder is checked as above and the socket must belong to
//!   this account. After connecting and **before writing anything**, the server's uid
//!   (credentials of the process that called `listen`) must equal this process's uid.
//!
//! What this can't do, as on Windows: code running as the same account (also in a same-uid
//! sandbox such as flatpak or snap, if the folder is visible to it) can connect, take the name,
//! fake replies or fill every place (design R11). A descriptor that is passed to another
//! process keeps the credentials of the process that connected.
//!
//! # A leftover socket
//! A daemon that was killed leaves its socket behind. `bind` removes it only if it is a socket
//! of this account **and** a non-blocking connect to it is refused (`ECONNREFUSED`: nothing
//! listens). Anything else at the name (a live socket, a file, a link, a folder, another
//! account's socket) is left alone and the bind fails. The caller holds the data folder's lock
//! (the store is open), so no other daemon of this data folder can bind meanwhile. The listener
//! removes its socket when it is dropped, but only if the name still refers to it.
//!
//! **macOS limit** (not verified on a Mac): macOS also answers `ECONNREFUSED` when a live
//! listener's queue is full, so there a socket of this account whose server is completely
//! jammed counts as a leftover. Only a server of this account can be at that name (the folder is
//! private), and the data folder's lock keeps out a second daemon, so this only affects an
//! earlier daemon that is still ending, or same-account code.
//!
//! # Capacity
//! At most [`PIPE_INSTANCES`] connections exist at once, peer checks included. Further clients
//! wait in the kernel's queue until one ends (their connect has already succeeded, so a client
//! sees a slow reply, not "busy"; it sees [`ConnectError::Busy`] only when that queue is full,
//! on Linux; macOS refuses the connect then, which the client reports as unreachable). On Linux
//! that queue is short ([`LISTEN_BACKLOG`]), so a LockNow never waits behind more than that many
//! connections: the rest get `Busy` and try again. macOS keeps std's queue (see the constant).
//! The first frame's deadline starts when the server accepts the connection. The daemon limits
//! control sessions to [`MAX_CONTROL_CONNECTIONS`](super::MAX_CONTROL_CONNECTIONS) as on Windows,
//! so the rest stays free for first frames such as LockNow.
//!
//! **Unlike Windows**, a frame that a client wrote while it waited in that queue is still read
//! once the server accepts the connection, even if the client has given up and reported "not
//! confirmed" by then. That only makes an unconfirmed result come true later, which every
//! client result already allows for.
//!
//! # Threads
//! None of its own. Accepting, reading and writing run on the caller's Tokio runtime. The
//! folder checks and the probe of a leftover socket are short system calls on the calling
//! thread.

#![allow(unsafe_code)]

use std::ffi::{CString, OsStr, OsString};
use std::io;
use std::mem::offset_of;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use bridge_os::dir::{Dir, Error as DirError};
use bridge_os::meta::{self, Meta, Violation};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, sleep, timeout_at};

use super::{
    AcceptError, BindError, Conn, ConnError, ConnectError, FirstRequest, FolderProblem, FramedIo,
    Health, Lane, PIPE_INSTANCES, PeerError, PeerInfo, PeerRefusal, TargetError, ThreadHealth,
    UntrustedReason, WorkerHealth,
};
use crate::frame::{Direction, FIRST_FRAME_TIMEOUT, Frame, ReadDeadline};
use crate::process_token::AllowedProcess;

/// The folder inside `<base>` that holds the sockets.
pub(crate) const FOLDER: &str = "agettalk";
/// The socket's mode once it is bound.
pub(crate) const SOCKET_MODE: u32 = 0o600;
/// Pause between attempts while the server's queue is full.
const BUSY_RETRY: Duration = Duration::from_millis(20);
/// Linux: how many connections may wait in the kernel's queue for a free place (S6 review F1).
/// std listens with the system's maximum (`SOMAXCONN`, 4096 on current kernels), so a LockNow
/// could sit behind thousands of idle connections, each holding a place until its first frame's
/// deadline. With a short queue, further clients see `EAGAIN` at once and try again (`Busy`), so
/// a LockNow waits behind at most this many. Not on macOS: a full queue refuses the connect there
/// (`ECONNREFUSED`, reported as unreachable, and indistinguishable from a leftover socket), so it
/// keeps std's queue (module docs).
#[cfg(target_os = "linux")]
pub(crate) const LISTEN_BACKLOG: libc::c_int = 16;
/// Pause after an `accept` error that can pass (too many open files, a connection that was
/// aborted before it was accepted).
const ACCEPT_RETRY: Duration = Duration::from_millis(100);
/// Bytes in `sun_path`, the terminating NUL included: 108 on Linux, 104 on macOS.
const SUN_PATH: usize = size_of::<libc::sockaddr_un>() - offset_of!(libc::sockaddr_un, sun_path);

const S_IFMT: u32 = 0o170_000;
const S_IFSOCK: u32 = 0o140_000;

/// The error number, or 0 if the error didn't come from the system.
pub(crate) fn os_code(e: &io::Error) -> u32 {
    e.raw_os_error().unwrap_or(0) as u32
}

fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn is_socket(m: &Meta) -> bool {
    m.mode & S_IFMT == S_IFSOCK
}

// ---------------------------------------------------------------------------
// Where
// ---------------------------------------------------------------------------

/// `<base>`, from the environment (Linux) or the system (macOS). Not checked yet: every user of
/// it walks it with [`open_folder`].
pub(crate) fn runtime_base() -> Result<PathBuf, FolderProblem> {
    #[cfg(target_os = "linux")]
    {
        linux_base(std::env::var_os("XDG_RUNTIME_DIR"))
    }
    #[cfg(target_os = "macos")]
    {
        bridge_os::macos::user_temp_dir().map_err(|e| FolderProblem::Os(os_code(&e) as i32))
    }
}

/// `$XDG_RUNTIME_DIR`. Unset or empty is refused; nothing else is used instead.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn linux_base(value: Option<OsString>) -> Result<PathBuf, FolderProblem> {
    let value = value
        .filter(|v| !v.is_empty())
        .ok_or(FolderProblem::NotSet)?;
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        return Err(FolderProblem::NotAbsolute);
    }
    Ok(path)
}

/// The socket's name for the data folder `dir`, which must exist and is never created. Links
/// in `dir` are followed: the name belongs to the folder, not to its spelling.
fn socket_name(dir: &Path) -> Result<OsString, TargetError> {
    let m = std::fs::metadata(dir).map_err(|e| TargetError::Directory(os_code(&e)))?;
    if !m.is_dir() {
        return Err(TargetError::Directory(0));
    }
    Ok(format!("admin-{:x}-{:x}.sock", m.dev(), m.ino()).into())
}

fn socket_path(base: &Path, name: &OsStr) -> PathBuf {
    base.join(FOLDER).join(name)
}

/// What a bridge-os refusal means here.
fn problem(e: &DirError) -> FolderProblem {
    match e {
        DirError::BadPath => FolderProblem::NotAbsolute,
        DirError::Link => FolderProblem::Link,
        DirError::WrongKind { .. } => FolderProblem::NotAFolder,
        DirError::Exists => FolderProblem::Os(libc::EEXIST),
        DirError::Unsafe(v) => violation(*v),
        DirError::NotFlushed(e) | DirError::Io(e) => FolderProblem::Os(os_code(e) as i32),
    }
}

fn violation(v: Violation) -> FolderProblem {
    match v {
        Violation::WrongKind { .. } => FolderProblem::NotAFolder,
        Violation::Owner { uid } => FolderProblem::Owner(uid),
        Violation::WritableByOthers { mode } | Violation::AccessibleByOthers { mode } => {
            FolderProblem::NotPrivate(mode)
        }
        // Folders have no such rule; refuse anyway.
        Violation::HardLinked { .. } => FolderProblem::NotPrivate(0),
    }
}

/// Owned by `uid`, no access for group or other, and (macOS) no extended ACL, which grants access
/// whatever the mode bits say (S6 review F3; Linux has none that matters, see
/// `bridge_os::dir::has_extended_acl`).
fn private(dir: &Dir, uid: u32) -> Result<(), FolderProblem> {
    let m = dir
        .meta()
        .map_err(|e| FolderProblem::Os(os_code(&e) as i32))?;
    meta::check_private_dir(&m, uid).map_err(violation)?;
    match dir.has_extended_acl() {
        Ok(false) => Ok(()),
        Ok(true) => Err(FolderProblem::ExtendedAcl),
        Err(e) => Err(FolderProblem::Os(os_code(&e) as i32)),
    }
}

/// Walks `base` from `/` without following links, checks it and its `agettalk` folder (see the
/// module docs), and returns that folder open. Only the server (`create`) makes the folder, with
/// 0700. Nothing is ever repaired.
pub(crate) fn open_folder(base: &Path, uid: u32, create: bool) -> Result<Dir, FolderProblem> {
    let base = Dir::open_checked(base, uid).map_err(|e| problem(&e.error))?;
    private(&base, uid)?;
    let name = OsStr::new(FOLDER);
    let folder = match base.open_dir(name) {
        Ok(folder) => folder,
        Err(e) if create && e.is_not_found() => match base.create_dir(name) {
            Ok(folder) => folder,
            // Made by someone else meanwhile: judged like any existing one.
            Err(DirError::Exists) => base.open_dir(name).map_err(|e| problem(&e))?,
            Err(e) => return Err(problem(&e)),
        },
        Err(e) => return Err(problem(&e)),
    };
    private(&folder, uid)?;
    Ok(folder)
}

/// Where a client connects: the socket for one data folder, and the account it must belong to.
///
/// Make a new one for every connection: the folder is checked again on each, and a data folder
/// that was replaced gets another name.
#[derive(Debug, Clone)]
pub struct AdminTarget {
    pub(crate) base: PathBuf,
    pub(crate) name: OsString,
    pub(crate) uid: u32,
}

impl AdminTarget {
    /// Looks at `dir` briefly to make the socket's name. `dir` must exist and is never created.
    /// Fails if there is no per-user folder for the socket (Linux: `$XDG_RUNTIME_DIR` isn't set).
    pub fn for_existing_dir(dir: &Path, process: &AllowedProcess) -> Result<Self, TargetError> {
        let base = runtime_base().map_err(TargetError::RuntimeDir)?;
        Self::in_base(dir, process, base)
    }

    pub(crate) fn in_base(
        dir: &Path,
        process: &AllowedProcess,
        base: PathBuf,
    ) -> Result<Self, TargetError> {
        let name = socket_name(dir)?;
        // The NUL needs the last byte.
        if socket_path(&base, &name).as_os_str().len() >= SUN_PATH {
            return Err(TargetError::PathTooLong);
        }
        Ok(AdminTarget {
            base,
            name,
            uid: process.user().uid(),
        })
    }
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

/// What happens to a socket that is already at the name.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Probe {
    /// Nothing listens: it is a leftover.
    Refused,
    /// Something listens, or may (the attempt is still going on, or its queue is full).
    Live,
    /// The probe itself failed. Nothing is known.
    Failed(u32),
}

/// `path` as a socket address. `None` if it is too long or contains NUL.
fn socket_address(path: &Path) -> Option<(libc::sockaddr_un, libc::socklen_t)> {
    let bytes = path.as_os_str().as_bytes();
    // SAFETY: `sockaddr_un` is plain data, for which all zeroes is a valid value.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() >= address.sun_path.len() || bytes.contains(&0) {
        return None;
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (to, from) in address.sun_path.iter_mut().zip(bytes) {
        *to = *from as libc::c_char;
    }
    let len = offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
    #[cfg(target_os = "macos")]
    {
        address.sun_len = len as u8;
    }
    Some((address, len as libc::socklen_t))
}

/// Connects to `path` without waiting, and closes again at once. A live server whose queue is
/// full makes a blocking connect wait forever on Linux, so this sets `O_NONBLOCK` before it
/// connects. Nothing is written.
pub(crate) fn probe(path: &Path) -> Probe {
    let Some((address, len)) = socket_address(path) else {
        return Probe::Failed(libc::ENAMETOOLONG as u32);
    };
    // SAFETY: plain call; the result is checked before it is used.
    let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if raw < 0 {
        return Probe::Failed(errno() as u32);
    }
    // SAFETY: `socket` succeeded, so `raw` is a new descriptor that only this owns.
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let fd = socket.as_raw_fd();
    // SAFETY: plain calls on a valid descriptor.
    let flags_set = unsafe {
        libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) == 0 && {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            flags >= 0 && libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) == 0
        }
    };
    if !flags_set {
        return Probe::Failed(errno() as u32);
    }
    // SAFETY: `address` is a valid `sockaddr_un` of `len` bytes, which the call only reads.
    let rc = unsafe { libc::connect(fd, (&raw const address).cast(), len) };
    if rc == 0 {
        return Probe::Live;
    }
    match errno() {
        libc::ECONNREFUSED => Probe::Refused,
        // Still connecting, or the queue is full: someone listens. An interrupted
        // non-blocking connect goes on by itself, so that counts as live too.
        libc::EINPROGRESS | libc::EAGAIN | libc::EINTR | libc::EALREADY => Probe::Live,
        code => Probe::Failed(code as u32),
    }
}

fn dir_code(e: &DirError) -> u32 {
    match e {
        DirError::NotFlushed(e) | DirError::Io(e) => os_code(e),
        _ => 0,
    }
}

/// Removes a leftover socket at `name` (see "A leftover socket" in the module docs). Anything
/// else there is left alone, and the bind fails.
pub(crate) fn remove_leftover(folder: &Dir, name: &OsStr, uid: u32) -> Result<(), BindError> {
    let found = match folder.stat_at(name) {
        Ok(found) => found,
        Err(e) if e.is_not_found() => return Ok(()),
        Err(e) => return Err(BindError::NameInUse(dir_code(&e))),
    };
    if !is_socket(&found) || found.uid != uid {
        return Err(BindError::NameInUse(libc::EEXIST as u32));
    }
    match probe(&folder.path().join(name)) {
        Probe::Refused => {}
        Probe::Live => return Err(BindError::NameInUse(libc::EADDRINUSE as u32)),
        Probe::Failed(code) => return Err(BindError::NameInUse(code)),
    }
    // Only this account can change the folder, so this is still the same socket. Check anyway.
    match folder.stat_at(name) {
        Ok(now) if now.same_object(&found) => {}
        Err(e) if e.is_not_found() => return Ok(()),
        _ => return Err(BindError::NameInUse(libc::EEXIST as u32)),
    }
    match folder.remove_file(name) {
        Ok(()) => Ok(()),
        Err(e) if e.is_not_found() => Ok(()),
        Err(e) => Err(BindError::NameInUse(dir_code(&e))),
    }
}

/// Sets the mode of `name` in `folder`, without going through a path.
fn chmod_at(folder: &Dir, name: &OsStr, mode: u32) -> io::Result<()> {
    let name = CString::new(name.as_bytes()).map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: the folder's descriptor is valid while it is borrowed, and `name` is
    // NUL-terminated and outlives the call.
    let rc = unsafe {
        libc::fchmodat(
            folder.as_fd().as_raw_fd(),
            name.as_ptr(),
            mode as libc::mode_t,
            0,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Binds a new socket at `name` in `folder`, sets its mode and checks it. On any failure after
/// the bind, the socket is removed again if the name still refers to it.
pub(crate) fn bind_socket(
    folder: &Dir,
    name: &OsStr,
    uid: u32,
    mode: u32,
) -> Result<(std::os::unix::net::UnixListener, Meta), BindError> {
    let path = folder.path().join(name);
    // std makes it close-on-exec, so PTY children never inherit it.
    let listener =
        std::os::unix::net::UnixListener::bind(&path).map_err(|e| match e.raw_os_error() {
            Some(libc::EADDRINUSE) => BindError::NameInUse(os_code(&e)),
            _ => BindError::Instance {
                index: 0,
                code: os_code(&e),
            },
        })?;
    let made = match folder.stat_at(name) {
        Ok(made) if is_socket(&made) && made.uid == uid => made,
        // Not what was just bound: someone replaced it. Not ours to remove.
        Ok(_) => return Err(BindError::WrongDescriptor),
        Err(e) => return Err(BindError::Descriptor(dir_code(&e))),
    };
    let checked = chmod_at(folder, name, mode)
        .map_err(|e| BindError::Descriptor(os_code(&e)))
        .and_then(|()| match folder.stat_at(name) {
            Ok(now)
                if now.same_object(&made)
                    && is_socket(&now)
                    && now.uid == uid
                    && now.perm() == mode =>
            {
                Ok(now)
            }
            Ok(_) => Err(BindError::WrongDescriptor),
            Err(e) => Err(BindError::Descriptor(dir_code(&e))),
        })
        .and_then(|now| {
            shorten_queue(&listener)
                .map_err(|e| BindError::Instance {
                    index: 0,
                    code: os_code(&e),
                })
                .map(|()| now)
        })
        .and_then(|now| {
            listener
                .set_nonblocking(true)
                .map_err(|e| BindError::Instance {
                    index: 0,
                    code: os_code(&e),
                })
                .map(|()| now)
        });
    match checked {
        Ok(now) => Ok((listener, now)),
        Err(e) => {
            remove_if_same(folder, name, &made);
            Err(e)
        }
    }
}

/// Linux: listens again with [`LISTEN_BACKLOG`]. Linux lets `listen` change the queue's length
/// of a socket that already listens; connections that are already queued stay. macOS: nothing.
fn shorten_queue(listener: &std::os::unix::net::UnixListener) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: plain call on a valid, bound and listening socket.
        if unsafe { libc::listen(listener.as_raw_fd(), LISTEN_BACKLOG) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = listener;
    Ok(())
}

/// Removes `name` if it still is the socket `bound`.
pub(crate) fn remove_if_same(folder: &Dir, name: &OsStr, bound: &Meta) {
    if let Ok(now) = folder.stat_at(name)
        && now.same_object(bound)
    {
        let _ = folder.remove_file(name);
    }
}

/// Places for connections, and how many are taken.
struct Slots {
    permits: Arc<Semaphore>,
    live: AtomicUsize,
}

/// One connection's place. Freed when the connection is dropped.
struct Slot {
    _permit: OwnedSemaphorePermit,
    slots: Arc<Slots>,
}

impl Slot {
    fn new(permit: OwnedSemaphorePermit, slots: &Arc<Slots>) -> Self {
        slots.live.fetch_add(1, Ordering::SeqCst);
        Slot {
            _permit: permit,
            slots: slots.clone(),
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.slots.live.fetch_sub(1, Ordering::SeqCst);
    }
}

/// What the listener and its health monitor share. Connections don't keep it.
struct Shared {
    folder: Dir,
    name: OsString,
    /// The socket as it was bound and checked.
    socket: Meta,
    slots: Arc<Slots>,
    /// `accept` is waiting before it tries again after an error.
    retrying: AtomicBool,
    /// The error number of the last failed `accept`, 0 if none.
    last_error: AtomicU32,
}

impl Shared {
    /// Whether the name still refers to the bound socket. If not, no new client can reach this
    /// listener: it was removed or replaced (only this account or root can do that).
    fn socket_in_place(&self) -> bool {
        matches!(self.folder.stat_at(&self.name), Ok(now) if now.same_object(&self.socket))
    }
}

/// The server side. Keep it until the daemon exits. Dropping it removes the socket (if the name
/// still refers to it) and stops accepting. Connections that were accepted go on until they are
/// dropped.
pub struct AdminListener {
    /// Until it is handed to Tokio, which needs a runtime.
    std: Option<std::os::unix::net::UnixListener>,
    tokio: Option<UnixListener>,
    shared: Arc<Shared>,
    /// The account that clients must belong to.
    uid: u32,
}

impl AdminListener {
    /// Checks the per-user folder and the `agettalk` folder in it (making that one if it is
    /// missing), removes a leftover socket (see the module docs), binds the socket, makes it
    /// 0600 and checks it. If any step fails, nothing stays bound. There is no other place and
    /// no fallback. Open the store first: its lock is what keeps a second daemon of this data
    /// folder from binding meanwhile.
    ///
    /// Only short system calls on the calling thread. Inside a Tokio runtime (also on its
    /// blocking threads), the socket is handed to Tokio here; otherwise at the first `accept`.
    pub fn bind(dir: &Path, process: &AllowedProcess) -> Result<Self, BindError> {
        let base = runtime_base().map_err(TargetError::RuntimeDir)?;
        Self::bind_in(dir, process, base)
    }

    fn bind_in(dir: &Path, process: &AllowedProcess, base: PathBuf) -> Result<Self, BindError> {
        let target = AdminTarget::in_base(dir, process, base)?;
        let folder =
            open_folder(&target.base, target.uid, true).map_err(TargetError::RuntimeDir)?;
        remove_leftover(&folder, &target.name, target.uid)?;
        Self::listen_in(folder, target.name, target.uid, SOCKET_MODE)
    }

    /// Binds in a folder that was checked already (tests use other folders and modes).
    fn listen_in(folder: Dir, name: OsString, uid: u32, mode: u32) -> Result<Self, BindError> {
        let (listener, socket) = bind_socket(&folder, &name, uid, mode)?;
        let shared = Arc::new(Shared {
            folder,
            name,
            socket,
            slots: Arc::new(Slots {
                permits: Arc::new(Semaphore::new(PIPE_INSTANCES)),
                live: AtomicUsize::new(0),
            }),
            retrying: AtomicBool::new(false),
            last_error: AtomicU32::new(0),
        });
        let mut listener = AdminListener {
            std: Some(listener),
            tokio: None,
            shared,
            uid,
        };
        if tokio::runtime::Handle::try_current().is_ok()
            && let Err(e) = listener.tokio_listener()
        {
            // Dropping it removes the socket.
            drop(listener);
            return Err(BindError::Instance {
                index: 0,
                code: os_code(&e),
            });
        }
        Ok(listener)
    }

    /// The Tokio listener, made from the bound one the first time.
    fn tokio_listener(&mut self) -> io::Result<&UnixListener> {
        if let Some(listener) = self.std.take() {
            self.tokio = Some(UnixListener::from_std(listener)?);
        }
        self.tokio
            .as_ref()
            .ok_or_else(|| io::ErrorKind::NotConnected.into())
    }

    /// How many connections can still be made, now or later, out of [`PIPE_INSTANCES`]: all of
    /// them, unless the socket was removed or replaced. Then no new client can ever reach this
    /// listener. **This doesn't say that the channel works**: use [`HealthMonitor::health`].
    pub fn usable_instances(&self) -> usize {
        if self.shared.socket_in_place() {
            PIPE_INSTANCES
        } else {
            0
        }
    }

    /// For checking the channel's health from another task.
    pub fn monitor(&self) -> HealthMonitor {
        HealthMonitor {
            shared: Arc::downgrade(&self.shared),
        }
    }

    /// Waits for the next client, while fewer than [`PIPE_INSTANCES`] connections exist. Call
    /// it in a loop, and give each connection to a new task at once. The client's deadline for
    /// its first frame starts when this returns.
    ///
    /// Errors that can pass (such as too many open files) are tried again after a pause, and
    /// shown by the health. Cancel-safe: if the future is dropped, no client is lost.
    pub async fn accept(&mut self) -> Result<PendingConn, AcceptError> {
        let shared = self.shared.clone();
        let uid = self.uid;
        let listener = self
            .tokio_listener()
            .map_err(|_| AcceptError::IoThreadDead)?;
        // Never closed, so this can't fail.
        let permit = shared
            .slots
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| AcceptError::AllInstancesBroken)?;
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    shared.retrying.store(false, Ordering::SeqCst);
                    let conn = Connection {
                        stream,
                        _slot: Slot::new(permit, &shared.slots),
                    };
                    return Ok(PendingConn {
                        io: FramedIo::new(conn),
                        uid,
                        deadline: Instant::now() + FIRST_FRAME_TIMEOUT,
                    });
                }
                // The listening socket itself is unusable: only a bug can cause that.
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::EBADF | libc::EINVAL | libc::ENOTSOCK | libc::EOPNOTSUPP)
                    ) =>
                {
                    return Err(AcceptError::IoThreadDead);
                }
                Err(e) => {
                    shared.last_error.store(os_code(&e), Ordering::SeqCst);
                    shared.retrying.store(true, Ordering::SeqCst);
                    // If this future is dropped here, the flag stays until the next accept.
                    sleep(ACCEPT_RETRY).await;
                }
            }
        }
    }
}

impl Drop for AdminListener {
    /// Removes the socket first, so that no new client finds it, then stops listening (clients
    /// that are still queued are disconnected). Never waits.
    fn drop(&mut self) {
        remove_if_same(&self.shared.folder, &self.shared.name, &self.shared.socket);
    }
}

/// Checks the channel's health. Can be cloned and used from any task. It doesn't keep the
/// listener alive.
#[derive(Clone)]
pub struct HealthMonitor {
    shared: Weak<Shared>,
}

impl HealthMonitor {
    /// What is known now, at once. There are no threads to ask: `io_thread` is `Responsive`
    /// while the listener exists and `Dead` after it was dropped, and every worker is `Idle`
    /// (or `Dead`). One instance is one place for a connection:
    /// - `in_use`: connections that exist, also during their peer check;
    /// - `listening`: free places, while the socket is still at its name;
    /// - `broken`: free places after the socket was removed or replaced. **That is final**: no
    ///   new client can reach this listener any more, so it shows as lost for good, and only a
    ///   graceful restart brings the channel back;
    /// - `retrying`: 1 while `accept` waits after an error that can pass (`last_retry_error`).
    ///
    /// It can't see the admin server's accept loop, as on Windows: check that separately.
    pub async fn health(&self) -> Health {
        let Some(shared) = self.shared.upgrade() else {
            return Health {
                io_thread: ThreadHealth::Dead,
                workers: vec![WorkerHealth::Dead; PIPE_INSTANCES],
                listening: 0,
                in_use: 0,
                cleaning: 0,
                retrying: 0,
                stuck: 0,
                broken: 0,
                closed: PIPE_INSTANCES,
                last_retry_error: None,
            };
        };
        let in_use = shared.slots.live.load(Ordering::SeqCst).min(PIPE_INSTANCES);
        let free = PIPE_INSTANCES - in_use;
        let (listening, broken) = if shared.socket_in_place() {
            (free, 0)
        } else {
            (0, free)
        };
        let retrying = usize::from(shared.retrying.load(Ordering::SeqCst) && listening > 0);
        let last_error = shared.last_error.load(Ordering::SeqCst);
        Health {
            io_thread: ThreadHealth::Responsive,
            workers: vec![WorkerHealth::Idle; PIPE_INSTANCES],
            listening: listening - retrying,
            in_use,
            cleaning: 0,
            retrying,
            stuck: 0,
            broken,
            closed: 0,
            last_retry_error: (retrying > 0 && last_error != 0).then_some(last_error),
        }
    }
}

/// An accepted connection, with its place.
struct Connection {
    stream: UnixStream,
    _slot: Slot,
}

impl AsyncRead for Connection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Connection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// The peer policy. Pure. It knows nothing about the message or a process ID.
fn evaluate_peer(peer: u32, server: u32) -> Result<(), PeerRefusal> {
    if peer == server {
        Ok(())
    } else {
        Err(PeerRefusal::WrongUser)
    }
}

/// The uid at the other end of `stream` (`bridge_os::ids::peer_uid`: not Tokio's `peer_cred`,
/// which on macOS fails once the peer has closed).
pub(crate) fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    bridge_os::ids::peer_uid(stream.as_fd())
}

/// The client's uid, as the kernel recorded it when the client connected.
fn check_peer(stream: &UnixStream, server: u32) -> Result<(), PeerError> {
    let uid = peer_uid(stream).map_err(|e| PeerError::IdentityUnreadable {
        what: "the client's credentials",
        code: os_code(&e),
    })?;
    evaluate_peer(uid, server).map_err(PeerError::Refused)
}

/// A connected client that hasn't been checked. It can't read, write or reveal anything.
/// Dropping it disconnects the client. See the Windows type for the compile checks of this API,
/// which is the same.
#[must_use = "dropping it disconnects the client"]
pub struct PendingConn {
    io: FramedIo<Connection>,
    /// The account that the client must belong to.
    uid: u32,
    /// For the first frame. Set by `accept`.
    deadline: Instant,
}

impl PendingConn {
    /// Checks the client's uid **before reading anything**, then reads the first frame, and only
    /// then decodes and returns it. A refused client is disconnected unread. Later frames come
    /// from the same connection, whose credentials don't change.
    ///
    /// Reading the frame has [`FIRST_FRAME_TIMEOUT`], counted from `accept`. On any error, or if
    /// the future is dropped, the frame is discarded and wiped, the client is disconnected and
    /// no reply is sent. If the client closes right after its frame, the frame is still
    /// returned, so a lock request isn't lost.
    ///
    /// The name is the one of the Windows API, where the check can only come after the read.
    ///
    /// **Run this in the connection's own task**, not in the accept loop.
    pub async fn verify_after_first_read(self) -> Result<FirstRequest, PeerError> {
        let (conn, frame, peer) = self.verify_raw().await?;
        Ok(FirstRequest::new(conn, &frame, peer))
    }

    /// The same, before decoding.
    async fn verify_raw(mut self) -> Result<(Conn, Frame, PeerInfo), PeerError> {
        let conn = self.io.stream_mut().ok_or(PeerError::Closed)?;
        check_peer(&conn.stream, self.uid)?;
        let until = ReadDeadline::Until(self.deadline);
        let first = match self.io.read(Direction::Request, until).await {
            Ok(Some(frame)) => frame,
            Ok(None) | Err(ConnError::Closed) => return Err(PeerError::Closed),
            Err(ConnError::Frame(e)) => return Err(PeerError::Frame(e)),
        };
        // There are no sessions to report.
        let peer = PeerInfo { session_id: None };
        Ok((self.io.boxed(), first, peer))
    }
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// Random bytes from the system (`getentropy`), for request IDs. Fails instead of using any other
/// source. `Err` is the error number.
pub(super) fn os_random(bytes: &mut [u8; 16]) -> Result<(), u32> {
    // SAFETY: `bytes` is 16 writable bytes, below the limit of 256.
    let rc = unsafe { libc::getentropy(bytes.as_mut_ptr().cast(), bytes.len()) };
    if rc == 0 { Ok(()) } else { Err(errno() as u32) }
}

/// What a folder problem means to a client. Nothing was opened.
pub(crate) fn folder_refusal(p: FolderProblem) -> ConnectError {
    match p {
        // No daemon has ever bound here, or the per-user folder is gone.
        FolderProblem::Os(code @ (libc::ENOENT | libc::ENOTDIR)) => {
            ConnectError::Unreachable(code as u32)
        }
        FolderProblem::Os(libc::EACCES | libc::EPERM) => {
            ConnectError::UntrustedServer(UntrustedReason::AccessDenied)
        }
        FolderProblem::Os(code) => ConnectError::Unreachable(code as u32),
        p => ConnectError::UntrustedServer(UntrustedReason::UnsafeFolder(p)),
    }
}

/// The socket at `name` must belong to this account. Checked before every attempt.
pub(crate) fn check_socket(folder: &Dir, name: &OsStr, uid: u32) -> Result<(), ConnectError> {
    match folder.stat_at(name) {
        Ok(m) if m.uid != uid => Err(ConnectError::UntrustedServer(UntrustedReason::WrongOwner)),
        Ok(m) if !is_socket(&m) => Err(ConnectError::Unreachable(libc::ENOTSOCK as u32)),
        Ok(_) => Ok(()),
        Err(e) if e.is_not_found() => Err(ConnectError::Unreachable(libc::ENOENT as u32)),
        Err(e) => Err(ConnectError::Unreachable(dir_code(&e))),
    }
}

/// The server's uid, as the kernel recorded it when the server called `listen`, must be this
/// account's. Nothing has been written yet.
pub(crate) fn verify_server(stream: &UnixStream, uid: u32) -> Result<(), ConnectError> {
    let reason = match peer_uid(stream) {
        Ok(peer) if peer == uid => return Ok(()),
        Ok(_) => UntrustedReason::WrongOwner,
        Err(e) => UntrustedReason::OwnerUnreadable(os_code(&e)),
    };
    Err(ConnectError::UntrustedServer(reason))
}

/// The error when the time is up.
fn late(busy: bool) -> ConnectError {
    if busy {
        ConnectError::Busy
    } else {
        ConnectError::DeadlinePassed
    }
}

/// Checks the folder and the socket, connects, and checks the server's uid before any byte can
/// be sent. While the server's queue is full, it tries again until `end`. Each [`Lane`] is the
/// same here: nothing can get stuck in a thread.
pub(super) async fn connect(
    target: &AdminTarget,
    _: Lane,
    end: Instant,
) -> Result<Conn, ConnectError> {
    if Instant::now() >= end {
        return Err(ConnectError::DeadlinePassed);
    }
    let folder = open_folder(&target.base, target.uid, false).map_err(folder_refusal)?;
    let stream = connect_in(&folder, &target.name, target.uid, end).await?;
    Ok(FramedIo::new(stream).boxed())
}

/// [`connect`] in a folder that was checked already (tests use other folders).
async fn connect_in(
    folder: &Dir,
    name: &OsStr,
    uid: u32,
    end: Instant,
) -> Result<UnixStream, ConnectError> {
    let path = folder.path().join(name);
    let mut busy = false;
    loop {
        check_socket(folder, name, uid)?;
        match timeout_at(end, UnixStream::connect(&path)).await {
            Err(_) => return Err(late(busy)),
            Ok(Ok(stream)) => {
                // `timeout_at` polls first, so this can be too late. Dropping it sends nothing.
                if Instant::now() >= end {
                    return Err(ConnectError::DeadlinePassed);
                }
                verify_server(&stream, uid)?;
                return Ok(stream);
            }
            Ok(Err(e)) => match e.raw_os_error() {
                // The server's queue is full.
                Some(libc::EAGAIN) => busy = true,
                Some(libc::EACCES | libc::EPERM) => {
                    return Err(ConnectError::UntrustedServer(UntrustedReason::AccessDenied));
                }
                _ => return Err(ConnectError::Unreachable(os_code(&e))),
            },
        }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(late(busy));
        }
        sleep(left.min(BUSY_RETRY)).await;
    }
}

#[cfg(test)]
#[path = "unix_tests.rs"]
pub(crate) mod tests;
