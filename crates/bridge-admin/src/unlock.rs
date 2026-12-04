//! Linux: the unlock socket (design unix-bridge.md 2.1, "systemd에서의 잠금 해제 흐름", decision
//! D1). A Bridge started without a terminal (the systemd user unit at boot) opens only this
//! socket and waits: no store, no admin channel, no network. The owner runs `agettalk-admin
//! unlock-keys` (over SSH, for example), which sends the key file's passphrase here.
//!
//! **It carries the passphrase, so both sides check the other's account before it is sent.**
//! - Where: `$XDG_RUNTIME_DIR/agettalk/unlock-<16 hex digits>.sock`, in the same private folder as
//!   the admin socket, walked and checked the same way (`transport::unix`: every folder from `/`
//!   owned by root or this account and writable by nobody else, `$XDG_RUNTIME_DIR` and `agettalk`
//!   private to this account, no links, nothing repaired, no fallback to `/tmp`). The socket is
//!   0600 and belongs to this account. The digits are a 64-bit FNV-1a hash of the data
//!   directory's real path (or the path as written, while it does not exist yet), so the daemons
//!   of two data directories don't share one socket. The hash is only a name: a collision could
//!   only send the passphrase to another waiting Bridge of the same account, which unlocks the
//!   same key file.
//! - **Server:** the peer's uid (`SO_PEERCRED`, fixed at `connect`; `bridge_os::ids::peer_uid`)
//!   must be this process's uid before a byte is read; anyone else is disconnected unread. Root
//!   is another uid.
//! - **Client:** the folder and the socket are checked before connecting, and the server's uid
//!   (fixed at `listen`) must be this process's uid **before the passphrase is written**.
//! - Protocol: the client sends `AGTUNL01 | length (u16, little-endian) | passphrase`, 1 to
//!   [`MAX_PASSPHRASE`] bytes, and the server answers one byte ([`Reply`]). One attempt per
//!   connection. The server takes one connection at a time (others wait in the kernel's queue),
//!   gives a client [`READ_LIMIT`] for its request, and slows down after wrong passphrases (the
//!   daemon decides by how much). The passphrase is read into a buffer of its final size and
//!   wiped on drop on both sides; it is never logged.
//! - A daemon that ends removes its socket if the name still refers to it. A leftover socket is
//!   removed only if it is this account's and nothing listens (as for the admin socket).
//! - **One waiting daemon per data directory** (S7 review): before it looks at a leftover socket,
//!   the server takes an exclusive `flock` on `unlock-<same digits>.lock` in the same folder
//!   (0600, never removed; the folder is on a tmpfs that the system empties) and holds it until
//!   the listener is dropped or the process ends. Without it, two starts at once could each find
//!   the same leftover, and the later removal could delete the other's live socket, leaving that
//!   daemon waiting where no client can reach it. A second start now gets
//!   [`UnlockError::AlreadyWaiting`] and opens nothing.
//!
//! Not covered, as everywhere: code running as the same account can connect to the socket (and
//! try passphrases at the daemon's pace, or read the key file and try offline), or pretend to be
//! the daemon and receive the passphrase. Design 2.1 A10.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bridge_os::dir::{Dir, LockError, LockFile};
use bridge_os::meta::{self, Meta};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::time::{Instant, timeout_at};
use zeroize::Zeroizing;

use crate::process_token::AllowedProcess;
use crate::transport::unix::{
    SOCKET_MODE, bind_socket, check_socket, folder_refusal, open_folder, os_code, peer_uid, probe,
    remove_if_same, remove_leftover, runtime_base, verify_server,
};
use crate::transport::{BindError, ConnectError, FolderProblem};

/// The first bytes of every request.
pub const MAGIC: &[u8; 8] = b"AGTUNL01";
/// The longest passphrase, in bytes (the key file's limit, `Passphrase::MAX_BYTES`).
pub const MAX_PASSPHRASE: usize = 1024;
/// How long a client has for its whole request, from `accept`.
pub const READ_LIMIT: Duration = Duration::from_secs(10);

/// The server's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    /// The key file was unlocked; the Bridge starts now.
    Unlocked,
    /// Wrong passphrase (or the key file was changed). The Bridge waits for another attempt.
    Rejected,
    /// The request was not in the protocol's form. Nothing was tried. The Bridge waits.
    BadRequest,
    /// The passphrase could not be tried: the key file is missing or unsafe now (it is read again
    /// for every attempt), out of memory, or an internal error. **The Bridge has ended** with code
    /// 1 without opening anything (S7 review: the reply used to say that it waits).
    Failed,
}

impl Reply {
    fn byte(self) -> u8 {
        match self {
            Reply::Unlocked => 0,
            Reply::Rejected => 1,
            Reply::BadRequest => 2,
            Reply::Failed => 3,
        }
    }

    fn from_byte(b: u8) -> Option<Self> {
        Some(match b {
            0 => Reply::Unlocked,
            1 => Reply::Rejected,
            2 => Reply::BadRequest,
            3 => Reply::Failed,
            _ => return None,
        })
    }
}

/// 64-bit FNV-1a.
fn fnv1a(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// The socket's name for the data directory `dir` (see the module text). The real path if the
/// directory exists; otherwise `dir` without a trailing `/`.
pub fn socket_name(dir: &Path) -> OsString {
    let real = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let bytes = real.as_os_str().as_bytes();
    let bytes = match bytes.strip_suffix(b"/") {
        Some(b) if !b.is_empty() => b,
        _ => bytes,
    };
    format!("unlock-{:016x}.sock", fnv1a(bytes)).into()
}

/// The lock file's name for the socket `name` (`unlock-<digits>.lock`).
fn lock_name(socket: &OsStr) -> OsString {
    let bytes = socket.as_bytes();
    let stem = bytes.strip_suffix(b".sock").unwrap_or(bytes);
    let mut name = OsStr::from_bytes(stem).to_os_string();
    name.push(".lock");
    name
}

#[derive(Debug, thiserror::Error)]
pub enum UnlockError {
    #[error("the folder for the unlock socket can't be used: {0}")]
    Folder(#[from] FolderProblem),
    #[error("the unlock socket can't be made: {0}")]
    Bind(#[from] BindError),
    #[error("the unlock socket can't be used (error {0})")]
    Io(u32),
    /// Another Bridge of this account already waits for the passphrase of the same data
    /// directory (it holds the lock). Nothing was opened or removed.
    #[error(
        "another Bridge of this account already waits for the passphrase of this data directory \
         (send it with 'agettalk-admin unlock-keys', or stop that one first)"
    )]
    AlreadyWaiting,
    /// The lock file is not a private file of this account, or could not be locked.
    #[error("the unlock socket's lock file can't be used: {0}")]
    Lock(String),
}

/// The waiting daemon's side. Dropping it removes the socket (if the name still refers to it),
/// then lets go of the lock.
pub struct UnlockListener {
    listener: UnixListener,
    folder: Dir,
    name: OsString,
    socket: Meta,
    uid: u32,
    /// Held while this listener lives (module text). `None` only in the cross-account test,
    /// which binds in a shared folder.
    _lock: Option<LockFile>,
}

impl UnlockListener {
    /// Checks the folders (making `agettalk` if it is missing), takes the lock of this data
    /// directory, removes a leftover socket, binds, makes the socket 0600 and checks it. Call it
    /// inside a Tokio runtime.
    pub fn bind(data_dir: &Path, process: &AllowedProcess) -> Result<Self, UnlockError> {
        let uid = process.user().uid();
        let base = runtime_base()?;
        let folder = open_folder(&base, uid, true)?;
        let name = socket_name(data_dir);
        // Before the leftover is judged: only the holder may remove or bind the name.
        let lock = take_lock(&folder, &lock_name(&name), uid)?;
        remove_leftover(&folder, &name, uid)?;
        let mut listener = Self::listen_in(folder, name, uid, SOCKET_MODE)?;
        listener._lock = Some(lock);
        Ok(listener)
    }

    /// Binds in a folder that was checked already (the cross-account test uses a shared folder
    /// and another mode).
    fn listen_in(folder: Dir, name: OsString, uid: u32, mode: u32) -> Result<Self, UnlockError> {
        let (std_listener, socket) = bind_socket(&folder, &name, uid, mode)?;
        let listener = match UnixListener::from_std(std_listener) {
            Ok(l) => l,
            Err(e) => {
                remove_if_same(&folder, &name, &socket);
                return Err(UnlockError::Io(os_code(&e)));
            }
        };
        Ok(UnlockListener {
            listener,
            folder,
            name,
            socket,
            uid,
            _lock: None,
        })
    }

    /// Where the socket is, for the owner's information.
    pub fn path(&self) -> PathBuf {
        self.folder.path().join(&self.name)
    }

    /// The next client of this account. A client of another account is disconnected unread and
    /// reported as [`Accepted::Refused`] with its uid, so that the caller can log it.
    pub async fn accept(&self) -> io::Result<Accepted> {
        let (stream, _) = self.listener.accept().await?;
        let started = Instant::now();
        match peer_uid(&stream) {
            Ok(uid) if uid == self.uid => Ok(Accepted::Client(UnlockConn { stream, started })),
            Ok(uid) => Ok(Accepted::Refused(Some(uid))),
            Err(_) => Ok(Accepted::Refused(None)),
        }
    }
}

impl Drop for UnlockListener {
    fn drop(&mut self) {
        remove_if_same(&self.folder, &self.name, &self.socket);
    }
}

/// The exclusive lock `name` in `folder`: a private regular file of this account (made 0600 if
/// missing; a loose or foreign one is refused, never repaired), locked without waiting.
fn take_lock(folder: &Dir, name: &OsStr, uid: u32) -> Result<LockFile, UnlockError> {
    let lock = match folder.lock_file(name) {
        Ok(lock) => lock,
        Err(LockError::InUse) => return Err(UnlockError::AlreadyWaiting),
        Err(e) => return Err(UnlockError::Lock(e.to_string())),
    };
    let held = Meta::of(lock.file()).map_err(|e| UnlockError::Lock(e.to_string()))?;
    meta::check_private_file(&held, uid).map_err(|v| UnlockError::Lock(v.to_string()))?;
    Ok(lock)
}

/// What [`UnlockListener::accept`] got.
pub enum Accepted {
    Client(UnlockConn),
    /// Another account (its uid), or credentials that could not be read. Already disconnected.
    Refused(Option<u32>),
}

/// A client of this account. Nothing has been read yet.
pub struct UnlockConn {
    stream: UnixStream,
    started: Instant,
}

/// Why a request was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RequestError {
    #[error("the client sent nothing complete within the time limit")]
    TimedOut,
    #[error("the client closed the connection before its request was complete")]
    Closed,
    #[error("the request is not in the unlock protocol's form")]
    Malformed,
}

impl UnlockConn {
    /// The passphrase, within [`READ_LIMIT`] of `accept`. Wiped when dropped.
    pub async fn read_passphrase(&mut self) -> Result<Zeroizing<Vec<u8>>, RequestError> {
        let end = self.started + READ_LIMIT;
        let mut head = [0u8; 10];
        read_exact(&mut self.stream, &mut head, end).await?;
        if &head[..8] != MAGIC {
            return Err(RequestError::Malformed);
        }
        let len = usize::from(u16::from_le_bytes([head[8], head[9]]));
        if len == 0 || len > MAX_PASSPHRASE {
            return Err(RequestError::Malformed);
        }
        // The final size at once: the buffer never moves, so no copy is left behind.
        let mut pass = Zeroizing::new(vec![0u8; len]);
        read_exact(&mut self.stream, &mut pass, end).await?;
        Ok(pass)
    }

    /// Sends the answer and closes the connection. A client that is gone only misses it.
    pub async fn reply(mut self, reply: Reply) {
        let end = Instant::now() + READ_LIMIT;
        let _ = timeout_at(end, self.stream.write_all(&[reply.byte()])).await;
        let _ = timeout_at(end, self.stream.shutdown()).await;
    }
}

async fn read_exact(
    stream: &mut UnixStream,
    buf: &mut [u8],
    end: Instant,
) -> Result<(), RequestError> {
    match timeout_at(end, stream.read_exact(buf)).await {
        Err(_) => Err(RequestError::TimedOut),
        Ok(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => Err(RequestError::Closed),
        Ok(Err(_)) => Err(RequestError::Closed),
        Ok(Ok(_)) => Ok(()),
    }
}

/// Why `send_passphrase` did not get an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SendError {
    /// No Bridge of this data directory waits for a passphrase (no socket, or nothing listens).
    #[error("no Bridge is waiting for the passphrase")]
    NotWaiting,
    /// The socket, its folder or its server is not this account's. Nothing was sent.
    #[error("the unlock socket can't be trusted: {0}")]
    Untrusted(ConnectError),
    /// The passphrase is empty or longer than [`MAX_PASSPHRASE`]. Nothing was sent.
    #[error("the passphrase must have 1 to {MAX_PASSPHRASE} bytes")]
    BadLength,
    /// It was sent, but no answer came in time or the connection broke: it is unknown whether it
    /// unlocked the Bridge.
    #[error("no answer from the Bridge")]
    NoAnswer,
    /// It was sent, and the answer was not in the protocol's form.
    #[error("the Bridge's answer is not in the unlock protocol's form")]
    BadAnswer,
}

/// The client: checks the folder, the socket and the server's account, then sends `pass` and
/// waits until `limit` for the answer.
pub async fn send_passphrase(
    data_dir: &Path,
    process: &AllowedProcess,
    pass: &[u8],
    limit: Duration,
) -> Result<Reply, SendError> {
    if pass.is_empty() || pass.len() > MAX_PASSPHRASE {
        return Err(SendError::BadLength);
    }
    let end = Instant::now() + limit;
    let uid = process.user().uid();
    let base = runtime_base().map_err(|p| untrusted(folder_refusal(p)))?;
    let folder = open_folder(&base, uid, false).map_err(|p| untrusted(folder_refusal(p)))?;
    send_in(&folder, &socket_name(data_dir), uid, pass, end).await
}

/// A connect error as a send error: nothing listening is "not waiting".
fn untrusted(e: ConnectError) -> SendError {
    match e {
        ConnectError::Unreachable(_) => SendError::NotWaiting,
        e => SendError::Untrusted(e),
    }
}

/// [`send_passphrase`] in a folder that was checked already (the cross-account test uses a shared
/// folder). `pass` has the right length.
async fn send_in(
    folder: &Dir,
    name: &OsStr,
    uid: u32,
    pass: &[u8],
    end: Instant,
) -> Result<Reply, SendError> {
    check_socket(folder, name, uid).map_err(untrusted)?;
    let path = folder.path().join(name);
    let mut stream = match timeout_at(end, UnixStream::connect(&path)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) if matches!(e.raw_os_error(), Some(libc::EACCES | libc::EPERM)) => {
            return Err(SendError::Untrusted(ConnectError::UntrustedServer(
                crate::transport::UntrustedReason::AccessDenied,
            )));
        }
        Ok(Err(_)) | Err(_) => return Err(SendError::NotWaiting),
    };
    // Before a single byte is written.
    verify_server(&stream, uid).map_err(SendError::Untrusted)?;
    let mut request = Zeroizing::new(Vec::with_capacity(10 + pass.len()));
    request.extend_from_slice(MAGIC);
    request.extend_from_slice(&(pass.len() as u16).to_le_bytes());
    request.extend_from_slice(pass);
    match timeout_at(end, stream.write_all(&request)).await {
        Ok(Ok(())) => {}
        _ => return Err(SendError::NoAnswer),
    }
    drop(request);
    let mut answer = [0u8; 1];
    match timeout_at(end, stream.read_exact(&mut answer)).await {
        Ok(Ok(_)) => Reply::from_byte(answer[0]).ok_or(SendError::BadAnswer),
        _ => Err(SendError::NoAnswer),
    }
}

/// Whether a Bridge of this data directory waits for its passphrase: its unlock socket exists and
/// belongs to this account. Connects to nothing.
pub fn is_waiting(data_dir: &Path, process: &AllowedProcess) -> bool {
    check_waiting(data_dir, process).is_ok()
}

/// [`is_waiting`] with the reason when not: [`SendError::NotWaiting`] if there is no socket (or
/// no folder for it yet), [`SendError::Untrusted`] if the folder, the runtime directory or the
/// socket can't be trusted (another owner, loose permissions, a link, `XDG_RUNTIME_DIR` not set),
/// as [`send_passphrase`] would report it (S7 review: `unlock-keys` used to call all of these "no
/// Bridge waiting"). Connects to nothing.
pub fn check_waiting(data_dir: &Path, process: &AllowedProcess) -> Result<(), SendError> {
    check_waiting_in(runtime_base(), data_dir, process.user().uid())
}

/// [`check_waiting`] with the runtime directory given (tests use folders of their own).
fn check_waiting_in(
    base: Result<PathBuf, FolderProblem>,
    data_dir: &Path,
    uid: u32,
) -> Result<(), SendError> {
    let base = base.map_err(|p| untrusted(folder_refusal(p)))?;
    let folder = open_folder(&base, uid, false).map_err(|p| untrusted(folder_refusal(p)))?;
    check_socket(&folder, &socket_name(data_dir), uid).map_err(untrusted)
}

/// [`is_waiting`], and something listens on the socket now (a connect that isn't refused), so it
/// isn't the leftover of a Bridge that was killed while it waited. For `agettalk-admin status`.
/// The probe connects and closes at once without writing: the waiting Bridge counts that as a
/// client that sent nothing (no attempt, no pause).
pub fn is_waiting_now(data_dir: &Path, process: &AllowedProcess) -> bool {
    let uid = process.user().uid();
    let Ok(base) = runtime_base() else {
        return false;
    };
    let Ok(folder) = open_folder(&base, uid, false) else {
        return false;
    };
    let name = socket_name(data_dir);
    check_socket(&folder, &name, uid).is_ok()
        && probe(&folder.path().join(&name)) == crate::transport::unix::Probe::Live
}

#[cfg(test)]
#[path = "unlock_tests.rs"]
mod tests;
