//! PTY session: direct spawn, dedicated reader thread, bounded channel, input lock on exit.

use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
use portable_pty::ChildKiller;
use portable_pty::{CommandBuilder, MasterPty, PtySize, native_pty_system};
use tokio::sync::mpsc;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix;

#[derive(Debug, thiserror::Error)]
pub enum PtyError {
    #[error("executable must be an absolute path")]
    NotAbsolute,
    #[error("working directory is not usable: {0}")]
    Cwd(String),
    #[error("environment is not usable: {0}")]
    Env(String),
    #[error("the process was not the expected one: {0}")]
    Identity(String),
    #[error("failed to open pty: {0}")]
    Open(String),
    #[error("failed to spawn: {0}")]
    Spawn(String),
    #[error("input is locked (process exited)")]
    InputLocked,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// What to run. There is deliberately no "command line string" form: `executable` is passed
/// as-is and each `args` element becomes exactly one argv entry.
#[derive(Debug, Clone)]
pub struct SpawnSpec {
    pub executable: PathBuf,
    pub args: Vec<OsString>,
    /// The working directory. It must exist and be a directory, or the spawn is refused: there is
    /// no fallback to the home directory (N1). `None` leaves the choice to portable-pty (the home
    /// directory), for callers that do not care.
    pub cwd: Option<PathBuf>,
    /// The **whole** environment of the child, as `(name, value)`. Nothing is inherited from the
    /// Bridge (N3): start from [`crate::env::base_environment`] and add what a profile declares.
    /// Names that start with `AGETTALK_`, are empty, or contain `=` or NUL are refused. Unix only:
    /// portable-pty always sets `SHELL` (the given one if executable, else the account's).
    pub env: Vec<(OsString, OsString)>,
    pub rows: u16,
    pub cols: u16,
}

/// Why the identity check refused the process.
pub type IdentityError = Box<dyn std::error::Error + Send + Sync>;

/// Called once with the process id right after the spawn, before a single byte is written to the
/// child (S3, docs/design/ai-cli-rooms.md 3.5 step 5). An `Err` kills the child at once. The
/// check itself (image path, file id, cwd) lives in the caller; this crate does not depend on it.
pub type IdentityCheck = Box<dyn FnOnce(u32) -> Result<(), IdentityError> + Send>;

/// What a spawn needs besides [`SpawnSpec`].
#[derive(Default)]
pub struct SpawnOptions {
    /// Linux and macOS: an open directory to start in (`O_DIRECTORY`), instead of a path that
    /// would be looked up again. On Linux the child reaches it through `/proc/self/fd/<n>`, so
    /// the directory is the one that is open, not whatever the path names by then (the `chdir`
    /// happens in the child before `exec`). On macOS there is no such name: `SpawnSpec::cwd` must
    /// also be given and must be the same directory (device and inode), and the caller's check
    /// after the spawn is what catches a swap in between. See `unix::cwd_for_dir`.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub cwd_dir: Option<std::os::fd::OwnedFd>,
    /// The identity check (see [`IdentityCheck`]).
    pub identity: Option<IdentityCheck>,
    /// The one exception to the environment rule: the Bridge-made `AGETTALK_MCP_URL` and
    /// `AGETTALK_MCP_TOKEN` of a lane session (see [`crate::env::McpEnv`]). Set on the child after
    /// [`SpawnSpec::env`], which itself may still hold no `AGETTALK_*` name.
    pub mcp_env: Option<Arc<crate::env::McpEnv>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PtyEvent {
    Output(Vec<u8>),
    /// Always the last event, emitted after all output has been read.
    Exited {
        code: u32,
        success: bool,
    },
}

type SharedWriter = Arc<Mutex<Option<Box<dyn Write + Send>>>>;
type SharedMaster = Arc<Mutex<Option<Box<dyn MasterPty + Send>>>>;

/// How [`PtySession::kill`] reaches the child. Linux and macOS: a request to the thread that waits
/// for the child, which alone sends the signals (see [`unix::wait`]). Elsewhere: portable-pty's
/// killer.
#[cfg(any(target_os = "linux", target_os = "macos"))]
type Killer = std::sync::mpsc::SyncSender<()>;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
type Killer = Box<dyn ChildKiller + Send + Sync>;

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn request_end(k: &mut Killer) {
    // A full channel means an earlier request is still waiting: one is enough.
    let _ = k.try_send(());
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn request_end(k: &mut Killer) {
    let _ = k.kill();
}

/// Owns the child: dropping the session terminates it (see the `Drop` impl).
pub struct PtySession {
    writer: SharedWriter,
    master: SharedMaster,
    input_locked: Arc<AtomicBool>,
    exited: Arc<AtomicBool>,
    killer: Mutex<Killer>,
    pid: Option<u32>,
    cursor_replies: Arc<AtomicU32>,
}

const READ_CHUNK: usize = 8 * 1024;

/// ConPTY (created with PSEUDOCONSOLE_INHERIT_CURSOR by portable-pty) emits one cursor position
/// request at startup and blocks until it is answered. Only the first request seen within this
/// window after spawn is answered; everything later is child output (untrusted) and is ignored.
const STARTUP_DSR_WINDOW: Duration = Duration::from_secs(5);

/// The fixed, server-generated reply to the ConPTY startup query.
const STARTUP_DSR_REPLY: &[u8] = b"\x1b[1;1R";

/// Masks one secret (the lane's run token) in the output stream, across chunk boundaries: every
/// occurrence becomes the same number of `*` (the terminal layout stays). A chunk that ends with
/// at least [`OutputMask::HOLD_MIN`] bytes of the secret's beginning keeps them back until the
/// next chunk (or EOF) shows whether the secret follows; a shorter beginning goes out as is and
/// the rest of the secret is masked if the next chunk starts with it (at most `HOLD_MIN - 1`
/// bytes of the secret are ever shown, and an ordinary output end is never held back for a
/// single matching letter).
///
/// An occurrence with ANSI CSI sequences (`ESC [ ... final`), CR or LF inside it (a CLI that
/// wraps or colors a long line) is masked too when it lies within one read (with what was held
/// back): only its own bytes become `*`, the sequences stay. Such an occurrence split across
/// two reads is **not** caught (the first part has gone out by then, and holding back every
/// chunk end that might start one would delay ordinary output); neither are other escapes
/// (OSC, two-byte `ESC x`) inside it nor any other spelling (THREAT_MODEL T74).
struct OutputMask {
    secret: Vec<u8>,
    held: Vec<u8>,
    /// Bytes of the secret's beginning that went out at the end of the last chunk.
    emitted_prefix: usize,
}

impl OutputMask {
    const HOLD_MIN: usize = 8;

    fn new(secret: Vec<u8>) -> Self {
        Self {
            secret,
            held: Vec::new(),
            emitted_prefix: 0,
        }
    }

    fn feed(&mut self, data: &[u8]) -> Vec<u8> {
        let n = self.secret.len();
        let mut buf = std::mem::take(&mut self.held);
        buf.extend_from_slice(data);
        if n == 0 {
            return buf;
        }
        let mut start = 0;
        let ep = std::mem::take(&mut self.emitted_prefix);
        if ep > 0
            && let Some(rest) = self.secret.get(ep..)
        {
            if buf.len() < rest.len() && rest.starts_with(&buf) {
                // Still inside the secret: all of it is masked, and more may follow.
                buf.fill(b'*');
                self.emitted_prefix = ep + buf.len();
                return buf;
            }
            if buf.starts_with(rest) {
                buf[..rest.len()].fill(b'*');
                start = rest.len();
            }
        }
        // Whole occurrences.
        let mut i = start;
        while i + n <= buf.len() {
            if buf[i..i + n] == self.secret[..] {
                buf[i..i + n].fill(b'*');
                i += n;
            } else {
                i += 1;
            }
        }
        self.mask_interleaved(&mut buf);
        // The longest end of the chunk that is a beginning of the secret.
        let len = buf.len();
        let max_k = (n - 1).min(len - start);
        let k = (1..=max_k)
            .rev()
            .find(|&k| buf[len - k..] == self.secret[..k])
            .unwrap_or(0);
        if k >= Self::HOLD_MIN {
            self.held = buf.split_off(len - k);
        } else {
            self.emitted_prefix = k;
        }
        buf
    }

    /// Occurrences in `buf` with CSI sequences, CR or LF between their bytes: compared on the
    /// other bytes only, and those become `*` (see the type's docs). Never changes a byte that
    /// is not part of a whole match, so ordinary output is untouched.
    fn mask_interleaved(&self, buf: &mut [u8]) {
        let n = self.secret.len();
        if n == 0 || !buf.iter().any(|&b| matches!(b, 0x1b | b'\r' | b'\n')) {
            return;
        }
        // Where the bytes are that are not CR, LF or part of a CSI sequence.
        let mut pos = Vec::with_capacity(buf.len());
        let mut i = 0;
        while i < buf.len() {
            match buf[i] {
                b'\r' | b'\n' => i += 1,
                0x1b if buf.get(i + 1) == Some(&b'[') => {
                    // Parameters and intermediates up to the final byte (0x40..=0x7E), which
                    // goes too; an unfinished one runs to the end of `buf`.
                    i += 2;
                    while i < buf.len() && !(0x40..=0x7e).contains(&buf[i]) {
                        i += 1;
                    }
                    i += 1;
                }
                _ => {
                    pos.push(i);
                    i += 1;
                }
            }
        }
        let mut j = 0;
        while j + n <= pos.len() {
            if pos[j..j + n]
                .iter()
                .zip(&self.secret)
                .all(|(&p, &s)| buf[p] == s)
            {
                for &p in &pos[j..j + n] {
                    buf[p] = b'*';
                }
                j += n;
            } else {
                j += 1;
            }
        }
    }

    /// EOF: what was held back goes out (it was not the secret).
    fn flush(&mut self) -> Vec<u8> {
        self.emitted_prefix = 0;
        std::mem::take(&mut self.held)
    }
}

/// Counts `ESC [ 6 n` (DSR cursor position request) occurrences across chunk boundaries.
/// Used on Windows only to detect the ConPTY startup query.
#[derive(Default)]
struct DsrScanner {
    matched: usize,
}

impl DsrScanner {
    const PAT: &'static [u8] = b"\x1b[6n";

    fn count(&mut self, data: &[u8]) -> usize {
        let mut n = 0;
        for &b in data {
            if b == Self::PAT[self.matched] {
                self.matched += 1;
                if self.matched == Self::PAT.len() {
                    n += 1;
                    self.matched = 0;
                }
            } else {
                self.matched = usize::from(b == Self::PAT[0]);
            }
        }
        n
    }
}

/// Decides which cursor queries in the output get the fixed startup reply: only the first one
/// seen before `deadline`, and only when a replier exists (Windows). Hands off with `try_send`
/// so the reader thread never blocks on it, then drops the sender so the replier exits.
struct StartupDsrGate {
    scanner: DsrScanner,
    deadline: Instant,
    reply: Option<std::sync::mpsc::SyncSender<()>>,
}

impl StartupDsrGate {
    fn new(deadline: Instant, reply: Option<std::sync::mpsc::SyncSender<()>>) -> Self {
        Self {
            scanner: DsrScanner::default(),
            deadline,
            reply,
        }
    }

    fn on_output(&mut self, data: &[u8], now: Instant) {
        if self.reply.is_none() {
            return;
        }
        if now > self.deadline {
            self.reply = None;
        } else if self.scanner.count(data) > 0
            && let Some(r) = self.reply.take()
        {
            let _ = r.try_send(());
        }
    }
}

/// The directory must exist and be one. No fallback: portable-pty would start in the home
/// directory instead (N1).
fn check_cwd(cwd: Option<&Path>) -> Result<Option<PathBuf>, PtyError> {
    match cwd {
        None => Ok(None),
        Some(p) => match std::fs::metadata(p) {
            Ok(m) if m.is_dir() => Ok(Some(p.to_path_buf())),
            Ok(_) => Err(PtyError::Cwd("not a directory".into())),
            Err(e) => Err(PtyError::Cwd(e.to_string())),
        },
    }
}

fn check_env(env: &[(OsString, OsString)]) -> Result<(), PtyError> {
    for (k, v) in env {
        let bad = |s: &OsStr| s.to_string_lossy().contains('\0');
        if k.is_empty() || k.to_string_lossy().contains('=') || bad(k) || bad(v) {
            return Err(PtyError::Env("bad name or value".into()));
        }
        if crate::env::is_internal(k) {
            return Err(PtyError::Env("Bridge-internal name".into()));
        }
    }
    Ok(())
}

/// End a child that was never handed out and reap it. Unix: its whole process group (it leads
/// its own), while it is not reaped. Elsewhere: portable-pty's kill.
fn end_unreaped(child: &mut (dyn portable_pty::Child + Send + Sync), pid: Option<u32>) {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Some(pid) = pid {
        let _ = bridge_os::child::kill_group(pid);
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = pid;
    let _ = child.kill();
    let _ = child.wait();
}

impl PtySession {
    /// Spawn the process. `channel_capacity` bounds buffered output chunks; when the consumer
    /// is slow the reader thread blocks (back-pressure) instead of buffering without limit.
    pub fn spawn(
        spec: SpawnSpec,
        channel_capacity: usize,
    ) -> Result<(Self, mpsc::Receiver<PtyEvent>), PtyError> {
        Self::spawn_with(spec, channel_capacity, SpawnOptions::default())
    }

    /// [`PtySession::spawn`] with an open directory to start in and an identity check.
    pub fn spawn_with(
        spec: SpawnSpec,
        channel_capacity: usize,
        options: SpawnOptions,
    ) -> Result<(Self, mpsc::Receiver<PtyEvent>), PtyError> {
        if !spec.executable.is_absolute() {
            return Err(PtyError::NotAbsolute);
        }
        check_env(&spec.env)?;
        // The directory is settled before anything is opened or started. `_cwd_keep` holds the
        // descriptor that the child's path names until the spawn is over.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let (cwd, _cwd_keep) = match options.cwd_dir {
            Some(dir) => {
                let (path, keep) = unix::cwd_for_dir(&dir, spec.cwd.as_deref())?;
                (Some(path), Some(keep))
            }
            None => (check_cwd(spec.cwd.as_deref())?, None),
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let cwd = check_cwd(spec.cwd.as_deref())?;
        let pty = native_pty_system();
        let pair = pty
            .openpty(PtySize {
                rows: spec.rows.clamp(1, crate::converter::MAX_ROWS),
                cols: spec.cols.clamp(1, crate::converter::MAX_COLS),
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| PtyError::Open(e.to_string()))?;
        let mut cmd = CommandBuilder::new(&spec.executable);
        cmd.args(&spec.args);
        if let Some(cwd) = &cwd {
            cmd.cwd(cwd);
        }
        // `CommandBuilder::new` starts from the Bridge's whole environment (on Windows with the
        // registry's variables); only what the caller gave may remain (N3).
        cmd.env_clear();
        for (k, v) in &spec.env {
            cmd.env(k, v);
        }
        if let Some(mcp) = &options.mcp_env {
            for (k, v) in mcp.pairs() {
                cmd.env(k, v);
            }
        }
        // The lane's own run token never reaches the room's output (a CLI that echoes its
        // environment, `env`, a debug print): masked in the reader, before any consumer.
        let mut mask = options
            .mcp_env
            .as_ref()
            .and_then(|m| m.token_bytes())
            .map(OutputMask::new);
        let mut child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| PtyError::Spawn(e.to_string()))?;
        // Drop our copy of the slave so EOF is observable once the child is gone.
        drop(pair.slave);
        let pid = child.process_id();
        // Identity check: before any thread exists that could write to the child (the ConPTY
        // startup reply included) and before the session is handed out. `child` is still ours and
        // not reaped, so the id cannot name another process: on Windows the child's process
        // handle lives in `child` for the whole call (a handle keeps the pid from being reused),
        // on Unix an unreaped child keeps its pid and group.
        if let Some(check) = options.identity {
            let verdict = match pid {
                Some(pid) => check(pid).map_err(|e| e.to_string()),
                None => Err("the process has no id".to_string()),
            };
            if let Err(why) = verdict {
                end_unreaped(&mut *child, pid);
                return Err(PtyError::Identity(why));
            }
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let (killer, kill_requests) = std::sync::mpsc::sync_channel::<()>(1);
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let killer = child.clone_killer();
        let exited = Arc::new(AtomicBool::new(false));
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let mut reader = unix::Reader::new(&*pair.master, exited.clone())?;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let mut reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| PtyError::Open(e.to_string()))?;
        let writer: SharedWriter = Arc::new(Mutex::new(Some(
            pair.master
                .take_writer()
                .map_err(|e| PtyError::Open(e.to_string()))?,
        )));
        let master: SharedMaster = Arc::new(Mutex::new(Some(pair.master)));
        let input_locked = Arc::new(AtomicBool::new(false));
        let cursor_replies = Arc::new(AtomicU32::new(0));
        let (tx, rx) = mpsc::channel::<PtyEvent>(channel_capacity.max(1));
        let (status_tx, status_rx) = std::sync::mpsc::sync_channel::<(u32, bool)>(1);

        // Waiter: on exit lock input first, then release the PTY so the reader sees EOF
        // (ConPTY does not signal EOF until the pseudo console is closed; closing it also ends
        // any other process still attached to that console).
        {
            let writer = writer.clone();
            let master = master.clone();
            let input_locked = input_locked.clone();
            let exited = exited.clone();
            std::thread::Builder::new()
                .name("pty-wait".into())
                .spawn(move || {
                    #[cfg(any(target_os = "linux", target_os = "macos"))]
                    let st = unix::wait(&mut *child, pid, &kill_requests);
                    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
                    let st = child.wait();
                    exited.store(true, Ordering::SeqCst);
                    input_locked.store(true, Ordering::SeqCst);
                    // The master first, so that a resize after the exit is refused. Its lock is
                    // only held for a resize, which does not block.
                    let m = master.lock().ok().and_then(|mut m| m.take());
                    let (code, ok) = match st {
                        Ok(s) => (s.exit_code(), s.success()),
                        Err(_) => (u32::MAX, false),
                    };
                    // The status goes out before the writer's lock is taken and before the
                    // handles are closed. The reader takes it only after the end of the output,
                    // so the order of events is unchanged. `Exited` must wait for neither: a
                    // `write_input` that was already running holds the writer's lock while its
                    // write blocks (nobody reads the terminal's input, for example a process left
                    // behind holds it), and on Unix closing the writer types a newline and
                    // end-of-file into the terminal (portable-pty), which can block the same way.
                    let _ = status_tx.send((code, ok));
                    // The master before the writer, so that a blocked write cannot delay closing
                    // the pseudo console (Windows: the reader's end of file comes only then; the
                    // writer is a separate pipe handle that does not keep it open).
                    drop(m);
                    let w = writer.lock().ok().and_then(|mut w| w.take());
                    drop(w);
                })?;
        }

        // Startup-query replier (Windows only). The reader hands off with a non-blocking
        // `try_send`, so the reader thread never waits on the writer mutex or a PTY write. The
        // replier writes at most once and is gone after STARTUP_DSR_WINDOW.
        let startup_reply = if cfg!(windows) {
            let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel::<()>(1);
            let writer = writer.clone();
            let replies = cursor_replies.clone();
            std::thread::Builder::new()
                .name("pty-dsr".into())
                .spawn(move || {
                    if reply_rx.recv_timeout(STARTUP_DSR_WINDOW).is_ok()
                        && let Ok(mut g) = writer.lock()
                        && let Some(w) = g.as_mut()
                        && w.write_all(STARTUP_DSR_REPLY).is_ok()
                    {
                        let _ = w.flush();
                        replies.fetch_add(1, Ordering::SeqCst);
                    }
                })?;
            Some(reply_tx)
        } else {
            None
        };
        let mut gate = StartupDsrGate::new(Instant::now() + STARTUP_DSR_WINDOW, startup_reply);

        // Reader: blocking reads on a dedicated thread, never on the async runtime.
        std::thread::Builder::new()
            .name("pty-read".into())
            .spawn(move || {
                let mut buf = vec![0u8; READ_CHUNK];
                loop {
                    match reader.read(&mut buf) {
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            // Answer only ConPTY's startup cursor query: the first one within
                            // the startup window. Later queries come from the child's output,
                            // which must never make the bridge type into the child's input.
                            gate.on_output(&buf[..n], Instant::now());
                            let out = match mask.as_mut() {
                                Some(m) => m.feed(&buf[..n]),
                                None => buf[..n].to_vec(),
                            };
                            if !out.is_empty() && tx.blocking_send(PtyEvent::Output(out)).is_err() {
                                break;
                            }
                        }
                    }
                }
                if let Some(rest) = mask.as_mut().map(OutputMask::flush)
                    && !rest.is_empty()
                {
                    let _ = tx.blocking_send(PtyEvent::Output(rest));
                }
                let (code, success) = status_rx.recv().unwrap_or((u32::MAX, false));
                let _ = tx.blocking_send(PtyEvent::Exited { code, success });
            })?;

        Ok((
            Self {
                writer,
                master,
                input_locked,
                exited,
                killer: Mutex::new(killer),
                pid,
                cursor_replies,
            },
            rx,
        ))
    }

    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    pub fn is_input_locked(&self) -> bool {
        self.input_locked.load(Ordering::SeqCst)
    }

    /// Write bytes to the child's terminal input. Refused once the child has exited.
    pub fn write_input(&self, bytes: &[u8]) -> Result<(), PtyError> {
        if self.is_input_locked() {
            return Err(PtyError::InputLocked);
        }
        let mut g = self.writer.lock().map_err(|_| PtyError::InputLocked)?;
        let w = g.as_mut().ok_or(PtyError::InputLocked)?;
        w.write_all(bytes)?;
        w.flush()?;
        Ok(())
    }

    pub fn resize(&self, rows: u16, cols: u16) -> Result<(), PtyError> {
        let g = self.master.lock().map_err(|_| PtyError::InputLocked)?;
        let m = g.as_ref().ok_or(PtyError::InputLocked)?;
        m.resize(PtySize {
            rows: rows.clamp(1, crate::converter::MAX_ROWS),
            cols: cols.clamp(1, crate::converter::MAX_COLS),
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|e| PtyError::Open(e.to_string()))
    }

    /// Number of cursor position replies the bridge has written to the child's input. At most 1
    /// (the ConPTY startup handshake, Windows only). Diagnostic / test hook.
    pub fn cursor_replies_sent(&self) -> u32 {
        self.cursor_replies.load(Ordering::SeqCst)
    }

    /// Terminate the child. Input is locked immediately.
    ///
    /// Linux and macOS: `SIGHUP` to the child at once (what a terminal does when it goes away),
    /// then `SIGKILL` to its process group if it still runs after [`unix::KILL_GRACE`]. Both are
    /// sent by the thread that waits for the child, so they never reach a reused process id.
    pub fn kill(&self) {
        self.input_locked.store(true, Ordering::SeqCst);
        if let Ok(mut k) = self.killer.lock() {
            request_end(&mut k);
        }
    }
}

/// A dropped session must not leave its child running unattended. Killing the child lets the
/// waiter thread close the PTY (on its own thread, so `drop` never blocks on ConPTY teardown);
/// on Windows closing the pseudo console also terminates other processes attached to it, on
/// Unix closing the master hangs up the child's session.
impl Drop for PtySession {
    fn drop(&mut self) {
        // Skip once reaped: a stale pid could have been reused (Unix killer signals by pid).
        if !self.exited.load(Ordering::SeqCst) {
            self.kill();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{RecvTimeoutError, sync_channel};
    use std::time::{Duration, Instant};

    use super::{DsrScanner, OutputMask, StartupDsrGate};

    /// M4: only the first query in the startup window is answered; a flood of later queries
    /// from child output produces no further replies (and the handoff never blocks).
    #[test]
    fn startup_gate_answers_only_first_query() {
        // Roomy channel so a per-query regression would show up as a count, not a hang.
        let (tx, rx) = sync_channel(100_000);
        let t0 = Instant::now();
        let mut g = StartupDsrGate::new(t0 + Duration::from_secs(5), Some(tx));
        g.on_output(b"banner", t0);
        assert!(rx.try_recv().is_err());
        g.on_output(b"\x1b[6n", t0);
        for _ in 0..10_000 {
            g.on_output(b"\x1b[6nx\x1b[6n", t0);
        }
        assert_eq!(rx.try_iter().count(), 1);
        // Sender released: the replier thread exits instead of lingering.
        assert_eq!(
            rx.recv_timeout(Duration::from_millis(10)),
            Err(RecvTimeoutError::Disconnected)
        );
    }

    /// M4: a query first seen after the startup window is never answered.
    #[test]
    fn startup_gate_ignores_queries_after_window() {
        let (tx, rx) = sync_channel(100_000);
        let t0 = Instant::now();
        let mut g = StartupDsrGate::new(t0 + Duration::from_secs(5), Some(tx));
        g.on_output(b"\x1b[6n", t0 + Duration::from_secs(6));
        g.on_output(b"\x1b[6n", t0);
        assert!(rx.try_recv().is_err());
    }

    /// Non-Windows: no replier, nothing is ever answered.
    #[test]
    fn startup_gate_without_replier_is_inert() {
        let t0 = Instant::now();
        let mut g = StartupDsrGate::new(t0 + Duration::from_secs(5), None);
        g.on_output(b"\x1b[6n", t0);
        assert!(g.reply.is_none());
    }

    #[test]
    fn dsr_scanner_handles_chunk_splits() {
        let mut s = DsrScanner::default();
        assert_eq!(s.count(b"ab\x1b["), 0);
        assert_eq!(s.count(b"6nzz\x1b[6n"), 2);
        assert_eq!(s.count(b"\x1b\x1b[6n"), 1);
        assert_eq!(s.count(b"\x1b[5n\x1b[6"), 0);
        assert_eq!(s.count(b"x"), 0);
    }

    const SECRET: &[u8] = b"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcde";

    /// Feed `chunks` through a mask, then EOF; the whole output.
    fn masked(chunks: &[&[u8]]) -> Vec<u8> {
        let mut m = OutputMask::new(SECRET.to_vec());
        let mut out = Vec::new();
        for c in chunks {
            out.extend(m.feed(c));
        }
        out.extend(m.flush());
        out
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    /// Item 6: the lane's token never leaves the session, whole or split across reads; the
    /// layout (byte count) stays; other output is untouched.
    #[test]
    fn output_mask_hides_the_token_across_chunks() {
        assert_eq!(SECRET.len(), 43);
        let line = [b"TOKEN=".as_slice(), SECRET, b"\r\n"].concat();
        let out = masked(&[&line]);
        assert_eq!(out.len(), line.len());
        assert!(!contains(&out, SECRET));
        assert!(contains(&out, &[b'*'; 43]));
        // Every split point, in two and three chunks.
        for cut in 1..line.len() {
            let out = masked(&[&line[..cut], &line[cut..]]);
            assert_eq!(out.len(), line.len(), "cut {cut}");
            // At most HOLD_MIN - 1 bytes of the token were shown (a short beginning).
            assert!(
                !contains(&out, &SECRET[..OutputMask::HOLD_MIN]),
                "cut {cut}"
            );
            assert!(
                !contains(&out, &SECRET[OutputMask::HOLD_MIN..]),
                "cut {cut}"
            );
            for cut2 in cut + 1..line.len() {
                let out = masked(&[&line[..cut], &line[cut..cut2], &line[cut2..]]);
                assert_eq!(out.len(), line.len(), "cut {cut} {cut2}");
                assert!(
                    !contains(&out, &SECRET[OutputMask::HOLD_MIN..]),
                    "{cut} {cut2}"
                );
            }
        }
        // Plain output is untouched, also when it ends like the token begins.
        assert_eq!(masked(&[b"hello ", b"world"]), b"hello world".to_vec());
        let near = [b"x ".as_slice(), &SECRET[..20]].concat();
        assert_eq!(masked(&[&near, b" y"]), [near.as_slice(), b" y"].concat());
        // A short matching end goes out at once (never held for one letter).
        let mut m = OutputMask::new(SECRET.to_vec());
        assert_eq!(m.feed(b"prompt A"), b"prompt A".to_vec());
    }

    /// A token wrapped (CR LF) or colored (CSI sequences) inside one read is masked: its own
    /// bytes become `*`, the sequences and line breaks stay, the length stays.
    #[test]
    fn output_mask_hides_a_token_broken_by_escapes_or_line_breaks() {
        let cases: [Vec<u8>; 3] = [
            [b"T=", &SECRET[..20], b"\r\n", &SECRET[20..], b" end"].concat(),
            [
                b"\x1b[1mT=\x1b[31m",
                &SECRET[..5],
                b"\x1b[0m\x1b[32;1m",
                &SECRET[5..30],
                b"\n",
                &SECRET[30..],
                b"\x1b[0m\r\n",
            ]
            .concat(),
            [&SECRET[..1], b"\x1b[K\r\n", &SECRET[1..]].concat(),
        ];
        for line in cases {
            let out = masked(&[&line]);
            assert_eq!(out.len(), line.len());
            let stars = out.iter().filter(|&&b| b == b'*').count();
            assert_eq!(stars, SECRET.len(), "{}", String::from_utf8_lossy(&out));
            // Everything that is not the token is as it was.
            for (a, b) in line.iter().zip(&out) {
                assert!(a == b || *b == b'*');
            }
            // The sequences and line breaks are all still there.
            let breaks = |v: &[u8]| {
                v.iter()
                    .filter(|&&b| matches!(b, 0x1b | b'\r' | b'\n'))
                    .count()
            };
            assert_eq!(breaks(&out), breaks(&line));
        }
        // Ordinary colored, wrapped output is untouched, also with part of the token in it.
        let plain = [
            b"\x1b[31mred\x1b[0m\r\nx ".as_slice(),
            &SECRET[..20],
            b"\r\n",
        ]
        .concat();
        assert_eq!(masked(&[&plain]), plain);
    }
}
